//! The cgroup v2 hierarchy (cgroups(7), the kernel's `Documentation/admin-guide/cgroup-v2.rst`):
//! a tree of groups, the group each process is in, the `pids` controller, the contents of the
//! interface files and what a write to one asks for.
//!
//! A Linux personality keeps one [`Hierarchy`] and calls it where Linux changes one: a group
//! made or removed (`mkdir`, `rmdir`: [`Hierarchy::mkdir`], [`Hierarchy::rmdir`]), a process or
//! thread made or gone ([`Hierarchy::new_process`], [`Hierarchy::new_thread`],
//! [`Hierarchy::exit_task`]), an interface file read or written ([`Hierarchy::read`],
//! [`Hierarchy::write`]). A write that names a process or kills a group answers with a
//! [`Command`] the personality carries out, asking [`Hierarchy::attach`] to move a process.
//! Files whose contents changed in a way Linux announces (`cgroup.events`, `pids.events`: a
//! "file modified" event, which wakes `poll`'s `POLLPRI`) are collected for
//! [`Hierarchy::take_changes`]. The crate knows processes and threads only as numbers.
//!
//! # What is modelled
//!
//! * Groups made and removed as directories, with Linux's refusals; at most [`MAX_GROUPS`].
//! * Domain groups only: every thread of a process is in its process's group. `cgroup.type`
//!   reads `domain`; making a group threaded is refused.
//! * "No internal processes": a group other than the root that enables a controller for its
//!   children holds no process.
//! * One controller, `pids`: `pids.max` is kept at [`Hierarchy::new_process`] and
//!   [`Hierarchy::new_thread`] (`EAGAIN`); `pids.current` and `pids.events` count. Every other
//!   controller is unknown, as on a kernel built without it: `+memory` is `EINVAL`.
//! * The owner, mode and security label of each group and file, kept and given back
//!   ([`Hierarchy::set_meta`]); enforcing them is not this crate's.
//! * Bytes for a checkpoint ([`Hierarchy::encode`]), read back as untrusted
//!   ([`Hierarchy::decode`]).
//!
//! Not here: freezing (`cgroup.freeze`), `cgroup.max.depth`, `cgroup.max.descendants`,
//! renaming a group, threaded groups, every other controller and its files.
//!
//! Nothing here panics, and nothing grows without bound: groups, names, labels and writes each
//! have a limit. Written from cgroups(7), `cgroup-v2.rst` and clone(2).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use wasmshim_linux_abi::Errno;

#[cfg(test)]
mod tests;

/// The most groups a hierarchy holds, the root among them: `mkdir` past it is `EAGAIN`.
pub const MAX_GROUPS: usize = 4096;
/// The longest name of a group (`NAME_MAX`).
pub const NAME_MAX: usize = 255;
/// The longest write an interface file takes; past it, `E2BIG`.
pub const WRITE_MAX: usize = 4096;
/// The largest `pids.max` (`PID_MAX_LIMIT` of a 64-bit kernel).
pub const PIDS_MAX_LIMIT: u64 = 4 * 1024 * 1024;
/// The longest security label a group or file keeps.
pub const LABEL_MAX: usize = 4096;

/// The `pids` controller's bit in a set of controllers.
const PIDS: u8 = 1;
/// Every controller there is.
const ALL: u8 = PIDS;

/// A group. Ids are never reused within a hierarchy, so a child's id is above its parent's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct GroupId(u32);

impl GroupId {
    /// The root group, the hierarchy's mount root.
    pub const ROOT: Self = Self(0);
}

/// An interface file of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum File {
    /// `cgroup.procs`: the group's processes; a pid written moves its process here.
    Procs,
    /// `cgroup.threads`: the group's threads; a tid written must already be here.
    Threads,
    /// `cgroup.controllers`: the controllers the group can enable for its children.
    Controllers,
    /// `cgroup.subtree_control`: the controllers enabled for its children.
    SubtreeControl,
    /// `cgroup.events`: `populated` and `frozen` (not the root's).
    Events,
    /// `cgroup.type`: `domain` (not the root's).
    Type,
    /// `cgroup.kill`: `1` kills every process of the subtree (not the root's).
    Kill,
    /// `cgroup.stat`: the number of descendants.
    Stat,
    /// `pids.max`: the limit on the subtree's tasks (with `pids` enabled by the parent).
    PidsMax,
    /// `pids.current`: the subtree's tasks.
    PidsCurrent,
    /// `pids.events`: how often `pids.max` refused a task.
    PidsEvents,
}

/// Every file, in the order a directory lists them.
const FILES: [File; 11] = [
    File::Controllers,
    File::Events,
    File::Kill,
    File::Procs,
    File::Stat,
    File::SubtreeControl,
    File::Threads,
    File::Type,
    File::PidsCurrent,
    File::PidsEvents,
    File::PidsMax,
];

impl File {
    /// The file's name.
    pub fn name(self) -> &'static str {
        match self {
            Self::Procs => "cgroup.procs",
            Self::Threads => "cgroup.threads",
            Self::Controllers => "cgroup.controllers",
            Self::SubtreeControl => "cgroup.subtree_control",
            Self::Events => "cgroup.events",
            Self::Type => "cgroup.type",
            Self::Kill => "cgroup.kill",
            Self::Stat => "cgroup.stat",
            Self::PidsMax => "pids.max",
            Self::PidsCurrent => "pids.current",
            Self::PidsEvents => "pids.events",
        }
    }

    /// The file named `name`, if one is.
    pub fn by_name(name: &[u8]) -> Option<Self> {
        FILES.into_iter().find(|f| f.name().as_bytes() == name)
    }

    /// Whether a write is taken; Linux refuses to open the others for writing (`EACCES`).
    pub fn writable(self) -> bool {
        matches!(
            self,
            Self::Procs
                | Self::Threads
                | Self::SubtreeControl
                | Self::Type
                | Self::Kill
                | Self::PidsMax
        )
    }

    /// Whether it can be read: `cgroup.kill` is only written.
    pub fn readable(self) -> bool {
        self != Self::Kill
    }

    fn code(self) -> u8 {
        match self {
            Self::Procs => 1,
            Self::Threads => 2,
            Self::Controllers => 3,
            Self::SubtreeControl => 4,
            Self::Events => 5,
            Self::Type => 6,
            Self::Kill => 7,
            Self::Stat => 8,
            Self::PidsMax => 9,
            Self::PidsCurrent => 10,
            Self::PidsEvents => 11,
        }
    }

    fn from_code(code: u8) -> Option<Self> {
        FILES.into_iter().find(|f| f.code() == code)
    }

    /// The mode a file has until it is changed.
    fn default_mode(self) -> u32 {
        match (self.readable(), self.writable()) {
            (false, _) => 0o200,
            (true, true) => 0o644,
            (true, false) => 0o444,
        }
    }

    /// Whether the file is the `pids` controller's.
    fn is_pids(self) -> bool {
        matches!(self, Self::PidsMax | Self::PidsCurrent | Self::PidsEvents)
    }
}

/// The owner, mode and security label of a group's directory or of one of its files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Meta {
    /// The owner.
    pub uid: u32,
    /// The group.
    pub gid: u32,
    /// The permission bits (`0o7777` at most).
    pub mode: u32,
    /// The security label set on it, if one was; at most [`LABEL_MAX`] bytes.
    pub label: Option<Vec<u8>>,
}

/// What a write asks of the personality.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Command {
    /// Done here.
    Done,
    /// `cgroup.procs`: move the process of this id (a thread's id names its process; 0 is the
    /// writer) into the group, by [`Hierarchy::attach`]; `ESRCH` if there is none.
    Attach(u32),
    /// `cgroup.threads`: the thread of this id (0: the writer) into the group, by
    /// [`Hierarchy::attach_thread`]; `ESRCH` if there is none.
    AttachThread(u32),
    /// `cgroup.kill`: `SIGKILL` to every process of the subtree ([`Hierarchy::subtree_procs`]).
    Kill,
}

/// Why [`Hierarchy::decode`] refused bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "cgroup hierarchy: {}", self.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Group {
    parent: Option<GroupId>,
    name: Vec<u8>,
    children: BTreeMap<Vec<u8>, GroupId>,
    /// Controllers enabled for the children.
    subtree_control: u8,
    /// `pids.max`: `None` is `max`.
    pids_max: Option<u64>,
    /// `pids.events`' `max`.
    pids_events_max: u64,
    /// The group's processes.
    procs: BTreeSet<u32>,
    /// The group's threads.
    threads: BTreeSet<u32>,
    /// Threads in the subtree, this group's among them.
    subtree_tasks: u64,
    /// Owners, modes and labels that were set: of the directory (`None`) and of files.
    meta: BTreeMap<Option<File>, Meta>,
}

impl Group {
    fn new(parent: Option<GroupId>, name: Vec<u8>) -> Self {
        Self {
            parent,
            name,
            children: BTreeMap::new(),
            subtree_control: 0,
            pids_max: None,
            pids_events_max: 0,
            procs: BTreeSet::new(),
            threads: BTreeSet::new(),
            subtree_tasks: 0,
            meta: BTreeMap::new(),
        }
    }
}

/// The hierarchy: its groups and the group of every process and thread.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hierarchy {
    groups: BTreeMap<GroupId, Group>,
    next: u32,
    /// Each thread's process.
    tasks: BTreeMap<u32, u32>,
    /// Each process's group.
    procs: BTreeMap<u32, GroupId>,
    /// Files changed in a way Linux announces, since the last [`Hierarchy::take_changes`].
    changes: BTreeSet<(GroupId, File)>,
}

impl Default for Hierarchy {
    fn default() -> Self {
        Self::new()
    }
}

impl Hierarchy {
    /// A hierarchy of the root alone, holding no process.
    pub fn new() -> Self {
        let mut groups = BTreeMap::new();
        groups.insert(GroupId::ROOT, Group::new(None, Vec::new()));
        Self {
            groups,
            next: 1,
            tasks: BTreeMap::new(),
            procs: BTreeMap::new(),
            changes: BTreeSet::new(),
        }
    }

    fn group(&self, g: GroupId) -> Result<&Group, Errno> {
        self.groups.get(&g).ok_or(Errno::ENOENT)
    }

    /// Whether `g` is a group of the hierarchy.
    pub fn exists(&self, g: GroupId) -> bool {
        self.groups.contains_key(&g)
    }

    /// The parent of `g`; `None` for the root or a group that is not there.
    pub fn parent(&self, g: GroupId) -> Option<GroupId> {
        self.groups.get(&g)?.parent
    }

    /// The child of `g` named `name`.
    pub fn child(&self, g: GroupId, name: &[u8]) -> Option<GroupId> {
        self.groups.get(&g)?.children.get(name).copied()
    }

    /// The path of `g` from the root, as `/proc/<pid>/cgroup` shows it: `/` for the root.
    pub fn path(&self, g: GroupId) -> Vec<u8> {
        let mut names = Vec::new();
        let mut at = g;
        while let Some(group) = self.groups.get(&at) {
            let Some(p) = group.parent else {
                break;
            };
            names.push(group.name.as_slice());
            at = p;
        }
        if names.is_empty() {
            return b"/".to_vec();
        }
        let mut path = Vec::new();
        for name in names.iter().rev() {
            path.push(b'/');
            path.extend_from_slice(name);
        }
        path
    }

    /// The controllers `g`'s parent enables for it; every one for the root.
    fn controllers(&self, g: GroupId) -> u8 {
        match self.parent(g) {
            None => ALL,
            Some(p) => self.groups.get(&p).map_or(0, |p| p.subtree_control),
        }
    }

    /// Whether `g` has the `pids` controller's files and limit.
    fn has_pids(&self, g: GroupId) -> bool {
        g != GroupId::ROOT && self.controllers(g) & PIDS != 0
    }

    /// Whether `g` has file `file`.
    pub fn has_file(&self, g: GroupId, file: File) -> bool {
        if !self.exists(g) {
            return false;
        }
        match file {
            File::Procs | File::Threads | File::Controllers | File::SubtreeControl | File::Stat => {
                true
            }
            File::Events | File::Type | File::Kill => g != GroupId::ROOT,
            File::PidsMax | File::PidsCurrent | File::PidsEvents => self.has_pids(g),
        }
    }

    /// The entries of `g`'s directory: its files, then its children, each with whether it is
    /// a directory.
    pub fn entries(&self, g: GroupId) -> Vec<(Vec<u8>, bool)> {
        let mut out: Vec<(Vec<u8>, bool)> = FILES
            .into_iter()
            .filter(|&f| self.has_file(g, f))
            .map(|f| (f.name().as_bytes().to_vec(), false))
            .collect();
        if let Some(group) = self.groups.get(&g) {
            out.extend(group.children.keys().map(|n| (n.clone(), true)));
        }
        out
    }

    /// The group of process `pid`; `None` for a process the hierarchy does not hold.
    pub fn group_of(&self, pid: u32) -> Option<GroupId> {
        self.procs.get(&pid).copied()
    }

    /// The process of thread `tid`.
    pub fn process_of(&self, tid: u32) -> Option<u32> {
        self.tasks.get(&tid).copied()
    }

    /// Every thread and its process, by thread.
    pub fn tasks(&self) -> impl Iterator<Item = (u32, u32)> + '_ {
        self.tasks.iter().map(|(&t, &p)| (t, p))
    }

    /// The processes of `g` and of every group below it, in order.
    pub fn subtree_procs(&self, g: GroupId) -> Vec<u32> {
        let mut out = Vec::new();
        let mut stack = Vec::from([g]);
        while let Some(at) = stack.pop() {
            if let Some(group) = self.groups.get(&at) {
                out.extend(group.procs.iter().copied());
                stack.extend(group.children.values().copied());
            }
        }
        out.sort_unstable();
        out
    }

    /// The files changed in a way Linux announces since the last call: whose `poll` waiters
    /// to wake (`POLLPRI`).
    pub fn take_changes(&mut self) -> BTreeSet<(GroupId, File)> {
        core::mem::take(&mut self.changes)
    }

    /// `mkdir`: a group `name` in `parent`. `EEXIST` for `.`, `..`, a child's name or an
    /// interface file's (whether or not the group has the file now); `EINVAL` for an empty
    /// name or one with a slash, a newline or a zero byte; `ENAMETOOLONG` past [`NAME_MAX`];
    /// `EAGAIN` past [`MAX_GROUPS`]; `ENOENT` for a parent that is not there.
    pub fn mkdir(&mut self, parent: GroupId, name: &[u8]) -> Result<GroupId, Errno> {
        let p = self.group(parent)?;
        if name == b"." || name == b".." || p.children.contains_key(name) {
            return Err(Errno::EEXIST);
        }
        if File::by_name(name).is_some() {
            return Err(Errno::EEXIST);
        }
        if name.is_empty() || name.contains(&b'/') || name.contains(&b'\n') || name.contains(&0) {
            return Err(Errno::EINVAL);
        }
        if name.len() > NAME_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        if self.groups.len() >= MAX_GROUPS || self.next == u32::MAX {
            return Err(Errno::EAGAIN);
        }
        let id = GroupId(self.next);
        self.next += 1;
        self.groups
            .insert(id, Group::new(Some(parent), name.to_vec()));
        if let Some(p) = self.groups.get_mut(&parent) {
            p.children.insert(name.to_vec(), id);
        }
        Ok(id)
    }

    /// `rmdir` of `g`: `EBUSY` for the root, and for a group with children or a process.
    pub fn rmdir(&mut self, g: GroupId) -> Result<(), Errno> {
        let group = self.group(g)?;
        let Some(parent) = group.parent else {
            return Err(Errno::EBUSY);
        };
        if !group.children.is_empty() || group.subtree_tasks != 0 {
            return Err(Errno::EBUSY);
        }
        let name = group.name.clone();
        self.groups.remove(&g);
        if let Some(p) = self.groups.get_mut(&parent) {
            p.children.remove(&name);
        }
        self.changes.retain(|&(c, _)| c != g);
        Ok(())
    }

    /// Whether one more task fits under every `pids.max` from `g` up. On a refusal the group
    /// whose limit refused it counts the event in its `pids.events`.
    fn charge(&mut self, g: GroupId) -> Result<(), Errno> {
        let mut at = Some(g);
        while let Some(h) = at {
            let Some(group) = self.groups.get(&h) else {
                break;
            };
            let parent = group.parent;
            if self.has_pids(h) && group.pids_max.is_some_and(|m| group.subtree_tasks >= m) {
                if let Some(group) = self.groups.get_mut(&h) {
                    group.pids_events_max = group.pids_events_max.saturating_add(1);
                }
                self.changes.insert((h, File::PidsEvents));
                return Err(Errno::EAGAIN);
            }
            at = parent;
        }
        Ok(())
    }

    /// One task more (`up`) or fewer in `g`'s subtree count and every one above it, noting
    /// each group whose `populated` changes.
    fn count(&mut self, g: GroupId, up: bool) {
        let mut at = Some(g);
        while let Some(h) = at {
            let Some(group) = self.groups.get_mut(&h) else {
                break;
            };
            let before = group.subtree_tasks;
            group.subtree_tasks = if up {
                before.saturating_add(1)
            } else {
                before.saturating_sub(1)
            };
            let flipped = (before == 0) != (group.subtree_tasks == 0);
            at = group.parent;
            if flipped && at.is_some() {
                self.changes.insert((h, File::Events));
            }
        }
    }

    /// Whether `g` may take a process: a group other than the root that enables a controller
    /// for its children may not (`EBUSY`).
    fn may_hold_procs(&self, g: GroupId) -> Result<(), Errno> {
        let group = self.group(g)?;
        if group.parent.is_some() && group.subtree_control != 0 {
            return Err(Errno::EBUSY);
        }
        Ok(())
    }

    /// A new process `pid`, its first thread `pid`, in group `g`: its parent's, or the one
    /// `clone3`'s `CLONE_INTO_CGROUP` names. `ENOENT` for a group that is not there; `EBUSY`
    /// for one that may not hold a process; `EAGAIN` past a `pids.max`; `EEXIST` for an id
    /// already held.
    pub fn new_process(&mut self, pid: u32, g: GroupId) -> Result<(), Errno> {
        self.may_hold_procs(g)?;
        if self.procs.contains_key(&pid) || self.tasks.contains_key(&pid) {
            return Err(Errno::EEXIST);
        }
        self.charge(g)?;
        self.procs.insert(pid, g);
        self.tasks.insert(pid, pid);
        if let Some(group) = self.groups.get_mut(&g) {
            group.procs.insert(pid);
            group.threads.insert(pid);
        }
        self.count(g, true);
        Ok(())
    }

    /// A new thread `tid` of process `pid`, in its process's group. `ESRCH` for a process the
    /// hierarchy does not hold; `EAGAIN` past a `pids.max`; `EEXIST` for an id already held.
    pub fn new_thread(&mut self, tid: u32, pid: u32) -> Result<(), Errno> {
        let g = self.group_of(pid).ok_or(Errno::ESRCH)?;
        if self.tasks.contains_key(&tid) {
            return Err(Errno::EEXIST);
        }
        self.charge(g)?;
        self.tasks.insert(tid, pid);
        if let Some(group) = self.groups.get_mut(&g) {
            group.threads.insert(tid);
        }
        self.count(g, true);
        Ok(())
    }

    /// Thread `tid` is gone; with its process's last thread, the process.
    pub fn exit_task(&mut self, tid: u32) {
        let Some(pid) = self.tasks.remove(&tid) else {
            return;
        };
        let Some(&g) = self.procs.get(&pid) else {
            return;
        };
        let last = !self.tasks.values().any(|&p| p == pid);
        if let Some(group) = self.groups.get_mut(&g) {
            group.threads.remove(&tid);
            if last {
                group.procs.remove(&pid);
            }
        }
        if last {
            self.procs.remove(&pid);
        }
        self.count(g, false);
    }

    /// Moves process `pid` with all its threads into `g` (`cgroup.procs`). `ESRCH` for a
    /// process the hierarchy does not hold; `EBUSY` for a group that may not hold one. A move
    /// into the group it is in does nothing. No `pids.max` refuses a move, as on Linux.
    pub fn attach(&mut self, pid: u32, g: GroupId) -> Result<(), Errno> {
        let from = self.group_of(pid).ok_or(Errno::ESRCH)?;
        self.may_hold_procs(g)?;
        if from == g {
            return Ok(());
        }
        let threads: Vec<u32> = self
            .tasks
            .iter()
            .filter(|&(_, &p)| p == pid)
            .map(|(&t, _)| t)
            .collect();
        if let Some(group) = self.groups.get_mut(&from) {
            group.procs.remove(&pid);
            for t in &threads {
                group.threads.remove(t);
            }
        }
        if let Some(group) = self.groups.get_mut(&g) {
            group.procs.insert(pid);
            group.threads.extend(threads.iter().copied());
        }
        self.procs.insert(pid, g);
        for _ in &threads {
            self.count(g, true);
            self.count(from, false);
        }
        Ok(())
    }

    /// `cgroup.threads`: thread `tid` into `g`. Every group is a domain group, so a thread
    /// moves only with its process: one already in `g` stays and nothing happens; else
    /// `EOPNOTSUPP`. `ESRCH` for a thread the hierarchy does not hold.
    pub fn attach_thread(&mut self, tid: u32, g: GroupId) -> Result<(), Errno> {
        let pid = self.process_of(tid).ok_or(Errno::ESRCH)?;
        self.group(g)?;
        if self.group_of(pid) == Some(g) {
            Ok(())
        } else {
            Err(Errno::EOPNOTSUPP)
        }
    }

    /// The owner, mode and label of `g`'s directory (`file` `None`) or of one of its files.
    pub fn meta(&self, g: GroupId, file: Option<File>) -> Meta {
        if let Some(m) = self.groups.get(&g).and_then(|group| group.meta.get(&file)) {
            return m.clone();
        }
        Meta {
            uid: 0,
            gid: 0,
            mode: file.map_or(0o755, File::default_mode),
            label: None,
        }
    }

    /// Sets what [`Hierarchy::meta`] gives. `ENOENT` for a group or file that is not there;
    /// `EINVAL` for a mode past `0o7777`; `E2BIG` for a label past [`LABEL_MAX`].
    pub fn set_meta(&mut self, g: GroupId, file: Option<File>, meta: Meta) -> Result<(), Errno> {
        if !self.exists(g) || file.is_some_and(|f| !self.has_file(g, f)) {
            return Err(Errno::ENOENT);
        }
        if meta.mode > 0o7777 {
            return Err(Errno::EINVAL);
        }
        if meta.label.as_ref().is_some_and(|l| l.len() > LABEL_MAX) {
            return Err(Errno::E2BIG);
        }
        if let Some(group) = self.groups.get_mut(&g) {
            group.meta.insert(file, meta);
        }
        Ok(())
    }

    /// What reading `file` of `g` gives. `ENOENT` for a file the group does not have;
    /// `EINVAL` for `cgroup.kill`, which is only written.
    pub fn read(&self, g: GroupId, file: File) -> Result<Vec<u8>, Errno> {
        if !self.has_file(g, file) {
            return Err(Errno::ENOENT);
        }
        let group = self.group(g)?;
        let mut s = String::new();
        let numbers = |s: &mut String, set: &BTreeSet<u32>| {
            for n in set {
                let _ = writeln!(s, "{n}");
            }
        };
        let controllers = |s: &mut String, set: u8| {
            if set & PIDS != 0 {
                s.push_str("pids");
            }
            s.push('\n');
        };
        match file {
            File::Procs => numbers(&mut s, &group.procs),
            File::Threads => numbers(&mut s, &group.threads),
            File::Controllers => controllers(&mut s, self.controllers(g)),
            File::SubtreeControl => controllers(&mut s, group.subtree_control),
            File::Events => {
                let populated = u8::from(group.subtree_tasks != 0);
                let _ = write!(s, "populated {populated}\nfrozen 0\n");
            }
            File::Type => s.push_str("domain\n"),
            File::Kill => return Err(Errno::EINVAL),
            File::Stat => {
                let n = self.descendants(g);
                let _ = write!(s, "nr_descendants {n}\nnr_dying_descendants 0\n");
            }
            File::PidsMax => match group.pids_max {
                None => s.push_str("max\n"),
                Some(m) => {
                    let _ = writeln!(s, "{m}");
                }
            },
            File::PidsCurrent => {
                let _ = writeln!(s, "{}", group.subtree_tasks);
            }
            File::PidsEvents => {
                let _ = writeln!(s, "max {}", group.pids_events_max);
            }
        }
        Ok(s.into_bytes())
    }

    fn descendants(&self, g: GroupId) -> usize {
        let mut n = 0;
        let mut stack = Vec::from([g]);
        while let Some(at) = stack.pop() {
            if let Some(group) = self.groups.get(&at) {
                n += group.children.len();
                stack.extend(group.children.values().copied());
            }
        }
        n
    }

    /// A write of `data` to `file` of `g`, as one `write(2)` call: done here, or a [`Command`]
    /// for the personality. `ENOENT` for a file the group does not have; `E2BIG` past
    /// [`WRITE_MAX`]; `EINVAL` for a read-only file and for what a file does not take.
    pub fn write(&mut self, g: GroupId, file: File, data: &[u8]) -> Result<Command, Errno> {
        if !self.has_file(g, file) {
            return Err(Errno::ENOENT);
        }
        if data.len() > WRITE_MAX {
            return Err(Errno::E2BIG);
        }
        let text = strip(data);
        match file {
            File::Procs | File::Threads => {
                let id = kstrto(text).ok_or(Errno::EINVAL)?;
                let id = u32::try_from(id).map_err(|_| Errno::EINVAL)?;
                Ok(if file == File::Procs {
                    Command::Attach(id)
                } else {
                    Command::AttachThread(id)
                })
            }
            File::SubtreeControl => {
                self.subtree_control(g, text)?;
                Ok(Command::Done)
            }
            // Threaded groups are not modelled; Linux takes `threaded` alone.
            File::Type if text == b"threaded" => Err(Errno::EOPNOTSUPP),
            File::Type => Err(Errno::EINVAL),
            File::Kill => {
                // 1 alone: another number is out of range.
                let n = kstrto(text).ok_or(Errno::EINVAL)?;
                if n != 1 {
                    return Err(Errno::ERANGE);
                }
                Ok(Command::Kill)
            }
            File::PidsMax => {
                let max = if text == b"max" {
                    None
                } else {
                    let n = kstrto(text).ok_or(Errno::EINVAL)?;
                    let n = u64::try_from(n).map_err(|_| Errno::EINVAL)?;
                    if n > PIDS_MAX_LIMIT {
                        return Err(Errno::EINVAL);
                    }
                    Some(n)
                };
                if let Some(group) = self.groups.get_mut(&g) {
                    group.pids_max = max;
                }
                Ok(Command::Done)
            }
            File::Controllers
            | File::Events
            | File::Stat
            | File::PidsCurrent
            | File::PidsEvents => Err(Errno::EINVAL),
        }
    }

    /// `cgroup.subtree_control`: `+name` and `-name` separated by spaces, the last word for a
    /// name counting, all taken or none. `EINVAL` for a word without its sign or a controller
    /// there is not; `ENOENT` to enable one the group does not have; `EBUSY` to enable one in a
    /// group other than the root that holds a process, or to disable one a child enables.
    fn subtree_control(&mut self, g: GroupId, text: &[u8]) -> Result<(), Errno> {
        let (mut enable, mut disable) = (0u8, 0u8);
        for word in text.split(|&b| b == b' ').filter(|w| !w.is_empty()) {
            let (sign, name) = word.split_first().ok_or(Errno::EINVAL)?;
            let bit = match name {
                b"pids" => PIDS,
                _ => return Err(Errno::EINVAL),
            };
            match sign {
                b'+' => {
                    enable |= bit;
                    disable &= !bit;
                }
                b'-' => {
                    disable |= bit;
                    enable &= !bit;
                }
                _ => return Err(Errno::EINVAL),
            }
        }
        let group = self.group(g)?;
        if enable & !self.controllers(g) != 0 {
            return Err(Errno::ENOENT);
        }
        let on = (group.subtree_control | enable) & !disable;
        let turned_on = on & !group.subtree_control;
        let turned_off = group.subtree_control & !on;
        if turned_on != 0 && group.parent.is_some() && !group.procs.is_empty() {
            return Err(Errno::EBUSY);
        }
        let child_uses = group
            .children
            .values()
            .filter_map(|c| self.groups.get(c))
            .any(|c| c.subtree_control & turned_off != 0);
        if child_uses {
            return Err(Errno::EBUSY);
        }
        let children: Vec<GroupId> = group.children.values().copied().collect();
        if let Some(group) = self.groups.get_mut(&g) {
            group.subtree_control = on;
        }
        // A child's controller starts afresh each time it is turned on or off for it.
        if (turned_on | turned_off) & PIDS != 0 {
            for c in children {
                if let Some(child) = self.groups.get_mut(&c) {
                    child.pids_max = None;
                    child.pids_events_max = 0;
                    child.meta.retain(|f, _| !f.is_some_and(File::is_pids));
                }
                self.changes.retain(|&(h, f)| !(h == c && f.is_pids()));
            }
        }
        Ok(())
    }

    /// The hierarchy as bytes, canonical: one encoding for each hierarchy, read back by
    /// [`Hierarchy::decode`]. Changes not yet taken are not kept.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(b"CGv2");
        w.push(1);
        put32(&mut w, self.next);
        put_len(&mut w, self.groups.len());
        for (id, g) in &self.groups {
            put32(&mut w, id.0);
            put32(&mut w, g.parent.map_or(u32::MAX, |p| p.0));
            put_len(&mut w, g.name.len());
            w.extend_from_slice(&g.name);
            w.push(g.subtree_control);
            match g.pids_max {
                None => w.push(0),
                Some(m) => {
                    w.push(1);
                    put64(&mut w, m);
                }
            }
            put64(&mut w, g.pids_events_max);
            put_len(&mut w, g.meta.len());
            for (file, m) in &g.meta {
                w.push(file.map_or(0, File::code));
                put32(&mut w, m.uid);
                put32(&mut w, m.gid);
                put32(&mut w, m.mode);
                match &m.label {
                    None => w.push(0),
                    Some(l) => {
                        w.push(1);
                        put_len(&mut w, l.len());
                        w.extend_from_slice(l);
                    }
                }
            }
        }
        put_len(&mut w, self.procs.len());
        for (pid, g) in &self.procs {
            put32(&mut w, *pid);
            put32(&mut w, g.0);
        }
        put_len(&mut w, self.tasks.len());
        for (tid, pid) in &self.tasks {
            put32(&mut w, *tid);
            put32(&mut w, *pid);
        }
        w
    }

    /// Reads [`Hierarchy::encode`]'s bytes as untrusted. Refuses anything that is not the one
    /// encoding of a hierarchy this crate could have made: a child before its parent, two
    /// children of one name, an invalid name, a controller the parent does not enable, a
    /// process where none may be, controller state without the controller, an owner of a file
    /// the group does not have, a process without a thread, a thread without a process, more
    /// than [`MAX_GROUPS`], bytes after the end.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let bad = DecodeError;
        let mut r = Reader(bytes);
        if r.take(4)? != b"CGv2" || r.u8()? != 1 {
            return Err(bad("not a hierarchy of this version"));
        }
        let next = r.u32()?;
        let count = r.u32()? as usize;
        if count == 0 || count > MAX_GROUPS {
            return Err(bad("a number of groups"));
        }
        let mut h = Self {
            groups: BTreeMap::new(),
            next,
            tasks: BTreeMap::new(),
            procs: BTreeMap::new(),
            changes: BTreeSet::new(),
        };
        for _ in 0..count {
            let id = r.u32()?;
            if h.groups.keys().next_back().is_some_and(|l| l.0 >= id) || id >= next {
                return Err(bad("a group's id"));
            }
            let parent = r.u32()?;
            let len = r.len(NAME_MAX)?;
            let name = r.take(len)?.to_vec();
            let parent = if id == 0 {
                if parent != u32::MAX || !name.is_empty() {
                    return Err(bad("the root"));
                }
                None
            } else {
                // Ids grow, so a parent comes before its children: no cycle.
                let p = GroupId(parent);
                if parent >= id || !h.groups.contains_key(&p) {
                    return Err(bad("a group's parent"));
                }
                if !valid_name(&name) {
                    return Err(bad("a group's name"));
                }
                Some(p)
            };
            let mut g = Group::new(parent, name);
            g.subtree_control = r.u8()?;
            if g.subtree_control & !ALL != 0 {
                return Err(bad("a controller"));
            }
            g.pids_max = match r.u8()? {
                0 => None,
                1 => {
                    let m = r.u64()?;
                    if m > PIDS_MAX_LIMIT {
                        return Err(bad("pids.max"));
                    }
                    Some(m)
                }
                _ => return Err(bad("pids.max")),
            };
            g.pids_events_max = r.u64()?;
            for _ in 0..r.u32()? {
                let code = r.u8()?;
                let last = g.meta.keys().next_back().map(|f| f.map_or(0, File::code));
                if last.is_some_and(|l| l >= code) {
                    return Err(bad("owners out of order"));
                }
                let file = match code {
                    0 => None,
                    c => Some(File::from_code(c).ok_or(bad("a file"))?),
                };
                let (uid, gid, mode) = (r.u32()?, r.u32()?, r.u32()?);
                if mode > 0o7777 {
                    return Err(bad("a mode"));
                }
                let label = match r.u8()? {
                    0 => None,
                    1 => {
                        let len = r.len(LABEL_MAX)?;
                        Some(r.take(len)?.to_vec())
                    }
                    _ => return Err(bad("a label")),
                };
                let meta = Meta {
                    uid,
                    gid,
                    mode,
                    label,
                };
                g.meta.insert(file, meta);
            }
            if let Some(p) = parent {
                let parent = h.groups.get_mut(&p).ok_or(bad("a group's parent"))?;
                if parent
                    .children
                    .insert(g.name.clone(), GroupId(id))
                    .is_some()
                {
                    return Err(bad("two children of one name"));
                }
            }
            h.groups.insert(GroupId(id), g);
        }
        if !h.groups.contains_key(&GroupId::ROOT) {
            return Err(bad("the root"));
        }
        for (&id, g) in &h.groups {
            if g.subtree_control & !h.controllers(id) != 0 {
                return Err(bad("a controller the parent does not enable"));
            }
            if !h.has_pids(id) && (g.pids_max.is_some() || g.pids_events_max != 0) {
                return Err(bad("pids state without pids"));
            }
            if g.meta.keys().flatten().any(|&f| !h.has_file(id, f)) {
                return Err(bad("an owner of a file that is not there"));
            }
        }
        for _ in 0..r.u32()? {
            let (pid, g) = (r.u32()?, GroupId(r.u32()?));
            if h.procs.keys().next_back().is_some_and(|&l| l >= pid) {
                return Err(bad("processes out of order"));
            }
            if h.may_hold_procs(g).is_err() {
                return Err(bad("a process where none may be"));
            }
            h.procs.insert(pid, g);
            if let Some(group) = h.groups.get_mut(&g) {
                group.procs.insert(pid);
            }
        }
        for _ in 0..r.u32()? {
            let (tid, pid) = (r.u32()?, r.u32()?);
            if h.tasks.keys().next_back().is_some_and(|&l| l >= tid) {
                return Err(bad("threads out of order"));
            }
            let g = *h
                .procs
                .get(&pid)
                .ok_or(bad("a thread without its process"))?;
            h.tasks.insert(tid, pid);
            if let Some(group) = h.groups.get_mut(&g) {
                group.threads.insert(tid);
            }
            h.count(g, true);
        }
        h.changes.clear();
        let threaded: BTreeSet<u32> = h.tasks.values().copied().collect();
        if h.procs.keys().any(|p| !threaded.contains(p)) {
            return Err(bad("a process without a thread"));
        }
        if !r.0.is_empty() {
            return Err(bad("bytes after the end"));
        }
        Ok(h)
    }
}

/// A group's name as `mkdir` takes it.
fn valid_name(name: &[u8]) -> bool {
    !name.is_empty()
        && name.len() <= NAME_MAX
        && name != b"."
        && name != b".."
        && !name.contains(&b'/')
        && !name.contains(&b'\n')
        && !name.contains(&0)
        && File::by_name(name).is_none()
}

/// The kernel's `strstrip`: the bytes without the white space around them.
fn strip(data: &[u8]) -> &[u8] {
    let space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r');
    let start = data.iter().position(|b| !space(b)).unwrap_or(data.len());
    let end = data
        .iter()
        .rposition(|b| !space(b))
        .map_or(start, |e| e + 1);
    data.get(start..end).unwrap_or(&[])
}

/// A number as the kernel's `kstrtoll` with base 0 reads one: a sign, then `0x` for hex, a
/// leading `0` for octal, else decimal; `None` for anything else, and past `i64`.
fn kstrto(text: &[u8]) -> Option<i64> {
    let (neg, digits) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    let (radix, digits) = match digits {
        [b'0', b'x' | b'X', rest @ ..] => (16, rest),
        [b'0', rest @ ..] if !rest.is_empty() => (8, rest),
        _ => (10, digits),
    };
    if digits.is_empty() {
        return None;
    }
    let mut n: i64 = 0;
    for &d in digits {
        let v = i64::from(char::from(d).to_digit(radix)?);
        n = n.checked_mul(i64::from(radix))?;
        n = if neg {
            n.checked_sub(v)?
        } else {
            n.checked_add(v)?
        };
    }
    Some(n)
}

fn put32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_le_bytes());
}

fn put64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_le_bytes());
}

/// A length or a count; every one this crate holds is far below `u32::MAX`.
fn put_len(w: &mut Vec<u8>, n: usize) {
    put32(w, u32::try_from(n).unwrap_or(u32::MAX));
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.0.len() {
            return Err(DecodeError("cut short"));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, DecodeError> {
        self.take(1)?
            .first()
            .copied()
            .ok_or(DecodeError("cut short"))
    }

    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| DecodeError("cut short"))?;
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, DecodeError> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|_| DecodeError("cut short"))?;
        Ok(u64::from_le_bytes(b))
    }

    /// A length of at most `max`.
    fn len(&mut self, max: usize) -> Result<usize, DecodeError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(DecodeError("a length"));
        }
        Ok(n)
    }
}
