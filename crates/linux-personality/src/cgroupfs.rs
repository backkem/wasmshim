//! The `cgroup2` file system: the machine's one cgroup v2 hierarchy
//! ([`wasmshim_linux_cgroup::Hierarchy`]) shown as a generated tree, changed by `mkdir` and
//! `rmdir` in it, by writes to its interface files and by the life of processes and threads.
//!
//! Every mount of `cgroup2` shows the same hierarchy, from its root. The generator names its
//! nodes under [`ROOT_KEY`]: `/cgroup2/<group>/.../<file>`. An open interface file is a
//! [`Ctl::Cgroup`]: it names its group by id, so that it answers `ENODEV` once the group or the
//! file is gone, as kernfs does, and it keeps how many "file modified" events it has seen, which
//! `poll` compares with the file's own count (`POLLPRI`).

use std::collections::BTreeMap;

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{dtype, mode, signal as sig};
use wasmshim_linux_abi::structs::Stat;
use wasmshim_linux_cgroup::{Command, File, GroupId, Hierarchy, Meta};

use crate::fd::FileKind;
use crate::kernel::{Blocker, Kernel, Park, Pid, ThreadState, Tid, WaitKey};
use crate::objects::{EPOLLERR, EPOLLIN, EPOLLOUT, EPOLLPRI, EPOLLRDNORM, EPOLLWRNORM};
use crate::procfs::{Ctl, ProcNode};
use crate::walk::{Found, GenLoc, Place, child_key};

/// The generator's name for the hierarchy's root.
pub(crate) const ROOT_KEY: &[u8] = b"/cgroup2";

/// `CGROUP2_SUPER_MAGIC` (statfs(2)).
pub(crate) const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;

/// What kernfs's `poll` always reports (`DEFAULT_POLLMASK`).
const DEFAULT_POLLMASK: u32 = EPOLLIN | EPOLLOUT | EPOLLRDNORM | EPOLLWRNORM;

/// The hierarchy and the "file modified" events each of its files has had.
#[derive(Default)]
pub(crate) struct Cgroups {
    pub(crate) h: Hierarchy,
    /// The events of each file that has had one; a file not here has had none. A group's
    /// entries go with it.
    events: BTreeMap<(GroupId, File), u64>,
}

impl Cgroups {
    /// How many events `file` of `g` has had.
    fn count(&self, g: GroupId, file: File) -> u64 {
        self.events.get(&(g, file)).copied().unwrap_or(0)
    }
}

/// A node of the hierarchy, as a key names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Node {
    /// A group's directory.
    Dir(GroupId),
    /// One of a group's interface files.
    File(GroupId, File),
}

impl Kernel {
    /// The node `key` names, if the key is the hierarchy's (`None` for any other generated
    /// key): `ENOENT` for a name the group does not have, `ENOTDIR` below a file.
    pub(crate) fn cgroup_node(&self, key: &[u8]) -> Option<Result<Node, Errno>> {
        let rest = key.strip_prefix(ROOT_KEY)?;
        if !rest.is_empty() && rest[0] != b'/' {
            return None;
        }
        let h = &self.cgroups.h;
        let mut g = GroupId::ROOT;
        let mut names = rest.split(|&b| b == b'/').filter(|c| !c.is_empty());
        while let Some(name) = names.next() {
            if let Some(child) = h.child(g, name) {
                g = child;
                continue;
            }
            return Some(match File::by_name(name) {
                Some(f) if h.has_file(g, f) => match names.next() {
                    None => Ok(Node::File(g, f)),
                    Some(_) => Err(Errno::ENOTDIR),
                },
                _ => Err(Errno::ENOENT),
            });
        }
        Some(Ok(Node::Dir(g)))
    }

    /// What the generator gives for a node: a group's entries, or a file's contents now (none
    /// for `cgroup.kill`, which is only written).
    pub(crate) fn cgroup_lookup(&self, node: Node) -> Result<ProcNode, Errno> {
        let h = &self.cgroups.h;
        match node {
            Node::Dir(g) => Ok(ProcNode::Dir(
                h.entries(g)
                    .into_iter()
                    .map(|(name, dir)| (name, if dir { dtype::DT_DIR } else { dtype::DT_REG }))
                    .collect(),
            )),
            Node::File(g, f) if f.readable() => h.read(g, f).map(ProcNode::File),
            Node::File(..) => Ok(ProcNode::File(Vec::new())),
        }
    }

    /// The open file of interface file `f` of `g`: it has seen every event so far.
    pub(crate) fn cgroup_ctl(&self, g: GroupId, f: File) -> Ctl {
        Ctl::Cgroup {
            group: g,
            file: f,
            seen: self.cgroups.count(g, f),
        }
    }

    /// `stat` of a node: its type from `st`, its mode and owner from the hierarchy.
    pub(crate) fn cgroup_stat(&self, g: GroupId, file: Option<File>, st: Stat) -> Stat {
        let Meta {
            uid, gid, mode: m, ..
        } = self.cgroups.h.meta(g, file);
        let kind = if file.is_some() {
            mode::S_IFREG
        } else {
            mode::S_IFDIR
        };
        Stat {
            mode: kind | m,
            uid,
            gid,
            ..st
        }
    }

    /// A read of an open interface file: the file seen up to its last event (kernfs takes the
    /// count at every read) and, if `fresh` (a read at offset 0, as seq_file starts again
    /// there), its contents now. `ENODEV` once the group or the file is gone.
    pub(crate) fn cgroup_reading(
        &self,
        ctl: Ctl,
        fresh: bool,
    ) -> Result<(Option<Vec<u8>>, Ctl), Errno> {
        let Ctl::Cgroup { group, file, .. } = ctl else {
            return Ok((None, ctl));
        };
        if !self.cgroups.h.has_file(group, file) {
            return Err(Errno::ENODEV);
        }
        let data = if fresh {
            Some(self.cgroups.h.read(group, file)?)
        } else {
            None
        };
        Ok((data, self.cgroup_ctl(group, file)))
    }

    /// The group whose directory `place` is, if it is one of a `cgroup2` mount.
    pub(crate) fn cgroup_dir(&self, place: &Place) -> Option<(GenLoc, GroupId)> {
        let Place::Gen(g) = place else {
            return None;
        };
        match self.cgroup_node(&g.key)? {
            Ok(Node::Dir(group)) => Some((g.clone(), group)),
            _ => None,
        }
    }

    /// The node a walk found, if it is the hierarchy's, for a change of its owner or mode:
    /// `EROFS` on a read-only mount.
    pub(crate) fn cgroup_found(&self, found: &Found) -> Result<Option<Node>, Errno> {
        let Found::Gen(g) = found else {
            return Ok(None);
        };
        let Some(node) = self.cgroup_node(&g.key) else {
            return Ok(None);
        };
        let node = node?;
        if self.vfs.mounts.read_only(g.mnt) {
            return Err(Errno::EROFS);
        }
        Ok(Some(node))
    }

    /// The node descriptor `fd` is open on, if it is the hierarchy's, for a change of its owner
    /// or mode: `ENOENT` once gone, `EROFS` on a read-only mount.
    pub(crate) fn cgroup_fd_node(&self, tid: Tid, fd: u64) -> Result<Option<Node>, Errno> {
        let file = self.file(tid, fd)?;
        let f = file.borrow();
        let (mnt, node) = match &f.kind {
            FileKind::Proc {
                mnt,
                ctl: Some(Ctl::Cgroup { group, file, .. }),
                ..
            } => {
                if !self.cgroups.h.has_file(*group, *file) {
                    return Err(Errno::ENOENT);
                }
                (*mnt, Node::File(*group, *file))
            }
            FileKind::ProcDir { mnt, path } => match self.cgroup_node(path) {
                Some(node) => (*mnt, node?),
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        if self.vfs.mounts.read_only(mnt) {
            return Err(Errno::EROFS);
        }
        Ok(Some(node))
    }

    /// `poll` of an open interface file: kernfs's default mask, with `POLLERR | POLLPRI` once
    /// the file has had an event its reader has not read past, or has gone. The generation is
    /// the file's count of events.
    pub(crate) fn cgroup_poll(&self, ctl: Ctl) -> (u32, u64) {
        let Ctl::Cgroup { group, file, seen } = ctl else {
            return (DEFAULT_POLLMASK, 0);
        };
        if !self.cgroups.h.has_file(group, file) {
            return (DEFAULT_POLLMASK | EPOLLERR | EPOLLPRI, u64::MAX);
        }
        let count = self.cgroups.count(group, file);
        let ev = if count == seen {
            DEFAULT_POLLMASK
        } else {
            DEFAULT_POLLMASK | EPOLLERR | EPOLLPRI
        };
        (ev, count)
    }

    /// A write of `data` by `tid` to interface file `file` of `group`, carried out: one
    /// `write(2)` is one command. `ENODEV` once the group or the file is gone.
    pub(crate) fn cgroup_write(
        &mut self,
        tid: Tid,
        group: GroupId,
        file: File,
        data: &[u8],
    ) -> Result<(), Errno> {
        if !self.cgroups.h.has_file(group, file) {
            return Err(Errno::ENODEV);
        }
        // A process whose threads may have thawed: one moved, or every one below a group whose
        // `cgroup.freeze` was written.
        let mut moved = None;
        let done = match self.cgroups.h.write(group, file, data) {
            Ok(Command::Attach(id)) => {
                // A thread's id names its process; 0 is the writer's.
                let pid = if id == 0 {
                    self.pid_of(tid)
                } else {
                    self.cgroups.h.process_of(id).ok_or(Errno::ESRCH)?
                };
                moved = Some(pid);
                self.cgroups.h.attach(pid, group)
            }
            Ok(Command::AttachThread(id)) => {
                let t = if id == 0 { tid } else { id };
                moved = self.cgroups.h.process_of(t);
                self.cgroups.h.attach_thread(t, group)
            }
            Ok(Command::Kill) => {
                for pid in self.cgroups.h.subtree_procs(group) {
                    let _ = self.send_to_process(pid, sig::SIGKILL);
                }
                Ok(())
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        };
        if file == File::SubtreeControl {
            // A controller turned off takes its files from the children: their events go too.
            let h = &self.cgroups.h;
            self.cgroups.events.retain(|&(g, f), _| h.has_file(g, f));
        }
        let thaw = match file {
            File::Freeze => self.cgroups.h.subtree_procs(group),
            _ => moved.into_iter().collect(),
        };
        self.cgroup_thaw(&thaw);
        self.cgroup_sync();
        done
    }

    /// Stops thread `tid` before it runs if its group is frozen (`cgroup.freeze`): parks it
    /// and answers `true`. While no group is frozen this is the test of one number.
    pub(crate) fn cgroup_park(&mut self, tid: Tid) -> bool {
        if !self.cgroups.h.any_frozen() || !self.cgroups.h.task_frozen(tid) {
            return false;
        }
        if let Some(t) = self.core.tasks.get_mut(&tid) {
            t.state = ThreadState::Blocked(Blocker::Personal(Park::Frozen));
        }
        true
    }

    /// Runs again the parked threads of processes `pids` whose group is no longer frozen. A
    /// thread frozen while it waited in a call is still waiting there and is left to it.
    fn cgroup_thaw(&mut self, pids: &[Pid]) {
        const PARKED: ThreadState = ThreadState::Blocked(Blocker::Personal(Park::Frozen));
        for &pid in pids {
            let Some(p) = self.procs.get(&pid) else {
                continue;
            };
            let threads: Vec<Tid> = p.threads.iter().copied().collect();
            for tid in threads {
                let parked = self.core.tasks.get(&tid).is_some_and(|t| t.state == PARKED);
                if parked && !self.cgroups.h.task_frozen(tid) {
                    self.make_runnable(tid);
                }
            }
        }
    }

    /// Counts the events the hierarchy collected and wakes every poller if there was one.
    pub(crate) fn cgroup_sync(&mut self) {
        let changes = self.cgroups.h.take_changes();
        if changes.is_empty() {
            return;
        }
        for c in changes {
            let n = self.cgroups.events.entry(c).or_default();
            *n = n.wrapping_add(1);
        }
        self.wake(WaitKey::AnyIo, usize::MAX, u32::MAX);
    }

    /// `mkdir(name)` in group `parent`, at `here`, by `tid` with permission bits `perm` (the
    /// umask already applied): the group's directory and files are owned by the maker's
    /// file-system ids. `EROFS` on a read-only mount.
    pub(crate) fn cgroup_mkdir(
        &mut self,
        tid: Tid,
        here: &GenLoc,
        parent: GroupId,
        name: &[u8],
        perm: u32,
    ) -> Result<(), Errno> {
        if self.vfs.mounts.read_only(here.mnt) {
            return Err(Errno::EROFS);
        }
        let g = self.cgroups.h.mkdir(parent, name)?;
        let (uid, gid) = {
            let c = self.creds(tid);
            (c.fsuid, c.fsgid)
        };
        let dir = Meta {
            uid,
            gid,
            mode: perm & 0o7777,
            label: None,
        };
        let _ = self.cgroups.h.set_meta(g, None, dir);
        if (uid, gid) != (0, 0) {
            for (entry, is_dir) in self.cgroups.h.entries(g) {
                let Some(f) = File::by_name(&entry).filter(|_| !is_dir) else {
                    continue;
                };
                let m = Meta {
                    uid,
                    gid,
                    ..self.cgroups.h.meta(g, Some(f))
                };
                let _ = self.cgroups.h.set_meta(g, Some(f), m);
            }
        }
        Ok(())
    }

    /// `unlinkat(name)` in group `dir`, at `here`, `rmdir` with `AT_REMOVEDIR`: a group goes; a
    /// file is never removed (`EPERM`). Open files of the group answer `ENODEV` after, and its
    /// pollers are woken. `EROFS` on a read-only mount, `EBUSY` for a group a mount is on.
    pub(crate) fn cgroup_remove(
        &mut self,
        here: &GenLoc,
        dir: GroupId,
        name: &[u8],
        rmdir: bool,
    ) -> Result<(), Errno> {
        match name {
            b"." if rmdir => return Err(Errno::EINVAL),
            b".." if rmdir => return Err(Errno::ENOTEMPTY),
            b"." | b".." => return Err(Errno::EISDIR),
            _ => {}
        }
        if self.vfs.mounts.read_only(here.mnt) {
            return Err(Errno::EROFS);
        }
        let h = &self.cgroups.h;
        let Some(g) = h.child(dir, name) else {
            return match File::by_name(name).filter(|&f| h.has_file(dir, f)) {
                Some(_) if rmdir => Err(Errno::ENOTDIR),
                Some(_) => Err(Errno::EPERM),
                None => Err(Errno::ENOENT),
            };
        };
        if !rmdir {
            return Err(Errno::EISDIR);
        }
        if self
            .vfs
            .mounts
            .enter_key(here.mnt, &child_key(&here.key, name))
            .is_some()
        {
            return Err(Errno::EBUSY);
        }
        #[cfg(feature = "bpf")]
        let parent = self.cgroups.h.parent(g).unwrap_or(GroupId::ROOT);
        self.cgroups.h.rmdir(g)?;
        #[cfg(feature = "bpf")]
        self.bpf_group_gone(g, parent);
        self.cgroups.events.retain(|&(at, _), _| at != g);
        // Its open files' pollers see it gone.
        self.wake(WaitKey::AnyIo, usize::MAX, u32::MAX);
        Ok(())
    }

    /// `chmod` of a node: its permission bits.
    pub(crate) fn cgroup_chmod(&mut self, node: Node, perm: u32) -> Result<(), Errno> {
        let (g, f) = split(node);
        let m = Meta {
            mode: perm & 0o7777,
            ..self.cgroups.h.meta(g, f)
        };
        self.cgroups.h.set_meta(g, f, m)
    }

    /// `chown` of a node: `u32::MAX` keeps an id.
    pub(crate) fn cgroup_chown(&mut self, node: Node, uid: u32, gid: u32) -> Result<(), Errno> {
        let (g, f) = split(node);
        let old = self.cgroups.h.meta(g, f);
        let m = Meta {
            uid: if uid == u32::MAX { old.uid } else { uid },
            gid: if gid == u32::MAX { old.gid } else { gid },
            ..old
        };
        self.cgroups.h.set_meta(g, f, m)
    }

    /// A new process `pid` made by `parent`'s `fork` or `clone`, in its maker's group:
    /// `EAGAIN` past a `pids.max`. A maker the hierarchy does not hold (none is, once the first
    /// process is) makes a process it does not hold either.
    pub(crate) fn cgroup_fork(&mut self, pid: Pid, parent: Pid) -> Result<(), Errno> {
        let Some(g) = self.cgroups.h.group_of(parent) else {
            return Ok(());
        };
        let r = self.cgroups.h.new_process(pid, g);
        self.cgroup_sync();
        r
    }

    /// A new thread `tid` of process `pid`: `EAGAIN` past a `pids.max`.
    pub(crate) fn cgroup_new_thread(&mut self, tid: Tid, pid: Pid) -> Result<(), Errno> {
        if self.cgroups.h.group_of(pid).is_none() {
            return Ok(());
        }
        let r = self.cgroups.h.new_thread(tid, pid);
        self.cgroup_sync();
        r
    }

    /// The first process, in the root group.
    pub(crate) fn cgroup_first(&mut self, pid: Pid) {
        let _ = self.cgroups.h.new_process(pid, GroupId::ROOT);
        self.cgroup_sync();
    }

    /// Thread `tid` has ended.
    pub(crate) fn cgroup_exit(&mut self, tid: Tid) {
        self.cgroups.h.exit_task(tid);
        self.cgroup_sync();
    }

    /// `/proc/<pid>/cgroup`: the process's group in the one hierarchy (`/` for a process the
    /// hierarchy does not hold).
    pub(crate) fn cgroup_of_proc(&self, pid: Pid) -> Vec<u8> {
        let mut out = b"0::".to_vec();
        match self.cgroups.h.group_of(pid) {
            Some(g) => out.extend_from_slice(&self.cgroups.h.path(g)),
            None => out.push(b'/'),
        }
        out.push(b'\n');
        out
    }

    // ---- checkpoints ----

    /// The hierarchy and the files' event counts.
    pub(crate) fn save_cgroups(&self, w: &mut Writer) {
        w.bytes(&self.cgroups.h.encode());
        (self.cgroups.events.len() as u64).save(w);
        for (&(g, f), &n) in &self.cgroups.events {
            (g.raw(), f.code(), n).save(w);
        }
    }

    /// Reads what [`Kernel::save_cgroups`] wrote, as untrusted bytes, after the threads: every
    /// thread the hierarchy holds is a thread of this machine, of the process it says.
    pub(crate) fn load_cgroups(&mut self, r: &mut Reader<'_>) -> Result<(), CkptError> {
        let bad = |what: &str| CkptError(format!("cgroup: {what}"));
        let h = Hierarchy::decode(r.bytes()?).map_err(|e| bad(e.0))?;
        for (tid, pid) in h.tasks() {
            if self.core.tasks.get(&tid).map(|t| t.pid) != Some(pid) {
                return Err(bad("a thread the machine does not have"));
            }
        }
        for (&tid, t) in &self.core.tasks {
            if h.group_of(t.pid).is_some() && h.process_of(tid) != Some(t.pid) {
                return Err(bad("a thread of a process it holds that it does not hold"));
            }
            // A thread stopped by a freeze is in a frozen group, or it would never run again.
            if t.state == ThreadState::Blocked(Blocker::Personal(Park::Frozen))
                && !h.task_frozen(tid)
            {
                return Err(bad("a thread stopped by a freeze its group does not have"));
            }
        }
        let n = u64::load(r)?;
        let mut events = BTreeMap::new();
        let mut last = None;
        for _ in 0..n {
            let (g, code, count): (u32, u8, u64) = Ckpt::load(r)?;
            let g = GroupId::from_raw(g);
            let f = File::from_code(code).ok_or_else(|| bad("an unknown file"))?;
            if last.is_some_and(|l| l >= (g, f)) {
                return Err(bad("events out of order"));
            }
            last = Some((g, f));
            if !h.has_file(g, f) || count == 0 {
                return Err(bad("events of a file that is not there"));
            }
            events.insert((g, f), count);
        }
        self.cgroups = Cgroups { h, events };
        Ok(())
    }
}

/// A node's group, and its file (`None`: the directory).
fn split(node: Node) -> (GroupId, Option<File>) {
    match node {
        Node::Dir(g) => (g, None),
        Node::File(g, f) => (g, Some(f)),
    }
}

#[cfg(test)]
mod tests {
    use std::rc::Rc;

    use wasmshim_linux_abi::Errno;
    use wasmshim_linux_cgroup::{File, GroupId};

    use crate::checkpoint::tests::{machine, restored, saved};
    use crate::fd::{FileKind, open_file};
    use crate::procfs::Ctl;

    /// The hierarchy, its files' event counts and an open interface file come back as they
    /// were; a hierarchy holding a thread the machine does not have is refused.
    #[test]
    fn the_hierarchy_and_its_open_files_round_trip() {
        let mut k = machine();
        let pids: Vec<u32> = k.procs.keys().copied().collect();
        let (p1, p2) = (pids[0], pids[1]);
        k.cgroup_first(p1);
        k.cgroup_fork(p2, p1).unwrap();
        let a = k.cgroups.h.mkdir(GroupId::ROOT, b"a").unwrap();
        k.cgroup_write(p1, GroupId::ROOT, File::SubtreeControl, b"+pids")
            .unwrap();
        k.cgroup_write(p1, a, File::Procs, p2.to_string().as_bytes())
            .unwrap();
        k.cgroup_write(p1, a, File::PidsMax, b"1").unwrap();
        assert_eq!(k.cgroup_new_thread(99, p2), Err(Errno::EAGAIN));
        let mnt = k
            .vfs
            .mounts
            .in_order()
            .into_iter()
            .find(|&m| k.vfs.mounts.generated(m).is_some())
            .unwrap();
        let ctl = Ctl::Cgroup {
            group: a,
            file: File::Events,
            seen: 0,
        };
        let file = open_file(
            FileKind::Proc {
                mnt,
                // A key under the mount it was found through, as an open gives it.
                key: [k.vfs.mounts.generated(mnt).unwrap(), b"/a/cgroup.events"]
                    .concat()
                    .into(),
                data: Rc::new(b"populated 1\nfrozen 0\n".to_vec()),
                ctl: Some(ctl),
                watch: None,
            },
            0,
            b"/cgroup2/a/cgroup.events",
        );
        k.procs[&p1]
            .fds
            .borrow_mut()
            .insert_at(9, file, false)
            .unwrap();

        let bytes = saved(&mut k);
        let r = restored(&bytes).unwrap();
        assert_eq!(r.cgroups.h.encode(), k.cgroups.h.encode());
        assert_eq!(r.cgroups.events, k.cgroups.events);
        assert_eq!(r.cgroups.count(a, File::Events), 1);
        assert_eq!(r.cgroups.count(a, File::PidsEvents), 1);
        assert_eq!(r.cgroups.h.group_of(p2), Some(a));
        let back = r.procs[&p1].fds.borrow().get(9).unwrap();
        let FileKind::Proc { ctl: got, .. } = back.borrow().kind.clone() else {
            panic!("not a generated file");
        };
        assert_eq!(got, Some(ctl));
        assert_eq!(
            r.cgroup_poll(ctl).0 & super::EPOLLPRI,
            super::EPOLLPRI,
            "an event not read past is still reported"
        );

        // A hierarchy that holds a thread the machine does not have.
        let mut bad = machine();
        bad.cgroup_first(p1);
        bad.cgroups.h.new_thread(77, p1).unwrap();
        let err = restored(&saved(&mut bad)).err().unwrap();
        assert!(err.0.contains("cgroup"), "{err:?}");
    }

    /// An open interface file's record comes back, and a file number no file has is refused.
    #[test]
    fn an_open_interface_files_record_is_checked() {
        use wasmshim_kernel::checkpoint::{Ckpt, Reader, Writer};
        let c = Ctl::Cgroup {
            group: GroupId::from_raw(7),
            file: File::PidsEventsLocal,
            seen: 3,
        };
        let mut w = Writer::new();
        c.save(&mut w);
        let b = w.into_bytes();
        assert_eq!(Ctl::load(&mut Reader::new(&b)).ok(), Some(c));
        let mut w = Writer::new();
        1u8.save(&mut w);
        (7u32, 200u8, 3u64).save(&mut w);
        assert!(Ctl::load(&mut Reader::new(&w.into_bytes())).is_err());
        assert!(Ctl::load(&mut Reader::new(&[11])).is_err());
    }

    /// A thread stopped by a freeze is stopped after a checkpoint and runs at the thaw; a
    /// checkpoint with a stopped thread whose group is not frozen is refused.
    #[test]
    fn a_checkpoint_taken_while_frozen_keeps_the_thread_stopped() {
        use crate::kernel::{Blocker, Park, ThreadState};
        const PARKED: ThreadState = ThreadState::Blocked(Blocker::Personal(Park::Frozen));
        let mut k = machine();
        let pids: Vec<u32> = k.procs.keys().copied().collect();
        let (p1, p2) = (pids[0], pids[1]);
        k.cgroup_first(p1);
        k.cgroup_fork(p2, p1).unwrap();
        let a = k.cgroups.h.mkdir(GroupId::ROOT, b"a").unwrap();
        k.cgroup_write(p1, a, File::Procs, p2.to_string().as_bytes())
            .unwrap();
        assert!(!k.cgroup_park(p2), "nothing is frozen");
        k.cgroup_write(p1, a, File::Freeze, b"1").unwrap();
        assert!(k.cgroup_park(p2));
        assert!(!k.cgroup_park(p1), "another group's thread runs");
        assert_eq!(k.core.tasks[&p2].state, PARKED);
        // A handled signal leaves it stopped, its registers as they were: it is taken at the thaw.
        k.procs[&p2].sigactions.borrow_mut()[9].handler = 0x1000;
        let regs = k.core.tasks[&p2].cpu.context();
        k.send_to_thread(p2, 10).unwrap();
        assert_eq!(k.core.tasks[&p2].state, PARKED);
        assert!(
            k.core.tasks[&p2].cpu.context() == regs,
            "its registers changed"
        );

        let mut r = restored(&saved(&mut k)).unwrap();
        assert_eq!(r.core.tasks[&p2].state, PARKED);
        assert!(r.cgroups.h.task_frozen(p2));
        r.cgroup_write(p1, a, File::Freeze, b"0").unwrap();
        assert_eq!(r.core.tasks[&p2].state, ThreadState::Runnable);

        // The group thawed behind the thread's back: it would never run again.
        k.cgroups.h.write(a, File::Freeze, b"0").unwrap();
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.0.contains("a freeze its group does not have"), "{}", e.0);
    }
}
