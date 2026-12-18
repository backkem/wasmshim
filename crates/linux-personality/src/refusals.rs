//! Report-only permission checks: what Linux's file permission checks would refuse that this
//! kernel lets through, said and counted, never enforced.
//!
//! Most calls do not check file permissions here (`docs/design/personality.md`,
//! "Permissions"). With reporting on ([`Kernel::report_refusals`]) the calls ask the checks
//! Linux makes and, where one would refuse, write a line and count it, then go on as before:
//! nothing a program sees changes. Two kinds are asked:
//!
//! - `dac`: the permission bits, owner, group, access list and the capabilities that override
//!   them (`dac.rs`), for search on each directory of a path walked, `open` (read, write),
//!   the directory changes (write and search on the directory, the sticky bit) and `execve`.
//! - `selinux` (with the feature): the file classes' permissions for `open`, `create`,
//!   `unlink`, `rmdir`, `rename`, search on each directory walked and the files `execve` opens,
//!   asked of the policy without its cache ([`Security::would_refuse`]), each line with the
//!   `avc` text Linux would log.
//!
//! A line is written the first time its kind, call, reason, user, program and object are met; each
//! later one is counted only. [`Kernel::refusal_report`] gives the counts by kind, call and
//! reason, apart for the user ids below and from a split the embedder chose.
//!
//! [`Security::would_refuse`]: wasmshim_linux_selinux::Security::would_refuse

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use crate::dac::{As, MAY_EXEC, MAY_READ, MAY_WRITE};
use crate::kernel::{Kernel, Tid};
use crate::vfs::{Ino, Loc};

/// The distinct lines written at most; past it lines are counted only, and the report says so.
const LINES_MAX: usize = 100_000;

/// A change of a directory's entries, as [`Kernel::report_dir_change`] reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DirChange {
    /// A name made (`open` with `O_CREAT`, `mkdir`, `mknod`, `symlink`, `link`, a socket bound).
    Add,
    /// A name removed (`unlink`, `rmdir`).
    Remove,
    /// `rename`'s old name.
    RenameFrom,
    /// `rename`'s new name (what it replaces is removed).
    RenameTo,
}

/// The kinds of check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Check {
    Dac,
    #[cfg(feature = "selinux")]
    Selinux,
}

impl Check {
    fn name(self) -> &'static str {
        match self {
            Self::Dac => "dac",
            #[cfg(feature = "selinux")]
            Self::Selinux => "selinux",
        }
    }
}

/// The state of reporting: what has been counted and the lines not yet written.
#[derive(Debug, Default)]
pub(crate) struct Refusals {
    /// The user id from which a refusal is counted apart (`None`: one group).
    split_uid: Option<u32>,
    /// The call being made (its name).
    call: &'static str,
    /// By kind, call and reason: the count below the split and from it.
    counts: BTreeMap<(Check, &'static str, String), [u64; 2]>,
    /// The lines written, by what makes one distinct.
    seen: BTreeSet<String>,
    /// Lines to write at the end of the call.
    pending: Vec<String>,
    /// Directories walked by the call, whose search the policy is asked at its end (a walk
    /// cannot ask it).
    #[cfg(feature = "selinux")]
    searched: Vec<(Tid, Ino)>,
    /// Lines not written for [`LINES_MAX`].
    unwritten: u64,
    /// The policy's answers asked so far, and the policy state they were asked of.
    #[cfg(feature = "selinux")]
    pub(crate) answers: SelAnswers,
}

/// What the policy would refuse of a check: its line, and whether the policy audits it.
#[cfg(feature = "selinux")]
type SelRefusal = (wasmshim_linux_selinux::Audit, bool);

/// The policy's answers to the checks asked, kept while the policy's state they were asked of
/// (its sequence number and `enforce`) holds.
#[cfg(feature = "selinux")]
#[derive(Debug, Default)]
pub(crate) struct SelAnswers {
    state: (u32, bool),
    by_check: BTreeMap<(u32, u32, u16, u32), Option<SelRefusal>>,
}

impl Kernel {
    /// Turns on report-only permission checks (`refusals.rs`): from now on each call asks the
    /// file permission checks Linux makes, writes a line through [`crate::Host::diag`] for each
    /// distinct one that would refuse, and counts them, enforcing nothing. Refusals of user
    /// ids from `split_uid` are counted apart. Not saved by a checkpoint: a restored machine
    /// reports when it is turned on again, from nothing.
    pub fn report_refusals(&mut self, split_uid: Option<u32>) {
        self.refusals = Some(RefCell::new(Refusals {
            split_uid,
            ..Refusals::default()
        }));
    }

    /// The counts of report-only refusals, one line each, by kind, call and reason, the
    /// largest first: `refusals: <kind> <call> <reason> <count>`, the count split as
    /// `uid<N <a> uid>=N <b>` when a split was given. Empty when reporting is off.
    pub fn refusal_report(&self) -> Vec<String> {
        let Some(r) = &self.refusals else {
            return Vec::new();
        };
        let r = r.borrow();
        let mut rows: Vec<_> = r.counts.iter().collect();
        rows.sort_by_key(|(k, c)| (std::cmp::Reverse(c[0] + c[1]), (*k).clone()));
        let mut out: Vec<String> = rows
            .into_iter()
            .map(|((check, call, reason), c)| {
                let n = match r.split_uid {
                    Some(u) => format!("{} uid<{u} {} uid>={u} {}", c[0] + c[1], c[0], c[1]),
                    None => c[0].to_string(),
                };
                format!("refusals: {} {call} {reason} {n}", check.name())
            })
            .collect();
        if r.unwritten > 0 {
            out.push(format!(
                "refusals: {} lines not written past {LINES_MAX} distinct ones",
                r.unwritten
            ));
        }
        out
    }

    /// Notes the call about to be made, when reporting is on.
    pub(crate) fn refusals_enter(&self, call: &'static str) {
        if let Some(r) = &self.refusals {
            r.borrow_mut().call = call;
        }
    }

    /// The lines of the call just made, to write, once the policy has been asked what its
    /// walks searched.
    pub(crate) fn refusals_leave(&mut self) -> Vec<String> {
        #[cfg(feature = "selinux")]
        if let Some(r) = &self.refusals {
            let searched = std::mem::take(&mut r.borrow_mut().searched);
            for (tid, ino) in searched {
                if self.vfs.exists(ino) && self.core.tasks.contains_key(&tid) {
                    self.report_sel(tid, ino, "dir", &["search"]);
                }
            }
        }
        match &self.refusals {
            Some(r) => std::mem::take(&mut r.borrow_mut().pending),
            None => Vec::new(),
        }
    }

    /// Whether reporting is on.
    pub(crate) fn reporting(&self) -> bool {
        self.refusals.is_some()
    }

    /// Counts a refusal of `check` for `reason`, by thread `tid` (checked as user `uid`), and
    /// writes its line (`detail` naming the object) the first time it is met for this user, program
    /// and `object`.
    pub(crate) fn refused(
        &self,
        tid: Tid,
        (check, reason): (Check, &str),
        uid: u32,
        object: &str,
        detail: &str,
    ) {
        let Some(r) = &self.refusals else {
            return;
        };
        let comm = self.thread_name(tid);
        let comm = String::from_utf8_lossy(&comm);
        let pid = self.pid_of(tid);
        let mut r = r.borrow_mut();
        let call = r.call;
        let high = r.split_uid.is_some_and(|s| uid >= s);
        r.counts
            .entry((check, call, reason.to_owned()))
            .or_default()[usize::from(high)] += 1;
        let key = format!("{} {call} {reason} {uid} {comm} {object}", check.name());
        if r.seen.contains(&key) {
            return;
        }
        if r.seen.len() >= LINES_MAX {
            r.unwritten += 1;
            return;
        }
        r.seen.insert(key);
        let group = match r.split_uid {
            Some(s) if high => format!(" uid>={s}"),
            Some(s) => format!(" uid<{s}"),
            None => String::new(),
        };
        r.pending.push(format!(
            "{}: would refuse {call} {reason} pid={pid} uid={uid} comm=\"{comm}\"{group} {detail}",
            check.name()
        ));
    }

    /// The path of `ino` and its mode and owner, as a line names it.
    fn dac_detail(&self, at: Loc) -> String {
        let i = self.vfs.inode(at.ino);
        let path = self.vfs.path_of(at);
        format!(
            "path=\"{}\" mode={:o} owner={}:{}",
            String::from_utf8_lossy(&path).escape_debug(),
            i.mode,
            i.uid,
            i.gid
        )
    }

    /// Reports `want` (`MAY_*` bits) of `at` by thread `tid` if the permission bits would
    /// refuse it; `reason` names it in the line.
    pub(crate) fn report_dac(&self, tid: Tid, at: Loc, want: u32, reason: &str) {
        if !self.reporting() || want == 0 {
            return;
        }
        let s = self.dac_subject(tid, As::Fs);
        if !self.dac_permits(&s, at.ino, want) {
            let d = self.dac_detail(at);
            self.refused(tid, (Check::Dac, reason), s.uid, &d, &d);
        }
    }

    /// Reports search on directory `dir` of a walk by thread `tid`, when it would be refused.
    pub(crate) fn report_search(&self, tid: Tid, dir: Loc) {
        self.report_dac(tid, dir, MAY_EXEC, "search");
        #[cfg(feature = "selinux")]
        if let Some(r) = &self.refusals {
            r.borrow_mut().searched.push((tid, dir.ino));
        }
    }

    /// Reports what an `open` of `at` for `acc` (`O_RDONLY`, `O_WRONLY` or `O_RDWR`, with
    /// `trunc` for `O_TRUNC` and `append` for `O_APPEND`) would be refused: by its
    /// permission bits when `bits`, by the policy (`open` and the access) always.
    pub(crate) fn report_open(
        &mut self,
        tid: Tid,
        at: Loc,
        acc: u64,
        (trunc, append): (bool, bool),
        bits: bool,
    ) {
        use wasmshim_linux_abi::consts::open::{O_RDONLY, O_RDWR, O_WRONLY};
        if !self.reporting() {
            return;
        }
        let mut want = 0;
        if acc == O_RDONLY || acc == O_RDWR {
            want |= MAY_READ;
        }
        if acc == O_WRONLY || acc == O_RDWR || trunc {
            want |= MAY_WRITE;
        }
        let reason = match want {
            MAY_READ => "read",
            MAY_WRITE => "write",
            _ => "read-write",
        };
        if bits {
            self.report_dac(tid, at, want, reason);
        }
        #[cfg(feature = "selinux")]
        {
            let mut perms = vec!["open"];
            if want & MAY_READ != 0 {
                perms.push("read");
            }
            if want & MAY_WRITE != 0 {
                perms.push(if append { "append" } else { "write" });
            }
            self.report_sel(tid, at.ino, "", &perms);
        }
        #[cfg(not(feature = "selinux"))]
        let _ = append;
    }

    /// Reports what a change of entry `name` in directory `dir` would be refused: write and
    /// search on the directory, and for a name removed or replaced (`victim`) the sticky bit
    /// (only the file's owner, the directory's or `CAP_FOWNER` removes another's entry from a
    /// sticky directory; path_resolution(7), inode(7)).
    pub(crate) fn report_change(&self, tid: Tid, dir: Loc, victim: Option<Ino>) {
        if !self.reporting() {
            return;
        }
        self.report_dac(tid, dir, MAY_WRITE | MAY_EXEC, "dir-write");
        let Some(v) = victim else {
            return;
        };
        let d = self.vfs.inode(dir.ino);
        if d.mode & 0o1000 == 0 {
            return;
        }
        let uid = self.creds(tid).fsuid;
        let owner = self.vfs.inode(v).uid;
        let fowner = self
            .thread_caps(tid)
            .has(wasmshim_linux_abi::consts::capability::CAP_FOWNER);
        if uid != owner && uid != d.uid && !fowner {
            let at = Loc {
                mnt: dir.mnt,
                ino: v,
            };
            let d = self.dac_detail(at);
            self.refused(tid, (Check::Dac, "sticky"), uid, &d, &d);
        }
    }

    /// Reports what a change of entry `name` in directory `dir` would be refused (`how`): by
    /// the bits, write and search on the directory and the sticky bit over a name removed or
    /// replaced; by the policy, `add_name` or `remove_name` on the directory, and `unlink`,
    /// `rmdir` or `rename` on the entry removed, replaced or moved.
    pub(crate) fn report_dir_change(&mut self, tid: Tid, dir: Loc, name: &[u8], how: DirChange) {
        if !self.reporting() {
            return;
        }
        let entry = self.vfs.lookup(dir.ino, name).ok();
        let victim = match how {
            DirChange::Add => None,
            DirChange::Remove | DirChange::RenameFrom | DirChange::RenameTo => entry,
        };
        self.report_change(tid, dir, victim);
        #[cfg(feature = "selinux")]
        {
            let dir_perm = match how {
                DirChange::Add | DirChange::RenameTo => "add_name",
                DirChange::Remove | DirChange::RenameFrom => "remove_name",
            };
            self.report_sel(tid, dir.ino, "dir", &[dir_perm]);
            if let Some(v) = entry {
                let is_dir = self.vfs.inode(v).is_dir();
                let perm = match how {
                    DirChange::Add => return,
                    DirChange::RenameFrom => "rename",
                    DirChange::Remove | DirChange::RenameTo if is_dir => "rmdir",
                    DirChange::Remove | DirChange::RenameTo => "unlink",
                };
                if how == DirChange::RenameTo {
                    // The entry replaced is removed from the directory too.
                    self.report_sel(tid, dir.ino, "dir", &["remove_name"]);
                }
                self.report_sel(tid, v, "", &[perm]);
            }
        }
    }

    /// Reports what the making of `ino` would be refused by the policy (`create` of its class).
    pub(crate) fn report_made(&mut self, tid: Tid, ino: Ino) {
        #[cfg(feature = "selinux")]
        self.report_sel(tid, ino, "", &["create"]);
        #[cfg(not(feature = "selinux"))]
        let _ = (tid, ino);
    }

    /// Reports what `execve` of `at` would be refused by its permission bits (execute; for
    /// root, an execute bit anywhere).
    pub(crate) fn report_exec(&mut self, tid: Option<Tid>, at: Loc) {
        let Some(tid) = tid else {
            return;
        };
        self.report_dac(tid, at, MAY_EXEC, "execute");
        #[cfg(feature = "selinux")]
        self.report_sel(tid, at.ino, "file", &["execute", "open", "read"]);
    }
}

#[cfg(feature = "selinux")]
impl Kernel {
    /// Reports the permissions `perms` (by name) of class `class` (`""`: the inode's own) on
    /// `ino` by thread `tid`, when the policy would refuse them.
    pub(crate) fn report_sel(&mut self, tid: Tid, ino: Ino, class: &str, perms: &[&str]) {
        use wasmshim_linux_selinux::Class;
        if self.refusals.is_none() || !self.selinux.server.initialized() {
            return;
        }
        let class = match class {
            "" => self.sel_inode_class(ino),
            "dir" => Class::Dir,
            _ => Class::File,
        };
        let bits = perms.iter().fold(0, |a, p| a | class.bit(p).unwrap_or(0));
        if bits == 0 {
            return;
        }
        let source = self.sel_task(self.pid_of(tid)).sid;
        let target = self.sel_inode_sid(ino);
        let answer = {
            let Some(r) = &self.refusals else {
                return;
            };
            let mut r = r.borrow_mut();
            let state = (self.selinux.server.seqno(), self.selinux.server.enforcing());
            if r.answers.state != state {
                r.answers = SelAnswers {
                    state,
                    by_check: BTreeMap::new(),
                };
            }
            let key = (source, target, class as u16, bits);
            r.answers
                .by_check
                .entry(key)
                .or_insert_with(|| {
                    self.selinux
                        .server
                        .would_refuse(source, target, class, bits)
                })
                .clone()
        };
        let Some((audit, audited)) = answer else {
            return;
        };
        let comm = self.thread_name(tid);
        let fields = self.sel_file_fields(ino);
        let mut detail = audit.line(self.pid_of(tid), &comm, &fields);
        if !audited {
            detail.push_str(" (dontaudit)");
        }
        let reason = format!("{}:{}", audit.tclass, audit.perms.join(","));
        let object = format!(
            "{fields} {} {}",
            String::from_utf8_lossy(&audit.scontext),
            String::from_utf8_lossy(&audit.tcontext)
        );
        let uid = self.creds(tid).fsuid;
        self.refused(tid, (Check::Selinux, &reason), uid, &object, &detail);
    }
}
