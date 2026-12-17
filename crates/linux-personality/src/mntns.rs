//! Mount namespaces as processes see them (mount_namespaces(7), unshare(2), setns(2)): each
//! process is in one and has a root of its own; `unshare(CLONE_NEWNS)` and `clone(CLONE_NEWNS)`
//! give it a copy of its namespace, its root and working directory moved to their copies; a
//! namespace goes when nothing holds it any more.
//!
//! The table's side is [`crate::vfs::mounts`]. A walk never asks which namespace it is in: it
//! asks only for its process's root, and while no process's root was ever other than the first
//! namespace's `/` (`roots_moved`), not even that.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN;
use wasmshim_linux_abi::consts::clone;

use crate::kernel::{Kernel, Pid, Tid};
use crate::syscall::SysResult;
use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};

use crate::vfs::mounts::{INIT_NS, MAX_NAMESPACES, MAX_SAVED_MOUNTS, MntId, NsId};
use crate::vfs::{Loc, ROOT_LOC};

/// `/proc/sys/user/max_mnt_namespaces` at boot.
pub(crate) const MNT_NS_MAX: u64 = 15_525;

/// Namespaces besides the mount namespace, which `unshare` and `clone` do not make here.
const OTHER_NAMESPACES: u64 = 0x7e00_0000 | 0x80;

impl Kernel {
    /// `/` of `tid`'s walks: its process's root.
    pub(crate) fn root_of(&self, tid: Tid) -> Loc {
        if !self.roots_moved {
            return ROOT_LOC;
        }
        self.procs
            .get(&self.pid_of(tid))
            .map_or(ROOT_LOC, |p| p.root)
    }

    /// Whether another namespace may be made as a copy of `from`: at most `max_mnt_namespaces`
    /// of them (`ENOSPC`), and the machine's mounts with the copy's at most what a checkpoint
    /// holds (`ENOMEM`: Linux would run out of memory first).
    fn may_copy_ns(&self, from: NsId) -> Result<(), Errno> {
        let m = &self.vfs.mounts;
        if m.namespaces() as u64 >= self.mnt_ns_max.min(u64::from(MAX_NAMESPACES)) {
            return Err(Errno::ENOSPC);
        }
        if (m.count() as u64).saturating_add(m.ns_mounts(from)) > MAX_SAVED_MOUNTS {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }

    /// Process `pid` into a copy of its namespace, its root and working directory moved to
    /// their copies; the namespace it leaves goes if nothing else holds it.
    pub(crate) fn unshare_mnt_ns(&mut self, pid: Pid) -> Result<(), Errno> {
        let from = self.procs.get(&pid).ok_or(Errno::ESRCH)?.mnt_ns;
        self.may_copy_ns(from)?;
        let (ns, copies) = self.vfs.mounts.copy_ns(from).ok_or(Errno::EINVAL)?;
        let to = |l: Loc| match copies.get(&l.mnt) {
            Some(&mnt) => Loc { mnt, ino: l.ino },
            None => l,
        };
        self.move_to_ns(pid, ns, to);
        self.object_changed(crate::objects::MOUNT_TABLE);
        Ok(())
    }

    /// Process `pid` is in namespace `ns` now, its root and working directory where `to`
    /// takes them; the one it leaves loses a holder.
    pub(crate) fn move_to_ns(&mut self, pid: Pid, ns: NsId, to: impl Fn(Loc) -> Loc) {
        let Some(p) = self.procs.get_mut(&pid) else {
            return;
        };
        p.root = to(p.root);
        p.cwd = to(p.cwd);
        let old = std::mem::replace(&mut p.mnt_ns, ns);
        if p.root != ROOT_LOC {
            self.roots_moved = true;
        }
        self.vfs.mounts.hold_ns(ns);
        self.release_ns(old);
    }

    /// One fewer holder of namespace `ns`: freed when none is left (not the first), its
    /// mounts out of the tree and forgotten as soon as nothing uses them.
    pub(crate) fn release_ns(&mut self, ns: NsId) {
        if self.vfs.mounts.unhold_ns(ns) {
            self.vfs.mounts.drop_ns(ns);
            self.reap_mounts();
            self.object_changed(crate::objects::MOUNT_TABLE);
        }
    }

    /// The mounts a process's root or working directory is in: busy for `umount2`, and kept
    /// while out of the tree.
    pub(crate) fn root_and_cwd_mounts(&self) -> std::collections::BTreeSet<MntId> {
        let mut out: std::collections::BTreeSet<MntId> =
            self.procs.values().map(|p| p.cwd.mnt).collect();
        if self.roots_moved {
            out.extend(self.procs.values().map(|p| p.root.mnt));
        }
        out
    }

    /// `clone`'s `CLONE_NEWNS`, checked before anything of the child is made: not with
    /// `CLONE_FS` nor for a thread (`EINVAL`), `CAP_SYS_ADMIN` (`EPERM`), and room for a copy.
    pub(crate) fn may_clone_newns(&mut self, tid: Tid, flags: u64) -> Result<(), Errno> {
        if flags & (clone::CLONE_FS | clone::CLONE_THREAD) != 0 {
            return Err(Errno::EINVAL);
        }
        if !self.capable(tid, CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        let from = self
            .procs
            .get(&self.pid_of(tid))
            .ok_or(Errno::ESRCH)?
            .mnt_ns;
        self.may_copy_ns(from)
    }

    /// `unshare(2)`. Of the namespaces only the mount namespace is made (`EINVAL` for the
    /// others). `CLONE_THREAD`, `CLONE_SIGHAND`, `CLONE_VM` and `CLONE_FS` of a process with one
    /// thread change nothing, and of one with more are `EINVAL` (Linux gives a thread its own
    /// root and working directory for `CLONE_FS`; here they are the process's). `CLONE_NEWNS`
    /// is taken with threads, as on Linux, but moves the whole process, its other threads with
    /// it: a thread has no namespace of its own here. `CLONE_FILES` gives the process a descriptor
    /// table of its own if it shares one; `CLONE_SYSVSEM` changes nothing (no process shares
    /// its semaphore adjustments here).
    pub(crate) fn sys_unshare(&mut self, tid: Tid, flags: u64) -> SysResult {
        let known = clone::CLONE_NEWNS
            | clone::CLONE_FS
            | clone::CLONE_FILES
            | clone::CLONE_SYSVSEM
            | clone::CLONE_THREAD
            | clone::CLONE_SIGHAND
            | clone::CLONE_VM
            | OTHER_NAMESPACES;
        if flags & !known != 0 || flags & OTHER_NAMESPACES != 0 {
            return Err(Errno::EINVAL);
        }
        let pid = self.pid_of(tid);
        let threads = self.procs.get(&pid).map_or(0, |p| p.threads.len());
        let single = clone::CLONE_THREAD | clone::CLONE_SIGHAND | clone::CLONE_VM | clone::CLONE_FS;
        if flags & single != 0 && threads > 1 {
            return Err(Errno::EINVAL);
        }
        if flags & clone::CLONE_NEWNS != 0 && !self.capable(tid, CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        if flags & clone::CLONE_NEWNS != 0 {
            self.unshare_mnt_ns(pid)?;
        }
        if flags & clone::CLONE_FILES != 0
            && let Some(p) = self.procs.get_mut(&pid)
            && std::rc::Rc::strong_count(&p.fds) > 1
        {
            let own = p.fds.borrow().clone();
            p.fds = std::rc::Rc::new(std::cell::RefCell::new(own));
        }
        Ok(0)
    }
}

/// The most processes a checkpoint's list of moved roots may name.
const MAX_SAVED_ROOTS: u64 = 1 << 22;

/// A process's root and namespace, as a checkpoint lists them.
pub(crate) type SavedRoot = (Pid, Loc, NsId);

impl Kernel {
    /// The processes whose root or namespace is not the first's, in order of their ids: each
    /// with its root and namespace.
    pub(crate) fn save_proc_roots(&self, w: &mut Writer) {
        let moved: Vec<(&Pid, &crate::kernel::Process)> = self
            .procs
            .iter()
            .filter(|(_, p)| p.root != ROOT_LOC || p.mnt_ns != INIT_NS)
            .collect();
        (moved.len() as u64).save(w);
        for (pid, p) in moved {
            pid.save(w);
            p.root.save(w);
            p.mnt_ns.save(w);
        }
    }

    /// Reads [`Kernel::save_proc_roots`]'s list, as untrusted: at most [`MAX_SAVED_ROOTS`],
    /// in rising order of pids.
    pub(crate) fn load_proc_roots(r: &mut Reader<'_>) -> Result<Vec<SavedRoot>, CkptError> {
        let n = u64::load(r)?;
        if n > MAX_SAVED_ROOTS {
            return Err(CkptError::new("too many processes with roots of their own"));
        }
        let mut out: Vec<SavedRoot> = Vec::new();
        for _ in 0..n {
            let pid: Pid = Ckpt::load(r)?;
            if out.last().is_some_and(|&(last, _, _)| last >= pid) {
                return Err(CkptError::new("processes' roots out of order"));
            }
            out.push((pid, Ckpt::load(r)?, Ckpt::load(r)?));
        }
        Ok(out)
    }

    /// Gives the loaded processes their roots and namespaces, each a process, a directory and a
    /// namespace there is; then counts what holds each namespace ([`Kernel::count_ns_holders`]),
    /// refusing a namespace nothing holds.
    pub(crate) fn set_proc_roots(&mut self, roots: Vec<SavedRoot>) -> Result<(), CkptError> {
        for (pid, root, ns) in roots {
            let ok = self.vfs.loc_ok(root, true) && self.vfs.mounts.ns_exists(ns);
            let Some(p) = self.procs.get_mut(&pid).filter(|_| ok) else {
                return Err(CkptError::new("a process's root or namespace is not there"));
            };
            p.root = root;
            p.mnt_ns = ns;
        }
        self.roots_moved = self.procs.values().any(|p| p.root != ROOT_LOC);
        let counts = self.count_ns_holders();
        for ns in self.vfs.mounts.ns_ids().collect::<Vec<_>>() {
            let n = counts.get(&ns).copied().unwrap_or(0);
            if n == 0 && ns != INIT_NS {
                return Err(CkptError::new("a mount namespace nothing holds"));
            }
            self.vfs.mounts.set_ns_refs(ns, n);
        }
        Ok(())
    }

    /// What holds each namespace, counted from scratch: the processes in it.
    pub(crate) fn count_ns_holders(&self) -> std::collections::BTreeMap<NsId, u64> {
        let mut out = std::collections::BTreeMap::new();
        for p in self.procs.values() {
            *out.entry(p.mnt_ns).or_default() += 1;
        }
        out
    }
}
