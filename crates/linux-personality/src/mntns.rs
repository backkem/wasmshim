//! Mount namespaces as processes see them (mount_namespaces(7), unshare(2), setns(2)): each
//! process is in one and has a root of its own; `unshare(CLONE_NEWNS)` and `clone(CLONE_NEWNS)`
//! give it a copy of its namespace, its root and working directory moved to their copies; a
//! namespace goes when nothing holds it any more.
//!
//! The table's side is [`crate::vfs::mounts`]. A walk never asks which namespace it is in: it
//! asks only for its process's root, and while no process's root was ever other than the first
//! namespace's `/` (`roots_moved`), not even that.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::{CAP_SYS_ADMIN, CAP_SYS_CHROOT};
use wasmshim_linux_abi::consts::clone;

use crate::kernel::{Kernel, Pid, Tid};
use crate::syscall::SysResult;
use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};

use crate::vfs::mounts::{INIT_NS, MAX_NAMESPACES, MAX_SAVED_MOUNTS, MntId, NsId};
use crate::vfs::{Loc, ROOT_LOC};

/// `st_dev` of nsfs, the file system of `/proc/<pid>/ns/`'s files.
pub(crate) const NSFS_DEV: u64 = 4;

/// `/proc/sys/user/max_mnt_namespaces` at boot.
pub(crate) const MNT_NS_MAX: u64 = 15_525;

/// Namespaces besides the mount namespace, which `unshare` and `clone` do not make here.
const OTHER_NAMESPACES: u64 = 0x7e00_0000 | 0x80;

/// `CLONE_NEWUSER`, one of them.
const CLONE_NEWUSER: u64 = 0x1000_0000;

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
    /// others). `CLONE_THREAD`, `CLONE_SIGHAND` and `CLONE_VM` of a process with one thread
    /// change nothing, and of one with more are `EINVAL`. `CLONE_FS` marks the caller's root
    /// and working directory its own ([`crate::kernel::LinuxThread::own_fs`], which `setns`
    /// asks), and changes nothing else: they are the process's here. `CLONE_NEWNS` marks them
    /// so too, and is taken with threads, as on Linux, but moves the whole process, its other
    /// threads with it: a thread has no namespace of its own here. `CLONE_FILES` gives the process a descriptor
    /// table of its own if it shares one; `CLONE_SYSVSEM` changes nothing (no process shares
    /// its semaphore adjustments here).
    pub(crate) fn sys_unshare(
        &mut self,
        tid: Tid,
        flags: u64,
        host: &mut dyn crate::host::Host,
    ) -> SysResult {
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
        let single = clone::CLONE_THREAD | clone::CLONE_SIGHAND | clone::CLONE_VM;
        if flags & single != 0 && threads > 1 {
            return Err(Errno::EINVAL);
        }
        if flags & clone::CLONE_NEWNS != 0 && !self.capable(tid, CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        if flags & clone::CLONE_NEWNS != 0 {
            self.unshare_mnt_ns(pid)?;
            if threads > 1 {
                // Linux moves the caller alone; here the process moves (docs).
                let line = format!(
                    "wasmshim: unshare(CLONE_NEWNS) by thread {tid} moved all {threads} threads \
                     of process {pid}"
                );
                self.printk(4, line.as_bytes(), host.monotonic_ns());
            }
        }
        // Linux gives the caller an `fs_struct` of its own; here it is marked so (docs).
        if flags & (clone::CLONE_FS | clone::CLONE_NEWNS) != 0
            && let Some(t) = self.core.tasks.get_mut(&tid)
        {
            t.own_fs = true;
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

    /// What holds each namespace, counted from scratch: the processes in it, and each open
    /// description of its file (once, however many descriptors and tables share it).
    pub(crate) fn count_ns_holders(&self) -> std::collections::BTreeMap<NsId, u64> {
        let mut out = std::collections::BTreeMap::new();
        let mut tables = std::collections::BTreeSet::new();
        let mut seen = std::collections::BTreeSet::new();
        for p in self.procs.values() {
            *out.entry(p.mnt_ns).or_default() += 1;
            if !tables.insert(std::rc::Rc::as_ptr(&p.fds) as usize) {
                continue;
            }
            for (_, file) in p.fds.borrow().iter() {
                if let crate::fd::FileKind::MntNs { ns } = file.file.borrow().kind
                    && seen.insert(std::rc::Rc::as_ptr(&file.file) as usize)
                {
                    *out.entry(ns).or_default() += 1;
                }
            }
        }
        out
    }
}

impl Kernel {
    /// The path of directory `at` from `tid`'s root, and whether the root was met on the way
    /// up (a directory outside it is not).
    pub(crate) fn rooted_path(&self, tid: Tid, at: Loc) -> (Vec<u8>, bool) {
        if !self.roots_moved {
            return (self.vfs.path_of(at), true);
        }
        let root = self.root_of(tid);
        self.vfs
            .path_rooted(at, Some(root), &mut crate::vfs::Names::default())
    }

    /// getcwd(2)'s path: from the caller's root, `(unreachable)` before it when the working
    /// directory is outside that root.
    pub(crate) fn cwd_path(&self, tid: Tid) -> Vec<u8> {
        let (path, reached) = self.rooted_path(tid, self.cwd(tid));
        if reached {
            return path;
        }
        let mut out = b"(unreachable)".to_vec();
        out.extend_from_slice(&path);
        out
    }

    /// chroot(2): the caller's root is the directory `path` names (`ENOTDIR` for another file),
    /// with `CAP_SYS_CHROOT` (`EPERM`). Its working directory stays where it is.
    pub(crate) fn sys_chroot(&mut self, tid: Tid, path: u64) -> SysResult {
        let to = self
            .lookup_at(
                tid,
                wasmshim_linux_abi::consts::at::AT_FDCWD as u64,
                path,
                0,
            )?
            .ok_or(Errno::ENOTDIR)?;
        if !self.vfs.inode(to.ino).is_dir() {
            return Err(Errno::ENOTDIR);
        }
        if !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_SYS_CHROOT) {
            return Err(Errno::EPERM);
        }
        let pid = self.pid_of(tid);
        let p = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        p.root = to;
        if to != ROOT_LOC {
            self.roots_moved = true;
        }
        Ok(0)
    }
}

impl Kernel {
    /// setns(2) with a namespace's file (`nstype` 0 or `CLONE_NEWNS`) or a pidfd (`nstype` the
    /// namespaces to join). Joining a mount namespace needs `CAP_SYS_ADMIN` and
    /// `CAP_SYS_CHROOT` (`EPERM`) and a caller whose root and working directory no other thread
    /// shares ([`Kernel::shares_fs`]; `EINVAL`) when it is the one namespace asked for (a pidfd
    /// with other flags works on a copy of them, which no thread shares: Linux 6.18 was seen to
    /// take it so), and puts the caller's root and working
    /// directory, and its whole process's, at the namespace's root. Every other namespace is
    /// one the whole machine shares here, so a pidfd's other flags join what the caller is in
    /// already (`CAP_SYS_ADMIN` all the same); `CLONE_NEWUSER` is `EINVAL`, as joining one's
    /// own user namespace is.
    pub(crate) fn sys_setns(&mut self, tid: Tid, fd: u64, nstype: u64) -> SysResult {
        let file = self.file(tid, fd)?;
        let kind = file.borrow().kind.clone();
        // Linux works on the caller's own root and working directory when the mount namespace
        // is all it joins, and on a copy of them when it joins others with it.
        let alone = nstype == 0 || nstype == clone::CLONE_NEWNS;
        let ns = match kind {
            crate::fd::FileKind::MntNs { ns } => {
                if nstype != 0 && nstype != clone::CLONE_NEWNS {
                    return Err(Errno::EINVAL);
                }
                Some(ns)
            }
            crate::fd::FileKind::PidFd { pid } => {
                let all = clone::CLONE_NEWNS | OTHER_NAMESPACES;
                if nstype == 0 || nstype & !all != 0 || nstype & CLONE_NEWUSER != 0 {
                    return Err(Errno::EINVAL);
                }
                let target = self.procs.get(&pid).ok_or(Errno::ESRCH)?.mnt_ns;
                (nstype & clone::CLONE_NEWNS != 0).then_some(target)
            }
            _ => return Err(Errno::EINVAL),
        };
        if !self.capable(tid, CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        let Some(ns) = ns else {
            return Ok(0);
        };
        if !self.capable(tid, CAP_SYS_CHROOT) {
            return Err(Errno::EPERM);
        }
        let pid = self.pid_of(tid);
        if alone && self.shares_fs(tid, pid) {
            return Err(Errno::EINVAL);
        }
        let m = &self.vfs.mounts;
        let root = m
            .ns_root(ns)
            .and_then(|mnt| m.get(mnt).map(|r| Loc { mnt, ino: r.root }))
            .ok_or(Errno::EINVAL)?;
        self.move_to_ns(pid, ns, |_| root);
        self.roots_moved = true;
        self.reap_dirs();
        Ok(0)
    }
}

impl Kernel {
    /// Whether thread `tid` of process `pid` shares its root and working directory with
    /// another thread, as Linux counts it: it has not made them its own, and another thread
    /// that has not either is there.
    fn shares_fs(&self, tid: Tid, pid: Pid) -> bool {
        let own = |t: &Tid| self.core.tasks.get(t).is_some_and(|t| t.own_fs);
        !own(&tid)
            && self
                .procs
                .get(&pid)
                .is_some_and(|p| p.threads.iter().any(|t| *t != tid && !own(t)))
    }
}

#[cfg(test)]
mod tests {
    use crate::checkpoint::tests::{machine, restored, saved};
    use crate::fd::{FileKind, open_file};
    use crate::vfs::mounts::INIT_NS;
    use crate::vfs::{Loc, ROOT_LOC};

    /// A small deterministic generator (xorshift64*).
    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n.max(1)
        }
    }

    /// The law of a namespace's life: from any state reached by copies, opened namespace files,
    /// joins and closes, a checkpoint keeps every namespace with what holds it, and letting go
    /// of every descriptor and returning every process to the first namespace frees every
    /// other namespace and every mount it held.
    #[test]
    fn dropping_every_holder_frees_every_namespace_but_the_first() {
        for seed in 1..=60u64 {
            let mut k = machine();
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let pid = *k.procs.keys().next().unwrap();
            let mounts = k.vfs.mounts.count();
            let mut held: Vec<i32> = Vec::new();
            let mut added_first = std::collections::BTreeSet::new();
            for step in 0..40 {
                match rng.below(7) {
                    // A mount on `/tmp` of the namespace the process is in, or the last one there
                    // taken off.
                    5 | 6 => {
                        let ns = k.procs[&pid].mnt_ns;
                        let root = k.procs[&pid].root;
                        let tmp = k.vfs.resolve_in(root, root, b"/tmp", true).unwrap();
                        if rng.below(2) == 0 {
                            let sb = crate::vfs::mounts::ROOT_SB;
                            let m = k.vfs.mounts.attach(tmp, sb, crate::vfs::ROOT, 0);
                            if ns == INIT_NS {
                                added_first.insert(m);
                            }
                        } else if tmp.mnt != root.mnt
                            && k.vfs.mounts.children(tmp.mnt).next().is_none()
                            && (ns != INIT_NS || added_first.remove(&tmp.mnt))
                        {
                            k.vfs.mounts.detach(tmp.mnt);
                            k.reap_mounts();
                        }
                    }
                    0 | 1 => k.unshare_mnt_ns(pid).unwrap(),
                    2 => {
                        let ns = k.procs[&pid].mnt_ns;
                        k.vfs.mounts.hold_ns(ns);
                        let f = open_file(FileKind::MntNs { ns }, 0, b"mnt");
                        held.push(k.procs[&pid].fds.borrow_mut().insert(f, false, 0).unwrap());
                    }
                    3 if !held.is_empty() => {
                        let fd = held.swap_remove(rng.below(held.len() as u64) as usize);
                        let f = k.procs[&pid].fds.borrow_mut().remove(fd).unwrap();
                        k.release_file(&f.file);
                    }
                    _ if !held.is_empty() => {
                        // setns by one of the open files.
                        let fd = held[rng.below(held.len() as u64) as usize];
                        let file = k.procs[&pid].fds.borrow().get(fd).unwrap();
                        let FileKind::MntNs { ns } = file.borrow().kind else {
                            unreachable!()
                        };
                        let mnt = k.vfs.mounts.ns_root(ns).unwrap();
                        let root = Loc {
                            mnt,
                            ino: k.vfs.mounts.get(mnt).unwrap().root,
                        };
                        k.move_to_ns(pid, ns, |_| root);
                    }
                    _ => {}
                }
                assert!(
                    k.vfs.mounts.counts_hold(),
                    "seed {seed} step {step}: the counts"
                );
                if step % 13 == 12 {
                    let bytes = saved(&mut k);
                    let r = restored(&bytes).expect("restore");
                    // The first namespace's count is not kept: it is never freed.
                    for ns in k
                        .vfs
                        .mounts
                        .ns_ids()
                        .filter(|&n| n != INIT_NS)
                        .collect::<Vec<_>>()
                    {
                        assert_eq!(r.vfs.mounts.ns_refs(ns), k.vfs.mounts.ns_refs(ns));
                    }
                    assert_eq!(r.vfs.mounts.namespaces(), k.vfs.mounts.namespaces());
                }
            }
            for fd in held {
                let f = k.procs[&pid].fds.borrow_mut().remove(fd).unwrap();
                k.release_file(&f.file);
            }
            k.move_to_ns(pid, INIT_NS, |_| ROOT_LOC);
            assert_eq!(k.vfs.mounts.namespaces(), 1, "seed {seed}");
            assert_eq!(
                k.vfs.mounts.count() as u64,
                (mounts + added_first.len()) as u64,
                "seed {seed}: every copy's mounts freed"
            );
        }
    }
}
