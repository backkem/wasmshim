//! Task lifecycle: `clone` (threads, `fork`, `vfork`), exit, zombies and `wait4`.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{clone, open, signal, wait};

use crate::fd::FdTable;
use crate::host::Host;
use crate::kernel::{
    Blocker, ExitStatus, Kernel, LinuxKey, LinuxThread, Park, Pid, Process, Thread, ThreadState,
    Tid, WaitKey, Zombie,
};
use crate::locks::Owner;
use crate::syscall::Flow;
use crate::uaccess::{write_bytes, write_u32};

/// `struct rusage` is 144 bytes on LP64.
const RUSAGE_SIZE: usize = 144;

impl Kernel {
    /// `clone(flags, stack, parent_tid, tls, child_tid)` (AArch64 argument order).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_clone(
        &mut self,
        tid: Tid,
        flags: u64,
        stack: u64,
        ptid: u64,
        tls: u64,
        ctid: u64,
        host: &mut dyn Host,
    ) -> Flow {
        let thread = flags & clone::CLONE_THREAD != 0;
        let sighand = flags & clone::CLONE_SIGHAND != 0;
        let vm = flags & clone::CLONE_VM != 0;
        if (thread && !sighand) || (sighand && !vm) {
            return Flow::Ret(Errno::EINVAL.ret());
        }
        let unsupported = clone::CLONE_PIDFD | 0x7e00_0000 /* other namespaces */;
        if flags & unsupported != 0 {
            return Flow::Ret(Errno::EINVAL.ret());
        }
        let newns = flags & clone::CLONE_NEWNS != 0;
        if newns && let Err(e) = self.may_clone_newns(tid, flags) {
            return Flow::Ret(e.ret());
        }
        // RLIMIT_NPROC: fork(2), "EAGAIN: ... the RLIMIT_NPROC soft resource limit ... was
        // reached". Linux counts per user; this machine has one.
        if self.core.tasks.len() as u64 >= self.cfg.limits.tasks {
            return Flow::Ret(Errno::EAGAIN.ret());
        }
        let name = self.thread_name(tid);
        let Some(parent_thread) = self.core.tasks.get(&tid) else {
            return Flow::Ret(Errno::ESRCH.ret());
        };
        let parent_pid = parent_thread.pid;
        let sigmask = parent_thread.sigmask;
        let tagged_addr = parent_thread.tagged_addr;
        let (caps, no_new_privs) = (parent_thread.caps, parent_thread.no_new_privs);
        let seccomp = parent_thread.seccomp.clone();
        let mut cpu = parent_thread.cpu.duplicate();
        // The copy carries the parent's counter: this thread's own work starts from here.
        let retired_base = cpu.retired();
        cpu.set_syscall_result(0);
        if stack != 0 {
            cpu.set_sp(stack);
        }
        if flags & clone::CLONE_SETTLS != 0 {
            cpu.set_thread_pointer(tls);
        }
        let child = self.alloc_pid();
        // The pids controller: `EAGAIN` past a `pids.max` above the maker, before anything of
        // the child is made (the pid is spent, as Linux spends it).
        let charged = if thread {
            self.cgroup_new_thread(child, parent_pid)
        } else {
            self.cgroup_fork(child, parent_pid)
        };
        if let Err(e) = charged {
            return Flow::Ret(e.ret());
        }

        let table = self.fds(tid);
        // A thread made without `CLONE_FILES` gets a copy of its maker's table, as a process
        // does; with it, the table its maker uses.
        let thread_fds = if flags & clone::CLONE_FILES != 0 {
            self.core.tasks.get(&tid).and_then(|t| t.fds.clone())
        } else {
            let id = self.new_object_id();
            Some(Rc::new(RefCell::new(
                table.borrow().clone().with_lock_id(id),
            )))
        };
        if !thread {
            let mm_id = self.alloc_mm_id();
            let parent = &self.procs[&parent_pid];
            let mm = if vm {
                parent.mm.clone()
            } else {
                let mm = Rc::new(RefCell::new(parent.mm.borrow().duplicate(mm_id)));
                #[cfg(feature = "binder")]
                self.binder_dontcopy(&mm);
                mm
            };
            // The table the caller uses: its process's, or its own.
            let fds = if flags & clone::CLONE_FILES != 0 {
                table.clone()
            } else {
                Rc::new(RefCell::new(table.borrow().clone()))
            };
            let sigactions = if sighand {
                parent.sigactions.clone()
            } else {
                Rc::new(RefCell::new(*parent.sigactions.borrow()))
            };
            let ppid = if flags & clone::CLONE_PARENT != 0 {
                parent.ppid
            } else {
                parent_pid
            };
            let proc_ = Process {
                ppid,
                pgid: parent.pgid,
                sid: parent.sid,
                mm,
                fds,
                cwd: parent.cwd,
                root: parent.root,
                mnt_ns: parent.mnt_ns,
                umask: parent.umask,
                sigactions,
                exe: parent.exe.clone(),
                comm: name.clone(),
                cmdline: parent.cmdline.clone(),
                environ: parent.environ.clone(),
                auxv: parent.auxv.clone(),
                threads: BTreeSet::new(),
                children: BTreeSet::new(),
                exit_signal: (flags & clone::CSIGNAL) as u32,
                pending: Default::default(),
                vfork_parent: (flags & clone::CLONE_VFORK != 0).then_some(tid),
                creds: parent.creds.clone(),
                itimers: Default::default(),
                timers: Default::default(),
                semundo: Default::default(),
                oom_score_adj: parent.oom_score_adj,
                oom_score_adj_min: parent.oom_score_adj_min,
                dumpable: parent.dumpable,
                start_ns: host.monotonic_ns(),
            };
            self.procs.insert(child, proc_);
            let ns = self.procs[&child].mnt_ns;
            self.vfs.mounts.hold_ns(ns);
            // Room for the copy was checked above, before the child was made.
            if newns {
                let _ = self.unshare_mnt_ns(child);
            }
            #[cfg(feature = "selinux")]
            self.sel_fork(parent_pid, child);
            if let Some(p) = self.procs.get_mut(&ppid) {
                p.children.insert(child);
            }
        }
        let child_pid = if thread { parent_pid } else { child };
        let mm = self.procs[&child_pid].mm.clone();
        if flags & clone::CLONE_CHILD_SETTID != 0 {
            let _ = write_u32(mm.borrow_mut().mem.as_mut(), ctid, child);
        }
        if flags & clone::CLONE_PARENT_SETTID != 0 {
            let pmm = self.procs[&parent_pid].mm.clone();
            let _ = write_u32(pmm.borrow_mut().mem.as_mut(), ptid, child);
        }
        let mut ext = LinuxThread::new(child_pid, sigmask);
        // `copy_thread` keeps the thread flags, `TIF_TAGGED_ADDR` among them.
        ext.tagged_addr = tagged_addr;
        // `copy_creds` and `copy_process`: the creator's sets and its `no_new_privs`.
        (ext.caps, ext.no_new_privs) = (caps, no_new_privs);
        // `copy_seccomp`: the creator's mode, and its filters shared.
        ext.seccomp = seccomp;
        ext.name = name;
        // A thread made without `CLONE_FS` has its own; a new process's first thread has the
        // one its later threads share.
        ext.own_fs = flags & clone::CLONE_THREAD != 0 && flags & clone::CLONE_FS == 0;
        if thread {
            ext.fds = thread_fds;
        }
        if flags & clone::CLONE_CHILD_CLEARTID != 0 {
            ext.clear_child_tid = ctid;
        }
        self.add_thread(Thread::new(child, cpu, retired_base, ext));
        if flags & clone::CLONE_VFORK != 0 && !thread {
            return Flow::Block(Blocker::Personal(Park::Vfork { child }));
        }
        Flow::Ret(u64::from(child))
    }

    /// The name of thread `tid` (Linux's per-task `comm`): the process's `comm` for its first
    /// thread, its own for the others.
    pub(crate) fn thread_name(&self, tid: Tid) -> Vec<u8> {
        match (self.procs.get(&tid), self.core.tasks.get(&tid)) {
            (Some(p), _) => p.comm.clone(),
            (None, Some(t)) => t.name.clone(),
            (None, None) => Vec::new(),
        }
    }

    /// Names thread `tid` (`PR_SET_NAME`, a write to its `comm`): the process goes by its first
    /// thread's name (`/proc/<pid>/comm`).
    pub(crate) fn set_thread_name(&mut self, tid: Tid, name: &[u8]) {
        if let Some(t) = self.core.tasks.get_mut(&tid) {
            t.name = name.to_vec();
        }
        if let Some(p) = self.procs.get_mut(&tid) {
            p.comm = name.to_vec();
        }
    }

    /// Releases a thread blocked in `vfork` with the child's pid.
    pub(crate) fn finish_vfork(&mut self, parent: Tid, child: Pid) {
        if let Some(t) = self.core.tasks.get_mut(&parent)
            && t.state == ThreadState::Blocked(Blocker::Personal(Park::Vfork { child }))
        {
            t.cpu.set_syscall_result(u64::from(child));
            self.make_runnable(parent);
        }
    }

    /// Removes a thread (no exit-status bookkeeping): `clear_child_tid` is cleared and woken.
    pub(crate) fn drop_thread(&mut self, tid: Tid) {
        let Some(t) = self.core.tasks.remove(&tid) else {
            return;
        };
        // The priority-inheriting futexes it held go to their waiters.
        self.futex_pi_owner_gone(tid);
        self.core.retired_dead += t.own_retired();
        self.cgroup_exit(tid);
        if let ThreadState::Blocked(Blocker::Restart { key, .. }) = t.state {
            #[cfg(feature = "binder")]
            self.binder_wait_ended(key, tid);
            self.fifo_wait_ended(key, tid);
            #[cfg(feature = "drm")]
            self.drm_wait_ended(key, tid);
        }
        if let Some(p) = self.procs.get_mut(&t.pid) {
            p.threads.remove(&tid);
        }
        // What it closes below, it closes: a socket's release programs run as it.
        #[cfg(feature = "bpf")]
        self.bpf_closing_as(tid, t.pid);
        // A table of its own goes with it, its descriptors closed if no one else holds them.
        if let Some(table) = t.fds.clone()
            && Rc::strong_count(&table) == 2
        {
            let owner = Owner::Table {
                pid: t.pid,
                table: table.borrow().lock_id(),
            };
            self.release_table(&table, owner);
        }
        // So does the process's, once no thread left uses it: the others have tables of their own
        // (a reference arm64 machine, Linux 6.12: a main thread that exits closes them).
        let unused = t.fds.is_none()
            && self.procs.get(&t.pid).is_some_and(|p| {
                !p.threads.is_empty()
                    && p.threads
                        .iter()
                        .all(|x| self.core.tasks.get(x).is_some_and(|x| x.fds.is_some()))
            });
        if unused && let Some(p) = self.procs.get_mut(&t.pid) {
            let old = std::mem::replace(&mut p.fds, Rc::new(RefCell::new(FdTable::new())));
            if Rc::strong_count(&old) == 1 {
                self.release_table(&old, Owner::Posix(t.pid));
            }
        }
        #[cfg(feature = "bpf")]
        self.bpf_closing_done();
        if t.clear_child_tid != 0
            && let Some(p) = self.procs.get(&t.pid)
        {
            let mm = p.mm.clone();
            let id = mm.borrow().id;
            if write_u32(mm.borrow_mut().mem.as_mut(), t.clear_child_tid, 0).is_ok() {
                self.wake(WaitKey::Futex(id, t.clear_child_tid), 1, u32::MAX);
            }
        }
    }

    /// Closes every descriptor of `table`, which no one else uses now: `owner`'s POSIX locks go
    /// with them, and each description its table held the last reference to.
    pub(crate) fn release_table(&mut self, table: &Rc<RefCell<FdTable>>, owner: Owner) {
        let fds: Vec<i32> = table.borrow().iter().map(|(fd, _)| fd).collect();
        for fd in fds {
            let slot = table.borrow_mut().remove(fd);
            if let Ok(slot) = slot {
                self.locks_fd_closed(owner, &slot.file);
                self.release_file(&slot.file);
            }
        }
        // A thread's own table that is gone takes every lock kept under it.
        let id = table.borrow().lock_id();
        if id != 0 {
            self.locks.drop_table(id);
        }
    }

    /// Whether process `parent` has its children reaped as they end: it ignores `SIGCHLD` or set
    /// `SA_NOCLDWAIT` (wait(2)).
    fn reaps_at_once(&self, parent: Pid) -> bool {
        self.procs.get(&parent).is_some_and(|p| {
            let chld = p.sigactions.borrow()[signal::SIGCHLD as usize - 1];
            chld.handler == signal::SIG_IGN || chld.flags & signal::SA_NOCLDWAIT != 0
        })
    }

    /// Whether process `parent` ignores `SIGCHLD`: a child's `SIGCHLD` is then not sent at all,
    /// blocked or not (a reference machine, Linux 6.12, left none pending).
    fn ignores_sigchld(&self, parent: Pid) -> bool {
        self.procs.get(&parent).is_some_and(|p| {
            p.sigactions.borrow()[signal::SIGCHLD as usize - 1].handler == signal::SIG_IGN
        })
    }

    /// Zombie `pid`, just given to init: init is sent `SIGCHLD` for it and woken in a wait, or,
    /// where init reaps its children at once, it is reaped (still sent `SIGCHLD` if init only set
    /// `SA_NOCLDWAIT`).
    fn reparented_zombie(&mut self, pid: Pid) {
        let Some(z) = self.zombies.get(&pid) else {
            return;
        };
        let (code, value) = z.status.child_code();
        let info = crate::siginfo::SigInfo::child(pid, z.creds.ruid, code, value);
        if self.reaps_at_once(1) {
            self.zombies.remove(&pid);
            if let Some(init) = self.procs.get_mut(&1) {
                init.children.remove(&pid);
            }
        } else {
            self.wake(
                WaitKey::Personal(LinuxKey::Children(1)),
                usize::MAX,
                u32::MAX,
            );
        }
        if !self.ignores_sigchld(1) {
            let _ = self.queue_to_process(1, info);
        }
    }

    /// `exit`: ends one thread; the last one ends the process.
    pub(crate) fn exit_thread(&mut self, tid: Tid, code: i32) {
        let Some(pid) = self.core.tasks.get(&tid).map(|t| t.pid) else {
            return;
        };
        let last = self.procs.get(&pid).is_none_or(|p| p.threads.len() <= 1);
        if last {
            self.exit_process(pid, ExitStatus::Code(code as u8));
        } else {
            self.drop_thread(tid);
        }
    }

    /// Ends a whole process: threads, descriptors, children are reparented to pid 1, and the
    /// parent gets a zombie to reap (unless it ignores `SIGCHLD`) and its exit signal.
    pub(crate) fn exit_process(&mut self, pid: Pid, status: ExitStatus) {
        let Some(threads) = self.procs.get(&pid).map(|p| p.threads.clone()) else {
            return;
        };
        // What its status says of its first live thread, kept for the zombie.
        let (caps, no_new_privs, seccomp) = threads
            .first()
            .and_then(|t| self.core.tasks.get(t))
            .map_or((crate::caps::Caps::NONE, false, (0, 0)), |t| {
                (
                    t.caps,
                    t.no_new_privs,
                    (t.seccomp.mode() as u8, t.seccomp.filters()),
                )
            });
        for tid in threads {
            self.drop_thread(tid);
        }
        self.locks.drop_posix(pid);
        let Some(p) = self.procs.remove(&pid) else {
            return;
        };
        #[cfg(feature = "selinux")]
        self.sel_exit(pid);
        let fds: Vec<_> = p.fds.borrow().iter().map(|(_, f)| f.file.clone()).collect();
        // A thread's own table this process shared (`CLONE_FILES`), gone with it: its locks go.
        let gone_table = (Rc::strong_count(&p.fds) == 1).then(|| p.fds.borrow().lock_id());
        let semundo = p.semundo.clone();
        let uid = p.creds.ruid;
        #[cfg(feature = "bpf")]
        let gid_at_exit = p.creds.rgid;
        let (ppid, pgid, exit_signal, children, vfork_parent) = (
            p.ppid,
            p.pgid,
            p.exit_signal,
            p.children.clone(),
            p.vfork_parent,
        );
        let leader = p.sid == pid;
        let mnt_ns = p.mnt_ns;
        let (sid, comm, creds) = (p.sid, p.comm.clone(), p.creds.clone());
        let start_ns = p.start_ns;
        drop(p);
        self.sem_exit(pid, semundo);
        if let Some(id) = gone_table.filter(|&id| id != 0) {
            self.locks.drop_table(id);
        }
        #[cfg(feature = "bpf")]
        if !self.bpf_socks.is_empty() {
            self.bpf_closer = Some(wasmshim_linux_bpf::Task {
                pid,
                tgid: pid,
                uid,
                gid: gid_at_exit,
                now_ns: 0,
            });
        }
        for f in fds {
            self.release_file(&f);
        }
        #[cfg(feature = "bpf")]
        self.bpf_closing_done();
        self.release_ns(mnt_ns);
        // Its working directory may have been removed.
        self.reap_dirs();
        if leader {
            self.session_leader_exited(pid);
        }
        if let Some(parent) = vfork_parent {
            self.finish_vfork(parent, pid);
        }
        // Orphans go to init. A zombie among them is init's to wait for, with `SIGCHLD` as its
        // exit signal, and init is told (as a reference machine, Linux 6.12, did).
        for c in children {
            if let Some(cp) = self.procs.get_mut(&c) {
                cp.ppid = 1;
            }
            if let Some(init) = self.procs.get_mut(&1) {
                init.children.insert(c);
            }
            if let Some(z) = self.zombies.get_mut(&c) {
                z.ppid = 1;
                z.exit_signal = signal::SIGCHLD;
                if pid != 1 {
                    self.reparented_zombie(c);
                }
            }
        }
        // pidfds of this process became readable.
        self.wake(WaitKey::AnyIo, usize::MAX, u32::MAX);
        if pid == 1 {
            self.set_init_exit(status);
            return;
        }
        // Reaped at once only where the exit signal is `SIGCHLD` and the parent ignores it or set
        // `SA_NOCLDWAIT`: a child of another exit signal stays to be waited for (as the reference
        // machine showed).
        let reap_now = !self.procs.contains_key(&ppid)
            || (exit_signal == signal::SIGCHLD && self.reaps_at_once(ppid));
        if reap_now {
            if let Some(parent) = self.procs.get_mut(&ppid) {
                parent.children.remove(&pid);
            }
        } else {
            self.zombies.insert(
                pid,
                Zombie {
                    ppid,
                    pgid,
                    sid,
                    creds,
                    comm,
                    status,
                    caps,
                    no_new_privs,
                    seccomp,
                    exit_signal,
                    start_ns,
                },
            );
            self.wake(
                WaitKey::Personal(LinuxKey::Children(ppid)),
                usize::MAX,
                u32::MAX,
            );
        }
        if exit_signal != 0 && !(exit_signal == signal::SIGCHLD && self.ignores_sigchld(ppid)) {
            let (code, value) = status.child_code();
            let mut info = crate::siginfo::SigInfo::child(pid, uid, code, value);
            info.raw[0..4].copy_from_slice(&exit_signal.to_le_bytes());
            let _ = self.queue_to_process(ppid, info);
        }
    }

    /// `wait4(pid, wstatus, options, rusage)`.
    pub(crate) fn sys_wait4(
        &mut self,
        tid: Tid,
        pid: u64,
        wstatus: u64,
        options: u64,
        rusage: u64,
        resume_pc: u64,
    ) -> Flow {
        let me = self.pid_of(tid);
        let Some(proc_) = self.procs.get(&me) else {
            return Flow::Ret(Errno::ESRCH.ret());
        };
        let my_pgid = proc_.pgid;
        let target = pid as i64 as i32;
        let pgid_of = |k: &Kernel, c: Pid| {
            k.procs
                .get(&c)
                .map(|p| p.pgid)
                .or_else(|| k.zombies.get(&c).map(|z| z.pgid))
        };
        let matches = |k: &Kernel, c: Pid| match target {
            -1 => true,
            0 => pgid_of(k, c) == Some(my_pgid),
            t if t < -1 => pgid_of(k, c) == Some(t.unsigned_abs()),
            t => c == t as u32,
        };
        let children: Vec<Pid> = proc_.children.iter().copied().collect();
        if !children.iter().any(|&c| matches(self, c)) {
            return Flow::Ret(Errno::ECHILD.ret());
        }
        let done = children
            .iter()
            .copied()
            .find(|c| self.zombies.contains_key(c) && matches(self, *c));
        if let Some(c) = done {
            let status = self.zombies[&c].status;
            let mm = self.mm(tid);
            let mut mm = mm.borrow_mut();
            if wstatus != 0 && write_u32(mm.mem.as_mut(), wstatus, status.wait_status()).is_err() {
                return Flow::Ret(Errno::EFAULT.ret());
            }
            if rusage != 0 && write_bytes(mm.mem.as_mut(), rusage, &[0u8; RUSAGE_SIZE]).is_err() {
                return Flow::Ret(Errno::EFAULT.ret());
            }
            drop(mm);
            if options & wait::WNOWAIT == 0 {
                self.zombies.remove(&c);
                if let Some(p) = self.procs.get_mut(&me) {
                    p.children.remove(&c);
                }
            }
            return Flow::Ret(u64::from(c));
        }
        if options & wait::WNOHANG != 0 {
            return Flow::Ret(0);
        }
        Flow::Block(Blocker::Restart {
            key: WaitKey::Personal(LinuxKey::Children(me)),
            deadline: None,
            resume_pc,
            timeout_result: None,
        })
    }
}

/// Which children a `waitid` selects.
type ChildFilter = Box<dyn Fn(&Kernel, Pid) -> bool>;

impl Kernel {
    /// `waitid(idtype, id, infop, options, rusage)`. Only exits are reported (there is no
    /// job control, so `WSTOPPED`/`WCONTINUED` alone wait for nothing).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_waitid(
        &mut self,
        tid: Tid,
        idtype: u64,
        id: u64,
        infop: u64,
        options: u64,
        rusage: u64,
        resume_pc: u64,
    ) -> Flow {
        match self.waitid(tid, idtype, id, infop, options, rusage) {
            Ok(Some(v)) => Flow::Ret(v),
            Ok(None) => Flow::Block(Blocker::Restart {
                key: WaitKey::Personal(LinuxKey::Children(self.pid_of(tid))),
                deadline: None,
                resume_pc,
                timeout_result: None,
            }),
            Err(e) => Flow::Ret(e.ret()),
        }
    }

    /// `waitid`'s work: `Ok(None)` means "block".
    fn waitid(
        &mut self,
        tid: Tid,
        idtype: u64,
        id: u64,
        infop: u64,
        options: u64,
        rusage: u64,
    ) -> Result<Option<u64>, Errno> {
        let known = wait::WNOHANG
            | wait::WSTOPPED
            | wait::WEXITED
            | wait::WCONTINUED
            | wait::WNOWAIT
            | wait::WNOTHREAD
            | wait::WALL
            | wait::WCLONE;
        if options & !known != 0
            || options & (wait::WEXITED | wait::WSTOPPED | wait::WCONTINUED) == 0
        {
            return Err(Errno::EINVAL);
        }
        let me = self.pid_of(tid);
        let my_pgid = self.procs.get(&me).map_or(me, |p| p.pgid);
        let id = id as i32;
        let mut nohang = options & wait::WNOHANG != 0;
        let mut eagain = false;
        let wanted: ChildFilter = match idtype {
            wait::P_ALL => Box::new(|_, _| true),
            wait::P_PID if id > 0 => Box::new(move |_, c| c == id as u32),
            wait::P_PGID if id >= 0 => {
                let pg = if id == 0 { my_pgid } else { id as u32 };
                Box::new(move |k: &Kernel, c| {
                    k.procs
                        .get(&c)
                        .map(|p| p.pgid)
                        .or_else(|| k.zombies.get(&c).map(|z| z.pgid))
                        == Some(pg)
                })
            }
            wait::P_PIDFD if id >= 0 => {
                let (pid, file) = self.pidfd_target(tid, id as u64)?;
                if file.borrow().flags & open::O_NONBLOCK != 0 {
                    nohang = true;
                    eagain = true;
                }
                Box::new(move |_, c| c == pid)
            }
            _ => return Err(Errno::EINVAL),
        };
        let children: Vec<Pid> = self
            .procs
            .get(&me)
            .map(|p| p.children.iter().copied().collect())
            .unwrap_or_default();
        if !children.iter().any(|&c| wanted(self, c)) {
            return Err(Errno::ECHILD);
        }
        let mm = self.mm(tid);
        let done = (options & wait::WEXITED != 0)
            .then(|| {
                children
                    .iter()
                    .copied()
                    .find(|c| self.zombies.contains_key(c) && wanted(self, *c))
            })
            .flatten();
        let Some(c) = done else {
            if !nohang {
                return Ok(None);
            }
            if eagain {
                return Err(Errno::EAGAIN);
            }
            if infop != 0 {
                // Nothing to report: si_signo, si_errno, si_code, si_pid, si_uid, si_status
                // read as zero.
                write_bytes(mm.borrow_mut().mem.as_mut(), infop, &[0u8; 32])?;
            }
            return Ok(Some(0));
        };
        let (zstatus, zuid) = (self.zombies[&c].status, self.zombies[&c].creds.ruid);
        let (code, status) = zstatus.child_code();
        if infop != 0 {
            let info = crate::siginfo::SigInfo::child(c, zuid, code, status);
            write_bytes(mm.borrow_mut().mem.as_mut(), infop, &info.raw)?;
        }
        if rusage != 0 {
            write_bytes(mm.borrow_mut().mem.as_mut(), rusage, &[0u8; RUSAGE_SIZE])?;
        }
        if options & wait::WNOWAIT == 0 {
            self.zombies.remove(&c);
            if let Some(p) = self.procs.get_mut(&me) {
                p.children.remove(&c);
            }
        }
        Ok(Some(0))
    }
}
