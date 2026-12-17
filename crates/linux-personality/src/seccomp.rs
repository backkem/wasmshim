//! seccomp: each thread's mode and filters ([`wasmshim_linux_seccomp::Chain`]), `seccomp(2)`
//! and `prctl`'s `PR_SET_SECCOMP` and `PR_GET_SECCOMP`, and the check at every system call's
//! entry.
//!
//! The filter machine is the seccomp crate's; this module reads the guest's program, keeps the
//! filters, and carries out what they answer. Until a thread first enters a mode, the kernel's
//! `seccomp_on` is false and a system call asks nothing.

use std::collections::BTreeMap;

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN;
use wasmshim_linux_abi::consts::prctl;
use wasmshim_linux_abi::consts::seccomp::{
    AUDIT_ARCH_AARCH64, BPF_MAXINSNS, SECCOMP_DATA_SIZE, SECCOMP_FILTER_FLAG_LOG,
    SECCOMP_FILTER_FLAG_NEW_LISTENER, SECCOMP_FILTER_FLAG_SPEC_ALLOW, SECCOMP_FILTER_FLAG_TSYNC,
    SECCOMP_FILTER_FLAG_TSYNC_ESRCH, SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV,
    SECCOMP_GET_ACTION_AVAIL, SECCOMP_GET_NOTIF_SIZES, SECCOMP_MODE_FILTER, SECCOMP_MODE_STRICT,
    SECCOMP_NOTIF_RESP_SIZE, SECCOMP_NOTIF_SIZE, SECCOMP_SET_MODE_FILTER, SECCOMP_SET_MODE_STRICT,
};
use wasmshim_linux_abi::consts::signal as sig;
use wasmshim_linux_seccomp::{Action, Chain, Data, Filter, Insn};

use crate::host::Host;
use crate::kernel::{ExitStatus, Kernel, Tid};
use crate::siginfo::SigInfo;
use crate::syscall::{Flow, SysResult};
use crate::uaccess::{read_bytes, write_bytes};

/// A thread's seccomp mode.
#[derive(Clone, Debug, Default)]
pub(crate) enum Seccomp {
    /// No seccomp.
    #[default]
    Off,
    /// `SECCOMP_MODE_STRICT`: `read`, `write`, `exit` and `rt_sigreturn` only.
    Strict,
    /// `SECCOMP_MODE_FILTER`, with the thread's filters.
    Filter(Chain),
}

impl Seccomp {
    /// The mode's number (`PR_GET_SECCOMP`, `Seccomp:` in `/proc/<pid>/status`).
    pub(crate) fn mode(&self) -> u64 {
        match self {
            Self::Off => 0,
            Self::Strict => SECCOMP_MODE_STRICT,
            Self::Filter(_) => SECCOMP_MODE_FILTER,
        }
    }

    /// How many filters (`Seccomp_filters:`).
    pub(crate) fn filters(&self) -> u32 {
        match self {
            Self::Filter(c) => c.len(),
            _ => 0,
        }
    }
}

/// The system calls strict mode allows (AArch64's `read`, `write`, `exit`, `rt_sigreturn`).
const STRICT_ALLOWED: [u64; 4] = [63, 64, 93, 139];

/// The flags `SECCOMP_SET_MODE_FILTER` knows.
const FLAGS: u64 = SECCOMP_FILTER_FLAG_TSYNC
    | SECCOMP_FILTER_FLAG_LOG
    | SECCOMP_FILTER_FLAG_SPEC_ALLOW
    | SECCOMP_FILTER_FLAG_NEW_LISTENER
    | SECCOMP_FILTER_FLAG_TSYNC_ESRCH
    | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;

impl Kernel {
    /// At a system call's entry, with seccomp on somewhere: what thread `tid`'s mode and
    /// filters make of the call. `None` lets it run.
    pub(crate) fn seccomp_entry(
        &mut self,
        tid: Tid,
        frame: &wasmshim_cpu::SyscallFrame,
        host: &mut dyn Host,
    ) -> Option<Flow> {
        let t = self.core.tasks.get(&tid)?;
        let pid = t.pid;
        let ret = match &t.seccomp {
            Seccomp::Off => return None,
            Seccomp::Strict if STRICT_ALLOWED.contains(&frame.number) => return None,
            // The calling thread ends; the process, killed by SIGKILL, only with its last.
            Seccomp::Strict if self.procs.get(&pid).is_some_and(|p| p.threads.len() > 1) => {
                host.diag(&format!(
                    "[{pid}] thread {tid} killed by SIGKILL: system call {} in seccomp's strict mode",
                    frame.number
                ));
                return Some(Flow::ExitThread(0));
            }
            Seccomp::Strict => {
                host.diag(&format!(
                    "[{pid}] killed by SIGKILL: system call {} in seccomp's strict mode",
                    frame.number
                ));
                self.exit_process(pid, ExitStatus::Signal(sig::SIGKILL));
                return Some(Flow::Ret(0));
            }
            Seccomp::Filter(chain) => chain.run(&Data {
                nr: frame.number as i32,
                arch: AUDIT_ARCH_AARCH64,
                ip: frame.pc,
                args: frame.args,
            }),
        };
        let skip = |v: i64| Some(Flow::Ret(v as u64));
        match Action::of(ret) {
            Action::Allow | Action::Log => None,
            Action::Errno(e) => skip(-i64::from(e)),
            // No tracer and no listener here: as Linux without one.
            Action::Trace(_) | Action::UserNotif => Some(Flow::Ret(Errno::ENOSYS.ret())),
            Action::Trap(data) => {
                let info = SigInfo::seccomp(frame.number as i32, data, frame.pc);
                self.force_signal(tid, info, host);
                // The call is skipped; its first argument is left in x0.
                skip(frame.args[0] as i64)
            }
            Action::KillThread if self.procs.get(&pid).is_some_and(|p| p.threads.len() > 1) => {
                host.diag(&format!(
                    "[{pid}] thread {tid} killed by SIGSYS: seccomp, system call {}",
                    frame.number
                ));
                Some(Flow::ExitThread(0))
            }
            _ => {
                host.diag(&format!(
                    "[{pid}] killed by SIGSYS: seccomp, system call {}",
                    frame.number
                ));
                self.exit_process(pid, ExitStatus::Signal(sig::SIGSYS));
                Some(Flow::Ret(0))
            }
        }
    }

    /// `seccomp(op, flags, args)`.
    pub(crate) fn sys_seccomp(&mut self, tid: Tid, op: u64, flags: u64, args: u64) -> SysResult {
        match op {
            SECCOMP_SET_MODE_STRICT => {
                if flags != 0 || args != 0 {
                    return Err(Errno::EINVAL);
                }
                self.seccomp_strict(tid)
            }
            SECCOMP_SET_MODE_FILTER => self.seccomp_filter(tid, flags, args),
            SECCOMP_GET_ACTION_AVAIL => {
                if flags != 0 {
                    return Err(Errno::EINVAL);
                }
                let b = read_bytes(self.mm(tid).borrow_mut().mem.as_mut(), args, 4)?;
                let action = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
                if Action::available(action) {
                    Ok(0)
                } else {
                    Err(Errno::EOPNOTSUPP)
                }
            }
            SECCOMP_GET_NOTIF_SIZES => {
                if flags != 0 {
                    return Err(Errno::EINVAL);
                }
                let sizes: Vec<u8> = [
                    SECCOMP_NOTIF_SIZE,
                    SECCOMP_NOTIF_RESP_SIZE,
                    SECCOMP_DATA_SIZE as u16,
                ]
                .iter()
                .flat_map(|v| v.to_le_bytes())
                .collect();
                write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), args, &sizes)?;
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// `PR_GET_SECCOMP` and `PR_SET_SECCOMP` (mode 1 strict, 2 a filter at `args[1]`).
    pub(crate) fn prctl_seccomp(&mut self, tid: Tid, option: u64, args: [u64; 4]) -> SysResult {
        if option == prctl::PR_GET_SECCOMP {
            let t = self.core.tasks.get(&tid).ok_or(Errno::ESRCH)?;
            return Ok(t.seccomp.mode());
        }
        match args[0] {
            SECCOMP_MODE_STRICT => self.seccomp_strict(tid),
            SECCOMP_MODE_FILTER => self.seccomp_filter(tid, 0, args[1]),
            _ => Err(Errno::EINVAL),
        }
    }

    fn seccomp_strict(&mut self, tid: Tid) -> SysResult {
        let t = self.core.tasks.get_mut(&tid).ok_or(Errno::ESRCH)?;
        if matches!(t.seccomp, Seccomp::Filter(_)) {
            return Err(Errno::EINVAL);
        }
        t.seccomp = Seccomp::Strict;
        self.seccomp_on = true;
        Ok(0)
    }

    /// `SECCOMP_SET_MODE_FILTER`: checks in Linux's order (the flags, the program's header,
    /// its length, `no_new_privs` or `CAP_SYS_ADMIN`, the program, the mode, the total length,
    /// the other threads for `TSYNC`), then adds the filter to the caller's, or with `TSYNC`
    /// to every thread's of the process.
    fn seccomp_filter(&mut self, tid: Tid, flags: u64, args: u64) -> SysResult {
        let tsync = flags & SECCOMP_FILTER_FLAG_TSYNC != 0;
        let listener = flags & SECCOMP_FILTER_FLAG_NEW_LISTENER != 0;
        if flags & !FLAGS != 0
            || (tsync && listener && flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH == 0)
            || (flags & SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV != 0 && !listener)
        {
            return Err(Errno::EINVAL);
        }
        // `struct sock_fprog`: a 16-bit length, then the instructions' address.
        let insns = {
            let mm = self.mm(tid);
            let mut mm = mm.borrow_mut();
            let head = read_bytes(mm.mem.as_mut(), args, 16)?;
            let len = usize::from(u16::from_le_bytes([head[0], head[1]]));
            if len == 0 || len > BPF_MAXINSNS {
                return Err(Errno::EINVAL);
            }
            let t = self.core.tasks.get(&tid).ok_or(Errno::ESRCH)?;
            if !t.no_new_privs && !t.caps.has(CAP_SYS_ADMIN) {
                return Err(Errno::EACCES);
            }
            let at = u64::from_le_bytes(head[8..16].try_into().map_err(|_| Errno::EFAULT)?);
            read_bytes(mm.mem.as_mut(), at, len * Insn::SIZE)?
        };
        let insns: Vec<Insn> = insns
            .as_chunks::<8>()
            .0
            .iter()
            .map(|b| Insn::from_bytes(*b))
            .collect();
        let filter = Filter::new(&insns)?;
        // A listener (`seccomp_unotify(2)`) is not kept here.
        if listener {
            return Err(Errno::EINVAL);
        }
        let t = self.core.tasks.get(&tid).ok_or(Errno::ESRCH)?;
        let (pid, nnp) = (t.pid, t.no_new_privs);
        let old = match &t.seccomp {
            Seccomp::Off => Chain::EMPTY,
            Seccomp::Filter(c) => c.clone(),
            Seccomp::Strict => return Err(Errno::EINVAL),
        };
        let new = old.push(filter)?;
        let others: Vec<Tid> = self
            .procs
            .get(&pid)
            .map(|p| p.threads.iter().copied().filter(|&o| o != tid).collect())
            .unwrap_or_default();
        if tsync {
            // Every other thread's filters must be the caller's or older ones of them.
            for &o in &others {
                let fits = self.core.tasks.get(&o).is_none_or(|t| match &t.seccomp {
                    Seccomp::Off => true,
                    Seccomp::Filter(c) => c.is_ancestor_of(&old),
                    Seccomp::Strict => false,
                });
                if !fits {
                    return if flags & SECCOMP_FILTER_FLAG_TSYNC_ESRCH != 0 {
                        Err(Errno::ESRCH)
                    } else {
                        Ok(u64::from(o))
                    };
                }
            }
        }
        let synced = if tsync { others } else { Vec::new() };
        for o in synced.into_iter().chain([tid]) {
            if let Some(t) = self.core.tasks.get_mut(&o) {
                t.seccomp = Seccomp::Filter(new.clone());
                t.no_new_privs |= nnp;
            }
        }
        self.seccomp_on = true;
        Ok(0)
    }

    /// Writes every thread's mode and filters, each filter once however many threads share it.
    pub(crate) fn save_seccomp(&self, w: &mut Writer) {
        let held: Vec<(Tid, &Seccomp)> = self
            .core
            .tasks
            .iter()
            .filter(|(_, t)| !matches!(t.seccomp, Seccomp::Off))
            .map(|(tid, t)| (*tid, &t.seccomp))
            .collect();
        self.seccomp_on.save(w);
        (held.len() as u64).save(w);
        // Filters already written, by their chain's key: their index from 1 (0 is none).
        let mut saved: BTreeMap<usize, u64> = BTreeMap::new();
        for (tid, s) in held {
            tid.save(w);
            let Seccomp::Filter(chain) = s else {
                0u8.save(w);
                continue;
            };
            1u8.save(w);
            // The filters not yet written, newest first, down to one written or none.
            let mut fresh = Vec::new();
            let mut c = chain.clone();
            while !c.is_empty() && !saved.contains_key(&c.key()) {
                fresh.push(c.clone());
                c = c.prev();
            }
            let base = if c.is_empty() { 0 } else { saved[&c.key()] };
            base.save(w);
            (fresh.len() as u64).save(w);
            for f in fresh.iter().rev() {
                let insns = f.filter().map_or(&[][..], Filter::insns);
                (insns.len() as u64).save(w);
                for i in insns {
                    w.bytes(&i.to_bytes());
                }
                let next = saved.len() as u64 + 1;
                saved.insert(f.key(), next);
            }
        }
    }

    /// Reads what [`Kernel::save_seccomp`] wrote, as untrusted bytes: every program is checked
    /// again and every chain is held to its length.
    pub(crate) fn load_seccomp(&mut self, r: &mut Reader<'_>) -> Result<(), CkptError> {
        let bad = |what: &str| CkptError(format!("seccomp: {what}"));
        // The saved word is not believed: the check is on whenever a thread has a mode.
        let saved_on: bool = Ckpt::load(r)?;
        let held = u64::load(r)?;
        let mut chains: Vec<Chain> = Vec::new();
        let mut last: Option<Tid> = None;
        for _ in 0..held {
            let tid: Tid = Ckpt::load(r)?;
            if last.is_some_and(|l| l >= tid) {
                return Err(bad("a thread named twice, or out of order"));
            }
            last = Some(tid);
            let s = match u8::load(r)? {
                0 => Seccomp::Strict,
                1 => {
                    let base = u64::load(r)?;
                    let mut c = match base {
                        0 => Chain::EMPTY,
                        n => usize::try_from(n - 1)
                            .ok()
                            .and_then(|i| chains.get(i))
                            .cloned()
                            .ok_or_else(|| bad("a filter that is not there"))?,
                    };
                    for _ in 0..u64::load(r)? {
                        let n = u64::load(r)?;
                        if n == 0 || n > BPF_MAXINSNS as u64 {
                            return Err(bad("a program's length"));
                        }
                        let mut insns = Vec::with_capacity(n as usize);
                        for _ in 0..n {
                            let b: [u8; 8] =
                                r.bytes()?.try_into().map_err(|_| bad("an instruction"))?;
                            insns.push(Insn::from_bytes(b));
                        }
                        let f =
                            Filter::new(&insns).map_err(|_| bad("a program seccomp refuses"))?;
                        c = c.push(f).map_err(|_| bad("filters past their length"))?;
                        chains.push(c.clone());
                    }
                    if c.is_empty() {
                        return Err(bad("a filter mode with no filter"));
                    }
                    Seccomp::Filter(c)
                }
                _ => return Err(bad("a mode")),
            };
            let t = self
                .core
                .tasks
                .get_mut(&tid)
                .ok_or_else(|| bad("a thread that is not there"))?;
            t.seccomp = s;
        }
        self.seccomp_on = saved_on || held > 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use wasmshim_kernel::checkpoint::{Ckpt, Reader, Writer};
    use wasmshim_linux_seccomp::{Chain, Filter, Insn};

    use super::Seccomp;
    use crate::checkpoint::tests::{machine, restored, saved};
    use crate::kernel::Tid;

    fn ret(k: u32) -> Insn {
        Insn {
            code: 0x06,
            jt: 0,
            jf: 0,
            k,
        }
    }

    /// Each thread's mode and filters come back, filters shared as they were; programs are
    /// checked again, and what is wrong is refused in words.
    #[test]
    fn filters_round_trip_shared_and_are_checked_on_load() {
        let mut k = machine();
        let tids: Vec<Tid> = k.core.tasks.keys().copied().collect();
        let base = Chain::EMPTY
            .push(Filter::new(&[ret(0x7fff_0000)]).unwrap())
            .unwrap();
        let top = base
            .push(Filter::new(&[ret(0x0005_000d)]).unwrap())
            .unwrap();
        k.core.tasks.get_mut(&tids[0]).unwrap().seccomp = Seccomp::Filter(base);
        k.core.tasks.get_mut(&tids[1]).unwrap().seccomp = Seccomp::Filter(top);
        k.seccomp_on = true;
        let r = restored(&saved(&mut k)).unwrap();
        assert!(r.seccomp_on);
        let chain = |t: Tid| match &r.core.tasks[&t].seccomp {
            Seccomp::Filter(c) => c.clone(),
            other => panic!("{other:?}"),
        };
        let (a, b) = (chain(tids[0]), chain(tids[1]));
        assert_eq!((a.len(), b.len()), (1, 2));
        assert!(b.prev().same(&a), "the shared filter is one filter again");
        assert_eq!(b.filter().unwrap().insns()[0].k, 0x0005_000d);

        let bytes = |tid: Tid, base: u64, insn: [u8; 8]| -> Vec<u8> {
            let mut w = Writer::new();
            true.save(&mut w);
            1u64.save(&mut w);
            tid.save(&mut w);
            1u8.save(&mut w);
            base.save(&mut w);
            1u64.save(&mut w);
            1u64.save(&mut w);
            w.bytes(&insn);
            w.into_bytes()
        };
        let allow = ret(0x7fff_0000).to_bytes();
        let mut k = machine();
        assert!(
            k.load_seccomp(&mut Reader::new(&bytes(tids[0], 0, allow)))
                .is_ok()
        );
        for (b, what) in [
            (bytes(tids[0], 0, [0x20, 0, 0, 0, 64, 0, 0, 0]), "refuses"),
            (bytes(tids[0], 5, allow), "not there"),
            (bytes(999, 0, allow), "not there"),
        ] {
            let e = k.load_seccomp(&mut Reader::new(&b)).err().unwrap();
            assert!(e.to_string().contains(what), "{e}");
        }
    }

    /// The check at a system call's entry is on whenever a restored thread has a mode, whatever
    /// the bytes say; a thread named twice, and a filter mode with no filter, are refused.
    #[test]
    fn a_restored_mode_is_asked() {
        let mut k = machine();
        let tids: Vec<Tid> = k.core.tasks.keys().copied().collect();
        let one = |w: &mut Writer, tid: Tid, filters: u64| {
            tid.save(w);
            1u8.save(w);
            0u64.save(w);
            filters.save(w);
            for _ in 0..filters {
                1u64.save(w);
                w.bytes(&ret(0x0005_000d).to_bytes());
            }
        };
        let mut w = Writer::new();
        false.save(&mut w);
        1u64.save(&mut w);
        one(&mut w, tids[0], 1);
        k.load_seccomp(&mut Reader::new(&w.into_bytes())).unwrap();
        assert!(k.seccomp_on, "a thread has filters");

        for (count, filters, what) in [(2, 1, "twice"), (1, 0, "no filter")] {
            let mut w = Writer::new();
            true.save(&mut w);
            (count as u64).save(&mut w);
            for _ in 0..count {
                one(&mut w, tids[0], filters);
            }
            let mut k = machine();
            let e = k
                .load_seccomp(&mut Reader::new(&w.into_bytes()))
                .err()
                .unwrap();
            assert!(e.to_string().contains(what), "{e}");
        }
    }
}
