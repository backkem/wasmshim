//! Programs attached to cgroups (`BPF_PROG_ATTACH`, `BPF_PROG_DETACH`, `BPF_PROG_QUERY`), and
//! running them where a call asks ([`Bpf::run_hook`]).
//!
//! The rules are the uapi `linux/bpf.h`'s comment on the attach flags:
//!
//! * With no flag, one program, and no program in the groups below; with
//!   `BPF_F_ALLOW_OVERRIDE`, one program, which a group below may put its own in place of;
//!   with `BPF_F_ALLOW_MULTI`, up to [`MAX_PROGS`] programs, run first to last, and those of the
//!   groups below run before them. Another program attached with no flag or with
//!   `BPF_F_ALLOW_OVERRIDE` takes the place of the one there; the flags of a group that has
//!   programs must be given again as they are (`EPERM` otherwise). `BPF_F_REPLACE` with
//!   `BPF_F_ALLOW_MULTI` puts the program in the place of the one `replace_bpf_fd` names.
//! * What runs for a group (its effective programs), from it up to the root: a group's own,
//!   if it is the first with programs on the way up or its programs allow more; every program
//!   runs, whatever the ones before answered.
//!
//! The personality says which group a descriptor is and what its ancestors are
//! ([`Env::cgroup`]): a group is a number here, and its chain is given at each call.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;

use crate::attr::Attr;
use crate::ctx::Context;
use crate::vm::{RunEnv, Task};
use crate::{Body, Bpf, Env, Obj, ObjId, Outcome, ProgType, attach};

/// `BPF_F_ALLOW_OVERRIDE`.
pub const F_ALLOW_OVERRIDE: u32 = 1;
/// `BPF_F_ALLOW_MULTI`.
pub const F_ALLOW_MULTI: u32 = 2;
/// `BPF_F_REPLACE`.
pub const F_REPLACE: u32 = 4;
/// `BPF_F_QUERY_EFFECTIVE`.
pub const F_QUERY_EFFECTIVE: u32 = 1;
/// The most programs one group keeps for one attach type (gk: Linux's `BPF_CGROUP_MAX_PROGS`).
pub const MAX_PROGS: usize = 64;
/// The most groups a chain may name: deeper than any hierarchy is let grow.
const MAX_DEPTH: usize = 4096;

/// One program attached to a group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attached {
    pub(crate) prog: ObjId,
    /// Its fault was said in the log: once for each attachment.
    pub(crate) faulted: bool,
}

/// A group's programs of one attach type: never empty while kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Level {
    /// `BPF_F_ALLOW_OVERRIDE` or `BPF_F_ALLOW_MULTI`, or neither.
    pub(crate) flags: u32,
    pub(crate) progs: Vec<Attached>,
}

/// What the programs at a hook decided ([`Bpf::run_hook`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hooked {
    /// 0 to let the call go on, or a negative errno to refuse it with: `-EPERM` for a program
    /// that answered 0 or faulted, or what a program set (`bpf_set_retval`, `retval`).
    pub retval: i32,
    /// A program faulted: the context is as it was before the first ran.
    pub faulted: bool,
    /// The ring buffers whose readers are to be woken.
    pub wake: Vec<ObjId>,
}

impl Bpf {
    /// The attach types (bits by Linux's number) a program is attached for anywhere, and
    /// would run: what a hook tests before anything else.
    pub fn attached(&self) -> u64 {
        self.attached
    }

    /// Recounts [`Bpf::attached`].
    pub(crate) fn recount_attached(&mut self) {
        self.attached = self
            .cgroups
            .keys()
            .filter(|(_, t)| attach::runs(*t))
            .fold(0, |m, (_, t)| m | 1u64 << (t & 63));
    }

    /// A group is gone (`rmdir`): its programs are detached.
    pub fn group_gone(&mut self, group: u64) {
        let gone: Vec<(u64, u32)> = self
            .cgroups
            .range((group, 0)..=(group, u32::MAX))
            .map(|(k, _)| *k)
            .collect();
        for k in gone {
            if let Some(l) = self.cgroups.remove(&k) {
                for a in l.progs {
                    self.release(a.prog);
                }
            }
        }
        self.recount_attached();
    }

    /// The groups that have programs attached, each once, in order.
    pub fn attached_groups(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.cgroups.keys().map(|(g, _)| *g).collect();
        v.dedup();
        v
    }

    /// The effective programs of `attach_type` for the group whose chain (the group, then each
    /// ancestor up to the root) is `chain`, in the order they run.
    pub(crate) fn effective(&self, chain: &[u64], attach_type: u32) -> Vec<(u64, ObjId)> {
        let mut out = Vec::new();
        for &g in chain {
            if let Some(l) = self.cgroups.get(&(g, attach_type))
                && (out.is_empty() || l.flags & F_ALLOW_MULTI != 0)
            {
                out.extend(l.progs.iter().map(|a| (g, a.prog)));
            }
        }
        out
    }

    /// Runs the effective programs of `attach_type` for the group whose chain is `chain` on
    /// `ctx`, one after another, each seeing what the one before left: what they decided.
    /// `retval` is the call's own answer so far (0, or the kernel's error for `getsockopt`).
    /// A program that answers 0 makes the answer `-EPERM` unless it is already an error; one
    /// that answers what its hook does not take (other than 0 or 1; a bind program's 2 and 3
    /// are 0 and 1, and a receive program's only answer is 1), or faults, ends the runs: the call is refused (`-EPERM`)
    /// and `ctx` is put back as it was. The first fault of each attachment is said in the log
    /// ([`Bpf::take_notes`]).
    pub fn run_hook(
        &mut self,
        chain: &[u64],
        attach_type: u32,
        ctx: &mut Context,
        task: Task,
        env: &mut dyn RunEnv,
    ) -> Hooked {
        let progs = self.effective(chain, attach_type);
        let before = ctx.clone();
        let mut retval = match ctx {
            Context::Sockopt(o) => o.retval,
            _ => 0,
        };
        let mut wake: Vec<ObjId> = Vec::new();
        for (g, prog) in progs {
            let why = match self.run_with(prog, ctx, task, env, retval) {
                Ok(Ok(ran)) => {
                    for w in ran.wake {
                        if !wake.contains(&w) {
                            wake.push(w);
                        }
                    }
                    retval = ran.retval;
                    match ran.ret {
                        r if !answers(attach_type, r) => {
                            (None, format!("answered {r}, which its hook does not take"))
                        }
                        r if r & 1 == 1 => continue,
                        _ => {
                            if retval >= 0 {
                                retval = -(Errno::EPERM.0 as i32);
                            }
                            if let Context::Sockopt(o) = ctx {
                                o.retval = retval;
                            }
                            continue;
                        }
                    }
                }
                Ok(Err(f)) => (Some(f.insn), f.why.to_string()),
                Err(e) => (None, format!("could not run ({e:?})")),
            };
            self.fault_note(g, attach_type, prog, why);
            *ctx = before;
            return Hooked {
                retval: -(Errno::EPERM.0 as i32),
                faulted: true,
                wake,
            };
        }
        Hooked {
            retval,
            faulted: false,
            wake,
        }
    }

    /// Says a fault of `prog` attached to `group` in the log, if this attachment's first.
    fn fault_note(
        &mut self,
        group: u64,
        attach_type: u32,
        prog: ObjId,
        why: (Option<u32>, String),
    ) {
        let Some(a) = self
            .cgroups
            .get_mut(&(group, attach_type))
            .and_then(|l| l.progs.iter_mut().find(|a| a.prog == prog))
        else {
            return;
        };
        if a.faulted {
            return;
        }
        a.faulted = true;
        let (name, id) = match self.objs.get(&prog) {
            Some(Obj {
                id,
                body: Body::Prog(p),
                ..
            }) => (String::from_utf8_lossy(&p.name).into_owned(), *id),
            _ => (String::new(), 0),
        };
        let at = why
            .0
            .map_or(String::new(), |i| format!(" at instruction {i}"));
        self.note(format!(
            "bpf: program {name} (id {id}) attached for type {attach_type} faulted{at}: {}; the \
             call is refused",
            why.1
        ));
    }

    /// The ring buffers the effective programs of `attach_type` for `chain` use, each once, with
    /// the size of its memory: what must be reachable through the [`RunEnv`] of
    /// [`Bpf::run_hook`].
    pub fn hook_rings(&self, chain: &[u64], attach_type: u32) -> Vec<(ObjId, u64)> {
        let mut out: Vec<(ObjId, u64)> = Vec::new();
        for (_, prog) in self.effective(chain, attach_type) {
            let Some(Obj {
                body: Body::Prog(p),
                ..
            }) = self.objs.get(&prog)
            else {
                continue;
            };
            for m in &p.maps {
                if let Some(bytes) = self.ring_bytes(*m)
                    && !out.iter().any(|(o, _)| o == m)
                {
                    out.push((*m, bytes));
                }
            }
        }
        out
    }

    /// The chain of the group behind descriptor `fd`, checked: not empty, at most
    /// [`MAX_DEPTH`] long.
    fn chain_of(env: &mut dyn Env, fd: u32) -> Result<Vec<u64>, Errno> {
        let chain = env.cgroup(fd)?;
        if chain.is_empty() || chain.len() > MAX_DEPTH {
            return Err(Errno::EBADF);
        }
        Ok(chain)
    }

    /// `BPF_PROG_ATTACH` to a cgroup.
    pub(crate) fn prog_attach(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(32)?;
        let (target, prog_fd, attach_type, flags) = (a.u32(0), a.u32(4), a.u32(8), a.u32(12));
        let replace_fd = a.u32(16);
        // Ordering by another program (`relative_fd`, `expected_revision`) is not a cgroup's
        // (gk).
        if flags & !(F_ALLOW_OVERRIDE | F_ALLOW_MULTI | F_REPLACE) != 0
            || a.u32(20) != 0
            || a.u64(24) != 0
            || flags & (F_ALLOW_OVERRIDE | F_ALLOW_MULTI) == F_ALLOW_OVERRIDE | F_ALLOW_MULTI
            || (flags & F_REPLACE != 0 && flags & F_ALLOW_MULTI == 0)
        {
            return Err(Errno::EINVAL);
        }
        // No capability is asked: whoever holds the program's descriptor and the group's may
        // (Linux 6.12 seen).
        let prog = self.prog_of(env, prog_fd)?;
        self.admit_cgroup(prog, attach_type)?;
        let chain = Self::chain_of(env, target)?;
        let group = chain[0];
        // The nearest group above with programs of the type says whether a group below may.
        if let Some(l) = chain[1..]
            .iter()
            .find_map(|g| self.cgroups.get(&(*g, attach_type)))
            && l.flags & (F_ALLOW_OVERRIDE | F_ALLOW_MULTI) == 0
        {
            return Err(Errno::EPERM);
        }
        let kept = flags & (F_ALLOW_OVERRIDE | F_ALLOW_MULTI);
        let replaced = if flags & F_REPLACE != 0 {
            let r = self.prog_of(env, replace_fd)?;
            Some(r)
        } else {
            None
        };
        let key = (group, attach_type);
        if let Some(l) = self.cgroups.get(&key)
            && l.flags != kept
        {
            return Err(Errno::EPERM);
        }
        let mut level = self.cgroups.remove(&key).unwrap_or(Level {
            flags: kept,
            progs: Vec::new(),
        });
        let out = Self::place(&mut level, prog, kept, replaced);
        let freed = match out {
            Ok(freed) => freed,
            Err(e) => {
                if !level.progs.is_empty() {
                    self.cgroups.insert(key, level);
                }
                return Err(e);
            }
        };
        self.hold(prog);
        self.cgroups.insert(key, level);
        if let Some(old) = freed {
            self.release(old);
        }
        self.recount_attached();
        if !attach::runs(attach_type) {
            self.note_never_run(attach_type);
        }
        Ok(Outcome::Value(0))
    }

    /// Puts `prog` in `level`: the program it takes the place of, if any.
    fn place(
        level: &mut Level,
        prog: ObjId,
        kept: u32,
        replaced: Option<ObjId>,
    ) -> Result<Option<ObjId>, Errno> {
        let new = Attached {
            prog,
            faulted: false,
        };
        if kept & F_ALLOW_MULTI == 0 {
            let old = level.progs.pop().map(|a| a.prog);
            level.progs = alloc::vec![new];
            return Ok(old);
        }
        let at = match replaced {
            Some(r) => Some(
                level
                    .progs
                    .iter()
                    .position(|a| a.prog == r)
                    .ok_or(Errno::ENOENT)?,
            ),
            None => None,
        };
        if level
            .progs
            .iter()
            .enumerate()
            .any(|(i, a)| a.prog == prog && Some(i) != at)
        {
            return Err(Errno::EEXIST);
        }
        match at {
            Some(i) => {
                let old = core::mem::replace(&mut level.progs[i], new);
                Ok(Some(old.prog))
            }
            None => {
                if level.progs.len() >= MAX_PROGS {
                    return Err(Errno::E2BIG);
                }
                level.progs.push(new);
                Ok(None)
            }
        }
    }

    /// Whether `prog` may be attached for `attach_type` here: the one attach place's answer,
    /// and the attach type it was loaded for.
    pub(crate) fn admit_cgroup(&self, prog: ObjId, attach_type: u32) -> Result<(), Errno> {
        let ty = self.prog_type(prog);
        attach::admit(&attach::Point::Cgroup(attach_type), ty)?;
        // Socket, address and option programs are checked at load for one attach type, and
        // are attached for it alone (gk).
        if matches!(
            ty,
            Some(ProgType::CgroupSock | ProgType::CgroupSockAddr | ProgType::CgroupSockopt)
        ) && self.expected_attach(prog) != Some(attach_type)
        {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }

    /// The attach type `prog` was loaded for.
    pub(crate) fn expected_attach(&self, prog: ObjId) -> Option<u32> {
        match self.objs.get(&prog) {
            Some(Obj {
                body: Body::Prog(p),
                ..
            }) => Some(p.expected_attach),
            _ => None,
        }
    }

    /// Says, the first time since boot for each attach type, that a program attached for it
    /// never runs.
    fn note_never_run(&mut self, attach_type: u32) {
        let bit = 1u64 << (attach_type & 63);
        if self.noted_attach & bit != 0 {
            return;
        }
        self.noted_attach |= bit;
        let what = match attach_type {
            0 => "a cgroup skb program (ingress); no packet passes through this kernel",
            1 => "a cgroup skb program (egress); no packet passes through this kernel",
            _ => "a sock_ops program; no TCP segment is made in this kernel",
        };
        self.note(format!("bpf: {what}, so it is attached and never runs"));
    }

    /// `BPF_PROG_DETACH` from a cgroup: the program `attach_bpf_fd` names; when it names
    /// none, the group's one program if it allows no others, and `EINVAL` if it does (Linux
    /// 6.12 seen). As attaching, it needs no capability: the program's descriptor and the
    /// group's are what it takes (seen).
    pub(crate) fn prog_detach(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(32)?;
        let (target, prog_fd, attach_type) = (a.u32(0), a.u32(4), a.u32(8));
        let Some(ptype) = attach::cgroup_prog_type(attach_type) else {
            return Err(Errno::EINVAL);
        };
        let chain = Self::chain_of(env, target)?;
        let key = (chain[0], attach_type);
        let prog = self
            .prog_of(env, prog_fd)
            .ok()
            .filter(|p| self.prog_type(*p) == Some(ptype));
        let level = self.cgroups.get_mut(&key).ok_or(Errno::ENOENT)?;
        let at = match prog {
            Some(p) => level.progs.iter().position(|a| a.prog == p),
            None if level.flags & F_ALLOW_MULTI == 0 => Some(0),
            None => return Err(Errno::EINVAL),
        }
        .ok_or(Errno::ENOENT)?;
        let gone = level.progs.remove(at).prog;
        if level.progs.is_empty() {
            self.cgroups.remove(&key);
        }
        self.release(gone);
        self.recount_attached();
        Ok(Outcome::Value(0))
    }

    /// `BPF_PROG_QUERY` of a cgroup: its flags and programs' ids, or its effective programs'.
    pub(crate) fn prog_query(
        &mut self,
        a: &Attr,
        uattr: u64,
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        a.fields_end(64)?;
        let (target, attach_type, qflags) = (a.u32(0), a.u32(4), a.u32(8));
        let (ids_at, cap, flags_at) = (a.u64(16), a.u32(24), a.u64(32));
        if !env.caller().net_admin {
            return Err(Errno::EPERM);
        }
        let effective = qflags & F_QUERY_EFFECTIVE != 0;
        if qflags & !F_QUERY_EFFECTIVE != 0
            || attach::cgroup_prog_type(attach_type).is_none()
            || (effective && flags_at != 0)
        {
            return Err(Errno::EINVAL);
        }
        let chain = Self::chain_of(env, target)?;
        let (flags, progs): (u32, Vec<(ObjId, u32)>) = if effective {
            let p = self.effective(&chain, attach_type);
            (0, p.into_iter().map(|(_, p)| (p, 0)).collect())
        } else {
            match self.cgroups.get(&(chain[0], attach_type)) {
                Some(l) => (l.flags, l.progs.iter().map(|a| (a.prog, l.flags)).collect()),
                None => (0, Vec::new()),
            }
        };
        let n = progs.len() as u32;
        env.write(uattr.wrapping_add(12), &flags.to_le_bytes())?;
        env.write(uattr.wrapping_add(24), &n.to_le_bytes())?;
        if ids_at == 0 || cap == 0 || n == 0 {
            return Ok(Outcome::Value(0));
        }
        let shown = progs.len().min(cap as usize);
        let mut ids = Vec::with_capacity(shown * 4);
        let mut pflags = Vec::with_capacity(shown * 4);
        for (p, f) in &progs[..shown] {
            ids.extend_from_slice(&self.id_of(*p).unwrap_or(0).to_le_bytes());
            pflags.extend_from_slice(&f.to_le_bytes());
        }
        env.write(ids_at, &ids)?;
        if flags_at != 0 {
            env.write(flags_at, &pflags)?;
        }
        if cap < n {
            return Err(Errno::ENOSPC);
        }
        Ok(Outcome::Value(0))
    }
}

/// Whether a program attached for `attach_type` may answer `r`. A bind program's second bit
/// asks the kernel not to check the capability to bind a low port; a receive program may only
/// let the call go on; every other answers 0 or 1 (gk: what Linux's verifier takes at load).
fn answers(attach_type: u32, r: u64) -> bool {
    match attach_type {
        attach::INET4_BIND | attach::INET6_BIND => r <= 3,
        attach::UDP4_RECVMSG | attach::UDP6_RECVMSG => r == 1,
        _ => r <= 1,
    }
}
