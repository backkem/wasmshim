//! seccomp's filter machine (seccomp(2)): a classic BPF program checked as Linux checks one
//! before taking it ([`Filter::new`]), run on a system call's `seccomp_data` ([`Data`]), and
//! the answers of a thread's filters combined into one action ([`Chain::run`], [`Action`]).
//!
//! The crate knows nothing of processes, threads or memory. A Linux personality reads the
//! guest's program, makes a [`Filter`] of it, adds it to a thread's [`Chain`] (which `fork`
//! and `clone` share by cloning, as Linux shares its filters), runs the chain before each
//! system call, and carries out the [`Action`]. Strict mode is the personality's: four system
//! call numbers.
//!
//! What is Linux's here:
//!
//! - A program is 1 to `BPF_MAXINSNS` (4096) instructions, of the opcodes seccomp takes: loads
//!   of `seccomp_data`'s aligned words, immediates and scratch memory, stores, the ALU
//!   operations but `MOD` (and division by a constant 0 or a shift by 32 or more refused),
//!   jumps that stay within the program, and returns; memory is never read before every path
//!   to the read has written it; the last instruction returns. Anything else is `EINVAL`.
//! - A thread's filters, each counted with 4 more instructions, total at most
//!   `MAX_INSNS_PER_PATH` (32768) instructions: past it, `ENOMEM`.
//! - Every filter runs, newest first; the answer is the one whose action (its high 16 bits) is
//!   lowest as a signed number, the newest of equals. At run time a division by an `X` of 0
//!   returns 0 (`SECCOMP_RET_KILL_THREAD`), and a shift by `X` shifts by its low five bits.
//!
//! The chain remembers, for each AArch64 system call number below [`CACHED_NRS`], whether
//! every filter allows it without looking at its arguments or its address, and then runs none:
//! the answer is the same, found sooner.
//!
//! Nothing here panics on any program or any `seccomp_data`, and a run takes at most as many
//! steps as the program has instructions (jumps only go forward).
//!
//! Written from seccomp(2), the kernel's `Documentation/userspace-api/seccomp_filter.rst` and
//! `Documentation/networking/filter.rst`, and `<linux/seccomp.h>`, `<linux/filter.h>` and
//! `<linux/bpf_common.h>`.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::seccomp::{
    AUDIT_ARCH_AARCH64, BPF_MAXINSNS, BPF_MEMWORDS, MAX_INSNS_PER_PATH, SECCOMP_DATA_SIZE,
    SECCOMP_RET_ACTION_FULL, SECCOMP_RET_ALLOW, SECCOMP_RET_DATA, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS, SECCOMP_RET_KILL_THREAD, SECCOMP_RET_LOG, SECCOMP_RET_TRACE,
    SECCOMP_RET_TRAP, SECCOMP_RET_USER_NOTIF,
};

/// One classic BPF instruction (`struct sock_filter`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Insn {
    /// The opcode.
    pub code: u16,
    /// A conditional jump's offset when true.
    pub jt: u8,
    /// A conditional jump's offset when false.
    pub jf: u8,
    /// The constant.
    pub k: u32,
}

impl Insn {
    /// An instruction's size in memory.
    pub const SIZE: usize = 8;

    /// An instruction from its 8 bytes in memory (little-endian).
    pub fn from_bytes(b: [u8; 8]) -> Self {
        Self {
            code: u16::from_le_bytes([b[0], b[1]]),
            jt: b[2],
            jf: b[3],
            k: u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        }
    }

    /// Its 8 bytes in memory.
    pub fn to_bytes(self) -> [u8; 8] {
        let [c0, c1] = self.code.to_le_bytes();
        let [k0, k1, k2, k3] = self.k.to_le_bytes();
        [c0, c1, self.jt, self.jf, k0, k1, k2, k3]
    }
}

/// What a filter sees of a system call (`struct seccomp_data`, 64 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Data {
    /// The system call's number.
    pub nr: i32,
    /// The calling convention's `AUDIT_ARCH_*` value.
    pub arch: u32,
    /// The address of the instruction after the call.
    pub ip: u64,
    /// The six arguments.
    pub args: [u64; 6],
}

impl Data {
    /// The 32-bit word at byte `off` (a multiple of 4 below 64), little-endian.
    fn word(&self, off: u32) -> u32 {
        let half = |v: u64| {
            if off.is_multiple_of(8) {
                v as u32
            } else {
                (v >> 32) as u32
            }
        };
        match off / 8 {
            0 if off == 0 => self.nr as u32,
            0 => self.arch,
            1 => half(self.ip),
            n => self.args.get(n as usize - 2).map_or(0, |&a| half(a)),
        }
    }
}

// Opcodes (`<linux/bpf_common.h>`): class, size, mode, operation and source.
const LD: u16 = 0x00;
const LDX: u16 = 0x01;
const ST: u16 = 0x02;
const STX: u16 = 0x03;
const ALU: u16 = 0x04;
const JMP: u16 = 0x05;
const RET: u16 = 0x06;
const MISC: u16 = 0x07;
const W: u16 = 0x00;
const IMM: u16 = 0x00;
const ABS: u16 = 0x20;
const MEM: u16 = 0x60;
const LEN: u16 = 0x80;
const K: u16 = 0x00;
const X: u16 = 0x08;
const A: u16 = 0x10;
const ADD: u16 = 0x00;
const SUB: u16 = 0x10;
const MUL: u16 = 0x20;
const DIV: u16 = 0x30;
const OR: u16 = 0x40;
const AND: u16 = 0x50;
const LSH: u16 = 0x60;
const RSH: u16 = 0x70;
const NEG: u16 = 0x80;
const XOR: u16 = 0xa0;
const JA: u16 = 0x00;
const JEQ: u16 = 0x10;
const JGT: u16 = 0x20;
const JGE: u16 = 0x30;
const JSET: u16 = 0x40;
const TAX: u16 = 0x00;
const TXA: u16 = 0x80;

/// What a checked instruction is to the machine.
#[derive(Clone, Copy, Debug)]
enum Op {
    LdData(u32),
    LdImm(u32),
    LdxImm(u32),
    LdMem(usize),
    LdxMem(usize),
    St(usize),
    Stx(usize),
    Alu(u16, bool, u32),
    Neg,
    Ja(u32),
    Jmp(u16, bool, u32, u8, u8),
    RetK(u32),
    RetA,
    Tax,
    Txa,
}

/// One instruction as seccomp takes it, or `None` (`EINVAL`): its opcode in seccomp's list
/// and its constant within bounds (a jump's target is checked with the program's length).
fn decode(i: Insn) -> Option<Op> {
    let mem = |k: u32| (k as usize) < BPF_MEMWORDS;
    let op = match i.code {
        c if c == LD | W | ABS => {
            if i.k >= SECCOMP_DATA_SIZE || !i.k.is_multiple_of(4) {
                return None;
            }
            Op::LdData(i.k)
        }
        c if c == LD | W | LEN => Op::LdImm(SECCOMP_DATA_SIZE),
        c if c == LDX | W | LEN => Op::LdxImm(SECCOMP_DATA_SIZE),
        c if c == LD | IMM => Op::LdImm(i.k),
        c if c == LDX | IMM => Op::LdxImm(i.k),
        c if c == LD | MEM && mem(i.k) => Op::LdMem(i.k as usize),
        c if c == LDX | MEM && mem(i.k) => Op::LdxMem(i.k as usize),
        c if c == ST && mem(i.k) => Op::St(i.k as usize),
        c if c == STX && mem(i.k) => Op::Stx(i.k as usize),
        c if c == ALU | NEG => Op::Neg,
        c if c & 0x07 == ALU => {
            let (op, src) = (c & 0xf0, c & X != 0);
            if c & !0xf8 != ALU || ![ADD, SUB, MUL, DIV, OR, AND, LSH, RSH, XOR].contains(&op) {
                return None;
            }
            if !src && ((op == DIV && i.k == 0) || ((op == LSH || op == RSH) && i.k >= 32)) {
                return None;
            }
            Op::Alu(op, src, i.k)
        }
        c if c == JMP | JA => Op::Ja(i.k),
        c if c & 0x07 == JMP => {
            let (op, src) = (c & 0xf0, c & X != 0);
            if c & !0xf8 != JMP || ![JEQ, JGT, JGE, JSET].contains(&op) {
                return None;
            }
            Op::Jmp(op, src, i.k, i.jt, i.jf)
        }
        c if c == RET | K => Op::RetK(i.k),
        c if c == RET | A => Op::RetA,
        c if c == MISC | TAX => Op::Tax,
        c if c == MISC | TXA => Op::Txa,
        _ => return None,
    };
    Some(op)
}

/// A program seccomp took: checked, and ready to run.
#[derive(Debug)]
pub struct Filter {
    insns: Box<[Insn]>,
    ops: Box<[Op]>,
}

impl Filter {
    /// Checks `insns` as `seccomp(SECCOMP_SET_MODE_FILTER)` does before taking a program:
    /// `EINVAL` for an empty or too long program, an instruction seccomp does not take, a
    /// constant out of bounds, a jump out of the program, scratch memory read before it is
    /// written on every path, or a last instruction that does not return.
    pub fn new(insns: &[Insn]) -> Result<Self, Errno> {
        let len = insns.len();
        if len == 0 || len > BPF_MAXINSNS {
            return Err(Errno::EINVAL);
        }
        let mut ops = Vec::with_capacity(len);
        for (pc, &i) in insns.iter().enumerate() {
            let op = decode(i).ok_or(Errno::EINVAL)?;
            let rest = len - pc - 1;
            let fits = match op {
                Op::Ja(k) => (k as usize) < rest,
                Op::Jmp(_, _, _, jt, jf) => usize::from(jt) < rest && usize::from(jf) < rest,
                _ => true,
            };
            if !fits {
                return Err(Errno::EINVAL);
            }
            ops.push(op);
        }
        if !matches!(ops.last(), Some(Op::RetK(_) | Op::RetA)) || !memory_written(&ops) {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            insns: insns.into(),
            ops: ops.into_boxed_slice(),
        })
    }

    /// The program as it was given.
    pub fn insns(&self) -> &[Insn] {
        &self.insns
    }

    /// Its value for `d` (`SECCOMP_RET_*` and data).
    pub fn run(&self, d: &Data) -> u32 {
        self.exec(|off| Some(d.word(off)))
            .unwrap_or(SECCOMP_RET_KILL_THREAD)
    }

    /// Runs the program; `load` gives a word of `seccomp_data`, or `None` to stop (the answer
    /// then depends on what was not given).
    fn exec(&self, load: impl Fn(u32) -> Option<u32>) -> Option<u32> {
        let (mut a, mut x, mut m) = (0u32, 0u32, [0u32; BPF_MEMWORDS]);
        let mut pc = 0usize;
        loop {
            let op = *self.ops.get(pc)?;
            pc += 1;
            match op {
                Op::LdData(off) => a = load(off)?,
                Op::LdImm(k) => a = k,
                Op::LdxImm(k) => x = k,
                Op::LdMem(i) => a = *m.get(i)?,
                Op::LdxMem(i) => x = *m.get(i)?,
                Op::St(i) => *m.get_mut(i)? = a,
                Op::Stx(i) => *m.get_mut(i)? = x,
                Op::Alu(op, src, k) => {
                    let v = if src { x } else { k };
                    a = match op {
                        ADD => a.wrapping_add(v),
                        SUB => a.wrapping_sub(v),
                        MUL => a.wrapping_mul(v),
                        DIV if v == 0 => return Some(0),
                        DIV => a / v,
                        OR => a | v,
                        AND => a & v,
                        LSH => a << (v & 31),
                        RSH => a >> (v & 31),
                        _ => a ^ v,
                    };
                }
                Op::Neg => a = a.wrapping_neg(),
                Op::Ja(k) => pc = pc.checked_add(k as usize)?,
                Op::Jmp(op, src, k, jt, jf) => {
                    let v = if src { x } else { k };
                    let taken = match op {
                        JEQ => a == v,
                        JGT => a > v,
                        JGE => a >= v,
                        _ => a & v != 0,
                    };
                    pc += usize::from(if taken { jt } else { jf });
                }
                Op::RetK(k) => return Some(k),
                Op::RetA => return Some(a),
                Op::Tax => x = a,
                Op::Txa => a = x,
            }
        }
    }

    /// Whether the program allows system call `nr` of AArch64 whatever its arguments and
    /// address.
    fn allows_always(&self, nr: u32) -> bool {
        let r = self.exec(|off| match off {
            0 => Some(nr),
            4 => Some(AUDIT_ARCH_AARCH64),
            _ => None,
        });
        r.is_some_and(|v| v & SECCOMP_RET_ACTION_FULL == SECCOMP_RET_ALLOW)
    }
}

/// Whether every read of scratch memory follows a write of that word on every path to it.
fn memory_written(ops: &[Op]) -> bool {
    // What is written on every path that reaches each instruction; jumps only go forward.
    let mut reach = alloc::vec![u16::MAX; ops.len()];
    let mut valid = 0u16;
    for (pc, &op) in ops.iter().enumerate() {
        valid &= reach[pc];
        let bit = |i: usize| 1u16 << i;
        match op {
            Op::St(i) | Op::Stx(i) => valid |= bit(i),
            Op::LdMem(i) | Op::LdxMem(i) if valid & bit(i) == 0 => return false,
            Op::Ja(k) => {
                if let Some(t) = reach.get_mut(pc + 1 + k as usize) {
                    *t &= valid;
                }
                valid = u16::MAX;
            }
            Op::Jmp(_, _, _, jt, jf) => {
                for off in [jt, jf] {
                    if let Some(t) = reach.get_mut(pc + 1 + usize::from(off)) {
                        *t &= valid;
                    }
                }
                valid = u16::MAX;
            }
            Op::RetK(_) | Op::RetA => valid = u16::MAX,
            _ => {}
        }
    }
    true
}

/// The system call numbers below this one are remembered by a [`Chain`] when every filter
/// allows them whatever their arguments.
pub const CACHED_NRS: u32 = 512;

const CACHE_WORDS: usize = CACHED_NRS as usize / 64;

struct Node {
    filter: Filter,
    prev: Chain,
    count: u32,
    path: usize,
    always: [u64; CACHE_WORDS],
}

/// A thread's filters, newest first. Cloning shares them (a thread's filters are its
/// creator's, and a new one is added on top of what both share).
#[derive(Clone, Default)]
pub struct Chain(Option<Rc<Node>>);

/// Dropping a chain drops each filter it holds the last reference to in a loop, not by a
/// recursion as deep as the chain (up to 6554 filters of one instruction).
impl Drop for Chain {
    fn drop(&mut self) {
        let mut next = self.0.take();
        while let Some(node) = next {
            next = match Rc::try_unwrap(node) {
                Ok(mut node) => node.prev.0.take(),
                Err(_) => None,
            };
        }
    }
}

impl core::fmt::Debug for Chain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Chain")
            .field("filters", &self.len())
            .finish()
    }
}

impl Chain {
    /// No filter.
    pub const EMPTY: Self = Self(None);

    /// Whether there is no filter.
    pub fn is_empty(&self) -> bool {
        self.0.is_none()
    }

    /// How many filters there are (`Seccomp_filters` in `/proc/<pid>/status`).
    pub fn len(&self) -> u32 {
        self.0.as_ref().map_or(0, |n| n.count)
    }

    /// The newest filter, if any.
    pub fn filter(&self) -> Option<&Filter> {
        self.0.as_ref().map(|n| &n.filter)
    }

    /// The filters before the newest.
    pub fn prev(&self) -> Chain {
        self.0.as_ref().map_or(Chain::EMPTY, |n| n.prev.clone())
    }

    /// The same filters as `other`, shared (not equal by content).
    pub fn same(&self, other: &Chain) -> bool {
        match (&self.0, &other.0) {
            (None, None) => true,
            (Some(a), Some(b)) => Rc::ptr_eq(a, b),
            _ => false,
        }
    }

    /// A key that is equal for shared chains, for a checkpoint to write them once.
    pub fn key(&self) -> usize {
        self.0.as_ref().map_or(0, |n| Rc::as_ptr(n) as usize)
    }

    /// These filters with `filter` added on top, or `ENOMEM` past `MAX_INSNS_PER_PATH`.
    pub fn push(&self, filter: Filter) -> Result<Chain, Errno> {
        let path = self.0.as_ref().map_or(0, |n| n.path) + filter.insns.len() + 4;
        if filter.insns.len() + self.0.as_ref().map_or(0, |n| n.path) > MAX_INSNS_PER_PATH {
            return Err(Errno::ENOMEM);
        }
        let mut always = self
            .0
            .as_ref()
            .map_or([u64::MAX; CACHE_WORDS], |n| n.always);
        for nr in 0..CACHED_NRS {
            let (w, b) = ((nr / 64) as usize, nr % 64);
            if always[w] >> b & 1 != 0 && !filter.allows_always(nr) {
                always[w] &= !(1 << b);
            }
        }
        Ok(Chain(Some(Rc::new(Node {
            filter,
            prev: self.clone(),
            count: self.len() + 1,
            path,
            always,
        }))))
    }

    /// Whether these filters are `other`'s or older ones of `other`'s: a thread whose filters
    /// are an ancestor of the caller's can take the caller's (`SECCOMP_FILTER_FLAG_TSYNC`).
    pub fn is_ancestor_of(&self, other: &Chain) -> bool {
        let mut c = other.clone();
        loop {
            if self.same(&c) {
                return true;
            }
            if c.is_empty() {
                return false;
            }
            c = c.prev();
        }
    }

    /// What the filters answer for `d`: of every filter's value, the one with the lowest
    /// action as a signed number, the newest of equals; `SECCOMP_RET_ALLOW` with no filter.
    pub fn run(&self, d: &Data) -> u32 {
        let Some(top) = &self.0 else {
            return SECCOMP_RET_ALLOW;
        };
        if d.arch == AUDIT_ARCH_AARCH64
            && let Ok(nr) = u32::try_from(d.nr)
            && nr < CACHED_NRS
            && top.always[(nr / 64) as usize] >> (nr % 64) & 1 != 0
        {
            return SECCOMP_RET_ALLOW;
        }
        self.run_all(d)
    }

    fn run_all(&self, d: &Data) -> u32 {
        let mut ret = SECCOMP_RET_ALLOW;
        let mut node = self.0.as_deref();
        while let Some(n) = node {
            let cur = n.filter.run(d);
            if ((cur & SECCOMP_RET_ACTION_FULL) as i32) < ((ret & SECCOMP_RET_ACTION_FULL) as i32) {
                ret = cur;
            }
            node = n.prev.0.as_deref();
        }
        ret
    }
}

/// What a filter's value tells the kernel to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// End the process as killed by `SIGSYS` (also any action seccomp does not know).
    KillProcess,
    /// End the thread as killed by `SIGSYS` (the process, if it is the last thread).
    KillThread,
    /// Do not make the call; send `SIGSYS` with this `si_errno`.
    Trap(u16),
    /// Do not make the call; fail it with this error number (at most 4095; 0 returns 0).
    Errno(u16),
    /// Ask the filter's listener.
    UserNotif,
    /// Ask the tracer, with this message.
    Trace(u16),
    /// Make the call, and log it.
    Log,
    /// Make the call.
    Allow,
}

impl Action {
    /// The action of a filter's value.
    pub fn of(ret: u32) -> Self {
        let data = (ret & SECCOMP_RET_DATA) as u16;
        match ret & SECCOMP_RET_ACTION_FULL {
            SECCOMP_RET_KILL_THREAD => Self::KillThread,
            SECCOMP_RET_TRAP => Self::Trap(data),
            SECCOMP_RET_ERRNO => Self::Errno(data.min(4095)),
            SECCOMP_RET_USER_NOTIF => Self::UserNotif,
            SECCOMP_RET_TRACE => Self::Trace(data),
            SECCOMP_RET_LOG => Self::Log,
            SECCOMP_RET_ALLOW => Self::Allow,
            _ => Self::KillProcess,
        }
    }

    /// Whether the kernel knows `action` (`SECCOMP_GET_ACTION_AVAIL`): one of the eight
    /// actions, with no data.
    pub fn available(action: u32) -> bool {
        [
            SECCOMP_RET_KILL_PROCESS,
            SECCOMP_RET_KILL_THREAD,
            SECCOMP_RET_TRAP,
            SECCOMP_RET_ERRNO,
            SECCOMP_RET_USER_NOTIF,
            SECCOMP_RET_TRACE,
            SECCOMP_RET_LOG,
            SECCOMP_RET_ALLOW,
        ]
        .contains(&action)
    }
}

#[cfg(test)]
mod tests;
