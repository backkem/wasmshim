//! Programs: their types, the fields of a load, the check of their instructions and their
//! translation.
//!
//! The check is of structure, not Linux's verifier: every instruction is one this machine knows
//! (the kernel's `Documentation/bpf/standardization/instruction-set.rst`, with the version 4
//! instructions of 6.6), with its registers in range and its reserved fields zero; every jump
//! and call lands on an instruction inside its own function; every function ends in an exit or
//! a jump; a 64-bit load of an immediate is whole; a helper is one 6.6 has; a map reference
//! names a map, and an address in a map's value is inside the value. What the verifier proves
//! beyond that (that every path is safe, that each helper's arguments have the right types,
//! that the program ends) is not proved here: no program is run, so nothing rests on it.
//!
//! The translation is the form this machine would execute: one record per instruction, a load
//! of 64 bits made one, jumps to the record they land on, maps by their place in the program's
//! list. It is not machine code and nothing runs it. It is made at load and again when a
//! checkpoint is read, never saved; its size is the program's `jited_prog_len`.

use alloc::string::String;
use alloc::vec::Vec;
use alloc::{format, vec};

use wasmshim_linux_abi::Errno;

use crate::attr::{self, Attr};
use crate::{Caller, Env, ObjId, PAGE};

/// A program's type (`enum bpf_prog_type`): those this machine loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ProgType {
    /// `BPF_PROG_TYPE_SOCKET_FILTER`.
    SocketFilter,
    /// `BPF_PROG_TYPE_KPROBE`.
    Kprobe,
    /// `BPF_PROG_TYPE_SCHED_CLS`.
    SchedCls,
    /// `BPF_PROG_TYPE_SCHED_ACT`.
    SchedAct,
    /// `BPF_PROG_TYPE_TRACEPOINT`.
    Tracepoint,
    /// `BPF_PROG_TYPE_CGROUP_SKB`.
    CgroupSkb,
    /// `BPF_PROG_TYPE_CGROUP_SOCK`.
    CgroupSock,
    /// `BPF_PROG_TYPE_SOCK_OPS`.
    SockOps,
    /// `BPF_PROG_TYPE_RAW_TRACEPOINT`.
    RawTracepoint,
    /// `BPF_PROG_TYPE_CGROUP_SOCK_ADDR`.
    CgroupSockAddr,
    /// `BPF_PROG_TYPE_CGROUP_SOCKOPT`.
    CgroupSockopt,
}

impl ProgType {
    /// Every type loaded here.
    pub const ALL: [Self; 11] = [
        Self::SocketFilter,
        Self::Kprobe,
        Self::SchedCls,
        Self::SchedAct,
        Self::Tracepoint,
        Self::CgroupSkb,
        Self::CgroupSock,
        Self::SockOps,
        Self::RawTracepoint,
        Self::CgroupSockAddr,
        Self::CgroupSockopt,
    ];

    /// The type of Linux's number.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }

    /// Linux's number.
    pub fn code(self) -> u32 {
        match self {
            Self::SocketFilter => 1,
            Self::Kprobe => 2,
            Self::SchedCls => 3,
            Self::SchedAct => 4,
            Self::Tracepoint => 5,
            Self::CgroupSkb => 8,
            Self::CgroupSock => 9,
            Self::SockOps => 13,
            Self::RawTracepoint => 17,
            Self::CgroupSockAddr => 18,
            Self::CgroupSockopt => 25,
        }
    }

    fn tracing(self) -> bool {
        matches!(self, Self::Kprobe | Self::Tracepoint | Self::RawTracepoint)
    }

    /// Whether `who` may load one (gk: 6.6's `bpf_prog_load`): a socket filter or a cgroup
    /// skb program by anyone (when `kernel.unprivileged_bpf_disabled` lets the call through),
    /// anything else with `bpf_capable`; network types also with `CAP_NET_ADMIN` or
    /// `CAP_SYS_ADMIN`, tracing types with `CAP_PERFMON` or `CAP_SYS_ADMIN`.
    pub(crate) fn allowed(self, who: &Caller) -> bool {
        match self {
            Self::SocketFilter | Self::CgroupSkb if !who.bpf => true,
            _ if !who.bpf => false,
            t if t.tracing() => who.perfmon || who.sys_admin,
            Self::SocketFilter => true,
            _ => who.net_admin || who.sys_admin,
        }
    }

    /// The attach types a load may name for it (`expected_attach_type`); `None` for a type
    /// that takes any (gk: `bpf_prog_load_check_attach`).
    fn expected(self) -> Option<&'static [u32]> {
        match self {
            Self::CgroupSkb => Some(&[0, 1]),
            Self::CgroupSock => Some(&[2, 12, 13, 34]),
            Self::CgroupSockAddr => Some(&[8, 9, 10, 11, 14, 15, 19, 20, 29, 30, 31, 32]),
            Self::CgroupSockopt => Some(&[21, 22]),
            _ => None,
        }
    }

    /// Whether its programs read packets by the old absolute and indirect loads.
    fn packet_loads(self) -> bool {
        matches!(self, Self::SocketFilter | Self::SchedCls | Self::SchedAct)
    }
}

/// The most instructions a program may have (`BPF_COMPLEXITY_LIMIT_INSNS`).
pub(crate) const MAX_INSNS: u32 = 1_000_000;
/// The largest helper's number in 6.6 (gk: `bpf_cgrp_storage_delete`).
const HELPER_MAX: i32 = 211;
/// `BPF_PSEUDO_MAP_FD`, `BPF_PSEUDO_MAP_VALUE`, `BPF_PSEUDO_FUNC` in a 64-bit load's source;
/// `BPF_PSEUDO_CALL` in a call's.
pub(crate) const PSEUDO_MAP_FD: u8 = 1;
pub(crate) const PSEUDO_MAP_VALUE: u8 = 2;
const PSEUDO_FUNC: u8 = 4;
const PSEUDO_CALL: u8 = 1;
/// The flags a load takes: alignment, two for tests, and the two of XDP (gk).
pub(crate) const PROG_FLAGS: u32 = 1 | 2 | 4 | 8 | 32 | 64;

/// A `BPF_PROG_LOAD`'s fields.
#[derive(Clone, Debug, Default)]
pub(crate) struct Load {
    pub(crate) ty: u32,
    pub(crate) insn_cnt: u32,
    pub(crate) insns: u64,
    pub(crate) license: u64,
    pub(crate) log_level: u32,
    pub(crate) log_size: u32,
    pub(crate) log_buf: u64,
    pub(crate) flags: u32,
    pub(crate) name: Vec<u8>,
    pub(crate) expected_attach: u32,
    pub(crate) btf_fd: u32,
    pub(crate) func_info_rec_size: u32,
    pub(crate) func_info: u64,
    pub(crate) func_info_cnt: u32,
    pub(crate) line_info_rec_size: u32,
    pub(crate) line_info: u64,
    pub(crate) line_info_cnt: u32,
}

impl Load {
    /// The fields, with those this machine does not take refused: a device to offload to, a
    /// type to attach to by BTF or by another program, an array of descriptors, relocations
    /// to make, unknown flags (`EINVAL`).
    pub(crate) fn from_attr(a: &Attr) -> Result<Self, Errno> {
        let (ifindex, attach_btf_id, attach_fd) = (a.u32(64), a.u32(108), a.u32(112));
        let (core_relo_cnt, fd_array, core_relos) = (a.u32(116), a.u64(120), a.u64(128));
        let flags = a.u32(44);
        if ifindex != 0
            || attach_btf_id != 0
            || attach_fd != 0
            || core_relo_cnt != 0
            || fd_array != 0
            || core_relos != 0
            || flags & !PROG_FLAGS != 0
        {
            return Err(Errno::EINVAL);
        }
        Ok(Self {
            ty: a.u32(0),
            insn_cnt: a.u32(4),
            insns: a.u64(8),
            license: a.u64(16),
            log_level: a.u32(24),
            log_size: a.u32(28),
            log_buf: a.u64(32),
            flags,
            name: attr::name(a.bytes(48, 16))?,
            expected_attach: a.u32(68),
            btf_fd: a.u32(72),
            func_info_rec_size: a.u32(76),
            func_info: a.u64(80),
            func_info_cnt: a.u32(88),
            line_info_rec_size: a.u32(92),
            line_info: a.u64(96),
            line_info_cnt: a.u32(104),
        })
    }

    /// The attach type it names, checked against its type: a socket program's 0 is taken as
    /// the creation of a socket, as Linux takes it (gk).
    pub(crate) fn expected_attach(&self, ty: ProgType) -> Result<u32, Errno> {
        let e = match (ty, self.expected_attach) {
            (ProgType::CgroupSock, 0) => 2,
            (_, e) => e,
        };
        match ty.expected() {
            Some(ok) if !ok.contains(&e) => Err(Errno::EINVAL),
            _ => Ok(e),
        }
    }
}

/// Function or line records a load gives with its BTF (`func_info`, `line_info`): their known
/// fields (`bpf_func_info`'s 8 bytes, `bpf_line_info`'s 16), what `BPF_OBJ_GET_INFO_BY_FD`
/// hands back. A larger record of the caller's must be zero past them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Records {
    pub(crate) rec_size: u32,
    pub(crate) bytes: Vec<u8>,
}

impl Records {
    /// Reads `cnt` records of the caller's `rec_size` bytes, each at least `known` bytes and at
    /// most a page, a multiple of 4 (`EINVAL` otherwise, gk), at most one for each of the
    /// program's `insns` instructions (`EINVAL`). Only the `known` bytes of each are kept; the
    /// rest must be zero (`E2BIG`, gk, as a larger attribute's tail). None when `cnt` is 0.
    /// What is allocated is at most `known` bytes for each instruction, whatever `rec_size`.
    pub(crate) fn read(
        env: &mut dyn Env,
        addr: u64,
        rec_size: u32,
        cnt: u32,
        known: u32,
        insns: u32,
    ) -> Result<Self, Errno> {
        if cnt == 0 {
            return Ok(Self::default());
        }
        if rec_size < known
            || u64::from(rec_size) > PAGE
            || !rec_size.is_multiple_of(4)
            || cnt > insns
        {
            return Err(Errno::EINVAL);
        }
        let mut bytes = alloc::vec![0u8; known as usize * cnt as usize];
        let mut tail = [0u8; 64];
        let mut at = addr;
        for rec in bytes.chunks_exact_mut(known as usize) {
            env.read(at, rec)?;
            let mut off = u64::from(known);
            while off < u64::from(rec_size) {
                let n = (u64::from(rec_size) - off).min(tail.len() as u64) as usize;
                let part = &mut tail[..n];
                env.read(at.checked_add(off).ok_or(Errno::EFAULT)?, part)?;
                if part.iter().any(|&b| b != 0) {
                    return Err(Errno::E2BIG);
                }
                off += n as u64;
            }
            at = at.checked_add(u64::from(rec_size)).ok_or(Errno::EFAULT)?;
        }
        Ok(Self {
            rec_size: known,
            bytes,
        })
    }

    pub(crate) fn count(&self) -> u32 {
        if self.rec_size == 0 {
            0
        } else {
            (self.bytes.len() / self.rec_size as usize) as u32
        }
    }

    /// Each record's first field, an instruction's index: those of functions strictly rising
    /// from 0 (`strict`), those of lines not falling; every one below `insns`.
    pub(crate) fn offsets_ok(&self, insns: u32, strict: bool) -> bool {
        let mut last: Option<u32> = None;
        for r in self.bytes.chunks(self.rec_size.max(1) as usize) {
            let Some(off) = r
                .get(..4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            else {
                return false;
            };
            let rising = match last {
                None => !strict || off == 0,
                Some(l) => off > l || (!strict && off == l),
            };
            if off >= insns || !rising {
                return false;
            }
            last = Some(off);
        }
        true
    }
}

/// One record of the translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Op {
    /// The instruction's operation (its code).
    pub(crate) code: u8,
    pub(crate) dst: u8,
    pub(crate) src: u8,
    /// A jump's or call's target record, or the instruction's offset.
    pub(crate) off: i32,
    /// The immediate: 64 bits for a load of one; a map's place in the program's list for a
    /// map reference.
    pub(crate) imm: i64,
}

/// What the translation of one record takes, in bytes: what `jited_prog_len` counts.
pub(crate) const OP_BYTES: u32 = 16;

// The length reported is what the records take in memory.
const _: () = assert!(core::mem::size_of::<Op>() == OP_BYTES as usize);

/// What a place in a program's list of maps is charged: an id, and the room a growing list
/// keeps beside it.
pub(crate) const MAP_PLACE: u64 = 8;

/// The most maps a program's instructions may name (`E2BIG` past it; gk: Linux's
/// `MAX_USED_MAPS`).
pub(crate) const MAX_USED_MAPS: usize = 64;

/// What [`check`] makes of a program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Checked {
    /// The instructions with each map's descriptor replaced by its place in the program's map
    /// list: what is kept, and what a checkpoint holds.
    pub(crate) insns: Vec<u8>,
    /// The translation.
    pub(crate) ops: Vec<Op>,
}

/// A map an instruction names, as the resolver gives it.
pub(crate) struct MapRef {
    /// Its place in the program's map list.
    pub(crate) index: u32,
    /// Its value's size.
    pub(crate) value_size: u32,
    /// Whether a program may take an address in its value.
    pub(crate) direct: bool,
}

/// Why a check refused.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// For the log, and `EINVAL`.
    Log(String),
    /// An error to return as it is (a descriptor that is not there: `EBADF`).
    Errno(Errno),
    /// For the log, and this error.
    Both(String, Errno),
}

fn bad(i: usize, what: &str) -> Refused {
    Refused::Log(format!("insn {i}: {what}"))
}

/// One instruction's fields.
#[derive(Clone, Copy)]
struct Insn {
    code: u8,
    dst: u8,
    src: u8,
    off: i16,
    imm: i32,
}

fn insn(w: &[u8; 8]) -> Insn {
    Insn {
        code: w[0],
        dst: w[1] & 0x0f,
        src: w[1] >> 4,
        off: i16::from_le_bytes([w[2], w[3]]),
        imm: i32::from_le_bytes([w[4], w[5], w[6], w[7]]),
    }
}

/// Checks a program's instructions (`raw`, eight bytes each) for type `ty`, asking `resolve`
/// for each map reference (its kind and the immediate that names it), and translates it.
pub(crate) fn check(
    ty: ProgType,
    raw: &[u8],
    resolve: &mut dyn FnMut(u8, i32) -> Result<MapRef, Errno>,
) -> Result<Checked, Refused> {
    let n = raw.len() / 8;
    if n == 0 || !raw.len().is_multiple_of(8) {
        return Err(Refused::Errno(Errno::EINVAL));
    }
    let ins: Vec<Insn> = raw.as_chunks::<8>().0.iter().map(insn).collect();
    let mut out = raw.to_vec();
    // The second half of each 64-bit load, which nothing may jump to.
    let mut second = vec![false; n];
    // Where each function starts.
    let mut starts = vec![false; n];
    if let Some(s) = starts.first_mut() {
        *s = true;
    }
    let target = |i: usize, delta: i64| -> Option<usize> {
        let t = i64::try_from(i).ok()?.checked_add(1)?.checked_add(delta)?;
        usize::try_from(t).ok().filter(|&t| t < n)
    };
    let mut i = 0;
    while i < n {
        let x = ins[i];
        let class = x.code & 7;
        let op = x.code & 0xf0;
        let reg_ok = |r: u8| r <= 10;
        if !reg_ok(x.dst) || !reg_ok(x.src) {
            return Err(bad(i, "unknown register"));
        }
        match class {
            // LD: the 64-bit load of an immediate, or the old packet loads.
            0 => {
                if x.code == 0x18 {
                    let Some(&y) = ins.get(i + 1) else {
                        return Err(bad(i, "a 64-bit load cut short"));
                    };
                    if y.code != 0 || y.dst != 0 || y.src != 0 || y.off != 0 || x.off != 0 {
                        return Err(bad(i, "a 64-bit load's second half is not blank"));
                    }
                    if x.dst > 9 {
                        return Err(bad(i, "a write to the frame pointer"));
                    }
                    match x.src {
                        0 => {}
                        PSEUDO_MAP_FD | PSEUDO_MAP_VALUE => {
                            let m = resolve(x.src, x.imm).map_err(Refused::Errno)?;
                            if x.src == PSEUDO_MAP_FD && y.imm != 0 {
                                return Err(bad(i, "a map reference with a second word"));
                            }
                            if x.src == PSEUDO_MAP_VALUE {
                                if !m.direct {
                                    return Err(bad(i, "a value address in a map that has none"));
                                }
                                if u32::try_from(y.imm).map_or(true, |o| o >= m.value_size) {
                                    return Err(Refused::Both(
                                        format!("insn {i}: an address past the map's value"),
                                        Errno::EACCES,
                                    ));
                                }
                            }
                            let at = i * 8 + 4;
                            if let Some(w) = out.get_mut(at..at + 4) {
                                w.copy_from_slice(&m.index.to_le_bytes());
                            }
                        }
                        PSEUDO_FUNC => {
                            if y.imm != 0 {
                                return Err(bad(i, "a function's address with a second word"));
                            }
                            let t = target(i, i64::from(x.imm))
                                .ok_or_else(|| bad(i, "a function out of the program"))?;
                            starts[t] = true;
                        }
                        _ => return Err(bad(i, "a 64-bit load of a kind not taken here")),
                    }
                    second[i + 1] = true;
                    i += 2;
                    continue;
                }
                let mode = x.code & 0xe0;
                let size = x.code & 0x18;
                if !(mode == 0x20 || mode == 0x40) || size == 0x18 || !ty.packet_loads() {
                    return Err(bad(i, "an unknown load"));
                }
                if x.dst != 0 || x.off != 0 || (mode == 0x20 && x.src != 0) {
                    return Err(bad(i, "reserved fields set"));
                }
            }
            // LDX, ST, STX: memory.
            1..=3 => {
                let mode = x.code & 0xe0;
                let size = x.code & 0x18;
                let ok = match class {
                    1 => mode == 0x60 || (mode == 0x80 && size != 0x18),
                    2 => mode == 0x60,
                    _ => {
                        mode == 0x60
                            || (mode == 0xc0
                                && (size == 0x00 || size == 0x18)
                                && matches!(
                                    x.imm,
                                    0x00 | 0x01
                                        | 0x40
                                        | 0x41
                                        | 0x50
                                        | 0x51
                                        | 0xa0
                                        | 0xa1
                                        | 0xe1
                                        | 0xf1
                                ))
                    }
                };
                if !ok {
                    return Err(bad(i, "an unknown memory instruction"));
                }
                if class == 1 && x.dst > 9 {
                    return Err(bad(i, "a write to the frame pointer"));
                }
                if (class == 1 && x.imm != 0) || (class == 2 && x.src != 0) {
                    return Err(bad(i, "reserved fields set"));
                }
                if class == 3 && mode == 0x60 && x.imm != 0 {
                    return Err(bad(i, "reserved fields set"));
                }
            }
            // ALU, ALU64.
            4 | 7 => {
                let wide = class == 7;
                let by_reg = x.code & 0x08 != 0;
                if x.dst > 9 {
                    return Err(bad(i, "a write to the frame pointer"));
                }
                let off_ok = match op {
                    0x30 | 0x90 => x.off == 0 || x.off == 1,
                    0xb0 if by_reg => {
                        x.off == 0 || x.off == 8 || x.off == 16 || (wide && x.off == 32)
                    }
                    _ => x.off == 0,
                };
                if !off_ok {
                    return Err(bad(i, "reserved fields set"));
                }
                match op {
                    0x80 => {
                        if by_reg || x.src != 0 || x.imm != 0 {
                            return Err(bad(i, "reserved fields set"));
                        }
                    }
                    0xd0 => {
                        if x.src != 0 || !matches!(x.imm, 16 | 32 | 64) || (wide && by_reg) {
                            return Err(bad(i, "an unknown byte swap"));
                        }
                    }
                    0x00..=0x70 | 0x90..=0xc0 => {
                        if by_reg && x.imm != 0 || !by_reg && x.src != 0 {
                            return Err(bad(i, "reserved fields set"));
                        }
                        if !by_reg && (op == 0x30 || op == 0x90) && x.imm == 0 {
                            return Err(bad(i, "a division by zero"));
                        }
                        let bits = if wide { 64 } else { 32 };
                        if !by_reg
                            && matches!(op, 0x60 | 0x70 | 0xc0)
                            && !(0..bits).contains(&x.imm)
                        {
                            return Err(bad(i, "a shift past the width"));
                        }
                    }
                    _ => return Err(bad(i, "an unknown operation")),
                }
            }
            // JMP, JMP32.
            _ => {
                let by_reg = x.code & 0x08 != 0;
                match op {
                    0x00 => {
                        let delta = if class == 6 {
                            if x.off != 0 {
                                return Err(bad(i, "reserved fields set"));
                            }
                            i64::from(x.imm)
                        } else {
                            if x.imm != 0 {
                                return Err(bad(i, "reserved fields set"));
                            }
                            i64::from(x.off)
                        };
                        if by_reg || x.src != 0 || x.dst != 0 {
                            return Err(bad(i, "reserved fields set"));
                        }
                        target(i, delta).ok_or_else(|| bad(i, "a jump out of the program"))?;
                    }
                    0x80 if class == 5 => {
                        if by_reg || x.dst != 0 || x.off != 0 {
                            return Err(bad(i, "reserved fields set"));
                        }
                        match x.src {
                            0 => {
                                if !(1..=HELPER_MAX).contains(&x.imm) {
                                    return Err(bad(i, "an unknown helper"));
                                }
                            }
                            PSEUDO_CALL => {
                                let t = target(i, i64::from(x.imm))
                                    .ok_or_else(|| bad(i, "a call out of the program"))?;
                                starts[t] = true;
                            }
                            _ => return Err(bad(i, "a call of a kind not taken here")),
                        }
                    }
                    0x90 if class == 5 => {
                        if by_reg || x.src != 0 || x.dst != 0 || x.off != 0 || x.imm != 0 {
                            return Err(bad(i, "reserved fields set"));
                        }
                    }
                    0x10..=0x70 | 0xa0..=0xd0 => {
                        if by_reg && x.imm != 0 || !by_reg && x.src != 0 {
                            return Err(bad(i, "reserved fields set"));
                        }
                        target(i, i64::from(x.off))
                            .ok_or_else(|| bad(i, "a jump out of the program"))?;
                    }
                    _ => return Err(bad(i, "an unknown jump")),
                }
            }
        }
        i += 1;
    }
    // Functions: where each instruction's function starts.
    let mut func = vec![0usize; n];
    let mut cur = 0;
    for (k, f) in func.iter_mut().enumerate() {
        if starts[k] {
            if second[k] {
                return Err(bad(k, "a function starting inside a 64-bit load"));
            }
            cur = k;
        }
        *f = cur;
    }
    // Every function ends in an exit or a jump; every jump stays in its function and lands on
    // an instruction's start.
    for k in 0..n {
        let last = k + 1 == n || starts[k + 1];
        let x = ins[k];
        let class = x.code & 7;
        if last && !second[k] {
            let ends = (class == 5 && (x.code & 0xf0 == 0x90 || x.code & 0xf0 == 0x00))
                || (class == 6 && x.code & 0xf0 == 0x00);
            if !ends {
                return Err(bad(k, "a function does not end in an exit or a jump"));
            }
        } else if last {
            return Err(bad(k, "a function does not end in an exit or a jump"));
        }
        if second[k] || !(class == 5 || class == 6) {
            continue;
        }
        let op = x.code & 0xf0;
        if matches!(op, 0x80 | 0x90) {
            continue;
        }
        let delta = if class == 6 && op == 0 {
            i64::from(x.imm)
        } else {
            i64::from(x.off)
        };
        if let Some(t) = target(k, delta)
            && (second[t] || func[t] != func[k])
        {
            return Err(bad(k, "a jump out of its function or into a 64-bit load"));
        }
    }
    // The translation: records in order, a 64-bit load made one, targets by record.
    let mut record = vec![0u32; n];
    let mut r = 0u32;
    for (k, slot) in record.iter_mut().enumerate() {
        *slot = r;
        if !second[k] {
            r += 1;
        }
    }
    let mut ops = Vec::with_capacity(r as usize);
    let canon: Vec<Insn> = out.as_chunks::<8>().0.iter().map(insn).collect();
    for k in 0..n {
        if second[k] {
            continue;
        }
        let x = canon[k];
        let class = x.code & 7;
        let rec = |t: Option<usize>| t.map_or(0, |t| record[t] as i32);
        let (off, imm) = if x.code == 0x18 {
            let hi = canon.get(k + 1).map_or(0, |y| y.imm);
            let imm = (i64::from(hi) << 32) | i64::from(x.imm as u32);
            if x.src == PSEUDO_FUNC {
                (rec(target(k, i64::from(x.imm))), 0)
            } else {
                (0, imm)
            }
        } else if class == 5 || class == 6 {
            let op = x.code & 0xf0;
            if op == 0x80 && x.src == PSEUDO_CALL {
                (rec(target(k, i64::from(x.imm))), 0)
            } else if op == 0x80 || op == 0x90 {
                (0, i64::from(x.imm))
            } else if class == 6 && op == 0 {
                (rec(target(k, i64::from(x.imm))), 0)
            } else {
                (rec(target(k, i64::from(x.off))), i64::from(x.imm))
            }
        } else {
            (i32::from(x.off), i64::from(x.imm))
        };
        ops.push(Op {
            code: x.code,
            dst: x.dst,
            src: x.src,
            off,
            imm,
        });
    }
    Ok(Checked { insns: out, ops })
}

/// The licenses Linux counts as GPL-compatible (`license_is_gpl_compatible`).
fn gpl(license: &[u8]) -> bool {
    [
        &b"GPL"[..],
        b"GPL v2",
        b"GPL and additional rights",
        b"Dual BSD/GPL",
        b"Dual MIT/GPL",
        b"Dual MPL/GPL",
    ]
    .contains(&license)
}

/// One program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Prog {
    pub(crate) ty: ProgType,
    pub(crate) expected_attach: u32,
    pub(crate) flags: u32,
    pub(crate) name: Vec<u8>,
    pub(crate) license: Vec<u8>,
    /// The instructions, maps by their place in [`Prog::maps`].
    pub(crate) insns: Vec<u8>,
    /// Its translation (made again when read back, never saved).
    pub(crate) ops: Vec<Op>,
    /// The maps it uses: those its instructions name, then those bound to it.
    pub(crate) maps: Vec<ObjId>,
    /// How many of [`Prog::maps`] its instructions name.
    pub(crate) used: u32,
    pub(crate) btf: Option<ObjId>,
    pub(crate) func_info: Records,
    pub(crate) line_info: Records,
    pub(crate) load_time: u64,
    pub(crate) uid: u32,
}

impl Prog {
    pub(crate) fn gpl(&self) -> bool {
        gpl(&self.license)
    }

    /// What it is charged: its instructions, its translation, its records and its list of maps.
    pub(crate) fn bytes(&self) -> u64 {
        (self.insns.len() + self.func_info.bytes.len() + self.line_info.bytes.len()) as u64
            + u64::from(self.jited_len())
            + self.maps.len() as u64 * MAP_PLACE
            + 256
    }

    /// The translation's size (`jited_prog_len`).
    pub(crate) fn jited_len(&self) -> u32 {
        (self.ops.len() as u32).saturating_mul(OP_BYTES)
    }

    /// The tag Linux gives a program (gk): the first eight bytes of the SHA-1 of its
    /// instructions with each map reference's two immediates cleared.
    pub(crate) fn tag(&self) -> [u8; 8] {
        let mut b = self.insns.clone();
        let mut k = 0;
        while k + 16 <= b.len() {
            let src = b[k + 1] >> 4;
            if b[k] == 0x18 && (src == PSEUDO_MAP_FD || src == PSEUDO_MAP_VALUE) {
                b[k + 4..k + 8].fill(0);
                b[k + 12..k + 16].fill(0);
                k += 16;
            } else {
                k += 8;
            }
        }
        let d = sha1(&b);
        let mut t = [0; 8];
        t.copy_from_slice(&d[..8]);
        t
    }
}

/// SHA-1 (FIPS 180-4), for a program's tag only.
fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
    ];
    let mut msg = data.to_vec();
    let bits = (data.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for (t, word) in block.as_chunks::<4>().0.iter().enumerate() {
            w[t] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, &wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | (!b & d), 0x5a82_7999),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
                _ => (b ^ c ^ d, 0xca62_c1d6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (o, x) in out.as_chunks_mut::<4>().0.iter_mut().zip(h) {
        o.copy_from_slice(&x.to_be_bytes());
    }
    out
}

#[cfg(test)]
pub(crate) fn sha1_for_test(data: &[u8]) -> [u8; 20] {
    sha1(data)
}
