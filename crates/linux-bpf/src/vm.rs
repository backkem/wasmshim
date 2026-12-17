//! The machine: a program's translation run on a context, with no verifier before it, so every
//! access is checked as it is made.
//!
//! A register holds a number, a pointer into one region (the context, the socket it names, a
//! stack frame, a map's element, a ring buffer's record, an option's bytes) at an offset, or a
//! map. A load or store names a pointer and is checked against its region's bounds, and the
//! context's against its fields; arithmetic keeps a pointer's region; anything else done with a
//! pointer (a store of one outside a stack slot, a comparison but with another of its region or
//! with 0, an operation but adding or subtracting a number) is a fault, as is a register read
//! before it is written. A fault ends the run; so do [`MAX_STEPS`] steps. The instruction set is
//! the kernel's `Documentation/bpf/standardization/instruction-set.rst`, and the helpers are
//! those of the module `helpers`.

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use crate::ctx::{self, Context};
use crate::map::MapType;
use crate::prog::{Op, PSEUDO_MAP_FD, PSEUDO_MAP_VALUE};
use crate::{Bpf, ObjId};

/// The most steps a run takes, each instruction one and each eight bytes a helper copies one,
/// before it is stopped (a fault).
pub const MAX_STEPS: u64 = 1_000_000;
/// A frame's stack, in bytes.
pub(crate) const STACK: u64 = 512;
/// The most frames: the program and seven calls of its own functions deep.
const FRAMES: usize = 8;
/// The most elements a run may hold pointers to, and the bytes of their keys.
const ELEMS: usize = 4096;
const ELEM_KEY_BYTES: usize = 1 << 20;

/// Where a pointer points.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Region {
    /// The context.
    Ctx,
    /// The socket the context names (`struct bpf_sock`, read-only).
    Sock,
    /// A frame's stack.
    Stack(u8),
    /// A map's element's value: the run's element of this number.
    Elem(u32),
    /// A ring buffer's record: the run's record of this number.
    Record(u32),
    /// An option's bytes.
    Optval,
}

/// What a register holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Val {
    /// Nothing yet: reading it is a fault.
    Unset,
    /// A number.
    Num(u64),
    /// A pointer: its region, and its offset from the region's start.
    Ptr(Region, i64),
    /// A map: its place in the program's list.
    Map(u32),
}

/// Why a run stopped short.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    /// The record of the translation it stopped at (an instruction's place, a 64-bit load
    /// counting one).
    pub insn: u32,
    /// What it did.
    pub why: &'static str,
}

/// What a run gave.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ran {
    /// `r0` at the end.
    pub ret: u64,
    /// The run's `retval` (`bpf_get_retval`, `bpf_set_retval`, an option program's field) at
    /// the end: 0 or a negative errno.
    pub retval: i32,
    /// The ring buffers whose readers are to be woken, each once, in the order they were.
    pub wake: Vec<ObjId>,
}

/// The facts of the task a run is for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Task {
    /// Its thread's id.
    pub pid: u32,
    /// Its process's id.
    pub tgid: u32,
    /// Its user id.
    pub uid: u32,
    /// Its group id.
    pub gid: u32,
    /// Nanoseconds since boot.
    pub now_ns: u64,
}

/// What a run asks of its caller: a ring buffer's memory, which the caller holds (the module
/// `ring`). Offsets are bytes of that memory; `false` if it cannot be reached.
pub trait RunEnv {
    /// Reads `buf.len()` bytes of ring buffer `ring`'s memory at `at`.
    fn ring_read(&mut self, ring: ObjId, at: u64, buf: &mut [u8]) -> bool;
    /// Writes `data` into ring buffer `ring`'s memory at `at`.
    fn ring_write(&mut self, ring: ObjId, at: u64, data: &[u8]) -> bool;
}

/// One frame: where to go back to, the caller's `r6` to `r9`, its stack.
struct Frame {
    ret: usize,
    saved: [Val; 4],
    stack: Vec<u8>,
}

/// An element a run points into.
pub(crate) struct Elem {
    pub(crate) map: ObjId,
    pub(crate) key: Vec<u8>,
    /// An array's element written by the run, to be put back in its canonical form at the end.
    written: bool,
}

/// A record reserved in a ring buffer.
pub(crate) struct Record {
    pub(crate) ring: ObjId,
    /// Its header's position (the producer's position when it was reserved).
    pub(crate) pos: u64,
    /// The bytes asked for.
    pub(crate) len: u64,
    /// Neither submitted nor discarded yet.
    pub(crate) open: bool,
}

/// A run in progress.
pub(crate) struct Machine<'a> {
    pub(crate) bpf: &'a mut Bpf,
    pub(crate) ctx: &'a mut Context,
    pub(crate) attach: u32,
    pub(crate) task: Task,
    pub(crate) env: &'a mut dyn RunEnv,
    /// The program's maps, by place.
    pub(crate) maps: Vec<ObjId>,
    pub(crate) regs: [Val; 11],
    frames: Vec<Frame>,
    /// Pointers stored in stack slots: by frame and offset, 8 bytes each.
    spilled: BTreeMap<(u8, u64), Val>,
    /// The elements pointed into: map and key.
    pub(crate) elems: Vec<Elem>,
    elem_index: BTreeMap<ObjId, BTreeMap<Vec<u8>, u32>>,
    elem_key_bytes: usize,
    pub(crate) records: Vec<Record>,
    /// `retval` for a context that has no field of it.
    pub(crate) retval: i32,
    pub(crate) wake: Vec<ObjId>,
    pub(crate) steps: u64,
}

type Step<T> = Result<T, &'static str>;

impl<'a> Machine<'a> {
    pub(crate) fn new(
        bpf: &'a mut Bpf,
        ctx: &'a mut Context,
        attach: u32,
        task: Task,
        env: &'a mut dyn RunEnv,
        maps: Vec<ObjId>,
    ) -> Self {
        let mut regs = [Val::Unset; 11];
        regs[1] = Val::Ptr(Region::Ctx, 0);
        regs[10] = Val::Ptr(Region::Stack(0), STACK as i64);
        Self {
            bpf,
            ctx,
            attach,
            task,
            env,
            maps,
            regs,
            frames: vec![Frame {
                ret: 0,
                saved: [Val::Unset; 4],
                stack: vec![0; STACK as usize],
            }],
            spilled: BTreeMap::new(),
            elems: Vec::new(),
            elem_index: BTreeMap::new(),
            elem_key_bytes: 0,
            records: Vec::new(),
            retval: 0,
            wake: Vec::new(),
            steps: 0,
        }
    }

    /// Runs `ops` from the first; whatever the end, open records are discarded and written
    /// array elements made canonical.
    pub(crate) fn run(&mut self, ops: &[Op]) -> Result<Ran, Fault> {
        let mut pc = 0usize;
        let out = self.exec(ops, &mut pc);
        let open = self.discard_open();
        self.settle_elems();
        let at = |why| Fault {
            insn: u32::try_from(pc.saturating_sub(1)).unwrap_or(u32::MAX),
            why,
        };
        let ret = out.map_err(at)?;
        if open {
            return Err(at("a ring buffer record neither submitted nor discarded"));
        }
        Ok(Ran {
            ret,
            retval: self.get_retval(),
            wake: core::mem::take(&mut self.wake),
        })
    }

    fn exec(&mut self, ops: &[Op], pc: &mut usize) -> Step<u64> {
        loop {
            self.spend(1)?;
            let op = *ops.get(*pc).ok_or("ran off the program")?;
            *pc += 1;
            match op.code & 7 {
                0 => self.ld_imm(op)?,
                1 => {
                    let base = self.reg(op.src)?;
                    let size = size_of(op.code);
                    let v = self.load(base, op.off, size)?;
                    let v = match (op.code & 0xe0, v) {
                        (0x80, Val::Num(n)) => Val::Num(sign_extend(n, size)),
                        (0x80, _) => return Err("a sign-extending load of a pointer"),
                        _ => v,
                    };
                    self.set(op.dst, v)?;
                }
                2 => {
                    let base = self.reg(op.dst)?;
                    self.store(base, op.off, size_of(op.code), Val::Num(op.imm as u64))?;
                }
                3 if op.code & 0xe0 == 0xc0 => self.atomic(op)?,
                3 => {
                    let base = self.reg(op.dst)?;
                    let v = self.reg(op.src)?;
                    self.store(base, op.off, size_of(op.code), v)?;
                }
                4 | 7 => self.alu(op)?,
                _ => {
                    let class = op.code & 7;
                    match op.code & 0xf0 {
                        0x00 => *pc = target(op)?,
                        0x80 if op.src == 1 => {
                            if self.frames.len() >= FRAMES {
                                return Err("calls nested past eight frames");
                            }
                            self.spend(STACK / 8)?;
                            let saved = [self.regs[6], self.regs[7], self.regs[8], self.regs[9]];
                            self.frames.push(Frame {
                                ret: *pc,
                                saved,
                                stack: vec![0; STACK as usize],
                            });
                            let f = (self.frames.len() - 1) as u8;
                            self.regs[10] = Val::Ptr(Region::Stack(f), STACK as i64);
                            *pc = target(op)?;
                        }
                        0x80 => {
                            let id = op.imm;
                            let r = self.helper(id)?;
                            self.regs[0] = r;
                            for r in &mut self.regs[1..=5] {
                                *r = Val::Unset;
                            }
                        }
                        0x90 => {
                            let r0 = self.reg(0)?;
                            if self.frames.len() == 1 {
                                return match r0 {
                                    Val::Num(n) => Ok(n),
                                    _ => Err("a pointer returned"),
                                };
                            }
                            let f = self.frames.pop().ok_or("no frame")?;
                            let depth = self.frames.len() as u8;
                            self.spilled.split_off(&(depth, 0));
                            self.regs[6..10].copy_from_slice(&f.saved);
                            self.regs[10] = Val::Ptr(Region::Stack(depth - 1), STACK as i64);
                            *pc = f.ret;
                        }
                        cond => {
                            let a = self.reg(op.dst)?;
                            let b = if op.code & 8 != 0 {
                                self.reg(op.src)?
                            } else {
                                Val::Num(op.imm as u64)
                            };
                            if self.jump(cond, class == 6, a, b)? {
                                *pc = target(op)?;
                            }
                        }
                    }
                }
            }
        }
    }

    /// Spends `n` steps of the run's bound.
    pub(crate) fn spend(&mut self, n: u64) -> Step<()> {
        self.steps = self.steps.saturating_add(n);
        if self.steps > MAX_STEPS {
            return Err("ran past its bound of steps");
        }
        Ok(())
    }

    pub(crate) fn reg(&self, r: u8) -> Step<Val> {
        match self.regs.get(usize::from(r)) {
            Some(Val::Unset) | None => Err("a register read before it was written"),
            Some(v) => Ok(*v),
        }
    }

    fn set(&mut self, r: u8, v: Val) -> Step<()> {
        if r >= 10 {
            return Err("a write to the frame pointer");
        }
        self.regs[usize::from(r)] = v;
        Ok(())
    }

    fn ld_imm(&mut self, op: Op) -> Step<()> {
        if op.code != 0x18 {
            return Err("a packet load, which no program here may make");
        }
        let place = op.imm as u32;
        let v = match op.src {
            0 => Val::Num(op.imm as u64),
            PSEUDO_MAP_FD => {
                self.maps
                    .get(place as usize)
                    .ok_or("a map not in the program")?;
                Val::Map(place)
            }
            PSEUDO_MAP_VALUE => {
                let map = *self
                    .maps
                    .get(place as usize)
                    .ok_or("a map not in the program")?;
                let e = self.elem(map, 0u32.to_le_bytes().to_vec())?;
                Val::Ptr(Region::Elem(e), (op.imm >> 32) & 0xffff_ffff)
            }
            _ => return Err("a function's address, which is not taken here"),
        };
        self.set(op.dst, v)
    }

    /// The run's number for an element of `map` under `key`, made if new.
    pub(crate) fn elem(&mut self, map: ObjId, key: Vec<u8>) -> Step<u32> {
        let known = self.elem_index.get(&map).map_or(0, BTreeMap::len);
        self.spend(search_cost(key.len(), known))?;
        if let Some(&e) = self.elem_index.get(&map).and_then(|i| i.get(&key)) {
            return Ok(e);
        }
        if self.elems.len() >= ELEMS || self.elem_key_bytes + key.len() > ELEM_KEY_BYTES {
            return Err("pointers into more elements than a run may hold");
        }
        self.spend(key.len() as u64 / 8)?;
        let e = self.elems.len() as u32;
        self.elem_key_bytes += key.len();
        self.elem_index
            .entry(map)
            .or_default()
            .insert(key.clone(), e);
        self.elems.push(Elem {
            map,
            key,
            written: false,
        });
        Ok(e)
    }

    fn alu(&mut self, op: Op) -> Step<()> {
        let wide = op.code & 7 == 7;
        let code = op.code & 0xf0;
        let by_reg = op.code & 8 != 0;
        let dst = op.dst;
        // A byte swap or conversion reads only `dst`.
        if code == 0xd0 {
            let Val::Num(x) = self.reg(dst)? else {
                return Err("a byte swap of a pointer");
            };
            let bits = op.imm as u32;
            let v = if wide || by_reg {
                // To big-endian, or (ALU64) a swap whatever the order.
                match bits {
                    16 => u64::from((x as u16).swap_bytes()),
                    32 => u64::from((x as u32).swap_bytes()),
                    _ => x.swap_bytes(),
                }
            } else {
                // To little-endian: this machine's order, cut to the width.
                match bits {
                    16 => x & 0xffff,
                    32 => x & 0xffff_ffff,
                    _ => x,
                }
            };
            return self.set(dst, Val::Num(v));
        }
        let src = if by_reg {
            self.reg(op.src)?
        } else if wide {
            Val::Num(op.imm as u64)
        } else {
            Val::Num(u64::from(op.imm as u32))
        };
        if code == 0xb0 {
            // mov, and movsx by `off`.
            let v = match (src, op.off) {
                (v, 0) if wide => v,
                (Val::Num(n), 0) => Val::Num(n & 0xffff_ffff),
                (Val::Num(n), bits @ (8 | 16 | 32)) => {
                    let s = sign_extend(n, bits as u64 / 8);
                    Val::Num(if wide { s } else { s & 0xffff_ffff })
                }
                _ => return Err("a pointer moved into 32 bits"),
            };
            return self.set(dst, v);
        }
        let d = self.reg(dst)?;
        let v = match (d, src) {
            (Val::Num(a), Val::Num(b)) => Val::Num(if wide {
                alu64(code, op.off, a, b)
            } else {
                u64::from(alu32(code, op.off, a as u32, b as u32))
            }),
            (Val::Ptr(r, o), Val::Num(b)) if wide && code == 0x00 => {
                Val::Ptr(r, o.wrapping_add(b as i64))
            }
            (Val::Num(a), Val::Ptr(r, o)) if wide && code == 0x00 => {
                Val::Ptr(r, o.wrapping_add(a as i64))
            }
            (Val::Ptr(r, o), Val::Num(b)) if wide && code == 0x10 => {
                Val::Ptr(r, o.wrapping_sub(b as i64))
            }
            (Val::Ptr(r, o), Val::Ptr(s, p)) if wide && code == 0x10 && r == s => {
                Val::Num(o.wrapping_sub(p) as u64)
            }
            _ => return Err("arithmetic on a pointer or a map"),
        };
        self.set(dst, v)
    }

    fn jump(&self, cond: u8, narrow: bool, a: Val, b: Val) -> Step<bool> {
        let (x, y) = match (a, b) {
            (Val::Num(x), Val::Num(y)) => (x, y),
            (Val::Ptr(r, o), Val::Ptr(s, p)) if r == s && !narrow => (o as u64, p as u64),
            // A pointer is never NULL.
            (Val::Ptr(..), Val::Num(0)) | (Val::Num(0), Val::Ptr(..))
                if !narrow && matches!(cond, 0x10 | 0x50) =>
            {
                return Ok(cond == 0x50);
            }
            _ => return Err("a comparison of a pointer with what is not of its region"),
        };
        let (x, y) = if narrow {
            (x & 0xffff_ffff, y & 0xffff_ffff)
        } else {
            (x, y)
        };
        let (sx, sy) = if narrow {
            (i64::from(x as u32 as i32), i64::from(y as u32 as i32))
        } else {
            (x as i64, y as i64)
        };
        Ok(match cond {
            0x10 => x == y,
            0x20 => x > y,
            0x30 => x >= y,
            0x40 => x & y != 0,
            0x50 => x != y,
            0x60 => sx > sy,
            0x70 => sx >= sy,
            0xa0 => x < y,
            0xb0 => x <= y,
            0xc0 => sx < sy,
            0xd0 => sx <= sy,
            _ => return Err("an unknown jump"),
        })
    }

    fn atomic(&mut self, op: Op) -> Step<()> {
        let size = size_of(op.code);
        let base = self.reg(op.dst)?;
        let Val::Num(src) = self.reg(op.src)? else {
            return Err("an atomic operation with a pointer");
        };
        let Val::Num(old) = self.load(base, op.off, size)? else {
            return Err("an atomic operation on a pointer");
        };
        let mask = if size == 8 { u64::MAX } else { 0xffff_ffff };
        let kind = op.imm as u32;
        let new = match kind & !1 {
            0x00 => old.wrapping_add(src),
            0x40 => old | src,
            0x50 => old & src,
            0xa0 => old ^ src,
            0xe0 => src,
            0xf0 => {
                let Val::Num(expect) = self.reg(0)? else {
                    return Err("an atomic comparison with a pointer");
                };
                if expect & mask == old { src } else { old }
            }
            _ => return Err("an unknown atomic operation"),
        } & mask;
        self.store(base, op.off, size, Val::Num(new))?;
        if kind == 0xf1 {
            self.regs[0] = Val::Num(old);
        } else if kind & 1 != 0 {
            self.set(op.src, Val::Num(old))?;
        }
        Ok(())
    }

    /// A region's length.
    fn region_len(&self, r: Region) -> Step<u64> {
        Ok(match r {
            Region::Ctx => self.ctx.size(),
            Region::Sock => ctx::SOCK_SIZE,
            Region::Stack(_) => STACK,
            Region::Elem(e) => {
                let el = self.elems.get(e as usize).ok_or("no such element")?;
                u64::from(self.bpf.map(el.map).ok_or("a map that is gone")?.value_size)
            }
            Region::Record(i) => {
                let r = self.records.get(i as usize).ok_or("no such record")?;
                if !r.open {
                    return Err("a record already submitted or discarded");
                }
                r.len
            }
            Region::Optval => match &self.ctx {
                Context::Sockopt(o) => o.optval.len() as u64,
                _ => return Err("no option's bytes"),
            },
        })
    }

    /// Where an access of `size` bytes at `off` from `base` falls: its region and offset, in
    /// bounds.
    pub(crate) fn place(&self, base: Val, off: i64, size: u64) -> Step<(Region, u64)> {
        let Val::Ptr(r, o) = base else {
            return Err("memory reached through what is not a pointer");
        };
        let at = o.checked_add(off).ok_or("an access out of bounds")?;
        let at = u64::try_from(at).map_err(|_| "an access out of bounds")?;
        let len = self.region_len(r)?;
        if at.checked_add(size).is_none_or(|end| end > len) {
            return Err("an access out of bounds");
        }
        Ok((r, at))
    }

    fn load(&mut self, base: Val, off: i32, size: u64) -> Step<Val> {
        let (r, at) = self.place(base, i64::from(off), size)?;
        match r {
            Region::Ctx => ctx::load(self.ctx, self.attach, at, size),
            Region::Sock => ctx::sock_load(self.ctx.sock(), at, size),
            Region::Stack(f) => {
                if let Some(v) = self.spilled_at(f, at, size)? {
                    return Ok(v);
                }
                let mut b = [0u8; 8];
                self.read(r, at, &mut b[..size as usize])?;
                Ok(Val::Num(u64::from_le_bytes(b)))
            }
            _ => {
                let mut b = [0u8; 8];
                self.read(r, at, &mut b[..size as usize])?;
                Ok(Val::Num(u64::from_le_bytes(b)))
            }
        }
    }

    /// A pointer spilled where a load of `size` at `at` of frame `f` reads: the pointer for a
    /// whole aligned slot, a fault for part of one.
    fn spilled_at(&self, f: u8, at: u64, size: u64) -> Step<Option<Val>> {
        let first = at & !7;
        let last = (at + size - 1) & !7;
        let mut slot = first;
        while slot <= last {
            if let Some(v) = self.spilled.get(&(f, slot)) {
                if size == 8 && at == slot {
                    return Ok(Some(*v));
                }
                return Err("part of a pointer read from the stack");
            }
            slot += 8;
        }
        Ok(None)
    }

    fn store(&mut self, base: Val, off: i32, size: u64, v: Val) -> Step<()> {
        let (r, at) = self.place(base, i64::from(off), size)?;
        let n = match v {
            Val::Num(n) => n,
            Val::Unset => return Err("a register read before it was written"),
            ptr => {
                // A pointer may be kept only in a whole, aligned stack slot.
                let Region::Stack(f) = r else {
                    return Err("a pointer stored outside the stack");
                };
                if size != 8 || at % 8 != 0 {
                    return Err("a pointer stored in part of a stack slot");
                }
                self.spilled.insert((f, at), ptr);
                return Ok(());
            }
        };
        let bytes = n.to_le_bytes();
        match r {
            Region::Ctx => ctx::store(self.ctx, self.attach, at, size, n),
            Region::Sock => Err("a write to the socket's fields"),
            Region::Stack(f) => {
                let first = at & !7;
                let last = (at + size - 1) & !7;
                self.spilled.remove(&(f, first));
                self.spilled.remove(&(f, last));
                self.write(r, at, &bytes[..size as usize])
            }
            _ => self.write(r, at, &bytes[..size as usize]),
        }
    }

    /// Reads bytes of a region that holds bytes (not the context's fields).
    pub(crate) fn read(&mut self, r: Region, at: u64, buf: &mut [u8]) -> Step<()> {
        let len = buf.len();
        let at_us = at as usize;
        match r {
            Region::Stack(f) => {
                let s = self
                    .frames
                    .get(usize::from(f))
                    .ok_or("a frame that is gone")?;
                buf.copy_from_slice(s.stack.get(at_us..at_us + len).ok_or("out of bounds")?);
            }
            Region::Optval => {
                let Context::Sockopt(o) = &self.ctx else {
                    return Err("no option's bytes");
                };
                buf.copy_from_slice(o.optval.get(at_us..at_us + len).ok_or("out of bounds")?);
            }
            Region::Elem(e) => {
                let el = self.elems.get(e as usize).ok_or("no such element")?;
                let m = self.bpf.map(el.map).ok_or("a map that is gone")?;
                let cost = search_cost(el.key.len(), m.elems.len());
                let key = &el.key;
                if m.flags & crate::map::WRONLY_PROG != 0 {
                    return Err("a read of a map its programs may only write");
                }
                match m.elems.get(key) {
                    Some(v) => {
                        buf.copy_from_slice(v.get(at_us..at_us + len).ok_or("out of bounds")?)
                    }
                    None if m.ty.is_array() => buf.fill(0),
                    None => return Err("an element that was deleted"),
                }
                self.spend(cost)?;
            }
            Region::Record(i) => {
                let (ring, pos) = self.record_at(i, at)?;
                self.ring_read(ring, pos, buf)?;
            }
            Region::Ctx | Region::Sock => return Err("the context read as bytes"),
        }
        Ok(())
    }

    /// Writes bytes of a region that holds bytes.
    pub(crate) fn write(&mut self, r: Region, at: u64, data: &[u8]) -> Step<()> {
        let at_us = at as usize;
        let len = data.len();
        match r {
            Region::Stack(f) => {
                let s = self
                    .frames
                    .get_mut(usize::from(f))
                    .ok_or("a frame that is gone")?;
                s.stack
                    .get_mut(at_us..at_us + len)
                    .ok_or("out of bounds")?
                    .copy_from_slice(data);
            }
            Region::Optval => {
                let Context::Sockopt(o) = &mut self.ctx else {
                    return Err("no option's bytes");
                };
                o.optval
                    .get_mut(at_us..at_us + len)
                    .ok_or("out of bounds")?
                    .copy_from_slice(data);
            }
            Region::Elem(e) => {
                let el = self.elems.get_mut(e as usize).ok_or("no such element")?;
                let m = self.bpf.map_mut(el.map).ok_or("a map that is gone")?;
                if m.flags & crate::map::RDONLY_PROG != 0 {
                    return Err("a write to a map its programs may only read");
                }
                let array = m.ty.is_array();
                let full = m.user_value_size();
                // The search, and an array's first write: its element made, and scanned for
                // zeros at the end.
                let mut cost = search_cost(el.key.len(), m.elems.len());
                if array && !el.written {
                    cost += full as u64 / 8;
                }
                let v = match m.elems.get_mut(&el.key) {
                    Some(v) => v,
                    None if array => m
                        .elems
                        .entry(el.key.clone())
                        .or_insert_with(|| vec![0; full]),
                    None => return Err("an element that was deleted"),
                };
                v.get_mut(at_us..at_us + len)
                    .ok_or("out of bounds")?
                    .copy_from_slice(data);
                el.written |= array;
                self.spend(cost)?;
            }
            Region::Record(i) => {
                let (ring, pos) = self.record_at(i, at)?;
                self.ring_write(ring, pos, data)?;
            }
            Region::Ctx | Region::Sock => return Err("the context written as bytes"),
        }
        Ok(())
    }

    /// An open record's ring and the position of its byte `at`.
    fn record_at(&self, i: u32, at: u64) -> Step<(ObjId, u64)> {
        let r = self.records.get(i as usize).ok_or("no such record")?;
        if !r.open {
            return Err("a record already submitted or discarded");
        }
        Ok((r.ring, r.pos.wrapping_add(8).wrapping_add(at)))
    }

    /// Where ring position `pos` of `ring`'s data is in its memory, and how many bytes from there
    /// lie before the data's end (the rest wrap to its start).
    fn ring_span(&self, ring: ObjId, pos: u64, len: usize) -> Step<(u64, usize)> {
        let size = u64::from(self.bpf.map(ring).ok_or("a map that is gone")?.max_entries);
        if !size.is_power_of_two() {
            return Err("a ring buffer of no size");
        }
        let start = pos & (size - 1);
        Ok((
            crate::ring::DATA + start,
            (size - start).min(len as u64) as usize,
        ))
    }

    /// Reads `buf.len()` bytes at ring position `pos` of `ring`'s data, wrapping at its end.
    pub(crate) fn ring_read(&mut self, ring: ObjId, pos: u64, buf: &mut [u8]) -> Step<()> {
        let (at, first) = self.ring_span(ring, pos, buf.len())?;
        let (x, y) = buf.split_at_mut(first);
        if self.env.ring_read(ring, at, x)
            && (y.is_empty() || self.env.ring_read(ring, crate::ring::DATA, y))
        {
            Ok(())
        } else {
            Err("a ring buffer's memory out of reach")
        }
    }

    /// Writes `data` at ring position `pos` of `ring`'s data, wrapping at its end.
    pub(crate) fn ring_write(&mut self, ring: ObjId, pos: u64, data: &[u8]) -> Step<()> {
        let (at, first) = self.ring_span(ring, pos, data.len())?;
        let (x, y) = data.split_at(first);
        if self.env.ring_write(ring, at, x)
            && (y.is_empty() || self.env.ring_write(ring, crate::ring::DATA, y))
        {
            Ok(())
        } else {
            Err("a ring buffer's memory out of reach")
        }
    }

    /// Discards every record still open; whether there was one.
    fn discard_open(&mut self) -> bool {
        let mut any = false;
        for i in 0..self.records.len() {
            if self.records[i].open {
                any = true;
                let _ = self.close_record(i as u32, true);
            }
        }
        any
    }

    /// Puts written array elements back in their canonical form: one all zeros is not held.
    fn settle_elems(&mut self) {
        for el in self.elems.iter().filter(|el| el.written) {
            if let Some(m) = self.bpf.map_mut(el.map)
                && m.elems
                    .get(&el.key)
                    .is_some_and(|v| v.iter().all(|&b| b == 0))
            {
                m.elems.remove(&el.key);
            }
        }
    }

    pub(crate) fn get_retval(&self) -> i32 {
        match &self.ctx {
            Context::Sockopt(o) => o.retval,
            _ => self.retval,
        }
    }

    pub(crate) fn set_retval(&mut self, v: i32) {
        match &mut self.ctx {
            Context::Sockopt(o) => o.retval = v,
            _ => self.retval = v,
        }
    }

    /// The map a helper's argument names, and its type.
    pub(crate) fn map_arg(&self, r: u8) -> Step<(ObjId, MapType)> {
        let Val::Map(p) = self.reg(r)? else {
            return Err("a helper given what is not a map");
        };
        let map = *self
            .maps
            .get(p as usize)
            .ok_or("a map not in the program")?;
        Ok((map, self.bpf.map(map).ok_or("a map that is gone")?.ty))
    }

    /// `len` bytes a helper reads through the pointer in `r`, each eight a step.
    pub(crate) fn bytes_arg(&mut self, r: u8, len: u64) -> Step<Vec<u8>> {
        self.spend(len / 8)?;
        let base = self.reg(r)?;
        let (region, at) = self.place(base, 0, len)?;
        if let Region::Stack(f) = region
            && len > 0
            && self
                .spilled
                .range((f, at & !7)..=(f, (at + len - 1) & !7))
                .next()
                .is_some()
        {
            return Err("a pointer handed to a helper as bytes");
        }
        let mut b = vec![0u8; len as usize];
        if matches!(region, Region::Ctx | Region::Sock) {
            return Err("the context handed to a helper as bytes");
        }
        self.read(region, at, &mut b)?;
        Ok(b)
    }
}

/// The steps a search of a map of `n` elements for a key of `len` bytes costs: the key's words
/// at each level of the tree.
pub(crate) fn search_cost(len: usize, n: usize) -> u64 {
    (len as u64 / 8 + 1) * u64::from(n.max(1).ilog2() + 1)
}

/// The target record of a jump or call.
fn target(op: Op) -> Step<usize> {
    usize::try_from(op.off).map_err(|_| "a jump out of the program")
}

/// The bytes of a memory instruction's size field.
fn size_of(code: u8) -> u64 {
    match code & 0x18 {
        0x00 => 4,
        0x08 => 2,
        0x10 => 1,
        _ => 8,
    }
}

/// `n`'s low `size` bytes, sign-extended.
pub(crate) fn sign_extend(n: u64, size: u64) -> u64 {
    match size {
        1 => n as u8 as i8 as i64 as u64,
        2 => n as u16 as i16 as i64 as u64,
        4 => n as u32 as i32 as i64 as u64,
        _ => n,
    }
}

/// A 64-bit operation of the instruction set, by its code: division by zero gives 0, and the
/// remainder by zero leaves the dividend; `off` 1 makes division and remainder signed.
pub(crate) fn alu64(code: u8, off: i32, a: u64, b: u64) -> u64 {
    let signed = off == 1;
    match code {
        0x00 => a.wrapping_add(b),
        0x10 => a.wrapping_sub(b),
        0x20 => a.wrapping_mul(b),
        0x30 if b == 0 => 0,
        0x30 if signed => (a as i64).wrapping_div(b as i64) as u64,
        0x30 => a / b,
        0x40 => a | b,
        0x50 => a & b,
        0x60 => a << (b & 63),
        0x70 => a >> (b & 63),
        0x80 => a.wrapping_neg(),
        0x90 if b == 0 => a,
        0x90 if signed => (a as i64).wrapping_rem(b as i64) as u64,
        0x90 => a % b,
        0xa0 => a ^ b,
        0xc0 => ((a as i64) >> (b & 63)) as u64,
        _ => a,
    }
}

/// A 32-bit operation, its result to be zero-extended.
pub(crate) fn alu32(code: u8, off: i32, a: u32, b: u32) -> u32 {
    let signed = off == 1;
    match code {
        0x00 => a.wrapping_add(b),
        0x10 => a.wrapping_sub(b),
        0x20 => a.wrapping_mul(b),
        0x30 if b == 0 => 0,
        0x30 if signed => (a as i32).wrapping_div(b as i32) as u32,
        0x30 => a / b,
        0x40 => a | b,
        0x50 => a & b,
        0x60 => a << (b & 31),
        0x70 => a >> (b & 31),
        0x80 => a.wrapping_neg(),
        0x90 if b == 0 => a,
        0x90 if signed => (a as i32).wrapping_rem(b as i32) as u32,
        0x90 => a % b,
        0xa0 => a ^ b,
        0xc0 => ((a as i32) >> (b & 31)) as u32,
        _ => a,
    }
}
