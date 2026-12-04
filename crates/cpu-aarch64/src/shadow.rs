//! The shadow: the interpreter's hot loop walks a code page's execution-ready operations.
//!
//! Beside each cached page of decoded instructions ([`crate::code_cache`]) lies one [`Op`] per
//! instruction: the operation chosen, its registers and immediates resolved, and a branch
//! target inside the page stored as a slot index. A slot not lowered yet is [`Op::Decode`],
//! which fetches, decodes and lowers its instruction in place and then runs it.
//!
//! The walk keeps a cursor on the current page, in three modes: [`Cpu::run_raw`] goes on across
//! pages, [`Cpu::run_block`] stops after a basic block, and the page loops ([`Cpu::run_page`]
//! and its kin) stop where their contracts say and count block starts. ([`Cpu::step_one`] stays
//! on the decoded instructions.) Straight-line code is the next slot; only leaving the page
//! goes back to the page lookup. The program counter, the retired count and the budget are
//! settled from the cursor at branches and exits, not per instruction, and the budget's end is
//! a stop index on the page, so a run stops on exactly the instruction a one-at-a-time loop
//! stops on.

use wasmshim_cpu::{Event, Fault, GuestMemory, MemFault};

use crate::code_cache::{CodeCache, PAGE_INSNS};
use crate::exec::{add_with_carry, read_sized, write_sized};
use crate::inst::*;
use crate::{Cpu, syscall_frame};

/// A branch target outside the page (in `ti`).
const FAR: u16 = u16::MAX;

/// The modes of the page walk: `run_raw` (on across pages), `run_block` (one basic block),
/// the page loops (one page, with their stops).
const RAW: u8 = 0;
const BLOCK: u8 = 1;
const PAGE: u8 = 2;

/// What the page loops stop at and count (see [`Cpu::shadow_page`]).
pub(crate) struct Stops<'a> {
    /// Entries of translated code, one bit per instruction of the page.
    pub(crate) entries: &'a [u64; 16],
    /// Block-start counts, by instruction of the page.
    pub(crate) counts: &'a mut [u16],
    /// Stop at the first block start after this many instructions.
    pub(crate) stop_at: u64,
    /// The budget of the call.
    pub(crate) budget: u64,
}

impl Stops<'_> {
    /// No stops (the raw and block modes).
    fn none() -> Self {
        Stops {
            entries: &[0; 16],
            counts: &mut [],
            stop_at: u64::MAX,
            budget: 0,
        }
    }
}

/// Addressing of the memory operations: `[rn, #imm]`, `[rn, #imm]!` and `[rn], #imm`.
const OFFSET: u8 = 0;
const PRE: u8 = 1;
const POST: u8 = 2;

/// One execution-ready operation (16 bytes). Register fields hold [`Reg`] numbers (31 is ZR,
/// 32 is SP, as in [`Inst`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Op {
    /// Not lowered yet: fetch, decode and lower in place, then run.
    Decode,
    /// No specialised form: [`Cpu::execute`] on the page's decoded instruction. Never a
    /// branch.
    Generic,
    /// `rd = value` (`ADR`, `ADRP`, `MOVZ`, `MOVN`; `rd` is never ZR).
    Const {
        rd: Reg,
        value: u64,
    },
    /// `rd = rn + imm` (64-bit `ADD`/`SUB` immediate without flags; a subtraction's
    /// immediate is negated).
    AddI {
        rd: Reg,
        rn: Reg,
        imm: u64,
    },
    /// `rd = (rn + imm) as u32` (32-bit).
    AddI32 {
        rd: Reg,
        rn: Reg,
        imm: u32,
    },
    /// `SUBS` (`CMP`) with an immediate.
    SubsI {
        sf: bool,
        rd: Reg,
        rn: Reg,
        imm: u64,
    },
    /// `rd = rm` (`MOV` register, 64-bit: `ORR rd, xzr, rm`).
    Mov {
        rd: Reg,
        rm: Reg,
    },
    /// `rd = rm as u32`.
    Mov32 {
        rd: Reg,
        rm: Reg,
    },
    /// `rd = rn + (rm << lsl)` (64-bit, no flags).
    AddR {
        rd: Reg,
        rn: Reg,
        rm: Reg,
        lsl: u8,
    },
    /// `rd = rn - (rm << lsl)` (64-bit, no flags).
    SubR {
        rd: Reg,
        rn: Reg,
        rm: Reg,
        lsl: u8,
    },
    /// `rd = rn & rm` / `|` / `^` (64-bit, unshifted, no flags).
    AndR {
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    OrrR {
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    EorR {
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    /// `SUBS` (`CMP`) with an unshifted register.
    SubsR {
        sf: bool,
        rd: Reg,
        rn: Reg,
        rm: Reg,
    },
    /// `rd = rn & imm` / `|` / `^` (64-bit logical immediate, no flags).
    AndI {
        rd: Reg,
        rn: Reg,
        imm: u64,
    },
    OrrI {
        rd: Reg,
        rn: Reg,
        imm: u64,
    },
    /// `LDR` (zero-extending, general register) of `bytes` 1, 2, 4 or 8, addressed by `rn`,
    /// `imm` and `wb` ([`OFFSET`], [`PRE`] or [`POST`]).
    Ldr {
        bytes: u8,
        rt: Reg,
        rn: Reg,
        wb: u8,
        imm: i32,
    },
    /// `STR` (general register), addressed as [`Op::Ldr`].
    Str {
        bytes: u8,
        rt: Reg,
        rn: Reg,
        wb: u8,
        imm: i32,
    },
    /// `LDP` of two 64-bit general registers, addressed as [`Op::Ldr`].
    Ldp {
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        wb: u8,
        imm: i32,
    },
    /// `STP` of two 64-bit general registers.
    Stp {
        rt: Reg,
        rt2: Reg,
        rn: Reg,
        wb: u8,
        imm: i32,
    },
    /// `B` (`ti`: the target's slot, or [`FAR`]).
    B {
        ti: u16,
        target: u64,
    },
    /// `BL`.
    Bl {
        ti: u16,
        target: u64,
    },
    /// `B.cond`.
    BCond {
        cond: Cond,
        ti: u16,
        target: u64,
    },
    /// `CBZ`/`CBNZ`.
    Cbz {
        sf: bool,
        nonzero: bool,
        rt: Reg,
        ti: u16,
        target: u64,
    },
    /// `TBZ`/`TBNZ`.
    Tbz {
        nonzero: bool,
        rt: Reg,
        bit: u8,
        ti: u16,
        target: u64,
    },
    /// `BR`/`RET` (`link == false`) and `BLR`.
    Br {
        link: bool,
        rn: Reg,
    },
    /// `SVC`.
    Svc,
}

/// The slot of `target` if it lies in `pc`'s page, else [`FAR`].
fn slot_of(pc: u64, target: u64) -> u16 {
    if target >> 12 == pc >> 12 {
        ((target >> 2) & (PAGE_INSNS as u64 - 1)) as u16
    } else {
        FAR
    }
}

/// `mode` as (`wb`, `imm`) for the memory operations, if it is not a register offset.
fn addressing(mode: AddrMode) -> Option<(u8, i32)> {
    let (wb, imm) = match mode {
        AddrMode::Offset(imm) => (OFFSET, imm),
        AddrMode::PreIndex(imm) => (PRE, imm),
        AddrMode::PostIndex(imm) => (POST, imm),
        AddrMode::Register { .. } => return None,
    };
    Some((wb, i32::try_from(imm).ok()?))
}

/// The operation for `inst` at `pc`.
pub(crate) fn lower(inst: Inst, pc: u64) -> Op {
    let rel = |offset: i64| pc.wrapping_add(offset as u64);
    match inst {
        Inst::Adr { rd, imm, page } if rd != ZR => Op::Const {
            rd,
            value: (if page { pc & !0xfff } else { pc }).wrapping_add(imm as u64),
        },
        Inst::MovWide {
            sf,
            op: op @ (MovOp::Z | MovOp::N),
            rd,
            imm16,
            shift,
        } if rd != ZR => {
            let imm = u64::from(imm16) << shift;
            let v = if op == MovOp::N { !imm } else { imm };
            Op::Const {
                rd,
                value: if sf { v } else { v as u32 as u64 },
            }
        }
        Inst::AddSubImm {
            sf,
            sub,
            set_flags: false,
            rd,
            rn,
            imm,
        } => {
            let imm = if sub { imm.wrapping_neg() } else { imm };
            if sf {
                Op::AddI { rd, rn, imm }
            } else {
                Op::AddI32 {
                    rd,
                    rn,
                    imm: imm as u32,
                }
            }
        }
        Inst::AddSubImm {
            sf,
            sub: true,
            set_flags: true,
            rd,
            rn,
            imm,
        } => Op::SubsI { sf, rd, rn, imm },
        Inst::LogicShifted {
            sf,
            op: LogicOp::Orr,
            invert: false,
            rd,
            rn: ZR,
            rm,
            amount: 0,
            ..
        } => {
            if sf {
                Op::Mov { rd, rm }
            } else {
                Op::Mov32 { rd, rm }
            }
        }
        Inst::AddSubShifted {
            sf: true,
            sub,
            set_flags: false,
            rd,
            rn,
            rm,
            shift: Shift::Lsl,
            amount: lsl,
        } => {
            if sub {
                Op::SubR { rd, rn, rm, lsl }
            } else {
                Op::AddR { rd, rn, rm, lsl }
            }
        }
        Inst::LogicShifted {
            sf: true,
            op,
            invert: false,
            rd,
            rn,
            rm,
            amount: 0,
            ..
        } => match op {
            LogicOp::And => Op::AndR { rd, rn, rm },
            LogicOp::Orr => Op::OrrR { rd, rn, rm },
            LogicOp::Eor => Op::EorR { rd, rn, rm },
            LogicOp::Ands => Op::Generic,
        },
        Inst::AddSubShifted {
            sf,
            sub: true,
            set_flags: true,
            rd,
            rn,
            rm,
            amount: 0,
            ..
        } => Op::SubsR { sf, rd, rn, rm },
        Inst::LogicImm {
            sf: true,
            op,
            rd,
            rn,
            imm,
        } => match op {
            LogicOp::And => Op::AndI { rd, rn, imm },
            LogicOp::Orr => Op::OrrI { rd, rn, imm },
            _ => Op::Generic,
        },
        Inst::LoadStore {
            op: op @ (MemOp::Load | MemOp::Store),
            bytes,
            rt,
            rn,
            mode,
        } if bytes <= 8 => match addressing(mode) {
            Some((wb, imm)) if op == MemOp::Load => Op::Ldr {
                bytes,
                rt,
                rn,
                wb,
                imm,
            },
            Some((wb, imm)) => Op::Str {
                bytes,
                rt,
                rn,
                wb,
                imm,
            },
            None => Op::Generic,
        },
        Inst::LoadStorePair {
            load,
            vector: false,
            signed: false,
            bytes: 8,
            rt,
            rt2,
            rn,
            mode,
        } => match addressing(mode) {
            Some((wb, imm)) if load => Op::Ldp {
                rt,
                rt2,
                rn,
                wb,
                imm,
            },
            Some((wb, imm)) => Op::Stp {
                rt,
                rt2,
                rn,
                wb,
                imm,
            },
            None => Op::Generic,
        },
        Inst::Branch { link, offset } => {
            let target = rel(offset);
            let ti = slot_of(pc, target);
            if link {
                Op::Bl { ti, target }
            } else {
                Op::B { ti, target }
            }
        }
        Inst::BranchCond { cond, offset } => {
            let target = rel(offset);
            Op::BCond {
                cond,
                ti: slot_of(pc, target),
                target,
            }
        }
        Inst::CompareBranch {
            sf,
            nonzero,
            rt,
            offset,
        } => {
            let target = rel(offset);
            Op::Cbz {
                sf,
                nonzero,
                rt,
                ti: slot_of(pc, target),
                target,
            }
        }
        Inst::TestBranch {
            nonzero,
            rt,
            bit,
            offset,
        } => {
            let target = rel(offset);
            Op::Tbz {
                nonzero,
                rt,
                bit,
                ti: slot_of(pc, target),
                target,
            }
        }
        Inst::BranchReg { op, rn } => Op::Br {
            link: op == BranchRegOp::Blr,
            rn,
        },
        Inst::Svc { .. } => Op::Svc,
        _ => Op::Generic,
    }
}

impl Cpu {
    /// [`Cpu::run_raw`] on the shadow (see the module documentation); `cache` is this CPU's
    /// code cache, taken out of it for the run.
    pub(crate) fn shadow_raw(
        &mut self,
        cache: &mut CodeCache,
        mem: &mut dyn GuestMemory,
        budget: u64,
    ) -> Event {
        let mut left = budget;
        let mut stops = Stops::none();
        cache.sync(mem);
        loop {
            if left == 0 {
                return Event::Yield;
            }
            let pc = self.pc;
            if pc & 3 != 0 {
                return Event::Fault(Fault::Alignment { pc, addr: pc });
            }
            let epoch = cache.epoch();
            let page = cache.page(mem, pc);
            match self
                .run_page_shadow::<RAW, false, false>(page, mem, pc, &mut left, epoch, &mut stops)
            {
                Exit::Fall | Exit::Jump | Exit::Stop => {}
                Exit::CodeChanged => cache.sync(mem),
                Exit::Event(event) => return event,
            }
        }
    }

    /// [`Cpu::run_block`] on the shadow: stops after the first branch, taken or not.
    pub(crate) fn shadow_block(
        &mut self,
        cache: &mut CodeCache,
        mem: &mut dyn GuestMemory,
        budget: u64,
    ) -> Option<Event> {
        let mut left = budget;
        let mut stops = Stops::none();
        cache.sync(mem);
        loop {
            if left == 0 {
                return None;
            }
            let pc = self.pc;
            if pc & 3 != 0 {
                return Some(Event::Fault(Fault::Alignment { pc, addr: pc }));
            }
            let epoch = cache.epoch();
            let page = cache.page(mem, pc);
            match self
                .run_page_shadow::<BLOCK, false, false>(page, mem, pc, &mut left, epoch, &mut stops)
            {
                // Straight-line code goes on into the next page.
                Exit::Fall => {}
                Exit::Jump | Exit::Stop => return None,
                Exit::CodeChanged => cache.sync(mem),
                Exit::Event(event) => return Some(event),
            }
        }
    }

    /// The page loops ([`Cpu::run_page`] and its kin) on the shadow: one page, stopping at a
    /// page change, a store that changed code, a branch to an entry marked in `stops`
    /// (`ENTRIES`), or (`COUNT`) the first block start after `stops.stop_at` instructions,
    /// counting the block starts it passes in `stops.counts`.
    pub(crate) fn shadow_page<const ENTRIES: bool, const COUNT: bool>(
        &mut self,
        cache: &mut CodeCache,
        mem: &mut dyn GuestMemory,
        budget: u64,
        stops: &mut Stops<'_>,
    ) -> Option<Event> {
        let mut left = budget;
        cache.sync(mem);
        if left == 0 {
            return None;
        }
        let pc = self.pc;
        if pc & 3 != 0 {
            return Some(Event::Fault(Fault::Alignment { pc, addr: pc }));
        }
        let epoch = cache.epoch();
        let page = cache.page(mem, pc);
        match self.run_page_shadow::<PAGE, ENTRIES, COUNT>(page, mem, pc, &mut left, epoch, stops) {
            Exit::Fall | Exit::Jump | Exit::Stop => None,
            Exit::CodeChanged => {
                cache.sync(mem);
                None
            }
            Exit::Event(event) => Some(event),
        }
    }

    /// Runs `page` from `pc` until the cursor leaves it, the budget `left` is used up, code
    /// changed (the code epoch is no longer `epoch`), an event, or a stop of `MODE`; settles
    /// `self.pc`, `self.retired` and `left`.
    #[inline(always)]
    fn run_page_shadow<const MODE: u8, const ENTRIES: bool, const COUNT: bool>(
        &mut self,
        page: &mut crate::code_cache::CodePage,
        mem: &mut dyn GuestMemory,
        pc: u64,
        left: &mut u64,
        epoch: u64,
        stops: &mut Stops<'_>,
    ) -> Exit {
        let base = pc & !0xfff;
        let mut i = ((pc >> 2) as usize) & (PAGE_INSNS - 1);
        // The current straight run started at slot `start` with `budget` left; it ends at
        // `stop` at the latest (the page's end or the budget's).
        let mut start = i;
        let mut budget = *left;
        let mut stop = stop_at(i, budget);
        let pc_of = |i: usize| base.wrapping_add((i as u64) << 2);

        // `n` instructions of the current run retired; the cursor goes to `at`.
        macro_rules! settle {
            ($n:expr) => {{
                let n = $n as u64;
                self.retired += n;
                budget -= n;
                *left = budget;
            }};
        }
        // Leaves the page: `done` instructions of the run retired, the next pc is `next`.
        macro_rules! leave {
            ($done:expr, $next:expr, $exit:expr) => {{
                settle!($done);
                self.pc = $next;
                return $exit;
            }};
        }
        // The instruction at `i` faulted: it did not retire, the pc stays on it.
        macro_rules! fault {
            ($fault:expr) => {{
                let fault = $fault;
                leave!(i - start, pc_of(i), Exit::Event(Event::Fault(fault)))
            }};
        }
        let mem_fault = |i: usize, fault: MemFault| Fault::Memory {
            pc: pc_of(i),
            fault,
        };
        // The branch at `i` ended its block and the next instruction, slot `n` of this page
        // (`PAGE_INSNS`: the next page), starts one: the block and page modes stop here or count
        // it, and otherwise the cursor goes on there.
        macro_rules! block_start {
            ($n:expr) => {{
                let n: usize = $n;
                settle!(i + 1 - start);
                if MODE == BLOCK || n >= PAGE_INSNS {
                    self.pc = pc_of(n);
                    return Exit::Stop;
                }
                if MODE == PAGE {
                    if ENTRIES && stops.entries[n / 64] & (1 << (n % 64)) != 0 {
                        self.pc = pc_of(n);
                        return Exit::Stop;
                    }
                    if COUNT {
                        if stops.budget - budget >= stops.stop_at {
                            self.pc = pc_of(n);
                            return Exit::Stop;
                        }
                        if let Some(c) = stops.counts.get_mut(n) {
                            *c = c.saturating_add(1);
                        }
                    }
                }
                i = n;
                start = i;
                stop = stop_at(i, budget);
                continue;
            }};
        }
        // A taken branch at `i` to slot `ti` (or, if FAR, to `target`).
        macro_rules! jump {
            ($ti:expr, $target:expr) => {{
                let (ti, target) = ($ti, $target);
                if ti == FAR {
                    settle!(i + 1 - start);
                    self.pc = target;
                    return Exit::Jump;
                }
                block_start!(usize::from(ti))
            }};
        }
        // A branch at `i` not taken: in the block and page modes the next instruction starts a
        // block.
        macro_rules! not_taken {
            () => {{
                if MODE != RAW {
                    block_start!(i + 1)
                }
            }};
        }
        // The address of a memory operation at `i`, and its base after write-back; faults if
        // the base is a misaligned SP.
        macro_rules! address {
            ($rn:expr, $wb:expr, $imm:expr) => {{
                let base = self.x[usize::from($rn)];
                if $rn == SP && base & 0xf != 0 {
                    fault!(Fault::Alignment {
                        pc: pc_of(i),
                        addr: base
                    });
                }
                let moved = base.wrapping_add($imm as i64 as u64);
                if $wb == POST {
                    (base, moved)
                } else {
                    (moved, moved)
                }
            }};
        }
        // After a store: if code changed, the next instruction must see it.
        macro_rules! stored {
            () => {{
                if mem.code_epoch() != epoch {
                    leave!(i + 1 - start, pc_of(i + 1), Exit::CodeChanged);
                }
            }};
        }

        loop {
            if i >= stop {
                leave!(i - start, pc_of(i), Exit::Fall);
            }
            match page.ops[i & (PAGE_INSNS - 1)] {
                Op::Decode => {
                    let pc = pc_of(i);
                    match page.inst(mem, i, pc) {
                        Ok(inst) => page.ops[i & (PAGE_INSNS - 1)] = lower(inst, pc),
                        Err(f) => fault!(f),
                    }
                    continue;
                }
                Op::Generic => {
                    let inst = page.decoded(i);
                    let pc = pc_of(i);
                    match self.execute(mem, inst, pc) {
                        Ok(None) => {
                            if inst.may_write_memory() {
                                stored!();
                            }
                        }
                        Ok(Some(event)) => {
                            // `execute` set the pc.
                            settle!(i + 1 - start);
                            return Exit::Event(event);
                        }
                        Err(f) => fault!(f),
                    }
                }
                Op::Const { rd, value } => self.x[usize::from(rd)] = value,
                Op::AddI { rd, rn, imm } => {
                    let v = self.x[usize::from(rn)].wrapping_add(imm);
                    self.set_reg(rd, v);
                }
                Op::AddI32 { rd, rn, imm } => {
                    let v = (self.x[usize::from(rn)] as u32).wrapping_add(imm);
                    self.set_reg(rd, u64::from(v));
                }
                Op::SubsI { sf, rd, rn, imm } => {
                    let (r, nzcv) = add_with_carry(sf, self.x[usize::from(rn)], !imm, true);
                    self.set_nzcv_bits(nzcv);
                    self.set_reg(rd, if sf { r } else { r as u32 as u64 });
                }
                Op::Mov { rd, rm } => {
                    let v = self.x[usize::from(rm)];
                    self.set_reg(rd, v);
                }
                Op::Mov32 { rd, rm } => {
                    let v = self.x[usize::from(rm)] as u32;
                    self.set_reg(rd, u64::from(v));
                }
                Op::AddR { rd, rn, rm, lsl } => {
                    let y = self.x[usize::from(rm)] << lsl;
                    let v = self.x[usize::from(rn)].wrapping_add(y);
                    self.set_reg(rd, v);
                }
                Op::SubR { rd, rn, rm, lsl } => {
                    let y = self.x[usize::from(rm)] << lsl;
                    let v = self.x[usize::from(rn)].wrapping_sub(y);
                    self.set_reg(rd, v);
                }
                Op::AndR { rd, rn, rm } => {
                    let v = self.x[usize::from(rn)] & self.x[usize::from(rm)];
                    self.set_reg(rd, v);
                }
                Op::OrrR { rd, rn, rm } => {
                    let v = self.x[usize::from(rn)] | self.x[usize::from(rm)];
                    self.set_reg(rd, v);
                }
                Op::EorR { rd, rn, rm } => {
                    let v = self.x[usize::from(rn)] ^ self.x[usize::from(rm)];
                    self.set_reg(rd, v);
                }
                Op::SubsR { sf, rd, rn, rm } => {
                    let (x, y) = (self.x[usize::from(rn)], self.x[usize::from(rm)]);
                    let (r, nzcv) = add_with_carry(sf, x, !y, true);
                    self.set_nzcv_bits(nzcv);
                    self.set_reg(rd, if sf { r } else { r as u32 as u64 });
                }
                Op::AndI { rd, rn, imm } => {
                    let v = self.x[usize::from(rn)] & imm;
                    self.set_reg(rd, v);
                }
                Op::OrrI { rd, rn, imm } => {
                    let v = self.x[usize::from(rn)] | imm;
                    self.set_reg(rd, v);
                }
                Op::Ldr {
                    bytes,
                    rt,
                    rn,
                    wb,
                    imm,
                } => {
                    let (addr, after) = address!(rn, wb, imm);
                    match read_sized(mem, addr, bytes) {
                        Ok(v) => self.set_reg(rt, v),
                        Err(f) => fault!(mem_fault(i, f)),
                    }
                    if wb != OFFSET {
                        self.set_reg(rn, after);
                    }
                }
                Op::Str {
                    bytes,
                    rt,
                    rn,
                    wb,
                    imm,
                } => {
                    let (addr, after) = address!(rn, wb, imm);
                    let v = self.x[usize::from(rt)];
                    if let Err(f) = write_sized(mem, addr, bytes, v) {
                        fault!(mem_fault(i, f));
                    }
                    if wb != OFFSET {
                        self.set_reg(rn, after);
                    }
                    stored!();
                }
                Op::Ldp {
                    rt,
                    rt2,
                    rn,
                    wb,
                    imm,
                } => {
                    let (addr, after) = address!(rn, wb, imm);
                    // Both reads first, the first's fault first (as the decoded path).
                    let (a, b) = (mem.read_u64(addr), mem.read_u64(addr.wrapping_add(8)));
                    let a = match a {
                        Ok(v) => v,
                        Err(f) => fault!(mem_fault(i, f)),
                    };
                    let b = match b {
                        Ok(v) => v,
                        Err(f) => fault!(mem_fault(i, f)),
                    };
                    self.set_reg(rt, a);
                    self.set_reg(rt2, b);
                    if wb != OFFSET {
                        self.set_reg(rn, after);
                    }
                }
                Op::Stp {
                    rt,
                    rt2,
                    rn,
                    wb,
                    imm,
                } => {
                    let (addr, after) = address!(rn, wb, imm);
                    let mut buf = [0u8; 16];
                    buf[..8].copy_from_slice(&self.x[usize::from(rt)].to_le_bytes());
                    buf[8..].copy_from_slice(&self.x[usize::from(rt2)].to_le_bytes());
                    if let Err(f) = mem.write(addr, &buf) {
                        fault!(mem_fault(i, f));
                    }
                    if wb != OFFSET {
                        self.set_reg(rn, after);
                    }
                    stored!();
                }
                Op::B { ti, target } => jump!(ti, target),
                Op::Bl { ti, target } => {
                    self.x[30] = pc_of(i + 1);
                    jump!(ti, target)
                }
                Op::BCond { cond, ti, target } => {
                    if self.cond_holds(cond) {
                        jump!(ti, target)
                    } else {
                        not_taken!()
                    }
                }
                Op::Cbz {
                    sf,
                    nonzero,
                    rt,
                    ti,
                    target,
                } => {
                    let v = self.x[usize::from(rt)];
                    let v = if sf { v } else { v as u32 as u64 };
                    if (v != 0) == nonzero {
                        jump!(ti, target)
                    } else {
                        not_taken!()
                    }
                }
                Op::Tbz {
                    nonzero,
                    rt,
                    bit,
                    ti,
                    target,
                } => {
                    if ((self.x[usize::from(rt)] >> bit) & 1 != 0) == nonzero {
                        jump!(ti, target)
                    } else {
                        not_taken!()
                    }
                }
                Op::Br { link, rn } => {
                    let target = self.x[usize::from(rn)];
                    if link {
                        self.x[30] = pc_of(i + 1);
                    }
                    if MODE == PAGE && target & 3 != 0 && slot_of(base, target) != FAR {
                        // As the decoded page loop does: a misaligned target in this page is a
                        // block start (checked and counted at its slot) that then faults.
                        let n = ((target >> 2) as usize) & (PAGE_INSNS - 1);
                        settle!(i + 1 - start);
                        self.pc = target;
                        if ENTRIES && stops.entries[n / 64] & (1 << (n % 64)) != 0 {
                            return Exit::Stop;
                        }
                        if COUNT {
                            if stops.budget - budget >= stops.stop_at {
                                return Exit::Stop;
                            }
                            if let Some(c) = stops.counts.get_mut(n) {
                                *c = c.saturating_add(1);
                            }
                        }
                        if budget == 0 {
                            return Exit::Stop;
                        }
                        return Exit::Event(Event::Fault(Fault::Alignment {
                            pc: target,
                            addr: target,
                        }));
                    }
                    // A target in this page (and aligned) stays on the cursor.
                    let ti = if target & 3 == 0 {
                        slot_of(base, target)
                    } else {
                        FAR
                    };
                    jump!(ti, target)
                }
                Op::Svc => {
                    let next = pc_of(i + 1);
                    leave!(
                        i + 1 - start,
                        next,
                        Exit::Event(Event::Syscall(syscall_frame(&self.x, next)))
                    );
                }
            }
            i += 1;
        }
    }

    #[inline(always)]
    fn set_reg(&mut self, r: Reg, value: u64) {
        self.x[usize::from(r)] = value;
        self.x[usize::from(ZR)] = 0;
    }

    #[inline(always)]
    fn set_nzcv_bits(&mut self, nzcv: u8) {
        self.n = nzcv & 8 != 0;
        self.z = nzcv & 4 != 0;
        self.c = nzcv & 2 != 0;
        self.v = nzcv & 1 != 0;
    }
}

/// How a page run ended (`self.pc` is where to go on).
enum Exit {
    /// Straight-line code ran off the page, or the budget ran out.
    Fall,
    /// A taken branch left the page.
    Jump,
    /// A stop of the block or page mode.
    Stop,
    /// A store changed code: sync the cache, then go on at `self.pc`.
    CodeChanged,
    /// An event or a fault (`self.pc` set as the event requires).
    Event(Event),
}

/// The slot a run starting at slot `i` with `budget` left stops at: the page's end or the
/// budget's, whichever comes first.
#[inline(always)]
fn stop_at(i: usize, budget: u64) -> usize {
    let room = (PAGE_INSNS - i) as u64;
    i + budget.min(room) as usize
}
