//! The interpreter's hot loop (`Cpu::run_raw`, which walks each code page's shadow of
//! execution-ready operations) against `Cpu::step_one` (one decoded instruction at a time): for
//! random programs and random budgets, the same events, faults (with their pc), registers,
//! retired counts and memory. The programs branch inside and across pages, fault, make system
//! calls and store into their own code (every store form the shadow has, and some it leaves to
//! the decoded path). Blocks and page runs, with random entries, counts and stops, run against
//! their contracts stepped with `Cpu::step_one`. `tests/shadow_cases.rs` holds the directed
//! cases.

use wasmshim_aarch64::{Cpu, decode};
use wasmshim_cpu::{
    CpuContext, Event, Fault, GuestCpu, GuestMemory, PAGE_SIZE, PagedMemory, Perms,
};

/// Three code pages, writable too (stores into code), then a data page.
const CODE: u64 = 0x1_0000;
const CODE_PAGES: u64 = 3;
const DATA: u64 = 0x2_0000;

/// A small deterministic generator (xorshift64*).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn reg(&mut self) -> u32 {
        // x0-x7 are scratch; x8 (data), x9 (code) and x10 (an instruction word) are kept,
        // except by the rare instruction that overwrites them.
        if self.below(64) == 0 {
            self.below(32) as u32
        } else {
            self.below(8) as u32
        }
    }
    fn src(&mut self) -> u32 {
        // Register 31 (XZR, or SP where it means SP) now and then.
        if self.below(8) == 0 {
            31
        } else {
            self.below(12) as u32
        }
    }
}

/// A random instruction at `pc`.
fn instruction(r: &mut Rng, pc: u64) -> u32 {
    let sf = (r.below(4) != 0) as u32;
    let (rd, rn, rm) = (r.reg(), r.src(), r.src());
    let code_end = CODE + CODE_PAGES * PAGE_SIZE;
    // A branch target: mostly this page, sometimes another code page, rarely unmapped.
    let target = |r: &mut Rng| -> i64 {
        let t = match r.below(8) {
            0..=4 => (pc & !0xfff) + 4 * r.below(1024),
            5 | 6 => CODE + 4 * r.below(CODE_PAGES * 1024),
            _ => code_end + 4 * r.below(64),
        };
        t as i64 - pc as i64
    };
    let imm19 = |off: i64| ((off / 4) as u32 & 0x7_ffff) << 5;
    match r.below(32) {
        // ADD/SUB(S) immediate.
        0..=3 => {
            let (op, s) = (r.below(2) as u32, r.below(2) as u32);
            let rn = if r.below(8) == 0 { 31 } else { rn };
            sf << 31 | op << 30 | s << 29 | 0x1100_0000 | (r.below(64) as u32) << 10 | rn << 5 | rd
        }
        // ADD/SUB(S) shifted register.
        4..=6 => {
            let (op, s) = (r.below(2) as u32, r.below(2) as u32);
            let amount = if r.below(2) == 0 {
                0
            } else {
                r.below(if sf == 1 { 64 } else { 32 }) as u32
            };
            sf << 31
                | op << 30
                | s << 29
                | 0x0b00_0000
                | (r.below(3) as u32) << 22
                | rm << 16
                | amount << 10
                | rn << 5
                | rd
        }
        // Logical shifted register (MOV among them).
        7..=8 => {
            let opc = r.below(4) as u32;
            let rn = if r.below(3) == 0 { 31 } else { rn };
            let amount = if r.below(2) == 0 {
                0
            } else {
                r.below(if sf == 1 { 64 } else { 32 }) as u32
            };
            sf << 31
                | opc << 29
                | 0x0a00_0000
                | (r.below(4) as u32) << 22
                | ((r.below(4) == 0) as u32) << 21
                | rm << 16
                | amount << 10
                | rn << 5
                | rd
        }
        // Logical immediate (always a valid bit mask).
        9 => {
            let opc = r.below(4) as u32;
            if sf == 1 {
                1 << 31
                    | opc << 29
                    | 0x1200_0000
                    | 1 << 22
                    | (r.below(64) as u32) << 16
                    | (r.below(63) as u32) << 10
                    | rn << 5
                    | rd
            } else {
                opc << 29
                    | 0x1200_0000
                    | (r.below(32) as u32) << 16
                    | (r.below(31) as u32) << 10
                    | rn << 5
                    | rd
            }
        }
        // MOVN/MOVZ/MOVK.
        10 => {
            let opc = [0u32, 2, 3][r.below(3) as usize];
            let hw = if sf == 1 { r.below(4) } else { r.below(2) } as u32;
            sf << 31 | opc << 29 | 0x1280_0000 | hw << 21 | (r.below(1 << 16) as u32) << 5 | rd
        }
        // ADR/ADRP.
        11 => {
            let imm = r.below(1 << 21) as u32;
            (r.below(2) as u32) << 31 | (imm & 3) << 29 | 0x1000_0000 | (imm >> 2) << 5 | rd
        }
        // LDR/STR unsigned offset, from the data page or the code page; sizes 1 to 8.
        12..=15 => {
            let size = r.below(4) as u32;
            let opc = r.below(3) as u32; // store, load, signed load to 64 bits
            let base = [8, 8, 8, 9, 31][r.below(5) as usize];
            let rt = if opc == 0 && base == 9 { 10 } else { rd };
            // Into code: a word, or a byte, half or two words of the instruction in x10.
            let size = if base == 9 && r.below(2) == 0 {
                2
            } else {
                size
            };
            let opc = if opc == 2 && size == 3 { 1 } else { opc };
            size << 30
                | 0x3900_0000
                | opc << 22
                | (r.below(512 >> size) as u32) << 10
                | base << 5
                | rt
        }
        // LDR/STR pre- or post-indexed, and register offset.
        16 => {
            let size = r.below(4) as u32;
            let opc = r.below(2) as u32;
            if r.below(2) == 0 {
                let imm9 = (r.below(64) as u32).wrapping_sub(32) & 0x1ff;
                // Through x11 in the data page, or (stores) through x9 into code.
                let (base, rt) = if opc == 0 && r.below(4) == 0 {
                    (9, 10)
                } else {
                    (11, rd)
                };
                size << 30
                    | 0x3800_0000
                    | opc << 22
                    | imm9 << 12
                    | [0x400, 0xc00][r.below(2) as usize]
                    | base << 5
                    | rt
            } else {
                size << 30 | 0x3820_6800 | opc << 22 | (r.below(8) as u32) << 16 | 8 << 5 | rd
            }
        }
        // LDP/STP (64-bit): offset, pre- and post-indexed.
        17..=18 => {
            let mode = 1 + r.below(3) as u32;
            let imm7 = (r.below(16) as u32).wrapping_sub(8) & 0x7f;
            // From the data page, the stack, or (stores) into code from x9.
            let base = [8, 11, 31, 9][r.below(4) as usize];
            let load = if base == 9 { 0 } else { r.below(2) as u32 };
            let (rt, rt2) = if base == 9 { (10, 10) } else { (rd, r.reg()) };
            0xa800_0000 | mode << 23 | load << 22 | imm7 << 15 | rt2 << 10 | base << 5 | rt
        }
        // B, BL.
        19 => {
            let off = target(r);
            [0x1400_0000u32, 0x9400_0000][r.below(2) as usize] | ((off / 4) as u32 & 0x03ff_ffff)
        }
        // B.cond.
        20..=21 => 0x5400_0000 | imm19(target(r)) | r.below(15) as u32,
        // CBZ/CBNZ.
        22 => sf << 31 | 0x3400_0000 | (r.below(2) as u32) << 24 | imm19(target(r)) | rn,
        // TBZ/TBNZ.
        23 => {
            let bit = r.below(64) as u32;
            let off = target(r).clamp(-(1 << 15), (1 << 15) - 4);
            (bit >> 5) << 31
                | 0x3600_0000
                | (r.below(2) as u32) << 24
                | (bit & 31) << 19
                | ((off / 4) as u32 & 0x3fff) << 5
                | rn
        }
        // RET, BR, BLR (x30 or a scratch register: anywhere, aligned or not).
        24 => {
            let rn = if r.below(2) == 0 { 30 } else { rn };
            [0xd65f_0000u32, 0xd61f_0000, 0xd63f_0000][r.below(3) as usize] | rn << 5
        }
        // CSEL family, CCMP.
        25 => {
            let op = r.below(4) as u32;
            sf << 31
                | (op >> 1) << 30
                | 0x1a80_0000
                | rm << 16
                | (r.below(16) as u32) << 12
                | (op & 1) << 10
                | rn << 5
                | rd
        }
        26 => {
            sf << 31
                | 0x7a40_0800
                | (r.below(32) as u32) << 16
                | (r.below(16) as u32) << 12
                | rn << 5
                | r.below(16) as u32
        }
        // SP moves (misaligning it now and then), SVC, BRK, an undefined word.
        27 => {
            0x9100_0000 | (8 * r.below(3) as u32) << 10 | 31 << 5 | 31 | (r.below(2) as u32) << 30
        }
        28 => 0xd400_0001,
        29 => match r.below(8) {
            0 => 0xd420_0000,
            1 => 0,
            _ => 0xd503_201f, // NOP
        },
        // A mov of a fresh constant into a scratch register.
        _ => 0xd280_0000 | (r.below(1 << 16) as u32) << 5 | r.below(8) as u32,
    }
}

fn machine(seed: u64) -> (Cpu, PagedMemory) {
    let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut mem = PagedMemory::new();
    mem.map(CODE, CODE_PAGES * PAGE_SIZE, Perms::RWX).unwrap();
    mem.map(DATA, PAGE_SIZE, Perms::RW).unwrap();
    let mut code = Vec::new();
    for i in 0..CODE_PAGES * 1024 {
        code.extend_from_slice(&instruction(&mut r, CODE + 4 * i).to_le_bytes());
    }
    mem.poke(CODE, &code).unwrap();
    let mut data = vec![0u8; PAGE_SIZE as usize];
    for b in &mut data {
        *b = r.next() as u8;
    }
    mem.poke(DATA, &data).unwrap();
    let mut cpu = Cpu::new();
    for n in 0..8 {
        cpu.set_x(n, r.below(1 << 20));
    }
    cpu.set_x(8, DATA);
    cpu.set_x(9, CODE + 4 * r.below(CODE_PAGES * 1024 - 128));
    cpu.set_x(10, 0x9100_0400); // add x0, x0, #1
    cpu.set_x(11, DATA + 2048);
    cpu.set_x(30, CODE + 4 * r.below(CODE_PAGES * 1024));
    cpu.set_sp(DATA + 2048);
    cpu.set_pc(CODE + 4 * r.below(CODE_PAGES * 1024));
    (cpu, mem)
}

/// `run_raw(budget)` as single steps on the decoded-instruction path.
fn stepped(cpu: &mut Cpu, mem: &mut PagedMemory, budget: u64) -> Event {
    for _ in 0..budget {
        let (event, _) = cpu.step_one(mem);
        if !matches!(event, Event::Yield) {
            return event;
        }
    }
    Event::Yield
}

/// After an event, both machines go on the same way: past a fault, back into the code.
fn resume(cpu: &mut Cpu, event: &Event) {
    if let Event::Fault(_) = event {
        let next = (cpu.pc() & !3).wrapping_add(4);
        let code = CODE..CODE + CODE_PAGES * PAGE_SIZE;
        cpu.set_pc(if code.contains(&next) { next } else { CODE });
    }
}

fn same(a: &Cpu, b: &Cpu, am: &PagedMemory, bm: &PagedMemory, what: &str) {
    let (CpuContext::A64(x), CpuContext::A64(y)) = (a.context(), b.context());
    assert_eq!(x, y, "{what}");
    assert_eq!(a.retired(), b.retired(), "{what}");
    for base in [CODE, DATA] {
        let len = if base == CODE {
            CODE_PAGES * PAGE_SIZE
        } else {
            PAGE_SIZE
        };
        let (mut p, mut q) = (vec![0; len as usize], vec![0; len as usize]);
        am.read(base, &mut p).unwrap();
        bm.read(base, &mut q).unwrap();
        assert!(p == q, "{what}: memory at {base:#x}");
    }
}

#[test]
fn the_shadow_runs_what_single_steps_run() {
    let (mut kinds, mut faults) = (0u64, 0u64);
    for seed in 0..48 {
        let (mut c1, mut m1) = machine(seed);
        let (mut c2, mut m2) = machine(seed);
        let mut r = Rng(seed ^ 0x5eed);
        let mut calls = 0;
        while c1.retired() < 60_000 && calls < 4000 {
            calls += 1;
            let budget = match r.below(4) {
                0 => 1 + r.below(4),
                1 => 1 + r.below(64),
                _ => 1 + r.below(3000),
            };
            let want = stepped(&mut c2, &mut m2, budget);
            let got = c1.run_raw(&mut m1, budget);
            let what = format!("seed {seed}, call {calls}, budget {budget}");
            assert_eq!(got, want, "{what}");
            same(&c1, &c2, &m1, &m2, &what);
            if let Event::Fault(f) = &got {
                faults += 1;
                kinds |= 1
                    << match f {
                        Fault::Memory { .. } => 0,
                        Fault::Undefined { .. } => 1,
                        Fault::Breakpoint { .. } => 2,
                        Fault::Alignment { .. } => 3,
                    };
            }
            resume(&mut c1, &got);
            resume(&mut c2, &want);
        }
    }
    // The programs reach every kind of fault.
    assert_eq!(
        kinds, 0b1111,
        "fault kinds seen: {kinds:#b} in {faults} faults"
    );
}

/// `str w10, [x9]` with `x9` the address of the next instruction: that instruction runs as
/// stored, whatever the budget split, and the shadow of the page is lowered again.
#[test]
fn a_store_into_code_is_seen_by_the_very_next_instruction() {
    // 0: movz x0, #1 ; 4: str w10, [x9] ; 8: movz x0, #2 (overwritten) ; 12: svc #0
    // then, run again from 0: the store is idempotent and 8 is what was stored.
    let words: [u32; 4] = [0xd280_0020, 0xb900_012a, 0xd280_0040, 0xd400_0001];
    for budget in [1, 2, 3, 4, 100] {
        let mut mem = PagedMemory::new();
        mem.map(CODE, PAGE_SIZE, Perms::RWX).unwrap();
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        mem.poke(CODE, &bytes).unwrap();
        let mut cpu = Cpu::new();
        cpu.set_x(9, CODE + 8);
        cpu.set_x(10, 0xd280_0540); // movz x0, #42
        for round in 0..2 {
            cpu.set_pc(CODE);
            let before = cpu.retired();
            let event = loop {
                let e = cpu.run_raw(&mut mem, budget);
                if !matches!(e, Event::Yield) {
                    break e;
                }
            };
            assert!(matches!(event, Event::Syscall(_)), "{event:?}");
            assert_eq!(cpu.x(0), 42, "budget {budget}, round {round}");
            assert_eq!(cpu.retired() - before, 4);
        }
    }
}

/// A loop that rewrites one of its own instructions each round runs the new instruction on
/// the next round (the page's decoded instructions and its shadow are both renewed).
#[test]
fn a_guest_that_rewrites_its_code_runs_right() {
    // 0: add x0, x0, #1     (rewritten to add x0, x0, #2, #3, ... by the loop)
    // 4: add w10, w10, #0x400   (the next word: immediate + 1)
    // 8: str w10, [x9]      (x9 = CODE)
    // 12: subs x2, x2, #1
    // 16: b.ne 0
    // 20: svc #0
    let words: [u32; 6] = [
        0x9100_0400,
        0x1110_014a,
        0xb900_012a,
        0xf100_0442,
        0x54ff_ff81,
        0xd400_0001,
    ];
    for budget in [1, 3, 7, 1000] {
        let mut mem = PagedMemory::new();
        mem.map(CODE, PAGE_SIZE, Perms::RWX).unwrap();
        let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
        mem.poke(CODE, &bytes).unwrap();
        let mut cpu = Cpu::new();
        cpu.set_pc(CODE);
        cpu.set_x(2, 10);
        cpu.set_x(9, CODE);
        cpu.set_x(10, 0x9100_0400);
        let event = loop {
            let e = cpu.run_raw(&mut mem, budget);
            if !matches!(e, Event::Yield) {
                break e;
            }
        };
        assert!(matches!(event, Event::Syscall(_)), "{event:?}");
        // Rounds add 1, 2, ..., 10.
        assert_eq!(cpu.x(0), 55, "budget {budget}");
        assert_eq!(cpu.retired(), 10 * 5 + 1);
    }
}

/// Whether the instruction at the cpu's pc is a branch (what ends a block), read before it runs.
fn at_branch(cpu: &Cpu, mem: &PagedMemory) -> bool {
    let mut word = [0u8; 4];
    mem.read(cpu.pc(), &mut word).is_ok() && decode(u32::from_le_bytes(word)).is_control_flow()
}

/// `run_block` as single steps: up to the first branch, taken or not.
fn block_stepped(cpu: &mut Cpu, mem: &mut PagedMemory, budget: u64) -> Option<Event> {
    for _ in 0..budget {
        let branch = at_branch(cpu, mem);
        let (event, _) = cpu.step_one(mem);
        if !matches!(event, Event::Yield) {
            return Some(event);
        }
        if branch {
            break;
        }
    }
    None
}

/// The page loops' contract (`run_page`, `run_page_plain`, `run_page_counting`) as single
/// steps: one page, until a store changes code, a block start at a marked entry, or (counting)
/// the first block start after `stop_at` instructions; every block start passed is counted.
fn page_stepped(
    cpu: &mut Cpu,
    mem: &mut PagedMemory,
    budget: u64,
    entries: &[u64; 16],
    counts: Option<(&mut [u16], u64)>,
) -> Option<Event> {
    let mut counts = counts;
    if let Some((c, _)) = counts.as_mut()
        && let Some(c) = c.get_mut(((cpu.pc() >> 2) & 1023) as usize)
    {
        *c = c.saturating_add(1);
    }
    let page = cpu.pc() >> 12;
    let mut left = budget;
    while left > 0 {
        let branch = at_branch(cpu, mem);
        let (event, code_changed) = cpu.step_one(mem);
        if !matches!(event, Event::Yield) {
            return Some(event);
        }
        if code_changed {
            return None;
        }
        left -= 1;
        if branch || cpu.pc() & 0xfff == 0 {
            if cpu.pc() >> 12 != page {
                break;
            }
            let i = ((cpu.pc() >> 2) & 1023) as usize;
            if entries[i / 64] & (1 << (i % 64)) != 0 {
                break;
            }
            if let Some((c, stop_at)) = counts.as_mut()
                && branch
            {
                if budget - left >= *stop_at {
                    break;
                }
                if let Some(c) = c.get_mut(i) {
                    *c = c.saturating_add(1);
                }
            }
        }
    }
    None
}

/// `run_block` and the page loops on the shadow against their contracts run as single steps,
/// with random entries, counts and stops: the same events, state, memory and counts.
#[test]
fn blocks_and_page_runs_on_the_shadow_keep_their_contracts() {
    let mut seen = [0u64; 5];
    for seed in 0..48 {
        let (mut c1, mut m1) = machine(seed);
        let (mut c2, mut m2) = machine(seed);
        let mut r = Rng(seed ^ 0xb10c);
        let mut calls = 0;
        while c1.retired() < 40_000 && calls < 6000 {
            calls += 1;
            let budget = match r.below(4) {
                0 => 1 + r.below(4),
                1 => 1 + r.below(64),
                _ => 1 + r.below(3000),
            };
            let mut entries = [0u64; 16];
            for _ in 0..r.below(64) {
                let i = r.below(1024);
                entries[(i / 64) as usize] |= 1 << (i % 64);
            }
            let stop_at = r.below(200);
            let (mut k1, mut k2) = (vec![0u16; 1024], vec![0u16; 1024]);
            let mode = r.below(5);
            seen[mode as usize] += 1;
            let (got, want) = match mode {
                0 => (
                    c1.run_block(&mut m1, budget),
                    block_stepped(&mut c2, &mut m2, budget),
                ),
                1 => (
                    c1.run_page_plain(&mut m1, budget),
                    page_stepped(&mut c2, &mut m2, budget, &[0; 16], None),
                ),
                2 => (
                    c1.run_page(&mut m1, budget, &entries),
                    page_stepped(&mut c2, &mut m2, budget, &entries, None),
                ),
                3 => (
                    c1.run_page_counting(&mut m1, budget, None, &mut k1, stop_at),
                    page_stepped(&mut c2, &mut m2, budget, &[0; 16], Some((&mut k2, stop_at))),
                ),
                _ => (
                    c1.run_page_counting(&mut m1, budget, Some(&entries), &mut k1, stop_at),
                    page_stepped(&mut c2, &mut m2, budget, &entries, Some((&mut k2, stop_at))),
                ),
            };
            let what = format!("seed {seed}, call {calls}, mode {mode}, budget {budget}");
            assert_eq!(got, want, "{what}");
            assert!(k1 == k2, "{what}: counts");
            same(&c1, &c2, &m1, &m2, &what);
            if let Some(e) = &got {
                resume(&mut c1, e);
                resume(&mut c2, e);
            }
        }
    }
    assert!(seen.iter().all(|&n| n > 1000), "{seen:?}");
}
