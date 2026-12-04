//! Directed cases for the shadow's operations: one short program per operation and edge (register
//! 31 as SP or XZR in every position, 32-bit forms and their zero extension, shifts of 32 and
//! more, write-back with SP as the base and with `rt == rn`, pairs that overlap their base, wrap
//! around the address space or straddle a page end, branches on register 31, a misaligned
//! branch inside the page, and every form of store into code). Each runs with `Cpu::run_raw`
//! (the shadow) and with `Cpu::step_one` (the decoded instructions), under several budgets, and
//! must give the same events, registers, retired counts and memory; some also state the result.

use wasmshim_aarch64::{Cpu, decode};
use wasmshim_cpu::{CpuContext, Event, GuestCpu, GuestMemory, PAGE_SIZE, PagedMemory, Perms};

/// Two code pages (writable too), then a data page whose next page is unmapped.
const CODE: u64 = 0x1_0000;
const DATA: u64 = 0x2_0000;
/// The stack pointer the cases start with (16-byte aligned, inside the data page).
const SP0: u64 = DATA + 0x800;

const SVC: u32 = 0xd400_0001;
const NOP: u32 = 0xd503_201f;

// ---- encoders (A64 encodings, Arm ARM C4) ----

fn add_imm(sf: u32, sub: u32, s: u32, rd: u32, rn: u32, imm12: u32) -> u32 {
    sf << 31 | sub << 30 | s << 29 | 0x1100_0000 | imm12 << 10 | rn << 5 | rd
}
fn addsub_reg(sf: u32, sub: u32, s: u32, rd: u32, rn: u32, rm: u32, amount: u32) -> u32 {
    sf << 31 | sub << 30 | s << 29 | 0x0b00_0000 | rm << 16 | amount << 10 | rn << 5 | rd
}
/// `opc`: 0 AND, 1 ORR, 2 EOR, 3 ANDS.
fn logic_reg(sf: u32, opc: u32, rd: u32, rn: u32, rm: u32, amount: u32) -> u32 {
    sf << 31 | opc << 29 | 0x0a00_0000 | rm << 16 | amount << 10 | rn << 5 | rd
}
/// 64-bit logical immediate: `imms + 1` ones rotated right by `immr`.
fn logic_imm64(opc: u32, rd: u32, rn: u32, immr: u32, imms: u32) -> u32 {
    1 << 31 | opc << 29 | 0x1240_0000 | immr << 16 | imms << 10 | rn << 5 | rd
}
/// `opc`: 0 MOVN, 2 MOVZ, 3 MOVK.
fn movw(sf: u32, opc: u32, rd: u32, imm16: u32, hw: u32) -> u32 {
    sf << 31 | opc << 29 | 0x1280_0000 | hw << 21 | imm16 << 5 | rd
}
fn adr(page: u32, rd: u32, imm: i32) -> u32 {
    let imm = imm as u32 & 0x1f_ffff;
    page << 31 | (imm & 3) << 29 | 0x1000_0000 | (imm >> 2) << 5 | rd
}
/// Unsigned offset (`imm12` is scaled by the size); `opc`: 0 store, 1 load.
fn ldst_uimm(size: u32, opc: u32, rt: u32, rn: u32, imm12: u32) -> u32 {
    size << 30 | 0x3900_0000 | opc << 22 | imm12 << 10 | rn << 5 | rt
}
/// Pre- (`pre`) or post-indexed, unscaled `imm9`.
fn ldst_idx(size: u32, opc: u32, rt: u32, rn: u32, imm9: i32, pre: bool) -> u32 {
    let mode = if pre { 0xc00 } else { 0x400 };
    size << 30 | 0x3800_0000 | opc << 22 | (imm9 as u32 & 0x1ff) << 12 | mode | rn << 5 | rt
}
/// 64-bit pair; `mode`: 1 post-index, 2 offset, 3 pre-index; `imm7` in units of 8 bytes.
fn pair64(mode: u32, load: u32, rt: u32, rt2: u32, rn: u32, imm7: i32) -> u32 {
    0xa800_0000 | mode << 23 | load << 22 | (imm7 as u32 & 0x7f) << 15 | rt2 << 10 | rn << 5 | rt
}
/// 32-bit pair, offset.
fn pair32(load: u32, rt: u32, rt2: u32, rn: u32) -> u32 {
    0x2900_0000 | load << 22 | rt2 << 10 | rn << 5 | rt
}
fn cbz(sf: u32, nonzero: u32, rt: u32, off: i32) -> u32 {
    sf << 31 | 0x3400_0000 | nonzero << 24 | ((off / 4) as u32 & 0x7_ffff) << 5 | rt
}
fn tbz(nonzero: u32, rt: u32, bit: u32, off: i32) -> u32 {
    (bit >> 5) << 31
        | 0x3600_0000
        | nonzero << 24
        | (bit & 31) << 19
        | ((off / 4) as u32 & 0x3fff) << 5
        | rt
}
fn br(rn: u32) -> u32 {
    0xd61f_0000 | rn << 5
}
fn blr(rn: u32) -> u32 {
    0xd63f_0000 | rn << 5
}

// ---- running ----

fn machine(words: &[u32], setup: &dyn Fn(&mut Cpu, &mut PagedMemory)) -> (Cpu, PagedMemory) {
    let mut mem = PagedMemory::new();
    mem.map(CODE, 2 * PAGE_SIZE, Perms::RWX).unwrap();
    mem.map(DATA, PAGE_SIZE, Perms::RW).unwrap();
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    mem.poke(CODE, &bytes).unwrap();
    let data: Vec<u8> = (0..PAGE_SIZE).map(|i| (i * 7 + 3) as u8).collect();
    mem.poke(DATA, &data).unwrap();
    let mut cpu = Cpu::new();
    cpu.set_pc(CODE);
    cpu.set_sp(SP0);
    for n in 0..30u8 {
        cpu.set_x(
            n,
            0x1111_1111_0000_0000 * u64::from(n % 3) + u64::from(n) * 0x101,
        );
    }
    setup(&mut cpu, &mut mem);
    (cpu, mem)
}

fn same(a: &Cpu, b: &Cpu, am: &PagedMemory, bm: &PagedMemory, what: &str) {
    let (CpuContext::A64(x), CpuContext::A64(y)) = (a.context(), b.context());
    assert_eq!(x, y, "{what}");
    assert_eq!(a.retired(), b.retired(), "{what}");
    for (base, len) in [(CODE, 2 * PAGE_SIZE), (DATA, PAGE_SIZE)] {
        let (mut p, mut q) = (vec![0; len as usize], vec![0; len as usize]);
        am.read(base, &mut p).unwrap();
        bm.read(base, &mut q).unwrap();
        assert!(p == q, "{what}: memory at {base:#x}");
    }
}

/// Runs `words` from `CODE` to its first event with `run_raw` and with single steps, under
/// several budgets, comparing after every call; answers the shadow's CPU and memory after the
/// run with the largest budget.
fn case(
    name: &str,
    words: &[u32],
    setup: &dyn Fn(&mut Cpu, &mut PagedMemory),
) -> (Cpu, PagedMemory, Event) {
    let mut last = None;
    for budget in [1, 2, 3, 5, 1000] {
        let (mut c1, mut m1) = machine(words, setup);
        let (mut c2, mut m2) = machine(words, setup);
        let mut calls = 0;
        let event = loop {
            calls += 1;
            let got = c1.run_raw(&mut m1, budget);
            let mut want = Event::Yield;
            for _ in 0..budget {
                let (e, _) = c2.step_one(&mut m2);
                if !matches!(e, Event::Yield) {
                    want = e;
                    break;
                }
            }
            let what = format!("{name}: budget {budget}, call {calls}");
            assert_eq!(got, want, "{what}");
            same(&c1, &c2, &m1, &m2, &what);
            if !matches!(got, Event::Yield) || calls > 200 {
                break got;
            }
        };
        last = Some((c1, m1, event));
    }
    last.unwrap()
}

fn syscall(e: &Event) -> bool {
    matches!(e, Event::Syscall(_))
}

fn fault(e: &Event) -> bool {
    matches!(e, Event::Fault(_))
}

// ---- register 31 ----

#[test]
fn register_31_reads_as_zero_and_writes_nowhere() {
    // movz xzr, #1 ; add x0, xzr, xzr (shifted register: 31 is XZR) ; svc
    let (c, _, e) = case(
        "movz xzr",
        &[movw(1, 2, 31, 1, 0), addsub_reg(1, 0, 0, 0, 31, 31, 0), SVC],
        &|_, _| {},
    );
    assert!(syscall(&e));
    assert_eq!(c.x(0), 0);
    // movn xzr, adr xzr, adrp xzr, then reads of 31 everywhere it means XZR.
    let (c, _, _) = case(
        "writes to xzr",
        &[
            movw(1, 0, 31, 0, 0),
            adr(0, 31, 8),
            adr(1, 31, 8),
            logic_reg(1, 1, 31, 31, 3, 0),     // orr xzr, xzr, x3
            add_imm(1, 0, 0, 31, 2, 1),        // add sp, x2, #1 (rd 31 of ADD immediate is SP)
            logic_reg(1, 1, 1, 31, 31, 0),     // mov x1, xzr
            logic_reg(0, 1, 2, 31, 31, 0),     // mov w2, wzr
            logic_reg(1, 0, 3, 4, 31, 0),      // and x3, x4, xzr
            logic_reg(1, 2, 4, 31, 5, 0),      // eor x4, xzr, x5
            addsub_reg(1, 1, 0, 5, 31, 6, 0),  // sub x5, xzr, x6 (neg)
            addsub_reg(1, 1, 1, 31, 7, 31, 0), // cmp x7, xzr
            add_imm(1, 1, 1, 31, 8, 3),        // cmp x8, #3 (rd XZR)
            SVC,
        ],
        &|_, _| {},
    );
    assert_eq!(c.x(1), 0);
    assert_eq!(c.x(2), 0);
    assert_eq!(c.x(3), 0);
}

#[test]
fn register_31_is_sp_where_it_means_sp() {
    let (c, _, e) = case(
        "sp operands",
        &[
            add_imm(1, 0, 0, 0, 31, 16),  // add x0, sp, #16
            add_imm(0, 0, 0, 1, 31, 4),   // add w1, wsp, #4
            add_imm(1, 1, 0, 31, 31, 32), // sub sp, sp, #32
            add_imm(1, 1, 1, 31, 31, 0),  // cmp sp, #0
            logic_imm64(1, 31, 2, 0, 7),  // orr sp, x2, #0xff (logical immediate: rd is SP)
            add_imm(1, 0, 0, 3, 31, 0),   // mov x3, sp
            SVC,
        ],
        &|_, _| {},
    );
    assert!(syscall(&e));
    assert_eq!(c.x(0), SP0 + 16);
    assert_eq!(c.x(1), (SP0 + 4) & 0xffff_ffff);
}

// ---- widths and shifts ----

#[test]
fn thirty_two_bit_results_are_zero_extended() {
    let (c, _, _) = case(
        "32-bit",
        &[
            add_imm(0, 1, 0, 0, 1, 1),        // sub w0, w1, #1 (w1 = 0: 0xffff_ffff)
            add_imm(0, 0, 0, 2, 3, 0),        // add w2, w3, #0 (drops the high half)
            logic_reg(0, 1, 4, 31, 5, 0),     // mov w4, w5
            add_imm(0, 1, 1, 6, 7, 1),        // subs w6, w7, #1
            addsub_reg(0, 1, 1, 8, 9, 10, 0), // subs w8, w9, w10
            movw(0, 0, 11, 0, 0),             // movn w11, #0
            SVC,
        ],
        &|c, _| {
            c.set_x(1, 0xffff_ffff_0000_0000);
            c.set_x(3, 0xdead_beef_1234_5678);
            c.set_x(5, 0xaaaa_aaaa_5555_5555);
            c.set_x(7, 0x1_0000_0000);
            c.set_x(9, 5);
            c.set_x(10, 7);
        },
    );
    assert_eq!(c.x(0), 0xffff_ffff);
    assert_eq!(c.x(2), 0x1234_5678);
    assert_eq!(c.x(4), 0x5555_5555);
    assert_eq!(c.x(6), 0xffff_ffff);
    assert_eq!(c.x(8), 0xffff_fffe);
    assert_eq!(c.x(11), 0xffff_ffff);
}

#[test]
fn shifts_of_32_and_more() {
    let (c, _, _) = case(
        "shifts",
        &[
            addsub_reg(1, 0, 0, 0, 1, 2, 63), // add x0, x1, x2, lsl #63
            addsub_reg(1, 1, 0, 3, 1, 2, 32), // sub x3, x1, x2, lsl #32
            addsub_reg(1, 0, 0, 4, 1, 2, 40), // add x4, x1, x2, lsl #40
            SVC,
        ],
        &|c, _| {
            c.set_x(1, 0x0123_4567_89ab_cdef);
            c.set_x(2, 0xffff_0000_ffff_0003);
        },
    );
    let (x1, x2) = (0x0123_4567_89ab_cdef_u64, 0xffff_0000_ffff_0003_u64);
    assert_eq!(c.x(0), x1.wrapping_add(x2 << 63));
    assert_eq!(c.x(3), x1.wrapping_sub(x2 << 32));
    assert_eq!(c.x(4), x1.wrapping_add(x2 << 40));
}

// ---- loads and stores ----

#[test]
fn write_back_with_sp_and_with_the_base_as_the_register() {
    let (c, m, _) = case(
        "write-back",
        &[
            ldst_idx(3, 0, 0, 31, -16, true), // str x0, [sp, #-16]!
            ldst_idx(3, 1, 1, 31, 16, false), // ldr x1, [sp], #16
            ldst_idx(3, 1, 2, 2, 8, false),   // ldr x2, [x2], #8 (rt == rn)
            ldst_idx(3, 1, 3, 3, -8, true),   // ldr x3, [x3, #-8]! (rt == rn)
            ldst_idx(3, 0, 4, 4, 8, false),   // str x4, [x4], #8 (stores the old x4)
            ldst_idx(2, 0, 5, 5, 4, true),    // str w5, [x5, #4]!
            ldst_uimm(0, 1, 6, 31, 3),        // ldrb w6, [sp, #3]
            ldst_uimm(1, 1, 7, 31, 2),        // ldrh w7, [sp, #4]
            ldst_uimm(2, 0, 7, 31, 2),        // str w7, [sp, #8]
            SVC,
        ],
        &|c, _| {
            c.set_x(0, 0x0102_0304_0506_0708);
            c.set_x(2, DATA + 0x100);
            c.set_x(3, DATA + 0x208);
            c.set_x(4, DATA + 0x300);
            c.set_x(5, DATA + 0x400);
        },
    );
    assert_eq!(c.x(1), 0x0102_0304_0506_0708);
    assert_eq!(c.sp(), SP0);
    let mut b = [0u8; 8];
    m.read(DATA + 0x300, &mut b).unwrap();
    assert_eq!(u64::from_le_bytes(b), DATA + 0x300);
}

#[test]
fn a_misaligned_sp_base_faults_on_every_form() {
    for word in [
        ldst_uimm(3, 1, 0, 31, 1),
        ldst_uimm(3, 0, 0, 31, 1),
        ldst_idx(3, 1, 0, 31, 8, false),
        ldst_idx(3, 0, 0, 31, -8, true),
        pair64(2, 1, 0, 1, 31, 0),
        pair64(3, 0, 0, 1, 31, -2),
    ] {
        let (_, _, e) = case("misaligned sp", &[word, SVC], &|c, _| c.set_sp(SP0 + 8));
        assert!(fault(&e), "{word:#x}");
    }
}

#[test]
fn pairs_overlapping_wrapping_and_straddling() {
    let end = DATA + PAGE_SIZE;
    // ldp x0, x0 ; ldp x2, x3, [x2] (base among them) ; ldp x4, x5, [x4], #16 ; stp x6, x6
    let (c, _, e) = case(
        "pairs",
        &[
            pair64(2, 1, 0, 0, 1, 0),
            pair64(2, 1, 2, 3, 2, 0),
            pair64(1, 1, 4, 5, 4, 2),
            pair64(3, 0, 6, 6, 7, -2),
            pair64(1, 0, 7, 8, 7, 2), // stp x7, x8, [x7], #16 (base stored)
            pair64(1, 1, 9, 10, 31, 2),
            SVC,
        ],
        &|c, _| {
            c.set_x(1, DATA + 0x10);
            c.set_x(2, DATA + 0x20);
            c.set_x(4, DATA + 0x30);
            c.set_x(7, DATA + 0x60);
        },
    );
    assert!(syscall(&e));
    assert_eq!(c.x(4), DATA + 0x40);
    // The second half past the page's end faults, loads and stores; the address wraps.
    for (name, word, base) in [
        ("ldp straddling", pair64(2, 1, 0, 1, 2, 0), end - 8),
        ("stp straddling", pair64(2, 0, 0, 1, 2, 0), end - 8),
        ("ldp at the end", pair64(2, 1, 0, 1, 2, 0), end - 16),
        ("ldr wrapping", ldst_uimm(3, 1, 0, 2, 2), u64::MAX - 7),
        ("ldp wrapping", pair64(2, 1, 0, 1, 2, 1), u64::MAX - 7),
        (
            "str pre wrapping",
            ldst_idx(3, 0, 0, 2, 16, true),
            u64::MAX - 7,
        ),
    ] {
        let (c, _, e) = case(name, &[word, SVC], &|c, _| c.set_x(2, base));
        if name == "ldp at the end" {
            assert!(syscall(&e), "{name}");
        } else {
            assert!(fault(&e), "{name}");
            assert_eq!(c.pc(), CODE, "{name}: the pc stays on the faulting pair");
        }
    }
    // 32-bit pairs stay with the decoded path.
    case(
        "32-bit pair",
        &[pair32(1, 0, 1, 2), pair32(0, 0, 1, 2), SVC],
        &|c, _| c.set_x(2, DATA + 0x80),
    );
}

// ---- branches ----

#[test]
fn branches_on_register_31_and_to_odd_places() {
    // cbz xzr (always taken), cbnz wzr (never), tbz xzr #63 (taken), tbnz xzr #5 (never).
    let (c, _, _) = case(
        "cbz/tbz xzr",
        &[
            cbz(1, 0, 31, 8),
            movw(1, 2, 0, 1, 0), // skipped
            cbz(0, 1, 31, 8),
            movw(1, 2, 1, 2, 0), // runs
            tbz(0, 31, 63, 8),
            movw(1, 2, 2, 3, 0), // skipped
            tbz(1, 31, 5, 8),
            movw(1, 2, 3, 4, 0), // runs
            SVC,
        ],
        &|c, _| {
            c.set_x(0, 9);
            c.set_x(2, 7);
        },
    );
    assert_eq!((c.x(0), c.x(1), c.x(2), c.x(3)), (9, 2, 7, 4));
    // br xzr: a fetch fault at 0. blr x30: the target is read before the link is written.
    let (_, _, e) = case("br xzr", &[br(31), SVC], &|_, _| {});
    assert!(fault(&e));
    let (c, _, e) = case("blr x30", &[blr(30), SVC, SVC], &|c, _| {
        c.set_x(30, CODE + 8)
    });
    assert!(syscall(&e));
    assert_eq!(c.x(30), CODE + 4);
    // A branch to a misaligned address, in the page and outside it.
    for target in [CODE + 0x102, CODE + PAGE_SIZE + 2] {
        let (c, _, e) = case("br misaligned", &[br(5), SVC], &|c, _| c.set_x(5, target));
        assert!(fault(&e));
        assert_eq!(c.pc(), target);
    }
}

/// The page loops' contract for a misaligned branch into their own page: a block start (its
/// slot counted) that then faults, as the decoded page loop did.
#[test]
fn a_page_run_counts_a_misaligned_branch_into_its_page_then_faults() {
    for budget in [1, 2, 100] {
        let (mut c, mut m) = machine(&[NOP, br(5), SVC], &|c, _| c.set_x(5, CODE + 0x102));
        let mut counts = vec![0u16; 1024];
        let event = c.run_page_counting(&mut m, budget, None, &mut counts, u64::MAX);
        let slot = (0x102 >> 2) as usize;
        if budget >= 2 {
            // With the budget used up on the branch, the run ends there and does not fault.
            let faulted = matches!(event, Some(Event::Fault(_)));
            assert_eq!(faulted, budget > 2, "{budget}: {event:?}");
            assert_eq!(counts[slot], 1);
            assert_eq!(c.pc(), CODE + 0x102);
        }
        assert_eq!(counts[0], 1);
        assert_eq!(c.retired(), budget.min(2));
    }
}

// ---- stores into code ----

/// Each store form writes `movz x0, #42` over the instruction after it (`movz x0, #1`): the
/// next instruction runs what was stored.
#[test]
fn every_store_form_into_code_is_seen_by_the_next_instruction() {
    let new = movw(1, 2, 0, 42, 0);
    let old = movw(1, 2, 0, 1, 0);
    let next = CODE + 4;
    // (name, store, x9 before it)
    let forms: Vec<(&str, u32, u64)> = vec![
        ("str w", ldst_uimm(2, 0, 10, 9, 0), next),
        ("str w pre", ldst_idx(2, 0, 10, 9, 4, true), next - 4),
        ("str w post", ldst_idx(2, 0, 10, 9, 4, false), next),
        ("str x", ldst_uimm(3, 0, 10, 9, 0), next),
        ("stp x", pair64(2, 0, 10, 11, 9, 0), next),
        ("stp x pre", pair64(3, 0, 10, 11, 9, 2), next - 16),
        ("stp x post", pair64(1, 0, 10, 11, 9, 2), next),
        ("stp w", pair32(0, 10, 11, 9), next),
        ("swp", 0xb820_8000 | 10 << 16 | 9 << 5 | 12, next),
        ("stlr", 0x889f_fc00 | 9 << 5 | 10, next),
        ("cas", 0x88a0_7c00 | 13 << 16 | 9 << 5 | 10, next),
    ];
    for (name, store, x9) in forms {
        // The pair forms write two words: the new instruction, then a system call.
        let (c, _, e) = case(name, &[store, old, SVC, SVC], &|c, _| {
            c.set_x(9, x9);
            c.set_x(10, u64::from(new) | u64::from(SVC) << 32);
            c.set_x(11, u64::from(SVC) | u64::from(SVC) << 32);
            c.set_x(13, u64::from(old));
        });
        assert!(syscall(&e), "{name}: {e:?}");
        assert_eq!(c.x(0), 42, "{name}");
    }
    // A strb and a strh change a byte and a half of the next instruction: movz x0, #1 becomes
    // movz x0, #0x181 and movz x0, #0x401.
    for (name, store, value, want) in [
        ("strb", ldst_uimm(0, 0, 10, 9, 1), 0x30u64, 0x181),
        ("strh", ldst_uimm(1, 0, 10, 9, 0), 0x8020, 0x401),
    ] {
        let (c, _, _) = case(name, &[store, old, SVC], &|c, _| {
            c.set_x(9, next);
            c.set_x(10, value);
        });
        assert_eq!(c.x(0), want, "{name}");
    }
    // DC ZVA zeroes the block holding the next instructions: they fault as undefined.
    let (_, _, e) = case("dc zva", &[0xd50b_7429, old, SVC], &|c, _| {
        c.set_x(9, CODE + 0x40)
    });
    assert!(syscall(&e));
    let (c, _, e) = case("dc zva over code", &[0xd50b_7429, old, SVC], &|c, _| {
        c.set_x(9, CODE)
    });
    assert!(fault(&e));
    assert_eq!(c.pc(), CODE + 4);
    // decode is what the shadow lowers from: a zeroed word is undefined.
    assert_eq!(decode(0), wasmshim_aarch64::Inst::Undefined);
}

/// The same stores, now over an instruction that already ran (and was lowered): the code runs a
/// first round storing into the data page, then a second storing into the instruction after
/// the store. Stores through x9; x15 is x9's value for the second round.
#[test]
fn every_store_form_into_code_that_already_ran_is_seen_by_the_next_instruction() {
    let new = movw(1, 2, 0, 42, 0);
    let old = movw(1, 2, 0, 1, 0);
    let rest = [
        cbz(1, 1, 14, 16),             // 8: cbnz x14, 24
        logic_reg(1, 1, 9, 31, 15, 0), // 12: mov x9, x15
        movw(1, 2, 14, 1, 0),          // 16: movz x14, #1
        0x17ff_fffb,                   // 20: b 0
        SVC,                           // 24
    ];
    let next = CODE + 4;
    let forms: Vec<(&str, u32, u64)> = vec![
        ("str w", ldst_uimm(2, 0, 10, 9, 0), next),
        ("str w pre", ldst_idx(2, 0, 10, 9, 4, true), next - 4),
        ("str w post", ldst_idx(2, 0, 10, 9, 4, false), next),
        ("str x", ldst_uimm(3, 0, 10, 9, 0), next),
        ("stp x", pair64(2, 0, 10, 11, 9, 0), next),
        ("stp x pre", pair64(3, 0, 10, 11, 9, 2), next - 16),
        ("stp x post", pair64(1, 0, 10, 11, 9, 2), next),
        ("stp w", pair32(0, 10, 11, 9), next),
        ("swp", 0xb820_8000 | 10 << 16 | 9 << 5 | 12, next),
        ("stlr", 0x889f_fc00 | 9 << 5 | 10, next),
    ];
    for (name, store, x9) in forms {
        let mut words = vec![store, old];
        words.extend_from_slice(&rest);
        // A pair writes four words from 4: the new instruction, then what is already there.
        let (c, _, e) = case(name, &words, &|c, _| {
            c.set_x(9, x9 + (DATA - CODE));
            c.set_x(15, x9);
            c.set_x(14, 0);
            c.set_x(10, u64::from(new) | u64::from(rest[0]) << 32);
            // A 32-bit pair writes two words: the new instruction and the branch.
            let x11 = if name == "stp w" {
                u64::from(rest[0])
            } else {
                u64::from(rest[1]) | u64::from(rest[2]) << 32
            };
            c.set_x(11, x11);
        });
        assert!(syscall(&e), "{name}: {e:?}");
        assert_eq!(c.x(0), 42, "{name}");
        assert_eq!(c.retired(), 10, "{name}: two rounds");
    }
}

/// Copies of a CPU share its code cache while they run on the same address space, and a copy
/// on another address space (a fork's duplicated memory) runs that space's code, never what
/// the cache held for the first.
#[test]
fn copies_share_a_cache_on_one_address_space_and_never_across_two() {
    let run = |cpu: &mut Cpu, mem: &mut PagedMemory| -> u64 {
        cpu.set_pc(CODE);
        let e = cpu.run_raw(mem, 100);
        assert!(syscall(&e), "{e:?}");
        cpu.x(0)
    };
    let (mut a, mut m) = machine(&[movw(1, 2, 0, 1, 0), SVC], &|_, _| {});
    assert_eq!(run(&mut a, &mut m), 1);
    // A thread: the same memory. A store by one is seen by the other.
    let mut b = a.clone();
    assert_eq!(run(&mut b, &mut m), 1);
    m.poke(CODE, &movw(1, 2, 0, 2, 0).to_le_bytes()).unwrap();
    assert_eq!(run(&mut a, &mut m), 2);
    assert_eq!(run(&mut b, &mut m), 2);
    // A fork: the memory duplicated, then each side changes its own code.
    let mut child = a.clone();
    let mut forked = PagedMemory::new();
    forked.map(CODE, 2 * PAGE_SIZE, Perms::RWX).unwrap();
    forked
        .poke(
            CODE,
            &[movw(1, 2, 0, 3, 0), SVC].map(u32::to_le_bytes).concat(),
        )
        .unwrap();
    assert_eq!(run(&mut child, &mut forked), 3);
    assert_eq!(run(&mut a, &mut m), 2);
    assert_eq!(run(&mut child, &mut forked), 3);
    assert_eq!(run(&mut b, &mut m), 2);
    // And through the trait's copy (what fork and clone call).
    let mut boxed = a.duplicate();
    boxed.set_pc(CODE);
    assert!(syscall(&boxed.run_until_event(&mut forked, 100)));
    let CpuContext::A64(ctx) = boxed.context();
    assert_eq!(ctx.x[0], 3);
}
