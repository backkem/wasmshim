//! Per-instruction tests for Advanced SIMD instructions whose results were computed by hand
//! from the Arm Architecture Reference Manual's pseudocode (the interpreter is the reference
//! the translator is compared with, so it needs checks of its own).
//!
//! Encodings are written out field by field next to each test.

use wasmshim_aarch64::Cpu;
use wasmshim_cpu::{Event, Fault, GuestCpu, GuestMemory, PAGE_SIZE, PagedMemory, Perms};

const CODE: u64 = 0x1_0000;
/// FPSR.QC, the cumulative saturation bit.
const QC: u64 = 1 << 27;

/// Runs one instruction with V1 = `a` and V2 = `b`; returns V0 and FPSR.
fn one(insn: u32, a: u128, b: u128) -> (u128, u64) {
    let mut mem = PagedMemory::new();
    mem.map(CODE, PAGE_SIZE, Perms::RX).unwrap();
    mem.poke(CODE, &insn.to_le_bytes()).unwrap();
    let mut cpu = Cpu::new();
    cpu.set_pc(CODE);
    cpu.set_vreg(1, a);
    cpu.set_vreg(2, b);
    assert_eq!(
        cpu.run_until_event(&mut mem, 1),
        Event::Yield,
        "{insn:#010x}"
    );
    (cpu.vreg(0), cpu.fpsr())
}

/// A shift count for the low byte of a shift-by-register operand.
fn sh(n: i8) -> u128 {
    u128::from(n as u8)
}

const TOP: u128 = 0x8000_0000_0000_0000;
const ONES: u128 = 0xffff_ffff_ffff_ffff;

// Three same: 0 Q U 01110 size 1 Rm opcode 1 Rn Rd (vector),
//             01 U 11110 size 1 Rm opcode 1 Rn Rd (scalar); opcode 01001 = (S|U)QSHL.
const UQSHL_D: u32 = 0x7ee2_4c20; // uqshl d0, d1, d2
const SQSHL_D: u32 = 0x5ee2_4c20; // sqshl d0, d1, d2
const UQSHL_2D: u32 = 0x6ee2_4c20; // uqshl v0.2d, v1.2d, v2.2d
const SQSHL_2D: u32 = 0x4ee2_4c20; // sqshl v0.2d, v1.2d, v2.2d
const UQSHL_16B: u32 = 0x6e22_4c20; // uqshl v0.16b, v1.16b, v2.16b

#[test]
fn uqshl_by_register_saturates_a_top_bit_shifted_out() {
    // UnsignedSatQ(x << 64) with x != 0: all ones and QC (the case that wrapped to 0).
    assert_eq!(one(UQSHL_D, TOP, sh(64)), (ONES, QC));
    assert_eq!(one(UQSHL_D, TOP | 1, sh(127)), (ONES, QC));
    assert_eq!(one(UQSHL_D, ONES, sh(100)), (ONES, QC));
    assert_eq!(one(UQSHL_D, TOP, sh(1)), (ONES, QC));
    // In range: exact, no QC.
    assert_eq!(one(UQSHL_D, 1, sh(63)), (TOP, 0));
    assert_eq!(one(UQSHL_D, 0, sh(64)), (0, 0));
    // Negative counts shift right, truncating.
    assert_eq!(one(UQSHL_D, TOP, sh(-1)), (TOP >> 1, 0));
    assert_eq!(one(UQSHL_D, ONES, sh(-64)), (0, 0));
    assert_eq!(one(UQSHL_D, ONES, sh(-128)), (0, 0));
}

#[test]
fn sqshl_by_register_saturates_to_the_signed_bounds() {
    // SignedSatQ: the extreme of the element's sign.
    assert_eq!(one(SQSHL_D, TOP, sh(64)), (TOP, QC));
    assert_eq!(one(SQSHL_D, 1, sh(64)), (ONES >> 1, QC));
    assert_eq!(one(SQSHL_D, TOP >> 1, sh(1)), (ONES >> 1, QC));
    assert_eq!(one(SQSHL_D, ONES, sh(127)), (TOP, QC));
    // In range.
    assert_eq!(one(SQSHL_D, 1, sh(62)), (TOP >> 1, 0));
    assert_eq!(one(SQSHL_D, ONES, sh(63)), (TOP, 0));
    // Right shifts are arithmetic.
    assert_eq!(one(SQSHL_D, ONES, sh(-64)), (ONES, 0));
    assert_eq!(one(SQSHL_D, TOP, sh(-63)), (ONES, 0));
}

#[test]
fn qshl_by_register_works_lane_by_lane() {
    let a = TOP | 1 << 64;
    let b = sh(64) | sh(63) << 64;
    // Lane 0 saturates, lane 1 is exact; QC because one lane saturated.
    assert_eq!(one(UQSHL_2D, a, b), (ONES | TOP << 64, QC));
    assert_eq!(one(SQSHL_2D, a, b), (TOP | (ONES >> 1) << 64, QC));
    // Bytes: 0x80 << 8 saturates to 0xff, 0x01 << 7 is exact, 0x80 >> 7 is 1.
    let a = 0x80 | 0x01 << 8 | 0x80 << 16;
    let b = sh(8) | sh(7) << 8 | sh(-7) << 16;
    assert_eq!(one(UQSHL_16B, a, b), (0xff | 0x80 << 8 | 0x01 << 16, QC));
}

#[test]
fn undefined_simd_instructions_report_their_word() {
    // rev64 with 64-bit elements (size = 11) is unallocated:
    // 0 Q 0 01110 size 10000 00000 10 Rn Rd, Q = 1, Rn = 1, Rd = 0.
    let insn = 0x4ee0_0820;
    let mut mem = PagedMemory::new();
    mem.map(CODE, PAGE_SIZE, Perms::RX).unwrap();
    mem.poke(CODE, &u32::to_le_bytes(insn)).unwrap();
    let mut cpu = Cpu::new();
    cpu.set_pc(CODE);
    assert_eq!(
        cpu.run_until_event(&mut mem, 1),
        Event::Fault(Fault::Undefined { pc: CODE, insn })
    );
    assert_eq!((cpu.pc(), cpu.retired()), (CODE, 0));
}

#[test]
fn rbit_vector_reverses_the_bits_of_every_byte() {
    // RBIT Vd.<T>, Vn.<T>: 0 Q 1 01110 01 10000 00101 10 Rn Rd (size 01 means bytes).
    let bytes: [u8; 16] = [
        0x01, 0x80, 0x03, 0xc0, 0x0f, 0xf0, 0x12, 0x48, 0xff, 0x00, 0xa5, 0x5a, 0x10, 0x08, 0x37,
        0xec,
    ];
    let a = u128::from_le_bytes(bytes);
    let reversed = u128::from_le_bytes(bytes.map(u8::reverse_bits));
    assert_eq!(one(0x6e60_5820, a, 0), (reversed, 0)); // rbit v0.16b, v1.16b
    assert_eq!(one(0x2e60_5820, a, 0), (reversed & ONES, 0)); // rbit v0.8b, v1.8b
}

/// JavaScript's ToInt32 of `v` written out directly (ECMA-262 7.1.6), and whether the
/// conversion is exact in the sense of `FJCVTZS`'s Z flag: an integer in the signed 32-bit
/// range that is not negative zero.
fn to_int32(v: f64) -> (u32, bool) {
    if !v.is_finite() {
        return (0, false);
    }
    let t = v.trunc();
    let r = t.rem_euclid(4_294_967_296.0) as u64 as u32;
    let exact = v == t
        && (-2_147_483_648.0..=2_147_483_647.0).contains(&t)
        && !(v == 0.0 && v.is_sign_negative());
    (r, exact)
}

#[test]
fn fjcvtzs_is_javascript_to_int32() {
    // FJCVTZS Wd, Dn: 0 00 11110 01 1 11 110 000000 Rn Rd; Rn = 1, Rd = 0.
    let insn: u32 = 0x1e7e_0020;
    let run = |bits: u64| {
        let mut mem = PagedMemory::new();
        mem.map(CODE, PAGE_SIZE, Perms::RX).unwrap();
        mem.poke(CODE, &insn.to_le_bytes()).unwrap();
        let mut cpu = Cpu::new();
        cpu.set_pc(CODE);
        let wasmshim_cpu::CpuContext::A64(mut ctx) = cpu.context();
        ctx.x[0] = u64::MAX;
        ctx.flags = 0xf << 28;
        ctx.v[1] = u128::from(bits) | 0xdead << 64;
        cpu.set_context(&wasmshim_cpu::CpuContext::A64(ctx));
        assert_eq!(cpu.run_until_event(&mut mem, 1), Event::Yield);
        (cpu.x(0), cpu.nzcv(), cpu.fpsr())
    };
    let check = |bits: u64| {
        let (r, exact) = to_int32(f64::from_bits(bits));
        let (x0, nzcv, fpsr) = run(bits);
        assert_eq!(x0, u64::from(r), "{bits:#018x}: Wd, zero-extended");
        assert_eq!(nzcv, u64::from(exact) << 30, "{bits:#018x}: NZCV = 0Z00");
        assert_eq!(fpsr, 0, "{bits:#018x}: no FPSR flag");
    };
    let p = |e: i32| 2f64.powi(e);
    let edges = [
        0.0,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        1.5,
        -1.5,
        2.5,
        -2.5,
        p(31) - 1.0,
        p(31),
        -p(31),
        -p(31) - 1.0,
        p(31) + 0.5,
        -p(31) - 0.5,
        p(32),
        p(32) - 1.0,
        p(32) + 1.0,
        -p(32),
        -p(32) + 1.0,
        p(32) - 0.5,
        -(p(32) - 0.5),
        p(52),
        p(52) + 1.0,
        p(53),
        p(53) + 2.0,
        p(63),
        -p(63),
        p(64),
        p(64) + p(12),
        p(84),
        p(84) + p(32),
        p(85) + p(33),
        p(1023),
        f64::MAX,
        -f64::MAX,
        f64::MIN_POSITIVE,
        -f64::MIN_POSITIVE,
        1e10,
        -1e10,
        123_456.789,
        -123_456.789,
        f64::INFINITY,
        f64::NEG_INFINITY,
    ];
    for v in edges {
        check(v.to_bits());
    }
    // Denormals and NaNs, by bit pattern.
    for bits in [
        1,
        0x8000_0000_0000_0001,
        0x000f_ffff_ffff_ffff,
        0x800f_ffff_ffff_ffff,
        0x7ff8_0000_0000_0000,
        0xfff8_0000_0000_0000,
        0x7ff0_0000_0000_0001,
        0x7fff_ffff_ffff_ffff,
    ] {
        check(bits);
    }
    // Random doubles: any bit pattern, and magnitudes around the 32- and 64-bit edges.
    let mut s = 0x1234_5678_9abc_def0u64;
    let mut next = || {
        s = s.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for _ in 0..2000 {
        check(next());
        let r = next();
        // Exponents 2^-4 .. 2^91.
        let exp = 1023 - 4 + (r >> 52) % 96;
        check(r & 0x800f_ffff_ffff_ffff | exp << 52);
    }
}
