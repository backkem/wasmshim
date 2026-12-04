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

/// Halfword lanes, lane 0 first.
fn h(lanes: [i16; 8]) -> u128 {
    (0..8).fold(0, |v, i| v | u128::from(lanes[i] as u16) << (16 * i))
}

/// Word lanes, lane 0 first.
fn s(lanes: [i32; 4]) -> u128 {
    (0..4).fold(0, |v, i| v | u128::from(lanes[i] as u32) << (32 * i))
}

// By element: 0 Q U 01111 size L M Rm opcode H 0 Rn Rd (vector),
//             01 U 11111 size L M Rm opcode H 0 Rn Rd (scalar); opcode 1100 = SQDMULH,
// 1101 = SQRDMULH (U = 0). Halfwords (size 01) index H:L:M with Rm in V0-V15, words (size 10)
// index H:L with M the top bit of Rm. Each result element is SignedSatQ((2 * a * b + round) >>
// esize, esize), round = 2^(esize-1) for SQRDMULH; FPSR.QC is set when one saturates.
const SQDMULH_8H: u32 = 0x4f62_c020; // sqdmulh v0.8h, v1.8h, v2.h[2]
const SQDMULH_4H: u32 = 0x0f62_c020; // sqdmulh v0.4h, v1.4h, v2.h[2]
const SQRDMULH_8H: u32 = 0x4f62_d020; // sqrdmulh v0.8h, v1.8h, v2.h[2]
const SQDMULH_4S: u32 = 0x4f82_c820; // sqdmulh v0.4s, v1.4s, v2.s[2]
const SQRDMULH_4S: u32 = 0x4f82_d820; // sqrdmulh v0.4s, v1.4s, v2.s[2]
const SQDMULH_2S: u32 = 0x0f82_c020; // sqdmulh v0.2s, v1.2s, v2.s[0]
const SQDMULH_H: u32 = 0x5f62_c020; // sqdmulh h0, h1, v2.h[2]
const SQRDMULH_S: u32 = 0x5fa2_d820; // sqrdmulh s0, s1, v2.s[3]

#[test]
fn sqdmulh_by_element_keeps_the_high_half_of_the_doubled_product() {
    // By 2^14 (lane 2 of V2; the other lanes must not count): x / 2, rounded down for
    // SQDMULH and to nearest (ties up) for SQRDMULH.
    let b = h([0x1111, 0x2222, 0x4000, 0x7fff, -1, -1, -1, -1]);
    let a = h([16384, -16384, 1, -1, 32767, -32768, 2, 0]);
    let down = h([8192, -8192, 0, -1, 16383, -16384, 1, 0]);
    let near = h([8192, -8192, 1, 0, 16384, -16384, 1, 0]);
    assert_eq!(one(SQDMULH_8H, a, b), (down, 0));
    assert_eq!(one(SQRDMULH_8H, a, b), (near, 0));
    // 64-bit vectors clear the upper half.
    assert_eq!(one(SQDMULH_4H, a, b), (down & ONES, 0));
    // Words, by 2^30.
    let b = s([7, 8, 0x4000_0000, 9]);
    let a = s([0x4000_0000, -0x4000_0000, i32::MAX, i32::MIN]);
    let down = s([0x2000_0000, -0x2000_0000, 0x3fff_ffff, -0x4000_0000]);
    let near = s([0x2000_0000, -0x2000_0000, 0x4000_0000, -0x4000_0000]);
    assert_eq!(one(SQDMULH_4S, a, b), (down, 0));
    assert_eq!(one(SQRDMULH_4S, a, b), (near, 0));
}

#[test]
fn sqdmulh_by_element_saturates_only_the_most_negative_squared() {
    // By -2^15: -x exactly; only -2^15 * -2^15 overflows, to 0x7fff, and sets QC.
    let b = h([0, 0, i16::MIN, 0, 0, 0, 0, 0]);
    let a = h([i16::MIN, 32767, 1, -1, 0, 16384, -16384, i16::MIN]);
    let neg = h([32767, -32767, -1, 1, 0, -16384, 16384, 32767]);
    assert_eq!(one(SQDMULH_8H, a, b), (neg, QC));
    assert_eq!(one(SQRDMULH_8H, a, b), (neg, QC));
    // In the upper half only: a 64-bit vector does not see it.
    let a = h([1, 2, 3, 4, i16::MIN, i16::MIN, i16::MIN, i16::MIN]);
    assert_eq!(one(SQDMULH_4H, a, b), (h([-1, -2, -3, -4, 0, 0, 0, 0]), 0));
    // Words, in the 2S form a Bun executable stopped on (sqdmulh v2.2s, v1.2s, v0.s[0]).
    let b = s([i32::MIN, 0, 0, 0]);
    let a = s([i32::MIN, 1, 5, 6]);
    assert_eq!(one(SQDMULH_2S, a, b), (s([i32::MAX, -1, 0, 0]), QC));
}

#[test]
fn sqdmulh_by_element_scalar_writes_one_element() {
    // Lane 0 of V1 only; the rest of V0 is cleared.
    let b = h([0, 0, i16::MIN, 0, 0, 0, 0, 0]);
    assert_eq!(
        one(SQDMULH_H, h([i16::MIN, 5, 5, 5, 5, 5, 5, 5]), b),
        (0x7fff, QC)
    );
    let b = h([0, 0, 16384, 0, 0, 0, 0, 0]);
    assert_eq!(
        one(SQDMULH_H, h([16384, -1, -1, -1, -1, -1, -1, -1]), b),
        (0x2000, 0)
    );
    // Words, by lane 3: 2^30 * 1 is half an ulp of the high half, which SQRDMULH rounds up.
    let b = s([0, 0, 0, 0x4000_0000]);
    assert_eq!(one(SQRDMULH_S, s([1, -1, -1, -1]), b), (1, 0));
    let b = s([0, 0, 0, i32::MIN]);
    assert_eq!(
        one(SQRDMULH_S, s([i32::MIN, 0, 0, 0]), b),
        (0x7fff_ffff, QC)
    );
}

#[test]
fn sqdmulh_by_element_of_bytes_or_doublewords_is_undefined() {
    // Size 00 and 11 are unallocated for the integer forms by element.
    for insn in [0x4f22_c020u32, 0x4fe2_c020, 0x5f22_c020, 0x5fe2_d020] {
        let mut mem = PagedMemory::new();
        mem.map(CODE, PAGE_SIZE, Perms::RX).unwrap();
        mem.poke(CODE, &insn.to_le_bytes()).unwrap();
        let mut cpu = Cpu::new();
        cpu.set_pc(CODE);
        assert_eq!(
            cpu.run_until_event(&mut mem, 1),
            Event::Fault(Fault::Undefined { pc: CODE, insn }),
            "{insn:#010x}"
        );
    }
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
