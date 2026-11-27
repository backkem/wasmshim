//! The cryptographic instructions as helper functions: one Wasm function per instruction,
//! `(d, n, m: v128) -> v128` (the new `Vd` from the old `Vd`, `Vn`, `Vm`), and `pmull(a, b:
//! i64) -> v128` for `PMULL`/`PMULL2` on 64-bit lanes. A translation calls them like any helper
//! ([`crate::ir::Op::Helper`]); a page module carries the body of each one it calls.
//!
//! Each body computes exactly what `wasmshim-aarch64`'s `crypto.rs` computes (the Arm ARM
//! pseudocode), with no memory access and no table in memory:
//!
//! * SHA-1, SHA-256 and SHA-512 rounds are 32- and 64-bit integer arithmetic on locals; the
//!   message schedule updates are lane-wise `v128` shifts.
//! * AES `SubBytes` is sixteen `i8x16.swizzle` lookups into the S-box held as sixteen `v128`
//!   constants (a swizzle index of 16 or more gives 0, so `x - 16j` selects row `j` alone);
//!   `ShiftRows` is a byte shuffle and `MixColumns` is `xtime` on bytes plus rotations within
//!   each column. Data-independent, so no timing difference either.
//! * The 64 x 64-bit carry-less product is three 32 x 32-bit products (Karatsuba), each computed
//!   with ordinary multiplications of operands masked to every fourth bit, so the carries of a
//!   product land in bits the mask discards.
//! * `CRC32*` and `CRC32C*` are one helper per polynomial, `(acc: i32, data: i64, bytes: i32) ->
//!   i32`, bit by bit on a 64-bit register ([`crc_body`]).

use alloc::vec::Vec;

use wasm_encoder::{Function, InstructionSink, ValType};
use wasmshim_aarch64::simd::CryptoOp;

/// The helper index of `op` (after `pack`, helper 0).
pub(crate) fn helper_index(op: CryptoOp) -> u8 {
    1 + OPS
        .iter()
        .position(|&o| o == op)
        .expect("every op has a helper") as u8
}

/// The helper index of the 64-bit polynomial multiply.
pub(crate) const HELPER_PMULL: u8 = 1 + OPS.len() as u8;

/// The order of the per-instruction helpers.
pub(crate) const OPS: [CryptoOp; 18] = [
    CryptoOp::Aese,
    CryptoOp::Aesd,
    CryptoOp::Aesmc,
    CryptoOp::Aesimc,
    CryptoOp::Sha1c,
    CryptoOp::Sha1p,
    CryptoOp::Sha1m,
    CryptoOp::Sha1h,
    CryptoOp::Sha1su0,
    CryptoOp::Sha1su1,
    CryptoOp::Sha256h,
    CryptoOp::Sha256h2,
    CryptoOp::Sha256su0,
    CryptoOp::Sha256su1,
    CryptoOp::Sha512h,
    CryptoOp::Sha512h2,
    CryptoOp::Sha512su0,
    CryptoOp::Sha512su1,
];

/// The symbol suffix of a helper.
pub(crate) fn name(op: CryptoOp) -> &'static str {
    match op {
        CryptoOp::Aese => "aese",
        CryptoOp::Aesd => "aesd",
        CryptoOp::Aesmc => "aesmc",
        CryptoOp::Aesimc => "aesimc",
        CryptoOp::Sha1c => "sha1c",
        CryptoOp::Sha1p => "sha1p",
        CryptoOp::Sha1m => "sha1m",
        CryptoOp::Sha1h => "sha1h",
        CryptoOp::Sha1su0 => "sha1su0",
        CryptoOp::Sha1su1 => "sha1su1",
        CryptoOp::Sha256h => "sha256h",
        CryptoOp::Sha256h2 => "sha256h2",
        CryptoOp::Sha256su0 => "sha256su0",
        CryptoOp::Sha256su1 => "sha256su1",
        CryptoOp::Sha512h => "sha512h",
        CryptoOp::Sha512h2 => "sha512h2",
        CryptoOp::Sha512su0 => "sha512su0",
        CryptoOp::Sha512su1 => "sha512su1",
    }
}

// Parameters of the `(d, n, m) -> v128` helpers.
const D: u32 = 0;
const N: u32 = 1;
const M: u32 = 2;
/// The first local after the parameters.
const L0: u32 = 3;

/// Locals of a body: `(count, type)` runs, as `Function::new` takes them.
struct Body {
    locals: Vec<(u32, ValType)>,
    next: u32,
    code: Vec<u8>,
}

impl Body {
    fn new(params: u32) -> Self {
        Self {
            locals: Vec::new(),
            next: params,
            code: Vec::new(),
        }
    }

    /// A new local of type `t`.
    fn local(&mut self, t: ValType) -> u32 {
        self.locals.push((1, t));
        self.next += 1;
        self.next - 1
    }

    fn s(&mut self) -> InstructionSink<'_> {
        InstructionSink::new(&mut self.code)
    }

    fn finish(mut self) -> Vec<u8> {
        self.s().end();
        let mut f = Function::new(self.locals);
        f.raw(self.code);
        f.into_raw_body()
    }
}

/// The body of `op`'s helper.
pub(crate) fn body(op: CryptoOp) -> Vec<u8> {
    let mut b = Body::new(L0);
    match op {
        CryptoOp::Aese | CryptoOp::Aesd => {
            // SubBytes(ShiftRows(d ^ n)), or their inverses.
            let (rows, table) = if op == CryptoOp::Aese {
                (SHIFT_ROWS, &SBOX)
            } else {
                (INV_SHIFT_ROWS, &INV_SBOX)
            };
            let x = b.local(ValType::V128);
            b.s()
                .local_get(D)
                .local_get(N)
                .v128_xor()
                .local_tee(x)
                .local_get(x)
                .i8x16_shuffle(rows);
            sub_bytes(&mut b, table);
        }
        CryptoOp::Aesmc => {
            b.s().local_get(N);
            mix_columns(&mut b);
        }
        CryptoOp::Aesimc => {
            // InvMixColumns(a) = MixColumns(a ^ xtime(xtime(a ^ rot2(a)))).
            let a = b.local(ValType::V128);
            b.s()
                .local_get(N)
                .local_tee(a)
                .local_get(a)
                .local_get(a)
                .i8x16_shuffle(rot(2));
            b.s().v128_xor();
            xtime(&mut b);
            xtime(&mut b);
            b.s().local_get(a).v128_xor();
            mix_columns(&mut b);
        }
        CryptoOp::Sha1c | CryptoOp::Sha1p | CryptoOp::Sha1m => sha1_rounds(&mut b, op),
        CryptoOp::Sha1h => {
            b.s()
                .v128_const(0)
                .local_get(N)
                .i32x4_extract_lane(0)
                .i32_const(30)
                .i32_rotl()
                .i32x4_replace_lane(0);
        }
        CryptoOp::Sha1su0 => {
            // (n << 64 | d >> 64) ^ d ^ m
            b.s()
                .local_get(D)
                .local_get(N)
                .i8x16_shuffle(bytes_from(8))
                .local_get(D)
                .v128_xor()
                .local_get(M)
                .v128_xor();
        }
        CryptoOp::Sha1su1 => {
            // t = d ^ (n >> 32); r = rol(t, 1) per lane; r[3] ^= rol(t[0], 2).
            let t = b.local(ValType::V128);
            b.s()
                .local_get(D)
                .local_get(N)
                .v128_const(0)
                .i8x16_shuffle(bytes_from(4))
                .v128_xor()
                .local_tee(t)
                .i32_const(1)
                .i32x4_shl()
                .local_get(t)
                .i32_const(31)
                .i32x4_shr_u()
                .v128_or()
                .local_tee(t);
            b.s()
                .local_get(t)
                .i32x4_extract_lane(3)
                .local_get(t)
                .i32x4_extract_lane(0)
                // rol(t0, 1) is lane 0 of the result: rol(t0, 2) = rol(that, 1).
                .i32_const(1)
                .i32_rotl()
                .i32_xor()
                .i32x4_replace_lane(3);
        }
        CryptoOp::Sha256h => sha256_hash(&mut b, true),
        CryptoOp::Sha256h2 => sha256_hash(&mut b, false),
        CryptoOp::Sha256su0 => {
            // T = n[0] : d[3..1]; sigma0(T) + d
            let t = b.local(ValType::V128);
            b.s()
                .local_get(D)
                .local_get(N)
                .i8x16_shuffle(bytes_from(4))
                .local_set(t);
            small_sigma32(&mut b, t, 7, 18, 3);
            b.s().local_get(D).i32x4_add();
        }
        CryptoOp::Sha256su1 => {
            // T0 = m[0] : n[3..1]; lanes 0, 1: sigma1(m[2], m[3]) + d + T0; lanes 2, 3: the
            // same with sigma1 of the results of lanes 0, 1.
            let (t0, x, r) = (
                b.local(ValType::V128),
                b.local(ValType::V128),
                b.local(ValType::V128),
            );
            b.s()
                .local_get(N)
                .local_get(M)
                .i8x16_shuffle(bytes_from(4))
                .local_set(t0)
                .local_get(M)
                .local_get(M)
                .i8x16_shuffle(bytes_from(8))
                .local_set(x);
            small_sigma32(&mut b, x, 17, 19, 10);
            b.s()
                .local_get(D)
                .i32x4_add()
                .local_get(t0)
                .i32x4_add()
                .local_tee(r)
                .local_get(r)
                .i8x16_shuffle(core::array::from_fn(|i| i as u8 % 8))
                .local_set(x);
            small_sigma32(&mut b, x, 17, 19, 10);
            b.s()
                .local_get(D)
                .i32x4_add()
                .local_get(t0)
                .i32x4_add()
                .local_set(x)
                // Lanes 0, 1 of r, lanes 2, 3 of x.
                .local_get(r)
                .local_get(x);
            let mut pick = [0u8; 16];
            for (i, p) in pick.iter_mut().enumerate() {
                *p = if i < 8 { i as u8 } else { 16 + i as u8 };
            }
            b.s().i8x16_shuffle(pick);
        }
        CryptoOp::Sha512h => sha512h(&mut b),
        CryptoOp::Sha512h2 => sha512h2(&mut b),
        CryptoOp::Sha512su0 => {
            // [d.lo + sigma0(d.hi), d.hi + sigma0(n.lo)]
            let x = b.local(ValType::V128);
            b.s()
                .local_get(D)
                .local_get(N)
                .i8x16_shuffle(bytes_from(8))
                .local_set(x);
            small_sigma64(&mut b, x, 1, 8, 7);
            b.s().local_get(D).i64x2_add();
        }
        CryptoOp::Sha512su1 => {
            // d + sigma1(n) + m
            small_sigma64(&mut b, N, 19, 61, 6);
            b.s().local_get(D).i64x2_add().local_get(M).i64x2_add();
        }
    }
    b.finish()
}

/// `pmull(a, b: i64) -> v128`: the carry-less product.
pub(crate) fn pmull_body() -> Vec<u8> {
    const A: u32 = 0;
    const B: u32 = 1;
    let mut b = Body::new(2);
    let (lo, hi, mid) = (
        b.local(ValType::I64),
        b.local(ValType::I64),
        b.local(ValType::I64),
    );
    let scratch: [u32; 8] = core::array::from_fn(|_| b.local(ValType::I64));
    // lo = a0 * b0, hi = a1 * b1, mid = (a0 ^ a1) * (b0 ^ b1) ^ lo ^ hi.
    let low32 = |b: &mut Body, x: u32| {
        b.s().local_get(x).i64_const(0xffff_ffff).i64_and();
    };
    let high32 = |b: &mut Body, x: u32| {
        b.s().local_get(x).i64_const(32).i64_shr_u();
    };
    low32(&mut b, A);
    low32(&mut b, B);
    clmul32(&mut b, &scratch);
    b.s().local_set(lo);
    high32(&mut b, A);
    high32(&mut b, B);
    clmul32(&mut b, &scratch);
    b.s().local_set(hi);
    low32(&mut b, A);
    high32(&mut b, A);
    b.s().i64_xor();
    low32(&mut b, B);
    high32(&mut b, B);
    b.s().i64_xor();
    clmul32(&mut b, &scratch);
    b.s()
        .local_get(lo)
        .i64_xor()
        .local_get(hi)
        .i64_xor()
        .local_set(mid);
    // [lo ^ mid << 32, hi ^ mid >> 32]
    b.s()
        .local_get(lo)
        .local_get(mid)
        .i64_const(32)
        .i64_shl()
        .i64_xor()
        .i64x2_splat()
        .local_get(hi)
        .local_get(mid)
        .i64_const(32)
        .i64_shr_u()
        .i64_xor()
        .i64x2_replace_lane(1);
    b.finish()
}

/// The helper index of `CRC32*`, or with `castagnoli` of `CRC32C*` (after `pmull64`).
pub(crate) const fn crc_helper(castagnoli: bool) -> u8 {
    HELPER_PMULL + 1 + castagnoli as u8
}

/// `crc32(acc: i32, data: i64, bytes: i32) -> i32`: `acc` updated with the low `bytes` bytes
/// of `data`, low byte first, for the bit-reflected CRC with polynomial `poly` (reflected), as
/// the interpreter's `CRC32*`/`CRC32C*` compute it. No table: bit by bit on one 64-bit
/// register, `v = acc ^ data` and, eight times per byte, `v = v >> 1 ^ (poly & -(v & 1))`; the
/// result is the low 32 bits (the data's bytes enter the low byte in turn, exactly as in the
/// byte-at-a-time form).
pub(crate) fn crc_body(poly: u32) -> Vec<u8> {
    const ACC: u32 = 0;
    const DATA: u32 = 1;
    const BYTES: u32 = 2;
    let mut b = Body::new(3);
    let v = b.local(ValType::I64);
    // v = (data & (-1 >> (64 - 8 * bytes))) ^ acc
    b.s()
        .local_get(DATA)
        .i64_const(-1)
        .i64_const(64)
        .local_get(BYTES)
        .i64_extend_i32_u()
        .i64_const(3)
        .i64_shl()
        .i64_sub()
        .i64_shr_u()
        .i64_and()
        .local_get(ACC)
        .i64_extend_i32_u()
        .i64_xor()
        .local_set(v);
    // One byte per iteration, its eight bits unrolled; `BYTES` counts down.
    b.s()
        .block(wasm_encoder::BlockType::Empty)
        .loop_(wasm_encoder::BlockType::Empty)
        .local_get(BYTES)
        .i32_eqz()
        .br_if(1);
    for _ in 0..8 {
        b.s()
            .local_get(v)
            .i64_const(1)
            .i64_shr_u()
            .i64_const(i64::from(poly))
            .i64_const(0)
            .local_get(v)
            .i64_const(1)
            .i64_and()
            .i64_sub()
            .i64_and()
            .i64_xor()
            .local_set(v);
    }
    b.s()
        .local_get(BYTES)
        .i32_const(1)
        .i32_sub()
        .local_set(BYTES)
        .br(0)
        .end()
        .end()
        .local_get(v)
        .i32_wrap_i64();
    b.finish()
}

/// `[x: i64, y: i64] -> [x * y: i64]`, carry-less, for `x` and `y` below 2^32. Each operand is
/// split into four parts holding every fourth bit; a product of two parts has at most eight
/// terms per bit position, so its carries stay inside the four-bit group the mask keeps one
/// bit of.
fn clmul32(b: &mut Body, scratch: &[u32; 8]) {
    // x_i, y_i: the bits of x, y at positions i (mod 4). x and y start in the last locals
    // (overwritten last).
    let (xs, ys) = scratch.split_at(4);
    b.s().local_set(ys[3]).local_set(xs[3]);
    for parts in [xs, ys] {
        for (i, &part) in parts.iter().enumerate() {
            b.s()
                .local_get(parts[3])
                .i64_const(0x1111_1111i64 << i)
                .i64_and()
                .local_set(part);
        }
    }
    // z_k = XOR over i + j = k (mod 4) of x_i * y_j, masked to bits = k (mod 4).
    for k in 0..4 {
        for (i, &x) in xs.iter().enumerate() {
            b.s().local_get(x).local_get(ys[(k + 4 - i) % 4]).i64_mul();
            if i > 0 {
                b.s().i64_xor();
            }
        }
        b.s().i64_const(0x1111_1111_1111_1111i64 << k).i64_and();
        if k > 0 {
            b.s().i64_or();
        }
    }
}

// ---- AES ----

const SBOX: [u8; 256] = sbox();
const INV_SBOX: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
};

const fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            p ^= a;
        }
        let carry = a & 0x80 != 0;
        a <<= 1;
        if carry {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

/// FIPS 197 section 5.1.1.
const fn sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        let (mut inv, mut base, mut e) = (1u8, x as u8, 254u32);
        while e != 0 {
            if e & 1 != 0 {
                inv = gf_mul(inv, base);
            }
            base = gf_mul(base, base);
            e >>= 1;
        }
        s[x] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        x += 1;
    }
    s
}

const SHIFT_ROWS: [u8; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
const INV_SHIFT_ROWS: [u8; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];

/// Byte `i` of the result is byte `(i % 4 + k) % 4` of its column.
fn rot(k: u8) -> [u8; 16] {
    core::array::from_fn(|i| (i as u8 & !3) | ((i as u8 + k) & 3))
}

/// Shuffle indices taking the 16 bytes of the 32-byte concatenation that start at `from`.
fn bytes_from(from: u8) -> [u8; 16] {
    core::array::from_fn(|i| from + i as u8)
}

/// `[x: v128] -> [table[x]: v128]`, byte by byte.
fn sub_bytes(b: &mut Body, table: &[u8; 256]) {
    let (x, acc) = (b.local(ValType::V128), b.local(ValType::V128));
    b.s().local_set(x);
    for j in 0..16 {
        let row = i128::from_le_bytes(table[16 * j..16 * j + 16].try_into().unwrap());
        b.s().v128_const(row).local_get(x);
        if j > 0 {
            b.s()
                .v128_const(i128::from_le_bytes([16 * j as u8; 16]))
                .i8x16_sub();
        }
        b.s().i8x16_swizzle();
        if j > 0 {
            b.s().local_get(acc).v128_or();
        }
        if j < 15 {
            b.s().local_set(acc);
        }
    }
}

/// `[x: v128] -> [xtime(x): v128]`: every byte doubled in GF(2^8).
fn xtime(b: &mut Body) {
    let x = b.local(ValType::V128);
    b.s()
        .local_tee(x)
        .i32_const(1)
        .i8x16_shl()
        .local_get(x)
        .i32_const(7)
        .i8x16_shr_s()
        .v128_const(i128::from_le_bytes([0x1b; 16]))
        .v128_and()
        .v128_xor();
}

/// `[a: v128] -> [MixColumns(a): v128]`: `xtime(a ^ r1) ^ r1 ^ r2 ^ r3` with `rk` each column
/// rotated by `k` bytes.
fn mix_columns(b: &mut Body) {
    let (a, r1) = (b.local(ValType::V128), b.local(ValType::V128));
    b.s()
        .local_tee(a)
        .local_get(a)
        .i8x16_shuffle(rot(1))
        .local_tee(r1)
        .local_get(a)
        .v128_xor();
    xtime(b);
    b.s()
        .local_get(r1)
        .v128_xor()
        .local_get(a)
        .local_get(a)
        .i8x16_shuffle(rot(2))
        .v128_xor()
        .local_get(a)
        .local_get(a)
        .i8x16_shuffle(rot(3))
        .v128_xor();
}

// ---- SHA-1 and SHA-256 ----

/// Extracts the four 32-bit lanes of `v` into new locals.
fn lanes32(b: &mut Body, v: u32) -> [u32; 4] {
    let l: [u32; 4] = core::array::from_fn(|_| b.local(ValType::I32));
    for (i, &x) in l.iter().enumerate() {
        b.s().local_get(v).i32x4_extract_lane(i as u8).local_set(x);
    }
    l
}

/// Pushes the `v128` of four i32 locals (lane 0 first).
fn build32(b: &mut Body, l: [u32; 4]) {
    b.s().local_get(l[0]).i32x4_splat();
    for (i, &x) in l.iter().enumerate().skip(1) {
        b.s().local_get(x).i32x4_replace_lane(i as u8);
    }
}

/// SHA's choose, parity and majority of three i32 locals, pushed.
fn sha_f(b: &mut Body, op: CryptoOp, x: u32, y: u32, z: u32) {
    match op {
        // ((y ^ z) & x) ^ z
        CryptoOp::Sha1c | CryptoOp::Sha256h => {
            b.s()
                .local_get(y)
                .local_get(z)
                .i32_xor()
                .local_get(x)
                .i32_and()
                .local_get(z)
                .i32_xor();
        }
        CryptoOp::Sha1p => {
            b.s()
                .local_get(x)
                .local_get(y)
                .i32_xor()
                .local_get(z)
                .i32_xor();
        }
        // (x & y) | ((x | y) & z)
        _ => {
            b.s()
                .local_get(x)
                .local_get(y)
                .i32_and()
                .local_get(x)
                .local_get(y)
                .i32_or()
                .local_get(z)
                .i32_and()
                .i32_or();
        }
    }
}

/// `SHA1C`/`SHA1P`/`SHA1M`: `d` is `a`..`d`, lane 0 of `n` is `e`, `m` the four words.
fn sha1_rounds(b: &mut Body, op: CryptoOp) {
    let mut x = lanes32(b, D);
    let mut y = b.local(ValType::I32);
    b.s().local_get(N).i32x4_extract_lane(0).local_set(y);
    for e in 0..4 {
        // y += rol(x0, 5) + f(x1, x2, x3) + w[e]
        sha_f(b, op, x[1], x[2], x[3]);
        b.s()
            .local_get(y)
            .i32_add()
            .local_get(x[0])
            .i32_const(5)
            .i32_rotl()
            .i32_add()
            .local_get(M)
            .i32x4_extract_lane(e)
            .i32_add()
            .local_set(y)
            .local_get(x[1])
            .i32_const(30)
            .i32_rotl()
            .local_set(x[1]);
        // <y, x> = ROL(y : x, 32)
        let top = x[3];
        x = [y, x[0], x[1], x[2]];
        y = top;
    }
    build32(b, x);
}

/// `SHA256hash`: `part1` (`SHA256H`) has `x` = `d`, `y` = `n` and returns `x`; `SHA256H2` has
/// `x` = `n`, `y` = `d` and returns `y`.
fn sha256_hash(b: &mut Body, part1: bool) {
    let (xv, yv) = if part1 { (D, N) } else { (N, D) };
    let mut x = lanes32(b, xv);
    let mut y = lanes32(b, yv);
    let t = b.local(ValType::I32);
    let rotr3 = |b: &mut Body, v: u32, r: [i32; 3]| {
        b.s()
            .local_get(v)
            .i32_const(r[0])
            .i32_rotr()
            .local_get(v)
            .i32_const(r[1])
            .i32_rotr()
            .i32_xor()
            .local_get(v)
            .i32_const(r[2])
            .i32_rotr()
            .i32_xor();
    };
    for e in 0..4 {
        // t = y3 + Sigma1(y0) + Ch(y0, y1, y2) + w[e]
        rotr3(b, y[0], [6, 11, 25]);
        sha_f(b, CryptoOp::Sha256h, y[0], y[1], y[2]);
        b.s()
            .i32_add()
            .local_get(y[3])
            .i32_add()
            .local_get(M)
            .i32x4_extract_lane(e)
            .i32_add()
            .local_set(t);
        // x3 += t; y3 = t + Sigma0(x0) + Maj(x0, x1, x2)
        b.s().local_get(x[3]).local_get(t).i32_add().local_set(x[3]);
        rotr3(b, x[0], [2, 13, 22]);
        sha_f(b, CryptoOp::Sha1m, x[0], x[1], x[2]);
        b.s().i32_add().local_get(t).i32_add().local_set(y[3]);
        // (Y : X) = ROL(Y : X, 32)
        let (x3, y3) = (x[3], y[3]);
        x = [y3, x[0], x[1], x[2]];
        y = [x3, y[0], y[1], y[2]];
    }
    build32(b, if part1 { x } else { y });
}

/// `[] -> [ror(v, r0) ^ ror(v, r1) ^ (v >> s): v128]` on 32-bit lanes of local `v`.
fn small_sigma32(b: &mut Body, v: u32, r0: i32, r1: i32, s: i32) {
    for (k, r) in [r0, r1].into_iter().enumerate() {
        b.s()
            .local_get(v)
            .i32_const(r)
            .i32x4_shr_u()
            .local_get(v)
            .i32_const(32 - r)
            .i32x4_shl()
            .v128_or();
        if k == 1 {
            b.s().v128_xor();
        }
    }
    b.s().local_get(v).i32_const(s).i32x4_shr_u().v128_xor();
}

// ---- SHA-512 ----

/// `[] -> [ror(v, r0) ^ ror(v, r1) ^ (v >> s): v128]` on 64-bit lanes of local `v`.
fn small_sigma64(b: &mut Body, v: u32, r0: i32, r1: i32, s: i32) {
    for (k, r) in [r0, r1].into_iter().enumerate() {
        b.s()
            .local_get(v)
            .i32_const(r)
            .i64x2_shr_u()
            .local_get(v)
            .i32_const(64 - r)
            .i64x2_shl()
            .v128_or();
        if k == 1 {
            b.s().v128_xor();
        }
    }
    b.s().local_get(v).i32_const(s).i64x2_shr_u().v128_xor();
}

/// The low and high 64-bit lanes of the three parameters: `[wl, wh, xl, xh, yl, yh]` with `w`
/// = `d`, `x` = `n`, `y` = `m`.
fn lanes64(b: &mut Body) -> [u32; 6] {
    let l: [u32; 6] = core::array::from_fn(|_| b.local(ValType::I64));
    for (i, &x) in l.iter().enumerate() {
        b.s()
            .local_get(i as u32 / 2)
            .i64x2_extract_lane(i as u8 % 2)
            .local_set(x);
    }
    l
}

fn big_sigma64(b: &mut Body, v: u32, r: [i64; 3]) {
    b.s()
        .local_get(v)
        .i64_const(r[0])
        .i64_rotr()
        .local_get(v)
        .i64_const(r[1])
        .i64_rotr()
        .i64_xor()
        .local_get(v)
        .i64_const(r[2])
        .i64_rotr()
        .i64_xor();
}

/// Pushes `[lo, hi]` as a `v128`.
fn build64(b: &mut Body, lo: u32, hi: u32) {
    b.s()
        .local_get(lo)
        .i64x2_splat()
        .local_get(hi)
        .i64x2_replace_lane(1);
}

fn sha512h(b: &mut Body) {
    let [wl, wh, xl, xh, yl, yh] = lanes64(b);
    let (thi, tmp, tlo) = (
        b.local(ValType::I64),
        b.local(ValType::I64),
        b.local(ValType::I64),
    );
    // thi = ((yh & xl) ^ (!yh & xh)) + Sigma1(yh) + wh
    b.s()
        .local_get(yh)
        .local_get(xl)
        .i64_and()
        .local_get(yh)
        .i64_const(-1)
        .i64_xor()
        .local_get(xh)
        .i64_and()
        .i64_xor();
    big_sigma64(b, yh, [14, 18, 41]);
    b.s()
        .i64_add()
        .local_get(wh)
        .i64_add()
        .local_tee(thi)
        .local_get(yl)
        .i64_add()
        .local_set(tmp);
    // tlo = ((tmp & yh) ^ (!tmp & xl)) + Sigma1(tmp) + wl
    b.s()
        .local_get(tmp)
        .local_get(yh)
        .i64_and()
        .local_get(tmp)
        .i64_const(-1)
        .i64_xor()
        .local_get(xl)
        .i64_and()
        .i64_xor();
    big_sigma64(b, tmp, [14, 18, 41]);
    b.s().i64_add().local_get(wl).i64_add().local_set(tlo);
    build64(b, tlo, thi);
}

fn sha512h2(b: &mut Body) {
    let [wl, wh, xl, _xh, yl, yh] = lanes64(b);
    let (thi, tlo) = (b.local(ValType::I64), b.local(ValType::I64));
    let maj = |b: &mut Body, p: u32| {
        // (p & yh) ^ (p & yl) ^ (yh & yl)
        b.s()
            .local_get(p)
            .local_get(yh)
            .i64_and()
            .local_get(p)
            .local_get(yl)
            .i64_and()
            .i64_xor()
            .local_get(yh)
            .local_get(yl)
            .i64_and()
            .i64_xor();
    };
    maj(b, xl);
    big_sigma64(b, yl, [28, 34, 39]);
    b.s().i64_add().local_get(wh).i64_add().local_set(thi);
    maj(b, thi);
    big_sigma64(b, thi, [28, 34, 39]);
    b.s().i64_add().local_get(wl).i64_add().local_set(tlo);
    build64(b, tlo, thi);
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasm_encoder::{CodeSection, FunctionSection, Module, TypeSection};

    #[test]
    fn every_helper_validates() {
        let mut bodies: Vec<(&str, Vec<u8>, bool)> =
            OPS.iter().map(|&op| (name(op), body(op), true)).collect();
        bodies.push(("pmull64", pmull_body(), false));
        for (name, body, three) in bodies {
            let mut types = TypeSection::new();
            if three {
                types.ty().function(
                    [ValType::V128, ValType::V128, ValType::V128],
                    [ValType::V128],
                );
            } else {
                types
                    .ty()
                    .function([ValType::I64, ValType::I64], [ValType::V128]);
            }
            let mut funcs = FunctionSection::new();
            funcs.function(0);
            let mut code = CodeSection::new();
            code.raw(&body);
            let mut m = Module::new();
            m.section(&types).section(&funcs).section(&code);
            let wasm = m.finish();
            if let Err(e) = wasmparser::Validator::new().validate_all(&wasm) {
                panic!("{name}: {e}");
            }
        }
    }
}
