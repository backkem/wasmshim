//! The cryptographic instructions as pure functions of their operand registers.
//!
//! Each function follows the instruction's pseudocode in the Arm ARM (DDI 0487, the `AESE` ...
//! `SHA512SU1` pages and the shared functions `AESSubBytes`, `AESShiftRows`, `AESMixColumns`,
//! `SHA256hash`, `SHAchoose`, `SHAmajority`, `SHAparity` and their inverses). Registers are
//! `u128` values with element 0 (byte 0 for AES) in the low bits, as in `Cpu::vreg`; the
//! functions work on their bytes, words or doublewords, since 128-bit shifts are library calls
//! on a 32-bit host (WebAssembly included) and AES runs one of these per round.

use crate::simd::CryptoOp;

/// The new `Vd` of `op` given the old `Vd`, `Vn` and `Vm`.
pub(crate) fn apply(op: CryptoOp, d: u128, n: u128, m: u128) -> u128 {
    match op {
        CryptoOp::Aese => aes_sub_bytes(aes_shift_rows(d ^ n), &SBOX),
        CryptoOp::Aesd => aes_sub_bytes(aes_inv_shift_rows(d ^ n), &INV_SBOX),
        CryptoOp::Aesmc => aes_mix_columns(n),
        CryptoOp::Aesimc => aes_inv_mix_columns(n),
        CryptoOp::Sha1c => sha1_rounds(d, n, m, choose),
        CryptoOp::Sha1p => sha1_rounds(d, n, m, parity),
        CryptoOp::Sha1m => sha1_rounds(d, n, m, majority),
        CryptoOp::Sha1h => u128::from(words(n)[0].rotate_left(30)),
        CryptoOp::Sha1su0 => {
            // (n << 64 | d >> 64) ^ d ^ m
            let ([_, dh], [nl, _]) = (dwords(d), dwords(n));
            from_dwords([dh, nl]) ^ d ^ m
        }
        CryptoOp::Sha1su1 => sha1su1(d, n),
        CryptoOp::Sha256h => sha256_hash(d, n, m, true),
        CryptoOp::Sha256h2 => sha256_hash(n, d, m, false),
        CryptoOp::Sha256su0 => sha256su0(d, n),
        CryptoOp::Sha256su1 => sha256su1(d, n, m),
        CryptoOp::Sha512h => sha512h(d, n, m),
        CryptoOp::Sha512h2 => sha512h2(d, n, m),
        CryptoOp::Sha512su0 => sha512su0(d, n),
        CryptoOp::Sha512su1 => sha512su1(d, n, m),
    }
}

/// The four 32-bit elements of `v`, element 0 first.
fn words(v: u128) -> [u32; 4] {
    let b = v.to_le_bytes();
    core::array::from_fn(|i| {
        u32::from_le_bytes([b[4 * i], b[4 * i + 1], b[4 * i + 2], b[4 * i + 3]])
    })
}

fn from_words(w: [u32; 4]) -> u128 {
    let mut b = [0u8; 16];
    for (i, x) in w.iter().enumerate() {
        b[4 * i..4 * i + 4].copy_from_slice(&x.to_le_bytes());
    }
    u128::from_le_bytes(b)
}

/// The two 64-bit elements of `v`, element 0 first.
fn dwords(v: u128) -> [u64; 2] {
    [v as u64, (v >> 64) as u64]
}

fn from_dwords(d: [u64; 2]) -> u128 {
    u128::from(d[0]) | (u128::from(d[1]) << 64)
}

// ---- AES ----

/// The AES S-box (FIPS 197, figure 7).
const SBOX: [u8; 256] = sbox();

/// The inverse S-box (FIPS 197, figure 14).
const INV_SBOX: [u8; 256] = {
    let mut inv = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
};

/// Multiplication in GF(2^8) modulo x^8 + x^4 + x^3 + x + 1.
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

/// FIPS 197 section 5.1.1: the multiplicative inverse followed by the affine map.
const fn sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    let mut x = 0usize;
    while x < 256 {
        // The inverse of x is x^254 (0 maps to 0), by square and multiply.
        let (mut inv, mut base, mut e) = (1u8, x as u8, 254u32);
        while e != 0 {
            if e & 1 != 0 {
                inv = gf_mul(inv, base);
            }
            base = gf_mul(base, base);
            e >>= 1;
        }
        if x == 0 {
            inv = 0;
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

/// The state is column-major: byte `4c + r` is row `r` of column `c`. Row `r` rotates left by
/// `r` columns.
const SHIFT_ROWS: [usize; 16] = [0, 5, 10, 15, 4, 9, 14, 3, 8, 13, 2, 7, 12, 1, 6, 11];
const INV_SHIFT_ROWS: [usize; 16] = [0, 13, 10, 7, 4, 1, 14, 11, 8, 5, 2, 15, 12, 9, 6, 3];

fn permute(x: u128, from: &[usize; 16]) -> u128 {
    let b = x.to_le_bytes();
    u128::from_le_bytes(core::array::from_fn(|i| b[from[i]]))
}

fn aes_shift_rows(x: u128) -> u128 {
    permute(x, &SHIFT_ROWS)
}

fn aes_inv_shift_rows(x: u128) -> u128 {
    permute(x, &INV_SHIFT_ROWS)
}

fn aes_sub_bytes(x: u128, table: &[u8; 256]) -> u128 {
    u128::from_le_bytes(x.to_le_bytes().map(|b| table[usize::from(b)]))
}

/// Doubling in GF(2^8).
fn xtime(b: u8) -> u8 {
    (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 }
}

/// Each column times the matrix with rows `2 3 1 1` rotated: `2a0 ^ 3a1 ^ a2 ^ a3` is
/// `xtime(a0 ^ a1) ^ a1 ^ a2 ^ a3`.
fn aes_mix_columns(x: u128) -> u128 {
    let a = x.to_le_bytes();
    u128::from_le_bytes(core::array::from_fn(|i| {
        let (c, r) = (i & !3, i & 3);
        let at = |k: usize| a[c + (r + k) % 4];
        xtime(at(0) ^ at(1)) ^ at(1) ^ at(2) ^ at(3)
    }))
}

/// `InvMixColumns` as `MixColumns` after multiplying each column by `5 0 4 0` (rotated):
/// `a[r] ^= 4 (a[r] ^ a[r + 2])`.
fn aes_inv_mix_columns(x: u128) -> u128 {
    let mut a = x.to_le_bytes();
    for c in (0..16).step_by(4) {
        let u = xtime(xtime(a[c] ^ a[c + 2]));
        let v = xtime(xtime(a[c + 1] ^ a[c + 3]));
        a[c] ^= u;
        a[c + 1] ^= v;
        a[c + 2] ^= u;
        a[c + 3] ^= v;
    }
    aes_mix_columns(u128::from_le_bytes(a))
}

// ---- SHA-1 and SHA-256 ----

fn choose(x: u32, y: u32, z: u32) -> u32 {
    ((y ^ z) & x) ^ z
}

fn parity(x: u32, y: u32, z: u32) -> u32 {
    x ^ y ^ z
}

fn majority(x: u32, y: u32, z: u32) -> u32 {
    (x & y) | ((x | y) & z)
}

/// `SHA1C`/`SHA1P`/`SHA1M`: `x` is `a`..`d` (`a` in element 0), element 0 of `y` is `e`.
fn sha1_rounds(x: u128, y: u128, w: u128, f: fn(u32, u32, u32) -> u32) -> u128 {
    let (mut x, mut y, w) = (words(x), words(y)[0], words(w));
    for &we in &w {
        let t = f(x[1], x[2], x[3]);
        y = y
            .wrapping_add(x[0].rotate_left(5))
            .wrapping_add(t)
            .wrapping_add(we);
        x[1] = x[1].rotate_left(30);
        // ROL(Y:X, 32) over the 160-bit concatenation.
        let top = x[3];
        x = [y, x[0], x[1], x[2]];
        y = top;
    }
    from_words(x)
}

fn sha1su1(d: u128, n: u128) -> u128 {
    let (d, n) = (words(d), words(n));
    // T = d ^ (n >> 32)
    let t = [d[0] ^ n[1], d[1] ^ n[2], d[2] ^ n[3], d[3]];
    let l = |e: usize| t[e].rotate_left(1);
    from_words([l(0), l(1), l(2), l(3) ^ t[0].rotate_left(2)])
}

/// `SHA256hash`: four rounds on `x` (`a`..`d`) and `y` (`e`..`h`); `part1` returns `x`.
fn sha256_hash(x: u128, y: u128, w: u128, part1: bool) -> u128 {
    let (mut x, mut y, w) = (words(x), words(y), words(w));
    for &we in &w {
        let chs = choose(y[0], y[1], y[2]);
        let maj = majority(x[0], x[1], x[2]);
        let sigma1 = y[0].rotate_right(6) ^ y[0].rotate_right(11) ^ y[0].rotate_right(25);
        let t = y[3].wrapping_add(sigma1).wrapping_add(chs).wrapping_add(we);
        let x3 = t.wrapping_add(x[3]);
        let sigma0 = x[0].rotate_right(2) ^ x[0].rotate_right(13) ^ x[0].rotate_right(22);
        let y3 = t.wrapping_add(sigma0).wrapping_add(maj);
        // ROL(Y:X, 32) over the 256-bit concatenation, with the new top elements.
        x = [y3, x[0], x[1], x[2]];
        y = [x3, y[0], y[1], y[2]];
    }
    from_words(if part1 { x } else { y })
}

fn sha256su0(d: u128, n: u128) -> u128 {
    let (d, n) = (words(d), words(n));
    // T = n[0] : d[3..1]
    let t = [d[1], d[2], d[3], n[0]];
    from_words(core::array::from_fn(|e| {
        let x = t[e];
        (x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)).wrapping_add(d[e])
    }))
}

fn sha256su1(d: u128, n: u128, m: u128) -> u128 {
    let (d, n, m) = (words(d), words(n), words(m));
    // T0 = m[0] : n[3..1]
    let t0 = [n[1], n[2], n[3], m[0]];
    let sigma1 = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
    let mut r = [0u32; 4];
    for e in 0..4 {
        // Elements 2 and 3 use the results for elements 0 and 1.
        let src = if e < 2 { m[e + 2] } else { r[e - 2] };
        r[e] = sigma1(src).wrapping_add(d[e]).wrapping_add(t0[e]);
    }
    from_words(r)
}

// ---- SHA-512 ----

fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

/// `SHA512H Qd, Qn, Vm.2D` with `W` = old `Vd`, `X` = `Vn`, `Y` = `Vm`.
fn sha512h(w: u128, x: u128, y: u128) -> u128 {
    let ([wl, wh], [xl, xh], [yl, yh]) = (dwords(w), dwords(x), dwords(y));
    let t_hi = ((yh & xl) ^ (!yh & xh))
        .wrapping_add(big_sigma1(yh))
        .wrapping_add(wh);
    let tmp = t_hi.wrapping_add(yl);
    let t_lo = ((tmp & yh) ^ (!tmp & xl))
        .wrapping_add(big_sigma1(tmp))
        .wrapping_add(wl);
    from_dwords([t_lo, t_hi])
}

/// `SHA512H2 Qd, Qn, Vm.2D` with `W` = old `Vd`, `X` = `Vn`, `Y` = `Vm`.
fn sha512h2(w: u128, x: u128, y: u128) -> u128 {
    let ([wl, wh], [xl, _], [yl, yh]) = (dwords(w), dwords(x), dwords(y));
    let t_hi = ((xl & yh) ^ (xl & yl) ^ (yh & yl))
        .wrapping_add(big_sigma0(yl))
        .wrapping_add(wh);
    let t_lo = ((t_hi & yl) ^ (t_hi & yh) ^ (yh & yl))
        .wrapping_add(big_sigma0(t_hi))
        .wrapping_add(wl);
    from_dwords([t_lo, t_hi])
}

fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

/// `SHA512SU0 Vd.2D, Vn.2D` with `W` = old `Vd`, `X` = `Vn`.
fn sha512su0(w: u128, x: u128) -> u128 {
    let ([wl, wh], [xl, _]) = (dwords(w), dwords(x));
    from_dwords([
        wl.wrapping_add(small_sigma0(wh)),
        wh.wrapping_add(small_sigma0(xl)),
    ])
}

/// `SHA512SU1 Vd.2D, Vn.2D, Vm.2D` with `W` = old `Vd`, `X` = `Vn`, `Y` = `Vm`.
fn sha512su1(w: u128, x: u128, y: u128) -> u128 {
    let ([wl, wh], [xl, xh], [yl, yh]) = (dwords(w), dwords(x), dwords(y));
    from_dwords([
        wl.wrapping_add(small_sigma1(xl)).wrapping_add(yl),
        wh.wrapping_add(small_sigma1(xh)).wrapping_add(yh),
    ])
}

// ---- polynomial multiply ----

/// Carry-less product of two 64-bit polynomials (`PMULL`/`PMULL2` with the 1Q arrangement).
pub(crate) fn clmul64(a: u64, b: u64) -> u128 {
    let (mut lo, mut hi) = (0u64, 0u64);
    for i in 0..64 {
        if (b >> i) & 1 == 1 {
            lo ^= a << i;
            if i > 0 {
                hi ^= a >> (64 - i);
            }
        }
    }
    from_dwords([lo, hi])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sbox_matches_fips_197() {
        assert_eq!(SBOX[0x00], 0x63);
        assert_eq!(SBOX[0x01], 0x7c);
        assert_eq!(SBOX[0x53], 0xed);
        assert_eq!(SBOX[0xff], 0x16);
        assert_eq!(INV_SBOX[0x63], 0x00);
        assert_eq!(INV_SBOX[0x00], 0x52);
    }

    #[test]
    fn mix_columns_matches_the_fips_197_example() {
        // Column db 13 53 45 -> 8e 4d a1 bc (and back).
        let col = u128::from(u32::from_le_bytes([0xdb, 0x13, 0x53, 0x45]));
        let mixed = u128::from(u32::from_le_bytes([0x8e, 0x4d, 0xa1, 0xbc]));
        assert_eq!(aes_mix_columns(col) & 0xffff_ffff, mixed);
        assert_eq!(aes_inv_mix_columns(mixed) & 0xffff_ffff, col);
    }

    #[test]
    fn mix_columns_agree_with_multiplication_in_gf256() {
        // Against the matrices of FIPS 197 5.1.3 and 5.3.3, computed with gf_mul.
        let reference = |x: u128, k: [u8; 4]| {
            let b = x.to_le_bytes();
            u128::from_le_bytes(core::array::from_fn(|i| {
                let (c, r) = (i / 4 * 4, i % 4);
                (0..4).fold(0, |acc, j| acc ^ gf_mul(k[(4 + j - r) % 4], b[c + j]))
            }))
        };
        let mut x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        for _ in 0..64 {
            assert_eq!(aes_mix_columns(x), reference(x, [2, 3, 1, 1]));
            assert_eq!(aes_inv_mix_columns(x), reference(x, [14, 11, 13, 9]));
            x = x
                .wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c834)
                .rotate_left(17);
        }
    }

    #[test]
    fn clmul64_matches_the_definition() {
        let reference = |a: u64, b: u64| {
            (0..64).fold(0u128, |acc, i| {
                if (b >> i) & 1 == 1 {
                    acc ^ (u128::from(a) << i)
                } else {
                    acc
                }
            })
        };
        for (a, b) in [
            (u64::MAX, u64::MAX),
            (1 << 63, 1 << 63),
            (0x87, 1 << 63),
            (3, 5),
        ] {
            assert_eq!(clmul64(a, b), reference(a, b));
        }
    }
}
