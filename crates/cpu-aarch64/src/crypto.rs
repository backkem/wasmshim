//! The cryptographic instructions as pure functions of their operand registers.
//!
//! Each function follows the instruction's pseudocode in the Arm ARM (DDI 0487, the `AESE` ...
//! `SHA512SU1` pages and the shared functions `AESSubBytes`, `AESShiftRows`, `AESMixColumns`,
//! `SHA256hash`, `SHAchoose`, `SHAmajority`, `SHAparity` and their inverses). Registers are
//! `u128` values with element 0 (byte 0 for AES) in the low bits, as in `Cpu::vreg`.

use crate::simd::CryptoOp;

/// The new `Vd` of `op` given the old `Vd`, `Vn` and `Vm`.
pub(crate) fn apply(op: CryptoOp, d: u128, n: u128, m: u128) -> u128 {
    match op {
        CryptoOp::Aese => aes_sub_bytes(aes_shift_rows(d ^ n), &SBOX),
        CryptoOp::Aesd => aes_sub_bytes(aes_inv_shift_rows(d ^ n), &INV_SBOX),
        CryptoOp::Aesmc => aes_mix_columns(n),
        CryptoOp::Aesimc => aes_inv_mix_columns(n),
        CryptoOp::Sha1c => sha1_rounds(d, n as u32, m, choose),
        CryptoOp::Sha1p => sha1_rounds(d, n as u32, m, parity),
        CryptoOp::Sha1m => sha1_rounds(d, n as u32, m, majority),
        CryptoOp::Sha1h => u128::from((n as u32).rotate_left(30)),
        CryptoOp::Sha1su0 => ((n << 64) | (d >> 64)) ^ d ^ m,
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

/// Multiplies each column by the circulant matrix with first row `k`.
fn mix(x: u128, k: [u8; 4]) -> u128 {
    let b = x.to_le_bytes();
    u128::from_le_bytes(core::array::from_fn(|i| {
        let (c, r) = (i / 4 * 4, i % 4);
        (0..4).fold(0, |acc, j| acc ^ gf_mul(k[(4 + j - r) % 4], b[c + j]))
    }))
}

fn aes_mix_columns(x: u128) -> u128 {
    mix(x, [2, 3, 1, 1])
}

fn aes_inv_mix_columns(x: u128) -> u128 {
    mix(x, [14, 11, 13, 9])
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

fn lane32(v: u128, e: u32) -> u32 {
    (v >> (32 * e)) as u32
}

fn lanes32(l: [u32; 4]) -> u128 {
    l.iter()
        .enumerate()
        .fold(0, |acc, (e, &x)| acc | (u128::from(x) << (32 * e)))
}

/// `SHA1C`/`SHA1P`/`SHA1M`: `x` is `a`..`d` (`a` in element 0), `y` is `e`.
fn sha1_rounds(mut x: u128, mut y: u32, w: u128, f: fn(u32, u32, u32) -> u32) -> u128 {
    for e in 0..4 {
        let t = f(lane32(x, 1), lane32(x, 2), lane32(x, 3));
        y = y
            .wrapping_add(lane32(x, 0).rotate_left(5))
            .wrapping_add(t)
            .wrapping_add(lane32(w, e));
        let b = u128::from(lane32(x, 1).rotate_left(30));
        x = (x & !(u128::from(u32::MAX) << 32)) | (b << 32);
        // ROL(Y:X, 32) over the 160-bit concatenation.
        let top = lane32(x, 3);
        x = (x << 32) | u128::from(y);
        y = top;
    }
    x
}

fn sha1su1(d: u128, n: u128) -> u128 {
    let t = d ^ (n >> 32);
    let l = |e| lane32(t, e).rotate_left(1);
    lanes32([l(0), l(1), l(2), l(3) ^ lane32(t, 0).rotate_left(2)])
}

/// `SHA256hash`: four rounds on `x` (`a`..`d`) and `y` (`e`..`h`); `part1` returns `x`.
fn sha256_hash(mut x: u128, mut y: u128, w: u128, part1: bool) -> u128 {
    for e in 0..4 {
        let chs = choose(lane32(y, 0), lane32(y, 1), lane32(y, 2));
        let maj = majority(lane32(x, 0), lane32(x, 1), lane32(x, 2));
        let y0 = lane32(y, 0);
        let sigma1 = y0.rotate_right(6) ^ y0.rotate_right(11) ^ y0.rotate_right(25);
        let t = lane32(y, 3)
            .wrapping_add(sigma1)
            .wrapping_add(chs)
            .wrapping_add(lane32(w, e));
        let x3 = t.wrapping_add(lane32(x, 3));
        let x0 = lane32(x, 0);
        let sigma0 = x0.rotate_right(2) ^ x0.rotate_right(13) ^ x0.rotate_right(22);
        let y3 = t.wrapping_add(sigma0).wrapping_add(maj);
        // ROL(Y:X, 32) over the 256-bit concatenation, with the new top elements.
        let new_x = (x << 32) | u128::from(y3);
        let new_y = (y << 32) | u128::from(x3);
        x = new_x;
        y = new_y;
    }
    if part1 { x } else { y }
}

fn sha256su0(d: u128, n: u128) -> u128 {
    let t = (d >> 32) | (u128::from(lane32(n, 0)) << 96);
    lanes32(core::array::from_fn(|e| {
        let x = lane32(t, e as u32);
        (x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)).wrapping_add(lane32(d, e as u32))
    }))
}

fn sha256su1(d: u128, n: u128, m: u128) -> u128 {
    let t0 = (n >> 32) | (u128::from(lane32(m, 0)) << 96);
    let sigma1 = |x: u32| x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10);
    let mut r = [0u32; 4];
    for e in 0..4 {
        // Elements 2 and 3 use the results for elements 0 and 1.
        let src = if e < 2 {
            lane32(m, e as u32 + 2)
        } else {
            r[e - 2]
        };
        r[e] = sigma1(src)
            .wrapping_add(lane32(d, e as u32))
            .wrapping_add(lane32(t0, e as u32));
    }
    lanes32(r)
}

// ---- SHA-512 ----

fn hi(v: u128) -> u64 {
    (v >> 64) as u64
}

fn lo(v: u128) -> u64 {
    v as u64
}

fn pair(h: u64, l: u64) -> u128 {
    (u128::from(h) << 64) | u128::from(l)
}

fn big_sigma1(x: u64) -> u64 {
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

fn big_sigma0(x: u64) -> u64 {
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

/// `SHA512H Qd, Qn, Vm.2D` with `W` = old `Vd`, `X` = `Vn`, `Y` = `Vm`.
fn sha512h(w: u128, x: u128, y: u128) -> u128 {
    let t_hi = ((hi(y) & lo(x)) ^ (!hi(y) & hi(x)))
        .wrapping_add(big_sigma1(hi(y)))
        .wrapping_add(hi(w));
    let tmp = t_hi.wrapping_add(lo(y));
    let t_lo = ((tmp & hi(y)) ^ (!tmp & lo(x)))
        .wrapping_add(big_sigma1(tmp))
        .wrapping_add(lo(w));
    pair(t_hi, t_lo)
}

/// `SHA512H2 Qd, Qn, Vm.2D` with `W` = old `Vd`, `X` = `Vn`, `Y` = `Vm`.
fn sha512h2(w: u128, x: u128, y: u128) -> u128 {
    let t_hi = ((lo(x) & hi(y)) ^ (lo(x) & lo(y)) ^ (hi(y) & lo(y)))
        .wrapping_add(big_sigma0(lo(y)))
        .wrapping_add(hi(w));
    let t_lo = ((t_hi & lo(y)) ^ (t_hi & hi(y)) ^ (hi(y) & lo(y)))
        .wrapping_add(big_sigma0(t_hi))
        .wrapping_add(lo(w));
    pair(t_hi, t_lo)
}

fn small_sigma0(x: u64) -> u64 {
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

fn small_sigma1(x: u64) -> u64 {
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

/// `SHA512SU0 Vd.2D, Vn.2D` with `W` = old `Vd`, `X` = `Vn`.
fn sha512su0(w: u128, x: u128) -> u128 {
    pair(
        hi(w).wrapping_add(small_sigma0(lo(x))),
        lo(w).wrapping_add(small_sigma0(hi(w))),
    )
}

/// `SHA512SU1 Vd.2D, Vn.2D, Vm.2D` with `W` = old `Vd`, `X` = `Vn`, `Y` = `Vm`.
fn sha512su1(w: u128, x: u128, y: u128) -> u128 {
    pair(
        hi(w).wrapping_add(small_sigma1(hi(x))).wrapping_add(hi(y)),
        lo(w).wrapping_add(small_sigma1(lo(x))).wrapping_add(lo(y)),
    )
}

// ---- polynomial multiply ----

/// Carry-less product of two 64-bit polynomials (`PMULL`/`PMULL2` with the 1Q arrangement).
pub(crate) fn clmul64(a: u64, b: u64) -> u128 {
    (0..64).fold(0u128, |acc, i| {
        if (b >> i) & 1 == 1 {
            acc ^ (u128::from(a) << i)
        } else {
            acc
        }
    })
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
}
