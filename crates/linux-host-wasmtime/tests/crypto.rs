//! Loops of the cryptographic instructions (SHA-1, SHA-256, SHA-512, AES, GHASH with `PMULL`)
//! in the engine, against the interpreter (the harness: `common`).
//!
//! Each loop runs several blocks through the same code as `wasmshim-aarch64`'s `tests/crypto.rs`
//! (written from the Arm ARM and FIPS 180/197), as a loop. The engine must agree with the
//! interpreter on every register and the retired count, the result must be the published
//! value, and the second run must be translated without a step.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{Event, GuestCpu, Perms};

const LOOP_CODE: u64 = 0x90_0000;
const LOOP_DATA: u64 = 0xa0_0000;
/// Round constants or round keys.
const LOOP_KEYS: u64 = 0xa1_0000;
/// Initial state.
const LOOP_STATE: u64 = 0xa2_0000;
/// Output of the AES loop.
const LOOP_OUT: u64 = 0xa3_0000;

// ---- encodings (Arm ARM C4.1); `d`, `n`, `m` are register numbers ----

fn rrr(base: u32, d: u32, n: u32, m: u32) -> u32 {
    base | (m << 16) | (n << 5) | d
}
fn rr(base: u32, d: u32, n: u32) -> u32 {
    base | (n << 5) | d
}
fn sha1c(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x5e00_0000, d, n, m)
}
fn sha1p(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x5e00_1000, d, n, m)
}
fn sha1m(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x5e00_2000, d, n, m)
}
fn sha1su0(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x5e00_3000, d, n, m)
}
fn sha256h(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x5e00_4000, d, n, m)
}
fn sha256h2(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x5e00_5000, d, n, m)
}
fn sha256su1(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x5e00_6000, d, n, m)
}
fn sha1h(d: u32, n: u32) -> u32 {
    rr(0x5e28_0800, d, n)
}
fn sha1su1(d: u32, n: u32) -> u32 {
    rr(0x5e28_1800, d, n)
}
fn sha256su0(d: u32, n: u32) -> u32 {
    rr(0x5e28_2800, d, n)
}
fn sha512h(d: u32, n: u32, m: u32) -> u32 {
    rrr(0xce60_8000, d, n, m)
}
fn sha512h2(d: u32, n: u32, m: u32) -> u32 {
    rrr(0xce60_8400, d, n, m)
}
fn sha512su1(d: u32, n: u32, m: u32) -> u32 {
    rrr(0xce60_8800, d, n, m)
}
fn sha512su0(d: u32, n: u32) -> u32 {
    rr(0xcec0_8000, d, n)
}
fn aese(d: u32, n: u32) -> u32 {
    rr(0x4e28_4800, d, n)
}
fn aesd(d: u32, n: u32) -> u32 {
    rr(0x4e28_5800, d, n)
}
fn aesmc(d: u32, n: u32) -> u32 {
    rr(0x4e28_6800, d, n)
}
fn aesimc(d: u32, n: u32) -> u32 {
    rr(0x4e28_7800, d, n)
}
fn pmull(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x0ee0_e000, d, n, m)
}
fn pmull2(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x4ee0_e000, d, n, m)
}
fn add_4s(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x4ea0_8400, d, n, m)
}
fn add_2d(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x4ee0_8400, d, n, m)
}
fn eor_16b(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x6e20_1c00, d, n, m)
}
fn mov_16b(d: u32, n: u32) -> u32 {
    rrr(0x4ea0_1c00, d, n, n)
}
fn ext_16b(d: u32, n: u32, m: u32, index: u32) -> u32 {
    rrr(0x6e00_0000, d, n, m) | (index << 11)
}
fn rev32_16b(d: u32, n: u32) -> u32 {
    rr(0x6e20_0800, d, n)
}
fn rev64_16b(d: u32, n: u32) -> u32 {
    rr(0x4e20_0800, d, n)
}
fn rbit_16b(d: u32, n: u32) -> u32 {
    rr(0x6e60_5800, d, n)
}
/// `LD1 {Vt.<T>}, [Xn], #16` (`size`: 0 bytes ... 3 doublewords).
fn ld1_post(t: u32, n: u32, size: u32) -> u32 {
    rr(0x4cdf_7000 | (size << 10), t, n)
}
/// `ST1 {Vt.16B}, [Xn], #16`.
fn st1_post(t: u32, n: u32) -> u32 {
    rr(0x4c9f_7000, t, n)
}
/// `SUB Xd, Xn, #imm`.
fn sub_x(d: u32, n: u32, imm: u32) -> u32 {
    rr(0xd100_0000 | (imm << 10), d, n)
}
/// `MOV Xd, Xm` (`ORR Xd, XZR, Xm`).
fn mov_x(d: u32, m: u32) -> u32 {
    rrr(0xaa00_03e0, d, 0, m)
}
/// `SUBS X2, X2, #1; B.NE loop; SVC #0`: the loop's end, `loop` words back from the `B.NE`.
fn loop_end(p: &mut Vec<u32>, start: usize) {
    p.push(0xf100_0442);
    let back = (start as i64 - p.len() as i64) as u32 & 0x7ffff;
    p.push(0x5400_0001 | (back << 5));
    p.push(0xd400_0001);
}

// ---- data ----

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn block(s: &str) -> u128 {
    u128::from_le_bytes(hex(s).try_into().unwrap())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The padded message (64- or 128-byte blocks, big-endian length).
fn pad(msg: &[u8], block: usize) -> Vec<u8> {
    let len_bytes = block / 8;
    let mut out = msg.to_vec();
    out.push(0x80);
    while out.len() % block != block - len_bytes {
        out.push(0);
    }
    out.extend_from_slice(&((msg.len() as u128) * 8).to_be_bytes()[16 - len_bytes..]);
    out
}

fn words_le<T: Copy, const N: usize>(xs: &[T], f: impl Fn(T) -> [u8; N]) -> Vec<u8> {
    xs.iter().flat_map(|&x| f(x)).collect()
}

fn page(bytes: &[u8]) -> Vec<u8> {
    let mut p = bytes.to_vec();
    assert!(p.len() <= PAGE);
    p.resize(PAGE, 0);
    p
}

/// Maps the loop and its data on both sides and runs it over `blocks` blocks three times: the
/// first run interprets and translates (the run-time tier); in the second, translated code leaves
/// at its first touch of the data pages (a TLB miss is a memory side exit, and the interpreter
/// fills the TLB for the rest of that block), at most once per page; the third must run
/// translated without a step.
fn run_loop(code: &[u32], data: &[u8], keys: &[u8], state: &[u8], blocks: u64) -> Pair {
    let mut t = Pair::new(Tier::Jit);
    let bytes: Vec<u8> = code.iter().flat_map(|w| w.to_le_bytes()).collect();
    t.map(LOOP_CODE, Perms::RX, &page(&bytes));
    t.map(LOOP_DATA, Perms::RW, &page(data));
    t.map(LOOP_KEYS, Perms::RW, &page(keys));
    t.map(LOOP_STATE, Perms::RW, &page(state));
    t.map(LOOP_OUT, Perms::RW, &page(&[]));
    let run = |t: &mut Pair| {
        for (r, v) in [
            (0, LOOP_DATA),
            (1, LOOP_KEYS),
            (2, blocks),
            (3, LOOP_STATE),
            (4, LOOP_OUT),
            (5, LOOP_KEYS),
        ] {
            t.set_x(r, v);
        }
        let ev = t.run_with(LOOP_CODE, 1 << 32);
        assert!(matches!(ev, Event::Syscall(_)), "{ev:?}");
    };
    run(&mut t);
    let first = t.icpu.context();
    let steps = t.steps();
    run(&mut t);
    assert_eq!(t.icpu.context(), first, "the second run differs");
    assert!(t.steps() - steps <= 4, "{} side exits", t.steps() - steps);
    let (steps, retired) = (t.steps(), t.icpu.retired());
    let ran = t.translated_insns(run);
    assert_eq!(t.icpu.context(), first, "the third run differs");
    // The loop body ran translated, and no instruction was handed to the interpreter.
    let all = t.icpu.retired() - retired;
    assert!(2 * ran > all, "{ran} of {all} instructions ran translated");
    assert_eq!(t.steps(), steps, "instructions were stepped");
    t.same_page(LOOP_OUT);
    t
}

// ---- SHA-1 ----

fn sha1_loop() -> Vec<u32> {
    let mut p = Vec::new();
    for r in 0..4 {
        p.push(ld1_post(r, 1, 2));
    }
    p.push(ld1_post(12, 3, 2));
    p.push(ld1_post(13, 3, 2));
    let start = p.len();
    for r in 8..12 {
        p.push(ld1_post(r, 0, 0));
        p.push(rev32_16b(r, r));
    }
    p.push(mov_16b(6, 12));
    p.push(mov_16b(7, 13));
    for i in 0..20u32 {
        let w = |k: u32| 8 + (i + k) % 4;
        let (cur, next) = if i % 2 == 0 { (13, 14) } else { (14, 13) };
        p.push(add_4s(4, w(0), i / 5));
        if i < 16 {
            p.push(sha1su0(w(0), w(1), w(2)));
        }
        p.push(sha1h(next, 12));
        p.push(match i / 5 {
            0 => sha1c(12, cur, 4),
            2 => sha1m(12, cur, 4),
            _ => sha1p(12, cur, 4),
        });
        if i < 16 {
            p.push(sha1su1(w(0), w(3)));
        }
    }
    p.push(add_4s(12, 12, 6));
    p.push(add_4s(13, 13, 7));
    loop_end(&mut p, start);
    p
}

fn sha1(msg: &[u8]) -> String {
    let data = pad(msg, 64);
    let k: Vec<u32> = [0x5a82_7999u32, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6]
        .iter()
        .flat_map(|&k| [k; 4])
        .collect();
    let h = [
        0x6745_2301u32,
        0xefcd_ab89,
        0x98ba_dcfe,
        0x1032_5476,
        0xc3d2_e1f0,
        0,
        0,
        0,
    ];
    let code = sha1_loop();
    let (keys, state) = (
        words_le(&k, u32::to_le_bytes),
        words_le(&h, u32::to_le_bytes),
    );
    let t = run_loop(&code, &data, &keys, &state, data.len() as u64 / 64);
    let v = [t.icpu.vreg(12), t.icpu.vreg(13)];
    let digest: Vec<u8> = (0..5)
        .flat_map(|i| ((v[i / 4] >> (32 * (i % 4))) as u32).to_be_bytes())
        .collect();
    to_hex(&digest)
}

// ---- SHA-256 ----

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_loop() -> Vec<u32> {
    let mut p = vec![ld1_post(0, 3, 2), ld1_post(1, 3, 2)];
    let start = p.len();
    for r in 16..20 {
        p.push(ld1_post(r, 0, 0));
        p.push(rev32_16b(r, r));
    }
    p.push(mov_16b(20, 0));
    p.push(mov_16b(21, 1));
    for i in 0..16u32 {
        let w = |k: u32| 16 + (i + k) % 4;
        p.push(ld1_post(5, 1, 2));
        p.push(add_4s(4, w(0), 5));
        if i < 12 {
            p.push(sha256su0(w(0), w(1)));
        }
        p.push(mov_16b(2, 0));
        p.push(sha256h(0, 1, 4));
        p.push(sha256h2(1, 2, 4));
        if i < 12 {
            p.push(sha256su1(w(0), w(2), w(3)));
        }
    }
    p.push(add_4s(0, 0, 20));
    p.push(add_4s(1, 1, 21));
    p.push(sub_x(1, 1, 256));
    loop_end(&mut p, start);
    p
}

fn sha256(msg: &[u8]) -> String {
    let data = pad(msg, 64);
    let h = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let (keys, state) = (
        words_le(&K256, u32::to_le_bytes),
        words_le(&h, u32::to_le_bytes),
    );
    let t = run_loop(&sha256_loop(), &data, &keys, &state, data.len() as u64 / 64);
    let v = [t.icpu.vreg(0), t.icpu.vreg(1)];
    let digest: Vec<u8> = (0..8)
        .flat_map(|i| ((v[i / 4] >> (32 * (i % 4))) as u32).to_be_bytes())
        .collect();
    to_hex(&digest)
}

// ---- SHA-512 ----

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

/// SHA-512 over `x2` blocks at `x0`, the state at `x3`, the round constants at `x5`. The state
/// stays in V8-V11; each double round finds it as `ab`, `cd`, `ef`, `gh` in V0-V3 and the
/// message schedule as eight pairs of words in V16-V23.
fn sha512_loop() -> Vec<u32> {
    let mut p: Vec<u32> = (8..12).map(|r| ld1_post(r, 3, 3)).collect();
    let start = p.len();
    for r in 16..24 {
        p.push(ld1_post(r, 0, 0));
        p.push(rev64_16b(r, r));
    }
    p.push(mov_x(4, 5));
    for r in 0..4 {
        p.push(mov_16b(r, 8 + r));
    }
    for k in 0..40u32 {
        // W[2k], W[2k + 1] are pair k of the schedule, in V(16 + k % 8).
        let w = |j: u32| 16 + (k + j) % 8;
        // V4 = gh + (K + W) with the halves swapped: g + KW[2k + 1], h + KW[2k].
        p.push(ld1_post(25, 4, 3));
        p.push(add_2d(5, 25, w(0)));
        p.push(ext_16b(5, 5, 5, 8));
        p.push(add_2d(4, 3, 5));
        if k < 32 {
            // Pair k + 8 replaces pair k: W[t] = s1(W[t-2]) + W[t-7] + s0(W[t-15]) + W[t-16].
            p.push(ext_16b(24, w(4), w(5), 8));
            p.push(sha512su0(w(0), w(1)));
            p.push(sha512su1(w(0), w(7), 24));
        }
        // SHA512H takes [f, g] and [d, e]: V4 becomes the T1 of both rounds.
        p.push(ext_16b(6, 2, 3, 8));
        p.push(ext_16b(7, 1, 2, 8));
        p.push(sha512h(4, 6, 7));
        // The new ef is cd + T1; SHA512H2 of that T1 with cd and ab is the new ab.
        p.push(add_2d(5, 1, 4));
        p.push(sha512h2(4, 1, 0));
        // gh <- ef, ef <- new ef, cd <- ab, ab <- new ab.
        for (d, n) in [(3, 2), (2, 5), (1, 0), (0, 4)] {
            p.push(mov_16b(d, n));
        }
    }
    for r in 0..4 {
        p.push(add_2d(8 + r, 8 + r, r));
    }
    loop_end(&mut p, start);
    p
}

fn sha512(msg: &[u8]) -> String {
    let data = pad(msg, 128);
    let h: [u64; 8] = [
        0x6a09e667f3bcc908,
        0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b,
        0xa54ff53a5f1d36f1,
        0x510e527fade682d1,
        0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b,
        0x5be0cd19137e2179,
    ];
    let (keys, state) = (
        words_le(&K512, u64::to_le_bytes),
        words_le(&h, u64::to_le_bytes),
    );
    let t = run_loop(
        &sha512_loop(),
        &data,
        &keys,
        &state,
        data.len() as u64 / 128,
    );
    let digest: Vec<u8> = (0..8u8)
        .flat_map(|i| ((t.icpu.vreg(8 + i / 2) >> (64 * (i % 2))) as u64).to_be_bytes())
        .collect();
    to_hex(&digest)
}

// ---- AES and GHASH ----

/// The FIPS 197 appendix C.1 key schedule (AES-128, key 00 01 .. 0f).
const C1_KEYS: [&str; 11] = [
    "000102030405060708090a0b0c0d0e0f",
    "d6aa74fdd2af72fadaa678f1d6ab76fe",
    "b692cf0b643dbdf1be9bc5006830b3fe",
    "b6ff744ed2c2c9bf6c590cbf0469bf41",
    "47f7f7bc95353e03f96c32bcfd058dfd",
    "3caaa3e8a99f9deb50f3af57adf622aa",
    "5e390f7df7a69296a7553dc10aa31f6b",
    "14f9701ae35fe28c440adf4d4ea9c026",
    "47438735a41c65b9e016baf4aebf7ad2",
    "549932d1f08557681093ed9cbe2c974e",
    "13111d7fe3944a17f307a78b4d2b30c5",
];

/// Encrypts (or decrypts) `x2` blocks from `x0` to `x4` with the round keys at `x1`.
fn aes_loop(decrypt: bool) -> Vec<u32> {
    let mut p: Vec<u32> = (16..27).map(|r| ld1_post(r, 1, 0)).collect();
    if decrypt {
        // The equivalent inverse block function's middle keys, in V1-V9.
        for j in 1..=9 {
            p.push(aesimc(j, 26 - j));
        }
    }
    let start = p.len();
    p.push(ld1_post(0, 0, 0));
    if decrypt {
        p.push(aesd(0, 26));
        p.push(aesimc(0, 0));
        for j in 1..=9 {
            p.push(aesd(0, j));
            if j < 9 {
                p.push(aesimc(0, 0));
            }
        }
        p.push(eor_16b(0, 0, 16));
    } else {
        for r in 0..9 {
            p.push(aese(0, 16 + r));
            p.push(aesmc(0, 0));
        }
        p.push(aese(0, 25));
        p.push(eor_16b(0, 0, 26));
    }
    p.push(st1_post(0, 4));
    loop_end(&mut p, start);
    p
}

fn aes(decrypt: bool, input: &str, blocks: u64) -> u128 {
    let keys: Vec<u8> = C1_KEYS.iter().flat_map(|k| hex(k)).collect();
    let data: Vec<u8> = (0..blocks).flat_map(|_| hex(input)).collect();
    let t = run_loop(&aes_loop(decrypt), &data, &keys, &[], blocks);
    t.icpu.vreg(0)
}

/// `X = (X ^ block) * H` over `x2` blocks at `x0`: `H` and the start value of `X` at `x3`,
/// GCM byte order; `X` ends in V9.
fn ghash_loop() -> Vec<u32> {
    let mut p = vec![
        ld1_post(2, 3, 0),
        ld1_post(9, 3, 0),
        ld1_post(30, 3, 3),
        eor_16b(31, 31, 31),
        rbit_16b(2, 2),
    ];
    let start = p.len();
    p.extend([
        ld1_post(1, 0, 0),
        eor_16b(1, 1, 9),
        rbit_16b(1, 1),
        pmull(3, 1, 2),
        pmull2(4, 1, 2),
        ext_16b(5, 2, 2, 8),
        pmull(6, 1, 5),
        pmull2(7, 1, 5),
        eor_16b(6, 6, 7),
        ext_16b(7, 31, 6, 8),
        eor_16b(3, 3, 7),
        ext_16b(7, 6, 31, 8),
        eor_16b(4, 4, 7),
        pmull2(5, 4, 30),
        pmull(6, 4, 30),
        eor_16b(3, 3, 6),
        ext_16b(7, 31, 5, 8),
        eor_16b(3, 3, 7),
        ext_16b(7, 5, 31, 8),
        pmull(7, 7, 30),
        eor_16b(3, 3, 7),
        rbit_16b(9, 3),
    ]);
    loop_end(&mut p, start);
    p
}

// ---- tests ----

const SHA1_ABC: &str = "a9993e364706816aba3e25717850c26c9cd0d89d";
const SHA256_ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const SHA512_ABC: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
                          2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";
/// FIPS 180-2's two-block (SHA-1, SHA-256) and two-block (SHA-512) messages.
const MSG448: &[u8] = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
const MSG896: &[u8] = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
                        ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";

#[test]
fn sha_loops_run_translated_like_the_interpreter() {
    assert_eq!(sha1(b"abc"), SHA1_ABC);
    assert_eq!(sha1(MSG448), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    assert_eq!(sha256(b"abc"), SHA256_ABC);
    assert_eq!(
        sha256(MSG448),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    assert_eq!(sha512(b"abc"), SHA512_ABC);
    assert_eq!(
        sha512(MSG896),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
             501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    );
}

#[test]
fn aes_and_ghash_loops_run_translated_like_the_interpreter() {
    let plain = "00112233445566778899aabbccddeeff";
    let encrypted = "69c4e0d86a7b0430d8cdb78070b4c55a";
    assert_eq!(aes(false, plain, 4), block(encrypted));
    assert_eq!(aes(true, encrypted, 4), block(plain));
    // GCM test case 2 (K = 0, IV = 0, one zero block): GHASH over C and the lengths block.
    let h = hex("66e94bd4ef8a2c3b884cfa59ca342b2e");
    let mut state = h.clone();
    state.extend([0; 16]);
    state.extend([0x87, 0, 0, 0, 0, 0, 0, 0, 0x87, 0, 0, 0, 0, 0, 0, 0]);
    let mut data = hex("0388dace60b6a392f328c2b971b2fe78");
    data.extend(hex("00000000000000000000000000000080"));
    let t = run_loop(&ghash_loop(), &data, &[], &state, 2);
    assert_eq!(
        to_hex(&t.icpu.vreg(9).to_le_bytes()),
        "f38cbb1ad69223dcc3457ae5b6b0f885"
    );
}
