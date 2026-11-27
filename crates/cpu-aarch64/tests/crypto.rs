//! The cryptographic instructions (AES, SHA-1, SHA-256, SHA-512, 64-bit `PMULL`) against
//! published vectors.
//!
//! Each hash test runs whole compression functions, written here from the instructions'
//! pseudocode in the Arm ARM and the algorithms in FIPS 180 (the message schedule updated
//! between the rounds, the way the instructions are meant to be used), so a wrong operand order
//! or element order in any instruction changes the digest.
//! AES runs the FIPS 197 example with the key schedule's `SubWord` done by `AESE` itself, and
//! GHASH multiplies with `PMULL`/`PMULL2` like a GCM implementation, checked against the GCM
//! specification's test case 2.

use wasmshim_aarch64::Cpu;
use wasmshim_cpu::{Event, Fault, GuestCpu, GuestMemory, PAGE_SIZE, PagedMemory, Perms};

const CODE: u64 = 0x10_0000;
const CODE_PAGES: u64 = 64;
const DATA: u64 = 0x40_0000;
const DATA_PAGES: u64 = 4;

/// A CPU and memory; each program is written to fresh code addresses and run to its end.
struct Machine {
    cpu: Cpu,
    mem: PagedMemory,
    next: u64,
}

impl Machine {
    fn new() -> Self {
        let mut mem = PagedMemory::new();
        mem.map(CODE, CODE_PAGES * PAGE_SIZE, Perms::RX).unwrap();
        mem.map(DATA, DATA_PAGES * PAGE_SIZE, Perms::RW).unwrap();
        Self {
            cpu: Cpu::new(),
            mem,
            next: CODE,
        }
    }

    fn run(&mut self, prog: &[u32]) {
        let start = self.next;
        let bytes: Vec<u8> = prog.iter().flat_map(|w| w.to_le_bytes()).collect();
        self.mem.poke(start, &bytes).unwrap();
        self.next += bytes.len() as u64;
        assert!(self.next <= CODE + CODE_PAGES * PAGE_SIZE);
        self.cpu.set_pc(start);
        let budget = prog.len() as u64;
        let before = self.cpu.retired();
        assert_eq!(
            self.cpu.run_until_event(&mut self.mem, budget),
            Event::Yield
        );
        assert_eq!(self.cpu.pc(), self.next);
        assert_eq!(self.cpu.retired() - before, budget);
    }

    fn v(&self, n: u8) -> u128 {
        self.cpu.vreg(n)
    }

    fn set_v(&mut self, n: u8, x: u128) {
        self.cpu.set_vreg(n, x);
    }
}

// ---- encodings (Arm ARM C4.1.9x); `d`, `n`, `m` are register numbers ----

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
/// `PMULL Vd.1Q, Vn.1D, Vm.1D`.
fn pmull(d: u32, n: u32, m: u32) -> u32 {
    rrr(0x0ee0_e000, d, n, m)
}
/// `PMULL2 Vd.1Q, Vn.2D, Vm.2D`.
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
/// `MOV Vd.16B, Vn.16B` (`ORR Vd.16B, Vn.16B, Vn.16B`).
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
/// `LD1 {Vt.<T>}, [Xn], #16` with element size `size` (0 = bytes ... 3 = doublewords).
fn ld1_post(t: u32, n: u32, size: u32) -> u32 {
    rr(0x4cdf_7000 | (size << 10), t, n)
}

// ---- helpers ----

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A 16-byte string as a register loaded from memory (byte 0 in the low bits).
fn block(s: &str) -> u128 {
    u128::from_le_bytes(hex(s).try_into().unwrap())
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The padded blocks of a message (64 or 128 bytes each, big-endian length field).
fn pad(msg: &[u8], block: usize) -> Vec<u8> {
    let len_bytes = block / 8;
    let mut out = msg.to_vec();
    out.push(0x80);
    while out.len() % block != block - len_bytes {
        out.push(0);
    }
    let bits = (msg.len() as u128) * 8;
    out.extend_from_slice(&bits.to_be_bytes()[16 - len_bytes..]);
    out
}

fn lanes32(l: &[u32]) -> u128 {
    l.iter()
        .enumerate()
        .fold(0, |acc, (i, &x)| acc | (u128::from(x) << (32 * i)))
}

// ---- SHA-1 ----

/// One 64-byte block at `x0`: state `a`..`d` in V12, `e` in S13; constants in V0-V3.
fn sha1_block_program() -> Vec<u32> {
    let mut p = Vec::new();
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
    // After 20 groups the last `e` is in S13 again.
    p.push(add_4s(12, 12, 6));
    p.push(add_4s(13, 13, 7));
    p
}

fn sha1(msg: &[u8]) -> String {
    let mut m = Machine::new();
    let data = pad(msg, 64);
    m.mem.poke(DATA, &data).unwrap();
    for (r, k) in [0x5a82_7999u32, 0x6ed9_eba1, 0x8f1b_bcdc, 0xca62_c1d6]
        .into_iter()
        .enumerate()
    {
        m.set_v(r as u8, lanes32(&[k; 4]));
    }
    m.set_v(
        12,
        lanes32(&[0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476]),
    );
    m.set_v(13, 0xc3d2_e1f0);
    m.cpu.set_x(0, DATA);
    let prog = sha1_block_program();
    for _ in 0..data.len() / 64 {
        m.run(&prog);
    }
    let words = [m.v(12), m.v(13)];
    let digest: Vec<u8> = (0..5)
        .flat_map(|i| ((words[i / 4] >> (32 * (i % 4))) as u32).to_be_bytes())
        .collect();
    to_hex(&digest)
}

#[test]
fn sha1_instructions_compute_the_fips_180_examples() {
    assert_eq!(sha1(b"abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(
        sha1(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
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

/// One 64-byte block at `x0` with the round constants at `x1`: state `a`..`d` in V0, `e`..`h`
/// in V1.
fn sha256_block_program() -> Vec<u32> {
    let mut p = Vec::new();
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
    p
}

fn sha256(msg: &[u8]) -> String {
    let mut m = Machine::new();
    let data = pad(msg, 64);
    let k_addr = DATA + 2 * PAGE_SIZE;
    m.mem.poke(DATA, &data).unwrap();
    let k: Vec<u8> = K256.iter().flat_map(|k| k.to_le_bytes()).collect();
    m.mem.poke(k_addr, &k).unwrap();
    m.set_v(
        0,
        lanes32(&[0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a]),
    );
    m.set_v(
        1,
        lanes32(&[0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]),
    );
    m.cpu.set_x(0, DATA);
    let prog = sha256_block_program();
    for _ in 0..data.len() / 64 {
        m.cpu.set_x(1, k_addr);
        m.run(&prog);
    }
    let words = [m.v(0), m.v(1)];
    let digest: Vec<u8> = (0..8)
        .flat_map(|i| ((words[i / 4] >> (32 * (i % 4))) as u32).to_be_bytes())
        .collect();
    to_hex(&digest)
}

#[test]
fn sha256_instructions_compute_the_fips_180_examples() {
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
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

/// One 128-byte block at `x1`, the round constants at `x4`: state in V8-V11, two words per
/// register (`a` in the low half of V8). Each double round finds the state as `ab`, `cd`, `ef`,
/// `gh` in V0-V3 and the message schedule as eight pairs of words in V16-V23.
fn sha512_block_program() -> Vec<u32> {
    let mut p = Vec::new();
    for r in 16..24 {
        p.push(ld1_post(r, 1, 0));
        p.push(rev64_16b(r, r));
    }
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
    p
}

fn sha512(msg: &[u8]) -> String {
    let mut m = Machine::new();
    let data = pad(msg, 128);
    let k_addr = DATA + 2 * PAGE_SIZE;
    m.mem.poke(DATA, &data).unwrap();
    let k: Vec<u8> = K512.iter().flat_map(|k| k.to_le_bytes()).collect();
    m.mem.poke(k_addr, &k).unwrap();
    let pair = |lo: u64, hi: u64| u128::from(lo) | (u128::from(hi) << 64);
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
    for r in 0..4 {
        m.set_v(8 + r as u8, pair(h[2 * r], h[2 * r + 1]));
    }
    m.cpu.set_x(1, DATA);
    let prog = sha512_block_program();
    for _ in 0..data.len() / 128 {
        m.cpu.set_x(4, k_addr);
        m.run(&prog);
    }
    let digest: Vec<u8> = (0..8)
        .flat_map(|i| ((m.v(8 + i as u8 / 2) >> (64 * (i % 2))) as u64).to_be_bytes())
        .collect();
    to_hex(&digest)
}

#[test]
fn sha512_instructions_compute_the_fips_180_examples() {
    assert_eq!(
        sha512(b"abc"),
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a\
         2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
    );
    assert_eq!(
        sha512(
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmno\
              ijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"
        ),
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018\
         501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909"
    );
}

// ---- AES ----

/// The AES-128 key schedule, with `SubWord` computed by `AESE` on a state whose four columns
/// are the word (`ShiftRows` is then the identity) and a zero round key.
fn aes128_round_keys(m: &mut Machine, key: u128) -> [u128; 11] {
    let mut w: Vec<u32> = (0..4).map(|i| (key >> (32 * i)) as u32).collect();
    let mut rcon = 1u8;
    for i in 4..44 {
        let mut t = w[i - 1];
        if i % 4 == 0 {
            m.set_v(0, lanes32(&[t; 4]));
            m.set_v(1, 0);
            m.run(&[aese(0, 1)]);
            // RotWord after SubWord is the same as before it.
            t = (m.v(0) as u32).rotate_right(8) ^ u32::from(rcon);
            rcon = if rcon & 0x80 != 0 {
                (rcon << 1) ^ 0x1b
            } else {
                rcon << 1
            };
        }
        w.push(w[i - 4] ^ t);
    }
    core::array::from_fn(|r| lanes32(&w[4 * r..4 * r + 4]))
}

/// Round keys in V16-V26, the block in V0.
fn aes128_encrypt(m: &mut Machine, keys: &[u128; 11], input: u128) -> u128 {
    for (r, k) in keys.iter().enumerate() {
        m.set_v(16 + r as u8, *k);
    }
    m.set_v(0, input);
    let mut p = Vec::new();
    for r in 0..9 {
        p.push(aese(0, 16 + r));
        p.push(aesmc(0, 0));
    }
    p.push(aese(0, 25));
    p.push(eor_16b(0, 0, 26));
    m.run(&p);
    m.v(0)
}

/// The equivalent inverse block function: the middle round keys go through `AESIMC` first.
fn aes128_decrypt(m: &mut Machine, keys: &[u128; 11], input: u128) -> u128 {
    for (r, k) in keys.iter().enumerate() {
        m.set_v(16 + r as u8, *k);
    }
    m.set_v(0, input);
    let mut p = Vec::new();
    for j in 1..=9 {
        p.push(aesimc(j, 26 - j));
    }
    p.push(aesd(0, 26));
    p.push(aesimc(0, 0));
    for j in 1..=9 {
        p.push(aesd(0, j));
        if j < 9 {
            p.push(aesimc(0, 0));
        }
    }
    p.push(eor_16b(0, 0, 16));
    m.run(&p);
    m.v(0)
}

#[test]
fn aes128_instructions_encrypt_and_decrypt_the_fips_197_example() {
    // FIPS 197 appendix C.1.
    let mut m = Machine::new();
    let keys = aes128_round_keys(&mut m, block("000102030405060708090a0b0c0d0e0f"));
    assert_eq!(keys[10], block("13111d7fe3944a17f307a78b4d2b30c5"));
    let plain = block("00112233445566778899aabbccddeeff");
    let encrypted = block("69c4e0d86a7b0430d8cdb78070b4c55a");
    assert_eq!(aes128_encrypt(&mut m, &keys, plain), encrypted);
    assert_eq!(aes128_decrypt(&mut m, &keys, encrypted), plain);
}

#[test]
fn aes_mix_columns_instructions_invert_each_other() {
    let mut m = Machine::new();
    // FIPS 197 section 5.1.3's column (db 13 53 45 -> 8e 4d a1 bc) in all four columns.
    let col = block("db135345db135345db135345db135345");
    m.set_v(1, col);
    m.run(&[aesmc(2, 1), aesimc(3, 2)]);
    assert_eq!(m.v(2), block("8e4da1bc8e4da1bc8e4da1bc8e4da1bc"));
    assert_eq!(m.v(3), col);
}

// ---- PMULL and GHASH ----

#[test]
fn pmull_1q_multiplies_64_bit_polynomials() {
    let mut m = Machine::new();
    let ones = u128::from(u64::MAX);
    m.set_v(1, ones | (0x87 << 64));
    m.set_v(2, ones | (1 << 127));
    m.run(&[pmull(0, 1, 2), pmull2(3, 1, 2)]);
    // (x^63 + ... + 1)^2 = x^126 + x^124 + ... + 1 over GF(2).
    assert_eq!(m.v(0), 0x5555_5555_5555_5555_5555_5555_5555_5555);
    assert_eq!(m.v(3), 0x87u128 << 63);
}

/// `X = X * H` in GF(2^128) with GCM's bit order, the way a GCM implementation uses
/// `PMULL`/`PMULL2`: reflect into polynomial order with `RBIT`, a 256-bit schoolbook product,
/// two folds by x^128 = x^7 + x^2 + x + 1.
fn ghash_mul(m: &mut Machine, x: u128, h: u128) -> u128 {
    m.set_v(1, x);
    m.set_v(2, h);
    m.set_v(30, 0x87 | (0x87 << 64));
    let p = [
        eor_16b(31, 31, 31),
        rbit_16b(1, 1),
        rbit_16b(2, 2),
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
        // Product: V4 (high) : V3 (low). Fold the high half.
        pmull2(5, 4, 30),
        pmull(6, 4, 30),
        eor_16b(3, 3, 6),
        ext_16b(7, 31, 5, 8),
        eor_16b(3, 3, 7),
        ext_16b(7, 5, 31, 8),
        pmull(7, 7, 30),
        eor_16b(3, 3, 7),
        rbit_16b(0, 3),
    ];
    m.run(&p);
    m.v(0)
}

#[test]
fn ghash_with_pmull_matches_gcm_test_case_2() {
    // GCM specification test case 2: K = 0, IV = 0, P = one zero block.
    let mut m = Machine::new();
    let keys = aes128_round_keys(&mut m, 0);
    let h = aes128_encrypt(&mut m, &keys, 0);
    assert_eq!(h, block("66e94bd4ef8a2c3b884cfa59ca342b2e"));
    let c = block("0388dace60b6a392f328c2b971b2fe78");
    // len(A) = 0, len(C) = 128 bits, as two big-endian 64-bit numbers.
    let lengths = block("00000000000000000000000000000080");
    let x = ghash_mul(&mut m, c, h);
    let x = ghash_mul(&mut m, x ^ lengths, h);
    assert_eq!(x, block("f38cbb1ad69223dcc3457ae5b6b0f885"));
}

// ---- single instructions and encodings ----

#[test]
fn sha1h_writes_a_scalar_and_sha1c_reads_only_the_low_word_of_sn() {
    let mut m = Machine::new();
    m.set_v(1, u128::MAX << 32 | 0x8000_0001);
    m.run(&[sha1h(0, 1)]);
    assert_eq!(m.v(0), 0x6000_0000);
    // The same rounds give the same result with junk above `e` in Sn.
    let (abcd, w) = (block("0123456789abcdeffedcba9876543210"), u128::MAX / 3);
    let mut rounds = |e_reg: u128| {
        for d in [4, 7, 8] {
            m.set_v(d, abcd);
        }
        m.set_v(5, e_reg);
        m.set_v(6, w);
        m.run(&[sha1c(4, 5, 6), sha1p(7, 5, 6), sha1m(8, 5, 6)]);
        [m.v(4), m.v(7), m.v(8)]
    };
    let clean = rounds(0x1234_5678);
    assert_eq!(rounds(u128::MAX << 32 | 0x1234_5678), clean);
    assert!(clean[0] != clean[1] && clean[1] != clean[2]);
}

#[test]
fn reserved_encodings_in_the_crypto_groups_stay_undefined() {
    let words: [u32; 19] = [
        0x4e68_4800, // AESE with size = 01
        0x4ea8_4800, // AESE with size = 10
        0x0e28_4800, // AESE with Q = 0
        0x4e28_8800, // AES opcode 01000
        0x5e40_4000, // SHA256H with size = 01
        0x5e00_7000, // three-register SHA, opcode 111
        0x5e28_3800, // two-register SHA, opcode 00011
        0x5e68_0800, // SHA1H with size = 01
        0xce60_8c00, // RAX1 (SHA-3)
        0xce60_9000, // three-register SHA512 with bits 13:12 = 01
        0xce60_c000, // SM3PARTW1
        0xcec0_8400, // SM4E
        0xcec0_8800, // two-register SHA512, opcode 10
        0xce00_0000, // EOR3 (SHA-3)
        0xce20_0000, // BCAX (SHA-3)
        0xce80_0000, // XAR (SHA-3)
        0x0e60_e000, // PMULL with size = 01
        0x0ea0_e000, // PMULL with size = 10
        0x2ee0_e000, // PMULL encoding with U = 1, size = 11
    ];
    for insn in words {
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
