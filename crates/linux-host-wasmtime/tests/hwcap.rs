//! Every feature the Linux personality advertises in `AT_HWCAP` executes, in the interpreter
//! and through translated code (the harness: `common`).
//!
//! For each advertised bit, representative instructions of the feature (each followed by a
//! system call) run on both and must reach the system call, not fault `Undefined`, with the
//! same result. A bit advertised without an entry here fails the test: a new bit comes with
//! the instructions that justify it.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::Perms;
use wasmshim_linux::Arch;
use wasmshim_linux_abi::consts::hwcap;

/// Representative instructions per bit; memory operands go through `x3`.
const FEATURES: &[(u64, &[u32])] = &[
    (hwcap::FP, &[0x1e62_2820]),    // fadd d0, d1, d2
    (hwcap::ASIMD, &[0x4e22_8420]), // add v0.16b, v1.16b, v2.16b
    // aese, aesd, aesmc, aesimc v0.16b, v1.16b
    (
        hwcap::AES,
        &[0x4e28_4820, 0x4e28_5820, 0x4e28_6820, 0x4e28_7820],
    ),
    // pmull v0.1q, v1.1d, v2.1d ; pmull2 v0.1q, v1.2d, v2.2d
    (hwcap::PMULL, &[0x0ee2_e020, 0x4ee2_e020]),
    // sha1c, sha1p, sha1m, sha1su0 ; sha1h s0, s1 ; sha1su1 v0.4s, v1.4s
    (
        hwcap::SHA1,
        &[
            0x5e02_0020,
            0x5e02_1020,
            0x5e02_2020,
            0x5e02_3020,
            0x5e28_0820,
            0x5e28_1820,
        ],
    ),
    // sha256h, sha256h2, sha256su1 ; sha256su0 v0.4s, v1.4s
    (
        hwcap::SHA2,
        &[0x5e02_4020, 0x5e02_5020, 0x5e02_6020, 0x5e28_2820],
    ),
    // crc32b w0, w1, w2 ; crc32cx w0, w1, x2
    (hwcap::CRC32, &[0x1ac2_4020, 0x9ac2_5c20]),
    // ldadd x5, x7, [x3] ; swp x5, x7, [x3] ; cas x2, x4, [x3] ;
    // casp x6, x7, x8, x9, [x3]
    (
        hwcap::ATOMICS,
        &[0xf825_0067, 0xf825_8067, 0xc8a2_7c64, 0x4826_7c68],
    ),
    (hwcap::JSCVT, &[0x1e7e_0020]), // fjcvtzs w0, d1
    // sha512h, sha512h2, sha512su1 q0, q1, v2.2d ; sha512su0 v0.2d, v1.2d
    (
        hwcap::SHA512,
        &[0xce62_8020, 0xce62_8420, 0xce62_8820, 0xcec0_8020],
    ),
];

#[test]
fn every_advertised_feature_executes() {
    let advertised = Arch::Aarch64.hwcap();
    let mut covered = 0;
    let mut words = Vec::new();
    for &(bit, insns) in FEATURES {
        assert!(
            advertised & bit != 0,
            "a test entry for a bit that is not advertised: {bit:#x}"
        );
        covered |= bit;
        for &w in insns {
            words.push(w);
            words.push(0xd400_0001); // svc #0
        }
    }
    assert_eq!(
        advertised & !covered,
        0,
        "advertised bits without representative instructions here"
    );
    let mut page: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    page.resize(PAGE, 0);
    // The run-time tier translates the page at its first entry: from then on every entry
    // runs translated (the instructions it does not lower inline it steps).
    let mut t = Pair::new(Tier::Jit);
    t.map(MEM_CODE, Perms::RX, &page);
    t.map(MEM_DATA, Perms::RW, &[0; PAGE]);
    t.set_x(3, MEM_DATA);
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for k in 0..words.len() / 2 {
                t.syscall(MEM_CODE + 8 * k as u64);
            }
        }
    });
    assert!(ran > 0, "translated code ran");
}
