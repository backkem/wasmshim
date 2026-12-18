//! The kernel's budget for decoded code over the link: the engine's count of its decoded code
//! pages reaches the client, and a trim the client asks gives them back in the engine, after
//! which the code runs as before.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::Perms;

const CODE: u64 = 0x40_0000;

#[test]
fn a_trim_over_the_link_gives_back_the_engines_decoded_code() {
    let mut p = Pair::new(Tier::Aot);
    let mut code = Vec::new();
    for w in [0xd503_201f_u32, 0xd503_201f, 0xd503_201f, 0xd400_0001] {
        code.extend_from_slice(&w.to_le_bytes());
    }
    p.map(CODE, Perms::RX, &code);
    p.syscall(CODE);
    assert!(p.engine_code_pages() > 0, "the run decoded its page");
    p.engine_trim();
    assert_eq!(p.engine_code_pages(), 0, "given back");
    p.syscall(CODE);
    assert!(p.engine_code_pages() > 0, "decoded again");
}
