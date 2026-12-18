//! The engine's count of interpreted instructions by code page, read over the link: empty until
//! it is started, then each page's interpreted instructions under the address space's handle, as many
//! as the engine counts interpreted in all.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{GuestCpu, Perms};

const A: u64 = 0x40_0000;

#[test]
fn interpreted_instructions_are_counted_by_page_and_space() {
    let mut p = Pair::new(Tier::Aot);
    p.map(A, Perms::RX, &page_p());
    assert!(
        p.remote().interpreted_pages().is_empty(),
        "off until started"
    );
    p.remote().count_interpreted_pages();
    p.run(A);
    p.run(A + P_ENTRIES[3]);
    // What the engine counts as interpreted (`STATS` word 11), all of it on the one page.
    let interpreted = p.remote().stats()[11];
    assert!(interpreted > 0 && interpreted <= p.icpu.retired());
    assert_eq!(
        p.remote().interpreted_pages(),
        vec![((p.engine_space(), A >> 12), interpreted)]
    );
    // Started again: afresh.
    p.remote().count_interpreted_pages();
    assert!(p.remote().interpreted_pages().is_empty());
}
