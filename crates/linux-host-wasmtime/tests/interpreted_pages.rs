//! The engine's count of interpreted instructions by code page, read over the link: empty until
//! it is started, then each page's interpreted instructions under the address space's handle, as many
//! as the engine counts interpreted in all, every page however many.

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

/// Every page counted comes back, however many: twelve pages each run once are twelve records,
/// in page order, their counts adding up to what the engine interpreted.
#[test]
fn every_counted_page_comes_back() {
    let mut p = Pair::new(Tier::Aot);
    let pages = 12u64;
    for i in 0..pages {
        p.map(A + (i << 12), Perms::RX, &page_p());
    }
    p.remote().count_interpreted_pages();
    for i in 0..pages {
        p.run(A + (i << 12));
    }
    let got = p.remote().interpreted_pages();
    let space = p.engine_space();
    assert_eq!(
        got.iter()
            .map(|&((s, page), _)| (s, page))
            .collect::<Vec<_>>(),
        (0..pages)
            .map(|i| (space, (A >> 12) + i))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        got.iter().map(|&(_, n)| n).sum::<u64>(),
        p.remote().stats()[11]
    );
}
