//! Stores the interpreter executes keep the engine's read TLB entry of their page, pointing at
//! the page as it is after the store (the harness: `common`).
//!
//! An in-place loop whose load misses once must not miss again on every iteration because the
//! interpreted rest of the block stored into the page; and the kept entry must never show a
//! load anything but what the interpreter sees: after a store made the page private (a fork's
//! copy-on-write), into a shared mapping, or after the page was mapped again. Every run is
//! compared with the interpreter (registers, event, retired count), so a stale entry shows as
//! a different `x7`. Both tiers.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::Perms;

fn in_place_loop(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(INPLACE_CODE, Perms::RX, &page_inplace());
    t.map(INPLACE_DATA, Perms::RW, &[0; PAGE]);
    // The page is looked up in the linked directory at its second untranslated entry: the
    // loop.
    t.syscall(INPLACE_CODE + INPLACE_EXIT);
    let iterations = 200;
    for (r, v) in [(2, iterations), (3, INPLACE_DATA), (5, INPLACE_DATA)] {
        t.set_x(r, v);
    }
    let steps = t.steps();
    let ran = t.translated_insns(|t| t.syscall_with(INPLACE_CODE, 1 << 20));
    let stepped = t.steps() - steps;
    // The first misses leave the region (the load's, then the store's); each fills its entry,
    // and the store the interpreter runs in between keeps the load's.
    assert!(
        stepped <= 4,
        "{stepped} steps in {iterations} iterations ({ran} instructions translated)"
    );
    assert!(ran > 4 * (iterations - 4), "{ran} instructions translated");
}

#[test]
fn an_in_place_loop_misses_a_bounded_number_of_times_aot() {
    in_place_loop(Tier::Aot);
}

#[test]
fn an_in_place_loop_misses_a_bounded_number_of_times_jit() {
    in_place_loop(Tier::Jit);
}

/// Runs the lone load (`ldr x7, [x3, #48]`) until it is warm: translated, its read entry filled
/// (the page is looked up after two untranslated entries).
fn warm_load(t: &mut Pair) {
    for _ in 0..3 {
        t.syscall(MEM_CODE + MEM_ENTRIES[3]);
        t.syscall(MEM_CODE + MEM_LOAD);
    }
}

fn store(t: &mut Pair, at: u64, v: u64) {
    t.write(at + 48, &v.to_le_bytes());
    t.syscall(MEM_CODE + MEM_LOAD);
}

fn loads_see_the_current_page(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(MEM_CODE, Perms::RX, &page_m());
    t.map(MEM_DATA, Perms::RW, &[1; PAGE]);
    t.set_x(3, MEM_DATA);
    let ran = t.translated_insns(warm_load);
    assert!(ran > 0, "the load runs translated");

    // A store, then the load: the new value.
    store(&mut t, MEM_DATA, 2);
    // A fork: the child's store copies the page; the parent still sees its own.
    t.fork();
    store(&mut t, MEM_DATA, 3);
    t.swap_parent();
    t.syscall(MEM_CODE + MEM_LOAD);
    store(&mut t, MEM_DATA, 4);
    t.swap_parent();
    t.syscall(MEM_CODE + MEM_LOAD);
    store(&mut t, MEM_DATA, 5);

    // The page mapped again (new contents) between the fill and the store.
    warm_load(&mut t);
    t.map(MEM_DATA, Perms::RW, &[6; PAGE]);
    t.syscall(MEM_CODE + MEM_LOAD);
    store(&mut t, MEM_DATA, 7);

    // A shared mapping: the store goes to the object, the load reads it.
    let object = t.object(&[8; PAGE]);
    t.map_shared(SHARED_W, Perms::RW, object);
    t.set_x(3, SHARED_W);
    warm_load(&mut t);
    store(&mut t, SHARED_W, 9);
    t.same_page(SHARED_W);
}

#[test]
fn loads_after_interpreted_stores_see_the_current_page_aot() {
    loads_see_the_current_page(Tier::Aot);
}

#[test]
fn loads_after_interpreted_stores_see_the_current_page_jit() {
    loads_see_the_current_page(Tier::Jit);
}
