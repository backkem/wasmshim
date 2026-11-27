//! Translated loads and stores honour a debugger's watch view (the harness: `common`).
//!
//! A watch view denies reads and/or writes of a page for the duration of a run, as a debugger
//! sets it around each of a thread's runs. Translated code reaches memory through the engine's
//! TLB, filled on its misses; a denied access must reach the interpreter and stop exactly as
//! it does interpreted: the same fault, at the same PC, with the same registers and retired
//! count. The code stores before it loads (a fill for a store must not open the page for
//! loads), merges loads and stores into one check, and chains from one region into another.
//! The view is set on regions already installed, with their TLB entries filled, and cleared
//! again between runs; both tiers.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{Access, Perms};

/// The code pages and a data page `x3` points at (`x2` holds what the stores write).
fn setup(tier: Tier) -> Pair {
    let mut t = Pair::new(tier);
    t.map(MEM_CODE, Perms::RX, &page_m());
    t.map(MEM_CHAIN, Perms::RX, &page_s());
    let data: Vec<u8> = (0..PAGE).map(|i| (i * 7) as u8).collect();
    t.map(MEM_DATA, Perms::RW, &data);
    t.set_x(3, MEM_DATA);
    t.set_x(2, 0x1122_3344_5566_7788);
    t
}

/// Every entry, without a view: all of them reach their system call.
fn unwatched(t: &mut Pair) {
    for e in MEM_ENTRIES {
        t.syscall(MEM_CODE + e);
    }
    for e in S_ENTRIES {
        t.syscall(MEM_CHAIN + e);
    }
    t.same_page(MEM_DATA);
}

/// Runs every entry until the code runs translated, its TLB entries filled; checks that the
/// store page chains into the load page.
fn warm(t: &mut Pair) {
    let ran = t.translated_insns(|t| {
        for _ in 0..3 {
            unwatched(t);
        }
    });
    assert!(ran > 0, "the loads and stores ran translated");
    let (calls, _) = t.translated();
    t.syscall(MEM_CHAIN);
    assert_eq!(
        t.translated().0 - calls,
        1,
        "the store page chains into the load"
    );
}

/// Where a run stops: `None` (its system call), or a fault at the instruction at this address
/// on this offset of the data page.
type Stop = Option<(u64, u64, Access)>;

/// Under `deny`, each entry (code page, offset) stops where the interpreter stops. Between
/// watched rounds the view is cleared and everything runs.
fn watched(tier: Tier, deny: Perms, expect: &[(u64, u64, Stop)]) {
    let mut t = setup(tier);
    warm(&mut t);
    for _ in 0..3 {
        t.watch(&[(MEM_DATA, deny)]);
        for &(base, entry, stop) in expect {
            match stop {
                None => t.syscall(base + entry),
                Some((at, off, access)) => t.faults_on(base + entry, at, MEM_DATA + off, access),
            }
        }
        t.watch(&[]);
        unwatched(&mut t);
    }
}

fn read_watch(tier: Tier) {
    let (m, s) = (MEM_CODE, MEM_CHAIN);
    let load = m + MEM_LOAD;
    watched(
        tier,
        Perms::R,
        &[
            // The store succeeds, the load after it in the same merged check stops.
            (m, 0x00, Some((m + 0x04, 16, Access::Read))),
            (m, 0x0c, Some((m + 0x0c, 24, Access::Read))),
            (m, 0x20, Some((load, 48, Access::Read))),
            (m, 0x28, None),
            // A store, then a chained tail call into a region that loads.
            (s, 0x00, Some((load, 48, Access::Read))),
            (s, 0x08, Some((load, 48, Access::Read))),
        ],
    );
}

#[test]
fn a_read_watch_stops_translated_loads_aot() {
    read_watch(Tier::Aot);
}

#[test]
fn a_read_watch_stops_translated_loads_jit() {
    read_watch(Tier::Jit);
}

fn write_watch(tier: Tier) {
    let (m, s) = (MEM_CODE, MEM_CHAIN);
    watched(
        tier,
        Perms::W,
        &[
            (m, 0x00, Some((m, 8, Access::Write))),
            // The load succeeds, the store after it in the same merged check stops.
            (m, 0x0c, Some((m + 0x14, 32, Access::Write))),
            (m, 0x20, None),
            (m, 0x28, Some((m + 0x28, 56, Access::Write))),
            (s, 0x00, Some((s, 64, Access::Write))),
            (s, 0x08, Some((s + 8, 72, Access::Write))),
        ],
    );
}

#[test]
fn a_write_watch_stops_translated_stores_aot() {
    write_watch(Tier::Aot);
}

#[test]
fn a_write_watch_stops_translated_stores_jit() {
    write_watch(Tier::Jit);
}

fn read_write_watch(tier: Tier) {
    let (m, s) = (MEM_CODE, MEM_CHAIN);
    watched(
        tier,
        Perms::RW,
        &[
            (m, 0x00, Some((m, 8, Access::Write))),
            (m, 0x0c, Some((m + 0x0c, 24, Access::Read))),
            (m, 0x20, Some((m + 0x20, 48, Access::Read))),
            (m, 0x28, Some((m + 0x28, 56, Access::Write))),
            (s, 0x00, Some((s, 64, Access::Write))),
            (s, 0x08, Some((s + 8, 72, Access::Write))),
        ],
    );
}

#[test]
fn a_read_and_write_watch_stops_every_access_aot() {
    read_write_watch(Tier::Aot);
}

#[test]
fn a_read_and_write_watch_stops_every_access_jit() {
    read_write_watch(Tier::Jit);
}

/// A store the interpreter executes into a page whose reads the view denies, then a
/// translated load of that page: the store keeps no read entry the view would deny, so the
/// load stops where the interpreter stops. The load's entry was filled before the view.
fn interpreted_store_then_translated_load(tier: Tier) {
    let mut t = setup(tier);
    warm(&mut t);
    let load = MEM_CODE + MEM_LOAD;
    for round in 0..3 {
        // A fresh copy of the store page each round, so its first run is interpreted in both
        // tiers (it is never translated ahead of time).
        t.map(MEM_STORE, Perms::RX, &page_store_then_load());
        t.set_x(2, 0x1000 + round);
        t.watch(&[(MEM_DATA, Perms::R)]);
        t.faults_on(MEM_STORE, load, MEM_DATA + 48, Access::Read);
        t.watch(&[]);
        unwatched(&mut t);
    }
}

#[test]
fn an_interpreted_store_opens_no_read_watched_page_to_translated_loads_aot() {
    interpreted_store_then_translated_load(Tier::Aot);
}

#[test]
fn an_interpreted_store_opens_no_read_watched_page_to_translated_loads_jit() {
    interpreted_store_then_translated_load(Tier::Jit);
}
