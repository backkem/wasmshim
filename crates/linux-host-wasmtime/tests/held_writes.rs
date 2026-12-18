//! Writes to guest memory that the engine's client holds back and sends with the next call
//! (the harness: `common`): only to pages a write reached since mappings last changed, seen by
//! the next run and the next read as the interpreter sees them, and never past a change of
//! permissions; a check for a write makes nothing known. Both tiers.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::Perms;

/// `x7` of [`page_m`]'s lone load reads `x3 + 48`.
const AT: u64 = MEM_DATA + 48;

fn ready(tier: Tier) -> Pair {
    let mut t = Pair::new(tier);
    t.map(MEM_CODE, Perms::RX, &page_m());
    t.map(MEM_DATA, Perms::RW, &[0; PAGE]);
    t.set_x(3, MEM_DATA);
    t
}

fn a_held_write_is_seen_by_the_next_run(tier: Tier) {
    let mut t = ready(tier);
    // The first write to the page goes at once; the next is held back.
    t.write(AT, &1u64.to_le_bytes());
    assert_eq!(t.held_writes(), 0);
    t.write(AT, &2u64.to_le_bytes());
    assert_eq!(t.held_writes(), 1);
    // The run carries it: the load reads 2 (the pair compares every register).
    t.syscall(MEM_CODE + MEM_LOAD);
    // Held again, and read back before any run.
    t.write(AT + 8, &3u64.to_le_bytes());
    assert_eq!(t.held_writes(), 2);
    assert_eq!(
        t.read(AT, 16),
        [2u64.to_le_bytes(), 3u64.to_le_bytes()].concat()
    );
}

fn a_check_for_a_write_makes_nothing_known(tier: Tier) {
    let mut t = ready(tier);
    assert_eq!(t.check_write(AT, 8), Ok(()));
    // Not held: only a write the engine took makes the page known writable.
    t.write(AT, &1u64.to_le_bytes());
    assert_eq!(t.held_writes(), 0);
    t.write(AT, &2u64.to_le_bytes());
    assert_eq!(t.held_writes(), 1);
}

fn a_change_of_permissions_ends_what_is_known(tier: Tier) {
    let mut t = ready(tier);
    t.write(AT, &1u64.to_le_bytes());
    t.protect(MEM_DATA, Perms::R);
    // Not held: it faults as the interpreter's does.
    t.write_fails(AT, &2u64.to_le_bytes());
    t.protect(MEM_DATA, Perms::RW);
    t.write(AT, &3u64.to_le_bytes());
    t.write(AT, &4u64.to_le_bytes());
    assert_eq!(
        t.held_writes(),
        1,
        "only the second write after the change is held"
    );
    t.unmap(MEM_DATA);
    t.write_fails(AT, &5u64.to_le_bytes());
    assert_eq!(t.held_writes(), 1);
}

#[test]
fn a_held_write_is_seen_by_the_next_run_aot() {
    a_held_write_is_seen_by_the_next_run(Tier::Aot);
}

#[test]
fn a_held_write_is_seen_by_the_next_run_jit() {
    a_held_write_is_seen_by_the_next_run(Tier::Jit);
}

#[test]
fn a_change_of_permissions_ends_what_is_known_aot() {
    a_change_of_permissions_ends_what_is_known(Tier::Aot);
}

#[test]
fn a_change_of_permissions_ends_what_is_known_jit() {
    a_change_of_permissions_ends_what_is_known(Tier::Jit);
}

#[test]
fn a_check_for_a_write_makes_nothing_known_aot() {
    a_check_for_a_write_makes_nothing_known(Tier::Aot);
}

#[test]
fn a_check_for_a_write_makes_nothing_known_jit() {
    a_check_for_a_write_makes_nothing_known(Tier::Jit);
}
