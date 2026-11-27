//! Translated code honours execute permission (the harness: `common`).
//!
//! Translations are found by page content, so a page whose bytes match translated code must
//! still fault where the interpreter faults: a page that was never executable, a page that lost
//! execute permission (with and without new bytes), entered by the dispatcher, by a chained
//! tail call from another region, by falling through from the page before, and through shared
//! mappings with permissions of their own. Every run compares the event, the full register
//! state and the retired count with the interpreter's, and each test checks that translated
//! code really ran (except where none may: shared pages are never translated).

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{GuestCpu, PAGE_SIZE, Perms};

fn data_page_with_translated_bytes(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(CODE, Perms::RX, &page_p());
    t.map(DATA, Perms::RW, &page_p());
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in P_ENTRIES {
                t.syscall(CODE + e);
            }
        }
    });
    assert!(ran > 0, "the code page ran translated");
    // The same bytes, never executable: every entry faults, however often it is tried.
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(DATA + e, DATA + e);
        }
    }
}

#[test]
fn a_data_page_with_the_bytes_of_translated_code_faults_aot() {
    data_page_with_translated_bytes(Tier::Aot);
}

#[test]
fn a_data_page_with_the_bytes_of_translated_code_faults_jit() {
    data_page_with_translated_bytes(Tier::Jit);
}

fn page_that_loses_execute_permission(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(CODE, Perms::RX, &page_p());
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in P_ENTRIES {
                t.syscall(CODE + e);
            }
        }
    });
    assert!(ran > 0, "the page ran translated");
    // Its translations are installed; the bytes stay, execute permission goes.
    t.protect(CODE, Perms::RW);
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(CODE + e, CODE + e);
        }
    }
    // New bytes while it is not executable: those of another translated page.
    t.write(CODE, &page_q());
    for _ in 0..3 {
        for e in Q_ENTRIES {
            t.faults(CODE + e, CODE + e);
        }
    }
    // Executable again: it runs, translated again.
    t.protect(CODE, Perms::RX);
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in Q_ENTRIES {
                t.syscall(CODE + e);
            }
        }
    });
    assert!(ran > 0, "the page runs translated again");
}

#[test]
fn a_page_that_loses_execute_permission_faults_aot() {
    page_that_loses_execute_permission(Tier::Aot);
}

#[test]
fn a_page_that_loses_execute_permission_faults_jit() {
    page_that_loses_execute_permission(Tier::Jit);
}

fn chained_entries(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(CHAIN_A, Perms::RX, &page_a());
    t.map(CHAIN_B, Perms::RX, &page_p());
    for _ in 0..3 {
        for e in A_ENTRIES {
            t.syscall(CHAIN_A + e);
        }
        for e in P_ENTRIES {
            t.syscall(CHAIN_B + e);
        }
    }
    // A run from A is now one translated call: A's branch into B is a chained tail call
    // through the chain table, which never returns to the dispatcher.
    let (calls, insns) = t.translated();
    let retired = t.icpu.retired();
    t.syscall(CHAIN_A);
    let (calls2, insns2) = t.translated();
    assert_eq!(calls2 - calls, 1, "A chains into B");
    assert_eq!(
        insns2 - insns,
        t.icpu.retired() - retired,
        "all of it translated"
    );

    // B loses execute permission: a branch from A, translated and valid, faults at B.
    t.protect(CHAIN_B, Perms::RW);
    for _ in 0..3 {
        t.faults(CHAIN_A, CHAIN_B);
        t.faults(CHAIN_A + 8, CHAIN_B + 0x10);
        // Entries of B that never ran before (the run-time tier would see them first now).
        t.faults(CHAIN_B + 0xc, CHAIN_B + 0xc);
        t.faults(CHAIN_B + 0x18, CHAIN_B + 0x18);
    }

    // A page that was never executable, entered from translated code.
    let mut t = Pair::new(tier);
    t.map(CHAIN_A, Perms::RX, &page_a());
    t.map(CHAIN_B, Perms::RW, &page_p());
    for _ in 0..3 {
        t.faults(CHAIN_A, CHAIN_B);
        t.faults(CHAIN_A + 8, CHAIN_B + 0x10);
        for e in P_ENTRIES {
            t.faults(CHAIN_B + e, CHAIN_B + e);
        }
    }
    let ran = t.translated_insns(|t| t.faults(CHAIN_A + 8, CHAIN_B + 0x10));
    assert_eq!(ran, 3, "A ran translated up to its branch");
}

#[test]
fn chained_entries_honour_execute_permission_aot() {
    chained_entries(Tier::Aot);
}

#[test]
fn chained_entries_honour_execute_permission_jit() {
    chained_entries(Tier::Jit);
}

fn falling_through(tier: Tier) {
    let next = FALL + PAGE_SIZE;
    let mut t = Pair::new(tier);
    t.map(FALL, Perms::RX, &page_f());
    t.map(next, Perms::RW, &page_p());
    let ran = t.translated_insns(|t| {
        for _ in 0..3 {
            for e in F_ENTRIES {
                t.faults(FALL + e, next);
            }
            for e in P_ENTRIES {
                t.faults(next + e, next + e);
            }
        }
    });
    assert!(ran > 0, "the first page ran translated");
    // Executable, the next page runs (translated: the fall-through chains into it).
    t.protect(next, Perms::RX);
    let ran = t.translated_insns(|t| {
        for _ in 0..3 {
            for e in F_ENTRIES {
                t.syscall(FALL + e);
            }
            for e in P_ENTRIES {
                t.syscall(next + e);
            }
        }
    });
    assert!(ran > 0);
    // And not executable again.
    t.protect(next, Perms::RW);
    for _ in 0..3 {
        for e in F_ENTRIES {
            t.faults(FALL + e, next);
        }
        for e in P_ENTRIES {
            t.faults(next + e, next + e);
        }
    }
}

#[test]
fn falling_through_into_a_page_without_execute_permission_faults_aot() {
    falling_through(Tier::Aot);
}

#[test]
fn falling_through_into_a_page_without_execute_permission_faults_jit() {
    falling_through(Tier::Jit);
}

fn shared_mappings(tier: Tier) {
    let mut t = Pair::new(tier);
    let o = t.object(&page_p());
    // One object, two views: executable and writable.
    t.map_shared(SHARED_X, Perms::RX, o);
    t.map_shared(SHARED_W, Perms::RW, o);
    let ran = t.translated_insns(|t| {
        for _ in 0..2 {
            for e in P_ENTRIES {
                t.syscall(SHARED_X + e);
            }
        }
    });
    // A shared page's bytes can change through other address spaces at any time, so they are
    // never a translation key (`PagedMemory::page_bytes`): shared code runs interpreted. Should
    // that change, the rest of this test is what must keep holding.
    assert_eq!(ran, 0, "shared pages are not translated");
    // The writable view holds the same bytes as the executable one, and may not run.
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(SHARED_W + e, SHARED_W + e);
        }
    }
    // The views trade permissions.
    t.protect(SHARED_X, Perms::RW);
    t.protect(SHARED_W, Perms::RX);
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.faults(SHARED_X + e, SHARED_X + e);
            t.syscall(SHARED_W + e);
        }
    }
}

#[test]
fn shared_mappings_honour_their_own_execute_permission_aot() {
    shared_mappings(Tier::Aot);
}

#[test]
fn shared_mappings_honour_their_own_execute_permission_jit() {
    shared_mappings(Tier::Jit);
}
