//! Ahead-of-time translations are found per page and resolved per entry (the harness:
//! `common`).
//!
//! A page is looked up in the linked directory once per version of its code; its entries are
//! resolved one at a time, when they are first dispatched to. Which entries are resolved must
//! never change what runs, only when it is found: every run is compared with the interpreter,
//! and the engine's statistics show which tier ran it.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{GuestCpu, Perms};

/// Runs from `pc` to its system call; returns whether all of it ran translated (`Some(true)`),
/// none of it (`Some(false)`), or part of it (`None`).
fn translated(t: &mut Pair, pc: u64) -> Option<bool> {
    let retired = t.icpu.retired();
    let ran = t.translated_insns(|t| t.syscall(pc));
    let all = t.icpu.retired() - retired;
    match ran {
        0 => Some(false),
        n if n == all => Some(true),
        _ => None,
    }
}

#[test]
fn entries_are_resolved_when_they_are_first_dispatched_to() {
    let mut t = Pair::new(Tier::Aot);
    t.map(CODE, Perms::RX, &page_p());
    // The first untranslated entry only counts towards the page's lookup: interpreted.
    assert_eq!(translated(&mut t, CODE + 0x18), Some(false));
    // The second finds the page in the directory; that entry runs translated.
    assert_eq!(translated(&mut t, CODE + 0x10), Some(true));
    // An entry nothing dispatched to before is resolved on its first dispatch.
    assert_eq!(translated(&mut t, CODE + 0xc), Some(true));
    // So is the one whose miss was cached before the page was found.
    assert_eq!(translated(&mut t, CODE + 0x18), Some(true));
    assert_eq!(translated(&mut t, CODE), Some(true));
    // And all of them again, now resolved.
    for e in P_ENTRIES {
        assert_eq!(translated(&mut t, CODE + e), Some(true));
    }
}

#[test]
fn a_page_whose_code_changed_resolves_nothing_of_its_old_code() {
    let mut t = Pair::new(Tier::Aot);
    t.map(CODE, Perms::RX, &page_p());
    // Found, with two entries resolved; offsets 0 and 0xc are entries of both pages and stay
    // unresolved.
    t.syscall(CODE + 0x18);
    t.syscall(CODE + 0x10);
    assert_eq!(translated(&mut t, CODE + 0x18), Some(true));
    // New code in the page: the run compares with the interpreter, which runs the new code.
    t.poke(CODE, &page_q());
    for _ in 0..3 {
        for e in Q_ENTRIES {
            t.syscall(CODE + e);
        }
    }
    // The new code is found and runs translated.
    for e in Q_ENTRIES {
        assert_eq!(translated(&mut t, CODE + e), Some(true));
    }
    // The old code again (the same bytes as before, a new version): found anew.
    t.poke(CODE, &page_p());
    for _ in 0..3 {
        for e in P_ENTRIES {
            t.syscall(CODE + e);
        }
    }
    for e in P_ENTRIES {
        assert_eq!(translated(&mut t, CODE + e), Some(true));
    }
}
