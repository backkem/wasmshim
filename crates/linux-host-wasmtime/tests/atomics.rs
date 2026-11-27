//! LSE atomics in translated code (the harness: `common`): `CAS`, `CASB`, `CASP`, `LDADD`,
//! `LDSMIN` and `SWP` run inline once the engine's TLB holds their page, and wherever they
//! may not (a watch view, a read-only page, a store into executable memory) the interpreter
//! runs them and stops where it stops. Every run is compared with the interpreter.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{Event, GuestCpu, Perms};

/// The code, a data page `x3` points at, and operands: `x2` and (`x6`, `x7`) equal to the
/// data's first words (the first `CAS` and `CASP` succeed), new values in `x4`, (`x8`, `x9`),
/// an operand in `x5`.
fn setup(tier: Tier, data_perms: Perms) -> Pair {
    let mut t = Pair::new(tier);
    t.map(LSE_CODE, Perms::RX, &page_lse());
    let data: Vec<u8> = (0..PAGE).map(|i| (i * 13 + 5) as u8).collect();
    t.map(LSE_DATA, data_perms, &data);
    let word = |i: usize| u64::from_le_bytes(data[8 * i..8 * i + 8].try_into().unwrap());
    t.set_x(3, LSE_DATA);
    t.set_x(2, word(0));
    t.set_x(4, 0x1111_2222_3333_4444);
    t.set_x(5, 0x8000_0000_0000_0003);
    t.set_x(6, word(0));
    t.set_x(7, word(1));
    t.set_x(8, 0x5555);
    t.set_x(9, 0x6666);
    t
}

/// Runs every entry once (the loop `n` times); returns the events.
fn round(t: &mut Pair, n: u64) -> Vec<Event> {
    LSE_ENTRIES
        .iter()
        .map(|&e| {
            t.set_x(10, n);
            t.run(LSE_CODE + e)
        })
        .collect()
}

fn inline(tier: Tier) {
    let mut t = setup(tier, Perms::RW);
    for _ in 0..2 {
        round(&mut t, 20);
    }
    // Translated now, with the data page in the TLB: nothing steps.
    for _ in 0..3 {
        let (steps, retired) = (t.steps(), t.icpu.retired());
        let ran = t.translated_insns(|t| {
            let events = round(t, 20);
            assert!(events.iter().all(|e| matches!(e, Event::Syscall(_))));
        });
        assert_eq!(t.steps() - steps, 0, "no atomic steps");
        assert_eq!(ran, t.icpu.retired() - retired, "all of it translated");
        t.same_page(LSE_DATA);
    }
}

#[test]
fn lse_atomics_run_inline_aot() {
    inline(Tier::Aot);
}

#[test]
fn lse_atomics_run_inline_jit() {
    inline(Tier::Jit);
}

fn where_they_may_not(tier: Tier) {
    let mut t = setup(tier, Perms::RW);
    for _ in 0..2 {
        round(&mut t, 3);
    }
    // Watch views on the data page, set around each run on installed, TLB-filled code.
    for deny in [Perms::R, Perms::W, Perms::RW] {
        t.watch(&[(LSE_DATA, deny)]);
        let events = round(&mut t, 3);
        assert!(
            events.iter().any(|e| matches!(e, Event::Fault(_))),
            "{deny:?}"
        );
        t.watch(&[]);
        round(&mut t, 3);
        t.same_page(LSE_DATA);
    }
    // A read-only page: a failing CAS faults on the write it may not do, a failing CASP
    // does not (as in the interpreter).
    t.protect(LSE_DATA, Perms::R);
    let events = round(&mut t, 3);
    assert!(matches!(events[0], Event::Fault(_)), "{:?}", events[0]);
    assert!(matches!(events[1], Event::Syscall(_)), "{:?}", events[1]);
    t.protect(LSE_DATA, Perms::RW);
    round(&mut t, 3);
    t.same_page(LSE_DATA);

    // Atomics on an executable page: every store changes code.
    let mut t = setup(tier, Perms::RWX);
    for _ in 0..3 {
        round(&mut t, 3);
    }
    t.same_page(LSE_DATA);
}

#[test]
fn lse_atomics_stop_where_the_interpreter_stops_aot() {
    where_they_may_not(Tier::Aot);
}

#[test]
fn lse_atomics_stop_where_the_interpreter_stops_jit() {
    where_they_may_not(Tier::Jit);
}
