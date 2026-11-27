//! The dispatcher runs a page's untranslated blocks in one interpreter call
//! (`Cpu::run_page`), looking again only where translated code can start: these runs must stop
//! exactly where block-at-a-time dispatch would have run something else. Every run is compared
//! with the interpreter (event, registers, retired count; memory where it matters), for each
//! reason a page run stops: its budget, an event, a fault at any instruction, a watch view, a
//! store that changes code (the next instruction, or another page), a fall through the page's
//! end, a branch to an entry of translated code, and a translation that arrives while it runs.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{Event, Fault, GuestCpu, Perms};
use wasmshim_cpu_remote::config;

/// Pages of this suite, none of them in the engine's directory.
const LOOP: u64 = 0xd0_0000;
const NEXT: u64 = 0xd0_1000;
const OTHER: u64 = 0xd2_0000;
const HALF: u64 = 0xd4_0000;
const LOAD_DATA: u64 = 0xd6_0000;
const UNMAPPED: u64 = 0xd8_0000;

const ADD_X0_1: u32 = 0x9100_0400;
const ADD_X0_7: u32 = 0x9100_1c00;
const ADD_X1_1: u32 = 0x9100_0421;
const SUBS_X2_1: u32 = 0xf100_0442;
const BNE_MINUS_8: u32 = 0x54ff_ffc1;
const SVC: u32 = 0xd400_0001;
const UDF: u32 = 0;
const NOP: u32 = 0xd503_201f;

fn page(words: &[u32]) -> Vec<u8> {
    let mut p: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    p.resize(PAGE, 0);
    p
}

/// `add x0, x0, #1; subs x2, x2, #1; b.ne .-8; svc #0`: `3 * x2 + 1` instructions.
fn counting_loop() -> Vec<u8> {
    page(&[ADD_X0_1, SUBS_X2_1, BNE_MINUS_8, SVC])
}

/// Runs the loop once to its system call, so the engine has looked its page up in the
/// directory (after two untranslated entries) and runs it a page at a time from then on.
fn settled(p: &mut Pair, at: u64, rounds: u64) {
    p.set_x(2, rounds);
    p.syscall(at);
}

#[test]
fn a_page_runs_in_one_call_and_its_budget_is_exact() {
    let mut p = Pair::new(Tier::Aot);
    p.map(LOOP, Perms::RX, &counting_loop());
    settled(&mut p, LOOP, 200);
    // Settled: the 601 instructions of the next run take a few dispatches, not 200.
    let before = p.dispatches();
    p.set_x(2, 200);
    p.syscall(LOOP);
    assert!(
        p.dispatches() - before <= 3,
        "{} dispatches",
        p.dispatches() - before
    );
    // Any budget stops at that instruction, wherever it falls in a round.
    for budget in [1, 2, 3, 4, 5, 7, 64, 299, 300, 301, 599, 600] {
        p.set_x(2, 200);
        let retired = p.icpu.retired();
        assert_eq!(p.run_with(LOOP, budget), Event::Yield, "budget {budget}");
        assert_eq!(p.icpu.retired() - retired, budget);
        // And it carries on from there to the system call, still exact.
        let pc = p.icpu.pc();
        p.syscall(pc);
    }
}

#[test]
fn a_run_through_the_end_of_a_page_stops_at_the_next() {
    let mut p = Pair::new(Tier::Aot);
    // Straight-line code in the last four words falls into the next page.
    let mut first = vec![0; PAGE];
    let tail: Vec<u8> = [ADD_X1_1; 4].iter().flat_map(|w| w.to_le_bytes()).collect();
    first[PAGE - tail.len()..].copy_from_slice(&tail);
    p.map(LOOP, Perms::RX, &first);
    p.map(NEXT, Perms::RX, &page(&[ADD_X0_1, ADD_X0_1, SVC]));
    // Two entries of each page dispatched to: both are looked up in the directory.
    p.syscall(LOOP + 0xff8);
    p.syscall(NEXT + 4);
    for _ in 0..3 {
        p.syscall(LOOP + 0xff0);
    }
    for budget in 1..=6 {
        assert_eq!(p.run_with(LOOP + 0xff0, budget), Event::Yield);
        let pc = p.icpu.pc();
        p.syscall(pc);
    }
}

#[test]
fn a_fault_or_an_event_at_any_instruction_stops_the_page_there() {
    for k in 0..8usize {
        let mut words = [ADD_X0_1; 9];
        words[8] = SVC;
        // An undefined instruction at `k`.
        let mut udf = words;
        udf[k] = UDF;
        // A load from an unmapped page at `k` (`ldr x6, [x7]`).
        let mut load = words;
        load[k] = 0xf940_00e6;
        // A system call at `k`.
        let mut svc = words;
        svc[k] = SVC;
        for (what, code) in [("udf", udf), ("load", load), ("svc", svc)] {
            let mut p = Pair::new(Tier::Aot);
            p.map(LOOP, Perms::RX, &page(&code));
            p.set_x(7, UNMAPPED);
            // A second entry (the last system call): the page is looked up in the directory,
            // and from the second run on it runs a page at a time.
            p.syscall(LOOP + 32);
            for _ in 0..3 {
                let ev = p.run(LOOP);
                match what {
                    "svc" => assert!(matches!(ev, Event::Syscall(_)), "{what} at {k}: {ev:?}"),
                    _ => assert!(matches!(ev, Event::Fault(_)), "{what} at {k}: {ev:?}"),
                }
                assert_eq!(
                    p.icpu.pc() - LOOP,
                    if what == "svc" {
                        4 * k as u64 + 4
                    } else {
                        4 * k as u64
                    }
                );
            }
        }
    }
}

#[test]
fn a_watch_view_stops_a_page_run_at_the_access() {
    let mut p = Pair::new(Tier::Aot);
    // `ldr x6, [x7]` inside the loop.
    p.map(
        LOOP,
        Perms::RX,
        &page(&[ADD_X0_1, 0xf940_00e6, SUBS_X2_1, 0x54ff_ffa1, SVC]),
    );
    p.map(LOAD_DATA, Perms::RW, &[7; PAGE]);
    p.set_x(7, LOAD_DATA + 16);
    settled(&mut p, LOOP, 10);
    p.watch(&[(LOAD_DATA, Perms::R)]);
    p.set_x(2, 10);
    let ev = p.run(LOOP);
    assert!(
        matches!(ev, Event::Fault(Fault::Memory { .. })),
        "the watched load faults: {ev:?}"
    );
    assert_eq!(p.icpu.pc(), LOOP + 4);
    p.watch(&[]);
}

#[test]
fn a_store_that_rewrites_the_next_instruction_is_seen() {
    // `str w4, [x5]` writes over the instruction after it; then `add`, `svc`.
    let mut p = Pair::new(Tier::Aot);
    p.map(LOOP, Perms::RWX, &page(&[0xb900_00a4, ADD_X0_1, SVC]));
    p.set_x(5, LOOP + 4);
    // Two entries dispatched to: the page is looked up in the directory.
    p.syscall(LOOP + 8);
    for (i, word) in [ADD_X0_7, ADD_X0_1, ADD_X0_7, ADD_X0_7, ADD_X0_1]
        .into_iter()
        .enumerate()
    {
        p.set_x(0, 0);
        p.set_x(4, u64::from(word));
        p.syscall(LOOP);
        let want = if word == ADD_X0_7 { 7 } else { 1 };
        let wasmshim_cpu::CpuContext::A64(ctx) = p.icpu.context();
        assert_eq!(ctx.x[0], want, "run {i}");
        p.same_page(LOOP);
    }
}

#[test]
fn a_store_into_another_page_s_code_is_seen() {
    // `str w4, [x5]; b OTHER`: the store rewrites the first instruction of the other page.
    let mut p = Pair::new(Tier::Aot);
    let branch = 0x1400_0000 | (((OTHER - (LOOP + 4)) / 4) as u32 & 0x03ff_ffff);
    p.map(LOOP, Perms::RX, &page(&[0xb900_00a4, branch]));
    p.map(OTHER, Perms::RWX, &page(&[ADD_X0_1, SVC]));
    p.set_x(5, OTHER);
    p.set_x(4, u64::from(ADD_X0_1));
    // Two entries of each page dispatched to: both are looked up in the directory.
    p.syscall(LOOP + 4);
    p.syscall(OTHER + 4);
    for word in [ADD_X0_7, ADD_X0_1, NOP, ADD_X0_7] {
        p.set_x(0, 0);
        p.set_x(4, u64::from(word));
        p.syscall(LOOP);
        p.same_page(OTHER);
    }
}

#[test]
fn a_branch_to_an_entry_of_translated_code_stops_the_page_run() {
    let mut p = Pair::new(Tier::Aot);
    p.map(HALF, Perms::RX, &page_h());
    // Settles the page (found in the directory with two entries).
    p.set_x(2, 3);
    p.set_x(3, 3);
    p.syscall(HALF);
    p.set_x(2, 3);
    p.set_x(3, 3);
    p.syscall(HALF);
    // The interpreted loop runs as one page run; its branch to the translated loop must stop
    // there, so the translated loop's 3 * 100 instructions run translated.
    p.set_x(2, 100);
    p.set_x(3, 100);
    let translated = p.translated_insns(|p| p.syscall(HALF));
    assert!(
        translated >= 300,
        "the translated half ran translated: {translated}"
    );
    // The interpreted half is still interpreted (it has no translation).
    p.set_x(2, 100);
    p.set_x(3, 1);
    let translated = p.translated_insns(|p| p.syscall(HALF));
    assert!(translated < 10, "{translated}");
}

#[test]
fn a_translation_that_arrives_while_a_page_runs_is_used() {
    // The run-time tier with a page trigger: the page runs in one call until it has interpreted
    // 64 instructions, then block by block until it is translated, then translated.
    let mut p = Pair::new(Tier::Jit);
    p.configure(config::THRESHOLD, u64::from(u32::MAX));
    p.configure(config::PAGE_INSNS, 64);
    p.configure(config::WARM, 1);
    p.map(LOOP, Perms::RX, &counting_loop());
    p.set_x(2, 500);
    let translated = p.translated_insns(|p| p.syscall_with(LOOP, 10_000));
    assert!(
        translated > 1000,
        "translated within the same run: {translated}"
    );
    // And from the start of the next.
    p.set_x(2, 500);
    let all = p.translated_insns(|p| p.syscall_with(LOOP, 10_000));
    assert!(all >= 1500, "{all}");
}
