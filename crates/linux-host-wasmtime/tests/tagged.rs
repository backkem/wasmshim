//! Tagged addresses in the engine (the harness: `common`).
//!
//! Linux runs user space with the top byte ignored (TBI0): a load or store ignores bits 63:56
//! of its address, and a branch to a register drops them from the PC. Translated code reaches
//! a tagged address through a TLB entry made under the access's tag; every tag of a page (an
//! alias) shares one slot, so a store, a remap, a protection change, a fork or a watch view
//! finds the entry whatever its tag. Every run is compared with the interpreter: registers,
//! event (a fault's address with its tag), retired count. Both tiers; tagged code runs
//! translated, not on the slow path.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::{Access, Event, Fault, MemFaultKind, Perms};

/// A tag in bits 63:56.
const fn tag(t: u64) -> u64 {
    t << 56
}

/// The in-place loop with its load through one tag and its store through another (or the
/// same): after a bounded number of misses, all of it runs translated.
fn in_place_loop(tier: Tier, load: u64, store: u64) {
    let mut t = Pair::new(tier);
    t.map(INPLACE_CODE, Perms::RX, &page_inplace());
    t.map(INPLACE_DATA, Perms::RW, &[0; PAGE]);
    t.syscall(INPLACE_CODE + INPLACE_EXIT);
    let iterations = 200;
    t.set_x(2, iterations);
    t.set_x(3, INPLACE_DATA | tag(load));
    t.set_x(5, INPLACE_DATA | tag(store));
    let steps = t.steps();
    let ran = t.translated_insns(|t| t.syscall_with(INPLACE_CODE, 1 << 20));
    let stepped = t.steps() - steps;
    assert!(
        stepped <= 6,
        "{stepped} steps in {iterations} iterations ({ran} instructions translated)"
    );
    assert!(ran > 4 * (iterations - 6), "{ran} instructions translated");
    t.same_page(INPLACE_DATA);
}

#[test]
fn a_tagged_heap_loop_runs_translated_aot() {
    in_place_loop(Tier::Aot, 2, 2);
    in_place_loop(Tier::Aot, 2, 0xf3);
}

#[test]
fn a_tagged_heap_loop_runs_translated_jit() {
    in_place_loop(Tier::Jit, 2, 2);
    in_place_loop(Tier::Jit, 0, 0x80);
}

/// Runs the lone load of `page_m` (`ldr x7, [x3, #48]`) until it is warm.
fn warm_load(t: &mut Pair) {
    for _ in 0..3 {
        t.syscall(MEM_CODE + MEM_ENTRIES[3]);
        t.syscall(MEM_CODE + MEM_LOAD);
    }
}

/// `v` stored through tag `st` (`str x7, [x3, #56]` with `x3` 8 below the data page), then
/// loaded through tag `lt` (`ldr x7, [x3, #48]`): the same word, seen.
fn store_then_load(t: &mut Pair, st: u64, lt: u64, v: u64) {
    t.set_x(3, (MEM_DATA - 8) | tag(st));
    t.set_x(7, v);
    t.syscall(MEM_CODE + MEM_ENTRIES[3]);
    t.set_x(3, MEM_DATA | tag(lt));
    t.set_x(7, 0);
    t.syscall(MEM_CODE + MEM_LOAD);
    assert_eq!(
        t.icpu.x(7),
        v,
        "stored through tag {st:#x}, loaded through {lt:#x}"
    );
}

/// The run from `pc` faults on `addr` (tag and all), with `kind`, in both.
fn faults(t: &mut Pair, pc: u64, addr: u64, access: Access, kind: MemFaultKind) {
    match t.run(pc) {
        Event::Fault(Fault::Memory { fault, .. }) => {
            assert_eq!((fault.addr, fault.access, fault.kind), (addr, access, kind));
        }
        e => panic!("a fault on {addr:#x}: {e:?}"),
    }
}

fn aliases(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(MEM_CODE, Perms::RX, &page_m());
    t.map(MEM_DATA, Perms::RW, &[1; PAGE]);
    t.map(MEM_DATA - PAGE as u64, Perms::RW, &[1; PAGE]);
    t.set_x(3, MEM_DATA | tag(2));
    let ran = t.translated_insns(warm_load);
    assert!(ran > 0, "the tagged load runs translated");

    // Aliases in turn: a store through one tag, the load through another.
    for (i, (st, lt)) in [(5u64, 2u64), (2, 2), (0, 0xff), (0xff, 0), (2, 5)]
        .into_iter()
        .enumerate()
    {
        store_then_load(&mut t, st, lt, 10 + i as u64);
    }
    // The personality's writes reach the tagged entry's page.
    t.set_x(3, MEM_DATA | tag(2));
    warm_load(&mut t);
    t.write(MEM_DATA + 48, &20u64.to_le_bytes());
    t.syscall(MEM_CODE + MEM_LOAD);
    assert_eq!(t.icpu.x(7), 20);

    // A fork: each side's tagged store moves only its own page.
    t.fork();
    store_then_load(&mut t, 3, 2, 21);
    t.swap_parent();
    t.syscall(MEM_CODE + MEM_LOAD);
    assert_eq!(t.icpu.x(7), 20, "the parent's page");
    store_then_load(&mut t, 9, 2, 22);
    t.swap_parent();
    t.syscall(MEM_CODE + MEM_LOAD);
    assert_eq!(t.icpu.x(7), 21, "the child's page");

    // Mapped again: the entry under the tag is gone, the load sees the new page.
    warm_load(&mut t);
    t.map(MEM_DATA, Perms::RW, &[6; PAGE]);
    t.syscall(MEM_CODE + MEM_LOAD);
    assert_eq!(t.icpu.x(7), 0x0606_0606_0606_0606);

    // Read-only: the tagged store faults on the tagged address; the load still reads.
    t.set_x(3, MEM_DATA | tag(2));
    warm_load(&mut t);
    t.protect(MEM_DATA, Perms::R);
    faults(
        &mut t,
        MEM_CODE + MEM_ENTRIES[3],
        (MEM_DATA + 56) | tag(2),
        Access::Write,
        MemFaultKind::Protection,
    );
    t.syscall(MEM_CODE + MEM_LOAD);

    // Unmapped: the load faults on the tagged address.
    t.protect(MEM_DATA, Perms::RW);
    warm_load(&mut t);
    t.unmap(MEM_DATA);
    faults(
        &mut t,
        MEM_CODE + MEM_LOAD,
        (MEM_DATA + 48) | tag(2),
        Access::Read,
        MemFaultKind::Unmapped,
    );

    // Bits 55:48 still count: no page has them.
    t.map(MEM_DATA, Perms::RW, &[7; PAGE]);
    t.set_x(3, MEM_DATA | 1 << 55 | tag(2));
    faults(
        &mut t,
        MEM_CODE + MEM_LOAD,
        (MEM_DATA + 48) | (1 << 55) | tag(2),
        Access::Read,
        MemFaultKind::Unmapped,
    );
}

#[test]
fn aliases_of_a_page_agree_through_stores_forks_remaps_and_faults_aot() {
    aliases(Tier::Aot);
}

#[test]
fn aliases_of_a_page_agree_through_stores_forks_remaps_and_faults_jit() {
    aliases(Tier::Jit);
}

/// A debugger's watch view stops a tagged access as it stops an untagged one.
fn watched(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(MEM_CODE, Perms::RX, &page_m());
    t.map(MEM_DATA, Perms::RW, &[3; PAGE]);
    t.set_x(3, MEM_DATA | tag(0x41));
    warm_load(&mut t);
    t.watch(&[(MEM_DATA, Perms::R)]);
    t.faults_on(
        MEM_CODE + MEM_LOAD,
        MEM_CODE + MEM_LOAD,
        (MEM_DATA + 48) | tag(0x41),
        Access::Read,
    );
    t.watch(&[]);
    t.syscall(MEM_CODE + MEM_LOAD);
}

#[test]
fn a_watch_view_stops_a_tagged_load_aot() {
    watched(Tier::Aot);
}

#[test]
fn a_watch_view_stops_a_tagged_load_jit() {
    watched(Tier::Jit);
}

/// A store through a tag into executable code moves the page's code version: the code runs
/// as stored, never its old translation.
fn store_into_code(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(MEM_CODE, Perms::RWX, &page_m());
    t.map(MEM_DATA, Perms::RW, &[4; PAGE]);
    t.set_x(3, MEM_DATA);
    warm_load(&mut t);
    // `str x7, [x3, #56]` over the lone load and its `svc`: `add x7, x7, #1; svc #0`.
    let add_x7 = 0x9100_04e7u64;
    let svc = 0xd400_0001u64;
    t.set_x(3, (MEM_CODE + MEM_LOAD - 56) | tag(0x3c));
    t.set_x(7, svc << 32 | add_x7);
    t.syscall(MEM_CODE + MEM_ENTRIES[3]);
    t.set_x(7, 100);
    t.syscall(MEM_CODE + MEM_LOAD);
    assert_eq!(t.icpu.x(7), 101, "the stored code ran");
}

#[test]
fn a_tagged_store_into_code_is_seen_aot() {
    store_into_code(Tier::Aot);
}

#[test]
fn a_tagged_store_into_code_is_seen_jit() {
    store_into_code(Tier::Jit);
}

/// LSE atomics through a tagged base run inline once warm.
fn atomics(tier: Tier) {
    let mut t = Pair::new(tier);
    t.map(LSE_CODE, Perms::RX, &page_lse());
    let data: Vec<u8> = (0..PAGE).map(|i| (i * 13 + 5) as u8).collect();
    t.map(LSE_DATA, Perms::RW, &data);
    let word = |i: usize| u64::from_le_bytes(data[8 * i..8 * i + 8].try_into().unwrap());
    t.set_x(3, LSE_DATA | tag(0x0b));
    t.set_x(2, word(0));
    t.set_x(4, 0x1111_2222_3333_4444);
    t.set_x(5, 3);
    t.set_x(6, word(0));
    t.set_x(7, word(1));
    let round = |t: &mut Pair| {
        for &e in &LSE_ENTRIES {
            t.set_x(10, 20);
            assert!(matches!(t.run(LSE_CODE + e), Event::Syscall(_)));
        }
    };
    round(&mut t);
    round(&mut t);
    let steps = t.steps();
    let ran = t.translated_insns(|t| round(t));
    assert_eq!(t.steps() - steps, 0, "no atomic steps");
    assert!(ran > 20, "{ran} instructions translated");
    t.same_page(LSE_DATA);
}

#[test]
fn tagged_atomics_run_inline_aot() {
    atomics(Tier::Aot);
}

#[test]
fn tagged_atomics_run_inline_jit() {
    atomics(Tier::Jit);
}

/// A branch to a tagged register sets the PC without the tag (copies of bit 55), translated
/// or not, with a budget that ends right at the branch or after it.
fn tagged_branch(tier: Tier) {
    // 0x00: br x9; 0x04: nop; 0x08: add x0, x0, #1; svc #0; 0x10: blr x9; svc #0
    let page: Vec<u8> = [
        0xd61f_0120u32,
        0xd503_201f,
        0x9100_0400,
        0xd400_0001,
        0xd63f_0120,
        0xd400_0001,
    ]
    .iter()
    .flat_map(|w| w.to_le_bytes())
    .chain(std::iter::repeat(0))
    .take(PAGE)
    .collect();
    let mut t = Pair::new(tier);
    t.map(CODE, Perms::RX, &page);
    for tg in [0u64, 2, 0x80, 0xff, 2, 2] {
        t.set_x(9, (CODE + 8) | tag(tg));
        t.syscall(CODE);
        t.syscall(CODE + 0x10);
        t.run_with(CODE, 1);
        assert_eq!(
            wasmshim_cpu::GuestCpu::pc(&t.icpu),
            CODE + 8,
            "no tag in the PC"
        );
    }
    // Bit 55 set: the PC is a kernel address (all ones above it), and the fetch faults there.
    t.set_x(9, (CODE + 8) | (1 << 55));
    match t.run(CODE) {
        Event::Fault(f) => assert_eq!(f.pc(), (CODE + 8) | (0xff80 << 48)),
        e => panic!("{e:?}"),
    }
}

#[test]
fn a_branch_to_a_tagged_register_drops_the_tag_aot() {
    tagged_branch(Tier::Aot);
}

#[test]
fn a_branch_to_a_tagged_register_drops_the_tag_jit() {
    tagged_branch(Tier::Jit);
}
