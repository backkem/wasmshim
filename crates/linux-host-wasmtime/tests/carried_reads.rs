//! Reads of guest memory that the engine's client answers from the bytes a run carried back
//! with a system call, those at its second argument (the harness: `common`): only within them,
//! only until something may have changed them, and always as the interpreter answers. Both
//! tiers.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use common::*;
use wasmshim_cpu::Perms;

/// [`page_m`]'s lone load, then a system call.
const RUN: u64 = MEM_CODE + MEM_LOAD;

fn ready(tier: Tier, x1: u64) -> Pair {
    let mut t = Pair::new(tier);
    t.map(MEM_CODE, Perms::RX, &page_m());
    t.map(MEM_DATA, Perms::RW, &[0; PAGE]);
    t.map(MEM_DATA + PAGE as u64, Perms::RW, &[0; PAGE]);
    t.poke(MEM_DATA + 64, b"a path\0");
    t.set_x(3, MEM_DATA);
    t.set_x(1, x1);
    t.syscall(RUN);
    t
}

fn reads_within_them_take_no_call(tier: Tier) {
    let t = ready(tier, MEM_DATA + 32);
    let before = t.carried_reads();
    t.read(MEM_DATA + 40, 16);
    assert_eq!(t.read_cstr(MEM_DATA + 64, 4096), Some(b"a path".to_vec()));
    // Six bytes and no NUL: settled within them too.
    assert_eq!(t.read_cstr(MEM_DATA + 64, 6), None);
    assert_eq!(t.carried_reads() - before, 3);
    // Before them, and past the page they end with: asked of the engine.
    t.read(MEM_DATA + 24, 16);
    t.read(MEM_DATA + PAGE as u64 - 8, 16);
    assert_eq!(t.carried_reads() - before, 3);
}

fn a_write_or_a_change_ends_them(tier: Tier) {
    let mut t = ready(tier, MEM_DATA + 32);
    t.write(MEM_DATA + 40, &7u64.to_le_bytes());
    let before = t.carried_reads();
    assert_eq!(t.read(MEM_DATA + 40, 8), 7u64.to_le_bytes());
    assert_eq!(t.carried_reads(), before, "a write ends them");

    t.syscall(RUN);
    t.protect(MEM_DATA, Perms::NONE);
    t.read_fails(MEM_DATA + 40, 8);
    t.protect(MEM_DATA, Perms::RW);
    t.syscall(RUN);
    t.unmap(MEM_DATA);
    t.read_fails(MEM_DATA + 40, 8);
    assert_eq!(t.carried_reads(), before);
}

fn none_where_a_read_faults(tier: Tier) {
    let t = ready(tier, 0x10);
    let before = t.carried_reads();
    t.read_fails(0x10, 8);
    assert_eq!(t.carried_reads(), before);
}

#[test]
fn reads_within_them_take_no_call_aot() {
    reads_within_them_take_no_call(Tier::Aot);
}

#[test]
fn reads_within_them_take_no_call_jit() {
    reads_within_them_take_no_call(Tier::Jit);
}

#[test]
fn a_write_or_a_change_ends_them_aot() {
    a_write_or_a_change_ends_them(Tier::Aot);
}

#[test]
fn a_write_or_a_change_ends_them_jit() {
    a_write_or_a_change_ends_them(Tier::Jit);
}

#[test]
fn none_where_a_read_faults_aot() {
    none_where_a_read_faults(Tier::Aot);
}

#[test]
fn none_where_a_read_faults_jit() {
    none_where_a_read_faults(Tier::Jit);
}
