//! Feature `model`: the run-time tier measured without running what it translates, so its
//! work under a policy can be counted on any host, deterministically.
//!
//! [`Host`] accepts every module and places none: it hands out table slots from [`BASE`] up,
//! which no table holds. The tier translates exactly as it would for a real host (the same
//! plans, modules, bytes, cache and evictions), and the engine installs the entries as usual.
//! Where the dispatcher finds one of those slots it runs the region in the interpreter instead
//! ([`run`]) and counts its instructions as translated: from the entry, block after block, as
//! long as translated code would stay inside the page's translation (a direct branch or a fall
//! through to a block the translation has). Anything else goes back to the dispatcher, which
//! looks the next block up as it does after translated code returns. Every instruction is
//! interpreted, so guest-visible results are the interpreter's.
//!
//! What it does not model: translated code's own slow paths (a memory access it hands to the
//! interpreter) and the last instructions of a budget, both counted as translated here.

#![allow(unsafe_code)]

extern crate alloc;

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use wasmshim_aarch64::Cpu;
use wasmshim_cpu::{GuestCpu, GuestMemory};

use crate::dispatch::{Stop, Tier};
use crate::mem::EngineMem;
use crate::state::instance_state;

/// The first slot [`Host`] hands out (no table is this large).
pub const BASE: u32 = 0x8000_0000;

/// A host that accepts every module and places none.
#[derive(Debug)]
pub struct Host {
    next: u32,
}

impl Default for Host {
    fn default() -> Self {
        Self { next: BASE }
    }
}

impl crate::jit::Instantiate for Host {
    fn instantiate(&mut self, _module: &[u8], funcs: u32) -> Option<u32> {
        let first = self.next;
        self.next = self.next.checked_add(funcs)?;
        Some(first)
    }
}

instance_state! {
    /// What the tier compiled, in order: each page's bytes and the entries translated.
    fn compiles_cell() -> *mut Vec<(Vec<u8>, Vec<u16>)> = Vec::new();
}

/// The tier compiled the page `bytes` with block entries at `entries`.
pub(crate) fn compiled(bytes: &[u8], entries: &[u16]) {
    // SAFETY: as in `covered`.
    unsafe { (*compiles_cell()).push((bytes.to_vec(), entries.to_vec())) }
}

/// What the tier compiled so far (each page's bytes and its entries), in order: the input to
/// time the translator with elsewhere. The list is left empty.
pub fn take_compiles() -> Vec<(Vec<u8>, Vec<u16>)> {
    // SAFETY: as in `covered`.
    unsafe { core::mem::take(&mut *compiles_cell()) }
}

instance_state! {
    /// The blocks the installed translations of each page version have: by (address space,
    /// page address), the code version and the page offsets.
    fn covered_cell() -> *mut BTreeMap<(u64, u64), (u64, Vec<u16>)> = BTreeMap::new();
}

fn covered() -> &'static mut BTreeMap<(u64, u64), (u64, Vec<u16>)> {
    // SAFETY: one thread reaches the cell (`state`); nothing holds a reference into it across
    // a call that could reach it again.
    unsafe { &mut *covered_cell() }
}

/// A translation of page version `page` (address space, page address, code version) with
/// blocks at `entries` (page offsets, sorted) was installed.
pub(crate) fn cover(page: (u64, u64, u64), entries: &[u16]) {
    let (space, at, version) = page;
    let e = covered().entry((space, at)).or_default();
    if e.0 != version {
        *e = (version, Vec::new());
    }
    let mut v: Vec<u16> = e.1.iter().chain(entries).copied().collect();
    v.sort_unstable();
    v.dedup();
    e.1 = v;
}

fn has(space: u64, pc: u64, version: u64) -> bool {
    covered()
        .get(&(space, pc & !0xfff))
        .is_some_and(|(v, offs)| {
            *v == version && offs.binary_search(&((pc & 0xfff) as u16)).is_ok()
        })
}

/// `true` if the block at `from` reaches `to` by a direct branch or by falling through (not by
/// an indirect branch), as translated code would without leaving its function.
fn direct(mem: &mut EngineMem, from: u64, to: u64) -> bool {
    let mut insts = Vec::new();
    let mut pc = from;
    // The interpreter's blocks end where the translator's do (a branch; `SVC` stops both).
    while insts.len() < 4096 {
        let Ok(word) = mem.fetch(pc) else {
            return false;
        };
        let inst = wasmshim_aarch64::decode(word);
        insts.push(inst);
        if wasmshim_aarch64_translate::ends_block(&inst) {
            let block = wasmshim_aarch64_translate::Block { pc: from, insts };
            return wasmshim_aarch64_translate::successors(&block).contains(&to);
        }
        pc += 4;
    }
    false
}

/// Runs the region entered at `pc` (a [`Host`] slot) in the interpreter, counting its
/// instructions as translated. `Some` to stop the dispatcher, `None` to go on with a lookup of
/// the next block.
pub(crate) fn run(
    cpu: &mut Cpu,
    mem: &mut EngineMem,
    left: &mut u64,
    tier: &mut Tier,
    mut pc: u64,
) -> Option<Stop> {
    let space = mem.space();
    loop {
        let before = cpu.retired();
        let ev = cpu.run_block(mem, *left);
        let ran = cpu.retired() - before;
        tier.stats.insns_jit += ran;
        *left -= ran;
        if let Some(ev) = ev {
            return Some(Stop::Event(ev));
        }
        if *left == 0 {
            return None;
        }
        let next = cpu.pc();
        if next >> 12 != pc >> 12 {
            return None;
        }
        if !direct(mem, pc, next) || !has(space, next, mem.paged().code_version(next)) {
            return None;
        }
        pc = next;
    }
}
