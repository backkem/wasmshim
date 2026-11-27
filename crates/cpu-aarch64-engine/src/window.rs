//! Block counts of pages in their counting window (`wasmshim_translate::tier::Policy::page_insns`):
//! a page's interpreted executions of each block, one `u16` per instruction slot, counted by the
//! interpreter's page runs (`Cpu::run_page_counting`) instead of one dispatch per block. They
//! choose what the page's translation takes (`EngineMem::hot_page`).
//!
//! A few pages are in their window at a time: the counts live in a pool of 256 slots (each
//! allocated when first used), direct mapped by
//! page, each slot for one page version of one address space. A slot taken by another page
//! starts from zero, as a page rewritten does; a translated page keeps counting where it was
//! (its next translation takes the blocks that got warm since).

#![allow(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::state::instance_state;

/// Pages counted at once.
const SLOTS: usize = 256;

struct Slot {
    /// (address space, page number, code version).
    key: (u64, u64, u64),
    /// Allocated when a page first takes the slot.
    counts: Option<Box<[u16; 1024]>>,
}

instance_state! {
    fn pool_cell() -> *mut Vec<Slot> = Vec::new();
}

fn pool() -> &'static mut Vec<Slot> {
    // SAFETY: one thread reaches the cell (`state`); callers hold no reference into it across
    // a call that could reach it again.
    unsafe { &mut *pool_cell() }
}

fn slot(vpn: u64) -> usize {
    (vpn as usize) & (SLOTS - 1)
}

/// The counts of `page` (address space, page number, code version), zero if it was not being
/// counted. The pointer stays valid, and the slot `page`'s, while [`holds`] says so.
pub(crate) fn counts(page: (u64, u64, u64)) -> *mut [u16; 1024] {
    let pool = pool();
    if pool.is_empty() {
        pool.extend((0..SLOTS).map(|_| Slot {
            key: (u64::MAX, u64::MAX, u64::MAX),
            counts: None,
        }));
    }
    let s = &mut pool[slot(page.1)];
    let fresh = s.key != page;
    s.key = page;
    let counts = s.counts.get_or_insert_with(|| Box::new([0; 1024]));
    if fresh {
        counts.fill(0);
    }
    &mut **counts
}

/// `true` while `page`'s counts are in their slot (no other page took it).
#[inline]
pub(crate) fn holds(page: (u64, u64, u64)) -> bool {
    pool().get(slot(page.1)).is_some_and(|s| s.key == page)
}

/// The blocks of `pc`'s page counted at code `version` (page offset, executions), if it is
/// being counted.
pub(crate) fn warm(space: u64, pc: u64, version: u64) -> Option<Vec<(u16, u32)>> {
    let vpn = pc >> 12;
    let s = pool().get(slot(vpn))?;
    (s.key == (space, vpn, version)).then(|| {
        s.counts
            .as_deref()
            .into_iter()
            .flatten()
            .enumerate()
            .filter(|&(_, &n)| n > 0)
            .map(|(i, &n)| ((i * 4) as u16, u32::from(n)))
            .collect()
    })
}
