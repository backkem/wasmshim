//! The run-time translation tier in-process: what ahead-of-time
//! translation did not cover is translated while the guest runs (`wasmshim_translate::tier`) and
//! instantiated by the host through an [`Instantiate`] capability: `translate:jit`
//! for a `wasmshim-linux-node` built with its `jit` feature. Without one the engine never counts
//! blocks and runs the interpreter alone.
//!
//! The tier is invisible: a page's run-time translation is the code an ahead-of-time build of
//! the same page and entries would link, so retired instructions, stops and every guest-visible
//! effect are those of the interpreter. Only wall time changes.
//!
//! **Reclaiming.** Address spaces report what they drop ([`Gone`]: a run-time region killed or
//! superseded, an address space gone) wherever that happens; the reports wait in a queue that
//! the tier takes only from the dispatcher, before it plans (`hot`, and the hosted engine's
//! `remote`). That is also the only place the tier gives functions back to the host, so a
//! release never happens while translated code is on the stack (`dispatch::in_translated`).

#![allow(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use wasmshim_translate::tier::Tier;
pub use wasmshim_translate::tier::{Instantiate, Policy, Records, Stats};

use crate::mem::EngineMem;
use crate::state::instance_state;

struct Jit {
    tier: Tier,
    host: Box<dyn Instantiate>,
    front: wasmshim_aarch64_translate::FrontHalf,
}

instance_state! {
    /// The tier of this engine instance (one machine per instance).
    fn jit_cell() -> *mut Option<Jit> = None;
}

/// What an address space dropped, for the run-time tier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gone {
    /// One installed region of this translation (its code changed, it was superseded, or its
    /// address space went).
    Region(u32),
    /// This address space (its tag, `EngineMem::hot_page`).
    Space(u64),
    /// The code of the page at this address of this address space changed: the tier's states
    /// of it are dead.
    Page(u64, u64),
}

instance_state! {
    /// Reports not yet given to the tier.
    fn gone_cell() -> *mut Vec<Gone> = Vec::new();
}

/// Queues a report for the tier (taken by [`take_gone`] at the dispatcher).
pub(crate) fn note(g: Gone) {
    // SAFETY: one thread reaches the cell (`state`), and nothing holds a reference into it
    // across this push.
    unsafe { (*gone_cell()).push(g) }
}

/// The reports queued so far; the queue is left empty.
pub fn take_gone() -> Vec<Gone> {
    // SAFETY: as in `note`.
    unsafe { core::mem::take(&mut *gone_cell()) }
}

/// Gives queued reports to `tier`.
pub fn apply_gone(tier: &mut Tier) {
    for g in take_gone() {
        match g {
            Gone::Region(id) => tier.unused(id),
            Gone::Space(space) => tier.space_gone(space),
            Gone::Page(space, page) => tier.page_changed(space, page),
        }
    }
}

fn jit() -> Option<&'static mut Jit> {
    // SAFETY: one thread reaches the cell (`state`); the engine never holds this across a call
    // that could re-enter it (translated code calls only `jit_step`/`jit_fill`, which do not
    // touch the tier).
    unsafe { (*jit_cell()).as_mut() }
}

/// Turns the run-time tier on, with `host` instantiating its modules.
pub fn enable(host: Box<dyn Instantiate>, policy: Policy) {
    // SAFETY: as in `jit`.
    unsafe {
        *jit_cell() = Some(Jit {
            tier: Tier::new(policy),
            host,
            front: wasmshim_aarch64_translate::FrontHalf::default(),
        });
    }
}

/// The tier's statistics, if it is on.
pub fn stats() -> Option<Stats> {
    jit().map(|j| j.tier.stats)
}

/// What the tier holds, if it is on.
pub fn records() -> Option<Records> {
    jit().map(|j| j.tier.records())
}

/// Sets the dispatcher's side of the policy on `tier`: the threshold (`0` when the tier is
/// off), the page trigger and the probes.
pub(crate) fn arm(tier: &mut crate::dispatch::Tier) {
    let p = jit().map(|j| j.tier.policy);
    tier.threshold = p.map_or(0, |p| p.threshold);
    tier.page_insns = p.map_or(0, |p| p.page_insns);
    tier.probe = p.is_some_and(|p| p.probe);
    tier.count_from = p.map_or(0, |p| p.rent_floor());
}

/// The block at `pc` of `mem` is hot: translate its page (or take it from the cache) and install
/// what the host instantiated. `retired`: the instructions the machine retired so far. Called
/// by the dispatcher's caller between runs of translated code, never from inside one: the one
/// place the tier releases functions.
pub(crate) fn hot(mem: &mut EngineMem, pc: u64, retired: u64) {
    debug_assert!(
        !crate::dispatch::in_translated(),
        "the tier runs only between blocks"
    );
    let Some(j) = jit() else { return };
    apply_gone(&mut j.tier);
    if !j.tier.admits(retired) {
        mem.uncount(pc);
        return;
    }
    if !j.tier.affords(u64::from(mem.page_heat(pc))) {
        return;
    }
    let Some((id, bytes, warm)) = mem.hot_page(pc) else {
        return;
    };
    let off = (pc & 0xfff) as u16;
    #[cfg(feature = "model")]
    let compiled = j.tier.stats.compiled;
    if let Some(installed) = j.tier.hot(&j.front, &mut *j.host, id, &bytes, off, &warm) {
        #[cfg(feature = "model")]
        if j.tier.stats.compiled > compiled
            && let Some(entries) = j.tier.entries(installed.id)
        {
            crate::model::compiled(&bytes, entries);
        }
        install(&mut j.tier, mem, id, &installed);
        mem.page_translated(pc);
    } else if j.tier.take_deferred() {
        // Put off: the block counts from zero and is reported again when it is hot again.
        mem.uncount(pc);
    }
}

/// The first block of `pc`'s page version in `mem` is about to run interpreted: install a
/// cached translation of the same content, if the tier has one (`Policy::probe`).
pub(crate) fn probe(mem: &mut EngineMem, pc: u64) {
    let Some(j) = jit() else { return };
    apply_gone(&mut j.tier);
    let Some((id, bytes)) = mem.tier_page(pc) else {
        return;
    };
    let installed = j.tier.probe(id, &bytes);
    drop(bytes);
    if let Some(installed) = installed {
        install(&mut j.tier, mem, id, &installed);
    }
}

/// Installs `installed` for page version `id` of `mem` and tells the tier.
pub(crate) fn install(
    tier: &mut Tier,
    mem: &mut EngineMem,
    id: (u64, u64, u64),
    installed: &wasmshim_translate::tier::Installed,
) {
    let regions = mem.install_page(id.1, id.2, &installed.entries, installed.id);
    tier.installed(installed.id, regions);
    #[cfg(feature = "model")]
    if regions > 0
        && let Some(entries) = tier.entries(installed.id)
    {
        crate::model::cover(id, entries);
    }
}
