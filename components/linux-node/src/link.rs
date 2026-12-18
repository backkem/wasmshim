//! The engine in the host (feature `engine-link`): guest code runs in the two-tier engine as a
//! core module the host runs beside this component, driven through `wasmshim:engine/link`
//! (crates/guest-cpu-remote/wit), so the host can compile what the engine's run-time tier
//! translates, which it cannot do against this component's own memory. The node carries the
//! engine's module (built with the same ahead-of-time translations, `cargo xtask build
//! --engine-link`) and hands it to the host once; CPUs, address spaces and memory objects are
//! `wasmshim_cpu_remote`'s clients of it. Nothing a guest observes depends on where the engine
//! runs: it retires the same instructions as the in-node engines.

#![allow(unsafe_code)] // generated bindings

wit_bindgen::generate!({ world: "wasmshim:engine/client", path: "../../crates/guest-cpu-remote/wit" });

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use wasmshim::engine::link;
use wasmshim_cpu::{GuestCpu, GuestMemory, PageSource, PageSourceError, SharedMemory};
use wasmshim_cpu_remote::{Link, Remote, Reply, config};
use wasmshim_kernel::{Frontend, MemoryCounts};

/// The engine's core module (`build.rs`: what `$WASMSHIM_ENGINE_MODULE` names, or nothing).
static MODULE: &[u8] = include_bytes!(env!("WASMSHIM_ENGINE_MODULE_FILE"));

thread_local! {
    /// Calls through the link so far (`--stats-every`'s `link:` line).
    static CALLS: Cell<u64> = const { Cell::new(0) };
    /// The engine, opened at the first use.
    static REMOTE: RefCell<Option<Remote<WitLink>>> = const { RefCell::new(None) };
}

/// `wasmshim:engine/link` as a [`Link`].
pub struct WitLink;

impl Link for WitLink {
    fn call(&mut self, service: u32, args: &[u64], input: &[u8], reply: &mut Reply) {
        CALLS.with(|c| c.set(c.get() + 1));
        let (values, output) = link::call(service, args, input);
        reply.values = values;
        reply.output = output;
    }
}

/// Calls through the link so far.
pub fn calls() -> u64 {
    CALLS.with(Cell::get)
}

/// The engine: opened from the module this build carries at the first call, the same one after.
pub fn remote() -> Result<Remote<WitLink>, String> {
    REMOTE.with(|slot| {
        let mut slot = slot.borrow_mut();
        if let Some(r) = &*slot {
            return Ok(r.clone());
        }
        if MODULE.is_empty() {
            return Err(
                "--engine link: this node carries no engine module (build it with `cargo xtask build --engine-link`)"
                    .into(),
            );
        }
        link::open(MODULE).map_err(|e| format!("--engine link: the host cannot run the engine: {e}"))?;
        let r = Remote::new(WitLink);
        r.check_version()
            .map_err(|e| format!("--engine link: the node's engine module does not fit it: {e}"))?;
        *slot = Some(r.clone());
        Ok(r)
    })
}

/// The tag [`Remote::interpreted_pages`] gives the address space `mem`, if it is this engine's.
pub fn space_of(mem: &dyn wasmshim_cpu::GuestMemory) -> Option<u64> {
    mem.as_any()?
        .downcast_ref::<wasmshim_cpu_remote::RemoteMemory<WitLink>>()
        .map(wasmshim_cpu_remote::RemoteMemory::id)
}

/// Sets the engine's run-time tier as the in-node engine's would be (`--jit-threshold`,
/// `--jit-max-records`, `--jit-max-funcs`, `--jit-policy`): `Some(0)` or a policy with no
/// trigger turns it off.
pub fn configure(
    r: &Remote<WitLink>,
    threshold: Option<u32>,
    max_records: u32,
    max_funcs: u32,
    policy: wasmshim_aarch64_engine::jit::Policy,
) {
    let policy = wasmshim_aarch64_engine::jit::Policy {
        threshold: threshold.unwrap_or(policy.threshold),
        ..policy
    };
    let off = threshold == Some(0) || !policy.on();
    let threshold = if off { 0 } else { policy.threshold };
    let set = |key, value: u64| r.configure(key, value);
    set(config::THRESHOLD, u64::from(threshold));
    set(
        config::PAGE_INSNS,
        if off { 0 } else { u64::from(policy.page_insns) },
    );
    set(config::MAX_RECORDS, u64::from(max_records));
    set(config::MAX_FUNCS, u64::from(max_funcs));
    set(config::WARM, u64::from(policy.warm));
    set(config::RETRANSLATIONS, u64::from(policy.retranslations));
    set(config::INCREMENTAL, u64::from(policy.incremental));
    set(config::BUDGET, u64::from(policy.budget));
    set(config::PROBE, u64::from(policy.probe));
    set(config::RENT_BASE, u64::from(policy.rent_base));
    set(config::RENT, u64::from(policy.rent));
}

/// The two-tier engine in the host.
pub struct LinkFrontend {
    remote: Remote<WitLink>,
}

impl LinkFrontend {
    /// Over the engine [`remote`] opened.
    pub fn new(remote: Remote<WitLink>) -> Self {
        Self { remote }
    }
}

impl Frontend for LinkFrontend {
    fn new_cpu(&self) -> Box<dyn GuestCpu> {
        Box::new(self.remote.new_cpu())
    }

    fn new_memory(&self) -> Box<dyn GuestMemory> {
        Box::new(self.remote.new_memory())
    }

    fn new_shared_memory(
        &self,
        source: Option<(Rc<dyn PageSource>, u64)>,
    ) -> Result<Rc<dyn SharedMemory>, PageSourceError> {
        Ok(Rc::new(self.remote.new_shared(source)?))
    }

    /// `stat:engine`: the engine's counters (`service::STATS`, `service::TIER_STATS`), the
    /// dispatcher's by cause (`service::CAUSES`, named as the node's own engine names them) and
    /// the link's calls.
    fn counters(&self) -> Vec<(&'static str, u64)> {
        let s = self.remote.stats();
        let at = |i: usize| s.get(i).copied().unwrap_or(0);
        let t = self.remote.tier_stats();
        let tier = |i: usize| t.get(i).copied().unwrap_or(0);
        let c = self.remote.causes();
        let cause = |i: usize| c.get(i).copied().unwrap_or(0);
        vec![
            ("insns-translated", at(10)),
            ("insns-interpreted", at(11)),
            ("region-calls", at(1)),
            ("steps", at(9)),
            ("interpreted-blocks", at(2)),
            ("budget-exits", at(6)),
            // Returns to the dispatcher to continue elsewhere, by the target's chain entry; of
            // the absent ones, those whose target has a translation (the rest: a branch target
            // no translation covers, run interpreted).
            ("exit-jumps", cause(0)),
            ("exit-jumps-absent", cause(1)),
            ("exit-jumps-absent-translated", cause(2)),
            ("exit-jumps-stale", cause(3)),
            ("exit-jumps-current", cause(4)),
            ("epoch-moves", cause(5)),
            // Translated code's misses in the software TLB (`jit_fill`).
            ("tlb-fills", cause(6)),
            // Translations dropped, most because their page's code version moved.
            ("regions-dropped", cause(7)),
            ("last-cut-translated", cause(8)),
            // Steps by class (with the engine's step statistics; zeros without): memory
            // operations translated code takes inline (TLB misses, page crossings), SIMD and FP,
            // SIMD memory, exclusives and atomics, system, other.
            ("steps-memory", cause(9)),
            ("steps-simd", cause(10)),
            ("steps-simd-memory", cause(11)),
            ("steps-atomic", cause(12)),
            ("steps-system", cause(13)),
            ("steps-other", cause(14)),
            ("tier-hot", tier(0)),
            ("tier-compiled", tier(1)),
            ("tier-cache-hits", tier(2)),
            ("tier-declined", tier(3)),
            ("tier-refused", tier(4)),
            ("tier-evicted", tier(10)),
            ("tier-retranslations", tier(15)),
            ("tier-wasm-bytes", tier(6)),
            ("tier-insns", tier(14)),
            ("link-calls", calls()),
            ("link-held-writes", self.remote.held_writes()),
            ("link-carried-reads", self.remote.carried_reads()),
            ("link-pages-given", self.remote.pages_given().0),
            ("link-pages-shared", self.remote.pages_given().1),
            // Memory, in MiB, each the most it has held (a linear memory only grows): the
            // engine's (of its 4 GiB) and the node's own.
            ("engine-memory-mib", self.remote.engine_memory() >> 20),
            ("node-memory-mib", crate::component::node_memory() >> 20),
        ]
    }

    /// A save, not yet: it is refused in words. A restore is made in the engine: its frames
    /// ([`Frontend::new_frame`]), pages and page-table leaves go over the link in bulk.
    fn checkpoints(&self) -> bool {
        false
    }

    /// A frame the engine holds once an address space is given it ([`Remote::new_frame`]).
    fn new_frame(
        &self,
        page: wasmshim_cpu::PageRef,
        key: Option<[u64; 3]>,
    ) -> Rc<dyn std::any::Any> {
        self.remote.new_frame(page, key)
    }

    /// The engine's counts ([`wasmshim_cpu_remote::service::COUNTS`]): the guest's pages are there.
    fn memory_counts(&self) -> MemoryCounts {
        let (private_pages, object_pages, page_table_leaves, leaf_bytes) =
            self.remote.memory_counts();
        MemoryCounts {
            private_pages,
            object_pages,
            page_table_leaves,
            leaf_bytes,
            clean_pages: Some(self.remote.clean_pages()),
        }
    }
}
