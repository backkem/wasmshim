//! The engine as a host-instantiated core module: its services
//! ([`wasmshim_cpu_remote::service`]) over handles to CPUs and address spaces, and `RUN` with
//! run-time translation (the host compiles what the engine asks for). This is the optional
//! run-time translation tier; the other path links translations ahead of time into the node.

#![allow(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use alloc::rc::Rc;
use wasmshim_aarch64::Cpu;

use core::cell::{Cell, RefCell};
use wasmshim_cpu::{
    Event, GuestCpu, GuestMemory, PAGE_SIZE, PageRef, PageSource, PageSourceError, PageView,
    PagedMemory, SharedMemory, SharedPages,
};
use wasmshim_cpu_remote::{
    CARRY, abi, config, decode_context, encode_context, encode_event, encode_fault, map_error_code,
    perms_code, perms_of, run_kind, service,
};

use crate::dispatch::{Stop, Tier, dispatch};
use crate::mem::EngineMem;
use wasmshim_translate::tier::{Installed, Plan, Policy, Request, Tier as RunTier};

/// The engine's linear memory in bytes (0 off WebAssembly).
fn engine_memory() -> u64 {
    #[cfg(target_family = "wasm")]
    {
        core::arch::wasm32::memory_size(0) as u64 * 65536
    }
    #[cfg(not(target_family = "wasm"))]
    {
        0
    }
}

/// How the host's call ended.
pub enum Outcome {
    Done,
    /// A module waits in `req` for the host to compile.
    Compile,
    /// The host may release the functions `release.0` .. `release.0 + release.1` (one module
    /// the run-time tier evicted) before the call continues.
    Release,
}

/// What the run-time tier decided, waiting behind the releases it queued.
enum Pending {
    Install(u32, (u64, u64, u64), Installed),
    Compile(u32, (u64, u64, u64), Request),
}

struct RunState {
    cpu: u32,
    mem: u32,
    left: u64,
    /// The CPU's retired count when the call began (a run cut short for a page: [`service::RUN`]).
    start: u64,
}

#[derive(Default)]
struct Stats {
    calls: u64,
    declined: u64,
    regions: u64,
    killed: u64,
}

pub struct Engine {
    cpus: Vec<Option<Box<Cpu>>>,
    mems: Vec<Option<Box<EngineMem>>>,
    /// Memory objects the client holds handles to.
    shareds: Vec<Option<Rc<SharedPages>>>,
    pub input: Vec<u8>,
    pub output: Vec<u8>,
    pub values: Vec<u64>,
    run: Option<RunState>,
    /// The run-time tier and its pending request: (address space, page
    /// identity, request).
    jit: RunTier,
    compile: Option<(u32, (u64, u64, u64), Request)>,
    pub req: Vec<u8>,
    pub req_funcs: u32,
    /// Releases for the host, oldest first, then what the tier decided.
    releases: alloc::collections::VecDeque<(u32, u32)>,
    pending: Option<Pending>,
    /// The release the host is serving (`Outcome::Release`).
    pub release: (u32, u32),
    tier: Tier,
    stats: Stats,
    /// The client's page sources the address spaces and objects map, by handle.
    sources: Vec<Option<alloc::rc::Weak<LinkSource>>>,
    /// What the sources share: the page a call wanted, and the handles of dropped sources.
    links: Rc<SourceLinks>,
    /// The frames of a restore ([`service::SET_FRAMES`]), by the client's number, until it is done.
    frames: alloc::collections::BTreeMap<u64, Rc<dyn core::any::Any>>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine {
    pub fn new() -> Self {
        Self {
            cpus: Vec::new(),
            mems: Vec::new(),
            shareds: Vec::new(),
            input: Vec::new(),
            output: Vec::new(),
            values: Vec::new(),
            run: None,
            // The run-time tier's default policy (tiering is invisible to the guest: only
            // wall-clock time depends on it).
            jit: RunTier::new(Policy::default()),
            compile: None,
            req: Vec::new(),
            req_funcs: 0,
            releases: alloc::collections::VecDeque::new(),
            pending: None,
            release: (0, 0),
            tier: Tier {
                threshold: Policy::default().threshold,
                page_insns: Policy::default().page_insns,
                probe: Policy::default().probe,
                count_from: Policy::default().rent_floor(),
                ..Tier::default()
            },
            stats: Stats::default(),
            sources: Vec::new(),
            links: Rc::default(),
            frames: alloc::collections::BTreeMap::new(),
        }
    }

    fn put<T>(v: &mut Vec<Option<T>>, x: T) -> u64 {
        if let Some(i) = v.iter().position(Option::is_none) {
            v[i] = Some(x);
            i as u64
        } else {
            v.push(Some(x));
            (v.len() - 1) as u64
        }
    }

    fn mem(&mut self, id: u64) -> &mut EngineMem {
        self.mems
            .get_mut(id as usize)
            .and_then(Option::as_mut)
            .expect("no such address space")
    }

    fn shared(&self, id: u64) -> Option<Rc<SharedPages>> {
        self.shareds.get(id as usize).and_then(Option::clone)
    }

    fn cpu(&mut self, id: u64) -> &mut Cpu {
        self.cpus
            .get_mut(id as usize)
            .and_then(Option::as_mut)
            .expect("no such cpu")
    }

    /// Applies the pending register writes of a call (`mask, x0, pc, sp, tp`).
    fn apply_pending(cpu: &mut Cpu, p: &[u64]) {
        let at = |i: usize| p.get(i).copied().unwrap_or(0);
        let mask = at(0);
        if mask & 1 != 0 {
            cpu.set_syscall_result(at(1));
        }
        if mask & 2 != 0 {
            cpu.set_pc(at(2));
        }
        if mask & 4 != 0 {
            cpu.set_sp(at(3));
        }
        if mask & 8 != 0 {
            cpu.set_thread_pointer(at(4));
        }
    }

    /// Applies the writes a client held back (`input`: [`wasmshim_cpu_remote::deferred`]
    /// records). Each goes to pages a write reached since mappings last changed, so none
    /// faults: one that does, or bytes that are no records, is a broken client, and traps.
    fn apply_writes(&mut self, input_len: usize) {
        if input_len == 0 {
            return;
        }
        let input = core::mem::take(&mut self.input);
        let records = wasmshim_cpu_remote::deferred::records(&input[..input_len])
            .expect("held writes are whole records");
        for (mem, addr, data) in records {
            if let Err(f) = self.mem(mem).write(addr, data) {
                panic!("a held write faulted: {f}");
            }
        }
        self.input = input;
    }

    /// Starts a call.
    pub fn begin(&mut self, svc: u32, args: &[u64], input_len: usize) -> Outcome {
        self.stats.calls += 1;
        self.links.wanted.set(None);
        self.values.clear();
        self.output.clear();
        let at = |i: usize| args.get(i).copied().unwrap_or(0);
        match svc {
            service::NEW_MEM => {
                let id = Self::put(&mut self.mems, Box::new(EngineMem::new(PagedMemory::new())));
                self.values.push(id);
            }
            service::DUP_MEM => {
                let copy = self.mem(at(0)).fork();
                let id = Self::put(&mut self.mems, Box::new(copy));
                self.values.push(id);
            }
            service::FREE_MEM => {
                if let Some(slot) = self.mems.get_mut(at(0) as usize)
                    && let Some(m) = slot.take()
                {
                    self.stats.regions += m.stats.regions;
                    self.stats.killed += m.stats.killed;
                    // Its regions and page states are reported as it drops: given to the tier
                    // now (it releases nothing here; only its planning does).
                    drop(m);
                    crate::jit::apply_gone(&mut self.jit);
                }
            }
            service::NEW_CPU => {
                let id = Self::put(&mut self.cpus, Box::new(Cpu::new()));
                self.values.push(id);
            }
            service::DUP_CPU => {
                let cpu = self.cpu(at(0));
                Self::apply_pending(cpu, args.get(1..).unwrap_or_default());
                let copy = Box::new(cpu.clone());
                let id = Self::put(&mut self.cpus, copy);
                self.values.push(id);
            }
            service::FREE_CPU => {
                if let Some(slot) = self.cpus.get_mut(at(0) as usize) {
                    *slot = None;
                }
            }
            service::MAP_SOURCE => {
                let (id, source) = self.new_source(u64::MAX);
                let r = self
                    .mem(at(0))
                    .map_source(at(1), at(2), perms_of(at(3)), source, at(4));
                self.values.push(map_error_code(r));
                self.values.push(id);
                self.report_freed();
            }
            service::SOURCE_PUT => {
                let input = core::mem::take(&mut self.input);
                let key = (at(2) != 0).then(|| [at(3), at(4), at(5)]);
                let bytes = input
                    .get(..input_len)
                    .and_then(|b| <[u8; PAGE_SIZE as usize]>::try_from(b).ok());
                let source = self
                    .sources
                    .get(at(0) as usize)
                    .and_then(Option::as_ref)
                    .and_then(alloc::rc::Weak::upgrade);
                let taken = source
                    .as_ref()
                    .is_some_and(|s| s.put(at(1), key, at(2) == 2, bytes));
                if let Some(s) = source {
                    self.links.holding.borrow_mut().push(Rc::downgrade(&s));
                }
                self.values.push(u64::from(taken));
                self.input = input;
            }
            service::SOURCE_SETTLE => {
                for s in self.links.holding.take() {
                    if let Some(s) = s.upgrade() {
                        s.given.borrow_mut().clear();
                        s.failed.borrow_mut().clear();
                    }
                }
            }
            service::LIST => self.list(at(0), at(1), at(2)),
            service::CENSUS => {
                let mut out = core::mem::take(&mut self.output);
                let shared = self
                    .mem(at(0))
                    .census(&mut |id| out.extend_from_slice(&id.to_le_bytes()));
                self.output = out;
                self.values.push(shared.unwrap_or(0));
            }
            service::COUNTS => {
                let (leaves, leaf_bytes) = wasmshim_cpu::page_table_leaves();
                self.values.extend_from_slice(&[
                    wasmshim_cpu::private_pages(),
                    wasmshim_cpu::shared_pages(),
                    leaves,
                    leaf_bytes as u64,
                    self.links
                        .clean
                        .borrow()
                        .values()
                        .filter(|w| w.strong_count() > 0)
                        .count() as u64,
                    engine_memory(),
                ]);
            }
            service::MAP => {
                let r = self.mem(at(0)).map(at(1), at(2), perms_of(at(3)));
                self.values.push(map_error_code(r));
            }
            service::SHARED_NEW => {
                let source = (at(0) != 0).then(|| self.new_source(at(1)));
                let object = SharedPages::new(source.clone().map(|(_, s)| s as Rc<dyn PageSource>));
                let id = Self::put(&mut self.shareds, Rc::new(object));
                self.values.push(id);
                self.values.push(source.map_or(0, |(id, _)| id));
                self.report_freed();
            }
            service::SHARED_FREE => {
                if let Some(slot) = self.shareds.get_mut(at(0) as usize) {
                    *slot = None;
                }
            }
            service::SHARED_READ => {
                let mut out = core::mem::take(&mut self.output);
                out.resize(at(2) as usize, 0);
                let ok = self
                    .shared(at(0))
                    .is_some_and(|o| o.read(at(1), &mut out).is_ok());
                self.output = out;
                self.values.push(u64::from(!ok));
            }
            service::SHARED_WRITE => {
                let input = core::mem::take(&mut self.input);
                let ok = self
                    .shared(at(0))
                    .is_some_and(|o| o.write(at(1), &input[..input_len]).is_ok());
                self.input = input;
                self.values.push(u64::from(!ok));
            }
            service::SET_FRAMES => {
                let input = core::mem::take(&mut self.input);
                let mut rest = input.get(..input_len).unwrap_or_default();
                // The frames these records send are made first, then each page given its frame.
                let mut pairs = Vec::new();
                while let Some((head, tail)) = rest.split_first_chunk::<24>() {
                    let w = |i: usize| {
                        u64::from_le_bytes(head[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]))
                    };
                    rest = tail;
                    let key = if w(2) == 2 {
                        let Some((k, tail)) = rest.split_first_chunk::<24>() else {
                            break;
                        };
                        rest = tail;
                        let k = |i: usize| {
                            u64::from_le_bytes(k[i * 8..i * 8 + 8].try_into().unwrap_or([0; 8]))
                        };
                        Some([k(0), k(1), k(2)])
                    } else {
                        None
                    };
                    if w(2) != 0 {
                        let Some((page, tail)) = rest.split_first_chunk::<{ PAGE_SIZE as usize }>()
                        else {
                            break;
                        };
                        rest = tail;
                        let page = self.links.keep_clean(key, page);
                        self.frames.insert(w(1), wasmshim_cpu::new_frame(page));
                    }
                    pairs.push((w(0), w(1)));
                }
                let mem = self
                    .mems
                    .get_mut(at(0) as usize)
                    .and_then(Option::as_mut)
                    .expect("no such address space");
                let mut failed = (u64::MAX, 0);
                for (i, &(addr, number)) in pairs.iter().enumerate() {
                    let r = match self.frames.get(&number) {
                        Some(frame) => mem.set_frame(addr, &**frame),
                        None => Err(wasmshim_cpu::MapError::Unsupported),
                    };
                    if r.is_err() {
                        failed = (i as u64, map_error_code(r));
                        break;
                    }
                }
                self.input = input;
                self.values.extend_from_slice(&[failed.0, failed.1]);
            }
            service::FRAMES_DONE => self.frames.clear(),
            service::TABLE_LEAVES => {
                let mut out = core::mem::take(&mut self.output);
                for a in self.mem(at(0)).table_leaves() {
                    out.extend_from_slice(&a.to_le_bytes());
                }
                self.output = out;
            }
            service::MAKE_TABLE_LEAVES => {
                let at_list: Vec<u64> = self
                    .input
                    .get(..input_len)
                    .unwrap_or_default()
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|w| u64::from_le_bytes(*w))
                    .collect();
                let r = self.mem(at(0)).make_table_leaves(&at_list);
                self.values.push(map_error_code(r));
            }
            service::SHARED_WRITE_PAGES | service::SHARED_WRITE_UNCOUNTED => {
                let input = core::mem::take(&mut self.input);
                let records = input.get(..input_len).unwrap_or_default();
                let counted = svc == service::SHARED_WRITE_PAGES;
                let ok = self.shared(at(0)).is_some_and(|o| {
                    records.chunks(8 + PAGE_SIZE as usize).all(|r| {
                        match r.split_first_chunk::<8>() {
                            Some((_, page)) if page.len() != PAGE_SIZE as usize => false,
                            Some((offset, page)) if counted => {
                                o.write(u64::from_le_bytes(*offset), page).is_ok()
                            }
                            Some((offset, page)) => o
                                .write_uncounted(&[(u64::from_le_bytes(*offset), page)])
                                .is_ok(),
                            None => false,
                        }
                    })
                });
                self.input = input;
                self.values.push(u64::from(!ok));
            }
            service::SHARED_ZERO_FROM => {
                let ok = self
                    .shared(at(0))
                    .is_some_and(|o| o.zero_from(at(1)).is_ok());
                self.values.push(u64::from(!ok));
            }
            service::SHARED_ZERO_RANGE => {
                let ok = self
                    .shared(at(0))
                    .is_some_and(|o| o.zero_range(at(1), at(2)).is_ok());
                self.values.push(u64::from(!ok));
            }
            service::MAP_SHARED => {
                let r = match self.shared(at(4)) {
                    Some(o) => {
                        let o: Rc<dyn SharedMemory> = o;
                        self.mem(at(0))
                            .map_shared(at(1), at(2), perms_of(at(3)), o, at(5))
                    }
                    None => Err(wasmshim_cpu::MapError::Unsupported),
                };
                self.values.push(map_error_code(r));
            }
            service::UNMAP => {
                let r = self.mem(at(0)).unmap(at(1), at(2));
                self.values.push(map_error_code(r));
            }
            service::PROTECT => {
                let r = self.mem(at(0)).protect(at(1), at(2), perms_of(at(3)));
                self.values.push(map_error_code(r));
            }
            service::SET_TOP_BYTE_IGNORE => {
                let was = self.mem(at(0)).set_top_byte_ignore(at(1) != 0);
                self.values.push(u64::from(was));
            }
            service::SET_WATCH => {
                let input = core::mem::take(&mut self.input);
                let pages: Vec<(u64, wasmshim_cpu::Perms)> = input[..input_len]
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|p| {
                        let (addr, deny) = p.split_at(8);
                        let word = |b: &[u8]| u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
                        (word(addr), perms_of(word(deny)))
                    })
                    .collect();
                self.input = input;
                let ok = self.mem(at(0)).set_watch(&pages);
                self.values.push(u64::from(ok));
            }
            service::READ => {
                let mut out = core::mem::take(&mut self.output);
                out.resize(at(2) as usize, 0);
                let r = self.mem(at(0)).mem.read(at(1), &mut out);
                self.output = out;
                encode_fault(r, &mut self.values);
            }
            service::WRITE | service::POKE => {
                let input = core::mem::take(&mut self.input);
                let m = self.mem(at(0));
                let r = if svc == service::WRITE {
                    m.write(at(1), &input[..input_len])
                } else {
                    m.poke(at(1), &input[..input_len])
                };
                self.input = input;
                encode_fault(r, &mut self.values);
            }
            service::CHECK => {
                let r = self
                    .mem(at(0))
                    .check(at(1), at(2), wasmshim_cpu_remote::access_of(at(3)));
                encode_fault(r, &mut self.values);
            }
            service::PERMS => {
                let p = self.mem(at(0)).perms(at(1));
                self.values.push(p.map_or(255, perms_code));
            }
            service::READ_CSTR => {
                let r = self.mem(at(0)).mem.read_cstr(at(1), at(2) as usize);
                match r {
                    Ok(Some(s)) => {
                        self.values.extend_from_slice(&[0, 1]);
                        self.output = s;
                    }
                    Ok(None) => self.values.extend_from_slice(&[0, 0]),
                    Err(f) => encode_fault(Err(f), &mut self.values),
                }
            }
            service::ZERO => {
                let r = self.mem(at(0)).zero(at(1), at(2));
                encode_fault(r, &mut self.values);
            }
            service::CODE_EPOCH => {
                let e = self.mem(at(0)).code_epoch();
                self.values.push(e);
            }
            service::CODE_VERSION => {
                let v = self.mem(at(0)).code_version(at(1));
                self.values.push(v);
            }
            service::FETCH => {
                let r = self.mem(at(0)).fetch(at(1));
                encode_fault(r.map(|_| ()), &mut self.values);
                if let Ok(w) = r {
                    self.values.push(u64::from(w));
                }
            }
            service::GET_CONTEXT => {
                let cpu = self.cpu(at(0));
                Self::apply_pending(cpu, args.get(1..).unwrap_or_default());
                let ctx = cpu.context();
                encode_context(&ctx, &mut self.output);
            }
            service::CODE_CACHE => {
                let (pages, bytes) = wasmshim_aarch64::code_cache_pages();
                self.values.extend_from_slice(&[pages as u64, bytes as u64]);
            }
            service::TRIM => {
                wasmshim_cpu::GuestCpu::trim(self.cpu(at(0)));
            }
            service::SET_CONTEXT => {
                let ctx = decode_context(&self.input[..input_len]);
                self.cpu(at(0)).set_context(&ctx);
            }
            service::STATS => {
                let (mut regions, mut killed) = (self.stats.regions, self.stats.killed);
                for m in self.mems.iter().flatten() {
                    regions += m.stats.regions;
                    killed += m.stats.killed;
                }
                let t = &self.tier.stats;
                let s = &self.stats;
                self.values.extend_from_slice(&[
                    s.calls,
                    t.jit_calls,
                    t.interp_blocks,
                    t.compiles,
                    t.wasm_bytes,
                    s.declined,
                    t.budget_exits,
                    regions,
                    killed,
                    t.steps,
                    t.insns_jit,
                    t.insns_interp,
                    t.insns_translated,
                ]);
                let classes = crate::dispatch::step_classes();
                // (16 words fit a reply: two step classes, then the TLB fills.)
                self.values.extend_from_slice(&classes[..2]);
                self.values.push(crate::dispatch::fills());
            }
            service::INTERPRETED_PAGES => {
                if at(0) == 1 {
                    crate::dispatch::count_interpreted_pages();
                }
                let ids: alloc::collections::BTreeMap<u64, u64> = self
                    .mems
                    .iter()
                    .enumerate()
                    .filter_map(|(i, m)| Some((m.as_ref()?.space(), i as u64)))
                    .collect();
                for ((space, page), n) in crate::dispatch::interpreted_pages() {
                    let id = ids.get(&space).copied().unwrap_or(u64::MAX);
                    for w in [id, page, n] {
                        self.output.extend_from_slice(&w.to_le_bytes());
                    }
                }
            }
            service::CAUSES => {
                let killed = self.stats.killed
                    + self
                        .mems
                        .iter()
                        .flatten()
                        .map(|m| m.stats.killed)
                        .sum::<u64>();
                let t = &self.tier.stats;
                self.values.extend_from_slice(&[
                    t.exit_jumps,
                    t.jumps_absent,
                    t.jumps_absent_translated,
                    t.jumps_stale,
                    t.jumps_current,
                    t.epoch_moves,
                    crate::dispatch::fills(),
                    killed,
                    t.last_cut_translated,
                ]);
                self.values
                    .extend_from_slice(&crate::dispatch::step_classes());
            }
            service::STEP_SHAPES => {
                #[cfg(feature = "step-stats")]
                {
                    let (_, v) = crate::dispatch::step_stats();
                    for (s, n) in v.iter().take(60) {
                        self.output
                            .extend_from_slice(alloc::format!("{n:>9} {s}\n").as_bytes());
                    }
                }
            }
            service::CONFIG => match at(0) {
                config::THRESHOLD => {
                    let t = at(1).min(u64::from(u32::MAX)) as u32;
                    self.tier.threshold = t;
                    self.jit.policy.threshold = t;
                }
                // Accepted and ignored: this engine has no region size to set.
                config::REGION_BLOCKS => {}
                config::MAX_FUNCS => {
                    self.jit.policy.max_funcs = at(1).min(u64::from(u32::MAX)) as u32;
                }
                config::MAX_RECORDS => {
                    self.jit.policy.max_records = at(1).min(u64::from(u32::MAX)) as u32;
                }
                config::WARM => self.jit.policy.warm = at(1).min(u64::from(u32::MAX)) as u32,
                config::RETRANSLATIONS => {
                    self.jit.policy.retranslations = at(1).min(u64::from(u8::MAX)) as u8;
                }
                config::PAGE_INSNS => {
                    let n = at(1).min(u64::from(u32::MAX)) as u32;
                    self.jit.policy.page_insns = n;
                    self.tier.page_insns = n;
                }
                config::INCREMENTAL => self.jit.policy.incremental = at(1) != 0,
                config::BUDGET => self.jit.policy.budget = at(1).min(u64::from(u32::MAX)) as u32,
                config::RENT => {
                    self.jit.policy.rent = at(1).min(u64::from(u32::MAX)) as u32;
                    self.tier.count_from = self.jit.policy.rent_floor();
                }
                config::RENT_BASE => {
                    self.jit.policy.rent_base = at(1).min(u64::from(u32::MAX)) as u32;
                    self.tier.count_from = self.jit.policy.rent_floor();
                }
                config::PROBE => {
                    self.jit.policy.probe = at(1) != 0;
                    self.tier.probe = at(1) != 0;
                }
                _ => {}
            },
            service::TIER_STATS => {
                let s = &self.jit.stats;
                let r = self.jit.records();
                self.values.extend_from_slice(&[
                    s.hot,
                    s.compiled,
                    s.cache_hits,
                    s.declined,
                    s.refused,
                    s.funcs,
                    s.wasm_bytes,
                    r.pages as u64,
                    r.translations as u64,
                    r.entries as u64,
                    s.evicted,
                    s.release_errors,
                    r.funcs,
                    r.idle as u64,
                    // (A reply holds 16 words.)
                    s.insns,
                    s.retranslated,
                ]);
            }
            service::WRITES => self.apply_writes(input_len),
            service::RUN => {
                self.apply_writes(input_len);
                let cpu = self.cpu(at(0));
                Self::apply_pending(cpu, args.get(4..).unwrap_or_default());
                cpu.set_virtual_time(at(3));
                let start = cpu.retired();
                self.run = Some(RunState {
                    cpu: at(0) as u32,
                    mem: at(1) as u32,
                    left: at(2),
                    start,
                });
                // Validate the handles before the dispatcher takes raw pointers.
                let _ = self.mem(at(1));
                return self.dispatch();
            }
            service::VERSION => self.values.push(abi::VERSION),
            _ => self
                .values
                .extend_from_slice(&[abi::UNKNOWN, u64::from(svc)]),
        }
        // A call that wanted a page its source has not given: the client gives it and calls again.
        if let Some((source, index)) = self.links.wanted.take() {
            self.values.clear();
            self.values.extend_from_slice(&[abi::WANTED, source, index]);
            self.output.clear();
        }
        Outcome::Done
    }

    /// Continues a call after a compile request (`slot`: where the host installed it).
    pub fn resume(&mut self, slot: u32) -> Outcome {
        if let Some((mem, (_, page, version), req)) = self.compile.take() {
            let first = (slot != abi::SLOT_DECLINED).then_some(slot);
            match self.jit.compiled(req, first) {
                Some(installed) => self.install(mem, page, version, &installed),
                None => self.stats.declined += 1,
            }
        }
        self.continue_run()
    }

    /// Continues a call after a release (`ok`: the host took the range back).
    pub fn released(&mut self, ok: bool) -> Outcome {
        if !ok {
            self.jit.release_failed();
        }
        if let Some(o) = self.proceed() {
            return o;
        }
        self.continue_run()
    }

    fn continue_run(&mut self) -> Outcome {
        if self.run.is_some() {
            self.dispatch()
        } else {
            Outcome::Done
        }
    }

    fn install(&mut self, mem: u32, page: u64, version: u64, installed: &Installed) {
        let regions =
            self.mem(u64::from(mem))
                .install_page(page, version, &installed.entries, installed.id);
        self.jit.installed(installed.id, regions);
    }

    /// The next step of what the tier decided: a release for the host, then the install or
    /// the compile request. `None` when the run continues.
    fn proceed(&mut self) -> Option<Outcome> {
        if let Some(r) = self.releases.pop_front() {
            debug_assert!(
                !crate::dispatch::in_translated(),
                "releases happen only between blocks"
            );
            self.release = r;
            return Some(Outcome::Release);
        }
        match self.pending.take()? {
            Pending::Install(mem, (_, page, version), installed) => {
                self.install(mem, page, version, &installed);
                None
            }
            Pending::Compile(mem, id, req) => {
                self.req = req.module.bytes.clone();
                self.req_funcs = req.module.funcs;
                let s = &mut self.tier.stats;
                s.compiles += 1;
                s.wasm_bytes += self.req.len() as u64;
                s.insns_translated += req.module.insns as u64;
                self.compile = Some((mem, id, req));
                Some(Outcome::Compile)
            }
        }
    }
    /// `RUN`: the shared dispatcher, until an event or a compile request, with the address
    /// space's top-byte ignore on while it runs (`wasmshim_aarch64::ignoring_top_byte`).
    fn dispatch(&mut self) -> Outcome {
        let mem_id = self.run.as_ref().expect("a run in progress").mem;
        let was = self.mem(u64::from(mem_id)).set_top_byte_ignore(true);
        let outcome = self.dispatch_tbi();
        if !was {
            self.mem(u64::from(mem_id)).set_top_byte_ignore(false);
        }
        outcome
    }

    fn dispatch_tbi(&mut self) -> Outcome {
        let (cpu_id, mem_id, mut left) = {
            let r = self.run.as_ref().expect("a run in progress");
            (r.cpu, r.mem, r.left)
        };
        let cpu: *mut Cpu = &mut **self.cpus[cpu_id as usize].as_mut().expect("cpu");
        let mem: *mut EngineMem = &mut **self.mems[mem_id as usize].as_mut().expect("mem");
        let front = wasmshim_aarch64_translate::FrontHalf::default();
        loop {
            // SAFETY: both point into boxes owned by `self` that nothing frees during the call.
            match unsafe { dispatch(cpu, mem, &mut left, &mut self.tier) } {
                Stop::Event(event) => {
                    self.finish(cpu, event);
                    return Outcome::Done;
                }
                Stop::Probe(pc) => {
                    // SAFETY: as below.
                    let m = unsafe { &mut *mem };
                    crate::jit::apply_gone(&mut self.jit);
                    let found = m
                        .tier_page(pc)
                        .and_then(|(id, bytes)| Some((id, self.jit.probe(id, &bytes)?)));
                    if let Some((id, installed)) = found {
                        crate::jit::install(&mut self.jit, m, id, &installed);
                    }
                }
                Stop::Hot(pc) => {
                    // SAFETY: as above; the dispatcher holds no reference any more.
                    let m = unsafe { &mut *mem };
                    // Between blocks: what address spaces dropped reaches the tier, which may
                    // evict (releases first, then its decision).
                    crate::jit::apply_gone(&mut self.jit);
                    if !self
                        .jit
                        .admits(self.tier.stats.insns_jit + self.tier.stats.insns_interp)
                    {
                        m.uncount(pc);
                        continue;
                    }
                    if !self.jit.affords(u64::from(m.page_heat(pc))) {
                        continue;
                    }
                    let Some((id, bytes, warm)) = m.hot_page(pc) else {
                        continue;
                    };
                    let off = (pc & 0xfff) as u16;
                    self.pending = match self.jit.plan(&front, id, &bytes, off, &warm) {
                        Plan::None => {
                            if self.jit.take_deferred() {
                                m.uncount(pc);
                            }
                            None
                        }
                        Plan::Install(i) => {
                            m.page_translated(pc);
                            Some(Pending::Install(mem_id, id, i))
                        }
                        Plan::Compile(req) => {
                            m.page_translated(pc);
                            Some(Pending::Compile(mem_id, id, req))
                        }
                    };
                    self.releases.extend(self.jit.take_releases());
                    if let Some(o) = self.proceed() {
                        if let Some(r) = self.run.as_mut() {
                            r.left = left;
                        }
                        return o;
                    }
                }
            }
        }
    }

    /// A source for pages the client gives on demand (`limit`: zeros from that page on), and
    /// its handle.
    fn new_source(&mut self, limit: u64) -> (u64, Rc<LinkSource>) {
        let source = Rc::new(LinkSource {
            id: Cell::new(0),
            limit,
            given: RefCell::default(),
            failed: RefCell::default(),
            links: self.links.clone(),
        });
        let id = Self::put(&mut self.sources, Rc::downgrade(&source));
        source.id.set(id);
        (id, source)
    }

    /// Appends to the output the handles of the sources dropped since the last report (each a
    /// little-endian `u64`), and frees them for reuse.
    fn report_freed(&mut self) {
        let freed = core::mem::take(&mut *self.links.freed.borrow_mut());
        for id in freed {
            if let Some(slot) = self.sources.get_mut(id as usize) {
                *slot = None;
            }
            self.output.extend_from_slice(&id.to_le_bytes());
        }
    }

    /// `LIST`: the mapped pages of `[start, end)`, as records in the output, until
    /// [`LIST_BYTES`]; the first value is where the next call goes on from (`end`: done).
    fn list(&mut self, mem: u64, start: u64, end: u64) {
        let ids: alloc::collections::BTreeMap<usize, u64> = self
            .sources
            .iter()
            .enumerate()
            .filter_map(|(i, s)| Some((s.as_ref()?.as_ptr().cast::<u8>() as usize, i as u64)))
            .collect();
        let mut out = core::mem::take(&mut self.output);
        let mut next = end;
        let r = self
            .mem(mem)
            .for_each_mapped_in(start, end, &mut |addr, n, perms, view| {
                if next != end {
                    return;
                }
                if out.len() >= LIST_BYTES {
                    next = addr;
                    return;
                }
                let (kind, x, y, bytes) = match view {
                    PageView::Zero => (0, 0, 0, None),
                    PageView::Data(d, frame) => (1, frame, 0, Some(d)),
                    PageView::Source(s, index) => {
                        let id = ids.get(&(Rc::as_ptr(s).cast::<u8>() as usize)).copied();
                        (2, id.unwrap_or(u64::MAX), index, None)
                    }
                    PageView::Shared(index) => (3, index, 0, None),
                };
                for w in [addr, n, perms_code(perms), kind, x, y] {
                    out.extend_from_slice(&w.to_le_bytes());
                }
                if let Some(d) = bytes {
                    out.extend_from_slice(d);
                }
            });
        self.output = out;
        self.values.push(next);
        self.values.push(u64::from(r.is_err()));
    }

    /// A run's output at a system call: guest memory at `addr` ([`service::RUN`]).
    fn carry(&mut self, mem: u64, addr: u64) {
        let len = (PAGE_SIZE - addr % PAGE_SIZE).min(CARRY);
        let mut out = core::mem::take(&mut self.output);
        out.clear();
        out.resize(len as usize, 0);
        if self.mem(mem).mem.read(addr, &mut out).is_err() {
            out.clear();
        }
        self.output = out;
    }

    fn finish(&mut self, cpu: *mut Cpu, event: Event) {
        let run = self.run.take();
        let mem = run.as_ref().map(|r| r.mem);
        // A memory fault on a page its source has not given: the client gives it and runs on.
        if let (Event::Fault(wasmshim_cpu::Fault::Memory { .. }), Some((source, index))) =
            (&event, self.links.wanted.take())
        {
            // SAFETY: as below.
            let cpu = unsafe { &mut *cpu };
            self.values.clear();
            self.values.extend_from_slice(&[
                run_kind::WANTED,
                cpu.retired(),
                cpu.pc(),
                cpu.sp(),
                cpu.thread_pointer(),
                source,
                index,
                run.map_or(0, |r| r.start),
            ]);
            return;
        }
        if let (Event::Syscall(f), Some(mem)) = (&event, mem) {
            self.carry(u64::from(mem), f.args[1]);
        }
        // SAFETY: as in `dispatch`; no translated call is in progress any more.
        let cpu = unsafe { &mut *cpu };
        cpu.clear_monitor();
        self.values.clear();
        self.values.extend_from_slice(&[
            0,
            cpu.retired(),
            cpu.pc(),
            cpu.sp(),
            cpu.thread_pointer(),
        ]);
        let mut payload = Vec::new();
        self.values[0] = encode_event(&event, &mut payload);
        self.values.extend_from_slice(&payload);
    }
}

/// Bytes of records a `LIST` call answers at most (it may pass them by one record).
const LIST_BYTES: usize = 1 << 20;

/// What the client's page sources share with the engine.
#[derive(Default)]
struct SourceLinks {
    /// The page a call asked a source for and the source did not have: `(source, index)`.
    wanted: Cell<Option<(u64, u64)>>,
    /// Sources dropped since they were last reported.
    freed: RefCell<Vec<u64>>,
    /// Sources holding pages or failures given since the last settle.
    holding: RefCell<Vec<alloc::rc::Weak<LinkSource>>>,
    /// Pages given with a key ([`PageSource::key`]) that some address space holds: a page
    /// wanted again under its key is this one, as the client's sources share it.
    clean:
        RefCell<alloc::collections::BTreeMap<[u64; 3], alloc::rc::Weak<[u8; PAGE_SIZE as usize]>>>,
}

/// A page source whose pages the client holds ([`service::MAP_SOURCE`]): a page it has given
/// ([`service::SOURCE_PUT`]) is handed out until the call that wanted it is settled
/// ([`service::SOURCE_SETTLE`]; whoever took it keeps it); one it has not is
/// asked for ([`abi::WANTED`]) and fails, which faults the access that wanted it: the client gives
/// it and makes the call again.
struct LinkSource {
    id: Cell<u64>,
    /// Pages from here on read as zeros.
    limit: u64,
    given: RefCell<alloc::collections::BTreeMap<u64, Given>>,
    /// Pages the client's source failed to give, until the call is settled.
    failed: RefCell<alloc::collections::BTreeSet<u64>>,
    links: Rc<SourceLinks>,
}

impl SourceLinks {
    /// The page held under `key` if an address space holds one, else `page`, kept under `key`
    /// from now on (with no key: `page`).
    fn keep_clean(&self, key: Option<[u64; 3]>, page: &[u8; PAGE_SIZE as usize]) -> PageRef {
        let mut clean = self.clean.borrow_mut();
        if let Some(p) = key.and_then(|k| clean.get(&k)?.upgrade()) {
            return p;
        }
        let p: PageRef = Rc::new(*page);
        if let Some(k) = key {
            clean.insert(k, Rc::downgrade(&p));
            if clean.len().is_multiple_of(4096) {
                clean.retain(|_, w| w.strong_count() > 0);
            }
        }
        p
    }
}

impl LinkSource {
    /// The client's answer for page `index`: with `probe`, only its key, to take the page held
    /// under it (`false`: none is, send the bytes); else its bytes (kept under its key if it has
    /// one), or `None` if its source failed.
    fn put(
        &self,
        index: u64,
        key: Option<[u64; 3]>,
        probe: bool,
        page: Option<[u8; PAGE_SIZE as usize]>,
    ) -> bool {
        let clean = self.links.clean.borrow_mut();
        if probe {
            let held = key.and_then(|k| clean.get(&k)?.upgrade());
            let found = held.is_some();
            if let Some(p) = held {
                self.given.borrow_mut().insert(index, Given::new(p));
            }
            return found;
        }
        let Some(p) = page else {
            self.failed.borrow_mut().insert(index);
            return true;
        };
        drop(clean);
        let p = self.links.keep_clean(key, &p);
        self.given.borrow_mut().insert(index, Given::new(p));
        true
    }
}

/// A page the client gave, until the call is settled. The engine holds no reference to it
/// once it is handed out, so whoever takes it counts it as theirs alone ([`wasmshim_cpu::private_pages`]
/// counts a page filled with no other holder); it hands out the same page again while one
/// is held, else the same bytes in a new one.
struct Given {
    fresh: Option<PageRef>,
    held: alloc::rc::Weak<[u8; PAGE_SIZE as usize]>,
    bytes: alloc::boxed::Box<[u8; PAGE_SIZE as usize]>,
}

impl Given {
    fn new(page: PageRef) -> Self {
        Self {
            held: Rc::downgrade(&page),
            bytes: alloc::boxed::Box::new(*page),
            fresh: Some(page),
        }
    }

    fn take(&mut self) -> PageRef {
        if let Some(p) = self.fresh.take().or_else(|| self.held.upgrade()) {
            return p;
        }
        let p: PageRef = Rc::new(*self.bytes);
        self.held = Rc::downgrade(&p);
        p
    }
}

impl PageSource for LinkSource {
    fn page(&self, index: u64) -> Result<PageRef, PageSourceError> {
        if index >= self.limit {
            return Ok(Rc::new([0; PAGE_SIZE as usize]));
        }
        // Given pages and failures hold until the client settles the call that wanted them
        // ([`service::SOURCE_SETTLE`]): a call made again may read a page more than once.
        if let Some(g) = self.given.borrow_mut().get_mut(&index) {
            return Ok(g.take());
        }
        if !self.failed.borrow().contains(&index) {
            self.links.wanted.set(Some((self.id.get(), index)));
        }
        Err(PageSourceError)
    }
}

impl Drop for LinkSource {
    fn drop(&mut self) {
        self.links.freed.borrow_mut().push(self.id.get());
    }
}
