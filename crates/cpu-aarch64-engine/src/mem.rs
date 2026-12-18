//! An address space inside the engine: guest pages, the software TLB that translated code
//! uses, the translations of its code, and the execution counters that decide what to
//! translate.

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use alloc::rc::Rc;
use wasmshim_aarch64_translate::abi::TLB_ENTRIES;
use wasmshim_cpu::{
    Access, GuestMemory, MapError, MemFault, PAGE_SIZE, PageSource, PagedMemory, Perms,
    SharedMemory, TAG_MASK, untagged,
};

const PAGE_MASK: u64 = PAGE_SIZE - 1;
/// Most pages a write keeps the read entries of ([`EngineMem::after_write`]).
const REFRESH_PAGES: u64 = 64;
const TLB: usize = TLB_ENTRIES as usize;
/// Direct-mapped execution counters.
const COUNTERS: usize = 1 << 14;
/// Direct-mapped per-page instruction counters.
const PAGE_COUNTERS: usize = 1 << 10;
/// Direct-mapped per-page entry bitmaps (`EngineMem::page_run`).
const ENTRY_PAGES: usize = 1 << 8;
/// A slot of `EngineMem::page_entries`: page number, its code version, how it runs.
type EntrySlot = (u64, u64, Option<Option<Box<[u64; 16]>>>);
/// Direct-mapped translation lookup in front of the map.
const FAST: usize = 1 << 12;

/// One TLB entry (layout: [`wasmshim_aarch64_translate::abi`]).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlbEntry {
    tag: u64,
    addend: u32,
    _pad: u32,
}

const EMPTY: TlbEntry = TlbEntry {
    tag: u64::MAX,
    addend: 0,
    _pad: 0,
};

/// Where a pc's translation is.
#[derive(Clone, Copy)]
struct Tr {
    slot: u32,
    idx: u32,
    region: u32,
}

/// One chain table entry (layout: `wasmshim_aarch64_translate::abi::CHAIN_ENTRY_SIZE`).
#[repr(C)]
#[derive(Clone, Copy)]
struct ChainEntry {
    pc: u64,
    slot: u32,
    block: u32,
    epoch: u64,
}

const CHAIN_EMPTY: ChainEntry = ChainEntry {
    pc: u64::MAX,
    slot: 0,
    block: 0,
    epoch: u64::MAX,
};

const CHAIN: u64 = wasmshim_aarch64_translate::abi::CHAIN_ENTRIES;
const WAYS: u64 = wasmshim_aarch64_translate::abi::CHAIN_WAYS;

/// Pages that may have chain entries: one bit per page number modulo this many (a shared bit
/// only costs a scan).
const CHAIN_PAGE_BITS: u64 = 1 << 16;

fn chain_page_bit(vpn: u64) -> (usize, u64) {
    let i = vpn & (CHAIN_PAGE_BITS - 1);
    ((i / 64) as usize, 1 << (i % 64))
}

/// The first entry of `pc`'s chain set (its [`WAYS`] entries follow).
fn chain_index(pc: u64) -> usize {
    (((pc >> 2) & (CHAIN - 1)) * WAYS) as usize
}

/// "No translation" (negative cache entry).
const NONE: Tr = Tr {
    slot: u32::MAX,
    idx: 0,
    region: 0,
};

struct RegionRec {
    version: u64,
    checked: u32,
    pcs: Vec<u64>,
    /// The page it translates (`page_regions`).
    vpn: u64,
    /// The run-time tier's translation it belongs to, or [`AOT`].
    translation: u32,
    /// Entries of `map` that point at it: a region whose entries were all taken over by a
    /// newer translation of the same code is superseded.
    live: u32,
}

/// [`RegionRec::translation`] of an ahead-of-time region.
const AOT: u32 = u32::MAX;

/// A page as the run-time tier sees it ([`EngineMem::hot_page`]): (address space, page address,
/// code version), its bytes, and the interpreted executions of its blocks (page offset, count).
pub type HotPage = (PageId, Vec<u8>, Vec<(u16, u32)>);

/// A page version as the run-time tier names it: (address space, page address, code version).
pub type PageId = (u64, u64, u64);

/// Engine statistics (never guest-visible).
#[derive(Default)]
pub struct MemStats {
    /// Region records: one per page found in the AOT directory, one per function the
    /// run-time tier installed.
    pub regions: u64,
    /// Pages found in the AOT directory (per code version).
    pub aot_regions: u64,
    /// Entries of those pages resolved (dispatched to at least once per code version).
    pub aot_entries: u64,
    /// Of `aot_regions`, the pages inherited from the address space this one was forked from.
    pub aot_inherited: u64,
    /// Regions installed by the run-time tier.
    pub jit_regions: u64,
    pub killed: u64,
}

/// A chain table entry for a target, seen from the dispatcher ([`EngineMem::chain_state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainState {
    /// No entry for the target (never dispatched, untranslated, or its slot taken by another).
    Absent,
    /// An entry from an older code epoch.
    Stale,
    /// A current entry.
    Current,
}

pub struct EngineMem {
    pub(crate) mem: PagedMemory,
    /// Read entries, then write entries ([`wasmshim_aarch64_translate::abi::TLB_WRITE`]).
    tlb: Box<[Cell<TlbEntry>]>,
    /// Fill the TLB on successful accesses (only while the slow path of translated code runs).
    pub(crate) filling: Cell<bool>,
    /// While `filling`: the first address a read reached (the dispatcher clears it before an
    /// `EXIT_MEM` step and reads it after, for `EXIT_MEM_WRITE`).
    pub(crate) first_read: Cell<Option<u64>>,
    /// Top-byte ignore is on ([`GuestMemory::set_top_byte_ignore`], kept by `mem` too): a
    /// fill may then be for a tagged address, and makes its entry under the tag.
    tbi: bool,
    /// TLB indices that may be non-empty.
    filled: RefCell<Vec<u32>>,
    map: BTreeMap<u64, Tr>,
    fast: Box<[(u64, Tr)]>,
    regions: Vec<Option<RegionRec>>,
    /// Indices of `regions` that are free again (a killed region leaves no entry behind).
    free_regions: Vec<u32>,
    /// The live regions of each page, so a page whose code changes loses them at once.
    page_regions: BTreeMap<u64, Vec<u32>>,
    /// Pages mapped from shared objects that were given regions (some may have none left) or
    /// asked of the directory: the only pages a store to a shared object can change for this
    /// address space ([`Self::sync`]).
    shared_region_pages: BTreeSet<u64>,
    /// The run-time tier has seen this address space (a hot page): it must hear when it goes.
    tier_seen: Cell<bool>,
    epoch: u64,
    /// [`wasmshim_cpu::SharedPages::code_epoch`] at the last `sync`.
    shared_code: u64,
    /// [`wasmshim_cpu::SharedPages::write_epoch`] at the last `sync`.
    shared_writes: u64,
    generation: u32,
    /// Interpreted executions per block (direct mapped), for the run-time tier: empty until
    /// its first count, so an address space that never counts never allocates them.
    counts: Box<[(u64, u32)]>,
    /// Interpreted instructions per code page (direct mapped by page number) since its last
    /// translation, and the count it is reported at next
    /// (`wasmshim_translate::tier::Policy::page_insns`): empty until used.
    page_counts: Box<[(u64, u32, u32)]>,
    /// What the dispatcher runs a page with, by page (direct mapped; empty until used):
    /// `(page number, its code version, how it runs)` ([`EngineMem::page_run`]). A page that
    /// gains or loses a region, or moves on in its directory lookup, forgets its slot.
    page_entries: Box<[EntrySlot]>,
    /// The code version of each page whose cached translations the tier was asked for
    /// (`wasmshim_translate::tier::Policy::probe`).
    probed: BTreeMap<u64, u64>,
    /// Ahead-of-time translation state per code page (vpn).
    aot_pages: BTreeMap<u64, PageAot>,
    /// The chain table translated code tail-calls through (`wasmshim_aarch64_translate::abi::CHAIN_ENTRIES`).
    chain: Box<[ChainEntry]>,
    /// The epoch chain entries must carry: moves only when code changes are not listed per
    /// page ([`PagedMemory::take_code_changes`]).
    chain_epoch: u64,
    /// Pages that may have chain entries ([`chain_page_bit`]).
    chain_pages: Box<[u64]>,
    pub stats: MemStats,
}

/// Whether a page was looked up in the AOT directory, for which version of its code, and
/// what was found: the directory's page record and the page's region record.
#[derive(Clone, Copy)]
struct PageAot {
    version: u64,
    probes: u32,
    done: bool,
    page: Option<(u32, u32)>,
}

impl PageAot {
    fn new(version: u64) -> Self {
        Self {
            version,
            probes: 0,
            done: false,
            page: None,
        }
    }
}

/// Distinct untranslated block entries seen in a page before it is hashed and looked up in
/// the AOT directory (hashing costs a few microseconds per page).
const AOT_PROBES: u32 = 2;

/// The TLB entry of `addr`'s page: the one translated code checks
/// ([`wasmshim_aarch64_translate::abi::tlb_index`]).
fn vpn_index(addr: u64) -> usize {
    wasmshim_aarch64_translate::abi::tlb_index(addr) as usize
}

impl EngineMem {
    /// The pages underneath, to read: residency, code versions, page contents. Writes go
    /// through [`GuestMemory`], which keeps the TLB and the translations in step.
    pub fn paged(&self) -> &PagedMemory {
        &self.mem
    }

    pub fn new(mem: PagedMemory) -> Self {
        Self {
            mem,
            tlb: (0..2 * TLB).map(|_| Cell::new(EMPTY)).collect(),
            filling: Cell::new(false),
            first_read: Cell::new(None),
            tbi: false,
            filled: RefCell::new(Vec::new()),
            map: BTreeMap::new(),
            // An empty slot is a "no translation" entry for pc `u64::MAX`: a guest may branch
            // there, and its lookup must find nothing (it then faults in the interpreter).
            fast: vec![(u64::MAX, NONE); FAST].into_boxed_slice(),
            regions: Vec::new(),
            free_regions: Vec::new(),
            page_regions: BTreeMap::new(),
            shared_region_pages: BTreeSet::new(),
            tier_seen: Cell::new(false),
            epoch: u64::MAX,
            shared_code: 0,
            shared_writes: 0,
            generation: 0,
            counts: Box::new([]),
            page_counts: Box::new([]),
            page_entries: Box::new([]),
            probed: BTreeMap::new(),
            aot_pages: BTreeMap::new(),
            chain: vec![CHAIN_EMPTY; (CHAIN * WAYS) as usize].into_boxed_slice(),
            chain_epoch: 0,
            chain_pages: vec![0; (CHAIN_PAGE_BITS / 64) as usize].into_boxed_slice(),
            stats: MemStats::default(),
        }
    }

    /// A copy-on-write copy of this address space (`fork`), which inherits the pages the
    /// directory found here, so the copy does not look them up again.
    ///
    /// Correct because a page record holds exactly while the page's code version is the one it
    /// was made at: it was made while the page was executable and its bytes were the directory
    /// page's, and any later store into it, change of its execute permission or remapping
    /// moves the version. A shared page is recorded too (the directory reads its object's page):
    /// its version includes the object page's, which a store through any mapping in any address
    /// space moves. The copy shares those bytes, permissions and objects, so a record still
    /// current here holds there at the copy's version of the page. Nothing else carries over: entries are resolved
    /// again, each still checked for execute permission and code version when it is.
    pub fn fork(&self) -> Self {
        // The pages become shared: no direct writes through this TLB any more.
        self.drop_write_entries();
        let mut copy = Self::new(self.mem.clone());
        // The copy's pages are this address space's, shared copy-on-write: each read entry is
        // the entry a fill in the copy would make (the same host page) until a write moves
        // the page, which `after_write` follows. Write entries were dropped above.
        for &i in self.filled.borrow().iter() {
            let i = i as usize;
            let e = self.tlb[i].get();
            if i < TLB && e.tag != u64::MAX && copy.tlb[i].get().tag == u64::MAX {
                copy.tlb[i].set(e);
                copy.filled.borrow_mut().push(i as u32);
            }
        }
        for (&vpn, st) in &self.aot_pages {
            let Some((page, _)) = st.page else { continue };
            if st.version != self.mem.code_version(vpn << 12) {
                continue;
            }
            let version = copy.mem.code_version(vpn << 12);
            let region = copy.record_page(vpn, version);
            copy.stats.aot_inherited += 1;
            copy.aot_pages.insert(
                vpn,
                PageAot {
                    version,
                    probes: AOT_PROBES,
                    done: true,
                    page: Some((page, region)),
                },
            );
        }
        copy
    }

    /// Address of the chain table, and the epoch its entries must carry.
    pub fn chain(&self) -> (usize, u64) {
        (self.chain.as_ptr() as usize, self.chain_epoch)
    }

    /// Why translated code could not chain to `pc` (statistics only): the chain table's entry
    /// for it, as of the last `sync`.
    pub fn chain_state(&self, pc: u64) -> ChainState {
        let set = chain_index(pc);
        let Some(e) = self.chain[set..set + WAYS as usize]
            .iter()
            .find(|e| e.pc == pc)
        else {
            return ChainState::Absent;
        };
        if e.epoch != self.chain_epoch {
            ChainState::Stale
        } else {
            ChainState::Current
        }
    }

    /// Statistics: how many block entries of `pc`'s page have a translation installed (for
    /// ahead-of-time pages: resolved, i.e. dispatched to).
    pub fn translated_entries(&self, pc: u64) -> usize {
        let page = pc & !PAGE_MASK;
        self.map
            .range(page..page + PAGE_SIZE)
            .filter(|(_, t)| t.slot != NONE.slot)
            .count()
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// Address of the TLB (the `tlb` argument of translated code).
    pub fn tlb_ptr(&self) -> usize {
        self.tlb.as_ptr() as usize
    }

    // ---- TLB ----
    //
    // Invalidation costs what was filled, not the TLB's size: `filled` lists the indices that
    // were set since they were last emptied (with duplicates; compacted when it grows).
    //
    // Tagged addresses (top-byte ignore): an entry is made under the address translated code
    // asked for, tag included, so its inline check (the whole tag word) stays as it is and a
    // tagged access hits an entry of its own tag. The index ignores the tag (`tlb_index` reads
    // bits 12–33 only), so every alias of a page shares one slot: a page's entry, whatever its
    // tag, is found where its untagged address is, and the code below compares pages untagged.

    /// The address `addr` reaches, if a fill may be made for it: a tagged one only while the
    /// top byte is ignored (as the interpreter would reach it).
    #[inline]
    fn reach(&self, addr: u64) -> Option<u64> {
        if addr & TAG_MASK == 0 {
            Some(addr)
        } else if self.tbi {
            Some(untagged(addr))
        } else {
            None
        }
    }

    fn set_entry(&self, write: bool, addr: u64, host: usize) {
        let page = addr & !PAGE_MASK;
        let i = vpn_index(addr) + if write { TLB } else { 0 };
        if self.tlb[i].get().tag == u64::MAX {
            let mut filled = self.filled.borrow_mut();
            if filled.len() >= 4 * TLB {
                filled.retain(|&j| self.tlb[j as usize].get().tag != u64::MAX);
                filled.sort_unstable();
                filled.dedup();
            }
            filled.push(i as u32);
        }
        self.tlb[i].set(TlbEntry {
            tag: page,
            addend: (host as u32).wrapping_sub(page as u32),
            _pad: 0,
        });
    }

    fn fill_read(&self, addr: u64) {
        if let Some(host) = self.reach(addr).and_then(|at| self.mem.host_read_page(at)) {
            self.set_entry(false, addr, host);
        }
    }

    /// A write entry, and the read entry for the same (now private, resident) page.
    fn fill_write(&mut self, addr: u64) {
        let Some(at) = self.reach(addr) else { return };
        if let Some(host) = self.mem.host_write_page(at) {
            self.set_write_entries(addr, host);
        }
    }

    /// The write entry and the read entry of a writable page, or neither. A write entry stands
    /// for "readable and writable": translated code checks a merged group of loads and stores
    /// against the write table alone. So a page whose reads are denied (a debugger's watch
    /// view) gets no entry: its stores take the slow path, and its loads reach the interpreter,
    /// which honours the view. Every change of read permission drops both entries (`protect`,
    /// `map`, `unmap`, [`GuestMemory::set_watch`]).
    ///
    /// The read entry keeps its tag if it holds the page already: a loop that loads through
    /// one tag and stores through another (two pointers to one page) then keeps both entries,
    /// where taking the store's tag would make every load miss again.
    fn set_write_entries(&self, addr: u64, host: usize) {
        if self.mem.check(untagged(addr), 1, Access::Read).is_ok() {
            self.set_entry(true, addr, host);
            let held = self.tlb[vpn_index(addr)].get().tag;
            let read = if untagged(held) == untagged(addr) & !PAGE_MASK {
                held
            } else {
                addr
            };
            self.set_entry(false, read, host);
        }
    }

    /// For translated code's TLB-miss path: fills the entry (or, for a write, both entries) of
    /// `addr`'s page and returns the page's host address, if the access is allowed (a write
    /// never to code). Runs no instruction and changes no guest-visible state (a page may become
    /// private or resident, as the store that follows would make it anyway). A write fill, like
    /// a write entry, also stands for "readable": translated atomics read and write through
    /// it. A page that may be written but not read (a debugger's watch view) gets `None`, and
    /// the interpreter executes the access. A tagged `addr` is filled under its tag.
    pub fn fill_for_jit(&mut self, addr: u64, write: bool) -> Option<usize> {
        let at = self.reach(addr)?;
        if write {
            if self.mem.check(at, 1, Access::Read).is_err() {
                return None;
            }
            let host = self.mem.host_write_page(at)?;
            self.set_write_entries(addr, host);
            Some(host)
        } else {
            let host = self.mem.host_read_page(at)?;
            self.set_entry(false, addr, host);
            Some(host)
        }
    }

    /// Drops the filled entries whose page, untagged, satisfies `drop` (`writes`: in the write
    /// table too).
    fn drop_where(&self, writes: bool, drop: impl Fn(u64) -> bool) {
        let mut filled = self.filled.borrow_mut();
        filled.retain(|&i| {
            let i = i as usize;
            let e = self.tlb[i].get();
            if e.tag == u64::MAX {
                return false;
            }
            if (writes || i < TLB) && drop(untagged(e.tag)) {
                self.tlb[i].set(EMPTY);
                return false;
            }
            true
        });
    }

    /// Drops the entries of `[addr, addr+len)` under any tag (`writes`: in the write table
    /// too).
    fn invalidate(&mut self, addr: u64, len: u64, writes: bool) {
        let addr = untagged(addr);
        let first = addr & !PAGE_MASK;
        let end = addr.saturating_add(len).saturating_add(PAGE_MASK) & !PAGE_MASK;
        let pages = (end - first) >> 12;
        if pages as usize > self.filled.borrow().len() {
            self.drop_where(writes, |page| page >= first && page < end);
            return;
        }
        for p in 0..pages {
            let page = first + (p << 12);
            let i = vpn_index(page);
            if untagged(self.tlb[i].get().tag) == page {
                self.tlb[i].set(EMPTY);
            }
            if writes && untagged(self.tlb[TLB + i].get().tag) == page {
                self.tlb[TLB + i].set(EMPTY);
            }
        }
    }

    /// Pages are about to be shared copy-on-write: no direct writes any more.
    pub fn drop_write_entries(&self) {
        let mut filled = self.filled.borrow_mut();
        filled.retain(|&i| {
            let i = i as usize;
            if i >= TLB {
                self.tlb[i].set(EMPTY);
                return false;
            }
            true
        });
    }

    /// A memory object that tracks its stores started a new period: its pages must not be
    /// written directly any more until they are asked for again (and recorded).
    fn drop_shared_write_entries(&self) {
        let mut filled = self.filled.borrow_mut();
        filled.retain(|&i| {
            let i = i as usize;
            if i < TLB {
                return true;
            }
            let e = self.tlb[i].get();
            if e.tag == u64::MAX {
                return false;
            }
            if self.mem.is_shared(untagged(e.tag)) {
                self.tlb[i].set(EMPTY);
                return false;
            }
            true
        });
    }

    // ---- translations ----
    //
    // Translations are found by content, but run only where the interpreter could fetch: a
    // page gets translations only while it is executable ([`Self::executable`], checked when
    // they are installed), and they run only while the page's code version is the one they
    // were installed at. Gaining or losing execute permission moves the page's code version
    // and the code epoch ([`GuestMemory::code_epoch`]), so every entry (the dispatcher's
    // lookup, and the chain table, whose entries only a lookup fills and an epoch move
    // clears) finds an executable page or no translation, and the interpreter raises the
    // fault.

    /// `true` if the page holding `addr` may be executed now (as the interpreter's fetch sees
    /// it: a debugger's watch view never denies execution).
    pub(crate) fn executable(&self, addr: u64) -> bool {
        self.mem.perms(addr).is_some_and(Perms::exec)
    }

    fn sync(&mut self) {
        let w = wasmshim_cpu::SharedPages::write_epoch();
        if w != self.shared_writes {
            self.shared_writes = w;
            self.drop_shared_write_entries();
        }
        let e = self.mem.code_epoch();
        if e != self.epoch {
            self.epoch = e;
            self.generation = self.generation.wrapping_add(1);
            // A shared object may have become executable: its pages take the slow path now.
            let shared = wasmshim_cpu::SharedPages::code_epoch();
            let shared_moved = shared != self.shared_code;
            if shared_moved {
                self.shared_code = shared;
                self.drop_write_entries();
            }
            // Chain entries stay valid unless their target's page changed:
            // drop the changed pages' entries, or all of them when the change is not listed.
            match self.mem.take_code_changes() {
                Some(pages) => {
                    for vpn in pages {
                        self.code_changed(vpn);
                    }
                    // A store to a shared object (anywhere) changes code only in the pages it
                    // backs: of this address space, the shared pages that hold regions. A
                    // process whose shared code is written often (a JIT's code cache) would
                    // otherwise make every address space drop every chain entry and walk every
                    // page it has regions in, at each store.
                    if shared_moved {
                        let shared: Vec<u64> = self.shared_region_pages.iter().copied().collect();
                        for vpn in shared {
                            if self.page_regions.contains_key(&vpn)
                                || self.aot_pages.contains_key(&vpn)
                            {
                                self.code_changed(vpn);
                            } else {
                                self.shared_region_pages.remove(&vpn);
                            }
                        }
                    }
                }
                None => {
                    self.chain_epoch = self.chain_epoch.wrapping_add(1);
                    self.chain_pages.fill(0);
                    // Not listed (too many pages changed at once: a large mapping). Every
                    // lookup checks its region's code version anyway; only where the run-time
                    // tier may reuse what stale regions hold are they all checked now. Walking
                    // every page with regions at each such change costs far more than it frees
                    // where the regions are ahead-of-time pages (thousands in a process).
                    if self.tier_seen.get() {
                        let pages: Vec<u64> = self.page_regions.keys().copied().collect();
                        for vpn in pages {
                            self.kill_page(vpn);
                        }
                    }
                }
            }
        }
    }

    /// Page `vpn`'s code may have changed: its chain entries go, and its stale regions go now
    /// rather than at their next lookup, so the run-time tier can reuse what they held
    /// (`kill_page`), and the tier's state of the page's old code goes too.
    fn code_changed(&mut self, vpn: u64) {
        self.unchain_page(vpn);
        self.kill_page(vpn);
        // Its misses go too: the directory is asked again for its new code (which may be a
        // page it holds), at the next untranslated entries.
        if self.aot_pages.contains_key(&vpn) {
            self.forget_misses(vpn);
        }
        if self.tier_seen.get() {
            crate::jit::note(crate::jit::Gone::Page(self.space(), vpn << 12));
        }
    }

    /// Kills the regions of page `vpn` whose code version is not the page's now: exactly the
    /// ones a lookup would kill, only sooner. `sync` calls it, which only `lookup` and
    /// `install_page` call: from the dispatcher, never inside translated code.
    fn kill_page(&mut self, vpn: u64) {
        let Some(list) = self.page_regions.get(&vpn) else {
            return;
        };
        let version = self.mem.code_version(vpn << 12);
        let stale: Vec<u32> = list
            .iter()
            .copied()
            .filter(|&r| {
                self.regions[r as usize]
                    .as_ref()
                    .is_some_and(|rec| rec.version != version)
            })
            .collect();
        for r in stale {
            self.kill(r);
        }
    }

    /// A new region record; its index is reused from a killed one where there is one.
    fn new_region(&mut self, vpn: u64, version: u64, translation: u32) -> u32 {
        let rec = RegionRec {
            version,
            checked: self.generation,
            pcs: Vec::new(),
            vpn,
            translation,
            live: 0,
        };
        let region = match self.free_regions.pop() {
            Some(r) => {
                self.regions[r as usize] = Some(rec);
                r
            }
            None => {
                self.regions.push(Some(rec));
                (self.regions.len() - 1) as u32
            }
        };
        self.page_regions.entry(vpn).or_default().push(region);
        if self.mem.is_shared(vpn << 12) {
            self.shared_region_pages.insert(vpn);
        }
        self.forget_entries(vpn);
        self.stats.regions += 1;
        region
    }

    /// Puts `tr` in `map` for `pc`: the region it replaces loses an entry, and is returned if
    /// that was its last one (superseded).
    fn map_insert(&mut self, pc: u64, tr: Tr) -> Option<u32> {
        if let Some(Some(rec)) = self.regions.get_mut(tr.region as usize) {
            rec.live += 1;
        }
        let old = self.map.insert(pc, tr)?;
        if old.region == tr.region {
            if let Some(Some(rec)) = self.regions.get_mut(tr.region as usize) {
                rec.live -= 1;
            }
            return None;
        }
        let rec = self.regions.get_mut(old.region as usize)?.as_mut()?;
        rec.live = rec.live.saturating_sub(1);
        (rec.live == 0).then_some(old.region)
    }

    /// Clears the chain entries whose targets are in page `vpn` (if it may have any).
    fn unchain_page(&mut self, vpn: u64) {
        let (word, bit) = chain_page_bit(vpn);
        if self.chain_pages[word] & bit == 0 {
            return;
        }
        self.chain_pages[word] &= !bit;
        // The page's 1 024 instruction slots index 1 024 consecutive sets.
        for i in 0..(PAGE_MASK + 1) / 4 {
            let set = chain_index((vpn << 12) + 4 * i);
            for e in &mut self.chain[set..set + WAYS as usize] {
                if e.pc != u64::MAX && e.pc >> 12 == vpn {
                    *e = CHAIN_EMPTY;
                }
            }
        }
    }

    /// The translation for `pc`, if there is a valid one: `(table slot, block index)`.
    #[inline]
    pub fn lookup(&mut self, pc: u64) -> Option<(u32, u32)> {
        self.sync();
        let h = ((pc >> 2) as usize) & (FAST - 1);
        let tr = if self.fast[h].0 == pc {
            self.fast[h].1
        } else {
            // Cache misses too: most dispatches of cold code find nothing.
            let tr = match self.map.get(&pc).copied() {
                Some(tr) => tr,
                // Not executable: nothing may run translated, and the miss is not cached (the
                // page may become executable, and its entries be probed then).
                None if !self.executable(pc) => return None,
                None => self.resolve_aot(pc),
            };
            self.fast[h] = (pc, tr);
            tr
        };
        if tr.slot == NONE.slot {
            return None;
        }
        let generation = self.generation;
        let rec = self.regions[tr.region as usize].as_mut()?;
        if rec.checked != generation {
            if self.mem.code_version(pc) != rec.version {
                self.kill(tr.region);
                return None;
            }
            rec.checked = generation;
        }
        // Feature `model`: a counted region is no function; translated code reaches it only
        // through the dispatcher.
        #[cfg(feature = "model")]
        if tr.slot >= crate::model::BASE {
            return Some((tr.slot, tr.idx));
        }
        // Validated for this epoch: translated code may chain straight to it.
        // Into its set: over its own entry, else in front (the older one moves to way 1).
        let entry = ChainEntry {
            pc,
            slot: tr.slot,
            block: tr.idx,
            epoch: self.chain_epoch,
        };
        let set = chain_index(pc);
        let (word, bit) = chain_page_bit(pc >> 12);
        self.chain_pages[word] |= bit;
        if self.chain[set].pc == pc {
            self.chain[set] = entry;
        } else if self.chain[set + 1].pc == pc {
            self.chain[set + 1] = entry;
        } else {
            self.chain[set + 1] = self.chain[set];
            self.chain[set] = entry;
        }
        Some((tr.slot, tr.idx))
    }

    /// The ahead-of-time translation of `pc`, an untranslated entry of an executable page
    /// (`lookup` checked: bytes that match a translated page are still data where they may not
    /// run), or [`NONE`].
    ///
    /// A page is looked up in the directory once per code version, after [`AOT_PROBES`]
    /// distinct untranslated entries, and only the page is recorded (its directory page and
    /// one region record for invalidation). Its entries are resolved one at a time, as they
    /// are dispatched to: a new address space pays for what it runs, not for every block of
    /// every page it touches.
    fn resolve_aot(&mut self, pc: u64) -> Tr {
        let Some(dir) = crate::aot::directory() else {
            return NONE;
        };
        let vpn = pc >> 12;
        let version = self.mem.code_version(pc);
        // A store to its object from anywhere changes its code: [`Self::sync`] follows it.
        if self.mem.is_shared(pc) {
            self.shared_region_pages.insert(vpn);
        }
        let st = *self
            .aot_pages
            .entry(vpn)
            .or_insert_with(|| PageAot::new(version));
        let (page, region) = match st.page {
            // Recorded for this version of the page's code.
            Some(found) if st.version == version => found,
            _ => {
                let mut st = if st.version == version {
                    st
                } else {
                    // The code changed: what was resolved goes, and the page starts over.
                    if let Some((_, region)) = st.page {
                        self.kill(region);
                    }
                    PageAot::new(version)
                };
                let found = if st.done {
                    None
                } else {
                    st.probes += 1;
                    if st.probes < AOT_PROBES {
                        None
                    } else {
                        st.done = true;
                        // A fast hash finds candidates; a whole-page compare confirms them.
                        let page = self.mem.code_bytes(pc).and_then(|b| dir.find_page(&b));
                        page.map(|page| (page as u32, self.record_page(vpn, version)))
                    }
                };
                st.page = found;
                self.aot_pages.insert(vpn, st);
                // The page's directory lookup moved on: how it runs may change.
                self.forget_entries(vpn);
                match found {
                    Some(found) => found,
                    None => return NONE,
                }
            }
        };
        let Some(e) = crate::aot::entry(&dir, page as usize, (pc & PAGE_MASK) as u16) else {
            return NONE;
        };
        let tr = Tr {
            slot: e.func,
            idx: u32::from(e.block),
            region,
        };
        // (A miss: nothing was in `map` for `pc`, so nothing is superseded.)
        let _ = self.map_insert(pc, tr);
        if let Some(Some(rec)) = self.regions.get_mut(region as usize) {
            rec.pcs.push(pc);
        }
        self.stats.aot_entries += 1;
        tr
    }

    /// A region record for page `vpn` at code `version`, which the directory has; the
    /// page's cached misses go (they were looked up before the page was found).
    fn record_page(&mut self, vpn: u64, version: u64) -> u32 {
        let region = self.new_region(vpn, version, AOT);
        self.stats.aot_regions += 1;
        self.forget_misses(vpn);
        region
    }

    /// Forgets the lookups of page `vpn` cached in `fast`, misses among them.
    fn forget_misses(&mut self, vpn: u64) {
        // The page's 1 024 instruction slots index 1 024 consecutive fast slots.
        let first = ((vpn << 10) as usize) & (FAST - 1);
        for slot in &mut self.fast[first..first + 1024] {
            if slot.0 >> 12 == vpn {
                *slot = (u64::MAX, NONE);
            }
        }
    }

    /// Drops `region` and every way to reach it: its entries in `map`, `fast` and the chain
    /// table go (a chain entry names a slot, not a region, so every entry for each of its pcs
    /// goes). Its index is free again; a run-time translation hears it lost a user.
    fn kill(&mut self, region: u32) {
        let Some(rec) = self.regions[region as usize].take() else {
            return;
        };
        self.stats.killed += 1;
        self.free_regions.push(region);
        self.forget_entries(rec.vpn);
        if let Some(list) = self.page_regions.get_mut(&rec.vpn) {
            list.retain(|&r| r != region);
            if list.is_empty() {
                self.page_regions.remove(&rec.vpn);
            }
        }
        if rec.translation == AOT {
            // The directory page's record names this region: it is gone (the page is looked
            // up again for its new code).
            if let Some(st) = self.aot_pages.get_mut(&rec.vpn)
                && st.page.is_some_and(|(_, r)| r == region)
            {
                st.page = None;
            }
        } else {
            crate::jit::note(crate::jit::Gone::Region(rec.translation));
        }
        for pc in rec.pcs {
            if self.map.get(&pc).is_some_and(|t| t.region == region) {
                self.map.remove(&pc);
            }
            // The code here changed: its blocks count again from zero, so the run-time tier
            // hears of them when they are hot again (a count past the threshold never reports
            // a block a second time, and code a JIT rewrites in place keeps its addresses).
            self.uncount(pc);
            let h = ((pc >> 2) as usize) & (FAST - 1);
            if self.fast[h].0 == pc {
                self.fast[h] = (u64::MAX, NONE);
            }
            let set = chain_index(pc);
            for e in &mut self.chain[set..set + WAYS as usize] {
                if e.pc == pc {
                    *e = CHAIN_EMPTY;
                }
            }
        }
    }

    /// Counts one execution of the block at `pc`; returns the new count.
    #[inline]
    pub fn bump(&mut self, pc: u64) -> u32 {
        if self.counts.is_empty() {
            self.start_counting();
        }
        let e = &mut self.counts[((pc >> 2) as usize) & (COUNTERS - 1)];
        if e.0 == pc {
            e.1 = e.1.saturating_add(1);
        } else {
            *e = (pc, 1);
        }
        e.1
    }

    #[cold]
    fn start_counting(&mut self) {
        self.counts = vec![(u64::MAX, 0); COUNTERS].into_boxed_slice();
    }

    /// Forgets the executions counted for the block at `pc` (it reached the threshold where it
    /// may not run translated: it counts again from zero once it may).
    pub(crate) fn uncount(&mut self, pc: u64) {
        if let Some(e) = self.counts.get_mut(((pc >> 2) as usize) & (COUNTERS - 1))
            && e.0 == pc
        {
            e.1 = 0;
        }
    }

    /// How the dispatcher runs `pc`'s page now: `None` a block at a time (its directory lookup
    /// is pending, or it may not run), `Some(None)` in one call with no entry to stop at,
    /// `Some(Some(entries))` in one call that stops at those ([`EngineMem::entry_bits`]); and
    /// whether this is the first time the page was asked at this code version. Kept per page.
    /// Valid after a `lookup` (which syncs).
    #[inline]
    pub(crate) fn page_run(&mut self, pc: u64) -> (Option<Option<[u64; 16]>>, bool) {
        let vpn = pc >> 12;
        let i = (vpn as usize) & (ENTRY_PAGES - 1);
        let version = self.mem.code_version(pc);
        if let Some((at, v, run)) = self.page_entries.get(i)
            && *at == vpn
            && *v == version
        {
            return (run.as_ref().map(|e| e.as_deref().copied()), false);
        }
        let run = self
            .entry_bits(pc)
            .map(|bits| (bits != [0; 16]).then_some(bits));
        if self.page_entries.is_empty() {
            self.page_entries = (0..ENTRY_PAGES).map(|_| (u64::MAX, 0, None)).collect();
        }
        self.page_entries[i] = (vpn, version, run.map(|e| e.map(Box::new)));
        (run, true)
    }

    /// Page `vpn` gained or lost a region: what [`EngineMem::page_run`] knew of it goes.
    fn forget_entries(&mut self, vpn: u64) {
        if let Some(e) = self
            .page_entries
            .get_mut((vpn as usize) & (ENTRY_PAGES - 1))
            && e.0 == vpn
        {
            *e = (u64::MAX, 0, None);
        }
    }

    /// The instructions of `pc`'s page where translated code may be entered at its current code
    /// version, one bit per instruction (page offset / 4): the pcs of its installed regions and
    /// the ahead-of-time directory's entries for the page. `None` while the page's directory
    /// lookup has not happened yet (the dispatcher's lookups of its blocks drive it) or the
    /// page may not run. The dispatcher interprets the page in one call until control reaches
    /// one of these (`Cpu::run_page`). Valid after a `lookup` (which syncs).
    pub(crate) fn entry_bits(&self, pc: u64) -> Option<[u64; 16]> {
        if !self.executable(pc) {
            return None;
        }
        let vpn = pc >> 12;
        let mut bits = [0u64; 16];
        let mut set = |at: u64| {
            let i = ((at & PAGE_MASK) >> 2) as usize;
            bits[i / 64] |= 1 << (i % 64);
        };
        for &r in self.page_regions.get(&vpn).into_iter().flatten() {
            for &at in self.regions[r as usize].iter().flat_map(|rec| &rec.pcs) {
                set(at);
            }
        }
        if let Some(dir) = crate::aot::directory() {
            let st = self.aot_pages.get(&vpn)?;
            if !st.done || st.version != self.mem.code_version(pc) {
                return None;
            }
            if let Some((page, _)) = st.page {
                for e in dir.page_entries(page as usize) {
                    set(u64::from(e.offset));
                }
            }
        }
        Some(bits)
    }

    /// Counts `ran` interpreted instructions of the block at `pc` for its page.
    #[inline]
    pub fn page_add(&mut self, pc: u64, ran: u64) {
        if self.page_counts.is_empty() {
            self.page_counts = vec![(u64::MAX, 0, 0); PAGE_COUNTERS].into_boxed_slice();
        }
        let vpn = pc >> 12;
        let e = &mut self.page_counts[(vpn as usize) & (PAGE_COUNTERS - 1)];
        if e.0 != vpn {
            *e = (vpn, 0, 0);
        }
        e.1 = e.1.saturating_add(u32::try_from(ran).unwrap_or(u32::MAX));
    }

    /// `true` if `pc`'s page interpreted at least `n` instructions since its last translation,
    /// and twice as many as when it was last reported (so a page the tier keeps declining is
    /// reported at `n`, `2n`, `4n`, …).
    #[inline]
    pub fn page_due(&mut self, pc: u64, n: u32) -> bool {
        let vpn = pc >> 12;
        match self
            .page_counts
            .get_mut((vpn as usize) & (PAGE_COUNTERS - 1))
        {
            Some(e) if e.0 == vpn && e.1 >= n.max(e.2) => {
                e.2 = e.1.saturating_mul(2);
                true
            }
            _ => false,
        }
    }

    /// Interpreted instructions `pc`'s page runs before its counting window, the last quarter
    /// of the stretch before its next report ([`EngineMem::page_due`] with floor `n`), and
    /// before that report: 0 inside the window, or once it is due. Its blocks are counted only
    /// in the window, which is where their counts choose what its translation takes, and only
    /// before a report at `count_from` interpreted instructions or more.
    #[inline]
    pub fn page_state(&self, pc: u64, n: u32, count_from: u32) -> (u32, u32) {
        let vpn = pc >> 12;
        let (count, next) = match self.page_counts.get((vpn as usize) & (PAGE_COUNTERS - 1)) {
            Some(&(at, count, next)) if at == vpn => (count, next),
            _ => (0, 0),
        };
        // The window is the last quarter of the stretch since the last report: of 0 to the
        // floor at first, then of half the next report to it (reports double).
        let (start, due) = if next <= n {
            (n - n / 4, n)
        } else {
            (next - next / 8, next)
        };
        // A report that cannot pay its rent (below `count_from`) needs no counts: no window.
        let start = if due < count_from { due } else { start };
        (start.saturating_sub(count), due.saturating_sub(count))
    }

    /// The instructions `pc`'s page interpreted since its last translation.
    pub fn page_heat(&self, pc: u64) -> u32 {
        let vpn = pc >> 12;
        match self.page_counts.get((vpn as usize) & (PAGE_COUNTERS - 1)) {
            Some(&(at, n, _)) if at == vpn => n,
            _ => 0,
        }
    }

    /// `pc`'s page was translated: it counts from zero.
    pub fn page_translated(&mut self, pc: u64) {
        let vpn = pc >> 12;
        if let Some(e) = self
            .page_counts
            .get_mut((vpn as usize) & (PAGE_COUNTERS - 1))
            && e.0 == vpn
        {
            *e = (vpn, 0, 0);
        }
    }

    /// `true` the first time it is asked for `pc`'s page at its current code version.
    pub(crate) fn probe_due(&mut self, pc: u64) -> bool {
        let version = self.mem.code_version(pc);
        self.probed.insert(pc >> 12, version) != Some(version)
    }

    /// The run-time tier's identity of `pc`'s page (as [`EngineMem::hot_page`]) and its bytes;
    /// `None` if it is not executable or not readable.
    pub fn tier_page(&self, pc: u64) -> Option<(PageId, alloc::borrow::Cow<'_, [u8]>)> {
        if !self.executable(pc) {
            return None;
        }
        let bytes = self.mem.code_bytes(pc)?;
        self.tier_seen.set(true);
        Some((
            (self.space(), pc & !PAGE_MASK, self.mem.code_version(pc)),
            bytes,
        ))
    }

    fn count(&self, pc: u64) -> u32 {
        match self.counts.get(((pc >> 2) as usize) & (COUNTERS - 1)) {
            Some(&(at, n)) if at == pc => n,
            _ => 0,
        }
    }

    /// The run-time tier's view of `pc`'s page: its identity (this address
    /// space, the page address, its code version), a copy of its bytes, and the interpreted
    /// executions of its blocks (page offset, count; blocks that ran at least once). `None` if
    /// the page is not executable (nothing may run translated there) or not readable.
    pub fn hot_page(&self, pc: u64) -> Option<HotPage> {
        if !self.executable(pc) {
            return None;
        }
        let page = pc & !PAGE_MASK;
        let bytes = self.mem.code_bytes(pc)?.into_owned();
        let version = self.mem.code_version(pc);
        // A page in its counting window has its counts apart (`crate::window`); a block
        // trigger counts here.
        let warm = crate::window::warm(self.space(), pc, version).unwrap_or_else(|| {
            (0..PAGE_SIZE)
                .step_by(4)
                .filter_map(|o| {
                    let n = self.count(page + o);
                    (n > 0).then_some((o as u16, n))
                })
                .collect()
        });
        // The address is only a tag: the version is never reused by another address space
        // (`GuestMemory::code_version`), and when this address space goes the tier forgets
        // the tag (`Drop`), so one allocated where it was cannot inherit its page states.
        self.tier_seen.set(true);
        let space = self.space();
        Some(((space, page, version), bytes, warm))
    }

    /// This address space's tag for the run-time tier.
    pub(crate) fn space(&self) -> u64 {
        self as *const Self as usize as u64
    }

    /// Installs run-time translation `translation` of the page at `page` for code version
    /// `version`: each entry is (page offset, table slot of its region function, block index),
    /// grouped by function (`wasmshim_translate::tier::Install`). Nothing is installed if the
    /// page's code changed since `version` was read, or if the page is not executable. Returns
    /// the regions installed (the translation's users here); a region whose every entry a new
    /// one took over is superseded and goes.
    pub fn install_page(
        &mut self,
        page: u64,
        version: u64,
        entries: &[(u16, u32, u16)],
        translation: u32,
    ) -> u32 {
        self.sync();
        if self.mem.code_version(page) != version || !self.executable(page) {
            return 0;
        }
        let vpn = page >> 12;
        let mut func = u32::MAX;
        let mut region = 0;
        let mut regions = 0;
        let mut superseded = Vec::new();
        for &(offset, slot, block) in entries {
            if slot != func {
                func = slot;
                region = self.new_region(vpn, version, translation);
                regions += 1;
                self.stats.jit_regions += 1;
            }
            let at = page + u64::from(offset);
            let tr = Tr {
                slot,
                idx: u32::from(block),
                region,
            };
            superseded.extend(self.map_insert(at, tr));
            let h = ((at >> 2) as usize) & (FAST - 1);
            self.fast[h] = (at, tr);
            if let Some(Some(rec)) = self.regions.get_mut(region as usize) {
                rec.pcs.push(at);
            }
        }
        for r in superseded {
            // Only run-time regions (an ahead-of-time page record stays its page's), and only
            // if nothing took an entry back meanwhile.
            if self.regions[r as usize]
                .as_ref()
                .is_some_and(|rec| rec.live == 0 && rec.translation != AOT)
            {
                self.kill(r);
            }
        }
        regions
    }
}

/// An address space the run-time tier saw goes: its run-time regions lose their user, and its
/// page states go (queued for the dispatcher, `crate::jit`).
impl Drop for EngineMem {
    fn drop(&mut self) {
        if !self.tier_seen.get() && self.stats.jit_regions == 0 {
            return;
        }
        for rec in self.regions.iter().flatten() {
            if rec.translation != AOT {
                crate::jit::note(crate::jit::Gone::Region(rec.translation));
            }
        }
        crate::jit::note(crate::jit::Gone::Space(self.space()));
    }
}

impl GuestMemory for EngineMem {
    fn read(&self, addr: u64, buf: &mut [u8]) -> Result<(), MemFault> {
        let r = self.mem.read(addr, buf);
        if r.is_ok() {
            self.note_read(addr);
        }
        r
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let r = self.mem.write(addr, data);
        self.after_write(addr, data.len() as u64, r.is_ok());
        r
    }

    fn fetch(&mut self, addr: u64) -> Result<u32, MemFault> {
        self.mem.fetch(addr)
    }

    fn check(&self, addr: u64, len: u64, access: Access) -> Result<(), MemFault> {
        self.mem.check(addr, len, access)
    }

    fn poke(&mut self, addr: u64, data: &[u8]) -> Result<(), MemFault> {
        let r = self.mem.poke(addr, data);
        self.invalidate(addr, data.len() as u64, false);
        r
    }

    fn set_frame(&mut self, addr: u64, frame: &dyn core::any::Any) -> Result<(), MapError> {
        let r = self.mem.set_frame(addr, frame);
        // The page is another host page now, maybe shared: no entry may reach the old one.
        self.invalidate(addr, PAGE_SIZE, true);
        r
    }

    fn table_leaves(&self) -> Vec<u64> {
        self.mem.table_leaves()
    }

    fn make_table_leaves(&mut self, at: &[u64]) -> Result<(), MapError> {
        self.mem.make_table_leaves(at)
    }

    fn map(&mut self, addr: u64, len: u64, perms: Perms) -> Result<(), MapError> {
        let r = self.mem.map(addr, len, perms);
        self.invalidate(addr, len, true);
        r
    }

    fn map_source(
        &mut self,
        addr: u64,
        len: u64,
        perms: Perms,
        source: Rc<dyn PageSource>,
        first: u64,
    ) -> Result<(), MapError> {
        let r = self.mem.map_source(addr, len, perms, source, first);
        self.invalidate(addr, len, true);
        r
    }

    fn map_shared(
        &mut self,
        addr: u64,
        len: u64,
        perms: Perms,
        object: Rc<dyn SharedMemory>,
        first: u64,
    ) -> Result<(), MapError> {
        let r = self.mem.map_shared(addr, len, perms, object, first);
        self.invalidate(addr, len, true);
        r
    }

    fn unmap(&mut self, addr: u64, len: u64) -> Result<(), MapError> {
        let r = self.mem.unmap(addr, len);
        self.invalidate(addr, len, true);
        r
    }

    fn protect(&mut self, addr: u64, len: u64, perms: Perms) -> Result<(), MapError> {
        let r = self.mem.protect(addr, len, perms);
        self.invalidate(addr, len, true);
        r
    }

    fn perms(&self, addr: u64) -> Option<Perms> {
        self.mem.perms(addr)
    }

    /// The watch view is `PagedMemory`'s; the TLB drops the pages whose effective
    /// permissions change (the old view's and the new one's), so translated code takes the
    /// slow path there and faults like the interpreter.
    fn set_watch(&mut self, pages: &[(u64, Perms)]) -> bool {
        let before: alloc::vec::Vec<u64> = self.mem.watched_pages().collect();
        let ok = self.mem.set_watch(pages);
        for page in before.into_iter().chain(pages.iter().map(|&(a, _)| a)) {
            self.invalidate(page, 1, true);
        }
        ok
    }

    /// The TLB keeps its entries either way: only translated code reads them, and it runs
    /// only while the CPU has the top byte ignored.
    fn set_top_byte_ignore(&mut self, on: bool) -> bool {
        self.tbi = on;
        self.mem.set_top_byte_ignore(on)
    }

    fn address_limit(&self) -> u64 {
        self.mem.address_limit()
    }

    fn code_epoch(&self) -> u64 {
        self.mem.code_epoch()
    }

    fn code_version(&self, addr: u64) -> u64 {
        self.mem.code_version(addr)
    }

    fn duplicate(&self) -> Box<dyn GuestMemory> {
        Box::new(self.fork())
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn core::any::Any> {
        Some(self)
    }

    fn for_each_mapped(
        &self,
        f: &mut dyn FnMut(u64, u64, Perms, wasmshim_cpu::PageView<'_>),
    ) -> Result<(), MapError> {
        self.mem.for_each_mapped(f)
    }

    fn for_each_mapped_in(
        &self,
        start: u64,
        end: u64,
        f: &mut dyn FnMut(u64, u64, Perms, wasmshim_cpu::PageView<'_>),
    ) -> Result<(), MapError> {
        self.mem.for_each_mapped_in(start, end, f)
    }

    // The typed accessors are the interpreter's hot path: keep PagedMemory's fast paths, and
    // fill the TLB while translated code's slow path runs.
    fn read_u8(&self, addr: u64) -> Result<u8, MemFault> {
        let r = self.mem.read_u8(addr);
        if r.is_ok() {
            self.note_read(addr);
        }
        r
    }
    fn read_u16(&self, addr: u64) -> Result<u16, MemFault> {
        let r = self.mem.read_u16(addr);
        if r.is_ok() {
            self.note_read(addr);
        }
        r
    }
    fn read_u32(&self, addr: u64) -> Result<u32, MemFault> {
        let r = self.mem.read_u32(addr);
        if r.is_ok() {
            self.note_read(addr);
        }
        r
    }
    fn read_u64(&self, addr: u64) -> Result<u64, MemFault> {
        let r = self.mem.read_u64(addr);
        if r.is_ok() {
            self.note_read(addr);
        }
        r
    }
    fn write_u8(&mut self, addr: u64, v: u8) -> Result<(), MemFault> {
        let r = self.mem.write_u8(addr, v);
        self.after_write(addr, 1, r.is_ok());
        r
    }
    fn write_u16(&mut self, addr: u64, v: u16) -> Result<(), MemFault> {
        let r = self.mem.write_u16(addr, v);
        self.after_write(addr, 2, r.is_ok());
        r
    }
    fn write_u32(&mut self, addr: u64, v: u32) -> Result<(), MemFault> {
        let r = self.mem.write_u32(addr, v);
        self.after_write(addr, 4, r.is_ok());
        r
    }
    fn write_u64(&mut self, addr: u64, v: u64) -> Result<(), MemFault> {
        let r = self.mem.write_u64(addr, v);
        self.after_write(addr, 8, r.is_ok());
        r
    }
}

impl EngineMem {
    /// After a write through the interpreter or the personality. The page may have become
    /// resident or private (a new host address), so its read entry may be stale.
    ///
    /// * A successful write keeps the read entry of each page it touched that has one, derived
    ///   again from the page as a fill derives it (the new host address, or no entry if the
    ///   page may not be read now). Dropping it instead made a loop miss on every iteration when
    ///   the interpreter ran part of it (a load misses in translated code, which leaves the
    ///   region, the interpreter runs the rest of that block, its store into the page drops the
    ///   entry, and the next iteration's load misses again), and made every page the
    ///   personality copied into (a `read` into a buffer) miss once more.
    /// * A failed write drops the read entries of the pages it touched, and so does a write
    ///   over more than [`REFRESH_PAGES`] pages (cheaper than deriving each).
    ///
    /// An entry of the page under another tag than the write's is the same page's: it is
    /// derived again under its own tag.
    ///
    /// While translated code's slow path runs, refill both entries.
    #[inline]
    fn after_write(&mut self, addr: u64, len: u64, ok: bool) {
        if (addr & PAGE_MASK) + len <= PAGE_SIZE {
            let i = vpn_index(addr);
            let page = untagged(addr) & !PAGE_MASK;
            let e = self.tlb[i].get();
            if untagged(e.tag) == page {
                match self.mem.host_read_page(page) {
                    Some(host) if ok => self.set_entry(false, e.tag, host),
                    _ => self.tlb[i].set(EMPTY),
                }
            }
        } else if ok && len <= REFRESH_PAGES * PAGE_SIZE {
            let first = untagged(addr) & !PAGE_MASK;
            let end = untagged(addr).saturating_add(len);
            for page in (first..end).step_by(PAGE_SIZE as usize) {
                let i = vpn_index(page);
                let e = self.tlb[i].get();
                if untagged(e.tag) == page {
                    match self.mem.host_read_page(page) {
                        Some(host) => self.set_entry(false, e.tag, host),
                        None => self.tlb[i].set(EMPTY),
                    }
                }
            }
        } else {
            self.invalidate(addr, len, false);
        }
        if ok && self.filling.get() {
            self.fill_write(addr);
        }
    }

    /// While translated code's slow path runs: a successful read makes its page readable
    /// through the TLB.
    #[inline]
    fn note_read(&self, addr: u64) {
        if self.filling.get() {
            if self.first_read.get().is_none() {
                self.first_read.set(Some(addr));
            }
            self.fill_read(addr);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Whether the TLB (`write`: the write table) holds `addr`'s page.
    fn holds(m: &EngineMem, write: bool, addr: u64) -> bool {
        let i = vpn_index(addr) + if write { TLB } else { 0 };
        m.tlb[i].get().tag == addr & !PAGE_MASK
    }

    #[test]
    fn the_stack_top_and_the_mmap_top_stay_in_the_tlb_together() {
        // The Linux personality's top stack page and top mmap page, 256 MiB apart: a loop
        // that reads both must not evict one with the other on every access.
        let (stack, mmap) = (0xdfff_f000, 0xcfff_f000);
        let mut paged = PagedMemory::new();
        for page in [stack, mmap] {
            paged.map(page, PAGE_SIZE, Perms::RW).unwrap();
        }
        let mut m = EngineMem::new(paged);
        for write in [false, true] {
            for _ in 0..2 {
                for page in [stack, mmap] {
                    assert!(m.fill_for_jit(page + 0x870, write).is_some());
                }
            }
            assert!(holds(&m, write, stack), "stack page, write table: {write}");
            assert!(holds(&m, write, mmap), "mmap page, write table: {write}");
        }
    }

    #[test]
    fn neighbouring_pages_stay_in_the_tlb_together() {
        // 2047 consecutive pages (8 MiB less one page) across an 8 MiB boundary, as a large
        // copy between two buffers touches them: every page keeps its entry.
        let pages = 2047;
        let start = 0xd000_0000 - 1024 * PAGE_SIZE;
        let mut paged = PagedMemory::new();
        paged.map(start, pages * PAGE_SIZE, Perms::RW).unwrap();
        let mut m = EngineMem::new(paged);
        for p in 0..pages {
            assert!(m.fill_for_jit(start + p * PAGE_SIZE, false).is_some());
        }
        for p in 0..pages {
            assert!(holds(&m, false, start + p * PAGE_SIZE), "page {p}");
        }
    }

    /// The host address (low 32 bits) the read entry of `addr`'s page stands for, if any.
    fn read_entry(m: &EngineMem, addr: u64) -> Option<u32> {
        let e = m.tlb[vpn_index(addr)].get();
        (e.tag == addr & !PAGE_MASK).then(|| e.addend.wrapping_add(e.tag as u32))
    }

    /// The low 32 bits of the host address a fill would give `addr`'s page for reading now.
    fn fill_host(m: &EngineMem, addr: u64) -> Option<u32> {
        m.mem.host_read_page(addr).map(|h| h as u32)
    }

    const DATA: u64 = 0x4000_0000;

    fn one_page(perms: Perms) -> EngineMem {
        let mut paged = PagedMemory::new();
        paged.map(DATA, PAGE_SIZE, perms).unwrap();
        EngineMem::new(paged)
    }

    const T2: u64 = 2 << 56;
    const T5: u64 = 5 << 56;

    /// A fill for a tagged address is made under the tag, only while the top byte is ignored;
    /// a store through another tag keeps it (under its own tag, at the page's new host
    /// address); unmapping, protecting and poking the untagged page drop it.
    #[test]
    fn tagged_entries_are_made_under_their_tag_and_go_with_their_page() {
        let mut m = one_page(Perms::RW);
        assert_eq!(m.fill_for_jit(DATA | T2, false), None, "top byte counts");
        assert!(!m.set_top_byte_ignore(true));
        assert!(m.fill_for_jit(DATA | T2, false).is_some());
        assert!(holds(&m, false, DATA | T2));
        assert!(!holds(&m, false, DATA), "not under another tag");
        // A store through tag 5 (the page becomes resident: a new host address).
        m.write_u64(DATA | T5 | 8, 1).unwrap();
        assert!(holds(&m, false, DATA | T2), "kept under its tag");
        assert_eq!(read_entry(&m, DATA | T2), fill_host(&m, DATA));
        // A write fill under another tag: the write entry under it, the read entry kept under
        // its own (at the page's host address).
        assert!(m.fill_for_jit(DATA | T5, true).is_some());
        assert!(holds(&m, true, DATA | T5) && holds(&m, false, DATA | T2));
        assert_eq!(read_entry(&m, DATA | T2), fill_host(&m, DATA));
        // Gone with the page, whatever the tag.
        m.protect(DATA, PAGE_SIZE, Perms::R).unwrap();
        assert!(!holds(&m, true, DATA | T5) && !holds(&m, false, DATA | T2));
        assert!(m.fill_for_jit(DATA | T2, false).is_some());
        m.poke(DATA, &[1]).unwrap();
        assert!(!holds(&m, false, DATA | T2));
        assert!(m.fill_for_jit(DATA | T2, false).is_some());
        m.unmap(DATA, PAGE_SIZE).unwrap();
        assert!(!holds(&m, false, DATA | T2));
        // While filling (the interpreter on translated code's behalf), tagged accesses fill.
        m.map(DATA, PAGE_SIZE, Perms::RW).unwrap();
        m.filling.set(true);
        m.read_u64(DATA | T2).unwrap();
        m.write_u64(DATA | T5, 3).unwrap();
        m.filling.set(false);
        assert!(
            holds(&m, true, DATA | T5),
            "{:#x}",
            m.tlb[TLB + vpn_index(DATA)].get().tag
        );
        assert!(m.set_top_byte_ignore(false));
        assert_eq!(m.fill_for_jit(DATA | T2, false), None);
    }

    #[test]
    fn a_store_keeps_the_read_entry_of_its_page_where_the_page_now_is() {
        // A page never written reads as the shared zero page; the first store makes it
        // resident, at a new host address: the entry follows it.
        let mut m = one_page(Perms::RW);
        assert!(m.fill_for_jit(DATA + 8, false).is_some());
        let before = read_entry(&m, DATA).unwrap();
        m.write_u64(DATA + 8, 0x1234).unwrap();
        let after = read_entry(&m, DATA).expect("the read entry stays");
        assert_eq!(Some(after), fill_host(&m, DATA));
        assert_ne!(
            after, before,
            "the zero page was replaced by the resident page"
        );
        // Stores within the page, of any size, keep it.
        m.write(DATA + 0x100, &[7; 64]).unwrap();
        m.write_u8(DATA + 0xfff, 1).unwrap();
        assert_eq!(read_entry(&m, DATA), Some(after));
    }

    #[test]
    fn after_a_fork_each_side_s_store_moves_only_its_own_entry() {
        let mut parent = one_page(Perms::RW);
        parent.write_u64(DATA, 1).unwrap();
        let mut child = parent.fork();
        for m in [&mut parent, &mut child] {
            assert!(m.fill_for_jit(DATA, false).is_some());
        }
        let shared = read_entry(&parent, DATA).unwrap();
        assert_eq!(read_entry(&child, DATA), Some(shared));
        // The child's store copies the page: its entry follows the copy, the parent's stays.
        child.write_u64(DATA, 2).unwrap();
        assert_eq!(read_entry(&child, DATA), fill_host(&child, DATA));
        assert_ne!(read_entry(&child, DATA), Some(shared));
        assert_eq!(read_entry(&parent, DATA), Some(shared));
        // And the other way round.
        parent.write_u64(DATA, 3).unwrap();
        assert_eq!(read_entry(&parent, DATA), fill_host(&parent, DATA));
        assert_eq!(parent.read_u64(DATA), Ok(3));
        assert_eq!(child.read_u64(DATA), Ok(2));
    }

    #[test]
    fn a_forked_address_space_starts_with_the_read_entries() {
        let mut parent = one_page(Perms::RW);
        parent.write_u64(DATA, 1).unwrap();
        assert!(parent.fill_for_jit(DATA, true).is_some());
        let mut child = parent.fork();
        // The read entry carries over, pointing where a fill in the child would point; no
        // write entry does, on either side.
        assert_eq!(read_entry(&child, DATA), fill_host(&child, DATA));
        assert!(read_entry(&child, DATA).is_some());
        assert!(!holds(&child, true, DATA) && !holds(&parent, true, DATA));
        // A store in the child moves the child's entry to its own copy.
        child.write_u64(DATA, 2).unwrap();
        assert_eq!(read_entry(&child, DATA), fill_host(&child, DATA));
        assert_ne!(read_entry(&child, DATA), read_entry(&parent, DATA));
        assert_eq!(
            (parent.read_u64(DATA), child.read_u64(DATA)),
            (Ok(1), Ok(2))
        );
    }

    #[test]
    fn a_store_never_makes_a_read_entry_for_a_page_that_may_not_be_read() {
        // A debugger's view that denies reads (writes allowed): setting it drops the entry,
        // and a store under it does not bring one back.
        let mut m = one_page(Perms::RW);
        assert!(m.fill_for_jit(DATA, false).is_some());
        assert!(m.set_watch(&[(DATA, Perms::R)]));
        assert_eq!(read_entry(&m, DATA), None);
        m.write_u64(DATA, 5).unwrap();
        assert_eq!(read_entry(&m, DATA), None);
        assert!(!holds(&m, true, DATA));
        m.set_watch(&[]);
        assert_eq!(read_entry(&m, DATA), None);
    }

    #[test]
    fn a_failed_store_drops_the_read_entry_and_one_across_pages_keeps_both() {
        // Read-only: the store fails, the entry goes (as before).
        let mut m = one_page(Perms::R);
        assert!(m.fill_for_jit(DATA, false).is_some());
        assert!(m.write_u64(DATA, 5).is_err());
        assert_eq!(read_entry(&m, DATA), None);
        // Across a page boundary: both pages keep their entries, derived again.
        let mut paged = PagedMemory::new();
        paged.map(DATA, 2 * PAGE_SIZE, Perms::RW).unwrap();
        let mut m = EngineMem::new(paged);
        for page in [DATA, DATA + PAGE_SIZE] {
            assert!(m.fill_for_jit(page, false).is_some());
        }
        m.write(DATA + PAGE_SIZE - 4, &[1; 8]).unwrap();
        for page in [DATA, DATA + PAGE_SIZE] {
            assert_eq!(read_entry(&m, page), fill_host(&m, page), "{page:#x}");
            assert!(read_entry(&m, page).is_some());
        }
        // A write over more pages than are worth deriving one by one drops them.
        let mut paged = PagedMemory::new();
        let n = REFRESH_PAGES + 1;
        paged.map(DATA, n * PAGE_SIZE, Perms::RW).unwrap();
        let mut m = EngineMem::new(paged);
        assert!(m.fill_for_jit(DATA, false).is_some());
        m.write(DATA, &alloc::vec![1; (n * PAGE_SIZE) as usize])
            .unwrap();
        assert_eq!(read_entry(&m, DATA), None);
    }

    #[test]
    fn a_store_into_code_still_moves_the_code_version_and_gets_no_write_entry() {
        let mut m = one_page(Perms::RWX);
        assert!(m.fill_for_jit(DATA, false).is_some());
        assert!(
            m.fill_for_jit(DATA, true).is_none(),
            "no write entry for code"
        );
        let version = m.mem.code_version(DATA);
        m.write_u32(DATA, 0xd503_201f).unwrap();
        assert_ne!(m.mem.code_version(DATA), version);
        assert_eq!(read_entry(&m, DATA), fill_host(&m, DATA));
        assert!(!holds(&m, true, DATA));
    }
}
