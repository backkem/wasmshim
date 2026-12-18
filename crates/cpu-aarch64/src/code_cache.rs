//! The decoded-instruction cache: per guest code page, a lazily filled array of decoded
//! instructions and, beside it, the page's shadow: one execution-ready operation per
//! instruction, which the interpreter's hot loop walks ([`crate::shadow`]).
//!
//! * A page entry remembers the page's [`GuestMemory::code_version`] when it was filled. When
//!   the memory's [`GuestMemory::code_epoch`] moves (a write to code, an `mprotect` that adds or
//!   removes execute permission, ...), entries are not dropped: each page is revalidated against
//!   its own version the next time execution enters it, and only pages that really changed are
//!   decoded again. (V8 flips pages between RW and RX thousands of times during startup.)
//! * The slot of a page is found through a small direct-mapped index in front of a `BTreeMap`;
//!   sequential execution inside a page touches neither.
//! * A cached instruction is only ever produced by a successful execute-permission fetch, and
//!   every loss of execute permission changes the page's version, so cached code never runs
//!   from a page that is no longer executable.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use wasmshim_cpu::{Fault, GuestMemory};

use crate::shadow::Op;
use crate::{Inst, decode};

pub(crate) const PAGE_SHIFT: u32 = 12;
/// Instructions per 4 KiB page.
pub(crate) const PAGE_INSNS: usize = 1024;
/// Pages kept before the whole cache is dropped (bounded memory: about 40 MiB, 40 KiB a page).
const MAX_PAGES: usize = 1024;
/// Direct-mapped `vpn -> slot` index in front of the map.
const INDEX_LEN: usize = 256;

/// Pages held by every code cache of the node (memory accounting and trimming).
static LIVE_PAGES: AtomicUsize = AtomicUsize::new(0);

/// How many decoded code pages every CPU of this backend holds now, and the bytes of one.
pub fn code_cache_pages() -> (usize, usize) {
    (
        LIVE_PAGES.load(Ordering::Relaxed),
        core::mem::size_of::<CodePage>()
            + core::mem::size_of::<[Inst; PAGE_INSNS]>()
            + core::mem::size_of::<[Op; PAGE_INSNS]>(),
    )
}

pub(crate) struct CodePage {
    vpn: u64,
    /// The page's code version when its instructions were decoded.
    version: u64,
    /// The cache generation at which `version` was last checked.
    checked: u32,
    /// One bit per instruction: decoded yet?
    decoded: [u64; PAGE_INSNS / 64],
    insts: Box<[Inst; PAGE_INSNS]>,
    /// The shadow: [`Op::Decode`] where the instruction has not been lowered yet.
    pub(crate) ops: Box<[Op; PAGE_INSNS]>,
}

impl CodePage {
    /// The decoded instruction at index `i` of this page (at `pc`): from the cache, or fetched
    /// and decoded now.
    #[inline(always)]
    pub(crate) fn inst(
        &mut self,
        mem: &mut dyn GuestMemory,
        i: usize,
        pc: u64,
    ) -> Result<Inst, Fault> {
        let i = i & (PAGE_INSNS - 1);
        if self.decoded[i / 64] & (1 << (i % 64)) != 0 {
            return Ok(self.insts[i]);
        }
        let word = mem.fetch(pc).map_err(|fault| Fault::Memory { pc, fault })?;
        let inst = decode(word);
        self.insts[i] = inst;
        self.decoded[i / 64] |= 1 << (i % 64);
        Ok(inst)
    }

    /// The decoded instruction at index `i`, known to be decoded (its shadow slot is lowered).
    #[inline(always)]
    pub(crate) fn decoded(&self, i: usize) -> Inst {
        self.insts[i & (PAGE_INSNS - 1)]
    }
}

impl Drop for CodeCache {
    fn drop(&mut self) {
        LIVE_PAGES.fetch_sub(self.pages.len(), Ordering::Relaxed);
    }
}

/// See the module documentation.
pub(crate) struct CodeCache {
    /// The address of the memory object (the address space) the cache last ran on; 0: none.
    space: usize,
    /// The memory's code epoch when the cache last looked.
    epoch: u64,
    /// Bumped whenever the epoch moved: pages whose `checked` differs must be revalidated.
    generation: u32,
    pages: Vec<CodePage>,
    map: BTreeMap<u64, u32>,
    /// Empty until the first page is entered (so an empty cache costs no allocation).
    index: Vec<(u64, u32)>,
    /// The page execution is in (`vpn`, slot), or `u64::MAX`.
    cur_vpn: u64,
    cur: u32,
}

impl CodeCache {
    pub(crate) const fn new() -> Self {
        Self {
            space: 0,
            epoch: u64::MAX,
            generation: 0,
            pages: Vec::new(),
            map: BTreeMap::new(),
            index: Vec::new(),
            cur_vpn: u64::MAX,
            cur: 0,
        }
    }

    /// Forgets every decoded page (they are decoded again when they run).
    pub(crate) fn clear(&mut self) {
        LIVE_PAGES.fetch_sub(self.pages.len(), Ordering::Relaxed);
        self.pages = Vec::new();
        self.map.clear();
        self.index = Vec::new();
        self.cur_vpn = u64::MAX;
    }

    /// The address space the cache last ran on (see [`CodeCache::adopt`]).
    #[inline(always)]
    pub(crate) fn space(&self) -> usize {
        self.space
    }

    /// The cache runs on the address space `space` now. Another space than last time: forget the
    /// epoch it saw and the current page, so every page is checked against its code version
    /// before it runs again.
    #[inline(always)]
    pub(crate) fn adopt(&mut self, space: usize) {
        if space != self.space {
            self.space = space;
            self.epoch = u64::MAX;
            self.cur_vpn = u64::MAX;
        }
    }

    /// The code epoch the cache last saw.
    #[inline(always)]
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Notices code changes in `mem` since the last call (cheap when there were none).
    #[inline(always)]
    pub(crate) fn sync(&mut self, mem: &dyn GuestMemory) {
        let epoch = mem.code_epoch();
        if epoch != self.epoch {
            self.epoch = epoch;
            self.generation = self.generation.wrapping_add(1);
            self.cur_vpn = u64::MAX;
        }
    }

    /// The decoded instruction at `pc` (4-byte aligned).
    #[inline(always)]
    pub(crate) fn get(&mut self, mem: &mut dyn GuestMemory, pc: u64) -> Result<Inst, Fault> {
        let page = self.page(mem, pc);
        page.inst(mem, (pc >> 2) as usize, pc)
    }

    /// The page holding `pc`, made current (and revalidated if code may have changed).
    #[inline(always)]
    pub(crate) fn page(&mut self, mem: &dyn GuestMemory, pc: u64) -> &mut CodePage {
        let vpn = pc >> PAGE_SHIFT;
        if vpn != self.cur_vpn {
            self.enter(mem, vpn, pc);
        }
        &mut self.pages[self.cur as usize]
    }

    /// Makes `vpn`'s page current: finds or creates its slot and revalidates it if code may
    /// have changed since it was last checked.
    #[cold]
    fn enter(&mut self, mem: &dyn GuestMemory, vpn: u64, pc: u64) {
        if self.index.is_empty() {
            self.index = alloc::vec![(u64::MAX, 0); INDEX_LEN];
        }
        let hash = (vpn as usize) & (INDEX_LEN - 1);
        let slot = match self.index[hash] {
            (v, s) if v == vpn => Some(s),
            _ => self.map.get(&vpn).copied(),
        };
        let slot = match slot {
            Some(s) => {
                let page = &mut self.pages[s as usize];
                if page.checked != self.generation {
                    let version = mem.code_version(pc);
                    if version != page.version {
                        page.version = version;
                        page.decoded = [0; PAGE_INSNS / 64];
                        page.ops.fill(Op::Decode);
                    }
                    page.checked = self.generation;
                }
                s
            }
            None => {
                if self.pages.len() >= MAX_PAGES {
                    LIVE_PAGES.fetch_sub(self.pages.len(), Ordering::Relaxed);
                    self.pages.clear();
                    self.map.clear();
                    self.index.fill((u64::MAX, 0));
                }
                LIVE_PAGES.fetch_add(1, Ordering::Relaxed);
                let s = self.pages.len() as u32;
                self.pages.push(CodePage {
                    vpn,
                    version: mem.code_version(pc),
                    checked: self.generation,
                    decoded: [0; PAGE_INSNS / 64],
                    insts: page_array(Inst::Undefined),
                    ops: page_array(Op::Decode),
                });
                self.map.insert(vpn, s);
                s
            }
        };
        debug_assert_eq!(self.pages[slot as usize].vpn, vpn);
        self.index[hash] = (vpn, slot);
        self.cur_vpn = vpn;
        self.cur = slot;
    }
}

/// `PAGE_INSNS` copies of `value`, written in place on the heap (an array built by value would
/// pass through the stack).
fn page_array<T: Copy>(value: T) -> Box<[T; PAGE_INSNS]> {
    let slice = alloc::vec![value; PAGE_INSNS].into_boxed_slice();
    match slice.try_into() {
        Ok(array) => array,
        Err(_) => unreachable!("a vector of PAGE_INSNS elements"),
    }
}
