//! [`SharedPages`]: the memory objects [`crate::PagedMemory`] maps shared.

use alloc::boxed::Box;
use alloc::collections::{BTreeMap, BTreeSet};
use alloc::rc::Rc;
use alloc::vec::Vec;

use core::any::Any;
use core::cell::{Cell, RefCell};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::memory::{PAGE_SIZE, PageSource, PageSourceError, SharedMemory};

const PAGE: usize = PAGE_SIZE as usize;

/// One page of an object. Boxed, so its address is stable for as long as the object lives:
/// engines keep host addresses of mapped pages in their TLBs ([`crate::PagedMemory::host_read_page`]).
type Frame = Box<RefCell<[u8; PAGE]>>;

/// Moves whenever code in *some* shared page may have changed (a store to an object that is
/// mapped executable anywhere). Every [`crate::PagedMemory`] adds it to its code epoch, so code
/// caches revalidate: a store through one address space's writable mapping can change code
/// that another address space (or another range of the same one) executes.
static SHARED_CODE: AtomicU64 = AtomicU64::new(0);

/// The global shared-code counter (see [`SHARED_CODE`]).
pub(crate) fn shared_code_epoch() -> u64 {
    SHARED_CODE.load(Ordering::Relaxed)
}

/// Moves when an object that tracks its stores ([`SharedMemory::take_dirty`]) starts a new
/// period after handing pages out for direct writes: engines drop their direct write entries
/// for shared pages, so the next store to such a page asks again (and is recorded).
static SHARED_WRITES: AtomicU64 = AtomicU64::new(0);

/// Pages held by every memory object together, but those allocated for reading only (memory
/// accounting).
static SHARED_FRAMES: AtomicU64 = AtomicU64::new(0);

/// How many pages every [`SharedPages`] object holds together: page caches of files mapped
/// shared, shared anonymous memory, memory files and segments. A page counts once it is written
/// (or allocated to be): a page allocated only to be read (an engine's direct reads, a fetch) is
/// held but not counted, so the count is the same whichever engine ran the guest, and however
/// it read its memory.
pub fn shared_pages() -> u64 {
    SHARED_FRAMES.load(Ordering::Relaxed)
}

/// A memory object for [`crate::PagedMemory`]: a sparse set of pages, each allocated on its
/// first write (or first direct host access) and then kept, at a fixed host address, until the
/// object is dropped. Pages never written read as zeros, or as the pages of the object's
/// [`PageSource`] (a file's page cache starts as the file's bytes and fills page by page).
pub struct SharedPages {
    frames: RefCell<BTreeMap<u64, Frame>>,
    /// The frames allocated for reading only ([`SharedPages::host_page`], a fetch): not in
    /// [`shared_pages`] until they are written.
    read_only: RefCell<BTreeSet<u64>>,
    source: Option<Rc<dyn PageSource>>,
    /// Source pages at or above this index read as zeros (truncated away).
    source_limit: Cell<u64>,
    /// Some mapping of this object has been executable: stores must keep code caches exact.
    exec: Cell<bool>,
    /// Bumped while `exec` when every page's bytes may have changed (a truncation of the
    /// source); part of every mapped page's code version.
    code_gen: Cell<u32>,
    /// Per page, bumped on every store to it while `exec` (part of its code version): a store
    /// changes the code of the page it is in, and no other.
    page_gens: RefCell<BTreeMap<u64, u32>>,
    /// Store tracking ([`SharedMemory::take_dirty`]): the pages stored to, or handed out for
    /// direct writes, since the last take; `None` until the first take.
    dirty: RefCell<Option<BTreeSet<u64>>>,
    /// A page was handed out for direct writes since the last take.
    handed: Cell<bool>,
    /// Pages that cannot be listed changed since the last take (a truncation over a source).
    all: Cell<bool>,
}

impl Default for SharedPages {
    fn default() -> Self {
        Self::new(None)
    }
}

impl Drop for SharedPages {
    fn drop(&mut self) {
        let counted = self.frames.get_mut().len() - self.read_only.get_mut().len();
        SHARED_FRAMES.fetch_sub(counted as u64, Ordering::Relaxed);
    }
}

impl SharedPages {
    /// An object whose unwritten pages read as `source`'s pages (or as zeros without one).
    /// The source must be pure (see [`PageSource`]).
    pub fn new(source: Option<Rc<dyn PageSource>>) -> Self {
        Self {
            frames: RefCell::new(BTreeMap::new()),
            read_only: RefCell::new(BTreeSet::new()),
            source,
            source_limit: Cell::new(u64::MAX),
            exec: Cell::new(false),
            code_gen: Cell::new(0),
            page_gens: RefCell::new(BTreeMap::new()),
            dirty: RefCell::new(None),
            handed: Cell::new(false),
            all: Cell::new(false),
        }
    }

    /// A counter that moves when some object that tracks its stores starts a new period after
    /// handing pages out for direct writes. An engine that keeps direct write entries for shared
    /// pages drops them when it moves (before it runs code again), so every later store to such a
    /// page is recorded ([`SharedMemory::take_dirty`]).
    pub fn write_epoch() -> u64 {
        SHARED_WRITES.load(Ordering::Relaxed)
    }

    /// Records a store (or a hand-out for direct writes) to page `index` while tracking.
    fn mark(&self, index: u64) {
        if let Some(set) = self.dirty.borrow_mut().as_mut() {
            set.insert(index);
        }
    }

    /// A counter that moves whenever code in some shared page anywhere may have changed (part of
    /// every [`crate::PagedMemory`]'s code epoch). An engine that keeps direct write entries for
    /// shared pages drops them when it moves: the object may have become executable.
    pub fn code_epoch() -> u64 {
        shared_code_epoch()
    }

    /// Number of pages allocated so far.
    pub fn resident_pages(&self) -> usize {
        self.frames.borrow().len()
    }

    /// The initial contents of page `index`.
    fn initial(&self, index: u64) -> Result<[u8; PAGE], PageSourceError> {
        match &self.source {
            Some(src) if index < self.source_limit.get() => Ok(*src.page(index)?),
            _ => Ok([0; PAGE]),
        }
    }

    /// Allocates page `index` if it is not yet, to be written: it counts in [`shared_pages`].
    pub(crate) fn materialize(&self, index: u64) -> Result<(), PageSourceError> {
        self.allocate(index, true)
    }

    /// Allocates page `index` if it is not yet, to be read only: it counts in [`shared_pages`]
    /// once it is written.
    pub(crate) fn materialize_to_read(&self, index: u64) -> Result<(), PageSourceError> {
        self.allocate(index, false)
    }

    fn allocate(&self, index: u64, counted: bool) -> Result<(), PageSourceError> {
        if self.frames.borrow().contains_key(&index) {
            if counted && self.read_only.borrow_mut().remove(&index) {
                SHARED_FRAMES.fetch_add(1, Ordering::Relaxed);
            }
            return Ok(());
        }
        let page = self.initial(index)?;
        self.frames
            .borrow_mut()
            .insert(index, Box::new(RefCell::new(page)));
        if counted {
            SHARED_FRAMES.fetch_add(1, Ordering::Relaxed);
        } else {
            self.read_only.borrow_mut().insert(index);
        }
        Ok(())
    }

    /// The pages this object counts in [`shared_pages`]: those written, or allocated to be
    /// written, and not those allocated only to be read. Two engines that ran the same guest
    /// count the same here.
    pub fn counted_pages(&self) -> usize {
        self.frames.borrow().len() - self.read_only.borrow().len()
    }

    /// Runs `f` on the contents of page `index` (without allocating it).
    pub(crate) fn with_page<R>(
        &self,
        index: u64,
        f: impl FnOnce(&[u8; PAGE]) -> R,
    ) -> Result<R, PageSourceError> {
        if let Some(frame) = self.frames.borrow().get(&index) {
            return Ok(f(&frame.borrow()));
        }
        let page = self.initial(index)?;
        Ok(f(&page))
    }

    /// Runs `f` on page `index` for writing (allocating it first).
    pub(crate) fn with_page_mut<R>(
        &self,
        index: u64,
        f: impl FnOnce(&mut [u8; PAGE]) -> R,
    ) -> Result<R, PageSourceError> {
        self.materialize(index)?;
        self.stored(index);
        self.mark(index);
        let frames = self.frames.borrow();
        let frame = frames.get(&index).ok_or(PageSourceError)?;
        Ok(f(&mut frame.borrow_mut()))
    }

    /// The host address of page `index` (allocating it to be read), for engines' direct reads.
    pub(crate) fn host_page(&self, index: u64) -> Result<usize, PageSourceError> {
        self.materialize_to_read(index)?;
        self.frame_address(index)
    }

    fn frame_address(&self, index: u64) -> Result<usize, PageSourceError> {
        let frames = self.frames.borrow();
        let frame = frames.get(&index).ok_or(PageSourceError)?;
        Ok(frame.as_ptr() as usize)
    }

    /// The host address of page `index` for an engine's direct writes: while the object tracks
    /// its stores, the page counts as stored to (the engine writes it without telling us).
    pub(crate) fn host_write_page(&self, index: u64) -> Result<usize, PageSourceError> {
        self.materialize(index)?;
        let host = self.frame_address(index)?;
        if self.dirty.borrow().is_some() {
            self.mark(index);
            self.handed.set(true);
        }
        Ok(host)
    }

    /// Records a store to page `index`: its code in any executable mapping of this object may
    /// have changed.
    fn stored(&self, index: u64) {
        if self.exec.get() {
            let mut gens = self.page_gens.borrow_mut();
            let g = gens.entry(index).or_insert(0);
            *g = g.wrapping_add(1);
            SHARED_CODE.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Records a change to every page's bytes (pages a source gave read as zeros now).
    fn stored_all(&self) {
        if self.exec.get() {
            self.code_gen.set(self.code_gen.get().wrapping_add(1));
            SHARED_CODE.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Some mapping of this object became executable.
    pub(crate) fn note_exec(&self) {
        if !self.exec.get() {
            self.exec.set(true);
            SHARED_CODE.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// `true` once some mapping of this object has been executable (direct host writes are
    /// refused from then on, so every store keeps code caches exact).
    pub(crate) fn exec(&self) -> bool {
        self.exec.get()
    }

    /// Page `index`'s code generation (see [`crate::GuestMemory::code_version`]): the object's and
    /// the page's own, which only grow, so their sum moves whenever either does.
    pub(crate) fn code_gen(&self, index: u64) -> u32 {
        let own = self.page_gens.borrow().get(&index).copied().unwrap_or(0);
        self.code_gen.get().wrapping_add(own)
    }
}

/// Splits `[offset, offset + len)` into `(page index, offset in page, start in the buffer,
/// length)` pieces.
fn pieces(offset: u64, len: usize) -> impl Iterator<Item = (u64, usize, usize, usize)> {
    let mut done = 0usize;
    core::iter::from_fn(move || {
        if done >= len {
            return None;
        }
        let at = offset.checked_add(done as u64)?;
        let in_page = (at % PAGE_SIZE) as usize;
        let n = (PAGE - in_page).min(len - done);
        let piece = (at / PAGE_SIZE, in_page, done, n);
        done += n;
        Some(piece)
    })
}

impl SharedMemory for SharedPages {
    fn read(&self, offset: u64, buf: &mut [u8]) -> Result<(), PageSourceError> {
        if offset.checked_add(buf.len() as u64).is_none() {
            return Err(PageSourceError);
        }
        for (index, at, start, n) in pieces(offset, buf.len()) {
            self.with_page(index, |p| {
                buf[start..start + n].copy_from_slice(&p[at..at + n]);
            })?;
        }
        Ok(())
    }

    fn write(&self, offset: u64, data: &[u8]) -> Result<(), PageSourceError> {
        if offset.checked_add(data.len() as u64).is_none() {
            return Err(PageSourceError);
        }
        for (index, at, start, n) in pieces(offset, data.len()) {
            let bytes = &data[start..start + n];
            if n == PAGE && !self.frames.borrow().contains_key(&index) {
                // A whole page written over: what the source held there is never read.
                let mut page = [0u8; PAGE];
                page.copy_from_slice(bytes);
                self.frames
                    .borrow_mut()
                    .insert(index, Box::new(RefCell::new(page)));
                SHARED_FRAMES.fetch_add(1, Ordering::Relaxed);
                self.stored(index);
                self.mark(index);
                continue;
            }
            self.with_page_mut(index, |p| p[at..at + n].copy_from_slice(bytes))?;
        }
        Ok(())
    }

    fn zero_from(&self, offset: u64) -> Result<(), PageSourceError> {
        let index = offset / PAGE_SIZE;
        let at = (offset % PAGE_SIZE) as usize;
        let mut first_whole = index;
        if at != 0 {
            // The page holding `offset` keeps its head; its tail becomes zero.
            let has_tail = self.with_page(index, |p| p[at..].iter().any(|&b| b != 0))?;
            if has_tail {
                self.with_page_mut(index, |p| p[at..].fill(0))?;
            }
            first_whole = index + 1;
        }
        if first_whole < self.source_limit.get() {
            if self.source.is_some() {
                // Unallocated source pages from here on read as zeros now: not listable.
                self.all.set(true);
                self.stored_all();
            }
            self.source_limit.set(first_whole);
        }
        for (&index, frame) in self.frames.borrow().range(first_whole..) {
            let mut page = frame.borrow_mut();
            if page.iter().any(|&b| b != 0) {
                page.fill(0);
                self.stored(index);
                self.mark(index);
            }
        }
        Ok(())
    }

    fn zero_range(&self, offset: u64, len: u64) -> Result<(), PageSourceError> {
        let end = offset.checked_add(len).ok_or(PageSourceError)?;
        if offset >= end {
            return Ok(());
        }
        // A page in part: zeroed where it has bytes there (made if a source gives it some).
        let part = |index: u64, from: usize, to: usize| -> Result<(), PageSourceError> {
            if self.with_page(index, |p| p[from..to].iter().any(|&b| b != 0))? {
                self.with_page_mut(index, |p| p[from..to].fill(0))?;
            }
            Ok(())
        };
        let (first, last) = (offset / PAGE_SIZE, (end - 1) / PAGE_SIZE);
        let (head, tail) = (
            (offset % PAGE_SIZE) as usize,
            ((end - 1) % PAGE_SIZE) as usize + 1,
        );
        if first == last {
            return part(first, head, tail);
        }
        let mut whole = first..last + 1;
        if head != 0 {
            part(first, head, PAGE)?;
            whole.start += 1;
        }
        if tail != PAGE {
            part(last, 0, tail)?;
            whole.end -= 1;
        }
        // Whole pages: those held, and those a source still gives bytes to.
        for (&index, frame) in self.frames.borrow().range(whole.clone()) {
            let mut page = frame.borrow_mut();
            if page.iter().any(|&b| b != 0) {
                page.fill(0);
                self.stored(index);
                self.mark(index);
            }
        }
        if self.source.is_some() {
            for index in whole.start..whole.end.min(self.source_limit.get()) {
                if !self.frames.borrow().contains_key(&index) {
                    part(index, 0, PAGE)?;
                }
            }
        }
        Ok(())
    }

    fn counted(&self, index: u64) -> bool {
        self.frames.borrow().contains_key(&index) && !self.read_only.borrow().contains(&index)
    }

    fn write_uncounted(&self, pages: &[(u64, &[u8])]) -> Result<(), PageSourceError> {
        for &(offset, data) in pages {
            if !offset.is_multiple_of(PAGE_SIZE) || data.len() != PAGE {
                return Err(PageSourceError);
            }
            let index = offset / PAGE_SIZE;
            let mut frames = self.frames.borrow_mut();
            match frames.get(&index) {
                Some(frame) => frame.borrow_mut().copy_from_slice(data),
                None => {
                    let mut page = [0u8; PAGE];
                    page.copy_from_slice(data);
                    frames.insert(index, Box::new(RefCell::new(page)));
                    self.read_only.borrow_mut().insert(index);
                }
            }
            drop(frames);
            self.stored(index);
            self.mark(index);
        }
        Ok(())
    }

    fn into_any(self: Rc<Self>) -> Rc<dyn Any> {
        self
    }

    fn take_dirty(&self) -> Option<Vec<u64>> {
        let taken = self.dirty.borrow_mut().replace(BTreeSet::new());
        let all = self.all.replace(false);
        // Pages handed out for direct writes may be written again without telling us: engines
        // drop those entries before they run again. On the first take any earlier hand-out
        // went unrecorded, so they drop theirs too.
        if self.handed.replace(false) || taken.is_none() {
            SHARED_WRITES.fetch_add(1, Ordering::Relaxed);
        }
        match taken {
            Some(set) if !all => Some(set.into_iter().collect()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::PageRef;

    struct Ones;
    impl PageSource for Ones {
        fn page(&self, _index: u64) -> Result<PageRef, PageSourceError> {
            Ok(Rc::new([1; PAGE]))
        }
    }

    #[test]
    fn a_page_allocated_to_be_read_counts_once_written() {
        let o = SharedPages::new(Some(Rc::new(Ones)));
        o.host_page(0).unwrap();
        o.host_page(0).unwrap();
        assert_eq!(
            (o.resident_pages(), o.counted_pages()),
            (1, 0),
            "held, not counted"
        );
        let mut b = [0u8; 2];
        o.read(0, &mut b).unwrap();
        assert_eq!(b, [1, 1]);
        o.write(1, &[5]).unwrap();
        assert_eq!((o.resident_pages(), o.counted_pages()), (1, 1));
        o.write(1, &[6]).unwrap();
        assert_eq!(o.counted_pages(), 1, "counted once");
        o.host_page(1).unwrap();
        o.host_write_page(1).unwrap();
        assert_eq!((o.resident_pages(), o.counted_pages()), (2, 2));
        o.host_page(2).unwrap();
        o.write(2 * PAGE as u64, &[1; PAGE]).unwrap();
        assert_eq!(
            (o.resident_pages(), o.counted_pages()),
            (3, 3),
            "a whole page written"
        );
    }

    #[test]
    fn reads_writes_and_zeroes() {
        let o = SharedPages::new(None);
        let mut b = [9u8; 10];
        o.read(4090, &mut b).unwrap();
        assert_eq!(b, [0; 10]);
        assert_eq!(o.resident_pages(), 0, "reads allocate nothing");
        o.write(4090, &[7; 10]).unwrap();
        assert_eq!(o.resident_pages(), 2);
        o.read(4090, &mut b).unwrap();
        assert_eq!(b, [7; 10]);
        o.zero_from(4093).unwrap();
        o.read(4090, &mut b).unwrap();
        assert_eq!(b, [7, 7, 7, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn tracks_stores_and_direct_write_hand_outs() {
        let o = SharedPages::new(None);
        o.write(0, &[1]).unwrap();
        let e0 = SharedPages::write_epoch();
        assert_eq!(o.take_dirty(), None, "the first take starts tracking");
        assert!(
            SharedPages::write_epoch() > e0,
            "earlier hand-outs went unrecorded"
        );
        assert_eq!(o.take_dirty(), Some(Vec::new()));
        o.write(PAGE_SIZE + 5, &[2; 4096]).unwrap();
        let mut b = [0u8; 8];
        o.read(9 * PAGE_SIZE, &mut b).unwrap();
        o.host_page(7).unwrap();
        assert_eq!(
            o.take_dirty(),
            Some(alloc::vec![1, 2]),
            "reads count for nothing"
        );
        let e1 = SharedPages::write_epoch();
        o.host_write_page(4).unwrap();
        assert_eq!(
            SharedPages::write_epoch(),
            e1,
            "moves at the take, not the hand-out"
        );
        assert_eq!(o.take_dirty(), Some(alloc::vec![4]));
        assert!(
            SharedPages::write_epoch() > e1,
            "engines drop their write entries"
        );
        let e2 = SharedPages::write_epoch();
        o.write(3 * PAGE_SIZE, &[3]).unwrap();
        o.zero_from(PAGE_SIZE + 8).unwrap();
        assert_eq!(o.take_dirty(), Some(alloc::vec![1, 2, 3]));
        assert_eq!(SharedPages::write_epoch(), e2, "no hand-out, no move");
        let s = SharedPages::new(Some(Rc::new(Ones)));
        assert_eq!(s.take_dirty(), None);
        s.zero_from(PAGE_SIZE).unwrap();
        assert_eq!(
            s.take_dirty(),
            None,
            "source pages read as zeros now: unlistable"
        );
        assert_eq!(s.take_dirty(), Some(Vec::new()));
    }

    #[test]
    fn source_pages_fill_and_truncate_away() {
        let o = SharedPages::new(Some(Rc::new(Ones)));
        let mut b = [0u8; 4];
        o.read(2 * PAGE_SIZE, &mut b).unwrap();
        assert_eq!(b, [1; 4]);
        o.write(0, &[5]).unwrap();
        o.read(0, &mut b).unwrap();
        assert_eq!(b, [5, 1, 1, 1]);
        o.zero_from(PAGE_SIZE + 2).unwrap();
        o.read(PAGE_SIZE, &mut b).unwrap();
        assert_eq!(b, [1, 1, 0, 0]);
        o.read(3 * PAGE_SIZE, &mut b).unwrap();
        assert_eq!(b, [0; 4], "source pages past the truncation read as zeros");
    }

    /// A source that fails every page: whatever reads it fails.
    struct Failing;

    impl PageSource for Failing {
        fn page(&self, _index: u64) -> Result<PageRef, PageSourceError> {
            Err(PageSourceError)
        }
    }

    #[test]
    fn a_whole_page_written_never_reads_the_source() {
        let o = SharedPages::new(Some(Rc::new(Failing)));
        let page = [7u8; PAGE];
        o.write(PAGE_SIZE, &page).unwrap();
        o.write(3 * PAGE_SIZE + 1, &[0; 2 * PAGE - 1]).unwrap_err();
        let mut b = [0u8; PAGE];
        o.read(PAGE_SIZE, &mut b).unwrap();
        assert_eq!(b, page);
        assert!(
            o.read(0, &mut b).is_err(),
            "a page not written reads the source"
        );
    }
}
