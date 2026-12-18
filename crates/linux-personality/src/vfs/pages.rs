//! File pages for lazy mappings: a [`PageSource`] over a file's bytes (`execve`'s segments,
//! `mmap` of a file), as they were when the mapping was made, or, for a file whose bytes are in
//! a memory object, as they are when a page is first asked for.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};

use wasmshim_cpu::{PAGE_SIZE, PageRef, PageSource, PageSourceError};
use wasmshim_linux_abi::Errno;

use crate::host::Blob;

/// The image blob, shared by the VFS and the file pages that read from it.
pub type SharedBlob = Rc<RefCell<Box<dyn Blob>>>;

/// A regular file's contents, taken for a mapping (cheap: nothing is read or copied). All but
/// [`FileContents::Pages`] are frozen at the moment they were taken. See
/// [`super::Vfs::file_contents`].
#[derive(Clone)]
pub enum FileContents {
    /// `len` bytes at `base` in the image blob (which never changes).
    Image {
        blob: SharedBlob,
        base: u64,
        len: u64,
    },
    /// An in-memory file's contents (a later write to the file copies it first).
    Mem(Rc<Vec<u8>>),
    /// A file of a disk's file system, read through its reader.
    Disk {
        disk: super::disk::Disk,
        file: u32,
        len: u64,
    },
    /// A file whose bytes are in a memory object (its page cache: a file mapped shared, a
    /// memfd), the first `len` of them. Not frozen: read as the object is when a page is first
    /// asked for, as Linux reads a privately mapped file's pages not yet written to, so many
    /// private mappings of a large file hold no copy of it each. Linux goes on showing the
    /// file's changes in a page that was read and not written; here a page read is the
    /// mapping's from then on.
    Pages { mem: crate::shm::MemRef, len: u64 },
}

impl FileContents {
    /// The size in bytes.
    pub fn len(&self) -> u64 {
        match self {
            Self::Image { len, .. } => *len,
            Self::Mem(v) => v.len() as u64,
            Self::Disk { len, .. } => *len,
            Self::Pages { len, .. } => *len,
        }
    }

    /// Reads bytes at `offset` into `buf`: how many (fewer at the end).
    pub(crate) fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let len = self.len();
        if offset >= len {
            return Ok(0);
        }
        let n = buf.len().min((len - offset) as usize);
        let buf = &mut buf[..n];
        match self {
            Self::Image { blob, base, .. } => blob
                .try_borrow_mut()
                .map_err(|_| Errno::EIO)?
                .read_at(base + offset, buf)
                .map_err(|_| Errno::EIO)?,
            Self::Mem(v) => buf.copy_from_slice(&v[offset as usize..offset as usize + n]),
            Self::Disk { disk, file, .. } => {
                if disk.read(*file, offset, buf)? != n {
                    return Err(Errno::EIO);
                }
            }
            Self::Pages { mem, .. } => mem.pages.read(offset, buf).map_err(|_| Errno::EIO)?,
        }
        Ok(n)
    }

    /// For contents that never change while a page read from them is held: what holds the
    /// bytes (its address), the file's number there, and where the file starts in it.
    /// `None` for a memory object's, which a shared mapping changes in place.
    fn frozen_id(&self) -> Option<(usize, u32, u64)> {
        match self {
            Self::Image { blob, base, .. } => {
                Some((Rc::as_ptr(blob).cast::<()>() as usize, 0, *base))
            }
            Self::Mem(v) => Some((Rc::as_ptr(v).cast::<()>() as usize, 0, 0)),
            Self::Disk { disk, file, .. } => Some((disk.id(), *file, 0)),
            Self::Pages { .. } => None,
        }
    }

    /// Whether `other` is these very bytes: both frozen, of one holder, at one place, as long.
    #[cfg(any(feature = "ext4", feature = "erofs"))]
    pub(crate) fn same(&self, other: &Self) -> bool {
        self.frozen_id().is_some()
            && self.frozen_id() == other.frozen_id()
            && self.len() == other.len()
    }

    /// `true` for an empty file.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Pages from byte `start`, with the file's bytes up to `end` (clipped to its size) and
    /// zeros after: page `k` holds bytes `start + k * PAGE_SIZE ..`. Nothing is read until a
    /// page is asked for.
    pub fn pages(&self, start: u64, end: u64) -> Rc<dyn PageSource> {
        Rc::new(FilePages {
            data: self.clone(),
            start,
            end: end.min(self.len()),
        })
    }
}

/// Pages of a file from byte `start`, with its bytes up to `end` and zeros after.
struct FilePages {
    data: FileContents,
    start: u64,
    end: u64,
}

impl FilePages {
    /// Page `index`'s place: its first byte, and its key if the file is frozen.
    fn place(&self, index: u64) -> Result<(u64, u64, Option<CleanKey>), PageSourceError> {
        let from = index
            .checked_mul(PAGE_SIZE)
            .and_then(|o| o.checked_add(self.start))
            .ok_or(PageSourceError)?;
        let to = from.saturating_add(PAGE_SIZE).min(self.end);
        let key = self.data.frozen_id().map(|(owner, file, base)| CleanKey {
            owner,
            file,
            offset: base.wrapping_add(from),
            len: to.saturating_sub(from) as u16,
        });
        Ok((from, to, key))
    }
}

impl PageSource for FilePages {
    fn page(&self, index: u64) -> Result<PageRef, PageSourceError> {
        let (from, to, key) = self.place(index)?;
        if let Some(p) = key.as_ref().and_then(clean_page) {
            return Ok(p);
        }
        let mut page = [0u8; PAGE_SIZE as usize];
        if from < to {
            let n = (to - from) as usize;
            self.data
                .read_at(from, &mut page[..n])
                .map_err(|_| PageSourceError)?;
        }
        let page: PageRef = Rc::new(page);
        if let Some(key) = key {
            keep_clean_page(key, &page);
        }
        Ok(page)
    }

    /// A frozen file's page is named by where its bytes are (what holds them, the file's number
    /// there, the offset and how many are the file's): every mapping of those bytes names it so,
    /// and what holds them lives while a mapping does.
    fn key(&self, index: u64) -> Option<[u64; 3]> {
        let k = self.place(index).ok()?.2?;
        Some([
            k.owner as u64,
            u64::from(k.file) << 16 | u64::from(k.len),
            k.offset,
        ])
    }
}

/// A clean page of a frozen file: whose file (the address of what holds its bytes, and the
/// file's number on a disk), where in it, and how many of its bytes are the file's (the rest
/// zeros).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CleanKey {
    owner: usize,
    file: u32,
    offset: u64,
    len: u16,
}

/// The clean pages of frozen files that some address space holds, so that every mapping of
/// the same bytes (a library mapped by every process, a file mapped privately by many) holds
/// one page between them, as Linux's page cache does: an address space copies a page before it
/// writes to it. A page is kept here only while an address space holds it, and a page held
/// keeps the source that read it, so the bytes under a key cannot change while it is found.
struct CleanPages {
    pages: BTreeMap<CleanKey, Weak<[u8; PAGE_SIZE as usize]>>,
    /// Inserts since the last sweep of dead entries.
    inserts: usize,
}

thread_local! {
    static CLEAN: RefCell<CleanPages> = const {
        RefCell::new(CleanPages {
            pages: BTreeMap::new(),
            inserts: 0,
        })
    };
}

fn clean_page(key: &CleanKey) -> Option<PageRef> {
    CLEAN.with(|c| c.borrow().pages.get(key).and_then(Weak::upgrade))
}

fn keep_clean_page(key: CleanKey, page: &PageRef) {
    CLEAN.with(|c| {
        let mut c = c.borrow_mut();
        c.pages.insert(key, Rc::downgrade(page));
        c.inserts += 1;
        if c.inserts >= c.pages.len().max(4096) {
            c.pages.retain(|_, p| p.strong_count() > 0);
            c.inserts = 0;
        }
    });
}

/// How many clean file pages are shared through [`CleanPages`] now, and how many entries it
/// keeps (some may be dead until the next sweep).
pub(crate) fn clean_pages() -> (usize, usize) {
    CLEAN.with(|c| {
        let c = c.borrow();
        (
            c.pages.values().filter(|p| p.strong_count() > 0).count(),
            c.pages.len(),
        )
    })
}
