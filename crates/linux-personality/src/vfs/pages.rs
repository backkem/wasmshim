//! File pages for lazy mappings: a [`PageSource`] over a file's bytes (`execve`'s segments,
//! `mmap` of a file), as they were when the mapping was made, or, for a file whose bytes are in
//! a memory object, as they are when a page is first asked for.

use std::cell::RefCell;
use std::rc::Rc;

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

impl PageSource for FilePages {
    fn page(&self, index: u64) -> Result<PageRef, PageSourceError> {
        let mut page = [0u8; PAGE_SIZE as usize];
        let from = index
            .checked_mul(PAGE_SIZE)
            .and_then(|o| o.checked_add(self.start))
            .ok_or(PageSourceError)?;
        let to = from.saturating_add(PAGE_SIZE).min(self.end);
        if from < to {
            let n = (to - from) as usize;
            self.data
                .read_at(from, &mut page[..n])
                .map_err(|_| PageSourceError)?;
        }
        Ok(Rc::new(page))
    }
}
