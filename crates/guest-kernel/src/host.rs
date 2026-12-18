//! What a personality needs from its host, and how execution engines plug in.
//!
//! The substrate and its personalities are pure libraries: they never read a clock, an entropy
//! source or a file on their own. Everything nondeterministic or external comes through
//! [`Host`], so the same seed and the same host answers always give the same guest behaviour.

use alloc::boxed::Box;
use alloc::rc::Rc;
use alloc::vec::Vec;

use wasmshim_cpu::{
    GuestCpu, GuestMemory, PageRef, PageSource, PageSourceError, SharedMemory, SharedPages,
};

/// Services the embedder provides (in `wasmshim-linux-node`: WASI clocks/random/stdio).
pub trait Host {
    /// Monotonic time in nanoseconds (virtual under a deterministic host).
    fn monotonic_ns(&mut self) -> u64;
    /// Wall-clock time in nanoseconds since the Unix epoch.
    fn realtime_ns(&mut self) -> u64;
    /// Fills `buf` with (seeded) random bytes.
    fn random(&mut self, buf: &mut [u8]);
    /// Writes guest output to the host's stdout.
    fn stdout(&mut self, data: &[u8]);
    /// Writes guest output to the host's stderr.
    fn stderr(&mut self, data: &[u8]);
    /// Reads from the host's stdin into `buf`; returns 0 at end of input.
    fn stdin(&mut self, buf: &mut [u8]) -> usize;
    /// A diagnostic line from the personality itself (syscall trace, fatal signals). Never
    /// mixed into the guest's own stdout/stderr.
    fn diag(&mut self, line: &str);

    /// The embedder's debugger at an observer stop ([`crate::debug`]): the machine stands
    /// still until it answers. A stop that does not hold (`stop.hold == false`) reports a
    /// probe's hit for its action and is answered at once. The default resumes at once and
    /// changes nothing: an embedder without a debugger is never stopped.
    fn stop(
        &mut self,
        stop: &crate::debug::Stop,
        at: &mut dyn crate::debug::StopTarget,
    ) -> crate::debug::Resume {
        let _ = (stop, at);
        crate::debug::Resume::default()
    }
}
/// Read-only random access to a blob (a root filesystem image).
pub trait Blob {
    /// Total size in bytes.
    fn len(&self) -> u64;
    /// `true` if the blob is empty.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Fills `buf` from `offset`. Fails if the range leaves the blob or the host errs.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), BlobError>;
}

/// A blob read failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlobError {
    /// The range is outside the blob.
    OutOfRange,
    /// The host could not serve the read.
    Host,
}

impl core::fmt::Display for BlobError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::OutOfRange => "read outside the blob",
            Self::Host => "the host failed to read the blob",
        })
    }
}

impl core::error::Error for BlobError {}

/// How much memory the guest's pages take ([`Frontend::memory_counts`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryCounts {
    /// Pages of address spaces' own (anonymous and copied-on-write), each counted once.
    pub private_pages: u64,
    /// Pages of memory objects (page caches, shared memory).
    pub object_pages: u64,
    /// Page-table leaves.
    pub page_table_leaves: u64,
    /// Bytes of one page-table leaf.
    pub leaf_bytes: u64,
    /// Clean pages of files that several mappings share, where the frontend keeps them (an
    /// engine in its host); `None`: the personality's own count (the node's `memory:` line).
    pub clean_pages: Option<u64>,
}

/// An execution frontend: how guest code runs. A personality never names an ISA backend;
/// the embedder injects one (e.g. the `wasmshim-aarch64` interpreter with `PagedMemory`).
pub trait Frontend {
    /// A fresh CPU with every register zero.
    fn new_cpu(&self) -> Box<dyn GuestCpu>;
    /// The engine's counters, by name (`stat:engine`): which tier retired how
    /// much, translations, slow paths. Read-only and never guest-visible; the default has none.
    fn counters(&self) -> Vec<(&'static str, u64)> {
        Vec::new()
    }
    /// A fresh, empty address space.
    fn new_memory(&self) -> Box<dyn GuestMemory>;
    /// A new memory object that this frontend's address spaces can map shared
    /// ([`GuestMemory::map_shared`]), whose pages start as `source`'s (`(source, pages)`: the
    /// first `pages` pages of a pure page source; zeros past them). The default makes the
    /// [`SharedPages`] that `wasmshim_cpu::PagedMemory` (and the engines built on it) maps.
    fn new_shared_memory(
        &self,
        source: Option<(Rc<dyn PageSource>, u64)>,
    ) -> Result<Rc<dyn SharedMemory>, PageSourceError> {
        Ok(Rc::new(SharedPages::new(source.map(|(s, _)| s))))
    }

    /// Whether a checkpoint can save and restore what this frontend holds (`true`, the default):
    /// a frontend whose address spaces live elsewhere says `false`, and a checkpoint is refused.
    fn checkpoints(&self) -> bool {
        true
    }

    /// How much memory the guest's pages take where this frontend keeps them. The default is
    /// what `wasmshim_cpu::PagedMemory` and [`SharedPages`] count in this instance; a frontend
    /// whose pages live elsewhere (an engine in its host) asks there. Guest-visible
    /// (`/proc/meminfo`, `sysinfo`, memory pressure): an engine's counts must be its pages'.
    fn memory_counts(&self) -> MemoryCounts {
        let (page_table_leaves, leaf_bytes) = wasmshim_cpu::page_table_leaves();
        MemoryCounts {
            private_pages: wasmshim_cpu::private_pages(),
            object_pages: wasmshim_cpu::shared_pages(),
            page_table_leaves,
            leaf_bytes: leaf_bytes as u64,
            clean_pages: None,
        }
    }

    /// A frame of `page` for a restore, to give every address space that held that one page
    /// ([`GuestMemory::set_frame`]); `key` names it where it is a file's clean page
    /// ([`PageSource::key`]), for a frontend that keeps such pages elsewhere under their names.
    /// The default is [`wasmshim_cpu::new_frame`], which `wasmshim_cpu::PagedMemory` (and the
    /// engines built on it) shares; the page itself is the file's.
    fn new_frame(&self, page: PageRef, key: Option<[u64; 3]>) -> Rc<dyn core::any::Any> {
        let _ = key;
        wasmshim_cpu::new_frame(page)
    }
}
