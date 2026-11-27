//! The ahead-of-time translations linked into this module.
//!
//! Every Wasm artifact that contains the engine links an object made by
//! [`wasmshim_aarch64_translate::aot::object`] (an empty one when nothing was translated), which defines
//! the two accessor functions below. Natively there are no translations.

#![allow(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use wasmshim_aarch64_translate::aot::{Directory, Entry};

use crate::state::instance_state;

#[cfg(target_arch = "wasm32")]
unsafe extern "C" {
    fn linux_aot_directory() -> *const u8;
    fn linux_aot_directory_len() -> usize;
}

/// The linked directory, if it holds any translation of this translator version.
pub fn directory() -> Option<Directory<'static>> {
    #[cfg(target_arch = "wasm32")]
    {
        // SAFETY: the linked object defines both functions; the directory is a read-only data
        // segment of this module that lives as long as the instance.
        let bytes = unsafe {
            core::slice::from_raw_parts(linux_aot_directory(), linux_aot_directory_len())
        };
        wasmshim_aarch64_translate::aot::directory(bytes).filter(|d| d.pages() > 0)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        None
    }
}

instance_state! {
    /// Per page record of the directory, its entries sorted by page offset: built at the
    /// page's first use and kept for the instance (bounded by the directory).
    fn index_cell() -> *mut Vec<Option<Box<[Entry]>>> = Vec::new();
}

/// The translated entry at `offset` of the directory's page record `page`, if it has one.
/// Where the directory lists an offset twice, the later record wins.
pub(crate) fn entry(dir: &Directory<'_>, page: usize, offset: u16) -> Option<Entry> {
    // SAFETY: one thread reaches the cell (`state`), and no reference into it outlives this
    // function, which calls nothing that re-enters the engine.
    let index = unsafe { &mut *index_cell() };
    if index.len() != dir.pages() {
        *index = (0..dir.pages()).map(|_| None).collect();
    }
    let entries = index.get_mut(page)?.get_or_insert_with(|| {
        let mut v: Vec<Entry> = dir.page_entries(page).collect();
        // Stable: records of one offset stay in directory order; the last one is kept.
        v.sort_by_key(|e| e.offset);
        v.reverse();
        v.dedup_by_key(|e| e.offset);
        v.reverse();
        v.into_boxed_slice()
    });
    entries
        .binary_search_by_key(&offset, |e| e.offset)
        .ok()
        .map(|i| entries[i])
}
