//! An LRU hash's order of use: which element a full map lets go of to take a new one.
//!
//! Linux keeps an approximate order (lists per CPU and a bit set on use) and does not promise
//! which element goes. Here the order is exact and the same on every run: the element used
//! longest ago goes. A use is a write: an element is used when it is made and each time it is
//! written again. A lookup by `bpf(2)` is not a use, as in Linux (gk: the system call's lookup does
//! not mark the element); a program's lookup would be, and none runs yet.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

/// The keys of one map from the least recently used.
#[derive(Clone, Debug, Default)]
pub(crate) struct Order {
    /// The stamp the next use takes.
    next: u64,
    by_use: BTreeMap<u64, Vec<u8>>,
    used_at: BTreeMap<Vec<u8>, u64>,
}

/// Two orders are the same when they put the same keys in the same order; their stamps are not
/// kept in a checkpoint.
impl PartialEq for Order {
    fn eq(&self, other: &Self) -> bool {
        self.by_use.values().eq(other.by_use.values())
    }
}

impl Eq for Order {}

impl Order {
    /// `key` is used now: it becomes the most recently used.
    pub(crate) fn touch(&mut self, key: &[u8]) {
        if let Some(t) = self.used_at.remove(key) {
            self.by_use.remove(&t);
        }
        if self.next == u64::MAX {
            self.renumber();
        }
        self.by_use.insert(self.next, key.to_vec());
        self.used_at.insert(key.to_vec(), self.next);
        self.next = self.next.saturating_add(1);
    }

    /// `key` is gone.
    pub(crate) fn remove(&mut self, key: &[u8]) {
        if let Some(t) = self.used_at.remove(key) {
            self.by_use.remove(&t);
        }
    }

    /// The key used longest ago.
    pub(crate) fn oldest(&self) -> Option<&Vec<u8>> {
        self.by_use.values().next()
    }

    /// The keys from the least recently used.
    pub(crate) fn keys(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.by_use.values()
    }

    /// Stamps from 0 again, in the same order.
    fn renumber(&mut self) {
        let keys: Vec<Vec<u8>> = core::mem::take(&mut self.by_use).into_values().collect();
        self.used_at.clear();
        self.next = 0;
        for k in keys {
            self.used_at.insert(k.clone(), self.next);
            self.by_use.insert(self.next, k);
            self.next += 1;
        }
    }
}
