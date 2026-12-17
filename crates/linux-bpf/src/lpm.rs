//! An LPM trie's prefixes: what a key's prefix is, the order `BPF_MAP_GET_NEXT_KEY` walks them
//! in, and the longest that matches an address.
//!
//! A key (`struct bpf_lpm_trie_key_u8`) is `prefixlen`, a `u32` in host order (little-endian
//! here), then the data, whose bits are counted from the most significant bit of its first byte,
//! as an address in network order is. Written from `Documentation/bpf/map_lpm_trie.rst` and the
//! uapi header.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;

/// A prefix: its length in bits and the key's data with every bit past that length cleared.
///
/// Prefixes are ordered as the walk of a binary trie that visits a node after both its subtrees,
/// the subtree of a 0 bit first: where two prefixes differ within the shorter's length, the one
/// with the 0 bit comes first; where one covers the other, the longer comes first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Prefix {
    len: u32,
    bits: Vec<u8>,
}

/// `prefixlen` of a key, and its data.
pub(crate) fn split(key: &[u8]) -> Option<(u32, &[u8])> {
    let (head, data) = key.split_at_checked(4)?;
    Some((u32::from_le_bytes(head.try_into().ok()?), data))
}

impl Prefix {
    /// The first `len` bits of `data`; `None` if it has fewer.
    pub(crate) fn cut(data: &[u8], len: u32) -> Option<Self> {
        if u64::from(len) > (data.len() as u64).saturating_mul(8) {
            return None;
        }
        let whole = (len / 8) as usize;
        let mut bits = data.to_vec();
        for (i, b) in bits.iter_mut().enumerate().skip(whole) {
            *b &= if i == whole { !(0xff >> (len % 8)) } else { 0 };
        }
        Some(Self { len, bits })
    }

    /// The prefix a whole key names; `None` if `prefixlen` is past its data's bits.
    pub(crate) fn of(key: &[u8]) -> Option<Self> {
        let (len, data) = split(key)?;
        Self::cut(data, len)
    }
}

impl Ord for Prefix {
    fn cmp(&self, other: &Self) -> Ordering {
        let shorter = self.len.min(other.len);
        let whole = (shorter / 8) as usize;
        let ours = self.bits.iter().take(whole);
        match ours.cmp(other.bits.iter().take(whole)) {
            Ordering::Equal => {}
            unequal => return unequal,
        }
        // Bits are cleared past each length, so the last partial byte compares under the
        // shorter's mask; as numbers, the first bit that differs decides.
        let mask = !(0xffu8 >> (shorter % 8));
        let part = |p: &Self| p.bits.get(whole).map_or(0, |b| b & mask);
        match part(self).cmp(&part(other)) {
            Ordering::Equal => other.len.cmp(&self.len),
            unequal => unequal,
        }
    }
}

impl PartialOrd for Prefix {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// The prefixes of one trie, each to the key it was last written with (its bits past the prefix
/// as they were written), and how many prefixes there are of each length.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Trie {
    prefixes: BTreeMap<Prefix, Vec<u8>>,
    lens: BTreeMap<u32, u32>,
}

impl Trie {
    /// The key written for `p`.
    pub(crate) fn get(&self, p: &Prefix) -> Option<&Vec<u8>> {
        self.prefixes.get(p)
    }

    /// Sets the key written for `p`, giving back the one it replaces.
    pub(crate) fn insert(&mut self, p: Prefix, key: Vec<u8>) -> Option<Vec<u8>> {
        let len = p.len;
        let old = self.prefixes.insert(p, key);
        if old.is_none() {
            *self.lens.entry(len).or_default() += 1;
        }
        old
    }

    /// Takes `p` out, giving back its key.
    pub(crate) fn remove(&mut self, p: &Prefix) -> Option<Vec<u8>> {
        let old = self.prefixes.remove(p)?;
        if let Some(n) = self.lens.get_mut(&p.len) {
            *n -= 1;
            if *n == 0 {
                self.lens.remove(&p.len);
            }
        }
        Some(old)
    }

    /// The key of the longest prefix that matches the first `len` bits of `data`.
    pub(crate) fn longest(&self, data: &[u8], len: u32) -> Option<&Vec<u8>> {
        self.lens
            .range(..=len)
            .rev()
            .find_map(|(&l, _)| self.prefixes.get(&Prefix::cut(data, l)?))
    }

    /// The key after `p` in the walk's order; the first if `p` is none or not in the trie.
    pub(crate) fn after(&self, p: Option<&Prefix>) -> Option<&Vec<u8>> {
        use core::ops::Bound::{Excluded, Unbounded};
        match p {
            Some(p) if self.prefixes.contains_key(p) => {
                self.prefixes.range((Excluded(p), Unbounded)).next()
            }
            _ => self.prefixes.iter().next(),
        }
        .map(|(_, k)| k)
    }
}
