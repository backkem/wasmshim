//! The policy's extensible bitmaps: sets of small numbers (types, roles, categories) kept as
//! sorted 64-bit words.

use crate::read::{Bad, Reader};

/// A set of bit numbers, as the binary policy stores one: 64-bit words at increasing starting
/// bits, each a multiple of 64. Words that hold nothing are not kept, so two equal sets are
/// equal values.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Ebitmap {
    /// `(start, word)`: bit `start + i` is set when bit `i` of `word` is.
    words: Vec<(u32, u64)>,
}

impl Ebitmap {
    /// The empty set.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether `bit` is in the set.
    pub fn get(&self, bit: u32) -> bool {
        let start = bit & !63;
        match self.words.binary_search_by_key(&start, |w| w.0) {
            Ok(i) => self.words[i].1 & (1 << (bit - start)) != 0,
            Err(_) => false,
        }
    }

    /// Puts `bit` in the set, or takes it out.
    pub fn set(&mut self, bit: u32, on: bool) {
        let start = bit & !63;
        let mask = 1u64 << (bit - start);
        match self.words.binary_search_by_key(&start, |w| w.0) {
            Ok(i) => {
                if on {
                    self.words[i].1 |= mask;
                } else {
                    self.words[i].1 &= !mask;
                    if self.words[i].1 == 0 {
                        self.words.remove(i);
                    }
                }
            }
            Err(i) => {
                if on {
                    self.words.insert(i, (start, mask));
                }
            }
        }
    }

    /// The bits in the set, in increasing order.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.words.iter().flat_map(|&(start, word)| {
            (0..64u32)
                .filter(move |i| word & (1 << i) != 0)
                .map(move |i| start + i)
        })
    }

    /// How many words of 64 bits it keeps (what it costs to hold).
    pub fn words(&self) -> usize {
        self.words.len()
    }

    /// How many bits are set.
    pub fn len(&self) -> u32 {
        self.words.iter().map(|w| w.1.count_ones()).sum()
    }

    /// Whether no bit is set.
    pub fn is_empty(&self) -> bool {
        self.words.is_empty()
    }

    /// The highest bit set, plus one; 0 for the empty set.
    pub fn end(&self) -> u32 {
        self.words
            .last()
            .map_or(0, |&(start, word)| start + 64 - word.leading_zeros())
    }

    /// Whether every bit of `other` is in `self` (`ebitmap_contains`).
    pub fn contains(&self, other: &Ebitmap) -> bool {
        other.words.iter().all(|&(start, word)| {
            match self.words.binary_search_by_key(&start, |w| w.0) {
                Ok(i) => self.words[i].1 & word == word,
                Err(_) => false,
            }
        })
    }

    /// The bits in both.
    pub fn and(&self, other: &Ebitmap) -> Ebitmap {
        let mut words = Vec::new();
        for &(start, word) in &self.words {
            if let Ok(i) = other.words.binary_search_by_key(&start, |w| w.0) {
                let both = word & other.words[i].1;
                if both != 0 {
                    words.push((start, both));
                }
            }
        }
        Ebitmap { words }
    }

    /// Reads one in the policy's form: the word size (64), the bit after the highest word,
    /// the count of words, then each word's starting bit and its 64 bits. Every word must
    /// start on a multiple of 64, below the highest bit and after the one before; words that
    /// hold nothing are skipped, as Linux skips them.
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, Bad> {
        let size = r.u32()?;
        let high = r.u32()?;
        let count = r.u32()?;
        if size != 64 || high % 64 != 0 {
            return Err(Bad("ebitmap: bad map size or highest bit"));
        }
        if high == 0 && count != 0 {
            return Err(Bad("ebitmap: words in an empty map"));
        }
        // Each word is 12 bytes: a count beyond what is left is refused before anything is
        // allocated for it.
        r.room(count, 12)?;
        let mut words = Vec::with_capacity(count as usize);
        let mut next = 0u32;
        for _ in 0..count {
            let start = r.u32()?;
            let word = r.u64()?;
            if start % 64 != 0 || start < next || start >= high {
                return Err(Bad("ebitmap: word out of order or past the highest bit"));
            }
            next = start + 64;
            if word != 0 {
                words.push((start, word));
            }
        }
        Ok(Ebitmap { words })
    }
}

impl FromIterator<u32> for Ebitmap {
    fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        let mut e = Ebitmap::new();
        for b in iter {
            e.set(b, true);
        }
        e
    }
}
