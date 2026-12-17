//! A file's block list: where each of its logical blocks lies, from its extent tree or ext2's
//! block map, walked once and kept as runs.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use crate::{EXTENTS_FL, Error, Ext4, Inode, MAX_DEPTH, Source, u16_at, u32_at};

/// `eh_magic`.
const EXTENT_MAGIC: u16 = 0xf30a;
/// An extent longer than this is one whose blocks are not written yet (they read as zeros).
const INIT_MAX: u16 = 32768;

/// Logical blocks `logical..logical + len` lie at `physical..`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Run {
    logical: u64,
    physical: u64,
    len: u64,
}

/// A file's runs, in logical order.
#[derive(Debug, Default)]
pub(crate) struct Map {
    runs: Vec<Run>,
}

impl Map {
    /// Walks `inode`'s block list.
    pub(crate) fn of<S: Source>(fs: &Ext4<S>, inode: &Inode) -> Result<Self, Error> {
        let mut walk = Walk {
            fs,
            seen: BTreeSet::new(),
            runs: Vec::new(),
        };
        if inode.flags & EXTENTS_FL != 0 {
            walk.extents(&inode.block, None)?;
        } else {
            let bs = u64::from(fs.sb.block_size);
            let p = bs / 4;
            // Past what the map can address there is nothing to walk, whatever the size says.
            let addressable = 12 + p + p * p + p * p * p;
            let count = inode.size.div_ceil(bs).min(addressable);
            walk.block_map(&inode.block, count)?;
        }
        let mut runs = walk.runs;
        runs.sort_by_key(|r| r.logical);
        Ok(Self { runs })
    }

    /// Where logical block `logical` lies (`Some`), or that it is a hole (`None`), and how
    /// many blocks from it on are alike: contiguous on the image, or a hole.
    pub(crate) fn find(&self, logical: u64) -> (Option<u64>, u64) {
        let i = self.runs.partition_point(|r| r.logical <= logical);
        if let Some(r) = i.checked_sub(1).and_then(|i| self.runs.get(i))
            && logical - r.logical < r.len
        {
            let into = logical - r.logical;
            return (Some(r.physical + into), r.len - into);
        }
        let next = self.runs.get(i).map_or(u64::MAX, |r| r.logical);
        (None, next - logical)
    }

    /// How many runs it holds.
    pub(crate) fn runs(&self) -> usize {
        self.runs.len()
    }
}

struct Walk<'a, S> {
    fs: &'a Ext4<S>,
    /// Blocks of the tree or map read so far: none is read twice.
    seen: BTreeSet<u64>,
    runs: Vec<Run>,
}

impl<S: Source> Walk<'_, S> {
    /// A block's data, `Corrupt` past the end or the second time.
    fn node(&mut self, block: u64) -> Result<Vec<u8>, Error> {
        if !self.seen.insert(block) {
            return Err(Error::Corrupt("a block twice in one file's map"));
        }
        self.fs.block(block)
    }

    fn push(&mut self, logical: u64, physical: u64, len: u64) -> Result<(), Error> {
        if physical
            .checked_add(len)
            .is_none_or(|end| end > self.fs.sb.blocks)
        {
            return Err(Error::Corrupt("an extent past the end"));
        }
        match self.runs.last_mut() {
            Some(r) if r.logical + r.len == logical && r.physical + r.len == physical => {
                r.len += len;
            }
            _ => self.runs.push(Run {
                logical,
                physical,
                len,
            }),
        }
        Ok(())
    }

    /// An extent tree node (`depth`: what its parent says it must be).
    fn extents(&mut self, node: &[u8], depth: Option<u16>) -> Result<(), Error> {
        let bad = |what| Error::Corrupt(what);
        if u16_at(node, 0) != Some(EXTENT_MAGIC) {
            return Err(bad("an extent node's magic"));
        }
        let entries = usize::from(u16_at(node, 2).unwrap_or(0));
        let max = usize::from(u16_at(node, 4).unwrap_or(0));
        let here = u16_at(node, 6).unwrap_or(0);
        if entries > max || 12 + max * 12 > node.len() {
            return Err(bad("an extent node's entries"));
        }
        if here > MAX_DEPTH || depth.is_some_and(|d| d != here) {
            return Err(bad("an extent tree's depth"));
        }
        for e in node[12..12 + entries * 12].as_chunks::<12>().0 {
            let logical = u64::from(u32_at(e, 0).unwrap_or(0));
            if here == 0 {
                let len = u16_at(e, 4).unwrap_or(0);
                let start = u64::from(u32_at(e, 8).unwrap_or(0))
                    | u64::from(u16_at(e, 6).unwrap_or(0)) << 32;
                // A written extent; one not written yet reads as a hole.
                if len > 0 && len <= INIT_MAX {
                    self.push(logical, start, u64::from(len))?;
                }
            } else {
                let child = u64::from(u32_at(e, 4).unwrap_or(0))
                    | u64::from(u16_at(e, 8).unwrap_or(0)) << 32;
                let data = self.node(child)?;
                self.extents(&data, Some(here - 1))?;
            }
        }
        Ok(())
    }

    /// ext2's map: twelve direct blocks, then an indirect, a double and a triple one; the
    /// first `count` logical blocks.
    fn block_map(&mut self, block: &[u8], count: u64) -> Result<(), Error> {
        let ptrs: Vec<u64> = block
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u64::from(u32_at(c, 0).unwrap_or(0)))
            .collect();
        let p = u64::from(self.fs.sb.block_size) / 4;
        for (i, &b) in ptrs.iter().take(12).enumerate() {
            if (i as u64) < count && b != 0 {
                self.push(i as u64, b, 1)?;
            }
        }
        let mut first = 12;
        for (level, &b) in ptrs[12..].iter().enumerate() {
            let span = p.pow(level as u32 + 1);
            if first < count && b != 0 {
                self.indirect(b, level as u32, first, count)?;
            }
            first += span;
        }
        Ok(())
    }

    /// An indirect block `level` levels above the data, mapping from logical block `first`.
    fn indirect(&mut self, block: u64, level: u32, first: u64, count: u64) -> Result<(), Error> {
        let data = self.node(block)?;
        let p = u64::from(self.fs.sb.block_size) / 4;
        let span = p.pow(level);
        for (i, c) in data.as_chunks::<4>().0.iter().enumerate() {
            let logical = first + i as u64 * span;
            if logical >= count {
                break;
            }
            let b = u64::from(u32_at(c, 0).unwrap_or(0));
            if b == 0 {
                continue;
            }
            if level == 0 {
                self.push(logical, b, 1)?;
            } else {
                self.indirect(b, level - 1, logical, count)?;
            }
        }
        Ok(())
    }
}
