//! Extended attributes: those kept in the inode after its extra fields, then those of its
//! attribute block.

use alloc::vec::Vec;

use crate::{Error, Ext4, Inode, Source, Xattr, u16_at, u32_at};

/// The word that starts the attributes in an inode and an attribute block.
const MAGIC: u32 = 0xea02_0000;
/// An attribute block's header.
const BLOCK_HEADER: usize = 32;

/// What an entry's name index puts before its name. The POSIX ACLs (2, 3) are kept in a form
/// of ext4's own and are left out.
fn prefix(index: u8) -> Option<&'static [u8]> {
    Some(match index {
        1 => b"user.",
        4 => b"trusted.",
        6 => b"security.",
        7 => b"system.",
        _ => return None,
    })
}

pub(crate) fn read<S: Source>(fs: &Ext4<S>, inode: &Inode) -> Result<Vec<Xattr>, Error> {
    let mut out = Vec::new();
    // In the inode: the magic, then entries whose values are placed from the first entry.
    if inode.extra.len() >= 4 && u32_at(&inode.extra, 0) == Some(MAGIC) {
        entries(&inode.extra[4..], 0, &mut out)?;
    }
    if inode.acl != 0 {
        let block = fs.block(inode.acl)?;
        if u32_at(&block, 0) != Some(MAGIC) {
            return Err(Error::Corrupt("an attribute block's magic"));
        }
        // `h_blocks`: an attribute block is one block.
        if u32_at(&block, 8) != Some(1) {
            return Err(Error::Corrupt("an attribute block's length"));
        }
        entries(&block, BLOCK_HEADER, &mut out)?;
    }
    Ok(out)
}

/// The entries of `region` from `first` (values are placed from the region's start), until
/// four zero bytes or the region's end.
fn entries(region: &[u8], first: usize, out: &mut Vec<Xattr>) -> Result<(), Error> {
    let bad = |what| Error::Corrupt(what);
    let mut at = first;
    while at + 4 <= region.len() && u32_at(region, at) != Some(0) {
        let name_len = usize::from(region[at]);
        let index = region[at + 1];
        let value_at = usize::from(u16_at(region, at + 2).ok_or(bad("an attribute entry"))?);
        let value_inode = u32_at(region, at + 4).ok_or(bad("an attribute entry"))?;
        let value_len = u32_at(region, at + 8).ok_or(bad("an attribute entry"))? as usize;
        let name = region
            .get(at + 16..at + 16 + name_len)
            .ok_or(bad("an attribute's name"))?;
        if name_len == 0 || value_inode != 0 {
            return Err(bad("an attribute entry"));
        }
        let value = value_at
            .checked_add(value_len)
            .and_then(|end| region.get(value_at..end))
            .ok_or(bad("an attribute's value"))?;
        if let Some(p) = prefix(index) {
            let mut full = p.to_vec();
            full.extend_from_slice(name);
            out.push((full, value.to_vec()));
        }
        // Each entry is 16 bytes and its name, rounded up to a word: it always advances.
        at += (16 + name_len).next_multiple_of(4);
    }
    Ok(())
}
