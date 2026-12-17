//! Directories: their blocks' entries, read in order. An indexed directory's index lives in
//! entries no name has (the first block's after `..`, and whole blocks of the tree), so it is
//! read as the plain directory it also is.

use alloc::vec::Vec;

use crate::feature::{INCOMPAT_FILETYPE, INCOMPAT_LARGEDIR};
use crate::{Error, Ext4, Inode, Source, u16_at, u32_at};

/// One name in a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub ino: u32,
}

/// Directory `inode`'s entries but `.` and `..`.
pub(crate) fn read<S: Source>(fs: &Ext4<S>, inode: &Inode) -> Result<Vec<DirEntry>, Error> {
    let bs = fs.sb.block_size;
    // Without large directories the size's high half was ext2's `i_dir_acl`.
    let size = if fs.sb.incompat & INCOMPAT_LARGEDIR != 0 {
        inode.size
    } else {
        inode.size & 0xffff_ffff
    };
    if size % u64::from(bs) != 0 {
        return Err(Error::Corrupt("a directory's size"));
    }
    let typed = fs.sb.incompat & INCOMPAT_FILETYPE != 0;
    let map = fs.map(inode)?;
    let mut out = Vec::new();
    for logical in 0..size / u64::from(bs) {
        let physical = map
            .find(logical)
            .ok_or(Error::Corrupt("a hole in a directory"))?;
        let block = fs.block(physical)?;
        entries(&block, typed, fs.sb.inodes, &mut out)?;
    }
    Ok(out)
}

/// One block's entries, appended to `out`.
fn entries(block: &[u8], typed: bool, inodes: u32, out: &mut Vec<DirEntry>) -> Result<(), Error> {
    let bad = |what| Error::Corrupt(what);
    let mut at = 0;
    while at + 8 <= block.len() {
        let ino = u32_at(block, at).unwrap_or(0);
        let raw = usize::from(u16_at(block, at + 4).unwrap_or(0));
        // With 64 KiB blocks a whole block's length does not fit the field: 0 or 65535 say it.
        let rec_len = if block.len() >= 65536 && (raw == 0 || raw == 65535) {
            block.len()
        } else {
            raw
        };
        let name_len = if typed {
            usize::from(block[at + 6])
        } else {
            usize::from(u16_at(block, at + 6).unwrap_or(0))
        };
        if rec_len < 8 || rec_len % 4 != 0 || at + rec_len > block.len() {
            return Err(bad("a directory entry's length"));
        }
        if 8 + name_len > rec_len {
            return Err(bad("a directory entry's name"));
        }
        if ino != 0 && name_len > 0 {
            if ino > inodes {
                return Err(bad("a directory entry's inode"));
            }
            let name = &block[at + 8..at + 8 + name_len];
            if name != b"." && name != b".." {
                out.push(DirEntry {
                    name: name.to_vec(),
                    ino,
                });
            }
        }
        at += rec_len;
    }
    Ok(())
}
