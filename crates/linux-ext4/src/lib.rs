//! A read-only reader of Linux's ext4 file system images (ext2's and ext3's too), sans-IO: the
//! caller hands it a [`Source`] that reads bytes at an offset, and asks by inode number.
//!
//! What it reads is what the kernel's documentation of the disk format
//! (`Documentation/filesystems/ext4/` in Linux's tree) describes: the superblock and the group
//! descriptors (32 and 64 bytes), inodes of any size with their extra fields, extent trees and
//! ext2's block maps (direct, indirect, double and triple), directories (an indexed one read as
//! its plain entries, which is what it also is), fast and slow symbolic links, device numbers in
//! both encodings, and extended attributes in the inode and in a block of their own.
//!
//! What it refuses when an image is opened ([`Error::Unsupported`]): an incompatible feature it
//! does not know or does not read (compression, a journal on another device, `meta_bg`,
//! attribute values in inodes of their own, data in directory entries or in the inode,
//! encryption, case folding), and a journal that needs recovery: Linux replays one even for a
//! read-only mount, which this reader cannot do. Read-only compatible features are taken, as
//! their name says a reader may.
//!
//! **Checksums are not verified** (`metadata_csum`, `gdt_csum`): an image is read as it is.
//!
//! An image is untrusted. Nothing it states is used before it is checked: every block number
//! against the image's size, every count and offset against the block or the region it is in.
//! Nothing is allocated by a size the image states that was not checked against the image's
//! own size first; a read allocates by what the caller asks, never by a file's size (a sparse
//! file may state a huge one). Walks end: extent trees are at most five levels deep, a node is
//! read once per walk, directory and attribute entries always advance, and a symbolic link's
//! target is at most a block and at most a path's length. Damaged bytes give
//! [`Error::Corrupt`], never a panic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod dir;
mod map;
mod xattr;

use alloc::collections::BTreeMap;
use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};
use core::ops::ControlFlow;

pub use dir::DirEntry;

/// Where an image's bytes come from: a disk, a partition, a window onto a file.
pub trait Source {
    /// The image's size in bytes.
    fn size(&self) -> u64;
    /// Fills `buf` with the bytes at `offset`; `false` if they cannot be read.
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool;
}

/// Why a call failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The source could not be read.
    Io,
    /// The image is damaged: what was found wrong.
    Corrupt(&'static str),
    /// The image needs something this reader does not read: what.
    Unsupported(&'static str),
    /// No such inode, or no such name in the directory.
    NotFound,
    /// The inode is not a directory.
    NotADirectory,
    /// The inode is not a symbolic link.
    NotASymlink,
    /// The inode holds no bytes to read (a directory, a device, a FIFO, a socket).
    NotARegularFile,
}

/// A file's type, from its mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    Fifo,
    CharDevice,
    Directory,
    BlockDevice,
    Regular,
    Symlink,
    Socket,
}

/// A time as an inode keeps it: seconds since the epoch and nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Time {
    pub sec: i64,
    pub nsec: u32,
}

/// What an inode says of its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inode {
    /// Its number.
    pub ino: u32,
    pub kind: Kind,
    /// The whole mode: the type's bits and the permissions.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub links: u16,
    /// The size in bytes it states (a sparse file's may be far beyond its blocks).
    pub size: u64,
    pub atime: Time,
    pub mtime: Time,
    pub ctime: Time,
    /// A device's number (major, minor); zero for anything else.
    pub rdev: (u32, u32),
    /// `i_flags`.
    pub flags: u32,
    /// The attribute block, if it has one.
    pub(crate) acl: u64,
    /// `i_block`: the extent tree's root, ext2's block map, a fast link's target or a device
    /// number.
    pub(crate) block: [u8; 60],
    /// The space after the extra fields: the attributes kept in the inode.
    pub(crate) extra: Vec<u8>,
}

/// An extended attribute: its whole name (`security.selinux`) and its value.
pub type Xattr = (Vec<u8>, Vec<u8>);

/// What `statfs` says of an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub block_size: u32,
    pub blocks: u64,
    pub free_blocks: u64,
    pub inodes: u32,
    pub free_inodes: u32,
}

/// ext4's superblock magic number, which `statfs` gives as the file system's type.
pub const MAGIC: u16 = 0xef53;
/// The root directory's inode.
pub const ROOT: u32 = 2;

// The superblock's feature bits (the kernel documentation's names).
mod feature {
    pub const INCOMPAT_COMPRESSION: u32 = 0x1;
    pub const INCOMPAT_FILETYPE: u32 = 0x2;
    pub const INCOMPAT_RECOVER: u32 = 0x4;
    pub const INCOMPAT_JOURNAL_DEV: u32 = 0x8;
    pub const INCOMPAT_META_BG: u32 = 0x10;
    pub const INCOMPAT_EXTENTS: u32 = 0x40;
    pub const INCOMPAT_64BIT: u32 = 0x80;
    pub const INCOMPAT_MMP: u32 = 0x100;
    pub const INCOMPAT_FLEX_BG: u32 = 0x200;
    pub const INCOMPAT_EA_INODE: u32 = 0x400;
    pub const INCOMPAT_DIRDATA: u32 = 0x1000;
    pub const INCOMPAT_CSUM_SEED: u32 = 0x2000;
    pub const INCOMPAT_LARGEDIR: u32 = 0x4000;
    pub const INCOMPAT_INLINE_DATA: u32 = 0x8000;
    pub const INCOMPAT_ENCRYPT: u32 = 0x10000;
    pub const INCOMPAT_CASEFOLD: u32 = 0x20000;
    /// What this reader reads.
    pub const INCOMPAT_READ: u32 = INCOMPAT_FILETYPE
        | INCOMPAT_EXTENTS
        | INCOMPAT_64BIT
        | INCOMPAT_MMP
        | INCOMPAT_FLEX_BG
        | INCOMPAT_CSUM_SEED
        | INCOMPAT_LARGEDIR;
    /// What each refused bit is called, for [`super::Error::Unsupported`].
    pub const NAMES: [(u32, &str); 9] = [
        (INCOMPAT_RECOVER, "a journal that needs recovery"),
        (INCOMPAT_COMPRESSION, "compression"),
        (INCOMPAT_JOURNAL_DEV, "a journal device"),
        (INCOMPAT_META_BG, "meta_bg"),
        (INCOMPAT_EA_INODE, "attribute values in inodes"),
        (INCOMPAT_DIRDATA, "data in directory entries"),
        (INCOMPAT_INLINE_DATA, "data in inodes"),
        (INCOMPAT_ENCRYPT, "encryption"),
        (INCOMPAT_CASEFOLD, "case folding"),
    ];
}

/// `i_flags`: the file's blocks are an extent tree.
const EXTENTS_FL: u32 = 0x8_0000;
/// The deepest extent tree the format allows.
const MAX_DEPTH: u16 = 5;
/// The longest path, and so the longest link target, Linux takes (`PATH_MAX`, with its NUL).
const PATH_MAX: u64 = 4096;
/// How many runs of files' block lists are kept between reads, in all.
const RUNS_KEPT: usize = 1 << 16;

/// Little-endian fields of a slice the caller sized: `None` past its end.
pub(crate) fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}
pub(crate) fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The superblock's fields this reader uses, checked.
#[derive(Clone, Debug)]
struct Super {
    block_size: u32,
    blocks: u64,
    free_blocks: u64,
    inodes_per_group: u32,
    inodes: u32,
    free_inodes: u32,
    inode_size: u16,
    incompat: u32,
}

/// An open image.
pub struct Ext4<S> {
    src: S,
    sb: Super,
    /// Each group's inode table's first block.
    tables: Vec<u64>,
    /// Block lists of files read lately, by inode number.
    maps: RefCell<BTreeMap<u32, Rc<map::Map>>>,
    /// What `maps` holds: its lists' runs, and one for each list.
    kept: Cell<usize>,
}

impl<S: Source> Ext4<S> {
    /// Reads and checks the superblock and the group descriptors.
    pub fn open(src: S) -> Result<Self, Error> {
        let mut b = [0u8; 1024];
        if src.size() < 2048 || !src.read_at(1024, &mut b) {
            return Err(Error::Corrupt("no superblock"));
        }
        let f = |at| u32_at(&b, at).unwrap_or(0);
        let h = |at| u16_at(&b, at).unwrap_or(0);
        if h(0x38) != MAGIC {
            return Err(Error::Corrupt("not ext2, ext3 or ext4"));
        }
        let rev = f(0x4c);
        let incompat = if rev >= 1 { f(0x60) } else { 0 };
        if let Some((_, name)) = feature::NAMES.iter().find(|(bit, _)| incompat & bit != 0) {
            return Err(Error::Unsupported(name));
        }
        if incompat & !feature::INCOMPAT_READ != 0 {
            return Err(Error::Unsupported(
                "an incompatible feature it does not know",
            ));
        }
        let log = f(0x18);
        if log > 6 {
            return Err(Error::Corrupt("block size"));
        }
        let block_size = 1024u32 << log;
        let wide = incompat & feature::INCOMPAT_64BIT != 0;
        let hi = |at| if wide { u64::from(f(at)) << 32 } else { 0 };
        let blocks = u64::from(f(0x4)) | hi(0x150);
        let free_blocks = u64::from(f(0xc)) | hi(0x158);
        let first_data_block = f(0x14);
        let blocks_per_group = f(0x20);
        let inodes_per_group = f(0x28);
        let inodes = f(0x0);
        let (inode_size, first_ino) = if rev >= 1 {
            (h(0x58), f(0x54))
        } else {
            (128, 11)
        };
        let desc_size = if wide { h(0xfe) } else { 32 };
        let bits = block_size.saturating_mul(8);
        let fits = blocks
            .checked_mul(u64::from(block_size))
            .is_some_and(|bytes| bytes <= src.size());
        if !fits {
            return Err(Error::Corrupt("more blocks than the image holds"));
        }
        if blocks_per_group < 8 || blocks_per_group > bits || blocks_per_group % 8 != 0 {
            return Err(Error::Corrupt("blocks per group"));
        }
        if inodes_per_group == 0 || inodes_per_group > bits {
            return Err(Error::Corrupt("inodes per group"));
        }
        if inode_size < 128
            || !inode_size.is_power_of_two()
            || u32::from(inode_size) > block_size
            || (rev >= 1 && first_ino < 11)
        {
            return Err(Error::Corrupt("inode size"));
        }
        if desc_size < 32 || !desc_size.is_power_of_two() || u32::from(desc_size) > block_size {
            return Err(Error::Corrupt("descriptor size"));
        }
        if u64::from(first_data_block) >= blocks || first_data_block > 1 {
            return Err(Error::Corrupt("first data block"));
        }
        // At most one group per eight blocks, so the descriptors are bounded by the image.
        let groups = (blocks - u64::from(first_data_block)).div_ceil(u64::from(blocks_per_group));
        let groups = u32::try_from(groups).map_err(|_| Error::Corrupt("groups"))?;
        if u64::from(inodes) > u64::from(groups) * u64::from(inodes_per_group) || inodes < 11 {
            return Err(Error::Corrupt("inode count"));
        }
        let sb = Super {
            block_size,
            blocks,
            free_blocks,
            inodes_per_group,
            inodes,
            free_inodes: f(0x10),
            inode_size,
            incompat,
        };
        // The descriptors follow the superblock's block.
        let table = u64::from(first_data_block) + 1;
        let bytes = u64::from(groups) * u64::from(desc_size);
        let mut descs = vec![0u8; usize::try_from(bytes).map_err(|_| Error::Corrupt("groups"))?];
        let start = table * u64::from(block_size);
        if start
            .checked_add(bytes)
            .is_none_or(|end| end > blocks * u64::from(block_size))
            || !src.read_at(start, &mut descs)
        {
            return Err(Error::Corrupt("group descriptors"));
        }
        let tables = descs
            .chunks_exact(usize::from(desc_size))
            .map(|d| {
                let lo = u64::from(u32_at(d, 0x8).unwrap_or(0));
                let hi = if desc_size >= 64 {
                    u64::from(u32_at(d, 0x28).unwrap_or(0)) << 32
                } else {
                    0
                };
                lo | hi
            })
            .collect();
        Ok(Self {
            src,
            sb,
            tables,
            maps: RefCell::new(BTreeMap::new()),
            kept: Cell::new(0),
        })
    }

    /// The source the image is read from.
    pub fn source(&self) -> &S {
        &self.src
    }

    /// Sizes and counts, as `statfs` gives them.
    pub fn usage(&self) -> Usage {
        Usage {
            block_size: self.sb.block_size,
            blocks: self.sb.blocks,
            free_blocks: self.sb.free_blocks.min(self.sb.blocks),
            inodes: self.sb.inodes,
            free_inodes: self.sb.free_inodes.min(self.sb.inodes),
        }
    }

    /// The block size in bytes.
    pub fn block_size(&self) -> u32 {
        self.sb.block_size
    }

    /// Reads `buf.len()` bytes at `offset` of block `block`, on into the blocks after it.
    fn read_block(&self, block: u64, offset: u32, buf: &mut [u8]) -> Result<(), Error> {
        let end = u64::from(offset) + buf.len() as u64;
        let blocks = end.div_ceil(u64::from(self.sb.block_size)).max(1);
        if block
            .checked_add(blocks)
            .is_none_or(|last| last > self.sb.blocks)
        {
            return Err(Error::Corrupt("a block past the end"));
        }
        let at = block * u64::from(self.sb.block_size) + u64::from(offset);
        if self.src.read_at(at, buf) {
            Ok(())
        } else {
            Err(Error::Io)
        }
    }

    /// A whole block.
    fn block(&self, block: u64) -> Result<Vec<u8>, Error> {
        let mut b = vec![0u8; self.sb.block_size as usize];
        self.read_block(block, 0, &mut b)?;
        Ok(b)
    }

    /// Inode `ino`.
    pub fn inode(&self, ino: u32) -> Result<Inode, Error> {
        if ino == 0 || ino > self.sb.inodes {
            return Err(Error::NotFound);
        }
        let index = ino - 1;
        let group = (index / self.sb.inodes_per_group) as usize;
        let table = *self.tables.get(group).ok_or(Error::NotFound)?;
        let at = u64::from(index % self.sb.inodes_per_group) * u64::from(self.sb.inode_size);
        let bs = u64::from(self.sb.block_size);
        let mut raw = vec![0u8; usize::from(self.sb.inode_size)];
        // An inode lies within one block: the size divides the block's.
        self.read_block(
            table
                .checked_add(at / bs)
                .ok_or(Error::Corrupt("inode table"))?,
            (at % bs) as u32,
            &mut raw,
        )?;
        parse_inode(ino, &raw, self.sb.incompat & feature::INCOMPAT_64BIT != 0)
    }

    /// Hands `visit` each name in directory `ino` with its inode, in the order they are kept,
    /// without `.` and `..`, until it breaks: what it broke with, if it did.
    pub fn visit_dir<T>(
        &self,
        ino: u32,
        visit: impl FnMut(&[u8], u32) -> ControlFlow<T>,
    ) -> Result<Option<T>, Error> {
        let inode = self.inode(ino)?;
        if inode.kind != Kind::Directory {
            return Err(Error::NotADirectory);
        }
        dir::visit(self, &inode, visit)
    }

    /// The names in directory `ino`, as [`Ext4::visit_dir`] gives them.
    pub fn read_dir(&self, ino: u32) -> Result<Vec<DirEntry>, Error> {
        let mut out = Vec::new();
        self.visit_dir(ino, |name, ino| {
            out.push(DirEntry {
                name: name.to_vec(),
                ino,
            });
            ControlFlow::<()>::Continue(())
        })?;
        Ok(out)
    }

    /// The inode `name` names in directory `dir`.
    pub fn lookup(&self, dir: u32, name: &[u8]) -> Result<u32, Error> {
        self.visit_dir(dir, |n, ino| {
            if n == name {
                ControlFlow::Break(ino)
            } else {
                ControlFlow::Continue(())
            }
        })?
        .ok_or(Error::NotFound)
    }

    /// A symbolic link's target.
    pub fn read_link(&self, ino: u32) -> Result<Vec<u8>, Error> {
        let inode = self.inode(ino)?;
        if inode.kind != Kind::Symlink {
            return Err(Error::NotASymlink);
        }
        let limit = PATH_MAX.min(u64::from(self.sb.block_size));
        if inode.size == 0 || inode.size >= limit {
            return Err(Error::Corrupt("a link's length"));
        }
        let len = inode.size as usize;
        // A target shorter than `i_block` is kept there (a fast link).
        if len < inode.block.len() && inode.flags & EXTENTS_FL == 0 {
            return Ok(inode.block[..len].to_vec());
        }
        let mut out = vec![0u8; len];
        let got = self.read_inode_at(&inode, 0, &mut out)?;
        if got != len {
            return Err(Error::Corrupt("a link's blocks"));
        }
        Ok(out)
    }

    /// Reads regular file `ino`'s bytes at `offset` into `buf`: how many there were (fewer at
    /// its end, none past it). A hole reads as zeros.
    pub fn read_at(&self, ino: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        let inode = self.inode(ino)?;
        if inode.kind != Kind::Regular {
            return Err(Error::NotARegularFile);
        }
        self.read_inode_at(&inode, offset, buf)
    }

    /// Reads any inode's blocks at `offset`, to its size.
    fn read_inode_at(&self, inode: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        if offset >= inode.size || buf.is_empty() {
            return Ok(0);
        }
        let n = (buf.len() as u64).min(inode.size - offset) as usize;
        let map = self.map(inode)?;
        let bs = u64::from(self.sb.block_size);
        let mut done = 0;
        // One read of the source for each run, or each hole, the range meets.
        while done < n {
            let pos = offset + done as u64;
            let within = pos % bs;
            let (physical, blocks) = map.find(pos / bs);
            let span = blocks.saturating_mul(bs).saturating_sub(within);
            let take = usize::try_from(span).unwrap_or(usize::MAX).min(n - done);
            let out = &mut buf[done..done + take];
            match physical {
                Some(physical) => self.read_block(physical, within as u32, out)?,
                None => out.fill(0),
            }
            done += take;
        }
        Ok(n)
    }

    /// The file's block list, walked once and kept for the next reads.
    fn map(&self, inode: &Inode) -> Result<Rc<map::Map>, Error> {
        if let Some(m) = self.maps.borrow().get(&inode.ino) {
            return Ok(m.clone());
        }
        let m = Rc::new(map::Map::of(self, inode)?);
        // What is kept is bounded by its runs, whatever the files share, each list counting
        // one more. A list larger than the bound is kept alone: it is in memory for the read
        // anyway, and the next read of that file need not walk it again.
        let cost = m.runs() + 1;
        let mut maps = self.maps.borrow_mut();
        if self.kept.get() + cost > RUNS_KEPT {
            maps.clear();
            self.kept.set(0);
        }
        maps.insert(inode.ino, m.clone());
        self.kept.set(self.kept.get() + cost);
        Ok(m)
    }

    /// Inode `ino`'s extended attributes, `(name, value)` with the name's prefix
    /// (`security.selinux`), in the inode's first, then its block's. The POSIX ACLs'
    /// (`system.posix_acl_*`, kept in a form of ext4's own) are left out.
    pub fn xattrs(&self, ino: u32) -> Result<Vec<Xattr>, Error> {
        let inode = self.inode(ino)?;
        xattr::read(self, &inode)
    }
}

/// An inode's fields from its bytes.
fn parse_inode(ino: u32, raw: &[u8], wide: bool) -> Result<Inode, Error> {
    let h = |at| u16_at(raw, at).unwrap_or(0);
    let f = |at| u32_at(raw, at).unwrap_or(0);
    let mode = h(0x0);
    let kind = match mode & 0o170000 {
        0o010000 => Kind::Fifo,
        0o020000 => Kind::CharDevice,
        0o040000 => Kind::Directory,
        0o060000 => Kind::BlockDevice,
        0o100000 => Kind::Regular,
        0o120000 => Kind::Symlink,
        0o140000 => Kind::Socket,
        _ => return Err(Error::NotFound),
    };
    // The extra fields: their size must fit the inode and be whole words.
    let extra_isize = if raw.len() > 128 {
        usize::from(h(0x80))
    } else {
        0
    };
    if raw.len() > 128 && (128 + extra_isize > raw.len() || extra_isize % 4 != 0) {
        return Err(Error::Corrupt("extra inode size"));
    }
    let has = |field: usize| raw.len() > 128 && field + 4 <= 128 + extra_isize;
    let time = |lo: usize, extra: usize| {
        let sec = i64::from(f(lo) as i32);
        if has(extra) {
            let x = f(extra);
            Time {
                sec: sec + (i64::from(x & 3) << 32),
                nsec: (x >> 2).min(999_999_999),
            }
        } else {
            Time { sec, nsec: 0 }
        }
    };
    let mut block = [0u8; 60];
    block.copy_from_slice(&raw[0x28..0x28 + 60]);
    let rdev = match kind {
        Kind::CharDevice | Kind::BlockDevice => {
            let old = f(0x28);
            let new = f(0x2c);
            if old != 0 {
                ((old >> 8) & 0xff, old & 0xff)
            } else {
                ((new & 0xfff00) >> 8, (new & 0xff) | ((new >> 12) & 0xfff00))
            }
        }
        _ => (0, 0),
    };
    let acl_hi = if wide { u64::from(h(0x76)) << 32 } else { 0 };
    Ok(Inode {
        ino,
        kind,
        mode,
        uid: u32::from(h(0x2)) | (u32::from(h(0x78)) << 16),
        gid: u32::from(h(0x18)) | (u32::from(h(0x7a)) << 16),
        links: h(0x1a),
        size: u64::from(f(0x4)) | (u64::from(f(0x6c)) << 32),
        atime: time(0x8, 0x8c),
        mtime: time(0x10, 0x88),
        ctime: time(0xc, 0x84),
        rdev,
        flags: f(0x20),
        acl: u64::from(f(0x68)) | acl_hi,
        block,
        extra: raw.get(128 + extra_isize..).unwrap_or(&[]).to_vec(),
    })
}
