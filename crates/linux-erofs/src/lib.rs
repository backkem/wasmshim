//! A read-only reader of EROFS images (Linux's `erofs`), sans-IO: the caller hands it a
//! [`Source`] that reads bytes at an offset, and asks by node number (`nid`).
//!
//! What it reads is the format as erofs-utils' header describes it (`include/erofs_fs.h`,
//! offered under the MIT licence) with the index rules of its reader (`lib/zmap.c`, offered
//! under GPL-2.0+ or MIT; read under MIT): the superblock, compact (32-byte) and extended
//! (64-byte) inodes, plain and tail-packed (inline) data, LZ4-compressed data with full or
//! compact indexes, big physical clusters and the zero padding before compressed data, plainly
//! stored clusters among compressed ones, directories, symbolic links, device numbers, and
//! extended attributes in the inode and shared ones.
//!
//! What it refuses, in words ([`Error::Unsupported`]): chunk-based files, extra devices, a
//! second compression head or an algorithm other than LZ4, tail-packed compressed data,
//! fragments and deduplication, long attribute name prefixes, 48-bit layouts, a metabox,
//! logical clusters larger than a block, and any incompatible feature bit it does not know.
//!
//! **The superblock's checksum is not verified**: an image is read as it is.
//!
//! An image is untrusted. Every offset is checked against the image's size before it is read,
//! every length against the format's bounds (a physical cluster at most 1 MiB, its decoded
//! extent at most 12 MiB, a link's target shorter than a path) and nothing is allocated by a
//! size the image states before that. Index walks are bounded by the clusters of the largest extent the format allows
//! (a directory is read a block at a time).
//! Damaged bytes give [`Error::Corrupt`], never a panic.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod lz4;
mod zmap;

use alloc::rc::Rc;
use alloc::vec;
use alloc::vec::Vec;
use core::cell::RefCell;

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
    /// No such name in the directory.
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
    /// Its node number.
    pub nid: u32,
    pub kind: Kind,
    /// The whole mode: the type's bits and the permissions.
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub size: u64,
    /// The one time an inode keeps (given as its access and change times too).
    pub mtime: Time,
    /// A device's number (major, minor); zero for anything else.
    pub rdev: (u32, u32),
    /// The data layout (`EROFS_INODE_*`).
    pub(crate) layout: u8,
    /// The first data block (flat layouts) or the raw device number.
    pub(crate) start: u32,
    /// Where the inode is, its size and its attributes' size: its data or indexes follow.
    pub(crate) at: u64,
    pub(crate) isize: u64,
    pub(crate) xsize: u64,
}

impl Inode {
    /// Where what follows the inode and its attributes starts.
    pub(crate) fn data_start(&self) -> u64 {
        self.at + self.isize + self.xsize
    }
}

/// An extended attribute: its whole name (`security.selinux`) and its value.
pub type Xattr = (Vec<u8>, Vec<u8>);

/// One name in a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub nid: u32,
}

/// What `statfs` says of an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Usage {
    pub block_size: u32,
    pub blocks: u64,
    pub inodes: u64,
}

/// EROFS's superblock magic number, which `statfs` gives as the file system's type.
pub const MAGIC: u32 = 0xE0F5_E1E2;
/// Where the superblock is.
const SUPER_AT: u64 = 1024;
/// The longest path Linux takes (`PATH_MAX`, with its NUL): a link's target is shorter.
const PATH_MAX: u64 = 4096;
/// The compatible feature that gives compact inodes a time of their own.
const COMPAT_MTIME: u32 = 0x2;
/// A flat file's first block when it has none: its blocks read as zeros.
const NULL_ADDR: u32 = u32::MAX;

/// `EROFS_INODE_*`.
mod layout {
    pub const FLAT_PLAIN: u8 = 0;
    pub const FLAT_INLINE: u8 = 2;
    pub const COMPRESSED_COMPACT: u8 = 3;
    pub const CHUNK_BASED: u8 = 4;
}

/// The superblock's incompatible features.
mod incompat {
    pub const LZ4_0PADDING: u32 = 0x1;
    pub const COMPR_CFGS: u32 = 0x2;
    /// What each refused bit is called, for [`super::Error::Unsupported`].
    pub const NAMES: [(u32, &str); 7] = [
        (0x4, "chunk-based files"),
        (0x8, "extra devices or a second compression head"),
        (0x10, "tail-packed compressed data"),
        (0x20, "fragments or deduplication"),
        (0x40, "long attribute name prefixes"),
        (0x80, "48-bit layouts"),
        (0x100, "a metabox"),
    ];
}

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
fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// A compressed file's extent read last, decoded: reads come a page at a time.
type Decoded = (u32, zmap::Extent, Rc<Vec<u8>>);

/// An open image.
pub struct Erofs<S> {
    src: S,
    pub(crate) blkbits: u8,
    blocks: u64,
    inodes: u64,
    root: u32,
    /// Where inodes and shared attributes are, in bytes.
    meta: u64,
    xattrs: u64,
    epoch: u64,
    epoch_nsec: u32,
    compact_mtime: bool,
    zero_padding: bool,
    last: RefCell<Option<Decoded>>,
}

impl<S: Source> Erofs<S> {
    /// Reads and checks the superblock and the root directory's inode.
    pub fn open(src: S) -> Result<Self, Error> {
        let mut sb = [0u8; 128];
        if src.size() < SUPER_AT + 128 || !src.read_at(SUPER_AT, &mut sb) {
            return Err(Error::Corrupt("no superblock"));
        }
        let get16 = |at| u16_at(&sb, at).unwrap_or(0);
        let get32 = |at| u32_at(&sb, at).unwrap_or(0);
        let get64 = |at| u64_at(&sb, at).unwrap_or(0);
        if get32(0) != MAGIC {
            return Err(Error::Corrupt("not an erofs image"));
        }
        let blkbits = sb[12];
        if !(9..=12).contains(&blkbits) {
            return Err(Error::Unsupported("a block size other than 512 B to 4 KiB"));
        }
        let features = get32(80);
        for (bit, name) in incompat::NAMES {
            if features & bit != 0 {
                return Err(Error::Unsupported(name));
            }
        }
        if features & !(incompat::LZ4_0PADDING | incompat::COMPR_CFGS) != 0 {
            return Err(Error::Unsupported(
                "an incompatible feature of a later format",
            ));
        }
        // With configurations, a bitmap of the algorithms used; without, LZ4 alone.
        if features & incompat::COMPR_CFGS != 0 && get16(84) & !1 != 0 {
            return Err(Error::Unsupported("a compression algorithm other than lz4"));
        }
        if get16(86) != 0 {
            return Err(Error::Unsupported("extra devices"));
        }
        if sb[90] != 0 {
            return Err(Error::Unsupported("a directory block size of its own"));
        }
        let bs = 1u64 << blkbits;
        let fs = Self {
            blkbits,
            blocks: u64::from(get32(36)),
            inodes: get64(16),
            root: u32::from(get16(14)),
            meta: u64::from(get32(40)) * bs,
            xattrs: u64::from(get32(44)) * bs,
            epoch: get64(24),
            epoch_nsec: get32(32),
            compact_mtime: get32(8) & COMPAT_MTIME != 0,
            zero_padding: features & incompat::LZ4_0PADDING != 0,
            last: RefCell::new(None),
            src,
        };
        if fs.blocks * bs > fs.src.size() {
            return Err(Error::Corrupt("more blocks than the image holds"));
        }
        if fs.inode(fs.root)?.kind != Kind::Directory {
            return Err(Error::Corrupt("a root that is not a directory"));
        }
        Ok(fs)
    }

    /// The source the image is read from.
    pub fn source(&self) -> &S {
        &self.src
    }

    /// The root directory's node number.
    pub fn root(&self) -> u32 {
        self.root
    }

    /// What `statfs` says: the block size, the blocks and the inodes.
    pub fn usage(&self) -> Usage {
        Usage {
            block_size: 1 << self.blkbits,
            blocks: self.blocks,
            inodes: self.inodes,
        }
    }

    /// `len` bytes at `at`, which must lie within the image (`len` bounded by the caller).
    pub(crate) fn read(&self, at: u64, len: usize) -> Result<Vec<u8>, Error> {
        if at
            .checked_add(len as u64)
            .is_none_or(|end| end > self.src.size())
        {
            return Err(Error::Corrupt("a read past the image"));
        }
        let mut b = vec![0; len];
        if !self.src.read_at(at, &mut b) {
            return Err(Error::Io);
        }
        Ok(b)
    }

    /// Inode `nid`.
    pub fn inode(&self, nid: u32) -> Result<Inode, Error> {
        let at = self.meta + u64::from(nid) * 32;
        let raw = self.read(at, 32)?;
        let format = u16_at(&raw, 0).ok_or(Error::Io)?;
        if format & !0x1f != 0 {
            return Err(Error::Unsupported("an inode format of a later version"));
        }
        let layout = ((format >> 1) & 7) as u8;
        if layout == layout::CHUNK_BASED {
            return Err(Error::Unsupported("chunk-based files"));
        }
        if layout > layout::CHUNK_BASED {
            return Err(Error::Corrupt("an inode's data layout"));
        }
        let extended = format & 1 != 0;
        let raw = if extended { self.read(at, 64)? } else { raw };
        let g16 = |o| u16_at(&raw, o).unwrap_or(0);
        let g32 = |o| u32_at(&raw, o).unwrap_or(0);
        let mode = g16(4);
        let kind = match mode & 0o170000 {
            0o010000 => Kind::Fifo,
            0o020000 => Kind::CharDevice,
            0o040000 => Kind::Directory,
            0o060000 => Kind::BlockDevice,
            0o100000 => Kind::Regular,
            0o120000 => Kind::Symlink,
            0o140000 => Kind::Socket,
            _ => return Err(Error::Corrupt("an inode's type")),
        };
        if layout != layout::FLAT_PLAIN && layout != layout::FLAT_INLINE && kind != Kind::Regular {
            return Err(Error::Unsupported(
                "compressed data in a file that is not regular",
            ));
        }
        let icount = u64::from(g16(2));
        let xsize = if icount == 0 {
            0
        } else {
            12 + 4 * (icount - 1)
        };
        let start = g32(16);
        let (size, uid, gid, links, mtime) = if extended {
            let mtime = Time {
                sec: i64::try_from(u64_at(&raw, 32).unwrap_or(0))
                    .map_err(|_| Error::Corrupt("a time"))?,
                nsec: g32(40),
            };
            (
                u64_at(&raw, 8).unwrap_or(0),
                g32(24),
                g32(28),
                g32(44),
                mtime,
            )
        } else {
            // A compact inode's time counts from the image's build time, when it has one; its
            // link count is one when a file's format says so.
            let links = if kind != Kind::Directory && format & 0x10 != 0 {
                1
            } else {
                u32::from(g16(6))
            };
            let since = if self.compact_mtime { g32(12) } else { 0 };
            let mtime = Time {
                sec: i64::try_from(self.epoch.saturating_add(u64::from(since)))
                    .map_err(|_| Error::Corrupt("a time"))?,
                nsec: self.epoch_nsec,
            };
            let ids = (u32::from(g16(24)), u32::from(g16(26)));
            (u64::from(g32(8)), ids.0, ids.1, links, mtime)
        };
        let rdev = match kind {
            // The usual encoding of a device number in 32 bits (`new_encode_dev`).
            Kind::CharDevice | Kind::BlockDevice => (
                (start & 0xfff00) >> 8,
                (start & 0xff) | ((start >> 12) & 0xfff00),
            ),
            _ => (0, 0),
        };
        Ok(Inode {
            nid,
            kind,
            mode,
            uid,
            gid,
            links,
            size,
            mtime,
            rdev,
            layout,
            start,
            at,
            isize: if extended { 64 } else { 32 },
            xsize,
        })
    }

    /// Reads inode `i`'s bytes at `offset` into `buf`, to its size: how many there were.
    fn data_at(&self, i: &Inode, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        if offset >= i.size {
            return Ok(0);
        }
        let want = (i.size - offset).min(buf.len() as u64) as usize;
        let buf = &mut buf[..want];
        let bs = 1u64 << self.blkbits;
        let mut done = 0;
        if i.layout == layout::FLAT_PLAIN || i.layout == layout::FLAT_INLINE {
            // Whole blocks from the first, then (inline) the tail after the inode.
            let inline = i.layout == layout::FLAT_INLINE;
            // A size within the format's 64 bits whose last block does not: damaged.
            let tail = (i.size.div_ceil(bs) - u64::from(inline))
                .checked_mul(bs)
                .ok_or(Error::Corrupt("a size past the last block"))?;
            if inline && i.size - tail > bs - (i.data_start() % bs) {
                return Err(Error::Corrupt("an inline tail past its block"));
            }
            while done < want {
                let at = offset + done as u64;
                // The minimum in 64 bits: what is left of the blocks may not fit a 32-bit `usize`.
                let n = if at < tail {
                    (tail - at).min((want - done) as u64) as usize
                } else {
                    want - done
                };
                let part = &mut buf[done..done + n];
                if at < tail && i.start == NULL_ADDR {
                    part.fill(0);
                } else {
                    let src = if at < tail {
                        (u64::from(i.start) * bs)
                            .checked_add(at)
                            .ok_or(Error::Corrupt("a block past the image"))?
                    } else {
                        i.data_start() + (at - tail)
                    };
                    part.copy_from_slice(&self.read(src, n)?);
                }
                done += n;
            }
            return Ok(want);
        }
        let h = zmap::header(self, i)?;
        while done < want {
            let at = offset + done as u64;
            let (e, data) = self.extent(i, &h, at)?;
            let from = (at - e.la) as usize;
            let n = data.len().saturating_sub(from).min(want - done);
            if n == 0 {
                return Err(Error::Corrupt("an extent shorter than it says"));
            }
            buf[done..done + n].copy_from_slice(&data[from..from + n]);
            done += n;
        }
        Ok(want)
    }

    /// The decoded extent of compressed inode `i` that holds the byte at `at`.
    fn extent(
        &self,
        i: &Inode,
        h: &zmap::Header,
        at: u64,
    ) -> Result<(zmap::Extent, Rc<Vec<u8>>), Error> {
        if let Some((nid, e, data)) = &*self.last.borrow()
            && *nid == i.nid
            && (e.la..e.la + e.llen).contains(&at)
        {
            return Ok((*e, data.clone()));
        }
        let e = zmap::extent(self, i, h, at)?;
        if !(e.la..e.la + e.llen).contains(&at) {
            return Err(Error::Corrupt("an extent that misses its byte"));
        }
        // Both bounded by the format (`zmap::MAX_PLEN`, `zmap::MAX_LLEN`), checked there.
        let raw = self.read(e.pa, e.plen as usize)?;
        let llen = e.llen as usize;
        let data = if e.plain {
            raw.get(..llen)
                .ok_or(Error::Corrupt("plain data longer than its cluster"))?
                .to_vec()
        } else {
            // Compressed data ends at its cluster's end; zeros before it pad it there.
            let skip = if self.zero_padding {
                raw.iter()
                    .position(|&b| b != 0)
                    .ok_or(Error::Corrupt("an empty physical cluster"))?
            } else {
                0
            };
            lz4::decode(&raw[skip..], llen)
                .ok_or(Error::Corrupt("compressed data that does not decode"))?
        };
        let data = Rc::new(data);
        *self.last.borrow_mut() = Some((i.nid, e, data.clone()));
        Ok((e, data))
    }

    /// Reads regular file `nid`'s bytes at `offset` into `buf`: how many there were (fewer at
    /// its end, none past it).
    pub fn read_at(&self, nid: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Error> {
        let i = self.inode(nid)?;
        if i.kind != Kind::Regular {
            return Err(Error::NotARegularFile);
        }
        self.data_at(&i, offset, buf)
    }

    /// The whole of a link's bytes, which must be at most `max`.
    fn whole(&self, i: &Inode, max: u64) -> Result<Vec<u8>, Error> {
        if i.size > max {
            return Err(Error::Corrupt("a directory or link larger than its bound"));
        }
        let mut b = vec![0; i.size as usize];
        let n = self.data_at(i, 0, &mut b)?;
        b.truncate(n);
        Ok(b)
    }

    /// The names in directory `nid`, without `.` and `..`, in the order they are kept.
    pub fn read_dir(&self, nid: u32) -> Result<Vec<DirEntry>, Error> {
        let i = self.inode(nid)?;
        if i.kind != Kind::Directory {
            return Err(Error::NotADirectory);
        }
        if i.size > self.src.size() {
            return Err(Error::Corrupt("a directory larger than its image"));
        }
        // A block at a time: what is held is the names read, never the size the inode states.
        let mut buf = vec![0u8; 1 << self.blkbits];
        let mut out = Vec::new();
        let mut offset = 0u64;
        while offset < i.size {
            let read = self.data_at(&i, offset, &mut buf)?;
            if read == 0 {
                return Err(Error::Corrupt("a directory shorter than its size"));
            }
            offset += read as u64;
            let block = &buf[..read];
            let first = usize::from(u16_at(block, 8).ok_or(Error::Corrupt("a directory block"))?);
            if first < 12 || first % 12 != 0 || first > block.len() {
                return Err(Error::Corrupt("a directory block's first name"));
            }
            let count = first / 12;
            for k in 0..count {
                let field = |o| u16_at(block, k * 12 + o).map(usize::from).ok_or(Error::Io);
                let id = u64_at(block, k * 12).ok_or(Error::Io)?;
                let from = field(8)?;
                let end = if k + 1 < count {
                    usize::from(u16_at(block, (k + 1) * 12 + 8).ok_or(Error::Io)?)
                } else {
                    block.len()
                };
                let name = block
                    .get(from..end)
                    .ok_or(Error::Corrupt("a name past its directory block"))?;
                // The block's last name may be followed by zeros.
                let name = match name.iter().position(|&b| b == 0) {
                    Some(n) if k + 1 == count => &name[..n],
                    _ => name,
                };
                if name.is_empty() || name.len() > 255 || name.contains(&0) || name.contains(&b'/')
                {
                    return Err(Error::Corrupt("a name in a directory"));
                }
                if name == b"." || name == b".." {
                    continue;
                }
                let nid = u32::try_from(id)
                    .map_err(|_| Error::Unsupported("node numbers past 32 bits"))?;
                out.push(DirEntry {
                    name: name.to_vec(),
                    nid,
                });
            }
        }
        Ok(out)
    }

    /// The node `name` names in directory `dir`.
    pub fn lookup(&self, dir: u32, name: &[u8]) -> Result<u32, Error> {
        self.read_dir(dir)?
            .into_iter()
            .find(|e| e.name == name)
            .map(|e| e.nid)
            .ok_or(Error::NotFound)
    }

    /// A symbolic link's target.
    pub fn read_link(&self, nid: u32) -> Result<Vec<u8>, Error> {
        let i = self.inode(nid)?;
        if i.kind != Kind::Symlink {
            return Err(Error::NotASymlink);
        }
        self.whole(&i, PATH_MAX - 1)
    }

    /// Inode `nid`'s extended attributes, `(name, value)` with the name's prefix
    /// (`security.selinux`): the shared ones it names first, then its own. A name of an index
    /// this reader does not know is left out.
    pub fn xattrs(&self, nid: u32) -> Result<Vec<Xattr>, Error> {
        let i = self.inode(nid)?;
        if i.xsize == 0 {
            return Ok(Vec::new());
        }
        // `xsize` is at most 12 + 4 * 65,534 bytes.
        let body = self.read(i.at + i.isize, i.xsize as usize)?;
        let shared = usize::from(body[4]);
        let own_at = 12 + 4 * shared;
        if own_at > body.len() {
            return Err(Error::Corrupt("shared attributes past the inode's"));
        }
        let mut out = Vec::new();
        for k in 0..shared {
            let id = u32_at(&body, 12 + 4 * k).ok_or(Error::Io)?;
            let at = self.xattrs + u64::from(id) * 4;
            let head = self.read(at, 4)?;
            let len = 4 + usize::from(head[0]) + usize::from(u16_at(&head, 2).ok_or(Error::Io)?);
            if let Some(x) = xattr(&self.read(at, len)?)? {
                out.push(x);
            }
        }
        let mut at = own_at;
        while at < body.len() {
            let rest = &body[at..];
            let head = rest
                .get(..4)
                .ok_or(Error::Corrupt("an attribute past the inode's"))?;
            let len = 4 + usize::from(head[0]) + usize::from(u16_at(head, 2).ok_or(Error::Io)?);
            let entry = rest
                .get(..len)
                .ok_or(Error::Corrupt("an attribute past the inode's"))?;
            if let Some(x) = xattr(entry)? {
                out.push(x);
            }
            at += len.next_multiple_of(4);
        }
        Ok(out)
    }
}

/// One attribute entry's whole name and value (`e` is its whole length, which its first four
/// bytes state): `None` for an index this reader does not know.
fn xattr(e: &[u8]) -> Result<Option<Xattr>, Error> {
    let (name_len, index) = (usize::from(e[0]), e[1]);
    if index & 0x80 != 0 {
        return Err(Error::Unsupported("long attribute name prefixes"));
    }
    let prefix: &[u8] = match index {
        1 => b"user.",
        2 => b"system.posix_acl_access",
        3 => b"system.posix_acl_default",
        4 => b"trusted.",
        6 => b"security.",
        _ => return Ok(None),
    };
    let mut whole = prefix.to_vec();
    whole.extend_from_slice(&e[4..4 + name_len]);
    Ok(Some((whole, e[4 + name_len..].to_vec())))
}
