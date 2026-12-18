//! File systems read from a block device: their files' bytes stay on the device and are read
//! through its reader ([`Disk`]); the tree is made in the VFS when it is mounted
//! ([`Vfs::disk_inode`], [`Vfs::disk_link`]). They are read-only.

use std::collections::BTreeMap;
use std::fmt;
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::mode;
use wasmshim_linux_abi::structs::Timespec;

use super::{FileData, Ino, Node, Vfs};

/// How many file systems may be mounted one within another's file (an image on an image):
/// past it, `ELOOP`. Ours; Linux stacks loop devices without a bound of this kind.
pub(crate) const MAX_DEPTH: u32 = 8;

/// Reads a mounted file system's regular files by their number on the device.
pub trait DiskFiles {
    /// Reads file `file`'s bytes at `offset` into `buf`: how many (0 at or past its end).
    /// Allocates by `buf`'s length, never by the file's size.
    fn read(&self, file: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno>;

    /// Whether the device bytes it reads are still `now`'s from `base`, `size` of them, as when
    /// it was made (a checkpoint makes the reader again from them). `false` if it cannot say.
    fn reads(&self, now: &super::FileContents, base: u64, size: u64) -> bool {
        let _ = (now, base, size);
        false
    }
}

/// The reader of one mounted file system, shared by its files.
#[derive(Clone)]
pub struct Disk {
    files: Rc<dyn DiskFiles>,
    origin: Origin,
}

/// Where a disk's bytes are: what a checkpoint names a disk by, and what a restore makes its
/// reader again from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Origin {
    /// The loop device it was mounted from.
    pub(crate) device: u32,
    /// How many disks its reads pass through, its own included: one more than the disk its
    /// device's file is on, if it is on one.
    pub(crate) depth: u32,
    /// The file system's format.
    pub(crate) format: Format,
}

/// A disk's file system format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    /// EROFS.
    Erofs,
    /// ext4 (and the ext2 and ext3 it reads).
    Ext4,
}

impl Disk {
    pub(crate) fn new(files: Rc<dyn DiskFiles>, origin: Origin) -> Self {
        Self { files, origin }
    }

    /// A disk whose reader is given later ([`Pending::give`]): what a restore makes for the
    /// files of a file system before the loop device under it is back.
    pub(crate) fn pending(origin: Origin) -> (Self, Rc<Pending>) {
        let p = Rc::new(Pending(std::cell::OnceCell::new()));
        (Self::new(p.clone(), origin), p)
    }

    /// Where its bytes are.
    pub(crate) fn origin(&self) -> Origin {
        self.origin
    }

    /// Reads file `file` of the disk at `offset`.
    pub fn read(&self, file: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.files.read(file, offset, buf)
    }

    /// Whether the device bytes it reads are still `now`'s from `base`, `size` of them.
    pub(crate) fn reads(&self, now: &super::FileContents, base: u64, size: u64) -> bool {
        self.files.reads(now, base, size)
    }

    /// The address of its reader, which tells disks apart while they live.
    pub(crate) fn id(&self) -> usize {
        Rc::as_ptr(&self.files).cast::<()>() as usize
    }

    /// How many disks its reads pass through, its own included.
    pub fn depth(&self) -> u32 {
        self.origin.depth
    }
}

impl fmt::Debug for Disk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Disk")
    }
}

impl PartialEq for Disk {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.files, &other.files)
    }
}

impl Eq for Disk {}

/// A disk's reader to come: reads fail (`EIO`) until it is given.
pub(crate) struct Pending(std::cell::OnceCell<Rc<dyn DiskFiles>>);

impl Pending {
    /// Gives the reader; `false` if one was given already.
    pub(crate) fn give(&self, files: Rc<dyn DiskFiles>) -> bool {
        self.0.set(files).is_ok()
    }
}

impl DiskFiles for Pending {
    fn read(&self, file: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.0.get().ok_or(Errno::EIO)?.read(file, offset, buf)
    }

    fn reads(&self, now: &super::FileContents, base: u64, size: u64) -> bool {
        self.0.get().is_some_and(|f| f.reads(now, base, size))
    }
}

/// What an inode of a disk is.
pub(crate) enum DiskNode {
    Dir,
    /// A regular file: its number on the disk and its size.
    File {
        file: u32,
        len: u64,
    },
    Symlink(Vec<u8>),
    /// A device, FIFO or socket node (its type in the mode).
    Special,
}

/// An inode of a disk as its file system states it.
pub(crate) struct DiskInode {
    /// Type and permission bits.
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: (u32, u32),
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    pub node: DiskNode,
}

impl Vfs {
    /// Makes `inode` of `disk` as `name` in `dir` (of the disk's superblock), or, with no
    /// name, as `dir` itself (the root of the disk's superblock): its VFS number.
    pub(crate) fn disk_inode(
        &mut self,
        dir: Ino,
        name: Option<&[u8]>,
        inode: DiskInode,
        disk: &Disk,
    ) -> Ino {
        let node = match inode.node {
            DiskNode::Dir => Node::Dir(BTreeMap::new()),
            DiskNode::File { file, len } => Node::File(FileData::Disk {
                disk: disk.clone(),
                file,
                len,
            }),
            DiskNode::Symlink(t) => Node::Symlink(t),
            DiskNode::Special => Node::Special,
        };
        let ino = match name {
            Some(name) => {
                let ino = self.alloc(inode.mode, dir, node, inode.mtime);
                self.link_into(dir, name, ino);
                ino
            }
            None => {
                // The root keeps its own directory (made with the superblock).
                debug_assert!(matches!(node, Node::Dir(_)));
                dir
            }
        };
        let i = self.inode_mut(ino);
        i.mode = inode.mode;
        i.uid = inode.uid;
        i.gid = inode.gid;
        if inode.mode & mode::S_IFMT == mode::S_IFCHR || inode.mode & mode::S_IFMT == mode::S_IFBLK
        {
            i.rdev = inode.rdev;
        }
        i.atime = inode.atime;
        i.mtime = inode.mtime;
        i.ctime = inode.ctime;
        i.xattrs = inode.xattrs;
        ino
    }

    /// Another name, `name` in `dir`, for `ino`, an inode of a disk that is no directory.
    pub(crate) fn disk_link(&mut self, dir: Ino, name: &[u8], ino: Ino) {
        self.link_into(dir, name, ino);
        self.inode_mut(ino).nlink += 1;
    }
}
