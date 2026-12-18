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

/// Reads a mounted file system's regular files by their number on the device.
pub trait DiskFiles {
    /// Reads file `file`'s bytes at `offset` into `buf`: how many (0 at or past its end).
    /// Allocates by `buf`'s length, never by the file's size.
    fn read(&self, file: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno>;
}

/// The reader of one mounted file system, shared by its files.
#[derive(Clone)]
pub struct Disk {
    files: Rc<dyn DiskFiles>,
    /// How many disks its reads pass through, its own included: one more than the disk its
    /// device's file is on, if it is on one.
    depth: u32,
}

impl Disk {
    pub(crate) fn new(files: Rc<dyn DiskFiles>, depth: u32) -> Self {
        Self { files, depth }
    }

    /// Reads file `file` of the disk at `offset`.
    pub fn read(&self, file: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.files.read(file, offset, buf)
    }

    /// The address of its reader, which tells disks apart while they live.
    pub(crate) fn id(&self) -> usize {
        Rc::as_ptr(&self.files).cast::<()>() as usize
    }

    /// How many disks its reads pass through, its own included.
    pub fn depth(&self) -> u32 {
        self.depth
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
