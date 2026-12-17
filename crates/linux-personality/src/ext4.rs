//! ext4 mounted from a loop device, read-only, through `wasmshim-linux-ext4` (the `ext4`
//! feature).
//!
//! The mount reads the device's bytes as they are at that moment (a later write to the loop's
//! file does not show), and makes the whole tree in the VFS then: directories, names, hard
//! links, symbolic links, device and FIFO nodes, owners, modes, times and extended attributes.
//! A regular file's bytes stay on the device and are read at each `read` or page fault.
//! Anything the reader refuses, anywhere in the tree, fails the mount.

use std::collections::BTreeMap;
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{at, mode};
use wasmshim_linux_abi::structs::Timespec;
use wasmshim_linux_ext4 as ext4;

use crate::kernel::{Kernel, Tid};
use crate::vfs::disk::{Disk, DiskFiles, DiskInode, DiskNode};
use crate::vfs::mounts::{FsKind, SbId, SbOpts, flags};
use crate::vfs::{Device, FileContents, Ino, encode_dev};

/// How many file systems may be mounted one within another's file (an image on an image):
/// past it, `ELOOP`. Ours; Linux stacks loop devices without a bound of this kind.
const MAX_DEPTH: u32 = 8;

/// A loop device's bytes as they were when it was mounted.
struct Window {
    data: FileContents,
    /// Where the device starts in its file.
    base: u64,
    size: u64,
}

impl ext4::Source for Window {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(buf.len() as u64) else {
            return false;
        };
        end <= self.size && self.data.read_at(self.base + offset, buf) == Ok(buf.len())
    }
}

/// A mounted ext4's files.
struct Files(ext4::Ext4<Window>);

impl DiskFiles for Files {
    fn read(&self, file: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.0.read_at(file, offset, buf).map_err(errno)
    }
}

/// What a refusal of the reader is to `mount` and `read` (general knowledge of Linux: a
/// damaged or unsupported file system fails its mount with `EINVAL`; not checked).
fn errno(e: ext4::Error) -> Errno {
    match e {
        ext4::Error::Io => Errno::EIO,
        _ => Errno::EINVAL,
    }
}

fn time(t: ext4::Time) -> Timespec {
    Timespec {
        sec: t.sec,
        nsec: i64::from(t.nsec),
    }
}

/// The options `mount` takes for ext4: those that change nothing a read-only mount here does.
pub(crate) fn takes_option(key: &[u8], value: Option<&[u8]>) -> bool {
    matches!(
        (key, value),
        (
            b"ro"
                | b"noload"
                | b"norecovery"
                | b"user_xattr"
                | b"nouser_xattr"
                | b"acl"
                | b"noacl"
                | b"barrier"
                | b"nobarrier"
                | b"nodelalloc"
                | b"delalloc"
                | b"dioread_nolock"
                | b"discard"
                | b"nodiscard"
                | b"block_validity"
                | b"noblock_validity",
            None
        ) | (b"errors" | b"data" | b"commit" | b"barrier", Some(_))
    )
}

impl Kernel {
    /// The loop device a mount's `source` names: a block device node (`ENOTBLK` otherwise),
    /// not on a `nodev` mount (`EACCES`), of a loop device (`ENXIO` otherwise).
    pub(crate) fn ext4_source(&mut self, tid: Tid, source: &[u8]) -> Result<u32, Errno> {
        if source.is_empty() {
            return Err(Errno::ENOENT);
        }
        let place = self.find_at(tid, at::AT_FDCWD as u64, source, true)?;
        let loc = self.loc_of(&place).ok_or(Errno::ENOTBLK)?;
        let inode = self.vfs.inode(loc.ino);
        if inode.mode & mode::S_IFMT != mode::S_IFBLK {
            return Err(Errno::ENOTBLK);
        }
        let rdev = inode.rdev;
        if self.vfs.mounts.has_flag(loc.mnt, flags::NODEV) {
            return Err(Errno::EACCES);
        }
        match self.block_device(rdev) {
            Some(Device::Loop(n)) => Ok(n),
            _ => Err(Errno::ENXIO),
        }
    }

    /// A new superblock of the ext4 on `loop<n>`, its tree made: the superblock and its root.
    /// The device counts it as open until it is freed ([`Kernel::ext4_freed`]).
    pub(crate) fn ext4_mount(&mut self, n: u32, now: Timespec) -> Result<(SbId, Ino), Errno> {
        // An unbound device has no bytes: no file system is found on it.
        let (file, base, size) = self.loop_window(n).ok_or(Errno::EINVAL)?;
        let data = self.vfs.file_contents(file)?;
        // Each disk the device's file is on is one more call deep on every read (and on the
        // last drop): a bound of ours, not Linux's.
        let depth = match &data {
            FileContents::Disk { disk, .. } => disk.depth().saturating_add(1),
            _ => 1,
        };
        if depth > MAX_DEPTH {
            return Err(Errno::ELOOP);
        }
        let fs = ext4::Ext4::open(Window { data, base, size }).map_err(errno)?;
        let u = fs.usage();
        let opts = SbOpts::Ext4 {
            device: n,
            block_size: u.block_size,
            blocks: u.blocks,
            free_blocks: u.free_blocks,
            inodes: u.inodes,
            free_inodes: u.free_inodes,
        };
        let files = Rc::new(Files(fs));
        let disk = Disk::new(files.clone(), depth);
        let dev = encode_dev((crate::block::LOOP_MAJOR, n));
        let (sb, root) =
            self.vfs
                .new_superblock(FsKind::Ext4, Some(dev), true, opts, (0o755, 0, 0), now);
        if let Err(e) = self.ext4_tree(&files.0, &disk, root) {
            self.vfs.free_superblock(sb);
            return Err(e);
        }
        self.loop_used(n);
        Ok((sb, root))
    }

    /// The device of superblock `sb`, if it is an ext4's, is no longer open by it.
    pub(crate) fn ext4_freed(&mut self, opts: &SbOpts) {
        if let SbOpts::Ext4 { device, .. } = *opts {
            self.loop_unused(device);
        }
    }

    /// Makes the tree of `fs` under `root`. Each directory is read once (a directory reached
    /// twice is a damaged file system). What the VFS keeps of the tree is charged to a budget
    /// of the device's size, with the directories read: each directory's size, each name, each
    /// attribute's name and value and each link's target (`EINVAL` past it). Many inodes may
    /// name one attribute block or one block as their target, and each gets its own copy here:
    /// the budget, not the image's blocks, bounds them. Work and memory are bounded by the
    /// device's size.
    fn ext4_tree(&mut self, fs: &ext4::Ext4<Window>, disk: &Disk, root: Ino) -> Result<(), Errno> {
        let mut made: BTreeMap<u32, Ino> = BTreeMap::new();
        let mut budget = Budget(fs.source().size);
        let top = self.ext4_inode(fs, ext4::ROOT, &mut budget)?;
        self.vfs.disk_inode(root, None, top, disk);
        made.insert(ext4::ROOT, root);
        let mut todo = vec![(ext4::ROOT, root)];
        while let Some((dir, at)) = todo.pop() {
            budget.take(fs.inode(dir).map_err(errno)?.size)?;
            for e in fs.read_dir(dir).map_err(errno)? {
                budget.take(e.name.len() as u64)?;
                if let Some(&ino) = made.get(&e.ino) {
                    if self.vfs.inode(ino).is_dir() {
                        return Err(Errno::EINVAL);
                    }
                    self.vfs.disk_link(at, &e.name, ino);
                    continue;
                }
                let inode = self.ext4_inode(fs, e.ino, &mut budget)?;
                let is_dir = matches!(inode.node, DiskNode::Dir);
                let ino = self.vfs.disk_inode(at, Some(&e.name), inode, disk);
                made.insert(e.ino, ino);
                if is_dir {
                    todo.push((e.ino, ino));
                }
            }
        }
        Ok(())
    }

    /// Inode `ino` of `fs` as the VFS makes it, its link's target and its attributes charged
    /// to `budget`.
    fn ext4_inode(
        &self,
        fs: &ext4::Ext4<Window>,
        ino: u32,
        budget: &mut Budget,
    ) -> Result<DiskInode, Errno> {
        let i = fs.inode(ino).map_err(errno)?;
        let node = match i.kind {
            ext4::Kind::Directory => DiskNode::Dir,
            ext4::Kind::Regular => DiskNode::File {
                file: ino,
                len: i.size,
            },
            ext4::Kind::Symlink => {
                let target = fs.read_link(ino).map_err(errno)?;
                budget.take(target.len() as u64)?;
                DiskNode::Symlink(target)
            }
            _ => DiskNode::Special,
        };
        let xattrs = fs.xattrs(ino).map_err(errno)?;
        for (name, value) in &xattrs {
            budget.take(name.len() as u64 + value.len() as u64)?;
        }
        Ok(DiskInode {
            mode: u32::from(i.mode),
            uid: i.uid,
            gid: i.gid,
            rdev: i.rdev,
            atime: time(i.atime),
            mtime: time(i.mtime),
            ctime: time(i.ctime),
            xattrs: xattrs.into_iter().collect(),
            node,
        })
    }
}

/// What a mount may still keep of its tree, in bytes.
struct Budget(u64);

impl Budget {
    /// Takes `n` bytes: `EINVAL` if fewer are left (ours: Linux keeps no such bound).
    fn take(&mut self, n: u64) -> Result<(), Errno> {
        self.0 = self.0.checked_sub(n).ok_or(Errno::EINVAL)?;
        Ok(())
    }
}
