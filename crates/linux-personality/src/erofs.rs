//! EROFS mounted from a loop device, through `wasmshim-linux-erofs` (the `erofs` feature).
//! EROFS is read-only by design.
//!
//! As ext4's ([`crate::ext4`]): the mount reads the device's bytes as they are at that moment,
//! makes the whole tree in the VFS then (directories, names, hard links, symbolic links,
//! device and FIFO nodes, owners, modes, the one time an inode keeps, extended attributes),
//! and leaves a regular file's bytes on the device, read (and decompressed) at each `read` or
//! page fault. Anything the reader refuses, anywhere in the tree, fails the mount.

use std::collections::BTreeMap;
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::structs::Timespec;
use wasmshim_linux_erofs as erofs;

use crate::kernel::Kernel;
use crate::loopfs::{Budget, Window};
use crate::vfs::disk::{Disk, DiskFiles, DiskInode, DiskNode, Format, Origin};
use crate::vfs::mounts::{FsKind, SbId, SbOpts};
use crate::vfs::{Ino, encode_dev};

impl erofs::Source for Window {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> bool {
        self.read(offset, buf)
    }
}

/// A mounted EROFS's files, by node number.
struct Files(erofs::Erofs<Window>);

impl DiskFiles for Files {
    fn read(&self, file: u32, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.0.read_at(file, offset, buf).map_err(errno)
    }

    fn reads(&self, now: &crate::vfs::FileContents, base: u64, size: u64) -> bool {
        self.0.source().is(now, base, size)
    }
}

/// The reader of the EROFS on a device whose bytes are `window`, as a restore makes it again for
/// the files of a mount it saved (they keep their numbers: the format numbers them).
pub(crate) fn reader(window: Window) -> Result<Rc<dyn DiskFiles>, Errno> {
    Ok(Rc::new(Files(erofs::Erofs::open(window).map_err(errno)?)))
}

/// What a refusal of the reader is to `mount` and `read` (as ext4's: `EINVAL` for a damaged
/// or unsupported image, general knowledge of Linux, not checked).
fn errno(e: erofs::Error) -> Errno {
    match e {
        erofs::Error::Io => Errno::EIO,
        _ => Errno::EINVAL,
    }
}

fn time(t: erofs::Time) -> Timespec {
    Timespec {
        sec: t.sec,
        nsec: i64::from(t.nsec),
    }
}

/// The options `mount` takes for EROFS: those that change nothing here (general knowledge of
/// Linux's erofs options, not checked). `device=` (extra devices) and `fsid=` (a backing
/// file of fscache) are refused.
pub(crate) fn takes_option(key: &[u8], value: Option<&[u8]>) -> bool {
    matches!(
        (key, value),
        (
            b"ro" | b"user_xattr" | b"nouser_xattr" | b"acl" | b"noacl" | b"dax" | b"directio",
            None
        ) | (b"cache_strategy" | b"dax", Some(_))
    )
}

impl Kernel {
    /// A new superblock of the EROFS on `loop<n>`, its tree made: the superblock and its root.
    /// The device counts it as open until it is freed ([`Kernel::loop_freed`]).
    pub(crate) fn erofs_mount(&mut self, n: u32, now: Timespec) -> Result<(SbId, Ino), Errno> {
        let (window, depth) = self.loop_bytes(n)?;
        let fs = erofs::Erofs::open(window).map_err(errno)?;
        let u = fs.usage();
        let opts = SbOpts::Erofs {
            device: n,
            block_size: u.block_size,
            blocks: u.blocks,
            inodes: u.inodes,
        };
        let files = Rc::new(Files(fs));
        let origin = Origin {
            device: n,
            depth,
            format: Format::Erofs,
        };
        let disk = Disk::new(files.clone(), origin);
        let dev = encode_dev((crate::block::LOOP_MAJOR, n));
        let (sb, root) =
            self.vfs
                .new_superblock(FsKind::Erofs, Some(dev), true, opts, (0o755, 0, 0), now);
        if let Err(e) = self.erofs_tree(&files.0, &disk, root) {
            self.vfs.free_superblock(sb);
            return Err(e);
        }
        self.loop_used(n);
        Ok((sb, root))
    }

    /// Makes the tree of `fs` under `root`, as ext4's: each directory read once (one reached
    /// twice is a damaged image), and what the VFS keeps charged to a budget of the device's
    /// size (each directory's size, each name, each attribute's name and value, each link's
    /// target; `EINVAL` past it). Work and memory are bounded by the device's size.
    fn erofs_tree(
        &mut self,
        fs: &erofs::Erofs<Window>,
        disk: &Disk,
        root: Ino,
    ) -> Result<(), Errno> {
        let mut made: BTreeMap<u32, Ino> = BTreeMap::new();
        let mut budget = Budget(fs.source().size);
        let top_nid = fs.root();
        let top = self.erofs_inode(fs, top_nid, &mut budget)?;
        self.vfs.disk_inode(root, None, top, disk);
        made.insert(top_nid, root);
        let mut todo = vec![(top_nid, root)];
        while let Some((dir, at)) = todo.pop() {
            budget.take(fs.inode(dir).map_err(errno)?.size)?;
            for e in fs.read_dir(dir).map_err(errno)? {
                budget.take(e.name.len() as u64)?;
                if let Some(&ino) = made.get(&e.nid) {
                    if self.vfs.inode(ino).is_dir() {
                        return Err(Errno::EINVAL);
                    }
                    self.vfs.disk_link(at, &e.name, ino);
                    continue;
                }
                let inode = self.erofs_inode(fs, e.nid, &mut budget)?;
                let is_dir = matches!(inode.node, DiskNode::Dir);
                let ino = self.vfs.disk_inode(at, Some(&e.name), inode, disk);
                made.insert(e.nid, ino);
                if is_dir {
                    todo.push((e.nid, ino));
                }
            }
        }
        Ok(())
    }

    /// Inode `nid` of `fs` as the VFS makes it, its link's target and its attributes charged
    /// to `budget`.
    fn erofs_inode(
        &self,
        fs: &erofs::Erofs<Window>,
        nid: u32,
        budget: &mut Budget,
    ) -> Result<DiskInode, Errno> {
        let i = fs.inode(nid).map_err(errno)?;
        let node = match i.kind {
            erofs::Kind::Directory => DiskNode::Dir,
            erofs::Kind::Regular => DiskNode::File {
                file: nid,
                len: i.size,
            },
            erofs::Kind::Symlink => {
                let target = fs.read_link(nid).map_err(errno)?;
                budget.take(target.len() as u64)?;
                DiskNode::Symlink(target)
            }
            _ => DiskNode::Special,
        };
        let xattrs = fs.xattrs(nid).map_err(errno)?;
        for (name, value) in &xattrs {
            budget.take(name.len() as u64 + value.len() as u64)?;
        }
        let t = time(i.mtime);
        Ok(DiskInode {
            mode: u32::from(i.mode),
            uid: i.uid,
            gid: i.gid,
            rdev: i.rdev,
            atime: t,
            mtime: t,
            ctime: t,
            xattrs: xattrs.into_iter().collect(),
            node,
        })
    }
}
