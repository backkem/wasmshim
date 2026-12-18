//! What the read-only file systems mounted from a loop device share (`ext4` and `erofs`, each
//! its feature): the device a mount's `source` names, its bytes as they are at the mount, how
//! deep images may nest, the budget a tree is made within, and the device let go when the
//! superblock is freed.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{at, mode};

use crate::kernel::{Kernel, Tid};
use crate::vfs::disk::MAX_DEPTH;
use crate::vfs::mounts::{SbOpts, flags};
use crate::vfs::{Device, FileContents};

/// A loop device's bytes as they were when it was mounted.
pub(crate) struct Window {
    data: FileContents,
    /// Where the device starts in its file.
    base: u64,
    pub(crate) size: u64,
}

impl Window {
    /// Whether it is `now`'s bytes from `base`, `size` of them: the same frozen bytes, or bytes
    /// equal to them (a file that became a page cache when it was mapped shared, which nothing
    /// wrote since). Compares at most `size` bytes, a chunk at a time.
    pub(crate) fn is(&self, now: &FileContents, base: u64, size: u64) -> bool {
        if self.base != base || self.size != size {
            return false;
        }
        if self.data.same(now) {
            return true;
        }
        const CHUNK: u64 = 64 * 1024;
        let (mut a, mut b) = (vec![0u8; CHUNK as usize], vec![0u8; CHUNK as usize]);
        let mut at = 0;
        while at < size {
            let n = (size - at).min(CHUNK) as usize;
            let (a, b) = (&mut a[..n], &mut b[..n]);
            let Some(from) = base.checked_add(at) else {
                return false;
            };
            let ok = self.data.read_at(from, a) == Ok(n) && now.read_at(from, b) == Ok(n);
            if !ok || a != b {
                return false;
            }
            at += n as u64;
        }
        true
    }

    /// Fills `buf` from `offset` within the device: `false` past its end or on a failed read.
    pub(crate) fn read(&self, offset: u64, buf: &mut [u8]) -> bool {
        let Some(end) = offset.checked_add(buf.len() as u64) else {
            return false;
        };
        end <= self.size && self.data.read_at(self.base + offset, buf) == Ok(buf.len())
    }
}

/// What a mount may still keep of its tree, in bytes.
pub(crate) struct Budget(pub(crate) u64);

impl Budget {
    /// Takes `n` bytes: `EINVAL` if fewer are left (ours: Linux keeps no such bound).
    pub(crate) fn take(&mut self, n: u64) -> Result<(), Errno> {
        self.0 = self.0.checked_sub(n).ok_or(Errno::EINVAL)?;
        Ok(())
    }
}

/// `loop<n>`'s bytes now, its file in `vfs`, and how deep in images on images they are
/// (`ELOOP` too deep).
pub(crate) fn loop_bytes(
    loops: &crate::block::Loops,
    vfs: &mut crate::vfs::Vfs,
    n: u32,
) -> Result<(Window, u32), Errno> {
    // An unbound device has no bytes: no file system is found on it.
    let (file, base, size) = loops.window(vfs, n).ok_or(Errno::EINVAL)?;
    let data = vfs.file_contents(file)?;
    // Each disk the device's file is on is one more call deep on every read (and on the
    // last drop): a bound of ours, not Linux's.
    let depth = match &data {
        FileContents::Disk { disk, .. } => disk.depth().saturating_add(1),
        _ => 1,
    };
    if depth > MAX_DEPTH {
        return Err(Errno::ELOOP);
    }
    Ok((Window { data, base, size }, depth))
}

impl Kernel {
    /// The loop device a mount's `source` names: a block device node (`ENOTBLK` otherwise),
    /// not on a `nodev` mount (`EACCES`), of a loop device (`ENXIO` otherwise).
    pub(crate) fn loop_source(&mut self, tid: Tid, source: &[u8]) -> Result<u32, Errno> {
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

    /// `loop<n>`'s bytes now, and how deep in images on images they are (`ELOOP` too deep).
    pub(crate) fn loop_bytes(&mut self, n: u32) -> Result<(Window, u32), Errno> {
        loop_bytes(&self.loops, &mut self.vfs, n)
    }

    /// The device of superblock `sb`, if it was mounted from one, is no longer open by it.
    pub(crate) fn loop_freed(&mut self, opts: &SbOpts) {
        match *opts {
            #[cfg(feature = "ext4")]
            SbOpts::Ext4 { device, .. } => self.loop_unused(device),
            #[cfg(feature = "erofs")]
            SbOpts::Erofs { device, .. } => self.loop_unused(device),
            _ => {}
        }
    }
}
