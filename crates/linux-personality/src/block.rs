//! Block devices: loop devices (loop(4)), and the block layer's ioctls on them.
//!
//! A loop device is a block device over a window of an open regular file: `loop<n>` (block
//! major 7, minor `n`), bound with `LOOP_SET_FD` or `LOOP_CONFIGURE` and asked for by number
//! through `/dev/loop-control` (10:237). The eight devices that exist from the start (Linux's
//! `CONFIG_BLK_DEV_LOOP_MIN_COUNT` by default) have nodes in the built-in `/dev`; opening another
//! number's node (made by `mknod`) makes that one, as Linux's loop driver does when no `max_loop`
//! was given. A device made or removed sends its uevent ([`crate::sysdev`]), and its node is a
//! device manager's to make or remove: there is no devtmpfs.
//!
//! A device's size is its file's, less the offset, at most the size limit, in whole 512-byte
//! sectors; it reads and writes its file's bytes (`EPERM` writing a read-only one, `ENOSPC` at
//! its end). A bound device holds its file's description and lets it go at the last close of
//! the device once it is marked autoclear: by `LO_FLAGS_AUTOCLEAR`, or by `LOOP_CLR_FD` (Linux
//! 6.12 defers the clearing to the last close in both cases). A file system mounted from a device
//! has it open until the file system is gone.
//!
//! Not here: the old `LOOP_SET_STATUS` and `LOOP_GET_STATUS` (`ENOTTY`), a block device as a
//! loop's file (`EINVAL`), partitions (`LO_FLAGS_PARTSCAN` is kept and does nothing), direct I/O
//! (`LO_FLAGS_DIRECT_IO` is kept and changes nothing), and exclusive opens (`O_EXCL` on a block
//! device). The ioctl numbers, the layouts of `struct loop_info64` and `struct loop_config`
//! and the error numbers are from general knowledge of Linux 6.12, not checked against it.

use std::collections::BTreeMap;

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN;
use wasmshim_linux_abi::consts::open;
use wasmshim_linux_abi::structs::Timespec;

use crate::fd::{FileKind, FileRef};
use crate::kernel::{Kernel, Tid};
use crate::syscall::SysResult;
use crate::vfs::{Device, Ino, Node};

/// The loop devices' block major number.
pub(crate) const LOOP_MAJOR: u32 = 7;
/// `/dev/loop-control`'s number.
pub(crate) const LOOP_CONTROL: (u32, u32) = (10, 237);
/// Devices made at boot.
const MIN_COUNT: u32 = 8;
/// A device number's minor part has 20 bits.
const MINORS: u32 = 1 << 20;
/// A device's read-ahead at first: 128 KiB, in 512-byte sectors.
const READ_AHEAD: u64 = 256;

pub(crate) mod nr {
    pub const LOOP_SET_FD: u64 = 0x4c00;
    pub const LOOP_CLR_FD: u64 = 0x4c01;
    pub const LOOP_SET_STATUS64: u64 = 0x4c04;
    pub const LOOP_GET_STATUS64: u64 = 0x4c05;
    pub const LOOP_CHANGE_FD: u64 = 0x4c06;
    pub const LOOP_SET_CAPACITY: u64 = 0x4c07;
    pub const LOOP_SET_DIRECT_IO: u64 = 0x4c08;
    pub const LOOP_SET_BLOCK_SIZE: u64 = 0x4c09;
    pub const LOOP_CONFIGURE: u64 = 0x4c0a;
    pub const LOOP_CTL_ADD: u64 = 0x4c80;
    pub const LOOP_CTL_REMOVE: u64 = 0x4c81;
    pub const LOOP_CTL_GET_FREE: u64 = 0x4c82;
    pub const BLKROSET: u64 = 0x125d;
    pub const BLKROGET: u64 = 0x125e;
    pub const BLKRRPART: u64 = 0x125f;
    pub const BLKGETSIZE: u64 = 0x1260;
    pub const BLKFLSBUF: u64 = 0x1261;
    pub const BLKRASET: u64 = 0x1262;
    pub const BLKRAGET: u64 = 0x1263;
    pub const BLKFRASET: u64 = 0x1264;
    pub const BLKFRAGET: u64 = 0x1265;
    pub const BLKSSZGET: u64 = 0x1268;
    pub const BLKIOMIN: u64 = 0x1278;
    pub const BLKIOOPT: u64 = 0x1279;
    pub const BLKALIGNOFF: u64 = 0x127a;
    pub const BLKPBSZGET: u64 = 0x127b;
    pub const BLKDISCARDZEROES: u64 = 0x127c;
    pub const BLKBSZGET: u64 = 0x8008_1270;
    pub const BLKGETSIZE64: u64 = 0x8008_1272;
}

/// `lo_flags`.
pub(crate) mod lo {
    pub const READ_ONLY: u32 = 1;
    pub const AUTOCLEAR: u32 = 4;
    pub const PARTSCAN: u32 = 8;
    pub const DIRECT_IO: u32 = 16;
    /// What `LOOP_CONFIGURE` may set.
    pub const CONFIGURE: u32 = READ_ONLY | AUTOCLEAR | PARTSCAN | DIRECT_IO;
    /// What `LOOP_SET_STATUS64` sets and clears.
    pub const STATUS: u32 = AUTOCLEAR | PARTSCAN;
}

/// `sizeof(struct loop_info64)`, `sizeof(struct loop_config)`.
const INFO_SIZE: usize = 232;
const CONFIG_SIZE: usize = 304;

/// One loop device.
#[derive(Debug)]
pub(crate) struct Loop {
    pub(crate) bound: Option<Bound>,
    /// Open descriptions of the device, and file systems mounted from it.
    pub(crate) users: u32,
    /// `BLKROSET`'s read-only policy.
    pub(crate) ro_policy: bool,
    /// Read-ahead in 512-byte sectors (`BLKRASET`, `BLKFRASET`), kept and not acted on.
    pub(crate) read_ahead: u64,
    /// `queue/nr_requests`, kept and not acted on.
    pub(crate) nr_requests: u32,
}

impl Default for Loop {
    fn default() -> Self {
        Self {
            bound: None,
            users: 0,
            ro_policy: false,
            read_ahead: READ_AHEAD,
            nr_requests: crate::sysdev::NR_REQUESTS,
        }
    }
}

/// A bound device's file and window.
#[derive(Debug)]
pub(crate) struct Bound {
    pub(crate) file: FileRef,
    pub(crate) ino: Ino,
    /// `st_dev` of the file.
    pub(crate) file_dev: u64,
    pub(crate) offset: u64,
    pub(crate) sizelimit: u64,
    pub(crate) flags: u32,
    pub(crate) block_size: u32,
    pub(crate) file_name: [u8; 64],
    pub(crate) crypt_name: [u8; 64],
}

/// The loop devices, by number.
#[derive(Debug)]
pub(crate) struct Loops(pub(crate) BTreeMap<u32, Loop>);

impl Default for Loops {
    fn default() -> Self {
        Self((0..MIN_COUNT).map(|n| (n, Loop::default())).collect())
    }
}

impl Loops {
    /// `loop<n>`'s size in bytes (0 unbound), its file's size in `vfs`.
    pub(crate) fn size(&self, vfs: &crate::vfs::Vfs, n: u32) -> u64 {
        let Some(b) = self.0.get(&n).and_then(|l| l.bound.as_ref()) else {
            return 0;
        };
        let mut size = vfs.size(b.ino).saturating_sub(b.offset);
        if b.sizelimit != 0 {
            size = size.min(b.sizelimit);
        }
        size & !511
    }

    /// The file `loop<n>` is bound to, the offset in it of the device's first byte, and the
    /// device's size.
    pub(crate) fn window(&self, vfs: &crate::vfs::Vfs, n: u32) -> Option<(Ino, u64, u64)> {
        let b = self.0.get(&n)?.bound.as_ref()?;
        Some((b.ino, b.offset, self.size(vfs, n)))
    }

    /// Saves every device (a checkpoint): its number, settings and users, and a bound one's
    /// file (its description through `file`, shared with whatever else holds it) and window.
    pub(crate) fn save(
        &self,
        w: &mut Writer,
        file: &mut dyn FnMut(&mut Writer, &FileRef) -> Result<(), CkptError>,
    ) -> Result<(), CkptError> {
        (self.0.len() as u64).save(w);
        for (&n, l) in &self.0 {
            (n, l.users, l.ro_policy).save(w);
            (l.read_ahead, l.nr_requests).save(w);
            l.bound.is_some().save(w);
            if let Some(b) = &l.bound {
                file(w, &b.file)?;
                (b.ino, b.file_dev).save(w);
                (b.offset, b.sizelimit).save(w);
                (b.flags, b.block_size).save(w);
                w.bytes(&b.file_name);
                w.bytes(&b.crypt_name);
            }
        }
        Ok(())
    }

    /// The devices [`Loops::save`] saved, their files loaded through `file`.
    pub(crate) fn load(
        r: &mut Reader<'_>,
        file: &mut dyn FnMut(&mut Reader<'_>) -> Result<FileRef, CkptError>,
    ) -> Result<Self, CkptError> {
        let bad = || CkptError::new("a bad loop device");
        let mut out = BTreeMap::new();
        for _ in 0..u64::load(r)? {
            let (n, users, ro_policy): (u32, u32, bool) = Ckpt::load(r)?;
            let (read_ahead, nr_requests): (u64, u32) = Ckpt::load(r)?;
            if n >= MINORS
                || out.keys().next_back().is_some_and(|&last| last >= n)
                || !(4..=crate::sysdev::NR_REQUESTS).contains(&nr_requests)
            {
                return Err(bad());
            }
            let bound = if bool::load(r)? {
                let file = file(r)?;
                let (ino, file_dev) = Ckpt::load(r)?;
                let (offset, sizelimit): (u64, u64) = Ckpt::load(r)?;
                let (flags, block_size): (u32, u32) = Ckpt::load(r)?;
                let name = |r: &mut Reader<'_>| -> Result<[u8; 64], CkptError> {
                    r.bytes()?.try_into().map_err(|_| bad())
                };
                let (file_name, crypt_name) = (name(r)?, name(r)?);
                if offset > i64::MAX as u64
                    || sizelimit > i64::MAX as u64
                    || flags & !(lo::CONFIGURE) != 0
                    || !valid_block_size(u64::from(block_size))
                {
                    return Err(bad());
                }
                Some(Bound {
                    file,
                    ino,
                    file_dev,
                    offset,
                    sizelimit,
                    flags,
                    block_size,
                    file_name,
                    crypt_name,
                })
            } else {
                None
            };
            out.insert(
                n,
                Loop {
                    bound,
                    users,
                    ro_policy,
                    read_ahead,
                    nr_requests,
                },
            );
        }
        Ok(Self(out))
    }
}

/// The fields of a `struct loop_info64` that a status sets.
struct Info {
    offset: u64,
    sizelimit: u64,
    flags: u32,
    file_name: [u8; 64],
    crypt_name: [u8; 64],
}

impl Info {
    fn from_bytes(b: &[u8; INFO_SIZE]) -> Result<Self, Errno> {
        let u64_at = |at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap_or([0; 8]));
        let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap_or([0; 4]));
        // `lo_encrypt_key_size` past `LO_KEY_SIZE`.
        if u32_at(48) > 32 {
            return Err(Errno::EINVAL);
        }
        let (offset, sizelimit) = (u64_at(24), u64_at(32));
        if offset > i64::MAX as u64 || sizelimit > i64::MAX as u64 {
            return Err(Errno::EOVERFLOW);
        }
        let mut file_name = [0u8; 64];
        let mut crypt_name = [0u8; 64];
        file_name.copy_from_slice(&b[56..120]);
        crypt_name.copy_from_slice(&b[120..184]);
        // The names are kept NUL-terminated.
        file_name[63] = 0;
        crypt_name[63] = 0;
        Ok(Self {
            offset,
            sizelimit,
            flags: u32_at(52),
            file_name,
            crypt_name,
        })
    }
}

/// A block size `LOOP_SET_BLOCK_SIZE` takes: a power of two from 512 to a page.
fn valid_block_size(n: u64) -> bool {
    (512..=4096).contains(&n) && n.is_power_of_two()
}

impl Kernel {
    /// The device a block device number names, if a driver here has it: a loop device, made
    /// now if it is not there, or the disk or one of its partitions.
    pub(crate) fn block_device(&mut self, (major, minor): (u32, u32)) -> Option<Device> {
        match major {
            LOOP_MAJOR if minor < MINORS => {
                if let std::collections::btree_map::Entry::Vacant(e) = self.loops.0.entry(minor) {
                    e.insert(Loop::default());
                    self.loop_uevent(minor, "add");
                }
                Some(Device::Loop(minor))
            }
            _ => self.disk.as_ref()?.device((major, minor)),
        }
    }

    /// A description of `loop<n>` was opened, or a file system mounted from it.
    pub(crate) fn loop_used(&mut self, n: u32) {
        if let Some(l) = self.loops.0.get_mut(&n) {
            l.users += 1;
        }
    }

    /// A description of `loop<n>` was closed, or a file system mounted from it is gone: the
    /// last one lets an autoclear device's file go.
    pub(crate) fn loop_unused(&mut self, n: u32) {
        let Some(l) = self.loops.0.get_mut(&n) else {
            return;
        };
        l.users = l.users.saturating_sub(1);
        if l.users > 0
            || l.bound
                .as_ref()
                .is_none_or(|b| b.flags & lo::AUTOCLEAR == 0)
        {
            return;
        }
        if let Some(b) = l.bound.take() {
            self.release_file(&b.file);
        }
    }

    /// `loop<n>`'s size in bytes (0 unbound).
    pub(crate) fn loop_size(&self, n: u32) -> u64 {
        self.loops.size(&self.vfs, n)
    }

    /// The file `loop<n>` is bound to, the offset in it of the device's first byte, and the
    /// device's size.
    pub(crate) fn loop_window(&self, n: u32) -> Option<(Ino, u64, u64)> {
        self.loops.window(&self.vfs, n)
    }

    /// Whether `loop<n>` is read-only (`BLKROGET`).
    pub(crate) fn loop_read_only(&self, n: u32) -> bool {
        self.loops.0.get(&n).is_some_and(|l| {
            l.ro_policy
                || l.bound
                    .as_ref()
                    .is_some_and(|b| b.flags & lo::READ_ONLY != 0)
        })
    }

    /// `read` of `loop<n>` at `pos`.
    pub(crate) fn loop_read(&mut self, n: u32, pos: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let Some((ino, offset, size)) = self.loop_window(n) else {
            return Ok(0);
        };
        if pos >= size {
            return Ok(0);
        }
        let len = (buf.len() as u64).min(size - pos) as usize;
        self.vfs.read(ino, offset + pos, &mut buf[..len])
    }

    /// `write` of `loop<n>` at `pos`.
    pub(crate) fn loop_write(
        &mut self,
        n: u32,
        pos: u64,
        data: &[u8],
        now: Timespec,
    ) -> Result<usize, Errno> {
        if self.loop_read_only(n) {
            return Err(Errno::EPERM);
        }
        let Some((ino, offset, size)) = self.loop_window(n) else {
            return Err(Errno::ENOSPC);
        };
        if pos >= size {
            return Err(Errno::ENOSPC);
        }
        let len = (data.len() as u64).min(size - pos) as usize;
        self.vfs.write(ino, offset + pos, &data[..len], now)
    }

    /// The regular file a loop device is to be bound to, by descriptor: its description, its
    /// inode, and whether it was opened for writing.
    fn loop_file(&self, tid: Tid, fd: u64) -> Result<(FileRef, Ino, bool), Errno> {
        let file = self.file(tid, fd)?;
        let f = file.borrow();
        if f.flags & open::O_PATH != 0 {
            return Err(Errno::EBADF);
        }
        let FileKind::Inode {
            ino, device: None, ..
        } = f.kind
        else {
            return Err(Errno::EINVAL);
        };
        if !matches!(self.vfs.inode(ino).node, Node::File(_)) {
            return Err(Errno::EINVAL);
        }
        let write = f.flags & open::O_ACCMODE != open::O_RDONLY;
        drop(f);
        Ok((file, ino, write))
    }

    /// `LOOP_SET_FD` and `LOOP_CONFIGURE`: binds `loop<n>` (opened for writing or not) to
    /// `fd`'s file.
    fn loop_bind(
        &mut self,
        tid: Tid,
        n: u32,
        dev_write: bool,
        fd: u64,
        block_size: u64,
        info: Option<Info>,
    ) -> SysResult {
        if self.loops.0.get(&n).is_some_and(|l| l.bound.is_some()) {
            return Err(Errno::EBUSY);
        }
        let (file, ino, write) = self.loop_file(tid, fd)?;
        let block_size = match block_size {
            0 => 512,
            b if valid_block_size(b) => b as u32,
            _ => return Err(Errno::EINVAL),
        };
        let info = info.unwrap_or(Info {
            offset: 0,
            sizelimit: 0,
            flags: 0,
            file_name: [0; 64],
            crypt_name: [0; 64],
        });
        if info.flags & !lo::CONFIGURE != 0 {
            return Err(Errno::EINVAL);
        }
        let mut flags = info.flags;
        if !write || !dev_write {
            flags |= lo::READ_ONLY;
        }
        let file_dev = self.vfs.stat(ino).dev;
        let l = self.loops.0.get_mut(&n).ok_or(Errno::ENXIO)?;
        l.bound = Some(Bound {
            file,
            ino,
            file_dev,
            offset: info.offset,
            sizelimit: info.sizelimit,
            flags,
            block_size,
            file_name: info.file_name,
            crypt_name: info.crypt_name,
        });
        Ok(0)
    }

    /// `struct loop_info64` of a bound device.
    fn loop_info(&self, n: u32) -> Result<[u8; INFO_SIZE], Errno> {
        let b = self
            .loops
            .0
            .get(&n)
            .and_then(|l| l.bound.as_ref())
            .ok_or(Errno::ENXIO)?;
        let st = self.vfs.stat(b.ino);
        let mut out = [0u8; INFO_SIZE];
        out[0..8].copy_from_slice(&b.file_dev.to_le_bytes());
        out[8..16].copy_from_slice(&st.ino.to_le_bytes());
        // `lo_rdevice`: for a regular file, the device it lives on.
        out[16..24].copy_from_slice(&b.file_dev.to_le_bytes());
        out[24..32].copy_from_slice(&b.offset.to_le_bytes());
        out[32..40].copy_from_slice(&b.sizelimit.to_le_bytes());
        out[40..44].copy_from_slice(&n.to_le_bytes());
        out[52..56].copy_from_slice(&b.flags.to_le_bytes());
        out[56..120].copy_from_slice(&b.file_name);
        out[120..184].copy_from_slice(&b.crypt_name);
        Ok(out)
    }

    /// The bound state of `loop<n>`, or `ENXIO`.
    fn bound(&mut self, n: u32) -> Result<&mut Bound, Errno> {
        self.loops
            .0
            .get_mut(&n)
            .and_then(|l| l.bound.as_mut())
            .ok_or(Errno::ENXIO)
    }

    /// The ioctls of `loop<n>`: the loop driver's and the block layer's.
    pub(crate) fn loop_ioctl(
        &mut self,
        tid: Tid,
        file: &FileRef,
        n: u32,
        req: u64,
        arg: u64,
    ) -> SysResult {
        let dev_write = file.borrow().flags & open::O_ACCMODE != open::O_RDONLY;
        let mm = self.mm(tid);
        match req {
            nr::LOOP_SET_FD => self.loop_bind(tid, n, dev_write, arg, 0, None),
            nr::LOOP_CONFIGURE => {
                let c: [u8; CONFIG_SIZE] =
                    crate::uaccess::read_array(mm.borrow_mut().mem.as_mut(), arg)?;
                let word = |at: usize| {
                    u64::from(u32::from_le_bytes([c[at], c[at + 1], c[at + 2], c[at + 3]]))
                };
                let mut info = [0u8; INFO_SIZE];
                info.copy_from_slice(&c[8..8 + INFO_SIZE]);
                let info = Info::from_bytes(&info)?;
                self.loop_bind(tid, n, dev_write, word(0), word(4), Some(info))
            }
            // Cleared at the device's last close, this description's among them.
            nr::LOOP_CLR_FD => {
                self.bound(n)?.flags |= lo::AUTOCLEAR;
                Ok(0)
            }
            nr::LOOP_SET_STATUS64 => {
                if !dev_write && !self.capable(tid, CAP_SYS_ADMIN) {
                    return Err(Errno::EPERM);
                }
                self.bound(n)?;
                let b: [u8; INFO_SIZE] =
                    crate::uaccess::read_array(mm.borrow_mut().mem.as_mut(), arg)?;
                let info = Info::from_bytes(&b)?;
                let b = self.bound(n)?;
                b.offset = info.offset;
                b.sizelimit = info.sizelimit;
                b.flags = (b.flags & !lo::STATUS) | (info.flags & lo::STATUS);
                b.file_name = info.file_name;
                b.crypt_name = info.crypt_name;
                Ok(0)
            }
            nr::LOOP_GET_STATUS64 => {
                let info = self.loop_info(n)?;
                crate::uaccess::write_bytes(mm.borrow_mut().mem.as_mut(), arg, &info)?;
                Ok(0)
            }
            // Only a read-only device's file may change, to one of the same size.
            nr::LOOP_CHANGE_FD => {
                let (flags, old_ino) = {
                    let b = self.bound(n)?;
                    (b.flags, b.ino)
                };
                if flags & lo::READ_ONLY == 0 {
                    return Err(Errno::EINVAL);
                }
                let (new, ino, _) = self.loop_file(tid, arg)?;
                if self.vfs.size(ino) != self.vfs.size(old_ino) {
                    return Err(Errno::EINVAL);
                }
                let file_dev = self.vfs.stat(ino).dev;
                let b = self.bound(n)?;
                b.ino = ino;
                b.file_dev = file_dev;
                let old = std::mem::replace(&mut b.file, new);
                self.release_file(&old);
                Ok(0)
            }
            nr::LOOP_SET_CAPACITY | nr::LOOP_SET_DIRECT_IO | nr::LOOP_SET_BLOCK_SIZE => {
                if !dev_write && !self.capable(tid, CAP_SYS_ADMIN) {
                    return Err(Errno::EPERM);
                }
                let b = self.bound(n)?;
                match req {
                    nr::LOOP_SET_BLOCK_SIZE if valid_block_size(arg) => b.block_size = arg as u32,
                    nr::LOOP_SET_DIRECT_IO if arg == 1 => b.flags |= lo::DIRECT_IO,
                    nr::LOOP_SET_DIRECT_IO if arg == 0 => b.flags &= !lo::DIRECT_IO,
                    // The size is the file's at every call.
                    nr::LOOP_SET_CAPACITY => {}
                    _ => return Err(Errno::EINVAL),
                }
                Ok(0)
            }
            _ => self.block_ioctl(tid, n, req, arg),
        }
    }

    /// The block layer's ioctls, on `loop<n>`.
    fn block_ioctl(&mut self, tid: Tid, n: u32, req: u64, arg: u64) -> SysResult {
        let size = self.loop_size(n);
        let logical = self
            .loops
            .0
            .get(&n)
            .and_then(|l| l.bound.as_ref())
            .map_or(512, |b| b.block_size);
        // The soft block size: from the logical one, the largest power of two up to a page
        // that divides the size.
        let mut soft = logical;
        while soft < 4096 && size & u64::from(soft) == 0 {
            soft <<= 1;
        }
        let ro = self.loop_read_only(n);
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let mem = mm.mem.as_mut();
        let int = |mem: &mut dyn wasmshim_cpu::GuestMemory, v: u32| {
            crate::uaccess::write_u32(mem, arg, v).map(|()| 0)
        };
        match req {
            nr::BLKGETSIZE64 => crate::uaccess::write_u64(mem, arg, size).map(|()| 0),
            nr::BLKGETSIZE => crate::uaccess::write_u64(mem, arg, size >> 9).map(|()| 0),
            nr::BLKSSZGET | nr::BLKPBSZGET | nr::BLKIOMIN => int(mem, logical),
            // An `int`, though the number says `size_t` (a reference arm64 machine, Linux 6.12).
            nr::BLKBSZGET => int(mem, soft),
            nr::BLKIOOPT | nr::BLKALIGNOFF | nr::BLKDISCARDZEROES => int(mem, 0),
            nr::BLKROGET => int(mem, u32::from(ro)),
            nr::BLKROSET => {
                drop(mm);
                if !self.capable(tid, CAP_SYS_ADMIN) {
                    return Err(Errno::EACCES);
                }
                let mm = self.mm(tid);
                let v = crate::uaccess::read_array::<4>(mm.borrow_mut().mem.as_mut(), arg)?;
                if let Some(l) = self.loops.0.get_mut(&n) {
                    l.ro_policy = u32::from_le_bytes(v) != 0;
                }
                Ok(0)
            }
            nr::BLKRAGET | nr::BLKFRAGET => {
                let ra = self.loops.0.get(&n).map_or(READ_AHEAD, |l| l.read_ahead);
                crate::uaccess::write_u64(mem, arg, ra).map(|()| 0)
            }
            // The value is the argument itself.
            nr::BLKRASET | nr::BLKFRASET => {
                drop(mm);
                if !self.capable(tid, CAP_SYS_ADMIN) {
                    return Err(Errno::EACCES);
                }
                if let Some(l) = self.loops.0.get_mut(&n) {
                    l.read_ahead = arg;
                }
                Ok(0)
            }
            nr::BLKFLSBUF => {
                drop(mm);
                if self.capable(tid, CAP_SYS_ADMIN) {
                    Ok(0)
                } else {
                    Err(Errno::EACCES)
                }
            }
            // A loop device without partitions has none to read again.
            nr::BLKRRPART => Err(Errno::EINVAL),
            _ => Err(Errno::ENOTTY),
        }
    }

    /// The ioctls of `/dev/loop-control`.
    pub(crate) fn loop_control_ioctl(&mut self, req: u64, arg: u64) -> SysResult {
        match req {
            nr::LOOP_CTL_ADD => {
                let n = u32::try_from(arg)
                    .ok()
                    .filter(|&n| n < MINORS)
                    .ok_or(Errno::EINVAL)?;
                if self.loops.0.contains_key(&n) {
                    return Err(Errno::EEXIST);
                }
                self.loops.0.insert(n, Loop::default());
                self.loop_uevent(n, "add");
                Ok(u64::from(n))
            }
            nr::LOOP_CTL_REMOVE => {
                let n = u32::try_from(arg).map_err(|_| Errno::ENODEV)?;
                let l = self.loops.0.get(&n).ok_or(Errno::ENODEV)?;
                if l.bound.is_some() || l.users > 0 {
                    return Err(Errno::EBUSY);
                }
                self.loops.0.remove(&n);
                self.loop_uevent(n, "remove");
                Ok(0)
            }
            // The first device not bound, else a new one with the lowest free number.
            nr::LOOP_CTL_GET_FREE => {
                if let Some((&n, _)) = self.loops.0.iter().find(|(_, l)| l.bound.is_none()) {
                    return Ok(u64::from(n));
                }
                let n = (0..MINORS)
                    .find(|n| !self.loops.0.contains_key(n))
                    .ok_or(Errno::ENOSPC)?;
                self.loops.0.insert(n, Loop::default());
                self.loop_uevent(n, "add");
                Ok(u64::from(n))
            }
            _ => Err(Errno::ENOSYS),
        }
    }
}
