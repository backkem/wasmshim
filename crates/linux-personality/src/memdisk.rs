//! A disk held in memory with named partitions ([`crate::Config::disk`]): hardware of the
//! node's, as a virtual machine's disk is the machine's.
//!
//! The disk is `vda`, a virtio block device under a PCI device
//! (`/sys/devices/pci0000:00/0000:00:05.0/virtio1/block/vda`); its partitions are `vda1` on,
//! in the order given, each with its `PARTNAME`. It is in the table of devices
//! ([`crate::sysdev`]) from boot, so a device manager's coldboot hears each partition's `add`
//! with its name and makes its nodes and links (`/dev/block/by-name/<name>` for a device
//! manager that names the partitions of a boot device: the boot device is
//! [`DISK_BOOT_DEVICE`]); the built-in `/dev` has `vda` and its partitions' nodes, as devtmpfs
//! would.
//!
//! The partitions are the kernel's own, as Linux's command-line partition parser makes them
//! (`blkdevparts=`): the disk holds no partition table, and reads as zeros where nothing was
//! written. Each partition starts on a MiB boundary, the first at 1 MiB. Its bytes are held in
//! memory a page at a time as they are written (a page never written holds nothing), for the
//! life of the node, or of a machine restored from a checkpoint, which keeps the pages written.
//!
//! Numbers: virtio-blk's block major is allocated at boot on Linux; 254 is a fixed stand-in.
//! A disk has 16 minors (itself and 15 partitions); partitions past the fifteenth are numbered
//! in the extended major 259 (`blkext`), as Linux numbers them. The ioctls are the block
//! layer's (sizes, read-only, read-ahead, discard and zero-out); their numbers and errors are
//! from general knowledge of Linux 6.12, not checked.

use std::collections::BTreeMap;

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN;
use wasmshim_linux_abi::consts::open;

use crate::fd::FileRef;
use crate::kernel::{Kernel, Tid};
use crate::syscall::SysResult;
use crate::sysdev::Dev;
use crate::vfs::Device;

/// The disk's block major number (a stand-in: virtio-blk's is allocated at boot).
pub(crate) const MAJOR: u32 = 254;
/// The extended block major (`BLOCK_EXT_MAJOR`), for partitions past a disk's minors.
pub(crate) const EXT_MAJOR: u32 = 259;
/// Minors of a virtio disk: itself and 15 partitions.
const DISK_MINORS: u32 = 16;
/// The disk's name.
pub(crate) const NAME: &str = "vda";
/// Where the disk's directory is in `/sys`.
pub(crate) const DISK_PARENT: &str = "/devices/pci0000:00/0000:00:05.0/virtio1/block";
/// Where its partitions' directories are.
pub(crate) const PART_PARENT: &str = "/devices/pci0000:00/0000:00:05.0/virtio1/block/vda";
/// The PCI device the disk is on, as a device manager names a boot device by it.
pub const DISK_BOOT_DEVICE: &str = "pci0000:00/0000:00:05.0";
/// The most partitions a disk takes (a GPT's usual table).
pub const MAX_PARTITIONS: usize = 128;
/// The longest partition name (a GPT entry's).
pub const MAX_NAME: usize = 36;
/// Partitions start on this boundary.
const ALIGN: u64 = 1 << 20;
/// The unit the disk's bytes are held in.
const PAGE: u64 = 4096;

/// A partition of the disk: its name, which its uevents carry as `PARTNAME`, and its size in
/// bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskPartition {
    /// 1 to 36 letters, digits, `_`, `-` or `.`.
    pub name: String,
    /// A positive multiple of 512.
    pub size: u64,
}

impl DiskPartition {
    /// `NAME=SIZE[,NAME=SIZE...]`, sizes in bytes or with `K`, `M`, `G` or `T` (powers of
    /// 1024): what a node's `--disk` takes.
    pub fn parse_list(spec: &str) -> Result<Vec<Self>, String> {
        let parts = spec
            .split(',')
            .map(|p| {
                let (name, size) = p
                    .split_once('=')
                    .ok_or(format!("--disk {spec}: expected NAME=SIZE, got {p}"))?;
                Ok(Self {
                    name: name.to_owned(),
                    size: parse_size(size).ok_or(format!("--disk {spec}: bad size {size}"))?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(parts)
    }

    /// Checks a disk's partitions: names of 1 to 36 letters, digits, `_`, `-` or
    /// `.`, each once; sizes positive multiples of 512; at most 128; the disk
    /// they make within 2^63 bytes.
    pub fn check(parts: &[Self]) -> Result<(), String> {
        if parts.len() > MAX_PARTITIONS {
            return Err(format!("--disk: more than {MAX_PARTITIONS} partitions"));
        }
        for (i, p) in parts.iter().enumerate() {
            let good = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
            if p.name.is_empty() || p.name.len() > MAX_NAME || !p.name.chars().all(good) {
                return Err(format!(
                    "--disk: a partition name is 1 to {MAX_NAME} letters, digits, _, - or ., \
                     not {:?}",
                    p.name
                ));
            }
            if parts[..i].iter().any(|q| q.name == p.name) {
                return Err(format!("--disk: {} given twice", p.name));
            }
            if p.size == 0 || p.size % 512 != 0 {
                return Err(format!(
                    "--disk: {}'s size is a positive multiple of 512",
                    p.name
                ));
            }
        }
        layout(parts)
            .map(|_| ())
            .ok_or("--disk: larger than 2^63 bytes".into())
    }
}

/// `SIZE[K|M|G|T]`.
pub(crate) fn parse_size(s: &str) -> Option<u64> {
    let (num, shift) = match s.as_bytes().last()? {
        b'K' | b'k' => (&s[..s.len() - 1], 10),
        b'M' | b'm' => (&s[..s.len() - 1], 20),
        b'G' | b'g' => (&s[..s.len() - 1], 30),
        b'T' | b't' => (&s[..s.len() - 1], 40),
        _ => (s, 0),
    };
    num.parse::<u64>().ok()?.checked_mul(1 << shift)
}

/// Each partition's first byte, and the disk's size: within 2^63 bytes.
fn layout(parts: &[DiskPartition]) -> Option<(Vec<u64>, u64)> {
    let mut at = ALIGN;
    let mut starts = Vec::with_capacity(parts.len());
    for p in parts {
        starts.push(at);
        at = at.checked_add(p.size)?.checked_next_multiple_of(ALIGN)?;
    }
    (at <= 1 << 63).then_some((starts, at))
}

/// The disk.
#[derive(Debug)]
pub(crate) struct MemDisk {
    parts: Vec<DiskPartition>,
    starts: Vec<u64>,
    size: u64,
    /// The pages written, by page number.
    pages: BTreeMap<u64, Box<[u8]>>,
    /// `BLKROSET`'s read-only policy, of the disk and each partition (0 the disk).
    ro: BTreeMap<u32, bool>,
    /// Read-ahead in 512-byte sectors (`BLKRASET`), kept and not acted on.
    read_ahead: u64,
}

impl MemDisk {
    /// The disk of `parts`, if there are any and [`DiskPartition::check`] takes them.
    pub(crate) fn new(parts: &[DiskPartition]) -> Option<Self> {
        if parts.is_empty() {
            return None;
        }
        DiskPartition::check(parts).ok()?;
        let (starts, size) = layout(parts)?;
        Some(Self {
            parts: parts.to_vec(),
            starts,
            size,
            pages: BTreeMap::new(),
            ro: BTreeMap::new(),
            read_ahead: 256,
        })
    }

    /// Saves the disk (a checkpoint): its partitions, settings, and each page written, by its
    /// first byte on the disk, through `pages` (a page never written is not saved: it reads as
    /// zeros).
    pub(crate) fn save(&self, w: &mut Writer, pages: &mut dyn FnMut(u64, &[u8])) {
        let parts: Vec<(Vec<u8>, u64)> = self
            .parts
            .iter()
            .map(|p| (p.name.as_bytes().to_vec(), p.size))
            .collect();
        parts.save(w);
        self.ro.save(w);
        self.read_ahead.save(w);
        (self.pages.len() as u64).save(w);
        for (n, bytes) in &self.pages {
            pages(n * PAGE, bytes);
        }
    }

    /// Loads what [`MemDisk::save`] saved into this disk, made from the restored machine's
    /// configuration: the partitions must be the same; `pages` are the saved pages.
    pub(crate) fn load<'p>(
        &mut self,
        r: &mut Reader<'_>,
        pages: impl ExactSizeIterator<Item = Result<(u64, std::borrow::Cow<'p, [u8]>), CkptError>>,
    ) -> Result<(), CkptError> {
        let parts: Vec<(Vec<u8>, u64)> = Ckpt::load(r)?;
        let same = parts.len() == self.parts.len()
            && parts
                .iter()
                .zip(&self.parts)
                .all(|((name, size), p)| name == p.name.as_bytes() && *size == p.size);
        if !same {
            return Err(CkptError::new(
                "a disk held in memory whose partitions are not this machine's (--disk)",
            ));
        }
        let ro: BTreeMap<u32, bool> = Ckpt::load(r)?;
        if ro.keys().any(|&p| self.window(p).is_none()) {
            return Err(CkptError::new(
                "a read-only setting of a partition the disk lacks",
            ));
        }
        self.ro = ro;
        self.read_ahead = Ckpt::load(r)?;
        if u64::load(r)? != pages.len() as u64 {
            return Err(CkptError::new("the disk's page count does not match"));
        }
        self.pages.clear();
        for page in pages {
            let (at, bytes) = page?;
            if at % PAGE != 0 || at >= self.size || bytes.len() as u64 != PAGE {
                return Err(CkptError::new("a bad page of the disk"));
            }
            self.pages.insert(at / PAGE, bytes.into_owned().into());
        }
        Ok(())
    }

    /// Partition `name`'s bytes become `bytes`, the rest of it zeros: its number.
    fn fill(&mut self, name: &str, bytes: &[u8]) -> Result<u32, String> {
        let i = self
            .parts
            .iter()
            .position(|p| p.name == name)
            .ok_or_else(|| format!("the disk has no partition {name}"))?;
        let p = u32::try_from(i + 1).map_err(|_| format!("partition {name}: too many"))?;
        let (start, size) = self
            .window(p)
            .ok_or_else(|| format!("the disk has no partition {name}"))?;
        if bytes.len() as u64 > size {
            return Err(format!(
                "{} bytes do not fit partition {name}, of {size}",
                bytes.len()
            ));
        }
        let (first, end) = (start / PAGE, (start + size).div_ceil(PAGE));
        let gone: Vec<u64> = self.pages.range(first..end).map(|(n, _)| *n).collect();
        for n in gone {
            self.pages.remove(&n);
        }
        for (i, chunk) in bytes.chunks(PAGE as usize).enumerate() {
            if chunk.iter().any(|&b| b != 0) {
                let mut page = vec![0u8; PAGE as usize].into_boxed_slice();
                page[..chunk.len()].copy_from_slice(chunk);
                self.pages.insert(first + i as u64, page);
            }
        }
        Ok(p)
    }

    /// Device `p`'s first byte on the disk and its size: the disk (0) or partition `p`.
    fn window(&self, p: u32) -> Option<(u64, u64)> {
        if p == 0 {
            return Some((0, self.size));
        }
        let i = usize::try_from(p - 1).ok()?;
        Some((*self.starts.get(i)?, self.parts.get(i)?.size))
    }

    /// The device numbered `rdev`, if it is the disk or one of its partitions.
    pub(crate) fn device(&self, (major, minor): (u32, u32)) -> Option<Device> {
        let p = match major {
            MAJOR if minor < DISK_MINORS => minor,
            EXT_MAJOR => minor.checked_add(DISK_MINORS)?,
            _ => return None,
        };
        self.window(p).map(|_| Device::Disk(p))
    }

    /// The disk and its partitions in the table of devices.
    pub(crate) fn devs(&self) -> Vec<Dev> {
        let disk = Dev {
            subsystem: "block",
            name: NAME.into(),
            device: Device::Disk(0),
            rdev: Device::Disk(0).rdev(),
            devmode: None,
            devname: None,
            parent: Some(DISK_PARENT.into()),
            part: None,
        };
        let parts = self.parts.iter().zip(1u32..).map(|(p, n)| Dev {
            subsystem: "block",
            name: format!("{NAME}{n}"),
            device: Device::Disk(n),
            rdev: Device::Disk(n).rdev(),
            devmode: None,
            devname: None,
            parent: Some(PART_PARENT.into()),
            part: Some((n, p.name.clone())),
        });
        std::iter::once(disk).chain(parts).collect()
    }

    /// Device `p`'s size in bytes.
    pub(crate) fn size_of(&self, p: u32) -> u64 {
        self.window(p).map_or(0, |(_, s)| s)
    }

    /// Partition `p`'s first byte, in 512-byte sectors (its `start` in `/sys`).
    pub(crate) fn start_of(&self, p: u32) -> u64 {
        self.window(p).map_or(0, |(s, _)| s / 512)
    }

    /// Whether device `p` is read-only: its own policy, or its disk's.
    pub(crate) fn read_only(&self, p: u32) -> bool {
        self.ro.get(&p).copied().unwrap_or(false) || self.ro.get(&0).copied().unwrap_or(false)
    }

    /// Reads device `p` at `pos`: how many bytes (none at its end).
    pub(crate) fn read(&self, p: u32, pos: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let (start, size) = self.window(p).ok_or(Errno::ENXIO)?;
        if pos >= size {
            return Ok(0);
        }
        let n = buf
            .len()
            .min(usize::try_from(size - pos).unwrap_or(usize::MAX));
        let mut at = start + pos;
        for chunk in buf[..n].chunks_mut(PAGE as usize) {
            let mut done = 0;
            while done < chunk.len() {
                let (page, off) = (at / PAGE, (at % PAGE) as usize);
                let len = (chunk.len() - done).min(PAGE as usize - off);
                match self.pages.get(&page) {
                    Some(b) => chunk[done..done + len].copy_from_slice(&b[off..off + len]),
                    None => chunk[done..done + len].fill(0),
                }
                done += len;
                at += len as u64;
            }
        }
        Ok(n)
    }

    /// Writes device `p` at `pos`: how many bytes; `ENOSPC` at its end, `EPERM` read-only.
    pub(crate) fn write(&mut self, p: u32, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        if self.read_only(p) {
            return Err(Errno::EPERM);
        }
        let (start, size) = self.window(p).ok_or(Errno::ENXIO)?;
        if data.is_empty() {
            return Ok(0);
        }
        if pos >= size {
            return Err(Errno::ENOSPC);
        }
        let n = data
            .len()
            .min(usize::try_from(size - pos).unwrap_or(usize::MAX));
        let mut at = start + pos;
        let mut done = 0;
        while done < n {
            let (page, off) = (at / PAGE, (at % PAGE) as usize);
            let len = (n - done).min(PAGE as usize - off);
            let b = self
                .pages
                .entry(page)
                .or_insert_with(|| vec![0; PAGE as usize].into_boxed_slice());
            b[off..off + len].copy_from_slice(&data[done..done + len]);
            done += len;
            at += len as u64;
        }
        Ok(n)
    }

    /// Zeros `len` bytes of device `p` from `pos`: whole pages are let go. The work is the pages
    /// held in the range and its two edges, whatever its length.
    fn zero(&mut self, p: u32, pos: u64, len: u64) -> Result<(), Errno> {
        let (start, size) = self.window(p).ok_or(Errno::ENXIO)?;
        let end = pos
            .checked_add(len)
            .filter(|&e| e <= size)
            .ok_or(Errno::EINVAL)?;
        let (from, to) = (start + pos, start + end);
        if from >= to {
            return Ok(());
        }
        // The edges' pages, in part.
        let mut edge = |at: u64, end: u64| {
            let (page, off) = (at / PAGE, at % PAGE);
            if let Some(b) = self.pages.get_mut(&page) {
                b[off as usize..(off + (end - at)) as usize].fill(0);
            }
        };
        let (first_whole, last_whole) = (from.next_multiple_of(PAGE), to / PAGE * PAGE);
        if first_whole >= last_whole {
            // Within one page, or across one boundary.
            let mid = first_whole.min(to);
            edge(from, mid);
            if mid < to {
                edge(mid, to);
            }
            return Ok(());
        }
        if from < first_whole {
            edge(from, first_whole);
        }
        if last_whole < to {
            edge(last_whole, to);
        }
        // The whole pages held between them, each removed: the work is theirs, not the map's.
        let held: Vec<u64> = self
            .pages
            .range(first_whole / PAGE..last_whole / PAGE)
            .map(|(&k, _)| k)
            .collect();
        for k in held {
            self.pages.remove(&k);
        }
        Ok(())
    }
}

/// The block layer's ioctl numbers a disk answers beyond the loop devices' ([`crate::block`]).
mod nr {
    pub const BLKDISCARD: u64 = 0x1277;
    pub const BLKSECDISCARD: u64 = 0x127d;
    pub const BLKZEROOUT: u64 = 0x127f;
}

impl Kernel {
    /// The disk of [`crate::Config::disk`], at boot: its nodes in the built-in `/dev`.
    pub(crate) fn attach_disk(&mut self, parts: &[DiskPartition]) {
        let Some(disk) = MemDisk::new(parts) else {
            return;
        };
        for d in disk.devs() {
            self.vfs
                .add_block_device(d.name.as_bytes(), d.device, d.perm());
        }
        self.disk = Some(disk);
    }

    /// Partition `name` of the disk ([`crate::Config::disk`]) holds `bytes` from now on, zeros
    /// after them: a file handed to a machine, a restored one among them, without changing
    /// its image. Refused, in words, if the disk has no such partition, if `bytes` do not fit
    /// it, or if a loop device is bound to it or to the disk (a file system on it would hold
    /// what it read before). The guest reads it as any block device (a tar: `tar -xf
    /// /dev/block/by-name/NAME`).
    pub fn load_partition(&mut self, name: &str, bytes: &[u8]) -> Result<(), String> {
        let disk = self
            .disk
            .as_ref()
            .ok_or("this machine has no disk (--disk)")?;
        let p = disk
            .parts
            .iter()
            .position(|p| p.name == name)
            .and_then(|i| u32::try_from(i + 1).ok())
            .ok_or_else(|| format!("the disk has no partition {name}"))?;
        let ours = [Device::Disk(0).rdev(), Device::Disk(p).rdev()];
        for (n, l) in &self.loops.0 {
            if let Some(b) = &l.bound
                && ours.contains(&self.vfs.inode(b.ino).rdev)
            {
                return Err(format!(
                    "loop{n} is bound to the disk: partition {name} is in use"
                ));
            }
        }
        self.disk
            .as_mut()
            .ok_or("this machine has no disk (--disk)")?
            .fill(name, bytes)
            .map(|_| ())
    }

    /// The disk's devices in the table, if it is attached.
    pub(crate) fn disk_devs(&self) -> Vec<Dev> {
        self.disk.as_ref().map(MemDisk::devs).unwrap_or_default()
    }

    /// `read` of device `p` of the disk.
    pub(crate) fn disk_read(&self, p: u32, pos: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        self.disk.as_ref().ok_or(Errno::ENXIO)?.read(p, pos, buf)
    }

    /// `write` of device `p` of the disk.
    pub(crate) fn disk_write(&mut self, p: u32, pos: u64, data: &[u8]) -> Result<usize, Errno> {
        self.disk.as_mut().ok_or(Errno::ENXIO)?.write(p, pos, data)
    }

    /// Device `p`'s size in bytes.
    pub(crate) fn disk_size(&self, p: u32) -> u64 {
        self.disk.as_ref().map_or(0, |d| d.size_of(p))
    }

    /// The block layer's ioctls on device `p` of the disk.
    pub(crate) fn disk_ioctl(
        &mut self,
        tid: Tid,
        file: &FileRef,
        p: u32,
        req: u64,
        arg: u64,
    ) -> SysResult {
        use crate::block::nr::*;
        use crate::uaccess::{read_array, write_u32, write_u64};
        let size = self.disk_size(p);
        let ro = self.disk.as_ref().is_some_and(|d| d.read_only(p));
        let writable = file.borrow().flags & open::O_ACCMODE != open::O_RDONLY;
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let mem = mm.mem.as_mut();
        let int =
            |mem: &mut dyn wasmshim_cpu::GuestMemory, v: u32| write_u32(mem, arg, v).map(|()| 0);
        match req {
            BLKGETSIZE64 => write_u64(mem, arg, size).map(|()| 0),
            BLKGETSIZE => write_u64(mem, arg, size >> 9).map(|()| 0),
            BLKSSZGET | BLKPBSZGET | BLKIOMIN => int(mem, 512),
            // An `int`, though the number says `size_t` (a reference arm64 machine, Linux 6.12).
            BLKBSZGET => int(mem, PAGE as u32),
            BLKIOOPT | BLKALIGNOFF | BLKDISCARDZEROES => int(mem, 0),
            BLKROGET => int(mem, u32::from(ro)),
            BLKRAGET | BLKFRAGET => {
                let ra = self.disk.as_ref().map_or(0, |d| d.read_ahead);
                write_u64(mem, arg, ra).map(|()| 0)
            }
            // A range of `u64` start and length, in bytes, of whole sectors within the device:
            // discarded pages read as zeros here (Linux leaves them undefined), and zero-out
            // writes zeros. A secure discard is not supported by a virtio disk.
            nr::BLKDISCARD | nr::BLKZEROOUT => {
                if !writable {
                    return Err(Errno::EBADF);
                }
                let r = read_array::<16>(mem, arg)?;
                let start = u64::from_le_bytes(r[..8].try_into().map_err(|_| Errno::EFAULT)?);
                let len = u64::from_le_bytes(r[8..].try_into().map_err(|_| Errno::EFAULT)?);
                if (start | len) % 512 != 0 {
                    return Err(Errno::EINVAL);
                }
                drop(mm);
                let disk = self.disk.as_mut().ok_or(Errno::ENXIO)?;
                if disk.read_only(p) {
                    return Err(Errno::EPERM);
                }
                disk.zero(p, start, len)?;
                Ok(0)
            }
            nr::BLKSECDISCARD => Err(Errno::EOPNOTSUPP),
            BLKROSET | BLKRASET | BLKFRASET | BLKFLSBUF => {
                let v = if req == BLKROSET {
                    u32::from_le_bytes(read_array::<4>(mem, arg)?)
                } else {
                    0
                };
                drop(mm);
                if !self.capable(tid, CAP_SYS_ADMIN) {
                    return Err(Errno::EACCES);
                }
                if let Some(d) = self.disk.as_mut() {
                    match req {
                        BLKROSET => {
                            d.ro.insert(p, v != 0);
                        }
                        BLKRASET | BLKFRASET => d.read_ahead = arg,
                        _ => {}
                    }
                }
                Ok(0)
            }
            // The partitions are in use by those who opened them (Linux's answer to a reread
            // of a disk whose partitions are open; here they are the kernel's, never reread).
            BLKRRPART => Err(if p == 0 { Errno::EBUSY } else { Errno::EINVAL }),
            _ => Err(Errno::ENOTTY),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parts(spec: &str) -> Vec<DiskPartition> {
        DiskPartition::parse_list(spec).unwrap()
    }

    #[test]
    fn a_layout_is_parsed_and_checked() {
        assert_eq!(
            parts("frp=512K,misc=1M,data=2G"),
            vec![
                DiskPartition {
                    name: "frp".into(),
                    size: 512 << 10
                },
                DiskPartition {
                    name: "misc".into(),
                    size: 1 << 20
                },
                DiskPartition {
                    name: "data".into(),
                    size: 2 << 30
                },
            ]
        );
        for bad in ["frp", "frp=", "frp=12X", "frp=1M,,"] {
            assert!(DiskPartition::parse_list(bad).is_err(), "{bad}");
        }
        for bad in [
            "=1M",
            "frp=1000",
            "frp=0",
            "a b=1M",
            "frp=1M,frp=1M",
            "x=99999999999T",
        ] {
            let p = DiskPartition::parse_list(bad);
            assert!(
                p.is_err() || DiskPartition::check(&p.unwrap()).is_err(),
                "{bad}"
            );
        }
        let many: Vec<String> = (0..=MAX_PARTITIONS).map(|i| format!("p{i}=4K")).collect();
        let many = parts(&many.join(","));
        assert!(DiskPartition::check(&many).is_err());
        assert!(DiskPartition::check(&many[1..]).is_ok());
    }

    #[test]
    fn partitions_are_windows_of_the_disk_on_mib_boundaries() {
        let mut d = MemDisk::new(&parts("frp=512K,misc=1536K,big=1T")).unwrap();
        assert_eq!(d.start_of(1), 2048);
        assert_eq!(d.start_of(2), 4096);
        assert_eq!(d.start_of(3), 8192);
        assert_eq!(d.size_of(0), (4 << 20) + (1 << 40));
        // Nothing written reads as zeros, a terabyte of it held in nothing.
        let mut buf = [7u8; 6000];
        assert_eq!(d.read(3, (1 << 40) - 100, &mut buf), Ok(100));
        assert!(buf[..100].iter().all(|&b| b == 0));
        // A write across a page, read back through the partition and the disk.
        assert_eq!(d.write(1, 4093, b"across"), Ok(6));
        let mut six = [0u8; 6];
        assert_eq!(d.read(0, (1 << 20) + 4093, &mut six), Ok(6));
        assert_eq!(&six, b"across");
        // At its end: short, then no room.
        assert_eq!(d.write(1, (512 << 10) - 2, b"abc"), Ok(2));
        assert_eq!(d.write(1, 512 << 10, b"abc"), Err(Errno::ENOSPC));
        assert_eq!(d.pages.len(), 3);
        // Zeroed: whole pages let go, part of one zeroed.
        d.zero(1, 0, 8192).unwrap();
        assert_eq!(d.pages.len(), 1);
        assert_eq!(d.read(1, 4093, &mut six), Ok(6));
        assert_eq!(six, [0; 6]);
        assert_eq!(d.zero(1, 0, (512 << 10) + 512), Err(Errno::EINVAL));
        // Read-only by its own policy or its disk's.
        d.ro.insert(0, true);
        assert_eq!(d.write(2, 0, b"x"), Err(Errno::EPERM));
    }

    #[test]
    fn partitions_past_fifteen_are_numbered_in_the_extended_major() {
        let spec: Vec<String> = (1..=20).map(|i| format!("p{i}=4K")).collect();
        let d = MemDisk::new(&parts(&spec.join(","))).unwrap();
        let devs = d.devs();
        assert_eq!(devs.len(), 21);
        assert_eq!(devs[15].rdev, (MAJOR, 15));
        assert_eq!(devs[16].rdev, (EXT_MAJOR, 0));
        assert_eq!(devs[20].rdev, (EXT_MAJOR, 4));
        assert_eq!(d.device((EXT_MAJOR, 4)), Some(Device::Disk(20)));
        assert_eq!(d.device((EXT_MAJOR, 5)), None);
        assert_eq!(d.device((MAJOR, 0)), Some(Device::Disk(0)));
        assert_eq!(d.devs()[1].part, Some((1, "p1".to_string())));
    }
}
