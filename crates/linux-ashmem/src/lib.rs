//! Linux's ashmem device (`/dev/ashmem`: anonymous shared memory regions a process names,
//! sizes, maps and passes on by descriptor) as a state machine over the regions its opens make.
//!
//! Each open of the device is one [`Region`]: a name, a size, a mask of the protections it may
//! be mapped with, and the ranges of its pages its users have unpinned (said they may lose).
//! The kernel that embeds it owns everything else: the device file, the memory behind a region
//! once it is first mapped, the mappings themselves, `read` and `lseek` of the region's bytes.
//! It hands each ioctl the caller's memory and capability through an [`Env`].
//!
//! # Where the facts come from
//!
//! The ioctls' numbers and structures are those of the ashmem uapi header as Android's C
//! library and its `libcutils` (Apache-2.0) carry it, and what `libcutils` asks of a region
//! (`ashmem_create_region`, `ashmem_set_prot_region`, `ashmem_pin_region`,
//! `ashmem_unpin_region`, `ashmem_get_size_region`). What the driver answers beyond that is
//! general knowledge of Linux's staging driver, unchecked against its source and marked so
//! where it is said: the order of the checks, the errors of `ASHMEM_PIN`'s range, the merging
//! of unpinned ranges, what `ASHMEM_PURGE_ALL_CACHES` answers, and that a private mapping is
//! anonymous memory rather than the region's.
//!
//! # A kernel that never reclaims
//!
//! Linux's driver may take back an unpinned range's pages when memory is short, and a later
//! `ASHMEM_PIN` of it says `ASHMEM_WAS_PURGED`. Nothing here is taken back under pressure: a
//! range is purged only by `ASHMEM_PURGE_ALL_CACHES` ([`Outcome::PurgeAll`], [`Region::purge`]),
//! so `ASHMEM_PIN` says `ASHMEM_WAS_PURGED` only after one. Pins and unpins are kept as Linux
//! keeps them, and `ASHMEM_GET_PIN_STATUS` answers from them.
//!
//! What a process sends is untrusted: every size, offset and address is checked, and no input
//! panics or overflows.

use std::collections::BTreeMap;

use wasmshim_linux_abi::Errno;

/// The ashmem uapi: ioctl numbers, structure sizes and answers.
pub mod uapi {
    /// `_IOC(dir, type, nr, size)` as Linux's `asm-generic/ioctl.h` builds it.
    const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
        (dir << 30) | (size << 16) | ((IOC_TYPE as u32) << 8) | nr
    }

    /// `__ASHMEMIOC`: the ioctls' type.
    pub const IOC_TYPE: u8 = 0x77;
    /// `ASHMEM_NAME_LEN`: the name buffer's size, its terminating NUL included.
    pub const NAME_LEN: usize = 256;
    /// `ASHMEM_NAME_DEF`: the name of a region not named.
    pub const NAME_DEF: &[u8] = b"dev/ashmem";
    /// The prefix of a named region's backing file's name.
    pub const NAME_PREFIX: &[u8] = b"dev/ashmem/";
    /// Size of `struct ashmem_pin` (`__u32 offset, len`).
    pub const PIN_SIZE: usize = 8;

    /// `ASHMEM_NOT_PURGED`: `ASHMEM_PIN`'s answer for a range whose pages were all kept.
    pub const NOT_PURGED: u64 = 0;
    /// `ASHMEM_WAS_PURGED`: `ASHMEM_PIN`'s answer for a range some of whose pages were purged.
    pub const WAS_PURGED: u64 = 1;
    /// `ASHMEM_IS_UNPINNED`: `ASHMEM_GET_PIN_STATUS`'s answer for a range with an unpinned page.
    pub const IS_UNPINNED: u64 = 0;
    /// `ASHMEM_IS_PINNED`: `ASHMEM_GET_PIN_STATUS`'s answer for a range all pinned.
    pub const IS_PINNED: u64 = 1;

    /// `ASHMEM_SET_NAME`: `_IOW(0x77, 1, char[256])`.
    pub const SET_NAME: u32 = ioc(1, 1, 256);
    /// `ASHMEM_GET_NAME`: `_IOR(0x77, 2, char[256])`.
    pub const GET_NAME: u32 = ioc(2, 2, 256);
    /// `ASHMEM_SET_SIZE`: `_IOW(0x77, 3, size_t)`, the size the argument itself.
    pub const SET_SIZE: u32 = ioc(1, 3, 8);
    /// `ASHMEM_GET_SIZE`: `_IO(0x77, 4)`, the size the answer.
    pub const GET_SIZE: u32 = ioc(0, 4, 0);
    /// `ASHMEM_SET_PROT_MASK`: `_IOW(0x77, 5, unsigned long)`, the mask the argument itself.
    pub const SET_PROT_MASK: u32 = ioc(1, 5, 8);
    /// `ASHMEM_GET_PROT_MASK`: `_IO(0x77, 6)`, the mask the answer.
    pub const GET_PROT_MASK: u32 = ioc(0, 6, 0);
    /// `ASHMEM_PIN`: `_IOW(0x77, 7, struct ashmem_pin)`.
    pub const PIN: u32 = ioc(1, 7, 8);
    /// `ASHMEM_UNPIN`: `_IOW(0x77, 8, struct ashmem_pin)`.
    pub const UNPIN: u32 = ioc(1, 8, 8);
    /// `ASHMEM_GET_PIN_STATUS`: `_IO(0x77, 9)`, its argument a `struct ashmem_pin` all the same.
    pub const GET_PIN_STATUS: u32 = ioc(0, 9, 0);
    /// `ASHMEM_PURGE_ALL_CACHES`: `_IO(0x77, 10)`.
    pub const PURGE_ALL_CACHES: u32 = ioc(0, 10, 0);
}

/// The page size regions are pinned and mapped in.
pub const PAGE_SIZE: u64 = 4096;

/// The last page a pin may reach: offsets and lengths are `u32`.
const MAX_PAGE: u64 = u32::MAX as u64 / PAGE_SIZE;

/// `PROT_READ | PROT_WRITE | PROT_EXEC`: a new region's mask, and the bits a mask has.
pub const PROT_MASK: u64 = 7;

/// What an ioctl needs of the kernel: the caller's memory and one capability.
pub trait Env {
    /// Reads the caller's memory (`copy_from_user`); `EFAULT` where it cannot.
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno>;
    /// Writes the caller's memory (`copy_to_user`); `EFAULT` where it cannot.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno>;
    /// Does the caller hold `CAP_SYS_ADMIN`?
    fn capable_sys_admin(&mut self) -> bool;
}

/// What an ioctl comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Done, with this answer.
    Done(u64),
    /// `ASHMEM_PURGE_ALL_CACHES` by a caller allowed it: the kernel purges every region
    /// ([`Region::purge`]) and answers the pages purged, together.
    PurgeAll,
}

/// An unpinned range of a region: its pages from the key up to `end` (exclusive), and whether
/// they were purged since they were unpinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Unpinned {
    end: u64,
    purged: bool,
}

/// One open of the device: an ashmem region.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Region {
    /// The name given, without the prefix; empty when none was.
    name: Vec<u8>,
    size: u64,
    prot_mask: u64,
    /// Mapped once: its memory exists, and its name and size are fixed.
    mapped: bool,
    /// The unpinned ranges, by first page: disjoint, none empty.
    unpinned: BTreeMap<u64, Unpinned>,
}

impl Default for Region {
    fn default() -> Self {
        Self::new()
    }
}

/// A region's bytes ([`Region::to_bytes`]) that are not a region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad;

impl Region {
    /// A new open: no name, size 0, every protection allowed, never mapped.
    pub fn new() -> Self {
        Self {
            name: Vec::new(),
            size: 0,
            prot_mask: PROT_MASK,
            mapped: false,
            unpinned: BTreeMap::new(),
        }
    }

    /// The size set by `ASHMEM_SET_SIZE`, in bytes.
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The protections the region may be mapped with.
    pub fn prot_mask(&self) -> u64 {
        self.prot_mask
    }

    /// Has it been mapped? Then the kernel holds its memory, and `read` and `lseek` reach it.
    pub fn is_mapped(&self) -> bool {
        self.mapped
    }

    /// What `/proc/<pid>/maps` shows for a mapping of it: its backing file's name,
    /// `/dev/ashmem/<name> (deleted)`, or `/dev/ashmem (deleted)` for a region not named (gk).
    pub fn map_name(&self) -> Vec<u8> {
        let mut n = b"/".to_vec();
        if self.name.is_empty() {
            n.extend_from_slice(uapi::NAME_DEF);
        } else {
            n.extend_from_slice(uapi::NAME_PREFIX);
            n.extend_from_slice(&self.name);
        }
        n.extend_from_slice(b" (deleted)");
        n
    }

    /// An ioctl on the open. Unknown requests are `ENOTTY`.
    pub fn ioctl(&mut self, req: u32, arg: u64, env: &mut dyn Env) -> Result<Outcome, Errno> {
        use uapi::*;
        let done = |v: u64| Ok(Outcome::Done(v));
        match req {
            SET_NAME => {
                let name = read_name(env, arg)?;
                // Fixed once mapped (gk: the copy is checked before the region is).
                if self.mapped {
                    return Err(Errno::EINVAL);
                }
                self.name = name;
                done(0)
            }
            GET_NAME => {
                let mut out = if self.name.is_empty() {
                    NAME_DEF.to_vec()
                } else {
                    self.name.clone()
                };
                out.push(0);
                env.write(arg, &out)?;
                done(0)
            }
            SET_SIZE => {
                if self.mapped {
                    return Err(Errno::EINVAL);
                }
                self.size = arg;
                done(0)
            }
            GET_SIZE => done(self.size),
            // Bits may only be taken away.
            SET_PROT_MASK => {
                if self.prot_mask & arg != arg {
                    return Err(Errno::EINVAL);
                }
                self.prot_mask = arg;
                done(0)
            }
            GET_PROT_MASK => done(self.prot_mask),
            PIN | UNPIN | GET_PIN_STATUS => {
                let (start, end) = self.pin_range(env, arg)?;
                done(match req {
                    PIN => self.pin(start, end),
                    UNPIN => {
                        self.unpin(start, end);
                        0
                    }
                    _ => {
                        if self.overlapping(start, end).is_empty() {
                            IS_PINNED
                        } else {
                            IS_UNPINNED
                        }
                    }
                })
            }
            PURGE_ALL_CACHES => {
                if !env.capable_sys_admin() {
                    return Err(Errno::EPERM);
                }
                Ok(Outcome::PurgeAll)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    /// `mmap` of `len` bytes with protections `prot`: `true` when it is the first, when the
    /// kernel makes the region's memory (`size` bytes; pages past them fault). `EINVAL` for a
    /// region of no size or a mapping longer than its pages; `EPERM` for a protection its mask
    /// does not allow. The kernel keeps a protection the mask does not allow from being added
    /// later (`mprotect`).
    pub fn map(&mut self, len: u64, prot: u64) -> Result<bool, Errno> {
        if self.size == 0 || len > page_up(self.size).ok_or(Errno::EINVAL)? {
            return Err(Errno::EINVAL);
        }
        if prot & PROT_MASK & !self.prot_mask != 0 {
            return Err(Errno::EPERM);
        }
        let first = !self.mapped;
        self.mapped = true;
        Ok(first)
    }

    /// The first [`Region::map`] did not happen after all (the memory behind it could not be
    /// made): the region is unmapped again, its size and mask still its own to set.
    pub fn map_failed(&mut self) {
        self.mapped = false;
    }

    /// Purges every unpinned range not purged yet: their byte ranges (offset, length), which
    /// the kernel zeros in the region's memory (Linux punches them out of its file). The pages
    /// purged are the sum of the lengths over [`PAGE_SIZE`].
    pub fn purge(&mut self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        for (&start, u) in self.unpinned.iter_mut() {
            if !u.purged {
                u.purged = true;
                // Pages within a mapped region's `u32` offsets: no overflow.
                out.push((start * PAGE_SIZE, (u.end - start) * PAGE_SIZE));
            }
        }
        out
    }

    /// The pages `[start, end)` an `ashmem_pin` at `arg` names (gk: Linux's checks, in its
    /// order): `EINVAL` before the region is mapped, `EFAULT` for an argument it cannot read,
    /// `EINVAL` for an offset or length not of whole pages, one past 4 GiB, or one past the
    /// region's pages. A length of 0 is the rest of the region.
    fn pin_range(&self, env: &mut dyn Env, arg: u64) -> Result<(u64, u64), Errno> {
        if !self.mapped {
            return Err(Errno::EINVAL);
        }
        let mut b = [0u8; uapi::PIN_SIZE];
        env.read(arg, &mut b)?;
        let offset = u64::from(u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        let mut len = u64::from(u32::from_le_bytes([b[4], b[5], b[6], b[7]]));
        let pages = page_up(self.size).ok_or(Errno::EINVAL)?;
        if len == 0 {
            len = pages.checked_sub(offset).ok_or(Errno::EINVAL)?;
        }
        if (offset | len) % PAGE_SIZE != 0 {
            return Err(Errno::EINVAL);
        }
        let end = offset + len;
        if end > u64::from(u32::MAX) || end > pages {
            return Err(Errno::EINVAL);
        }
        Ok((offset / PAGE_SIZE, end / PAGE_SIZE))
    }

    /// The unpinned ranges that share a page with `[start, end)`, by first page.
    fn overlapping(&self, start: u64, end: u64) -> Vec<u64> {
        self.unpinned
            .range(..end)
            .filter(|(_, u)| u.end > start)
            .map(|(&s, _)| s)
            .collect()
    }

    /// `ASHMEM_PIN`: the pages are pinned again; was any of them purged?
    fn pin(&mut self, start: u64, end: u64) -> u64 {
        let mut purged = false;
        for s in self.overlapping(start, end) {
            let Some(u) = self.unpinned.remove(&s) else {
                continue;
            };
            purged |= u.purged;
            // What lies outside the pinned pages stays unpinned.
            if s < start {
                self.unpinned.insert(
                    s,
                    Unpinned {
                        end: start,
                        purged: u.purged,
                    },
                );
            }
            if u.end > end {
                self.unpinned.insert(
                    end,
                    Unpinned {
                        end: u.end,
                        purged: u.purged,
                    },
                );
            }
        }
        if purged {
            uapi::WAS_PURGED
        } else {
            uapi::NOT_PURGED
        }
    }

    /// `ASHMEM_UNPIN`: the pages may be lost. An empty range changes nothing; one within an
    /// unpinned range neither; one that overlaps others is merged with them, purged if any of
    /// them was (gk).
    fn unpin(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        let over = self.overlapping(start, end);
        if let &[s] = over.as_slice()
            && let Some(u) = self.unpinned.get(&s)
            && s <= start
            && u.end >= end
        {
            return;
        }
        let (mut start, mut end, mut purged) = (start, end, false);
        for s in over {
            if let Some(u) = self.unpinned.remove(&s) {
                start = start.min(s);
                end = end.max(u.end);
                purged |= u.purged;
            }
        }
        self.unpinned.insert(start, Unpinned { end, purged });
    }

    /// The region as bytes, for a checkpoint: version 1, canonical (one encoding per region).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut w = vec![1u8];
        w.push(self.name.len() as u8);
        w.extend_from_slice(&self.name);
        w.extend_from_slice(&self.size.to_le_bytes());
        w.push(self.prot_mask as u8);
        w.push(u8::from(self.mapped));
        w.extend_from_slice(&(self.unpinned.len() as u32).to_le_bytes());
        for (s, u) in &self.unpinned {
            w.extend_from_slice(&s.to_le_bytes());
            w.extend_from_slice(&u.end.to_le_bytes());
            w.push(u8::from(u.purged));
        }
        w
    }

    /// A region from [`Region::to_bytes`]'s; [`Bad`] for any other bytes.
    pub fn from_bytes(b: &[u8]) -> Result<Self, Bad> {
        let mut r = Reader(b);
        if r.u8()? != 1 {
            return Err(Bad);
        }
        let n = usize::from(r.u8()?);
        let name = r.take(n)?.to_vec();
        if name.len() >= uapi::NAME_LEN || name.contains(&0) {
            return Err(Bad);
        }
        let size = r.u64()?;
        let prot_mask = u64::from(r.u8()?);
        let mapped = r.bool()?;
        if prot_mask & !PROT_MASK != 0 {
            return Err(Bad);
        }
        let count = r.u32()?;
        let pages = page_up(size).ok_or(Bad)? / PAGE_SIZE;
        let mut unpinned = BTreeMap::new();
        let mut last_end = 0u64;
        for i in 0..count {
            let (s, end, purged) = (r.u64()?, r.u64()?, r.bool()?);
            // Ascending, disjoint, none empty, within the region; only once mapped.
            if !mapped || s >= end || end > pages.min(MAX_PAGE) || (i > 0 && s < last_end) {
                return Err(Bad);
            }
            last_end = end;
            unpinned.insert(s, Unpinned { end, purged });
        }
        if !r.0.is_empty() {
            return Err(Bad);
        }
        Ok(Self {
            name,
            size,
            prot_mask,
            mapped,
            unpinned,
        })
    }
}

/// `x` rounded up to whole pages, or `None` past `u64`.
fn page_up(x: u64) -> Option<u64> {
    Some(x.checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1))
}

/// `ASHMEM_SET_NAME`'s name: the caller's string at `addr`, read up to its NUL or
/// [`uapi::NAME_LEN`] bytes (`strncpy_from_user`), kept to its first 255 bytes. `EFAULT` for
/// a byte before its end that cannot be read.
fn read_name(env: &mut dyn Env, addr: u64) -> Result<Vec<u8>, Errno> {
    let mut name = Vec::new();
    for i in 0..uapi::NAME_LEN as u64 {
        let mut c = [0u8];
        env.read(addr.checked_add(i).ok_or(Errno::EFAULT)?, &mut c)?;
        if c[0] == 0 {
            break;
        }
        name.push(c[0]);
    }
    name.truncate(uapi::NAME_LEN - 1);
    Ok(name)
}

/// A reader of [`Region::to_bytes`]'s bytes.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Bad> {
        if self.0.len() < n {
            return Err(Bad);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, Bad> {
        Ok(self.take(1)?[0])
    }
    fn bool(&mut self) -> Result<bool, Bad> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Bad),
        }
    }
    fn u32(&mut self) -> Result<u32, Bad> {
        let mut a = [0u8; 4];
        a.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(a))
    }
    fn u64(&mut self) -> Result<u64, Bad> {
        let mut a = [0u8; 8];
        a.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(a))
    }
}

#[cfg(test)]
mod tests;
