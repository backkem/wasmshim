//! The ashmem device (feature `ashmem`): `/dev/ashmem`, a misc device each open of which is an
//! anonymous shared memory region ([`wasmshim_linux_ashmem::Region`]), named, sized and given a
//! protection mask by ioctls, its memory made when it is first mapped, and passed between
//! processes as a descriptor.
//!
//! The region's rules are the crate's; here are the device, its descriptions and what the
//! kernel holds for them: the memory object behind a mapped region (every shared mapping of it,
//! in any process, maps that object), `read` and `lseek` of its bytes, and the purge
//! `ASHMEM_PURGE_ALL_CACHES` asks of every region (their unpinned ranges zeroed). No region is
//! ever purged otherwise: this kernel does not reclaim under pressure.
//!
//! A description is labelled as its node in `/dev` is (`getfilecon` of the descriptor reads the
//! node's label), as on Linux, where the descriptor is the device file's and the region's
//! backing file is private to the kernel.
//!
//! Not modelled: Linux's `misc` minor for the device is allocated at boot, and this one is
//! fixed; `ASHMEM_GET_FILE_ID` and the 32-bit compatibility ioctls are `ENOTTY`; a protection
//! the mask does not allow is refused at `mmap`, and `mprotect` is kept from adding write
//! access, but not from adding read or execute.

use std::cell::RefCell;
use std::rc::{Rc, Weak};

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::open;
use wasmshim_linux_ashmem::{Env, Outcome, Region, uapi};

use crate::fd::FileKind;
use crate::kernel::{Kernel, Tid};
use crate::shm::MemRef;
use crate::syscall::SysResult;
use crate::sysdev::Dev;
use crate::vfs::{Device, Ino};

/// The device's number: `misc` (10) and a minor that is allocated at boot on Linux; a fixed
/// stand-in here.
pub(crate) const DEV: (u32, u32) = (10, 58);

/// An open of the device.
#[derive(Debug)]
pub(crate) struct AshmemOpen {
    /// The region.
    pub(crate) region: Region,
    /// Its memory, once it is mapped (its size the region's).
    pub(crate) mem: Option<MemRef>,
    /// The node the description was opened through.
    pub(crate) ino: Ino,
}

/// A shared handle to an open.
pub(crate) type AshmemRef = Rc<RefCell<AshmemOpen>>;

/// The device in the table of devices ([`crate::sysdev`]): `misc`'s `ashmem`, whose node has no
/// mode of its driver's (a system's device manager gives it one).
pub(crate) fn sys_dev() -> Dev {
    Dev {
        subsystem: "misc",
        name: "ashmem".into(),
        device: Device::Ashmem,
        rdev: DEV,
        devmode: None,
        devname: None,
        parent: None,
        part: None,
    }
}

/// What an ioctl reaches of the caller: its memory, and whether it may purge.
struct Caller<'a> {
    mem: &'a mut dyn wasmshim_cpu::GuestMemory,
    admin: bool,
}

impl Env for Caller<'_> {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.mem.read(addr, buf).map_err(|_| Errno::EFAULT)
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        crate::uaccess::write_bytes(self.mem, addr, data)
    }
    fn capable_sys_admin(&mut self) -> bool {
        self.admin
    }
}

impl Kernel {
    /// An open of the device through `ino`: a new region, empty.
    pub(crate) fn ashmem_open(&mut self, ino: Ino) -> FileKind {
        let a = Rc::new(RefCell::new(AshmemOpen {
            region: Region::new(),
            mem: None,
            ino,
        }));
        self.ashmem_note(&a);
        FileKind::Ashmem(a)
    }

    /// `/proc/<pid>/fd/<n>` of a description of the device opens the device again: a new
    /// region.
    pub(crate) fn ashmem_reopen(&mut self, ino: Ino) -> Result<FileKind, Errno> {
        if !self.vfs.exists(ino) {
            return Err(Errno::ENOENT);
        }
        self.vfs.retain(ino);
        Ok(self.ashmem_open(ino))
    }

    /// Keeps `a` among the regions a purge reaches.
    pub(crate) fn ashmem_note(&mut self, a: &AshmemRef) {
        self.ashmem.retain(|w| w.strong_count() > 0);
        self.ashmem.push(Rc::downgrade(a));
    }

    /// The last description of a region is closed.
    pub(crate) fn ashmem_release(&mut self, a: &AshmemRef) {
        let ino = a.borrow().ino;
        self.vfs.release(ino);
        self.reap_dirs();
    }

    /// An ioctl on a region.
    pub(crate) fn ashmem_ioctl(
        &mut self,
        tid: Tid,
        a: &AshmemRef,
        req: u64,
        arg: u64,
    ) -> SysResult {
        let req = u32::try_from(req).map_err(|_| Errno::ENOTTY)?;
        // Asked only of a purge, as Linux asks it.
        let admin = req == uapi::PURGE_ALL_CACHES
            && self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN);
        let outcome = {
            let mm = self.mm(tid);
            let mut mm = mm.borrow_mut();
            let mut caller = Caller {
                mem: mm.mem.as_mut(),
                admin,
            };
            a.borrow_mut().region.ioctl(req, arg, &mut caller)?
        };
        match outcome {
            Outcome::Done(v) => Ok(v),
            Outcome::PurgeAll => self.ashmem_purge_all(),
            _ => Err(Errno::ENOTTY),
        }
    }

    /// `ASHMEM_PURGE_ALL_CACHES`: every region's unpinned ranges not purged yet are purged
    /// (zeroed in its memory, the pages it holds there: none is made); the answer is how many pages that was (gk: Linux's shrinker
    /// counts them before it purges).
    pub(crate) fn ashmem_purge_all(&mut self) -> SysResult {
        self.ashmem.retain(|w| w.strong_count() > 0);
        let mut pages = 0u64;
        for a in self.ashmem.iter().filter_map(Weak::upgrade) {
            let mut a = a.borrow_mut();
            let ranges = a.region.purge();
            let size = a.region.size();
            for (off, len) in ranges {
                pages = pages.saturating_add(len / wasmshim_linux_ashmem::PAGE_SIZE);
                if let Some(mem) = &a.mem {
                    let end = off.saturating_add(len).min(size);
                    mem.pages
                        .zero_range(off, end.saturating_sub(off))
                        .map_err(|_| Errno::EIO)?;
                }
            }
        }
        Ok(pages)
    }

    /// `mmap` of a region: `prot` checked against its mask and the description's access, its
    /// memory made at the first. The memory for a shared mapping; `None` for a private one,
    /// which is anonymous memory of its own (gk: not the region's bytes).
    pub(crate) fn ashmem_map(
        &mut self,
        a: &AshmemRef,
        flags: u64,
        len: u64,
        prot: u64,
        shared: bool,
    ) -> Result<Option<MemRef>, Errno> {
        use wasmshim_linux_abi::consts::prot::PROT_WRITE;
        // `do_mmap`: a shared writable mapping needs a description open for writing.
        if shared && prot & PROT_WRITE != 0 && flags & open::O_ACCMODE != open::O_RDWR {
            return Err(Errno::EACCES);
        }
        let first = a.borrow_mut().region.map(len, prot)?;
        if first {
            let size = a.borrow().region.size();
            match self.new_mem_object(None, Some(size)) {
                Ok(mem) => a.borrow_mut().mem = Some(mem),
                // No memory, no mapping: the region is as it was.
                Err(e) => {
                    a.borrow_mut().region.map_failed();
                    return Err(e);
                }
            }
        }
        Ok(if shared { a.borrow().mem.clone() } else { None })
    }

    /// `read` of a region at `pos`: its bytes up to its size. Nothing for a region of no size,
    /// `EBADF` for one never mapped (gk).
    pub(crate) fn ashmem_read(a: &AshmemRef, pos: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let a = a.borrow();
        let size = a.region.size();
        if size == 0 {
            return Ok(0);
        }
        let mem = a.mem.as_ref().ok_or(Errno::EBADF)?;
        if pos >= size {
            return Ok(0);
        }
        let n = buf
            .len()
            .min(usize::try_from(size - pos).unwrap_or(usize::MAX));
        mem.pages.read(pos, &mut buf[..n]).map_err(|_| Errno::EIO)?;
        Ok(n)
    }

    /// The size `lseek` measures from: `EINVAL` for a region of no size, `EBADF` for one never
    /// mapped (gk).
    pub(crate) fn ashmem_seek_size(a: &AshmemRef) -> Result<u64, Errno> {
        let a = a.borrow();
        match (a.region.size(), &a.mem) {
            (0, _) => Err(Errno::EINVAL),
            (_, None) => Err(Errno::EBADF),
            (size, Some(_)) => Ok(size),
        }
    }
}
