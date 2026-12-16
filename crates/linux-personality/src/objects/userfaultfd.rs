//! `userfaultfd(2)` in its `SIGBUS` mode (Documentation/admin-guide/mm/userfaultfd.rst,
//! `ioctl_userfaultfd(2)`; fs/userfaultfd.c and mm/userfaultfd.c).
//!
//! A program registers ranges of private anonymous memory (`UFFDIO_REGISTER`, missing mode);
//! a page there that holds nothing is *missing*. With `UFFD_FEATURE_SIGBUS`, user code that
//! touches one gets `SIGBUS` (`BUS_ADRERR`, see `signal.rs`), and the kernel's own accesses
//! `EFAULT`; the program fills it (`UFFDIO_COPY`, `UFFDIO_ZEROPAGE`), typically from the
//! handler, and the access is made again. A registered mapping is a [`VmaKind::UserFault`];
//! its missing pages are left unmapped in the memory.
//!
//! What is not here: the mode in which a fault waits for a thread that reads its event from the
//! descriptor (registering for it is `EOPNOTSUPP`), the events (`UFFD_FEATURE_EVENT_*`),
//! write-protect and minor modes, `UFFDIO_MOVE`, `UFFDIO_CONTINUE`, `UFFDIO_POISON`, and
//! registering shared memory (Linux allows `shmem`). `UFFDIO_API` reports only
//! `UFFD_FEATURE_SIGBUS`, so a program that asks for more is told so.
//!
//! A page is missing if it holds no bytes: registering turns the range's pages that were never
//! written into missing ones. Linux also keeps a page that was only read (the shared zero
//! page) present; here it is missing too.

use std::cell::RefCell;
use std::rc::Rc;

use wasmshim_cpu::{PAGE_SIZE, PageView};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::open;
use wasmshim_linux_abi::consts::userfaultfd::*;

use crate::fd::{FileKind, open_file};
use crate::kernel::{Kernel, Tid, WaitKey};
use crate::mm::{AddressSpace, MMAP_MIN, VmaKind};
use crate::syscall::SysResult;
use crate::uaccess;

/// What `UFFDIO_API` reports and accepts.
const FEATURES: u64 = UFFD_FEATURE_SIGBUS;
/// The ioctls of a descriptor (`uffdio_api.ioctls`).
const API_IOCTLS: u64 = (1 << _UFFDIO_REGISTER) | (1 << _UFFDIO_UNREGISTER) | (1 << _UFFDIO_API);
/// The ioctls of a registered range (`uffdio_register.ioctls`).
const RANGE_IOCTLS: u64 = (1 << _UFFDIO_WAKE) | (1 << _UFFDIO_COPY) | (1 << _UFFDIO_ZEROPAGE);
/// `sizeof(struct uffd_msg)`: what a `read` takes at least.
const MSG_SIZE: usize = 32;

/// One userfaultfd context.
#[derive(Debug)]
pub(crate) struct Userfaultfd {
    /// Its object id; registered mappings name it ([`VmaKind::UserFault`]).
    pub id: u64,
    /// The id of the address space it was made in: its ioctls act there, whoever calls them.
    pub mm: u64,
    /// The features `UFFDIO_API` enabled (`None` before it).
    pub features: Option<u64>,
}

/// Which pages a fill puts in.
enum Fill {
    /// `UFFDIO_COPY` from this address of the caller's memory.
    Copy(u64),
    /// `UFFDIO_ZEROPAGE`.
    Zero,
}

/// `validate_range` (fs/userfaultfd.c): page-aligned, not empty, from `mmap_min_addr` and
/// within the address space. Returns the end.
fn range(start: u64, len: u64, limit: u64) -> Result<u64, Errno> {
    if !start.is_multiple_of(PAGE_SIZE)
        || !len.is_multiple_of(PAGE_SIZE)
        || len == 0
        || start < MMAP_MIN
        || start >= limit
        || len > limit - start
    {
        return Err(Errno::EINVAL);
    }
    Ok(start + len)
}

/// The kinds a registration takes (`vma_can_userfault` for missing mode, without `shmem`).
fn registrable(kind: &VmaKind) -> bool {
    matches!(
        kind,
        VmaKind::Anon | VmaKind::AnonNamed { .. } | VmaKind::UserFault { .. }
    )
}

impl Kernel {
    /// `userfaultfd(flags)`.
    pub(crate) fn sys_userfaultfd(&mut self, tid: Tid, flags: u64) -> SysResult {
        if flags & !(open::O_CLOEXEC | open::O_NONBLOCK | UFFD_USER_MODE_ONLY) != 0 {
            return Err(Errno::EINVAL);
        }
        // Registering must tell the pages that hold nothing apart: a memory that cannot list
        // its pages (a remote CPU's) has no userfaultfd, so that a program falls back.
        let mm = self.mm(tid);
        let lists = mm
            .borrow()
            .mem
            .for_each_mapped_in(0, 0, &mut |_, _, _, _| {});
        lists.map_err(|_| Errno::ENOSYS)?;
        let u = Rc::new(RefCell::new(Userfaultfd {
            id: self.new_object_id(),
            mm: self.mm(tid).borrow().id,
            features: None,
        }));
        let file = open_file(
            FileKind::Userfaultfd(u),
            open::O_RDWR | (flags & open::O_NONBLOCK),
            b"anon_inode:[userfaultfd]",
        );
        Ok(self
            .fds(tid)
            .borrow_mut()
            .insert(file, flags & open::O_CLOEXEC != 0, 0)? as u64)
    }

    /// The address space a context was made in (`ESRCH` once it is gone, as Linux's
    /// `mmget_not_zero` failing).
    fn userfaultfd_mm(&self, u: &Userfaultfd) -> Result<Rc<RefCell<AddressSpace>>, Errno> {
        self.procs
            .values()
            .find(|p| p.mm.borrow().id == u.mm)
            .map(|p| p.mm.clone())
            .ok_or(Errno::ESRCH)
    }

    /// `read`: there are never events (no feature that makes them is offered), so a reader
    /// waits for ever, or is told `EAGAIN`.
    pub(crate) fn userfaultfd_read(
        &mut self,
        u: &Rc<RefCell<Userfaultfd>>,
        buf: &mut [u8],
        nonblock: bool,
    ) -> Result<usize, Errno> {
        let u = u.borrow();
        if u.features.is_none() || buf.len() < MSG_SIZE {
            return Err(Errno::EINVAL);
        }
        if nonblock {
            return Err(Errno::EAGAIN);
        }
        let id = u.id;
        drop(u);
        Err(self.wait_for(WaitKey::Object(id), None, None))
    }

    /// The last descriptor of a context closed: its registrations end (`userfaultfd_release`).
    pub(crate) fn userfaultfd_closed(&mut self, u: &Rc<RefCell<Userfaultfd>>) {
        let u = u.borrow();
        if let Ok(mm) = self.userfaultfd_mm(&u) {
            mm.borrow_mut().unregister(0, u64::MAX, Some(u.id));
        }
    }

    /// The ioctls of a userfaultfd.
    pub(crate) fn userfaultfd_ioctl(
        &mut self,
        tid: Tid,
        u: &Rc<RefCell<Userfaultfd>>,
        req: u64,
        arg: u64,
    ) -> SysResult {
        if req == UFFDIO_API {
            return self.userfaultfd_api(tid, u, arg);
        }
        let Some(features) = u.borrow().features else {
            return Err(Errno::EINVAL);
        };
        let caller = self.mm(tid);
        match req {
            UFFDIO_REGISTER => {
                let raw = uaccess::read_array::<24>(caller.borrow_mut().mem.as_mut(), arg)?;
                let [start, len, mode] = words(&raw[..]);
                if mode == 0
                    || mode
                        & !(UFFDIO_REGISTER_MODE_MISSING
                            | UFFDIO_REGISTER_MODE_WP
                            | UFFDIO_REGISTER_MODE_MINOR)
                        != 0
                    || mode != UFFDIO_REGISTER_MODE_MISSING
                {
                    return Err(Errno::EINVAL);
                }
                let mm = self.userfaultfd_mm(&u.borrow())?;
                let end = range(start, len, mm.borrow().mem.address_limit())?;
                if features & UFFD_FEATURE_SIGBUS == 0 {
                    // A fault would wait for a reader of its event: not offered here.
                    return Err(Errno::EOPNOTSUPP);
                }
                register(&mut mm.borrow_mut(), u.borrow().id, start, end)?;
                uaccess::write_u64(caller.borrow_mut().mem.as_mut(), arg + 24, RANGE_IOCTLS)?;
                Ok(0)
            }
            UFFDIO_UNREGISTER | UFFDIO_WAKE => {
                let raw = uaccess::read_array::<16>(caller.borrow_mut().mem.as_mut(), arg)?;
                let [start, len] = words(&raw[..]);
                let mm = self.userfaultfd_mm(&u.borrow())?;
                let end = range(start, len, mm.borrow().mem.address_limit())?;
                if req == UFFDIO_UNREGISTER {
                    let mut mm = mm.borrow_mut();
                    if mm
                        .vmas()
                        .any(|v| v.end > start && v.start < end && !registrable(&v.kind))
                    {
                        return Err(Errno::EINVAL);
                    }
                    mm.unregister(start, end, None);
                }
                // A wake has nobody to wake: no fault waits here.
                Ok(0)
            }
            UFFDIO_COPY | UFFDIO_ZEROPAGE => {
                let copy = req == UFFDIO_COPY;
                // The struct but its result field.
                let n = if copy { 32 } else { 24 };
                let raw = uaccess::read_bytes(caller.borrow_mut().mem.as_mut(), arg, n)?;
                let [a, b, c, d] = words(&raw);
                let (dst, len, mode, fill, result) = if copy {
                    (a, c, d, Fill::Copy(b), arg + 32)
                } else {
                    (a, b, c, Fill::Zero, arg + 24)
                };
                let mm = self.userfaultfd_mm(&u.borrow())?;
                range(dst, len, mm.borrow().mem.address_limit())?;
                let modes = if copy {
                    UFFDIO_COPY_MODE_DONTWAKE
                } else {
                    UFFDIO_ZEROPAGE_MODE_DONTWAKE
                };
                if mode & !modes != 0 {
                    return Err(Errno::EINVAL);
                }
                if let Fill::Copy(src) = fill
                    && src.checked_add(len).is_none()
                {
                    return Err(Errno::EINVAL);
                }
                let done = fill_pages(&caller, &mm, dst, len, &fill);
                let reported = match done {
                    Ok(n) => n as i64,
                    Err(e) => -i64::from(e.0),
                };
                uaccess::write_u64(caller.borrow_mut().mem.as_mut(), result, reported as u64)?;
                match done {
                    Err(e) => Err(e),
                    Ok(n) if n == len => Ok(0),
                    Ok(_) => Err(Errno::EAGAIN),
                }
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// `UFFDIO_API`: once, before anything else; it reports what there is and enables what is
    /// asked of it. A refusal clears the caller's struct.
    fn userfaultfd_api(&mut self, tid: Tid, u: &Rc<RefCell<Userfaultfd>>, arg: u64) -> SysResult {
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let mem = mm.mem.as_mut();
        let raw = uaccess::read_array::<24>(mem, arg)?;
        let [api, features, _] = words(&raw[..]);
        let mut u = u.borrow_mut();
        if api != UFFD_API || features & !FEATURES != 0 || u.features.is_some() {
            uaccess::write_bytes(mem, arg, &[0; 24])?;
            return Err(Errno::EINVAL);
        }
        let report: Vec<u8> = [UFFD_API, FEATURES, API_IOCTLS]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        uaccess::write_bytes(mem, arg, &report)?;
        u.features = Some(features);
        Ok(0)
    }
}

/// The first `N` little-endian words of `raw` (zeros past its end).
fn words<const N: usize>(raw: &[u8]) -> [u64; N] {
    let mut out = [0; N];
    let (chunks, _) = raw.as_chunks::<8>();
    for (w, chunk) in out.iter_mut().zip(chunks) {
        *w = u64::from_le_bytes(*chunk);
    }
    out
}

/// Registers the mappings of `[start, end)` with context `ctx` (`userfaultfd_register`): at
/// least one mapping must be there (`ENOMEM`), all of them private anonymous memory (`EINVAL`)
/// and none registered with another context (`EBUSY`). The pages newly registered that hold
/// nothing become missing.
fn register(mm: &mut AddressSpace, ctx: u64, start: u64, end: u64) -> Result<(), Errno> {
    let pieces: Vec<_> = mm
        .vmas()
        .filter(|v| v.end > start && v.start < end)
        .cloned()
        .collect();
    if pieces.is_empty() {
        return Err(Errno::ENOMEM);
    }
    for v in &pieces {
        match &v.kind {
            VmaKind::UserFault { ctx: c, .. } if *c != ctx => return Err(Errno::EBUSY),
            k if !registrable(k) => return Err(Errno::EINVAL),
            _ => {}
        }
    }
    for v in pieces {
        let name = match v.kind {
            VmaKind::Anon => None,
            VmaKind::AnonNamed { name } => Some(name),
            _ => continue,
        };
        let (s, e) = (v.start.max(start), v.end.min(end));
        let mut empty = Vec::new();
        mm.mem
            .for_each_mapped_in(s, e, &mut |a, n, _, view| {
                if matches!(view, PageView::Zero) {
                    empty.push((a, n));
                }
            })
            .map_err(|_| Errno::EINVAL)?;
        for (a, n) in empty {
            mm.mem.unmap(a, n * PAGE_SIZE).map_err(|_| Errno::EINVAL)?;
        }
        mm.record(s, e, v.perms, VmaKind::UserFault { ctx, name });
    }
    Ok(())
}

/// Fills the missing pages of `[dst, dst + len)` of `mm`, in order, until one is there
/// (`mfill_atomic`): the range must lie in one registered mapping (`ENOENT`). Returns the
/// bytes filled, or the error at the first page.
fn fill_pages(
    caller: &Rc<RefCell<AddressSpace>>,
    mm: &Rc<RefCell<AddressSpace>>,
    dst: u64,
    len: u64,
    fill: &Fill,
) -> Result<u64, Errno> {
    let perms = {
        let mm = mm.borrow();
        match mm.vma_at(dst) {
            Some(v) if matches!(v.kind, VmaKind::UserFault { .. }) && dst + len <= v.end => v.perms,
            _ => return Err(Errno::ENOENT),
        }
    };
    let mut done = 0;
    let mut page = vec![0u8; PAGE_SIZE as usize];
    while done < len {
        let at = dst + done;
        let r = (|| {
            if mm.borrow().mem.perms(at).is_some() {
                return Err(Errno::EEXIST);
            }
            if let Fill::Copy(src) = fill {
                caller
                    .borrow()
                    .mem
                    .read(src + done, &mut page)
                    .map_err(|_| Errno::EFAULT)?;
            }
            let mut mm = mm.borrow_mut();
            mm.mem
                .map(at, PAGE_SIZE, perms)
                .map_err(|_| Errno::ENOMEM)?;
            if let Fill::Copy(_) = fill {
                mm.mem.poke(at, &page).map_err(|_| Errno::EFAULT)?;
            }
            Ok(())
        })();
        if let Err(e) = r {
            return if done > 0 { Ok(done) } else { Err(e) };
        }
        done += PAGE_SIZE;
    }
    Ok(done)
}
