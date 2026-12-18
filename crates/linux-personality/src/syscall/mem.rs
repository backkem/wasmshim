//! Memory-management syscalls: `brk`, `mmap`, `munmap`, `mprotect`, `mremap`, `madvise`,
//! `msync`.
//!
//! `MAP_SHARED` mappings map memory objects ([`crate::shm`]): shared anonymous
//! memory gets a fresh object, a file its page cache. Private file mappings are copies of the
//! file's bytes at the time of the call, filled page by page on first touch.

use std::rc::Rc;

use wasmshim_cpu::{PAGE_SIZE, PageSource, PageView, Perms};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{madvise, map, mremap, msync, open, prot, seal};

use super::SysResult;
use crate::fd::FileKind;
use crate::host::Host;
use crate::kernel::{Kernel, Tid};
use crate::mm::{AddressSpace, MMAP_MIN, Vma, VmaKind, page_up};
use crate::shm::{MemObject, MemRef};
use crate::uaccess::untagged_addr;
use crate::vfs::{Device, Ino};

const PAGE_MASK: u64 = PAGE_SIZE - 1;

fn perms(p: u64) -> Result<Perms, Errno> {
    if p & !(prot::PROT_READ | prot::PROT_WRITE | prot::PROT_EXEC) != 0 {
        return Err(Errno::EINVAL);
    }
    // PROT_WRITE implies readable on AArch64 (and so does PROT_EXEC for user pages).
    let w = p & prot::PROT_WRITE != 0;
    let x = p & prot::PROT_EXEC != 0;
    Ok(Perms::new(p & prot::PROT_READ != 0 || w, w, x))
}

/// Copies the page contents of `[src, src + len)` (page-aligned) to `dst`, ignoring
/// permissions. `dst` holds fresh zero pages, so only the source pages that hold bytes are
/// copied: one that was never written costs nothing, and a missing page of a userfaultfd
/// range arrives as zeros.
fn copy_pages(mm: &mut AddressSpace, src: u64, dst: u64, len: u64) -> Result<(), Errno> {
    let mut pages = Vec::new();
    let listed = mm
        .mem
        .for_each_mapped_in(src, src + len, &mut |a, n, _, view| {
            if !matches!(view, PageView::Zero) {
                pages.extend((0..n).map(|i| a + i * PAGE_SIZE));
            }
        });
    if listed.is_err() {
        pages = (0..len / PAGE_SIZE)
            .map(|i| src + i * PAGE_SIZE)
            .filter(|&a| mm.mem.perms(a).is_some())
            .collect();
    }
    let mut buf = vec![0u8; PAGE_SIZE as usize];
    for page in pages {
        let page_perms = mm.mem.perms(page).ok_or(Errno::EFAULT)?;
        if page_perms.read() {
            mm.mem.read(page, &mut buf).map_err(|_| Errno::EFAULT)?;
        } else {
            // Unreadable source pages (PROT_NONE) are temporarily opened up to copy them.
            mm.mem
                .protect(page, PAGE_SIZE, Perms::R)
                .map_err(|_| Errno::EFAULT)?;
            let r = mm.mem.read(page, &mut buf);
            let _ = mm.mem.protect(page, PAGE_SIZE, page_perms);
            r.map_err(|_| Errno::EFAULT)?;
        }
        mm.mem
            .poke(dst + (page - src), &buf)
            .map_err(|_| Errno::EFAULT)?;
    }
    Ok(())
}

/// What an `mmap` maps.
enum Backing {
    /// Anonymous memory (also `/dev/zero`).
    Anon,
    /// A framebuffer (`/dev/fb<n>`): its screen memory, private or shared alike
    /// (as `fb_mmap` maps the device memory whatever the flags), and its size.
    Fb { n: u32, path: Vec<u8> },
    /// A binder device's buffer area (driver process `id`): read-only, its own object.
    #[cfg(feature = "binder")]
    Binder { id: u64, path: Vec<u8> },
    /// selinuxfs's `status`: its one page, read-only.
    #[cfg(feature = "selinux")]
    SelinuxStatus { path: Vec<u8> },
    /// A DRM buffer by its map offset on open card `id`, resolved with the length.
    #[cfg(feature = "drm")]
    Drm {
        id: u64,
        path: Vec<u8>,
        may_write: bool,
    },
    /// A dma-buf: its buffer.
    #[cfg(feature = "drm")]
    DmaBuf {
        mem: crate::shm::MemRef,
        path: Vec<u8>,
        may_write: bool,
    },
    /// A regular file: its inode, the path `/proc/<pid>/maps` shows, and whether a shared
    /// mapping of it may ever be writable (`VM_MAYWRITE`).
    File {
        ino: Ino,
        path: Vec<u8>,
        may_write: bool,
    },
    /// An ashmem region, with its description's flags.
    #[cfg(feature = "ashmem")]
    Ashmem {
        a: crate::ashmem::AshmemRef,
        flags: u64,
    },
    /// A bpf(2) ring buffer: its object, the path, and whether its description was opened for
    /// writing.
    #[cfg(feature = "bpf")]
    BpfRing {
        obj: wasmshim_linux_bpf::ObjId,
        path: Vec<u8>,
        fd_write: bool,
    },
}

impl Kernel {
    /// A new memory object from the frontend (its pages start as `source`'s, if any).
    pub(crate) fn new_mem_object(
        &mut self,
        source: Option<(Rc<dyn PageSource>, u64)>,
        size: Option<u64>,
    ) -> Result<MemRef, Errno> {
        let pages = self
            .frontend
            .new_shared_memory(source)
            .map_err(|_| Errno::EIO)?;
        Ok(Rc::new(MemObject {
            id: self.new_object_id(),
            pages,
            size,
            dont_expand: false,
        }))
    }

    /// A new zeroed buffer of a device of `size` bytes: its mappings cannot grow.
    #[cfg(feature = "drm")]
    pub(crate) fn new_buffer_object(&mut self, size: u64) -> Result<MemRef, Errno> {
        let pages = self
            .frontend
            .new_shared_memory(None)
            .map_err(|_| Errno::EIO)?;
        Ok(Rc::new(MemObject {
            id: self.new_object_id(),
            pages,
            size: Some(size),
            dont_expand: true,
        }))
    }

    /// The memory object of regular file `ino`: its page cache, made now if it has none (the
    /// file's current bytes become the object's, read page by page as they are touched).
    pub(crate) fn file_object(&mut self, ino: Ino) -> Result<MemRef, Errno> {
        if let Some(obj) = self.vfs.file_pages(ino) {
            return Ok(obj);
        }
        let contents = self.vfs.file_contents(ino)?;
        let size = contents.len();
        let obj = self.new_mem_object(
            Some((contents.pages(0, size), page_up(size) / PAGE_SIZE)),
            None,
        )?;
        self.vfs.set_file_pages(ino, obj.clone())?;
        Ok(obj)
    }

    /// `true` if some address space maps `obj` shared with `may_write` (Linux's
    /// `mapping_writably_mapped`, for `F_SEAL_WRITE`).
    pub(crate) fn writably_mapped(&self, obj: &MemRef) -> bool {
        let mut seen = std::collections::BTreeSet::new();
        self.procs.values().any(|p| {
            let mm = p.mm.borrow();
            seen.insert(mm.id)
                && mm.vmas().any(|v| {
                    matches!(&v.kind, VmaKind::Shared { obj: o, may_write: true, .. } if o == obj)
                })
        })
    }

    pub(super) fn sys_brk(&mut self, tid: Tid, addr: u64) -> SysResult {
        Ok(self.mm(tid).borrow_mut().set_brk(addr))
    }

    /// What `fd` maps, after Linux's access checks.
    fn mmap_backing(&self, tid: Tid, fd: u64, shared: bool, prot_: u64) -> Result<Backing, Errno> {
        let file = self.file(tid, fd)?;
        let f = file.borrow();
        let ino = match f.kind {
            FileKind::Inode {
                device: Some(Device::Zero),
                ..
            } => return Ok(Backing::Anon),
            FileKind::Inode {
                device: Some(Device::Fb(n)),
                ..
            } => {
                if prot_ & prot::PROT_WRITE != 0 && f.flags & open::O_ACCMODE != open::O_RDWR {
                    return Err(Errno::EACCES);
                }
                return Ok(Backing::Fb {
                    n,
                    path: f.path.clone(),
                });
            }
            // `sel_mmap_handle_status`: one page from the start, never writable.
            #[cfg(feature = "selinux")]
            FileKind::Selinux(ref s) if s.node == crate::selinux::SelNode::Status => {
                if prot_ & prot::PROT_WRITE != 0 {
                    return Err(Errno::EPERM);
                }
                return Ok(Backing::SelinuxStatus {
                    path: f.path.clone(),
                });
            }
            // A shared writable mapping needs a writable description (`do_mmap`); the buffers
            // refuse a private one (`EINVAL`, from knowledge of the shmem helpers, unchecked).
            #[cfg(feature = "drm")]
            FileKind::Drm { .. } | FileKind::DmaBuf(_) => {
                let may_write = f.flags & open::O_ACCMODE == open::O_RDWR;
                if shared && prot_ & prot::PROT_WRITE != 0 && !may_write {
                    return Err(Errno::EACCES);
                }
                if !shared {
                    return Err(Errno::EINVAL);
                }
                let path = f.path.clone();
                return Ok(match f.kind {
                    FileKind::Drm { id, .. } => Backing::Drm {
                        id,
                        path,
                        may_write,
                    },
                    FileKind::DmaBuf(ref mem) => Backing::DmaBuf {
                        mem: mem.clone(),
                        path,
                        may_write,
                    },
                    _ => return Err(Errno::ENODEV),
                });
            }
            // `do_mmap`'s checks of the description first, as Linux 6.12 answers: reading it,
            // and a shared writable mapping writing it; the rest is the map's (`Bpf::mmap`).
            #[cfg(feature = "bpf")]
            FileKind::Bpf { obj } => {
                let acc = f.flags & open::O_ACCMODE;
                if acc == open::O_WRONLY {
                    return Err(Errno::EACCES);
                }
                if shared && prot_ & prot::PROT_WRITE != 0 && acc != open::O_RDWR {
                    return Err(Errno::EACCES);
                }
                return Ok(Backing::BpfRing {
                    obj,
                    path: f.path.clone(),
                    fd_write: acc == open::O_RDWR,
                });
            }
            #[cfg(feature = "ashmem")]
            FileKind::Ashmem(ref a) => {
                return Ok(Backing::Ashmem {
                    a: a.clone(),
                    flags: f.flags,
                });
            }
            #[cfg(feature = "binder")]
            FileKind::Binder { id, .. } => {
                self.binder_mmap_check(tid, &file, id, prot_)?;
                let path = f.path.clone();
                return Ok(Backing::Binder { id, path });
            }
            FileKind::Inode {
                ino,
                mnt,
                device: None,
            } if !self.vfs.inode(ino).is_dir() => {
                // mmap(2): EPERM for PROT_EXEC of a file on a file system mounted noexec.
                if prot_ & prot::PROT_EXEC != 0
                    && self
                        .vfs
                        .mounts
                        .has_flag(mnt, crate::vfs::mounts::flags::NOEXEC)
                {
                    return Err(Errno::EPERM);
                }
                ino
            }
            _ => return Err(Errno::ENODEV),
        };
        let acc = f.flags & open::O_ACCMODE;
        if acc == open::O_WRONLY {
            return Err(Errno::EACCES);
        }
        let seals = self.vfs.inode(ino).seals.unwrap_or(0);
        let write_sealed = seals & (seal::F_SEAL_WRITE | seal::F_SEAL_FUTURE_WRITE) != 0;
        let writable = acc == open::O_RDWR && f.flags & open::O_APPEND == 0;
        if shared && prot_ & prot::PROT_WRITE != 0 {
            if !writable {
                return Err(Errno::EACCES);
            }
            if write_sealed {
                return Err(Errno::EPERM);
            }
        }
        Ok(Backing::File {
            ino,
            path: f.path.clone(),
            may_write: writable && !write_sealed,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_mmap(
        &mut self,
        tid: Tid,
        addr: u64,
        len: u64,
        prot_: u64,
        flags: u64,
        fd: u64,
        off: u64,
        _host: &mut dyn Host,
    ) -> SysResult {
        if len == 0 || off & PAGE_MASK != 0 {
            return Err(Errno::EINVAL);
        }
        let len = page_up(len);
        if len == 0 || len > 1 << 47 {
            return Err(Errno::ENOMEM);
        }
        let ty = flags & map::MAP_TYPE;
        if !matches!(
            ty,
            map::MAP_PRIVATE | map::MAP_SHARED | map::MAP_SHARED_VALIDATE
        ) {
            return Err(Errno::EINVAL);
        }
        let shared = ty != map::MAP_PRIVATE;
        let perms = perms(prot_)?;
        let backing = if flags & map::MAP_ANONYMOUS != 0 {
            Backing::Anon
        } else {
            self.mmap_backing(tid, fd, shared, prot_)?
        };
        // mmap(2), EOVERFLOW: a file mapping must end within the largest file offset
        // (mm/mmap.c, `file_mmap_ok`: `MAX_LFS_FILESIZE`).
        if matches!(backing, Backing::File { .. })
            && off.checked_add(len).is_none_or(|end| end > i64::MAX as u64)
        {
            return Err(Errno::EOVERFLOW);
        }
        // Objects first (they need `self`), then the address space.
        #[cfg_attr(not(feature = "drm"), allow(unused_mut, unused_variables))]
        let mut map_off = off;
        #[cfg(feature = "bpf")]
        let ring = match &backing {
            Backing::BpfRing { obj, fd_write, .. } => {
                let writable = prot_ & prot::PROT_WRITE != 0;
                let layout = self.bpf.mmap(*obj, off, len, writable, shared, *fd_write)?;
                Some((self.bpf_ring_memory(*obj, layout.bytes)?, layout))
            }
            _ => None,
        };
        let object = match &backing {
            #[cfg(feature = "drm")]
            Backing::Drm { id, .. } => {
                let (obj, at) = self.drm_map(*id, off, len)?;
                map_off = at;
                Some(obj)
            }
            // `dma_buf_mmap_internal`: within the buffer.
            #[cfg(feature = "drm")]
            Backing::DmaBuf { mem, .. } => {
                if off
                    .checked_add(len)
                    .is_none_or(|e| e > mem.size.unwrap_or(0))
                {
                    return Err(Errno::EINVAL);
                }
                Some(mem.clone())
            }
            #[cfg(feature = "ashmem")]
            Backing::Ashmem { a, flags } => self.ashmem_map(a, *flags, len, prot_, shared)?,
            Backing::Anon if shared => Some(self.new_mem_object(None, Some(len))?),
            Backing::File { ino, .. } if shared => Some(self.file_object(*ino)?),
            #[cfg(feature = "binder")]
            Backing::Binder { .. } => Some(self.new_mem_object(None, Some(len))?),
            #[cfg(feature = "selinux")]
            Backing::SelinuxStatus { .. } => {
                if off != 0 || len != PAGE_SIZE {
                    return Err(Errno::EIO);
                }
                Some(self.sel_status_object()?)
            }
            Backing::Fb { n, .. } => {
                let (obj, size) = self.fb_object(*n)?;
                if off.checked_add(len).is_none_or(|end| end > size) {
                    return Err(Errno::EINVAL);
                }
                Some(obj)
            }
            _ => None,
        };
        let private_file = match &backing {
            Backing::File { ino, .. } if !shared => Some(self.vfs.file_contents(*ino)?),
            _ => None,
        };

        let mm_rc = self.mm(tid);
        let mut mm = mm_rc.borrow_mut();
        let fixed = flags & (map::MAP_FIXED | map::MAP_FIXED_NOREPLACE) != 0;
        let start = if fixed {
            if addr & PAGE_MASK != 0 || addr < MMAP_MIN {
                return Err(if addr & PAGE_MASK != 0 {
                    Errno::EINVAL
                } else {
                    Errno::EPERM
                });
            }
            let end = addr.checked_add(len).ok_or(Errno::ENOMEM)?;
            if end > mm.mem.address_limit() {
                return Err(Errno::ENOMEM);
            }
            if flags & map::MAP_FIXED_NOREPLACE != 0 && !mm.is_free(addr, end) {
                return Err(Errno::EEXIST);
            }
            addr
        } else {
            let hint = addr & !PAGE_MASK;
            if hint >= MMAP_MIN
                && hint
                    .checked_add(len)
                    .is_some_and(|e| e <= mm.mem.address_limit())
                && mm.is_free(hint, hint + len)
            {
                hint
            } else {
                mm.find_free(len).ok_or(Errno::ENOMEM)?
            }
        };
        let end = start + len;
        match (backing, object) {
            (Backing::Anon, Some(obj)) => {
                mm.map_shared(
                    start,
                    end,
                    perms,
                    &obj,
                    0,
                    b"/dev/zero (deleted)".to_vec(),
                    true,
                )?;
            }
            (Backing::Anon, None) => mm.map(start, end, perms, VmaKind::Anon)?,
            // Shared: the region's memory, writable later only if its mask allows writing and its
            // description was opened to write. Private: anonymous memory named as the region is.
            #[cfg(feature = "ashmem")]
            (Backing::Ashmem { a, flags }, Some(obj)) => {
                let a = a.borrow();
                let may_write = a.region.prot_mask() & prot::PROT_WRITE != 0
                    && flags & open::O_ACCMODE == open::O_RDWR;
                mm.map_shared(start, end, perms, &obj, off, a.region.map_name(), may_write)?
            }
            #[cfg(feature = "ashmem")]
            (Backing::Ashmem { a, .. }, None) => {
                let path = a.borrow().region.map_name();
                mm.map(start, end, perms, VmaKind::File { path, offset: off })?
            }
            (Backing::Fb { path, .. }, Some(obj)) => {
                mm.map_shared(start, end, perms, &obj, off, path, true)?
            }
            (Backing::Fb { .. }, None) => return Err(Errno::ENODEV),
            #[cfg(feature = "binder")]
            (Backing::Binder { id, path }, Some(obj)) => {
                // `VM_MAYWRITE` cleared: never writable, whatever mprotect asks.
                mm.map_shared(start, end, perms, &obj, 0, path, false)?;
                self.binder_mapped(id, start, len, obj);
            }
            #[cfg(feature = "binder")]
            (Backing::Binder { .. }, None) => return Err(Errno::ENODEV),
            // The ring's pieces, the data's second copy among them: one mapping each (Linux's is
            // one), each writable only if the mapping was asked writable.
            #[cfg(feature = "bpf")]
            (Backing::BpfRing { path, .. }, _) => {
                let Some((mem, layout)) = ring else {
                    return Err(Errno::ENODEV);
                };
                for p in &layout.pieces {
                    mm.map_shared(
                        start + p.at,
                        start + p.at + p.len,
                        perms,
                        &mem,
                        p.from,
                        path.clone(),
                        layout.may_write,
                    )?;
                }
            }
            #[cfg(feature = "selinux")]
            (Backing::SelinuxStatus { path }, Some(obj)) => {
                mm.map_shared(start, end, perms, &obj, 0, path, false)?
            }
            #[cfg(feature = "selinux")]
            (Backing::SelinuxStatus { .. }, None) => return Err(Errno::ENODEV),
            #[cfg(feature = "drm")]
            (
                Backing::Drm {
                    path, may_write, ..
                }
                | Backing::DmaBuf {
                    path, may_write, ..
                },
                Some(obj),
            ) => mm.map_shared(start, end, perms, &obj, map_off, path, may_write)?,
            #[cfg(feature = "drm")]
            (Backing::Drm { .. } | Backing::DmaBuf { .. }, None) => return Err(Errno::ENODEV),
            (
                Backing::File {
                    path, may_write, ..
                },
                Some(obj),
            ) => mm.map_shared(start, end, perms, &obj, off, path, may_write)?,
            (Backing::File { path, .. }, None) => {
                mm.map(start, end, perms, VmaKind::File { path, offset: off })?;
                if let Some(contents) = private_file {
                    let size = contents.len();
                    if off < size {
                        // Pages holding file bytes come from the file; the rest stay zero.
                        let pages = page_up(size - off).min(len);
                        mm.mem
                            .map_source(start, pages, perms, contents.pages(off, size), 0)
                            .map_err(|_| Errno::ENOMEM)?;
                    }
                }
            }
        }
        Ok(start)
    }

    pub(super) fn sys_munmap(
        &mut self,
        tid: Tid,
        addr: u64,
        len: u64,
        _host: &mut dyn Host,
    ) -> SysResult {
        if addr & PAGE_MASK != 0 || len == 0 {
            return Err(Errno::EINVAL);
        }
        let end = addr.checked_add(page_up(len)).ok_or(Errno::EINVAL)?;
        self.mm(tid).borrow_mut().unmap(addr, end)?;
        Ok(0)
    }

    pub(super) fn sys_mprotect(&mut self, tid: Tid, addr: u64, len: u64, prot_: u64) -> SysResult {
        if addr & PAGE_MASK != 0 {
            return Err(Errno::EINVAL);
        }
        // PROT_GROWSDOWN/PROT_GROWSUP are accepted and ignored.
        let perms = perms(prot_ & 0x7)?;
        if len == 0 {
            return Ok(0);
        }
        let end = addr.checked_add(page_up(len)).ok_or(Errno::ENOMEM)?;
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        if perms.write()
            && mm.vmas().any(|v| {
                v.start < end
                    && addr < v.end
                    && matches!(
                        v.kind,
                        VmaKind::Shared {
                            may_write: false,
                            ..
                        }
                    )
            })
        {
            // A shared mapping of a file opened read-only (or write-sealed).
            return Err(Errno::EACCES);
        }
        mm.protect(addr, end, perms)?;
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_mremap(
        &mut self,
        tid: Tid,
        old: u64,
        old_len: u64,
        new_len: u64,
        flags: u64,
        new_addr: u64,
        _host: &mut dyn Host,
    ) -> SysResult {
        if old & PAGE_MASK != 0
            || new_len == 0
            || flags & !(mremap::MREMAP_MAYMOVE | mremap::MREMAP_FIXED | mremap::MREMAP_DONTUNMAP)
                != 0
        {
            return Err(Errno::EINVAL);
        }
        // MREMAP_DONTUNMAP: always a move, of the same size; the old mapping stays, its pages
        // gone (mm/mremap.c: `do_mremap`, `move_vma`).
        let dontunmap = flags & mremap::MREMAP_DONTUNMAP != 0;
        if dontunmap && (flags & mremap::MREMAP_MAYMOVE == 0 || old_len != new_len) {
            return Err(Errno::EINVAL);
        }
        // MREMAP_FIXED: the pages go to `new_addr`, whatever was there unmapped first
        // (mm/mremap.c, `mremap_to`); it needs MREMAP_MAYMOVE.
        let fixed = flags & mremap::MREMAP_FIXED != 0;
        if fixed && flags & mremap::MREMAP_MAYMOVE == 0 {
            return Err(Errno::EINVAL);
        }
        let mut old_len = page_up(old_len);
        let new_len = page_up(new_len);
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        if fixed {
            // `mremap_to`'s order: the new range's checks, the two ranges apart, the new range
            // unmapped, a shrink's tail unmapped; then the old mapping looked up.
            let limit = mm.mem.address_limit();
            if new_addr & PAGE_MASK != 0 || new_len > limit || new_addr > limit - new_len {
                return Err(Errno::EINVAL);
            }
            if old.saturating_add(old_len) > new_addr && new_addr + new_len > old {
                return Err(Errno::EINVAL);
            }
            mm.unmap(new_addr, new_addr + new_len)?;
            if old_len > new_len {
                let old_end = old.checked_add(old_len).ok_or(Errno::EFAULT)?;
                mm.unmap(old + new_len, old_end)?;
                old_len = new_len;
            }
        }
        let first = mm.vma_at(old).cloned().ok_or(Errno::EFAULT)?;
        // A device buffer's mapping cannot grow (`vma_to_resize`: `VM_DONTEXPAND`).
        if new_len > old_len
            && matches!(&first.kind, VmaKind::Shared { obj, .. } if obj.dont_expand)
        {
            return Err(Errno::EFAULT);
        }
        if fixed && new_addr < MMAP_MIN {
            // As `mmap`'s MAP_FIXED below the lowest address a mapping may take.
            return Err(Errno::EPERM);
        }
        if old_len == 0 {
            // A second mapping of the same shared pages.
            let VmaKind::Shared {
                obj,
                offset,
                name,
                may_write,
            } = &first.kind
            else {
                return Err(Errno::EINVAL);
            };
            if flags & mremap::MREMAP_MAYMOVE == 0 {
                return Err(Errno::EINVAL);
            }
            let dst = if fixed {
                new_addr
            } else {
                mm.find_free(new_len).ok_or(Errno::ENOMEM)?
            };
            let at = offset + (old - first.start);
            mm.map_shared(
                dst,
                dst + new_len,
                first.perms,
                obj,
                at,
                name.clone(),
                *may_write,
            )?;
            return Ok(dst);
        }
        let old_end = old.checked_add(old_len).ok_or(Errno::EFAULT)?;
        if !mm.covered(old, old_end) {
            return Err(Errno::EFAULT);
        }
        let shared = matches!(first.kind, VmaKind::Shared { .. });
        if shared && first.end < old_end {
            // Linux moves one mapping at a time.
            return Err(Errno::EFAULT);
        }
        if !fixed && !dontunmap {
            if new_len <= old_len {
                if new_len < old_len {
                    mm.unmap(old + new_len, old_end)?;
                }
                return Ok(old);
            }
            let grow_end = old.checked_add(new_len).ok_or(Errno::ENOMEM)?;
            if grow_end <= mm.mem.address_limit() && mm.is_free(old_end, grow_end) {
                Self::map_like(&mut mm, &first, old_end, grow_end, old_end - first.start)?;
                return Ok(old);
            }
            if flags & mremap::MREMAP_MAYMOVE == 0 {
                return Err(Errno::ENOMEM);
            }
        }
        let dst = if fixed {
            new_addr
        } else {
            mm.find_free(new_len).ok_or(Errno::ENOMEM)?
        };
        if shared {
            // The same pages at a new place.
            Self::map_like(&mut mm, &first, dst, dst + new_len, old - first.start)?;
            // With MREMAP_DONTUNMAP the old mapping keeps showing the object's pages: a fault
            // there maps them again.
            if !dontunmap {
                mm.unmap(old, old_end)?;
            }
            return Ok(dst);
        }
        // The new mapping is not registered with a userfaultfd (`mremap_userfaultfd_prep`
        // without UFFD_FEATURE_EVENT_REMAP).
        let kind = match &first.kind {
            VmaKind::UserFault {
                name: Some(name), ..
            } => VmaKind::AnonNamed { name: name.clone() },
            VmaKind::UserFault { name: None, .. } => VmaKind::Anon,
            kind => kind.clone(),
        };
        mm.map(dst, dst + new_len, first.perms, kind)?;
        copy_pages(&mut mm, old, dst, old_len)?;
        // Keep each copied page's own permissions.
        let pieces: Vec<_> = mm
            .vmas()
            .filter(|v| v.end > old && v.start < old_end)
            .cloned()
            .collect();
        for v in pieces {
            let s = v.start.max(old);
            let e = v.end.min(old_end);
            if v.perms != first.perms {
                mm.protect(dst + (s - old), dst + (e - old), v.perms)?;
            }
        }
        if dontunmap {
            // The old mapping stays, empty.
            self.zap(&mut mm, old, old_end, true)?;
        } else {
            mm.unmap(old, old_end)?;
        }
        Ok(dst)
    }

    /// Takes the pages of the private mappings in `[addr, end)` away, as Linux zaps a range
    /// (mm/madvise.c, `madvise_dontneed_single_vma`; mm/mremap.c, `move_vma` with
    /// MREMAP_DONTUNMAP) and the next fault maps them again. Anonymous memory reads back as
    /// zeros; a private file mapping (an ELF segment, a private mmap of a file) as the file's
    /// bytes (mm/memory.c, `do_read_fault`), the file found again by its path, unless `file`
    /// is false (MADV_FREE: zeros); a userfaultfd range's pages are missing again. Shared memory
    /// keeps its contents (they live in the object).
    fn zap(&mut self, mm: &mut AddressSpace, addr: u64, end: u64, file: bool) -> Result<(), Errno> {
        let pieces: Vec<_> = mm
            .vmas()
            .filter(|v| v.end > addr && v.start < end)
            .cloned()
            .collect();
        for v in pieces {
            let s = v.start.max(addr);
            let e = v.end.min(end);
            // The vDSO page faults back in from its special mapping, unchanged.
            if matches!(v.kind, VmaKind::Shared { .. } | VmaKind::Vdso) {
                continue;
            }
            if let VmaKind::UserFault { .. } = v.kind {
                mm.mem.unmap(s, e - s).map_err(|_| Errno::EINVAL)?;
                continue;
            }
            let source = match &v.kind {
                VmaKind::File { path, offset } if file => self
                    .vfs
                    .resolve(crate::vfs::ROOT_LOC, path, true)
                    .and_then(|at| self.vfs.file_contents(at.ino))
                    .ok()
                    .map(|c| c.pages(offset + (s - v.start), c.len())),
                _ => None,
            };
            match source {
                Some(pages) => mm.mem.map_source(s, e - s, v.perms, pages, 0),
                None => mm.mem.map(s, e - s, v.perms),
            }
            .map_err(|_| Errno::EINVAL)?;
        }
        Ok(())
    }

    /// Maps `[start, end)` like `like` continued: `skip` bytes past `like.start`'s offset for
    /// file and shared mappings (an `mremap` growing or moving it).
    fn map_like(
        mm: &mut AddressSpace,
        like: &Vma,
        start: u64,
        end: u64,
        skip: u64,
    ) -> Result<(), Errno> {
        match &like.kind {
            VmaKind::Shared {
                obj,
                offset,
                name,
                may_write,
            } => mm.map_shared(
                start,
                end,
                like.perms,
                obj,
                offset + skip,
                name.clone(),
                *may_write,
            ),
            VmaKind::Heap => mm.map(start, end, like.perms, VmaKind::Anon),
            VmaKind::File { path, offset } => mm.map(
                start,
                end,
                like.perms,
                VmaKind::File {
                    path: path.clone(),
                    offset: offset + skip,
                },
            ),
            // A registered mapping grows by missing pages.
            kind @ VmaKind::UserFault { .. } => {
                mm.map(start, end, like.perms, kind.clone())?;
                mm.mem.unmap(start, end - start).map_err(|_| Errno::EINVAL)
            }
            kind => mm.map(start, end, like.perms, kind.clone()),
        }
    }

    /// `mincore(2)`. Nothing here is ever paged out (`mlock` and `mlockall` are accepted for
    /// that reason), so every mapped page is resident: its byte is 1. Linux answers the same for
    /// a file mapping the caller could not write (mm/mincore.c, `can_do_mincore`), and for any
    /// mapping under `mlockall(MCL_CURRENT | MCL_FUTURE)`. A whole answer, not one that depends
    /// on which pages happen to hold bytes, keeps runs the same whatever engine runs them. The
    /// one exception is what a program decides itself: a missing page of a userfaultfd range
    /// holds nothing, and its byte is 0.
    ///
    /// As mm/mincore.c: an unaligned `addr` is `EINVAL`; a range past the address space, or one
    /// with a page that no mapping covers, is `ENOMEM`, after the bytes of the mapped pages before
    /// the hole are written; a `vec` that cannot be written is `EFAULT`.
    pub(super) fn sys_mincore(&mut self, tid: Tid, addr: u64, len: u64, vec: u64) -> SysResult {
        if addr & PAGE_MASK != 0 {
            return Err(Errno::EINVAL);
        }
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let end = addr
            .checked_add(len)
            .filter(|&e| e <= mm.mem.address_limit())
            .ok_or(Errno::ENOMEM)?;
        let end = page_up(end);
        // All of `vec` must be a user address before anything is written (`access_ok`).
        vec.checked_add((end - addr) / PAGE_SIZE)
            .filter(|&e| untagged_addr(e) <= mm.mem.address_limit())
            .ok_or(Errno::EFAULT)?;
        // The pages mapped from `addr` on, up to the first hole.
        let mut mapped = addr;
        for v in mm.vmas() {
            if v.end <= mapped {
                continue;
            }
            if v.start > mapped || mapped >= end {
                break;
            }
            mapped = v.end.min(end);
        }
        let ones = [1u8; 4096];
        let mut at = addr;
        while at < mapped {
            let n = ((mapped - at) / PAGE_SIZE).min(ones.len() as u64);
            let to = vec + (at - addr) / PAGE_SIZE;
            mm.mem
                .write(to, &ones[..n as usize])
                .map_err(|_| Errno::EFAULT)?;
            at += n * PAGE_SIZE;
        }
        // A missing page of a userfaultfd range is not resident.
        let registered: Vec<(u64, u64)> = mm
            .vmas()
            .filter(|v| v.end > addr && v.start < mapped)
            .filter(|v| matches!(v.kind, VmaKind::UserFault { .. }))
            .map(|v| (v.start.max(addr), v.end.min(mapped)))
            .collect();
        for (s, e) in registered {
            let mut at = s;
            let mut holes = Vec::new();
            for (ps, pe) in wasmshim_kernel::space::present_runs(&*mm.mem, s, e) {
                holes.push((at, ps));
                at = pe;
            }
            holes.push((at, e));
            for (hs, he) in holes.into_iter().filter(|(s, e)| s < e) {
                let zeros = vec![0u8; ((he - hs) / PAGE_SIZE) as usize];
                mm.mem
                    .write(vec + (hs - addr) / PAGE_SIZE, &zeros)
                    .map_err(|_| Errno::EFAULT)?;
            }
        }
        if mapped < end {
            return Err(Errno::ENOMEM);
        }
        Ok(0)
    }

    pub(super) fn sys_madvise(&mut self, tid: Tid, addr: u64, len: u64, advice: u64) -> SysResult {
        // madvise(2), EINVAL "advice is not valid" (mm/madvise.c, `madvise_behavior_valid`,
        // checked first): MADV_NORMAL to MADV_DONTNEED (0-4), MADV_FREE to MADV_COLLAPSE
        // (8-25) and MADV_HWPOISON to MADV_GUARD_REMOVE (100-103). The ones not handled below
        // are hints with no effect here.
        if !matches!(advice, 0..=4 | 8..=25 | 100..=103) {
            return Err(Errno::EINVAL);
        }
        if addr & PAGE_MASK != 0 {
            return Err(Errno::EINVAL);
        }
        let end = addr.checked_add(page_up(len)).ok_or(Errno::EINVAL)?;
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        if !mm.covered(addr, end) {
            return Err(Errno::ENOMEM);
        }
        let pieces: Vec<_> = mm
            .vmas()
            .filter(|v| v.end > addr && v.start < end)
            .cloned()
            .collect();
        match advice {
            madvise::MADV_DONTNEED | madvise::MADV_FREE => {
                self.zap(&mut mm, addr, end, advice == madvise::MADV_DONTNEED)?;
            }
            madvise::MADV_REMOVE => {
                // Punches a hole in the objects of shared, writable mappings.
                if pieces
                    .iter()
                    .any(|v| !matches!(v.kind, VmaKind::Shared { .. }))
                {
                    return Err(Errno::EINVAL);
                }
                if pieces.iter().any(|v| !v.perms.write()) {
                    return Err(Errno::EACCES);
                }
                let zeros = vec![0u8; PAGE_SIZE as usize];
                for v in pieces {
                    let VmaKind::Shared { obj, offset, .. } = &v.kind else {
                        continue;
                    };
                    let mut at = v.start.max(addr);
                    while at < v.end.min(end) {
                        obj.pages
                            .write(offset + (at - v.start), &zeros)
                            .map_err(|_| Errno::EIO)?;
                        at += PAGE_SIZE;
                    }
                }
            }
            _ => {}
        }
        Ok(0)
    }

    /// `msync`: shared mappings are their objects, so there is nothing to write back; only
    /// the arguments are checked.
    pub(super) fn sys_msync(
        &mut self,
        tid: Tid,
        addr: u64,
        len: u64,
        flags: u64,
        _host: &mut dyn Host,
    ) -> SysResult {
        if addr & PAGE_MASK != 0
            || flags & !(msync::MS_ASYNC | msync::MS_INVALIDATE | msync::MS_SYNC) != 0
            || flags & (msync::MS_ASYNC | msync::MS_SYNC) == msync::MS_ASYNC | msync::MS_SYNC
        {
            return Err(Errno::EINVAL);
        }
        let end = addr.checked_add(page_up(len)).ok_or(Errno::ENOMEM)?;
        if !self.mm(tid).borrow().covered(addr, end) {
            return Err(Errno::ENOMEM);
        }
        Ok(0)
    }
}
