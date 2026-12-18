//! A DRM/KMS display, behind the `drm` feature: `wasmshim-linux-drm`'s device as
//! `/dev/dri/card0` and `/dev/dri/renderD128`, dma-buf descriptors, sync files and a DMA-BUF
//! heap (`/dev/dma_heap/system`).
//!
//! **Embedder surface, unstable**, as the framebuffers' ([`crate::devices`]).
//!
//! * [`Kernel::attach_drm`] plugs in the display with its mode. Its pictures come out as
//!   [`FbFrame`]s through [`Kernel::take_frames`], like a framebuffer's: at each vblank where a
//!   commit (or `DIRTYFB`) changes what is shown, the rows that changed. `index` is the
//!   display's number among the displays attached.
//! * The device's buffers are memory objects: a dumb buffer, a heap's allocation and a dma-buf
//!   descriptor of either are the same object, and every mapping of it shares its bytes. A
//!   buffer lives while the device names it (a handle, a framebuffer, the display), a
//!   descriptor holds it or a mapping shows it. A buffer's pages exist as they are written, as
//!   anonymous shared memory's do: what bounds guest memory bounds them.
//! * dma-buf descriptors: `mmap`, `lseek` to the end for the size (`dma_buf_llseek`),
//!   `DMA_BUF_IOCTL_SYNC` and `DMA_BUF_SET_NAME` (accepted, the name not kept).
//! * Sync files (out-fences): signalled at their vblank; `poll` reads them, and
//!   `SYNC_IOC_FILE_INFO` and `SYNC_IOC_MERGE` are taken.
//! * The heap: `DMA_HEAP_IOCTL_ALLOC` makes a buffer and gives its dma-buf descriptor.
//! * A checkpoint keeps the display: its device's state, buffers, dma-bufs and sync files
//!   (`docs/design/checkpoints.md`).
//!
//! A blocking commit waits for its vblank with signals held off (Linux waits for it
//! uninterruptibly); `WAIT_VBLANK`'s wait ends `EINTR` at a signal, whatever `SA_RESTART`
//! says, and the device hears of it ([`Drm::wait_ended`]).

use std::collections::BTreeMap;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::open;
use wasmshim_linux_drm::{BufId, Caller, Drm, Env, Fault, Mode, OnSignal, Outcome, View};

use crate::devices::{FbFrame, FbMode};
use crate::fd::{FileKind, FileRef, open_file};
use crate::kernel::{Kernel, LinuxKey, Tid, WaitKey};
use crate::objects::{EPOLLIN, EPOLLRDNORM};
use crate::shm::MemRef;
use crate::syscall::SysResult;
use crate::uaccess::{read_bytes, write_bytes};
use crate::vfs::{Device, Ino};

/// DRM's major number (`DRM_MAJOR`).
pub(crate) const MAJOR: u32 = 226;
/// The render node's minor number (`renderD128`).
pub(crate) const RENDER_MINOR: u32 = 128;
/// The DMA-BUF heaps' major number: Linux allocates it at boot; this is a fixed stand-in.
pub(crate) const HEAP_MAJOR: u32 = 242;
/// The largest heap allocation: Linux refuses one past the machine's memory (`ENOMEM`); this
/// stands in for that.
const HEAP_MAX: u64 = 1 << 32;
const PAGE: u64 = 4096;

/// The attached display: the device, its buffers' objects and the picture last shown.
pub(crate) struct Display {
    pub(crate) drm: Drm,
    /// Its number among the displays ([`FbFrame::index`]).
    pub(crate) index: u32,
    pub(crate) mode: FbMode,
    /// The memory objects of the buffers the device holds.
    pub(crate) bufs: BTreeMap<BufId, MemRef>,
    /// The picture shown (XRGB8888, rows without padding).
    pub(crate) shown: Vec<u8>,
}

/// The calling thread's memory and descriptors, as the device sees them.
struct DEnv<'k> {
    k: &'k mut Kernel,
    tid: Tid,
    bufs: &'k mut BTreeMap<BufId, MemRef>,
}

impl Env for DEnv<'_> {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        let mm = self.k.mm(self.tid);
        let mut mm = mm.borrow_mut();
        let got = read_bytes(mm.mem.as_mut(), addr, buf.len()).map_err(|_| Fault)?;
        buf.copy_from_slice(&got);
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        let mm = self.k.mm(self.tid);
        let mut mm = mm.borrow_mut();
        write_bytes(mm.mem.as_mut(), addr, data).map_err(|_| Fault)
    }

    fn new_buffer(&mut self, size: u64) -> Result<BufId, Errno> {
        let mem = self.k.new_buffer_object(size)?;
        let id = mem.id;
        self.bufs.insert(id, mem);
        Ok(id)
    }

    fn export(&mut self, buf: BufId, flags: u32) -> Result<i32, Errno> {
        let mem = self.bufs.get(&buf).ok_or(Errno::ENOENT)?.clone();
        let fd = self.k.install_dmabuf(self.tid, mem, u64::from(flags))?;
        Ok(fd)
    }

    fn import(&mut self, fd: i32) -> Result<(BufId, u64), Errno> {
        let file = self.k.fds(self.tid).borrow().get(fd)?;
        let FileKind::DmaBuf(ref mem) = file.borrow().kind else {
            return Err(Errno::EINVAL);
        };
        self.bufs.insert(mem.id, mem.clone());
        Ok((mem.id, mem.size.unwrap_or(0)))
    }

    fn new_fence(&mut self, at: u64) -> Result<i32, Errno> {
        self.k.install_sync_file(self.tid, at)
    }

    fn fence(&mut self, fd: i32) -> Result<u64, Errno> {
        let file = self.k.fds(self.tid).borrow().get(fd)?;
        match file.borrow().kind {
            FileKind::SyncFile { at, .. } => Ok(at),
            _ => Err(Errno::EINVAL),
        }
    }

    fn close(&mut self, fd: i32) {
        let slot = self.k.fds(self.tid).borrow_mut().remove(fd);
        if let Ok(slot) = slot {
            self.k.release_file(&slot.file);
        }
    }
}

/// `struct sync_file_info`, `struct sync_fence_info`, `struct sync_merge_data` and
/// `struct dma_heap_allocation_data` sizes, and the requests on dma-bufs and sync files
/// (`linux/sync_file.h`, `linux/dma-buf.h`, `linux/dma-heap.h`).
mod nr {
    pub const SYNC_FILE_INFO_SIZE: usize = 56;
    pub const SYNC_FENCE_INFO_SIZE: usize = 80;
    pub const SYNC_MERGE_SIZE: usize = 48;
    /// `_IOWR('>', 3, struct sync_merge_data)`.
    pub const SYNC_IOC_MERGE: u64 = 0xc030_3e03;
    /// `_IOWR('>', 4, struct sync_file_info)`.
    pub const SYNC_IOC_FILE_INFO: u64 = 0xc038_3e04;
    /// `_IOW('b', 0, struct dma_buf_sync)`.
    pub const DMA_BUF_IOCTL_SYNC: u64 = 0x4008_6200;
    /// `_IOW('b', 1, const char *)` and the 32-bit form `_IOW('b', 1, u32)`.
    pub const DMA_BUF_SET_NAME_B: u64 = 0x4008_6201;
    pub const DMA_BUF_SET_NAME_A: u64 = 0x4004_6201;
    /// `DMA_BUF_SYNC_RW` and every valid flag.
    pub const DMA_BUF_SYNC_RW: u64 = 3;
    pub const DMA_BUF_SYNC_VALID: u64 = 7;
    /// `DMA_BUF_NAME_LEN`.
    pub const DMA_BUF_NAME_LEN: usize = 32;
}

/// What a sync file names its fence: the CRTC's timeline as vkms has it.
const FENCE_DRIVER: &[u8] = b"vkms";
const FENCE_TIMELINE: &[u8] = b"CRTC:32-crtc-0";

impl Kernel {
    /// Plugs in a DRM/KMS display showing `mode`: `/dev/dri/card0`, `/dev/dri/renderD128` and
    /// `/dev/dma_heap/system`, root's and mode 0600 as devtmpfs makes them (the drivers name
    /// their nodes and set no mode), with their directories in `/sys` and an `add` uevent each;
    /// its vblanks count from `now`. Returns its display number.
    /// `EBUSY` for a second one; `EINVAL` for a mode a framebuffer could not have.
    pub fn attach_drm(&mut self, mode: FbMode, now: u64) -> Result<u32, Errno> {
        if self.drm.is_some() {
            return Err(Errno::EBUSY);
        }
        if mode.width == 0 || mode.height == 0 || mode.width > 8192 || mode.height > 8192 {
            return Err(Errno::EINVAL);
        }
        let index = self.displays();
        self.vfs.add_device(b"dri/card0", Device::DrmCard, 0o600);
        self.vfs
            .add_device(b"dri/renderD128", Device::DrmRender, 0o600);
        self.vfs
            .add_device(b"dma_heap/system", Device::DmaHeap, 0o600);
        let drm = Drm::new(
            Mode {
                width: mode.width,
                height: mode.height,
                refresh_num: mode.refresh_num,
                refresh_den: mode.refresh_den,
            },
            now,
        );
        let bytes = mode.width as usize * mode.height as usize * 4;
        self.drm = Some(Display {
            drm,
            index,
            mode,
            bufs: BTreeMap::new(),
            shown: vec![0; bytes],
        });
        self.display_uevents();
        Ok(index)
    }

    /// The attached display's number, if one is attached: after a restore, the display the
    /// checkpoint held.
    pub fn drm_display(&self) -> Option<u32> {
        self.drm.as_ref().map(|d| d.index)
    }

    /// The device a DRM or heap device number names, if the display is attached.
    pub(crate) fn drm_char_device(&self, major: u32, minor: u32) -> Option<Device> {
        self.drm.as_ref()?;
        match (major, minor) {
            (MAJOR, 0) => Some(Device::DrmCard),
            (MAJOR, RENDER_MINOR) => Some(Device::DrmRender),
            (HEAP_MAJOR, 0) => Some(Device::DmaHeap),
            _ => None,
        }
    }

    /// Runs `f` with the display taken out of its place and the caller's environment; puts it
    /// back and lets go of the buffers the device no longer holds.
    fn with_display<R>(
        &mut self,
        tid: Tid,
        f: impl FnOnce(&mut Drm, &mut DEnv<'_>) -> R,
    ) -> Result<R, Errno> {
        let mut d = self.drm.take().ok_or(Errno::ENODEV)?;
        let mut bufs = std::mem::take(&mut d.bufs);
        let r = {
            let mut env = DEnv {
                k: self,
                tid,
                bufs: &mut bufs,
            };
            f(&mut d.drm, &mut env)
        };
        d.bufs = bufs;
        self.drm = Some(d);
        self.drm_settle();
        Ok(r)
    }

    /// After the device changed: forgets the buffers it let go of, and ends the `WAIT_VBLANK`s
    /// of a CRTC turned off.
    fn drm_settle(&mut self) {
        let Some(d) = self.drm.as_mut() else {
            return;
        };
        for buf in d.drm.take_forgotten() {
            d.bufs.remove(&buf);
        }
        if d.drm.take_vblank_wake() {
            self.wake(WaitKey::Personal(LinuxKey::DrmVblank), usize::MAX, u32::MAX);
        }
    }

    /// `open` of the card (`render`: the render node): a new file of the device.
    pub(crate) fn drm_open(&mut self, render: bool, ino: Ino) -> Result<FileKind, Errno> {
        let id = self.new_object_id();
        let node = if render {
            wasmshim_linux_drm::Node::Render
        } else {
            wasmshim_linux_drm::Node::Primary
        };
        self.drm.as_mut().ok_or(Errno::ENODEV)?.drm.open(id, node)?;
        Ok(FileKind::Drm { id, ino })
    }

    /// An ioctl of an open card or render node.
    pub(crate) fn drm_ioctl(&mut self, tid: Tid, id: u64, req: u64, arg: u64) -> SysResult {
        let cmd = u32::try_from(req).map_err(|_| Errno::EINVAL)?;
        let caller = Caller {
            file: id,
            tid,
            pc: self.core.current_pc,
            may_admin: self.drm_may_admin(tid, cmd),
            now: self.core.slice_now,
        };
        // What is due is shown first: a commit then sees the vblanks that passed.
        self.expire_drm(caller.now);
        let queued = |k: &Self| {
            k.drm
                .as_ref()
                .map_or(0, |d| d.drm.events_generation(id, u64::MAX))
        };
        let before = queued(self);
        let r = self.with_display(tid, |d, env| d.ioctl(&caller, cmd, arg, env))?;
        // An event was queued: pollers and readers look again.
        if queued(self) != before {
            self.object_changed(id);
            self.wake(WaitKey::AnyIo, usize::MAX, u32::MAX);
        }
        match r? {
            Outcome::Done(v) => Ok(v),
            // The commit is made: the call returns 0 at its vblank, never run again, and a
            // signal waits (`interrupt`). Nothing of the thread runs in between, so the
            // device's note of the call is not needed.
            Outcome::Block {
                until,
                signal: OnSignal::Wait,
            } => {
                if let Some(d) = self.drm.as_mut() {
                    d.drm.wait_ended(tid);
                }
                Err(self.wait_for(WaitKey::Personal(LinuxKey::DrmCommit), Some(until), Some(0)))
            }
            Outcome::Block {
                until,
                signal: OnSignal::Interrupt,
            } => Err(self.wait_for(WaitKey::Personal(LinuxKey::DrmVblank), Some(until), None)),
        }
    }

    /// `/proc/<pid>/fd/<n>` of an open card or render node: a new file of the device
    /// opened through `ino`.
    pub(crate) fn drm_reopen(&mut self, ino: Ino) -> Result<FileKind, Errno> {
        if !self.vfs.exists(ino) {
            return Err(Errno::ENOENT);
        }
        let render = match self.vfs.inode(ino).node {
            crate::vfs::Node::Device(Device::DrmRender) => true,
            crate::vfs::Node::Device(Device::DrmCard) => false,
            _ => return Err(Errno::ENXIO),
        };
        let kind = self.drm_open(render, ino)?;
        self.vfs.retain(ino);
        Ok(kind)
    }

    /// Whether `tid` may take or drop the master without having held it (`drm_master_check_perm`:
    /// `CAP_SYS_ADMIN`), asked for those two requests only: the one place the device asks for a
    /// capability. Linux asks only of a file that never held the master; asking a file that did
    /// changes no answer.
    fn drm_may_admin(&mut self, tid: Tid, cmd: u32) -> bool {
        let nr = cmd & 0xff;
        (nr == wasmshim_linux_drm::uapi::nr::SET_MASTER
            || nr == wasmshim_linux_drm::uapi::nr::DROP_MASTER)
            && self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN)
    }

    /// `read` of an open card: whole events (`drm_read`), waiting for one unless `nonblock`.
    pub(crate) fn drm_read(&mut self, id: u64, buf: &mut [u8], nonblock: bool) -> SysResult {
        let now = self.core.slice_now;
        let d = self.drm.as_mut().ok_or(Errno::ENODEV)?;
        match d.drm.read_events(id, now, buf.len()) {
            Ok(bytes) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len() as u64)
            }
            Err(Errno::EAGAIN) if !nonblock => {
                let (_, next) = d.drm.events_ready(id, now);
                Err(self.wait_for(WaitKey::Object(id), next, None))
            }
            Err(e) => Err(e),
        }
    }

    /// `drm_poll`: readable while an event is; the generation counts events become readable.
    pub(crate) fn drm_events(&self, id: u64, now: u64) -> (u32, u64) {
        let Some(d) = self.drm.as_ref() else {
            return (0, 0);
        };
        let (ready, _) = d.drm.events_ready(id, now);
        let ev = if ready { EPOLLIN | EPOLLRDNORM } else { 0 };
        (ev, d.drm.events_generation(id, now))
    }

    /// When an open card's first queued event becomes readable: a poll's deadline (one
    /// readable already is found by the poll itself).
    pub(crate) fn drm_deadline(&self, id: u64) -> Option<u64> {
        self.drm.as_ref()?.drm.events_ready(id, 0).1
    }

    /// The last reference to an open card or render node is gone.
    pub(crate) fn drm_release(&mut self, id: u64, ino: Ino) {
        let now = self.core.slice_now;
        if let Some(d) = self.drm.as_mut() {
            d.drm.release(id, now);
        }
        self.drm_settle();
        self.vfs.release(ino);
        self.reap_dirs();
    }

    /// A wait of `tid` on `key` ended by a signal or by the thread's end: the device hears so.
    pub(crate) fn drm_wait_ended(&mut self, key: WaitKey, tid: Tid) {
        if matches!(
            key,
            WaitKey::Personal(LinuxKey::DrmCommit | LinuxKey::DrmVblank)
        ) && let Some(d) = self.drm.as_mut()
        {
            d.drm.wait_ended(tid);
        }
    }

    /// The memory object `mmap` of an open card at `offset` for `len` bytes maps, and the
    /// offset in it (`drm_gem_mmap`).
    pub(crate) fn drm_map(&self, id: u64, offset: u64, len: u64) -> Result<(MemRef, u64), Errno> {
        let d = self.drm.as_ref().ok_or(Errno::ENODEV)?;
        let (buf, off) = d.drm.map(id, offset, len)?;
        let mem = d.bufs.get(&buf).ok_or(Errno::EINVAL)?.clone();
        Ok((mem, off))
    }

    // ---- dma-bufs, sync files, the heap ----

    /// A new dma-buf descriptor of `mem` in `tid`'s table: `flags` `O_CLOEXEC` and the access
    /// mode (`O_RDWR` or read-only).
    pub(crate) fn install_dmabuf(
        &mut self,
        tid: Tid,
        mem: MemRef,
        flags: u64,
    ) -> Result<i32, Errno> {
        let acc = if flags & open::O_ACCMODE == open::O_RDWR {
            open::O_RDWR
        } else {
            open::O_RDONLY
        };
        let file = open_file(FileKind::DmaBuf(mem), acc, b"/dmabuf:");
        self.install_new(tid, file, flags & open::O_CLOEXEC != 0)
    }

    /// A new sync file signalled at `at`, close-on-exec, in `tid`'s table.
    fn install_sync_file(&mut self, tid: Tid, at: u64) -> Result<i32, Errno> {
        let file = open_file(
            FileKind::SyncFile { at },
            open::O_RDONLY,
            b"anon_inode:sync_file",
        );
        self.install_new(tid, file, true)
    }

    fn install_new(&mut self, tid: Tid, file: FileRef, cloexec: bool) -> Result<i32, Errno> {
        match self.fds(tid).borrow_mut().insert(file.clone(), cloexec, 0) {
            Ok(fd) => Ok(fd),
            Err(e) => {
                drop(file);
                Err(e)
            }
        }
    }

    /// `dma_buf_llseek`: `SEEK_END` gives the size, `SEEK_SET` 0; nothing else, and no offset.
    pub(crate) fn dmabuf_llseek(mem: &MemRef, offset: u64, whence: u64) -> SysResult {
        use wasmshim_linux_abi::consts::seek;
        if offset != 0 {
            return Err(Errno::EINVAL);
        }
        match whence {
            seek::SEEK_END => Ok(mem.size.unwrap_or(0)),
            seek::SEEK_SET => Ok(0),
            _ => Err(Errno::EINVAL),
        }
    }

    /// An ioctl of a dma-buf descriptor.
    pub(crate) fn dmabuf_ioctl(&mut self, tid: Tid, req: u64, arg: u64) -> SysResult {
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        match req {
            nr::DMA_BUF_IOCTL_SYNC => {
                let flags = crate::uaccess::read_u64(mm.mem.as_mut(), arg)?;
                if flags & !nr::DMA_BUF_SYNC_VALID != 0 || flags & nr::DMA_BUF_SYNC_RW == 0 {
                    return Err(Errno::EINVAL);
                }
                Ok(0)
            }
            nr::DMA_BUF_SET_NAME_A | nr::DMA_BUF_SET_NAME_B => {
                let name =
                    crate::uaccess::read_cstr_max(mm.mem.as_ref(), arg, nr::DMA_BUF_NAME_LEN)?;
                if name.len() >= nr::DMA_BUF_NAME_LEN {
                    return Err(Errno::EINVAL);
                }
                Ok(0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    /// A sync file's `poll`: readable once signalled (at its vblank).
    pub(crate) fn sync_file_events(at: u64, now: u64) -> (u32, u64) {
        if now >= at {
            (EPOLLIN | EPOLLRDNORM, 1)
        } else {
            (0, 0)
        }
    }

    /// An ioctl of a sync file.
    pub(crate) fn sync_file_ioctl(&mut self, tid: Tid, at: u64, req: u64, arg: u64) -> SysResult {
        let now = self.core.slice_now;
        let signalled = now >= at;
        match req {
            nr::SYNC_IOC_FILE_INFO => {
                let mm = self.mm(tid);
                let mut mm = mm.borrow_mut();
                let mut info: [u8; nr::SYNC_FILE_INFO_SIZE] =
                    crate::uaccess::read_array(mm.mem.as_mut(), arg)?;
                let get =
                    |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
                let (flags, num, pad) = (get(&info, 36), get(&info, 40), get(&info, 44));
                if flags != 0 || pad != 0 {
                    return Err(Errno::EINVAL);
                }
                if num != 0 {
                    let mut f = [0u8; nr::SYNC_FENCE_INFO_SIZE];
                    f[..FENCE_TIMELINE.len()].copy_from_slice(FENCE_TIMELINE);
                    f[32..32 + FENCE_DRIVER.len()].copy_from_slice(FENCE_DRIVER);
                    f[64..68].copy_from_slice(&i32::from(signalled).to_le_bytes());
                    let stamp = if signalled { at } else { 0 };
                    f[72..80].copy_from_slice(&stamp.to_le_bytes());
                    let ptr = u64::from_le_bytes(info[48..56].try_into().unwrap_or([0; 8]));
                    write_bytes(mm.mem.as_mut(), ptr, &f)?;
                }
                info[40..44].copy_from_slice(&1u32.to_le_bytes());
                let mut name = [0u8; 32];
                let n = format!(
                    "{}-{}",
                    String::from_utf8_lossy(FENCE_DRIVER),
                    String::from_utf8_lossy(FENCE_TIMELINE)
                );
                name[..n.len().min(31)].copy_from_slice(&n.as_bytes()[..n.len().min(31)]);
                info[..32].copy_from_slice(&name);
                info[32..36].copy_from_slice(&i32::from(signalled).to_le_bytes());
                write_bytes(mm.mem.as_mut(), arg, &info)?;
                Ok(0)
            }
            nr::SYNC_IOC_MERGE => {
                let data: [u8; nr::SYNC_MERGE_SIZE] = {
                    let mm = self.mm(tid);
                    let mut mm = mm.borrow_mut();
                    crate::uaccess::read_array(mm.mem.as_mut(), arg)?
                };
                let get =
                    |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
                if get(40) != 0 || get(44) != 0 {
                    return Err(Errno::EINVAL);
                }
                let other = self
                    .fds(tid)
                    .borrow()
                    .get(get(32) as i32)
                    .map_err(|_| Errno::ENOENT)?;
                let FileKind::SyncFile { at: at2, .. } = other.borrow().kind else {
                    return Err(Errno::ENOENT);
                };
                let fd = self.install_sync_file(tid, at.max(at2))?;
                let mm = self.mm(tid);
                let w =
                    crate::uaccess::write_u32(mm.borrow_mut().mem.as_mut(), arg + 36, fd as u32);
                if let Err(e) = w {
                    if let Ok(slot) = self.fds(tid).borrow_mut().remove(fd) {
                        drop(slot);
                    }
                    return Err(e);
                }
                Ok(0)
            }
            _ => Err(Errno::ENOTTY),
        }
    }

    /// `DMA_HEAP_IOCTL_ALLOC` on `/dev/dma_heap/system`: a zeroed buffer of the length rounded
    /// up to pages, as a dma-buf descriptor with `fd_flags`.
    pub(crate) fn heap_ioctl(&mut self, tid: Tid, req: u64, arg: u64) -> SysResult {
        if req != u64::from(wasmshim_linux_drm::uapi::DMA_HEAP_IOCTL_ALLOC) {
            return Err(Errno::ENOTTY);
        }
        let mut data: [u8; wasmshim_linux_drm::uapi::HEAP_ALLOC_SIZE] = {
            let mm = self.mm(tid);
            let mut mm = mm.borrow_mut();
            crate::uaccess::read_array(mm.mem.as_mut(), arg)?
        };
        let len = u64::from_le_bytes(data[0..8].try_into().unwrap_or([0; 8]));
        let fd_in = u32::from_le_bytes(data[8..12].try_into().unwrap_or([0; 4]));
        let fd_flags = u32::from_le_bytes(data[12..16].try_into().unwrap_or([0; 4]));
        let heap_flags = u64::from_le_bytes(data[16..24].try_into().unwrap_or([0; 8]));
        let valid = wasmshim_linux_drm::uapi::O_ACCMODE | wasmshim_linux_drm::uapi::O_CLOEXEC;
        if fd_in != 0 || fd_flags & !valid != 0 || heap_flags != 0 {
            return Err(Errno::EINVAL);
        }
        let len = len.checked_add(PAGE - 1).ok_or(Errno::EINVAL)? & !(PAGE - 1);
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        if len > HEAP_MAX {
            return Err(Errno::ENOMEM);
        }
        let mem = self.new_buffer_object(len)?;
        let fd = self.install_dmabuf(tid, mem, u64::from(fd_flags))?;
        data[8..12].copy_from_slice(&(fd as u32).to_le_bytes());
        let mm = self.mm(tid);
        if let Err(e) = write_bytes(mm.borrow_mut().mem.as_mut(), arg, &data) {
            if let Ok(slot) = self.fds(tid).borrow_mut().remove(fd) {
                drop(slot);
            }
            return Err(e);
        }
        Ok(0)
    }

    // ---- frames ----

    /// The display's next vblank that shows something new (a kernel deadline), if any.
    pub(crate) fn next_drm(&self) -> Option<u64> {
        self.drm.as_ref()?.drm.next_deadline()
    }

    /// Takes the frames of the vblanks due at `now`: for each, the rows that changed.
    pub(crate) fn expire_drm(&mut self, now: u64) {
        let Some(d) = self.drm.as_mut() else {
            return;
        };
        let scanouts = d.drm.expire(now);
        if scanouts.is_empty() {
            return;
        }
        let mut frames = Vec::new();
        for s in scanouts {
            let picture = picture(d, s.view);
            let row = d.mode.width as usize * 4;
            let rows = d.mode.height as usize;
            let same =
                |y: usize| picture[y * row..(y + 1) * row] == d.shown[y * row..(y + 1) * row];
            let Some(first) = (0..rows).find(|&y| !same(y)) else {
                continue;
            };
            let last = (0..rows).rev().find(|&y| !same(y)).unwrap_or(first);
            let span = first * row..(last + 1) * row;
            frames.push(FbFrame {
                index: d.index,
                at: s.at,
                vblank: s.vblank,
                y: first as u32,
                height: (last + 1 - first) as u32,
                pixels: picture[span].to_vec(),
            });
            d.shown = picture;
        }
        self.fb_frames.extend(frames);
        self.drm_settle();
    }

    /// The display's whole picture now, for [`Kernel::fb_screens`]: `None` while it shows
    /// nothing.
    pub(crate) fn drm_screen(&self, now: u64) -> Option<FbFrame> {
        let d = self.drm.as_ref()?;
        d.drm.showing()?;
        Some(FbFrame {
            index: d.index,
            at: now,
            vblank: 0,
            y: 0,
            height: d.mode.height,
            pixels: d.shown.clone(),
        })
    }
}

/// What `view` shows, whole, as XRGB8888 rows without padding (black for nothing, and where
/// its buffer cannot be read).
fn picture(d: &Display, view: Option<View>) -> Vec<u8> {
    let (w, h) = (d.mode.width as usize, d.mode.height as usize);
    let mut out = vec![0u8; w * h * 4];
    let Some(v) = view else {
        return out;
    };
    let Some(mem) = d.bufs.get(&v.buf) else {
        return out;
    };
    let mut src = vec![0u8; w * 4];
    for y in 0..h {
        let at = u64::from(v.offset)
            + (u64::from(v.y) + y as u64) * u64::from(v.pitch)
            + u64::from(v.x) * 4;
        if mem.pages.read(at, &mut src).is_err() {
            continue;
        }
        wasmshim_linux_drm::convert_row(v.format, &src, &mut out[y * w * 4..(y + 1) * w * 4]);
    }
    out
}
