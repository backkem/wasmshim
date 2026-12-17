//! A DRM/KMS display device as a state machine: Linux's DRM core (drm(7), drm-kms(7),
//! drm-memory(7)) with one virtual output, as the `vkms` driver offers it, behind the ioctls of
//! its primary node (`/dev/dri/card0`) and render node (`/dev/dri/renderD128`).
//!
//! The kernel that embeds it owns everything else: the device files, memory, descriptors,
//! blocking and waking. Each call gets the caller ([`Caller`]) and an [`Env`] through which it
//! reads and writes the caller's memory, makes buffers (memory objects the kernel owns, named
//! here by a [`BufId`]), exports and imports them as dma-buf descriptors, and makes out-fences.
//! Nothing here blocks: a call that waits says until when ([`Outcome::Block`]) and is run again
//! then; see [`Drm::ioctl`] for how a call that runs again knows it was made.
//!
//! What a process hands in is untrusted: every count, size, offset and address is checked, and
//! no input panics or overflows.
//!
//! # What is modelled
//!
//! * One display: a CRTC, a virtual encoder, a connector `Virtual-1` (connected, one mode, the
//!   display's) and a primary plane that scans out `XR24`, `AR24`, `XB24` and `AB24`.
//! * Objects and properties (`GETRESOURCES`, `GETCRTC`, `GETENCODER`, `GETCONNECTOR`,
//!   `GETPLANERESOURCES`, `GETPLANE`, `OBJ_GETPROPERTIES`, `GETPROPERTY`), property blobs.
//! * Atomic commits (`MODE_ATOMIC`): checked whole, applied at once to the state the properties
//!   read, shown at the next vertical blank, with out-fences, in-fences and page-flip events.
//! * The legacy `SETCRTC` and `PAGE_FLIP`, made atomic commits of the same state as Linux's atomic
//!   helpers make them, and `DIRTYFB`.
//! * Dumb buffers, framebuffers, GEM handles per open file, PRIME export and import.
//! * The master, client capabilities, the driver's identity (`vkms`) and its capabilities.
//! * Vertical blanks on the embedder's clock: vblank `k` falls at
//!   `t0 + ceil(k * den * 1e9 / num)` ns. Nothing ticks: the device asks for a deadline only
//!   while something waits on it ([`Drm::next_deadline`]).
//!
//! # Where it is not Linux's
//!
//! * The plane must cover the display exactly, unscaled (vkms can position it).
//! * A render node takes the dumb-buffer requests too, which the programs run here use there.
//!   The kernel's DRM uapi documentation allows no modesetting request on a render node and
//!   names only PRIME among its buffer requests: this is a difference by that documentation.
//! * Bounds of its own where Linux has only memory: handles, framebuffers, blobs and blob bytes
//!   per file, and the objects and property assignments of one commit.
//! * Writes into the shown buffer appear at the next commit or `DIRTYFB`, not at every vblank.
//! * `DIRTYFB` answers 0 and has the shown framebuffer taken again at the next vblank. vkms has
//!   no dirty hook, so Linux answers it `ENOSYS` there (from knowledge, unchecked).
//!
//! # From knowledge of Linux, unchecked against it
//!
//! What these refuse and when is as far as it is known here, not compared with a kernel:
//! `TEST_ONLY` with `PAGE_FLIP_EVENT` (`EINVAL`); `PAGE_FLIP_EVENT` on a commit with no CRTC in
//! it, or of a CRTC off before and after (`EINVAL`); a non-blocking commit while one is to be
//! shown (`EBUSY`); `WAIT_VBLANK` with the CRTC off (`EINVAL`), giving up after 3 s (`EBUSY`) and
//! ended with success by the CRTC turned off; a blocking commit's wait not interrupted by a
//! signal; 4096 bytes of events a file (`ENOMEM`). `SETCRTC`: coordinates past 16 bits (`ERANGE`),
//! a mode without connectors or connectors without a mode or framebuffer (`EINVAL`), `-1` for
//! the framebuffer shown; its commit blocks. `PAGE_FLIP`: asynchronous and targeted flips
//! (`EINVAL`), a CRTC showing nothing (`EBUSY`), another format (`EINVAL`). `DIRTYFB`: clips
//! and their pointer both or neither, pairs with `ANNOTATE_COPY`, at most 256 (`EINVAL`).

mod atomic;
mod kms;
mod legacy;
#[cfg(test)]
mod tests;
pub mod uapi;
mod vblank;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use wasmshim_linux_abi::Errno;

use uapi::{Request, nr, size};

/// An open file of the device: the embedder's name for it.
pub type FileId = u64;
/// A buffer: the embedder's name for the memory object behind it.
pub type BufId = u64;

/// The display's mode, fixed when it is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mode {
    /// Pixels a row.
    pub width: u32,
    /// Rows.
    pub height: u32,
    /// Refresh rate as a ratio (Hz = num / den).
    pub refresh_num: u32,
    /// See `refresh_num`.
    pub refresh_den: u32,
}

/// Which node a file was opened through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Node {
    /// `card0`: modesetting, the master.
    Primary,
    /// `renderD128`: buffers only.
    Render,
}

/// An address of the caller's that cannot be read or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault;

/// The caller's memory and descriptors, and the buffers and fences the kernel makes.
pub trait Env {
    /// Reads `buf.len()` bytes at `addr`.
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Fault>;
    /// Writes `data` at `addr`.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault>;
    /// A new zeroed buffer of `size` bytes (a multiple of the page size).
    fn new_buffer(&mut self, size: u64) -> Result<BufId, Errno>;
    /// A dma-buf descriptor of `buf` in the caller's table, with `flags` (`O_CLOEXEC`,
    /// `O_RDWR`).
    fn export(&mut self, buf: BufId, flags: u32) -> Result<i32, Errno>;
    /// The buffer behind dma-buf descriptor `fd`, and its size.
    fn import(&mut self, fd: i32) -> Result<(BufId, u64), Errno>;
    /// A fence descriptor (a sync file) that signals at `at`.
    fn new_fence(&mut self, at: u64) -> Result<i32, Errno>;
    /// When fence descriptor `fd` signals; `EINVAL` if it is no fence.
    fn fence(&mut self, fd: i32) -> Result<u64, Errno>;
    /// Closes descriptor `fd` again (a later step of the call failed).
    fn close(&mut self, fd: i32);
}

/// Who calls, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The open file.
    pub file: FileId,
    /// The calling thread.
    pub tid: u32,
    /// Where the call was made: a call run again comes from the same place.
    pub pc: u64,
    /// Whether the caller may take the master without having held it (Linux: `CAP_SYS_ADMIN`).
    pub may_admin: bool,
    /// The time now (ns).
    pub now: u64,
}

/// What a call came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It returned this value.
    Done(u64),
    /// It waits until `until` and then runs again; a signal does as `signal` says.
    Block {
        /// When to run it again.
        until: u64,
        /// What a signal that arrives in the wait does.
        signal: OnSignal,
    },
}

/// What a signal that arrives while a call waits does to the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnSignal {
    /// The signal waits until the call is over (at most a frame); a fatal one still ends the
    /// thread. A blocking commit: Linux waits for it uninterruptibly. The call runs again at
    /// `until` and only waits: the commit is made.
    Wait,
    /// The call fails `EINTR`, whatever `SA_RESTART` says. `WAIT_VBLANK`: libdrm calls it
    /// again with the request the first call wrote back.
    Interrupt,
}

/// What the display shows from one vblank on: a framebuffer's region, or nothing (black).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    /// The buffer.
    pub buf: BufId,
    /// Its pixel format ([`uapi::format`]).
    pub format: u32,
    /// Bytes a row.
    pub pitch: u32,
    /// Byte offset of the framebuffer in the buffer.
    pub offset: u32,
    /// The region's first column and row in the framebuffer.
    pub x: u32,
    /// See `x`.
    pub y: u32,
}

/// A vblank at which what is shown is taken: by a commit made before it, or by `DIRTYFB`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scanout {
    /// The vblank's time.
    pub at: u64,
    /// Its number.
    pub vblank: u64,
    /// What is shown (`None`: black).
    pub view: Option<View>,
}

/// Converts one row of `format` pixels to XRGB8888 (B, G, R, X in memory). `dst` and `src` are
/// whole pixels; the shorter decides.
pub fn convert_row(format: u32, src: &[u8], dst: &mut [u8]) {
    let swap = matches!(format, uapi::format::XBGR8888 | uapi::format::ABGR8888);
    let (dst, _) = dst.as_chunks_mut::<4>();
    let (src, _) = src.as_chunks::<4>();
    for (d, s) in dst.iter_mut().zip(src) {
        *d = if swap { [s[2], s[1], s[0], s[3]] } else { *s };
    }
}

/// Handles one file may hold (Linux: memory only). Past it, `ENOMEM`.
pub const MAX_HANDLES: usize = 1 << 16;
/// Framebuffers one file may hold (Linux: memory only). Past it, `ENOMEM`.
pub const MAX_FBS: usize = 4096;
/// Bytes of property blobs one file may hold (Linux: memory only). Past it, `ENOMEM`.
pub const MAX_BLOB_BYTES: usize = 1 << 20;
/// Property blobs one file may hold (Linux: memory only). Past it, `ENOMEM`.
pub const MAX_BLOBS: usize = 4096;
/// Bytes of events a file may have queued (Linux: `event_space`, 4096). Past it, `ENOMEM`.
pub const EVENT_SPACE: u32 = 4096;
/// Property assignments in one commit (Linux: none). Past it, `EINVAL`.
pub const MAX_ASSIGNMENTS: usize = 1 << 16;
/// The largest framebuffer side (vkms's mode configuration).
pub const MAX_SIDE: u32 = 8192;
/// The first fake offset `MAP_DUMB` gives (Linux's `DRM_FILE_PAGE_OFFSET_START` in bytes).
const MAP_BASE: u64 = 0x1_0000_0000;
const PAGE: u64 = 4096;

/// A buffer the device knows: made by `CREATE_DUMB` or imported.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Buffer {
    size: u64,
    /// Its fake offset for `mmap` of the device, once `MAP_DUMB` gave one.
    map: Option<u64>,
    /// The handles (of every file) and framebuffers that name it. At 0, and on the display no
    /// more, the device lets it go.
    uses: u32,
}

/// A framebuffer (`ADDFB`, `ADDFB2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fb {
    owner: FileId,
    buf: BufId,
    width: u32,
    height: u32,
    format: u32,
    pitch: u32,
    offset: u32,
}

/// A property blob (`CREATEPROPBLOB`). `owner` is `None` once destroyed while the state still
/// names it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Blob {
    owner: Option<FileId>,
    data: Vec<u8>,
}

/// An event queued for a file: readable from `at` on.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Event {
    at: u64,
    bytes: [u8; size::EVENT_VBLANK],
}

/// An open file (`struct drm_file`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct File {
    node: Node,
    handles: BTreeMap<u32, BufId>,
    /// `handles` the other way round: a buffer has one handle in a file (PRIME's rule).
    by_buf: BTreeMap<BufId, u32>,
    next_handle: u32,
    /// Its framebuffers.
    fbs: BTreeSet<u32>,
    /// Its blobs, and their bytes.
    blobs: BTreeSet<u32>,
    blob_bytes: usize,
    stereo: bool,
    universal_planes: bool,
    atomic: bool,
    aspect_ratio: bool,
    writeback: bool,
    was_master: bool,
    events: VecDeque<Event>,
    event_space: u32,
    /// Events read so far (with those readable now: the poll generation).
    events_read: u64,
}

impl File {
    fn new(node: Node) -> Self {
        Self {
            node,
            handles: BTreeMap::new(),
            by_buf: BTreeMap::new(),
            next_handle: 1,
            fbs: BTreeSet::new(),
            blobs: BTreeSet::new(),
            blob_bytes: 0,
            stereo: false,
            universal_planes: false,
            atomic: false,
            aspect_ratio: false,
            writeback: false,
            was_master: false,
            events: VecDeque::new(),
            event_space: EVENT_SPACE,
            events_read: 0,
        }
    }

    /// A new handle of `buf` in this file (the caller counts the use).
    fn new_handle(&mut self, buf: BufId) -> Result<u32, Errno> {
        if self.handles.len() >= MAX_HANDLES {
            return Err(Errno::ENOMEM);
        }
        // The next free handle from the last one given, as an idr's cyclic allocation would.
        let mut h = self.next_handle.max(1);
        while self.handles.contains_key(&h) {
            h = h.checked_add(1).unwrap_or(1);
        }
        self.handles.insert(h, buf);
        self.by_buf.insert(buf, h);
        self.next_handle = h.checked_add(1).unwrap_or(1);
        Ok(h)
    }
}

/// The modesetting state: what the properties read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    active: bool,
    /// `MODE_ID`: a blob's id, or 0.
    mode_blob: u32,
    /// The connector's `CRTC_ID`.
    conn_crtc: u32,
    plane_fb: u32,
    plane_crtc: u32,
    crtc_x: i32,
    crtc_y: i32,
    crtc_w: u32,
    crtc_h: u32,
    src_x: u32,
    src_y: u32,
    src_w: u32,
    src_h: u32,
}

impl State {
    const OFF: Self = Self {
        active: false,
        mode_blob: 0,
        conn_crtc: 0,
        plane_fb: 0,
        plane_crtc: 0,
        crtc_x: 0,
        crtc_y: 0,
        crtc_w: 0,
        crtc_h: 0,
        src_x: 0,
        src_y: 0,
        src_w: 0,
        src_h: 0,
    };
}

/// A commit made and not yet shown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Pending {
    at: u64,
    vblank: u64,
    view: Option<View>,
}

/// A thread in a call that waits, which runs the call again: what the run again must know.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Waiter {
    file: FileId,
    pc: u64,
    arg: u64,
    until: u64,
    kind: WaitKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaitKind {
    /// A blocking commit by request `nr`, made already: the run again only waits for its
    /// vblank.
    Commit { nr: u32 },
    /// `WAIT_VBLANK`: given up at `give_up` (`EBUSY`), ended by the CRTC turned off.
    Vblank { give_up: u64 },
}

/// The device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drm {
    mode: Mode,
    /// When vblank 0 was.
    t0: u64,
    files: BTreeMap<FileId, File>,
    master: Option<FileId>,
    buffers: BTreeMap<BufId, Buffer>,
    next_map: u64,
    fbs: BTreeMap<u32, Fb>,
    blobs: BTreeMap<u32, Blob>,
    /// The next id of a framebuffer or blob (one id space with the fixed objects).
    next_id: u32,
    state: State,
    /// What the display shows now.
    shown: Option<View>,
    pending: VecDeque<Pending>,
    /// A `DIRTYFB` asked the shown buffer to be taken again at this vblank time.
    dirty: Option<(u64, u64)>,
    waiters: BTreeMap<u32, Waiter>,
    /// Where `MAP_DUMB` put each buffer it gave an offset, by that offset.
    maps: BTreeMap<u64, BufId>,
    /// The CRTC was turned off: `WAIT_VBLANK`s waiting end.
    vblank_wake: bool,
    /// Buffers the device let go of since the embedder last asked.
    forgotten: Vec<BufId>,
}

impl Drm {
    /// A device showing `mode`, its vblank 0 at `t0`.
    pub fn new(mode: Mode, t0: u64) -> Self {
        Self {
            mode,
            t0,
            files: BTreeMap::new(),
            master: None,
            buffers: BTreeMap::new(),
            next_map: MAP_BASE,
            fbs: BTreeMap::new(),
            blobs: BTreeMap::new(),
            next_id: kms::FIRST_DYNAMIC_ID,
            state: State::OFF,
            shown: None,
            pending: VecDeque::new(),
            dirty: None,
            waiters: BTreeMap::new(),
            maps: BTreeMap::new(),
            vblank_wake: false,
            forgotten: Vec::new(),
        }
    }

    /// The display's mode.
    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// `open` of a node: a new file. The first file of the primary node while there is no
    /// master becomes it.
    pub fn open(&mut self, file: FileId, node: Node) -> Result<(), Errno> {
        if self.files.contains_key(&file) {
            return Err(Errno::EBUSY);
        }
        let mut f = File::new(node);
        if node == Node::Primary && self.master.is_none() {
            self.master = Some(file);
            f.was_master = true;
        }
        self.files.insert(file, f);
        Ok(())
    }

    /// The last reference to `file` is gone: its framebuffers are removed (a plane showing one
    /// is turned off), its blobs, handles and events go, and the master with it.
    pub fn release(&mut self, file: FileId, now: u64) {
        let Some(f) = self.files.remove(&file) else {
            return;
        };
        if self.master == Some(file) {
            self.master = None;
        }
        for id in &f.fbs {
            self.remove_fb(*id, now);
        }
        for buf in f.handles.values() {
            self.drop_use(*buf);
        }
        for id in &f.blobs {
            if let Some(b) = self.blobs.get_mut(id) {
                b.owner = None;
            }
            self.maybe_drop_blob(*id);
        }
        self.waiters.retain(|_, w| w.file != file);
    }

    /// Thread `tid`'s wait ended without its call coming back (a signal ended a `WAIT_VBLANK`,
    /// or the thread is gone): the call made next is a new one.
    pub fn wait_ended(&mut self, tid: u32) {
        self.waiters.remove(&tid);
    }

    /// Whether the CRTC was turned off since the last call: the threads in `WAIT_VBLANK` are to
    /// run their call again now (it ends).
    pub fn take_vblank_wake(&mut self) -> bool {
        std::mem::take(&mut self.vblank_wake)
    }

    /// The buffers the device let go of since the last call: the embedder may drop them unless
    /// it holds them otherwise (a dma-buf descriptor, a mapping).
    pub fn take_forgotten(&mut self) -> Vec<BufId> {
        std::mem::take(&mut self.forgotten)
    }

    /// Whether the device holds `buf`.
    pub fn holds(&self, buf: BufId) -> bool {
        self.buffers.contains_key(&buf)
    }

    /// The buffers the device holds, in order.
    pub fn buffers(&self) -> impl Iterator<Item = BufId> + '_ {
        self.buffers.keys().copied()
    }

    /// What the display shows now (`None`: black).
    pub fn showing(&self) -> Option<View> {
        self.shown
    }

    /// What `mmap` of the device at byte `offset` for `len` bytes by `file` maps: the buffer
    /// and the offset in it. `EINVAL` if no buffer has that range; `EACCES` if the file has no
    /// handle of it (Linux: `drm_vma_node_is_allowed`).
    pub fn map(&self, file: FileId, offset: u64, len: u64) -> Result<(BufId, u64), Errno> {
        let end = offset.checked_add(len).ok_or(Errno::EINVAL)?;
        let (&start, &id) = self
            .maps
            .range(..=offset)
            .next_back()
            .ok_or(Errno::EINVAL)?;
        let size = self.buffers.get(&id).map_or(0, |b| b.size);
        if end > start.saturating_add(size) {
            return Err(Errno::EINVAL);
        }
        let f = self.files.get(&file).ok_or(Errno::EBADF)?;
        if !f.by_buf.contains_key(&id) {
            return Err(Errno::EACCES);
        }
        Ok((id, offset - start))
    }

    /// The earliest time the device must be woken at: a commit to show, or a `DIRTYFB`. `None`
    /// while nothing waits on it.
    pub fn next_deadline(&self) -> Option<u64> {
        let p = self.pending.front().map(|p| p.at);
        let d = self.dirty.map(|(at, _)| at);
        match (p, d) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// The vblanks due at `now`: each commit shown, and the shown buffer taken again after
    /// `DIRTYFB`, oldest first.
    pub fn expire(&mut self, now: u64) -> Vec<Scanout> {
        let mut out = Vec::new();
        while let Some(p) = self.pending.front().copied() {
            if p.at > now {
                break;
            }
            self.pending.pop_front();
            let old = std::mem::replace(&mut self.shown, p.view);
            if let Some(v) = old {
                self.maybe_forget(v.buf);
            }
            out.push(Scanout {
                at: p.at,
                vblank: p.vblank,
                view: p.view,
            });
            // A taking-again due at the same vblank is this one.
            if self.dirty.is_some_and(|(at, _)| at <= p.at) {
                self.dirty = None;
            }
        }
        if let Some((at, vblank)) = self.dirty
            && at <= now
        {
            self.dirty = None;
            out.push(Scanout {
                at,
                vblank,
                view: self.shown,
            });
        }
        out
    }

    /// Whether `file` has an event to read at `now`, and else when its next one comes (a
    /// deadline for a `poll` or a blocking `read` of it).
    pub fn events_ready(&self, file: FileId, now: u64) -> (bool, Option<u64>) {
        let Some(f) = self.files.get(&file) else {
            return (false, None);
        };
        match f.events.front() {
            Some(e) if e.at <= now => (true, None),
            Some(e) => (false, Some(e.at)),
            None => (false, None),
        }
    }

    /// The events of `file` that became readable by `now`, read or not: it grows by one with
    /// each (the generation an edge-triggered `epoll` compares).
    pub fn events_generation(&self, file: FileId, now: u64) -> u64 {
        self.files.get(&file).map_or(0, |f| {
            f.events_read + f.events.iter().take_while(|e| e.at <= now).count() as u64
        })
    }

    /// `read` of `file` at `now` into `len` bytes: the whole events that fit (`drm_read`).
    /// `EAGAIN` if none is ready; nothing (a read of 0 bytes) if the first does not fit.
    pub fn read_events(&mut self, file: FileId, now: u64, len: usize) -> Result<Vec<u8>, Errno> {
        let f = self.files.get_mut(&file).ok_or(Errno::EBADF)?;
        let mut out = Vec::new();
        while let Some(e) = f.events.front() {
            if e.at > now || out.len() + e.bytes.len() > len {
                break;
            }
            out.extend_from_slice(&e.bytes);
            f.events.pop_front();
            f.events_read += 1;
            f.event_space = f.event_space.saturating_add(size::EVENT_VBLANK as u32);
        }
        if out.is_empty() && !f.events.front().is_some_and(|e| e.at <= now) {
            return Err(Errno::EAGAIN);
        }
        Ok(out)
    }

    /// An ioctl of `file`.
    ///
    /// The structure is copied in and out as Linux's `drm_ioctl` does: the directions both the
    /// request and the kernel's definition have, the caller's size (zero beyond it), and copied
    /// out even when the call fails or waits.
    ///
    /// A call that waits keeps a note of its thread for when it runs again. A blocking commit
    /// is made before it waits and its wait is not ended by a signal ([`OnSignal::Wait`]): the
    /// call run again (same file, place and argument) only waits for its vblank, whatever has
    /// changed meanwhile, the master included. `WAIT_VBLANK` turns a relative request into the
    /// absolute one it came to and writes it back, so the target is fixed at the first call;
    /// its note keeps when it gives up. The note goes whenever the call comes back other than
    /// waiting, and with [`Drm::wait_ended`].
    pub fn ioctl(
        &mut self,
        c: &Caller,
        cmd: u32,
        arg: u64,
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        // As Linux's `drm_ioctl`, the type byte is not looked at.
        let req = Request::parse(cmd);
        let same = |w: &Waiter, n: u32| (w.file, w.pc, w.arg, req.nr) == (c.file, c.pc, arg, n);
        if let Some(w) = self.waiters.get(&c.tid).copied()
            && let WaitKind::Commit { nr } = w.kind
            && same(&w, nr)
        {
            if c.now >= w.until {
                self.waiters.remove(&c.tid);
                return Ok(Outcome::Done(0));
            }
            return Ok(Outcome::Block {
                until: w.until,
                signal: OnSignal::Wait,
            });
        } else if let Some(w) = self.waiters.get(&c.tid)
            && !(matches!(w.kind, WaitKind::Vblank { .. }) && same(w, nr::WAIT_VBLANK))
        {
            self.waiters.remove(&c.tid);
        }
        let r = self.checked_call(c, req, arg, env);
        if !matches!(r, Ok(Outcome::Block { .. })) {
            self.waiters.remove(&c.tid);
        }
        r
    }

    fn checked_call(
        &mut self,
        c: &Caller,
        req: Request,
        arg: u64,
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        let node = self.files.get(&c.file).ok_or(Errno::EBADF)?.node;
        let def = kms::def(req.nr).ok_or(Errno::EINVAL)?;
        if node == Node::Render && !def.render {
            return Err(Errno::EACCES);
        }
        if def.master && self.master != Some(c.file) {
            return Err(Errno::EACCES);
        }
        let in_size = if req.input && def.input { req.size } else { 0 };
        let out_size = if req.output && def.output {
            req.size
        } else {
            0
        };
        let mut buf = vec![0u8; def.size.max(in_size).max(out_size)];
        if in_size > 0 {
            env.read(arg, &mut buf[..in_size])
                .map_err(|_| Errno::EFAULT)?;
        }
        let r = self.call(req.nr, c, arg, &mut buf, env);
        if out_size > 0 && env.write(arg, &buf[..out_size]).is_err() {
            return Err(Errno::EFAULT);
        }
        r
    }

    fn call(
        &mut self,
        n: u32,
        c: &Caller,
        arg: u64,
        b: &mut [u8],
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        let done = |r: Result<(), Errno>| r.map(|()| Outcome::Done(0));
        match n {
            nr::VERSION => done(kms::version(b, env)),
            nr::GET_CAP => done(kms::get_cap(b)),
            nr::SET_CLIENT_CAP => done(self.set_client_cap(c.file, b)),
            nr::SET_MASTER => done(self.set_master(c)),
            nr::DROP_MASTER => done(self.drop_master(c)),
            // No magic is ever handed out here (`GET_MAGIC` is not offered).
            nr::AUTH_MAGIC => Err(Errno::EINVAL),
            nr::GEM_CLOSE | nr::MODE_DESTROY_DUMB => done(self.gem_close(c.file, b)),
            nr::MODE_CREATE_DUMB => done(self.create_dumb(c.file, b, env)),
            nr::MODE_MAP_DUMB => done(self.map_dumb(c.file, b)),
            nr::PRIME_HANDLE_TO_FD => done(self.prime_export(c.file, b, env)),
            nr::PRIME_FD_TO_HANDLE => done(self.prime_import(c.file, b, env)),
            nr::MODE_ADDFB => done(self.add_fb(c.file, b)),
            nr::MODE_ADDFB2 => done(self.add_fb2(c.file, b)),
            nr::MODE_RMFB => done(self.rm_fb(c.file, b, c.now)),
            nr::MODE_CREATEPROPBLOB => done(self.create_blob(c.file, b, env)),
            nr::MODE_DESTROYPROPBLOB => done(self.destroy_blob(c.file, b)),
            nr::MODE_GETPROPBLOB => done(self.get_blob(b, env)),
            nr::MODE_GETRESOURCES => done(self.get_resources(c.file, b, env)),
            nr::MODE_GETCRTC => done(self.get_crtc(b)),
            nr::MODE_GETENCODER => done(self.get_encoder(b)),
            nr::MODE_GETCONNECTOR => done(self.get_connector(c.file, b, env)),
            nr::MODE_GETPLANERESOURCES => done(self.get_plane_resources(c.file, b, env)),
            nr::MODE_GETPLANE => done(self.get_plane(b, env)),
            nr::MODE_GETPROPERTY => done(kms::get_property(b, env)),
            nr::MODE_OBJ_GETPROPERTIES => done(self.obj_get_properties(c.file, b, env)),
            nr::MODE_ATOMIC => self.atomic(c, arg, b, env),
            nr::WAIT_VBLANK => self.wait_vblank(c, arg, b),
            nr::MODE_SETCRTC => self.set_crtc(c, arg, b, env),
            nr::MODE_PAGE_FLIP => self.page_flip(c, arg, b, env),
            nr::MODE_DIRTYFB => done(self.dirty_fb(b, c.now, env)),
            _ => Err(Errno::EINVAL),
        }
    }

    fn file_mut(&mut self, file: FileId) -> Result<&mut File, Errno> {
        self.files.get_mut(&file).ok_or(Errno::EBADF)
    }

    fn set_client_cap(&mut self, file: FileId, b: &[u8]) -> Result<(), Errno> {
        let (cap, value) = (get64(b, 0), get64(b, 8));
        let f = self.file_mut(file)?;
        use uapi::client_cap as cc;
        match cap {
            cc::STEREO_3D if value <= 1 => f.stereo = value == 1,
            cc::UNIVERSAL_PLANES if value <= 1 => f.universal_planes = value == 1,
            cc::ATOMIC if value <= 2 => {
                f.atomic = value != 0;
                if value != 0 {
                    f.universal_planes = true;
                    f.aspect_ratio = true;
                }
            }
            cc::ASPECT_RATIO if value <= 1 => f.aspect_ratio = value == 1,
            cc::WRITEBACK_CONNECTORS if value <= 1 => {
                if !f.atomic {
                    return Err(Errno::EINVAL);
                }
                f.writeback = value == 1;
            }
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// `SET_MASTER`: kept by the master; refused while another file is (`EBUSY`); taken by a
    /// file that held it before or a caller that [`may_admin`](Caller::may_admin) (`EACCES`).
    fn set_master(&mut self, c: &Caller) -> Result<(), Errno> {
        self.may_set_master(c)?;
        match self.master {
            Some(m) if m == c.file => return Ok(()),
            Some(_) => return Err(Errno::EBUSY),
            None => {}
        }
        self.file_mut(c.file)?.was_master = true;
        self.master = Some(c.file);
        Ok(())
    }

    /// `DROP_MASTER`: `EINVAL` for a file that is not the master.
    fn drop_master(&mut self, c: &Caller) -> Result<(), Errno> {
        self.may_set_master(c)?;
        if self.master != Some(c.file) {
            return Err(Errno::EINVAL);
        }
        self.master = None;
        Ok(())
    }

    /// Whether the caller may take or drop the master (`drm_master_check_perm`): a file that
    /// held it, or a caller that may administer (Linux: `CAP_SYS_ADMIN`). The one place a
    /// capability check is made.
    fn may_set_master(&self, c: &Caller) -> Result<(), Errno> {
        let f = self.files.get(&c.file).ok_or(Errno::EBADF)?;
        if f.was_master || c.may_admin {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }

    fn gem_close(&mut self, file: FileId, b: &[u8]) -> Result<(), Errno> {
        let handle = get32(b, 0);
        let f = self.file_mut(file)?;
        let buf = f.handles.remove(&handle).ok_or(Errno::EINVAL)?;
        f.by_buf.remove(&buf);
        self.drop_use(buf);
        Ok(())
    }

    /// `CREATE_DUMB`: a linear buffer of `height` rows of `width * ceil(bpp / 8)` bytes, its size
    /// a whole number of pages (drm-memory(7)).
    fn create_dumb(&mut self, file: FileId, b: &mut [u8], env: &mut dyn Env) -> Result<(), Errno> {
        let (height, width, bpp, flags) = (get32(b, 0), get32(b, 4), get32(b, 8), get32(b, 12));
        if flags != 0 || width == 0 || height == 0 || bpp == 0 {
            return Err(Errno::EINVAL);
        }
        let cpp = bpp.div_ceil(8);
        let pitch = cpp.checked_mul(width).ok_or(Errno::EINVAL)?;
        let bytes = u64::from(pitch) * u64::from(height);
        if bytes > u64::from(u32::MAX) {
            return Err(Errno::EINVAL);
        }
        let size = bytes.div_ceil(PAGE) * PAGE;
        let f = self.files.get(&file).ok_or(Errno::EBADF)?;
        if f.handles.len() >= MAX_HANDLES {
            return Err(Errno::ENOMEM);
        }
        let buf = env.new_buffer(size)?;
        self.buffers.insert(
            buf,
            Buffer {
                size,
                map: None,
                uses: 0,
            },
        );
        let handle = self.new_handle(file, buf)?;
        put32(b, 16, handle);
        put32(b, 20, pitch);
        put64(b, 24, size);
        Ok(())
    }

    /// `MAP_DUMB`: the fake offset at which `mmap` of the device maps the buffer.
    fn map_dumb(&mut self, file: FileId, b: &mut [u8]) -> Result<(), Errno> {
        let handle = get32(b, 0);
        let f = self.files.get(&file).ok_or(Errno::EBADF)?;
        let buf = *f.handles.get(&handle).ok_or(Errno::ENOENT)?;
        let next = self.next_map;
        let entry = self.buffers.get_mut(&buf).ok_or(Errno::ENOENT)?;
        let offset = match entry.map {
            Some(m) => m,
            None => {
                let end = next.checked_add(entry.size).ok_or(Errno::ENOMEM)?;
                entry.map = Some(next);
                self.next_map = end;
                self.maps.insert(next, buf);
                next
            }
        };
        put64(b, 8, offset);
        Ok(())
    }

    fn prime_export(&mut self, file: FileId, b: &mut [u8], env: &mut dyn Env) -> Result<(), Errno> {
        let (handle, flags) = (get32(b, 0), get32(b, 4));
        if flags & !(uapi::O_CLOEXEC | uapi::O_RDWR) != 0 {
            return Err(Errno::EINVAL);
        }
        let f = self.files.get(&file).ok_or(Errno::EBADF)?;
        let buf = *f.handles.get(&handle).ok_or(Errno::ENOENT)?;
        let fd = env.export(buf, flags)?;
        put32(b, 8, fd as u32);
        Ok(())
    }

    /// `PRIME_FD_TO_HANDLE`: the file's handle of the buffer, made if it has none.
    fn prime_import(&mut self, file: FileId, b: &mut [u8], env: &mut dyn Env) -> Result<(), Errno> {
        let fd = get32(b, 8) as i32;
        let (buf, size) = env.import(fd)?;
        let f = self.files.get(&file).ok_or(Errno::EBADF)?;
        let handle = match f.by_buf.get(&buf) {
            Some(&h) => h,
            None => {
                self.buffers.entry(buf).or_insert(Buffer {
                    size,
                    map: None,
                    uses: 0,
                });
                self.new_handle(file, buf)?
            }
        };
        put32(b, 0, handle);
        Ok(())
    }

    /// A new handle of `buf` in `file`, its use counted. A buffer the device just took that
    /// gets none is let go of again.
    fn new_handle(&mut self, file: FileId, buf: BufId) -> Result<u32, Errno> {
        let r = self.file_mut(file).and_then(|f| f.new_handle(buf));
        match r {
            Ok(h) => {
                if let Some(b) = self.buffers.get_mut(&buf) {
                    b.uses = b.uses.saturating_add(1);
                }
                Ok(h)
            }
            Err(e) => {
                self.maybe_forget(buf);
                Err(e)
            }
        }
    }

    /// One use of `buf` (a handle, a framebuffer) went.
    pub(crate) fn drop_use(&mut self, buf: BufId) {
        if let Some(b) = self.buffers.get_mut(&buf) {
            b.uses = b.uses.saturating_sub(1);
        }
        self.maybe_forget(buf);
    }

    /// Lets `buf` go if nothing names it: no handle, no framebuffer, not shown or to be shown.
    pub(crate) fn maybe_forget(&mut self, buf: BufId) {
        let Some(b) = self.buffers.get(&buf) else {
            return;
        };
        let on_display = self.shown.is_some_and(|v| v.buf == buf)
            || self
                .pending
                .iter()
                .any(|p| p.view.is_some_and(|v| v.buf == buf));
        if b.uses > 0 || on_display {
            return;
        }
        if let Some(m) = b.map {
            self.maps.remove(&m);
        }
        self.buffers.remove(&buf);
        self.forgotten.push(buf);
    }

    /// Drops blob `id` if it was destroyed and the state no longer names it.
    pub(crate) fn maybe_drop_blob(&mut self, id: u32) {
        if self.blobs.get(&id).is_some_and(|b| b.owner.is_none()) && self.state.mode_blob != id {
            self.blobs.remove(&id);
        }
    }

    /// Makes `st` the state; what it no longer names may go.
    pub(crate) fn set_state(&mut self, st: State) {
        let old = std::mem::replace(&mut self.state, st);
        if old.active && !st.active {
            self.vblank_wake = true;
        }
        if old.mode_blob != st.mode_blob {
            self.maybe_drop_blob(old.mode_blob);
        }
    }
}

/// Checks the device's counts against a walk of everything (the laws call it).
#[cfg(test)]
impl Drm {
    pub(crate) fn audit(&self) {
        let mut uses: BTreeMap<BufId, u32> = BTreeMap::new();
        for f in self.files.values() {
            assert_eq!(f.handles.len(), f.by_buf.len());
            for (h, b) in &f.handles {
                assert_eq!(f.by_buf.get(b), Some(h));
                *uses.entry(*b).or_default() += 1;
            }
            assert!(f.fbs.iter().all(|id| self.fbs.contains_key(id)));
            let bytes: usize = f.blobs.iter().map(|id| self.blobs[id].data.len()).sum();
            assert_eq!(bytes, f.blob_bytes);
        }
        for (id, fb) in &self.fbs {
            assert!(self.files[&fb.owner].fbs.contains(id));
            *uses.entry(fb.buf).or_default() += 1;
        }
        for (id, b) in &self.blobs {
            match b.owner {
                Some(o) => assert!(self.files[&o].blobs.contains(id)),
                None => assert_eq!(*id, self.state.mode_blob),
            }
        }
        let shown = self.pending.iter().map(|p| p.view).chain([self.shown]);
        let on_display: BTreeSet<BufId> = shown.flatten().map(|v| v.buf).collect();
        for (id, b) in &self.buffers {
            assert_eq!(b.uses, uses.get(id).copied().unwrap_or(0), "uses of {id}");
            assert!(
                b.uses > 0 || on_display.contains(id),
                "{id} held for nothing"
            );
            if let Some(m) = b.map {
                assert_eq!(self.maps.get(&m), Some(id));
            }
        }
        assert_eq!(
            self.maps.len(),
            self.buffers.values().filter(|b| b.map.is_some()).count()
        );
        assert!(uses.keys().all(|b| self.buffers.contains_key(b)));
        assert!(on_display.iter().all(|b| self.buffers.contains_key(b)));
    }
}

/// A little-endian `u32` at `at` (0 past the end).
fn get32(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u32::from_le_bytes)
}

/// A little-endian `u64` at `at` (0 past the end).
fn get64(b: &[u8], at: usize) -> u64 {
    b.get(at..at + 8)
        .and_then(|s| s.try_into().ok())
        .map_or(0, u64::from_le_bytes)
}

fn put32(b: &mut [u8], at: usize, v: u32) {
    if let Some(s) = b.get_mut(at..at + 4) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

fn put64(b: &mut [u8], at: usize, v: u64) {
    if let Some(s) = b.get_mut(at..at + 8) {
        s.copy_from_slice(&v.to_le_bytes());
    }
}

/// Reads a `u32` array element `i` at `base` from the caller.
fn user32(env: &mut dyn Env, base: u64, i: u64) -> Result<u32, Errno> {
    let mut v = [0u8; 4];
    let at = base
        .checked_add(i.checked_mul(4).ok_or(Errno::EFAULT)?)
        .ok_or(Errno::EFAULT)?;
    env.read(at, &mut v).map_err(|_| Errno::EFAULT)?;
    Ok(u32::from_le_bytes(v))
}

/// Reads a `u64` array element `i` at `base` from the caller.
fn user64(env: &mut dyn Env, base: u64, i: u64) -> Result<u64, Errno> {
    let mut v = [0u8; 8];
    let at = base
        .checked_add(i.checked_mul(8).ok_or(Errno::EFAULT)?)
        .ok_or(Errno::EFAULT)?;
    env.read(at, &mut v).map_err(|_| Errno::EFAULT)?;
    Ok(u64::from_le_bytes(v))
}

/// Writes `ids` (each `u32`) to the caller at `base`.
fn put_user32s(env: &mut dyn Env, base: u64, ids: &[u32]) -> Result<(), Errno> {
    let bytes: Vec<u8> = ids.iter().flat_map(|v| v.to_le_bytes()).collect();
    env.write(base, &bytes).map_err(|_| Errno::EFAULT)
}

/// Writes `vals` (each `u64`) to the caller at `base`.
fn put_user64s(env: &mut dyn Env, base: u64, vals: &[u64]) -> Result<(), Errno> {
    let bytes: Vec<u8> = vals.iter().flat_map(|v| v.to_le_bytes()).collect();
    env.write(base, &bytes).map_err(|_| Errno::EFAULT)
}
