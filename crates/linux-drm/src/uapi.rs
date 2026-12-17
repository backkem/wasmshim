//! The numbers and layouts of the interface: ioctl requests, structure sizes, flags and
//! constants, as libdrm's headers give them (`drm.h`, `drm_mode.h`, `drm_fourcc.h`; MIT
//! licensed) for a 64-bit process, little-endian. The DMA-BUF heap's request is the one the
//! programs run here were seen to use.

/// The ioctl type byte of every DRM request (`DRM_IOCTL_BASE`, `'d'`).
pub const IOCTL_BASE: u32 = 0x64;

/// An ioctl request's parts (`_IOC`): direction bits, size, type and number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    /// `_IOC_WRITE`: the caller hands a structure in.
    pub input: bool,
    /// `_IOC_READ`: the structure is handed back.
    pub output: bool,
    /// The structure's size as the caller's request says it.
    pub size: usize,
    /// The type byte.
    pub ty: u32,
    /// The number.
    pub nr: u32,
}

impl Request {
    /// Splits `cmd` (`_IOC_DIR`, `_IOC_SIZE`, `_IOC_TYPE`, `_IOC_NR`).
    pub fn parse(cmd: u32) -> Self {
        let dir = cmd >> 30;
        Self {
            input: dir & 1 != 0,
            output: dir & 2 != 0,
            size: ((cmd >> 16) & 0x3fff) as usize,
            ty: (cmd >> 8) & 0xff,
            nr: cmd & 0xff,
        }
    }
}

/// `_IOWR(type, nr, size)`.
pub const fn iowr(ty: u32, nr: u32, size: u32) -> u32 {
    (3 << 30) | (size << 16) | (ty << 8) | nr
}

/// `_IOW(type, nr, size)`.
pub const fn iow(ty: u32, nr: u32, size: u32) -> u32 {
    (1 << 30) | (size << 16) | (ty << 8) | nr
}

/// `_IO(type, nr)`.
pub const fn io(ty: u32, nr: u32) -> u32 {
    (ty << 8) | nr
}

/// `DRM_IOWR(nr, size)` and friends: a DRM request.
pub const fn drm_iowr(nr: u32, size: usize) -> u32 {
    iowr(IOCTL_BASE, nr, size as u32)
}

/// The request numbers (`DRM_IOCTL_*`'s `nr`) handled.
#[allow(missing_docs)]
pub mod nr {
    pub const VERSION: u32 = 0x00;
    pub const GET_MAGIC: u32 = 0x02;
    pub const GEM_CLOSE: u32 = 0x09;
    pub const GET_CAP: u32 = 0x0c;
    pub const SET_CLIENT_CAP: u32 = 0x0d;
    pub const AUTH_MAGIC: u32 = 0x11;
    pub const SET_MASTER: u32 = 0x1e;
    pub const DROP_MASTER: u32 = 0x1f;
    pub const PRIME_HANDLE_TO_FD: u32 = 0x2d;
    pub const PRIME_FD_TO_HANDLE: u32 = 0x2e;
    pub const WAIT_VBLANK: u32 = 0x3a;
    pub const MODE_GETRESOURCES: u32 = 0xa0;
    pub const MODE_GETCRTC: u32 = 0xa1;
    pub const MODE_SETCRTC: u32 = 0xa2;
    pub const MODE_GETENCODER: u32 = 0xa6;
    pub const MODE_GETCONNECTOR: u32 = 0xa7;
    pub const MODE_GETPROPERTY: u32 = 0xaa;
    pub const MODE_GETPROPBLOB: u32 = 0xac;
    pub const MODE_ADDFB: u32 = 0xae;
    pub const MODE_RMFB: u32 = 0xaf;
    pub const MODE_PAGE_FLIP: u32 = 0xb0;
    pub const MODE_DIRTYFB: u32 = 0xb1;
    pub const MODE_CREATE_DUMB: u32 = 0xb2;
    pub const MODE_MAP_DUMB: u32 = 0xb3;
    pub const MODE_DESTROY_DUMB: u32 = 0xb4;
    pub const MODE_GETPLANERESOURCES: u32 = 0xb5;
    pub const MODE_GETPLANE: u32 = 0xb6;
    pub const MODE_ADDFB2: u32 = 0xb8;
    pub const MODE_OBJ_GETPROPERTIES: u32 = 0xb9;
    pub const MODE_ATOMIC: u32 = 0xbc;
    pub const MODE_CREATEPROPBLOB: u32 = 0xbd;
    pub const MODE_DESTROYPROPBLOB: u32 = 0xbe;
}

/// The structures' sizes, as the kernel's side of each request has them.
#[allow(missing_docs)]
pub mod size {
    pub const VERSION: usize = 64;
    pub const AUTH: usize = 4;
    pub const GEM_CLOSE: usize = 8;
    pub const GET_CAP: usize = 16;
    pub const SET_CLIENT_CAP: usize = 16;
    pub const PRIME_HANDLE: usize = 12;
    pub const WAIT_VBLANK: usize = 24;
    pub const CARD_RES: usize = 64;
    pub const MODEINFO: usize = 68;
    pub const CRTC: usize = 104;
    pub const GET_ENCODER: usize = 20;
    pub const GET_CONNECTOR: usize = 80;
    pub const GET_PROPERTY: usize = 64;
    pub const PROPERTY_ENUM: usize = 40;
    pub const GET_BLOB: usize = 16;
    pub const FB_CMD: usize = 28;
    pub const RMFB: usize = 4;
    pub const PAGE_FLIP: usize = 24;
    pub const FB_DIRTY: usize = 24;
    pub const CREATE_DUMB: usize = 32;
    pub const MAP_DUMB: usize = 16;
    pub const DESTROY_DUMB: usize = 4;
    pub const GET_PLANE_RES: usize = 16;
    pub const GET_PLANE: usize = 32;
    pub const FB_CMD2: usize = 104;
    pub const OBJ_GET_PROPERTIES: usize = 32;
    pub const ATOMIC: usize = 56;
    pub const CREATE_BLOB: usize = 16;
    pub const DESTROY_BLOB: usize = 4;
    pub const EVENT_VBLANK: usize = 32;
}

/// `DRM_CAP_*`.
#[allow(missing_docs)]
pub mod cap {
    pub const DUMB_BUFFER: u64 = 0x1;
    pub const VBLANK_HIGH_CRTC: u64 = 0x2;
    pub const DUMB_PREFERRED_DEPTH: u64 = 0x3;
    pub const DUMB_PREFER_SHADOW: u64 = 0x4;
    pub const PRIME: u64 = 0x5;
    pub const TIMESTAMP_MONOTONIC: u64 = 0x6;
    pub const ASYNC_PAGE_FLIP: u64 = 0x7;
    pub const CURSOR_WIDTH: u64 = 0x8;
    pub const CURSOR_HEIGHT: u64 = 0x9;
    pub const ADDFB2_MODIFIERS: u64 = 0x10;
    pub const PAGE_FLIP_TARGET: u64 = 0x11;
    pub const CRTC_IN_VBLANK_EVENT: u64 = 0x12;
    pub const SYNCOBJ: u64 = 0x13;
    pub const SYNCOBJ_TIMELINE: u64 = 0x14;
    pub const ATOMIC_ASYNC_PAGE_FLIP: u64 = 0x15;
}

/// `DRM_CLIENT_CAP_*`.
#[allow(missing_docs)]
pub mod client_cap {
    pub const STEREO_3D: u64 = 1;
    pub const UNIVERSAL_PLANES: u64 = 2;
    pub const ATOMIC: u64 = 3;
    pub const ASPECT_RATIO: u64 = 4;
    pub const WRITEBACK_CONNECTORS: u64 = 5;
}

/// `DRM_MODE_PROP_*`: a property's flags.
#[allow(missing_docs)]
pub mod prop {
    pub const RANGE: u32 = 1 << 1;
    pub const IMMUTABLE: u32 = 1 << 2;
    pub const ENUM: u32 = 1 << 3;
    pub const BLOB: u32 = 1 << 4;
    /// `DRM_MODE_PROP_OBJECT` (an extended type).
    pub const OBJECT: u32 = 1 << 6;
    /// `DRM_MODE_PROP_SIGNED_RANGE` (an extended type).
    pub const SIGNED_RANGE: u32 = 2 << 6;
    /// `DRM_MODE_PROP_ATOMIC`: shown only to a client that set the atomic capability.
    pub const ATOMIC: u32 = 0x8000_0000;
}

/// `DRM_MODE_OBJECT_*`: the kinds of mode objects.
#[allow(missing_docs)]
pub mod object {
    pub const ANY: u32 = 0;
    pub const CRTC: u32 = 0xcccc_cccc;
    pub const CONNECTOR: u32 = 0xc0c0_c0c0;
    pub const ENCODER: u32 = 0xe0e0_e0e0;
    pub const PROPERTY: u32 = 0xb0b0_b0b0;
    pub const FB: u32 = 0xfbfb_fbfb;
    pub const BLOB: u32 = 0xbbbb_bbbb;
    pub const PLANE: u32 = 0xeeee_eeee;
}

/// `DRM_MODE_ATOMIC_*` and `DRM_MODE_PAGE_FLIP_*`: a commit's flags.
#[allow(missing_docs)]
pub mod atomic {
    pub const PAGE_FLIP_EVENT: u32 = 0x01;
    pub const PAGE_FLIP_ASYNC: u32 = 0x02;
    pub const TEST_ONLY: u32 = 0x0100;
    pub const NONBLOCK: u32 = 0x0200;
    pub const ALLOW_MODESET: u32 = 0x0400;
    /// Every flag a commit may carry (`DRM_MODE_ATOMIC_FLAGS`).
    pub const FLAGS: u32 = PAGE_FLIP_EVENT | PAGE_FLIP_ASYNC | TEST_ONLY | NONBLOCK | ALLOW_MODESET;
}

/// `_DRM_VBLANK_*`: `WAIT_VBLANK`'s request type.
#[allow(missing_docs)]
pub mod vblank {
    pub const ABSOLUTE: u32 = 0x0;
    pub const RELATIVE: u32 = 0x1;
    /// The CRTC index in bits 1 to 5 (`_DRM_VBLANK_HIGH_CRTC_MASK`).
    pub const HIGH_CRTC_MASK: u32 = 0x0000_003e;
    pub const EVENT: u32 = 0x0400_0000;
    pub const FLIP: u32 = 0x0800_0000;
    pub const NEXTONMISS: u32 = 0x1000_0000;
    pub const SECONDARY: u32 = 0x2000_0000;
    pub const SIGNAL: u32 = 0x4000_0000;
}

/// `DRM_EVENT_*`.
#[allow(missing_docs)]
pub mod event {
    pub const VBLANK: u32 = 0x01;
    pub const FLIP_COMPLETE: u32 = 0x02;
}

/// `DRM_FORMAT_*`: the pixel formats the plane scans out, 32 bits a pixel, little-endian.
pub mod format {
    /// `XR24`: B, G, R, X in memory.
    pub const XRGB8888: u32 = 0x3432_5258;
    /// `AR24`: B, G, R, A in memory.
    pub const ARGB8888: u32 = 0x3432_5241;
    /// `XB24`: R, G, B, X in memory.
    pub const XBGR8888: u32 = 0x3432_4258;
    /// `AB24`: R, G, B, A in memory.
    pub const ABGR8888: u32 = 0x3432_4241;
}

/// `DRM_MODE_FB_MODIFIERS`: `ADDFB2`'s flag saying modifiers are given.
pub const FB_MODIFIERS: u32 = 2;
/// `DRM_MODE_FB_DIRTY_FLAGS`: `DIRTYFB`'s flags (`ANNOTATE_COPY | ANNOTATE_FILL`).
pub const FB_DIRTY_FLAGS: u32 = 0x03;
/// `DRM_MODE_FB_DIRTY_MAX_CLIPS`.
pub const FB_DIRTY_MAX_CLIPS: u32 = 256;

/// `DRM_MODE_CONNECTOR_VIRTUAL`.
pub const CONNECTOR_VIRTUAL: u32 = 15;
/// `DRM_MODE_ENCODER_VIRTUAL`.
pub const ENCODER_VIRTUAL: u32 = 5;
/// `DRM_MODE_CONNECTED`.
pub const CONNECTED: u32 = 1;
/// `DRM_MODE_SUBPIXEL_UNKNOWN`.
pub const SUBPIXEL_UNKNOWN: u32 = 1;
/// `DRM_MODE_TYPE_PREFERRED | DRM_MODE_TYPE_DRIVER`.
pub const MODE_TYPE_PREFERRED_DRIVER: u32 = (1 << 3) | (1 << 6);
/// `DRM_MODE_PAGE_FLIP_FLAGS`: legacy `PAGE_FLIP`'s flags (`EVENT | ASYNC`; the target flags
/// need `DRM_CAP_PAGE_FLIP_TARGET`, which is 0).
pub const PAGE_FLIP_FLAGS: u32 = atomic::PAGE_FLIP_EVENT | atomic::PAGE_FLIP_ASYNC;

/// The DMA-BUF heap's `DMA_HEAP_IOCTL_ALLOC` (`_IOWR('H', 0, 24)`).
pub const DMA_HEAP_IOCTL_ALLOC: u32 = iowr(b'H' as u32, 0, 24);
/// Its structure's size (`struct dma_heap_allocation_data`).
pub const HEAP_ALLOC_SIZE: usize = 24;

/// `O_CLOEXEC` (`DRM_CLOEXEC`).
pub const O_CLOEXEC: u32 = 0o2000000;
/// `O_RDWR` (`DRM_RDWR`).
pub const O_RDWR: u32 = 0o2;
/// `O_ACCMODE`.
pub const O_ACCMODE: u32 = 0o3;
