//! The DRM/KMS display, with the `drm` feature: `/dev/dri/card0` driven as libdrm drives it
//! (`include/uapi/drm/drm.h` and `drm_mode.h`), its buffers as dma-bufs (`linux/dma-buf.h`), the
//! system heap (`linux/dma-heap.h`) and sync files (`linux/sync_file.h`):
//!
//! * a dumb buffer drawn, put on a framebuffer and committed is the frame the embedder takes,
//!   pixel for pixel, at the vblank the blocking commit returned at;
//! * a page flip's event wakes a `ppoll` with nothing else to wait for, at that vblank;
//! * a signal waits for a blocking commit's vblank; `WAIT_VBLANK` ends `EINTR` at one, whatever
//!   `SA_RESTART` says, and called again waits for the vblank asked first;
//! * a heap's buffer, sent over a socket, is the same memory where it arrives and is shown;
//! * an out-fence becomes readable at its vblank;
//! * the file that shows, closed, leaves a black screen.
//!
//! The device's own cases, one by one and as laws over random requests, are the tests of
//! `wasmshim-linux-drm`; these check the kernel around it.

#![cfg(feature = "drm")]

mod support;

use support::*;
use wasmshim_linux::devices::{FbFrame, FbMode};
use wasmshim_linux_abi::consts::map::*;
use wasmshim_linux_abi::consts::open::{O_CLOEXEC, O_NONBLOCK, O_RDWR};
use wasmshim_linux_abi::consts::prot::*;
use wasmshim_linux_abi::consts::signal::{SA_RESTART, SIGALRM};
use wasmshim_linux_drm::uapi::{
    DMA_HEAP_IOCTL_ALLOC, atomic as fl, client_cap, drm_iowr, event, format, nr, object, size,
};

const EINTR: i64 = -4;
const EINVAL: i64 = -22;
const EAGAIN: i64 = -11;

const MODE: FbMode = FbMode {
    width: 16,
    height: 8,
    refresh_num: 60,
    refresh_den: 1,
};
/// About a frame at 60 Hz (ns).
const FRAME: u64 = 16_666_667;

/// When vblank `n` after the start comes: the period is a whole number of nanoseconds only on
/// average, each vblank at the first nanosecond at or after its exact time.
fn vblank(n: u64) -> u64 {
    START_NS + (n * 1_000_000_000).div_ceil(60)
}

/// Which vblank `t` is.
fn vblank_at(t: u64) -> u64 {
    (0..10_000)
        .find(|&n| vblank(n) == t)
        .unwrap_or_else(|| panic!("{t} is no vblank"))
}

/// A machine with the display attached at the start.
fn machine() -> Machine {
    Machine {
        setup: Some(Box::new(|k| {
            assert_eq!(k.attach_drm(MODE, START_NS), Ok(0));
        })),
        ..Machine::default()
    }
}

fn le32(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

fn le64(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}

/// A DRM request of `nr` on `fd` with `data` (padded to its size); the result and where the
/// structure is.
fn drm(g: &mut Guest, fd: i64, n: u32, sz: usize, data: &[u8]) -> (i64, u64) {
    let mut d = data.to_vec();
    d.resize(sz, 0);
    let at = g.put(&d);
    let r = g.syscall(Sysno::ioctl, &[fd as u64, u64::from(drm_iowr(n, sz)), at]);
    (r, at)
}

/// What the display offers, found as a client finds it: its objects, their properties by name,
/// and the connector's mode.
struct Kms {
    crtc: u32,
    plane: u32,
    connector: u32,
    props: Vec<(u32, String, u32)>,
    mode: Vec<u8>,
}

impl Kms {
    fn prop(&self, obj: u32, name: &str) -> u32 {
        self.props
            .iter()
            .find(|(o, n, _)| *o == obj && n == name)
            .unwrap_or_else(|| panic!("no property {name} on {obj}"))
            .2
    }
}

fn discover(g: &mut Guest, fd: i64) -> Kms {
    for cap in [client_cap::UNIVERSAL_PLANES, client_cap::ATOMIC] {
        let (r, _) = drm(
            g,
            fd,
            nr::SET_CLIENT_CAP,
            size::SET_CLIENT_CAP,
            &le64(&[cap, 1]),
        );
        assert_eq!(r, 0);
    }
    let ids = g.alloc(64);
    let mut res = le64(&[0, ids, ids + 16, 0]);
    res.extend(le32(&[0, 1, 1, 0]));
    let (r, _) = drm(g, fd, nr::MODE_GETRESOURCES, size::CARD_RES, &res);
    assert_eq!(r, 0);
    let (crtc, connector) = (g.u32_at(ids), g.u32_at(ids + 16));
    let mut pres = le64(&[ids + 32]);
    pres.extend(le32(&[1, 0]));
    let (r, _) = drm(
        g,
        fd,
        nr::MODE_GETPLANERESOURCES,
        size::GET_PLANE_RES,
        &pres,
    );
    assert_eq!(r, 0);
    let plane = g.u32_at(ids + 32);
    let modes = g.alloc(size::MODEINFO * 4);
    let mut c = le64(&[0, modes, 0, 0]);
    c.extend(le32(&[1, 0, 0, 0, connector]));
    let (r, _) = drm(g, fd, nr::MODE_GETCONNECTOR, size::GET_CONNECTOR, &c);
    assert_eq!(r, 0);
    let mode = g.bytes(modes, size::MODEINFO);
    let mut props = Vec::new();
    for (obj, ty) in [
        (crtc, object::CRTC),
        (plane, object::PLANE),
        (connector, object::CONNECTOR),
    ] {
        let list = g.alloc(64 * 4);
        let vals = g.alloc(64 * 8);
        let mut q = le64(&[list, vals]);
        q.extend(le32(&[64, obj, ty]));
        let (r, at) = drm(
            g,
            fd,
            nr::MODE_OBJ_GETPROPERTIES,
            size::OBJ_GET_PROPERTIES,
            &q,
        );
        assert_eq!(r, 0);
        let count = g.u32_at(at + 16);
        for i in 0..u64::from(count) {
            let id = g.u32_at(list + 4 * i);
            let mut q = le64(&[0, 0]);
            q.extend(le32(&[id]));
            let (r, at) = drm(g, fd, nr::MODE_GETPROPERTY, size::GET_PROPERTY, &q);
            assert_eq!(r, 0);
            let name = g.bytes(at + 24, 32);
            let end = name.iter().position(|&b| b == 0).unwrap_or(32);
            props.push((obj, String::from_utf8_lossy(&name[..end]).into_owned(), id));
        }
    }
    Kms {
        crtc,
        plane,
        connector,
        props,
        mode,
    }
}

/// A dumb buffer of the mode's size: its handle, pitch and size.
fn dumb(g: &mut Guest, fd: i64) -> (u32, u32, u64) {
    let (r, at) = drm(
        g,
        fd,
        nr::MODE_CREATE_DUMB,
        size::CREATE_DUMB,
        &le32(&[MODE.height, MODE.width, 32, 0]),
    );
    assert_eq!(r, 0);
    (g.u32_at(at + 16), g.u32_at(at + 20), g.u64_at(at + 24))
}

/// Maps dumb buffer `handle` shared and writable.
fn map_dumb(g: &mut Guest, fd: i64, handle: u32, len: u64) -> u64 {
    let (r, at) = drm(g, fd, nr::MODE_MAP_DUMB, size::MAP_DUMB, &le32(&[handle]));
    assert_eq!(r, 0);
    let off = g.u64_at(at + 8);
    let p = g.mmap(0, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, off);
    assert!(p > 0, "mmap: {p}");
    p as u64
}

fn add_fb(g: &mut Guest, fd: i64, handle: u32, pitch: u32) -> u32 {
    let a = le32(&[
        0,
        MODE.width,
        MODE.height,
        format::XRGB8888,
        0,
        handle,
        0,
        0,
        0,
        pitch,
    ]);
    let (r, at) = drm(g, fd, nr::MODE_ADDFB2, size::FB_CMD2, &a);
    assert_eq!(r, 0);
    g.u32_at(at)
}

fn mode_blob(g: &mut Guest, fd: i64, k: &Kms) -> u32 {
    let data = g.put(&k.mode);
    let mut a = le64(&[data]);
    a.extend(le32(&[k.mode.len() as u32]));
    let (r, at) = drm(g, fd, nr::MODE_CREATEPROPBLOB, size::CREATE_BLOB, &a);
    assert_eq!(r, 0);
    g.u32_at(at + 12)
}

/// An atomic commit of `sets` (object, property name, value); the result.
fn commit(
    g: &mut Guest,
    fd: i64,
    k: &Kms,
    flags: u32,
    sets: &[(u32, &str, u64)],
    user: u64,
) -> i64 {
    let mut objs = Vec::new();
    let mut counts: Vec<u32> = Vec::new();
    let (mut props, mut vals) = (Vec::new(), Vec::new());
    for &(o, name, v) in sets {
        if objs.last() != Some(&o) {
            objs.push(o);
            counts.push(0);
        }
        *counts.last_mut().unwrap() += 1;
        props.push(k.prop(o, name));
        vals.push(v);
    }
    let (po, pc, pp, pv) = (
        g.put(&le32(&objs)),
        g.put(&le32(&counts)),
        g.put(&le32(&props)),
        g.put(&le64(&vals)),
    );
    let mut a = le32(&[flags, objs.len() as u32]);
    a.extend(le64(&[po, pc, pp, pv, 0, user]));
    drm(g, fd, nr::MODE_ATOMIC, size::ATOMIC, &a).0
}

/// The properties that turn the display on showing `fb` whole.
fn on(k: &Kms, fb: u32, blob: u32) -> Vec<(u32, &'static str, u64)> {
    let (w, h) = (u64::from(MODE.width), u64::from(MODE.height));
    vec![
        (k.crtc, "ACTIVE", 1),
        (k.crtc, "MODE_ID", u64::from(blob)),
        (k.connector, "CRTC_ID", u64::from(k.crtc)),
        (k.plane, "FB_ID", u64::from(fb)),
        (k.plane, "CRTC_ID", u64::from(k.crtc)),
        (k.plane, "CRTC_X", 0),
        (k.plane, "CRTC_Y", 0),
        (k.plane, "CRTC_W", w),
        (k.plane, "CRTC_H", h),
        (k.plane, "SRC_X", 0),
        (k.plane, "SRC_Y", 0),
        (k.plane, "SRC_W", w << 16),
        (k.plane, "SRC_H", h << 16),
    ]
}

/// A picture with something different in every pixel: XRGB8888, B, G, R, X in memory.
fn picture(seed: u8) -> Vec<u8> {
    let mut p = Vec::new();
    for y in 0..MODE.height {
        for x in 0..MODE.width {
            p.extend([seed ^ 0x5a, (y * 30) as u8, (x * 15) as u8, 0]);
        }
    }
    p
}

fn clock(g: &mut Guest) -> u64 {
    g.clock_ns(1)
}

/// `ITIMER_REAL` once, `ns` from now.
fn alarm_in(g: &mut Guest, ns: u64) {
    let v = g.put(&le64(&[
        0,
        0,
        ns / 1_000_000_000,
        (ns % 1_000_000_000) / 1000,
    ]));
    assert_eq!(g.syscall(Sysno::setitimer, &[0, v, 0]), 0);
}

fn ppoll(g: &mut Guest, fd: i64, events: u16) -> (i64, u16) {
    let mut p = (fd as i32).to_le_bytes().to_vec();
    p.extend(events.to_le_bytes());
    p.extend([0, 0]);
    let at = g.put(&p);
    let r = g.syscall(Sysno::ppoll, &[at, 1, 0, 0, 8]);
    (
        r,
        u16::from_le_bytes([g.bytes(at + 6, 2)[0], g.bytes(at + 6, 2)[1]]),
    )
}

/// Everything the embedder takes of a run, its pictures put together whole.
fn frames(out: &mut Outcome) -> Vec<FbFrame> {
    out.kernel.take_frames()
}

/// A dumb buffer drawn through its mapping, on a framebuffer, committed (blocking): the commit
/// returns at the next vblank, and the frame the embedder takes there is the picture, byte for
/// byte. A second buffer flipped to shows its own; the same commit again shows nothing new.
#[test]
fn a_committed_buffer_is_the_frame_taken() {
    let mut out = machine().run(|g| {
        let fd = g.open("/dev/dri/card0", O_RDWR | O_CLOEXEC);
        assert!(fd >= 0);
        let k = discover(g, fd);
        let (h1, pitch, len) = dumb(g, fd);
        assert_eq!(pitch, MODE.width * 4);
        let p1 = map_dumb(g, fd, h1, len);
        g.write_mem(p1, &picture(1));
        let fb1 = add_fb(g, fd, h1, pitch);
        let blob = mode_blob(g, fd, &k);
        let sets = on(&k, fb1, blob);
        assert_eq!(commit(g, fd, &k, fl::ALLOW_MODESET, &sets, 0), 0);
        assert_eq!(clock(g), vblank(1));
        let (h2, _, _) = dumb(g, fd);
        let p2 = map_dumb(g, fd, h2, len);
        g.write_mem(p2, &picture(2));
        let fb2 = add_fb(g, fd, h2, pitch);
        let flip = [(k.plane, "FB_ID", u64::from(fb2))];
        assert_eq!(commit(g, fd, &k, 0, &flip, 0), 0);
        assert_eq!(clock(g), vblank(2));
        assert_eq!(commit(g, fd, &k, 0, &flip, 0), 0);
        // The file that shows, closed: black at the next vblank.
        g.close(fd);
        assert_eq!(g.nanosleep(FRAME), 0);
        g.exit(0);
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
    let f = frames(&mut out);
    assert_eq!(
        f.len(),
        3,
        "{:?}",
        f.iter().map(|f| (f.at, f.y, f.height)).collect::<Vec<_>>()
    );
    assert_eq!(
        (f[0].index, f[0].at, f[0].y, f[0].height),
        (0, vblank(1), 0, 8)
    );
    assert_eq!(f[0].pixels, picture(1));
    assert_eq!((f[1].at, f[1].y, f[1].height), (vblank(2), 0, 8));
    assert_eq!(f[1].pixels, picture(2));
    // Its file closed, the display is off and black.
    assert!(f[2].pixels.iter().all(|&b| b == 0));
}

/// A non-blocking flip with `PAGE_FLIP_EVENT`: a `ppoll` on the card with nothing else to wait
/// for wakes at the vblank, and the event read is `FLIP_COMPLETE` with the commit's user data,
/// the CRTC and the vblank's time. Before it, a non-blocking read is `EAGAIN`.
#[test]
fn a_flip_event_wakes_a_poll_at_its_vblank() {
    let out = machine().run(|g| {
        let fd = g.open("/dev/dri/card0", O_RDWR);
        let k = discover(g, fd);
        let (h, pitch, _) = dumb(g, fd);
        let fb = add_fb(g, fd, h, pitch);
        let blob = mode_blob(g, fd, &k);
        let flags = fl::ALLOW_MODESET | fl::NONBLOCK | fl::PAGE_FLIP_EVENT;
        assert_eq!(commit(g, fd, &k, flags, &on(&k, fb, blob), 0xfeed), 0);
        assert_eq!(clock(g), START_NS);
        let buf = g.alloc(64);
        assert_eq!(g.syscall(Sysno::fcntl, &[fd as u64, 4, O_NONBLOCK]), 0);
        assert_eq!(g.read(fd, buf, 64), EAGAIN);
        assert_eq!(g.syscall(Sysno::fcntl, &[fd as u64, 4, 0]), 0);
        let (r, revents) = ppoll(g, fd, 1);
        assert_eq!((r, revents), (1, 1));
        assert_eq!(clock(g), vblank(1));
        assert_eq!(g.read(fd, buf, 64), 32);
        let e = g.bytes(buf, 32);
        let u = |o: usize| u32::from_le_bytes(e[o..o + 4].try_into().unwrap());
        assert_eq!((u(0), u(4)), (event::FLIP_COMPLETE, 32));
        assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0xfeed);
        let t = vblank(1);
        assert_eq!(
            (u(16), u(20)),
            (
                (t / 1_000_000_000) as u32,
                (t % 1_000_000_000 / 1000) as u32
            )
        );
        assert_eq!(u(28), k.crtc);
        // A blocking read waits for the next event: none is coming, so try one non-blocking.
        assert_eq!(g.syscall(Sysno::fcntl, &[fd as u64, 4, O_NONBLOCK]), 0);
        assert_eq!(g.read(fd, buf, 64), EAGAIN);
        g.exit(0);
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
}

/// A signal that comes while a blocking commit waits for its vblank is handled after the
/// commit returned 0 there, with or without `SA_RESTART`: the commit is made once.
/// `WAIT_VBLANK` ends `EINTR` at a signal even with `SA_RESTART`; called again with the same
/// request (which it rewrote as absolute) it returns at the vblank asked for first.
#[test]
fn signals_and_vblank_waits() {
    let mut out = machine().run(|g| {
        let fd = g.open("/dev/dri/card0", O_RDWR);
        let k = discover(g, fd);
        let (h, pitch, len) = dumb(g, fd);
        let p = map_dumb(g, fd, h, len);
        g.write_mem(p, &picture(3));
        let fb = add_fb(g, fd, h, pitch);
        let blob = mode_blob(g, fd, &k);
        for flags in [0, SA_RESTART] {
            assert_eq!(g.handle(SIGALRM, flags), 0);
            let t0 = clock(g);
            alarm_in(g, 1_000_000);
            assert_eq!(
                commit(g, fd, &k, fl::ALLOW_MODESET, &on(&k, fb, blob), 0),
                0
            );
            let t1 = clock(g);
            assert!(t1 > t0 + 1_000_000, "{t0} {t1}");
            vblank_at(t1);
            assert_eq!(g.signals(), vec![SIGALRM]);
        }
        // WAIT_VBLANK, 3 vblanks on, interrupted after 1 ms.
        assert_eq!(g.handle(SIGALRM, SA_RESTART), 0);
        let t0 = clock(g);
        alarm_in(g, 1_000_000);
        let (r, at) = drm(g, fd, nr::WAIT_VBLANK, size::WAIT_VBLANK, &le32(&[1, 3]));
        assert_eq!(r, EINTR);
        assert_eq!(g.signals(), vec![SIGALRM]);
        assert_eq!(clock(g), t0 + 1_000_000);
        let target = g.u32_at(at + 4);
        let r = g.syscall(
            Sysno::ioctl,
            &[
                fd as u64,
                u64::from(drm_iowr(nr::WAIT_VBLANK, size::WAIT_VBLANK)),
                at,
            ],
        );
        assert_eq!(r, 0);
        assert_eq!(g.u32_at(at + 4), target);
        assert_eq!(clock(g), vblank(vblank_at(t0) + 3));
        g.exit(0);
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
    // Two commits of one picture: one frame.
    let f = frames(&mut out);
    assert_eq!(f[0].pixels, picture(3));
}

/// A buffer from the system heap, mapped and drawn by one process, sent over a socket
/// (`SCM_RIGHTS`) to another, which imports it into the card (`PRIME_FD_TO_HANDLE`), puts it on
/// a framebuffer and shows it: the frame is the first process's picture. `fstat` and `lseek`
/// say the buffer's size; the heap refuses a length of 0 and flags it does not know.
#[test]
fn a_heap_buffer_sent_over_a_socket_is_shown() {
    let mut out = machine().run(|g| {
        let heap = g.open("/dev/dma_heap/system", O_RDONLY_FLAG);
        assert!(heap >= 0);
        let len = u64::from(MODE.width * MODE.height * 4);
        let alloc = |g: &mut Guest, len: u64, fd_flags: u32| {
            let mut a = le64(&[len]);
            a.extend(le32(&[0, fd_flags]));
            a.extend(le64(&[0]));
            let at = g.put(&a);
            let r = g.syscall(
                Sysno::ioctl,
                &[heap as u64, u64::from(DMA_HEAP_IOCTL_ALLOC), at],
            );
            (r, g.u32_at(at + 8))
        };
        assert_eq!(alloc(g, 0, (O_RDWR | O_CLOEXEC) as u32).0, EINVAL);
        assert_eq!(alloc(g, len, 0o4000).0, EINVAL);
        let (r, buf) = alloc(g, len, (O_RDWR | O_CLOEXEC) as u32);
        assert_eq!(r, 0);
        let buf = i64::from(buf);
        assert_eq!(g.lseek(buf, 0, 2), 4096);
        let (r, st) = g.fstat(buf);
        assert_eq!((r, st.size), (0, 4096));
        let p = g.mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, buf, 0);
        assert!(p > 0);
        assert_eq!(
            g.mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE, buf, 0),
            EINVAL
        );
        g.write_mem(p as u64, &picture(7));
        // Sent: one byte and the descriptor.
        let sv = g.alloc(8);
        assert_eq!(g.syscall(Sysno::socketpair, &[1, 1, 0, sv]), 0);
        let (a, b) = (g.i32_at(sv), g.i32_at(sv + 4));
        let byte = g.put(b"x");
        let iov = g.put(&[byte.to_le_bytes(), 1u64.to_le_bytes()].concat());
        let msghdr = move |g: &mut Guest, control: u64| {
            let mut h = [0u8; 56];
            h[16..24].copy_from_slice(&iov.to_le_bytes());
            h[24..32].copy_from_slice(&1u64.to_le_bytes());
            h[32..40].copy_from_slice(&control.to_le_bytes());
            h[40..48].copy_from_slice(&24u64.to_le_bytes());
            g.put(&h)
        };
        let mut cmsg = [0u8; 24];
        cmsg[..8].copy_from_slice(&20u64.to_le_bytes());
        cmsg[8..12].copy_from_slice(&1u32.to_le_bytes());
        cmsg[12..16].copy_from_slice(&1u32.to_le_bytes());
        cmsg[16..20].copy_from_slice(&(buf as i32).to_le_bytes());
        let control = g.put(&cmsg);
        let msg = msghdr(g, control);
        assert_eq!(g.syscall(Sysno::sendmsg, &[a as u64, msg, 0]), 1);
        g.close(buf);
        let child = g.fork(move |g| {
            let space = g.alloc(24);
            let msg = msghdr(g, space);
            assert_eq!(g.syscall(Sysno::recvmsg, &[b as u64, msg, 0]), 1);
            let got = g.i32_at(space + 16);
            let fd = g.open("/dev/dri/card0", O_RDWR);
            let k = discover(g, fd);
            let (r, at) = drm(
                g,
                fd,
                nr::PRIME_FD_TO_HANDLE,
                size::PRIME_HANDLE,
                &le32(&[0, 0, got as u32]),
            );
            assert_eq!(r, 0);
            let handle = g.u32_at(at);
            let fb = add_fb(g, fd, handle, MODE.width * 4);
            let blob = mode_blob(g, fd, &k);
            assert_eq!(
                commit(g, fd, &k, fl::ALLOW_MODESET, &on(&k, fb, blob), 0),
                0
            );
            // The same buffer again is the same handle.
            let (_, at) = drm(
                g,
                fd,
                nr::PRIME_FD_TO_HANDLE,
                size::PRIME_HANDLE,
                &le32(&[0, 0, got as u32]),
            );
            assert_eq!(g.u32_at(at), handle);
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        g.exit(0);
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
    let f = frames(&mut out);
    assert_eq!(f[0].pixels, picture(7));
}

/// An out-fence (`OUT_FENCE_PTR`) is a sync file: not readable before its vblank, readable
/// there; `SYNC_IOC_FILE_INFO` says it signalled.
#[test]
fn an_out_fence_signals_at_its_vblank() {
    let out = machine().run(|g| {
        let fd = g.open("/dev/dri/card0", O_RDWR);
        let k = discover(g, fd);
        let (h, pitch, _) = dumb(g, fd);
        let fb = add_fb(g, fd, h, pitch);
        let blob = mode_blob(g, fd, &k);
        let fence_at = g.put(&[0xff; 4]);
        let mut sets = on(&k, fb, blob);
        sets.push((k.crtc, "OUT_FENCE_PTR", fence_at));
        let flags = fl::ALLOW_MODESET | fl::NONBLOCK;
        assert_eq!(commit(g, fd, &k, flags, &sets, 0), 0);
        let fence = i64::from(g.i32_at(fence_at));
        assert!(fence > fd);
        // Not signalled yet: a poll with a zero timeout finds nothing.
        let mut p = (fence as i32).to_le_bytes().to_vec();
        p.extend(1u16.to_le_bytes());
        p.extend([0, 0]);
        let pa = g.put(&p);
        let zero = g.put(&timespec(0));
        assert_eq!(g.syscall(Sysno::ppoll, &[pa, 1, zero, 0, 8]), 0);
        assert_eq!(ppoll(g, fence, 1), (1, 1));
        assert_eq!(clock(g), vblank(1));
        let info = g.put(&[0u8; 56]);
        let r = g.syscall(Sysno::ioctl, &[fence as u64, 0xc038_3e04, info]);
        assert_eq!(r, 0);
        assert_eq!((g.i32_at(info + 32), g.u32_at(info + 40)), (1, 1));
        g.exit(0);
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
}

/// `O_RDONLY` for the heap (spelled out: the constant is 0).
const O_RDONLY_FLAG: u64 = 0;

/// A mapping of a device buffer does not grow (`mremap`, Linux's `VM_DONTEXPAND`: `EFAULT`),
/// through the card or a dma-buf.
#[test]
fn a_buffers_mapping_does_not_grow() {
    let out = machine().run(|g| {
        let fd = g.open("/dev/dri/card0", O_RDWR);
        let (h, _, len) = dumb(g, fd);
        let p = map_dumb(g, fd, h, 4096);
        let r = g.syscall(Sysno::mremap, &[p, 4096, 8192, 1, 0]);
        assert_eq!(r, -14);
        let (r, at) = drm(
            g,
            fd,
            nr::PRIME_HANDLE_TO_FD,
            size::PRIME_HANDLE,
            &le32(&[h, O_RDWR as u32]),
        );
        assert_eq!(r, 0);
        let dmabuf = i64::from(g.i32_at(at + 8));
        assert_eq!(len, 4096);
        let q = g.mmap(0, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, dmabuf, 0) as u64;
        assert_eq!(g.syscall(Sysno::mremap, &[q, 4096, 8192, 1, 0]), -14);
        assert_eq!(g.syscall(Sysno::mremap, &[q, 4096, 4096, 0, 0]), q as i64);
        g.exit(0);
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Code(0));
}
