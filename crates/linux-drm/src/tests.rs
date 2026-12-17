//! Laws of the device, and a few examples.

use std::collections::BTreeMap;

use wasmshim_linux_abi::Errno;

use crate::kms::{CONNECTOR, CRTC, PLANE, p};
use crate::uapi::{self, atomic as fl, drm_iowr, nr, size};
use crate::{BufId, Caller, Drm, Env, Fault, FileId, Mode, Node, OnSignal, Outcome};

const MODE: Mode = Mode {
    width: 64,
    height: 32,
    refresh_num: 60,
    refresh_den: 1,
};
/// The caller's memory: `MEM` bytes from `BASE`.
const BASE: u64 = 0x10000;
const MEM: usize = 1 << 20;
/// Where each call's structure goes, and its arrays.
const ARG: u64 = BASE;
const ARRAYS: u64 = BASE + 0x1000;
/// An address an out-fence can be written to, and one it cannot.
const OUT_GOOD: u64 = BASE + 0x8000;
const OUT_BAD: u64 = 0x10;

struct TestEnv {
    mem: Vec<u8>,
    next_buf: BufId,
    sizes: BTreeMap<BufId, u64>,
    next_fd: i32,
    dmabufs: BTreeMap<i32, BufId>,
    fences: BTreeMap<i32, u64>,
    closed: Vec<i32>,
    /// Addresses that read and cannot be written.
    read_only: Option<std::ops::Range<u64>>,
}

impl TestEnv {
    fn new() -> Self {
        Self {
            mem: vec![0; MEM],
            next_buf: 1000,
            sizes: BTreeMap::new(),
            next_fd: 3,
            dmabufs: BTreeMap::new(),
            fences: BTreeMap::new(),
            closed: Vec::new(),
            read_only: None,
        }
    }
    fn at(&self, addr: u64, len: usize) -> Result<usize, Fault> {
        let off = addr.checked_sub(BASE).ok_or(Fault)? as usize;
        if off.checked_add(len).is_none_or(|e| e > MEM) {
            return Err(Fault);
        }
        Ok(off)
    }
    fn put(&mut self, addr: u64, data: &[u8]) {
        let off = self.at(addr, data.len()).unwrap();
        self.mem[off..off + data.len()].copy_from_slice(data);
    }
    fn get(&self, addr: u64, len: usize) -> Vec<u8> {
        let off = self.at(addr, len).unwrap();
        self.mem[off..off + len].to_vec()
    }
}

impl Env for TestEnv {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        let off = self.at(addr, buf.len())?;
        buf.copy_from_slice(&self.mem[off..off + buf.len()]);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        if self.read_only.as_ref().is_some_and(|r| r.contains(&addr)) {
            return Err(Fault);
        }
        let off = self.at(addr, data.len())?;
        self.mem[off..off + data.len()].copy_from_slice(data);
        Ok(())
    }
    fn new_buffer(&mut self, size: u64) -> Result<BufId, Errno> {
        let b = self.next_buf;
        self.next_buf += 1;
        self.sizes.insert(b, size);
        Ok(b)
    }
    fn export(&mut self, buf: BufId, _flags: u32) -> Result<i32, Errno> {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.dmabufs.insert(fd, buf);
        Ok(fd)
    }
    fn import(&mut self, fd: i32) -> Result<(BufId, u64), Errno> {
        let b = *self.dmabufs.get(&fd).ok_or(Errno::EBADF)?;
        Ok((b, self.sizes[&b]))
    }
    fn new_fence(&mut self, at: u64) -> Result<i32, Errno> {
        let fd = self.next_fd;
        self.next_fd += 1;
        self.fences.insert(fd, at);
        Ok(fd)
    }
    fn fence(&mut self, fd: i32) -> Result<u64, Errno> {
        self.fences.get(&fd).copied().ok_or(Errno::EINVAL)
    }
    fn close(&mut self, fd: i32) {
        self.fences.remove(&fd);
        self.dmabufs.remove(&fd);
        self.closed.push(fd);
    }
}

fn le32(v: &[u32]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn le64(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|x| x.to_le_bytes()).collect()
}
fn r32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(b[at..at + 4].try_into().unwrap())
}

/// A world: a device, its caller's memory, a master file with the atomic capability.
struct World {
    drm: Drm,
    env: TestEnv,
    now: u64,
    /// The calling thread.
    tid: u32,
}

const MASTER: FileId = 1;

impl World {
    fn new() -> Self {
        let mut w = Self {
            drm: Drm::new(MODE, 0),
            env: TestEnv::new(),
            now: 1,
            tid: 7,
        };
        w.drm.open(MASTER, Node::Primary).unwrap();
        w.call(
            MASTER,
            nr::SET_CLIENT_CAP,
            size::SET_CLIENT_CAP,
            &le64(&[3, 1]),
        )
        .unwrap();
        w
    }

    fn caller(&self, file: FileId) -> Caller {
        Caller {
            file,
            tid: self.tid,
            pc: 0x1000,
            may_admin: true,
            now: self.now,
        }
    }

    /// Calls request `n` with `arg` as its structure; the structure after.
    fn call(
        &mut self,
        file: FileId,
        n: u32,
        sz: usize,
        arg: &[u8],
    ) -> Result<(Outcome, Vec<u8>), Errno> {
        let mut a = arg.to_vec();
        a.resize(sz, 0);
        self.env.put(ARG, &a);
        let c = self.caller(file);
        let r = self.drm.ioctl(&c, drm_iowr(n, sz), ARG, &mut self.env)?;
        Ok((r, self.env.get(ARG, sz)))
    }

    fn dumb(&mut self, file: FileId) -> u32 {
        let (_, b) = self
            .call(
                file,
                nr::MODE_CREATE_DUMB,
                size::CREATE_DUMB,
                &le32(&[MODE.height, MODE.width, 32, 0]),
            )
            .unwrap();
        r32(&b, 16)
    }

    fn fb(&mut self, file: FileId, handle: u32) -> u32 {
        let mut a = le32(&[
            0,
            MODE.width,
            MODE.height,
            uapi::format::XRGB8888,
            0,
            handle,
            0,
            0,
            0,
            MODE.width * 4,
        ]);
        a.resize(size::FB_CMD2, 0);
        let (_, b) = self.call(file, nr::MODE_ADDFB2, size::FB_CMD2, &a).unwrap();
        r32(&b, 0)
    }

    fn mode_blob(&mut self, file: FileId) -> u32 {
        let m = crate::kms::modeinfo(MODE);
        self.env.put(ARRAYS, &m);
        let mut a = le64(&[ARRAYS]);
        a.extend(le32(&[m.len() as u32, 0]));
        let (_, b) = self
            .call(file, nr::MODE_CREATEPROPBLOB, size::CREATE_BLOB, &a)
            .unwrap();
        r32(&b, 12)
    }

    /// A commit of `sets` (object, property, value) with `flags`.
    fn commit(
        &mut self,
        file: FileId,
        flags: u32,
        sets: &[(u32, u32, u64)],
        user_data: u64,
    ) -> Result<Outcome, Errno> {
        let mut objs: Vec<u32> = Vec::new();
        let mut counts: Vec<u32> = Vec::new();
        let mut props = Vec::new();
        let mut vals = Vec::new();
        for &(o, pr, v) in sets {
            if objs.last() != Some(&o) {
                objs.push(o);
                counts.push(0);
            }
            *counts.last_mut().unwrap() += 1;
            props.push(pr);
            vals.push(v);
        }
        let (po, pc, pp, pv) = (ARRAYS, ARRAYS + 0x400, ARRAYS + 0x800, ARRAYS + 0xc00);
        self.env.put(po, &le32(&objs));
        self.env.put(pc, &le32(&counts));
        self.env.put(pp, &le32(&props));
        self.env.put(pv, &le64(&vals));
        let mut a = le32(&[flags, objs.len() as u32]);
        a.extend(le64(&[po, pc, pp, pv, 0, user_data]));
        self.call(file, nr::MODE_ATOMIC, size::ATOMIC, &a)
            .map(|r| r.0)
    }

    fn props(&mut self, file: FileId, obj: u32) -> Vec<(u32, u64)> {
        let mut a = le64(&[ARRAYS, ARRAYS + 0x400]);
        a.extend(le32(&[64, obj, 0]));
        let (_, b) = self
            .call(
                file,
                nr::MODE_OBJ_GETPROPERTIES,
                size::OBJ_GET_PROPERTIES,
                &a,
            )
            .unwrap();
        let n = r32(&b, 16) as usize;
        let ids = self.env.get(ARRAYS, n * 4);
        let vals = self.env.get(ARRAYS + 0x400, n * 8);
        (0..n)
            .map(|i| {
                (
                    r32(&ids, i * 4),
                    u64::from_le_bytes(vals[i * 8..i * 8 + 8].try_into().unwrap()),
                )
            })
            .collect()
    }
}

/// The whole modeset turning the display on with `fb`.
fn on_sets(fb: u32, blob: u32) -> Vec<(u32, u32, u64)> {
    let (w, h) = (u64::from(MODE.width), u64::from(MODE.height));
    vec![
        (CRTC, p::ACTIVE, 1),
        (CRTC, p::MODE_ID, u64::from(blob)),
        (CONNECTOR, p::CRTC_ID, u64::from(CRTC)),
        (PLANE, p::FB_ID, u64::from(fb)),
        (PLANE, p::CRTC_ID, u64::from(CRTC)),
        (PLANE, p::CRTC_X, 0),
        (PLANE, p::CRTC_Y, 0),
        (PLANE, p::CRTC_W, w),
        (PLANE, p::CRTC_H, h),
        (PLANE, p::SRC_X, 0),
        (PLANE, p::SRC_Y, 0),
        (PLANE, p::SRC_W, w << 16),
        (PLANE, p::SRC_H, h << 16),
    ]
}

impl World {
    /// Runs the clock past everything still to be shown.
    fn settle(&mut self) {
        while let Some(t) = self.drm.next_deadline() {
            self.now = self.now.max(t);
            self.drm.expire(self.now);
        }
    }
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

/// A random commit over the display's objects, of values that are right, wrong and edges.
/// `fences` are in-fence descriptors; `OUT_GOOD` and `OUT_BAD` an address that can be written
/// and one that cannot.
fn random_sets(g: &mut Rng, fbs: &[u32], blobs: &[u32], fences: &[u64]) -> Vec<(u32, u32, u64)> {
    let (w, h) = (u64::from(MODE.width), u64::from(MODE.height));
    // Half of them start from a commit that may hold: on, off, a flip.
    let mut sets = match g.below(6) {
        0 => on_sets(g.pick(fbs), g.pick(blobs)),
        1 => vec![
            (CRTC, p::ACTIVE, 0),
            (CRTC, p::MODE_ID, 0),
            (CONNECTOR, p::CRTC_ID, 0),
            (PLANE, p::FB_ID, 0),
            (PLANE, p::CRTC_ID, 0),
        ],
        2 => vec![(PLANE, p::FB_ID, u64::from(g.pick(fbs)))],
        _ => Vec::new(),
    };
    let more = if sets.is_empty() {
        g.below(14)
    } else {
        g.below(3)
    };
    for _ in 0..more {
        let fb = u64::from(g.pick(fbs));
        let blob = u64::from(g.pick(blobs));
        let s = match g.below(18) {
            0 => (CRTC, p::ACTIVE, g.pick(&[0, 1, 2])),
            1 => (CRTC, p::MODE_ID, g.pick(&[0, blob, 999])),
            2 => (
                CONNECTOR,
                p::CRTC_ID,
                g.pick(&[0, u64::from(CRTC), u64::from(PLANE)]),
            ),
            3 => (PLANE, p::FB_ID, g.pick(&[0, fb, 12345])),
            4 => (PLANE, p::CRTC_ID, g.pick(&[0, u64::from(CRTC)])),
            5 => (
                PLANE,
                p::CRTC_X,
                g.pick(&[0, 1, (-1i64) as u64, 1 << 40, i32::MAX as u64]),
            ),
            6 => (PLANE, p::CRTC_Y, g.pick(&[0, 3])),
            7 => (PLANE, p::CRTC_W, g.pick(&[w, w - 1, 0, 1 << 31])),
            8 => (PLANE, p::CRTC_H, g.pick(&[h, h + 1])),
            9 => (PLANE, p::SRC_X, g.pick(&[0, 1 << 16, 1, w << 16])),
            10 => (PLANE, p::SRC_Y, g.pick(&[0, 1 << 16])),
            11 => (PLANE, p::SRC_W, g.pick(&[w << 16, (w + 1) << 16, 0])),
            12 => (PLANE, p::SRC_H, g.pick(&[h << 16, 5])),
            13 => (
                PLANE,
                g.pick(&[p::TYPE, p::IN_FENCE_FD, p::ACTIVE]),
                g.pick(&[0, 1, u64::MAX]),
            ),
            14 => (CONNECTOR, g.pick(&[p::DPMS, p::EDID]), 0),
            15 => (
                CRTC,
                p::OUT_FENCE_PTR,
                g.pick(&[0, OUT_GOOD, OUT_GOOD, OUT_BAD]),
            ),
            16 => {
                let f = g.pick(fences);
                let v = g.pick(&[u64::MAX, f, 999, (-2i64) as u64]);
                (PLANE, p::IN_FENCE_FD, v)
            }
            _ => (g.pick(&[CRTC, PLANE, 77]), p::CRTC_ID, u64::from(CRTC)),
        };
        sets.push(s);
    }
    sets
}

/// For any state and any commit, `TEST_ONLY` accepts exactly what the commit accepts, with the
/// same error; a refused commit and a `TEST_ONLY` one change nothing; an accepted one reads back
/// at once as committed.
#[test]
fn law_test_only_agrees_and_refusals_change_nothing() {
    let (mut accepted, mut errors) = (0, std::collections::BTreeSet::new());
    for seed in 1..300u64 {
        let mut g = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut w = World::new();
        let (h1, h2) = (w.dumb(MASTER), w.dumb(MASTER));
        let fbs = [w.fb(MASTER, h1), w.fb(MASTER, h2)];
        let blobs = [w.mode_blob(MASTER)];
        let fences = [
            w.env.new_fence(0).unwrap() as u64,
            w.env.new_fence(100_000_000).unwrap() as u64,
        ];
        if g.below(2) == 0 {
            let on = on_sets(fbs[0], blobs[0]);
            w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
                .unwrap();
        }
        for _ in 0..40 {
            w.settle();
            let sets = random_sets(&mut g, &fbs, &blobs, &fences);
            let flags = fl::NONBLOCK | g.pick(&[0, fl::ALLOW_MODESET]);
            let before = w.drm.clone();
            let test = w.commit(MASTER, flags | fl::TEST_ONLY, &sets, 0);
            assert_eq!(w.drm, before, "TEST_ONLY changed the device: {sets:?}");
            let real = w.commit(MASTER, flags, &sets, 0);
            w.drm.audit();
            assert_eq!(test.map(|_| ()), real.map(|_| ()), "seed {seed}: {sets:?}");
            match real {
                Err(e) => {
                    errors.insert(e);
                    assert_eq!(w.drm, before, "a refused commit changed the device");
                }
                Ok(_) => {
                    accepted += usize::from(!sets.is_empty());
                    let st = w.drm.state;
                    for (obj, prop, v) in &sets {
                        let read = w.props(MASTER, *obj);
                        let got = read.iter().find(|(id, _)| id == prop).map(|x| x.1);
                        let expect = match (*obj, *prop) {
                            (o, pr) if o == PLANE && pr == p::CRTC_X => st.crtc_x as i64 as u64,
                            // Linux reads these back as 0 and -1.
                            (_, pr) if pr == p::OUT_FENCE_PTR => 0,
                            (_, pr) if pr == p::IN_FENCE_FD => u64::MAX,
                            _ => *v,
                        };
                        // The last assignment of a property is the one that holds.
                        let last = sets
                            .iter()
                            .rev()
                            .find(|(o, pr, _)| o == obj && pr == prop)
                            .map(|x| x.2);
                        if last == Some(*v) {
                            assert_eq!(got, Some(expect), "{obj}.{prop} after {sets:?}");
                        }
                    }
                }
            }
        }
    }
    // The law was tried on commits that hold and on every way of failing.
    assert!(accepted > 1000, "{accepted} accepted");
    let want = [
        Errno::EINVAL,
        Errno::ENOENT,
        Errno::ENOSPC,
        Errno::ERANGE,
        Errno::EFAULT,
    ];
    assert!(want.iter().all(|e| errors.contains(e)), "{errors:?}");
}

/// Committing the state there is shows what is shown: no new picture.
#[test]
fn law_committing_the_current_state_changes_nothing() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let fb = w.fb(MASTER, h);
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb, blob);
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
        .unwrap();
    w.settle();
    let shown = w.drm.shown;
    let state = w.drm.state;
    w.commit(MASTER, fl::NONBLOCK, &on, 0).unwrap();
    assert_eq!(w.drm.state, state);
    w.now += 1;
    let t = w.drm.next_deadline().unwrap();
    let s = w.drm.expire(t);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].view, shown);
}

/// No bytes from outside make the device panic: every request with random structures,
/// pointers and sizes, on either node.
#[test]
fn law_any_bytes_are_safe() {
    let nrs = [
        nr::VERSION,
        nr::GET_MAGIC,
        nr::GEM_CLOSE,
        nr::GET_CAP,
        nr::SET_CLIENT_CAP,
        nr::AUTH_MAGIC,
        nr::SET_MASTER,
        nr::DROP_MASTER,
        nr::PRIME_HANDLE_TO_FD,
        nr::PRIME_FD_TO_HANDLE,
        nr::WAIT_VBLANK,
        nr::MODE_GETRESOURCES,
        nr::MODE_GETCRTC,
        nr::MODE_GETENCODER,
        nr::MODE_GETCONNECTOR,
        nr::MODE_GETPROPERTY,
        nr::MODE_GETPROPBLOB,
        nr::MODE_ADDFB,
        nr::MODE_RMFB,
        nr::MODE_CREATE_DUMB,
        nr::MODE_MAP_DUMB,
        nr::MODE_DESTROY_DUMB,
        nr::MODE_GETPLANERESOURCES,
        nr::MODE_GETPLANE,
        nr::MODE_ADDFB2,
        nr::MODE_OBJ_GETPROPERTIES,
        nr::MODE_ATOMIC,
        nr::MODE_CREATEPROPBLOB,
        nr::MODE_DESTROYPROPBLOB,
        nr::MODE_SETCRTC,
        nr::MODE_PAGE_FLIP,
        nr::MODE_DIRTYFB,
        0x77,
    ];
    for seed in 1..400u64 {
        let mut g = Rng(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) | 1);
        let mut w = World::new();
        w.drm.open(2, Node::Render).unwrap();
        let h = w.dumb(MASTER);
        let fb = w.fb(MASTER, h);
        let blob = w.mode_blob(MASTER);
        let on = on_sets(fb, blob);
        let _ = w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0);
        for _ in 0..60 {
            let n = g.pick(&nrs);
            let sz = g.pick(&[0usize, 4, 12, 16, 24, 32, 64, 104, 200]);
            let mut a: Vec<u8> = (0..sz).map(|_| g.next() as u8).collect();
            // Some fields are pointers into the memory, some small numbers.
            for i in (0..sz.saturating_sub(7)).step_by(8) {
                match g.below(4) {
                    0 => a[i..i + 8].copy_from_slice(&(BASE + g.below(MEM as u64)).to_le_bytes()),
                    1 => a[i..i + 8].copy_from_slice(&g.below(70).to_le_bytes()),
                    _ => {}
                }
            }
            let mem: Vec<u8> = (0..256).map(|_| g.next() as u8).collect();
            w.env.put(ARRAYS, &mem);
            w.env.put(ARG, &a);
            let file = g.pick(&[MASTER, 2, 3]);
            let dir = g.pick(&[1u32, 2, 3]);
            let cmd = (dir << 30) | ((sz as u32) << 16) | (uapi::IOCTL_BASE << 8) | n;
            let c = w.caller(file);
            let _ = w.drm.ioctl(&c, cmd, ARG, &mut w.env);
            w.now += g.below(40_000_000);
            w.drm.expire(w.now);
            let _ = w.drm.read_events(MASTER, w.now, g.below(100) as usize);
            w.drm.audit();
        }
    }
}

/// After every file is closed and what was shown has gone by, the device holds nothing: no
/// buffer, framebuffer, blob or master. What a descriptor holds is the embedder's.
#[test]
fn law_closing_every_file_leaves_nothing() {
    for seed in 1..60u64 {
        let mut g = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut w = World::new();
        w.drm.open(2, Node::Render).unwrap();
        w.drm.open(3, Node::Primary).unwrap();
        let mut made = 0;
        for _ in 0..30 {
            match g.below(6) {
                0 => {
                    w.dumb(MASTER);
                    made += 1;
                }
                1 => {
                    let h = w.dumb(MASTER);
                    let fb = w.fb(MASTER, h);
                    let blob = w.mode_blob(MASTER);
                    let on = on_sets(fb, blob);
                    let _ = w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0);
                    made += 1;
                }
                2 => {
                    // Exported by the master, imported by the render node.
                    let h = w.dumb(MASTER);
                    let (_, b) = w
                        .call(
                            MASTER,
                            nr::PRIME_HANDLE_TO_FD,
                            size::PRIME_HANDLE,
                            &le32(&[h, 0, 0]),
                        )
                        .unwrap();
                    let fd = r32(&b, 8);
                    w.call(
                        2,
                        nr::PRIME_FD_TO_HANDLE,
                        size::PRIME_HANDLE,
                        &le32(&[0, 0, fd]),
                    )
                    .unwrap();
                    made += 1;
                }
                3 => {
                    w.mode_blob(3);
                }
                _ => {
                    w.now += g.below(30_000_000);
                    w.drm.expire(w.now);
                }
            }
        }
        w.drm.audit();
        assert!(made == 0 || w.drm.buffers().count() > 0);
        for f in [MASTER, 2, 3] {
            w.drm.release(f, w.now);
        }
        w.settle();
        assert_eq!(w.drm.buffers().count(), 0, "seed {seed}");
        assert!(w.drm.fbs.is_empty() && w.drm.blobs.is_empty() && w.drm.master.is_none());
        assert!(w.drm.files.is_empty() && w.drm.waiters.is_empty());
    }
}

/// A modeset and a flip: each shown at the vblank after it, its event read then with that
/// vblank's number and time, and not before.
#[test]
fn a_flip_is_shown_at_the_next_vblank_with_its_event() {
    let mut w = World::new();
    let (h1, h2) = (w.dumb(MASTER), w.dumb(MASTER));
    let (fb1, fb2) = (w.fb(MASTER, h1), w.fb(MASTER, h2));
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb1, blob);
    assert_eq!(w.drm.next_deadline(), None);
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
        .unwrap();
    // 60 Hz from 0: vblank 1 at 16,666,667 ns.
    assert_eq!(w.drm.next_deadline(), Some(16_666_667));
    w.now = 16_666_667;
    let s = w.drm.expire(w.now);
    assert_eq!((s[0].vblank, s[0].view.map(|v| v.buf)), (1, Some(1000)));
    assert_eq!(w.drm.next_deadline(), None);
    w.now = 20_000_000;
    w.commit(
        MASTER,
        fl::NONBLOCK | fl::PAGE_FLIP_EVENT,
        &[(PLANE, p::FB_ID, u64::from(fb2))],
        0xabcd,
    )
    .unwrap();
    assert_eq!(w.drm.read_events(MASTER, w.now, 64), Err(Errno::EAGAIN));
    assert_eq!(w.drm.events_ready(MASTER, w.now), (false, Some(33_333_334)));
    // A second flip before the first is shown: busy.
    assert_eq!(
        w.commit(
            MASTER,
            fl::NONBLOCK,
            &[(PLANE, p::FB_ID, u64::from(fb1))],
            0
        ),
        Err(Errno::EBUSY)
    );
    w.now = 33_333_334;
    let s = w.drm.expire(w.now);
    assert_eq!((s[0].vblank, s[0].view.map(|v| v.buf)), (2, Some(1001)));
    let e = w.drm.read_events(MASTER, w.now, 64).unwrap();
    assert_eq!(e.len(), 32);
    assert_eq!((r32(&e, 0), r32(&e, 4)), (uapi::event::FLIP_COMPLETE, 32));
    assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0xabcd);
    assert_eq!(
        (r32(&e, 16), r32(&e, 20), r32(&e, 24), r32(&e, 28)),
        (0, 33_333, 2, CRTC)
    );
}

/// A blocking commit waits for its vblank; run again from the same place it does not commit
/// again or make a second fence, and answers once the vblank came.
#[test]
fn a_blocking_commit_run_again_commits_once() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let fb = w.fb(MASTER, h);
    let blob = w.mode_blob(MASTER);
    let mut on = on_sets(fb, blob);
    let fence_at = ARRAYS + 0x2000;
    on.push((CRTC, p::OUT_FENCE_PTR, fence_at));
    let r = w.commit(MASTER, fl::ALLOW_MODESET, &on, 0).unwrap();
    assert_eq!(
        r,
        Outcome::Block {
            until: 16_666_667,
            signal: OnSignal::Wait
        }
    );
    assert_eq!(w.env.fences.len(), 1);
    let fd = r32(&w.env.get(fence_at, 4), 0) as i32;
    assert_eq!(w.env.fences.get(&fd), Some(&16_666_667));
    // Run again early (a signal came): still waiting, nothing made again.
    w.now = 5;
    let r = w.commit(MASTER, fl::ALLOW_MODESET, &on, 0).unwrap();
    assert_eq!(
        r,
        Outcome::Block {
            until: 16_666_667,
            signal: OnSignal::Wait
        }
    );
    assert_eq!((w.env.fences.len(), w.drm.pending.len()), (1, 1));
    w.now = 16_666_667;
    assert_eq!(
        w.commit(MASTER, fl::ALLOW_MODESET, &on, 0),
        Ok(Outcome::Done(0))
    );
    assert_eq!(w.env.fences.len(), 1);
}

/// `WAIT_VBLANK`'s relative request is written back as the absolute one it came to, so the call
/// run again waits for the same vblank and answers it.
#[test]
fn wait_vblank_fixes_its_target_at_the_first_call() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let fb = w.fb(MASTER, h);
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb, blob);
    assert_eq!(
        w.call(
            MASTER,
            nr::WAIT_VBLANK,
            size::WAIT_VBLANK,
            &le32(&[uapi::vblank::RELATIVE, 1])
        )
        .map(|x| x.0),
        Err(Errno::EINVAL),
        "the CRTC is off"
    );
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
        .unwrap();
    w.now = 40_000_000; // past vblank 2
    let (r, b) = w
        .call(
            MASTER,
            nr::WAIT_VBLANK,
            size::WAIT_VBLANK,
            &le32(&[uapi::vblank::RELATIVE, 2]),
        )
        .unwrap();
    assert_eq!(
        r,
        Outcome::Block {
            until: 66_666_667,
            signal: OnSignal::Interrupt
        }
    );
    assert_eq!((r32(&b, 0), r32(&b, 4)), (uapi::vblank::ABSOLUTE, 4));
    // Run again later with what was written back: the same target.
    w.now = 50_000_000;
    let (r, _) = w
        .call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &b)
        .unwrap();
    assert_eq!(
        r,
        Outcome::Block {
            until: 66_666_667,
            signal: OnSignal::Interrupt
        }
    );
    w.now = 66_666_667;
    let (r, b) = w
        .call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &b)
        .unwrap();
    assert_eq!(r, Outcome::Done(0));
    assert_eq!(r32(&b, 4), 4);
    assert_eq!(u64::from_le_bytes(b[8..16].try_into().unwrap()), 0);
    assert_eq!(u64::from_le_bytes(b[16..24].try_into().unwrap()), 66_666);
}

/// The bounds: event space (`ENOMEM`), handles, the render node's refusals.
#[test]
fn bounds_and_refusals() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let (fb1, fb2) = (w.fb(MASTER, h), w.fb(MASTER, h));
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb1, blob);
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
        .unwrap();
    // 128 events fill 4096 bytes; the 129th flip is refused while none is read.
    for i in 0..129u64 {
        w.settle();
        let fb = if i % 2 == 0 { fb2 } else { fb1 };
        let r = w.commit(
            MASTER,
            fl::NONBLOCK | fl::PAGE_FLIP_EVENT,
            &[(PLANE, p::FB_ID, u64::from(fb))],
            i,
        );
        if i < 128 {
            r.unwrap();
        } else {
            assert_eq!(r, Err(Errno::ENOMEM));
        }
    }
    assert_eq!(w.drm.read_events(MASTER, w.now, 4096).unwrap().len(), 4096);
    // The render node: no modesetting, no master.
    w.drm.open(2, Node::Render).unwrap();
    assert_eq!(
        w.call(2, nr::MODE_GETRESOURCES, size::CARD_RES, &[])
            .map(|x| x.0),
        Err(Errno::EACCES)
    );
    assert_eq!(
        w.call(2, nr::SET_MASTER, 0, &[]).map(|x| x.0),
        Err(Errno::EACCES)
    );
    // A second primary file is no master; a non-admin cannot take it.
    w.drm.open(3, Node::Primary).unwrap();
    assert_eq!(w.commit(3, 0, &[], 0), Err(Errno::EACCES));
    assert_eq!(
        w.call(3, nr::SET_MASTER, 0, &[]).map(|x| x.0),
        Err(Errno::EBUSY)
    );
    // TEST_ONLY with an event is refused.
    assert_eq!(
        w.commit(MASTER, fl::TEST_ONLY | fl::PAGE_FLIP_EVENT, &[], 0),
        Err(Errno::EINVAL)
    );
}

/// A vblank event answers the call at once and is read at its vblank, in time order with a
/// flip's event; a read too short for one event reads nothing and loses nothing.
#[test]
fn vblank_events_come_in_time_order() {
    let mut w = World::new();
    let (h1, h2) = (w.dumb(MASTER), w.dumb(MASTER));
    let (fb1, fb2) = (w.fb(MASTER, h1), w.fb(MASTER, h2));
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb1, blob);
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
        .unwrap();
    w.settle();
    // An event for three vblanks on, then a flip shown at the next.
    let ty = uapi::vblank::RELATIVE | uapi::vblank::EVENT;
    let mut req = le32(&[ty, 3]);
    req.extend(le64(&[0x5151]));
    let (r, b) = w
        .call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &req)
        .unwrap();
    assert_eq!(r, Outcome::Done(0));
    assert_eq!(r32(&b, 4), 4);
    w.commit(
        MASTER,
        fl::NONBLOCK | fl::PAGE_FLIP_EVENT,
        &[(PLANE, p::FB_ID, u64::from(fb2))],
        0x7777,
    )
    .unwrap();
    w.now = w.drm.vblank_time(2);
    w.drm.expire(w.now);
    assert_eq!(w.drm.read_events(MASTER, w.now, 31), Ok(Vec::new()));
    let e = w.drm.read_events(MASTER, w.now, 64).unwrap();
    assert_eq!((r32(&e, 0), r32(&e, 24)), (uapi::event::FLIP_COMPLETE, 2));
    assert_eq!(w.drm.read_events(MASTER, w.now, 64), Err(Errno::EAGAIN));
    assert_eq!(
        w.drm.events_ready(MASTER, w.now),
        (false, Some(w.drm.vblank_time(4)))
    );
    w.now = w.drm.vblank_time(4);
    let e = w.drm.read_events(MASTER, w.now, 64).unwrap();
    assert_eq!((r32(&e, 0), r32(&e, 24)), (uapi::event::VBLANK, 4));
    assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0x5151);
    // Without the CRTC, and for another CRTC: refused.
    let mut req = le32(&[uapi::vblank::RELATIVE | (1 << 1), 1]);
    req.extend(le64(&[0]));
    assert_eq!(
        w.call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &req)
            .map(|x| x.0),
        Err(Errno::EINVAL)
    );
}

/// A file closed while its framebuffer is shown takes the plane off: black at the next vblank,
/// the buffer let go of once shown no more.
#[test]
fn closing_the_file_that_shows_turns_the_display_off() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let fb = w.fb(MASTER, h);
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb, blob);
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
        .unwrap();
    w.settle();
    w.drm.release(MASTER, w.now);
    assert!(w.drm.holds(1000));
    w.now += 1;
    let t = w.drm.next_deadline().unwrap();
    let s = w.drm.expire(t);
    assert_eq!(s.last().map(|s| s.view), Some(None));
    assert!(!w.drm.holds(1000));
    assert_eq!(w.drm.take_forgotten(), vec![1000]);
}

/// What a file may hold is bounded: framebuffers, blobs (count and bytes), handles.
#[test]
fn law_what_a_file_holds_is_bounded() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    for _ in 0..crate::MAX_FBS {
        w.fb(MASTER, h);
    }
    let mut a = le32(&[
        0,
        MODE.width,
        MODE.height,
        uapi::format::XRGB8888,
        0,
        h,
        0,
        0,
        0,
    ]);
    a.extend(le32(&[MODE.width * 4]));
    assert_eq!(
        w.call(MASTER, nr::MODE_ADDFB2, size::FB_CMD2, &a)
            .map(|x| x.0),
        Err(Errno::ENOMEM)
    );
    for _ in 0..crate::MAX_BLOBS {
        w.mode_blob(MASTER);
    }
    let mut a = le64(&[ARRAYS]);
    a.extend(le32(&[4, 0]));
    assert_eq!(
        w.call(MASTER, nr::MODE_CREATEPROPBLOB, size::CREATE_BLOB, &a)
            .map(|x| x.0),
        Err(Errno::ENOMEM)
    );
    w.drm.open(2, Node::Primary).unwrap();
    let mut a = le64(&[ARRAYS]);
    a.extend(le32(&[crate::MAX_BLOB_BYTES as u32 + 1, 0]));
    assert_eq!(
        w.call(2, nr::MODE_CREATEPROPBLOB, size::CREATE_BLOB, &a)
            .map(|x| x.0),
        Err(Errno::ENOMEM)
    );
    for _ in 0..crate::MAX_HANDLES {
        w.dumb(2);
    }
    let a = le32(&[1, 1, 32, 0]);
    assert_eq!(
        w.call(2, nr::MODE_CREATE_DUMB, size::CREATE_DUMB, &a)
            .map(|x| x.0),
        Err(Errno::ENOMEM)
    );
    // Closed, every one of them goes.
    w.drm.release(MASTER, w.now);
    w.drm.release(2, w.now);
    assert_eq!(w.drm.buffers().count(), 0);
    assert!(w.drm.blobs.is_empty() && w.drm.fbs.is_empty());
}

/// A blocking commit run again only waits, whatever changed meanwhile (the master dropped by
/// another thread); a commit whose structure cannot be written back fails `EFAULT` and leaves
/// no note, so the next commit from the same place is made.
#[test]
fn a_blocking_commits_note_serves_its_run_again_only() {
    let mut w = World::new();
    let (h1, h2) = (w.dumb(MASTER), w.dumb(MASTER));
    let (fb1, fb2) = (w.fb(MASTER, h1), w.fb(MASTER, h2));
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb1, blob);
    let until = 16_666_667;
    assert_eq!(
        w.commit(MASTER, fl::ALLOW_MODESET, &on, 0),
        Ok(Outcome::Block {
            until,
            signal: OnSignal::Wait
        })
    );
    // Another thread drops the master; the call run again is not refused for it.
    let mut other = w.caller(MASTER);
    other.tid = 8;
    w.env.put(ARG, &[]);
    w.drm
        .ioctl(&other, drm_iowr(nr::DROP_MASTER, 0), ARG, &mut w.env)
        .unwrap();
    w.now = until;
    assert_eq!(
        w.commit(MASTER, fl::ALLOW_MODESET, &on, 0),
        Ok(Outcome::Done(0))
    );
    assert_eq!(w.drm.pending.len(), 1);
    w.drm
        .ioctl(&other, drm_iowr(nr::SET_MASTER, 0), ARG, &mut w.env)
        .unwrap();
    w.settle();
    // The structure readable, not writable: the commit is made, the call fails, no note.
    w.env.read_only = Some(ARG..ARG + 1);
    let flip = [(PLANE, p::FB_ID, u64::from(fb2))];
    assert_eq!(w.commit(MASTER, 0, &flip, 0), Err(Errno::EFAULT));
    assert!(w.drm.waiters.is_empty());
    w.env.read_only = None;
    w.settle();
    let flip = [(PLANE, p::FB_ID, u64::from(fb1))];
    assert!(matches!(
        w.commit(MASTER, 0, &flip, 0),
        Ok(Outcome::Block { .. })
    ));
    assert_eq!(w.drm.state.plane_fb, fb1);
}

/// `OUT_FENCE_PTR` gets -1 as it is set, `TEST_ONLY` too; an address that cannot be written
/// fails the commit, `TEST_ONLY` too. `PAGE_FLIP_EVENT` with no CRTC in the commit is refused.
#[test]
fn out_fence_pointers_and_events_without_a_crtc() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let fb = w.fb(MASTER, h);
    let blob = w.mode_blob(MASTER);
    let mut on = on_sets(fb, blob);
    on.push((CRTC, p::OUT_FENCE_PTR, OUT_GOOD));
    w.env.put(OUT_GOOD, &7u32.to_le_bytes());
    let test = fl::ALLOW_MODESET | fl::TEST_ONLY;
    assert_eq!(w.commit(MASTER, test, &on, 0), Ok(Outcome::Done(0)));
    assert_eq!(w.env.get(OUT_GOOD, 4), (-1i32).to_le_bytes());
    assert!(w.env.fences.is_empty());
    let last = on.len() - 1;
    on[last].2 = OUT_BAD;
    assert_eq!(w.commit(MASTER, test, &on, 0), Err(Errno::EFAULT));
    assert_eq!(
        w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0),
        Err(Errno::EFAULT)
    );
    // A commit refused after the pointer was set leaves -1 there.
    on[last].2 = OUT_GOOD;
    on[7].2 = 1;
    w.env.put(OUT_GOOD, &7u32.to_le_bytes());
    assert_eq!(
        w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0),
        Err(Errno::EINVAL)
    );
    assert_eq!(w.env.get(OUT_GOOD, 4), (-1i32).to_le_bytes());
    // The display off, a plane's property alone brings no CRTC in.
    let ev = fl::NONBLOCK | fl::PAGE_FLIP_EVENT;
    assert_eq!(
        w.commit(MASTER, ev, &[(PLANE, p::SRC_X, 0)], 0),
        Err(Errno::EINVAL)
    );
    // A huge count of objects with nothing to set is refused before any is read.
    let mut a = le32(&[fl::NONBLOCK, u32::MAX]);
    a.extend(le64(&[ARRAYS, ARRAYS, ARRAYS, ARRAYS, 0, 0]));
    assert_eq!(
        w.call(MASTER, nr::MODE_ATOMIC, size::ATOMIC, &a)
            .map(|x| x.0),
        Err(Errno::EINVAL)
    );
}

/// `WAIT_VBLANK` gives up after 3 s (`EBUSY`), ends when the CRTC is turned off, and after
/// [`Drm::wait_ended`] (a signal) the call made again is a new one.
#[test]
fn wait_vblank_gives_up_and_ends_with_the_crtc() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let fb = w.fb(MASTER, h);
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb, blob);
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &on, 0)
        .unwrap();
    w.settle();
    let start = w.now;
    let vbl = |n: u32| {
        let mut r = le32(&[uapi::vblank::RELATIVE, n]);
        r.extend(le64(&[0, 0]));
        r
    };
    // 300 vblanks on is past 3 s: it waits until then and gives up.
    let (r, b) = w
        .call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &vbl(300))
        .unwrap();
    let give_up = start + 3_000_000_000;
    assert_eq!(
        r,
        Outcome::Block {
            until: give_up,
            signal: OnSignal::Interrupt
        }
    );
    w.now = give_up;
    assert_eq!(
        w.call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &b)
            .map(|x| x.0),
        Err(Errno::EBUSY)
    );
    // Interrupted (a signal), then called again: a new wait of its own 3 s.
    let (_, b) = w
        .call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &vbl(300))
        .unwrap();
    w.drm.wait_ended(7);
    w.now += 1_000_000_000;
    let (r, _) = w
        .call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &b)
        .unwrap();
    assert_eq!(
        r,
        Outcome::Block {
            until: w.now + 3_000_000_000,
            signal: OnSignal::Interrupt
        }
    );
    // The CRTC turned off by another thread: the wait ends, with success.
    let off = [
        (CRTC, p::ACTIVE, 0),
        (CRTC, p::MODE_ID, 0),
        (CONNECTOR, p::CRTC_ID, 0),
        (PLANE, p::FB_ID, 0),
        (PLANE, p::CRTC_ID, 0),
    ];
    let saved = w.env.get(ARG, size::WAIT_VBLANK);
    w.tid = 8;
    w.commit(MASTER, fl::ALLOW_MODESET | fl::NONBLOCK, &off, 0)
        .unwrap();
    w.tid = 7;
    assert!(w.drm.take_vblank_wake());
    let (r, _) = w
        .call(MASTER, nr::WAIT_VBLANK, size::WAIT_VBLANK, &saved)
        .unwrap();
    assert_eq!(r, Outcome::Done(0));
}

impl World {
    /// `SETCRTC` of `fb` from (`x`, `y`) with `mode` on `conns`; no mode: off.
    fn set_crtc(
        &mut self,
        fb: u32,
        xy: (u32, u32),
        conns: &[u32],
        mode: Option<[u8; size::MODEINFO]>,
    ) -> Result<Outcome, Errno> {
        self.env.put(ARRAYS, &le32(conns));
        let mut a = le64(&[ARRAYS]);
        a.extend(le32(&[conns.len() as u32, CRTC, fb, xy.0, xy.1, 0]));
        a.extend(le32(&[u32::from(mode.is_some())]));
        a.extend(mode.unwrap_or([0; size::MODEINFO]));
        self.call(MASTER, nr::MODE_SETCRTC, size::CRTC, &a)
            .map(|r| r.0)
    }

    /// `PAGE_FLIP` to `fb` with `flags`.
    fn page_flip(&mut self, fb: u32, flags: u32, user_data: u64) -> Result<Outcome, Errno> {
        let mut a = le32(&[CRTC, fb, flags, 0]);
        a.extend(le64(&[user_data]));
        self.call(MASTER, nr::MODE_PAGE_FLIP, size::PAGE_FLIP, &a)
            .map(|r| r.0)
    }

    /// `DIRTYFB` of `fb` with one clip.
    fn dirty_fb(&mut self, fb: u32) -> Result<Outcome, Errno> {
        self.env.put(ARRAYS, &[0, 0, 0, 0, 4, 0, 4, 0]);
        let mut a = le32(&[fb, 0, 0, 1]);
        a.extend(le64(&[ARRAYS]));
        self.call(MASTER, nr::MODE_DIRTYFB, size::FB_DIRTY, &a)
            .map(|r| r.0)
    }
}

/// `SETCRTC`, `PAGE_FLIP` and `DIRTYFB` are commits of the same state as atomic ones: a
/// modeset that blocks and is made once, a flip with its event, a framebuffer taken again;
/// refused as the atomic check refuses, the mode's blob gone with a refusal and with the mode.
#[test]
fn the_legacy_calls_are_commits() {
    let mut w = World::new();
    let (h1, h2) = (w.dumb(MASTER), w.dumb(MASTER));
    let (fb1, fb2) = (w.fb(MASTER, h1), w.fb(MASTER, h2));
    let mode = crate::kms::modeinfo(MODE);
    let blobs = w.drm.blobs.len();
    // Refusals: no blob is left behind.
    let other = crate::kms::modeinfo(Mode { width: 32, ..MODE });
    let refused = [
        (
            w.set_crtc(fb1, (0, 0), &[CONNECTOR], Some(other)),
            Errno::EINVAL,
        ),
        (w.set_crtc(fb1, (0, 0), &[], Some(mode)), Errno::EINVAL),
        (w.set_crtc(fb1, (0, 0), &[CONNECTOR], None), Errno::EINVAL),
        (w.set_crtc(fb1, (0, 0), &[CRTC], Some(mode)), Errno::ENOENT),
        (
            w.set_crtc(999, (0, 0), &[CONNECTOR], Some(mode)),
            Errno::ENOENT,
        ),
        (
            w.set_crtc(u32::MAX, (0, 0), &[CONNECTOR], Some(mode)),
            Errno::EINVAL,
        ),
        (
            w.set_crtc(fb1, (1, 0), &[CONNECTOR], Some(mode)),
            Errno::ENOSPC,
        ),
        (
            w.set_crtc(fb1, (1 << 16, 0), &[CONNECTOR], Some(mode)),
            Errno::ERANGE,
        ),
        (w.page_flip(fb2, 0, 0), Errno::EBUSY),
    ];
    for (r, e) in refused {
        assert_eq!(r, Err(e));
    }
    assert_eq!(w.drm.blobs.len(), blobs);
    w.drm.audit();
    // The modeset blocks until vblank 1 and, run again, is made once.
    let until = 16_666_667;
    let r = w.set_crtc(fb1, (0, 0), &[CONNECTOR], Some(mode));
    let wait = Outcome::Block {
        until,
        signal: OnSignal::Wait,
    };
    assert_eq!(r, Ok(wait));
    assert_eq!(w.set_crtc(fb1, (0, 0), &[CONNECTOR], Some(mode)), Ok(wait));
    assert_eq!(w.drm.pending.len(), 1);
    w.now = until;
    assert_eq!(
        w.set_crtc(fb1, (0, 0), &[CONNECTOR], Some(mode)),
        Ok(Outcome::Done(0))
    );
    let s = w.drm.expire(w.now);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].view.map(|v| v.buf), w.drm.fbs.get(&fb1).map(|f| f.buf));
    let blob = w.props(MASTER, CRTC)[1].1;
    assert_ne!(blob, 0);
    // The same mode again keeps its blob; a non-blocking flip with its event.
    w.now += 1;
    assert_eq!(
        w.set_crtc(u32::MAX, (0, 0), &[CONNECTOR], Some(mode)),
        Ok(Outcome::Block {
            until: 33_333_334,
            signal: OnSignal::Wait
        })
    );
    assert_eq!(w.props(MASTER, CRTC)[1].1, blob);
    w.settle();
    assert_eq!(w.page_flip(fb2, 0x02, 0), Err(Errno::EINVAL));
    assert_eq!(w.page_flip(fb2, 0x04, 0), Err(Errno::EINVAL));
    assert_eq!(w.page_flip(999, 0, 0), Err(Errno::ENOENT));
    assert_eq!(
        w.page_flip(fb2, fl::PAGE_FLIP_EVENT, 0x77),
        Ok(Outcome::Done(0))
    );
    assert_eq!(w.page_flip(fb1, 0, 0), Err(Errno::EBUSY));
    w.settle();
    assert_eq!(
        w.drm.showing().map(|v| v.buf),
        w.drm.fbs.get(&fb2).map(|f| f.buf)
    );
    let e = w.drm.read_events(MASTER, w.now, 64).unwrap();
    assert_eq!(r32(&e, 0), uapi::event::FLIP_COMPLETE);
    assert_eq!(u64::from_le_bytes(e[8..16].try_into().unwrap()), 0x77);
    // DIRTYFB of what is shown takes it again at the next vblank; of another, nothing.
    assert_eq!(w.dirty_fb(fb1), Ok(Outcome::Done(0)));
    assert_eq!(w.drm.next_deadline(), None);
    assert_eq!(w.dirty_fb(fb2), Ok(Outcome::Done(0)));
    let next = w.drm.next_deadline().unwrap();
    assert!(next > w.now);
    let s = w.drm.expire(next);
    assert_eq!(s[0].view.map(|v| v.buf), w.drm.fbs.get(&fb2).map(|f| f.buf));
    // Off: the mode's blob goes with it.
    w.now = next;
    assert!(matches!(
        w.set_crtc(0, (0, 0), &[], None),
        Ok(Outcome::Block { .. })
    ));
    assert_eq!(w.drm.blobs.len(), blobs);
    w.settle();
    assert_eq!(w.drm.showing(), None);
    w.drm.audit();
}

/// A device that has made buffers, framebuffers, blobs and commits, with events queued and a
/// flip to be shown.
fn busy_world(seed: u64) -> World {
    let mut g = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let mut w = World::new();
    w.drm.open(2, Node::Render).unwrap();
    let (h1, h2) = (w.dumb(MASTER), w.dumb(MASTER));
    let (fb1, fb2) = (w.fb(MASTER, h1), w.fb(MASTER, h2));
    let blob = w.mode_blob(MASTER);
    w.commit(
        MASTER,
        fl::ALLOW_MODESET | fl::NONBLOCK,
        &on_sets(fb1, blob),
        0,
    )
    .unwrap();
    for _ in 0..g.below(4) {
        w.dumb(2);
    }
    w.call(MASTER, nr::MODE_MAP_DUMB, size::MAP_DUMB, &le32(&[h2]))
        .unwrap();
    w.now += g.below(40_000_000);
    w.drm.expire(w.now);
    let fb = if g.below(2) == 0 { fb2 } else { fb1 };
    let flip = [(PLANE, p::FB_ID, u64::from(fb))];
    let _ = w.commit(MASTER, fl::NONBLOCK | fl::PAGE_FLIP_EVENT, &flip, seed);
    w
}

/// Bytes the device saved load as the same device, and any other bytes are refused or load as
/// a device that saves them back unchanged (one encoding a state) and passes every check.
#[test]
fn law_saved_bytes_load_as_they_were_and_others_are_refused() {
    for seed in 1..40u64 {
        let w = busy_world(seed);
        let bytes = w.drm.save();
        assert_eq!(Drm::load(&bytes).as_ref(), Ok(&w.drm));
        let mut g = Rng(seed | 1);
        for _ in 0..200 {
            let mut b = bytes.clone();
            match g.below(3) {
                0 => {
                    let i = g.below(b.len() as u64) as usize;
                    b[i] ^= 1 << g.below(8);
                }
                1 => b.truncate(g.below(b.len() as u64) as usize),
                _ => b.push(g.next() as u8),
            }
            if let Ok(d) = Drm::load(&b) {
                assert_eq!(d.save(), b);
                d.audit();
            }
        }
    }
}

/// Loading refuses a state the device cannot be in, though its bytes are well formed.
#[test]
fn states_the_device_cannot_be_in_are_refused() {
    let w = busy_world(3);
    let fb = *w.drm.fbs.keys().next().unwrap();
    let file = *w.drm.files.keys().next().unwrap();
    type Break = fn(&mut Drm, u32, u64);
    let breaks: [(&str, Break); 7] = [
        ("a framebuffer", |d, fb, _| {
            d.fbs.get_mut(&fb).unwrap().pitch = 1 << 30;
        }),
        ("a framebuffer", |d, fb, _| {
            d.fbs.get_mut(&fb).unwrap().format = 0x2020_2020;
        }),
        ("an event", |d, _, f| {
            let e = d.files.get_mut(&f).unwrap().events.front_mut().unwrap();
            e.bytes[0] = 9;
        }),
        ("the commits to show", |d, _, _| {
            let p = d.pending.front().copied().unwrap();
            d.pending.push_back(p);
        }),
        ("the modesetting state", |d, _, _| d.state.crtc_w += 1),
        ("the modesetting state", |d, _, _| d.state.mode_blob = 9999),
        ("a wait", |d, _, f| {
            d.waiters.insert(
                9,
                crate::Waiter {
                    file: f + 100,
                    pc: 0,
                    arg: 0,
                    until: 0,
                    kind: crate::WaitKind::Commit {
                        nr: nr::MODE_ATOMIC,
                    },
                },
            );
        }),
    ];
    for (what, f) in breaks {
        let mut d = w.drm.clone();
        f(&mut d, fb, file);
        assert_eq!(
            Drm::load(&d.save()),
            Err(crate::LoadError::Malformed(what)),
            "{what}"
        );
    }
    let mut b = w.drm.save();
    b[0] = 2;
    assert_eq!(Drm::load(&b), Err(crate::LoadError::Version(2)));
}

/// A blocking commit's note goes with the state: its call run again after a load only waits,
/// and answers at its vblank, the commit made once.
#[test]
fn a_blocking_commit_waits_on_across_a_load() {
    let mut w = World::new();
    let h = w.dumb(MASTER);
    let fb = w.fb(MASTER, h);
    let blob = w.mode_blob(MASTER);
    let on = on_sets(fb, blob);
    let wait = Outcome::Block {
        until: 16_666_667,
        signal: OnSignal::Wait,
    };
    assert_eq!(w.commit(MASTER, fl::ALLOW_MODESET, &on, 0), Ok(wait));
    w.drm = Drm::load(&w.drm.save()).unwrap();
    w.now = 9;
    assert_eq!(w.commit(MASTER, fl::ALLOW_MODESET, &on, 0), Ok(wait));
    w.drm = Drm::load(&w.drm.save()).unwrap();
    w.now = 16_666_667;
    assert_eq!(
        w.commit(MASTER, fl::ALLOW_MODESET, &on, 0),
        Ok(Outcome::Done(0))
    );
    assert_eq!(w.drm.pending.len(), 1);
    assert_eq!(w.env.fences.len(), 0);
}
