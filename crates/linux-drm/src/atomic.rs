//! `MODE_ATOMIC`: a commit checked whole, applied to the state at once and shown at a vblank.

use wasmshim_linux_abi::Errno;

use crate::kms::{self, CRTC, p};
use crate::uapi::{atomic as fl, event, nr, object, size};
use crate::{
    Caller, Drm, Env, MAX_ASSIGNMENTS, OnSignal, Outcome, Pending, State, View, WaitKind, Waiter,
    get32, get64, user32, user64,
};

/// What a commit asks beside the state.
#[derive(Default)]
pub(crate) struct Asks {
    /// `OUT_FENCE_PTR`: where to write the out-fence's descriptor (-1 is written there as the
    /// property is set).
    pub out_fence: Option<u64>,
    /// `IN_FENCE_FD`: when the in-fence signals.
    pub in_fence: Option<u64>,
    /// Which kinds of object the commit names.
    pub crtc: bool,
    pub plane: bool,
    pub connector: bool,
}

impl Asks {
    /// Whether the CRTC is in the commit: named, or the CRTC of a plane or connector named,
    /// before or after (Linux's `drm_atomic_get_*_state` add it so).
    fn has_crtc(&self, old: &State, new: &State) -> bool {
        self.crtc
            || (self.plane && (old.plane_crtc != 0 || new.plane_crtc != 0))
            || (self.connector && (old.conn_crtc != 0 || new.conn_crtc != 0))
    }
}

impl Drm {
    /// `MODE_ATOMIC`.
    ///
    /// Decided here, from knowledge of Linux and unchecked against it: `TEST_ONLY` with
    /// `PAGE_FLIP_EVENT` is `EINVAL`; `PAGE_FLIP_EVENT` on a commit with no CRTC in it is
    /// `EINVAL`, and so is an event asked of a CRTC that is off before and after; a
    /// non-blocking commit while one is still to be shown is `EBUSY`, a blocking one is shown
    /// at the vblank after it. `OUT_FENCE_PTR` gets -1 as the property is set (an address that
    /// cannot be written fails the commit, `TEST_ONLY` too) and the fence's descriptor once the
    /// commit is made (the kernel's "Explicit Fencing Properties").
    pub(crate) fn atomic(
        &mut self,
        c: &Caller,
        arg: u64,
        b: &mut [u8],
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        let (flags, count) = (get32(b, 0), get32(b, 4));
        let (objs, counts, props, values) = (get64(b, 8), get64(b, 16), get64(b, 24), get64(b, 32));
        let (reserved, user_data) = (get64(b, 40), get64(b, 48));
        let f = self.files.get(&c.file).ok_or(Errno::EBADF)?;
        if !f.atomic
            || flags & !fl::FLAGS != 0
            || reserved != 0
            || flags & fl::PAGE_FLIP_ASYNC != 0
            || (flags & fl::TEST_ONLY != 0 && flags & fl::PAGE_FLIP_EVENT != 0)
            || count as usize > MAX_ASSIGNMENTS
        {
            return Err(Errno::EINVAL);
        }
        let mut st = self.state;
        let mut asks = Asks::default();
        let mut k = 0u64;
        for i in 0..u64::from(count) {
            let obj = user32(env, objs, i)?;
            let n = user32(env, counts, i)?;
            let kind = kms::object_kind(self, obj).ok_or(Errno::ENOENT)?;
            for _ in 0..n {
                if k >= MAX_ASSIGNMENTS as u64 {
                    return Err(Errno::EINVAL);
                }
                let prop = user32(env, props, k)?;
                let value = user64(env, values, k)?;
                k += 1;
                self.assign(&mut st, &mut asks, kind, obj, prop, value, env)?;
            }
        }
        let event = flags & fl::PAGE_FLIP_EVENT != 0;
        if event && !asks.has_crtc(&self.state, &st) {
            return Err(Errno::EINVAL);
        }
        self.check(&st, flags)?;
        if flags & fl::TEST_ONLY != 0 {
            return Ok(Outcome::Done(0));
        }
        self.commit(c, arg, nr::MODE_ATOMIC, st, &asks, flags, user_data, env)
    }

    /// Makes `st`, checked already, the state: shown at the next free vblank (not before
    /// `asks`' in-fence signals), with the out-fence and the flip event `flags` ask. A
    /// non-blocking commit while one is to be shown is `EBUSY`; a blocking one waits for its
    /// vblank, its note kept for request `nr` (see [`Drm::ioctl`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit(
        &mut self,
        c: &Caller,
        arg: u64,
        nr: u32,
        st: State,
        asks: &Asks,
        flags: u32,
        user_data: u64,
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        let event = flags & fl::PAGE_FLIP_EVENT != 0;
        let nonblock = flags & fl::NONBLOCK != 0;
        if nonblock && !self.pending.is_empty() {
            return Err(Errno::EBUSY);
        }
        if event {
            self.event_room(c.file)?;
        }
        let (at, vblank) = self.slot(c.now, asks.in_fence);
        if let Some(ptr) = asks.out_fence {
            let fd = env.new_fence(at)?;
            if env.write(ptr, &fd.to_le_bytes()).is_err() {
                env.close(fd);
                return Err(Errno::EFAULT);
            }
        }
        // Committed: what the properties read changes now, what is shown at `at`.
        self.set_state(st);
        let view = self.view_of(&st);
        self.pending.push_back(Pending { at, vblank, view });
        if event {
            self.queue_event(c.file, event::FLIP_COMPLETE, at, vblank, user_data);
        }
        if nonblock {
            return Ok(Outcome::Done(0));
        }
        self.waiters.insert(
            c.tid,
            Waiter {
                file: c.file,
                pc: c.pc,
                arg,
                until: at,
                kind: WaitKind::Commit { nr },
            },
        );
        Ok(Outcome::Block {
            until: at,
            signal: OnSignal::Wait,
        })
    }

    /// What state `st` shows.
    pub(crate) fn view_of(&self, st: &State) -> Option<View> {
        if !st.active || st.plane_fb == 0 {
            return None;
        }
        let fb = self.fbs.get(&st.plane_fb)?;
        Some(View {
            buf: fb.buf,
            format: fb.format,
            pitch: fb.pitch,
            offset: fb.offset,
            x: st.src_x >> 16,
            y: st.src_y >> 16,
        })
    }

    /// One property assignment of a commit (`drm_atomic_set_property`).
    #[allow(clippy::too_many_arguments)]
    fn assign(
        &self,
        st: &mut State,
        asks: &mut Asks,
        kind: u32,
        obj: u32,
        prop: u32,
        value: u64,
        env: &mut dyn Env,
    ) -> Result<(), Errno> {
        // The property must be one of the object's (`ENOENT`).
        match kind {
            object::CRTC => asks.crtc = true,
            object::PLANE => asks.plane = true,
            object::CONNECTOR => asks.connector = true,
            _ => {}
        }
        if !kms::object_props(st, obj, true)
            .iter()
            .any(|(id, _)| *id == prop)
        {
            return Err(Errno::ENOENT);
        }
        let u32v = || u32::try_from(value).map_err(|_| Errno::EINVAL);
        let signed = || i32::try_from(value as i64).map_err(|_| Errno::EINVAL);
        match (kind, prop) {
            (object::PLANE, p::FB_ID) => {
                let id = u32v()?;
                if id != 0 && !self.fbs.contains_key(&id) {
                    return Err(Errno::EINVAL);
                }
                st.plane_fb = id;
            }
            (object::PLANE, p::CRTC_ID) => {
                let id = u32v()?;
                if id != 0 && id != CRTC {
                    return Err(Errno::EINVAL);
                }
                st.plane_crtc = id;
            }
            (object::PLANE, p::CRTC_X) => st.crtc_x = signed()?,
            (object::PLANE, p::CRTC_Y) => st.crtc_y = signed()?,
            (object::PLANE, p::CRTC_W) => st.crtc_w = u32v().and_then(non_negative)?,
            (object::PLANE, p::CRTC_H) => st.crtc_h = u32v().and_then(non_negative)?,
            (object::PLANE, p::SRC_X) => st.src_x = u32v()?,
            (object::PLANE, p::SRC_Y) => st.src_y = u32v()?,
            (object::PLANE, p::SRC_W) => st.src_w = u32v()?,
            (object::PLANE, p::SRC_H) => st.src_h = u32v()?,
            (object::PLANE, p::IN_FENCE_FD) => {
                let fd = value as i64;
                if fd < -1 || fd > i64::from(i32::MAX) {
                    return Err(Errno::EINVAL);
                }
                // Set once a commit (`EINVAL` the second time).
                if fd >= 0 {
                    if asks.in_fence.is_some() {
                        return Err(Errno::EINVAL);
                    }
                    asks.in_fence = Some(env.fence(fd as i32)?);
                }
            }
            (object::CRTC, p::ACTIVE) => {
                if value > 1 {
                    return Err(Errno::EINVAL);
                }
                st.active = value == 1;
            }
            (object::CRTC, p::MODE_ID) => {
                let id = u32v()?;
                if id != 0 {
                    let blob = self.blobs.get(&id).ok_or(Errno::EINVAL)?;
                    if blob.data.len() != size::MODEINFO {
                        return Err(Errno::EINVAL);
                    }
                }
                st.mode_blob = id;
            }
            (object::CRTC, p::OUT_FENCE_PTR) => {
                if value != 0 {
                    env.write(value, &(-1i32).to_le_bytes())
                        .map_err(|_| Errno::EFAULT)?;
                }
                asks.out_fence = (value != 0).then_some(value);
            }
            (object::CONNECTOR, p::CRTC_ID) => {
                let id = u32v()?;
                if id != 0 && id != CRTC {
                    return Err(Errno::EINVAL);
                }
                st.conn_crtc = id;
            }
            // `type`, `DPMS` (a legacy property) and `EDID` are not set by a commit.
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// Checks a whole new state, as the core's and the atomic helpers' checks do, with the
    /// display's own rule: an enabled plane covers the display exactly, unscaled.
    pub(crate) fn check(&self, st: &State, flags: u32) -> Result<(), Errno> {
        let old = &self.state;
        let modeset = st.active != old.active
            || st.conn_crtc != old.conn_crtc
            || self.mode_of(st) != self.mode_of(old);
        if modeset && flags & fl::ALLOW_MODESET == 0 {
            return Err(Errno::EINVAL);
        }
        let mode = self.mode_of(st);
        let enabled = st.mode_blob != 0;
        if st.active && !enabled {
            return Err(Errno::EINVAL);
        }
        if let Some(m) = mode
            && !kms::mode_fits(self.mode, m)
        {
            return Err(Errno::EINVAL);
        }
        if enabled != (st.conn_crtc != 0) {
            return Err(Errno::EINVAL);
        }
        if (st.plane_fb == 0) != (st.plane_crtc == 0) {
            return Err(Errno::EINVAL);
        }
        if st.plane_fb != 0 {
            if !enabled {
                return Err(Errno::EINVAL);
            }
            let fb = self.fbs.get(&st.plane_fb).ok_or(Errno::EINVAL)?;
            if !kms::FORMATS.contains(&fb.format) {
                return Err(Errno::EINVAL);
            }
            // The CRTC rectangle within `int` (`ERANGE`), the source within the framebuffer
            // (`ENOSPC`), as `drm_atomic_plane_check` has them.
            let max = i32::MAX as i64;
            if i64::from(st.crtc_w) > max
                || i64::from(st.crtc_x) > max - i64::from(st.crtc_w)
                || i64::from(st.crtc_h) > max
                || i64::from(st.crtc_y) > max - i64::from(st.crtc_h)
            {
                return Err(Errno::ERANGE);
            }
            let (fw, fh) = (u64::from(fb.width) << 16, u64::from(fb.height) << 16);
            let (sx, sy, sw, sh) = (
                u64::from(st.src_x),
                u64::from(st.src_y),
                u64::from(st.src_w),
                u64::from(st.src_h),
            );
            if sw > fw || sx > fw - sw || sh > fh || sy > fh - sh {
                return Err(Errno::ENOSPC);
            }
            // The display's rule.
            let (w, h) = (self.mode.width, self.mode.height);
            if st.crtc_x != 0
                || st.crtc_y != 0
                || st.crtc_w != w
                || st.crtc_h != h
                || sw != u64::from(w) << 16
                || sh != u64::from(h) << 16
                || sx & 0xffff != 0
                || sy & 0xffff != 0
            {
                return Err(Errno::EINVAL);
            }
        }
        if flags & fl::PAGE_FLIP_EVENT != 0 && !st.active && !old.active {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

fn non_negative(v: u32) -> Result<u32, Errno> {
    if v > i32::MAX as u32 {
        return Err(Errno::EINVAL);
    }
    Ok(v)
}
