//! The legacy modesetting requests as Linux has them for an atomic driver: `SETCRTC` and
//! `PAGE_FLIP` build a state and commit it as the atomic helpers' `set_config` and `page_flip`
//! do, and `DIRTYFB` has the shown framebuffer taken again.

use wasmshim_linux_abi::Errno;

use crate::atomic::Asks;
use crate::kms::{CONNECTOR, CRTC};
use crate::uapi::{atomic as fl, nr, size};
use crate::{Blob, Caller, Drm, Env, Outcome, State, get32, get64, user32};

/// `DRM_MODE_PAGE_FLIP_*`: the event, asynchronous, and the two target flags.
const FLIP_FLAGS: u32 = 0x0f;
const FLIP_TARGET: u32 = 0x0c;
/// `DRM_MODE_FB_DIRTY_ANNOTATE_COPY`, and the most clips one `DIRTYFB` takes.
const DIRTY_COPY: u32 = 0x01;
const DIRTY_MAX_CLIPS: u32 = 256;
/// `SETCRTC`'s connectors beyond the one there is (Linux: memory only). Past it, `EINVAL`.
const MAX_CONNECTORS: u32 = 64;

impl Drm {
    /// `SETCRTC`: a blocking commit that may change the mode. With a mode, the CRTC on with it
    /// (in a blob of the device's own, kept while the mode is the same), the connectors named
    /// on it and the primary plane showing the framebuffer (`-1`: the one shown) from `x`,
    /// `y`; without one, everything off.
    pub(crate) fn set_crtc(
        &mut self,
        c: &Caller,
        arg: u64,
        b: &[u8],
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        let (conns, count, crtc) = (get64(b, 0), get32(b, 8), get32(b, 12));
        let (fb, x, y, valid) = (get32(b, 16), get32(b, 20), get32(b, 24), get32(b, 32));
        if crtc != CRTC {
            return Err(Errno::ENOENT);
        }
        if x & 0xffff_0000 != 0 || y & 0xffff_0000 != 0 {
            return Err(Errno::ERANGE);
        }
        let mut st = State::OFF;
        let mut made = None;
        if valid != 0 {
            let fb = if fb == u32::MAX {
                self.state.plane_fb
            } else {
                self.fbs.get(&fb).ok_or(Errno::ENOENT)?;
                fb
            };
            if fb == 0 || count == 0 {
                return Err(Errno::EINVAL);
            }
            let mode = b.get(36..36 + size::MODEINFO).ok_or(Errno::EINVAL)?;
            st.mode_blob = match self.mode_of(&self.state) {
                Some(m) if m == mode => self.state.mode_blob,
                _ => {
                    let id = self.new_object_id()?;
                    let data = mode.to_vec();
                    self.blobs.insert(id, Blob { owner: None, data });
                    made = Some(id);
                    id
                }
            };
            let (w, h) = (self.mode.width, self.mode.height);
            st = State {
                active: true,
                conn_crtc: CRTC,
                plane_fb: fb,
                plane_crtc: CRTC,
                crtc_w: w,
                crtc_h: h,
                src_x: x << 16,
                src_y: y << 16,
                src_w: w << 16,
                src_h: h << 16,
                ..st
            };
        } else if count != 0 {
            return Err(Errno::EINVAL);
        }
        let r = self.connectors(conns, count, env).and_then(|()| {
            self.check(&st, fl::ALLOW_MODESET)?;
            self.commit(c, arg, nr::MODE_SETCRTC, st, &Asks::default(), 0, 0, env)
        });
        if r.is_err()
            && let Some(id) = made
        {
            self.blobs.remove(&id);
        }
        r
    }

    /// Reads `SETCRTC`'s connectors: each must be the one there is (`ENOENT`).
    fn connectors(&self, at: u64, count: u32, env: &mut dyn Env) -> Result<(), Errno> {
        if count > MAX_CONNECTORS {
            return Err(Errno::EINVAL);
        }
        for i in 0..u64::from(count) {
            if user32(env, at, i)? != CONNECTOR {
                return Err(Errno::ENOENT);
            }
        }
        Ok(())
    }

    /// `PAGE_FLIP`: a non-blocking commit of another framebuffer of the same format to the
    /// primary plane, with a flip event if asked. No asynchronous or targeted flips (their
    /// capabilities are 0: `EINVAL`); a CRTC showing nothing is `EBUSY`.
    pub(crate) fn page_flip(
        &mut self,
        c: &Caller,
        arg: u64,
        b: &[u8],
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        let (crtc, fb, flags, reserved) = (get32(b, 0), get32(b, 4), get32(b, 8), get32(b, 12));
        if flags & !FLIP_FLAGS != 0 || flags & fl::PAGE_FLIP_ASYNC != 0 || reserved != 0 {
            return Err(Errno::EINVAL);
        }
        if crtc != CRTC {
            return Err(Errno::ENOENT);
        }
        if flags & FLIP_TARGET != 0 {
            return Err(Errno::EINVAL);
        }
        let old = self
            .fbs
            .get(&self.state.plane_fb)
            .ok_or(Errno::EBUSY)?
            .format;
        let new = self.fbs.get(&fb).ok_or(Errno::ENOENT)?.format;
        let st = State {
            plane_fb: fb,
            ..self.state
        };
        let flags = fl::NONBLOCK | (flags & fl::PAGE_FLIP_EVENT);
        self.check(&st, flags)?;
        if new != old {
            return Err(Errno::EINVAL);
        }
        let (asks, data) = (Asks::default(), get64(b, 16));
        self.commit(c, arg, nr::MODE_PAGE_FLIP, st, &asks, flags, data, env)
    }

    /// `DIRTYFB`: the framebuffer's bytes, if it is the one shown, are taken again at the next
    /// vblank. The clips are read and not used: the whole picture is taken.
    pub(crate) fn dirty_fb(&mut self, b: &[u8], now: u64, env: &mut dyn Env) -> Result<(), Errno> {
        let (fb, flags, clips, at) = (get32(b, 0), get32(b, 4), get32(b, 12), get64(b, 16));
        let buf = self.fbs.get(&fb).ok_or(Errno::ENOENT)?.buf;
        if (clips == 0) != (at == 0)
            || (flags & DIRTY_COPY != 0 && clips % 2 != 0)
            || clips > DIRTY_MAX_CLIPS
        {
            return Err(Errno::EINVAL);
        }
        let mut rects = vec![0u8; clips as usize * 8];
        env.read(at, &mut rects).map_err(|_| Errno::EFAULT)?;
        if self.shown.is_some_and(|v| v.buf == buf) && self.dirty.is_none() {
            let k = self.vblank_count(now).saturating_add(1);
            self.dirty = Some((self.vblank_time(k), k));
        }
        Ok(())
    }
}
