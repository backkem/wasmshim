//! Vertical blanks on the embedder's clock, events, and `WAIT_VBLANK`.

use wasmshim_linux_abi::Errno;

use crate::kms::CRTC;
use crate::uapi::{event, size, vblank as vb};
use crate::{
    Caller, Drm, Event, FileId, OnSignal, Outcome, WaitKind, Waiter, get32, get64, put32, put64,
};

impl Drm {
    /// The time of vblank `k`: `t0 + ceil(k * den * 1e9 / num)`.
    pub(crate) fn vblank_time(&self, k: u64) -> u64 {
        let num = u128::from(self.mode.refresh_num.max(1));
        let den = u128::from(self.mode.refresh_den.max(1));
        let ns = (u128::from(k) * den * 1_000_000_000).div_ceil(num);
        self.t0.saturating_add(ns.min(u128::from(u64::MAX)) as u64)
    }

    /// The number of the last vblank at or before `now` (0 before the first).
    pub(crate) fn vblank_count(&self, now: u64) -> u64 {
        let num = u128::from(self.mode.refresh_num.max(1));
        let den = u128::from(self.mode.refresh_den.max(1));
        let since = u128::from(now.saturating_sub(self.t0));
        let mut k = (since * num / (den * 1_000_000_000)).min(u128::from(u64::MAX)) as u64;
        while k > 0 && self.vblank_time(k) > now {
            k -= 1;
        }
        while k < u64::MAX && self.vblank_time(k + 1) <= now {
            k += 1;
        }
        k
    }

    /// Where a change made at `now` is shown: the first vblank after `now`, after the commits
    /// still to be shown, and after `fence` (an in-fence's time) if one is waited for.
    pub(crate) fn slot(&self, now: u64, fence: Option<u64>) -> (u64, u64) {
        let from = fence.map_or(now, |f| f.max(now));
        let mut k = self.vblank_count(from).saturating_add(1);
        if let Some(last) = self.pending.back() {
            k = k.max(last.vblank.saturating_add(1));
        }
        (self.vblank_time(k), k)
    }

    /// Whether `file` has room for one more event (`ENOMEM` if not: Linux reserves 4096 bytes
    /// of events a file).
    pub(crate) fn event_room(&self, file: FileId) -> Result<(), Errno> {
        match self.files.get(&file) {
            Some(f) if f.event_space >= size::EVENT_VBLANK as u32 => Ok(()),
            Some(_) => Err(Errno::ENOMEM),
            None => Err(Errno::EBADF),
        }
    }

    /// Queues an event (`struct drm_event_vblank`) of `kind` for `file`, readable at `at`, in
    /// the order of the times they become readable.
    pub(crate) fn queue_event(
        &mut self,
        file: FileId,
        kind: u32,
        at: u64,
        vblank: u64,
        user_data: u64,
    ) {
        let Some(f) = self.files.get_mut(&file) else {
            return;
        };
        let mut bytes = [0u8; size::EVENT_VBLANK];
        bytes[0..4].copy_from_slice(&kind.to_le_bytes());
        bytes[4..8].copy_from_slice(&(size::EVENT_VBLANK as u32).to_le_bytes());
        bytes[8..16].copy_from_slice(&user_data.to_le_bytes());
        bytes[16..20].copy_from_slice(&((at / 1_000_000_000) as u32).to_le_bytes());
        bytes[20..24].copy_from_slice(&(((at % 1_000_000_000) / 1000) as u32).to_le_bytes());
        bytes[24..28].copy_from_slice(&(vblank as u32).to_le_bytes());
        bytes[28..32].copy_from_slice(&CRTC.to_le_bytes());
        f.event_space = f.event_space.saturating_sub(size::EVENT_VBLANK as u32);
        let i = f.events.partition_point(|e| e.at <= at);
        f.events.insert(i, Event { at, bytes });
    }

    /// `WAIT_VBLANK` on CRTC 0 (`drm_wait_vblank_ioctl`, as far as it is known here).
    ///
    /// A relative request is made absolute and written back before the call waits, so the call
    /// made again waits for the same vblank: a signal ends the wait with `EINTR` and libdrm
    /// calls again with what was written back. A target already passed answers at once with
    /// the current vblank. With `_DRM_VBLANK_EVENT` the call answers at once and an event
    /// (`DRM_EVENT_VBLANK`, its `user_data` the request's `signal`) is readable at the target.
    /// With the CRTC off, another CRTC, or `_DRM_VBLANK_SIGNAL`, it is `EINVAL`.
    ///
    /// From knowledge of Linux, unchecked: a wait gives up after 3 s with `EBUSY`, and a CRTC
    /// turned off during the wait ends it with success; both answer the vblank now.
    pub(crate) fn wait_vblank(
        &mut self,
        c: &Caller,
        arg: u64,
        b: &mut [u8],
    ) -> Result<Outcome, Errno> {
        // The call run again after its wait (`Drm::ioctl` dropped any other note).
        let give_up = match self.waiters.get(&c.tid) {
            Some(w) => match w.kind {
                WaitKind::Vblank { give_up } => Some(give_up),
                WaitKind::Commit { .. } => None,
            },
            None => None,
        };
        if let Some(give_up) = give_up {
            if !self.state.active {
                self.vblank_reply(c.now, b);
                return Ok(Outcome::Done(0));
            }
            if c.now >= give_up {
                self.vblank_reply(c.now, b);
                return Err(Errno::EBUSY);
            }
        }
        let ty = get32(b, 0);
        let allowed = vb::RELATIVE
            | vb::HIGH_CRTC_MASK
            | vb::EVENT
            | vb::SIGNAL
            | vb::SECONDARY
            | vb::NEXTONMISS;
        if ty & !allowed != 0 {
            return Err(Errno::EINVAL);
        }
        let pipe = if ty & vb::HIGH_CRTC_MASK != 0 {
            (ty & vb::HIGH_CRTC_MASK) >> 1
        } else if ty & vb::SECONDARY != 0 {
            1
        } else {
            0
        };
        if pipe != 0 || ty & vb::SIGNAL != 0 || !self.state.active {
            return Err(Errno::EINVAL);
        }
        let k = self.vblank_count(c.now);
        let seq = k as u32;
        let mut target = get32(b, 4);
        if ty & vb::RELATIVE != 0 {
            target = seq.wrapping_add(target);
        }
        if ty & vb::NEXTONMISS != 0 && passed(seq, target) {
            target = seq.wrapping_add(1);
        }
        // The request made absolute.
        put32(b, 0, ty & !vb::RELATIVE);
        put32(b, 4, target);
        let ahead = if passed(seq, target) {
            0
        } else {
            u64::from(target.wrapping_sub(seq))
        };
        let at_k = k.saturating_add(ahead);
        if ty & vb::EVENT != 0 {
            self.event_room(c.file)?;
            let user_data = get64(b, 8);
            let at = self.vblank_time(at_k);
            self.queue_event(c.file, event::VBLANK, at, at_k, user_data);
            put32(b, 4, at_k as u32);
            return Ok(Outcome::Done(0));
        }
        if ahead == 0 {
            self.vblank_reply(c.now, b);
            return Ok(Outcome::Done(0));
        }
        let give_up = give_up.unwrap_or(c.now.saturating_add(VBLANK_GIVE_UP));
        self.waiters.insert(
            c.tid,
            Waiter {
                file: c.file,
                pc: c.pc,
                arg,
                until: give_up,
                kind: WaitKind::Vblank { give_up },
            },
        );
        Ok(Outcome::Block {
            until: self.vblank_time(at_k).min(give_up),
            signal: OnSignal::Interrupt,
        })
    }

    /// `WAIT_VBLANK`'s reply: the last vblank at `now`, its number and time.
    fn vblank_reply(&self, now: u64, b: &mut [u8]) {
        let k = self.vblank_count(now);
        let at = self.vblank_time(k);
        put32(b, 4, k as u32);
        put64(b, 8, at / 1_000_000_000);
        put64(b, 16, (at % 1_000_000_000) / 1000);
    }
}

/// How long `WAIT_VBLANK` waits before it gives up (`EBUSY`): 3 s.
const VBLANK_GIVE_UP: u64 = 3_000_000_000;

/// Whether vblank `seq` is at or past `target` (Linux's `vblank_passed`, wrapping).
fn passed(seq: u32, target: u32) -> bool {
    seq.wrapping_sub(target) <= (1 << 23)
}
