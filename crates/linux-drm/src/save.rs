//! The device's state as bytes, for a checkpoint, and back.
//!
//! Everything is kept: the mode and vblank 0, the files with their handles, framebuffers,
//! blobs, capabilities and queued events, the master, the buffers and their offsets, the
//! modesetting state, what is shown and to be shown, and the notes of threads in a call that
//! waits. Buffers and files are the embedder's ids, kept as they are; the embedder saves what
//! stands behind them.
//!
//! The encoding is little-endian, counts before lists, maps in key order and options as a flag
//! before the value: one encoding for each state, and [`Drm::load`] refuses any other. What
//! can be counted from the rest (uses of a buffer, a file's blob bytes and event space, the
//! offsets' map) is not written. A version leads it; bytes of another version are refused.
//! Loading refuses a state the device could not be in: an id of nothing, a framebuffer that
//! does not fit its buffer, a modesetting state the atomic check refuses, an event of an
//! unknown kind, a commit to be shown at a time that is not its vblank's.

use std::collections::{BTreeMap, BTreeSet};

use crate::kms::{self, FIRST_DYNAMIC_ID};
use crate::uapi::{atomic as fl, event, nr, size};
use crate::{
    Blob, Buffer, Drm, EVENT_SPACE, Event, Fb, File, MAP_BASE, MAX_BLOB_BYTES, MAX_BLOBS, MAX_FBS,
    MAX_HANDLES, MAX_SIDE, Mode, Node, PAGE, Pending, State, View, WaitKind, Waiter,
};

/// The version of the encoding.
const VERSION: u32 = 1;

/// Why bytes are not a device's state.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LoadError {
    /// Another version of the encoding.
    Version(u32),
    /// They end early, run on, or say something no state says.
    Malformed(&'static str),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Version(v) => write!(f, "DRM state of version {v}, not {VERSION}"),
            Self::Malformed(what) => write!(f, "DRM state malformed: {what}"),
        }
    }
}

impl std::error::Error for LoadError {}

type Lr<T> = Result<T, LoadError>;

fn bad<T>(what: &'static str) -> Lr<T> {
    Err(LoadError::Malformed(what))
}

struct W(Vec<u8>);

impl W {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn len(&mut self, n: usize) {
        self.u64(n as u64);
    }
    fn opt_u64(&mut self, v: Option<u64>) {
        self.u8(u8::from(v.is_some()));
        if let Some(v) = v {
            self.u64(v);
        }
    }
    fn view(&mut self, v: Option<View>) {
        self.u8(u8::from(v.is_some()));
        if let Some(v) = v {
            self.u64(v.buf);
            for x in [v.format, v.pitch, v.offset, v.x, v.y] {
                self.u32(x);
            }
        }
    }
}

struct R<'b>(&'b [u8]);

impl R<'_> {
    fn take(&mut self, n: usize) -> Lr<&[u8]> {
        if self.0.len() < n {
            return bad("ends early");
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Lr<u8> {
        Ok(self.take(1)?[0])
    }
    fn flag(&mut self) -> Lr<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => bad("a flag"),
        }
    }
    fn u32(&mut self) -> Lr<u32> {
        let mut b = [0u8; 4];
        b.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(b))
    }
    fn u64(&mut self) -> Lr<u64> {
        let mut b = [0u8; 8];
        b.copy_from_slice(self.take(8)?);
        Ok(u64::from_le_bytes(b))
    }
    /// A count of items of at least `min` bytes each: no more than the bytes left allow.
    fn len(&mut self, min: usize) -> Lr<usize> {
        let n = usize::try_from(self.u64()?).map_err(|_| LoadError::Malformed("a count"))?;
        if n.saturating_mul(min.max(1)) > self.0.len() {
            return bad("a count");
        }
        Ok(n)
    }
    fn opt_u64(&mut self) -> Lr<Option<u64>> {
        Ok(if self.flag()? {
            Some(self.u64()?)
        } else {
            None
        })
    }
    fn view(&mut self) -> Lr<Option<View>> {
        if !self.flag()? {
            return Ok(None);
        }
        let buf = self.u64()?;
        let [format, pitch, offset, x, y] = [
            self.u32()?,
            self.u32()?,
            self.u32()?,
            self.u32()?,
            self.u32()?,
        ];
        Ok(Some(View {
            buf,
            format,
            pitch,
            offset,
            x,
            y,
        }))
    }
}

/// Inserts into a map whose keys must come in rising order.
fn put<K: Ord + Copy, V>(m: &mut BTreeMap<K, V>, k: K, v: V) -> Lr<()> {
    if m.last_key_value().is_some_and(|(last, _)| *last >= k) {
        return bad("keys out of order");
    }
    m.insert(k, v);
    Ok(())
}

/// Inserts into a set whose items must come in rising order.
fn put_set<K: Ord + Copy>(s: &mut BTreeSet<K>, k: K) -> Lr<()> {
    if s.last().is_some_and(|last| *last >= k) {
        return bad("keys out of order");
    }
    s.insert(k);
    Ok(())
}

impl Drm {
    /// The state as bytes. Taken between calls; a thread waiting in a call keeps its note, and
    /// its call run again after a load goes on as it would have.
    pub fn save(&self) -> Vec<u8> {
        let mut w = W(Vec::new());
        w.u32(VERSION);
        let m = self.mode;
        for v in [m.width, m.height, m.refresh_num, m.refresh_den] {
            w.u32(v);
        }
        w.u64(self.t0);
        w.len(self.files.len());
        for (id, f) in &self.files {
            w.u64(*id);
            w.u8(u8::from(f.node == Node::Render));
            w.len(f.handles.len());
            for (h, b) in &f.handles {
                w.u32(*h);
                w.u64(*b);
            }
            w.u32(f.next_handle);
            for set in [&f.fbs, &f.blobs] {
                w.len(set.len());
                for id in set {
                    w.u32(*id);
                }
            }
            let caps = [
                f.stereo,
                f.universal_planes,
                f.atomic,
                f.aspect_ratio,
                f.writeback,
                f.was_master,
            ];
            w.u8(caps.iter().rev().fold(0, |a, c| a << 1 | u8::from(*c)));
            w.len(f.events.len());
            for e in &f.events {
                w.u64(e.at);
                w.0.extend_from_slice(&e.bytes);
            }
            w.u64(f.events_read);
        }
        w.opt_u64(self.master);
        w.len(self.buffers.len());
        for (id, b) in &self.buffers {
            w.u64(*id);
            w.u64(b.size);
            w.opt_u64(b.map);
        }
        w.u64(self.next_map);
        w.len(self.fbs.len());
        for (id, fb) in &self.fbs {
            w.u32(*id);
            w.u64(fb.owner);
            w.u64(fb.buf);
            for v in [fb.width, fb.height, fb.format, fb.pitch, fb.offset] {
                w.u32(v);
            }
        }
        w.len(self.blobs.len());
        for (id, b) in &self.blobs {
            w.u32(*id);
            w.opt_u64(b.owner);
            w.len(b.data.len());
            w.0.extend_from_slice(&b.data);
        }
        w.u32(self.next_id);
        let s = &self.state;
        w.u8(u8::from(s.active));
        for v in [
            s.mode_blob,
            s.conn_crtc,
            s.plane_fb,
            s.plane_crtc,
            s.crtc_x as u32,
            s.crtc_y as u32,
            s.crtc_w,
            s.crtc_h,
            s.src_x,
            s.src_y,
            s.src_w,
            s.src_h,
        ] {
            w.u32(v);
        }
        w.view(self.shown);
        w.len(self.pending.len());
        for p in &self.pending {
            w.u64(p.vblank);
            w.view(p.view);
        }
        w.opt_u64(self.dirty.map(|(_, k)| k));
        w.len(self.waiters.len());
        for (tid, wt) in &self.waiters {
            w.u32(*tid);
            w.u64(wt.file);
            w.u64(wt.pc);
            w.u64(wt.arg);
            match wt.kind {
                WaitKind::Commit { nr } => {
                    w.u8(0);
                    w.u32(nr);
                    w.u64(wt.until);
                }
                WaitKind::Vblank { give_up } => {
                    w.u8(1);
                    w.u64(give_up);
                }
            }
        }
        w.u8(u8::from(self.vblank_wake));
        w.len(self.forgotten.len());
        for b in &self.forgotten {
            w.u64(*b);
        }
        w.0
    }

    /// The state [`Drm::save`] wrote, checked whole.
    pub fn load(bytes: &[u8]) -> Result<Self, LoadError> {
        let mut r = R(bytes);
        let v = r.u32()?;
        if v != VERSION {
            return Err(LoadError::Version(v));
        }
        let mode = Mode {
            width: r.u32()?,
            height: r.u32()?,
            refresh_num: r.u32()?,
            refresh_den: r.u32()?,
        };
        if !(1..=MAX_SIDE).contains(&mode.width)
            || !(1..=MAX_SIDE).contains(&mode.height)
            || mode.refresh_num == 0
            || mode.refresh_den == 0
        {
            return bad("a mode");
        }
        let mut d = Drm::new(mode, r.u64()?);
        for _ in 0..r.len(8 + 1 + 8 + 4 + 8 + 8 + 1 + 8 + 8)? {
            let id = r.u64()?;
            let mut f = File::new(if r.flag()? {
                Node::Render
            } else {
                Node::Primary
            });
            for _ in 0..r.len(12)? {
                let h = r.u32()?;
                let b = r.u64()?;
                if h == 0 || f.by_buf.insert(b, h).is_some() {
                    return bad("a handle");
                }
                put(&mut f.handles, h, b)?;
            }
            f.next_handle = r.u32()?;
            for _ in 0..r.len(4)? {
                put_set(&mut f.fbs, r.u32()?)?;
            }
            for _ in 0..r.len(4)? {
                put_set(&mut f.blobs, r.u32()?)?;
            }
            let caps = r.u8()?;
            if caps >> 6 != 0 {
                return bad("a file's capabilities");
            }
            let cap = |i: u32| caps >> i & 1 == 1;
            (f.stereo, f.universal_planes, f.atomic) = (cap(0), cap(1), cap(2));
            (f.aspect_ratio, f.writeback, f.was_master) = (cap(3), cap(4), cap(5));
            for _ in 0..r.len(8 + size::EVENT_VBLANK)? {
                let at = r.u64()?;
                let mut bytes = [0u8; size::EVENT_VBLANK];
                bytes.copy_from_slice(r.take(size::EVENT_VBLANK)?);
                if f.events.back().is_some_and(|e| e.at > at) {
                    return bad("events out of order");
                }
                f.event_space = f
                    .event_space
                    .checked_sub(size::EVENT_VBLANK as u32)
                    .ok_or(LoadError::Malformed("events past their room"))?;
                f.events.push_back(Event { at, bytes });
            }
            f.events_read = r.u64()?;
            put(&mut d.files, id, f)?;
        }
        d.master = r.opt_u64()?;
        for _ in 0..r.len(8 + 8 + 1)? {
            let id = r.u64()?;
            let size = r.u64()?;
            let map = r.opt_u64()?;
            if let Some(m) = map
                && d.maps.insert(m, id).is_some()
            {
                return bad("two buffers at one offset");
            }
            put(&mut d.buffers, id, Buffer { size, map, uses: 0 })?;
        }
        d.next_map = r.u64()?;
        for _ in 0..r.len(4 + 8 + 8 + 20)? {
            let id = r.u32()?;
            let (owner, buf) = (r.u64()?, r.u64()?);
            let [width, height, format, pitch, offset] =
                [r.u32()?, r.u32()?, r.u32()?, r.u32()?, r.u32()?];
            let fb = Fb {
                owner,
                buf,
                width,
                height,
                format,
                pitch,
                offset,
            };
            put(&mut d.fbs, id, fb)?;
        }
        for _ in 0..r.len(4 + 1 + 8)? {
            let id = r.u32()?;
            let owner = r.opt_u64()?;
            let n = r.len(1)?;
            let data = r.take(n)?.to_vec();
            put(&mut d.blobs, id, Blob { owner, data })?;
        }
        d.next_id = r.u32()?;
        let active = r.flag()?;
        let mut v = [0u32; 12];
        for x in &mut v {
            *x = r.u32()?;
        }
        d.state = State {
            active,
            mode_blob: v[0],
            conn_crtc: v[1],
            plane_fb: v[2],
            plane_crtc: v[3],
            crtc_x: v[4] as i32,
            crtc_y: v[5] as i32,
            crtc_w: v[6],
            crtc_h: v[7],
            src_x: v[8],
            src_y: v[9],
            src_w: v[10],
            src_h: v[11],
        };
        d.shown = r.view()?;
        for _ in 0..r.len(8 + 1)? {
            let vblank = r.u64()?;
            let view = r.view()?;
            let at = d.vblank_time(vblank);
            d.pending.push_back(Pending { at, vblank, view });
        }
        d.dirty = r.opt_u64()?.map(|k| (d.vblank_time(k), k));
        for _ in 0..r.len(4 + 8 + 8 + 8 + 1 + 8)? {
            let tid = r.u32()?;
            let (file, pc, arg) = (r.u64()?, r.u64()?, r.u64()?);
            let (until, kind) = match r.u8()? {
                0 => {
                    let nr = r.u32()?;
                    (r.u64()?, WaitKind::Commit { nr })
                }
                1 => {
                    let give_up = r.u64()?;
                    (give_up, WaitKind::Vblank { give_up })
                }
                _ => return bad("a wait"),
            };
            let wt = Waiter {
                file,
                pc,
                arg,
                until,
                kind,
            };
            put(&mut d.waiters, tid, wt)?;
        }
        d.vblank_wake = r.flag()?;
        for _ in 0..r.len(8)? {
            d.forgotten.push(r.u64()?);
        }
        if !r.0.is_empty() {
            return bad("bytes after the state");
        }
        d.count_uses()?;
        d.consistent().map_err(LoadError::Malformed)?;
        Ok(d)
    }

    /// Counts each buffer's uses from the handles and framebuffers that name it.
    fn count_uses(&mut self) -> Lr<()> {
        let named = self.files.values().flat_map(|f| f.handles.values());
        for b in named.chain(self.fbs.values().map(|fb| &fb.buf)) {
            let Some(buf) = self.buffers.get_mut(b) else {
                return bad("a buffer that does not exist");
            };
            buf.uses = buf.uses.saturating_add(1);
        }
        for f in self.files.values_mut() {
            f.blob_bytes = f
                .blobs
                .iter()
                .map(|id| self.blobs.get(id).map_or(0, |b| b.data.len()))
                .sum();
        }
        Ok(())
    }

    /// Whether the state is one the device can be in: every name names something, every
    /// count agrees with what it counts, and the bounds hold.
    pub(crate) fn consistent(&self) -> Result<(), &'static str> {
        let dynamic = FIRST_DYNAMIC_ID..self.next_id;
        if self.next_id < FIRST_DYNAMIC_ID || self.next_map < MAP_BASE {
            return Err("the next ids");
        }
        let mut uses: BTreeMap<u64, u32> = BTreeMap::new();
        for f in self.files.values() {
            if f.handles.len() != f.by_buf.len() || f.handles.len() > MAX_HANDLES {
                return Err("a file's handles");
            }
            for (h, b) in &f.handles {
                if f.by_buf.get(b) != Some(h) || *h == 0 {
                    return Err("a file's handles");
                }
                *uses.entry(*b).or_default() += 1;
            }
            if f.fbs.len() > MAX_FBS || f.blobs.len() > MAX_BLOBS || f.blob_bytes > MAX_BLOB_BYTES {
                return Err("a file's bounds");
            }
            if !f.fbs.iter().all(|id| self.fbs.contains_key(id)) {
                return Err("a file's framebuffer");
            }
            let bytes: usize = f
                .blobs
                .iter()
                .map(|id| self.blobs.get(id).map(|b| b.data.len()))
                .sum::<Option<usize>>()
                .ok_or("a file's blob")?;
            let queued = f.events.len().saturating_mul(size::EVENT_VBLANK);
            let room = (EVENT_SPACE as usize).checked_sub(queued);
            if bytes != f.blob_bytes || room != Some(f.event_space as usize) {
                return Err("a file's counts");
            }
            for e in &f.events {
                let kind = u32::from_le_bytes([e.bytes[0], e.bytes[1], e.bytes[2], e.bytes[3]]);
                let len = u32::from_le_bytes([e.bytes[4], e.bytes[5], e.bytes[6], e.bytes[7]]);
                if !matches!(kind, event::VBLANK | event::FLIP_COMPLETE)
                    || len != size::EVENT_VBLANK as u32
                {
                    return Err("an event");
                }
            }
            if f.was_master && f.node == Node::Render {
                return Err("a render node that was master");
            }
        }
        if let Some(m) = self.master
            && !self
                .files
                .get(&m)
                .is_some_and(|f| f.node == Node::Primary && f.was_master)
        {
            return Err("the master");
        }
        for (id, fb) in &self.fbs {
            let owned = self
                .files
                .get(&fb.owner)
                .is_some_and(|f| f.fbs.contains(id));
            let size = self.buffers.get(&fb.buf).map(|b| b.size);
            let row = u64::from(fb.width) * 4;
            let need = u64::from(fb.offset)
                + u64::from(fb.pitch) * u64::from(fb.height.saturating_sub(1))
                + row;
            if !dynamic.contains(id)
                || self.blobs.contains_key(id)
                || !owned
                || !(1..=MAX_SIDE).contains(&fb.width)
                || !(1..=MAX_SIDE).contains(&fb.height)
                || !kms::FORMATS.contains(&fb.format)
                || u64::from(fb.pitch) < row
                || size.is_none_or(|s| need > s)
            {
                return Err("a framebuffer");
            }
            *uses.entry(fb.buf).or_default() += 1;
        }
        for (id, b) in &self.blobs {
            let ok = match b.owner {
                Some(o) => self.files.get(&o).is_some_and(|f| f.blobs.contains(id)),
                None => *id == self.state.mode_blob,
            };
            if !ok || !dynamic.contains(id) || b.data.is_empty() {
                return Err("a blob");
            }
        }
        let shown = self.pending.iter().map(|p| p.view).chain([self.shown]);
        let on_display: BTreeSet<u64> = shown.flatten().map(|v| v.buf).collect();
        for (id, b) in &self.buffers {
            if b.uses != uses.get(id).copied().unwrap_or(0)
                || (b.uses == 0 && !on_display.contains(id))
                || b.size == 0
                || b.size % PAGE != 0
            {
                return Err("a buffer");
            }
            if let Some(m) = b.map
                && (self.maps.get(&m) != Some(id)
                    || m % PAGE != 0
                    || m < MAP_BASE
                    || m.checked_add(b.size).is_none_or(|end| end > self.next_map))
            {
                return Err("a buffer's offset");
            }
        }
        if self.maps.len() != self.buffers.values().filter(|b| b.map.is_some()).count()
            || !uses.keys().all(|b| self.buffers.contains_key(b))
        {
            return Err("the buffers");
        }
        // Every view on the display shows a buffer the device holds, in a known format; the
        // modesetting state names a mode that exists and passes the atomic check.
        for v in self
            .pending
            .iter()
            .map(|p| p.view)
            .chain([self.shown])
            .flatten()
        {
            if !self.buffers.contains_key(&v.buf) || !kms::FORMATS.contains(&v.format) {
                return Err("a view");
            }
        }
        let mode = self.state.mode_blob;
        if (mode != 0 && !self.blobs.contains_key(&mode))
            || self.check(&self.state, fl::ALLOW_MODESET).is_err()
        {
            return Err("the modesetting state");
        }
        let mut last = None::<u64>;
        for p in &self.pending {
            if last.is_some_and(|l| p.vblank <= l) || p.vblank == 0 {
                return Err("the commits to show");
            }
            last = Some(p.vblank);
        }
        for w in self.waiters.values() {
            let known = match w.kind {
                WaitKind::Commit { nr } => {
                    matches!(nr, nr::MODE_ATOMIC | nr::MODE_SETCRTC)
                }
                WaitKind::Vblank { .. } => true,
            };
            if !known || !self.files.contains_key(&w.file) {
                return Err("a wait");
            }
        }
        Ok(())
    }
}
