//! The mode objects and their properties, the queries, framebuffers and blobs.

use wasmshim_linux_abi::Errno;

use crate::uapi::{self, nr, object, prop, size};
use crate::{
    Blob, Drm, Env, Fb, FileId, MAX_BLOB_BYTES, MAX_BLOBS, MAX_FBS, MAX_SIDE, Mode, State, get32,
    get64, put_user32s, put_user64s, put32, put64,
};

/// The fixed objects' ids. Properties are 1 to 17; framebuffers and blobs come after these.
pub(crate) const PLANE: u32 = 31;
pub(crate) const CRTC: u32 = 32;
pub(crate) const ENCODER: u32 = 33;
pub(crate) const CONNECTOR: u32 = 34;
pub(crate) const FIRST_DYNAMIC_ID: u32 = 40;

/// The properties' ids.
pub(crate) mod p {
    pub const TYPE: u32 = 1;
    pub const FB_ID: u32 = 2;
    /// One `CRTC_ID` property for planes and connectors, as Linux has it.
    pub const CRTC_ID: u32 = 3;
    pub const CRTC_X: u32 = 4;
    pub const CRTC_Y: u32 = 5;
    pub const CRTC_W: u32 = 6;
    pub const CRTC_H: u32 = 7;
    pub const SRC_X: u32 = 8;
    pub const SRC_Y: u32 = 9;
    pub const SRC_W: u32 = 10;
    pub const SRC_H: u32 = 11;
    pub const IN_FENCE_FD: u32 = 12;
    pub const ACTIVE: u32 = 13;
    pub const MODE_ID: u32 = 14;
    pub const OUT_FENCE_PTR: u32 = 15;
    pub const DPMS: u32 = 16;
    pub const EDID: u32 = 17;
}

const INT_MAX: u64 = i32::MAX as u64;

/// A property: its name, flags, values (a range's ends, an object property's type) and enum
/// entries.
pub(crate) struct PropDef {
    pub id: u32,
    pub name: &'static str,
    pub flags: u32,
    pub values: &'static [u64],
    pub enums: &'static [(u64, &'static str)],
}

const fn pdef(
    id: u32,
    name: &'static str,
    flags: u32,
    values: &'static [u64],
    enums: &'static [(u64, &'static str)],
) -> PropDef {
    PropDef {
        id,
        name,
        flags,
        values,
        enums,
    }
}

pub(crate) const PROPS: &[PropDef] = &[
    pdef(
        p::TYPE,
        "type",
        prop::ENUM | prop::IMMUTABLE,
        &[0, 1, 2],
        &[(0, "Overlay"), (1, "Primary"), (2, "Cursor")],
    ),
    pdef(
        p::FB_ID,
        "FB_ID",
        prop::OBJECT | prop::ATOMIC,
        &[object::FB as u64],
        &[],
    ),
    pdef(
        p::CRTC_ID,
        "CRTC_ID",
        prop::OBJECT | prop::ATOMIC,
        &[object::CRTC as u64],
        &[],
    ),
    pdef(
        p::CRTC_X,
        "CRTC_X",
        prop::SIGNED_RANGE | prop::ATOMIC,
        &[i32::MIN as i64 as u64, INT_MAX],
        &[],
    ),
    pdef(
        p::CRTC_Y,
        "CRTC_Y",
        prop::SIGNED_RANGE | prop::ATOMIC,
        &[i32::MIN as i64 as u64, INT_MAX],
        &[],
    ),
    pdef(
        p::CRTC_W,
        "CRTC_W",
        prop::RANGE | prop::ATOMIC,
        &[0, INT_MAX],
        &[],
    ),
    pdef(
        p::CRTC_H,
        "CRTC_H",
        prop::RANGE | prop::ATOMIC,
        &[0, INT_MAX],
        &[],
    ),
    pdef(
        p::SRC_X,
        "SRC_X",
        prop::RANGE | prop::ATOMIC,
        &[0, u32::MAX as u64],
        &[],
    ),
    pdef(
        p::SRC_Y,
        "SRC_Y",
        prop::RANGE | prop::ATOMIC,
        &[0, u32::MAX as u64],
        &[],
    ),
    pdef(
        p::SRC_W,
        "SRC_W",
        prop::RANGE | prop::ATOMIC,
        &[0, u32::MAX as u64],
        &[],
    ),
    pdef(
        p::SRC_H,
        "SRC_H",
        prop::RANGE | prop::ATOMIC,
        &[0, u32::MAX as u64],
        &[],
    ),
    pdef(
        p::IN_FENCE_FD,
        "IN_FENCE_FD",
        prop::SIGNED_RANGE | prop::ATOMIC,
        &[-1i64 as u64, INT_MAX],
        &[],
    ),
    pdef(
        p::ACTIVE,
        "ACTIVE",
        prop::RANGE | prop::ATOMIC,
        &[0, 1],
        &[],
    ),
    pdef(p::MODE_ID, "MODE_ID", prop::BLOB | prop::ATOMIC, &[], &[]),
    pdef(
        p::OUT_FENCE_PTR,
        "OUT_FENCE_PTR",
        prop::RANGE | prop::ATOMIC,
        &[0, u64::MAX],
        &[],
    ),
    pdef(
        p::DPMS,
        "DPMS",
        prop::ENUM,
        &[0, 1, 2, 3],
        &[(0, "On"), (1, "Standby"), (2, "Suspend"), (3, "Off")],
    ),
    pdef(p::EDID, "EDID", prop::BLOB | prop::IMMUTABLE, &[], &[]),
];

pub(crate) fn prop_def(id: u32) -> Option<&'static PropDef> {
    PROPS.iter().find(|d| d.id == id)
}

/// The formats the plane scans out, in the order it lists them.
pub(crate) const FORMATS: [u32; 4] = [
    uapi::format::XRGB8888,
    uapi::format::ARGB8888,
    uapi::format::XBGR8888,
    uapi::format::ABGR8888,
];

/// How the kernel's side defines a request: its structure, its directions, who may call it.
pub(crate) struct Def {
    pub size: usize,
    pub input: bool,
    pub output: bool,
    /// `DRM_MASTER`.
    pub master: bool,
    /// `DRM_RENDER_ALLOW`.
    pub render: bool,
}

const fn d(size: usize, input: bool, output: bool, master: bool, render: bool) -> Def {
    Def {
        size,
        input,
        output,
        master,
        render,
    }
}

/// The requests handled. The dumb-buffer requests are allowed on the render node too, a
/// difference by the kernel's uapi documentation (which names only PRIME there): the programs
/// run here use them there.
pub(crate) fn def(n: u32) -> Option<Def> {
    Some(match n {
        nr::VERSION => d(size::VERSION, true, true, false, true),
        nr::GET_CAP => d(size::GET_CAP, true, true, false, true),
        nr::SET_CLIENT_CAP => d(size::SET_CLIENT_CAP, true, false, false, false),
        nr::SET_MASTER | nr::DROP_MASTER => d(0, false, false, false, false),
        nr::AUTH_MAGIC => d(size::AUTH, true, false, true, false),
        nr::GEM_CLOSE => d(size::GEM_CLOSE, true, false, false, true),
        nr::PRIME_HANDLE_TO_FD | nr::PRIME_FD_TO_HANDLE => {
            d(size::PRIME_HANDLE, true, true, false, true)
        }
        nr::WAIT_VBLANK => d(size::WAIT_VBLANK, true, true, false, false),
        nr::MODE_GETRESOURCES => d(size::CARD_RES, true, true, false, false),
        nr::MODE_GETCRTC => d(size::CRTC, true, true, false, false),
        nr::MODE_GETENCODER => d(size::GET_ENCODER, true, true, false, false),
        nr::MODE_GETCONNECTOR => d(size::GET_CONNECTOR, true, true, false, false),
        nr::MODE_GETPROPERTY => d(size::GET_PROPERTY, true, true, false, false),
        nr::MODE_GETPROPBLOB => d(size::GET_BLOB, true, true, false, false),
        nr::MODE_ADDFB => d(size::FB_CMD, true, true, false, false),
        nr::MODE_ADDFB2 => d(size::FB_CMD2, true, true, false, false),
        nr::MODE_RMFB => d(size::RMFB, true, true, false, false),
        nr::MODE_CREATE_DUMB => d(size::CREATE_DUMB, true, true, false, true),
        nr::MODE_MAP_DUMB => d(size::MAP_DUMB, true, true, false, true),
        nr::MODE_DESTROY_DUMB => d(size::DESTROY_DUMB, true, true, false, true),
        nr::MODE_GETPLANERESOURCES => d(size::GET_PLANE_RES, true, true, false, false),
        nr::MODE_GETPLANE => d(size::GET_PLANE, true, true, false, false),
        nr::MODE_OBJ_GETPROPERTIES => d(size::OBJ_GET_PROPERTIES, true, true, false, false),
        nr::MODE_ATOMIC => d(size::ATOMIC, true, true, true, false),
        nr::MODE_CREATEPROPBLOB => d(size::CREATE_BLOB, true, true, false, false),
        nr::MODE_DESTROYPROPBLOB => d(size::DESTROY_BLOB, true, true, false, false),
        nr::MODE_SETCRTC => d(size::CRTC, true, true, true, false),
        nr::MODE_PAGE_FLIP => d(size::PAGE_FLIP, true, true, true, false),
        nr::MODE_DIRTYFB => d(size::FB_DIRTY, true, true, true, false),
        _ => return None,
    })
}

/// Copies `value` to the caller as `drm_copy_field` does: at most `*len` bytes, and `*len` set
/// to its whole length.
fn copy_field(
    b: &mut [u8],
    len_at: usize,
    ptr_at: usize,
    value: &[u8],
    env: &mut dyn Env,
) -> Result<(), Errno> {
    let room = get64(b, len_at);
    let n = (value.len() as u64).min(room) as usize;
    put64(b, len_at, value.len() as u64);
    let ptr = get64(b, ptr_at);
    if n > 0 && ptr != 0 {
        env.write(ptr, &value[..n]).map_err(|_| Errno::EFAULT)?;
    }
    Ok(())
}

/// `VERSION`: vkms 1.0.0.
pub(crate) fn version(b: &mut [u8], env: &mut dyn Env) -> Result<(), Errno> {
    put32(b, 0, 1);
    put32(b, 4, 0);
    put32(b, 8, 0);
    copy_field(b, 16, 24, b"vkms", env)?;
    copy_field(b, 32, 40, b"20180514", env)?;
    copy_field(b, 48, 56, b"Virtual Kernel Mode Setting", env)
}

/// `GET_CAP`.
pub(crate) fn get_cap(b: &mut [u8]) -> Result<(), Errno> {
    use uapi::cap as c;
    let v = match get64(b, 0) {
        c::DUMB_BUFFER | c::VBLANK_HIGH_CRTC | c::TIMESTAMP_MONOTONIC | c::CRTC_IN_VBLANK_EVENT => {
            1
        }
        c::DUMB_PREFERRED_DEPTH => 24,
        c::DUMB_PREFER_SHADOW => 0,
        c::PRIME => 3,
        c::CURSOR_WIDTH | c::CURSOR_HEIGHT => 64,
        c::ASYNC_PAGE_FLIP
        | c::ADDFB2_MODIFIERS
        | c::PAGE_FLIP_TARGET
        | c::SYNCOBJ
        | c::SYNCOBJ_TIMELINE
        | c::ATOMIC_ASYNC_PAGE_FLIP => 0,
        _ => return Err(Errno::EINVAL),
    };
    put64(b, 8, v);
    Ok(())
}

/// `GETPROPERTY`.
pub(crate) fn get_property(b: &mut [u8], env: &mut dyn Env) -> Result<(), Errno> {
    let d = prop_def(get32(b, 16)).ok_or(Errno::ENOENT)?;
    put32(b, 20, d.flags);
    let mut name = [0u8; 32];
    name[..d.name.len()].copy_from_slice(d.name.as_bytes());
    b[24..56].copy_from_slice(&name);
    let values = d.values.len() as u32;
    if values > 0 && get32(b, 56) >= values {
        put_user64s(env, get64(b, 0), d.values)?;
    }
    put32(b, 56, values);
    let enums = d.enums.len() as u32;
    if enums > 0 && get32(b, 60) >= enums {
        let mut bytes = Vec::with_capacity(d.enums.len() * size::PROPERTY_ENUM);
        for (v, n) in d.enums {
            bytes.extend_from_slice(&v.to_le_bytes());
            let mut nm = [0u8; 32];
            nm[..n.len()].copy_from_slice(n.as_bytes());
            bytes.extend_from_slice(&nm);
        }
        env.write(get64(b, 8), &bytes).map_err(|_| Errno::EFAULT)?;
    }
    put32(b, 60, enums);
    Ok(())
}

/// The modeinfo of `mode`: no blanking, its clock from its refresh rate, preferred.
pub(crate) fn modeinfo(mode: Mode) -> [u8; size::MODEINFO] {
    let mut m = [0u8; size::MODEINFO];
    let (w, h) = (
        mode.width.min(u16::MAX as u32) as u16,
        mode.height.min(u16::MAX as u32) as u16,
    );
    let num = u64::from(mode.refresh_num.max(1));
    let den = u64::from(mode.refresh_den.max(1));
    let clock = (u64::from(w) * u64::from(h) * num / den).div_ceil(1000);
    m[0..4].copy_from_slice(&(clock.min(u64::from(u32::MAX)) as u32).to_le_bytes());
    for (i, v) in [w, w, w, w, 0, h, h, h, h, 0].iter().enumerate() {
        m[4 + i * 2..6 + i * 2].copy_from_slice(&v.to_le_bytes());
    }
    let vrefresh = ((num + den / 2) / den).min(u64::from(u32::MAX)) as u32;
    m[24..28].copy_from_slice(&vrefresh.to_le_bytes());
    m[32..36].copy_from_slice(&uapi::MODE_TYPE_PREFERRED_DRIVER.to_le_bytes());
    let name = format!("{}x{}", mode.width, mode.height);
    let n = name.len().min(31);
    m[36..36 + n].copy_from_slice(&name.as_bytes()[..n]);
    m
}

/// Whether modeinfo `m` is one the display can show: its size.
pub(crate) fn mode_fits(mode: Mode, m: &[u8]) -> bool {
    m.len() == size::MODEINFO
        && u32::from(u16::from_le_bytes([m[4], m[5]])) == mode.width
        && u32::from(u16::from_le_bytes([m[14], m[15]])) == mode.height
}

/// What kind of object `id` is (`object::*`), if one.
pub(crate) fn object_kind(drm: &Drm, id: u32) -> Option<u32> {
    match id {
        PLANE => Some(object::PLANE),
        CRTC => Some(object::CRTC),
        ENCODER => Some(object::ENCODER),
        CONNECTOR => Some(object::CONNECTOR),
        _ if prop_def(id).is_some() => Some(object::PROPERTY),
        _ if drm.fbs.contains_key(&id) => Some(object::FB),
        _ if drm.blobs.contains_key(&id) => Some(object::BLOB),
        _ => None,
    }
}

/// The properties of object `id` and their values in `st`; the atomic ones only to a client
/// that set the atomic capability (`atomic`).
pub(crate) fn object_props(st: &State, id: u32, atomic: bool) -> Vec<(u32, u64)> {
    let all: Vec<(u32, u64)> = match id {
        PLANE => vec![
            (p::TYPE, 1),
            (p::FB_ID, u64::from(st.plane_fb)),
            (p::CRTC_ID, u64::from(st.plane_crtc)),
            (p::CRTC_X, st.crtc_x as i64 as u64),
            (p::CRTC_Y, st.crtc_y as i64 as u64),
            (p::CRTC_W, u64::from(st.crtc_w)),
            (p::CRTC_H, u64::from(st.crtc_h)),
            (p::SRC_X, u64::from(st.src_x)),
            (p::SRC_Y, u64::from(st.src_y)),
            (p::SRC_W, u64::from(st.src_w)),
            (p::SRC_H, u64::from(st.src_h)),
            (p::IN_FENCE_FD, -1i64 as u64),
        ],
        CRTC => vec![
            (p::ACTIVE, u64::from(st.active)),
            (p::MODE_ID, u64::from(st.mode_blob)),
            (p::OUT_FENCE_PTR, 0),
        ],
        CONNECTOR => vec![
            (p::CRTC_ID, u64::from(st.conn_crtc)),
            (p::DPMS, if st.active { 0 } else { 3 }),
            (p::EDID, 0),
        ],
        _ => return Vec::new(),
    };
    all.into_iter()
        .filter(|(id, _)| atomic || prop_def(*id).is_some_and(|d| d.flags & prop::ATOMIC == 0))
        .collect()
}

impl Drm {
    fn atomic_of(&self, file: FileId) -> bool {
        self.files.get(&file).is_some_and(|f| f.atomic)
    }

    /// The mode the state shows, if its CRTC is enabled.
    pub(crate) fn mode_of(&self, st: &State) -> Option<&[u8]> {
        if st.mode_blob == 0 {
            return None;
        }
        self.blobs.get(&st.mode_blob).map(|b| b.data.as_slice())
    }

    pub(crate) fn get_resources(
        &mut self,
        file: FileId,
        b: &mut [u8],
        env: &mut dyn Env,
    ) -> Result<(), Errno> {
        let fbs: Vec<u32> = self
            .files
            .get(&file)
            .map(|f| f.fbs.iter().copied().collect())
            .unwrap_or_default();
        let lists: [(usize, usize, &[u32]); 4] = [
            (0, 32, &fbs),
            (8, 36, &[CRTC]),
            (16, 40, &[CONNECTOR]),
            (24, 44, &[ENCODER]),
        ];
        for (ptr, count, ids) in lists {
            let n = ids.len() as u32;
            if n > 0 && get32(b, count) >= n {
                put_user32s(env, get64(b, ptr), ids)?;
            }
            put32(b, count, n);
        }
        put32(b, 48, 1);
        put32(b, 52, MAX_SIDE);
        put32(b, 56, 1);
        put32(b, 60, MAX_SIDE);
        Ok(())
    }

    pub(crate) fn get_crtc(&mut self, b: &mut [u8]) -> Result<(), Errno> {
        if get32(b, 12) != CRTC {
            return Err(Errno::ENOENT);
        }
        let st = self.state;
        put32(b, 16, st.plane_fb);
        put32(b, 20, st.src_x >> 16);
        put32(b, 24, st.src_y >> 16);
        put32(b, 28, 0);
        let mode = self.mode_of(&st).map(<[u8]>::to_vec);
        put32(b, 32, u32::from(mode.is_some()));
        let m = mode.unwrap_or_else(|| vec![0; size::MODEINFO]);
        b[36..36 + size::MODEINFO].copy_from_slice(&m[..size::MODEINFO]);
        Ok(())
    }

    pub(crate) fn get_encoder(&mut self, b: &mut [u8]) -> Result<(), Errno> {
        if get32(b, 0) != ENCODER {
            return Err(Errno::ENOENT);
        }
        put32(b, 4, uapi::ENCODER_VIRTUAL);
        put32(b, 8, if self.state.conn_crtc != 0 { CRTC } else { 0 });
        put32(b, 12, 1);
        put32(b, 16, 1);
        Ok(())
    }

    pub(crate) fn get_connector(
        &mut self,
        file: FileId,
        b: &mut [u8],
        env: &mut dyn Env,
    ) -> Result<(), Errno> {
        if get32(b, 48) != CONNECTOR {
            return Err(Errno::ENOENT);
        }
        if get32(b, 32) >= 1 {
            env.write(get64(b, 8), &modeinfo(self.mode))
                .map_err(|_| Errno::EFAULT)?;
        }
        put32(b, 32, 1);
        let props = object_props(&self.state, CONNECTOR, self.atomic_of(file));
        let n = props.len() as u32;
        if get32(b, 36) >= n {
            let ids: Vec<u32> = props.iter().map(|p| p.0).collect();
            let vals: Vec<u64> = props.iter().map(|p| p.1).collect();
            put_user32s(env, get64(b, 16), &ids)?;
            put_user64s(env, get64(b, 24), &vals)?;
        }
        put32(b, 36, n);
        if get32(b, 40) >= 1 {
            put_user32s(env, get64(b, 0), &[ENCODER])?;
        }
        put32(b, 40, 1);
        put32(
            b,
            44,
            if self.state.conn_crtc != 0 {
                ENCODER
            } else {
                0
            },
        );
        put32(b, 52, uapi::CONNECTOR_VIRTUAL);
        put32(b, 56, 1);
        put32(b, 60, uapi::CONNECTED);
        put32(b, 64, 0);
        put32(b, 68, 0);
        put32(b, 72, uapi::SUBPIXEL_UNKNOWN);
        Ok(())
    }

    pub(crate) fn get_plane_resources(
        &mut self,
        file: FileId,
        b: &mut [u8],
        env: &mut dyn Env,
    ) -> Result<(), Errno> {
        // Without universal planes a client sees no primary plane, and there is no other.
        let universal = self.files.get(&file).is_some_and(|f| f.universal_planes);
        let ids: &[u32] = if universal { &[PLANE] } else { &[] };
        let n = ids.len() as u32;
        if n > 0 && get32(b, 8) >= n {
            put_user32s(env, get64(b, 0), ids)?;
        }
        put32(b, 8, n);
        Ok(())
    }

    pub(crate) fn get_plane(&mut self, b: &mut [u8], env: &mut dyn Env) -> Result<(), Errno> {
        if get32(b, 0) != PLANE {
            return Err(Errno::ENOENT);
        }
        put32(b, 4, self.state.plane_crtc);
        put32(b, 8, self.state.plane_fb);
        put32(b, 12, 1);
        put32(b, 16, 0);
        let n = FORMATS.len() as u32;
        if get32(b, 20) >= n {
            put_user32s(env, get64(b, 24), &FORMATS)?;
        }
        put32(b, 20, n);
        Ok(())
    }

    pub(crate) fn obj_get_properties(
        &mut self,
        file: FileId,
        b: &mut [u8],
        env: &mut dyn Env,
    ) -> Result<(), Errno> {
        let (id, ty) = (get32(b, 20), get32(b, 24));
        let kind = object_kind(self, id).ok_or(Errno::ENOENT)?;
        if ty != object::ANY && ty != kind {
            return Err(Errno::ENOENT);
        }
        if !matches!(kind, object::PLANE | object::CRTC | object::CONNECTOR) {
            return Err(Errno::EINVAL);
        }
        let props = object_props(&self.state, id, self.atomic_of(file));
        let n = props.len() as u32;
        if get32(b, 16) >= n {
            let ids: Vec<u32> = props.iter().map(|p| p.0).collect();
            let vals: Vec<u64> = props.iter().map(|p| p.1).collect();
            put_user32s(env, get64(b, 0), &ids)?;
            put_user64s(env, get64(b, 8), &vals)?;
        }
        put32(b, 16, n);
        Ok(())
    }

    pub(crate) fn new_object_id(&mut self) -> Result<u32, Errno> {
        let id = self.next_id;
        self.next_id = id.checked_add(1).ok_or(Errno::ENOSPC)?;
        Ok(id)
    }

    /// A framebuffer of `handle`'s buffer, checked as Linux's `framebuffer_check` and the
    /// generic GEM framebuffer do.
    #[allow(clippy::too_many_arguments)]
    fn new_fb(
        &mut self,
        file: FileId,
        width: u32,
        height: u32,
        format: u32,
        handle: u32,
        pitch: u32,
        offset: u32,
    ) -> Result<u32, Errno> {
        if width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE {
            return Err(Errno::EINVAL);
        }
        if !FORMATS.contains(&format) {
            return Err(Errno::EINVAL);
        }
        let f = self.files.get(&file).ok_or(Errno::EBADF)?;
        let buf = *f.handles.get(&handle).ok_or(Errno::ENOENT)?;
        let row = u64::from(width) * 4;
        if u64::from(pitch) < row {
            return Err(Errno::EINVAL);
        }
        let need = u64::from(offset) + u64::from(pitch) * u64::from(height - 1) + row;
        let have = self.buffers.get(&buf).map_or(0, |b| b.size);
        if need > have {
            return Err(Errno::EINVAL);
        }
        if f.fbs.len() >= MAX_FBS {
            return Err(Errno::ENOMEM);
        }
        let id = self.new_object_id()?;
        self.file_mut(file)?.fbs.insert(id);
        if let Some(b) = self.buffers.get_mut(&buf) {
            b.uses = b.uses.saturating_add(1);
        }
        self.fbs.insert(
            id,
            Fb {
                owner: file,
                buf,
                width,
                height,
                format,
                pitch,
                offset,
            },
        );
        Ok(id)
    }

    /// `ADDFB`: depth 24 and 32 at 32 bits a pixel (`XR24`, `AR24`).
    pub(crate) fn add_fb(&mut self, file: FileId, b: &mut [u8]) -> Result<(), Errno> {
        let (width, height, pitch, bpp, depth, handle) = (
            get32(b, 4),
            get32(b, 8),
            get32(b, 12),
            get32(b, 16),
            get32(b, 20),
            get32(b, 24),
        );
        let format = match (bpp, depth) {
            (32, 24) => uapi::format::XRGB8888,
            (32, 32) => uapi::format::ARGB8888,
            _ => return Err(Errno::EINVAL),
        };
        let id = self.new_fb(file, width, height, format, handle, pitch, 0)?;
        put32(b, 0, id);
        Ok(())
    }

    /// `ADDFB2`: one plane; modifiers are refused (`DRM_CAP_ADDFB2_MODIFIERS` is 0).
    pub(crate) fn add_fb2(&mut self, file: FileId, b: &mut [u8]) -> Result<(), Errno> {
        let (width, height, format, flags) = (get32(b, 4), get32(b, 8), get32(b, 12), get32(b, 16));
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        // The planes past the format's one must be empty.
        for i in 1..4 {
            if get32(b, 20 + 4 * i) != 0
                || get32(b, 36 + 4 * i) != 0
                || get32(b, 52 + 4 * i) != 0
                || get64(b, 72 + 8 * i) != 0
            {
                return Err(Errno::EINVAL);
            }
        }
        if get64(b, 72) != 0 {
            return Err(Errno::EINVAL);
        }
        let id = self.new_fb(
            file,
            width,
            height,
            format,
            get32(b, 20),
            get32(b, 36),
            get32(b, 52),
        )?;
        put32(b, 0, id);
        Ok(())
    }

    /// `RMFB`: the file's own framebuffers only (`ENOENT`).
    pub(crate) fn rm_fb(&mut self, file: FileId, b: &[u8], now: u64) -> Result<(), Errno> {
        let id = get32(b, 0);
        match self.fbs.get(&id) {
            Some(f) if f.owner == file => {}
            _ => return Err(Errno::ENOENT),
        }
        self.remove_fb(id, now);
        Ok(())
    }

    /// Removes framebuffer `id`. If the plane shows it, the plane is turned off and with it the
    /// CRTC (it is the primary plane), shown at the next vblank.
    pub(crate) fn remove_fb(&mut self, id: u32, now: u64) {
        let Some(fb) = self.fbs.remove(&id) else {
            return;
        };
        if let Some(f) = self.files.get_mut(&fb.owner) {
            f.fbs.remove(&id);
        }
        if self.state.plane_fb == id {
            let mut st = self.state;
            st.plane_fb = 0;
            st.plane_crtc = 0;
            st.active = false;
            st.mode_blob = 0;
            st.conn_crtc = 0;
            self.set_state(st);
            let (at, vblank) = self.slot(now, None);
            self.pending.push_back(crate::Pending {
                at,
                vblank,
                view: None,
            });
        }
        self.drop_use(fb.buf);
    }

    pub(crate) fn create_blob(
        &mut self,
        file: FileId,
        b: &mut [u8],
        env: &mut dyn Env,
    ) -> Result<(), Errno> {
        let (data, length) = (get64(b, 0), get32(b, 8));
        if length == 0 {
            return Err(Errno::EINVAL);
        }
        let f = self.files.get(&file).ok_or(Errno::EBADF)?;
        let (count, held) = (f.blobs.len(), f.blob_bytes);
        if count >= MAX_BLOBS || held.saturating_add(length as usize) > MAX_BLOB_BYTES {
            return Err(Errno::ENOMEM);
        }
        let mut bytes = vec![0u8; length as usize];
        env.read(data, &mut bytes).map_err(|_| Errno::EFAULT)?;
        let id = self.new_object_id()?;
        let f = self.file_mut(file)?;
        f.blobs.insert(id);
        f.blob_bytes += bytes.len();
        self.blobs.insert(
            id,
            Blob {
                owner: Some(file),
                data: bytes,
            },
        );
        put32(b, 12, id);
        Ok(())
    }

    /// `DESTROYPROPBLOB`: `EPERM` for another file's blob. A blob the state still names stays
    /// until it no longer does.
    pub(crate) fn destroy_blob(&mut self, file: FileId, b: &[u8]) -> Result<(), Errno> {
        let id = get32(b, 0);
        let blob = self.blobs.get_mut(&id).ok_or(Errno::EINVAL)?;
        match blob.owner {
            Some(o) if o == file => blob.owner = None,
            Some(_) => return Err(Errno::EPERM),
            None => return Err(Errno::EINVAL),
        }
        let len = blob.data.len();
        let f = self.file_mut(file)?;
        f.blobs.remove(&id);
        f.blob_bytes = f.blob_bytes.saturating_sub(len);
        self.maybe_drop_blob(id);
        Ok(())
    }

    pub(crate) fn get_blob(&mut self, b: &mut [u8], env: &mut dyn Env) -> Result<(), Errno> {
        let blob = self.blobs.get(&get32(b, 0)).ok_or(Errno::ENOENT)?;
        let len = blob.data.len() as u32;
        if get32(b, 4) >= len {
            env.write(get64(b, 8), &blob.data)
                .map_err(|_| Errno::EFAULT)?;
        }
        put32(b, 4, len);
        Ok(())
    }
}
