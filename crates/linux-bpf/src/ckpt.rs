//! The objects as bytes, for a checkpoint: one encoding for each state, read back as untrusted.
//!
//! References are not kept: those objects hold of each other are counted again when the bytes
//! are read, and the personality counts its descriptors and pins again ([`Bpf::hold`]) before
//! it lets go of whatever nothing holds ([`Bpf::settle`]). A program's translation is not kept
//! either: it is made again from the instructions, which checks them again.

use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;

use crate::btf::Btf;
use crate::map::{self, Map, MapType};
use crate::prog::{self, MapRef, Prog, ProgType, Records};
use crate::{Body, Bpf, ID_MAX, Limits, MAX_OBJECTS, Obj, ObjId, cgroup};

/// Why bytes are not a state this crate could have made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

impl core::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "bpf objects: {}", self.0)
    }
}

const MAGIC: &[u8; 4] = b"BPFo";
/// 2: a socket storage's elements, by their sockets' cookies (version 1 held none, and reads
/// the same). 3: after the objects, the programs attached to cgroups and the attach types said
/// in the log (versions 1 and 2 had none).
const VERSION: u8 = 3;

fn put32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_le_bytes());
}

fn put64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_le_bytes());
}

fn put_bytes(w: &mut Vec<u8>, b: &[u8]) {
    put32(w, b.len() as u32);
    w.extend_from_slice(b);
}

fn put_opt(w: &mut Vec<u8>, o: Option<ObjId>) {
    match o {
        None => w.push(0),
        Some(h) => {
            w.push(1);
            put32(w, h.0);
        }
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], DecodeError> {
        if n > self.0.len() {
            return Err(DecodeError("cut short"));
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, DecodeError> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }
    fn u64(&mut self) -> Result<u64, DecodeError> {
        let b = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        Ok(u64::from_le_bytes(a))
    }
    fn bytes(&mut self, max: usize) -> Result<&'a [u8], DecodeError> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(DecodeError("a length past its bound"));
        }
        self.take(n)
    }
    fn opt(&mut self) -> Result<Option<ObjId>, DecodeError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(ObjId(self.u32()?))),
            _ => Err(DecodeError("a bad option")),
        }
    }
    fn bool(&mut self) -> Result<bool, DecodeError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError("a bad flag")),
        }
    }
}

fn put_records(w: &mut Vec<u8>, r: &Records) {
    put32(w, r.rec_size);
    put_bytes(w, &r.bytes);
}

fn records(r: &mut Reader<'_>, known: u32, insns: usize) -> Result<Records, DecodeError> {
    let rec_size = r.u32()?;
    let bytes = r.bytes(insns * known as usize)?.to_vec();
    let ok = if bytes.is_empty() {
        rec_size == 0
    } else {
        rec_size == known && bytes.len().is_multiple_of(known as usize)
    };
    if !ok {
        return Err(DecodeError("bad records"));
    }
    Ok(Records { rec_size, bytes })
}

impl Bpf {
    /// The objects as bytes, canonical: one encoding for each state, read back by
    /// [`Bpf::decode`]. Lines for the log not yet taken are not kept.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Vec::new();
        w.extend_from_slice(MAGIC);
        w.push(VERSION);
        put32(&mut w, self.next_obj);
        for n in self.next_id {
            put32(&mut w, n);
        }
        put32(&mut w, self.cpus);
        w.push(self.unprivileged_disabled);
        w.push(self.jit_kallsyms);
        put64(&mut w, self.noted);
        put32(&mut w, self.objs.len() as u32);
        for (h, o) in &self.objs {
            put32(&mut w, h.0);
            put32(&mut w, o.id);
            put32(&mut w, o.label);
            match &o.body {
                Body::Map(m) => {
                    w.push(0);
                    put32(&mut w, m.ty.code());
                    put32(&mut w, m.key_size);
                    put32(&mut w, m.value_size);
                    put32(&mut w, m.max_entries);
                    put32(&mut w, m.flags);
                    put_bytes(&mut w, &m.name);
                    put_opt(&mut w, m.btf);
                    put32(&mut w, m.btf_key);
                    put32(&mut w, m.btf_value);
                    w.push(u8::from(m.frozen));
                    put32(&mut w, m.elems.len() as u32);
                    for (k, v) in m.in_order() {
                        w.extend_from_slice(k);
                        w.extend_from_slice(v);
                    }
                }
                Body::Prog(p) => {
                    w.push(1);
                    put32(&mut w, p.ty.code());
                    put32(&mut w, p.expected_attach);
                    put32(&mut w, p.flags);
                    put_bytes(&mut w, &p.name);
                    put_bytes(&mut w, &p.license);
                    put_bytes(&mut w, &p.insns);
                    put32(&mut w, p.maps.len() as u32);
                    for m in &p.maps {
                        put32(&mut w, m.0);
                    }
                    put32(&mut w, p.used);
                    put_opt(&mut w, p.btf);
                    put_records(&mut w, &p.func_info);
                    put_records(&mut w, &p.line_info);
                    put64(&mut w, p.load_time);
                    put32(&mut w, p.uid);
                }
                Body::Btf(b) => {
                    w.push(2);
                    put_bytes(&mut w, &b.raw);
                }
            }
        }
        put32(&mut w, self.cgroups.len() as u32);
        for ((g, t), l) in &self.cgroups {
            put64(&mut w, *g);
            put32(&mut w, *t);
            put32(&mut w, l.flags);
            put32(&mut w, l.progs.len() as u32);
            for a in &l.progs {
                put32(&mut w, a.prog.0);
                w.push(u8::from(a.faulted));
            }
        }
        put64(&mut w, self.noted_attach);
        w
    }

    /// Reads [`Bpf::encode`]'s bytes as untrusted, under `limits`. Refuses anything that is
    /// not the one encoding of a state this crate could have made: an object its command would
    /// have refused, a program whose instructions do not check, a reference to an object
    /// there is not or of the wrong kind, two objects of one id, more than [`MAX_OBJECTS`] of a
    /// kind or more bytes than `limits` allow, elements a map cannot hold, bytes after the end.
    ///
    /// Each object's references are those other objects hold: the caller then counts each
    /// descriptor and pin ([`Bpf::hold`]) and calls [`Bpf::settle`].
    pub fn decode(bytes: &[u8], limits: Limits) -> Result<Self, DecodeError> {
        let bad = DecodeError;
        let mut r = Reader(bytes);
        let version = if r.take(4)? == MAGIC { r.u8()? } else { 0 };
        if !(1..=VERSION).contains(&version) {
            return Err(bad("not objects of this version"));
        }
        let next_obj = r.u32()?;
        let mut next_id = [0u32; 3];
        for n in &mut next_id {
            *n = r.u32()?;
            if !(1..=ID_MAX).contains(n) {
                return Err(bad("a next id out of range"));
            }
        }
        let cpus = r.u32()?;
        let unpriv = r.u8()?;
        let kallsyms = r.u8()?;
        let noted = r.u64()?;
        if next_obj == 0 || !(1..=1024).contains(&cpus) || unpriv > 2 || kallsyms > 1 {
            return Err(bad("a setting out of range"));
        }
        // The LRU hash and the LPM trie were held only before their elements were used: a body of
        // then may have said so.
        let held: u64 = MapType::ALL
            .iter()
            .filter(|t| !t.usable() || matches!(t, MapType::LruHash | MapType::LpmTrie))
            .fold(0, |a, t| a | 1 << (t.code() & 63));
        if noted & !held != 0 {
            return Err(bad("a usable map type noted"));
        }
        let count = r.u32()? as usize;
        if count > 3 * MAX_OBJECTS {
            return Err(bad("too many objects"));
        }
        let mut b = Bpf::new(limits, cpus);
        b.next_obj = next_obj;
        b.next_id = next_id;
        b.unprivileged_disabled = unpriv;
        b.jit_kallsyms = kallsyms;
        b.noted = noted;
        let mut last: Option<u32> = None;
        // Programs wait for every map to be read: they are checked against them.
        let mut progs: Vec<(ObjId, u32, u32, ProgRaw)> = Vec::new();
        for _ in 0..count {
            let h = r.u32()?;
            if h == 0 || last.is_some_and(|l| l >= h) {
                return Err(bad("handles not rising"));
            }
            last = Some(h);
            let (id, label) = (r.u32()?, r.u32()?);
            if !(1..=ID_MAX).contains(&id) {
                return Err(bad("an id out of range"));
            }
            match r.u8()? {
                0 => {
                    let m = read_map(&mut r, cpus)?;
                    let charge = m.declared_bytes().saturating_add(m.storage_bytes());
                    insert(&mut b, ObjId(h), id, label, Body::Map(m), charge)?;
                }
                1 => progs.push((ObjId(h), id, label, read_prog(&mut r)?)),
                2 => {
                    let raw = r.bytes(crate::btf::MAX_SIZE as usize)?.to_vec();
                    if raw.is_empty() {
                        return Err(bad("an empty BTF"));
                    }
                    let t = Btf::check(raw).map_err(|_| bad("a BTF that does not check"))?;
                    let charge = t.raw.len() as u64;
                    insert(&mut b, ObjId(h), id, label, Body::Btf(t), charge)?;
                }
                _ => return Err(bad("an unknown kind")),
            }
        }
        // Maps' BTF.
        let maps: Vec<(ObjId, Option<ObjId>, u32, u32)> = b
            .objs
            .iter()
            .filter_map(|(h, o)| match &o.body {
                Body::Map(m) => Some((*h, m.btf, m.btf_key, m.btf_value)),
                _ => None,
            })
            .collect();
        for (_, btf, k, v) in maps {
            match btf {
                None if k != 0 || v != 0 => return Err(bad("a map's types without a BTF")),
                None => {}
                Some(t) => {
                    let t = b.btf(t).ok_or(bad("a map's BTF that is not one"))?;
                    if (k == 0 && v == 0) || !t.has_type(k) || !t.has_type(v) {
                        return Err(bad("a map's types not in its BTF"));
                    }
                }
            }
        }
        for (h, id, label, p) in progs {
            let p = p.check(&b)?;
            let charge = p.bytes();
            insert(&mut b, h, id, label, Body::Prog(p), charge)?;
        }
        if version >= 3 {
            read_attached(&mut r, &mut b)?;
        }
        if !r.0.is_empty() {
            return Err(bad("bytes after the end"));
        }
        // References: those the objects hold of each other, and each attachment's.
        let mut holds: Vec<ObjId> = b.objs.values().flat_map(|o| o.body.holds()).collect();
        holds.extend(
            b.cgroups
                .values()
                .flat_map(|l| l.progs.iter().map(|a| a.prog)),
        );
        for o in b.objs.values_mut() {
            o.refs = 0;
        }
        for h in holds {
            if let Some(o) = b.objs.get_mut(&h) {
                o.refs = o.refs.saturating_add(1);
            }
        }
        b.recount_attached();
        Ok(b)
    }

    /// Lets go of every object nothing holds, and of what only they held: after
    /// [`Bpf::decode`] and the caller's [`Bpf::hold`]s.
    pub fn settle(&mut self) {
        let loose: Vec<ObjId> = self
            .objs
            .iter()
            .filter(|(_, o)| o.refs == 0)
            .map(|(h, _)| *h)
            .collect();
        for h in loose {
            if let Some(o) = self.objs.get_mut(&h) {
                // `release` takes one away; give the one it takes.
                o.refs = 1;
            }
            self.release(h);
        }
    }
}

fn insert(
    b: &mut Bpf,
    h: ObjId,
    id: u32,
    label: u32,
    body: Body,
    charge: u64,
) -> Result<(), DecodeError> {
    let k = body.kind().index();
    if b.ids[k].len() >= MAX_OBJECTS {
        return Err(DecodeError("too many objects of a kind"));
    }
    if b.ids[k].insert(id, h).is_some() {
        return Err(DecodeError("two objects of one id"));
    }
    b.used = b
        .used
        .checked_add(charge)
        .filter(|&u| u <= b.limits.bytes)
        .ok_or(DecodeError("more bytes than the limits allow"))?;
    b.objs.insert(
        h,
        Obj {
            id,
            refs: 0,
            charge,
            label,
            body,
        },
    );
    Ok(())
}

fn read_map(r: &mut Reader<'_>, cpus: u32) -> Result<Map, DecodeError> {
    let bad = DecodeError;
    let ty = MapType::from_code(r.u32()?).ok_or(bad("an unknown map type"))?;
    let mut req = map::Create {
        ty: ty.code(),
        key_size: r.u32()?,
        value_size: r.u32()?,
        max_entries: r.u32()?,
        flags: r.u32()?,
        ..map::Create::default()
    };
    req.name = name(r.bytes(15)?)?;
    let btf = r.opt()?;
    req.btf_key = r.u32()?;
    req.btf_value = r.u32()?;
    let frozen = r.bool()?;
    let mut m = Map::create(ty, &req, btf, cpus).map_err(|_| bad("a map its command refuses"))?;
    m.frozen = frozen;
    let n = r.u32()?;
    if n > m.max_entries && ty != MapType::SkStorage {
        return Err(bad("more elements than the map holds"));
    }
    let (ks, vs) = (m.held_key_size(), m.user_value_size());
    // An LRU hash's elements come in their order of use, every other map's by their keys.
    let rising = ty != MapType::LruHash;
    let mut elems = Vec::new();
    let mut last: Option<&[u8]> = None;
    for _ in 0..n {
        let k = r.take(ks)?;
        if rising && last.is_some_and(|l| l >= k) {
            return Err(bad("keys not rising"));
        }
        last = Some(k);
        elems.push((k.to_vec(), r.take(vs)?.to_vec()));
    }
    if !m.restore(elems) {
        return Err(bad("elements the map cannot hold"));
    }
    Ok(m)
}

/// A name as kept: what [`crate::attr::name`] takes.
fn name(b: &[u8]) -> Result<Vec<u8>, DecodeError> {
    let mut field = [0u8; 16];
    field
        .get_mut(..b.len())
        .ok_or(DecodeError("a long name"))?
        .copy_from_slice(b);
    if b.contains(&0) {
        return Err(DecodeError("a bad name"));
    }
    crate::attr::name(&field).map_err(|_| DecodeError("a bad name"))
}

/// A program as read, before it is checked against the maps.
struct ProgRaw {
    ty: u32,
    expected_attach: u32,
    flags: u32,
    name: Vec<u8>,
    license: Vec<u8>,
    insns: Vec<u8>,
    maps: Vec<ObjId>,
    used: u32,
    btf: Option<ObjId>,
    func_info: Records,
    line_info: Records,
    load_time: u64,
    uid: u32,
}

fn read_prog(r: &mut Reader<'_>) -> Result<ProgRaw, DecodeError> {
    let (ty, expected_attach, flags) = (r.u32()?, r.u32()?, r.u32()?);
    let name = name(r.bytes(15)?)?;
    let license = r.bytes(127)?.to_vec();
    let insns = r.bytes(prog::MAX_INSNS as usize * 8)?.to_vec();
    let count = insns.len() / 8;
    let n = r.u32()? as usize;
    if n > MAX_OBJECTS {
        return Err(DecodeError("too many maps"));
    }
    let mut maps = Vec::new();
    for _ in 0..n {
        maps.push(ObjId(r.u32()?));
    }
    Ok(ProgRaw {
        ty,
        expected_attach,
        flags,
        name,
        license,
        insns,
        maps,
        used: r.u32()?,
        btf: r.opt()?,
        func_info: records(r, 8, count)?,
        line_info: records(r, 16, count)?,
        load_time: r.u64()?,
        uid: r.u32()?,
    })
}

impl ProgRaw {
    fn check(self, b: &Bpf) -> Result<Prog, DecodeError> {
        let bad = DecodeError;
        let ty = ProgType::from_code(self.ty).ok_or(bad("an unknown program type"))?;
        let load = prog::Load {
            expected_attach: self.expected_attach,
            ..prog::Load::default()
        };
        if load.expected_attach(ty) != Ok(self.expected_attach) {
            return Err(bad("an attach type its type does not take"));
        }
        if self.flags & !prog::PROG_FLAGS != 0 {
            return Err(bad("unknown flags"));
        }
        if self.license.contains(&0) {
            return Err(bad("a NUL in the license"));
        }
        let mut seen = alloc::collections::BTreeSet::new();
        if self.used as usize > self.maps.len()
            || self.used as usize > prog::MAX_USED_MAPS
            || self
                .maps
                .iter()
                .any(|m| !seen.insert(*m) || b.map(*m).is_none())
        {
            return Err(bad("a program's maps"));
        }
        if let Some(t) = self.btf
            && b.btf(t).is_none()
        {
            return Err(bad("a program's BTF that is not one"));
        }
        let n = self.insns.len() / 8;
        if n == 0 || !self.insns.len().is_multiple_of(8) || n > prog::MAX_INSNS as usize {
            return Err(bad("a program's instructions"));
        }
        if (self.func_info.count() > 0 || self.line_info.count() > 0) && self.btf.is_none() {
            return Err(bad("records without a BTF"));
        }
        if !self.func_info.offsets_ok(n as u32, true) || !self.line_info.offsets_ok(n as u32, false)
        {
            return Err(bad("records out of the program"));
        }
        // Map references by place, each first named in the order of the list.
        let mut first = 0u32;
        let used = self.used;
        let mut resolve = |_kind: u8, imm: i32| -> Result<MapRef, Errno> {
            let i = u32::try_from(imm).map_err(|_| Errno::EINVAL)?;
            if i >= used || i > first {
                return Err(Errno::EINVAL);
            }
            if i == first {
                first += 1;
            }
            let m = self
                .maps
                .get(i as usize)
                .and_then(|&m| b.map(m))
                .ok_or(Errno::EINVAL)?;
            Ok(MapRef {
                index: i,
                value_size: m.value_size,
                direct: m.direct_value(),
            })
        };
        let checked = prog::check(ty, &self.insns, &mut resolve)
            .map_err(|_| bad("instructions that do not check"))?;
        if first != used || checked.insns != self.insns {
            return Err(bad("instructions not as kept"));
        }
        Ok(Prog {
            ty,
            expected_attach: self.expected_attach,
            flags: self.flags,
            name: self.name,
            license: self.license,
            insns: checked.insns,
            ops: checked.ops,
            maps: self.maps,
            used,
            btf: self.btf,
            func_info: self.func_info,
            line_info: self.line_info,
            load_time: self.load_time,
            uid: self.uid,
        })
    }
}

/// The programs attached to cgroups, and the attach types said in the log: each group and
/// type once, in order; types that may be attached here, flags a group may keep, programs that
/// are there, of the type, attached once each.
fn read_attached(r: &mut Reader<'_>, b: &mut Bpf) -> Result<(), DecodeError> {
    let bad = DecodeError;
    let n = r.u32()? as usize;
    if n > 3 * MAX_OBJECTS {
        return Err(bad("too many attachments"));
    }
    let mut last: Option<(u64, u32)> = None;
    for _ in 0..n {
        let key = (r.u64()?, r.u32()?);
        if last.is_some_and(|l| l >= key) {
            return Err(bad("attachments not rising"));
        }
        last = Some(key);
        let flags = r.u32()?;
        let count = r.u32()? as usize;
        let multi = flags == cgroup::F_ALLOW_MULTI;
        if !matches!(flags, 0 | cgroup::F_ALLOW_OVERRIDE | cgroup::F_ALLOW_MULTI)
            || count == 0
            || count > cgroup::MAX_PROGS
            || (!multi && count != 1)
        {
            return Err(bad("an attachment's flags or count"));
        }
        let mut progs: Vec<cgroup::Attached> = Vec::with_capacity(count);
        for _ in 0..count {
            let prog = ObjId(r.u32()?);
            let faulted = r.bool()?;
            if progs.iter().any(|a| a.prog == prog) {
                return Err(bad("a program attached twice"));
            }
            if b.kind_of(prog) != Some(crate::Kind::Prog) || b.admit_cgroup(prog, key.1).is_err() {
                return Err(bad(
                    "an attachment of no program, or of one it does not take",
                ));
            }
            progs.push(cgroup::Attached { prog, faulted });
        }
        b.cgroups.insert(key, cgroup::Level { flags, progs });
    }
    let noted = r.u64()?;
    let never: u64 = crate::attach::ATTACHABLE
        .iter()
        .filter_map(|a| match *a {
            crate::attach::Attachable::Cgroup {
                attach_type,
                runs: false,
            } => Some(1u64 << (attach_type & 63)),
            _ => None,
        })
        .fold(0, |m, b| m | b);
    if noted & !never != 0 {
        return Err(bad("an attach type said in the log that runs"));
    }
    b.noted_attach = noted;
    Ok(())
}
