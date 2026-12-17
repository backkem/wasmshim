//! The objects' laws over random sequences of commands, the bytes' round trip, and the
//! commands' answers as examples.

use super::*;
use alloc::collections::BTreeSet;

/// A xorshift generator: the same sequences every run.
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
}

const BASE: u64 = 0x10000;
const ATTR: u64 = BASE;
const MEM: usize = 1 << 20;

/// A caller: its memory, its descriptors.
struct Mem {
    mem: Vec<u8>,
    fds: BTreeMap<u32, Handle>,
    who: Caller,
    now: u64,
    /// Where the next buffer goes.
    top: u64,
    /// Descriptors of cgroups: their chains, the group first.
    groups: BTreeMap<u32, Vec<u64>>,
}

impl Mem {
    fn range(&self, addr: u64, len: usize) -> Result<core::ops::Range<usize>, Errno> {
        let start = addr.checked_sub(BASE).ok_or(Errno::EFAULT)? as usize;
        let end = start.checked_add(len).ok_or(Errno::EFAULT)?;
        if end > self.mem.len() {
            return Err(Errno::EFAULT);
        }
        Ok(start..end)
    }

    /// Puts `bytes` in memory; their address.
    fn put(&mut self, bytes: &[u8]) -> u64 {
        let at = self.top;
        let r = self.range(at, bytes.len()).unwrap();
        self.mem[r].copy_from_slice(bytes);
        self.top = (at + bytes.len() as u64 + 15) & !7;
        at
    }

    fn get(&self, addr: u64, len: usize) -> Vec<u8> {
        self.mem[self.range(addr, len).unwrap()].to_vec()
    }
}

impl Env for Mem {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let r = self.range(addr, buf.len())?;
        buf.copy_from_slice(&self.mem[r]);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        let r = self.range(addr, data.len())?;
        self.mem[r].copy_from_slice(data);
        Ok(())
    }
    fn read_path(&mut self, addr: u64) -> Result<Vec<u8>, Errno> {
        read_cstr(self, addr, 4095).map_err(|e| {
            if e == Errno::E2BIG {
                Errno::ENAMETOOLONG
            } else {
                e
            }
        })
    }
    fn object(&mut self, fd: u32) -> Result<Handle, Errno> {
        self.fds.get(&fd).copied().ok_or(Errno::EBADF)
    }
    fn cgroup(&mut self, fd: u32) -> Result<Vec<u64>, Errno> {
        self.groups.get(&fd).cloned().ok_or(Errno::EBADF)
    }
    fn caller(&self) -> Caller {
        self.who
    }
    fn now(&self) -> u64 {
        self.now
    }
}

fn root() -> Caller {
    Caller {
        uid: 0,
        bpf: true,
        net_admin: true,
        perfmon: true,
        sys_admin: true,
        label: 7,
    }
}

/// A machine and one caller, with pins as a bpf file system would keep them.
struct World {
    bpf: Bpf,
    m: Mem,
    pins: BTreeMap<Vec<u8>, ObjId>,
}

impl World {
    fn new() -> Self {
        Self::with(Limits::default())
    }

    fn with(limits: Limits) -> Self {
        Self {
            bpf: Bpf::new(limits, 2),
            m: Mem {
                mem: vec![0; MEM],
                fds: BTreeMap::new(),
                who: root(),
                now: 1000,
                top: BASE + 4096,
                groups: BTreeMap::new(),
            },
            pins: BTreeMap::new(),
        }
    }

    /// One call with `attr` as its attribute; a descriptor made is the number returned.
    fn call(&mut self, cmd: u32, attr: &[u8]) -> Result<u64, Errno> {
        let r = self.m.range(ATTR, attr.len()).unwrap();
        self.m.mem[r].copy_from_slice(attr);
        let before = self.objects();
        let out = self.bpf.command(cmd, ATTR, attr.len() as u32, &mut self.m);
        self.m.top = BASE + 4096;
        // A command that fails leaves the objects and their references as they were.
        if out.is_err() {
            assert_eq!(self.objects(), before, "command {cmd} failed with {out:?}");
        }
        match out? {
            Outcome::Value(v) => Ok(v),
            Outcome::Fd { obj, read, write } => Ok(u64::from(self.install(obj, read, write))),
            Outcome::Pin { obj, path } => {
                if self.pins.contains_key(&path) {
                    return Err(Errno::EEXIST);
                }
                self.bpf.hold(obj);
                self.pins.insert(path, obj);
                Ok(0)
            }
            Outcome::Get { path, read, write } => {
                let obj = *self.pins.get(&path).ok_or(Errno::ENOENT)?;
                match self.bpf.open(obj, read, write)? {
                    Outcome::Fd { obj, read, write } => {
                        Ok(u64::from(self.install(obj, read, write)))
                    }
                    _ => unreachable!(),
                }
            }
        }
    }

    fn install(&mut self, obj: ObjId, read: bool, write: bool) -> u32 {
        let fd = (3..).find(|f| !self.m.fds.contains_key(f)).unwrap();
        self.m.fds.insert(fd, Handle { obj, read, write });
        fd
    }

    fn close(&mut self, fd: u32) {
        if let Some(h) = self.m.fds.remove(&fd) {
            self.bpf.release(h.obj);
        }
    }

    fn unpin(&mut self, path: &[u8]) {
        if let Some(o) = self.pins.remove(path) {
            self.bpf.release(o);
        }
    }

    fn attr_at(&self, len: usize) -> Vec<u8> {
        self.m.get(ATTR, len)
    }

    /// Reads the objects back from their bytes, as a checkpoint would.
    fn checkpoint(&mut self) {
        let bytes = self.bpf.encode();
        let mut b = Bpf::decode(&bytes, self.bpf.limits).expect("own bytes decode");
        for h in self.m.fds.values() {
            assert!(b.hold(h.obj));
        }
        for o in self.pins.values() {
            assert!(b.hold(*o));
        }
        b.settle();
        assert_eq!(b.encode(), bytes, "bytes read back write the same bytes");
        assert_eq!(b.used, self.bpf.used);
        for (h, o) in &self.bpf.objs {
            assert_eq!(b.objs[h].refs, o.refs, "references counted again");
        }
        self.bpf = b;
    }

    fn map(&mut self, ty: u32, key: u32, value: u32, max: u32, flags: u32) -> Result<u32, Errno> {
        let a = Attr8::new(72)
            .u32(0, ty)
            .u32(4, key)
            .u32(8, value)
            .u32(12, max)
            .u32(16, flags)
            .bytes(28, b"m\0");
        self.call(cmd::MAP_CREATE, &a.0).map(|f| f as u32)
    }

    fn update(&mut self, fd: u32, key: &[u8], value: &[u8], flags: u64) -> Result<u64, Errno> {
        let (k, v) = (self.m.put(key), self.m.put(value));
        let a = Attr8::new(32)
            .u32(0, fd)
            .u64(8, k)
            .u64(16, v)
            .u64(24, flags);
        self.call(cmd::MAP_UPDATE_ELEM, &a.0)
    }

    fn lookup(&mut self, fd: u32, key: &[u8], len: usize) -> Result<Vec<u8>, Errno> {
        let k = self.m.put(key);
        let v = self.m.put(&vec![0xaa; len]);
        let a = Attr8::new(32).u32(0, fd).u64(8, k).u64(16, v);
        self.call(cmd::MAP_LOOKUP_ELEM, &a.0)?;
        Ok(self.m.get(v, len))
    }

    fn next_key(&mut self, fd: u32, key: Option<&[u8]>, len: usize) -> Result<Vec<u8>, Errno> {
        let k = key.map_or(0, |k| self.m.put(k));
        let out = self.m.put(&vec![0; len]);
        let a = Attr8::new(24).u32(0, fd).u64(8, k).u64(16, out);
        self.call(cmd::MAP_GET_NEXT_KEY, &a.0)?;
        Ok(self.m.get(out, len))
    }

    /// Loads `insns` as a program of type `ty`, with a log.
    fn load(&mut self, ty: u32, insns: &[u64]) -> Result<u32, Errno> {
        let raw: Vec<u8> = insns.iter().flat_map(|i| i.to_le_bytes()).collect();
        let p = self.m.put(&raw);
        let lic = self.m.put(b"GPL\0");
        let log = self.m.put(&[0u8; 256]);
        let a = Attr8::new(144)
            .u32(0, ty)
            .u32(4, insns.len() as u32)
            .u64(8, p)
            .u64(16, lic)
            .u32(24, 1)
            .u32(28, 256)
            .u64(32, log)
            .bytes(48, b"p\0");
        self.call(cmd::PROG_LOAD, &a.0).map(|f| f as u32)
    }

    fn pin(&mut self, fd: u32, path: &[u8]) -> Result<u64, Errno> {
        let mut p = path.to_vec();
        p.push(0);
        let at = self.m.put(&p);
        let a = Attr8::new(20).u64(0, at).u32(8, fd);
        self.call(cmd::OBJ_PIN, &a.0)
    }

    fn get(&mut self, path: &[u8], flags: u32) -> Result<u64, Errno> {
        let mut p = path.to_vec();
        p.push(0);
        let at = self.m.put(&p);
        let a = Attr8::new(20).u64(0, at).u32(12, flags);
        self.call(cmd::OBJ_GET, &a.0)
    }

    fn info(&mut self, fd: u32, len: u32, fill: &[(usize, u64)]) -> Result<Vec<u8>, Errno> {
        let mut buf = vec![0u8; len as usize];
        for &(off, v) in fill {
            buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
        }
        let at = self.m.put(&buf);
        let a = Attr8::new(16).u32(0, fd).u32(4, len).u64(8, at);
        self.call(cmd::OBJ_GET_INFO_BY_FD, &a.0)?;
        Ok(self.m.get(at, len as usize))
    }

    /// Every object's references are its descriptors, pins and the objects that hold it;
    /// the bytes charged are the sum of the objects'; every id names its object.
    /// The objects, their references and charges, and what is charged in all.
    /// Every object's handle, id, references and charge; the bytes charged; the attachments.
    #[allow(clippy::type_complexity)]
    fn objects(&self) -> (Vec<(ObjId, u32, u32, u64)>, u64, String) {
        let all = self
            .bpf
            .objs
            .iter()
            .map(|(h, o)| (*h, o.id, o.refs, o.charge));
        (
            all.collect(),
            self.bpf.used,
            format!("{:?}", self.bpf.cgroups),
        )
    }

    fn check(&self) {
        let mut want: BTreeMap<ObjId, u32> = BTreeMap::new();
        for h in self.m.fds.values() {
            *want.entry(h.obj).or_default() += 1;
        }
        for o in self.pins.values() {
            *want.entry(*o).or_default() += 1;
        }
        for o in self.bpf.objs.values() {
            for h in o.body.holds() {
                *want.entry(h).or_default() += 1;
            }
        }
        for l in self.bpf.cgroups.values() {
            for a in &l.progs {
                *want.entry(a.prog).or_default() += 1;
            }
        }
        for (h, o) in &self.bpf.objs {
            assert_eq!(Some(&o.refs), want.get(h), "references of {h:?}");
            assert_eq!(self.bpf.ids[o.body.kind().index()].get(&o.id), Some(h));
        }
        for h in want.keys() {
            assert!(self.bpf.objs.contains_key(h), "{h:?} held and gone");
        }
        for o in self.bpf.objs.values() {
            let own = match &o.body {
                Body::Map(m) => m.declared_bytes() + m.storage_bytes(),
                Body::Prog(p) => p.bytes(),
                Body::Btf(b) => b.raw.len() as u64,
            };
            assert_eq!(o.charge, own, "a charge is what its object holds");
        }
        let sum: u64 = self.bpf.objs.values().map(|o| o.charge).sum();
        assert_eq!(sum, self.bpf.used);
        assert!(self.bpf.used <= self.bpf.limits.bytes);
        let ids: usize = self.bpf.ids.iter().map(BTreeMap::len).sum();
        assert_eq!(ids, self.bpf.objs.len());
    }
}

/// An attribute's bytes, built field by field.
struct Attr8(Vec<u8>);

impl Attr8 {
    fn new(len: usize) -> Self {
        Self(vec![0; len])
    }
    fn u32(mut self, off: usize, v: u32) -> Self {
        self.0[off..off + 4].copy_from_slice(&v.to_le_bytes());
        self
    }
    fn u64(mut self, off: usize, v: u64) -> Self {
        self.0[off..off + 8].copy_from_slice(&v.to_le_bytes());
        self
    }
    fn bytes(mut self, off: usize, b: &[u8]) -> Self {
        self.0[off..off + b.len()].copy_from_slice(b);
        self
    }
}

/// An instruction's eight bytes as a little-endian number.
fn ins(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    u64::from(code)
        | u64::from(dst & 15) << 8
        | u64::from(src & 15) << 12
        | u64::from(off as u16) << 16
        | u64::from(imm as u32) << 32
}

const EXIT: u8 = 0x95;
const MOV_K: u8 = 0xb7;
const LD_DW: u8 = 0x18;

fn ret0() -> Vec<u64> {
    vec![ins(MOV_K, 0, 0, 0, 0), ins(EXIT, 0, 0, 0, 0)]
}

fn with_map(fd: u32) -> Vec<u64> {
    vec![
        ins(LD_DW, 1, 1, 0, fd as i32),
        0,
        ins(MOV_K, 0, 0, 0, 0),
        ins(EXIT, 0, 0, 0, 0),
    ]
}

/// The smallest BTF: one `int`, named "int".
fn btf_int() -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&1u32.to_le_bytes()); // name "int"
    t.extend_from_slice(&(1u32 << 24).to_le_bytes()); // INT
    t.extend_from_slice(&4u32.to_le_bytes()); // size
    t.extend_from_slice(&(32u32).to_le_bytes()); // bits
    let s = b"\0int\0";
    let mut b = Vec::new();
    b.extend_from_slice(&0xeb9fu16.to_le_bytes());
    b.push(1);
    b.push(0);
    for v in [24u32, 0, t.len() as u32, t.len() as u32, s.len() as u32] {
        b.extend_from_slice(&v.to_le_bytes());
    }
    b.extend_from_slice(&t);
    b.extend_from_slice(s);
    b
}

fn load_btf(w: &mut World, raw: &[u8]) -> Result<u32, Errno> {
    let at = w.m.put(raw);
    let a = Attr8::new(32).u64(0, at).u32(16, raw.len() as u32);
    w.call(cmd::BTF_LOAD, &a.0).map(|f| f as u32)
}

// ---- laws ----

/// One random command, or a checkpoint.
fn step(w: &mut World, r: &mut Rng) {
    let fds: Vec<u32> = w.m.fds.keys().copied().collect();
    let fd = |r: &mut Rng| {
        fds.get(r.below(fds.len() as u64) as usize)
            .copied()
            .unwrap_or(99)
    };
    match r.below(15) {
        0 => {
            let ty = [1, 2, 5, 6, 9, 11, 27][r.below(7) as usize];
            let (k, v) = match ty {
                2 | 6 => (4, 1 + r.below(16) as u32),
                11 => (5 + r.below(4) as u32, 1 + r.below(16) as u32),
                27 => (0, 0),
                _ => (1 + r.below(8) as u32, 1 + r.below(16) as u32),
            };
            let max = if ty == 27 {
                4096
            } else {
                1 + r.below(6) as u32
            };
            let _ = w.map(ty, k, v, max, u32::from(ty == 11));
        }
        1 | 2 => {
            let f = fd(r);
            let key: Vec<u8> = (0..r.below(9)).map(|_| r.below(3) as u8).collect();
            let val: Vec<u8> = (0..r.below(40)).map(|_| r.below(256) as u8).collect();
            let _ = w.update(f, &key, &val, r.below(4));
        }
        3 => {
            let f = fd(r);
            let key: Vec<u8> = (0..r.below(9)).map(|_| r.below(3) as u8).collect();
            let k = w.m.put(&key);
            let a = Attr8::new(16).u32(0, f).u64(8, k);
            let _ = w.call(cmd::MAP_DELETE_ELEM, &a.0);
        }
        4 => {
            let f = fd(r);
            let _ = w.load(1, &with_map(f));
        }
        5 => {
            let _ = w.load(1, &ret0());
        }
        6 => {
            let (p, m) = (fd(r), fd(r));
            let a = Attr8::new(12).u32(0, p).u32(4, m);
            let _ = w.call(cmd::PROG_BIND_MAP, &a.0);
        }
        7 => {
            let path = [b'p', b'0' + r.below(4) as u8];
            let _ = w.pin(fd(r), &path);
        }
        8 => {
            let path = [b'p', b'0' + r.below(4) as u8];
            w.unpin(&path);
        }
        9 => {
            let path = [b'p', b'0' + r.below(4) as u8];
            let _ = w.get(&path, [0, F_RDONLY, F_WRONLY][r.below(3) as usize]);
        }
        10 | 11 => w.close(fd(r)),
        12 => {
            let f = fd(r);
            let a = Attr8::new(4).u32(0, f);
            let _ = w.call(cmd::MAP_FREEZE, &a.0);
        }
        13 => {
            // A load whose log can't be written: refused, and nothing is left of it.
            let f = fd(r);
            let raw: Vec<u8> = with_map(f).iter().flat_map(|i| i.to_le_bytes()).collect();
            let p = w.m.put(&raw);
            let lic = w.m.put(b"GPL\0");
            let a = Attr8::new(144)
                .u32(0, 1)
                .u32(4, 4)
                .u64(8, p)
                .u64(16, lic)
                .u32(24, 1)
                .u32(28, 256)
                .u64(32, 8);
            assert!(w.call(cmd::PROG_LOAD, &a.0).is_err());
        }
        _ => w.checkpoint(),
    }
}

#[test]
fn every_command_keeps_the_laws() {
    for seed in 1..=40u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut w = World::with(Limits { bytes: 64 << 10 });
        for _ in 0..300 {
            step(&mut w, &mut r);
            w.check();
        }
        w.checkpoint();
        w.check();
        // Closing everything frees everything.
        for f in w.m.fds.keys().copied().collect::<Vec<_>>() {
            w.close(f);
        }
        for p in w.pins.keys().cloned().collect::<Vec<_>>() {
            w.unpin(&p);
        }
        assert!(w.bpf.is_empty());
        assert_eq!(w.bpf.used_bytes(), 0);
    }
}

#[test]
fn bytes_are_canonical_and_changed_bytes_never_panic() {
    let mut w = World::new();
    let b = load_btf(&mut w, &btf_int()).unwrap();
    let arr = w.map(2, 4, 8, 4, 0).unwrap();
    w.update(arr, &1u32.to_le_bytes(), &[1, 2, 3, 4, 5, 6, 7, 8], 0)
        .unwrap();
    let h = w.map(1, 2, 3, 4, 0).unwrap();
    w.update(h, &[1, 1], &[9, 9, 9], 0).unwrap();
    w.update(h, &[0, 1], &[8, 8, 8], 0).unwrap();
    let p = w.load(1, &with_map(arr)).unwrap();
    w.pin(p, b"x").unwrap();
    let _ = w.map(9, 4, 4, 4, 0).unwrap();
    let _ = b;
    w.checkpoint();
    let bytes = w.bpf.encode();
    let mut r = Rng(77);
    for _ in 0..3000 {
        let mut c = bytes.clone();
        for _ in 0..1 + r.below(3) {
            let i = r.below(c.len() as u64) as usize;
            c[i] = r.below(256) as u8;
        }
        if r.below(8) == 0 {
            c.truncate(r.below(c.len() as u64) as usize);
        }
        if let Ok(b) = Bpf::decode(&c, Limits::default()) {
            assert_eq!(b.encode(), c, "one encoding for each state");
        }
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut r = Rng(5);
    for _ in 0..2000 {
        let n = r.below(200) as usize;
        let mut b: Vec<u8> = (0..n).map(|_| r.below(256) as u8).collect();
        if r.below(2) == 0 && b.len() >= 5 {
            b[..5].copy_from_slice(b"BPFo\x01");
        }
        let _ = Bpf::decode(&b, Limits::default());
        let _ = btf::Btf::check(b.clone());
    }
}

#[test]
fn random_programs_never_panic_and_those_taken_read_back() {
    let mut r = Rng(11);
    let mut w = World::new();
    let arr = w.map(2, 4, 8, 1, 0).unwrap();
    let mut taken = 0;
    for _ in 0..4000 {
        let n = 1 + r.below(8) as usize;
        let mut p: Vec<u64> = (0..n)
            .map(|_| {
                let code = [
                    0xb7, 0x07, 0x05, 0x15, 0x85, 0x95, 0x18, 0x61, 0x63, 0xdb, 0x0f, 0x2f,
                ][r.below(12) as usize];
                ins(
                    code,
                    r.below(12) as u8,
                    r.below(3) as u8,
                    r.below(5) as i16 - 2,
                    r.below(6) as i32 - 1 + if code == 0x18 { arr as i32 } else { 0 },
                )
            })
            .collect();
        if r.below(2) == 0 {
            p.push(ins(EXIT, 0, 0, 0, 0));
        }
        if let Ok(fd) = w.load(1, &p) {
            taken += 1;
            w.checkpoint();
            w.close(fd);
        }
    }
    assert!(taken > 10, "some programs are taken ({taken})");
    w.check();
}

mod run;

// ---- examples ----

#[test]
fn an_array_is_read_written_and_walked() {
    let mut w = World::new();
    let fd = w.map(2, 4, 4, 3, 0).unwrap();
    assert_eq!(w.lookup(fd, &1u32.to_le_bytes(), 4).unwrap(), [0; 4]);
    w.update(fd, &1u32.to_le_bytes(), &[1, 2, 3, 4], 0).unwrap();
    assert_eq!(w.lookup(fd, &1u32.to_le_bytes(), 4).unwrap(), [1, 2, 3, 4]);
    assert_eq!(w.lookup(fd, &3u32.to_le_bytes(), 4), Err(Errno::ENOENT));
    assert_eq!(
        w.update(fd, &3u32.to_le_bytes(), &[0; 4], 0),
        Err(Errno::E2BIG)
    );
    assert_eq!(
        w.update(fd, &0u32.to_le_bytes(), &[0; 4], 1),
        Err(Errno::EEXIST)
    );
    let a = Attr8::new(16).u32(0, fd).u64(8, 0);
    assert_eq!(w.call(cmd::MAP_DELETE_ELEM, &a.0), Err(Errno::EFAULT));
    assert_eq!(w.next_key(fd, None, 4).unwrap(), 0u32.to_le_bytes());
    assert_eq!(
        w.next_key(fd, Some(&1u32.to_le_bytes()), 4).unwrap(),
        2u32.to_le_bytes()
    );
    assert_eq!(
        w.next_key(fd, Some(&2u32.to_le_bytes()), 4),
        Err(Errno::ENOENT)
    );
}

#[test]
fn a_hash_keeps_what_is_written_and_no_more() {
    let mut w = World::new();
    let fd = w.map(1, 2, 2, 2, 0).unwrap();
    w.update(fd, b"bb", b"11", 0).unwrap();
    w.update(fd, b"aa", b"22", 1).unwrap();
    assert_eq!(w.update(fd, b"aa", b"33", 1), Err(Errno::EEXIST));
    assert_eq!(w.update(fd, b"cc", b"33", 2), Err(Errno::ENOENT));
    assert_eq!(w.update(fd, b"cc", b"33", 0), Err(Errno::E2BIG));
    assert_eq!(w.next_key(fd, None, 2).unwrap(), b"aa");
    assert_eq!(w.next_key(fd, Some(b"aa"), 2).unwrap(), b"bb");
    assert_eq!(w.next_key(fd, Some(b"zz"), 2).unwrap(), b"aa");
    assert_eq!(w.next_key(fd, Some(b"bb"), 2), Err(Errno::ENOENT));
    let k = w.m.put(b"aa");
    let a = Attr8::new(16).u32(0, fd).u64(8, k);
    w.call(cmd::MAP_DELETE_ELEM, &a.0).unwrap();
    assert_eq!(w.lookup(fd, b"aa", 2), Err(Errno::ENOENT));
}

#[test]
fn a_per_cpu_value_has_a_slot_for_each_cpu() {
    let mut w = World::new();
    let fd = w.map(6, 4, 3, 1, 0).unwrap();
    // Two CPUs, three bytes each in slots of eight: padding is not kept.
    let v = [1, 2, 3, 9, 9, 9, 9, 9, 4, 5, 6, 9, 9, 9, 9, 9];
    w.update(fd, &0u32.to_le_bytes(), &v, 0).unwrap();
    let got = w.lookup(fd, &0u32.to_le_bytes(), 16).unwrap();
    assert_eq!(got, [1, 2, 3, 0, 0, 0, 0, 0, 4, 5, 6, 0, 0, 0, 0, 0]);
}

#[test]
fn held_maps_are_made_and_said_once() {
    let mut w = World::new();
    let a = w.map(25, 4, 4, 8, 0).unwrap();
    let _ = w.map(25, 4, 4, 8, 0).unwrap();
    assert_eq!(w.lookup(a, &[0; 4], 4), Err(Errno::EOPNOTSUPP));
    assert_eq!(w.update(a, &[0; 4], &[0; 4], 0), Err(Errno::EOPNOTSUPP));
    // The LRU hash, the LPM trie and the ring buffer are used, and not said.
    let _ = w.map(9, 4, 4, 8, 0).unwrap();
    let _ = w.map(11, 8, 4, 8, 1).unwrap();
    let rb = w.map(27, 0, 0, 4096, 0).unwrap();
    assert_eq!(w.next_key(rb, None, 4), Err(Errno::EINVAL));
    assert_eq!(w.map(27, 0, 0, 4095, 0), Err(Errno::EINVAL));
    let notes = w.bpf.take_notes();
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains("devmap_hash") && notes[0].contains("can't be used here"));
    assert!(w.bpf.take_notes().is_empty());
    // A type this machine does not make.
    assert_eq!(w.map(12, 4, 4, 1, 0), Err(Errno::EINVAL));
}

#[test]
fn storage_maps_need_their_types() {
    let mut w = World::new();
    assert_eq!(w.map(24, 4, 8, 0, 1), Err(Errno::EINVAL));
    let b = load_btf(&mut w, &btf_int()).unwrap();
    let a = Attr8::new(72)
        .u32(0, 24)
        .u32(4, 4)
        .u32(8, 4)
        .u32(16, 1)
        .u32(48, b)
        .u32(52, 1)
        .u32(56, 1);
    w.call(cmd::MAP_CREATE, &a.0).unwrap();
    let storage = |flags: u32| {
        Attr8::new(72)
            .u32(0, 24)
            .u32(4, 4)
            .u32(8, 4)
            .u32(16, flags)
            .u32(48, b)
            .u32(52, 1)
            .u32(56, 1)
    };
    // `BPF_F_CLONE` is taken (gk), `BPF_F_MMAPABLE` is not.
    w.call(cmd::MAP_CREATE, &storage(1 | 512).0).unwrap();
    assert_eq!(
        w.call(cmd::MAP_CREATE, &storage(1 | 1024).0),
        Err(Errno::EINVAL)
    );
    let bad = a.u32(56, 2);
    assert_eq!(w.call(cmd::MAP_CREATE, &bad.0), Err(Errno::EINVAL));
    // Made with no entries, it keeps none, and reads back from a checkpoint.
    w.checkpoint();
}

#[test]
fn a_frozen_map_and_a_read_only_one_refuse_writes() {
    let mut w = World::new();
    let fd = w.map(2, 4, 4, 1, 0).unwrap();
    let a = Attr8::new(4).u32(0, fd);
    w.call(cmd::MAP_FREEZE, &a.0).unwrap();
    assert_eq!(w.call(cmd::MAP_FREEZE, &a.0), Err(Errno::EPERM));
    assert_eq!(w.update(fd, &[0; 4], &[1; 4], 0), Err(Errno::EPERM));
    let ro = w.map(2, 4, 4, 1, F_RDONLY).unwrap();
    assert_eq!(w.update(ro, &[0; 4], &[1; 4], 0), Err(Errno::EPERM));
    w.pin(ro, b"ro").unwrap();
    assert_eq!(w.get(b"ro", 0), Err(Errno::EACCES));
    let r = w.get(b"ro", F_RDONLY).unwrap() as u32;
    assert_eq!(w.lookup(r, &[0; 4], 4).unwrap(), [0; 4]);
    assert_eq!(w.get(b"ro", F_RDONLY | F_WRONLY), Err(Errno::EINVAL));
}

#[test]
fn a_program_is_translated_and_its_code_never_handed_out() {
    let mut w = World::new();
    let m = w.map(2, 4, 8, 1, 0).unwrap();
    let p = w.load(1, &with_map(m)).unwrap();
    let at = w.m.top;
    let info = w
        .info(p, 232, &[(16, 0x100_0000_0100), (24, at), (32, at)])
        .unwrap();
    let u32_at = |o: usize| u32::from_le_bytes(info[o..o + 4].try_into().unwrap());
    let u64_at = |o: usize| u64::from_le_bytes(info[o..o + 8].try_into().unwrap());
    // Three records (the 64-bit load is one) of 16 bytes; four instructions of 8.
    assert_eq!(u32_at(16), 3 * prog::OP_BYTES);
    assert_eq!(u32_at(20), 32);
    assert_eq!(u64_at(24), 0, "no pointer to code");
    assert_eq!(u64_at(32), 0);
    assert_eq!(u32_at(0), 1);
    assert_eq!(u32_at(52), 1, "one map");
    assert_eq!(u32_at(84), 1, "GPL");
    assert_eq!(&info[64..66], b"p\0");
    assert_eq!(u64_at(40), 1000);
    // The attribute's `info_len` says what was used.
    let a = w.attr_at(16);
    assert_eq!(u32::from_le_bytes(a[4..8].try_into().unwrap()), 232);
    // A longer info whose tail is not zero.
    let mut big = vec![0u8; 300];
    big[290] = 1;
    let b = w.m.put(&big);
    let a = Attr8::new(16).u32(0, p).u32(4, 300).u64(8, b);
    assert_eq!(w.call(cmd::OBJ_GET_INFO_BY_FD, &a.0), Err(Errno::E2BIG));
}

#[test]
fn the_tag_is_sha1_of_the_instructions_without_map_descriptors() {
    assert_eq!(
        prog::sha1_for_test(b"abc")[..4],
        [0xa9, 0x99, 0x3e, 0x36],
        "FIPS 180's example"
    );
    let mut w = World::new();
    let m1 = w.map(2, 4, 8, 1, 0).unwrap();
    let m2 = w.map(2, 4, 8, 1, 0).unwrap();
    let p1 = w.load(1, &with_map(m1)).unwrap();
    let p2 = w.load(1, &with_map(m2)).unwrap();
    let t1 = w.info(p1, 16, &[]).unwrap();
    let t2 = w.info(p2, 16, &[]).unwrap();
    assert_eq!(t1[8..16], t2[8..16]);
    assert_ne!(t1[8..16], [0; 8]);
}

#[test]
fn programs_that_do_not_check_are_refused_with_a_reason() {
    let mut w = World::new();
    // No exit at the end.
    assert_eq!(w.load(1, &[ins(MOV_K, 0, 0, 0, 0)]), Err(Errno::EINVAL));
    assert!(
        w.m.get(BASE + 4096 + 16 + 16, 40)
            .starts_with(b"insn 0: a function")
    );
    // A jump out of the program.
    assert_eq!(
        w.load(1, &[ins(0x05, 0, 0, 5, 0), ins(EXIT, 0, 0, 0, 0)]),
        Err(Errno::EINVAL)
    );
    // A write to the frame pointer.
    assert_eq!(
        w.load(1, &[ins(MOV_K, 10, 0, 0, 0), ins(EXIT, 0, 0, 0, 0)]),
        Err(Errno::EINVAL)
    );
    // A helper 6.6 does not have.
    assert_eq!(
        w.load(1, &[ins(0x85, 0, 0, 0, 500), ins(EXIT, 0, 0, 0, 0)]),
        Err(Errno::EINVAL)
    );
    // A map descriptor there is not.
    assert_eq!(w.load(1, &with_map(40)), Err(Errno::EBADF));
    // An address past a map's value.
    let m = w.map(2, 4, 8, 1, 0).unwrap();
    let v = vec![
        ins(LD_DW, 1, 2, 0, m as i32),
        8u64 << 32,
        ins(EXIT, 0, 0, 0, 0),
    ];
    assert_eq!(w.load(1, &v), Err(Errno::EACCES));
    let v = vec![
        ins(LD_DW, 1, 2, 0, m as i32),
        7u64 << 32,
        ins(EXIT, 0, 0, 0, 0),
    ];
    w.load(1, &v).unwrap();
    // A jump into the second half of a 64-bit load.
    let v = vec![
        ins(0x05, 0, 0, 1, 0),
        ins(LD_DW, 1, 0, 0, 0),
        0,
        ins(EXIT, 0, 0, 0, 0),
    ];
    assert_eq!(w.load(1, &v), Err(Errno::EINVAL));
    // A program type this machine does not load, and fields it does not take.
    assert_eq!(w.load(26, &ret0()), Err(Errno::EINVAL));
    let a = Attr8::new(144).u32(0, 1).u32(108, 5);
    assert_eq!(w.call(cmd::PROG_LOAD, &a.0), Err(Errno::EINVAL));
}

#[test]
fn functions_and_calls_check() {
    let mut w = World::new();
    // main: call +1; exit. sub: mov r0, 1; exit.
    let v = vec![
        ins(0x85, 0, 1, 0, 1),
        ins(EXIT, 0, 0, 0, 0),
        ins(MOV_K, 0, 0, 0, 1),
        ins(EXIT, 0, 0, 0, 0),
    ];
    w.load(1, &v).unwrap();
    // A jump from main into the function.
    let v = vec![
        ins(0x85, 0, 1, 0, 2),
        ins(0x05, 0, 0, 1, 0),
        ins(EXIT, 0, 0, 0, 0),
        ins(EXIT, 0, 0, 0, 0),
    ];
    assert_eq!(w.load(1, &v), Err(Errno::EINVAL));
}

#[test]
fn the_attribute_follows_the_size_rule() {
    let mut w = World::new();
    // A longer attribute, zero past what is known: taken.
    let mut a = Attr8::new(72).u32(0, 2).u32(4, 4).u32(8, 4).u32(12, 1).0;
    a.resize(200, 0);
    assert!(w.call(cmd::MAP_CREATE, &a).is_ok());
    a[180] = 1;
    assert_eq!(w.call(cmd::MAP_CREATE, &a), Err(Errno::E2BIG));
    // Past a page.
    let big = vec![0u8; 5000];
    assert_eq!(w.call(cmd::MAP_CREATE, &big), Err(Errno::E2BIG));
    // A field past the command's last.
    let a = Attr8::new(80)
        .u32(0, 2)
        .u32(4, 4)
        .u32(8, 4)
        .u32(12, 1)
        .u32(76, 1);
    assert_eq!(w.call(cmd::MAP_CREATE, &a.0), Err(Errno::EINVAL));
    // A bad name.
    let a = Attr8::new(72)
        .u32(0, 2)
        .u32(4, 4)
        .u32(8, 4)
        .u32(12, 1)
        .bytes(28, b"a-b\0");
    assert_eq!(w.call(cmd::MAP_CREATE, &a.0), Err(Errno::EINVAL));
    // A command this machine does not know.
    assert_eq!(w.call(36, &[0; 8]), Err(Errno::EINVAL));
}

#[test]
fn ids_are_walked_and_opened_by_the_administrator() {
    let mut w = World::new();
    let a = w.map(2, 4, 4, 1, 0).unwrap();
    let b = w.map(2, 4, 4, 1, 0).unwrap();
    w.close(a);
    let walk = |w: &mut World, cmd: u32, start: u32| {
        let at = Attr8::new(8).u32(0, start);
        w.call(cmd, &at.0)
            .map(|_| u32::from_le_bytes(w.attr_at(8)[4..8].try_into().unwrap()))
    };
    assert_eq!(walk(&mut w, cmd::MAP_GET_NEXT_ID, 0), Ok(2));
    assert_eq!(walk(&mut w, cmd::MAP_GET_NEXT_ID, 2), Err(Errno::ENOENT));
    assert_eq!(walk(&mut w, cmd::PROG_GET_NEXT_ID, 0), Err(Errno::ENOENT));
    // Ids go on from the last given, never back to a freed one at once.
    let c = w.map(2, 4, 4, 1, 0).unwrap();
    let id_c = w.bpf.id_of(w.m.fds[&c].obj).unwrap();
    assert_eq!(id_c, 3);
    let f = w
        .call(cmd::MAP_GET_FD_BY_ID, &Attr8::new(12).u32(0, 2).0)
        .unwrap() as u32;
    assert_eq!(w.m.fds[&f].obj, w.m.fds[&b].obj);
    w.m.who.sys_admin = false;
    assert_eq!(walk(&mut w, cmd::MAP_GET_NEXT_ID, 0), Err(Errno::EPERM));
}

#[test]
fn who_may_ask() {
    let mut w = World::new();
    w.m.who = Caller::default();
    // Disabled at boot: nothing without `bpf_capable`.
    assert_eq!(w.map(2, 4, 4, 1, 0), Err(Errno::EPERM));
    w.bpf.set_unprivileged_disabled(0).unwrap();
    let m = w.map(2, 4, 4, 1, 0).unwrap();
    assert_eq!(w.map(9, 4, 4, 1, 0), Err(Errno::EPERM));
    w.load(1, &ret0()).unwrap();
    assert_eq!(w.load(3, &ret0()), Err(Errno::EPERM));
    assert_eq!(load_btf(&mut w, &btf_int()), Err(Errno::EPERM));
    // An unprivileged caller sees no lengths of code.
    let p = w.load(1, &with_map(m)).unwrap();
    let info = w.info(p, 24, &[]).unwrap();
    assert_eq!(info[16..24], [0; 8]);
    // Once 1, it stays 1.
    w.bpf.set_unprivileged_disabled(1).unwrap();
    assert_eq!(w.bpf.set_unprivileged_disabled(0), Err(Errno::EPERM));
    assert_eq!(w.bpf.set_unprivileged_disabled(3), Err(Errno::EINVAL));
    // The translation is always made.
    assert_eq!(w.bpf.jit_enable(), 1);
    assert_eq!(w.bpf.set_jit_enable(0), Err(Errno::EINVAL));
    assert_eq!(w.bpf.set_jit_enable(1), Ok(()));
    assert_eq!(w.bpf.set_jit_kallsyms(1), Ok(()));
    assert_eq!(w.bpf.set_jit_kallsyms(2), Err(Errno::EINVAL));
}

#[test]
fn points_that_are_not_here_take_nothing() {
    let mut w = World::new();
    w.m.groups.insert(99, vec![4, 0]);
    let raw = w.load(17, &ret0()).unwrap();
    let name = w.m.put(b"sched_switch\0");
    let a = Attr8::new(16).u64(0, name).u32(8, raw);
    assert_eq!(w.call(cmd::RAW_TRACEPOINT_OPEN, &a.0), Err(Errno::ENOENT));
    let skb = w.load(8, &ret0()).unwrap();
    // An address program of a hook not here (getpeername).
    let peer = w.load_as(18, 29, &ret0()).unwrap();
    let a = Attr8::new(28).u32(0, 99).u32(4, peer).u32(8, 29);
    assert_eq!(w.call(cmd::PROG_ATTACH, &a.0), Err(Errno::EOPNOTSUPP));
    let a = Attr8::new(28).u32(0, 99).u32(4, skb).u32(8, 34);
    assert_eq!(w.call(cmd::PROG_ATTACH, &a.0), Err(Errno::EINVAL));
    let a = Attr8::new(28).u32(0, 99).u32(4, skb).u32(8, 2);
    assert_eq!(w.call(cmd::PROG_ATTACH, &a.0), Err(Errno::EINVAL));
    let a = Attr8::new(28).u32(0, skb).u32(4, 99).u32(8, 1);
    assert_eq!(w.call(cmd::LINK_CREATE, &a.0), Err(Errno::EOPNOTSUPP));
    let sf = w.load(1, &ret0()).unwrap();
    assert_eq!(
        w.bpf.attach_socket(w.m.fds[&sf].obj, false),
        Errno::EOPNOTSUPP
    );
    assert_eq!(w.bpf.attach_socket(w.m.fds[&skb].obj, false), Errno::EINVAL);
    let a = Attr8::new(76).u32(0, sf);
    assert_eq!(w.call(cmd::PROG_TEST_RUN, &a.0), Err(Errno::EOPNOTSUPP));
}

#[test]
fn bound_maps_live_as_long_as_their_program() {
    let mut w = World::new();
    let m = w.map(2, 4, 4, 1, 0).unwrap();
    let p = w.load(1, &ret0()).unwrap();
    let a = Attr8::new(12).u32(0, p).u32(4, m);
    w.call(cmd::PROG_BIND_MAP, &a.0).unwrap();
    w.call(cmd::PROG_BIND_MAP, &a.0).unwrap();
    let mobj = w.m.fds[&m].obj;
    w.close(m);
    assert_eq!(w.bpf.refs_of(mobj), Some(1));
    w.checkpoint();
    w.check();
    w.close(p);
    assert!(w.bpf.is_empty());
}

#[test]
fn a_pin_holds_its_object_and_one_path_one_pin() {
    let mut w = World::new();
    let m = w.map(2, 4, 4, 1, 0).unwrap();
    w.pin(m, b"/sys/fs/bpf/m").unwrap();
    assert_eq!(w.pin(m, b"/sys/fs/bpf/m"), Err(Errno::EEXIST));
    let obj = w.m.fds[&m].obj;
    w.close(m);
    assert_eq!(w.bpf.refs_of(obj), Some(1));
    let g = w.get(b"/sys/fs/bpf/m", 0).unwrap() as u32;
    assert_eq!(w.m.fds[&g].obj, obj);
    let a = Attr8::new(20).u32(8, g).u32(16, 1);
    assert_eq!(w.call(cmd::OBJ_PIN, &a.0), Err(Errno::EINVAL), "no path_fd");
    w.unpin(b"/sys/fs/bpf/m");
    w.close(g);
    assert!(w.bpf.is_empty());
}

#[test]
fn the_limit_counts_declared_bytes() {
    let mut w = World::with(Limits { bytes: 200_000 });
    assert_eq!(w.map(2, 4, 8, 10_000, 0), Err(Errno::ENOMEM));
    let fd = w.map(2, 4, 8, 1000, 0).unwrap();
    assert!(w.bpf.used_bytes() >= 1000 * (map::ELEM_COST + 16));
    w.close(fd);
    assert_eq!(w.bpf.used_bytes(), 0);
}

#[test]
fn btf_is_checked() {
    let mut w = World::new();
    let good = btf_int();
    load_btf(&mut w, &good).unwrap();
    let info_fd = load_btf(&mut w, &good).unwrap();
    let info = w.info(info_fd, 32, &[]).unwrap();
    assert_eq!(
        u32::from_le_bytes(info[8..12].try_into().unwrap()),
        good.len() as u32
    );
    for (i, b) in [(0, 0u8), (24 + 4 + 3, 20), (good.len() - 1, b'x')] {
        let mut bad = good.clone();
        bad[i] = b;
        assert_eq!(load_btf(&mut w, &bad), Err(Errno::EINVAL), "byte {i}");
    }
    // A pointer to a type there is not.
    let mut bad = good.clone();
    bad[24 + 7] = 2;
    bad[24 + 8] = 9;
    assert_eq!(load_btf(&mut w, &bad), Err(Errno::EINVAL));
}

#[test]
fn notes_and_settings_survive_a_checkpoint() {
    let mut w = World::new();
    let _ = w.map(9, 4, 4, 1, 0).unwrap();
    w.bpf.take_notes();
    w.bpf.set_unprivileged_disabled(0).unwrap();
    w.checkpoint();
    assert_eq!(w.bpf.unprivileged_disabled(), 0);
    let _ = w.map(9, 4, 4, 1, 0).unwrap();
    assert!(w.bpf.take_notes().is_empty(), "said once since boot");
    // A program nothing holds is let go of after a checkpoint.
    let p = w.load(1, &ret0()).unwrap();
    let bytes = w.bpf.encode();
    w.m.fds.remove(&p);
    let mut b = Bpf::decode(&bytes, Limits::default()).unwrap();
    for h in w.m.fds.values() {
        b.hold(h.obj);
    }
    b.settle();
    assert_eq!(b.len(), w.bpf.len() - 1);
    let _ = BTreeSet::<u8>::new();
}

#[test]
fn records_keep_their_known_fields_and_no_more() {
    let mut w = World::new();
    let btf = load_btf(&mut w, &btf_int()).unwrap();
    let load = |w: &mut World, rec_size: u32, cnt: u32, recs: &[u8]| {
        let raw: Vec<u8> = ret0().iter().flat_map(|i| i.to_le_bytes()).collect();
        let (p, lic, fi) = (w.m.put(&raw), w.m.put(b"GPL\0"), w.m.put(recs));
        let a = Attr8::new(144)
            .u32(0, 1)
            .u32(4, 2)
            .u64(8, p)
            .u64(16, lic)
            .u32(72, btf)
            .u32(76, rec_size)
            .u64(80, fi)
            .u32(88, cnt);
        w.call(cmd::PROG_LOAD, &a.0)
    };
    // One record of 16 bytes, its tail zero: kept as 8.
    let mut rec = [0u8; 16];
    rec[4] = 1;
    let p = load(&mut w, 16, 1, &rec).unwrap() as u32;
    let obj = w.m.fds[&p].obj;
    match &w.bpf.objs[&obj].body {
        Body::Prog(p) => assert_eq!((p.func_info.rec_size, p.func_info.bytes.len()), (8, 8)),
        _ => unreachable!(),
    }
    // A tail that is not zero.
    rec[12] = 1;
    assert_eq!(load(&mut w, 16, 1, &rec), Err(Errno::E2BIG));
    // More records than instructions, whatever their size: refused before anything is read.
    assert_eq!(load(&mut w, 4096, 1_000_000, &[]), Err(Errno::EINVAL));
    assert_eq!(load(&mut w, 8, 3, &[0; 24]), Err(Errno::EINVAL));
}

#[test]
fn a_program_names_at_most_64_maps_and_a_bound_map_is_charged() {
    let mut w = World::new();
    let maps: Vec<u32> = (0..65).map(|_| w.map(2, 4, 4, 1, 0).unwrap()).collect();
    let prog = |maps: &[u32]| {
        let mut v = Vec::new();
        for &m in maps {
            v.extend([ins(LD_DW, 1, 1, 0, m as i32), 0]);
        }
        v.extend([ins(MOV_K, 0, 0, 0, 0), ins(EXIT, 0, 0, 0, 0)]);
        v
    };
    assert_eq!(w.load(1, &prog(&maps)), Err(Errno::E2BIG));
    let p = w.load(1, &prog(&maps[..64])).unwrap();
    let before = w.bpf.used_bytes();
    let a = Attr8::new(12).u32(0, p).u32(4, maps[64]);
    w.call(cmd::PROG_BIND_MAP, &a.0).unwrap();
    assert_eq!(w.bpf.used_bytes(), before + prog::MAP_PLACE);
    w.check();
}

#[test]
fn an_ordinary_caller_goes_by_its_descriptors_while_unprivileged_bpf_is_off() {
    let mut w = World::new();
    assert_eq!(w.bpf.unprivileged_disabled(), 2);
    let m = w.map(2, 4, 4, 1, 0).unwrap();
    w.pin(m, b"m").unwrap();
    w.m.who = Caller::default();
    // Made and loaded: not without `CAP_BPF`.
    assert_eq!(w.map(2, 4, 4, 1, 0), Err(Errno::EPERM));
    assert_eq!(w.load(1, &ret0()), Err(Errno::EPERM));
    // Everything else goes by the descriptor.
    let got = w.get(b"m", 0).unwrap() as u32;
    assert_eq!(w.update(got, &0u32.to_le_bytes(), &[7, 0, 0, 0], 0), Ok(0));
    assert_eq!(w.lookup(got, &0u32.to_le_bytes(), 4), Ok(vec![7, 0, 0, 0]));
    assert!(w.info(got, 88, &[]).is_ok());
    assert_eq!(w.pin(got, b"n"), Ok(0));
}

// ---- the LPM trie and the LRU hash ----

/// An IPv4 key of an LPM trie.
fn v4(len: u32, a: [u8; 4]) -> Vec<u8> {
    let mut k = len.to_le_bytes().to_vec();
    k.extend_from_slice(&a);
    k
}

fn walk(w: &mut World, fd: u32, len: usize) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut key: Option<Vec<u8>> = None;
    while let Ok(k) = w.next_key(fd, key.as_deref(), len) {
        out.push(k.clone());
        key = Some(k);
    }
    out
}

#[test]
fn an_lpm_trie_answers_the_longest_prefix() {
    let mut w = World::new();
    // `BPF_F_NO_PREALLOC` is needed; data of 1 to 256 bytes.
    assert_eq!(w.map(11, 8, 8, 4, 0), Err(Errno::EINVAL));
    assert_eq!(w.map(11, 4, 8, 4, 1), Err(Errno::EINVAL));
    assert_eq!(w.map(11, 261, 8, 4, 1), Err(Errno::EINVAL));
    let fd = w.map(11, 8, 8, 4, 1).unwrap();
    let val = |v: u64| v.to_le_bytes();
    assert_eq!(w.lookup(fd, &v4(32, [10, 1, 2, 3]), 8), Err(Errno::ENOENT));
    assert_eq!(
        w.update(fd, &v4(33, [10, 0, 0, 0]), &val(1), 0),
        Err(Errno::EINVAL)
    );
    // Bits past the prefix are kept as written.
    w.update(fd, &v4(8, [10, 1, 2, 3]), &val(8), 0).unwrap();
    w.update(fd, &v4(16, [10, 1, 0, 0]), &val(16), 0).unwrap();
    w.update(fd, &v4(0, [0, 0, 0, 0]), &val(0), 0).unwrap();
    w.update(fd, &v4(24, [192, 168, 1, 0]), &val(24), 0)
        .unwrap();
    assert_eq!(
        w.update(fd, &v4(8, [11, 0, 0, 0]), &val(11), 0),
        Err(Errno::ENOSPC)
    );
    // The same prefix with other bits past it is the same element.
    w.update(fd, &v4(8, [10, 7, 7, 7]), &val(9), 0).unwrap();
    assert_eq!(
        w.update(fd, &v4(8, [10, 0, 0, 0]), &val(1), 1),
        Err(Errno::EEXIST)
    );
    let look = |w: &mut World, len, a| w.lookup(fd, &v4(len, a), 8).map(|v| v[0]);
    assert_eq!(look(&mut w, 32, [10, 1, 5, 5]), Ok(16));
    assert_eq!(look(&mut w, 32, [10, 2, 0, 0]), Ok(9));
    assert_eq!(look(&mut w, 12, [10, 1, 5, 5]), Ok(9));
    assert_eq!(look(&mut w, 32, [1, 2, 3, 4]), Ok(0));
    assert_eq!(look(&mut w, 23, [192, 168, 1, 77]), Ok(0));
    assert_eq!(look(&mut w, 33, [10, 1, 5, 5]), Err(Errno::ENOENT));
    // Each subtree before its root, the 0 side first.
    let order = [
        v4(16, [10, 1, 0, 0]),
        v4(8, [10, 7, 7, 7]),
        v4(24, [192, 168, 1, 0]),
        v4(0, [0, 0, 0, 0]),
    ];
    assert_eq!(walk(&mut w, fd, 8), order);
    // A key not in the trie walks from the first.
    let next = w.next_key(fd, Some(&v4(17, [10, 1, 0, 0])), 8).unwrap();
    assert_eq!(next, order[0]);
    // A delete names a prefix exactly.
    let del = |w: &mut World, k: Vec<u8>| {
        let k = w.m.put(&k);
        let a = Attr8::new(16).u32(0, fd).u64(8, k);
        w.call(cmd::MAP_DELETE_ELEM, &a.0)
    };
    assert_eq!(del(&mut w, v4(17, [10, 1, 0, 0])), Err(Errno::ENOENT));
    assert_eq!(del(&mut w, v4(33, [10, 1, 0, 0])), Err(Errno::EINVAL));
    del(&mut w, v4(16, [10, 1, 255, 255])).unwrap();
    assert_eq!(look(&mut w, 32, [10, 1, 5, 5]), Ok(9));
    w.checkpoint();
    assert_eq!(walk(&mut w, fd, 8), order[1..]);
}

/// A prefix as a string of bits, for the model.
fn bits(key: &[u8]) -> String {
    let len = u32::from_le_bytes(key[..4].try_into().unwrap()) as usize;
    let all: String = key[4..].iter().map(|b| format!("{b:08b}")).collect();
    all[..len].into()
}

#[test]
fn an_lpm_trie_is_what_a_list_of_prefixes_would_answer() {
    for seed in 1..=30u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut w = World::new();
        let max = 1 + r.below(12) as u32;
        let fd = w.map(11, 6, 2, max, 1).unwrap();
        // The model: prefix bits to the key last written and its value.
        let mut model: BTreeMap<String, (Vec<u8>, Vec<u8>)> = BTreeMap::new();
        let key = |r: &mut Rng| {
            let mut k = (r.below(18) as u32).to_le_bytes().to_vec();
            // Few distinct addresses, so that prefixes meet.
            k.extend_from_slice(&[
                [0x0a, 0x80, 0xff, 0x00][r.below(4) as usize],
                r.below(4) as u8,
            ]);
            k
        };
        for _ in 0..400 {
            let k = key(&mut r);
            let valid = u32::from_le_bytes(k[..4].try_into().unwrap()) <= 16;
            match r.below(6) {
                0 | 1 => {
                    let v = [r.below(256) as u8, 0];
                    let flags = r.below(3);
                    let got = w.update(fd, &k, &v, flags).map(|_| ());
                    let want = if !valid {
                        Err(Errno::EINVAL)
                    } else {
                        let b = bits(&k);
                        let exists = model.contains_key(&b);
                        if flags == 1 && exists {
                            Err(Errno::EEXIST)
                        } else if flags == 2 && !exists {
                            Err(Errno::ENOENT)
                        } else if !exists && model.len() >= max as usize {
                            Err(Errno::ENOSPC)
                        } else {
                            model.insert(b, (k.clone(), v.to_vec()));
                            Ok(())
                        }
                    };
                    assert_eq!(got, want);
                }
                2 => {
                    let p = w.m.put(&k);
                    let a = Attr8::new(16).u32(0, fd).u64(8, p);
                    let got = w.call(cmd::MAP_DELETE_ELEM, &a.0).map(|_| ());
                    let want = if !valid {
                        Err(Errno::EINVAL)
                    } else {
                        model.remove(&bits(&k)).map(|_| ()).ok_or(Errno::ENOENT)
                    };
                    assert_eq!(got, want);
                }
                3 | 4 => {
                    let got = w.lookup(fd, &k, 2);
                    let want = if valid {
                        let b = bits(&k);
                        let best = model
                            .iter()
                            .filter(|(p, _)| b.starts_with(p.as_str()))
                            .max_by_key(|(p, _)| p.len());
                        best.map(|(_, (_, v))| v.clone()).ok_or(Errno::ENOENT)
                    } else {
                        Err(Errno::ENOENT)
                    };
                    assert_eq!(got, want);
                }
                _ => w.checkpoint(),
            }
            // The walk: a prefix after every prefix it covers, the 0 side first.
            let mut want: Vec<(String, Vec<u8>)> = model
                .iter()
                .map(|(b, (k, _))| (b.clone(), k.clone()))
                .collect();
            want.sort_by(|(a, _), (b, _)| {
                if a.starts_with(b.as_str()) && a != b {
                    core::cmp::Ordering::Less
                } else if b.starts_with(a.as_str()) && a != b {
                    core::cmp::Ordering::Greater
                } else {
                    a.cmp(b)
                }
            });
            let want: Vec<Vec<u8>> = want.into_iter().map(|(_, k)| k).collect();
            assert_eq!(walk(&mut w, fd, 6), want, "seed {seed}");
        }
    }
}

#[test]
fn a_full_lru_hash_lets_go_of_the_element_written_longest_ago() {
    for seed in 1..=30u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut w = World::new();
        let max = 1 + r.below(6) as u32;
        let fd = w.map(9, 1, 1, max, 0).unwrap();
        // The model: keys from the least recently written, and their values.
        let mut order: Vec<u8> = Vec::new();
        let mut values: BTreeMap<u8, u8> = BTreeMap::new();
        for _ in 0..400 {
            let k = r.below(10) as u8;
            match r.below(6) {
                0 | 1 => {
                    let (v, flags) = (r.below(256) as u8, r.below(3));
                    let exists = values.contains_key(&k);
                    let want = if flags == 1 && exists {
                        Err(Errno::EEXIST)
                    } else if flags == 2 && !exists {
                        Err(Errno::ENOENT)
                    } else {
                        if !exists && order.len() >= max as usize {
                            let gone = order.remove(0);
                            values.remove(&gone);
                        }
                        order.retain(|&o| o != k);
                        order.push(k);
                        values.insert(k, v);
                        Ok(())
                    };
                    assert_eq!(w.update(fd, &[k], &[v], flags).map(|_| ()), want);
                }
                2 => {
                    let p = w.m.put(&[k]);
                    let a = Attr8::new(16).u32(0, fd).u64(8, p);
                    let got = w.call(cmd::MAP_DELETE_ELEM, &a.0).map(|_| ());
                    order.retain(|&o| o != k);
                    assert_eq!(got, values.remove(&k).map(|_| ()).ok_or(Errno::ENOENT));
                }
                // A lookup by the system call is not a use.
                3 | 4 => {
                    let want = values.get(&k).map(|&v| vec![v]).ok_or(Errno::ENOENT);
                    assert_eq!(w.lookup(fd, &[k], 1), want);
                }
                _ => w.checkpoint(),
            }
            let held: Vec<Vec<u8>> = values.keys().map(|&k| vec![k]).collect();
            assert_eq!(walk(&mut w, fd, 1), held, "seed {seed}");
        }
    }
}

#[test]
fn an_lpm_trie_walks_each_subtree_before_its_root() {
    // The reference's order for these fourteen prefixes, written in this order.
    let written = [
        v4(24, [192, 168, 1, 0]),
        v4(0, [0, 0, 0, 0]),
        v4(1, [128, 0, 0, 0]),
        v4(1, [0, 0, 0, 0]),
        v4(8, [10, 0, 0, 0]),
        v4(16, [10, 1, 0, 0]),
        v4(9, [10, 128, 0, 0]),
        v4(16, [192, 168, 0, 0]),
        v4(25, [192, 168, 1, 128]),
        v4(12, [172, 16, 0, 0]),
        v4(32, [10, 1, 2, 3]),
        v4(32, [10, 1, 2, 2]),
        v4(31, [10, 1, 2, 2]),
        v4(2, [64, 0, 0, 0]),
    ];
    let walked = [
        v4(32, [10, 1, 2, 2]),
        v4(32, [10, 1, 2, 3]),
        v4(31, [10, 1, 2, 2]),
        v4(16, [10, 1, 0, 0]),
        v4(9, [10, 128, 0, 0]),
        v4(8, [10, 0, 0, 0]),
        v4(2, [64, 0, 0, 0]),
        v4(1, [0, 0, 0, 0]),
        v4(12, [172, 16, 0, 0]),
        v4(25, [192, 168, 1, 128]),
        v4(24, [192, 168, 1, 0]),
        v4(16, [192, 168, 0, 0]),
        v4(1, [128, 0, 0, 0]),
        v4(0, [0, 0, 0, 0]),
    ];
    let mut w = World::new();
    let fd = w.map(11, 8, 4, 32, 1).unwrap();
    for k in &written {
        w.update(fd, k, &k[..4], 0).unwrap();
    }
    assert_eq!(walk(&mut w, fd, 8), walked);
    let look = |w: &mut World, len, a| w.lookup(fd, &v4(len, a), 4).map(|v| v[0]);
    assert_eq!(look(&mut w, 32, [10, 200, 0, 0]), Ok(9));
    assert_eq!(look(&mut w, 32, [100, 0, 0, 0]), Ok(2));
    // One byte of data: prefixes up to 8 bits.
    let fd = w.map(11, 5, 4, 4, 1).unwrap();
    w.update(fd, &[8, 0, 0, 0, 0xab], &[8; 4], 0).unwrap();
    assert_eq!(
        w.update(fd, &[9, 0, 0, 0, 0xab], &[9; 4], 0),
        Err(Errno::EINVAL)
    );
    w.update(fd, &[4, 0, 0, 0, 0xa5], &[4; 4], 0).unwrap();
    assert_eq!(w.lookup(fd, &[8, 0, 0, 0, 0xa0], 4), Ok(vec![4; 4]));
    assert_eq!(w.next_key(fd, None, 5), Ok(vec![8, 0, 0, 0, 0xab]));
}

#[test]
fn an_lru_hash_is_allocated_in_full_and_may_keep_a_list_for_each_cpu() {
    let mut w = World::new();
    assert_eq!(w.map(9, 4, 8, 8, 1), Err(Errno::ENOTSUPP));
    // Two CPUs here: three entries become four, two on each CPU's list.
    let fd = w.map(9, 4, 1, 3, 2).unwrap();
    let info = w.info(fd, 24, &[]).unwrap();
    assert_eq!(info[16..20], 4u32.to_le_bytes());
    for k in 0..3u32 {
        w.update(fd, &k.to_le_bytes(), &[1], 0).unwrap();
    }
    let held = walk(&mut w, fd, 4);
    assert_eq!(held, [1u32.to_le_bytes(), 2u32.to_le_bytes()]);
    w.checkpoint();
    w.update(fd, &1u32.to_le_bytes(), &[2], 0).unwrap();
    w.update(fd, &7u32.to_le_bytes(), &[2], 0).unwrap();
    let held = walk(&mut w, fd, 4);
    assert_eq!(held, [1u32.to_le_bytes(), 7u32.to_le_bytes()]);
}

#[test]
fn a_hash_key_and_value_share_one_bound_and_a_trie_value_has_its_own() {
    // The largest sizes Linux 6.12 takes, and one more, by type.
    let mut w = World::with(Limits { bytes: 1 << 40 });
    let max = (4 << 20) - 49;
    for ty in [1, 9] {
        assert!(w.map(ty, max - 8, 8, 1, 0).is_ok());
        assert_eq!(w.map(ty, max - 7, 8, 1, 0), Err(Errno::E2BIG));
        assert!(w.map(ty, 4, max - 4, 1, 0).is_ok());
        assert_eq!(w.map(ty, 4, max - 3, 1, 0), Err(Errno::E2BIG));
    }
    assert!(w.map(5, max - 8, 8, 1, 0).is_ok());
    assert_eq!(w.map(5, max - 7, 8, 1, 0), Err(Errno::E2BIG));
    assert_eq!(w.map(5, 4, (32 << 10) + 1, 1, 0), Err(Errno::E2BIG));
    let lpm = (4 << 20) - 296;
    assert!(w.map(11, 8, lpm, 1, 1).is_ok());
    assert_eq!(w.map(11, 8, lpm + 1, 1, 1), Err(Errno::EINVAL));
    assert!(w.map(11, 260, lpm, 1, 1).is_ok());
}

/// Every page of a ring buffer's file is a page of its memory: the consumer's, the producer's
/// and the data at their own offsets, the data's second copy at the data's; a mapping's pieces
/// cover it in order, whatever offset and length it takes, and none reaches past the memory.
#[test]
fn a_ring_buffers_file_is_its_memory_with_the_data_twice() {
    let mut w = World::new();
    let size = 4 * PAGE;
    let fd = w.map(27, 0, 0, size as u32, 0).unwrap();
    let obj = w.m.fds[&fd].obj;
    let bytes = w.bpf.ring_bytes(obj).unwrap();
    assert_eq!(bytes, 2 * PAGE + size);
    let pages = (2 * PAGE + 2 * size) / PAGE;
    for first in 0..pages {
        for n in 1..=pages - first {
            let (off, len) = (first * PAGE, n * PAGE);
            let m = w.bpf.mmap(obj, off, len, false, true, true).unwrap();
            assert_eq!(m.bytes, bytes);
            assert!(!m.may_write, "a read-only mapping never becomes writable");
            let mut at = 0;
            for p in &m.pieces {
                assert_eq!(p.at, at, "in order, with no gap");
                assert!(p.len > 0 && p.from + p.len <= bytes);
                for page in 0..p.len / PAGE {
                    let x = off + p.at + page * PAGE;
                    let expect = if x < 2 * PAGE + size { x } else { x - size };
                    assert_eq!(p.from + page * PAGE, expect, "file offset {x:#x}");
                }
                at += p.len;
            }
            assert_eq!(at, len);
        }
        assert_eq!(
            w.bpf.mmap(
                obj,
                first * PAGE,
                (pages - first + 1) * PAGE,
                false,
                true,
                true
            ),
            Err(Errno::EINVAL),
            "past the data's second copy"
        );
    }
    assert_eq!(
        w.bpf.mmap(obj, !(PAGE - 1), PAGE, false, true, true),
        Err(Errno::EINVAL)
    );
}

/// A writable mapping is the consumer's page and nothing else; a private one is refused; other
/// maps are not mapped.
#[test]
fn only_the_consumers_page_is_mapped_writable() {
    let mut w = World::new();
    let fd = w.map(27, 0, 0, PAGE as u32, 0).unwrap();
    let obj = w.m.fds[&fd].obj;
    let m = w.bpf.mmap(obj, 0, PAGE, true, true, true).unwrap();
    assert!(m.may_write);
    assert_eq!(
        m.pieces,
        [RingPiece {
            at: 0,
            len: PAGE,
            from: 0
        }]
    );
    assert_eq!(
        w.bpf.mmap(obj, 0, 2 * PAGE, true, true, true),
        Err(Errno::EPERM)
    );
    assert_eq!(
        w.bpf.mmap(obj, PAGE, PAGE, true, true, true),
        Err(Errno::EPERM)
    );
    assert_eq!(
        w.bpf.mmap(obj, 0, PAGE, false, false, true),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        w.bpf.mmap(obj, 0, PAGE, true, false, true),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        w.bpf.mmap(obj, 0, PAGE, false, true, false),
        Err(Errno::EINVAL),
        "read-only descriptor"
    );
    let array = w.map(2, 4, 8, 1, 0).unwrap();
    let array = w.m.fds[&array].obj;
    assert_eq!(
        w.bpf.mmap(array, 0, PAGE, false, true, true),
        Err(Errno::EINVAL)
    );
    assert_eq!(w.bpf.ring_bytes(array), None);
    let hash = w.map(1, 4, 8, 1, 0).unwrap();
    let hash = w.m.fds[&hash].obj;
    assert_eq!(
        w.bpf.mmap(hash, 0, PAGE, false, true, true),
        Err(Errno::ENODEV)
    );
}

/// A ring buffer is readable while its producer is anywhere but at its consumer: the positions
/// are words its reader may have written to anything, and none of them is trusted.
#[test]
fn a_ring_buffer_polls_readable_while_its_positions_differ() {
    const IN: u32 = 0x1 | 0x40;
    let mut w = World::new();
    let fd = w.map(27, 0, 0, PAGE as u32, 0).unwrap();
    let obj = w.m.fds[&fd].obj;
    assert_eq!(w.bpf.poll(obj, (0, 0)), 0, "empty");
    for (c, p) in [
        (8, 0),
        (0, 8),
        (4097, 0),
        (1 << 40, 0),
        (u64::MAX, 0),
        (0, u64::MAX),
        (u64::MAX - 7, 1),
    ] {
        assert_eq!(
            w.bpf.poll(obj, (c, p)),
            IN,
            "consumer {c:#x} producer {p:#x}"
        );
    }
    assert_eq!(w.bpf.poll(obj, (u64::MAX, u64::MAX)), 0);
    let hash = w.map(1, 4, 8, 1, 0).unwrap();
    let hash = w.m.fds[&hash].obj;
    assert_eq!(
        w.bpf.poll(hash, (0, 8)),
        0x8,
        "EPOLLERR, whatever it is handed"
    );
}
