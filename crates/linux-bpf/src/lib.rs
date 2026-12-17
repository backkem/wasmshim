//! bpf(2)'s objects, without I/O: maps and their elements, BTF, and programs checked and
//! translated at load; their ids and references; who may ask for what; the one list of attach
//! points a program may be attached to here; and the programs attached to cgroups, run where a
//! call asks.
//!
//! A Linux personality keeps one [`Bpf`] and hands it each `bpf(2)` call
//! ([`Bpf::command`]) with an [`Env`]: the caller's memory, its descriptors and credentials, and
//! the time. An answer that makes a descriptor or names a path ([`Outcome`]) is the
//! personality's to carry out; the crate counts the references descriptors and pins hold
//! ([`Bpf::hold`], [`Bpf::release`]). Written from bpf(2), the kernel's `Documentation/bpf/` and
//! the numbers and layouts of the uapi `linux/bpf.h` and `linux/btf.h`. Behaviour taken from
//! general knowledge of Linux 6.6 rather than from those, and not checked against a kernel, is
//! marked "gk" where it is decided.
//!
//! # What is modelled
//!
//! * The commands loaders and services were seen to use: maps made, read, written and frozen;
//!   BTF loaded; programs loaded and bound to maps; objects pinned and got by path, found by
//!   id, and described (`BPF_OBJ_GET_INFO_BY_FD`). Every other command is `EINVAL`, as a
//!   command a kernel does not know.
//! * Map types: array, percpu array, hash, percpu hash, LRU hash and LPM trie, made and used.
//!   A full LRU hash lets go of the element written longest ago, exactly (the module `lru`); an
//!   LPM trie answers the longest prefix that matches (the module `lpm`). A ring buffer is
//!   made, mapped and polled ([`Bpf::mmap`], [`Bpf::poll`]; the module `ring`): its memory is
//!   the personality's, and a program run here produces into it. Socket storage's elements
//!   are made and used by programs only. Task storage and the device hash map are made and
//!   held, and their elements cannot be used here. A system call on the elements of any of
//!   these is `EOPNOTSUPP` (`EINVAL` for the ring buffer, as Linux's), and the first map of
//!   each such type since boot is said in the kernel's log ([`Bpf::take_notes`]).
//!   Every other type is `EINVAL`.
//! * Programs are checked for structure at load, not proved safe as Linux's verifier proves
//!   them (the module `prog` says what is checked), and translated into the form this machine
//!   executes. Its size is what `jited_prog_len` reports; its bytes are never handed out, as
//!   Linux hands none to a caller that may not see raw kernel addresses.
//! * Running a cgroup socket, address or option program on its context ([`Bpf::run`]): the
//!   modules `vm`, `helpers` and `ctx`. With no verifier before it, every access is checked as
//!   it is made; a fault or [`MAX_STEPS`] ends the run.
//! * Attaching: every way of attaching a program asks [`attach::admit`]. A cgroup's hooks of
//!   socket creation, `getsockopt` and `setsockopt` take programs that run, and its hooks of
//!   packets and segments programs that never run; every other attach is refused (`ENOENT` for
//!   a point that does not exist here, `EOPNOTSUPP` for a hook that would run the program).
//!   `BPF_PROG_ATTACH`, `BPF_PROG_DETACH` and `BPF_PROG_QUERY` keep the programs of each group
//!   by the uapi header's rules of the attach flags, and [`Bpf::run_hook`] runs those of a
//!   group at a hook, a fault refusing the call (the module `cgroup`).
//! * `kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_enable`,
//!   `net.core.bpf_jit_kallsyms`, and the capabilities each command needs.
//! * Bytes for a checkpoint ([`Bpf::encode`]), read back as untrusted ([`Bpf::decode`]).
//!
//! Nothing here panics on a caller's input, and nothing grows without a bound: objects of each
//! kind ([`MAX_OBJECTS`]) and the bytes they declare ([`Limits`]).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod attach;
mod attr;
mod btf;
mod cgroup;
mod ckpt;
pub mod ctx;
mod helpers;
mod info;
mod lpm;
mod lru;
mod map;
mod prog;
mod ring;
#[cfg(test)]
mod tests;
mod vm;

use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;

pub use cgroup::{
    F_ALLOW_MULTI, F_ALLOW_OVERRIDE, F_QUERY_EFFECTIVE, F_REPLACE, Hooked, MAX_PROGS,
};
pub use ckpt::DecodeError;
pub use ctx::Context;
pub use helpers::HELPERS;
pub use map::MapType;
pub use prog::ProgType;
pub use ring::{CONSUMER_POS, PRODUCER_POS, RingMapping, RingPiece};
pub use vm::{Fault, MAX_STEPS, Ran, RunEnv, Task};

use attr::Attr;
use btf::Btf;
use map::Map;
use prog::{MapRef, Prog, Records, Refused};

/// bpf(2)'s commands (`enum bpf_cmd`) that this machine knows by name.
pub mod cmd {
    /// `BPF_MAP_CREATE`.
    pub const MAP_CREATE: u32 = 0;
    /// `BPF_MAP_LOOKUP_ELEM`.
    pub const MAP_LOOKUP_ELEM: u32 = 1;
    /// `BPF_MAP_UPDATE_ELEM`.
    pub const MAP_UPDATE_ELEM: u32 = 2;
    /// `BPF_MAP_DELETE_ELEM`.
    pub const MAP_DELETE_ELEM: u32 = 3;
    /// `BPF_MAP_GET_NEXT_KEY`.
    pub const MAP_GET_NEXT_KEY: u32 = 4;
    /// `BPF_PROG_LOAD`.
    pub const PROG_LOAD: u32 = 5;
    /// `BPF_OBJ_PIN`.
    pub const OBJ_PIN: u32 = 6;
    /// `BPF_OBJ_GET`.
    pub const OBJ_GET: u32 = 7;
    /// `BPF_PROG_ATTACH`.
    pub const PROG_ATTACH: u32 = 8;
    /// `BPF_PROG_DETACH`.
    pub const PROG_DETACH: u32 = 9;
    /// `BPF_PROG_TEST_RUN`.
    pub const PROG_TEST_RUN: u32 = 10;
    /// `BPF_PROG_QUERY`.
    pub const PROG_QUERY: u32 = 16;
    /// `BPF_PROG_GET_NEXT_ID`.
    pub const PROG_GET_NEXT_ID: u32 = 11;
    /// `BPF_MAP_GET_NEXT_ID`.
    pub const MAP_GET_NEXT_ID: u32 = 12;
    /// `BPF_PROG_GET_FD_BY_ID`.
    pub const PROG_GET_FD_BY_ID: u32 = 13;
    /// `BPF_MAP_GET_FD_BY_ID`.
    pub const MAP_GET_FD_BY_ID: u32 = 14;
    /// `BPF_OBJ_GET_INFO_BY_FD`.
    pub const OBJ_GET_INFO_BY_FD: u32 = 15;
    /// `BPF_RAW_TRACEPOINT_OPEN`.
    pub const RAW_TRACEPOINT_OPEN: u32 = 17;
    /// `BPF_BTF_LOAD`.
    pub const BTF_LOAD: u32 = 18;
    /// `BPF_BTF_GET_FD_BY_ID`.
    pub const BTF_GET_FD_BY_ID: u32 = 19;
    /// `BPF_MAP_FREEZE`.
    pub const MAP_FREEZE: u32 = 22;
    /// `BPF_BTF_GET_NEXT_ID`.
    pub const BTF_GET_NEXT_ID: u32 = 23;
    /// `BPF_LINK_CREATE`.
    pub const LINK_CREATE: u32 = 28;
    /// `BPF_PROG_BIND_MAP`.
    pub const PROG_BIND_MAP: u32 = 35;
}

/// `BPF_F_RDONLY`: a descriptor, or every descriptor of a map, reads only.
pub const F_RDONLY: u32 = 1 << 3;
/// `BPF_F_WRONLY`: writes only.
pub const F_WRONLY: u32 = 1 << 4;

/// How much the objects may take ([`Bpf::new`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Bytes the objects may hold in all, charged when an object is made (as Linux charges a
    /// map that allocates its elements at creation): each map's elements at their most, each
    /// as it is held here (its key, its value and what keeping it costs), each program's
    /// instructions, translation, records and list of maps, each BTF's bytes. Past it,
    /// `ENOMEM`. Elements are stored only as they are written, so a map declared large costs
    /// little memory until it is filled, and a full one no more than it was charged.
    pub bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self { bytes: 256 << 20 }
    }
}

/// The most objects of each kind (maps, programs, BTF); past it, `ENOMEM`.
pub const MAX_OBJECTS: usize = 65_536;
/// The largest id (Linux's ids are positive `int`s, given out cyclically).
const ID_MAX: u32 = i32::MAX as u32;
/// A page: an attribute's largest size, a ring buffer's unit.
pub(crate) const PAGE: u64 = 4096;

/// A handle to one object: what descriptors and pins hold. Not Linux's id (that is
/// [`Bpf::id_of`]); the same for as long as the object lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjId(pub u32);

/// What an object is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Kind {
    /// A map.
    Map,
    /// A program.
    Prog,
    /// Type information (BTF).
    Btf,
}

impl Kind {
    fn index(self) -> usize {
        match self {
            Self::Map => 0,
            Self::Prog => 1,
            Self::Btf => 2,
        }
    }

    /// What `/proc/<pid>/fd` shows for a descriptor of it, after `anon_inode:`.
    pub fn anon_name(self) -> &'static str {
        match self {
            Self::Map => "bpf-map",
            Self::Prog => "bpf-prog",
            Self::Btf => "btf",
        }
    }
}

/// A descriptor of an object, as the caller holds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    /// The object.
    pub obj: ObjId,
    /// Opened for reading.
    pub read: bool,
    /// Opened for writing.
    pub write: bool,
}

/// Who asks: what the commands' rules look at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    /// The caller's real user id (a program's `created_by_uid`).
    pub uid: u32,
    /// `CAP_BPF` or `CAP_SYS_ADMIN` in its effective set (Linux's `bpf_capable`).
    pub bpf: bool,
    /// `CAP_NET_ADMIN`.
    pub net_admin: bool,
    /// `CAP_PERFMON` or `CAP_SYS_ADMIN` (`perfmon_capable`).
    pub perfmon: bool,
    /// `CAP_SYS_ADMIN`.
    pub sys_admin: bool,
    /// The security label a new object takes (the personality's number for it; kept, never
    /// read here).
    pub label: u32,
}

/// What a command needs of the caller's world.
pub trait Env {
    /// Reads the caller's memory at `addr` into `buf` (`EFAULT` if it cannot).
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno>;
    /// Writes `data` into the caller's memory at `addr`.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno>;
    /// Reads a NUL-terminated path at `addr`, without its NUL, as the caller's path rules
    /// read one (`ENAMETOOLONG` past their bound).
    fn read_path(&mut self, addr: u64) -> Result<Vec<u8>, Errno>;
    /// The object behind descriptor `fd`: `EBADF` for no descriptor, `EINVAL` for one that is
    /// not a BPF object's.
    fn object(&mut self, fd: u32) -> Result<Handle, Errno>;
    /// The cgroup behind descriptor `fd` (a directory of a cgroup2 file system), as its chain:
    /// the group, then each ancestor up to the root, as the personality numbers them. `EBADF`
    /// for no descriptor or one that is not a cgroup's.
    fn cgroup(&mut self, fd: u32) -> Result<Vec<u64>, Errno>;
    /// Who asks.
    fn caller(&self) -> Caller;
    /// Nanoseconds since boot (a program's `load_time`).
    fn now(&self) -> u64;
}

/// What a command answers, beyond a number.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The call returns this.
    Value(u64),
    /// A new descriptor of `obj`, close-on-exec, with this access. The reference it holds is
    /// already counted: [`Bpf::release`] it if no descriptor is made after all.
    Fd {
        /// The object.
        obj: ObjId,
        /// For reading.
        read: bool,
        /// For writing.
        write: bool,
    },
    /// `BPF_OBJ_PIN`: make a pin of `obj` at `path` in a bpf file system and [`Bpf::hold`] it
    /// for the pin.
    Pin {
        /// The object.
        obj: ObjId,
        /// The path, as the caller gave it.
        path: Vec<u8>,
    },
    /// `BPF_OBJ_GET`: find the pin at `path`, check its permission for the access asked, and
    /// open it ([`Bpf::open`]).
    Get {
        /// The path, as the caller gave it.
        path: Vec<u8>,
        /// For reading.
        read: bool,
        /// For writing.
        write: bool,
    },
}

/// One object.
#[derive(Clone, Debug)]
pub(crate) struct Obj {
    /// Its Linux id.
    pub(crate) id: u32,
    /// Descriptors, pins and other objects that hold it.
    pub(crate) refs: u32,
    /// What it counts against [`Limits::bytes`].
    pub(crate) charge: u64,
    /// The label its maker's [`Caller::label`] gave it.
    pub(crate) label: u32,
    pub(crate) body: Body,
}

#[derive(Clone, Debug)]
pub(crate) enum Body {
    Map(Map),
    Prog(Prog),
    Btf(Btf),
}

impl Body {
    pub(crate) fn kind(&self) -> Kind {
        match self {
            Self::Map(_) => Kind::Map,
            Self::Prog(_) => Kind::Prog,
            Self::Btf(_) => Kind::Btf,
        }
    }

    /// The objects this one holds.
    pub(crate) fn holds(&self) -> Vec<ObjId> {
        match self {
            Self::Map(m) => m.btf.into_iter().collect(),
            Self::Prog(p) => p.maps.iter().copied().chain(p.btf).collect(),
            Self::Btf(_) => Vec::new(),
        }
    }
}

/// The machine's BPF objects.
#[derive(Clone, Debug)]
pub struct Bpf {
    pub(crate) objs: BTreeMap<ObjId, Obj>,
    /// The next handle to try.
    pub(crate) next_obj: u32,
    /// Linux's ids, by kind: id to object.
    pub(crate) ids: [BTreeMap<u32, ObjId>; 3],
    /// Where each kind's cyclic id search goes on from.
    pub(crate) next_id: [u32; 3],
    pub(crate) limits: Limits,
    /// Bytes charged ([`Limits::bytes`]).
    pub(crate) used: u64,
    /// Possible CPUs: how many values a per-CPU map keeps for each element.
    pub(crate) cpus: u32,
    /// `kernel.unprivileged_bpf_disabled`.
    pub(crate) unprivileged_disabled: u8,
    /// `net.core.bpf_jit_kallsyms`.
    pub(crate) jit_kallsyms: u8,
    /// Map types (bits by Linux's number) whose elements cannot be used here, already said
    /// in the log.
    pub(crate) noted: u64,
    /// Programs attached to cgroups: by group and attach type.
    pub(crate) cgroups: BTreeMap<(u64, u32), cgroup::Level>,
    /// The attach types (bits by number) a program that runs is attached for anywhere.
    pub(crate) attached: u64,
    /// The attach types whose programs never run here, already said in the log.
    pub(crate) noted_attach: u64,
    /// Lines for the kernel's log, not yet taken.
    notes: Vec<String>,
}

impl Bpf {
    /// No objects; `cpus` possible CPUs (from 1 to 1024).
    pub fn new(limits: Limits, cpus: u32) -> Self {
        Self {
            objs: BTreeMap::new(),
            next_obj: 1,
            ids: [BTreeMap::new(), BTreeMap::new(), BTreeMap::new()],
            next_id: [1; 3],
            limits,
            used: 0,
            cpus: cpus.clamp(1, 1024),
            unprivileged_disabled: 2,
            jit_kallsyms: 1,
            noted: 0,
            notes: Vec::new(),
            cgroups: BTreeMap::new(),
            attached: 0,
            noted_attach: 0,
        }
    }

    /// Carries out one `bpf(2)` call: command `cmd`, its attribute at `uattr` of `size` bytes.
    pub fn command(
        &mut self,
        cmd: u32,
        uattr: u64,
        size: u32,
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        let who = env.caller();
        let a = Attr::read(uattr, size, env)?;
        match cmd {
            cmd::MAP_CREATE => self.map_create(&a, &who, env),
            cmd::MAP_LOOKUP_ELEM => self.map_lookup(&a, env),
            cmd::MAP_UPDATE_ELEM => self.map_update(&a, env),
            cmd::MAP_DELETE_ELEM => self.map_delete(&a, env),
            cmd::MAP_GET_NEXT_KEY => self.map_next_key(&a, env),
            cmd::MAP_FREEZE => self.map_freeze(&a, env),
            cmd::PROG_LOAD => self.prog_load(&a, &who, env),
            cmd::BTF_LOAD => self.btf_load(&a, &who, env),
            cmd::PROG_BIND_MAP => self.bind_map(&a, env),
            cmd::OBJ_PIN => self.obj_pin(&a, env),
            cmd::OBJ_GET => self.obj_get(&a, env),
            cmd::OBJ_GET_INFO_BY_FD => self.obj_info(&a, &who, env),
            cmd::PROG_GET_NEXT_ID => self.next_id_cmd(&a, Kind::Prog, &who, env),
            cmd::MAP_GET_NEXT_ID => self.next_id_cmd(&a, Kind::Map, &who, env),
            cmd::BTF_GET_NEXT_ID => self.next_id_cmd(&a, Kind::Btf, &who, env),
            cmd::PROG_GET_FD_BY_ID => self.by_id(&a, Kind::Prog, &who),
            cmd::MAP_GET_FD_BY_ID => self.by_id(&a, Kind::Map, &who),
            cmd::BTF_GET_FD_BY_ID => self.by_id(&a, Kind::Btf, &who),
            cmd::RAW_TRACEPOINT_OPEN => self.raw_tracepoint_open(&a, env),
            cmd::PROG_ATTACH => self.prog_attach(&a, env),
            cmd::PROG_DETACH => self.prog_detach(&a, env),
            cmd::PROG_QUERY => self.prog_query(&a, uattr, env),
            cmd::LINK_CREATE => self.link_create(&a, env),
            // No interpreter: a program is not run on its own here either.
            cmd::PROG_TEST_RUN => {
                a.fields_end(76)?;
                self.prog_of(env, a.u32(0))?;
                Err(Errno::EOPNOTSUPP)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// `SO_ATTACH_BPF` (or, with `reuseport`, `SO_ATTACH_REUSEPORT_EBPF`) of the program behind
    /// `obj` on a socket: asks [`attach::admit`], which refuses.
    pub fn attach_socket(&self, obj: ObjId, reuseport: bool) -> Errno {
        let ty = self.prog_type(obj);
        if ty.is_none() {
            return Errno::EINVAL;
        }
        match attach::admit(&attach::Point::Socket { reuseport }, ty) {
            Ok(()) => Errno::EOPNOTSUPP,
            Err(e) => e,
        }
    }

    /// What `poll` reports for a descriptor of `obj`, as Linux's `EPOLL*` bits: a map that is
    /// not a ring buffer `EPOLLERR` (it has no `poll`), a ring buffer readable while the
    /// positions its memory holds differ (`ring`, the consumer's then the producer's, read
    /// from that memory as untrusted words; both zero while it was never mapped), a program or
    /// BTF what a file without `poll` reports.
    pub fn poll(&self, obj: ObjId, ring: (u64, u64)) -> u32 {
        const EPOLLIN: u32 = 0x1;
        const EPOLLOUT: u32 = 0x4;
        const EPOLLERR: u32 = 0x8;
        const EPOLLRDNORM: u32 = 0x40;
        const EPOLLWRNORM: u32 = 0x100;
        match self.map(obj) {
            Some(m) if m.ty == map::MapType::Ringbuf => ring::poll(ring.0, ring.1),
            Some(_) => EPOLLERR,
            None => EPOLLIN | EPOLLOUT | EPOLLRDNORM | EPOLLWRNORM,
        }
    }

    /// `mmap` of `len` bytes from offset `off` of a descriptor of `obj` (whole pages, checked by
    /// the caller), `writable` if asked with `PROT_WRITE`, `shared` unless `MAP_PRIVATE`, through a
    /// descriptor opened for writing if `described_writable`: for a
    /// ring buffer, the pieces of its memory to map ([`RingMapping`]); an array made without
    /// `BPF_F_MMAPABLE` `EINVAL`, as Linux; every other map and object `ENODEV`, since no
    /// other map's memory is shared here (Linux maps an mmapable array too).
    pub fn mmap(
        &self,
        obj: ObjId,
        off: u64,
        len: u64,
        writable: bool,
        shared: bool,
        described_writable: bool,
    ) -> Result<RingMapping, Errno> {
        match self.map(obj) {
            Some(m) if m.ty == map::MapType::Ringbuf => ring::mapping(
                m.max_entries,
                off,
                len,
                writable,
                shared,
                described_writable,
            ),
            Some(m) if m.ty == map::MapType::Array && m.flags & map::MMAPABLE == 0 => {
                Err(Errno::EINVAL)
            }
            _ => Err(Errno::ENODEV),
        }
    }

    /// The bytes of `obj`'s memory if it is a ring buffer ([`RingMapping::bytes`]): what a
    /// checkpoint's copy of that memory must measure.
    pub fn ring_bytes(&self, obj: ObjId) -> Option<u64> {
        match self.map(obj) {
            Some(m) if m.ty == map::MapType::Ringbuf => Some(ring::ring_bytes(m.max_entries)),
            _ => None,
        }
    }

    /// Counts one more holder of `obj` (a pin made, a description counted again after a
    /// checkpoint). `false` for an object that does not exist.
    pub fn hold(&mut self, obj: ObjId) -> bool {
        match self.objs.get_mut(&obj) {
            Some(o) => {
                o.refs = o.refs.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Runs program `prog` on `ctx` for `task`, its ring buffers' memory reached through
    /// `env`: what it returned, or where it faulted. The context's fields the program may
    /// write are written in `ctx`. `ENOENT` if `prog` is not a program; `EINVAL` if `ctx` is not
    /// of its type.
    pub fn run(
        &mut self,
        prog: ObjId,
        ctx: &mut Context,
        task: Task,
        env: &mut dyn RunEnv,
    ) -> Result<Result<Ran, Fault>, Errno> {
        self.run_with(prog, ctx, task, env, 0)
    }

    /// [`Bpf::run`] with `retval` as the run's `retval` at its start (an option program's
    /// is its context's field).
    pub(crate) fn run_with(
        &mut self,
        prog: ObjId,
        ctx: &mut Context,
        task: Task,
        env: &mut dyn RunEnv,
        retval: i32,
    ) -> Result<Result<Ran, Fault>, Errno> {
        let Some(Obj {
            body: Body::Prog(p),
            ..
        }) = self.objs.get_mut(&prog)
        else {
            return Err(Errno::ENOENT);
        };
        let fits = matches!(
            (p.ty, &*ctx),
            (ProgType::CgroupSock, Context::Sock(_))
                | (ProgType::CgroupSockAddr, Context::SockAddr(_))
                | (ProgType::CgroupSockopt, Context::Sockopt(_))
        );
        if !fits {
            return Err(Errno::EINVAL);
        }
        // The translation is lent to the run and given back: nothing a run does frees a
        // program.
        let ops = core::mem::take(&mut p.ops);
        let (attach, maps) = (p.expected_attach, p.maps.clone());
        let mut m = vm::Machine::new(self, ctx, attach, task, env, maps);
        m.retval = retval;
        let out = m.run(&ops);
        if let Some(Obj {
            body: Body::Prog(p),
            ..
        }) = self.objs.get_mut(&prog)
        {
            p.ops = ops;
        }
        Ok(out)
    }

    /// A socket is gone: its storage in every socket storage map goes with it (and its
    /// charge).
    pub fn sock_gone(&mut self, cookie: u64) {
        let key = cookie.to_le_bytes();
        let maps: Vec<ObjId> = self
            .objs
            .iter()
            .filter(|(_, o)| matches!(&o.body, Body::Map(m) if m.ty == MapType::SkStorage))
            .map(|(id, _)| *id)
            .collect();
        for m in maps {
            self.storage_remove(m, &key);
        }
    }

    /// Makes socket storage `key` in `map` with `value`, charging it: `false` past the limit.
    pub(crate) fn storage_insert(&mut self, map: ObjId, key: Vec<u8>, value: Vec<u8>) -> bool {
        let Some(cost) = self.map(map).map(Map::storage_elem_bytes) else {
            return false;
        };
        if self.room(cost).is_err() {
            return false;
        }
        let Some(o) = self.objs.get_mut(&map) else {
            return false;
        };
        let Body::Map(m) = &mut o.body else {
            return false;
        };
        if m.elems.insert(key, value).is_none() {
            o.charge = o.charge.saturating_add(cost);
            self.used = self.used.saturating_add(cost);
        }
        true
    }

    /// Removes socket storage `key` from `map`, and its charge; whether it was there.
    pub(crate) fn storage_remove(&mut self, map: ObjId, key: &[u8]) -> bool {
        let Some(o) = self.objs.get_mut(&map) else {
            return false;
        };
        let Body::Map(m) = &mut o.body else {
            return false;
        };
        let cost = m.storage_elem_bytes();
        if m.elems.remove(key).is_none() {
            return false;
        }
        o.charge = o.charge.saturating_sub(cost);
        self.used = self.used.saturating_sub(cost);
        true
    }

    /// One holder of `obj` is gone (a description closed, a pin removed). At the last, the
    /// object is freed and lets go of what it holds.
    pub fn release(&mut self, obj: ObjId) {
        let mut stack = vec![obj];
        while let Some(o) = stack.pop() {
            let Some(e) = self.objs.get_mut(&o) else {
                continue;
            };
            e.refs = e.refs.saturating_sub(1);
            if e.refs > 0 {
                continue;
            }
            if let Some(e) = self.objs.remove(&o) {
                self.used = self.used.saturating_sub(e.charge);
                self.ids[e.body.kind().index()].remove(&e.id);
                stack.extend(e.body.holds());
            }
        }
    }

    /// Opens `obj` for a descriptor got by path (`BPF_OBJ_GET`): counts the reference and says
    /// what the descriptor may do. A map made read-only or write-only for the system calls
    /// (`BPF_F_RDONLY`, `BPF_F_WRONLY` at creation) refuses the other access (`EACCES`, gk).
    pub fn open(&mut self, obj: ObjId, read: bool, write: bool) -> Result<Outcome, Errno> {
        let o = self.objs.get(&obj).ok_or(Errno::ENOENT)?;
        if let Body::Map(m) = &o.body
            && ((write && m.flags & F_RDONLY != 0) || (read && m.flags & F_WRONLY != 0))
        {
            return Err(Errno::EACCES);
        }
        self.hold(obj);
        Ok(Outcome::Fd { obj, read, write })
    }

    /// What `obj` is, if it exists.
    pub fn kind_of(&self, obj: ObjId) -> Option<Kind> {
        self.objs.get(&obj).map(|o| o.body.kind())
    }

    /// `obj`'s Linux id.
    pub fn id_of(&self, obj: ObjId) -> Option<u32> {
        self.objs.get(&obj).map(|o| o.id)
    }

    /// The label `obj` was made with ([`Caller::label`]).
    pub fn label_of(&self, obj: ObjId) -> Option<u32> {
        self.objs.get(&obj).map(|o| o.label)
    }

    /// Every object's label, in the order of the objects (a restore checks them against the
    /// labels it knows).
    pub fn labels(&self) -> impl Iterator<Item = u32> + '_ {
        self.objs.values().map(|o| o.label)
    }

    /// How many holders `obj` has.
    pub fn refs_of(&self, obj: ObjId) -> Option<u32> {
        self.objs.get(&obj).map(|o| o.refs)
    }

    /// How many objects there are.
    pub fn len(&self) -> usize {
        self.objs.len()
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.objs.is_empty()
    }

    /// Bytes charged against [`Limits::bytes`].
    pub fn used_bytes(&self) -> u64 {
        self.used
    }

    /// Lines for the kernel's log since the last call.
    pub fn take_notes(&mut self) -> Vec<String> {
        core::mem::take(&mut self.notes)
    }

    /// `kernel.unprivileged_bpf_disabled` as read (2 at boot).
    pub fn unprivileged_disabled(&self) -> u8 {
        self.unprivileged_disabled
    }

    /// A write of `kernel.unprivileged_bpf_disabled` by a caller with `CAP_SYS_ADMIN` (the
    /// personality checks that): 0, 1 or 2 (`EINVAL` otherwise); once 1 it stays 1 (`EPERM`),
    /// as the sysctl's documentation says.
    pub fn set_unprivileged_disabled(&mut self, value: u64) -> Result<(), Errno> {
        let v = u8::try_from(value)
            .ok()
            .filter(|v| *v <= 2)
            .ok_or(Errno::EINVAL)?;
        if self.unprivileged_disabled == 1 && v != 1 {
            return Err(Errno::EPERM);
        }
        self.unprivileged_disabled = v;
        Ok(())
    }

    /// `net.core.bpf_jit_enable` as read: 1, every program is translated at load.
    pub fn jit_enable(&self) -> u8 {
        1
    }

    /// A write of `net.core.bpf_jit_enable`: 1 is taken; anything else is `EINVAL`, as a
    /// kernel that always translates refuses it (gk: `CONFIG_BPF_JIT_ALWAYS_ON`).
    pub fn set_jit_enable(&mut self, value: u64) -> Result<(), Errno> {
        if value == 1 {
            Ok(())
        } else {
            Err(Errno::EINVAL)
        }
    }

    /// `net.core.bpf_jit_kallsyms` as read.
    pub fn jit_kallsyms(&self) -> u8 {
        self.jit_kallsyms
    }

    /// A write of `net.core.bpf_jit_kallsyms`: 0 or 1 is kept (no symbol is listed either way:
    /// there is no `/proc/kallsyms` here); anything else `EINVAL`.
    pub fn set_jit_kallsyms(&mut self, value: u64) -> Result<(), Errno> {
        match value {
            0 | 1 => {
                self.jit_kallsyms = value as u8;
                Ok(())
            }
            _ => Err(Errno::EINVAL),
        }
    }

    // ---- objects ----

    /// Adds an object of `charge` bytes with one reference (its first descriptor).
    fn add(&mut self, body: Body, charge: u64, label: u32) -> Result<ObjId, Errno> {
        let k = body.kind().index();
        if self.ids[k].len() >= MAX_OBJECTS {
            return Err(Errno::ENOMEM);
        }
        let used = self
            .used
            .checked_add(charge)
            .filter(|&u| u <= self.limits.bytes)
            .ok_or(Errno::ENOMEM)?;
        let id = self.alloc_id(k).ok_or(Errno::ENOSPC)?;
        let mut h = self.next_obj.max(1);
        while self.objs.contains_key(&ObjId(h)) {
            h = h.checked_add(1).unwrap_or(1);
        }
        self.next_obj = h.checked_add(1).unwrap_or(1);
        for held in body.holds() {
            self.hold(held);
        }
        self.used = used;
        self.ids[k].insert(id, ObjId(h));
        self.objs.insert(
            ObjId(h),
            Obj {
                id,
                refs: 1,
                charge,
                label,
                body,
            },
        );
        Ok(ObjId(h))
    }

    /// The next free id of kind `k`, cyclically from where the last one was given (gk:
    /// `idr_alloc_cyclic` from 1 to `INT_MAX`).
    fn alloc_id(&mut self, k: usize) -> Option<u32> {
        let start = self.next_id[k].clamp(1, ID_MAX);
        let mut id = start;
        loop {
            if !self.ids[k].contains_key(&id) {
                self.next_id[k] = if id == ID_MAX { 1 } else { id + 1 };
                return Some(id);
            }
            id = if id == ID_MAX { 1 } else { id + 1 };
            if id == start {
                return None;
            }
        }
    }

    /// `kernel.unprivileged_bpf_disabled`: while it is not 0, a map is made and a program
    /// loaded only by a caller with `CAP_BPF` (`EPERM` else). Every other command goes by the
    /// descriptor it is given or the capability it asks for itself, as Linux's has since the
    /// check moved out of the system call's entry (gk; the probe checks it as an ordinary user).
    fn may_create(&self, who: &Caller) -> Result<(), Errno> {
        if self.unprivileged_disabled != 0 && !who.bpf {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// `ENOMEM` unless `bytes` more fit under the limit: asked before a load reads what it
    /// will be charged for.
    fn room(&self, bytes: u64) -> Result<(), Errno> {
        match self.used.checked_add(bytes) {
            Some(u) if u <= self.limits.bytes => Ok(()),
            _ => Err(Errno::ENOMEM),
        }
    }

    fn note(&mut self, line: String) {
        if self.notes.len() < 64 {
            self.notes.push(line);
        }
    }

    /// The map behind descriptor `fd`, with the descriptor.
    fn map_of(&mut self, env: &mut dyn Env, fd: u32) -> Result<Handle, Errno> {
        let h = env.object(fd)?;
        match self.kind_of(h.obj) {
            Some(Kind::Map) => Ok(h),
            _ => Err(Errno::EINVAL),
        }
    }

    /// The program behind descriptor `fd`.
    fn prog_of(&mut self, env: &mut dyn Env, fd: u32) -> Result<ObjId, Errno> {
        let h = env.object(fd)?;
        match self.kind_of(h.obj) {
            Some(Kind::Prog) => Ok(h.obj),
            _ => Err(Errno::EINVAL),
        }
    }

    pub(crate) fn map(&self, obj: ObjId) -> Option<&Map> {
        match &self.objs.get(&obj)?.body {
            Body::Map(m) => Some(m),
            _ => None,
        }
    }

    pub(crate) fn map_mut(&mut self, obj: ObjId) -> Option<&mut Map> {
        match &mut self.objs.get_mut(&obj)?.body {
            Body::Map(m) => Some(m),
            _ => None,
        }
    }

    pub(crate) fn btf(&self, obj: ObjId) -> Option<&Btf> {
        match &self.objs.get(&obj)?.body {
            Body::Btf(b) => Some(b),
            _ => None,
        }
    }

    fn prog_type(&self, obj: ObjId) -> Option<ProgType> {
        match &self.objs.get(&obj)?.body {
            Body::Prog(p) => Some(p.ty),
            _ => None,
        }
    }

    // ---- commands ----

    fn map_create(&mut self, a: &Attr, who: &Caller, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(72)?;
        let req = map::Create::from_attr(a)?;
        let ty = MapType::from_code(req.ty).ok_or(Errno::EINVAL)?;
        self.may_create(who)?;
        if !ty.allowed(who) {
            return Err(Errno::EPERM);
        }
        // A BTF is named only by a type id in it (gk: `btf_fd` alone is not looked at).
        let btf = if req.btf_key != 0 || req.btf_value != 0 {
            let h = env.object(req.btf_fd)?;
            let b = self.btf(h.obj).ok_or(Errno::EINVAL)?;
            if !b.has_type(req.btf_key) || !b.has_type(req.btf_value) {
                return Err(Errno::EINVAL);
            }
            Some(h.obj)
        } else {
            None
        };
        let m = Map::create(ty, &req, btf, self.cpus)?;
        let charge = m.declared_bytes();
        let obj = self.add(Body::Map(m), charge, who.label)?;
        let bit = 1u64 << (ty.code() & 63);
        // A ring buffer has no elements on Linux either: nothing to say.
        if !ty.usable() && ty != map::MapType::Ringbuf && self.noted & bit == 0 {
            self.noted |= bit;
            self.note(format!(
                "bpf: a map of type {} ({}) was created; its elements can't be used here",
                ty.code(),
                ty.name()
            ));
        }
        let (read, write) = (req.flags & F_WRONLY == 0, req.flags & F_RDONLY == 0);
        Ok(Outcome::Fd { obj, read, write })
    }

    fn map_lookup(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(32)?;
        let h = self.map_of(env, a.u32(0))?;
        if !h.read {
            return Err(Errno::EPERM);
        }
        let m = self.map(h.obj).ok_or(Errno::EINVAL)?;
        let key = read_buf(env, a.u64(8), m.key_size as usize)?;
        let value = m.lookup(&key, a.u64(24))?;
        env.write(a.u64(16), &value)?;
        Ok(Outcome::Value(0))
    }

    fn map_update(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(32)?;
        let h = self.map_of(env, a.u32(0))?;
        let m = self.map(h.obj).ok_or(Errno::EINVAL)?;
        if !h.write || m.frozen {
            return Err(Errno::EPERM);
        }
        let key = read_buf(env, a.u64(8), m.key_size as usize)?;
        let value = read_buf(env, a.u64(16), m.user_value_size())?;
        self.map_mut(h.obj)
            .ok_or(Errno::EINVAL)?
            .update(&key, &value, a.u64(24))?;
        Ok(Outcome::Value(0))
    }

    fn map_delete(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(16)?;
        let h = self.map_of(env, a.u32(0))?;
        let m = self.map(h.obj).ok_or(Errno::EINVAL)?;
        if !h.write || m.frozen {
            return Err(Errno::EPERM);
        }
        let key = read_buf(env, a.u64(8), m.key_size as usize)?;
        self.map_mut(h.obj).ok_or(Errno::EINVAL)?.delete(&key)?;
        Ok(Outcome::Value(0))
    }

    fn map_next_key(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(24)?;
        let h = self.map_of(env, a.u32(0))?;
        if !h.read {
            return Err(Errno::EPERM);
        }
        let m = self.map(h.obj).ok_or(Errno::EINVAL)?;
        let key = match a.u64(8) {
            0 => None,
            p => Some(read_buf(env, p, m.key_size as usize)?),
        };
        let next = m.next_key(key.as_deref())?;
        env.write(a.u64(16), &next)?;
        Ok(Outcome::Value(0))
    }

    fn map_freeze(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(4)?;
        let h = self.map_of(env, a.u32(0))?;
        if !h.write {
            return Err(Errno::EPERM);
        }
        let m = self.map_mut(h.obj).ok_or(Errno::EINVAL)?;
        // A map frozen once refuses a second freeze as it refuses a write (`EPERM`, as Linux 6.12
        // answers).
        if m.frozen {
            return Err(Errno::EPERM);
        }
        m.frozen = true;
        Ok(Outcome::Value(0))
    }

    fn btf_load(&mut self, a: &Attr, who: &Caller, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(32)?;
        if !who.bpf {
            return Err(Errno::EPERM);
        }
        let (data, size) = (a.u64(0), a.u32(16));
        let log = attr::Log::new(a.u64(8), a.u32(20), a.u32(24))?;
        if size == 0 || size > btf::MAX_SIZE {
            return Err(Errno::E2BIG);
        }
        self.room(u64::from(size))?;
        let bytes = read_buf(env, data, size as usize)?;
        match Btf::check(bytes) {
            Ok(b) => {
                let charge = b.raw.len() as u64;
                let obj = self.add(Body::Btf(b), charge, who.label)?;
                if let Err(e) = log.write(env, "", a, 28) {
                    self.release(obj);
                    return Err(e);
                }
                Ok(Outcome::Fd {
                    obj,
                    read: true,
                    write: true,
                })
            }
            Err(why) => {
                log.write(env, why, a, 28)?;
                Err(Errno::EINVAL)
            }
        }
    }

    fn prog_load(&mut self, a: &Attr, who: &Caller, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(144)?;
        let req = prog::Load::from_attr(a)?;
        let ty = ProgType::from_code(req.ty).ok_or(Errno::EINVAL)?;
        self.may_create(who)?;
        if !ty.allowed(who) {
            return Err(Errno::EPERM);
        }
        let log = attr::Log::new(req.log_buf, req.log_size, req.log_level)?;
        let license = read_license(env, req.license)?;
        // No instructions is `E2BIG`, as Linux 6.12 answers.
        if req.insn_cnt == 0 || req.insn_cnt > prog::MAX_INSNS {
            return Err(Errno::E2BIG);
        }
        let expected_attach = req.expected_attach(ty)?;
        let btf = match req.btf_fd {
            0 => None,
            fd => {
                let h = env.object(fd)?;
                self.btf(h.obj).ok_or(Errno::EINVAL)?;
                Some(h.obj)
            }
        };
        // What it reads is no more than it will be charged, and room for it is asked first.
        let records = u64::from(req.func_info_cnt.min(req.insn_cnt)) * 8
            + u64::from(req.line_info_cnt.min(req.insn_cnt)) * 16;
        self.room(u64::from(req.insn_cnt) * 8 + records)?;
        let raw = read_buf(env, req.insns, req.insn_cnt as usize * 8)?;
        let func_info = Records::read(
            env,
            req.func_info,
            req.func_info_rec_size,
            req.func_info_cnt,
            8,
            req.insn_cnt,
        )?;
        let line_info = Records::read(
            env,
            req.line_info,
            req.line_info_rec_size,
            req.line_info_cnt,
            16,
            req.insn_cnt,
        )?;
        if (func_info.count() > 0 || line_info.count() > 0) && btf.is_none() {
            return Err(Errno::EINVAL);
        }
        if !func_info.offsets_ok(req.insn_cnt, true) || !line_info.offsets_ok(req.insn_cnt, false) {
            log.write(env, "function or line records out of the program", a, 140)?;
            return Err(Errno::EINVAL);
        }
        // Each map descriptor the instructions name becomes a place in the program's list.
        let mut maps: Vec<ObjId> = Vec::new();
        let checked = {
            let objs = &self.objs;
            let mut resolve = |_kind: u8, fd: i32| -> Result<MapRef, Errno> {
                let h = env.object(u32::try_from(fd).map_err(|_| Errno::EBADF)?)?;
                let m = match objs.get(&h.obj).map(|o| &o.body) {
                    Some(Body::Map(m)) => m,
                    _ => return Err(Errno::EINVAL),
                };
                let index = match maps.iter().position(|&o| o == h.obj) {
                    Some(i) => i,
                    None if maps.len() >= prog::MAX_USED_MAPS => return Err(Errno::E2BIG),
                    None => {
                        maps.push(h.obj);
                        maps.len() - 1
                    }
                };
                Ok(MapRef {
                    index: index as u32,
                    value_size: m.value_size,
                    direct: m.direct_value(),
                })
            };
            prog::check(ty, &raw, &mut resolve)
        };
        let checked = match checked {
            Ok(c) => c,
            Err(Refused::Errno(e)) => return Err(e),
            Err(Refused::Log(why)) => {
                log.write(env, &why, a, 140)?;
                return Err(Errno::EINVAL);
            }
            Err(Refused::Both(why, e)) => {
                log.write(env, &why, a, 140)?;
                return Err(e);
            }
        };
        let used = maps.len() as u32;
        let p = Prog {
            ty,
            expected_attach,
            flags: req.flags,
            name: req.name,
            license,
            insns: checked.insns,
            ops: checked.ops,
            maps,
            used,
            btf,
            func_info,
            line_info,
            load_time: env.now(),
            uid: who.uid,
        };
        let charge = p.bytes();
        let obj = self.add(Body::Prog(p), charge, who.label)?;
        // A log that can't be written is the load's failure: the object goes with it.
        if let Err(e) = log.write(env, "", a, 140) {
            self.release(obj);
            return Err(e);
        }
        Ok(Outcome::Fd {
            obj,
            read: true,
            write: true,
        })
    }

    fn bind_map(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(12)?;
        if a.u32(8) != 0 {
            return Err(Errno::EINVAL);
        }
        let p = self.prog_of(env, a.u32(0))?;
        let m = self.map_of(env, a.u32(4))?.obj;
        let Some(Obj {
            body: Body::Prog(prog),
            ..
        }) = self.objs.get_mut(&p)
        else {
            return Err(Errno::EINVAL);
        };
        if prog.maps.contains(&m) {
            return Ok(Outcome::Value(0));
        }
        // Each place is charged to the program, as its other bytes are.
        let used = self
            .used
            .checked_add(prog::MAP_PLACE)
            .filter(|&u| u <= self.limits.bytes && prog.maps.len() < MAX_OBJECTS)
            .ok_or(Errno::ENOMEM)?;
        prog.maps.push(m);
        self.used = used;
        if let Some(o) = self.objs.get_mut(&p) {
            o.charge += prog::MAP_PLACE;
        }
        self.hold(m);
        Ok(Outcome::Value(0))
    }

    fn obj_pin(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(20)?;
        // `BPF_F_PATH_FD` and every other flag: not here (no caller was seen to use one).
        if a.u32(12) != 0 || a.u32(16) != 0 {
            return Err(Errno::EINVAL);
        }
        // A descriptor that is not open is `EINVAL` here, as Linux 6.12 answers.
        let h = env.object(a.u32(8)).map_err(|_| Errno::EINVAL)?;
        self.kind_of(h.obj).ok_or(Errno::EINVAL)?;
        let path = env.read_path(a.u64(0))?;
        Ok(Outcome::Pin { obj: h.obj, path })
    }

    fn obj_get(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(20)?;
        if a.u32(8) != 0 || a.u32(16) != 0 {
            return Err(Errno::EINVAL);
        }
        let (read, write) = access(a.u32(12))?;
        let path = env.read_path(a.u64(0))?;
        Ok(Outcome::Get { path, read, write })
    }

    fn obj_info(&mut self, a: &Attr, who: &Caller, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(16)?;
        let h = env.object(a.u32(0))?;
        self.kind_of(h.obj).ok_or(Errno::EINVAL)?;
        let len = info::describe(self, h.obj, a.u64(8), a.u32(4), who, env)?;
        // The length used goes back into the attribute (`info_len`).
        a.write_u32(env, 4, len)?;
        Ok(Outcome::Value(0))
    }

    fn next_id_cmd(
        &mut self,
        a: &Attr,
        kind: Kind,
        who: &Caller,
        env: &mut dyn Env,
    ) -> Result<Outcome, Errno> {
        a.fields_end(8)?;
        if !who.sys_admin {
            return Err(Errno::EPERM);
        }
        let next = a
            .u32(0)
            .checked_add(1)
            .and_then(|from| {
                self.ids[kind.index()]
                    .range(from..)
                    .next()
                    .map(|(&id, _)| id)
            })
            .ok_or(Errno::ENOENT)?;
        a.write_u32(env, 4, next)?;
        Ok(Outcome::Value(0))
    }

    fn by_id(&mut self, a: &Attr, kind: Kind, who: &Caller) -> Result<Outcome, Errno> {
        a.fields_end(12)?;
        if !who.sys_admin {
            return Err(Errno::EPERM);
        }
        let flags = a.u32(8);
        let (read, write) = match kind {
            Kind::Map => access(flags)?,
            _ if flags != 0 => return Err(Errno::EINVAL),
            _ => (true, true),
        };
        let obj = *self.ids[kind.index()].get(&a.u32(0)).ok_or(Errno::ENOENT)?;
        self.open(obj, read, write)
    }

    fn raw_tracepoint_open(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        a.fields_end(16)?;
        let prog = self.prog_of(env, a.u32(8))?;
        let name = match a.u64(0) {
            0 => Vec::new(),
            p => read_cstr(env, p, 127)?,
        };
        attach::admit(&attach::Point::RawTracepoint(&name), self.prog_type(prog))?;
        Err(Errno::ENOENT)
    }

    /// `BPF_LINK_CREATE`: the attach place is asked, and a link is never made: programs are
    /// attached to cgroups by `BPF_PROG_ATTACH` alone here.
    fn link_create(&mut self, a: &Attr, env: &mut dyn Env) -> Result<Outcome, Errno> {
        let prog = self.prog_of(env, a.u32(0))?;
        attach::admit(&attach::Point::Cgroup(a.u32(8)), self.prog_type(prog))?;
        Err(Errno::EOPNOTSUPP)
    }
}

/// The access `BPF_F_RDONLY` and `BPF_F_WRONLY` ask for; both, or any other flag, `EINVAL`.
fn access(flags: u32) -> Result<(bool, bool), Errno> {
    match flags {
        0 => Ok((true, true)),
        F_RDONLY => Ok((true, false)),
        F_WRONLY => Ok((false, true)),
        _ => Err(Errno::EINVAL),
    }
}

/// Reads `len` bytes of the caller's memory.
pub(crate) fn read_buf(env: &mut dyn Env, addr: u64, len: usize) -> Result<Vec<u8>, Errno> {
    let mut v = vec![0; len];
    env.read(addr, &mut v)?;
    Ok(v)
}

/// Reads a NUL-terminated string of at most `max` bytes before its NUL (`E2BIG` past it).
fn read_cstr(env: &mut dyn Env, addr: u64, max: usize) -> Result<Vec<u8>, Errno> {
    let mut out = Vec::new();
    for i in 0..=max as u64 {
        let mut b = [0u8];
        env.read(addr.checked_add(i).ok_or(Errno::EFAULT)?, &mut b)?;
        if b[0] == 0 {
            return Ok(out);
        }
        out.push(b[0]);
    }
    Err(Errno::E2BIG)
}

/// A program's license: at most 127 bytes kept, the rest cut off as Linux cuts it (gk).
fn read_license(env: &mut dyn Env, addr: u64) -> Result<Vec<u8>, Errno> {
    match read_cstr(env, addr, 127) {
        Err(Errno::E2BIG) => {
            let mut v = read_buf(env, addr, 127)?;
            v.truncate(127);
            Ok(v)
        }
        r => r,
    }
}
