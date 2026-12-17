//! Maps: their types, the rules of their creation, and the elements of the types used here.
//!
//! Elements are kept as they are written, in a `BTreeMap`: a map declared with many entries
//! costs its declared size against the limit at creation (as Linux charges a map that
//! allocates its elements then) but holds only what was written. An array's element that is
//! all zero is not kept: it reads as zero, as an element never written does. An LRU hash keeps
//! the order its elements were used in beside them ([`crate::lru`]), an LPM trie its prefixes
//! ([`crate::lpm`]).

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;

use crate::attr::{self, Attr};
use crate::lpm::{self, Prefix, Trie};
use crate::lru::Order;
use crate::{Caller, F_RDONLY, F_WRONLY, ObjId, PAGE};

/// A map's type (`enum bpf_map_type`): those this machine makes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[non_exhaustive]
pub enum MapType {
    /// `BPF_MAP_TYPE_HASH`.
    Hash,
    /// `BPF_MAP_TYPE_ARRAY`.
    Array,
    /// `BPF_MAP_TYPE_PERCPU_HASH`.
    PercpuHash,
    /// `BPF_MAP_TYPE_PERCPU_ARRAY`.
    PercpuArray,
    /// `BPF_MAP_TYPE_LRU_HASH`: a hash that, full, lets go of the element used longest ago.
    LruHash,
    /// `BPF_MAP_TYPE_LPM_TRIE`: prefixes, looked up by the longest that matches.
    LpmTrie,
    /// `BPF_MAP_TYPE_SK_STORAGE`: made and held.
    SkStorage,
    /// `BPF_MAP_TYPE_DEVMAP_HASH`: made and held.
    DevmapHash,
    /// `BPF_MAP_TYPE_RINGBUF`: made, held, mapped and polled; no program writes it here.
    Ringbuf,
    /// `BPF_MAP_TYPE_TASK_STORAGE`: made and held.
    TaskStorage,
}

impl MapType {
    /// Every type made here.
    pub const ALL: [Self; 10] = [
        Self::Hash,
        Self::Array,
        Self::PercpuHash,
        Self::PercpuArray,
        Self::LruHash,
        Self::LpmTrie,
        Self::SkStorage,
        Self::DevmapHash,
        Self::Ringbuf,
        Self::TaskStorage,
    ];

    /// The type of Linux's number.
    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|t| t.code() == code)
    }

    /// Linux's number.
    pub fn code(self) -> u32 {
        match self {
            Self::Hash => 1,
            Self::Array => 2,
            Self::PercpuHash => 5,
            Self::PercpuArray => 6,
            Self::LruHash => 9,
            Self::LpmTrie => 11,
            Self::SkStorage => 24,
            Self::DevmapHash => 25,
            Self::Ringbuf => 27,
            Self::TaskStorage => 29,
        }
    }

    /// Linux's name for it, without `BPF_MAP_TYPE_`, in lower case.
    pub fn name(self) -> &'static str {
        match self {
            Self::Hash => "hash",
            Self::Array => "array",
            Self::PercpuHash => "percpu_hash",
            Self::PercpuArray => "percpu_array",
            Self::LruHash => "lru_hash",
            Self::LpmTrie => "lpm_trie",
            Self::SkStorage => "sk_storage",
            Self::DevmapHash => "devmap_hash",
            Self::Ringbuf => "ringbuf",
            Self::TaskStorage => "task_storage",
        }
    }

    /// Whether its elements can be read and written here.
    pub fn usable(self) -> bool {
        matches!(
            self,
            Self::Hash
                | Self::Array
                | Self::PercpuHash
                | Self::PercpuArray
                | Self::LruHash
                | Self::LpmTrie
        )
    }

    pub(crate) fn is_array(self) -> bool {
        matches!(self, Self::Array | Self::PercpuArray)
    }

    fn percpu(self) -> bool {
        matches!(self, Self::PercpuHash | Self::PercpuArray)
    }

    /// Whether `who` may make one (gk: 6.6's `map_create`). With
    /// `kernel.unprivileged_bpf_disabled` 0, a caller without `bpf_capable` may make arrays,
    /// hashes and ring buffers; the device map needs `CAP_NET_ADMIN`.
    pub(crate) fn allowed(self, who: &Caller) -> bool {
        match self {
            Self::Hash | Self::Array | Self::PercpuHash | Self::PercpuArray | Self::Ringbuf => true,
            Self::DevmapHash => who.net_admin,
            Self::LruHash | Self::LpmTrie | Self::SkStorage | Self::TaskStorage => who.bpf,
        }
    }
}

/// What one kept element costs beside its key and value: its place in the ordered map (a
/// node of the map holds 5 to 11 entries of two vectors, about 100 bytes an entry on a 64-bit
/// host when half full) and the allocator's own header and rounding of the two blocks. A
/// bound of this implementation, so that what the limit counts is what is held.
pub(crate) const ELEM_COST: u64 = 144;
/// A socket storage's key: the socket's cookie.
pub(crate) const STORAGE_KEY: usize = 8;

/// `BPF_F_NO_PREALLOC`.
const NO_PREALLOC: u32 = 1;
/// `BPF_F_NO_COMMON_LRU`.
const NO_COMMON_LRU: u32 = 2;
/// `BPF_F_NUMA_NODE`.
const NUMA_NODE: u32 = 4;
/// `BPF_F_ZERO_SEED`.
const ZERO_SEED: u32 = 64;
/// `BPF_F_RDONLY_PROG`.
pub(crate) const RDONLY_PROG: u32 = 128;
/// `BPF_F_WRONLY_PROG`.
pub(crate) const WRONLY_PROG: u32 = 256;
/// `BPF_F_CLONE`: a socket's storage is cloned with the socket.
const CLONE: u32 = 512;
/// `BPF_F_MMAPABLE`.
pub(crate) const MMAPABLE: u32 = 1024;
/// The access flags every type takes.
const ACCESS: u32 = F_RDONLY | F_WRONLY | RDONLY_PROG | WRONLY_PROG;

/// What an element of an LRU hash costs beside what a hash's costs: its key twice more and two
/// places in ordered maps ([`crate::lru::Order`]), each counted as a kept element is.
const LRU_COST: u64 = 2 * ELEM_COST;
/// What an element of an LPM trie costs beside what a hash's costs: its prefix and its key again
/// in the trie's ordered map, and its place there ([`crate::lpm::Trie`]).
const LPM_COST: u64 = ELEM_COST;

/// `BPF_ANY`, `BPF_NOEXIST`, `BPF_EXIST`.
const NOEXIST: u64 = 1;
const EXIST: u64 = 2;

/// The largest value of a map that is not per CPU (`KMALLOC_MAX_SIZE` of 4 KiB pages, gk).
const VALUE_MAX: u32 = 4 << 20;
/// The largest value per CPU (`PCPU_MIN_UNIT_SIZE`, gk).
const PERCPU_VALUE_MAX: u32 = 32 << 10;
/// The most a hash's key and value may hold together: an element, its own header (gk: 48
/// bytes) and both, below `KMALLOC_MAX_SIZE` (4 MiB). As Linux 6.12 answers, for a hash, a hash
/// allocated as it is written and an LRU hash alike.
const HASH_KV_MAX: u64 = (4 << 20) - 49;
/// The largest value of an LPM trie (`EINVAL` past it): 4 MiB less 256 bytes of data and its
/// node's header of 40 (gk on the parts; the sum as Linux 6.12 answers).
const LPM_VALUE_MAX: u32 = (4 << 20) - 256 - 40;
/// The largest value of socket and task storage (gk: below a page, less its header).
const STORAGE_VALUE_MAX: u32 = 4096 - 64;

/// A `BPF_MAP_CREATE`'s fields.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Create {
    pub(crate) ty: u32,
    pub(crate) key_size: u32,
    pub(crate) value_size: u32,
    pub(crate) max_entries: u32,
    pub(crate) flags: u32,
    pub(crate) inner_fd: u32,
    pub(crate) numa_node: u32,
    pub(crate) name: Vec<u8>,
    pub(crate) ifindex: u32,
    pub(crate) btf_fd: u32,
    pub(crate) btf_key: u32,
    pub(crate) btf_value: u32,
    pub(crate) btf_vmlinux_value: u32,
    pub(crate) extra: u64,
}

impl Create {
    pub(crate) fn from_attr(a: &Attr) -> Result<Self, Errno> {
        Ok(Self {
            ty: a.u32(0),
            key_size: a.u32(4),
            value_size: a.u32(8),
            max_entries: a.u32(12),
            flags: a.u32(16),
            inner_fd: a.u32(20),
            numa_node: a.u32(24),
            name: attr::name(a.bytes(28, 16))?,
            ifindex: a.u32(44),
            btf_fd: a.u32(48),
            btf_key: a.u32(52),
            btf_value: a.u32(56),
            btf_vmlinux_value: a.u32(60),
            extra: a.u64(64),
        })
    }
}

/// One map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Map {
    pub(crate) ty: MapType,
    pub(crate) key_size: u32,
    pub(crate) value_size: u32,
    pub(crate) max_entries: u32,
    pub(crate) flags: u32,
    pub(crate) name: Vec<u8>,
    pub(crate) btf: Option<ObjId>,
    pub(crate) btf_key: u32,
    pub(crate) btf_value: u32,
    pub(crate) frozen: bool,
    /// Possible CPUs, for a per-CPU map's values.
    pub(crate) cpus: u32,
    /// The elements it holds as one CPU writes them: `max_entries`, or for an LRU hash with lists
    /// of its own for each CPU, one list's share. Every call here is taken as one CPU's.
    room: u32,
    /// Elements written: key to the value as the system calls see it (a per-CPU map's values
    /// for every CPU, each in a slot of eight-byte multiples).
    pub(crate) elems: BTreeMap<Vec<u8>, Vec<u8>>,
    /// What its type keeps beside its elements.
    index: Index,
}

/// What a map keeps beside its elements, by its type.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Index {
    /// Nothing.
    None,
    /// An LRU hash's order of use.
    Lru(Order),
    /// An LPM trie's prefixes.
    Lpm(Trie),
}

fn round8(n: u32) -> u64 {
    u64::from(n).div_ceil(8) * 8
}

impl Map {
    /// A map of `req`'s fields, checked as Linux checks them for its type (gk: the rules of
    /// 6.6's `map_alloc_check` of each type, as general knowledge has them). `EINVAL` for
    /// fields the type does not take, `E2BIG` for sizes past its bounds.
    pub(crate) fn create(
        ty: MapType,
        req: &Create,
        btf: Option<ObjId>,
        cpus: u32,
    ) -> Result<Self, Errno> {
        if req.inner_fd != 0
            || req.ifindex != 0
            || req.btf_vmlinux_value != 0
            || req.extra != 0
            || (req.flags & NUMA_NODE == 0 && req.numa_node != 0)
            || req.flags & (F_RDONLY | F_WRONLY) == F_RDONLY | F_WRONLY
            || req.flags & (RDONLY_PROG | WRONLY_PROG) == RDONLY_PROG | WRONLY_PROG
        {
            return Err(Errno::EINVAL);
        }
        let (k, v, n, f) = (req.key_size, req.value_size, req.max_entries, req.flags);
        let flags_ok = |allowed: u32| f & !allowed == 0;
        // An LRU hash is always allocated in full (`ENOTSUPP`, as Linux 6.12 answers).
        if ty == MapType::LruHash && f & NO_PREALLOC != 0 {
            return Err(Errno::ENOTSUPP);
        }
        let ok = match ty {
            MapType::Array | MapType::PercpuArray => {
                let mmap = if ty == MapType::Array { MMAPABLE } else { 0 };
                k == 4 && v > 0 && n > 0 && flags_ok(NUMA_NODE | ACCESS | mmap)
            }
            MapType::Hash | MapType::PercpuHash => {
                k > 0 && v > 0 && n > 0 && flags_ok(NO_PREALLOC | NUMA_NODE | ZERO_SEED | ACCESS)
            }
            MapType::LruHash => {
                k > 0 && v > 0 && n > 0 && flags_ok(NO_COMMON_LRU | NUMA_NODE | ZERO_SEED | ACCESS)
            }
            MapType::LpmTrie => {
                (5..=4 + 256).contains(&k)
                    && (1..=LPM_VALUE_MAX).contains(&v)
                    && n > 0
                    && f & NO_PREALLOC != 0
                    && flags_ok(NO_PREALLOC | NUMA_NODE | ACCESS)
            }
            MapType::SkStorage | MapType::TaskStorage => {
                k == 4
                    && v > 0
                    && n == 0
                    && f & NO_PREALLOC != 0
                    && flags_ok(NO_PREALLOC | CLONE)
                    && req.btf_key != 0
                    && req.btf_value != 0
            }
            MapType::DevmapHash => {
                k == 4 && (v == 4 || v == 8) && n > 0 && flags_ok(NUMA_NODE | ACCESS)
            }
            MapType::Ringbuf => {
                k == 0
                    && v == 0
                    && u64::from(n) >= PAGE
                    && n.is_power_of_two()
                    && flags_ok(NUMA_NODE)
            }
        };
        if !ok {
            return Err(Errno::EINVAL);
        }
        let too_big = match ty {
            MapType::Hash | MapType::LruHash => u64::from(k) + u64::from(v) > HASH_KV_MAX,
            // An element holds a pointer to its values (gk: 8 bytes).
            MapType::PercpuHash => u64::from(k) + 8 > HASH_KV_MAX || v > PERCPU_VALUE_MAX,
            MapType::Array => v > VALUE_MAX,
            MapType::PercpuArray => v > PERCPU_VALUE_MAX,
            MapType::SkStorage | MapType::TaskStorage => v > STORAGE_VALUE_MAX,
            MapType::LpmTrie => false,
            MapType::DevmapHash | MapType::Ringbuf => false,
        };
        if too_big {
            return Err(Errno::E2BIG);
        }
        // Lists of its own for each CPU: as many elements on each, as Linux 6.12 rounds them; the
        // count rounded down where up would not fit (gk).
        let lists = if ty == MapType::LruHash && f & NO_COMMON_LRU != 0 {
            cpus.max(1)
        } else {
            1
        };
        let n = if lists > 1 {
            n.checked_next_multiple_of(lists)
                .unwrap_or(n - n % lists)
                .max(lists)
        } else {
            n
        };
        Ok(Self {
            ty,
            key_size: k,
            value_size: v,
            max_entries: n,
            flags: f,
            name: req.name.clone(),
            btf,
            btf_key: req.btf_key,
            btf_value: req.btf_value,
            frozen: false,
            cpus: if ty.percpu() { cpus } else { 1 },
            room: n / lists,
            elems: BTreeMap::new(),
            index: match ty {
                MapType::LruHash => Index::Lru(Order::default()),
                MapType::LpmTrie => Index::Lpm(Trie::default()),
                _ => Index::None,
            },
        })
    }

    /// What it is charged at creation: its elements at their most, each as it is held here
    /// (its key, its value in a slot of 8 bytes for each CPU, and [`ELEM_COST`]) for the types
    /// whose elements are kept, as declared (key and value) for the others, a ring buffer its
    /// size.
    pub(crate) fn declared_bytes(&self) -> u64 {
        let n = u64::from(self.max_entries);
        let value = round8(self.value_size).saturating_mul(u64::from(self.cpus));
        let key = round8(self.key_size);
        let per = match self.ty {
            MapType::Ringbuf => return n.saturating_add(256),
            MapType::LruHash => ELEM_COST + LRU_COST + 3 * key + value,
            MapType::LpmTrie => ELEM_COST + LPM_COST + 3 * key + value,
            t if t.usable() => ELEM_COST + key + value,
            _ => key + value,
        };
        n.saturating_mul(per).saturating_add(256)
    }

    /// The size of the keys it holds: a socket storage's are its sockets' cookies (8 bytes),
    /// not the descriptors its system calls would name them by.
    pub(crate) fn held_key_size(&self) -> usize {
        if self.ty == MapType::SkStorage {
            STORAGE_KEY
        } else {
            self.key_size as usize
        }
    }

    /// What a socket storage's elements are charged, each as it is held (made by programs, so
    /// not declared at creation).
    pub(crate) fn storage_bytes(&self) -> u64 {
        if self.ty != MapType::SkStorage {
            return 0;
        }
        self.elems.len() as u64 * self.storage_elem_bytes()
    }

    /// One socket storage element's charge.
    pub(crate) fn storage_elem_bytes(&self) -> u64 {
        ELEM_COST + STORAGE_KEY as u64 + round8(self.value_size)
    }

    /// A value as the system calls carry it.
    pub(crate) fn user_value_size(&self) -> usize {
        if self.ty.percpu() {
            (round8(self.value_size) * u64::from(self.cpus)) as usize
        } else {
            self.value_size as usize
        }
    }

    /// Whether a program may take the address of its value (`BPF_PSEUDO_MAP_VALUE`): an array
    /// of one element (gk: `map_direct_value_addr`).
    pub(crate) fn direct_value(&self) -> bool {
        self.ty == MapType::Array && self.max_entries == 1
    }

    /// The refusal of an element call on a map of a type whose elements are not used here.
    fn usable(&self) -> Result<(), Errno> {
        match self.ty {
            t if t.usable() => Ok(()),
            // gk: a ring buffer's element calls are not supported by Linux either.
            MapType::Ringbuf => Err(Errno::EINVAL),
            _ => Err(Errno::EOPNOTSUPP),
        }
    }

    /// An array's index of `key`, if it is below `max_entries`.
    fn slot(&self, key: &[u8]) -> Option<u32> {
        let b: [u8; 4] = key.try_into().ok()?;
        Some(u32::from_le_bytes(b)).filter(|&i| i < self.max_entries)
    }

    /// The largest `prefixlen` of an LPM trie: every bit of its keys' data.
    fn max_prefixlen(&self) -> u32 {
        self.key_size.saturating_sub(4).saturating_mul(8)
    }

    /// `BPF_MAP_LOOKUP_ELEM`: no flags are taken (`BPF_F_LOCK` needs a lock this machine does
    /// not keep). An LPM trie answers the value of the longest prefix that matches the key's
    /// first `prefixlen` bits.
    pub(crate) fn lookup(&self, key: &[u8], flags: u64) -> Result<Vec<u8>, Errno> {
        self.usable()?;
        if flags != 0 {
            return Err(Errno::EINVAL);
        }
        if self.ty.is_array() {
            self.slot(key).ok_or(Errno::ENOENT)?;
            return Ok(self
                .elems
                .get(key)
                .cloned()
                .unwrap_or_else(|| vec![0; self.user_value_size()]));
        }
        if let Index::Lpm(trie) = &self.index {
            // gk: a `prefixlen` past the largest matches nothing.
            let (len, data) = lpm::split(key).ok_or(Errno::EINVAL)?;
            let found = (len <= self.max_prefixlen())
                .then(|| trie.longest(data, len))
                .flatten();
            return found
                .and_then(|k| self.elems.get(k))
                .cloned()
                .ok_or(Errno::ENOENT);
        }
        self.elems.get(key).cloned().ok_or(Errno::ENOENT)
    }

    /// A program's lookup (`bpf_map_lookup_elem`): the key of the element `key` finds, as held
    /// (an LPM trie's longest prefix that matches; an array's index in range, held or not), or
    /// `None`. A program's lookup is a use of an LRU hash's element, as Linux counts one (gk);
    /// a system call's is not.
    pub(crate) fn find(&mut self, key: &[u8]) -> Option<Vec<u8>> {
        if !self.ty.usable() || key.len() != self.key_size as usize {
            return None;
        }
        if self.ty.is_array() {
            return self.slot(key).map(|_| key.to_vec());
        }
        let found = match &self.index {
            Index::Lpm(trie) => {
                let (len, data) = lpm::split(key)?;
                (len <= self.max_prefixlen())
                    .then(|| trie.longest(data, len))
                    .flatten()
                    .cloned()
            }
            _ => self.elems.contains_key(key).then(|| key.to_vec()),
        }?;
        if let Index::Lru(order) = &mut self.index {
            order.touch(&found);
        }
        Some(found)
    }

    /// A per-CPU value with each CPU's slot cut to the value and padded with zeros.
    fn normal(&self, value: &[u8]) -> Vec<u8> {
        if !self.ty.percpu() {
            return value.to_vec();
        }
        let slot = round8(self.value_size) as usize;
        let mut v = value.to_vec();
        for chunk in v.chunks_mut(slot) {
            if let Some(pad) = chunk.get_mut(self.value_size as usize..) {
                pad.fill(0);
            }
        }
        v
    }

    /// `BPF_MAP_UPDATE_ELEM` with `BPF_ANY`, `BPF_NOEXIST` or `BPF_EXIST`. A hash that is full
    /// refuses a new key (`E2BIG`), an LPM trie too (`ENOSPC`, gk); an LRU hash lets go of the
    /// element used longest ago. An LPM trie's element is its prefix: a key of the same prefix
    /// replaces it, bits past the prefix and all.
    pub(crate) fn update(&mut self, key: &[u8], value: &[u8], flags: u64) -> Result<(), Errno> {
        self.usable()?;
        if flags > EXIST {
            return Err(Errno::EINVAL);
        }
        let value = self.normal(value);
        if self.ty.is_array() {
            self.slot(key).ok_or(Errno::E2BIG)?;
            if flags == NOEXIST {
                return Err(Errno::EEXIST);
            }
            if value.iter().all(|&b| b == 0) {
                self.elems.remove(key);
            } else {
                self.elems.insert(key.to_vec(), value);
            }
            return Ok(());
        }
        let full = self.elems.len() >= self.room as usize;
        match &mut self.index {
            Index::Lpm(trie) => {
                let p = Prefix::of(key).ok_or(Errno::EINVAL)?;
                let exists = trie.get(&p).is_some();
                Self::may_write(exists, flags)?;
                if !exists && full {
                    return Err(Errno::ENOSPC);
                }
                if let Some(old) = trie.insert(p, key.to_vec()) {
                    self.elems.remove(&old);
                }
            }
            Index::Lru(order) => {
                let exists = self.elems.contains_key(key);
                Self::may_write(exists, flags)?;
                if !exists
                    && full
                    && let Some(oldest) = order.oldest().cloned()
                {
                    order.remove(&oldest);
                    self.elems.remove(&oldest);
                }
                order.touch(key);
            }
            _ => {
                let exists = self.elems.contains_key(key);
                Self::may_write(exists, flags)?;
                if !exists && full {
                    return Err(Errno::E2BIG);
                }
            }
        }
        self.elems.insert(key.to_vec(), value);
        Ok(())
    }

    /// Whether `flags` let an element be written that does or does not exist.
    fn may_write(exists: bool, flags: u64) -> Result<(), Errno> {
        match flags {
            NOEXIST if exists => Err(Errno::EEXIST),
            EXIST if !exists => Err(Errno::ENOENT),
            _ => Ok(()),
        }
    }

    /// `BPF_MAP_DELETE_ELEM`: an array's elements cannot be deleted (`EINVAL`); an LPM trie's
    /// key names its prefix exactly, not a match.
    pub(crate) fn delete(&mut self, key: &[u8]) -> Result<(), Errno> {
        self.usable()?;
        if self.ty.is_array() {
            return Err(Errno::EINVAL);
        }
        let key = if let Index::Lpm(trie) = &mut self.index {
            let p = Prefix::of(key).ok_or(Errno::EINVAL)?;
            trie.remove(&p).ok_or(Errno::ENOENT)?
        } else {
            key.to_vec()
        };
        if let Index::Lru(order) = &mut self.index {
            order.remove(&key);
        }
        self.elems.remove(&key).map(|_| ()).ok_or(Errno::ENOENT)
    }

    /// `BPF_MAP_GET_NEXT_KEY`: the key after `key`, or the first if `key` is none or not in
    /// the map. A hash's keys (an LRU hash's too) come in the order of their bytes, not of a
    /// hash as in Linux; an LPM trie's in the order of [`Prefix`], each as it was last written.
    pub(crate) fn next_key(&self, key: Option<&[u8]>) -> Result<Vec<u8>, Errno> {
        self.usable()?;
        if self.ty.is_array() {
            let next = match key.and_then(|k| self.slot(k)) {
                None => 0,
                Some(i) => i.checked_add(1).ok_or(Errno::ENOENT)?,
            };
            if next >= self.max_entries {
                return Err(Errno::ENOENT);
            }
            return Ok(next.to_le_bytes().to_vec());
        }
        if let Index::Lpm(trie) = &self.index {
            // gk: a key past the largest `prefixlen` is one not in the trie.
            let p = key.and_then(Prefix::of);
            return trie.after(p.as_ref()).cloned().ok_or(Errno::ENOENT);
        }
        let after = match key {
            Some(k) if self.elems.contains_key(k) => {
                use core::ops::Bound::{Excluded, Unbounded};
                self.elems.range::<[u8], _>((Excluded(k), Unbounded)).next()
            }
            _ => self.elems.iter().next(),
        };
        after.map(|(k, _)| k.clone()).ok_or(Errno::ENOENT)
    }

    /// The elements in the order a checkpoint keeps them: an LRU hash's from the least recently
    /// used, every other map's in the order of their keys' bytes.
    pub(crate) fn in_order(&self) -> Vec<(&Vec<u8>, &Vec<u8>)> {
        match &self.index {
            Index::Lru(order) => order
                .keys()
                .filter_map(|k| self.elems.get_key_value(k))
                .collect(),
            _ => self.elems.iter().collect(),
        }
    }

    /// Takes `elems` read back from a checkpoint, in the order [`Map::in_order`] gives them, as
    /// written to an empty map. `false` if they are not what this map could hold: more than it
    /// holds, a key or a value of another size, a key twice (for an LPM trie, a prefix twice or
    /// past the largest), a per-CPU value with bytes in its padding, an array's element out of
    /// range or all zero.
    pub(crate) fn restore(&mut self, elems: Vec<(Vec<u8>, Vec<u8>)>) -> bool {
        if self.ty == MapType::SkStorage {
            let fits = elems.iter().all(|(k, v)| {
                k.len() == STORAGE_KEY
                    && v.len() == self.value_size as usize
                    && !self.elems.contains_key(k)
            });
            for (k, v) in elems {
                if !fits || self.elems.insert(k, v).is_some() {
                    return false;
                }
            }
            return true;
        }
        if !self.ty.usable() && !elems.is_empty() || elems.len() > self.room as usize {
            return false;
        }
        for (k, v) in elems {
            let fits = k.len() == self.key_size as usize
                && v.len() == self.user_value_size()
                && v == self.normal(&v)
                && (!self.ty.is_array() || (self.slot(&k).is_some() && v.iter().any(|&b| b != 0)));
            if !fits || self.elems.contains_key(&k) {
                return false;
            }
            match &mut self.index {
                Index::Lru(order) => order.touch(&k),
                Index::Lpm(trie) => {
                    let Some(p) = Prefix::of(&k) else {
                        return false;
                    };
                    if trie.insert(p, k.clone()).is_some() {
                        return false;
                    }
                }
                Index::None => {}
            }
            self.elems.insert(k, v);
        }
        true
    }
}
