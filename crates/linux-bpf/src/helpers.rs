//! The helpers a program may call here, by their uapi numbers, each argument checked as it is
//! used: a map must be a map of a type the helper takes, a pointer must reach as many bytes as
//! the helper reads, a socket must be the one the context names. Written from the uapi
//! `linux/bpf.h` comments that describe each helper and the kernel's `Documentation/bpf/`
//! (`ringbuf.rst`, `map_sk_storage.rst`, `prog_cgroup_sockopt.rst`); gk where they are silent.

use alloc::vec;
use alloc::vec::Vec;

use wasmshim_linux_abi::Errno;

use crate::ctx::Context;
use crate::map::MapType;
use crate::ring::{CONSUMER_POS, PRODUCER_POS};
use crate::vm::{Machine, Record, Region, Val, search_cost};
use crate::{ObjId, map};

/// The helpers this machine has, in order: what a program may call.
pub const HELPERS: [i32; 19] = [
    1, 2, 3, 5, 8, 14, 15, 46, 107, 108, 122, 125, 130, 131, 132, 133, 134, 186, 187,
];

/// The one network namespace's cookie (gk: the first namespace's is 1).
const NETNS_COOKIE: u64 = 1;
/// `BPF_SK_STORAGE_GET_F_CREATE`.
const F_CREATE: u64 = 1;
/// The ring buffer's record header (`BPF_RINGBUF_HDR_SZ`) and its bits.
const HDR: u64 = 8;
const BUSY: u32 = 1 << 31;
const DISCARD: u32 = 1 << 30;
/// `BPF_RB_NO_WAKEUP`, `BPF_RB_FORCE_WAKEUP`.
const NO_WAKEUP: u64 = 1;
const FORCE_WAKEUP: u64 = 2;

type Step<T> = Result<T, &'static str>;

/// A negative errno as a helper returns it.
fn err(e: Errno) -> Val {
    Val::Num((-i64::from(e.0)) as u64)
}

impl Machine<'_> {
    fn num(&self, r: u8) -> Step<u64> {
        match self.reg(r)? {
            Val::Num(n) => Ok(n),
            _ => Err("a helper given a pointer where it takes a number"),
        }
    }

    /// Calls helper `id` with `r1` to `r5`; its answer.
    pub(crate) fn helper(&mut self, id: i64) -> Step<Val> {
        match id {
            1 => self.map_lookup(),
            2 => self.map_update(),
            3 => self.map_delete(),
            // `bpf_ktime_get_ns` and `bpf_ktime_get_boot_ns`: one clock here.
            5 | 125 => Ok(Val::Num(self.task.now_ns)),
            // `bpf_get_smp_processor_id`: one CPU.
            8 => Ok(Val::Num(0)),
            14 => Ok(Val::Num(
                u64::from(self.task.tgid) << 32 | u64::from(self.task.pid),
            )),
            15 => Ok(Val::Num(
                u64::from(self.task.gid) << 32 | u64::from(self.task.uid),
            )),
            46 => self.socket_cookie(),
            107 => self.sk_storage_get(),
            108 => self.sk_storage_delete(),
            122 => self.netns_cookie(),
            130 => self.ringbuf_output(),
            131 => self.ringbuf_reserve(),
            132 => self.ringbuf_close(false),
            133 => self.ringbuf_close(true),
            134 => self.ringbuf_query(),
            186 => Ok(Val::Num(i64::from(self.get_retval()) as u64)),
            187 => {
                let v = self.num(1)?;
                self.set_retval(v as u32 as i32);
                Ok(Val::Num(0))
            }
            _ => Err("a helper this machine does not have"),
        }
    }

    /// A key for `map` read through `r`, and the search for it in the map charged.
    fn key_arg(&mut self, map: ObjId, r: u8) -> Step<Vec<u8>> {
        let m = self.bpf.map(map).ok_or("a map that is gone")?;
        let (size, n) = (m.key_size, m.elems.len());
        self.spend(search_cost(size as usize, n))?;
        self.bytes_arg(r, u64::from(size))
    }

    fn element_map(&self, r: u8) -> Step<ObjId> {
        let (map, ty) = self.map_arg(r)?;
        if !ty.usable() {
            return Err("an element helper on a map whose elements are not used here");
        }
        Ok(map)
    }

    fn map_lookup(&mut self) -> Step<Val> {
        let map = self.element_map(1)?;
        let key = self.key_arg(map, 2)?;
        let found = self.bpf.map_mut(map).and_then(|m| m.find(&key));
        match found {
            Some(k) => Ok(Val::Ptr(Region::Elem(self.elem(map, k)?), 0)),
            None => Ok(Val::Num(0)),
        }
    }

    fn map_update(&mut self) -> Step<Val> {
        let map = self.element_map(1)?;
        let key = self.key_arg(map, 2)?;
        let m = self.bpf.map(map).ok_or("a map that is gone")?;
        let (size, full) = (u64::from(m.value_size), m.user_value_size());
        if m.flags & map::RDONLY_PROG != 0 {
            return Err("a write to a map its programs may only read");
        }
        let value = self.bytes_arg(3, size)?;
        let flags = self.num(4)?;
        // The whole value made, and the key and value copied in.
        self.spend((2 * full as u64 + key.len() as u64) / 8)?;
        // A per-CPU value is this CPU's slot (the first) of the whole; the others are kept.
        let m = self.bpf.map_mut(map).ok_or("a map that is gone")?;
        let mut whole = match m.elems.get(&key) {
            Some(v) if full > value.len() && v.len() == full => v.clone(),
            _ => vec![0u8; full],
        };
        if let Some(slot) = whole.get_mut(..value.len()) {
            slot.copy_from_slice(&value);
        }
        Ok(match m.update(&key, &whole, flags) {
            Ok(()) => Val::Num(0),
            Err(e) => err(e),
        })
    }

    fn map_delete(&mut self) -> Step<Val> {
        let map = self.element_map(1)?;
        let key = self.key_arg(map, 2)?;
        let m = self.bpf.map_mut(map).ok_or("a map that is gone")?;
        if m.flags & map::RDONLY_PROG != 0 {
            return Err("a write to a map its programs may only read");
        }
        Ok(match m.delete(&key) {
            Ok(()) => Val::Num(0),
            Err(e) => err(e),
        })
    }

    /// The socket a helper's argument names: the context of a socket program, or a pointer to
    /// the socket the context names.
    fn sock_arg(&self, r: u8) -> Step<u64> {
        match (self.reg(r)?, &self.ctx) {
            (Val::Ptr(Region::Ctx, 0), Context::Sock(s)) => Ok(s.cookie),
            (Val::Ptr(Region::Sock, 0), c) => Ok(c.sock().cookie),
            _ => Err("a helper given what is not a socket"),
        }
    }

    fn socket_cookie(&self) -> Step<Val> {
        match (self.reg(1)?, &self.ctx) {
            (Val::Ptr(Region::Ctx, 0), Context::Sock(s)) => Ok(Val::Num(s.cookie)),
            (Val::Ptr(Region::Ctx, 0), Context::SockAddr(a)) => Ok(Val::Num(a.sock.cookie)),
            _ => Err("bpf_get_socket_cookie given what is not its context"),
        }
    }

    fn netns_cookie(&self) -> Step<Val> {
        match self.reg(1)? {
            Val::Num(0) | Val::Ptr(Region::Ctx, 0) => Ok(Val::Num(NETNS_COOKIE)),
            _ => Err("bpf_get_netns_cookie given what is not its context"),
        }
    }

    fn storage_map(&self) -> Step<ObjId> {
        match self.map_arg(1)? {
            (map, MapType::SkStorage) => Ok(map),
            _ => Err("a socket storage helper given another map"),
        }
    }

    fn sk_storage_get(&mut self) -> Step<Val> {
        let map = self.storage_map()?;
        let cookie = self.sock_arg(2)?;
        let flags = self.num(4)?;
        if flags & !F_CREATE != 0 {
            return Ok(Val::Num(0));
        }
        let key = cookie.to_le_bytes().to_vec();
        let n = self.bpf.map(map).ok_or("a map that is gone")?.elems.len();
        self.spend(search_cost(key.len(), n))?;
        let held = self
            .bpf
            .map(map)
            .ok_or("a map that is gone")?
            .elems
            .contains_key(&key);
        if !held {
            if flags & F_CREATE == 0 {
                return Ok(Val::Num(0));
            }
            let size = u64::from(self.bpf.map(map).ok_or("a map that is gone")?.value_size);
            self.spend(size / 8)?;
            let init = match self.reg(3)? {
                Val::Num(0) => vec![0u8; size as usize],
                _ => self.bytes_arg(3, size)?,
            };
            if !self.bpf.storage_insert(map, key.clone(), init) {
                return Ok(Val::Num(0));
            }
        }
        Ok(Val::Ptr(Region::Elem(self.elem(map, key)?), 0))
    }

    fn sk_storage_delete(&mut self) -> Step<Val> {
        let map = self.storage_map()?;
        let cookie = self.sock_arg(2)?;
        let n = self.bpf.map(map).ok_or("a map that is gone")?.elems.len();
        self.spend(search_cost(8, n))?;
        Ok(if self.bpf.storage_remove(map, &cookie.to_le_bytes()) {
            Val::Num(0)
        } else {
            err(Errno::ENOENT)
        })
    }

    fn ring_map(&self) -> Step<(ObjId, u64)> {
        match self.map_arg(1)? {
            (map, MapType::Ringbuf) => Ok((
                map,
                u64::from(self.bpf.map(map).ok_or("a map that is gone")?.max_entries),
            )),
            _ => Err("a ring buffer helper given another map"),
        }
    }

    /// A position word of `ring`'s memory, as anyone with a mapping may have written it.
    fn position(&mut self, ring: ObjId, at: u64) -> Step<u64> {
        let mut b = [0u8; 8];
        if !self.env.ring_read(ring, at, &mut b) {
            return Err("a ring buffer's memory out of reach");
        }
        Ok(u64::from_le_bytes(b))
    }

    /// Reserves a record of `len` bytes in `ring` of `size` bytes of data: its number, or
    /// `None` if it does not fit: `len` past the data less the header, or the producer's position
    /// after it as far as the data's size or more past the consumer's (gk: Linux keeps the two
    /// less than its size apart). The positions are untrusted (a consumer writes its own, a
    /// checkpoint gives both), and only subtracted and compared.
    fn reserve(&mut self, ring: ObjId, size: u64, len: u64) -> Step<Option<u32>> {
        let total = match len.checked_add(HDR + 7) {
            Some(t) => t & !7,
            None => return Ok(None),
        };
        if total > size {
            return Ok(None);
        }
        let cons = self.position(ring, CONSUMER_POS)?;
        let prod = self.position(ring, PRODUCER_POS)?;
        let next = prod.wrapping_add(total);
        if next.wrapping_sub(cons) >= size {
            return Ok(None);
        }
        if self.records.len() >= 4096 {
            return Err("more records reserved than a run may hold");
        }
        // The header: the length with the busy bit, then the record's page in the memory (gk:
        // Linux keeps a page offset of its own there, which no reader reads).
        let page = ((crate::ring::DATA + (prod & (size - 1))) / crate::PAGE) as u32;
        let mut h = [0u8; 8];
        h[..4].copy_from_slice(&((len as u32) | BUSY).to_le_bytes());
        h[4..].copy_from_slice(&page.to_le_bytes());
        self.ring_write(ring, prod, &h)?;
        if !self.env.ring_write(ring, PRODUCER_POS, &next.to_le_bytes()) {
            return Err("a ring buffer's memory out of reach");
        }
        self.records.push(Record {
            ring,
            pos: prod,
            len,
            open: true,
        });
        Ok(Some((self.records.len() - 1) as u32))
    }

    fn ringbuf_reserve(&mut self) -> Step<Val> {
        let (ring, size) = self.ring_map()?;
        let len = self.num(2)?;
        if self.num(3)? != 0 || len > u64::from(u32::MAX >> 2) {
            return Ok(Val::Num(0));
        }
        Ok(match self.reserve(ring, size, len)? {
            Some(i) => Val::Ptr(Region::Record(i), 0),
            None => Val::Num(0),
        })
    }

    /// Submits (or discards) record `i`, and wakes its ring's readers as `flags` say: always,
    /// never, or (0) when the consumer had read up to it.
    pub(crate) fn close_record(&mut self, i: u32, discard: bool) -> Step<()> {
        let r = self.records.get(i as usize).ok_or("no such record")?;
        if !r.open {
            return Err("a record submitted or discarded twice");
        }
        let (ring, pos) = (r.ring, r.pos);
        let mut h = [0u8; 4];
        self.ring_read(ring, pos, &mut h)?;
        let mut w = u32::from_le_bytes(h) & !BUSY;
        if discard {
            w |= DISCARD;
        }
        self.ring_write(ring, pos, &w.to_le_bytes())?;
        if let Some(r) = self.records.get_mut(i as usize) {
            r.open = false;
        }
        Ok(())
    }

    fn wake_for(&mut self, ring: ObjId, pos: u64, flags: u64) -> Step<()> {
        let wake = if flags & FORCE_WAKEUP != 0 {
            true
        } else if flags & NO_WAKEUP != 0 {
            false
        } else {
            self.position(ring, CONSUMER_POS)? == pos
        };
        if wake && !self.wake.contains(&ring) {
            self.wake.push(ring);
        }
        Ok(())
    }

    fn ringbuf_close(&mut self, discard: bool) -> Step<Val> {
        let Val::Ptr(Region::Record(i), 0) = self.reg(1)? else {
            return Err("a ring buffer record helper given what is not a record");
        };
        let flags = self.num(2)?;
        self.close_record(i, discard)?;
        let r = self.records.get(i as usize).ok_or("no such record")?;
        let (ring, pos) = (r.ring, r.pos);
        self.wake_for(ring, pos, flags)?;
        Ok(Val::Num(0))
    }

    fn ringbuf_output(&mut self) -> Step<Val> {
        let (ring, size) = self.ring_map()?;
        let len = self.num(3)?;
        let flags = self.num(4)?;
        if len > size {
            return Ok(err(Errno::EAGAIN));
        }
        let data = self.bytes_arg(2, len)?;
        let Some(i) = self.reserve(ring, size, len)? else {
            return Ok(err(Errno::EAGAIN));
        };
        let pos = self.records.get(i as usize).map_or(0, |r| r.pos);
        self.spend(len / 8)?;
        self.ring_write(ring, pos.wrapping_add(HDR), &data)?;
        self.close_record(i, false)?;
        self.wake_for(ring, pos, flags)?;
        Ok(Val::Num(0))
    }

    fn ringbuf_query(&mut self) -> Step<Val> {
        let (ring, size) = self.ring_map()?;
        let flags = self.num(2)?;
        let cons = self.position(ring, CONSUMER_POS)?;
        let prod = self.position(ring, PRODUCER_POS)?;
        Ok(Val::Num(match flags {
            0 => prod.wrapping_sub(cons),
            1 => size,
            2 => cons,
            3 => prod,
            _ => 0,
        }))
    }
}
