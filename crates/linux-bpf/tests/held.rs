//! What the limit counts is what is held: maps of the smallest elements filled to the limit
//! hold, by the allocator's count of the bytes asked for, no more than they were charged, and
//! not much less.
//!
//! The one test of the crate that counts allocations: a global allocator over the system's
//! that keeps the bytes in use, which needs `unsafe` to pass its calls on.

#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};

use wasmshim_linux_abi::Errno;
use wasmshim_linux_bpf::{Bpf, Caller, Env, Handle, Limits, ObjId, Outcome, cmd};

struct Counting;

static IN_USE: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is passed on to the system's allocator unchanged; only a count is kept
// beside it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        IN_USE.fetch_add(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller's contract is the system allocator's.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new: usize) -> *mut u8 {
        IN_USE.fetch_add(new, Ordering::Relaxed);
        IN_USE.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: as above.
        unsafe { System.realloc(ptr, layout, new) }
    }
}

#[global_allocator]
static ALLOC: Counting = Counting;

const BASE: u64 = 0x1000;

/// A caller of 64 KiB of memory and a table of descriptors.
struct Mem {
    mem: Vec<u8>,
    fds: BTreeMap<u32, ObjId>,
}

impl Mem {
    fn at(&mut self, addr: u64, len: usize) -> Result<&mut [u8], Errno> {
        let start = addr.checked_sub(BASE).ok_or(Errno::EFAULT)? as usize;
        self.mem
            .get_mut(start..start.checked_add(len).ok_or(Errno::EFAULT)?)
            .ok_or(Errno::EFAULT)
    }
}

impl Env for Mem {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        buf.copy_from_slice(self.at(addr, buf.len())?);
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        self.at(addr, data.len())?.copy_from_slice(data);
        Ok(())
    }

    fn read_path(&mut self, _: u64) -> Result<Vec<u8>, Errno> {
        Err(Errno::EFAULT)
    }

    fn cgroup(&mut self, _: u32) -> Result<Vec<u64>, Errno> {
        Err(Errno::EBADF)
    }

    fn object(&mut self, fd: u32) -> Result<Handle, Errno> {
        let obj = *self.fds.get(&fd).ok_or(Errno::EBADF)?;
        Ok(Handle {
            obj,
            read: true,
            write: true,
        })
    }

    fn caller(&self) -> Caller {
        Caller {
            bpf: true,
            net_admin: true,
            perfmon: true,
            sys_admin: true,
            ..Caller::default()
        }
    }

    fn now(&self) -> u64 {
        0
    }
}

fn call(b: &mut Bpf, m: &mut Mem, cmd: u32, attr: &[u8]) -> Result<Outcome, Errno> {
    m.at(BASE, attr.len()).unwrap().copy_from_slice(attr);
    b.command(cmd, BASE, attr.len() as u32, m)
}

/// Fills a map of `ty` with keys of `key` bytes and values of one byte until it is full, and
/// gives what it was charged and what its elements hold.
fn fill(ty: u32, key: u32) -> (u64, usize) {
    const LIMIT: u64 = 16 << 20;
    let mut b = Bpf::new(Limits { bytes: LIMIT }, 1);
    let mut m = Mem {
        mem: vec![0; 1 << 16],
        fds: BTreeMap::new(),
    };
    // As many elements as the limit lets one map declare.
    let mut max = 1u32 << 20;
    let obj = loop {
        let mut a = [0u8; 72];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&key.to_le_bytes());
        a[8..12].copy_from_slice(&1u32.to_le_bytes());
        a[12..16].copy_from_slice(&max.to_le_bytes());
        match call(&mut b, &mut m, cmd::MAP_CREATE, &a) {
            Ok(Outcome::Fd { obj, .. }) => break obj,
            Err(Errno::ENOMEM) => max -= max / 16,
            other => panic!("{other:?}"),
        }
    };
    assert!(b.used_bytes() > LIMIT / 2);
    m.fds.insert(3, obj);
    let before = IN_USE.load(Ordering::Relaxed);
    for i in 0..max {
        let k = BASE + 256;
        let v = BASE + 512;
        m.write(k, &i.to_le_bytes()[..key as usize]).unwrap();
        m.write(v, &[1]).unwrap();
        let mut a = [0u8; 32];
        a[0..4].copy_from_slice(&3u32.to_le_bytes());
        a[8..16].copy_from_slice(&k.to_le_bytes());
        a[16..24].copy_from_slice(&v.to_le_bytes());
        call(&mut b, &mut m, cmd::MAP_UPDATE_ELEM, &a).unwrap();
    }
    let held = IN_USE.load(Ordering::Relaxed) - before;
    (b.used_bytes(), held)
}

#[test]
fn a_full_map_holds_no_more_than_it_was_charged() {
    // A hash and an array, each of keys of 4 bytes (as small as keys that tell its elements
    // apart can be) and values of one.
    for (ty, key) in [(1, 4), (2, 4)] {
        let (charged, held) = fill(ty, key);
        println!("type {ty}: charged {charged}, held {held}");
        assert!(
            held as u64 <= charged,
            "type {ty}: held {held} > charged {charged}"
        );
        assert!(
            held as u64 >= charged / 4,
            "type {ty}: held {held} far below {charged}"
        );
    }
}
