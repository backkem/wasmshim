//! A restore into an engine reached over the link: the frames a restore gives its address
//! spaces ([`GuestMemory::set_frames`]) go to the engine in bulk, each page once, and every
//! address space given one frame holds one page, shared copy-on-write as a `fork` leaves it (one
//! page in the engine's counts, one frame in its listing, a write through one space copying it);
//! a frame named as a file's clean page is the page the engine holds under that name;
//! a frame of another frontend is refused; the page-table leaves a space holds are listed and
//! made again in another.

#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::any::Any;
use std::rc::Rc;

use common::*;
use wasmshim_cpu::{GuestMemory, MapError, PageView, Perms};

const A: u64 = 0x40_0000;
const P: u64 = 4096;

/// A file's page under its name, `[7, 7, index]`, as a page cache's pages are named.
struct Named([u8; 4096]);

impl wasmshim_cpu::PageSource for Named {
    fn page(&self, _: u64) -> Result<wasmshim_cpu::PageRef, wasmshim_cpu::PageSourceError> {
        Ok(Rc::new(self.0))
    }

    fn key(&self, index: u64) -> Option<[u64; 3]> {
        Some([7, 7, index])
    }
}

/// The frames of each listed data page of `m`, by address.
fn frames(m: &dyn GuestMemory) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    m.for_each_mapped(&mut |addr, _, _, view| {
        if let PageView::Data(_, frame) = view {
            out.push((addr, frame));
        }
    })
    .unwrap();
    out
}

#[test]
fn frames_given_to_two_spaces_are_one_page() {
    let t = Pair::new(Tier::Aot);
    let r = t.remote();
    let (mut one, mut two) = (r.new_memory(), r.new_memory());
    for m in [&mut one, &mut two] {
        m.map(A, 4 * P, Perms::RW).unwrap();
    }
    let before = t.engine_counts().0;
    let shared = r.new_frame(Rc::new([0x11; 4096]), None);
    let own = r.new_frame(Rc::new([0x22; 4096]), None);
    one.set_frames(&[(A, &*shared), (A + P, &*own)]).unwrap();
    two.set_frames(&[(A, &*shared)]).unwrap();
    drop((shared, own));
    assert_eq!(
        t.engine_counts().0 - before,
        2,
        "two pages, one of them in both spaces"
    );
    let (f1, f2) = (frames(&one), frames(&two));
    assert_eq!(f1.len(), 2);
    assert_eq!(f2, [f1[0]], "one frame for the page both hold");
    assert_ne!(f1[0].1, f1[1].1);
    // A write through one space copies the page; the other keeps it.
    two.write(A + 8, &[0x33]).unwrap();
    let (mut a, mut b) = ([0; 9], [0; 9]);
    one.read(A, &mut a).unwrap();
    two.read(A, &mut b).unwrap();
    assert_eq!((a[8], b[8]), (0x11, 0x33));
    assert_eq!(t.engine_counts().0 - before, 3);
    assert_ne!(frames(&one)[0].1, frames(&two)[0].1);
}

#[test]
fn many_frames_in_one_call_and_a_stranger_refused() {
    let t = Pair::new(Tier::Aot);
    let r = t.remote();
    let mut m = r.new_memory();
    let n = 600u64;
    m.map(A, n * P, Perms::RW).unwrap();
    let made: Vec<Rc<dyn Any>> = (0..n)
        .map(|i| r.new_frame(Rc::new([(i % 251) as u8; 4096]), None))
        .collect();
    let at: Vec<(u64, &dyn Any)> = made
        .iter()
        .enumerate()
        .map(|(i, f)| (A + i as u64 * P, &**f))
        .collect();
    m.set_frames(&at).unwrap();
    let mut b = [0; 1];
    m.read(A + 599 * P, &mut b).unwrap();
    assert_eq!(b[0], (599 % 251) as u8);
    // A frame not of this engine fails at its pair; the pairs before it are done.
    let stranger = wasmshim_cpu::new_frame(Rc::new([7; 4096]));
    let at: [(u64, &dyn Any); 2] = [(A, &*made[1]), (A + P, &*stranger)];
    assert_eq!(m.set_frames(&at), Err((1, MapError::Unsupported)));
    m.read(A, &mut b).unwrap();
    assert_eq!(b[0], 1);
    // An unmapped page fails at its pair.
    let at: [(u64, &dyn Any); 2] = [(A, &*made[0]), (A + n * P, &*made[2])];
    assert_eq!(m.set_frames(&at), Err((1, MapError::NotMapped)));
}

#[test]
fn table_leaves_are_listed_and_made_again() {
    let t = Pair::new(Tier::Aot);
    let r = t.remote();
    let mut m = r.new_memory();
    let far = 0x7f_0000_0000;
    for at in [A, far] {
        m.map(at, P, Perms::RW).unwrap();
        m.write(at, &[1]).unwrap();
    }
    m.unmap(far, P).unwrap();
    let leaves = m.table_leaves();
    assert_eq!(leaves.len(), 2, "a leaf stays once made: {leaves:x?}");
    let mut fresh = r.new_memory();
    let before = t.engine_counts().2;
    fresh.make_table_leaves(&leaves).unwrap();
    assert_eq!(fresh.table_leaves(), leaves);
    assert_eq!(t.engine_counts().2 - before, 2);
    assert_eq!(fresh.make_table_leaves(&[A + 1]), Err(MapError::Unaligned));
}

#[test]
fn a_named_frame_is_the_page_the_engine_holds_under_its_name() {
    let t = Pair::new(Tier::Aot);
    let r = t.remote();
    let (mut file, mut restored) = (r.new_memory(), r.new_memory());
    file.map_source(A, P, Perms::R, Rc::new(Named([0x44; 4096])), 0)
        .unwrap();
    let mut b = [0; 1];
    file.read(A, &mut b).unwrap();
    assert_eq!(r.clean_pages(), 1);
    restored.map(A, 2 * P, Perms::RW).unwrap();
    let before = t.engine_counts().0;
    let named = r.new_frame(Rc::new([0x44; 4096]), Some([7, 7, 0]));
    let unnamed = r.new_frame(Rc::new([0x44; 4096]), None);
    restored
        .set_frames(&[(A, &*named), (A + P, &*unnamed)])
        .unwrap();
    drop((named, unnamed));
    assert_eq!(
        frames(&restored)[0].1,
        frames(&file)[0].1,
        "the named frame is the file's page"
    );
    assert_ne!(frames(&restored)[1].1, frames(&file)[0].1);
    assert_eq!(
        t.engine_counts().0 - before,
        1,
        "only the unnamed page is a page more"
    );
    assert_eq!(r.clean_pages(), 1);
}

/// A page given a frame after the guest stored to it: the guest's next store goes to the page
/// the frame made, as the interpreter's does, never to the page it replaced. Both tiers.
#[test]
fn a_store_after_a_frame_goes_to_the_frame() {
    for tier in [Tier::Aot, Tier::Jit] {
        let mut t = Pair::new(tier);
        t.map(MEM_CODE, Perms::RX, &page_m());
        t.map(MEM_DATA, Perms::RW, &[0; 4096]);
        t.set_x(3, MEM_DATA);
        for v in 1..4 {
            t.set_x(2, v);
            t.syscall(MEM_CODE);
        }
        t.set_frame(MEM_DATA, [0x11; 4096]);
        t.set_x(2, 0x66);
        t.syscall(MEM_CODE);
        t.same_page(MEM_DATA);
        assert_eq!(t.read(MEM_DATA + 8, 1), [0x66], "{tier:?}");
    }
}
