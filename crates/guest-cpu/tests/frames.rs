//! Frames for a restore count as the pages they stand for: a frame given to several address
//! spaces is one page, as the fork that shared it left it, and a page someone else already holds
//! (a source's clean page) is no page more. The one test of its process, as the counts are the
//! node's.

use std::rc::Rc;

use wasmshim_cpu::{
    GuestMemory, PAGE_SIZE, PageView, PagedMemory, Perms, new_frame, private_pages,
};

const BASE: u64 = 0x10_0000;

/// The frame of the page at `addr`, if it has bytes.
fn frame_at(m: &PagedMemory, addr: u64) -> Option<u64> {
    let mut out = None;
    m.for_each_mapped_in(addr, addr + PAGE_SIZE, &mut |_, _, _, v| {
        if let PageView::Data(_, f) = v {
            out = Some(f);
        }
    })
    .unwrap();
    out
}

#[test]
fn a_frame_counts_once_however_many_hold_it() {
    let start = private_pages();
    let frame = new_frame(Rc::new([5; PAGE_SIZE as usize]));
    let mut spaces: Vec<PagedMemory> = (0..3)
        .map(|_| {
            let mut m = PagedMemory::new();
            m.map(BASE, 2 * PAGE_SIZE, Perms::RW).unwrap();
            m
        })
        .collect();
    assert_eq!(private_pages() - start, 0, "made, held by none");
    for m in &mut spaces {
        m.set_frame(BASE, &*frame).unwrap();
    }
    assert_eq!(private_pages() - start, 1, "three hold one page");
    drop(frame);
    assert_eq!(private_pages() - start, 1, "the frame is not a holder");
    let f = frame_at(&spaces[0], BASE);
    assert!(f.is_some() && spaces.iter().all(|m| frame_at(m, BASE) == f));

    // A write copies, once; the others keep the original.
    spaces[1].write_u8(BASE, 9).unwrap();
    assert_eq!(private_pages() - start, 2);
    assert_ne!(frame_at(&spaces[1], BASE), f);
    assert_eq!(spaces[2].read_u8(BASE).unwrap(), 5);

    // A page held already (here, by the test, as a source's clean page is) is no page more.
    let held = Rc::new([6; PAGE_SIZE as usize]);
    spaces[0]
        .set_frame(BASE + PAGE_SIZE, &*new_frame(held.clone()))
        .unwrap();
    assert_eq!(private_pages() - start, 2);
    drop(spaces);
    // The last holder: the held page is the test's again, and nothing else is counted.
    drop(held);
    assert_eq!(private_pages() - start, 0);
}
