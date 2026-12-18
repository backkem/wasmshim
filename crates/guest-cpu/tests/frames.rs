//! A restore's frames and the node's count of pages with bytes. The one test of its process, as
//! the count is the node's.

use std::rc::Rc;

use wasmshim_cpu::{GuestMemory, PAGE_SIZE, PagedMemory, Perms, private_pages};

const BASE: u64 = 0x10_0000;

/// A restore's frames: a page counts once from the first address space given it, and is gone
/// from the count once the last holder lets go, whether that is an address space or the frame
/// (a restore that failed drops its address spaces before its frames).
#[test]
fn a_frame_let_go_of_last_takes_its_page_from_the_count() {
    let start = private_pages();
    for spaces_first in [true, false] {
        let frame = wasmshim_cpu::new_frame(Rc::new([5; PAGE_SIZE as usize]));
        let mut a = PagedMemory::new();
        let mut b = PagedMemory::new();
        for m in [&mut a, &mut b] {
            m.map(BASE, PAGE_SIZE, Perms::RW).unwrap();
            m.set_frame(BASE, &*frame).unwrap();
        }
        assert_eq!(private_pages() - start, 1, "one page, held by two");
        if spaces_first {
            drop((a, b));
            assert_eq!(private_pages() - start, 1, "the frame holds it still");
            drop(frame);
        } else {
            drop(frame);
            assert_eq!(private_pages() - start, 1);
            drop((a, b));
        }
        assert_eq!(private_pages(), start, "spaces first: {spaces_first}");
    }
}
