//! The node's memory counts: pages with bytes are counted once however many address spaces
//! hold them (a fork shares them copy-on-write; a source may hand several the same page), and
//! page-table leaves as address spaces make and copy them. The one test of its process, as the
//! counts are the node's.

use std::rc::Rc;

use wasmshim_cpu::{
    GuestMemory, PAGE_SIZE, PageRef, PageSource, PageSourceError, PagedMemory, Perms,
    page_table_leaves, private_pages,
};

const BASE: u64 = 0x10_0000;
const FILE: u64 = 0x80_0000;

/// A file whose one page every reader gets, the same page.
struct Shared(PageRef);

impl PageSource for Shared {
    fn page(&self, _: u64) -> Result<PageRef, PageSourceError> {
        Ok(self.0.clone())
    }
}

#[test]
fn pages_count_once_however_many_hold_them() {
    let start = private_pages();
    let mut m = PagedMemory::new();
    m.map(BASE, 4 * PAGE_SIZE, Perms::RW).unwrap();
    for i in 0..3 {
        m.write_u8(BASE + i * PAGE_SIZE, 1).unwrap();
    }
    assert_eq!(private_pages() - start, 3, "three written, one never");
    let (leaves, bytes) = page_table_leaves();
    assert!(leaves >= 1 && bytes >= 4096, "{leaves} {bytes}");

    // A fork shares them; a write to one copies it, once.
    let mut child = m.clone();
    assert_eq!(private_pages() - start, 3);
    assert_eq!(
        page_table_leaves().0,
        2 * leaves,
        "a fork copies the page table"
    );
    child.write_u8(BASE, 2).unwrap();
    child.write_u8(BASE + 1, 3).unwrap();
    assert_eq!(private_pages() - start, 4);
    // The parent's page is its own once the child has a copy: no copy for its write.
    m.write_u8(BASE, 4).unwrap();
    assert_eq!(private_pages() - start, 4);
    drop(child);
    assert_eq!(private_pages() - start, 3);
    assert_eq!(page_table_leaves().0, leaves);

    // A file's page read by two address spaces is one page; a write copies it.
    let file: Rc<dyn PageSource> = Rc::new(Shared(Rc::new([7; PAGE_SIZE as usize])));
    let mut other = PagedMemory::new();
    m.map_source(FILE, PAGE_SIZE, Perms::RW, file.clone(), 0)
        .unwrap();
    other
        .map_source(FILE, PAGE_SIZE, Perms::RW, file, 0)
        .unwrap();
    assert_eq!(m.read_u8(FILE).unwrap(), 7);
    assert_eq!(other.read_u8(FILE).unwrap(), 7);
    // The source keeps it too, so neither holder made it.
    assert_eq!(private_pages() - start, 3);
    m.write_u8(FILE, 8).unwrap();
    assert_eq!(private_pages() - start, 4);

    m.unmap(BASE, 4 * PAGE_SIZE).unwrap();
    assert_eq!(private_pages() - start, 1);
    drop(m);
    drop(other);
    assert_eq!(private_pages(), start);
}
