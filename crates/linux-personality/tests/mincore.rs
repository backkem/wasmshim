//! `mincore(2)`, as mm/mincore.c answers it for memory that is never paged out:
//!
//! * one byte per page of the range, 1 for a mapped page, whatever its mapping and its
//!   permissions, written or not;
//! * a length that is not a page multiple counts the page it ends in; a length of 0 is 0;
//! * an unaligned address is `EINVAL`;
//! * a hole is `ENOMEM`, after the bytes of the pages before it are written; a range past the
//!   address space is `ENOMEM`;
//! * a `vec` that cannot be written is `EFAULT`;
//! * a tagged address is taken without its tag.

mod support;

use support::*;
use wasmshim_linux_abi::consts::map::*;
use wasmshim_linux_abi::consts::prot::*;

const PAGE: u64 = 4096;

fn anon(g: &mut Guest, pages: u64, prot: u64) -> u64 {
    let a = g.mmap(0, pages * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert!(a > 0, "{a}");
    a as u64
}

fn mincore(g: &mut Guest, addr: u64, len: u64, vec: u64) -> i64 {
    g.syscall(Sysno::mincore, &[addr, len, vec])
}

#[test]
fn every_mapped_page_is_resident() {
    run(|g| {
        let a = anon(g, 4, PROT_READ | PROT_WRITE);
        g.write_mem(a + PAGE, b"written");
        // A page nobody may touch is mapped all the same.
        assert_eq!(
            g.syscall(Sysno::mprotect, &[a + 3 * PAGE, PAGE, PROT_NONE]),
            0
        );
        let vec = g.put(&[0xaa; 8]);
        assert_eq!(mincore(g, a, 4 * PAGE, vec), 0);
        assert_eq!(g.bytes(vec, 8usize), [1, 1, 1, 1, 0xaa, 0xaa, 0xaa, 0xaa]);

        // The page a length ends in counts; a length of 0 writes nothing.
        let vec = g.put(&[0xaa; 4]);
        assert_eq!(mincore(g, a, PAGE + 1, vec), 0);
        assert_eq!(g.bytes(vec, 4usize), [1, 1, 0xaa, 0xaa]);
        assert_eq!(mincore(g, a, 0, vec), 0);
        assert_eq!(mincore(g, a, 0, 0), 0, "no page, so no vec");

        // A tagged address is the same pages.
        let vec = g.put(&[0xaa; 2]);
        assert_eq!(mincore(g, a | (0x5a << 56), PAGE, vec), 0);
        assert_eq!(g.bytes(vec, 2usize), [1, 0xaa]);
    });
}

#[test]
fn holes_bad_addresses_and_vectors() {
    run(|g| {
        let a = anon(g, 4, PROT_READ | PROT_WRITE);
        assert_eq!(g.syscall(Sysno::munmap, &[a + 2 * PAGE, PAGE]), 0);
        let vec = g.put(&[0xaa; 4]);
        assert_eq!(
            mincore(g, a + 1, PAGE, vec),
            -EINVAL,
            "an unaligned address"
        );
        // The pages before the hole are answered, then ENOMEM.
        assert_eq!(mincore(g, a, 4 * PAGE, vec), -ENOMEM);
        assert_eq!(g.bytes(vec, 4usize), [1, 1, 0xaa, 0xaa]);
        assert_eq!(
            mincore(g, a + 2 * PAGE, PAGE, vec),
            -ENOMEM,
            "the hole itself"
        );
        assert_eq!(mincore(g, a + 3 * PAGE, PAGE, vec), 0, "after the hole");
        assert_eq!(
            mincore(g, a, u64::MAX - a + 1, vec),
            -ENOMEM,
            "past the address space"
        );
        // A vec that is not writable.
        let ro = anon(g, 1, PROT_READ);
        assert_eq!(mincore(g, a, PAGE, ro), -EFAULT);
        assert_eq!(mincore(g, a, PAGE, 0), -EFAULT);
        // One that runs past the address space, or past the last address there is.
        assert_eq!(mincore(g, a, 2 * PAGE, u64::MAX), -EFAULT);
        assert_eq!(mincore(g, a, 2 * PAGE, (1 << 55) - 1), -EFAULT);
    });
}
