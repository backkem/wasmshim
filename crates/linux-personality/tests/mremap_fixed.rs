//! `mremap(old, old_len, new_len, MREMAP_MAYMOVE | MREMAP_FIXED, new_addr)`, as mm/mremap.c's
//! `mremap_to` has it:
//!
//! * the pages move to `new_addr`, and whatever was mapped in the new range is unmapped first;
//!   the old range is unmapped; the result is `new_addr`;
//! * a move may grow (the new pages as the mapping continued: zeros for anonymous memory) or
//!   shrink (the old range's tail is unmapped too);
//! * each page keeps its permissions, and a shared mapping stays shared (an `old_len` of 0 maps
//!   the same pages a second time at `new_addr`);
//! * `EINVAL` without `MREMAP_MAYMOVE`, for an unaligned or tagged `new_addr`, a new range past
//!   the address space, or ranges that overlap; `EFAULT` for an old address nothing maps, after
//!   the new range was unmapped; `EPERM` below the lowest address a mapping may take.

mod support;

use support::*;
use wasmshim_linux_abi::consts::map::*;
use wasmshim_linux_abi::consts::mremap::{MREMAP_FIXED, MREMAP_MAYMOVE};
use wasmshim_linux_abi::consts::prot::*;

const PAGE: u64 = 4096;
const MOVE: u64 = MREMAP_MAYMOVE | MREMAP_FIXED;

fn anon(g: &mut Guest, pages: u64) -> u64 {
    let a = g.mmap(
        0,
        pages * PAGE,
        PROT_READ | PROT_WRITE,
        MAP_PRIVATE | MAP_ANONYMOUS,
        -1,
        0,
    );
    assert!(a > 0, "{a}");
    a as u64
}

fn mremap(g: &mut Guest, old: u64, old_len: u64, new_len: u64, flags: u64, new: u64) -> i64 {
    g.syscall(Sysno::mremap, &[old, old_len, new_len, flags, new])
}

fn mapped(g: &mut Guest, addr: u64) -> bool {
    g.try_bytes(addr, 1).is_some()
}

#[test]
fn pages_move_over_what_was_there() {
    run(|g| {
        let a = anon(g, 2);
        g.write_mem(a, b"first");
        g.write_mem(a + PAGE, b"second");
        let b = anon(g, 3);
        g.write_mem(b, b"in the way");
        g.write_mem(b + 2 * PAGE, b"left alone");
        assert_eq!(mremap(g, a, 2 * PAGE, 2 * PAGE, MOVE, b), b as i64);
        assert_eq!(g.bytes(b, 5usize), b"first");
        assert_eq!(g.bytes(b + PAGE, 6usize), b"second");
        assert_eq!(g.bytes(b + 2 * PAGE, 10usize), b"left alone");
        assert!(
            !mapped(g, a) && !mapped(g, a + PAGE),
            "the old range is gone"
        );
        // Into a range nothing maps.
        let c = anon(g, 2);
        assert_eq!(g.syscall(Sysno::munmap, &[c, 2 * PAGE]), 0);
        assert_eq!(mremap(g, b, PAGE, PAGE, MOVE, c + PAGE), (c + PAGE) as i64);
        assert_eq!(g.bytes(c + PAGE, 5usize), b"first");
        assert!(!mapped(g, c) && !mapped(g, b));
    });
}

#[test]
fn a_move_grows_or_shrinks() {
    run(|g| {
        let a = anon(g, 1);
        g.write_mem(a, b"grown");
        let to = anon(g, 3);
        assert_eq!(mremap(g, a, PAGE, 3 * PAGE, MOVE, to), to as i64);
        assert_eq!(g.bytes(to, 5usize), b"grown");
        assert_eq!(
            g.bytes(to + PAGE, 2 * PAGE as usize),
            vec![0; 2 * PAGE as usize]
        );
        assert!(
            g.try_write_mem(to + 3 * PAGE - 1, b"x"),
            "the new pages are the mapping's"
        );

        let s = anon(g, 3);
        g.write_mem(s, b"kept");
        g.write_mem(s + 2 * PAGE, b"dropped");
        let to = anon(g, 1);
        assert_eq!(mremap(g, s, 3 * PAGE, PAGE, MOVE, to), to as i64);
        assert_eq!(g.bytes(to, 4usize), b"kept");
        for p in 0..3 {
            assert!(!mapped(g, s + p * PAGE), "old page {p}");
        }
    });
}

#[test]
fn permissions_and_sharing_go_with_the_pages() {
    run(|g| {
        let a = anon(g, 2);
        g.write_mem(a, b"read only");
        assert_eq!(g.syscall(Sysno::mprotect, &[a, PAGE, PROT_READ]), 0);
        let to = anon(g, 2);
        assert_eq!(mremap(g, a, 2 * PAGE, 2 * PAGE, MOVE, to), to as i64);
        assert_eq!(g.bytes(to, 9usize), b"read only");
        assert!(!g.try_write_mem(to, b"x"), "still read-only");
        assert!(g.try_write_mem(to + PAGE, b"x"), "still writable");

        let s = g.mmap(
            0,
            PAGE,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANONYMOUS,
            -1,
            0,
        ) as u64;
        let to = anon(g, 1);
        // An old length of 0: the same shared pages a second time.
        assert_eq!(mremap(g, s, 0, PAGE, MOVE, to), to as i64);
        g.write_mem(s, b"one");
        assert_eq!(g.bytes(to, 3usize), b"one");
        g.write_mem(to, b"two");
        assert_eq!(g.bytes(s, 3usize), b"two");
        // A private mapping cannot be doubled.
        let p = anon(g, 1);
        assert_eq!(mremap(g, p, 0, PAGE, MOVE, to), -EINVAL);
    });
}

#[test]
fn refusals() {
    run(|g| {
        let a = anon(g, 2);
        let b = anon(g, 2);
        g.write_mem(b, b"b");
        let refused = [
            (MREMAP_FIXED, b, "without MREMAP_MAYMOVE"),
            (MOVE, b + 1, "an unaligned new address"),
            (MOVE, b | (2 << 56), "a tagged new address"),
            (MOVE, a + PAGE, "overlapping ranges"),
            (MOVE, a - PAGE, "overlapping ranges, below"),
            (MOVE, !(PAGE - 1), "past the address space"),
        ];
        for (flags, to, what) in refused {
            assert_eq!(
                mremap(g, a, 2 * PAGE, 2 * PAGE, flags, to),
                -EINVAL,
                "{what}"
            );
        }
        assert!(mapped(g, a) && mapped(g, a + PAGE), "nothing moved");
        assert_eq!(g.bytes(b, 1usize), b"b", "nothing unmapped");
        // Below the lowest address a mapping may take.
        assert_eq!(mremap(g, a, PAGE, PAGE, MOVE, PAGE), -EPERM);
        // An old address nothing maps: the new range is unmapped all the same.
        let gone = anon(g, 1);
        assert_eq!(g.syscall(Sysno::munmap, &[gone, PAGE]), 0);
        assert_eq!(mremap(g, gone, PAGE, PAGE, MOVE, b), -EFAULT);
        assert!(!mapped(g, b), "the new range was unmapped first");
    });
}
