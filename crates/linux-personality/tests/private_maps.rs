//! A private mapping of a file whose bytes are in a memory object (its page cache, made when it
//! was first mapped shared; a memfd) reads the file's pages from that object as they are asked
//! for: many private mappings of one large file hold no copy of it each, by the count of pages
//! with bytes the address spaces hold (`wasmshim_cpu::private_pages`, kept for the whole
//! process: the bounds leave room for the other test running beside). A page not yet read shows a later write to the file, as on Linux;
//! a write to the mapping stays the mapping's own. Private mappings of a file that is not in a
//! memory object share its clean pages.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::map::{MAP_PRIVATE, MAP_SHARED};
use wasmshim_linux_abi::consts::open::{O_CREAT, O_RDWR};
use wasmshim_linux_abi::consts::prot::{PROT_READ, PROT_WRITE};

/// The file's size: 32 MiB.
const SIZE: u64 = 32 << 20;
/// How many private mappings of it.
const MAPS: u64 = 16;
/// What they may add to the pages held, together (8 MiB): a copy of the file each would be
/// 512 MiB.
const BOUND: u64 = 2048;

/// Pages with bytes the address spaces of the process hold, each once.
fn held() -> u64 {
    wasmshim_cpu::private_pages()
}

#[test]
fn private_mappings_of_a_large_file_read_it_in_place() {
    run(|g| {
        let fd = g.openat(AT_FDCWD, "/data/big", O_CREAT | O_RDWR, 0o644);
        assert!(fd >= 0, "{fd}");
        assert_eq!(g.syscall(Sysno::ftruncate, &[fd as u64, SIZE]), 0);
        let mark = g.put(b"mark");
        let at = SIZE / 2;
        assert_eq!(g.syscall(Sysno::pwrite64, &[fd as u64, mark, 4, at]), 4);
        // Mapped shared once: the file's bytes go into its page cache.
        let shared = g.mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        assert!(shared > 0, "{shared}");
        let shared = shared as u64;

        let before = held();
        let mut maps = Vec::new();
        for _ in 0..MAPS {
            let p = g.mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
            assert!(p > 0, "{p}");
            let p = p as u64;
            assert_eq!(g.bytes(p + at, 4usize), b"mark");
            maps.push(p);
        }
        let added = held().saturating_sub(before);
        assert!(
            added < BOUND,
            "{MAPS} private mappings of {SIZE} bytes added {added} pages"
        );

        // A page not yet read shows a later write to the file; a write to the mapping stays
        // its own.
        let late = SIZE - 4096;
        g.write_mem(shared + late, b"late");
        assert_eq!(g.bytes(maps[0] + late, 4usize), b"late");
        g.write_mem(maps[1] + at, b"mine");
        assert_eq!(g.bytes(shared + at, 4usize), b"mark");
        assert_eq!(g.bytes(maps[2] + at, 4usize), b"mark");
        assert_eq!(g.bytes(maps[1] + at, 4usize), b"mine");
        g.close(fd);
    });
}

/// A file mapped privately by every process: each mapping reads the same clean pages.
const SMALL: u64 = 4 << 20;

#[test]
fn private_mappings_of_a_file_share_its_clean_pages() {
    run(|g| {
        let fd = g.openat(AT_FDCWD, "/data/lib", O_CREAT | O_RDWR, 0o644);
        assert!(fd >= 0, "{fd}");
        assert_eq!(g.syscall(Sysno::ftruncate, &[fd as u64, SMALL]), 0);
        let mark = g.put(b"mark");
        assert_eq!(g.syscall(Sysno::pwrite64, &[fd as u64, mark, 4, 0]), 4);

        let before = held();
        let mut maps = Vec::new();
        for _ in 0..MAPS {
            let p = g.mmap(0, SMALL, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
            assert!(p > 0, "{p}");
            let p = p as u64;
            for page in 0..SMALL / 4096 {
                g.bytes(p + page * 4096, 1usize);
            }
            maps.push(p);
        }
        let added = held().saturating_sub(before);
        // A page each would be 16,384 pages (64 MiB).
        assert!(
            added < 2 * SMALL / 4096,
            "{MAPS} private mappings of {SMALL} bytes, every page read, added {added} pages"
        );

        // A write stays the mapping's own, and a mapping made after it reads the file.
        g.write_mem(maps[0], b"mine");
        assert_eq!(g.bytes(maps[1], 4usize), b"mark");
        let p = g.mmap(0, SMALL, PROT_READ, MAP_PRIVATE, fd, 0);
        assert!(p > 0, "{p}");
        assert_eq!(g.bytes(p as u64, 4usize), b"mark");
        assert_eq!(g.bytes(maps[0], 4usize), b"mine");
        g.close(fd);
    });
}
