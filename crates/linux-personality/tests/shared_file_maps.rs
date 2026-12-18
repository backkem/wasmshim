//! A file mapped shared before any of its pages is touched: its memory object reads each page
//! from the file as it is asked for and keeps none it was not given to keep. A read that meets
//! one page of the file twice (the page mapped at two addresses) and a truncation inside a page
//! no one has touched each read the file's page more than once in one call, as a process that
//! maps a file of small records shared and reads it again and again does.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::map::{MAP_FIXED, MAP_SHARED};
use wasmshim_linux_abi::consts::open::{O_CREAT, O_RDWR};
use wasmshim_linux_abi::consts::prot::{PROT_READ, PROT_WRITE};

const PAGE: u64 = 4096;

/// A file of `len` bytes of `fill`, made and written before it is mapped.
fn file(g: &mut Guest, path: &str, len: u64, fill: u8) -> i64 {
    let fd = g.openat(AT_FDCWD, path, O_CREAT | O_RDWR, 0o644);
    assert!(fd >= 0, "{fd}");
    assert_eq!(g.write_all(fd, &vec![fill; len as usize]), len as i64);
    fd
}

#[test]
fn a_page_of_a_file_mapped_at_two_addresses_reads_alike_through_both() {
    run(|g| {
        let fd = file(g, "/tmp/records", 2 * PAGE, 0);
        let head = g.put(b"head");
        assert_eq!(g.syscall(Sysno::pwrite64, &[fd as u64, head, 4, 0]), 4);
        let tail = g.put(b"tail");
        assert_eq!(
            g.syscall(Sysno::pwrite64, &[fd as u64, tail, 4, PAGE - 4]),
            4
        );
        let a = g.mmap(0, 2 * PAGE, PROT_READ, MAP_SHARED, fd, 0);
        assert!(a > 0, "{a}");
        let a = a as u64;
        // The file's first page again, in place of its second.
        let b = g.mmap(a + PAGE, PAGE, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0);
        assert_eq!(b as u64, a + PAGE);
        // Read again and again, each read meeting the first page at both addresses.
        for _ in 0..64 {
            let both = g.bytes(a, 2 * PAGE);
            assert_eq!(&both[..4], b"head");
            assert_eq!(&both[PAGE as usize - 4..PAGE as usize], b"tail");
            assert_eq!(both[..PAGE as usize], both[PAGE as usize..]);
        }
        g.close(fd);
    });
}

#[test]
fn a_mapped_file_truncated_inside_a_page_no_one_touched() {
    run(|g| {
        let fd = file(g, "/tmp/areas", 2 * PAGE, 0x5a);
        let p = g.mmap(0, 2 * PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        assert!(p > 0, "{p}");
        let p = p as u64;
        // Neither page is touched before the file is cut 100 bytes into its second.
        assert_eq!(g.syscall(Sysno::ftruncate, &[fd as u64, PAGE + 100]), 0);
        // The cut page's bytes before the end stay, those after read zero, and the first
        // page is whole.
        let cut = g.bytes(p + PAGE, 108usize);
        assert_eq!(cut[..100], [0x5a; 100]);
        assert_eq!(cut[100..], [0; 8]);
        assert_eq!(g.bytes(p, PAGE), vec![0x5a; PAGE as usize]);
        // Grown again, the bytes beyond the old end read zero through the mapping and the file.
        assert_eq!(g.syscall(Sysno::ftruncate, &[fd as u64, 2 * PAGE]), 0);
        assert_eq!(
            g.bytes(p + PAGE + 96, 8usize),
            [0x5a, 0x5a, 0x5a, 0x5a, 0, 0, 0, 0]
        );
        let buf = g.alloc(8);
        assert_eq!(
            g.syscall(Sysno::pread64, &[fd as u64, buf, 8, PAGE + 96]),
            8
        );
        assert_eq!(g.bytes(buf, 8usize), [0x5a, 0x5a, 0x5a, 0x5a, 0, 0, 0, 0]);
        g.close(fd);
    });
}
