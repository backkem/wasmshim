//! A pipe's capacity (`fcntl(F_GETPIPE_SZ)`, `fcntl(F_SETPIPE_SZ)`, fs/pipe.c's
//! `pipe_set_size`):
//!
//! * a new pipe holds 65536 bytes; either end reads and sets the same capacity;
//! * a size is an `unsigned int` rounded up to a power of two pages, one page at least, and is
//!   what the call returns; above 2 GiB it is `EINVAL`;
//! * a size below the pages the pipe holds is `EBUSY`, and the pipe is left as it was;
//! * the capacity bounds writes and `poll`'s `POLLOUT`, and growing it lets a writer on;
//! * anything but a pipe is `EBADF`.

mod support;

use support::*;
use wasmshim_linux_abi::consts::fcntl::{F_GETPIPE_SZ, F_SETPIPE_SZ};
use wasmshim_linux_abi::consts::open::O_NONBLOCK;

const POLLOUT: u16 = 0x4;

fn get(g: &mut Guest, fd: i64) -> i64 {
    g.syscall(Sysno::fcntl, &[fd as u64, F_GETPIPE_SZ, 0])
}

fn set(g: &mut Guest, fd: i64, size: u64) -> i64 {
    g.syscall(Sysno::fcntl, &[fd as u64, F_SETPIPE_SZ, size])
}

/// What `poll` says of `fd` for `POLLOUT`, at once.
fn writable(g: &mut Guest, fd: i64) -> bool {
    let mut p = [0u8; 8];
    p[..4].copy_from_slice(&(fd as i32).to_le_bytes());
    p[4..6].copy_from_slice(&POLLOUT.to_le_bytes());
    let pfd = g.put(&p);
    let zero = g.put(&[0u8; 16]);
    assert!(g.syscall(Sysno::ppoll, &[pfd, 1, zero, 0, 8]) >= 0);
    u16::from_le_bytes(g.bytes(pfd + 6, 2usize).try_into().unwrap()) & POLLOUT != 0
}

#[test]
fn sizes_round_up_to_powers_of_two_pages() {
    run(|g| {
        let (_, r, w) = g.pipe2(O_NONBLOCK);
        assert_eq!((get(g, r), get(g, w)), (65536, 65536), "a new pipe");
        for (asked, given) in [
            (0, 4096),
            (1, 4096),
            (4096, 4096),
            (4097, 8192),
            (5000, 8192),
            (7925, 8192),
            (65536, 65536),
            (100_000, 131_072),
            (1 << 20, 1 << 20),
            (1 << 31, 1 << 31),
            // An `unsigned int`: the high half is not seen.
            ((1 << 32) | 4096, 4096),
        ] {
            assert_eq!(set(g, w, asked), given, "asked {asked}");
            assert_eq!((get(g, r), get(g, w)), (given, given), "asked {asked}");
        }
        assert_eq!(set(g, r, (1 << 31) + 1), -EINVAL, "above 2 GiB");
        assert_eq!(get(g, r), 4096, "left as it was");
    });
}

#[test]
fn the_capacity_bounds_writes_and_growing_lets_a_writer_on() {
    run(|g| {
        let (_, r, w) = g.pipe2(O_NONBLOCK);
        assert_eq!(set(g, w, 4096), 4096);
        let data = g.put(&[7u8; 8192]);
        assert_eq!(g.syscall(Sysno::write, &[w as u64, data, 8192]), 4096);
        assert_eq!(g.syscall(Sysno::write, &[w as u64, data, 1]), -EAGAIN);
        assert!(!writable(g, w), "full");

        assert_eq!(set(g, w, 8192), 8192);
        assert!(writable(g, w), "room again");
        assert_eq!(g.syscall(Sysno::write, &[w as u64, data, 8192]), 4096);

        // 8192 bytes held: one page is too few, two are enough.
        assert_eq!(set(g, r, 4096), -EBUSY);
        assert_eq!(get(g, r), 8192, "left as it was");
        assert_eq!(set(g, r, 8000), 8192);
        let buf = g.alloc(8192);
        assert_eq!(g.syscall(Sysno::read, &[r as u64, buf, 5000]), 5000);
        assert_eq!(set(g, r, 4096), 4096, "3192 bytes fit a page");
    });
}

#[test]
fn only_a_pipe_has_a_size() {
    run(|g| {
        let fd = g.open("/tmp/f", wasmshim_linux_abi::consts::open::O_CREAT);
        assert!(fd >= 0);
        assert_eq!(get(g, fd), -EBADF);
        assert_eq!(set(g, fd, 4096), -EBADF);
    });
}
