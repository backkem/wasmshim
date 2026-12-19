//! `/dev/ashmem` (feature `ashmem`): a region made as a C library's `ashmem_create_region` makes
//! one (open, name, size), mapped shared and read back through a second mapping and `read`;
//! its mask, its pins and a purge; what `/proc/<pid>/maps`, `/sys` and `fstat` say of it.

#![cfg(feature = "ashmem")]

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::map::{MAP_PRIVATE, MAP_SHARED};
use wasmshim_linux_abi::consts::open::{O_CLOEXEC, O_RDONLY, O_RDWR};
use wasmshim_linux_abi::consts::prot::{PROT_READ, PROT_WRITE};

const SET_NAME: u64 = 0x4100_7701;
const GET_NAME: u64 = 0x8100_7702;
const SET_SIZE: u64 = 0x4008_7703;
const GET_SIZE: u64 = 0x7704;
const SET_PROT_MASK: u64 = 0x4008_7705;
const PIN: u64 = 0x4008_7707;
const UNPIN: u64 = 0x4008_7708;
const GET_PIN_STATUS: u64 = 0x7709;
const PURGE_ALL_CACHES: u64 = 0x770a;
const S_IFCHR: u32 = 0o020000;

fn e(err: Errno) -> i64 {
    -i64::from(err.0)
}

fn ioctl(g: &mut Guest, fd: i64, req: u64, arg: u64) -> i64 {
    g.syscall(Sysno::ioctl, &[fd as u64, req, arg])
}

/// `ashmem_create_region(name, size)`: the descriptor.
fn region(g: &mut Guest, name: &str, size: u64) -> i64 {
    let fd = g.open("/dev/ashmem", O_RDWR | O_CLOEXEC);
    assert!(fd >= 0, "{fd}");
    let n = g.cstr(name);
    assert_eq!(ioctl(g, fd, SET_NAME, n), 0);
    assert_eq!(ioctl(g, fd, SET_SIZE, size), 0);
    fd
}

/// A `struct ashmem_pin`.
fn pin(g: &mut Guest, offset: u32, len: u32) -> u64 {
    let mut b = offset.to_le_bytes().to_vec();
    b.extend_from_slice(&len.to_le_bytes());
    g.put(&b)
}

fn file(g: &mut Guest, path: &str) -> Vec<u8> {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let v = g.read_vec(fd, 64 * 1024);
    g.close(fd);
    v
}

#[test]
fn the_device_is_a_misc_device_a_library_recognises() {
    run(|g| {
        let (r, node) = g.stat("/dev/ashmem");
        assert_eq!(r, 0);
        assert_eq!(node.kind(), S_IFCHR);
        assert_eq!(file(g, "/sys/class/misc/ashmem/dev"), b"10:58\n");
        // `libcutils` takes a descriptor for a region when it is of the node's device.
        let fd = region(g, "r", 4096);
        let (r, st) = g.fstat(fd);
        assert_eq!(r, 0);
        assert_eq!((st.kind(), st.rdev), (S_IFCHR, node.rdev));
        // An extended attribute of the node is the descriptor's (its label, under SELinux).
        let (path, name, value) = (
            g.cstr("/dev/ashmem"),
            g.cstr("trusted.label"),
            g.put(b"ashmem"),
        );
        assert_eq!(g.syscall(Sysno::setxattr, &[path, name, value, 6, 0]), 0);
        let out = g.alloc(16);
        assert_eq!(g.syscall(Sysno::fgetxattr, &[fd as u64, name, out, 16]), 6);
        assert_eq!(g.bytes(out, 6usize), b"ashmem");
        // No `poll`, no `write`.
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let ev = g.alloc(16);
        assert_eq!(
            g.syscall(Sysno::epoll_ctl, &[ep as u64, 1, fd as u64, ev]),
            e(Errno::EPERM)
        );
        let b = g.put(b"x");
        assert_eq!(g.write(fd, b, 1), e(Errno::EINVAL));
    });
}

#[test]
fn a_region_is_shared_by_its_mappings_and_read_back() {
    run(|g| {
        let fd = region(g, "dalvik-heap", 3 * 4096 + 100);
        assert_eq!(ioctl(g, fd, GET_SIZE, 0), 3 * 4096 + 100);
        let out = g.alloc(256);
        assert_eq!(ioctl(g, fd, GET_NAME, out), 0);
        assert_eq!(g.bytes(out, 12usize), b"dalvik-heap\0");
        // Never mapped: nothing to read or seek in.
        let buf = g.alloc(16);
        assert_eq!(g.read(fd, buf, 16), e(Errno::EBADF));
        let rw = PROT_READ | PROT_WRITE;
        let a = g.mmap(0, 4 * 4096, rw, MAP_SHARED, fd, 0) as u64;
        let b = g.mmap(0, 4 * 4096, rw, MAP_SHARED, fd, 0) as u64;
        assert!(a > 0 && b > 0 && a != b);
        // Longer than its pages.
        assert_eq!(g.mmap(0, 5 * 4096, rw, MAP_SHARED, fd, 0), e(Errno::EINVAL));
        g.write_mem(a + 5000, b"shared");
        assert_eq!(g.bytes(b + 5000, 6usize), b"shared");
        // Its name and size are fixed once mapped.
        assert_eq!(ioctl(g, fd, SET_SIZE, 4096), e(Errno::EINVAL));
        let maps = String::from_utf8(file(g, "/proc/self/maps")).unwrap();
        let named = maps
            .lines()
            .filter(|l| l.ends_with("/dev/ashmem/dalvik-heap (deleted)"))
            .count();
        assert_eq!(named, 2, "{maps}");
        // `read` and `lseek` reach its bytes, up to its size.
        assert_eq!(g.lseek(fd, 5000, 0), 5000);
        assert_eq!(g.read_vec(fd, 6), b"shared");
        assert_eq!(g.lseek(fd, 0, 2), 3 * 4096 + 100);
        assert_eq!(g.read(fd, buf, 16), 0);
        // A private mapping is memory of its own: not the region's bytes, nor its writes.
        let p = g.mmap(0, 4096 * 2, rw, MAP_PRIVATE, fd, 0) as u64;
        assert!(p > 0);
        assert_eq!(g.bytes(p + 5000, 6usize), [0; 6]);
        g.write_mem(p + 5000, b"mine..");
        assert_eq!(g.bytes(a + 5000, 6usize), b"shared");
        // A child that inherits the descriptor maps the same region.
        let child = g.fork(move |c| {
            let m = c.mmap(0, 4096 * 2, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) as u64;
            assert_eq!(c.bytes(m + 5000, 6usize), b"shared");
            c.write_mem(m + 5000, b"child!");
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(g.bytes(a + 5000, 6usize), b"child!");
    });
}

#[test]
fn the_mask_bounds_mappings_and_their_later_protection() {
    run(|g| {
        let fd = region(g, "ro", 4096);
        assert_eq!(ioctl(g, fd, SET_PROT_MASK, PROT_READ), 0);
        assert_eq!(
            ioctl(g, fd, SET_PROT_MASK, PROT_READ | PROT_WRITE),
            e(Errno::EINVAL)
        );
        let rw = PROT_READ | PROT_WRITE;
        assert_eq!(g.mmap(0, 4096, rw, MAP_SHARED, fd, 0), e(Errno::EPERM));
        let m = g.mmap(0, 4096, PROT_READ, MAP_SHARED, fd, 0);
        assert!(m > 0, "{m}");
        assert_eq!(
            g.syscall(Sysno::mprotect, &[m as u64, 4096, rw]),
            e(Errno::EACCES)
        );
        // Opened to read only: no shared writable mapping, whatever its mask.
        let ro = g.open("/dev/ashmem", O_RDONLY);
        assert_eq!(ioctl(g, ro, SET_SIZE, 4096), 0);
        assert_eq!(g.mmap(0, 4096, rw, MAP_SHARED, ro, 0), e(Errno::EACCES));
    });
}

#[test]
fn pins_are_kept_and_a_purge_zeroes_what_is_unpinned() {
    run(|g| {
        let fd = region(g, "cache", 4 * 4096);
        let all = pin(g, 0, 0);
        // Not mapped yet: no pages to pin.
        assert_eq!(ioctl(g, fd, UNPIN, all), e(Errno::EINVAL));
        let m = g.mmap(0, 4 * 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) as u64;
        for page in 0..4u64 {
            g.write_mem(m + page * 4096, b"kept");
        }
        let middle = pin(g, 4096, 8192);
        assert_eq!(ioctl(g, fd, UNPIN, middle), 0);
        assert_eq!(ioctl(g, fd, GET_PIN_STATUS, middle), 0);
        let first = pin(g, 0, 4096);
        assert_eq!(ioctl(g, fd, GET_PIN_STATUS, first), 1);
        // Nothing is reclaimed by itself: pinned again, nothing was lost.
        assert_eq!(ioctl(g, fd, PIN, middle), 0);
        assert_eq!(g.bytes(m + 4096, 4usize), b"kept");
        assert_eq!(ioctl(g, fd, UNPIN, middle), 0);
        // A purge (the caller is root) takes the two unpinned pages.
        assert_eq!(ioctl(g, fd, PURGE_ALL_CACHES, 0), 2);
        assert_eq!(ioctl(g, fd, PURGE_ALL_CACHES, 0), 0);
        assert_eq!(ioctl(g, fd, PIN, middle), 1);
        assert_eq!(g.bytes(m + 4096, 4usize), [0; 4]);
        assert_eq!(g.bytes(m + 2 * 4096, 4usize), [0; 4]);
        assert_eq!(g.bytes(m, 4usize), b"kept");
        assert_eq!(g.bytes(m + 3 * 4096, 4usize), b"kept");
        // Another driver's request.
        assert_eq!(ioctl(g, fd, 0x5401, 0), e(Errno::ENOTTY));
    });
}

/// A purge of a large region zeros the pages its memory holds and makes none for the rest:
/// what the machine's memory holds after it grows by nothing (it would by a page per page of
/// the region, 1 GiB here).
#[test]
fn a_purge_makes_no_pages() {
    run(|g| {
        const SIZE: u64 = 1 << 30;
        let fd = region(g, "big", SIZE);
        let m = g.mmap(0, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) as u64;
        g.write_mem(m, b"kept");
        g.write_mem(m + SIZE / 2, b"gone");
        let all = pin(g, 0, 0);
        assert_eq!(ioctl(g, fd, UNPIN, all), 0);
        let before = wasmshim_cpu::shared_pages();
        assert_eq!(ioctl(g, fd, PURGE_ALL_CACHES, 0), (SIZE / 4096) as i64);
        let grew = wasmshim_cpu::shared_pages().saturating_sub(before);
        assert!(grew < 4096, "a purge made {grew} pages");
        assert_eq!(g.bytes(m, 4usize), [0; 4]);
        assert_eq!(g.bytes(m + SIZE / 2, 4usize), [0; 4]);
    });
}

/// A memfd answers `ASHMEM_GET_SIZE` with its size, as a program that asks whether memfds stand
/// in for ashmem regions expects (one made with sealing, sealed against future writes, sized
/// to a page); any other file still says `ENOTTY`.
#[test]
fn a_memfd_answers_its_size() {
    run(|g| {
        let name = g.cstr("test_memfd");
        let fd = g.syscall(Sysno::memfd_create, &[name, 0x1 | 0x2]);
        assert!(fd >= 0);
        assert_eq!(g.syscall(Sysno::fcntl, &[fd as u64, 1033, 0x10]), 0);
        assert_eq!(g.syscall(Sysno::ftruncate, &[fd as u64, 4096]), 0);
        assert_eq!(ioctl(g, fd, GET_SIZE, 0), 4096);
        assert_eq!(ioctl(g, fd, 0x7706, 0), -25, "only the size");
        let f = g.open("/etc/hostname", O_RDONLY);
        assert_eq!(ioctl(g, f, GET_SIZE, 0), -25);
    });
}
