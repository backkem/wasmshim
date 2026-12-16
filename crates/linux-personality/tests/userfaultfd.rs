//! `userfaultfd(2)` in its `SIGBUS` mode, and `mremap(2)`'s `MREMAP_DONTUNMAP`, as
//! Documentation/admin-guide/mm/userfaultfd.rst, the man pages `userfaultfd(2)`,
//! `ioctl_userfaultfd(2)` and `mremap(2)`, and fs/userfaultfd.c and mm/userfaultfd.c have them:
//!
//! * `UFFDIO_API` first (anything else before it is `EINVAL`), once; it reports the features
//!   and ioctls there are, and refuses a feature there is not;
//! * `UFFDIO_REGISTER` (mode `MISSING`) of private anonymous memory: a page that holds nothing
//!   is *missing*. With `UFFD_FEATURE_SIGBUS`, user code that touches it gets `SIGBUS`
//!   (`BUS_ADRERR`, the address), and the kernel's own access (a `write` from it) `EFAULT`;
//! * `UFFDIO_COPY` and `UFFDIO_ZEROPAGE` fill missing pages (`EEXIST` for one that is there,
//!   `ENOENT` outside a registered mapping), and say how many bytes they filled;
//! * `MADV_DONTNEED` makes a page missing again; `UFFDIO_UNREGISTER`, closing the descriptor,
//!   and `fork` (in the child) end the registration, and missing pages read as zeros again;
//! * `mremap(old, len, len, MREMAP_MAYMOVE | MREMAP_DONTUNMAP[ | MREMAP_FIXED], new)` moves the
//!   pages and leaves the old mapping in place, empty: zeros, or missing pages if registered;
//!   the new mapping is not registered.

mod support;

use support::*;
use wasmshim_linux_abi::consts::madvise::MADV_DONTNEED;
use wasmshim_linux_abi::consts::map::*;
use wasmshim_linux_abi::consts::mremap::{MREMAP_DONTUNMAP, MREMAP_FIXED, MREMAP_MAYMOVE};
use wasmshim_linux_abi::consts::open::{O_CLOEXEC, O_NONBLOCK, O_RDONLY};
use wasmshim_linux_abi::consts::prot::*;
use wasmshim_linux_abi::consts::signal::{BUS_ADRERR, SA_SIGINFO, SIGBUS};
use wasmshim_linux_abi::consts::userfaultfd::*;

const PAGE: u64 = 4096;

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

fn words(w: &[u64]) -> Vec<u8> {
    w.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// `userfaultfd(flags)`.
fn uffd(g: &mut Guest, flags: u64) -> i64 {
    g.syscall(Sysno::userfaultfd, &[flags])
}

/// `UFFDIO_API` with `features`: the result and the struct as the kernel left it.
fn api(g: &mut Guest, fd: i64, api: u64, features: u64) -> (i64, [u64; 3]) {
    let at = g.put(&words(&[api, features, 0]));
    let r = g.syscall(Sysno::ioctl, &[fd as u64, UFFDIO_API, at]);
    (r, [g.u64_at(at), g.u64_at(at + 8), g.u64_at(at + 16)])
}

/// A descriptor past `UFFDIO_API` with `UFFD_FEATURE_SIGBUS`.
fn sigbus_uffd(g: &mut Guest) -> i64 {
    let fd = uffd(g, O_CLOEXEC | UFFD_USER_MODE_ONLY);
    assert!(fd >= 0, "{fd}");
    assert_eq!(api(g, fd, UFFD_API, UFFD_FEATURE_SIGBUS).0, 0);
    fd
}

/// `UFFDIO_REGISTER`: the result and the ioctls it reported.
fn register(g: &mut Guest, fd: i64, start: u64, len: u64, mode: u64) -> (i64, u64) {
    let at = g.put(&words(&[start, len, mode, 0]));
    let r = g.syscall(Sysno::ioctl, &[fd as u64, UFFDIO_REGISTER, at]);
    (r, g.u64_at(at + 24))
}

fn range_ioctl(g: &mut Guest, fd: i64, req: u64, start: u64, len: u64) -> i64 {
    let at = g.put(&words(&[start, len]));
    g.syscall(Sysno::ioctl, &[fd as u64, req, at])
}

/// `UFFDIO_COPY`: the result and its `copy` field.
fn copy(g: &mut Guest, fd: i64, dst: u64, src: u64, len: u64, mode: u64) -> (i64, i64) {
    let at = g.put(&words(&[dst, src, len, mode, 0]));
    let r = g.syscall(Sysno::ioctl, &[fd as u64, UFFDIO_COPY, at]);
    (r, g.u64_at(at + 32) as i64)
}

/// `UFFDIO_ZEROPAGE`: the result and its `zeropage` field.
fn zeropage(g: &mut Guest, fd: i64, start: u64, len: u64, mode: u64) -> (i64, i64) {
    let at = g.put(&words(&[start, len, mode, 0]));
    let r = g.syscall(Sysno::ioctl, &[fd as u64, UFFDIO_ZEROPAGE, at]);
    (r, g.u64_at(at + 24) as i64)
}

fn mremap(g: &mut Guest, old: u64, old_len: u64, new_len: u64, flags: u64, new: u64) -> i64 {
    g.syscall(Sysno::mremap, &[old, old_len, new_len, flags, new])
}

/// A page of `byte`, in the scratch area.
fn page_of(g: &mut Guest, byte: u8) -> u64 {
    g.put(&[byte; PAGE as usize])
}

/// `true` if `addr` cannot be read and the fault of a load there raises `SIGBUS` with
/// `BUS_ADRERR` at `addr` (the handler must be installed). The scripted CPU faults wherever it
/// is told to, so a page that can be read is never made to fault.
fn missing(g: &mut Guest, addr: u64) -> bool {
    if readable(g, addr) {
        return false;
    }
    assert_eq!(g.fault(addr, false), 0);
    let signals = g.signals();
    let codes = g.fault_codes();
    assert_eq!(signals, [SIGBUS], "{codes:?}");
    assert_eq!(codes, [(addr, BUS_ADRERR)]);
    true
}

/// `true` if user code can read `addr`.
fn readable(g: &mut Guest, addr: u64) -> bool {
    g.try_bytes(addr, 1).is_some()
}

const RANGE: u64 = (1 << _UFFDIO_WAKE) | (1 << _UFFDIO_COPY) | (1 << _UFFDIO_ZEROPAGE);

#[test]
fn the_api_comes_first_and_once() {
    run(|g| {
        assert_eq!(uffd(g, 0x8), -EINVAL, "an unknown flag");
        let fd = uffd(g, O_CLOEXEC | O_NONBLOCK | UFFD_USER_MODE_ONLY);
        assert!(fd >= 0, "{fd}");
        assert_eq!(
            g.readlink(&format!("/proc/self/fd/{fd}")).1,
            b"anon_inode:[userfaultfd]"
        );
        let a = anon(g, 1);
        assert_eq!(
            register(g, fd, a, PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            -EINVAL,
            "before UFFDIO_API"
        );
        assert_eq!(
            api(g, fd, 0xab, 0),
            (-EINVAL, [0, 0, 0]),
            "another API: the struct is cleared"
        );
        let (r, [version, features, ioctls]) = api(g, fd, UFFD_API, 0);
        assert_eq!(r, 0);
        assert_eq!(version, UFFD_API);
        assert_ne!(features & UFFD_FEATURE_SIGBUS, 0, "{features:#x}");
        assert_eq!(
            ioctls,
            (1 << _UFFDIO_REGISTER) | (1 << _UFFDIO_UNREGISTER) | (1 << _UFFDIO_API)
        );
        assert_eq!(api(g, fd, UFFD_API, 0).0, -EINVAL, "only once");
        // A feature there is not.
        let other = uffd(g, UFFD_USER_MODE_ONLY);
        assert_eq!(api(g, other, UFFD_API, 1 << 40), (-EINVAL, [0, 0, 0]));
        // Nothing to read, and nothing to write.
        let buf = g.alloc(32);
        assert_eq!(g.read(fd, buf, 32), -EAGAIN);
        assert_eq!(g.write(fd, buf, 32), -EINVAL);
    });
}

#[test]
fn a_registered_page_that_holds_nothing_raises_sigbus_until_filled() {
    run(|g| {
        let fd = sigbus_uffd(g);
        let a = anon(g, 4);
        g.write_mem(a, b"there before");
        assert_eq!(
            register(g, fd, a, 4 * PAGE, UFFDIO_REGISTER_MODE_MISSING),
            (0, RANGE)
        );
        assert_eq!(g.handle(SIGBUS, SA_SIGINFO), 0);
        assert_eq!(
            g.bytes(a, 12usize),
            b"there before",
            "a page with bytes stays"
        );
        assert!(readable(g, a));
        for p in 1..4 {
            assert!(missing(g, a + p * PAGE + 8), "page {p}");
            assert!(!readable(g, a + p * PAGE));
        }
        // The kernel's own access to a missing page: EFAULT.
        let (_, _, w) = g.pipe2(0);
        assert_eq!(g.write(w, a + PAGE, 16), -EFAULT);

        let src = page_of(g, 0x5a);
        assert_eq!(copy(g, fd, a + PAGE, src, PAGE, 0), (0, PAGE as i64));
        assert_eq!(g.bytes(a + PAGE, PAGE), vec![0x5a; PAGE as usize]);
        assert!(readable(g, a + PAGE));
        assert_eq!(
            copy(g, fd, a + PAGE, src, PAGE, 0),
            (-EEXIST, -EEXIST),
            "a page that is there"
        );
        assert_eq!(zeropage(g, fd, a + 2 * PAGE, PAGE, 0), (0, PAGE as i64));
        assert_eq!(g.bytes(a + 2 * PAGE, PAGE), vec![0; PAGE as usize]);
        assert!(readable(g, a + 2 * PAGE));
        assert_eq!(zeropage(g, fd, a + 2 * PAGE, PAGE, 0), (-EEXIST, -EEXIST));
        // Writable as the mapping is.
        g.write_mem(a + 2 * PAGE, b"written");
        // The last page: still missing.
        assert!(missing(g, a + 3 * PAGE));
    });
}

#[test]
fn a_copy_stops_at_the_first_page_that_is_there() {
    run(|g| {
        let fd = sigbus_uffd(g);
        let a = anon(g, 4);
        assert_eq!(
            register(g, fd, a, 4 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        let src = g.put(&[7u8; 4 * PAGE as usize]);
        assert_eq!(copy(g, fd, a + 2 * PAGE, src, PAGE, 0).0, 0);
        // Pages 0 and 1 copied, page 2 there: the bytes so far, and EAGAIN.
        assert_eq!(
            copy(g, fd, a, src, 4 * PAGE, UFFDIO_COPY_MODE_DONTWAKE),
            (-EAGAIN, 2 * PAGE as i64)
        );
        assert_eq!(g.bytes(a + PAGE, PAGE), vec![7; PAGE as usize]);
        assert_eq!(g.handle(SIGBUS, SA_SIGINFO), 0);
        assert!(
            missing(g, a + 3 * PAGE),
            "nothing past the page that was there"
        );
        assert_eq!(
            zeropage(g, fd, a + 2 * PAGE, 2 * PAGE, UFFDIO_ZEROPAGE_MODE_DONTWAKE),
            (-EEXIST, -EEXIST)
        );
        assert_eq!(range_ioctl(g, fd, UFFDIO_WAKE, a, 4 * PAGE), 0);
    });
}

#[test]
fn copy_and_zeropage_check_what_they_are_given() {
    run(|g| {
        let fd = sigbus_uffd(g);
        let a = anon(g, 2);
        let plain = anon(g, 1);
        assert_eq!(
            register(g, fd, a, 2 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        let src = page_of(g, 1);
        assert_eq!(copy(g, fd, a + 1, src, PAGE, 0).0, -EINVAL, "unaligned");
        assert_eq!(copy(g, fd, a, src, 0, 0).0, -EINVAL, "empty");
        assert_eq!(copy(g, fd, a, src, 100, 0).0, -EINVAL, "a part of a page");
        assert_eq!(copy(g, fd, a, src, PAGE, 4).0, -EINVAL, "an unknown mode");
        assert_eq!(copy(g, fd, a, src, PAGE, UFFDIO_COPY_MODE_WP).0, -EINVAL);
        assert_eq!(
            copy(g, fd, a, u64::MAX - 10, PAGE, 0).0,
            -EINVAL,
            "src wraps"
        );
        assert_eq!(
            copy(g, fd, 0x1000, src, PAGE, 0).0,
            -EINVAL,
            "below mmap_min_addr"
        );
        assert_eq!(
            copy(g, fd, 0xffff_ffff_f000, src, 1 << 40, 0).0,
            -EINVAL,
            "past the address space"
        );
        assert_eq!(
            copy(g, fd, plain, src, PAGE, 0),
            (-ENOENT, -ENOENT),
            "not registered"
        );
        assert_eq!(
            copy(g, fd, a, src, 3 * PAGE, 0).0,
            -ENOENT,
            "past the mapping"
        );
        assert_eq!(
            copy(g, fd, a, 0x2000, PAGE, 0),
            (-EFAULT, -EFAULT),
            "src unmapped"
        );
        assert_eq!(zeropage(g, fd, a, PAGE, 2).0, -EINVAL);
        assert_eq!(zeropage(g, fd, plain, PAGE, 0).0, -ENOENT);
        assert_eq!(range_ioctl(g, fd, UFFDIO_WAKE, a + 1, PAGE), -EINVAL);
        // Nothing was filled by any of them.
        assert_eq!(g.handle(SIGBUS, SA_SIGINFO), 0);
        assert!(missing(g, a) && missing(g, a + PAGE));
    });
}

#[test]
fn register_takes_private_anonymous_memory_in_missing_mode() {
    run(|g| {
        let fd = sigbus_uffd(g);
        let a = anon(g, 2);
        let reg = |g: &mut Guest, s, l, m| register(g, fd, s, l, m).0;
        assert_eq!(reg(g, a, 2 * PAGE, 0), -EINVAL, "no mode");
        assert_eq!(reg(g, a, 2 * PAGE, 8), -EINVAL, "an unknown mode");
        assert_eq!(reg(g, a, 2 * PAGE, UFFDIO_REGISTER_MODE_WP), -EINVAL);
        assert_eq!(reg(g, a, 2 * PAGE, UFFDIO_REGISTER_MODE_MINOR), -EINVAL);
        assert_eq!(reg(g, a + 8, PAGE, UFFDIO_REGISTER_MODE_MISSING), -EINVAL);
        assert_eq!(reg(g, a, 100, UFFDIO_REGISTER_MODE_MISSING), -EINVAL);
        let hole = anon(g, 1);
        assert_eq!(g.syscall(Sysno::munmap, &[hole, PAGE]), 0);
        assert_eq!(
            reg(g, hole, PAGE, UFFDIO_REGISTER_MODE_MISSING),
            -ENOMEM,
            "nothing mapped"
        );
        let file = g.open("/bin/prog", O_RDONLY);
        let m = g.mmap(0, PAGE, PROT_READ, MAP_PRIVATE, file, 0) as u64;
        assert_eq!(
            reg(g, m, PAGE, UFFDIO_REGISTER_MODE_MISSING),
            -EINVAL,
            "a file"
        );
        assert_eq!(reg(g, a, 2 * PAGE, UFFDIO_REGISTER_MODE_MISSING), 0);
        assert_eq!(reg(g, a, PAGE, UFFDIO_REGISTER_MODE_MISSING), 0, "again");
        let other = sigbus_uffd(g);
        assert_eq!(
            register(g, other, a, PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            -EBUSY,
            "another descriptor's"
        );
        // A descriptor without UFFD_FEATURE_SIGBUS would wait for a reader of its events,
        // which this kernel does not have.
        let waits = uffd(g, UFFD_USER_MODE_ONLY);
        assert_eq!(api(g, waits, UFFD_API, 0).0, 0);
        let b = anon(g, 1);
        assert_eq!(
            register(g, waits, b, PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            -EOPNOTSUPP
        );
    });
}

#[test]
fn madvise_makes_a_page_missing_again() {
    run(|g| {
        let fd = sigbus_uffd(g);
        let a = anon(g, 2);
        g.write_mem(a, b"gone");
        assert_eq!(
            register(g, fd, a, 2 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        assert_eq!(g.handle(SIGBUS, SA_SIGINFO), 0);
        assert!(readable(g, a));
        assert_eq!(g.syscall(Sysno::madvise, &[a, 2 * PAGE, MADV_DONTNEED]), 0);
        assert!(missing(g, a));
        let src = page_of(g, 3);
        assert_eq!(copy(g, fd, a, src, PAGE, 0).0, 0);
        assert_eq!(g.bytes(a, 1usize), [3]);
    });
}

#[test]
fn mprotect_and_mincore_see_missing_pages() {
    run(|g| {
        let fd = sigbus_uffd(g);
        let a = anon(g, 3);
        g.write_mem(a, b"x");
        assert_eq!(
            register(g, fd, a, 3 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        assert_eq!(g.syscall(Sysno::mprotect, &[a, 3 * PAGE, PROT_READ]), 0);
        let vec = g.alloc(3);
        assert_eq!(g.syscall(Sysno::mincore, &[a, 3 * PAGE, vec]), 0);
        assert_eq!(g.bytes(vec, 3usize), [1, 0, 0]);
        let src = page_of(g, 9);
        assert_eq!(copy(g, fd, a + PAGE, src, PAGE, 0).0, 0);
        assert_eq!(g.bytes(a + PAGE, 1usize), [9]);
        assert!(
            !g.try_write_mem(a + PAGE, b"y"),
            "read-only, as the mapping"
        );
        assert!(!g.try_write_mem(a, b"y"));
        assert_eq!(g.syscall(Sysno::mincore, &[a, 3 * PAGE, vec]), 0);
        assert_eq!(g.bytes(vec, 3usize), [1, 1, 0]);
        assert_eq!(g.handle(SIGBUS, SA_SIGINFO), 0);
        assert!(missing(g, a + 2 * PAGE));
    });
}

#[test]
fn the_registration_ends_by_unregister_close_and_fork() {
    run(|g| {
        assert_eq!(g.handle(SIGBUS, SA_SIGINFO), 0);
        // UFFDIO_UNREGISTER: missing pages read as zeros.
        let fd = sigbus_uffd(g);
        let a = anon(g, 2);
        assert_eq!(
            register(g, fd, a, 2 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        assert!(missing(g, a));
        assert_eq!(range_ioctl(g, fd, UFFDIO_UNREGISTER, a, PAGE), 0);
        assert!(readable(g, a));
        assert_eq!(g.bytes(a, PAGE), vec![0; PAGE as usize]);
        assert!(missing(g, a + PAGE), "the rest stays registered");
        let src = page_of(g, 1);
        assert_eq!(copy(g, fd, a, src, PAGE, 0).0, -ENOENT);
        let nothing = anon(g, 1);
        assert_eq!(g.syscall(Sysno::munmap, &[nothing, PAGE]), 0);
        assert_eq!(range_ioctl(g, fd, UFFDIO_UNREGISTER, nothing, PAGE), 0);
        assert_eq!(range_ioctl(g, fd, UFFDIO_UNREGISTER, a + 1, PAGE), -EINVAL);

        // fork: the child's mappings are not registered; the parent's are.
        let child = g.fork(move |c| {
            assert_eq!(c.bytes(a + PAGE, 4usize), [0; 4]);
        });
        assert!(child > 0);
        assert_eq!(g.wait4(child, 0).1, 0);
        assert!(missing(g, a + PAGE));

        // Closing the descriptor.
        assert_eq!(g.close(fd), 0);
        assert!(readable(g, a + PAGE));
        assert_eq!(g.bytes(a + PAGE, 4usize), [0; 4]);
    });
}

#[test]
fn dontunmap_is_a_move_of_the_same_size() {
    run(|g| {
        let a = anon(g, 2);
        let flags = MREMAP_MAYMOVE | MREMAP_DONTUNMAP;
        assert_eq!(
            mremap(g, a, 2 * PAGE, 2 * PAGE, MREMAP_DONTUNMAP, 0),
            -EINVAL
        );
        assert_eq!(mremap(g, a, 2 * PAGE, PAGE, flags, 0), -EINVAL);
        assert_eq!(mremap(g, a, PAGE, 2 * PAGE, flags, 0), -EINVAL);
        assert_eq!(mremap(g, a, 2 * PAGE, 2 * PAGE, flags | 8, 0), -EINVAL);
    });
}

#[test]
fn dontunmap_leaves_the_old_mapping_empty() {
    run(|g| {
        let a = anon(g, 2);
        g.write_mem(a, b"first");
        g.write_mem(a + PAGE, b"second");
        assert_eq!(g.syscall(Sysno::mprotect, &[a + PAGE, PAGE, PROT_READ]), 0);
        let flags = MREMAP_MAYMOVE | MREMAP_DONTUNMAP;
        let b = mremap(g, a, 2 * PAGE, 2 * PAGE, flags, 0);
        assert!(b > 0 && b as u64 != a, "{b:#x}");
        let b = b as u64;
        assert_eq!(g.bytes(b, 5usize), b"first");
        assert_eq!(g.bytes(b + PAGE, 6usize), b"second");
        assert!(
            !g.try_write_mem(b + PAGE, b"x"),
            "each page keeps its permissions"
        );
        assert_eq!(
            g.bytes(a, PAGE),
            vec![0; PAGE as usize],
            "the old pages: zeros"
        );
        assert_eq!(g.bytes(a + PAGE, 6usize), [0; 6]);
        assert!(!g.try_write_mem(a + PAGE, b"x"), "and their permissions");
        g.write_mem(a, b"again");

        // MREMAP_FIXED, over a mapping in the way.
        let c = anon(g, 2);
        g.write_mem(c, b"in the way");
        assert_eq!(mremap(g, a, PAGE, PAGE, flags | MREMAP_FIXED, c), c as i64);
        assert_eq!(g.bytes(c, 5usize), b"again");
        assert_eq!(g.bytes(a, 5usize), [0; 5]);

        // A shared mapping keeps its pages in both places.
        let s = g.mmap(
            0,
            PAGE,
            PROT_READ | PROT_WRITE,
            MAP_SHARED | MAP_ANONYMOUS,
            -1,
            0,
        ) as u64;
        g.write_mem(s, b"shared");
        let t = mremap(g, s, PAGE, PAGE, flags, 0) as u64;
        assert_eq!(g.bytes(t, 6usize), b"shared");
        g.write_mem(t, b"SHARED");
        assert_eq!(g.bytes(s, 6usize), b"SHARED");
    });
}

#[test]
fn dontunmap_of_a_registered_range_leaves_missing_pages() {
    run(|g| {
        let fd = sigbus_uffd(g);
        // As a moving collector does: the live pages move to a second range, and each one is
        // copied back when touched.
        let space = anon(g, 3);
        g.write_mem(space, b"live 0");
        g.write_mem(space + 2 * PAGE, b"live 2");
        let from = anon(g, 3);
        assert_eq!(
            mremap(
                g,
                space,
                3 * PAGE,
                3 * PAGE,
                MREMAP_MAYMOVE | MREMAP_DONTUNMAP | MREMAP_FIXED,
                from
            ),
            from as i64
        );
        assert_eq!(
            register(g, fd, space, 3 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        assert_eq!(g.handle(SIGBUS, SA_SIGINFO), 0);
        for p in 0..3 {
            assert!(missing(g, space + p * PAGE), "page {p}");
        }
        assert_eq!(g.bytes(from + 2 * PAGE, 6usize), b"live 2");
        assert_eq!(copy(g, fd, space + 2 * PAGE, from + 2 * PAGE, PAGE, 0).0, 0);
        assert_eq!(g.bytes(space + 2 * PAGE, 6usize), b"live 2");

        // Registered first, then moved: the same; the new mapping is not registered.
        let lin = anon(g, 2);
        g.write_mem(lin, b"linear");
        assert_eq!(
            register(g, fd, lin, 2 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        let shadow = mremap(
            g,
            lin,
            2 * PAGE,
            2 * PAGE,
            MREMAP_MAYMOVE | MREMAP_DONTUNMAP,
            0,
        );
        assert!(shadow > 0);
        let shadow = shadow as u64;
        assert!(missing(g, lin) && missing(g, lin + PAGE));
        assert_eq!(g.bytes(shadow, 6usize), b"linear");
        assert!(readable(g, shadow + PAGE), "zeros, not missing");
        let src = page_of(g, 1);
        assert_eq!(copy(g, fd, shadow, src, PAGE, 0).0, -ENOENT);
    });
}

#[test]
fn a_plain_move_of_a_registered_range_keeps_missing_pages_as_zeros() {
    run(|g| {
        let fd = sigbus_uffd(g);
        let a = anon(g, 2);
        g.write_mem(a, b"kept");
        assert_eq!(
            register(g, fd, a, 2 * PAGE, UFFDIO_REGISTER_MODE_MISSING).0,
            0
        );
        let b = anon(g, 2);
        assert_eq!(
            mremap(g, a, 2 * PAGE, 2 * PAGE, MREMAP_MAYMOVE | MREMAP_FIXED, b),
            b as i64
        );
        assert_eq!(g.bytes(b, 4usize), b"kept");
        assert_eq!(g.bytes(b + PAGE, 4usize), [0; 4], "not registered there");
        assert!(!readable(g, a), "the old range is gone");
        let src = page_of(g, 1);
        assert_eq!(copy(g, fd, b + PAGE, src, PAGE, 0).0, -ENOENT);
    });
}
