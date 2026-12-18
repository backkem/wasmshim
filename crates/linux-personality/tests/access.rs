//! `access(2)`, `faccessat(2)` and `faccessat2(2)` as Linux answers them: the permission bits of
//! the class the caller falls in, an access list, search permission along the path, the real
//! ids (or the file system ids with `AT_EACCESS`), and the capabilities that override them.
//! Every answer here is the one a reference arm64 machine (Linux 6.12) gave the same calls.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_CREAT, O_WRONLY};

const AT_FDCWD: i64 = -100;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const AT_EACCESS: u64 = 0x200;
const EACCES: i64 = -13;
const ENOENT: i64 = -2;
const EINVAL: i64 = -22;
const R: u64 = 4;
const W: u64 = 2;
const X: u64 = 1;
const PR_SET_KEEPCAPS: u64 = 8;
const CAP_DAC_OVERRIDE: u32 = 1;
const CAP_DAC_READ_SEARCH: u32 = 2;

fn access(g: &mut Guest, path: &str, mode: u64) -> i64 {
    let p = g.cstr(path);
    g.syscall(Sysno::faccessat, &[AT_FDCWD as u64, p, mode])
}

fn access2(g: &mut Guest, path: &str, mode: u64, flags: u64) -> i64 {
    let p = g.cstr(path);
    g.syscall(Sysno::faccessat2, &[AT_FDCWD as u64, p, mode, flags])
}

/// The answers for `F R W X RW`, by `access(2)` and with `AT_EACCESS`, as 0 or the error's
/// negated number.
fn row(g: &mut Guest, path: &str) -> ([i64; 5], [i64; 5]) {
    let modes = [0, R, W, X, R | W];
    (
        modes.map(|m| access(g, path, m)),
        modes.map(|m| access2(g, path, m, AT_EACCESS)),
    )
}

fn make(g: &mut Guest, path: &str, mode: u64, uid: u32, gid: u32) {
    let fd = g.open(path, O_CREAT | O_WRONLY);
    assert!(fd >= 0, "{path}: {fd}");
    g.close(fd);
    chown_mod(g, path, mode, uid, gid);
}

fn dir(g: &mut Guest, path: &str, mode: u64, uid: u32, gid: u32) {
    assert_eq!(g.mkdir(path, 0o700), 0, "{path}");
    chown_mod(g, path, mode, uid, gid);
}

fn chown_mod(g: &mut Guest, path: &str, mode: u64, uid: u32, gid: u32) {
    let p = g.cstr(path);
    let (u, gr) = (u64::from(uid), u64::from(gid));
    assert_eq!(
        g.syscall(Sysno::fchownat, &[AT_FDCWD as u64, p, u, gr, 0]),
        0
    );
    assert_eq!(g.syscall(Sysno::fchmodat, &[AT_FDCWD as u64, p, mode]), 0);
}

fn acl(g: &mut Guest, path: &str, entries: &[(u16, u16, u32)]) {
    let mut v = 2u32.to_le_bytes().to_vec();
    for &(t, p, i) in entries {
        v.extend(t.to_le_bytes());
        v.extend(p.to_le_bytes());
        v.extend(i.to_le_bytes());
    }
    let (p, n, b) = (g.cstr(path), g.cstr("system.posix_acl_access"), g.put(&v));
    let len = v.len() as u64;
    assert_eq!(g.syscall(Sysno::setxattr, &[p, n, b, len, 0]), 0, "{path}");
}

/// The effective set becomes exactly `caps`, the permitted set kept.
fn effective(g: &mut Guest, caps: &[u32]) {
    let hdr = g.put(&[0x22, 0x05, 0x08, 0x20, 0, 0, 0, 0]);
    let data = g.alloc(24);
    assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), 0);
    let mut d: Vec<u8> = g.bytes(data, 24);
    d[0..4].fill(0);
    d[12..16].fill(0);
    for &c in caps {
        let byte = 12 * (c as usize / 32) + (c as usize % 32) / 8;
        d[byte] |= 1 << (c % 8);
    }
    let data = g.put(&d);
    assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
}

fn in_child(g: &mut Guest, body: impl FnOnce(&mut Guest) + Send + 'static) {
    let child = g.fork(body);
    assert_eq!(g.wait4(child, 0), (child, 0), "the child failed");
}

const OK: i64 = 0;
const NO: i64 = EACCES;

/// The files of the reference run: their names, modes and owners; three access lists.
fn files(g: &mut Guest) {
    dir(g, "/acc", 0o755, 0, 0);
    make(g, "/acc/f0000", 0o000, 0, 0);
    make(g, "/acc/f0644", 0o644, 0, 0);
    make(g, "/acc/f0100", 0o100, 0, 0);
    make(g, "/acc/f0001", 0o001, 0, 0);
    make(g, "/acc/own0600", 0o600, 1000, 1000);
    make(g, "/acc/own0060", 0o060, 1000, 2000);
    make(g, "/acc/grp0040", 0o040, 0, 3000);
    dir(g, "/acc/d0000", 0o000, 0, 0);
    dir(g, "/acc/d0700", 0o700, 0, 0);
    make(g, "/acc/d0700/in", 0o644, 0, 0);
    dir(g, "/acc/d0711", 0o711, 0, 0);
    make(g, "/acc/d0711/in", 0o644, 0, 0);
    // user::rw- user:1000:rwx group::r-- mask::r-- other::---
    make(g, "/acc/faclmask", 0o640, 0, 0);
    acl(
        g,
        "/acc/faclmask",
        &[
            (1, 6, 0),
            (2, 7, 1000),
            (4, 4, 0),
            (0x10, 4, 0),
            (0x20, 0, 0),
        ],
    );
    // user::rw- group::--- group:3000:-w- group:4000:r-- mask::rw- other::r--
    make(g, "/acc/faclgrp", 0o604, 0, 0);
    acl(
        g,
        "/acc/faclgrp",
        &[
            (1, 6, 0),
            (4, 0, 0),
            (8, 2, 3000),
            (8, 4, 4000),
            (0x10, 6, 0),
            (0x20, 4, 0),
        ],
    );
    // A directory only user 1000 may search: user::rwx user:1000:--x mask::--x other::---
    dir(g, "/acc/dacl", 0o700, 0, 0);
    make(g, "/acc/dacl/in", 0o644, 0, 0);
    acl(
        g,
        "/acc/dacl",
        &[
            (1, 7, 0),
            (2, 1, 1000),
            (4, 0, 0),
            (0x10, 1, 0),
            (0x20, 0, 0),
        ],
    );
    assert_eq!(g.symlink("nowhere", "/acc/dang"), 0);
    assert_eq!(g.symlink("f0000", "/acc/lnk0"), 0);
}

#[test]
fn root_reads_and_writes_anything_and_executes_what_has_an_execute_bit() {
    run(|g| {
        files(g);
        let all = ([OK, OK, OK, NO, OK], [OK, OK, OK, NO, OK]);
        assert_eq!(row(g, "/acc/f0000"), all);
        assert_eq!(row(g, "/acc/own0600"), all);
        assert_eq!(row(g, "/acc/f0001").0, [OK; 5]);
        assert_eq!(row(g, "/acc/d0000").0, [OK; 5]);
        assert_eq!(row(g, "/acc/d0700/in"), all);
        assert_eq!(row(g, "/acc/dang").0, [ENOENT; 5]);
        assert_eq!(access2(g, "/acc/dang", R | W, AT_SYMLINK_NOFOLLOW), OK);
        assert_eq!(access2(g, "/acc/lnk0", X, AT_SYMLINK_NOFOLLOW), OK);
        assert_eq!(access(g, "/acc/f0644", 8), EINVAL);
        assert_eq!(access2(g, "/acc/f0644", R, 0x400), EINVAL);
        assert_eq!(access2(g, "/acc/f0644", R, 0x8000), EINVAL);
    });
}

#[test]
fn another_user_is_answered_by_its_class_its_lists_and_the_path() {
    run(|g| {
        files(g);
        in_child(g, |g| {
            let groups = g.put(&3000u32.to_le_bytes());
            assert_eq!(g.syscall(Sysno::setgroups, &[1, groups]), 0);
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            let r = |g: &mut Guest, p: &str| row(g, p).0;
            assert_eq!(r(g, "/acc/f0000"), [OK, NO, NO, NO, NO]);
            assert_eq!(r(g, "/acc/f0644"), [OK, OK, NO, NO, NO]);
            assert_eq!(r(g, "/acc/f0100"), [OK, NO, NO, NO, NO]);
            assert_eq!(r(g, "/acc/f0001"), [OK, NO, NO, OK, NO]);
            assert_eq!(r(g, "/acc/own0600"), [OK, OK, OK, NO, OK]);
            // The owner's bits decide for the owner, though its group's would grant.
            assert_eq!(r(g, "/acc/own0060"), [OK, NO, NO, NO, NO]);
            assert_eq!(r(g, "/acc/grp0040"), [OK, OK, NO, NO, NO]);
            assert_eq!(r(g, "/acc/d0700"), [OK, NO, NO, NO, NO]);
            assert_eq!(r(g, "/acc/d0700/in"), [NO; 5]);
            assert_eq!(r(g, "/acc/d0711"), [OK, NO, NO, OK, NO]);
            assert_eq!(r(g, "/acc/d0711/in"), [OK, OK, NO, NO, NO]);
            assert_eq!(r(g, "/acc/faclmask"), [OK, OK, NO, NO, NO]);
            // A group entry that matches decides: read refused though others may read.
            assert_eq!(r(g, "/acc/faclgrp"), [OK, NO, OK, NO, NO]);
            assert_eq!(r(g, "/acc/dacl"), [OK, NO, NO, OK, NO]);
            assert_eq!(r(g, "/acc/dacl/in"), [OK, OK, NO, NO, NO]);
            assert_eq!(r(g, "/acc/lnk0"), [OK, NO, NO, NO, NO]);
            assert_eq!(access2(g, "/acc/lnk0", R, AT_SYMLINK_NOFOLLOW), OK);
            assert_eq!(access(g, "/acc/d0000/x", 0), NO);
            assert_eq!(access(g, "/acc/d0700/none", 0), NO);
            assert_eq!(access(g, "/acc/d0700/.", 0), NO);
        });
    });
}

#[test]
fn access_checks_the_real_ids_and_at_eaccess_the_effective() {
    run(|g| {
        files(g);
        // Real 1000, effective root: a set-user-ID root program.
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 0, 0]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 0, 0]), 0);
            assert_eq!(
                row(g, "/acc/f0000"),
                ([OK, NO, NO, NO, NO], [OK, OK, OK, NO, OK])
            );
            assert_eq!(row(g, "/acc/d0700/in"), ([NO; 5], [OK, OK, OK, NO, OK]));
            assert_eq!(row(g, "/acc/own0060").0, [OK, NO, NO, NO, NO]);
        });
        // Real root, effective 1000: access checks with the permitted set.
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[0, 1000, 0]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[0, 1000, 0]), 0);
            assert_eq!(
                row(g, "/acc/f0000"),
                ([OK, OK, OK, NO, OK], [OK, NO, NO, NO, NO])
            );
            assert_eq!(row(g, "/acc/d0700/in"), ([OK, OK, OK, NO, OK], [NO; 5]));
            assert_eq!(row(g, "/acc/f0001"), ([OK; 5], [OK, NO, NO, OK, NO]));
        });
    });
}

#[test]
fn capabilities_override_by_the_effective_set_alone() {
    run(|g| {
        files(g);
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::prctl, &[PR_SET_KEEPCAPS, 1, 0, 0, 0]), 0);
            assert_eq!(g.syscall(Sysno::setgroups, &[0, 0]), 0);
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            effective(g, &[CAP_DAC_READ_SEARCH]);
            assert_eq!(
                row(g, "/acc/f0000"),
                ([OK, NO, NO, NO, NO], [OK, OK, NO, NO, NO])
            );
            assert_eq!(row(g, "/acc/d0000").1, [OK, OK, NO, OK, NO]);
            assert_eq!(row(g, "/acc/d0700/in").1, [OK, OK, NO, NO, NO]);
            effective(g, &[CAP_DAC_OVERRIDE]);
            assert_eq!(row(g, "/acc/f0000").1, [OK, OK, OK, NO, OK]);
            assert_eq!(row(g, "/acc/f0100").1, [OK; 5]);
            assert_eq!(row(g, "/acc/d0000").1, [OK; 5]);
            assert_eq!(row(g, "/acc/d0700/in"), ([NO; 5], [OK, OK, OK, NO, OK]));
        });
    });
}

/// A file is owned by its maker's file system ids (open(2), mkdir(2)), its group the
/// directory's in a set-group-ID directory, where a directory made is set-group-ID too; so the
/// maker of a file of mode 0600 may read and write it.
#[test]
fn a_new_file_is_its_makers() {
    run(|g| {
        dir(g, "/home", 0o777, 0, 0);
        dir(g, "/shared", 0o2777, 0, 3000);
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            let p = g.cstr("/home/mine");
            let fd = g.syscall(
                Sysno::openat,
                &[AT_FDCWD as u64, p, O_CREAT | O_WRONLY, 0o600],
            );
            assert!(fd >= 0, "{fd}");
            g.close(fd);
            let (r, st) = g.stat("/home/mine");
            assert_eq!(
                (r, st.uid, st.gid, st.mode & 0o7777),
                (0, 1000, 1000, 0o600)
            );
            assert_eq!(access(g, "/home/mine", R | W), OK);
            assert_eq!(g.mkdir("/home/d", 0o700), 0);
            assert_eq!(g.symlink("mine", "/home/l"), 0);
            let (_, st) = g.stat("/home/d");
            assert_eq!((st.uid, st.gid), (1000, 1000));
            assert_eq!(g.mkdir("/shared/d", 0o755), 0);
            let (_, st) = g.stat("/shared/d");
            assert_eq!((st.uid, st.gid, st.mode & 0o7777), (1000, 3000, 0o2755));
            let p = g.cstr("/shared/f");
            let fd = g.syscall(
                Sysno::openat,
                &[AT_FDCWD as u64, p, O_CREAT | O_WRONLY, 0o644],
            );
            g.close(fd);
            let (_, st) = g.stat("/shared/f");
            assert_eq!((st.uid, st.gid, st.mode & 0o7777), (1000, 3000, 0o644));
        });
    });
}

fn mount(g: &mut Guest, source: &str, target: &str, ty: &str, flags: u64) -> i64 {
    let (s, t, ty) = (g.cstr(source), g.cstr(target), g.cstr(ty));
    g.syscall(Sysno::mount, &[s, t, ty, flags, 0])
}

const EROFS: i64 = -30;
const ENAMETOOLONG: i64 = -36;

/// A list whose mask grants nothing (the group bits 0) is not read: the others' bits decide,
/// for a named user and a named group alike. Under a mask of `r--` the named user's empty entry
/// decides.
#[test]
fn a_list_under_an_empty_mask_is_not_read() {
    run(|g| {
        dir(g, "/acc", 0o755, 0, 0);
        make(g, "/acc/user", 0o644, 0, 0);
        acl(
            g,
            "/acc/user",
            &[
                (1, 6, 0),
                (2, 4, 1000),
                (4, 4, 0),
                (0x10, 0, 0),
                (0x20, 4, 0),
            ],
        );
        make(g, "/acc/group", 0o644, 0, 0);
        acl(
            g,
            "/acc/group",
            &[
                (1, 6, 0),
                (4, 4, 0),
                (8, 4, 2000),
                (0x10, 0, 0),
                (0x20, 4, 0),
            ],
        );
        make(g, "/acc/mask-r", 0o644, 0, 0);
        acl(
            g,
            "/acc/mask-r",
            &[
                (1, 6, 0),
                (2, 0, 1000),
                (4, 4, 0),
                (0x10, 4, 0),
                (0x20, 4, 0),
            ],
        );
        let (_, st) = g.stat("/acc/user");
        assert_eq!(st.mode & 0o777, 0o604);
        in_child(g, |g| {
            let groups = g.put(&2000u32.to_le_bytes());
            assert_eq!(g.syscall(Sysno::setgroups, &[1, groups]), 0);
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(access(g, "/acc/user", R), OK);
            assert_eq!(access(g, "/acc/group", R), OK);
            assert_eq!(access(g, "/acc/mask-r", R), NO);
        });
    });
}

/// Write access on a read-only file system is `EROFS` before the permission bits; on a
/// read-only bind mount of a writable one, after them.
#[test]
fn a_read_only_file_system_is_said_before_the_bits_and_a_read_only_mount_after() {
    run(|g| {
        dir(g, "/acc", 0o755, 0, 0);
        dir(g, "/acc/src", 0o755, 0, 0);
        dir(g, "/acc/bind", 0o755, 0, 0);
        dir(g, "/acc/ro", 0o755, 0, 0);
        make(g, "/acc/src/f", 0o444, 0, 0);
        assert_eq!(mount(g, "/acc/src", "/acc/bind", "", 4096), 0);
        assert_eq!(mount(g, "", "/acc/bind", "", 32 | 4096 | 1), 0);
        assert_eq!(mount(g, "tmpfs", "/acc/ro", "tmpfs", 0), 0);
        make(g, "/acc/ro/f", 0o444, 0, 0);
        make(g, "/acc/ro/g", 0o666, 0, 0);
        assert_eq!(mount(g, "", "/acc/ro", "", 32 | 1), 0);
        for p in ["/acc/bind/f", "/acc/ro/f", "/acc/ro/g"] {
            assert_eq!(access(g, p, W), EROFS, "root: {p}");
        }
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(access(g, "/acc/bind/f", W), NO);
            assert_eq!(access(g, "/acc/bind", W), NO);
            assert_eq!(access(g, "/acc/ro/f", W), EROFS);
            assert_eq!(access(g, "/acc/ro/g", W), EROFS);
        });
    });
}

/// A name too long under a directory the caller may not search: `EACCES`, the search first;
/// under one it may, `ENAMETOOLONG`, and so for a directory made there (gk: `mkdir` was not asked
/// of the reference machine).
#[test]
fn a_directory_is_searched_before_a_names_length_counts() {
    run(|g| {
        dir(g, "/acc", 0o755, 0, 0);
        dir(g, "/acc/closed", 0o700, 0, 0);
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            let long = "x".repeat(300);
            assert_eq!(access(g, &format!("/acc/closed/{long}"), 0), NO);
            assert_eq!(access(g, &format!("/acc/closed/{long}/y"), 0), NO);
            assert_eq!(access(g, "/acc/closed/y", 0), NO);
            assert_eq!(access(g, &format!("/acc/{long}"), 0), ENAMETOOLONG);
            assert_eq!(access(g, &format!("/acc/{long}/y"), 0), ENAMETOOLONG);
            assert_eq!(g.mkdir(&format!("/acc/{long}"), 0o755), ENAMETOOLONG);
        });
    });
}

/// A descriptor's magic link is answered for the file it leads to (gk: Linux follows it as any
/// link): a file only root may write, open for reading by another user, is not writable through
/// `/proc/self/fd/<n>`; with `AT_SYMLINK_NOFOLLOW` the link itself is answered.
#[test]
fn a_descriptors_link_is_answered_for_its_file() {
    run(|g| {
        dir(g, "/acc", 0o755, 0, 0);
        make(g, "/acc/f0444", 0o444, 0, 0);
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            let fd = g.open("/acc/f0444", 0);
            assert!(fd >= 0, "{fd}");
            let link = format!("/proc/self/fd/{fd}");
            assert_eq!(access(g, &link, R), OK);
            assert_eq!(access(g, &link, W), NO);
            assert_eq!(access2(g, &link, W, AT_SYMLINK_NOFOLLOW), OK);
        });
    });
}

/// Every kind of inode another user makes is its file system user's, and in a set-group-ID
/// directory the directory's group: a FIFO, a symbolic link and a bound socket made by user
/// 1000, a device node made by root under group 2000 (inode(7), mkdir(2)).
#[test]
fn every_kind_of_new_inode_is_its_makers_and_its_directorys_group() {
    run(|g| {
        dir(g, "/shared", 0o2777, 0, 3000);
        let mknod = |g: &mut Guest, path: &str, mode: u64, dev: u64| {
            let p = g.cstr(path);
            g.syscall(Sysno::mknodat, &[AT_FDCWD as u64, p, mode, dev])
        };
        in_child(g, move |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[2000, 2000, 2000]), 0);
            assert_eq!(mknod(g, "/shared/dev", 0o020_644, (1 << 8) | 3), 0);
            let (_, st) = g.stat("/shared/dev");
            assert_eq!((st.uid, st.gid), (0, 3000));
        });
        in_child(g, move |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(mknod(g, "/shared/fifo", 0o010_644, 0), 0);
            assert_eq!(g.symlink("fifo", "/shared/link"), 0);
            let sock = g.syscall(Sysno::socket, &[1, 1, 0]);
            assert!(sock >= 0, "{sock}");
            let mut addr = 1u16.to_le_bytes().to_vec();
            addr.extend(b"/shared/sock\0");
            let a = g.put(&addr);
            assert_eq!(
                g.syscall(Sysno::bind, &[sock as u64, a, addr.len() as u64]),
                0
            );
            for path in ["/shared/fifo", "/shared/link", "/shared/sock"] {
                let (r, st) = g.stat_at(AT_FDCWD as i32, path, AT_SYMLINK_NOFOLLOW);
                assert_eq!((r, st.uid, st.gid), (0, 1000, 3000), "{path}");
            }
        });
    });
}

/// `faccessat2(2)`'s other forms: a path relative to a directory's descriptor, the descriptor
/// itself with `AT_EMPTY_PATH`, a mode of 0 (existence alone), and execute on a `noexec` mount.
#[test]
fn access_by_a_descriptor_a_relative_path_and_on_a_noexec_mount() {
    run(|g| {
        dir(g, "/acc", 0o755, 0, 0);
        make(g, "/acc/f0644", 0o644, 0, 0);
        make(g, "/acc/f0755", 0o755, 0, 0);
        dir(g, "/acc/nx", 0o755, 0, 0);
        assert_eq!(mount(g, "tmpfs", "/acc/nx", "tmpfs", 8), 0);
        make(g, "/acc/nx/f0755", 0o755, 0, 0);
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            let d = g.open("/acc", 0o200_000);
            assert!(d >= 0, "{d}");
            let at = |g: &mut Guest, path: &str, mode: u64, flags: u64| {
                let p = g.cstr(path);
                g.syscall(Sysno::faccessat2, &[d as u64, p, mode, flags])
            };
            assert_eq!(at(g, "f0644", R, 0), OK);
            assert_eq!(at(g, "f0644", W, 0), NO);
            assert_eq!(at(g, "none", 0, 0), ENOENT);
            assert_eq!(at(g, "f0644", 0, 0), OK);
            let f = g.open("/acc/f0644", 0);
            let empty = |g: &mut Guest, mode: u64| {
                let p = g.cstr("");
                g.syscall(Sysno::faccessat2, &[f as u64, p, mode, 0x1000])
            };
            assert_eq!(empty(g, R), OK);
            assert_eq!(empty(g, W), NO);
            assert_eq!(access(g, "/acc/f0755", X), OK);
            assert_eq!(access(g, "/acc/nx/f0755", X), NO);
            assert_eq!(access(g, "/acc/nx/f0755", R), OK);
        });
    });
}
