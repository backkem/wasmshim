//! Mount namespaces and propagation (mount_namespaces(7), mount(2), unshare(2), setns(2), the
//! kernel's sharedsubtree.rst): a copy of the table per namespace, the process's root and
//! working directory moved into it, a namespace gone with what held it; shared, slave, private
//! and unbindable mounts, and mounts, binds and unmounts propagated between peers and to
//! slaves, as `mountinfo` shows them.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_CREAT, O_RDONLY, O_WRONLY};

const CLONE_NEWNS: u64 = 0x0002_0000;

fn mount(g: &mut Guest, source: &str, target: &str, ty: &str, flags: u64) -> i64 {
    let (s, t) = (g.cstr(source), g.cstr(target));
    let ty = if ty.is_empty() { 0 } else { g.cstr(ty) };
    g.syscall(Sysno::mount, &[s, t, ty, flags, 0])
}

fn umount(g: &mut Guest, target: &str, flags: u64) -> i64 {
    let t = g.cstr(target);
    g.syscall(Sysno::umount2, &[t, flags])
}

fn unshare(g: &mut Guest, flags: u64) -> i64 {
    g.syscall(Sysno::unshare, &[flags])
}

fn read(g: &mut Guest, path: &str) -> Result<String, i64> {
    let fd = g.openat(AT_FDCWD, path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let text = String::from_utf8(g.read_vec(fd, 1 << 16)).unwrap();
    g.close(fd);
    Ok(text)
}

fn write_file(g: &mut Guest, path: &str, text: &str) -> i64 {
    let fd = g.openat(AT_FDCWD, path, O_WRONLY | O_CREAT, 0o644);
    if fd < 0 {
        return fd;
    }
    g.write_all(fd, text.as_bytes());
    g.close(fd);
    0
}

/// `mountinfo`'s rows, split at spaces.
fn mountinfo(g: &mut Guest) -> Vec<Vec<String>> {
    read(g, "/proc/self/mountinfo")
        .unwrap()
        .lines()
        .map(|l| l.split(' ').map(str::to_owned).collect())
        .collect()
}

/// The mountpoints `mountinfo` lists, in order.
fn points(g: &mut Guest) -> Vec<String> {
    mountinfo(g).into_iter().map(|r| r[4].clone()).collect()
}

/// The child's exit status (0 if every assertion in it held).
fn reap(g: &mut Guest, pid: i64) -> u32 {
    let (r, status) = g.wait4(pid, 0);
    assert_eq!(r, pid);
    status
}

/// unshare(CLONE_NEWNS) gives the caller a copy of its table: the same mounts in the same
/// places under new ids, its parents and order kept; a mount made in it is not seen by the
/// first namespace, nor the first's afterwards by it.
#[test]
fn unshare_copies_the_table() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(g.mkdir("/data/later", 0o755), 0);
        // Child to parent, and parent to child.
        let (_, up_r, up_w) = g.pipe2(0);
        let (_, down_r, down_w) = g.pipe2(0);
        let child = g.fork(move |g| {
            let before = mountinfo(g);
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            let after = mountinfo(g);
            assert_eq!(after.len(), before.len());
            for (b, a) in before.iter().zip(&after) {
                assert_ne!(a[0], b[0], "a copy has an id of its own");
                assert_eq!(a[2..], b[2..], "and is the same mount otherwise");
            }
            // Each row's parent is a row of the copy; the root is its own parent.
            assert_eq!(after[0][0], after[0][1]);
            for row in &after[1..] {
                assert!(after.iter().any(|p| p[0] == row[1]), "{row:?}");
            }
            assert_eq!(mount(g, "none", "/data/m", "tmpfs", 0), 0);
            assert_eq!(write_file(g, "/data/m/f", "x"), 0);
            assert!(points(g).contains(&"/data/m".to_owned()));
            // The first namespace mounts after the copy: not seen here.
            g.write_all(up_w, b"1");
            assert_eq!(g.read_vec(down_r, 1), b"2");
            assert!(!points(g).contains(&"/data/later".to_owned()));
            g.exit(0);
        });
        assert_eq!(g.read_vec(up_r, 1), b"1");
        assert_eq!(mount(g, "none", "/data/later", "tmpfs", 0), 0);
        g.write_all(down_w, b"2");
        assert_eq!(reap(g, child), 0);
        assert_eq!(g.stat("/data/m/f").0, -ENOENT);
        assert!(!points(g).contains(&"/data/m".to_owned()));
        assert_eq!(umount(g, "/data/later", 0), 0);
        g.exit(0);
    });
}

/// clone(CLONE_NEWNS) gives the child a copy, as unshare does in it.
#[test]
fn clone_with_newns_gives_the_child_a_copy() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        let ids: Vec<String> = mountinfo(g).into_iter().map(|r| r[0].clone()).collect();
        let child = g.clone_with(CLONE_NEWNS, move |g| {
            let mine: Vec<String> = mountinfo(g).into_iter().map(|r| r[0].clone()).collect();
            assert_eq!(mine.len(), ids.len());
            assert!(mine.iter().all(|m| !ids.contains(m)));
            assert_eq!(mount(g, "none", "/data/m", "tmpfs", 0), 0);
            g.exit(0);
        });
        assert!(child > 0, "{child}");
        assert_eq!(reap(g, child), 0);
        assert!(!points(g).contains(&"/data/m".to_owned()));
        g.exit(0);
    });
}

/// Both ask for CAP_SYS_ADMIN.
#[test]
fn a_new_namespace_asks_for_cap_sys_admin() {
    run(|g| {
        let child = g.fork(|g| {
            // capset: everything but CAP_SYS_ADMIN (21).
            let hdr = g.put(&[0x22, 0x05, 0x08, 0x20, 0, 0, 0, 0]);
            let all: u64 = (1 << 41) - 1;
            let keep = all & !(1 << 21);
            let mut data = Vec::new();
            for word in [
                keep as u32,
                keep as u32,
                0,
                (keep >> 32) as u32,
                (keep >> 32) as u32,
                0,
            ] {
                data.extend_from_slice(&word.to_le_bytes());
            }
            let d = g.put(&data);
            assert_eq!(g.syscall(Sysno::capset, &[hdr, d]), 0);
            assert_eq!(unshare(g, CLONE_NEWNS), -EPERM);
            assert_eq!(g.clone_with(CLONE_NEWNS, |g| g.exit(0)), -EPERM);
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}

/// The caller's working directory moves to its copy: a mount it is in is busy in the new
/// namespace, and free once it leaves.
#[test]
fn the_working_directory_moves_to_the_copy() {
    run(|g| {
        assert_eq!(g.mkdir("/data/w", 0o755), 0);
        let child = g.fork(|g| {
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            assert_eq!(mount(g, "none", "/data/w", "tmpfs", 0), 0);
            assert_eq!(g.chdir("/data/w"), 0);
            assert_eq!(write_file(g, "here", "x"), 0);
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            assert_eq!(g.getcwd(), (8, b"/data/w".to_vec()));
            assert_eq!(read(g, "here"), Ok("x".to_owned()));
            assert_eq!(umount(g, "/data/w", 0), -EBUSY);
            assert_eq!(g.chdir("/"), 0);
            assert_eq!(umount(g, "/data/w", 0), 0);
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}

/// A namespace goes with its last process: its mounts' ids are free for the next copy.
#[test]
fn a_namespace_goes_with_its_last_process() {
    run(|g| {
        let first = |g: &mut Guest| -> String {
            let (_, rfd, wfd) = g.pipe2(0);
            let child = g.fork(move |g| {
                assert_eq!(unshare(g, CLONE_NEWNS), 0);
                let id = mountinfo(g)[0][0].clone();
                g.write_all(wfd, id.as_bytes());
                g.exit(0);
            });
            assert_eq!(reap(g, child), 0);
            g.close(wfd);
            String::from_utf8(g.read_vec(rfd, 64)).unwrap()
        };
        let a = first(g);
        let b = first(g);
        assert_eq!(a, b, "the first copy's mounts were freed");
        // A process that unshares twice frees the namespace it leaves.
        let child = g.fork(|g| {
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            let one = mountinfo(g)[0][0].clone();
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            let three = mountinfo(g)[0][0].clone();
            assert_eq!(one, three);
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}
