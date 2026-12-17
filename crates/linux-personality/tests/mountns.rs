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
const CLONE_FS: u64 = 0x200;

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

const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
const MNT_DETACH: u64 = 2;

/// The optional fields of the row whose mountpoint is `point` (the last such row).
fn optional(g: &mut Guest, point: &str) -> Vec<String> {
    let rows = mountinfo(g);
    let row = rows
        .iter()
        .rev()
        .find(|r| r[4] == point)
        .unwrap_or_else(|| panic!("no {point} in {rows:?}"));
    let dash = row.iter().position(|f| f == "-").unwrap();
    row[6..dash].to_vec()
}

/// MS_SHARED, MS_SLAVE, MS_PRIVATE and MS_UNBINDABLE, with MS_REC each mount under the target
/// too: shared mounts get groups numbered from 1 in the order of the tree; `mountinfo` says
/// each state. The target must be a mount's root, and the call name one of the four alone.
#[test]
fn the_four_propagation_types() {
    run(|g| {
        assert_eq!(g.mkdir("/data/a", 0o755), 0);
        assert_eq!(mount(g, "none", "/data/a", "tmpfs", 0), 0);
        assert_eq!(mount(g, "", "/", "", MS_SHARED | MS_REC), 0);
        assert_eq!(optional(g, "/"), ["shared:1"]);
        assert_eq!(optional(g, "/proc"), ["shared:2"]);
        assert_eq!(optional(g, "/sys"), ["shared:3"]);
        assert_eq!(optional(g, "/data/a"), ["shared:4"]);
        // A shared mount with no peer made a slave is private.
        assert_eq!(mount(g, "", "/data/a", "", MS_SLAVE), 0);
        assert!(optional(g, "/data/a").is_empty());
        assert_eq!(mount(g, "", "/data/a", "", MS_UNBINDABLE), 0);
        assert_eq!(optional(g, "/data/a"), ["unbindable"]);
        assert_eq!(mount(g, "", "/data/a", "", MS_SHARED), 0);
        assert_eq!(optional(g, "/data/a"), ["shared:4"], "the lowest free id");
        assert_eq!(mount(g, "", "/data/a", "", MS_PRIVATE | MS_NOSUID), 0);
        assert!(optional(g, "/data/a").is_empty());
        // Not a mount's root; two types; a type with MS_RDONLY.
        assert_eq!(mount(g, "", "/data", "", MS_SHARED), -EINVAL);
        assert_eq!(mount(g, "", "/data/a", "", MS_SHARED | MS_SLAVE), -EINVAL);
        assert_eq!(mount(g, "", "/data/a", "", MS_SHARED | MS_RDONLY), -EINVAL);
        g.exit(0);
    });
}

/// A mount on a shared mount is propagated to its peers, and an unmount with it: a bind of
/// a shared mount is its peer.
#[test]
fn mounts_and_unmounts_reach_peers() {
    run(|g| {
        for d in ["/data/a", "/data/b"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "none", "/data/a", "tmpfs", 0), 0);
        assert_eq!(g.mkdir("/data/a/x", 0o755), 0);
        assert_eq!(mount(g, "", "/data/a", "", MS_SHARED), 0);
        assert_eq!(mount(g, "/data/a", "/data/b", "", MS_BIND), 0);
        assert_eq!(optional(g, "/data/b"), optional(g, "/data/a"));
        assert_eq!(mount(g, "inner", "/data/a/x", "tmpfs", 0), 0);
        assert_eq!(write_file(g, "/data/a/x/f", "seen"), 0);
        assert_eq!(read(g, "/data/b/x/f"), Ok("seen".to_owned()));
        let pts = points(g);
        assert_eq!(&pts[pts.len() - 2..], ["/data/a/x", "/data/b/x"]);
        // The two are peers too: a new group of their own.
        assert_eq!(optional(g, "/data/a/x"), optional(g, "/data/b/x"));
        assert_ne!(optional(g, "/data/a/x"), optional(g, "/data/a"));
        // A busy copy keeps the whole unmount from happening.
        assert_eq!(g.chdir("/data/b/x"), 0);
        assert_eq!(umount(g, "/data/a/x", 0), -EBUSY);
        assert_eq!(g.chdir("/"), 0);
        assert_eq!(umount(g, "/data/a/x", 0), 0);
        assert_eq!(g.stat("/data/b/x/f").0, -ENOENT);
        assert!(!points(g).contains(&"/data/b/x".to_owned()));
        g.exit(0);
    });
}

/// What the zygote does: a namespace of its own whose mounts are slaves of the first's. The
/// first's new mounts reach it; its own reach nobody.
#[test]
fn a_slave_namespace_receives_and_sends_nothing() {
    run(|g| {
        for d in ["/data/s", "/data/s/x", "/data/s/y"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "none", "/data/s", "tmpfs", 0), 0);
        for d in ["/data/s/x", "/data/s/y"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "", "/", "", MS_SHARED | MS_REC), 0);
        let (_, up_r, up_w) = g.pipe2(0);
        let (_, down_r, down_w) = g.pipe2(0);
        let child = g.fork(move |g| {
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            // A copy of a shared mount is its peer, until made a slave.
            assert_eq!(optional(g, "/data/s"), ["shared:4"]);
            assert_eq!(mount(g, "", "/", "", MS_SLAVE | MS_REC), 0);
            assert_eq!(optional(g, "/data/s"), ["master:4"]);
            assert_eq!(optional(g, "/"), ["master:1"]);
            assert_eq!(mount(g, "mine", "/data/s/y", "tmpfs", 0), 0);
            g.write_all(up_w, b"1");
            assert_eq!(g.read_vec(down_r, 1), b"2");
            assert!(points(g).contains(&"/data/s/x".to_owned()));
            assert_eq!(optional(g, "/data/s/x"), ["master:5"]);
            g.write_all(up_w, b"3");
            assert_eq!(g.read_vec(down_r, 1), b"4");
            assert!(
                !points(g).contains(&"/data/s/x".to_owned()),
                "the unmount reached it"
            );
            g.exit(0);
        });
        assert_eq!(g.read_vec(up_r, 1), b"1");
        assert!(!points(g).contains(&"/data/s/y".to_owned()));
        assert_eq!(mount(g, "theirs", "/data/s/x", "tmpfs", 0), 0);
        assert_eq!(optional(g, "/data/s/x"), ["shared:5"]);
        g.write_all(down_w, b"2");
        assert_eq!(g.read_vec(up_r, 1), b"3");
        assert_eq!(umount(g, "/data/s/x", 0), 0);
        g.write_all(down_w, b"4");
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}

/// An unbindable mount is not bound (EINVAL), and a recursive bind leaves it and what is
/// under it out.
#[test]
fn unbindable_mounts_are_not_bound() {
    run(|g| {
        for d in ["/data/t", "/data/c"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "none", "/data/t", "tmpfs", 0), 0);
        for d in ["/data/t/u", "/data/t/k"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "u", "/data/t/u", "tmpfs", 0), 0);
        assert_eq!(mount(g, "k", "/data/t/k", "tmpfs", 0), 0);
        assert_eq!(mount(g, "", "/data/t/u", "", MS_UNBINDABLE), 0);
        assert_eq!(mount(g, "/data/t/u", "/data/c", "", MS_BIND), -EINVAL);
        assert_eq!(mount(g, "/data/t", "/data/c", "", MS_BIND | MS_REC), 0);
        let pts = points(g);
        assert!(pts.contains(&"/data/c/k".to_owned()));
        assert!(!pts.contains(&"/data/c/u".to_owned()), "{pts:?}");
        g.exit(0);
    });
}

/// MS_MOVE takes a mount (and those under it) to another place; not one under a shared
/// mount, not into itself, not the root; onto a shared mount it is propagated there.
#[test]
fn a_mount_moves() {
    run(|g| {
        for d in ["/data/m", "/data/to", "/data/p", "/data/q"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "none", "/data/m", "tmpfs", 0), 0);
        assert_eq!(g.mkdir("/data/m/in", 0o755), 0);
        assert_eq!(mount(g, "in", "/data/m/in", "tmpfs", 0), 0);
        assert_eq!(write_file(g, "/data/m/in/f", "x"), 0);
        assert_eq!(mount(g, "/data/m", "/data/to", "", MS_MOVE), 0);
        assert_eq!(read(g, "/data/to/in/f"), Ok("x".to_owned()));
        assert_eq!(g.stat("/data/m/in").0, -ENOENT);
        assert_eq!(mount(g, "/data/to", "/data/to/in", "", MS_MOVE), -ELOOP);
        assert_eq!(
            mount(g, "/data", "/data/p", "", MS_MOVE),
            -EINVAL,
            "not a mount's root"
        );
        assert_eq!(mount(g, "/", "/data/p", "", MS_MOVE), -EINVAL, "the root");
        // Onto a shared mount: propagated to its peer.
        assert_eq!(mount(g, "none", "/data/p", "tmpfs", 0), 0);
        assert_eq!(g.mkdir("/data/p/d", 0o755), 0);
        assert_eq!(mount(g, "", "/data/p", "", MS_SHARED), 0);
        assert_eq!(mount(g, "/data/p", "/data/q", "", MS_BIND), 0);
        assert_eq!(mount(g, "/data/to", "/data/p/d", "", MS_MOVE), 0);
        assert_eq!(read(g, "/data/q/d/in/f"), Ok("x".to_owned()));
        // Under a shared mount it stays.
        assert_eq!(g.mkdir("/data/m/z", 0o755), 0);
        assert_eq!(mount(g, "/data/p/d", "/data/m/z", "", MS_MOVE), -EINVAL);
        assert_eq!(umount(g, "/data/q/d", MNT_DETACH), 0);
        g.exit(0);
    });
}

/// A process with threads may take a namespace of its own (Linux implies `CLONE_FS`, which
/// only `CLONE_THREAD`, `CLONE_SIGHAND` and `CLONE_VM` ask to be alone for). Here the whole
/// process moves to the copy, its other threads with it; on Linux only the caller does.
/// Unsharing `CLONE_FS` itself with threads is refused (`EINVAL`).
#[test]
fn a_process_with_threads_takes_a_namespace() {
    run(|g| {
        let (_, r, w) = g.pipe2(0);
        let (_, back_r, back_w) = g.pipe2(0);
        g.spawn_thread(move |g| {
            assert_eq!(g.read_vec(r, 1), b"x");
            assert!(
                points(g).contains(&"/data/t".to_owned()),
                "moved with the process"
            );
            g.write_all(back_w, b"y");
            g.exit(0);
        });
        assert_eq!(unshare(g, CLONE_FS), -EINVAL);
        assert_eq!(unshare(g, CLONE_NEWNS), 0);
        assert_eq!(g.mkdir("/data/t", 0o755), 0);
        assert_eq!(mount(g, "none", "/data/t", "tmpfs", 0), 0);
        g.write_all(w, b"x");
        assert_eq!(g.read_vec(back_r, 1), b"y");
        g.exit(0);
    });
}
