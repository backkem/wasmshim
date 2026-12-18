//! Mount namespaces and propagation (mount_namespaces(7), mount(2), unshare(2), setns(2), the
//! kernel's sharedsubtree.rst): a copy of the table per namespace, the process's root and
//! working directory moved into it, a namespace gone with what held it; shared, slave, private
//! and unbindable mounts, and mounts, binds and unmounts propagated between peers and to
//! slaves, as `mountinfo` shows them.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_CREAT, O_NONBLOCK, O_RDONLY, O_WRONLY};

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
        // No other flag with a type (Linux 6.12 measured).
        assert_eq!(mount(g, "", "/data/a", "", MS_PRIVATE | MS_NOSUID), -EINVAL);
        assert_eq!(optional(g, "/data/a"), ["shared:4"]);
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

/// What a process manager does: a namespace of its own whose mounts are slaves of the first's.
/// The first's new mounts reach it; its own reach nobody.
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
        assert_eq!(
            mount(g, "/", "/data/p", "", MS_MOVE),
            -ELOOP,
            "the root, onto itself"
        );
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
/// process moves to the copy, its other threads with it; on Linux only the caller does, and
/// the kernel's log says so. A thread whose root and working directory are its own (after
/// `unshare` of `CLONE_NEWNS` or `CLONE_FS`), or the last that shares them, may `setns`; any
/// other is refused, as on Linux. The sequence a process manager runs (open its namespace,
/// unshare, setns back) ends where Linux's does.
#[test]
fn a_process_with_threads_takes_a_namespace() {
    run(|g| {
        let (_, to_b, b_in) = g.pipe2(0);
        let (_, to_c, c_in) = g.pipe2(0);
        let (_, back_r, back_w) = g.pipe2(0);
        let first = g.open("/proc/self/ns/mnt", O_RDONLY);
        let first_link = g.readlink("/proc/self/ns/mnt").1;
        // Thread b: told which namespace to join, answers what setns said and where it is.
        g.spawn_thread(move |g| {
            loop {
                let fd = g.read_vec(to_b, 1)[0];
                if fd == 0 {
                    break;
                }
                let r = setns(g, i64::from(fd), CLONE_NEWNS);
                let at = g.readlink("/proc/thread-self/ns/mnt").1;
                g.write_all(back_w, &[u8::from(r == 0), u8::from(r == -EINVAL)]);
                g.write_all(back_w, &[at.len() as u8]);
                g.write_all(back_w, &at);
            }
            g.exit(0);
        });
        // Thread c: unshares CLONE_FS when told.
        g.spawn_thread(move |g| {
            assert_eq!(g.read_vec(to_c, 1), b"c");
            assert_eq!(unshare(g, CLONE_FS), 0);
            g.write_all(back_w, b"C");
            assert_eq!(g.read_vec(to_c, 1), b"q");
            g.exit(0);
        });
        let ask_b = |g: &mut Guest, fd: i64| -> (bool, bool, Vec<u8>) {
            g.write_all(b_in, &[fd as u8]);
            let r = g.read_vec(back_r, 3);
            let at = g.read_vec(back_r, r[2] as usize);
            (r[0] == 1, r[1] == 1, at)
        };
        // Three threads share one fs: no setns.
        assert_eq!(setns(g, first, CLONE_NEWNS), -EINVAL);
        assert_eq!(unshare(g, CLONE_NEWNS), 0);
        let new_link = g.readlink("/proc/self/ns/mnt").1;
        assert_ne!(new_link, first_link);
        let new = g.open("/proc/self/ns/mnt", O_RDONLY);
        // Thread b moved with the process (on Linux it would not have).
        let (_, _, at) = ask_b(g, new);
        assert_eq!(at, new_link, "b in the new namespace");
        // The caller unshared: back to the first, the whole process with it.
        assert_eq!(setns(g, first, CLONE_NEWNS), 0);
        assert_eq!(g.readlink("/proc/self/ns/mnt").1, first_link);
        // b and c still share: b may not.
        let (ok, einval, at) = ask_b(g, new);
        assert!(!ok && einval, "b shares with c");
        assert_eq!(at, first_link);
        // c makes its own; b is the last that shares, and may.
        g.write_all(c_in, b"c");
        assert_eq!(g.read_vec(back_r, 1), b"C");
        let (ok, _, at) = ask_b(g, new);
        assert!(ok, "the last that shares");
        assert_eq!(at, new_link);
        assert_eq!(g.readlink("/proc/self/ns/mnt").1, new_link);
        g.write_all(b_in, &[0]);
        g.write_all(c_in, b"q");
        // The kernel's log says the whole process moved.
        let kmsg = g.open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
        assert!(kmsg >= 0);
        let mut said = false;
        let buf = g.alloc(2048);
        for _ in 0..64 {
            let n = g.read(kmsg, buf, 2048);
            if n <= 0 {
                break;
            }
            let rec = g.bytes(buf, n);
            said |= String::from_utf8_lossy(&rec).contains("moved all 3 threads");
        }
        assert!(said, "the kernel's log says so");
        g.exit(0);
    });
}

/// Lowers capability `cap` from the effective and permitted sets.
fn lower_cap(g: &mut Guest, cap: u32) {
    let hdr = g.put(&[0x22, 0x05, 0x08, 0x20, 0, 0, 0, 0]);
    let keep: u64 = ((1 << 41) - 1) & !(1u64 << cap);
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
}

fn chroot(g: &mut Guest, path: &str) -> i64 {
    let p = g.cstr(path);
    g.syscall(Sysno::chroot, &[p])
}

const CAP_SYS_CHROOT: u32 = 18;
const CAP_SYS_ADMIN: u32 = 21;

/// chroot(2): the caller's root is the directory named, which needs CAP_SYS_CHROOT; `..` at it
/// stays; a working directory outside it is `(unreachable)` to getcwd; mountinfo lists the
/// mounts under it; it keeps its mount busy.
#[test]
fn chroot_changes_the_root() {
    run(|g| {
        for d in [
            "/data/r",
            "/data/r/in",
            "/data/r/proc",
            "/data/out",
            "/data/r2",
        ] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(write_file(g, "/data/r/f", "in the root"), 0);
        assert_eq!(chroot(g, "/data/r/f"), -ENOTDIR);
        assert_eq!(chroot(g, "/data/nonesuch"), -ENOENT);
        let child = g.fork(|g| {
            lower_cap(g, CAP_SYS_CHROOT);
            assert_eq!(chroot(g, "/data/r"), -EPERM);
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        let child = g.fork(|g| {
            assert_eq!(mount(g, "in", "/data/r/in", "tmpfs", 0), 0);
            assert_eq!(mount(g, "proc", "/data/r/proc", "proc", 0), 0);
            assert_eq!(g.chdir("/data/out"), 0);
            assert_eq!(chroot(g, "/data/r"), 0);
            assert_eq!(g.getcwd().1, b"(unreachable)/data/out");
            assert_eq!(read(g, "/f"), Ok("in the root".to_owned()));
            assert_eq!(g.chdir("/"), 0);
            assert_eq!(g.chdir(".."), 0);
            assert_eq!(g.getcwd().1, b"/");
            assert_eq!(read(g, "/f"), Ok("in the root".to_owned()));
            assert_eq!(read(g, "../../f"), Ok("in the root".to_owned()));
            assert_eq!(g.readlink("/proc/self/root").1, b"/");
            assert_eq!(g.readlink("/proc/self/cwd").1, b"/");
            let pts = points(g);
            assert!(
                pts.contains(&"/in".to_owned()) && pts.contains(&"/proc".to_owned()),
                "{pts:?}"
            );
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        // A root keeps its mount busy.
        assert_eq!(mount(g, "r2", "/data/r2", "tmpfs", 0), 0);
        let (_, r, w) = g.pipe2(0);
        let (_, back_r, back_w) = g.pipe2(0);
        let child = g.fork(move |g| {
            assert_eq!(chroot(g, "/data/r2"), 0);
            assert_eq!(g.chdir("/"), 0);
            g.write_all(back_w, b"1");
            assert_eq!(g.read_vec(r, 1), b"2");
            g.exit(0);
        });
        assert_eq!(g.read_vec(back_r, 1), b"1");
        assert_eq!(g.readlink(&format!("/proc/{child}/root")).1, b"/data/r2");
        assert_eq!(g.readlink(&format!("/proc/{child}/cwd")).1, b"/data/r2");
        assert_eq!(umount(g, "/data/r2", 0), -EBUSY);
        g.write_all(w, b"2");
        assert_eq!(reap(g, child), 0);
        assert_eq!(umount(g, "/data/r2", 0), 0);
        g.exit(0);
    });
}

const CLONE_NEWNET: u64 = 0x4000_0000;

fn setns(g: &mut Guest, fd: i64, nstype: u64) -> i64 {
    g.syscall(Sysno::setns, &[fd as u64, nstype])
}

/// `/proc/<pid>/ns/mnt` names a process's namespace (`mnt:[inode]`); open, it holds the
/// namespace and setns(2) joins it, as does a pidfd of a process in it: the caller's root and
/// working directory go to the namespace's root. Both need CAP_SYS_ADMIN and CAP_SYS_CHROOT.
#[test]
fn setns_joins_a_namespace() {
    run(|g| {
        let (_, l) = g.readlink("/proc/self/ns/mnt");
        assert_eq!(l, b"mnt:[4026531841]");
        let first = g.open("/proc/self/ns/mnt", O_RDONLY);
        assert!(first >= 0);
        let (_, st) = g.fstat(first);
        assert_eq!(st.ino, 4026531841);
        // stat through the link is the namespace's file, as fstat of it is.
        let (r, by_path) = g.stat("/proc/self/ns/mnt");
        assert_eq!(
            (r, by_path.ino, by_path.dev, by_path.mode),
            (0, st.ino, st.dev, st.mode)
        );
        // No bind of a file, a namespace's among them (docs).
        assert_eq!(write_file(g, "/data/nsfile", ""), 0);
        assert_eq!(
            mount(g, "/proc/self/ns/mnt", "/data/nsfile", "", MS_BIND),
            -EINVAL
        );
        assert_eq!(
            mount(g, "/data/nsfile", "/data/nsfile", "", MS_BIND),
            -EINVAL
        );
        assert!(
            read(g, "/proc/sys/user/max_mnt_namespaces")
                .is_ok_and(|v| v.trim().parse::<u32>().is_ok())
        );
        let (_, r, w) = g.pipe2(0);
        let (_, back_r, back_w) = g.pipe2(0);
        let child = g.fork(move |g| {
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            assert_eq!(g.mkdir("/data/n", 0o755), 0);
            assert_eq!(mount(g, "n", "/data/n", "tmpfs", 0), 0);
            g.write_all(back_w, b"1");
            assert_eq!(g.read_vec(r, 1), b"2");
            g.exit(0);
        });
        assert_eq!(g.read_vec(back_r, 1), b"1");
        let theirs_path = format!("/proc/{child}/ns/mnt");
        let theirs = g.open(&theirs_path, O_RDONLY);
        assert!(theirs >= 0);
        assert_ne!(g.readlink(&theirs_path).1, l);
        let pidfd = g.syscall(Sysno::pidfd_open, &[child as u64, 0]);
        assert!(pidfd >= 0);
        let dir = g.open("/data", O_RDONLY);
        let joiner = g.fork(move |g| {
            assert_eq!(setns(g, theirs, CLONE_NEWNET), -EINVAL);
            assert_eq!(setns(g, dir, CLONE_NEWNS), -EINVAL);
            assert_eq!(setns(g, pidfd, 0), -EINVAL);
            assert_eq!(g.chdir("/data"), 0);
            assert_eq!(setns(g, theirs, 0), 0);
            assert_eq!(g.getcwd().1, b"/");
            assert!(points(g).contains(&"/data/n".to_owned()));
            assert_eq!(setns(g, first, CLONE_NEWNS), 0);
            assert!(!points(g).contains(&"/data/n".to_owned()));
            assert_eq!(setns(g, pidfd, CLONE_NEWNS), 0);
            assert!(points(g).contains(&"/data/n".to_owned()));
            g.exit(0);
        });
        assert_eq!(reap(g, joiner), 0);
        let refused = g.fork(move |g| {
            lower_cap(g, CAP_SYS_ADMIN);
            assert_eq!(setns(g, theirs, CLONE_NEWNS), -EPERM);
            g.exit(0);
        });
        assert_eq!(reap(g, refused), 0);
        let refused = g.fork(move |g| {
            lower_cap(g, CAP_SYS_CHROOT);
            assert_eq!(setns(g, theirs, CLONE_NEWNS), -EPERM);
            g.exit(0);
        });
        assert_eq!(reap(g, refused), 0);
        // The namespace outlives its process while the descriptor is open.
        g.write_all(w, b"2");
        assert_eq!(reap(g, child), 0);
        assert_eq!(setns(g, pidfd, CLONE_NEWNS), -ESRCH);
        let joiner = g.fork(move |g| {
            assert_eq!(setns(g, theirs, CLONE_NEWNS), 0);
            assert!(points(g).contains(&"/data/n".to_owned()));
            g.exit(0);
        });
        assert_eq!(reap(g, joiner), 0);
        g.exit(0);
    });
}

/// A namespace held only by a descriptor goes when the descriptor closes: the ids of its
/// mounts are free for the next copy.
#[test]
fn a_namespace_goes_with_its_last_descriptor() {
    run(|g| {
        let copy = |g: &mut Guest, keep: bool| -> (String, i64) {
            let (_, r, w) = g.pipe2(0);
            let (_, back_r, back_w) = g.pipe2(0);
            let child = g.fork(move |g| {
                assert_eq!(unshare(g, CLONE_NEWNS), 0);
                let id = mountinfo(g)[0][0].clone();
                g.write_all(back_w, id.as_bytes());
                assert_eq!(g.read_vec(r, 1), b"x");
                g.exit(0);
            });
            let id = String::from_utf8(g.read_vec(back_r, 64)).unwrap();
            let fd = if keep {
                g.open(&format!("/proc/{child}/ns/mnt"), O_RDONLY)
            } else {
                -1
            };
            g.write_all(w, b"x");
            assert_eq!(reap(g, child), 0);
            (id, fd)
        };
        let (a, held) = copy(g, true);
        assert!(held >= 0);
        let (b, _) = copy(g, false);
        assert_ne!(a, b, "the held namespace's mounts are still there");
        assert_eq!(g.close(held), 0);
        let (c, _) = copy(g, false);
        assert_eq!(a, c, "freed with its descriptor");
        g.exit(0);
    });
}

/// A program exec'd in a chroot is found from the root, an absolute link to it as well.
#[test]
fn exec_in_a_chroot_finds_the_program_from_the_root() {
    run(|g| {
        for d in ["/data/c", "/data/c/bin"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        let fd = g.open(PROGRAM, O_RDONLY);
        let out = g.openat(AT_FDCWD, "/data/c/bin/only-here", O_WRONLY | O_CREAT, 0o755);
        loop {
            let chunk = g.read_vec(fd, 1 << 16);
            if chunk.is_empty() {
                break;
            }
            g.write_all(out, &chunk);
        }
        g.close(fd);
        g.close(out);
        assert_eq!(g.symlink("/bin/only-here", "/data/c/bin/link"), 0);
        let child = g.fork(|g| {
            assert_eq!(chroot(g, "/data/c"), 0);
            assert_eq!(g.chdir("/"), 0);
            g.execve("/bin/link", &["link"], |g| g.exit(7));
            g.exit(1);
        });
        assert_eq!(reap(g, child), 7 << 8);
        g.exit(0);
    });
}

/// Unmounting the caller's own root makes its file system read-only (umount(2)); a lazy
/// unmount detaches it, and the caller goes on in it.
#[test]
fn unmounting_ones_root() {
    run(|g| {
        assert_eq!(g.mkdir("/data/r", 0o755), 0);
        assert_eq!(mount(g, "r", "/data/r", "tmpfs", 0), 0);
        assert_eq!(write_file(g, "/data/r/f", "f"), 0);
        let child = g.fork(|g| {
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            assert_eq!(chroot(g, "/data/r"), 0);
            assert_eq!(g.chdir("/"), 0);
            assert_eq!(umount(g, "/", 4), -EINVAL, "MNT_EXPIRE");
            assert_eq!(umount(g, "/", 0), 0);
            assert_eq!(write_file(g, "/g", "g"), -EROFS);
            assert_eq!(umount(g, "/", MNT_DETACH), 0);
            assert_eq!(read(g, "/f").as_deref(), Ok("f"));
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        // The superblock is shared: read-only here too, and still mounted here.
        assert!(points(g).contains(&"/data/r".to_owned()));
        assert_eq!(write_file(g, "/data/r/h", "h"), -EROFS);
        g.exit(0);
    });
}

/// A propagated mount that went beneath a receiver's own is unmounted with its original, and
/// the receiver's own mount goes back to where it was (Linux 6.12 measured).
#[test]
fn a_tucked_mount_comes_back_up() {
    run(|g| {
        for d in ["/data/a", "/data/b"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "a", "/data/a", "tmpfs", 0), 0);
        assert_eq!(g.mkdir("/data/a/x", 0o755), 0);
        assert_eq!(mount(g, "", "/data/a", "", MS_SHARED), 0);
        assert_eq!(mount(g, "/data/a", "/data/b", "", MS_BIND), 0);
        assert_eq!(mount(g, "", "/data/b", "", MS_SLAVE), 0);
        assert_eq!(mount(g, "own", "/data/b/x", "tmpfs", 0), 0);
        assert_eq!(write_file(g, "/data/b/x/f", "own"), 0);
        assert_eq!(mount(g, "prop", "/data/a/x", "tmpfs", 0), 0);
        assert_eq!(read(g, "/data/b/x/f").as_deref(), Ok("own"));
        let x = |g: &mut Guest| {
            mountinfo(g)
                .into_iter()
                .filter(|r| r[4] == "/data/b/x")
                .count()
        };
        assert_eq!(x(g), 2, "the copy beneath, the own on top");
        // The own mount in use does not keep the copy.
        let busy = g.open("/data/b/x", O_RDONLY);
        assert!(busy >= 0);
        assert_eq!(umount(g, "/data/a/x", 0), 0);
        assert_eq!(x(g), 1, "the copy went with its original");
        assert_eq!(read(g, "/data/b/x/f").as_deref(), Ok("own"));
        g.close(busy);
        assert_eq!(umount(g, "/data/b/x", 0), 0);
        assert_eq!(read(g, "/data/b/x/f"), Err(-ENOENT));
        assert_eq!(x(g), 0);
        g.exit(0);
    });
}

/// A forked process's first thread shares its root and working directory with the threads it
/// makes with `CLONE_FS`: no `setns` while one is there.
#[test]
fn a_forked_process_shares_with_its_threads() {
    run(|g| {
        let child = g.fork(|g| {
            let first = g.open("/proc/self/ns/mnt", O_RDONLY);
            let (_, r, w) = g.pipe2(0);
            g.spawn_thread(move |g| {
                assert_eq!(g.read_vec(r, 1), b"x");
                g.exit(0);
            });
            assert_eq!(setns(g, first, CLONE_NEWNS), -EINVAL);
            g.write_all(w, b"x");
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}

/// A pidfd joined with other namespaces than the mount namespace takes a process whose other
/// threads share its root and working directory, as Linux 6.18 was seen to (it works on a
/// copy of them); with `CLONE_NEWNS` alone, as with the namespace's file, such a process is
/// refused, even into the namespace it is in.
#[test]
fn a_pidfd_with_other_flags_takes_a_process_with_threads() {
    run(|g| {
        let (_, r, w) = g.pipe2(0);
        let (_, back_r, back_w) = g.pipe2(0);
        let child = g.fork(move |g| {
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            assert_eq!(g.mkdir("/data/p", 0o755), 0);
            assert_eq!(mount(g, "p", "/data/p", "tmpfs", 0), 0);
            g.write_all(back_w, b"1");
            assert_eq!(g.read_vec(r, 1), b"2");
            g.exit(0);
        });
        assert_eq!(g.read_vec(back_r, 1), b"1");
        let pidfd = g.syscall(Sysno::pidfd_open, &[child as u64, 0]);
        assert!(pidfd >= 0);
        let joiner = g.fork(move |g| {
            let own = g.open("/proc/self/ns/mnt", O_RDONLY);
            let (_, tr, tw) = g.pipe2(0);
            g.spawn_thread(move |g| {
                assert_eq!(g.read_vec(tr, 1), b"x");
                g.exit(0);
            });
            assert_eq!(setns(g, own, CLONE_NEWNS), -EINVAL);
            assert_eq!(setns(g, pidfd, CLONE_NEWNS), -EINVAL);
            assert!(!points(g).contains(&"/data/p".to_owned()));
            assert_eq!(setns(g, pidfd, CLONE_NEWNS | CLONE_NEWNET), 0);
            assert!(points(g).contains(&"/data/p".to_owned()));
            g.write_all(tw, b"x");
            g.exit(0);
        });
        assert_eq!(reap(g, joiner), 0);
        g.write_all(w, b"2");
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}

/// A mount on `/` while something is mounted over `/` goes on the topmost mount, and is
/// propagated as that one is: to its peer in another namespace.
#[test]
fn a_mount_on_a_covered_root_goes_to_the_top() {
    run(|g| {
        let child = g.fork(|g| {
            assert_eq!(unshare(g, CLONE_NEWNS), 0);
            assert_eq!(mount(g, "", "/", "", MS_SHARED | MS_REC), 0);
            let (_, r, w) = g.pipe2(0);
            let (_, back_r, back_w) = g.pipe2(0);
            let peer = g.fork(move |g| {
                assert_eq!(unshare(g, CLONE_NEWNS), 0);
                g.write_all(back_w, b"1");
                assert_eq!(g.read_vec(r, 1), b"2");
                // Here, as there: "u" on "t".
                let rows = mountinfo(g);
                let source = |r: &Vec<String>| {
                    let dash = r.iter().position(|f| f == "-").unwrap();
                    r[dash + 2].clone()
                };
                let u = rows.iter().find(|r| source(r) == "u").expect("u seen here");
                let parent = rows.iter().find(|r| r[0] == u[1]).unwrap();
                assert_eq!(source(parent), "t");
                g.exit(0);
            });
            assert_eq!(g.read_vec(back_r, 1), b"1");
            assert_eq!(mount(g, "t", "/", "tmpfs", 0), 0);
            assert_eq!(mount(g, "u", "/", "tmpfs", 0), 0);
            g.write_all(w, b"2");
            assert_eq!(reap(g, peer), 0);
            g.exit(0);
        });
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}

/// rmdir(2) of a mountpoint is `EBUSY` only for a mount of the caller's namespace: a directory
/// another namespace mounts on is removed, and that mount goes with it (Linux's
/// `is_local_mountpoint` and `detach_mounts`).
#[test]
fn a_mount_in_another_namespace_does_not_hold_a_name() {
    run(|g| {
        assert_eq!(g.mkdir("/data/u", 0o755), 0);
        let (r, to_parent_r, to_parent_w) = g.pipe2(0);
        assert_eq!(r, 0);
        let (r, to_child_r, to_child_w) = g.pipe2(0);
        assert_eq!(r, 0);
        let child = g.clone_with(CLONE_NEWNS, move |g| {
            assert_eq!(mount(g, "none", "/data/u", "tmpfs", 0), 0);
            // Its own mount makes it busy here.
            assert_eq!(g.unlinkat(AT_FDCWD, "/data/u", 0x200), -EBUSY);
            assert_eq!(g.write_all(to_parent_w, b"m"), 1);
            assert_eq!(g.read_vec(to_child_r, 1), b"r");
            assert!(!points(g).contains(&"/data/u".to_owned()));
            g.exit(0);
        });
        assert!(child > 0, "{child}");
        assert_eq!(g.read_vec(to_parent_r, 1), b"m");
        assert_eq!(g.unlinkat(AT_FDCWD, "/data/u", 0x200), 0);
        assert_eq!(g.write_all(to_child_w, b"r"), 1);
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}

/// A directory renamed onto itself keeps its name, and another namespace's mount on it stays
/// (bind mounts are of directories only: a file's hard links hold no mount here).
#[test]
fn a_directory_renamed_onto_itself_keeps_its_mounts() {
    run(|g| {
        assert_eq!(g.mkdir("/data/u", 0o755), 0);
        let (r, to_parent_r, to_parent_w) = g.pipe2(0);
        assert_eq!(r, 0);
        let (r, to_child_r, to_child_w) = g.pipe2(0);
        assert_eq!(r, 0);
        let child = g.clone_with(CLONE_NEWNS, move |g| {
            assert_eq!(mount(g, "none", "/data/u", "tmpfs", 0), 0);
            assert_eq!(g.write_all(to_parent_w, b"m"), 1);
            assert_eq!(g.read_vec(to_child_r, 1), b"r");
            let p = points(g);
            assert!(p.contains(&"/data/u".to_owned()), "{p:?}");
            g.exit(0);
        });
        assert!(child > 0, "{child}");
        assert_eq!(g.read_vec(to_parent_r, 1), b"m");
        assert_eq!(g.rename("/data/u", "/data/u"), 0);
        assert_eq!(g.write_all(to_child_w, b"r"), 1);
        assert_eq!(reap(g, child), 0);
        g.exit(0);
    });
}
