//! cgroup v2 as a guest sees it (cgroups(7), the kernel's `cgroup-v2.rst`): `cgroup2` mounted,
//! groups made and removed with `mkdir` and `rmdir`, processes moved by `cgroup.procs` and
//! started in their maker's group, `pids.max` refusing `fork` and `clone`, `cgroup.kill`,
//! `POLLPRI` on `cgroup.events` for `poll`, `select` and `epoll`, open files of a removed group
//! answering `ENODEV`, owners and modes, `/proc/<pid>/cgroup`, `/proc/cgroups` and cgroup2's own
//! mount options.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_DIRECTORY, O_RDONLY, O_RDWR, O_WRONLY};

const CG: &str = "/sys/fs/cgroup";
const CGROUP2_SUPER_MAGIC: u64 = 0x6367_7270;
const AT_REMOVEDIR: u64 = 0x200;
const POLLIN: u16 = 0x1;
const POLLPRI: u16 = 0x2;
const POLLERR: u16 = 0x8;
const EPOLLPRI: u32 = 0x2;
const EPOLL_CTL_ADD: u64 = 1;

const EEXIST: i64 = -(Errno::EEXIST.0 as i64);
const ENOENT: i64 = -(Errno::ENOENT.0 as i64);
const ENOTDIR: i64 = -(Errno::ENOTDIR.0 as i64);
const EISDIR: i64 = -(Errno::EISDIR.0 as i64);
const EPERM: i64 = -(Errno::EPERM.0 as i64);
const EBUSY: i64 = -(Errno::EBUSY.0 as i64);
const EINVAL: i64 = -(Errno::EINVAL.0 as i64);
const ESRCH: i64 = -(Errno::ESRCH.0 as i64);
const EAGAIN: i64 = -(Errno::EAGAIN.0 as i64);
const ENODEV: i64 = -(Errno::ENODEV.0 as i64);
const ERANGE: i64 = -(Errno::ERANGE.0 as i64);

fn mount_cgroup2(g: &mut Guest, at: &str) -> i64 {
    let (src, target, kind) = (g.cstr("none"), g.cstr(at), g.cstr("cgroup2"));
    g.syscall(Sysno::mount, &[src, target, kind, 0, 0])
}

/// The whole of a file, or the error of opening or reading it.
fn read(g: &mut Guest, path: &str) -> Result<String, i64> {
    let fd = g.open(path, O_RDONLY);
    if fd < 0 {
        return Err(fd);
    }
    let buf = g.alloc(8192);
    let n = g.read(fd, buf, 8192);
    g.close(fd);
    if n < 0 {
        return Err(n);
    }
    Ok(String::from_utf8(g.bytes(buf, n as usize)).unwrap())
}

/// One `write(2)` of `text` to `path`: its result, or the open's error.
fn write(g: &mut Guest, path: &str, text: &str) -> i64 {
    let fd = g.open(path, O_WRONLY);
    if fd < 0 {
        return fd;
    }
    let p = g.put(text.as_bytes());
    let r = g.write(fd, p, text.len() as u64);
    g.close(fd);
    r
}

fn rmdir(g: &mut Guest, path: &str) -> i64 {
    g.unlinkat(-100, path, AT_REMOVEDIR)
}

fn names(g: &mut Guest, path: &str) -> Vec<String> {
    let fd = g.open(path, O_RDONLY | O_DIRECTORY);
    assert!(fd >= 0, "{path}: {fd}");
    let mut n: Vec<String> = g
        .list_dir(fd)
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n != "." && n != "..")
        .collect();
    g.close(fd);
    n.sort();
    n
}

/// `ppoll` of one descriptor with a timeout in ns (`None`: forever): the result and `revents`.
fn ppoll(g: &mut Guest, fd: i64, events: u16, timeout: Option<u64>) -> (i64, u16) {
    let mut e = [0u8; 8];
    e[..4].copy_from_slice(&(fd as i32).to_le_bytes());
    e[4..6].copy_from_slice(&events.to_le_bytes());
    let p = g.put(&e);
    let tmo = match timeout {
        Some(ns) => g.put(&timespec(ns)),
        None => 0,
    };
    let r = g.syscall(Sysno::ppoll, &[p, 1, tmo, 0, 8]);
    let back = g.bytes(p, 8);
    (r, u16::from_le_bytes([back[6], back[7]]))
}

fn sleep_forever(g: &mut Guest) -> ! {
    loop {
        g.nanosleep(1_000_000_000_000);
    }
}

#[test]
fn cgroup2_is_mounted_and_shows_one_hierarchy() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        assert_eq!(
            names(g, CG),
            [
                "cgroup.controllers",
                "cgroup.procs",
                "cgroup.stat",
                "cgroup.subtree_control",
                "cgroup.threads"
            ]
        );
        let (r, st) = g.stat(CG);
        assert_eq!((r, st.mode), (0, 0o040555), "the root's directory");
        let (r, st) = g.stat(&format!("{CG}/cgroup.procs"));
        assert_eq!((r, st.mode), (0, 0o100644));
        let buf = g.alloc(120);
        let p = g.cstr(CG);
        assert_eq!(g.syscall(Sysno::statfs, &[p, buf]), 0);
        assert_eq!(g.u64_at(buf), CGROUP2_SUPER_MAGIC);
        assert!(
            read(g, "/proc/mounts")
                .unwrap()
                .contains("none /sys/fs/cgroup cgroup2 rw")
        );
        assert!(
            read(g, "/proc/filesystems")
                .unwrap()
                .contains("nodev\tcgroup2\n")
        );
        assert_eq!(read(g, "/proc/self/cgroup").unwrap(), "0::/\n");
        assert_eq!(
            read(g, &format!("{CG}/cgroup.controllers")).unwrap(),
            "pids\n"
        );
        // A second mount shows the same groups.
        assert_eq!(g.mkdir(&format!("{CG}/a"), 0o755), 0);
        assert_eq!(g.mkdir("/tmp/cg", 0o755), 0);
        assert_eq!(mount_cgroup2(g, "/tmp/cg"), 0);
        assert!(names(g, "/tmp/cg").contains(&"a".to_owned()));
        // `/proc/cgroups`: `pids`, on the unified hierarchy, with its two groups.
        assert_eq!(
            read(g, "/proc/cgroups").unwrap(),
            "#subsys_name\thierarchy\tnum_cgroups\tenabled\npids\t0\t2\t1\n"
        );
        g.exit(0);
    });
}

#[test]
fn groups_are_made_and_removed() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        assert_eq!(g.mkdir(&a, 0o750), 0);
        let (r, st) = g.stat(&a);
        assert_eq!((r, st.mode & 0o7777), (0, 0o750 & !0o022));
        assert_eq!(
            names(g, &a),
            [
                "cgroup.controllers",
                "cgroup.events",
                "cgroup.freeze",
                "cgroup.kill",
                "cgroup.procs",
                "cgroup.stat",
                "cgroup.subtree_control",
                "cgroup.threads",
                "cgroup.type"
            ]
        );
        assert_eq!(
            read(g, &format!("{a}/cgroup.events")).unwrap(),
            "populated 0\nfrozen 0\n"
        );
        assert_eq!(g.mkdir(&a, 0o755), EEXIST);
        assert_eq!(g.mkdir(&format!("{a}/cgroup.procs"), 0o755), EEXIST);
        // A controller's file the group does not have is a free name.
        assert_eq!(g.mkdir(&format!("{a}/pids.max"), 0o755), 0);
        assert_eq!(rmdir(g, &format!("{a}/pids.max")), 0);
        assert_eq!(rmdir(g, &format!("{a}/cgroup.procs")), ENOTDIR);
        assert_eq!(g.unlinkat(-100, &format!("{a}/cgroup.procs"), 0), EPERM);
        assert_eq!(g.unlinkat(-100, &a, 0), EISDIR);
        assert_eq!(rmdir(g, &format!("{a}/nothing")), ENOENT);
        // A group below a group that is not there: the walk ends there (`ENOENT`), as for a
        // directory of any file system.
        assert_eq!(g.mkdir(&format!("{a}/nothing/b"), 0o755), ENOENT);
        assert_eq!(rmdir(g, &format!("{a}/nothing/b")), ENOENT);
        assert_eq!(g.mkdir(&format!("{a}/b"), 0o755), 0);
        assert_eq!(rmdir(g, &a), EBUSY, "a group with a child");
        assert_eq!(rmdir(g, &format!("{a}/b")), 0);
        // A group holding a process is busy.
        assert_eq!(write(g, &format!("{a}/cgroup.procs"), "0"), 1);
        assert_eq!(rmdir(g, &a), EBUSY);
        assert_eq!(write(g, &format!("{CG}/cgroup.procs"), "0"), 1);
        // Removed: its open files answer ENODEV.
        let ev = g.open(&format!("{a}/cgroup.events"), O_RDONLY);
        let procs = g.open(&format!("{a}/cgroup.procs"), O_RDWR);
        assert!(ev >= 0 && procs >= 0);
        assert_eq!(rmdir(g, &a), 0);
        assert_eq!(g.stat(&a).0, ENOENT);
        let buf = g.alloc(64);
        assert_eq!(g.lseek(ev, 0, 0), 0);
        assert_eq!(g.read(ev, buf, 64), ENODEV);
        let zero = g.put(b"0");
        assert_eq!(g.write(procs, zero, 1), ENODEV);
        let (r, rev) = ppoll(g, ev, POLLPRI, Some(0));
        assert_eq!((r, rev & (POLLPRI | POLLERR)), (1, POLLPRI | POLLERR));
        // A group made again under the name is another group.
        assert_eq!(g.mkdir(&a, 0o755), 0);
        assert_eq!(g.read(ev, buf, 64), ENODEV);
        g.exit(0);
    });
}

#[test]
fn processes_move_and_start_in_their_makers_group() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        assert_eq!(g.mkdir(&a, 0o755), 0);
        let me = g.syscall(Sysno::getpid, &[]);
        assert_eq!(write(g, &format!("{a}/cgroup.procs"), "0"), 1);
        assert_eq!(read(g, "/proc/self/cgroup").unwrap(), "0::/a\n");
        assert_eq!(
            read(g, &format!("{a}/cgroup.procs")).unwrap(),
            format!("{me}\n")
        );
        assert_eq!(
            read(g, &format!("{a}/cgroup.events")).unwrap(),
            "populated 1\nfrozen 0\n"
        );
        let child = g.fork(|c| {
            assert_eq!(read(c, "/proc/self/cgroup").unwrap(), "0::/a\n");
            c.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        // By a thread's id: its process moves.
        let tid = g.spawn_thread(|t| sleep_forever(t));
        assert!(tid > 0);
        assert_eq!(
            write(g, &format!("{CG}/cgroup.procs"), &tid.to_string()),
            tid.to_string().len() as i64
        );
        assert_eq!(read(g, "/proc/self/cgroup").unwrap(), "0::/\n");
        assert_eq!(
            read(g, &format!("{CG}/cgroup.threads")).unwrap(),
            format!("{me}\n{tid}\n")
        );
        for (text, want) in [
            ("x", EINVAL),
            ("-1", EINVAL),
            ("2147483648", EINVAL),
            ("99999", ESRCH),
        ] {
            assert_eq!(write(g, &format!("{a}/cgroup.procs"), text), want, "{text}");
        }
        assert_eq!(write(g, &format!("{a}/cgroup.kill"), "2"), ERANGE);
        // Every file opens for reading and writing; what a file has no use for is EINVAL
        // (Linux 6.12: cgroup.kill read, cgroup.events opened for writing).
        let fd = g.open(&format!("{a}/cgroup.kill"), O_RDONLY);
        assert!(fd >= 0, "{fd}");
        let buf = g.alloc(16);
        assert_eq!(g.read(fd, buf, 16), EINVAL);
        g.close(fd);
        let fd = g.open(&format!("{a}/cgroup.events"), O_WRONLY);
        assert!(fd >= 0, "{fd}");
        let p = g.put(b"1");
        assert_eq!(g.write(fd, p, 1), EINVAL);
        g.close(fd);
        // A write of no bytes is 0 and changes nothing.
        assert_eq!(write(g, &format!("{a}/cgroup.procs"), ""), 0);
        assert_eq!(write(g, &format!("{a}/cgroup.kill"), ""), 0);
        g.exit(0);
    });
}

#[test]
fn pids_max_refuses_fork_and_clone() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        assert_eq!(
            write(g, &format!("{CG}/cgroup.subtree_control"), "+pids"),
            5
        );
        assert_eq!(g.mkdir(&a, 0o755), 0);
        assert!(names(g, &a).contains(&"pids.max".to_owned()));
        assert_eq!(write(g, &format!("{a}/pids.max"), "2"), 1);
        assert_eq!(write(g, &format!("{a}/cgroup.procs"), "0"), 1);
        assert_eq!(read(g, &format!("{a}/pids.current")).unwrap(), "1\n");
        let child = g.fork(|c| sleep_forever(c));
        assert!(child > 0);
        assert_eq!(read(g, &format!("{a}/pids.current")).unwrap(), "2\n");
        assert_eq!(g.fork(|c| c.exit(0)), EAGAIN);
        assert_eq!(g.spawn_thread(|t| sleep_forever(t)), EAGAIN);
        assert_eq!(read(g, &format!("{a}/pids.events")).unwrap(), "max 2\n");
        assert_eq!(
            read(g, &format!("{a}/pids.events.local")).unwrap(),
            "max 2\n"
        );
        assert_eq!(read(g, &format!("{a}/pids.peak")).unwrap(), "2\n");
        // The child ended: room again.
        assert_eq!(g.syscall(Sysno::kill, &[child as u64, 9]), 0);
        assert_eq!(g.wait4(child, 0).0, child);
        assert_eq!(read(g, &format!("{a}/pids.current")).unwrap(), "1\n");
        let again = g.fork(|c| c.exit(0));
        assert!(again > 0);
        assert_eq!(g.wait4(again, 0), (again, 0));
        g.exit(0);
    });
}

#[test]
fn pollers_see_cgroup_events() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        assert_eq!(g.mkdir(&a, 0o755), 0);
        let ev = g.open(&format!("{a}/cgroup.events"), O_RDONLY);
        assert!(ev >= 0);
        assert_eq!(
            ppoll(g, ev, POLLPRI, Some(0)),
            (0, 0),
            "nothing has happened"
        );
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let mut e = [0u8; 16];
        e[..4].copy_from_slice(&EPOLLPRI.to_le_bytes());
        let p = g.put(&e);
        assert_eq!(
            g.syscall(Sysno::epoll_ctl, &[ep as u64, EPOLL_CTL_ADD, ev as u64, p]),
            0
        );
        // A poller in another process is woken when the group fills.
        let waiter = g.fork(move |c| {
            let (r, rev) = ppoll(c, ev, POLLPRI, None);
            assert_eq!((r, rev & POLLPRI), (1, POLLPRI));
            c.exit(0);
        });
        assert!(waiter > 0);
        assert_eq!(g.nanosleep(1_000_000), 0);
        assert_eq!(write(g, &format!("{a}/cgroup.procs"), "0"), 1);
        assert_eq!(g.wait4(waiter, 0), (waiter, 0));
        let (r, rev) = ppoll(g, ev, POLLIN | POLLPRI, Some(0));
        assert_eq!((r, rev), (1, POLLIN | POLLPRI | POLLERR));
        let out = g.alloc(32);
        assert_eq!(
            g.syscall(Sysno::epoll_pwait, &[ep as u64, out, 2, 0, 0, 8]),
            1
        );
        assert_eq!(g.u32_at(out) & EPOLLPRI, EPOLLPRI);
        // select's exceptfds.
        let set = g.put(&(1u64 << ev).to_le_bytes());
        let tmo = g.put(&timespec(0));
        assert_eq!(
            g.syscall(Sysno::pselect6, &[ev as u64 + 1, 0, 0, set, tmo, 0]),
            1
        );
        assert_eq!(g.u64_at(set), 1 << ev);
        // Read from the start: the change is seen and no longer reported.
        assert_eq!(g.lseek(ev, 0, 0), 0);
        let buf = g.alloc(64);
        let n = g.read(ev, buf, 64);
        assert_eq!(g.bytes(buf, n as usize), b"populated 1\nfrozen 0\n");
        assert_eq!(ppoll(g, ev, POLLPRI, Some(0)), (0, 0));
        assert_eq!(
            g.syscall(Sysno::epoll_pwait, &[ep as u64, out, 2, 0, 0, 8]),
            0
        );
        g.exit(0);
    });
}

#[test]
fn cgroup_kill_ends_every_process_below() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let (a, b) = (format!("{CG}/a"), format!("{CG}/a/b"));
        assert_eq!(g.mkdir(&a, 0o755), 0);
        assert_eq!(g.mkdir(&b, 0o755), 0);
        let mut kids = Vec::new();
        for group in [a.clone(), b.clone()] {
            let kid = g.fork(|c| sleep_forever(c));
            assert!(kid > 0);
            assert_eq!(
                write(g, &format!("{group}/cgroup.procs"), &kid.to_string()),
                kid.to_string().len() as i64
            );
            kids.push(kid);
        }
        assert_eq!(write(g, &format!("{a}/cgroup.kill"), "1"), 1);
        for kid in kids {
            assert_eq!(g.wait4(kid, 0), (kid, 9), "SIGKILL");
        }
        assert_eq!(
            read(g, &format!("{a}/cgroup.events")).unwrap(),
            "populated 0\nfrozen 0\n"
        );
        g.exit(0);
    });
}

#[test]
fn owners_and_modes_are_kept() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        assert_eq!(g.mkdir(&a, 0o755), 0);
        let procs = format!("{a}/cgroup.procs");
        let p = g.cstr(&procs);
        assert_eq!(
            g.syscall(Sysno::fchownat, &[-100i64 as u64, p, 1000, 1000, 0]),
            0
        );
        assert_eq!(g.syscall(Sysno::fchmodat, &[-100i64 as u64, p, 0o664]), 0);
        let (r, st) = g.stat(&procs);
        assert_eq!((r, st.mode, st.uid, st.gid), (0, 0o100664, 1000, 1000));
        let dir = g.open(&a, O_RDONLY | O_DIRECTORY);
        assert_eq!(
            g.syscall(Sysno::fchown, &[dir as u64, 1000, u32::MAX as u64]),
            0
        );
        assert_eq!(g.syscall(Sysno::fchmod, &[dir as u64, 0o775]), 0);
        let (r, st) = g.fstat(dir);
        assert_eq!((r, st.mode, st.uid, st.gid), (0, 0o040775, 1000, 0));
        // A group made by another user is that user's, its files too.
        let kid = g.fork(move |c| {
            assert_eq!(c.syscall(Sysno::setfsuid, &[1000]), 0);
            assert_eq!(c.mkdir(&format!("{CG}/a/u"), 0o755), 0);
            c.exit(0);
        });
        assert_eq!(g.wait4(kid, 0), (kid, 0));
        assert_eq!(g.stat(&format!("{a}/u")).1.uid, 1000);
        assert_eq!(g.stat(&format!("{a}/u/cgroup.procs")).1.uid, 1000);
        g.exit(0);
    });
}

const FUTEX_WAIT_PRIVATE: u64 = 128;
const ETIMEDOUT: i64 = -(Errno::ETIMEDOUT.0 as i64);
const SIGKILL: u64 = 9;
const SIGUSR1: u32 = 10;
const EPOLLIN: u32 = 0x1;
const O_NONBLOCK: u64 = 0o4000;

/// What is in the pipe `rd` (opened `O_NONBLOCK`) now, as text.
fn drain(g: &mut Guest, rd: i64) -> String {
    let buf = g.alloc(4096);
    let n = g.read(rd, buf, 4096);
    if n <= 0 {
        return String::new();
    }
    String::from_utf8(g.bytes(buf, n as usize)).unwrap()
}

/// One letter written to the pipe `wr`.
fn say(g: &mut Guest, wr: i64, what: &str) {
    let p = g.put(what.as_bytes());
    assert_eq!(g.write(wr, p, 1), 1);
}

#[test]
fn a_frozen_group_stops_and_goes_on() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        assert_eq!(g.mkdir(&a, 0o755), 0);
        assert_eq!(read(g, &format!("{a}/cgroup.freeze")).unwrap(), "0\n");
        // Pipes: `data` and `ready` wake two of the child's threads, `seen` tells the parent
        // what ran.
        let (_, data_rd, data_wr) = g.pipe2(0);
        let (_, ready_rd, ready_wr) = g.pipe2(0);
        let (_, seen_rd, seen_wr) = g.pipe2(O_NONBLOCK);
        let child = g.fork(move |c| {
            assert_eq!(write(c, &format!("{CG}/a/cgroup.procs"), "0"), 1);
            // A futex waiter whose timeout (at 200 ms) passes while it is frozen (from 100 ms to
            // 400 ms): it says so after.
            c.spawn_thread(move |t| {
                let word = t.put(&0u32.to_le_bytes());
                let tmo = t.put(&timespec(200_000_000));
                let r = t.syscall(Sysno::futex, &[word, FUTEX_WAIT_PRIVATE, 0, tmo]);
                assert_eq!(r, ETIMEDOUT);
                say(t, seen_wr, "f");
                sleep_forever(t);
            });
            // A reader of a pipe written while it is frozen.
            c.spawn_thread(move |t| {
                let buf = t.alloc(8);
                assert_eq!(t.read(data_rd, buf, 8), 1);
                say(t, seen_wr, "r");
                sleep_forever(t);
            });
            // A thread that runs all along.
            c.spawn_thread(move |t| {
                loop {
                    say(t, seen_wr, "t");
                    t.nanosleep(10_000_000);
                }
            });
            // The first thread waits in epoll_wait for a pipe written while it is frozen.
            let ep = c.syscall(Sysno::epoll_create1, &[0]);
            let mut e = [0u8; 16];
            e[..4].copy_from_slice(&EPOLLIN.to_le_bytes());
            let p = c.put(&e);
            let ctl = &[ep as u64, EPOLL_CTL_ADD, ready_rd as u64, p];
            assert_eq!(c.syscall(Sysno::epoll_ctl, ctl), 0);
            let out = c.alloc(16);
            let n = c.syscall(Sysno::epoll_pwait, &[ep as u64, out, 1, u64::MAX, 0, 8]);
            assert_eq!(n, 1);
            say(c, seen_wr, "e");
            sleep_forever(c);
        });
        assert!(child > 0);
        assert_eq!(g.nanosleep(100_000_000), 0);
        assert!(drain(g, seen_rd).starts_with('t'), "the child runs");
        assert_eq!(write(g, &format!("{a}/cgroup.freeze"), "1"), 1);
        assert_eq!(read(g, &format!("{a}/cgroup.freeze")).unwrap(), "1\n");
        assert_eq!(
            read(g, &format!("{a}/cgroup.events")).unwrap(),
            "populated 1\nfrozen 1\n"
        );
        drain(g, seen_rd);
        // While frozen: the pipes written, the futex's timeout passing, nothing runs.
        say(g, data_wr, "d");
        say(g, ready_wr, "d");
        assert_eq!(g.nanosleep(300_000_000), 0);
        assert_eq!(drain(g, seen_rd), "", "a frozen thread ran");
        // Thawed: each goes on from where it stopped.
        assert_eq!(write(g, &format!("{a}/cgroup.freeze"), "0"), 1);
        assert_eq!(
            read(g, &format!("{a}/cgroup.events")).unwrap(),
            "populated 1\nfrozen 0\n"
        );
        assert_eq!(g.nanosleep(100_000_000), 0);
        let seen = drain(g, seen_rd);
        for what in ['f', 'r', 'e', 't'] {
            assert!(seen.contains(what), "{what} in {seen:?}");
        }
        assert_eq!(write(g, &format!("{a}/cgroup.kill"), "1"), 1);
        assert_eq!(g.wait4(child, 0), (child, SIGKILL as u32));
        g.exit(0);
    });
}

#[test]
fn a_frozen_process_is_killed_and_its_signals_wait() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        let b = format!("{a}/b");
        assert_eq!(g.mkdir(&a, 0o755), 0);
        assert_eq!(g.mkdir(&b, 0o755), 0);
        let (_, seen_rd, seen_wr) = g.pipe2(O_NONBLOCK);
        let spawn = |g: &mut Guest, into: String| {
            g.fork(move |c| {
                assert_eq!(c.handle(SIGUSR1, 0), 0);
                assert_eq!(write(c, &format!("{into}/cgroup.procs"), "0"), 1);
                loop {
                    c.nanosleep(5_000_000);
                    for s in c.signals() {
                        assert_eq!(s, SIGUSR1);
                        say(c, seen_wr, "u");
                    }
                }
            })
        };
        let one = spawn(g, b.clone());
        let two = spawn(g, b.clone());
        assert_eq!(g.nanosleep(50_000_000), 0);
        // Frozen by a parent's setting: a group below is frozen too, its own setting 0.
        assert_eq!(write(g, &format!("{a}/cgroup.freeze"), "1"), 1);
        assert_eq!(read(g, &format!("{b}/cgroup.freeze")).unwrap(), "0\n");
        assert!(
            read(g, &format!("{b}/cgroup.events"))
                .unwrap()
                .ends_with("frozen 1\n")
        );
        // A signal it handles waits for the thaw; SIGKILL does not.
        assert_eq!(g.syscall(Sysno::kill, &[one as u64, u64::from(SIGUSR1)]), 0);
        assert_eq!(g.syscall(Sysno::kill, &[two as u64, SIGKILL]), 0);
        assert_eq!(g.wait4(two, 0), (two, SIGKILL as u32));
        assert_eq!(g.nanosleep(50_000_000), 0);
        assert_eq!(drain(g, seen_rd), "");
        // Moved out of the frozen group, it runs, and takes its signal.
        assert_eq!(
            write(g, &format!("{CG}/cgroup.procs"), &one.to_string()),
            one.to_string().len() as i64
        );
        assert_eq!(g.nanosleep(50_000_000), 0);
        assert_eq!(drain(g, seen_rd), "u");
        assert_eq!(g.syscall(Sysno::kill, &[one as u64, SIGKILL]), 0);
        assert_eq!(g.wait4(one, 0), (one, SIGKILL as u32));
        assert_eq!(write(g, &format!("{a}/cgroup.freeze"), "2"), ERANGE);
        assert_eq!(write(g, &format!("{CG}/cgroup.freeze"), "1"), ENOENT);
        g.exit(0);
    });
}

#[test]
fn a_thread_that_freezes_its_own_group_stops_at_once() {
    run(|g| {
        assert_eq!(mount_cgroup2(g, CG), 0);
        let a = format!("{CG}/a");
        assert_eq!(g.mkdir(&a, 0o755), 0);
        let (_, seen_rd, seen_wr) = g.pipe2(O_NONBLOCK);
        let child = g.fork(move |c| {
            assert_eq!(write(c, &format!("{CG}/a/cgroup.procs"), "0"), 1);
            assert_eq!(write(c, &format!("{CG}/a/cgroup.freeze"), "1"), 1);
            say(c, seen_wr, "x");
            c.exit(0);
        });
        assert_eq!(g.nanosleep(50_000_000), 0);
        assert_eq!(drain(g, seen_rd), "", "the writer ran on");
        assert_eq!(write(g, &format!("{a}/cgroup.freeze"), "0"), 1);
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(drain(g, seen_rd), "x");
        g.exit(0);
    });
}

/// The `cgroup2` lines of `/proc/mounts`, by mountpoint: each line's options field.
fn cgroup2_options(g: &mut Guest) -> Vec<(String, String)> {
    read(g, "/proc/mounts")
        .unwrap()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            (f.get(2) == Some(&"cgroup2")).then(|| (f[1].to_owned(), f[3].to_owned()))
        })
        .collect()
}

/// cgroup2's own options are taken, each a word alone, and are the hierarchy's: every mount
/// shows the ones the last mount or remount named. Any other option is refused.
#[test]
fn cgroup2_takes_its_own_options() {
    let mount = |g: &mut Guest, at: &str, flags: u64, data: &str| {
        let (src, target, kind, data) =
            (g.cstr("none"), g.cstr(at), g.cstr("cgroup2"), g.cstr(data));
        g.syscall(Sysno::mount, &[src, target, kind, flags, data])
    };
    run(move |g| {
        const MS_REMOUNT: u64 = 32;
        assert_eq!(mount(g, CG, 0, "nsdelegate,memory_recursiveprot"), 0);
        assert_eq!(g.mkdir("/tmp/cg", 0o755), 0);
        assert_eq!(mount(g, "/tmp/cg", 0, "nsdelegate"), 0);
        for (at, opts) in cgroup2_options(g) {
            assert!(opts.ends_with(",nsdelegate"), "{at}: {opts}");
            assert!(opts.starts_with("rw"), "{at}: {opts}");
        }
        for bad in ["nsdelegate=1", "bogus", "memory_localevents,size=1"] {
            assert_eq!(mount(g, "/tmp/cg", 0, bad), EINVAL, "{bad}");
        }
        assert_eq!(mount(g, CG, MS_REMOUNT, "favordynmods,pids_localevents"), 0);
        let all = cgroup2_options(g);
        assert_eq!(all.len(), 2);
        for (at, opts) in all {
            assert!(
                opts.ends_with(",favordynmods,pids_localevents"),
                "{at}: {opts}"
            );
        }
        // A mount that names none clears them.
        assert_eq!(mount(g, "/tmp/cg", 0, ""), 0);
        for (at, opts) in cgroup2_options(g) {
            assert!(!opts.contains("favordynmods"), "{at}: {opts}");
        }
        g.exit(0);
    });
}
