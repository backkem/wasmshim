//! Pipes and polling: `pipe2`, end of file and `EPIPE`, non-blocking reads, a blocking read
//! woken by another thread's or process's write, `ppoll`, `epoll_create1`/`epoll_ctl`/
//! `epoll_pwait` (level- and edge-triggered, timeouts, errors), `eventfd2`, and the mount table's
//! changes as `/proc/self/mounts` reports them.

mod support;

use support::*;
use wasmshim_linux_abi::consts::clock::CLOCK_MONOTONIC;
use wasmshim_linux_abi::consts::open::*;
use wasmshim_linux_abi::consts::signal::SIGPIPE;

const POLLIN: u16 = 0x1;
const POLLOUT: u16 = 0x4;
const POLLERR: u16 = 0x8;
const POLLHUP: u16 = 0x10;
const POLLNVAL: u16 = 0x20;

const EPOLLIN: u32 = 0x1;
const EPOLLOUT: u32 = 0x4;
const EPOLLET: u32 = 1 << 31;
const EPOLL_CTL_ADD: u64 = 1;
const EPOLL_CTL_DEL: u64 = 2;
const EPOLL_CTL_MOD: u64 = 3;

const EFD_SEMAPHORE: u64 = 1;

/// `ppoll` over `(fd, events)` with a timeout in ns (`None`: forever): the result and each
/// entry's `revents`.
fn ppoll(g: &mut Guest, fds: &[(i64, u16)], timeout: Option<u64>) -> (i64, Vec<u16>) {
    let raw: Vec<u8> = fds
        .iter()
        .flat_map(|&(fd, ev)| {
            let mut e = [0u8; 8];
            e[..4].copy_from_slice(&(fd as i32).to_le_bytes());
            e[4..6].copy_from_slice(&ev.to_le_bytes());
            e
        })
        .collect();
    let p = g.put(&raw);
    let tmo = match timeout {
        Some(ns) => g.put(&timespec(ns)),
        None => 0,
    };
    let r = g.syscall(Sysno::ppoll, &[p, fds.len() as u64, tmo, 0, 8]);
    let back = g.bytes(p, raw.len());
    let revents = back
        .chunks(8)
        .map(|e| u16::from_le_bytes([e[6], e[7]]))
        .collect();
    (r, revents)
}

/// `epoll_ctl(epfd, op, fd, {events, data})`.
fn epoll_ctl(g: &mut Guest, epfd: i64, op: u64, fd: i64, events: u32, data: u64) -> i64 {
    let mut ev = [0u8; 16];
    ev[..4].copy_from_slice(&events.to_le_bytes());
    ev[8..].copy_from_slice(&data.to_le_bytes());
    let p = g.put(&ev);
    g.syscall(Sysno::epoll_ctl, &[epfd as u64, op, fd as u64, p])
}

/// `epoll_pwait(epfd, events, 8, timeout_ms, NULL)`: the result and `(events, data)` pairs.
fn epoll_wait(g: &mut Guest, epfd: i64, timeout_ms: i32) -> (i64, Vec<(u32, u64)>) {
    let buf = g.alloc(8 * 16);
    let r = g.syscall(
        Sysno::epoll_pwait,
        &[epfd as u64, buf, 8, timeout_ms as i64 as u64, 0, 8],
    );
    let raw = g.bytes(buf, 8 * 16usize);
    let got = (0..r.max(0) as usize)
        .map(|k| {
            let e = &raw[k * 16..k * 16 + 16];
            (
                u32::from_le_bytes(e[..4].try_into().unwrap()),
                u64::from_le_bytes(e[8..].try_into().unwrap()),
            )
        })
        .collect();
    (r, got)
}

#[test]
fn a_pipe_carries_bytes_in_order() {
    run(|g| {
        let (r, rd, wr) = g.pipe2(0);
        assert_eq!(r, 0);
        assert_eq!((rd, wr), (3, 4));
        assert_eq!(g.write_all(wr, b"hello "), 6);
        assert_eq!(g.write_all(wr, b"world"), 5);
        // A read takes what is there, up to its size.
        assert_eq!(g.read_vec(rd, 4), b"hell");
        assert_eq!(g.read_vec(rd, 64), b"o world");
        // The ends are one-way.
        let buf = g.alloc(4);
        assert_eq!(g.write(rd, buf, 1), -EBADF);
        assert_eq!(g.read(wr, buf, 1), -EBADF);
        // Pipes cannot seek (lseek(2), pread(2)).
        assert_eq!(g.lseek(rd, 0, 0), -ESPIPE);
        assert_eq!(g.syscall(Sysno::pread64, &[rd as u64, buf, 1, 0]), -ESPIPE);
    });
}

#[test]
fn pipe2_flags_and_errors() {
    run(|g| {
        let (r, rd, wr) = g.pipe2(O_CLOEXEC | O_NONBLOCK);
        assert_eq!(r, 0);
        assert_eq!(g.syscall(Sysno::fcntl, &[rd as u64, 1 /* F_GETFD */]), 1);
        let fl = g.syscall(Sysno::fcntl, &[wr as u64, 3 /* F_GETFL */]);
        assert_eq!(fl as u64 & O_NONBLOCK, O_NONBLOCK);
        // An empty non-blocking pipe: EAGAIN (pipe(7)).
        let buf = g.alloc(8);
        assert_eq!(g.read(rd, buf, 8), -EAGAIN);
        // pipe(2): EINVAL for unknown flags, EFAULT for a bad array.
        assert_eq!(g.syscall(Sysno::pipe2, &[buf, 0x1]), -EINVAL);
        assert_eq!(g.syscall(Sysno::pipe2, &[8, 0]), -EFAULT);
    });
}

#[test]
fn end_of_file_and_broken_pipes() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        g.write_all(wr, b"last");
        assert_eq!(g.close(wr), 0);
        // Data written before the close is still read; then end of file (pipe(7)).
        assert_eq!(g.read_vec(rd, 64), b"last");
        assert_eq!(g.read_vec(rd, 64), b"");

        // Writing with no reader: SIGPIPE, and EPIPE once the signal is handled (pipe(7)).
        assert_eq!(g.handle(SIGPIPE, 0), 0);
        let (_, rd, wr) = g.pipe2(0);
        assert_eq!(g.close(rd), 0);
        assert_eq!(g.write_all(wr, b"x"), -EPIPE);
        assert_eq!(g.signals(), [SIGPIPE]);
    });
}

#[test]
fn sigpipe_kills_a_writer_by_default() {
    let out = Machine::default().run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        g.close(rd);
        g.write_all(wr, b"x");
        unreachable!("the write is fatal");
    });
    assert_eq!(out.status, wasmshim_linux::ExitStatus::Signal(SIGPIPE));
}

#[test]
fn a_blocking_read_waits_for_another_thread() {
    let out = run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        let start = g.clock_ns(CLOCK_MONOTONIC);
        let tid = g.spawn_thread(move |t| {
            assert_eq!(t.nanosleep(1_000_000), 0);
            assert_eq!(t.write_all(wr, b"ping"), 4);
        });
        assert!(tid > 1, "{tid}");
        // Blocks until the thread writes, 1 ms later.
        assert_eq!(g.read_vec(rd, 64), b"ping");
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC), start + 1_000_000);
    });
    assert_eq!(out.now, START_NS + 1_000_000);
}

#[test]
fn a_blocking_read_waits_for_a_child_process() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        let child = g.fork(move |c| {
            c.close(rd);
            c.nanosleep(2_000_000);
            c.write_all(wr, b"from the child");
        });
        assert!(child > 1, "{child}");
        g.close(wr);
        assert_eq!(g.read_vec(rd, 64), b"from the child");
        // The child exited, closing the last write end: end of file.
        assert_eq!(g.read_vec(rd, 64), b"");
        let (r, status) = g.wait4(child, 0);
        assert_eq!((r, status), (child, 0));
    });
}

#[test]
fn ppoll_reports_readiness() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        // Empty: only the write end is ready; a zero timeout returns at once.
        let (r, rev) = ppoll(g, &[(rd, POLLIN), (wr, POLLOUT)], Some(0));
        assert_eq!((r, rev), (1, vec![0, POLLOUT]));
        g.write_all(wr, b"x");
        let (r, rev) = ppoll(g, &[(rd, POLLIN), (wr, POLLOUT)], Some(0));
        assert_eq!((r, rev), (2, vec![POLLIN, POLLOUT]));
        // poll(2): a negative fd is skipped (revents 0); a closed one is POLLNVAL, and counts.
        let (r, rev) = ppoll(g, &[(-1, POLLIN), (99, POLLIN)], Some(0));
        assert_eq!((r, rev), (1, vec![0, POLLNVAL]));
        // The writer gone: POLLHUP (with POLLIN while data is left).
        g.close(wr);
        let (r, rev) = ppoll(g, &[(rd, POLLIN)], Some(0));
        assert_eq!((r, rev), (1, vec![POLLIN | POLLHUP]));
        g.read_vec(rd, 8);
        let (_, rev) = ppoll(g, &[(rd, POLLIN)], Some(0));
        assert_eq!(rev, [POLLHUP]);
        // The reader gone: POLLERR on the write end.
        let (_, rd2, wr2) = g.pipe2(0);
        g.close(rd2);
        let (_, rev) = ppoll(g, &[(wr2, POLLOUT)], Some(0));
        assert_eq!(rev[0] & POLLERR, POLLERR);
    });
}

#[test]
fn ppoll_times_out_after_exactly_its_timeout() {
    let out = run(|g| {
        let (_, rd, _wr) = g.pipe2(0);
        let start = g.clock_ns(CLOCK_MONOTONIC);
        let (r, rev) = ppoll(g, &[(rd, POLLIN)], Some(5_000_000));
        assert_eq!((r, rev), (0, vec![0]));
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC), start + 5_000_000);
        // A bad timeout is EINVAL; a bad array EFAULT (ppoll(2)).
        let bad = g.put(&{
            let mut b = [0u8; 16];
            b[8..].copy_from_slice(&2_000_000_000u64.to_le_bytes());
            b
        });
        let fds = g.put(&[0u8; 8]);
        assert_eq!(g.syscall(Sysno::ppoll, &[fds, 1, bad, 0, 8]), -EINVAL);
        assert_eq!(g.syscall(Sysno::ppoll, &[8, 1, 0, 0, 8]), -EFAULT);
    });
    assert_eq!(out.now, START_NS + 5_000_000);
}

#[test]
fn ppoll_wakes_when_a_thread_writes() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        g.spawn_thread(move |t| {
            t.nanosleep(3_000_000);
            t.write_all(wr, b"!");
        });
        let start = g.clock_ns(CLOCK_MONOTONIC);
        let (r, rev) = ppoll(g, &[(rd, POLLIN)], None);
        assert_eq!((r, rev), (1, vec![POLLIN]));
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC), start + 3_000_000);
    });
}

#[test]
fn epoll_level_triggered() {
    run(|g| {
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        assert!(ep >= 0, "{ep}");
        let (_, rd, wr) = g.pipe2(0);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, rd, EPOLLIN, 42), 0);
        assert_eq!(epoll_wait(g, ep, 0), (0, vec![]));
        g.write_all(wr, b"abc");
        assert_eq!(epoll_wait(g, ep, 0), (1, vec![(EPOLLIN, 42)]));
        // Level-triggered: still ready until drained.
        assert_eq!(epoll_wait(g, ep, 0), (1, vec![(EPOLLIN, 42)]));
        g.read_vec(rd, 8);
        assert_eq!(epoll_wait(g, ep, 0), (0, vec![]));
        // MOD changes the interest and data; DEL removes it.
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, wr, EPOLLOUT, 7), 0);
        assert_eq!(epoll_wait(g, ep, 0), (1, vec![(EPOLLOUT, 7)]));
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_MOD, wr, EPOLLOUT, 8), 0);
        assert_eq!(epoll_wait(g, ep, 0), (1, vec![(EPOLLOUT, 8)]));
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_DEL, wr, 0, 0), 0);
        assert_eq!(epoll_wait(g, ep, 0), (0, vec![]));
    });
}

#[test]
fn epoll_edge_triggered_reports_each_change_once() {
    run(|g| {
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let (_, rd, wr) = g.pipe2(0);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, rd, EPOLLIN | EPOLLET, 1), 0);
        g.write_all(wr, b"a");
        assert_eq!(epoll_wait(g, ep, 0), (1, vec![(EPOLLIN, 1)]));
        // Nothing new arrived: no event, although the pipe is still readable (epoll(7)).
        assert_eq!(epoll_wait(g, ep, 0), (0, vec![]));
        g.write_all(wr, b"b");
        assert_eq!(epoll_wait(g, ep, 0), (1, vec![(EPOLLIN, 1)]));
    });
}

#[test]
fn epoll_ctl_errors() {
    run(|g| {
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let (_, rd, _wr) = g.pipe2(0);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, rd, EPOLLIN, 0), 0);
        // epoll_ctl(2):
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, rd, EPOLLIN, 0), -EEXIST);
        let (_, other, _) = g.pipe2(0);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_MOD, other, EPOLLIN, 0), -ENOENT);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_DEL, other, 0, 0), -ENOENT);
        assert_eq!(
            epoll_ctl(g, ep, 99, rd, EPOLLIN, 0),
            -EINVAL,
            "an unknown op"
        );
        assert_eq!(
            epoll_ctl(g, ep, EPOLL_CTL_ADD, ep, EPOLLIN, 0),
            -EINVAL,
            "itself"
        );
        assert_eq!(
            epoll_ctl(g, rd, EPOLL_CTL_ADD, other, EPOLLIN, 0),
            -EINVAL,
            "not an epoll"
        );
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, 99, EPOLLIN, 0), -EBADF);
        assert_eq!(epoll_ctl(g, 99, EPOLL_CTL_ADD, rd, EPOLLIN, 0), -EBADF);
        // Regular files and directories do not support epoll: EPERM.
        let file = g.open("/etc/hostname", O_RDONLY);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, file, EPOLLIN, 0), -EPERM);
        assert_eq!(
            g.syscall(
                Sysno::epoll_ctl,
                &[ep as u64, EPOLL_CTL_ADD, other as u64, 8]
            ),
            -EFAULT
        );
        // epoll_create1(2): EINVAL for unknown flags.
        assert_eq!(g.syscall(Sysno::epoll_create1, &[0x1]), -EINVAL);
        // epoll_wait(2): EINVAL when maxevents is not positive.
        let buf = g.alloc(16);
        assert_eq!(
            g.syscall(Sysno::epoll_pwait, &[ep as u64, buf, 0, 0, 0, 8]),
            -EINVAL
        );
    });
}

#[test]
fn epoll_pwait_times_out_and_wakes() {
    let out = run(|g| {
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let (_, rd, wr) = g.pipe2(0);
        epoll_ctl(g, ep, EPOLL_CTL_ADD, rd, EPOLLIN, 5);
        let start = g.clock_ns(CLOCK_MONOTONIC);
        assert_eq!(epoll_wait(g, ep, 10), (0, vec![]));
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC), start + 10_000_000);
        g.spawn_thread(move |t| {
            t.nanosleep(4_000_000);
            t.write_all(wr, b"x");
        });
        assert_eq!(epoll_wait(g, ep, -1), (1, vec![(EPOLLIN, 5)]));
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC), start + 14_000_000);
    });
    assert_eq!(out.now, START_NS + 14_000_000);
}

#[test]
fn closing_the_last_descriptor_leaves_the_epoll_set() {
    // epoll(7): a file description is removed from every set once all of its descriptors are
    // closed.
    run(|g| {
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let (_, rd, wr) = g.pipe2(0);
        epoll_ctl(g, ep, EPOLL_CTL_ADD, rd, EPOLLIN, 1);
        g.write_all(wr, b"x");
        g.close(rd);
        assert_eq!(epoll_wait(g, ep, 0), (0, vec![]));
    });
}

#[test]
fn eventfd_counts() {
    run(|g| {
        let efd = g.syscall(Sysno::eventfd2, &[3, O_NONBLOCK]);
        assert!(efd >= 0, "{efd}");
        let buf = g.alloc(8);
        // eventfd(2): a read returns the counter and resets it.
        assert_eq!(g.read(efd, buf, 8), 8);
        assert_eq!(g.u64_at(buf), 3);
        assert_eq!(g.read(efd, buf, 8), -EAGAIN);
        // Writes add to it.
        let five = g.put(&5u64.to_le_bytes());
        let two = g.put(&2u64.to_le_bytes());
        assert_eq!(g.write(efd, five, 8), 8);
        assert_eq!(g.write(efd, two, 8), 8);
        assert_eq!(g.read(efd, buf, 8), 8);
        assert_eq!(g.u64_at(buf), 7);
        // A buffer under 8 bytes, or a write of 2^64-1: EINVAL.
        assert_eq!(g.read(efd, buf, 4), -EINVAL);
        assert_eq!(g.write(efd, five, 4), -EINVAL);
        let max = g.put(&u64::MAX.to_le_bytes());
        assert_eq!(g.write(efd, max, 8), -EINVAL);
        // Readable while non-zero; always writable below the maximum.
        let (_, rev) = ppoll(g, &[(efd, POLLIN | POLLOUT)], Some(0));
        assert_eq!(rev, [POLLOUT]);
        g.write(efd, two, 8);
        let (_, rev) = ppoll(g, &[(efd, POLLIN | POLLOUT)], Some(0));
        assert_eq!(rev, [POLLIN | POLLOUT]);
        assert_eq!(
            g.syscall(Sysno::eventfd2, &[0, 0x10]),
            -EINVAL,
            "unknown flags"
        );
    });
}

#[test]
fn eventfd_semaphore_mode_reads_one_at_a_time() {
    run(|g| {
        let efd = g.syscall(Sysno::eventfd2, &[2, EFD_SEMAPHORE | O_NONBLOCK]);
        let buf = g.alloc(8);
        for _ in 0..2 {
            assert_eq!(g.read(efd, buf, 8), 8);
            assert_eq!(g.u64_at(buf), 1);
        }
        assert_eq!(g.read(efd, buf, 8), -EAGAIN);
    });
}

#[test]
fn a_blocking_eventfd_read_waits_for_a_write() {
    run(|g| {
        let efd = g.syscall(Sysno::eventfd2, &[0, 0]);
        g.spawn_thread(move |t| {
            t.nanosleep(1_000);
            let v = t.put(&9u64.to_le_bytes());
            assert_eq!(t.write(efd, v, 8), 8);
        });
        let buf = g.alloc(8);
        assert_eq!(g.read(efd, buf, 8), 8);
        assert_eq!(g.u64_at(buf), 9);
    });
}

/// proc(5): `/proc/self/mounts` and `mountinfo` are readable, and report each change of the
/// mount table once with `POLLPRI | POLLERR`, to the first `poll` or `epoll_wait` after it;
/// epoll takes them, though not another /proc file or a regular one (`EPERM`). The lines
/// are those of Linux 6.12 running the same calls.
#[test]
fn the_mount_table_s_changes_are_polled() {
    const POLLPRI: u16 = 0x2;
    const EPOLLPRI: u32 = 0x2;
    const EPOLLERR: u32 = 0x8;
    fn mount(g: &mut Guest, target: &str) -> i64 {
        let (s, t, ty) = (g.cstr("x"), g.cstr(target), g.cstr("tmpfs"));
        g.syscall(Sysno::mount, &[s, t, ty, 0, 0])
    }
    fn umount(g: &mut Guest, target: &str) -> i64 {
        let t = g.cstr(target);
        g.syscall(Sysno::umount2, &[t, 0])
    }
    run(|g| {
        let fd = g.open("/proc/self/mounts", O_RDONLY);
        assert!(fd >= 0, "{fd}");
        let wanted = POLLPRI | POLLIN;
        assert_eq!(ppoll(g, &[(fd, wanted)], Some(0)), (1, vec![POLLIN]));
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        assert_eq!(
            epoll_ctl(g, ep, EPOLL_CTL_ADD, fd, EPOLLPRI | EPOLLERR, 7),
            0
        );
        assert_eq!(epoll_wait(g, ep, 0).0, 0, "at rest");
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "/data/m"), 0);
        assert_eq!(
            epoll_wait(g, ep, 0),
            (1, vec![(EPOLLPRI | EPOLLERR, 7)]),
            "after a mount"
        );
        assert_eq!(epoll_wait(g, ep, 0).0, 0, "once");
        assert_eq!(umount(g, "/data/m"), 0);
        assert_eq!(
            ppoll(g, &[(fd, wanted)], Some(0)),
            (1, vec![POLLIN | POLLPRI | POLLERR])
        );
        assert_eq!(ppoll(g, &[(fd, wanted)], Some(0)), (1, vec![POLLIN]));
        let mi = g.open("/proc/self/mountinfo", O_RDONLY);
        assert_eq!(
            epoll_ctl(g, ep, EPOLL_CTL_ADD, mi, EPOLLPRI | EPOLLERR, 8),
            0
        );
        let st = g.open("/proc/self/status", O_RDONLY);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, st, EPOLLIN, 9), -EPERM);
        let file = g.open("/etc/hostname", O_RDONLY);
        assert_eq!(epoll_ctl(g, ep, EPOLL_CTL_ADD, file, EPOLLIN, 10), -EPERM);

        // A poll that waits wakes for another process's mount.
        let child = g.fork(|c| {
            c.nanosleep(1_000_000);
            assert_eq!(mount(c, "/data/m"), 0);
        });
        assert_eq!(
            ppoll(g, &[(fd, POLLPRI)], None),
            (1, vec![POLLPRI | POLLERR])
        );
        assert_eq!(g.wait4(child, 0).0, child);
        // mountinfo's description saw the mount too, on its own.
        assert_eq!(epoll_wait(g, ep, 0), (1, vec![(EPOLLPRI | EPOLLERR, 8)]));
    });
}

/// Descriptors without a file of their own share one anonymous inode, as Linux's do: a lock
/// through one eventfd meets a lock through another on the same range, and `flock` likewise.
#[test]
fn anonymous_descriptors_share_one_inode_for_locks() {
    const F_GETLK: u64 = 5;
    const F_SETLK: u64 = 6;
    const F_OFD_GETLK: u64 = 36;
    const F_OFD_SETLK: u64 = 37;
    const F_WRLCK: u16 = 1;
    const F_UNLCK: u16 = 2;
    const LOCK_EX: u64 = 2;
    const LOCK_NB: u64 = 4;
    const LOCK_UN: u64 = 8;
    // A `struct flock`: type, whence SEEK_SET, start, len, pid 0.
    fn flock_at(g: &mut Guest, ltype: u16, start: u64, len: u64) -> u64 {
        let mut b = [0u8; 32];
        b[..2].copy_from_slice(&ltype.to_le_bytes());
        b[8..16].copy_from_slice(&start.to_le_bytes());
        b[16..24].copy_from_slice(&len.to_le_bytes());
        g.put(&b)
    }
    run(|g| {
        let a = g.syscall(Sysno::eventfd2, &[0, 0]);
        let b = g.syscall(Sysno::eventfd2, &[0, 0]);
        let fcntl = |g: &mut Guest, fd: i64, cmd: u64, l: u64| {
            g.syscall(Sysno::fcntl, &[fd as u64, cmd, l])
        };
        let five = flock_at(g, F_WRLCK, 5, 1);
        assert_eq!(fcntl(g, a, F_OFD_SETLK, five), 0);
        assert_eq!(fcntl(g, b, F_OFD_SETLK, five), -EAGAIN);
        let six = flock_at(g, F_WRLCK, 6, 1);
        assert_eq!(fcntl(g, b, F_OFD_SETLK, six), 0);
        // F_OFD_GETLK through the other names the holder's range, pid -1.
        let q = flock_at(g, F_WRLCK, 0, 0);
        assert_eq!(fcntl(g, b, F_OFD_GETLK, q), 0);
        assert_eq!(g.u64_at(q + 8), 5);
        assert_eq!(g.u64_at(q + 24) as u32 as i32, -1);
        // A process's own POSIX lock is the process's: it meets the OFD lock all the same.
        assert_eq!(fcntl(g, a, F_SETLK, six), -EAGAIN);
        let seven = flock_at(g, F_WRLCK, 7, 1);
        assert_eq!(fcntl(g, a, F_GETLK, seven), 0);
        let free = flock_at(g, F_UNLCK, 5, 1);
        assert_eq!(fcntl(g, a, F_OFD_SETLK, free), 0);
        assert_eq!(fcntl(g, b, F_OFD_SETLK, five), 0);
        // flock: one inode, so the second description's exclusive lock waits.
        let c = g.syscall(Sysno::eventfd2, &[0, 0]);
        let d = g.syscall(Sysno::eventfd2, &[0, 0]);
        assert_eq!(g.syscall(Sysno::flock, &[c as u64, LOCK_EX | LOCK_NB]), 0);
        assert_eq!(
            g.syscall(Sysno::flock, &[d as u64, LOCK_EX | LOCK_NB]),
            -EAGAIN
        );
        assert_eq!(g.syscall(Sysno::flock, &[c as u64, LOCK_UN]), 0);
        assert_eq!(g.syscall(Sysno::flock, &[d as u64, LOCK_EX | LOCK_NB]), 0);
        g.exit(0);
    });
}

/// A writer blocked on a full pipe is told when the last reader goes (pipe(7)): its write ends
/// with `SIGPIPE`, which kills it by default. The reader never read and exited; the parent
/// holds no end. With 30 such writers on one pipe, each is told.
#[test]
fn writers_blocked_on_a_full_pipe_are_told_when_the_last_reader_goes() {
    for writers in [1, 30] {
        run(move |g| {
            let (_, rd, wr) = g.pipe2(0);
            let pids: Vec<i64> = (0..writers)
                .map(|_| {
                    g.fork(move |c| {
                        c.close(rd);
                        let big = c.put(&[7u8; 1 << 16]);
                        // As `dd` does: again after each short count.
                        while c.write(wr, big, 1 << 16) > 0 {}
                        c.exit(0);
                    })
                })
                .collect();
            let reader = g.fork(move |c| {
                c.close(wr);
                c.nanosleep(2_000_000);
                c.exit(0);
            });
            g.close(rd);
            g.close(wr);
            assert_eq!(g.wait4(reader, 0), (reader, 0));
            for pid in pids {
                let (r, status) = g.wait4(pid, 0);
                assert_eq!((r, status & 0x7f), (pid, SIGPIPE), "{writers}");
            }
        });
    }
}

/// The write end of a pipe whose readers are all gone polls as an error, with room (pipe(7),
/// poll(2)).
#[test]
fn a_write_end_without_readers_polls_as_an_error() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        assert_eq!(ppoll(g, &[(wr, POLLOUT)], Some(0)), (1, vec![POLLOUT]));
        g.close(rd);
        assert_eq!(
            ppoll(g, &[(wr, POLLOUT)], Some(0)),
            (1, vec![POLLOUT | POLLERR])
        );
    });
}
