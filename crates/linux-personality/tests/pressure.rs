//! Pressure stall information (`/proc/pressure`, Documentation/accounting/psi.rst): each file
//! reads no stall while memory is plentiful; a trigger written to a description is checked as
//! Linux checks one (its window, its threshold, a window of whole 2 s for a writer without
//! `CAP_SYS_RESOURCE`, one a description) and kept, and does not fire then: `POLLPRI` and
//! `POLLERR` while no trigger is written, nothing after. `tests/meminfo.rs` has one fire. From general knowledge of Linux 6.18, not checked.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_NONBLOCK, O_RDONLY, O_RDWR};

const POLLPRI: u16 = 0x2;
const POLLERR: u16 = 0x8;
const EPOLLPRI: u32 = 0x2;
const EPOLL_CTL_ADD: u64 = 1;

const NO_STALL: &str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
                        full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";

/// `ppoll` of `fd` for `events`, not waiting: its result and the events returned.
fn poll_now(g: &mut Guest, fd: i64, events: u16) -> (i64, u16) {
    let mut e = [0u8; 8];
    e[..4].copy_from_slice(&(fd as i32).to_le_bytes());
    e[4..6].copy_from_slice(&events.to_le_bytes());
    let p = g.put(&e);
    let tmo = g.put(&[0u8; 16]);
    let r = g.syscall(Sysno::ppoll, &[p, 1, tmo, 0, 8]);
    let back = g.bytes(p, 8);
    (r, u16::from_le_bytes([back[6], back[7]]))
}

/// One write of `trigger` to a new description of `path`: its result.
fn trigger(g: &mut Guest, path: &str, trigger: &[u8]) -> i64 {
    let fd = g.open(path, O_RDWR);
    assert!(fd >= 0, "{path}: {fd}");
    let r = g.write_all(fd, trigger);
    g.close(fd);
    r
}

#[test]
fn every_file_reads_no_stall() {
    run(|g| {
        let fd = g.open("/proc/pressure", O_RDONLY);
        assert!(fd >= 0, "{fd}");
        let mut names: Vec<String> = g
            .list_dir(fd)
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        g.close(fd);
        assert_eq!(names, ["cpu", "io", "memory"]);
        for r in ["cpu", "io", "memory"] {
            let path = format!("/proc/pressure/{r}");
            let fd = g.open(&path, O_RDONLY);
            assert!(fd >= 0, "{path}: {fd}");
            assert_eq!(String::from_utf8(g.read_vec(fd, 4096)).unwrap(), NO_STALL);
            g.close(fd);
            let (r, st) = g.stat(&path);
            assert_eq!((r, st.mode & 0o7777), (0, 0o666), "{path}");
        }
    });
}

/// A trigger is taken once a description and, memory plentiful, does not fire; before it,
/// `POLLPRI` and `POLLERR`.
#[test]
fn a_trigger_is_kept_and_never_fires() {
    run(|g| {
        let fd = g.open("/proc/pressure/memory", O_RDWR | O_NONBLOCK);
        assert!(fd >= 0, "{fd}");
        assert_eq!(poll_now(g, fd, POLLPRI), (1, POLLPRI | POLLERR));
        // As a writer passes its line: with its NUL, which Linux's last byte replaces.
        let line = b"some 150000 1000000\0";
        assert_eq!(g.write_all(fd, line), line.len() as i64);
        assert_eq!(poll_now(g, fd, POLLPRI), (0, 0));
        assert_eq!(g.write_all(fd, line), -EBUSY);
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        let mut e = [0u8; 16];
        e[..4].copy_from_slice(&EPOLLPRI.to_le_bytes());
        let p = g.put(&e);
        assert_eq!(
            g.syscall(Sysno::epoll_ctl, &[ep as u64, EPOLL_CTL_ADD, fd as u64, p]),
            0
        );
        let out = g.alloc(32);
        assert_eq!(
            g.syscall(Sysno::epoll_pwait, &[ep as u64, out, 2, 0, 0, 8]),
            0
        );
        // `full`, on each file, from a newline-ended line.
        for r in ["cpu", "io", "memory"] {
            let path = format!("/proc/pressure/{r}");
            assert_eq!(trigger(g, &path, b"full 500000 2000000\n"), 20, "{path}");
        }
    });
}

#[test]
fn a_trigger_out_of_bounds_is_refused() {
    run(|g| {
        let path = "/proc/pressure/io";
        for bad in [
            // Its last byte dropped: the window is 100000 µs.
            &b"some 150000 1000000"[..],
            b"some 0 1000000\n",
            b"some 2000000 1000000\n",
            b"some 1000 400000\n",
            b"some 1000 12000000\n",
            b"half 1000 1000000\n",
            b"some\n",
            b"some 1000\n",
            b"some x 1000000\n",
        ] {
            assert_eq!(
                trigger(g, path, bad),
                -EINVAL,
                "{}",
                String::from_utf8_lossy(bad)
            );
        }
        // Past 32 bytes, what follows is not read.
        let long = format!("some 150000 1000000{}", " ".repeat(40));
        assert_eq!(trigger(g, path, long.as_bytes()), long.len() as i64);
    });
}

/// A writer without `CAP_SYS_RESOURCE` gives a window of whole 2 s.
#[test]
fn an_unprivileged_trigger_has_a_window_of_whole_2_s() {
    run(|g| {
        let child = g.fork(|c| {
            assert_eq!(c.syscall(Sysno::setuid, &[1000]), 0);
            let path = "/proc/pressure/memory";
            let ok = trigger(c, path, b"some 150000 1000000\n") == -EINVAL
                && trigger(c, path, b"some 150000 4000000\n") == 20;
            c.exit(if ok { 0 } else { 1 });
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}
