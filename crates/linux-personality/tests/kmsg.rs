//! `/dev/kmsg` (Documentation/ABI/testing/dev-kmsg, kernel/printk/printk.c, Linux 6.6): each
//! write one record of the kernel's log, each open reading them from the oldest, one record a
//! read, in the documented form; `EAGAIN` once all are read, `EINVAL` for a buffer too small;
//! `lseek` to the oldest and past the newest; `poll` readable while records are left.

mod support;

use support::*;
use wasmshim_linux_abi::consts::open::{O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY};

const SEEK_SET: u64 = 0;
const SEEK_END: u64 = 2;
const SEEK_DATA: u64 = 3;

/// One read: the record's text after its header (and the header's fields), or the error.
fn record(g: &mut Guest, fd: i64) -> Result<(u32, u64, String), i64> {
    let buf = g.alloc(256);
    let n = g.read(fd, buf, 256);
    if n < 0 {
        return Err(n);
    }
    let line = String::from_utf8(g.bytes(buf, n as usize)).unwrap();
    let (head, text) = line.split_once(';').unwrap();
    let fields: Vec<&str> = head.split(',').collect();
    assert_eq!(fields.len(), 4, "{line:?}");
    assert_eq!(fields[3], "-");
    assert!(fields[2].parse::<u64>().is_ok(), "{line:?}");
    Ok((
        fields[0].parse().unwrap(),
        fields[1].parse().unwrap(),
        text.to_string(),
    ))
}

#[test]
fn writes_are_records_and_each_open_reads_them() {
    run(|g| {
        let (r, st) = g.stat("/dev/kmsg");
        assert_eq!(r, 0);
        assert_eq!(st.mode, 0o20644);
        let (path, buf) = (g.cstr("/dev/kmsg"), g.alloc(128));
        let cwd = AT_FDCWD as u64;
        assert_eq!(g.syscall(Sysno::newfstatat, &[cwd, path, buf, 0]), 0);
        let rdev = g.u64_at(buf + 32);
        assert_eq!((rdev >> 8, rdev & 0xff), (1, 11));
        let w = g.open("/dev/kmsg", O_WRONLY);
        assert!(w >= 0, "{w}");
        assert_eq!(g.write_all(w, b"<3>init: first\n"), 15);
        assert_eq!(g.write_all(w, b"no prefix"), 9);
        let long = vec![b'x'; 1025];
        assert_eq!(g.write_all(w, &long), -EINVAL);
        let r = g.open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
        assert!(r >= 0, "{r}");
        assert_eq!(record(g, r), Ok((11, 0, "init: first\n".into())));
        // Another process's write, read by this description.
        let child = g.fork(|g| {
            let w = g.open("/dev/kmsg", O_WRONLY);
            let n = g.write_all(w, b"<30>from a child\n");
            g.exit(i32::from(n != 17));
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(record(g, r), Ok((12, 1, "no prefix\n".into())));
        assert_eq!(record(g, r), Ok((30, 2, "from a child\n".into())));
        assert_eq!(record(g, r), Err(-EAGAIN));
        // poll: nothing left, then a record.
        let pfd = g.alloc(8);
        g.write_mem(pfd, &(r as i32).to_le_bytes());
        g.write_mem(pfd + 4, &1u16.to_le_bytes());
        let zero = g.put(&timespec(0));
        assert_eq!(g.syscall(Sysno::ppoll, &[pfd, 1, zero, 0, 8]), 0);
        assert_eq!(g.write_all(w, b"<6>a\\b\tc"), 8);
        assert_eq!(g.syscall(Sysno::ppoll, &[pfd, 1, zero, 0, 8]), 1);
        assert_eq!(record(g, r), Ok((14, 3, "a\\x5cb\\x09c\n".into())));
        // lseek: back to the oldest, past the newest; nothing else.
        assert_eq!(g.lseek(r, 0, SEEK_SET), 0);
        assert_eq!(record(g, r).map(|r| r.1), Ok(0));
        assert_eq!(g.lseek(r, 0, SEEK_END), 0);
        assert_eq!(record(g, r), Err(-EAGAIN));
        assert_eq!(g.lseek(r, 0, SEEK_DATA), 0);
        assert_eq!(record(g, r).map(|r| r.1), Ok(0));
        assert_eq!(g.lseek(r, 1, SEEK_SET), -ESPIPE);
        // A buffer too small: EINVAL, and the record is passed.
        let small = g.alloc(8);
        assert_eq!(g.read(r, small, 8), -EINVAL);
        assert_eq!(record(g, r).map(|r| r.1), Ok(2));
        // A new open starts at the oldest.
        let again = g.open("/dev/kmsg", O_RDWR | O_NONBLOCK);
        assert_eq!(record(g, again).map(|r| r.1), Ok(0));
    });
}

#[test]
fn a_reader_whose_records_were_overwritten_is_told_once() {
    run(|g| {
        let w = g.open("/dev/kmsg", O_WRONLY);
        let r = g.open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
        let line = vec![b'y'; 1000];
        for _ in 0..140 {
            assert_eq!(g.write_all(w, &line), 1000);
        }
        // 128 KiB of text hold 131 records of 1000 bytes: the first nine are gone.
        let buf = g.alloc(2048);
        assert_eq!(g.read(r, buf, 2048), -EPIPE);
        let n = g.read(r, buf, 2048);
        assert!(n > 0, "{n}");
        assert!(g.bytes(buf, 16).starts_with(b"12,9,"));
    });
}

#[test]
fn a_blocking_read_waits_for_a_record() {
    run(|g| {
        let r = g.open("/dev/kmsg", O_RDONLY);
        let child = g.fork(|g| {
            let w = g.open("/dev/kmsg", O_WRONLY);
            g.nanosleep(5_000_000);
            g.write_all(w, b"late");
            g.exit(0);
        });
        assert_eq!(record(g, r), Ok((12, 0, "late\n".into())));
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// The console's lines on the node's standard error: `[seconds.micros] text`.
fn console_lines(stderr: &[u8]) -> Vec<String> {
    String::from_utf8(stderr.to_vec())
        .unwrap()
        .lines()
        .map(|l| {
            let (stamp, text) = l.split_once("] ").expect("a console line has a time stamp");
            let (secs, micros) = stamp
                .trim_start_matches('[')
                .trim()
                .split_once('.')
                .unwrap();
            assert!(secs.parse::<u64>().is_ok() && micros.len() == 6, "{l:?}");
            text.to_owned()
        })
        .collect()
}

#[test]
fn the_console_shows_nothing_unless_asked() {
    let out = Machine::default().run(|g| {
        let w = g.open("/dev/kmsg", O_WRONLY);
        assert_eq!(g.write_all(w, b"<0>emergency"), 12);
        g.exit(0);
    });
    assert_eq!(out.stderr, b"");
}

#[test]
fn the_console_shows_the_levels_below_its_own() {
    let out = Machine {
        console_loglevel: 4,
        ..Machine::default()
    }
    .run(|g| {
        let w = g.open("/dev/kmsg", O_WRONLY);
        assert_eq!(g.write_all(w, b"<3>init: an error\n"), 18);
        assert_eq!(g.write_all(w, b"<4>a warning"), 12);
        assert_eq!(g.write_all(w, b"<14>user info"), 13);
        assert_eq!(g.write_all(w, b"<8>user emergency"), 17);
        assert_eq!(g.write_all(w, b"<2>two\nlines\n"), 13);
        g.exit(3);
    });
    assert_eq!(
        console_lines(&out.stderr),
        [
            "init: an error",
            "user emergency",
            // Each line of a record has its time stamp.
            "two",
            "lines",
            // Linux panics when its init ends; the run ends with init's status instead.
            "Kernel panic - not syncing: Attempted to kill init! exitcode=0x00000300",
        ]
    );
}

const EIO: i64 = 5;
const CAP_SYSLOG: u32 = 34;
const CAP_SYS_ADMIN: u32 = 21;

/// `syslog(2)`'s actions.
const READ: u64 = 2;
const READ_ALL: u64 = 3;
const READ_CLEAR: u64 = 4;
const CLEAR: u64 = 5;
const CONSOLE_OFF: u64 = 6;
const CONSOLE_ON: u64 = 7;
const CONSOLE_LEVEL: u64 = 8;
const SIZE_UNREAD: u64 = 9;
const SIZE_BUFFER: u64 = 10;

/// Text as `/proc/kmsg` and `syslog(2)` give it, each time stamp `[T]`: they depend on the clock.
fn untimed(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut rest = std::str::from_utf8(bytes).unwrap();
    while let Some(i) = rest.find('[') {
        let j = rest[i..].find("] ").map_or(rest.len(), |j| i + j);
        let stamp = &rest[i + 1..j];
        let (secs, micros) = stamp.trim_start().split_once('.').unwrap();
        assert!(
            secs.parse::<u64>().is_ok() && micros.len() == 6,
            "{stamp:?}"
        );
        out.push_str(&rest[..i]);
        out.push_str("[T");
        rest = &rest[j..];
    }
    out.push_str(rest);
    out
}

/// One read of at most `len` bytes: the text, untimed, or the error.
fn read_text(g: &mut Guest, fd: i64, len: u64) -> Result<String, i64> {
    let buf = g.alloc(len.max(1) as usize);
    let n = g.read(fd, buf, len);
    if n < 0 {
        return Err(n);
    }
    Ok(untimed(&g.bytes(buf, n as usize)))
}

fn devkmsg(g: &mut Guest, text: &[u8]) {
    let w = g.open("/dev/kmsg", O_WRONLY);
    assert_eq!(g.write_all(w, text), text.len() as i64);
    g.close(w);
}

/// `syslog(action, buf, len)` with a buffer of `len` bytes: the result and the text, untimed.
fn syslog(g: &mut Guest, action: u64, len: u64) -> (i64, String) {
    let buf = g.alloc(len.max(1) as usize);
    let r = g.syscall(Sysno::syslog, &[action, buf, len]);
    let text = if r > 0 {
        untimed(&g.bytes(buf, r as usize))
    } else {
        String::new()
    };
    (r, text)
}

fn polled(g: &mut Guest, fd: i64) -> i64 {
    let pfd = g.alloc(8);
    g.write_mem(pfd, &(fd as i32).to_le_bytes());
    g.write_mem(pfd + 4, &1u16.to_le_bytes());
    let zero = g.put(&timespec(0));
    g.syscall(Sysno::ppoll, &[pfd, 1, zero, 0, 8])
}

/// Takes `cap` out of the caller's effective set.
fn lower(g: &mut Guest, caps: &[u32]) {
    let hdr = g.put(&[0x22, 0x05, 0x08, 0x20, 0, 0, 0, 0]);
    let data = g.alloc(24);
    assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), 0);
    let mut words: Vec<u32> = (0..6).map(|i| g.u32_at(data + 4 * i)).collect();
    for &c in caps {
        words[if c < 32 { 0 } else { 3 }] &= !(1 << (c % 32));
    }
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    g.write_mem(data, &bytes);
    assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
}

/// `/proc/kmsg` (proc(5), syslog(2)): one reading position that every reader shares, each
/// record a line `<prio>[seconds.micros] text` (each of its lines, for a record of several),
/// whole records while they fit and a part of the first when not even it fits, the rest left for
/// the next read; `EAGAIN` with nothing unread, readable to `poll` while something is; a write
/// `EIO`. Each as Linux 6.18 was seen to.
#[test]
fn proc_kmsg_is_one_position_its_readers_share() {
    run(|g| {
        let (r, st) = g.stat("/proc/kmsg");
        assert_eq!((r, st.mode, st.size), (0, 0o100400, 0));
        let a = g.open("/proc/kmsg", O_RDONLY | O_NONBLOCK);
        let b = g.open("/proc/kmsg", O_RDONLY | O_NONBLOCK);
        assert!(a >= 0 && b >= 0, "{a} {b}");
        assert_eq!(read_text(g, a, 4096), Err(-EAGAIN));
        assert_eq!((polled(g, a), polled(g, b)), (0, 0));
        devkmsg(g, b"<6>probe one\n");
        assert_eq!((polled(g, a), polled(g, b)), (1, 1));
        // What one reader read, the other does not.
        assert_eq!(read_text(g, b, 4096), Ok("<14>[T] probe one\n".into()));
        assert_eq!(read_text(g, a, 4096), Err(-EAGAIN));
        devkmsg(g, b"<3>second\n");
        devkmsg(g, b"<12>third\n");
        assert_eq!(
            read_text(g, a, 4096),
            Ok("<11>[T] second\n<12>[T] third\n".into())
        );
        // A record larger than the buffer: a part, and the rest by the next read, whoever reads.
        devkmsg(g, b"<6>a longer record of fifty bytes or so, to split\n");
        let first = g.alloc(10);
        assert_eq!(g.read(a, first, 10), 10);
        assert_eq!(g.bytes(first, 4), b"<14>");
        // 66 bytes: the prefix, a time stamp of 15, the 46 of text and the newline.
        assert_eq!(syslog(g, SIZE_UNREAD, 0).0, 56);
        let rest = g.alloc(4096);
        assert_eq!(g.read(b, rest, 4096), 56);
        assert!(
            g.bytes(rest, 56)
                .ends_with(b"] a longer record of fifty bytes or so, to split\n")
        );
        // Room for one record and part of the next: the one only.
        devkmsg(g, b"<6>p\n");
        devkmsg(g, b"<6>a second record longer than the room left\n");
        assert_eq!(read_text(g, a, 30), Ok("<14>[T] p\n".into()));
        assert_eq!(
            read_text(g, a, 4096),
            Ok("<14>[T] a second record longer than the room left\n".into())
        );
        devkmsg(g, b"<6>line one\nline two\n");
        assert_eq!(
            read_text(g, a, 4096),
            Ok("<14>[T] line one\n<14>[T] line two\n".into())
        );
        devkmsg(g, b"<6>zero\n");
        assert_eq!(read_text(g, a, 0), Ok(String::new()));
        assert_eq!(read_text(g, a, 4096), Ok("<14>[T] zero\n".into()));
        // A new open goes on from the shared position.
        devkmsg(g, b"after");
        let c = g.open("/proc/kmsg", O_RDONLY | O_NONBLOCK);
        assert_eq!(read_text(g, c, 4096), Ok("<12>[T] after\n".into()));
        // No writes, though root may open it to write.
        let w = g.open("/proc/kmsg", O_WRONLY);
        assert!(w >= 0, "{w}");
        assert_eq!(g.write_all(w, b"<6>x\n"), -EIO);
        assert_eq!(g.write_all(a, b"x"), -EBADF);
        assert_eq!(g.lseek(a, 0, SEEK_SET), 0);
    });
}

#[test]
fn a_blocking_read_of_proc_kmsg_waits_for_a_record() {
    run(|g| {
        let r = g.open("/proc/kmsg", O_RDONLY);
        let child = g.fork(|g| {
            g.nanosleep(5_000_000);
            devkmsg(g, b"<6>wake\n");
            g.exit(0);
        });
        assert_eq!(read_text(g, r, 4096), Ok("<14>[T] wake\n".into()));
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// Who may read the log (syslog(2), Linux 6.18 seen): `/proc/kmsg` is root's (mode 0400,
/// `EACCES` for others) and needs `CAP_SYSLOG` (`EPERM` without, `CAP_SYS_ADMIN` or not), as
/// does every action of `syslog(2)` but reading the whole log and its size, which anyone may
/// unless `kernel.dmesg_restrict` is 1; that setting is written with `CAP_SYS_ADMIN` only.
#[test]
fn reading_the_log_needs_cap_syslog() {
    run(|g| {
        let child = g.fork(|g| {
            lower(g, &[CAP_SYSLOG]);
            assert_eq!(g.open("/proc/kmsg", O_RDONLY), -EPERM);
            assert_eq!(syslog(g, SIZE_UNREAD, 0).0, -EPERM);
            assert_eq!(syslog(g, READ, 64).0, -EPERM);
            assert_eq!(syslog(g, CLEAR, 0).0, -EPERM);
            assert_eq!(syslog(g, SIZE_BUFFER, 0).0, 131_072);
            assert_eq!(syslog(g, READ_ALL, 64).0, 0);
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        let child = g.fork(|g| {
            lower(g, &[CAP_SYS_ADMIN]);
            let w = g.open("/proc/sys/kernel/dmesg_restrict", O_WRONLY);
            assert_eq!(g.write_all(w, b"1\n"), -EPERM);
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        let w = g.open("/proc/sys/kernel/dmesg_restrict", O_WRONLY);
        assert_eq!(g.write_all(w, b"2\n"), -EINVAL);
        assert_eq!(g.write_all(w, b"1\n"), 2);
        let child = g.fork(|g| {
            lower(g, &[CAP_SYSLOG]);
            assert_eq!(syslog(g, SIZE_BUFFER, 0).0, -EPERM);
            assert_eq!(syslog(g, READ_ALL, 64).0, -EPERM);
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(syslog(g, SIZE_BUFFER, 0).0, 131_072);
        let child = g.fork(|g| {
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.open("/proc/kmsg", O_RDONLY), -EACCES);
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// An `O_PATH` open asks nothing of the file (open(2); Linux 6.18 seen): `/proc/kmsg` and a
/// setting that is root's alone are opened so by another user and without `CAP_SYSLOG`, the
/// descriptor is the file `stat` names (as a program checks a descriptor it was handed against
/// its path), and a read through it is `EBADF`.
#[test]
fn an_o_path_open_of_a_file_of_root_s_asks_nothing() {
    use wasmshim_linux_abi::consts::open::O_PATH;
    run(|g| {
        let child = g.fork(|g| {
            lower(g, &[CAP_SYSLOG]);
            assert!(g.open("/proc/kmsg", O_PATH) >= 0);
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        let child = g.fork(|g| {
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            for path in ["/proc/kmsg", "/proc/sys/vm/mmap_rnd_bits"] {
                assert_eq!(g.open(path, O_RDONLY), -EACCES, "{path}");
                let fd = g.open(path, O_PATH);
                assert!(fd >= 0, "{path}: {fd}");
                let (r, by_fd) = g.fstat(fd);
                assert_eq!(r, 0);
                let (_, by_path) = g.stat(path);
                assert_eq!((by_fd.dev, by_fd.ino), (by_path.dev, by_path.ino), "{path}");
                let buf = g.alloc(16);
                assert_eq!(g.read(fd, buf, 16), -EBADF, "{path}");
            }
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// syslog(2)'s actions: a read takes from the position `/proc/kmsg` shares; a whole-log read
/// gives the newest records that fit and takes nothing, and after a clear only what came since;
/// the unread size in bytes; unknown actions, a read into no buffer and a console level outside 1
/// to 8 `EINVAL`.
#[test]
fn syslog_reads_as_proc_kmsg_does_and_the_whole_log_too() {
    run(|g| {
        let k = g.open("/proc/kmsg", O_RDONLY | O_NONBLOCK);
        devkmsg(g, b"<6>by syscall\n");
        assert_eq!(syslog(g, SIZE_UNREAD, 0).0, 30);
        assert_eq!(syslog(g, READ, 4096), (30, "<14>[T] by syscall\n".into()));
        assert_eq!(read_text(g, k, 4096), Err(-EAGAIN));
        devkmsg(g, b"<6>zero\n");
        // The newest that fit in 40 bytes: the last record only; nothing is taken.
        assert_eq!(syslog(g, READ_ALL, 40), (24, "<14>[T] zero\n".into()));
        assert_eq!(
            syslog(g, READ_ALL, 4096),
            (54, "<14>[T] by syscall\n<14>[T] zero\n".into())
        );
        assert_eq!(read_text(g, k, 4096), Ok("<14>[T] zero\n".into()));
        assert_eq!(syslog(g, READ_CLEAR, 4096).0, 54);
        assert_eq!(syslog(g, READ_ALL, 4096).0, 0);
        devkmsg(g, b"<6>new");
        assert_eq!(syslog(g, READ_ALL, 4096), (23, "<14>[T] new\n".into()));
        assert_eq!(syslog(g, CLEAR, 0).0, 0);
        assert_eq!(syslog(g, READ_ALL, 4096).0, 0);
        assert_eq!(g.syscall(Sysno::syslog, &[READ, 0, 64]), -EINVAL);
        assert_eq!(syslog(g, READ, 0).0, 0);
        assert_eq!(syslog(g, 11, 0).0, -EINVAL);
        assert_eq!(syslog(g, CONSOLE_LEVEL, 0).0, -EINVAL);
        assert_eq!(syslog(g, CONSOLE_LEVEL, 9).0, -EINVAL);
    });
}

/// The console's level from inside: `CONSOLE_LEVEL` sets it, `CONSOLE_OFF` lowers it to 1 (only
/// level 0 shown) until `CONSOLE_ON` gives it back.
#[test]
fn syslog_sets_the_consoles_level() {
    let out = Machine::default().run(|g| {
        devkmsg(g, b"<3>not shown");
        assert_eq!(g.syscall(Sysno::syslog, &[CONSOLE_LEVEL, 0, 4]), 0);
        devkmsg(g, b"<3>an error");
        assert_eq!(g.syscall(Sysno::syslog, &[CONSOLE_OFF, 0, 0]), 0);
        devkmsg(g, b"<3>off");
        devkmsg(g, b"<0>emergency");
        assert_eq!(g.syscall(Sysno::syslog, &[CONSOLE_ON, 0, 0]), 0);
        devkmsg(g, b"<3>on again");
        devkmsg(g, b"<4>a warning");
        g.exit(0);
    });
    let lines = console_lines(&out.stderr);
    assert_eq!(&lines[..3], ["an error", "emergency", "on again"]);
}

/// While `kernel.dmesg_restrict` is 1, an open of `/dev/kmsg` to read is a read of the whole log
/// and needs `CAP_SYSLOG` (`EPERM`), with `O_RDWR` as with `O_RDONLY`; an open to write only does
/// not, and a descriptor opened before keeps reading. `syslog(2)` asks the permission before it
/// looks at its arguments: an unknown action, a read into no buffer and a level out of bounds are
/// `EPERM` to a caller without `CAP_SYSLOG`, a whole-log read into no buffer `EINVAL` to anyone
/// while the log is not restricted. Each as Linux 6.18 was seen to.
#[test]
fn dmesg_restrict_holds_for_dev_kmsg_and_syslog_asks_first() {
    run(|g| {
        devkmsg(g, b"<6>before\n");
        let child = g.fork(|g| {
            lower(g, &[CAP_SYSLOG]);
            assert_eq!(g.syscall(Sysno::syslog, &[99, 0, 64]), -EPERM);
            assert_eq!(g.syscall(Sysno::syslog, &[u64::MAX, 0, 64]), -EPERM);
            assert_eq!(g.syscall(Sysno::syslog, &[READ, 0, 64]), -EPERM);
            assert_eq!(g.syscall(Sysno::syslog, &[CONSOLE_LEVEL, 0, 9]), -EPERM);
            assert_eq!(g.syscall(Sysno::syslog, &[READ_ALL, 0, 64]), -EINVAL);
            g.exit(0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        let (_, go_r, go_w) = g.pipe2(0);
        let (_, back_r, back_w) = g.pipe2(0);
        let child = g.fork(move |g| {
            lower(g, &[CAP_SYSLOG]);
            let early = g.open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
            assert!(early >= 0, "{early}");
            g.write_all(back_w, b"1");
            assert_eq!(g.read_vec(go_r, 1), b"2");
            assert_eq!(g.open("/dev/kmsg", O_RDONLY), -EPERM);
            assert_eq!(g.open("/dev/kmsg", O_RDWR), -EPERM);
            let w = g.open("/dev/kmsg", O_WRONLY);
            assert!(w >= 0, "{w}");
            let buf = g.alloc(256);
            assert!(
                g.read(early, buf, 256) > 0,
                "a descriptor opened before reads"
            );
            assert_eq!(syslog(g, READ_ALL, 64).0, -EPERM);
            g.exit(0);
        });
        assert_eq!(g.read_vec(back_r, 1), b"1");
        let w = g.open("/proc/sys/kernel/dmesg_restrict", O_WRONLY);
        assert_eq!(g.write_all(w, b"1\n"), 2);
        g.write_all(go_w, b"2");
        assert_eq!(g.wait4(child, 0), (child, 0));
        // Root, with CAP_SYSLOG, reads as before.
        let r = g.open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
        assert!(r >= 0, "{r}");
    });
}
