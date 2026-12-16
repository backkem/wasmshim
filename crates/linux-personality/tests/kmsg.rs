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
