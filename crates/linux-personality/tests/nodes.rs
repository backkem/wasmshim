//! Device nodes and named FIFOs: `mknod` of a character or block device by root, opened as its
//! number's driver (`ENXIO` for a number none has, `EACCES` on a `nodev` mount), and FIFOs
//! (fifo(7)) that join a reader and a writer.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::mode::{S_IFBLK, S_IFCHR, S_IFIFO};
use wasmshim_linux_abi::consts::open::*;

fn mknod(g: &mut Guest, path: &str, mode: u32, major: u64, minor: u64) -> i64 {
    let p = g.cstr(path);
    // mknod(2)'s 32-bit dev_t: the minor number's low 8 bits, 12 bits of the major, then
    // the minor number's next 12.
    let dev = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    g.syscall(Sysno::mknodat, &[-100i64 as u64, p, u64::from(mode), dev])
}

fn mount(g: &mut Guest, target: &str, flags: u64) -> i64 {
    let (s, t, ty) = (g.cstr("x"), g.cstr(target), g.cstr("tmpfs"));
    g.syscall(Sysno::mount, &[s, t, ty, flags, 0])
}

/// A device node opens its number's driver: `/dev/null`'s and `/dev/zero`'s numbers work
/// under any name; a number no driver has opens `ENXIO` (only `O_PATH` takes it), a block
/// device's as a character device's; on a `nodev` mount a device is `EACCES` (mount(2)); only
/// root makes one.
#[test]
fn a_device_node_opens_its_numbers_driver() {
    const MS_NODEV: u64 = 4;
    run(|g| {
        assert_eq!(mknod(g, "/data/null", S_IFCHR | 0o666, 1, 3), 0);
        let (r, st) = g.stat("/data/null");
        assert_eq!((r, st.kind(), st.rdev), (0, S_IFCHR, 0x103));
        let fd = g.open("/data/null", O_RDWR);
        assert!(fd >= 0, "{fd}");
        assert_eq!(g.write_all(fd, b"gone"), 4);
        assert_eq!(g.read_vec(fd, 16), b"");
        g.close(fd);
        assert_eq!(mknod(g, "/data/zero", S_IFCHR | 0o666, 1, 5), 0);
        let fd = g.open("/data/zero", O_RDONLY);
        assert_eq!(g.read_vec(fd, 4), [0; 4]);
        g.close(fd);
        // A number none has, and a minor number past 255.
        assert_eq!(mknod(g, "/data/unknown", S_IFCHR | 0o666, 250, 300), 0);
        assert_eq!(g.stat("/data/unknown").1.rdev & 0xfff00, 250 << 8);
        assert_eq!(g.open("/data/unknown", O_RDONLY), -ENXIO);
        let fd = g.open("/data/unknown", O_PATH);
        assert!(fd >= 0, "{fd}");
        g.close(fd);
        assert_eq!(mknod(g, "/data/blk", S_IFBLK | 0o660, 250, 0), 0);
        assert_eq!(g.stat("/data/blk").1.kind(), S_IFBLK);
        assert_eq!(g.open("/data/blk", O_RDONLY), -ENXIO);
        // nodev: made, not opened.
        assert_eq!(g.mkdir("/data/d", 0o755), 0);
        assert_eq!(mount(g, "/data/d", MS_NODEV), 0);
        assert_eq!(mknod(g, "/data/d/null", S_IFCHR | 0o666, 1, 3), 0);
        assert_eq!(g.open("/data/d/null", O_RDWR), -EACCES);
        assert_eq!(mknod(g, "/data/d/unknown", S_IFCHR | 0o666, 250, 7), 0);
        assert_eq!(g.open("/data/d/unknown", O_RDWR), -EACCES);
        let fd = g.open("/data/d/null", O_PATH);
        assert!(fd >= 0, "{fd}");
        g.close(fd);
        // Only root makes a device; anyone a FIFO.
        assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
        assert_eq!(mknod(g, "/tmp/null", S_IFCHR | 0o666, 1, 3), -EPERM);
        assert_eq!(mknod(g, "/tmp/fifo", S_IFIFO | 0o666, 0, 0), 0);
        g.exit(0);
    });
}

/// A FIFO opened for reading and one opened for writing are the two ends of one pipe; the
/// description is the FIFO's (`fstat`, `/proc/self/fd`); `O_RDWR` holds both ends; a writer
/// that does not wait is `ENXIO` with no reader (fifo(7)).
#[test]
fn a_fifo_is_a_pipe_between_its_openers() {
    run(|g| {
        assert_eq!(mknod(g, "/data/f", S_IFIFO | 0o600, 0, 0), 0);
        assert_eq!(g.open("/data/f", O_WRONLY | O_NONBLOCK), -ENXIO);
        let r = g.open("/data/f", O_RDONLY | O_NONBLOCK);
        assert!(r >= 0, "{r}");
        let w = g.open("/data/f", O_WRONLY | O_NONBLOCK);
        assert!(w >= 0, "{w}");
        assert_eq!(g.write_all(w, b"through"), 7);
        assert_eq!(g.read_vec(r, 16), b"through");
        let st = g.stat("/data/f").1;
        let (res, fst) = g.fstat(r);
        assert_eq!((res, fst.ino, fst.kind()), (0, st.ino, S_IFIFO));
        assert_eq!(g.readlink(&format!("/proc/self/fd/{r}")).1, b"/data/f");
        g.close(w);
        // The writer gone: end of file.
        assert_eq!(g.read_vec(r, 16), b"");
        g.close(r);
        // Both ends in one description; its bytes go when it closes.
        let rw = g.open("/data/f", O_RDWR);
        assert!(rw >= 0, "{rw}");
        assert_eq!(g.write_all(rw, b"self"), 4);
        assert_eq!(g.read_vec(rw, 16), b"self");
        assert_eq!(g.write_all(rw, b"left"), 4);
        g.close(rw);
        let r = g.open("/data/f", O_RDONLY | O_NONBLOCK);
        assert_eq!(g.read_vec(r, 16), b"");
        g.close(r);
        g.exit(0);
    });
}

/// Opens that wait meet: a reader waits for a writer and a writer for a reader, whichever
/// comes first, in two processes.
#[test]
fn a_reader_and_a_writer_wait_for_each_other() {
    run(|g| {
        assert_eq!(mknod(g, "/data/f", S_IFIFO | 0o600, 0, 0), 0);
        // The child writes first: its open waits for the parent's.
        let child = g.fork(|c| {
            let w = c.open("/data/f", O_WRONLY);
            assert!(w >= 0, "{w}");
            assert_eq!(c.write_all(w, b"from the child"), 14);
        });
        assert!(child > 0);
        let r = g.open("/data/f", O_RDONLY);
        assert!(r >= 0, "{r}");
        let mut got = Vec::new();
        loop {
            let part = g.read_vec(r, 64);
            if part.is_empty() {
                break;
            }
            got.extend(part);
        }
        assert_eq!(got, b"from the child");
        assert_eq!(g.wait4(child, 0).0, child);
        g.close(r);
        // The parent reads first this time; the child's open comes later.
        let child = g.fork(|c| {
            let r = c.open("/data/f", O_RDONLY);
            assert!(r >= 0, "{r}");
            assert_eq!(c.read_vec(r, 64), b"to the child");
        });
        let w = g.open("/data/f", O_WRONLY);
        assert!(w >= 0, "{w}");
        assert_eq!(g.write_all(w, b"to the child"), 12);
        assert_eq!(g.wait4(child, 0).0, child);
        g.close(w);
        g.exit(0);
    });
}

/// A FIFO open through a mount keeps it busy; one open for writing does not hold back a
/// remount read-only, as it writes nothing of the file system.
#[test]
fn a_fifo_open_keeps_its_mount() {
    const MS_REMOUNT: u64 = 32;
    const MS_RDONLY: u64 = 1;
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "/data/m", 0), 0);
        assert_eq!(mknod(g, "/data/m/f", S_IFIFO | 0o600, 0, 0), 0);
        let rw = g.open("/data/m/f", O_RDWR);
        assert!(rw >= 0, "{rw}");
        assert_eq!(mount(g, "/data/m", MS_REMOUNT | MS_RDONLY), 0);
        let t = g.cstr("/data/m");
        assert_eq!(g.syscall(Sysno::umount2, &[t, 0]), -EBUSY);
        g.close(rw);
        assert_eq!(g.syscall(Sysno::umount2, &[t, 0]), 0);
        g.exit(0);
    });
}

/// An open that waits and is cut short by a handled signal counts no more: a reader that
/// comes after reads end of file (signal(7): `EINTR` without `SA_RESTART`). With
/// `SA_RESTART` the open runs again after the handler and meets its partner.
#[test]
fn a_signal_ends_a_waiting_open() {
    use wasmshim_linux_abi::consts::signal::{SA_RESTART, SIGUSR1};
    run(|g| {
        assert_eq!(mknod(g, "/data/f", S_IFIFO | 0o600, 0, 0), 0);
        assert_eq!(g.handle(SIGUSR1, 0), 0);
        let child = g.fork(|c| {
            c.nanosleep(1_000_000);
            assert_eq!(c.syscall(Sysno::kill, &[1, u64::from(SIGUSR1)]), 0);
            c.nanosleep(1_000_000);
            let r = c.open("/data/f", O_RDONLY | O_NONBLOCK);
            assert!(r >= 0, "{r}");
            let buf = c.alloc(8);
            assert_eq!(c.read(r, buf, 8), 0, "no writer counts");
        });
        assert_eq!(g.open("/data/f", O_WRONLY), -EINTR);
        assert_eq!(g.wait4(child, 0).0, child);

        assert_eq!(g.handle(SIGUSR1, SA_RESTART), 0);
        let child = g.fork(|c| {
            c.nanosleep(1_000_000);
            assert_eq!(c.syscall(Sysno::kill, &[1, u64::from(SIGUSR1)]), 0);
            c.nanosleep(1_000_000);
            let r = c.open("/data/f", O_RDONLY);
            assert!(r >= 0, "{r}");
            assert_eq!(c.read_vec(r, 16), b"restarted");
        });
        let w = g.open("/data/f", O_WRONLY);
        assert!(w >= 0, "{w}");
        assert_eq!(g.write_all(w, b"restarted"), 9);
        assert_eq!(g.wait4(child, 0).0, child);
        g.exit(0);
    });
}

/// `statx`'s numbers, split, are `stat`'s: (major, minor) of a node 250:300 and of the file
/// system it is on.
fn statx_numbers(g: &mut Guest, path: &str) -> ((u32, u32), (u32, u32)) {
    let p = g.cstr(path);
    let buf = g.alloc(256);
    assert_eq!(
        g.syscall(Sysno::statx, &[-100i64 as u64, p, 0, 0x7ff, buf]),
        0
    );
    let b = g.bytes(buf, 256);
    let u = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    ((u(128), u(132)), (u(136), u(140)))
}

/// Linux's 32-bit `dev_t` split.
fn split(dev: u64) -> (u32, u32) {
    let d = dev as u32;
    ((d >> 8) & 0xfff, (d & 0xff) | ((d >> 12) & 0xf_ff00))
}

#[test]
fn stat_and_statx_agree_on_large_numbers() {
    run(|g| {
        assert_eq!(mknod(g, "/data/n", S_IFCHR | 0o600, 250, 300), 0);
        let st = g.stat("/data/n").1;
        assert_eq!(split(st.rdev), (250, 300));
        let (rdev, dev) = statx_numbers(g, "/data/n");
        assert_eq!(rdev, (250, 300));
        assert_eq!(dev, split(st.dev));
        g.exit(0);
    });
}

/// Anonymous devices count their minor numbers past 255 (Linux's `get_anon_bdev`): the
/// 300th tmpfs is 0:n in `stat`, `statx` and `mountinfo` alike, and a minor number comes back
/// when its file system goes.
#[test]
fn anonymous_devices_go_past_minor_255() {
    run(|g| {
        let mut last = (0, 0);
        for k in 0..300 {
            let at = format!("/data/m{k}");
            assert_eq!(g.mkdir(&at, 0o755), 0);
            assert_eq!(mount(g, &at, 0), 0);
            last = split(g.stat(&at).1.dev);
        }
        let (major, minor) = last;
        assert_eq!(major, 0);
        assert!(minor > 255, "{minor}");
        assert_eq!(statx_numbers(g, "/data/m299").1, last);
        let fd = g.open("/proc/self/mountinfo", O_RDONLY);
        let mut info = Vec::new();
        loop {
            let part = g.read_vec(fd, 4096);
            if part.is_empty() {
                break;
            }
            info.extend(part);
        }
        let info = String::from_utf8(info).unwrap();
        let line = info
            .lines()
            .find(|l| l.split(' ').nth(4) == Some("/data/m299"))
            .unwrap();
        assert_eq!(line.split(' ').nth(2), Some(format!("0:{minor}").as_str()));
        // Its number is free again once the file system goes, and taken by the next.
        let t = g.cstr("/data/m299");
        assert_eq!(g.syscall(Sysno::umount2, &[t, 0]), 0);
        assert_eq!(mount(g, "/data/m299", 0), 0);
        assert_eq!(split(g.stat("/data/m299").1.dev), last);
        g.exit(0);
    });
}
