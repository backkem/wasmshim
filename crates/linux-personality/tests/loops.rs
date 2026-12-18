//! Loop devices (loop(4)): `/dev/loop-control` hands out numbers, a device is bound to a
//! window of a regular file and reads and writes its bytes, the block layer's ioctls say its
//! size, an autoclear device lets its file go at its last close, and a bound device's `loop`
//! directory in `/sys` says what it is bound to.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::mode::{S_IFBLK, S_IFCHR};
use wasmshim_linux_abi::consts::open::*;

const LOOP_SET_FD: u64 = 0x4c00;
const LOOP_CLR_FD: u64 = 0x4c01;
const LOOP_SET_STATUS64: u64 = 0x4c04;
const LOOP_GET_STATUS64: u64 = 0x4c05;
const LOOP_SET_BLOCK_SIZE: u64 = 0x4c09;
const LOOP_CONFIGURE: u64 = 0x4c0a;
const LOOP_CTL_ADD: u64 = 0x4c80;
const LOOP_CTL_REMOVE: u64 = 0x4c81;
const LOOP_CTL_GET_FREE: u64 = 0x4c82;
const BLKROGET: u64 = 0x125e;
const BLKRASET: u64 = 0x1262;
const BLKRAGET: u64 = 0x1263;
const BLKGETSIZE: u64 = 0x1260;
const BLKSSZGET: u64 = 0x1268;
const BLKBSZGET: u64 = 0x8008_1270;
const BLKGETSIZE64: u64 = 0x8008_1272;
const LO_FLAGS_READ_ONLY: u32 = 1;
const LO_FLAGS_AUTOCLEAR: u32 = 4;

fn mknod(g: &mut Guest, path: &str, mode: u32, major: u64, minor: u64) -> i64 {
    let p = g.cstr(path);
    let dev = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    g.syscall(Sysno::mknodat, &[-100i64 as u64, p, u64::from(mode), dev])
}

fn ioctl(g: &mut Guest, fd: i64, req: u64, arg: u64) -> i64 {
    g.syscall(Sysno::ioctl, &[fd as u64, req, arg])
}

/// An ioctl that writes a `u64` (or a `u32`, read as the low half of zeroed memory).
fn ioctl_out(g: &mut Guest, fd: i64, req: u64) -> (i64, u64) {
    let at = g.put(&[0; 8]);
    let r = ioctl(g, fd, req, at);
    (r, g.u64_at(at))
}

/// `struct loop_info64` with an offset, a size limit, flags and a file name.
fn info(offset: u64, sizelimit: u64, flags: u32, name: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 232];
    b[24..32].copy_from_slice(&offset.to_le_bytes());
    b[32..40].copy_from_slice(&sizelimit.to_le_bytes());
    b[52..56].copy_from_slice(&flags.to_le_bytes());
    b[56..56 + name.len()].copy_from_slice(name);
    b
}

/// `struct loop_config`: a descriptor, a block size, a status.
fn config(fd: i64, block_size: u32, info: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; 304];
    b[0..4].copy_from_slice(&(fd as u32).to_le_bytes());
    b[4..8].copy_from_slice(&block_size.to_le_bytes());
    b[8..240].copy_from_slice(info);
    b
}

fn status(g: &mut Guest, fd: i64) -> (i64, Vec<u8>) {
    let at = g.alloc(232);
    let r = ioctl(g, fd, LOOP_GET_STATUS64, at);
    (r, g.bytes(at, 232usize))
}

/// The bytes of the backing file: each byte its position modulo 251.
fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

fn setup(g: &mut Guest) {
    assert_eq!(mknod(g, "/data/loop-control", S_IFCHR | 0o660, 10, 237), 0);
    for n in 0..2 {
        let path = format!("/data/loop{n}");
        assert_eq!(mknod(g, &path, S_IFBLK | 0o660, 7, n), 0);
    }
    let fd = g.openat(AT_FDCWD, "/data/img", O_CREAT | O_RDWR, 0o644);
    assert_eq!(g.write_all(fd, &pattern(5000)), 5000);
    g.close(fd);
}

/// `LOOP_CONFIGURE` binds a device to a file from an offset: its size is the rest of the file
/// in whole sectors, it reads and writes the file's bytes there, says so in its status, and
/// is not free; closed, the autoclear device lets the file go and is free again.
#[test]
fn a_configured_device_is_a_window_of_its_file() {
    run(|g| {
        setup(g);
        let ctl = g.open("/data/loop-control", O_RDWR);
        assert!(ctl >= 0, "{ctl}");
        assert_eq!(ioctl(g, ctl, LOOP_CTL_GET_FREE, 0), 0);
        let dev = g.open("/data/loop0", O_RDWR);
        assert!(dev >= 0, "{dev}");
        // Unbound: no size, no status, nothing to read.
        assert_eq!(ioctl_out(g, dev, BLKGETSIZE64), (0, 0));
        assert_eq!(status(g, dev).0, -ENXIO);
        assert_eq!(g.read_vec(dev, 16), b"");

        let img = g.open("/data/img", O_RDWR);
        let c = config(img, 0, &info(512, 0, LO_FLAGS_AUTOCLEAR, b"/data/img"));
        let at = g.put(&c);
        assert_eq!(ioctl(g, dev, LOOP_CONFIGURE, at), 0);
        // The device holds the file: the descriptor can go.
        g.close(img);
        assert_eq!(ioctl(g, dev, LOOP_CONFIGURE, at), -EBUSY);

        // 5000 - 512 bytes, in whole sectors.
        assert_eq!(ioctl_out(g, dev, BLKGETSIZE64), (0, 4096));
        assert_eq!(ioctl_out(g, dev, BLKGETSIZE), (0, 8));
        assert_eq!(ioctl_out(g, dev, BLKSSZGET), (0, 512));
        assert_eq!(ioctl_out(g, dev, BLKBSZGET), (0, 4096));
        // An `int`, though the number says `size_t` (a reference arm64 machine, Linux 6.12).
        let wide = g.put(&[0xaa; 8]);
        assert_eq!(ioctl(g, dev, BLKBSZGET, wide), 0);
        assert_eq!(
            g.bytes(wide, 8usize),
            [0, 0x10, 0, 0, 0xaa, 0xaa, 0xaa, 0xaa]
        );
        assert_eq!(ioctl_out(g, dev, BLKROGET), (0, 0));
        // Read-ahead: 128 KiB in sectors at first, set by its value.
        assert_eq!(ioctl_out(g, dev, BLKRAGET), (0, 256));
        assert_eq!(ioctl(g, dev, BLKRASET, 512), 0);
        assert_eq!(ioctl_out(g, dev, BLKRAGET), (0, 512));
        assert_eq!(g.lseek(dev, 0, 2), 4096);
        assert_eq!(g.lseek(dev, 0, 0), 0);
        assert_eq!(g.read_vec(dev, 600), pattern(5000)[512..1112]);
        let buf = g.alloc(100);
        assert_eq!(g.syscall(Sysno::pread64, &[dev as u64, buf, 100, 4090]), 6);
        assert_eq!(g.bytes(buf, 6usize), pattern(5000)[4602..4608]);

        let (r, st) = status(g, dev);
        assert_eq!(r, 0);
        assert_eq!(u64::from_le_bytes(st[24..32].try_into().unwrap()), 512);
        assert_eq!(u32::from_le_bytes(st[40..44].try_into().unwrap()), 0);
        assert_eq!(
            u32::from_le_bytes(st[52..56].try_into().unwrap()),
            LO_FLAGS_AUTOCLEAR
        );
        assert_eq!(&st[56..66], b"/data/img\0");
        let (_, file) = g.stat("/data/img");
        assert_eq!(u64::from_le_bytes(st[8..16].try_into().unwrap()), file.ino);

        // A write lands in the file at the offset; past the end there is no room.
        assert_eq!(g.lseek(dev, 0, 0), 0);
        assert_eq!(g.write_all(dev, b"XY"), 2);
        let at = g.put(b"Z");
        assert_eq!(
            g.syscall(Sysno::pwrite64, &[dev as u64, at, 1, 4096]),
            -ENOSPC
        );
        let img = g.open("/data/img", O_RDONLY);
        assert_eq!(g.lseek(img, 510, 0), 510);
        assert_eq!(
            g.read_vec(img, 5),
            [
                pattern(600)[510],
                pattern(600)[511],
                b'X',
                b'Y',
                pattern(600)[514]
            ]
        );
        g.close(img);

        // Bound, not free: the next is; a device in use is not removed.
        assert_eq!(ioctl(g, ctl, LOOP_CTL_GET_FREE, 0), 1);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_REMOVE, 0), -EBUSY);
        // The last close clears it.
        g.close(dev);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_GET_FREE, 0), 0);
        let dev = g.open("/data/loop0", O_RDONLY);
        assert_eq!(status(g, dev).0, -ENXIO);
        g.exit(0);
    });
}

/// A file opened read-only binds a read-only device (`EPERM` to write); `LOOP_CLR_FD` clears
/// it at the last close; the status's flags but autoclear and partscan stay; block sizes are
/// powers of two up to a page.
#[test]
fn a_read_only_file_makes_a_read_only_device() {
    run(|g| {
        setup(g);
        let img = g.open("/data/img", O_RDONLY);
        let dev = g.open("/data/loop1", O_RDWR);
        assert_eq!(ioctl(g, dev, LOOP_SET_FD, img as u64), 0);
        assert_eq!(ioctl_out(g, dev, BLKROGET), (0, 1));
        assert_eq!(ioctl_out(g, dev, BLKGETSIZE64), (0, 4608));
        assert_eq!(g.write_all(dev, b"no"), -EPERM);
        let (_, st) = status(g, dev);
        assert_eq!(
            u32::from_le_bytes(st[52..56].try_into().unwrap()),
            LO_FLAGS_READ_ONLY
        );
        // A status sets the window and autoclear, not read-only.
        let at = g.put(&info(1024, 1000, LO_FLAGS_AUTOCLEAR, b"x"));
        assert_eq!(ioctl(g, dev, LOOP_SET_STATUS64, at), 0);
        assert_eq!(ioctl_out(g, dev, BLKGETSIZE64), (0, 512));
        let (_, st) = status(g, dev);
        assert_eq!(
            u32::from_le_bytes(st[52..56].try_into().unwrap()),
            LO_FLAGS_READ_ONLY | LO_FLAGS_AUTOCLEAR
        );
        assert_eq!(ioctl(g, dev, LOOP_SET_BLOCK_SIZE, 4096), 0);
        assert_eq!(ioctl_out(g, dev, BLKSSZGET), (0, 4096));
        assert_eq!(ioctl(g, dev, LOOP_SET_BLOCK_SIZE, 1000), -EINVAL);
        assert_eq!(ioctl(g, dev, LOOP_SET_BLOCK_SIZE, 8192), -EINVAL);
        // A device is not a loop's file.
        let other = g.open("/data/loop0", O_RDONLY);
        assert_eq!(ioctl(g, other, LOOP_SET_FD, dev as u64), -EINVAL);
        g.close(other);
        // Cleared once the last description goes.
        assert_eq!(ioctl(g, dev, LOOP_CLR_FD, 0), 0);
        assert_eq!(status(g, dev).0, 0);
        g.close(dev);
        let dev = g.open("/data/loop1", O_RDONLY);
        assert_eq!(status(g, dev).0, -ENXIO);
        assert_eq!(ioctl(g, dev, LOOP_CLR_FD, 0), -ENXIO);
        g.exit(0);
    });
}

/// `/dev/loop-control` adds and removes numbers; a node of a number not there makes it when
/// opened; another block major has no driver.
#[test]
fn loop_control_adds_and_removes_devices() {
    run(|g| {
        setup(g);
        let ctl = g.open("/data/loop-control", O_RDWR);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_ADD, 20), 20);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_ADD, 20), -EEXIST);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_REMOVE, 20), 0);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_REMOVE, 20), -ENODEV);
        assert_eq!(ioctl(g, ctl, 0x4c83, 0), -ENOSYS);
        assert_eq!(mknod(g, "/data/loop300", S_IFBLK | 0o660, 7, 300), 0);
        let dev = g.open("/data/loop300", O_RDONLY);
        assert!(dev >= 0, "{dev}");
        assert_eq!(ioctl(g, ctl, LOOP_CTL_ADD, 300), -EEXIST);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_REMOVE, 300), -EBUSY);
        g.close(dev);
        assert_eq!(ioctl(g, ctl, LOOP_CTL_REMOVE, 300), 0);
        assert_eq!(mknod(g, "/data/blk", S_IFBLK | 0o660, 250, 0), 0);
        assert_eq!(g.open("/data/blk", O_RDONLY), -ENXIO);
        g.exit(0);
    });
}

/// A bound loop device's `loop` directory in `/sys` says what it is bound to: the file's path,
/// the window's offset and size limit, and its autoclear, partscan and direct I/O flags; it is
/// there only while the device is bound.
#[test]
fn a_bound_device_says_what_it_is_bound_to() {
    fn read(g: &mut Guest, path: &str) -> Result<String, i64> {
        let fd = g.open(path, O_RDONLY);
        if fd < 0 {
            return Err(fd);
        }
        let text = String::from_utf8(g.read_vec(fd, 4096)).unwrap();
        g.close(fd);
        Ok(text)
    }
    run(|g| {
        setup(g);
        let dir = "/sys/block/loop0/loop";
        assert_eq!(g.stat(dir).0, -ENOENT);
        let dev = g.open("/data/loop0", O_RDWR);
        assert!(dev >= 0, "{dev}");
        let img = g.open("/data/img", O_RDWR);
        let c = config(img, 0, &info(512, 1024, LO_FLAGS_AUTOCLEAR, b"x"));
        let at = g.put(&c);
        assert_eq!(ioctl(g, dev, LOOP_CONFIGURE, at), 0);
        g.close(img);
        let fd = g.open(dir, O_RDONLY | O_DIRECTORY);
        assert!(fd >= 0, "{fd}");
        let mut names: Vec<String> = g
            .list_dir(fd)
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        g.close(fd);
        assert_eq!(
            names,
            [
                "autoclear",
                "backing_file",
                "dio",
                "offset",
                "partscan",
                "sizelimit"
            ]
        );
        for (attr, value) in [
            ("backing_file", "/data/img\n"),
            ("offset", "512\n"),
            ("sizelimit", "1024\n"),
            ("autoclear", "1\n"),
            ("partscan", "0\n"),
            ("dio", "0\n"),
        ] {
            assert_eq!(
                read(g, &format!("{dir}/{attr}")),
                Ok(value.to_string()),
                "{attr}"
            );
        }
        assert_eq!(read(g, &format!("{dir}/nothing")), Err(-ENOENT));
        // An unbound device has none.
        assert_eq!(g.stat("/sys/block/loop1/loop").0, -ENOENT);
        // Cleared (autoclear, at the last close), the directory goes.
        g.close(dev);
        assert_eq!(g.stat(dir).0, -ENOENT);
    });
}
