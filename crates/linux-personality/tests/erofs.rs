//! EROFS mounted from a loop device (the `erofs` feature).

#![cfg(feature = "erofs")]

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::mode::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFIFO, S_IFLNK, S_IFREG};
use wasmshim_linux_abi::consts::open::*;

const LOOP_SET_FD: u64 = 0x4c00;
const LOOP_CTL_GET_FREE: u64 = 0x4c82;
const MS_RDONLY: u64 = 1;

/// The reader's fixture of LZ4 clusters (`crates/linux-erofs/tests/fixtures/make.sh`).
fn lz4_image() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../linux-erofs/tests/fixtures/lz4.img"
    ))
    .unwrap()
}

/// `d/blob` as make.sh writes it: 601 lines of text.
fn blob() -> Vec<u8> {
    (0..=600)
        .flat_map(|i| {
            format!(
                "line {i:05} of a file of a few blocks, {}\n",
                "x".repeat(i % 37)
            )
            .into_bytes()
        })
        .collect()
}

/// `d/e/noise` as make.sh writes it: 20 KiB of xorshift bytes.
fn noise() -> Vec<u8> {
    let mut x: u32 = 2_463_534_242;
    (0..20480)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x as u8
        })
        .collect()
}

fn mknod(g: &mut Guest, path: &str, mode: u32, major: u64, minor: u64) -> i64 {
    let p = g.cstr(path);
    let dev = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    g.syscall(Sysno::mknodat, &[-100i64 as u64, p, u64::from(mode), dev])
}

fn mount(g: &mut Guest, source: &str, target: &str, ty: &str, flags: u64, data: &str) -> i64 {
    let s = g.cstr(source);
    let t = g.cstr(target);
    let ty = g.cstr(ty);
    let d = if data.is_empty() { 0 } else { g.cstr(data) };
    g.syscall(Sysno::mount, &[s, t, ty, flags, d])
}

fn umount(g: &mut Guest, target: &str) -> i64 {
    let t = g.cstr(target);
    g.syscall(Sysno::umount2, &[t, 0])
}

fn read_file(g: &mut Guest, path: &str) -> Vec<u8> {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let mut out = Vec::new();
    loop {
        let got = g.read_vec(fd, 4096);
        if got.is_empty() {
            break;
        }
        out.extend(got);
    }
    g.close(fd);
    out
}

fn getxattr(g: &mut Guest, path: &str, name: &str) -> (i64, Vec<u8>) {
    let (p, n, buf) = (g.cstr(path), g.cstr(name), g.alloc(256));
    let r = g.syscall(Sysno::getxattr, &[p, n, buf, 256]);
    let v = if r > 0 {
        g.bytes(buf, r as usize)
    } else {
        Vec::new()
    };
    (r, v)
}

/// The loop device of `image`, written to `/data/ro.img` and bound: its node.
fn image_on_loop(g: &mut Guest, image: &[u8]) -> String {
    let fd = g.openat(AT_FDCWD, "/data/ro.img", O_CREAT | O_RDWR, 0o644);
    for chunk in image.chunks(64 * 1024) {
        assert_eq!(g.write_all(fd, chunk), chunk.len() as i64);
    }
    g.close(fd);
    assert_eq!(mknod(g, "/data/loop-control", S_IFCHR | 0o600, 10, 237), 0);
    let ctl = g.open("/data/loop-control", O_RDWR);
    let n = g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_GET_FREE, 0]);
    assert!(n >= 0, "{n}");
    g.close(ctl);
    let node = format!("/data/loop{n}");
    assert_eq!(mknod(g, &node, S_IFBLK | 0o600, 7, n as u64), 0);
    let dev = g.open(&node, O_RDONLY);
    let file = g.open("/data/ro.img", O_RDONLY);
    assert_eq!(
        g.syscall(Sysno::ioctl, &[dev as u64, LOOP_SET_FD, file as u64]),
        0
    );
    g.close(file);
    g.close(dev);
    node
}

/// The tree mkfs.erofs made reads back through the VFS, decompressed: names, symbolic links,
/// a FIFO, owners, modes, contents and SELinux labels; `statfs` says EROFS; a mount
/// that does not ask for read-only is read-only all the same; nothing is written.
#[test]
fn an_erofs_image_mounts_from_a_loop_device() {
    let image = lz4_image();
    run(move |g| {
        let dev = image_on_loop(g, &image);
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        // Not a block device, an option it does not take, another device.
        assert_eq!(
            mount(g, "/data/ro.img", "/data/m", "erofs", MS_RDONLY, ""),
            -ENOTBLK
        );
        assert_eq!(mount(g, &dev, "/data/m", "erofs", 0, "bogus"), -EINVAL);
        assert_eq!(mount(g, &dev, "/data/m", "erofs", 0, "device=/x"), -EINVAL);
        // Not read-only by its flags, and read-only.
        assert_eq!(mount(g, &dev, "/data/m", "erofs", 0, "user_xattr"), 0);

        let (r, st) = g.stat("/data/m/a");
        assert_eq!(r, 0);
        assert_eq!((st.kind(), st.mode & 0o7777), (S_IFREG, 0o644));
        assert_eq!((st.uid, st.gid, st.nlink, st.size), (0, 0, 1, 3));
        assert_eq!((st.dev >> 8) & 0xfff, 7);
        assert_eq!(read_file(g, "/data/m/a"), b"hi\n");
        assert_eq!(read_file(g, "/data/m/empty"), b"");
        assert_eq!(read_file(g, "/data/m/tail"), vec![b't'; 4095]);
        let blob = blob();
        assert_eq!(read_file(g, "/data/m/d/blob"), blob);
        let noise = noise();
        assert_eq!(read_file(g, "/data/m/d/e/noise"), noise);
        let mixed: Vec<u8> = noise[..9000]
            .iter()
            .chain(&blob[..12000])
            .copied()
            .collect();
        assert_eq!(read_file(g, "/data/m/d/mixed"), mixed);
        assert_eq!(g.stat("/data/m/d").1.kind(), S_IFDIR);
        assert_eq!(g.readlink("/data/m/fast"), (5, b"short".to_vec()));
        assert_eq!(g.stat_at(AT_FDCWD, "/data/m/slow", 0x100).1.kind(), S_IFLNK);
        // 300 bytes: past the helper's buffer of 256, read in one call of its own.
        let (p, buf) = (g.cstr("/data/m/slow"), g.alloc(512));
        let r = g.syscall(Sysno::readlinkat, &[AT_FDCWD as u64, p, buf, 512]);
        assert_eq!((r, g.bytes(buf, 300)), (300, vec![b'x'; 300]));
        assert_eq!(g.stat("/data/m/p").1.kind(), S_IFIFO);
        assert_eq!(
            read_file(g, "/data/m/many/a-name-long-enough-to-fill-blocks-149"),
            b"149\n"
        );
        let fd = g.open("/data/m/many", O_RDONLY | O_DIRECTORY);
        assert_eq!(g.list_dir(fd).len(), 150 + 2);
        g.close(fd);
        assert_eq!(
            getxattr(g, "/data/m/a", "security.selinux"),
            (20, b"u:object_r:a_file:s0".to_vec())
        );
        assert_eq!(
            getxattr(g, "/data/m/d/blob", "security.selinux").1,
            b"u:object_r:blob_file:s0"
        );
        let (p, buf) = (g.cstr("/data/m"), g.alloc(120));
        assert_eq!(g.syscall(Sysno::statfs, &[p, buf]), 0);
        assert_eq!(g.u64_at(buf), 0xe0f5_e1e2);

        // Read-only.
        assert_eq!(g.open("/data/m/a", O_WRONLY), -EROFS);
        assert_eq!(g.mkdir("/data/m/new", 0o755), -EROFS);
        let mounts = read_file(g, "/proc/self/mountinfo");
        let line = String::from_utf8_lossy(&mounts)
            .lines()
            .find(|l| l.contains(" /data/m "))
            .unwrap()
            .to_owned();
        assert!(line.contains(&format!(" - erofs {dev} ro")), "{line}");
        // A file system on a device: listed without `nodev`.
        let fs = read_file(g, "/proc/filesystems");
        assert!(String::from_utf8_lossy(&fs).contains("\n\terofs\n"));

        // The device is in use while mounted.
        let ctl = g.open("/data/loop-control", O_RDWR);
        let n: i64 = dev.trim_start_matches("/data/loop").parse().unwrap();
        assert_ne!(
            g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_GET_FREE, 0]),
            n
        );
        g.close(ctl);
        assert_eq!(umount(g, "/data/m"), 0);
        assert_eq!(g.stat("/data/m/a").0, -ENOENT);
        g.exit(0);
    });
}

/// Bytes that are not an EROFS image fail the mount, and leave the device free.
#[test]
fn what_is_not_an_image_is_refused() {
    let mut image = lz4_image();
    image[1024] ^= 0xff; // the magic
    run(move |g| {
        let dev = image_on_loop(g, &image);
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, &dev, "/data/m", "erofs", MS_RDONLY, ""), -EINVAL);
        assert_eq!(g.stat("/data/m/a").0, -ENOENT);
        g.exit(0);
    });
}
