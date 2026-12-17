//! ext4 mounted read-only from a loop device (the `ext4` feature), and bind mounts.

#![cfg(feature = "ext4")]

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::mode::{S_IFBLK, S_IFCHR, S_IFDIR, S_IFLNK, S_IFREG};
use wasmshim_linux_abi::consts::open::*;

const LOOP_SET_FD: u64 = 0x4c00;
const LOOP_CTL_GET_FREE: u64 = 0x4c82;
const MS_RDONLY: u64 = 1;
const MS_BIND: u64 = 4096;
const MS_REC: u64 = 16384;
const MNT_DETACH: u64 = 2;

/// The ext4 reader's fixture of 1 KiB blocks (`crates/linux-ext4/tests/fixtures/make.sh`):
/// `EXT4FIXT`, its size, then its non-zero 1 KiB blocks by index.
fn plain1k() -> Vec<u8> {
    let kept = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../linux-ext4/tests/fixtures/plain1k.blocks"
    ))
    .unwrap();
    assert_eq!(&kept[..8], b"EXT4FIXT");
    let size = u64::from_le_bytes(kept[8..16].try_into().unwrap()) as usize;
    let mut out = vec![0u8; size];
    for rec in kept[16..].as_chunks::<{ 4 + 1024 }>().0 {
        let at = u32::from_le_bytes(rec[..4].try_into().unwrap()) as usize * 1024;
        out[at..at + 1024].copy_from_slice(&rec[4..]);
    }
    out
}

fn mknod(g: &mut Guest, path: &str, mode: u32, major: u64, minor: u64) -> i64 {
    let p = g.cstr(path);
    let dev = (minor & 0xff) | (major << 8) | ((minor & !0xff) << 12);
    g.syscall(Sysno::mknodat, &[-100i64 as u64, p, u64::from(mode), dev])
}

fn mount(g: &mut Guest, source: &str, target: &str, ty: &str, flags: u64, data: &str) -> i64 {
    let s = g.cstr(source);
    let t = g.cstr(target);
    let ty = if ty.is_empty() { 0 } else { g.cstr(ty) };
    let d = if data.is_empty() { 0 } else { g.cstr(data) };
    g.syscall(Sysno::mount, &[s, t, ty, flags, d])
}

fn umount(g: &mut Guest, target: &str, flags: u64) -> i64 {
    let t = g.cstr(target);
    g.syscall(Sysno::umount2, &[t, flags])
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

fn statfs(g: &mut Guest, path: &str) -> (i64, u64, u64) {
    let (p, buf) = (g.cstr(path), g.alloc(120));
    let r = g.syscall(Sysno::statfs, &[p, buf]);
    (r, g.u64_at(buf), g.u64_at(buf + 16))
}

/// The loop device of the image, written to `/data/e4.img`, bound read-only: its node.
fn image_on_loop(g: &mut Guest, image: &[u8]) -> String {
    let fd = g.openat(AT_FDCWD, "/data/e4.img", O_CREAT | O_RDWR, 0o644);
    for chunk in image.chunks(64 * 1024) {
        assert_eq!(g.write_all(fd, chunk), chunk.len() as i64);
    }
    g.close(fd);
    assert_eq!(mknod(g, "/data/loop-control", S_IFCHR | 0o600, 10, 237), 0);
    loop_on(g, "/data/e4.img")
}

/// A free loop device bound read-only to `file` (`/data/loop-control` made): its node.
fn loop_on(g: &mut Guest, file: &str) -> String {
    let ctl = g.open("/data/loop-control", O_RDWR);
    let n = g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_GET_FREE, 0]);
    assert!(n >= 0, "{n}");
    g.close(ctl);
    let node = format!("/data/loop{n}");
    assert_eq!(mknod(g, &node, S_IFBLK | 0o600, 7, n as u64), 0);
    let dev = g.open(&node, O_RDONLY);
    let file = g.open(file, O_RDONLY);
    assert!(file >= 0, "{file}");
    assert_eq!(
        g.syscall(Sysno::ioctl, &[dev as u64, LOOP_SET_FD, file as u64]),
        0
    );
    g.close(file);
    g.close(dev);
    node
}

/// `plain1k` with `/d/blob` (inode 14) made the image itself: one extent of all its 2048
/// blocks from block 0, and the image's size. Mounted, its `/d/blob` holds the same file system.
fn image_in_itself() -> Vec<u8> {
    let mut image = plain1k();
    // The group descriptors follow the superblock's block (block 2 with 1 KiB blocks); the
    // first one's inode table is at its offset 8.
    let table = u32::from_le_bytes(image[2048 + 8..2048 + 12].try_into().unwrap()) as usize;
    let inode = table * 1024 + 13 * 128;
    let field = |at: usize| inode + at;
    image[field(0x4)..field(0x8)].copy_from_slice(&(2048u32 * 1024).to_le_bytes());
    image[field(0x6c)..field(0x70)].copy_from_slice(&0u32.to_le_bytes());
    image[field(0x20)..field(0x24)].copy_from_slice(&0x8_0000u32.to_le_bytes());
    // The extent tree's root: its header (magic, one entry of four, depth 0, a generation),
    // then the extent (logical 0, 2048 blocks, from physical block 0).
    let mut root = Vec::new();
    for h in [0xf30au16, 1, 4, 0, 0, 0, 0, 0, 2048, 0, 0, 0] {
        root.extend(h.to_le_bytes());
    }
    image[field(0x28)..field(0x28) + root.len()].copy_from_slice(&root);
    image
}

/// The tree mke2fs and debugfs made reads back through the VFS: names, hard links, symbolic
/// links, device nodes, owners, modes, times, contents and extended attributes; `statfs`
/// says ext4; nothing is written; `mountinfo` shows the device.
#[test]
fn an_ext4_image_mounts_from_a_loop_device() {
    let image = plain1k();
    run(move |g| {
        let dev = image_on_loop(g, &image);
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        // Not read-only, not a block device, an option it does not take.
        assert_eq!(mount(g, &dev, "/data/m", "ext4", 0, ""), -EACCES);
        assert_eq!(
            mount(g, "/data/e4.img", "/data/m", "ext4", MS_RDONLY, ""),
            -ENOTBLK
        );
        assert_eq!(
            mount(g, &dev, "/data/m", "ext4", MS_RDONLY, "bogus"),
            -EINVAL
        );
        assert_eq!(
            mount(g, &dev, "/data/m", "ext4", MS_RDONLY, "noload,errors=panic"),
            0
        );

        let (r, st) = g.stat("/data/m/a");
        assert_eq!(r, 0);
        assert_eq!((st.kind(), st.mode & 0o7777), (S_IFREG, 0o644));
        assert_eq!((st.uid, st.gid, st.nlink, st.size), (1001, 1001, 122, 3));
        // The device's number.
        assert_eq!((st.dev >> 8) & 0xfff, 7);
        assert_eq!(g.stat("/data/m/hard").1.ino, st.ino);
        assert_eq!(
            g.stat("/data/m/many/a-name-long-enough-to-fill-blocks-77")
                .1
                .ino,
            st.ino
        );
        assert_eq!(read_file(g, "/data/m/a"), b"hi\n");
        let blob: Vec<u8> = (0..300)
            .flat_map(|i| format!("line {i:04} of a file of a few blocks\n").into_bytes())
            .collect();
        assert_eq!(read_file(g, "/data/m/d/blob"), blob);
        assert_eq!(g.stat("/data/m/d").1.kind(), S_IFDIR);
        assert_eq!(g.readlink("/data/m/fast"), (5, b"short".to_vec()));
        assert_eq!(g.stat_at(AT_FDCWD, "/data/m/slow", 0x100).1.kind(), S_IFLNK);
        assert_eq!(g.readlink("/data/m/slow").1, vec![b'x'; 200]);
        let (r, st) = g.stat("/data/m/loop300");
        assert_eq!((r, st.kind(), st.mode & 0o777), (0, S_IFBLK, 0o660));
        assert_eq!(st.rdev, (300 & 0xff) | (7 << 8) | ((300 & !0xff) << 12));
        assert_eq!(
            getxattr(g, "/data/m/a", "security.selinux"),
            (26, b"u:object_r:system_file:s0\0".to_vec())
        );
        assert_eq!(getxattr(g, "/data/m/a", "user.two"), (3, b"two".to_vec()));
        let fd = g.open("/data/m/many", O_RDONLY | O_DIRECTORY);
        assert_eq!(g.list_dir(fd).len(), 120 + 2);
        g.close(fd);
        let (r, magic, blocks) = statfs(g, "/data/m");
        assert_eq!((r, magic), (0, 0xef53));
        assert_eq!(blocks, 2048 * 1024 / 4096);

        // Read-only.
        assert_eq!(g.open("/data/m/a", O_WRONLY), -EROFS);
        assert_eq!(
            g.openat(AT_FDCWD, "/data/m/new", O_CREAT | O_WRONLY, 0o644),
            -EROFS
        );
        assert_eq!(g.mkdir("/data/m/new", 0o755), -EROFS);
        let mounts = read_file(g, "/proc/self/mountinfo");
        let line = String::from_utf8_lossy(&mounts)
            .lines()
            .find(|l| l.contains(" /data/m "))
            .unwrap()
            .to_owned();
        assert!(line.contains(&format!(" - ext4 {dev} ro")), "{line}");

        // The device is in use while mounted, and free after.
        let ctl = g.open("/data/loop-control", O_RDWR);
        let n: i64 = dev.trim_start_matches("/data/loop").parse().unwrap();
        assert_ne!(
            g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_GET_FREE, 0]),
            n
        );
        assert_eq!(umount(g, "/data/m", 0), 0);
        assert_eq!(g.stat("/data/m/a").0, -ENOENT);
        g.exit(0);
    });
}

/// A bind mount shows a directory again at another place, with the mount's flags; its
/// `mountinfo` root is the directory; `MS_REC` takes the mounts under it along.
#[test]
fn a_bind_mount_shows_a_directory_again() {
    let image = plain1k();
    run(move |g| {
        let dev = image_on_loop(g, &image);
        for d in ["/data/m", "/data/b", "/data/r", "/data/r/top", "/data/s"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, &dev, "/data/m", "ext4", MS_RDONLY, ""), 0);
        assert_eq!(mount(g, "/data/m/d", "/data/b", "", MS_BIND, ""), 0);
        assert_eq!(read_file(g, "/data/b/blob").len(), 10800);
        assert_eq!(g.stat("/data/b/blob").1.ino, g.stat("/data/m/d/blob").1.ino);
        assert_eq!(g.open("/data/b/blob", O_WRONLY), -EROFS);
        // `..` of the bind mount's root leads out of it.
        let (r, st) = g.stat("/data/b/..");
        assert_eq!((r, st.ino), (0, g.stat("/data").1.ino));
        let info = String::from_utf8(read_file(g, "/proc/self/mountinfo")).unwrap();
        let line = info.lines().find(|l| l.contains(" /data/b ")).unwrap();
        assert!(line.contains(" /d /data/b "), "{line}");
        assert!(line.contains(&format!(" - ext4 {dev} ")), "{line}");
        // A file, a generated directory and nothing are not bound here.
        assert_eq!(mount(g, "/data/m/a", "/data/s", "", MS_BIND, ""), -EINVAL);
        assert_eq!(mount(g, "/proc/self", "/data/s", "", MS_BIND, ""), -EINVAL);
        assert_eq!(mount(g, "/data/none", "/data/s", "", MS_BIND, ""), -ENOENT);

        // A tmpfs with the ext4 under it, bound with and without the mounts under it.
        assert_eq!(mount(g, "x", "/data/r/top", "tmpfs", 0, ""), 0);
        assert_eq!(g.mkdir("/data/r/top/e", 0o755), 0);
        assert_eq!(mount(g, &dev, "/data/r/top/e", "ext4", MS_RDONLY, ""), 0);
        assert_eq!(mount(g, "/data/r", "/data/s", "", MS_BIND | MS_REC, ""), 0);
        assert_eq!(read_file(g, "/data/s/top/e/a"), b"hi\n");
        assert_eq!(umount(g, "/data/s/top/e", 0), 0);
        assert_eq!(g.stat("/data/s/top/e/a").0, -ENOENT);
        assert_eq!(read_file(g, "/data/r/top/e/a"), b"hi\n");
        assert_eq!(g.mkdir("/data/t", 0o755), 0);
        assert_eq!(mount(g, "/data/r", "/data/t", "", MS_BIND, ""), 0);
        // Without them: the directory the tmpfs is mounted on, empty.
        assert_eq!(g.stat("/data/t/top").0, 0);
        assert_eq!(g.stat("/data/t/top/e").0, -ENOENT);
        // A source under its own target.
        assert_eq!(
            mount(g, "/data/r", "/data/r/top/e", "", MS_BIND | MS_REC, ""),
            0
        );
        assert_eq!(read_file(g, "/data/r/top/e/top/e/a"), b"hi\n");
        for m in [
            "/data/r/top/e",
            "/data/t",
            "/data/s",
            "/data/b",
            "/data/r/top/e",
        ] {
            assert_eq!(umount(g, m, MNT_DETACH), 0, "{m}");
        }
        g.exit(0);
    });
}

/// An image whose file is an image whose file is an image, and so on: eight mount one within
/// another and read, the ninth is `ELOOP` (each read, and the last drop, passes through all).
#[test]
fn images_within_images_are_bounded() {
    let image = image_in_itself();
    run(move |g| {
        let mut dev = image_on_loop(g, &image);
        for level in 1..=9 {
            let dir = format!("/data/m{level}");
            assert_eq!(g.mkdir(&dir, 0o755), 0);
            let r = mount(g, &dev, &dir, "ext4", MS_RDONLY, "");
            if level == 9 {
                assert_eq!(r, -ELOOP);
                break;
            }
            assert_eq!(r, 0, "level {level}");
            assert_eq!(read_file(g, &format!("{dir}/a")), b"hi\n");
            // Its file is the image again (its first blocks read; the arena holds no more).
            let blob = format!("{dir}/d/blob");
            assert_eq!(g.stat(&blob).1.size, image.len() as i64);
            let fd = g.open(&blob, O_RDONLY);
            assert_eq!(g.read_vec(fd, 4096), image[..4096]);
            g.close(fd);
            dev = loop_on(g, &blob);
        }
        for level in (1..=8).rev() {
            assert_eq!(umount(g, &format!("/data/m{level}"), MNT_DETACH), 0);
        }
        g.exit(0);
    });
}

/// What every file of a [`crafted`] image is.
#[derive(Clone, Copy)]
enum Shared {
    /// A regular file naming the shared block as its attribute block (`user.v`, 3900 bytes).
    Attribute,
    /// A symbolic link whose target is the shared block (4000 bytes).
    Target,
}

/// A small ext2 image of 4 KiB blocks, made by hand, whose root holds `files` files that all
/// name one block: block 0 the superblock, 1 the group descriptor, 2 the shared block, 3 the
/// root directory, 4 and 5 the inode table (64 inodes of 128 bytes). 24 KiB in all.
fn crafted(files: u32, shared: Shared) -> Vec<u8> {
    const BS: usize = 4096;
    let mut image = vec![0u8; 6 * BS];
    let put = |image: &mut Vec<u8>, at: usize, b: &[u8]| image[at..at + b.len()].copy_from_slice(b);
    let put32 = |image: &mut Vec<u8>, at: usize, v: u32| put(image, at, &v.to_le_bytes());
    let put16 = |image: &mut Vec<u8>, at: usize, v: u16| put(image, at, &v.to_le_bytes());
    // The superblock: 64 inodes, 6 blocks, one group, 4 KiB blocks, revision 1, 128-byte
    // inodes, no feature.
    let sb = 1024;
    put32(&mut image, sb, 64);
    put32(&mut image, sb + 0x4, 6);
    put32(&mut image, sb + 0x18, 2);
    put32(&mut image, sb + 0x20, 32768);
    put32(&mut image, sb + 0x28, 64);
    put16(&mut image, sb + 0x38, 0xef53);
    put32(&mut image, sb + 0x4c, 1);
    put32(&mut image, sb + 0x54, 11);
    put16(&mut image, sb + 0x58, 128);
    // The group's inode table.
    put32(&mut image, BS + 0x8, 4);
    // The shared block.
    match shared {
        Shared::Attribute => {
            // The header (magic, one reference, one block), then `user.v`'s entry: its name's
            // length and index, the value's offset, no value inode, the value's length.
            put32(&mut image, 2 * BS, 0xea02_0000);
            put32(&mut image, 2 * BS + 4, files);
            put32(&mut image, 2 * BS + 8, 1);
            let e = 2 * BS + 32;
            image[e] = 1;
            image[e + 1] = 1;
            put16(&mut image, e + 2, 100);
            put32(&mut image, e + 8, 3900);
            image[e + 16] = b'v';
            image[2 * BS + 100..2 * BS + 4000].fill(b'a');
        }
        Shared::Target => image[2 * BS..2 * BS + 4000].fill(b'x'),
    }
    // The root directory: `.`, `..`, then `f<i>` for inode 12 + i, the last to the block's end.
    let mut at = 3 * BS;
    let mut entry = |image: &mut Vec<u8>, ino: u32, name: &[u8], last: bool| {
        let len = if last {
            4 * BS - at
        } else {
            (8 + name.len()).next_multiple_of(4)
        };
        put32(image, at, ino);
        put16(image, at + 4, len as u16);
        put16(image, at + 6, name.len() as u16);
        put(image, at + 8, name);
        at += len;
    };
    entry(&mut image, 2, b".", false);
    entry(&mut image, 2, b"..", files == 0);
    for i in 0..files {
        entry(
            &mut image,
            12 + i,
            format!("f{i}").as_bytes(),
            i + 1 == files,
        );
    }
    // The inodes: the root, then the files.
    let inode = |n: u32| 4 * BS + (n as usize - 1) * 128;
    put16(&mut image, inode(2), 0o40755);
    put32(&mut image, inode(2) + 0x4, BS as u32);
    put16(&mut image, inode(2) + 0x1a, 2);
    put32(&mut image, inode(2) + 0x28, 3);
    for i in 0..files {
        let at = inode(12 + i);
        put16(&mut image, at + 0x1a, 1);
        match shared {
            Shared::Attribute => {
                put16(&mut image, at, 0o100644);
                put32(&mut image, at + 0x68, 2);
            }
            Shared::Target => {
                put16(&mut image, at, 0o120777);
                put32(&mut image, at + 0x4, 4000);
                put32(&mut image, at + 0x28, 2);
            }
        }
    }
    image
}

/// Files that all name one attribute block, or one block as their link's target, each get a
/// copy of it in the VFS: what the mount keeps is charged to a budget of the device's size,
/// so a few such files mount, and 52 of them (some 200 KiB kept, from 24 KiB) are `EINVAL`.
#[test]
fn what_a_mount_keeps_is_bounded_by_the_device() {
    run(move |g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        let mut first = true;
        for shared in [Shared::Attribute, Shared::Target] {
            for (files, ok) in [(3, true), (52, false)] {
                let image = crafted(files, shared);
                let dev = if first {
                    first = false;
                    image_on_loop(g, &image)
                } else {
                    let file = format!("/data/c{}", files * 10 + shared as u32);
                    let fd = g.openat(AT_FDCWD, &file, O_CREAT | O_RDWR, 0o644);
                    assert_eq!(g.write_all(fd, &image), image.len() as i64);
                    g.close(fd);
                    loop_on(g, &file)
                };
                let r = mount(g, &dev, "/data/m", "ext4", MS_RDONLY, "");
                if !ok {
                    assert_eq!(r, -EINVAL, "{files}");
                    continue;
                }
                assert_eq!(r, 0, "{files}");
                for i in 0..files {
                    let f = format!("/data/m/f{i}");
                    match shared {
                        Shared::Attribute => {
                            let (p, n, buf) = (g.cstr(&f), g.cstr("user.v"), g.alloc(4096));
                            let r = g.syscall(Sysno::getxattr, &[p, n, buf, 4096]);
                            assert_eq!(r, 3900);
                        }
                        Shared::Target => assert_eq!(g.stat_at(AT_FDCWD, &f, 0x100).1.size, 4000),
                    }
                }
                assert_eq!(umount(g, "/data/m", 0), 0);
            }
        }
        g.exit(0);
    });
}
