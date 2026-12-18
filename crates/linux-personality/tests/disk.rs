//! The disk held in memory (`Config::disk`): its partitions in `/sys` under their PCI device,
//! their uevents with their names as a device manager's coldboot hears them, their nodes in the
//! built-in `/dev`, and their bytes read and written through the partitions and the disk.

mod support;

use support::*;
use wasmshim_linux::DiskPartition;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_RDONLY, O_RDWR, O_WRONLY};

const AF_NETLINK: u64 = 16;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const NETLINK_KOBJECT_UEVENT: u64 = 15;
const S_IFBLK: u32 = 0o060000;
const BLKROSET: u64 = 0x125d;
const BLKGETSIZE64: u64 = 0x8008_1272;
const BLKDISCARD: u64 = 0x1277;
const BLKRRPART: u64 = 0x125f;
const BLKBSZGET: u64 = 0x8008_1270;
const VDA2: &str = "/devices/pci0000:00/0000:00:05.0/virtio1/block/vda/vda2";

fn e(err: Errno) -> i64 {
    -i64::from(err.0)
}

/// A machine with a disk of two partitions, `frp` of 512 KiB and `misc` of 1 MiB.
fn machine() -> Machine {
    let mut m = Machine::default();
    m.config.disk = DiskPartition::parse_list("frp=512K,misc=1M").unwrap();
    m
}

fn read_file(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let bytes = g.read_vec(fd, 4096);
    g.close(fd);
    String::from_utf8(bytes).unwrap()
}

fn names(g: &mut Guest, path: &str) -> Vec<String> {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let mut v: Vec<String> = g.list_dir(fd).into_iter().map(|(n, _)| n).collect();
    g.close(fd);
    v.retain(|n| n != "." && n != "..");
    v.sort();
    v
}

#[test]
fn the_partitions_are_in_sys_under_their_disk() {
    machine().run(|g| {
        let (r, link) = g.readlink("/sys/class/block/vda2");
        assert!(r > 0);
        assert_eq!(String::from_utf8(link).unwrap(), format!("../..{VDA2}"));
        assert_eq!(
            read_file(g, "/sys/class/block/vda2/uevent"),
            "MAJOR=254\nMINOR=2\nDEVNAME=vda2\nDEVTYPE=partition\nPARTN=2\nPARTNAME=misc\n"
        );
        assert_eq!(read_file(g, "/sys/class/block/vda2/partition"), "2\n");
        assert_eq!(read_file(g, "/sys/class/block/vda2/start"), "4096\n");
        assert_eq!(read_file(g, "/sys/class/block/vda2/size"), "2048\n");
        assert_eq!(read_file(g, "/sys/block/vda/size"), "6144\n");
        assert_eq!(
            read_file(g, "/sys/dev/block/254:1/uevent").lines().last(),
            Some("PARTNAME=frp")
        );
        // A disk in /sys/block, a partition in its disk's directory.
        assert!(names(g, "/sys/block").contains(&"vda".to_string()));
        assert!(!names(g, "/sys/block").contains(&"vda1".to_string()));
        assert!(names(g, "/sys/devices").contains(&"pci0000:00".to_string()));
        assert_eq!(names(g, "/sys/devices/pci0000:00"), ["0000:00:05.0"]);
        assert_eq!(
            names(g, "/sys/devices/pci0000:00/0000:00:05.0/virtio1/block/vda"),
            ["dev", "ro", "size", "subsystem", "uevent", "vda1", "vda2"]
        );
        let (_, sub) = g.readlink(&format!("/sys{VDA2}/subsystem"));
        assert_eq!(sub, b"../../../../../../../class/block");
        // The built-in `/dev` has the nodes.
        for (path, minor) in [("/dev/vda", 0), ("/dev/vda1", 1), ("/dev/vda2", 2)] {
            let (r, st) = g.stat(path);
            assert_eq!(r, 0, "{path}");
            assert_eq!(st.kind(), S_IFBLK);
            assert_eq!(st.rdev, (254 << 8) | minor);
        }
    });
}

#[test]
fn coldboot_hears_each_partitions_name() {
    machine().run(|g| {
        const MS_REMOUNT: u64 = 32;
        let (s, t) = (g.cstr("sysfs"), g.cstr("/sys"));
        assert_eq!(g.syscall(Sysno::mount, &[s, t, 0, MS_REMOUNT, 0]), 0);
        let sock = g.syscall(
            Sysno::socket,
            &[
                AF_NETLINK,
                SOCK_DGRAM | SOCK_NONBLOCK,
                NETLINK_KOBJECT_UEVENT,
            ],
        );
        let mut addr = 16u16.to_le_bytes().to_vec();
        addr.extend([0, 0]);
        addr.extend(0u32.to_le_bytes());
        addr.extend(1u32.to_le_bytes());
        let a = g.put(&addr);
        assert_eq!(g.syscall(Sysno::bind, &[sock as u64, a, 12]), 0);
        let fd = g.open(&format!("/sys{VDA2}/uevent"), O_WRONLY);
        assert!(fd >= 0, "{fd}");
        assert_eq!(g.write_all(fd, b"add"), 3);
        let buf = g.alloc(4096);
        let n = g.syscall(Sysno::recvfrom, &[sock as u64, buf, 4096, 0, 0, 0]);
        assert!(n > 0, "{n}");
        let text = String::from_utf8(g.bytes(buf, n)).unwrap();
        let vars: Vec<&str> = text.split('\0').filter(|v| !v.is_empty()).collect();
        assert_eq!(
            vars[..10],
            [
                &format!("add@{VDA2}")[..],
                "ACTION=add",
                &format!("DEVPATH={VDA2}"),
                "SUBSYSTEM=block",
                "SYNTH_UUID=0",
                "MAJOR=254",
                "MINOR=2",
                "DEVNAME=vda2",
                "DEVTYPE=partition",
                "PARTN=2",
            ]
        );
        assert_eq!(vars[10], "PARTNAME=misc");
    });
}

#[test]
fn a_partitions_bytes_are_its_disks() {
    machine().run(|g| {
        let frp = g.open("/dev/vda1", O_RDWR);
        assert!(frp >= 0, "{frp}");
        let out = g.alloc(8);
        assert_eq!(g.syscall(Sysno::ioctl, &[frp as u64, BLKGETSIZE64, out]), 0);
        assert_eq!(g.u64_at(out), 512 << 10);
        // Never written: zeros.
        assert_eq!(g.read_vec(frp, 4), [0; 4]);
        let data = g.put(b"persistent");
        assert_eq!(g.syscall(Sysno::pwrite64, &[frp as u64, data, 10, 100]), 10);
        // The disk holds it at the partition's start, 1 MiB.
        let disk = g.open("/dev/vda", O_RDONLY);
        assert_eq!(g.lseek(disk, (1 << 20) + 100, 0), (1 << 20) + 100);
        assert_eq!(g.read_vec(disk, 10), b"persistent");
        // At its end: no room.
        assert_eq!(
            g.syscall(Sysno::pwrite64, &[frp as u64, data, 10, 512 << 10]),
            e(Errno::ENOSPC)
        );
        assert_eq!(g.lseek(frp, 0, 2), 512 << 10);
        // Discarded, it reads as zeros.
        let range = g.put(&[0u64.to_le_bytes(), 4096u64.to_le_bytes()].concat());
        assert_eq!(g.syscall(Sysno::ioctl, &[frp as u64, BLKDISCARD, range]), 0);
        let buf = g.alloc(10);
        assert_eq!(g.syscall(Sysno::pread64, &[frp as u64, buf, 10, 100]), 10);
        assert_eq!(g.bytes(buf, 10usize), [0; 10]);
        // Read-only by its policy.
        let one = g.put(&1u32.to_le_bytes());
        assert_eq!(g.syscall(Sysno::ioctl, &[frp as u64, BLKROSET, one]), 0);
        assert_eq!(read_file(g, "/sys/class/block/vda1/ro"), "1\n");
        assert_eq!(
            g.syscall(Sysno::pwrite64, &[frp as u64, data, 10, 0]),
            e(Errno::EPERM)
        );
        // Its partitions are the kernel's, never read again from the disk.
        assert_eq!(
            g.syscall(Sysno::ioctl, &[disk as u64, BLKRRPART, 0]),
            e(Errno::EBUSY)
        );
    });
}

#[test]
fn no_disk_no_bus() {
    run(|g| {
        let devices = names(g, "/sys/devices");
        assert!(!devices.contains(&"pci0000:00".to_string()), "{devices:?}");
        assert_eq!(g.stat("/sys/block/vda").0, -2);
        assert_eq!(g.stat("/dev/vda").0, -2);
    });
}

/// A discard of a whole partition of 64 TiB lets go of the pages written and touches no other:
/// its work is the pages held, not the range. `BLKBSZGET` answers an `int`, though its number
/// says `size_t` (a reference arm64 machine, Linux 6.12).
#[test]
fn a_discard_of_a_large_partition_lets_go_of_what_it_holds() {
    let mut m = Machine::default();
    m.config.disk = DiskPartition::parse_list("big=64T").unwrap();
    m.run(|g| {
        let big = g.open("/dev/vda1", O_RDWR);
        assert!(big >= 0, "{big}");
        let data = g.put(b"written");
        let far = (64u64 << 40) - 4096;
        for at in [0, 5000, far] {
            assert_eq!(g.syscall(Sysno::pwrite64, &[big as u64, data, 7, at]), 7);
        }
        let range = g.put(&[0u64.to_le_bytes(), (64u64 << 40).to_le_bytes()].concat());
        assert_eq!(g.syscall(Sysno::ioctl, &[big as u64, BLKDISCARD, range]), 0);
        let buf = g.alloc(7);
        for at in [0, 5000, far] {
            assert_eq!(g.syscall(Sysno::pread64, &[big as u64, buf, 7, at]), 7);
            assert_eq!(g.bytes(buf, 7usize), [0; 7], "at {at}");
        }
        // A range that starts and ends inside pages keeps the rest of them.
        assert_eq!(g.syscall(Sysno::pwrite64, &[big as u64, data, 7, 3580]), 7);
        assert_eq!(g.syscall(Sysno::pwrite64, &[big as u64, data, 7, 4605]), 7);
        let part = g.put(&[3584u64.to_le_bytes(), 1024u64.to_le_bytes()].concat());
        assert_eq!(g.syscall(Sysno::ioctl, &[big as u64, BLKDISCARD, part]), 0);
        assert_eq!(g.syscall(Sysno::pread64, &[big as u64, buf, 7, 3580]), 7);
        assert_eq!(g.bytes(buf, 7usize), b"writ\0\0\0");
        assert_eq!(g.syscall(Sysno::pread64, &[big as u64, buf, 7, 4605]), 7);
        assert_eq!(g.bytes(buf, 7usize), b"\0\0\0tten");
        let wide = g.put(&[0xaa; 8]);
        assert_eq!(g.syscall(Sysno::ioctl, &[big as u64, BLKBSZGET, wide]), 0);
        assert_eq!(
            g.bytes(wide, 8usize),
            [0, 0x10, 0, 0, 0xaa, 0xaa, 0xaa, 0xaa]
        );
    });
}
