//! The mount table as a guest sees it: proc on `/proc` and sysfs on `/sys` from boot, made
//! where the image has no such directory, reached by any walk that gets there (absolute,
//! relative to a directory descriptor or the working directory, through a symlink), and left
//! by `..`; `/proc/mounts` lists the root, proc and sysfs (proc(5)).

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_DIRECTORY, O_RDONLY};

fn read(g: &mut Guest, dirfd: i32, path: &str) -> Result<String, i64> {
    let fd = g.openat(dirfd, path, O_RDONLY, 0);
    if fd < 0 {
        return Err(fd);
    }
    let text = String::from_utf8(g.read_vec(fd, 4096)).unwrap();
    g.close(fd);
    Ok(text)
}

#[test]
fn proc_and_sys_are_there_from_boot() {
    run(|g| {
        let root = g.open("/", O_RDONLY | O_DIRECTORY);
        let names: Vec<String> = g.list_dir(root).into_iter().map(|(n, _)| n).collect();
        assert!(names.contains(&"proc".to_owned()), "{names:?}");
        assert!(names.contains(&"sys".to_owned()), "{names:?}");
        let (r, st) = g.stat("/proc");
        assert_eq!(r, 0);
        assert_eq!(st.kind(), 0o040000);
        assert_eq!(
            read(g, -100, "/proc/mounts").unwrap(),
            "rootfs / rootfs rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec 0 0\n\
             sysfs /sys sysfs ro,nosuid,nodev,noexec 0 0\n"
        );
        g.exit(0);
    });
}

#[test]
fn relative_walks_reach_proc_and_leave_it() {
    run(|g| {
        let comm = read(g, -100, "/proc/self/comm").unwrap();
        // From a descriptor of `/`, and from `/` as the working directory.
        let root = g.open("/", O_RDONLY | O_DIRECTORY);
        assert_eq!(read(g, root as i32, "proc/self/comm"), Ok(comm.clone()));
        assert_eq!(g.chdir("/"), 0);
        assert_eq!(read(g, -100, "proc/self/comm"), Ok(comm.clone()));
        assert_eq!(read(g, -100, "./sys/../proc/self/comm"), Ok(comm.clone()));
        // A working directory in /proc: named by getcwd, a start for relative paths, and left
        // by `..`.
        assert_eq!(g.chdir("/proc"), 0);
        assert_eq!(g.getcwd(), (6, b"/proc".to_vec()));
        assert_eq!(read(g, -100, "self/comm"), Ok(comm.clone()));
        assert_eq!(
            read(g, -100, "../etc/hostname"),
            Ok("testhost\n".to_owned())
        );
        assert_eq!(g.chdir(".."), 0);
        assert_eq!(g.getcwd(), (2, b"/".to_vec()));
        // A symlink into /proc, and a directory descriptor of /proc left by `..`.
        assert_eq!(g.symlink("/proc/self/comm", "/data/comm"), 0);
        assert_eq!(read(g, -100, "/data/comm"), Ok(comm));
        let proc = g.open("/proc", O_RDONLY | O_DIRECTORY);
        assert_eq!(
            read(g, proc as i32, "../etc/hostname"),
            Ok("testhost\n".to_owned())
        );
        g.exit(0);
    });
}

#[test]
fn statfs_answers_as_before() {
    run(|g| {
        let buf = g.alloc(120);
        for path in ["/", "/tmp", "/dev/shm", "/data"] {
            let p = g.cstr(path);
            assert_eq!(g.syscall(Sysno::statfs, &[p, buf]), 0, "{path}");
            assert_eq!(g.u64_at(buf), 0x0102_1994, "{path}: TMPFS_MAGIC");
        }
        g.exit(0);
    });
}

const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;

fn mount(g: &mut Guest, source: &str, target: &str, ty: &str, flags: u64, data: &str) -> i64 {
    let (s, t, ty) = (g.cstr(source), g.cstr(target), g.cstr(ty));
    let d = if data.is_empty() { 0 } else { g.cstr(data) };
    g.syscall(Sysno::mount, &[s, t, ty, flags, d])
}

fn umount(g: &mut Guest, target: &str, flags: u64) -> i64 {
    let t = g.cstr(target);
    g.syscall(Sysno::umount2, &[t, flags])
}

fn write_file(g: &mut Guest, path: &str, text: &str) -> i64 {
    use wasmshim_linux_abi::consts::open::{O_CREAT, O_WRONLY};
    let fd = g.openat(-100, path, O_WRONLY | O_CREAT, 0o644);
    if fd < 0 {
        return fd;
    }
    g.write_all(fd, text.as_bytes());
    g.close(fd);
    0
}

/// A tmpfs is a file system of its own over the directory it is mounted on, gone again when
/// it is unmounted, the directory's own entries seen again; a second mount on the same place
/// hides the first until it goes.
#[test]
fn a_tmpfs_comes_and_goes() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(write_file(g, "/data/m/under", "u"), 0);
        let data_dev = g.stat("/data").1.dev;
        assert_eq!(
            mount(g, "none", "/data/m", "tmpfs", 0, "mode=0710,uid=5,gid=6"),
            0
        );
        let (r, root) = g.stat("/data/m");
        assert_eq!(r, 0);
        assert_ne!(root.dev, data_dev);
        assert_eq!((root.mode & 0o7777, root.uid, root.gid), (0o710, 5, 6));
        assert_eq!(g.stat("/data/m/under").0, -2);
        assert_eq!(write_file(g, "/data/m/over", "o"), 0);
        assert_eq!(g.stat("/data/m/over").1.dev, root.dev);
        assert_eq!(read(g, -100, "/data/m/over"), Ok("o".to_owned()));
        // A second tmpfs on top, then the first again, then the directory.
        assert_eq!(mount(g, "none", "/data/m", "tmpfs", 0, ""), 0);
        let top = g.stat("/data/m").1;
        assert_ne!(top.dev, root.dev);
        assert_eq!((top.mode & 0o7777, top.uid), (0o1777, 0));
        assert_eq!(g.stat("/data/m/over").0, -2);
        assert_eq!(umount(g, "/data/m", 0), 0);
        assert_eq!(read(g, -100, "/data/m/over"), Ok("o".to_owned()));
        assert_eq!(umount(g, "/data/m", 0), 0);
        assert_eq!(read(g, -100, "/data/m/under"), Ok("u".to_owned()));
        assert_eq!(g.stat("/data/m/over").0, -2);
        // `..` from a mount's root leaves through the mountpoint.
        assert_eq!(mount(g, "none", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.mkdir("/data/m/d", 0o755), 0);
        assert_eq!(g.chdir("/data/m/d"), 0);
        assert_eq!(g.getcwd(), (10, b"/data/m/d".to_vec()));
        assert_eq!(read(g, -100, "../../m/../m/under").unwrap_err(), -2);
        assert_eq!(g.chdir("../.."), 0);
        assert_eq!(g.getcwd(), (6, b"/data".to_vec()));
        assert_eq!(umount(g, "/data/m", 0), 0);
        g.exit(0);
    });
}

/// What `mount(2)` and `umount2(2)` refuse.
#[test]
fn mount_and_umount_refuse() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(write_file(g, "/data/f", ""), 0);
        // EINVAL 22, ENOENT 2, ENOTDIR 20, ENODEV 19, EBUSY 16, EAGAIN 11.
        assert_eq!(mount(g, "x", "/data/m", "nosuchfs", 0, ""), -19);
        assert_eq!(mount(g, "x", "/data/none", "tmpfs", 0, ""), -2);
        assert_eq!(mount(g, "x", "/data/f", "tmpfs", 0, ""), -20);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, "huge=always"), -22);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, "size=12q"), -22);
        assert_eq!(mount(g, "x", "/data/m", "proc", 0, "hidepid=3"), -22);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", MS_BIND, ""), -22);
        assert_eq!(umount(g, "/data/m", 0), -22);
        assert_eq!(umount(g, "/", 0), -16);
        assert_eq!(umount(g, "/data/m", 16), -22);
        assert_eq!(umount(g, "/data/m", MNT_EXPIRE | MNT_DETACH), -22);
        assert_eq!(umount(g, "/data/m", MNT_EXPIRE | MNT_FORCE), -22);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT, ""), -22);
        // Busy: a mount under it, a working directory in it, an open file of it.
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.mkdir("/data/m/sub", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m/sub", "tmpfs", 0, ""), 0);
        assert_eq!(umount(g, "/data/m", 0), -16);
        assert_eq!(umount(g, "/data/m/sub", 0), 0);
        assert_eq!(g.chdir("/data/m/sub"), 0);
        assert_eq!(umount(g, "/data/m", 0), -16);
        assert_eq!(g.chdir("/"), 0);
        assert_eq!(write_file(g, "/data/m/f", "x"), 0);
        let fd = g.open("/data/m/f", O_RDONLY);
        assert_eq!(umount(g, "/data/m", 0), -16);
        assert_eq!(umount(g, "/data/m", MNT_EXPIRE), -16);
        g.close(fd);
        // MNT_EXPIRE: marked the first time, unmounted the second.
        assert_eq!(umount(g, "/data/m", MNT_EXPIRE), -11);
        assert_eq!(umount(g, "/data/m", MNT_EXPIRE), 0);
        assert_eq!(g.stat("/data/m/f").0, -2);
        // MNT_FORCE is an ordinary unmount for a tmpfs.
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(umount(g, "/data/m", MNT_FORCE), 0);
        g.exit(0);
    });
}

/// `MNT_DETACH` takes a busy mount out of the tree at once; what is open in it still works.
#[test]
fn a_lazy_unmount_leaves_open_files_working() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(write_file(g, "/data/m/f", "kept"), 0);
        let fd = g.open("/data/m/f", O_RDONLY);
        assert_eq!(umount(g, "/data/m", MNT_DETACH), 0);
        assert_eq!(g.stat("/data/m/f").0, -2);
        assert_eq!(g.read_vec(fd, 16), b"kept");
        g.close(fd);
        g.exit(0);
    });
}

/// A remount changes a superblock's options; going read-only waits for writers to close.
#[test]
fn a_remount_read_only_waits_for_writers() {
    use wasmshim_linux_abi::consts::open::O_WRONLY;
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, "size=1m"), 0);
        assert_eq!(write_file(g, "/data/m/f", "x"), 0);
        let fd = g.openat(-100, "/data/m/f", O_WRONLY, 0);
        assert_eq!(
            mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT | MS_RDONLY, ""),
            -16
        );
        g.close(fd);
        assert_eq!(
            mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT | MS_RDONLY, ""),
            0
        );
        assert_eq!(
            mount(
                g,
                "x",
                "/data/m",
                "tmpfs",
                MS_REMOUNT,
                "size=2m,nr_inodes=1"
            ),
            -22
        );
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT, "size=2m"), 0);
        assert_eq!(
            mount(
                g,
                "x",
                "/data/m",
                "tmpfs",
                MS_REMOUNT | MS_BIND | MS_RDONLY,
                ""
            ),
            0
        );
        g.exit(0);
    });
}

/// Only root mounts and unmounts.
#[test]
fn mounting_takes_root() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), -1);
        assert_eq!(umount(g, "/data/m", 0), -1);
        g.exit(0);
    });
}
