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
            "rootfs / rootfs rw 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n\
             sysfs /sys sysfs ro,nosuid,nodev,noexec,relatime 0 0\n"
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

const MS_RDONLY: u64 = 1;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_REC: u64 = 16384;
const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;
const MS_NOSUID: u64 = 2;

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
        // A move of what is no mount's root.
        assert_eq!(mount(g, "/data/m", "/data/m", "", 8192, ""), -22);
        assert_eq!(umount(g, "/data/m", 0), -22);
        // The namespace's root stays (umount without MNT_DETACH would make it read-only).
        assert_eq!(umount(g, "/", 2), -16);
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

/// The target is looked up first: a missing one is `ENOENT` before `EPERM` and before an
/// unknown type's `ENODEV`; no type at all is `EINVAL` (as Linux 6.12 answers).
#[test]
fn the_target_is_looked_up_first() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/none", "nosuchfs", 0, ""), -ENOENT);
        assert_eq!(mount(g, "x", "/data/m", "nosuchfs", 0, ""), -ENODEV);
        assert_eq!(mount(g, "x", "/data/m", "", 0, ""), -ENODEV);
        let (s, t) = (g.cstr("x"), g.cstr("/data/m"));
        assert_eq!(g.syscall(Sysno::mount, &[s, t, 0, 0, 0]), -EINVAL);
        assert_eq!(umount(g, "/data/none", 0), -ENOENT);
        assert_eq!(umount(g, "/data/none", 0x8000_0000), -EINVAL);
        assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
        assert_eq!(mount(g, "x", "/data/none", "tmpfs", 0, ""), -ENOENT);
        assert_eq!(mount(g, "x", "/data/m", "nosuchfs", 0, ""), -EPERM);
        assert_eq!(umount(g, "/data/none", 0), -ENOENT);
        assert_eq!(umount(g, "/data/m", 0), -EPERM);
        g.exit(0);
    });
}

fn openat2(g: &mut Guest, dirfd: i64, path: &str, resolve: u64) -> i64 {
    let how = g.put(&[O_RDONLY, 0, resolve].map(u64::to_le_bytes).concat());
    let p = g.cstr(path);
    g.syscall(Sysno::openat2, &[dirfd as u64, p, how, 24])
}

fn names(g: &mut Guest, path: &str) -> Vec<String> {
    let fd = g.open(path, O_RDONLY | O_DIRECTORY);
    assert!(fd >= 0, "{path}: {fd}");
    let mut out: Vec<String> = g
        .list_dir(fd)
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n != "." && n != "..")
        .collect();
    g.close(fd);
    out.sort();
    out
}

/// A tmpfs over `/proc` hides proc from every walk, a symlink's into it too; unmounting it
/// brings proc back.
#[test]
fn a_mount_over_proc_hides_it() {
    run(|g| {
        let comm = read(g, -100, "/proc/self/comm").unwrap();
        assert_eq!(g.symlink("/proc/self/comm", "/data/l"), 0);
        assert_eq!(read(g, -100, "/data/l"), Ok(comm.clone()));
        assert_eq!(mount(g, "x", "/proc", "tmpfs", 0, ""), 0);
        assert_eq!(g.stat("/proc/self/comm").0, -ENOENT);
        assert_eq!(read(g, -100, "/data/l"), Err(-ENOENT));
        assert_eq!(write_file(g, "/proc/x", "x"), 0);
        assert_eq!(names(g, "/proc"), ["x"]);
        assert_eq!(umount(g, "/proc", 0), 0);
        assert_eq!(read(g, -100, "/data/l"), Ok(comm.clone()));
        assert_eq!(g.stat("/proc/x").0, -ENOENT);
        g.exit(0);
    });
}

/// A mount on a directory of proc or sysfs: walked into from the generator and left by `..`
/// back into it, named by its path, and gone again when unmounted. sysfs has `/sys/fs/cgroup`
/// for cgroup2, empty. A directory of a process is no mountpoint (Linux drops such a mount
/// with the process; here it is refused).
#[test]
fn mounts_on_generated_directories() {
    run(|g| {
        let comm = read(g, -100, "/proc/self/comm").unwrap();
        assert!(names(g, "/sys/fs").contains(&"cgroup".to_owned()));
        assert!(names(g, "/sys/fs/cgroup").is_empty());
        assert_eq!(mount(g, "x", "/sys/fs/cgroup", "tmpfs", 0, ""), 0);
        assert_eq!(write_file(g, "/sys/fs/cgroup/f", "c"), 0);
        assert_eq!(read(g, -100, "/sys/fs/cgroup/f"), Ok("c".to_owned()));
        assert_eq!(
            g.stat("/sys/fs/cgroup/..").1.ino,
            g.stat("/sys/fs").1.ino,
            "`..` of the mount's root is the generated directory under it"
        );
        assert_eq!(g.stat("/sys/fs/cgroup/../../kernel").0, 0);
        assert_eq!(g.chdir("/sys/fs/cgroup"), 0);
        assert_eq!(g.getcwd(), (15, b"/sys/fs/cgroup".to_vec()));
        assert_eq!(read(g, -100, "../../../proc/self/comm"), Ok(comm.clone()));
        assert_eq!(umount(g, "/sys/fs/cgroup", 0), -EBUSY);
        assert_eq!(g.chdir("/"), 0);
        assert_eq!(umount(g, "/sys/fs/cgroup", 0), 0);
        assert!(names(g, "/sys/fs/cgroup").is_empty());

        // On /proc/sys, reached from a descriptor of /proc as from the root.
        assert_eq!(g.stat("/proc/sys/kernel").0, 0);
        assert_eq!(mount(g, "x", "/proc/sys", "tmpfs", 0, ""), 0);
        assert_eq!(g.stat("/proc/sys/kernel").0, -ENOENT);
        assert_eq!(write_file(g, "/proc/sys/f", "s"), 0);
        let proc = g.open("/proc", O_RDONLY | O_DIRECTORY);
        assert_eq!(read(g, proc as i32, "sys/f"), Ok("s".to_owned()));
        assert_eq!(read(g, -100, "/proc/sys/../self/comm"), Ok(comm.clone()));
        let f = g.open("/proc/sys/f", O_RDONLY);
        assert_eq!(
            g.readlink(&format!("/proc/self/fd/{f}")).1,
            b"/proc/sys/f".to_vec()
        );
        g.close(f);
        g.close(proc);
        assert_eq!(umount(g, "/proc/sys", 0), 0);
        assert_eq!(g.stat("/proc/sys/kernel").0, 0);

        // Refused: a process's directory, a name proc does not have, a file.
        assert_eq!(mount(g, "x", "/proc/self", "tmpfs", 0, ""), -EINVAL);
        assert_eq!(mount(g, "x", "/proc/self/fd", "tmpfs", 0, ""), -EINVAL);
        assert_eq!(mount(g, "x", "/proc/nothing", "tmpfs", 0, ""), -ENOENT);
        assert_eq!(mount(g, "x", "/proc/uptime", "tmpfs", 0, ""), -ENOTDIR);
        g.exit(0);
    });
}

/// A proc mounted elsewhere is a proc of its own: its own device, walked through its own
/// mount while `/proc` is covered, and named by the path it is mounted on.
#[test]
fn a_second_proc_is_its_own() {
    run(|g| {
        let comm = read(g, -100, "/proc/self/comm").unwrap();
        let pid = g.syscall(Sysno::getpid, &[]);
        assert_eq!(g.mkdir("/data/p", 0o555), 0);
        assert_eq!(mount(g, "proc", "/data/p", "proc", 0, ""), 0);
        let dev = g.stat("/data/p").1.dev;
        assert_ne!(dev, g.stat("/proc").1.dev);
        assert_eq!(g.stat("/data/p/self/comm").1.dev, dev);
        assert_eq!(mount(g, "x", "/proc", "tmpfs", 0, ""), 0);
        assert_eq!(read(g, -100, "/data/p/self/comm"), Ok(comm.clone()));
        assert_eq!(
            g.stat("/data/p/self").1.ino,
            g.stat(&format!("/data/p/{pid}")).1.ino
        );
        assert_eq!(g.stat("/data/p/..").1.ino, g.stat("/data").1.ino);
        assert_eq!(write_file(g, "/data/f", "d"), 0);
        let p = g.open("/data/p", O_RDONLY | O_DIRECTORY);
        assert_eq!(read(g, p as i32, "../f"), Ok("d".to_owned()));
        let own = g.open("/data/p/self", O_RDONLY | O_DIRECTORY);
        assert_eq!(read(g, own as i32, "comm"), Ok(comm.clone()));
        assert_eq!(read(g, own as i32, "../self/comm"), Ok(comm.clone()));
        assert_eq!(
            g.readlink(&format!("/data/p/self/fd/{own}")).1,
            format!("/data/p/{pid}").into_bytes()
        );
        assert_eq!(g.chdir("/data/p"), 0);
        assert_eq!(g.getcwd(), (8, b"/data/p".to_vec()));
        assert_eq!(read(g, -100, "self/comm"), Ok(comm.clone()));
        assert_eq!(g.chdir("/"), 0);
        g.close(own);
        g.close(p);
        assert_eq!(umount(g, "/proc", 0), 0);
        assert_eq!(umount(g, "/data/p", 0), 0);
        assert_eq!(g.stat("/data/p/self").0, -ENOENT);
        g.exit(0);
    });
}

/// Making, removing and renaming in proc and sysfs: each file system's type answers. proc's
/// own lookup says `ENOENT` for a name it lacks; sysfs refuses a new name `EROFS` read-only
/// and `EPERM` (`EACCES` for `open(O_CREAT)`) writable.
#[test]
fn proc_and_sys_refuse_changes_in_their_words() {
    use wasmshim_linux_abi::consts::open::{O_CREAT, O_EXCL, O_WRONLY};
    run(|g| {
        assert_eq!(g.mkdir("/proc/x", 0o755), -ENOENT);
        assert_eq!(g.mkdir("/proc/self", 0o755), -EEXIST);
        assert_eq!(
            g.openat(-100, "/proc/x", O_CREAT | O_WRONLY, 0o644),
            -ENOENT
        );
        assert_eq!(
            g.openat(-100, "/proc/self", O_CREAT | O_EXCL | O_WRONLY, 0o644),
            -EEXIST
        );
        assert_eq!(g.symlink("/", "/proc/x"), -ENOENT);
        assert_eq!(g.unlinkat(-100, "/proc/x", 0), -ENOENT);
        assert_eq!(g.unlinkat(-100, "/proc/self/comm", 0), -EPERM);
        assert_eq!(write_file(g, "/data/f", ""), 0);
        assert_eq!(g.rename("/data/f", "/proc/x"), -EXDEV);

        assert_eq!(g.mkdir("/sys/x", 0o755), -EROFS);
        assert_eq!(g.mkdir("/sys/kernel", 0o755), -EEXIST);
        assert_eq!(g.openat(-100, "/sys/x", O_CREAT | O_WRONLY, 0o644), -EROFS);
        assert_eq!(g.unlinkat(-100, "/sys/kernel", 0x200), -EROFS);
        assert_eq!(mount(g, "sysfs", "/sys", "sysfs", MS_REMOUNT, ""), 0);
        assert_eq!(g.mkdir("/sys/x", 0o755), -EPERM);
        assert_eq!(g.openat(-100, "/sys/x", O_CREAT | O_WRONLY, 0o644), -EACCES);
        assert_eq!(g.unlinkat(-100, "/sys/kernel", 0x200), -EPERM);
        assert_eq!(g.unlinkat(-100, "/sys/x", 0), -ENOENT);
        assert_eq!(
            mount(g, "sysfs", "/sys", "sysfs", MS_REMOUNT | MS_RDONLY, ""),
            0
        );
        assert_eq!(g.mkdir("/sys/x", 0o755), -EROFS);
        g.exit(0);
    });
}

/// openat2's rules hold across the walk's handovers between the VFS and a generated file
/// system: one of each that crosses.
#[test]
fn openat2s_rules_cross_into_proc() {
    const NO_XDEV: u64 = 0x01;
    const NO_MAGICLINKS: u64 = 0x02;
    const NO_SYMLINKS: u64 = 0x04;
    const BENEATH: u64 = 0x08;
    const IN_ROOT: u64 = 0x10;
    run(|g| {
        let comm = read(g, -100, "/proc/self/comm").unwrap();
        let pid = g.syscall(Sysno::getpid, &[]);
        let root = g.open("/", O_RDONLY | O_DIRECTORY);
        let proc = g.open("/proc", O_RDONLY | O_DIRECTORY);
        let ok = |r: i64| assert!(r >= 0, "{r}");
        // NO_XDEV: into proc, out of it, and into a mount on one of its directories.
        assert_eq!(openat2(g, root, "proc/self/comm", NO_XDEV), -EXDEV);
        ok(openat2(g, root, "etc/hostname", NO_XDEV));
        ok(openat2(g, proc, "self/comm", NO_XDEV));
        assert_eq!(openat2(g, proc, "../etc/hostname", NO_XDEV), -EXDEV);
        assert_eq!(mount(g, "x", "/proc/sys", "tmpfs", 0, ""), 0);
        assert_eq!(write_file(g, "/proc/sys/f", ""), 0);
        assert_eq!(openat2(g, proc, "sys/f", NO_XDEV), -EXDEV);
        ok(openat2(g, proc, "sys/f", BENEATH));
        assert_eq!(openat2(g, proc, "sys/../../etc", BENEATH), -EXDEV);
        // BENEATH: no magic link, in the middle or last; not out by `..`.
        ok(openat2(g, proc, "self/comm", BENEATH));
        assert_eq!(openat2(g, proc, "self/cwd/etc", BENEATH), -EXDEV);
        assert_eq!(openat2(g, proc, "self/cwd", BENEATH), -EXDEV);
        assert_eq!(openat2(g, proc, "..", BENEATH), -EXDEV);
        // IN_ROOT: `/` and `..` stay at the descriptor's directory, inside proc.
        let f = openat2(g, proc, "/self/comm", IN_ROOT);
        ok(f);
        assert_eq!(String::from_utf8(g.read_vec(f, 64)).unwrap(), comm);
        ok(openat2(g, proc, "../../self/comm", IN_ROOT));
        let own = g.open("/proc/self", O_RDONLY | O_DIRECTORY);
        assert_eq!(openat2(g, own, "../../etc/hostname", IN_ROOT), -ENOENT);
        ok(openat2(g, own, "../../comm", IN_ROOT));
        // NO_SYMLINKS: proc's `self` is a symlink.
        assert_eq!(openat2(g, root, "proc/self/comm", NO_SYMLINKS), -ELOOP);
        ok(openat2(g, root, &format!("proc/{pid}/comm"), NO_SYMLINKS));
        // NO_MAGICLINKS: a symlink of the VFS that leads to one, in the middle or last.
        assert_eq!(g.symlink("/proc/self/cwd", "/data/c"), 0);
        ok(g.open("/data/c/etc/hostname", O_RDONLY));
        assert_eq!(
            openat2(g, root, "data/c/etc/hostname", NO_MAGICLINKS),
            -ELOOP
        );
        assert_eq!(openat2(g, root, "data/c", NO_MAGICLINKS), -ELOOP);
        ok(openat2(g, root, "data/c", 0));
        g.exit(0);
    });
}

/// The walk counts every symlink it follows, in the VFS and in proc alike, against one
/// bound of 40 (path_resolution(7)): proc's `self` is the 40th here, and one more is `ELOOP`.
#[test]
fn forty_links_in_all() {
    run(|g| {
        let comm = read(g, -100, "/proc/self/comm").unwrap();
        for i in 1..40 {
            assert_eq!(
                g.symlink(&format!("/data/l{}", i + 1), &format!("/data/l{i}")),
                0
            );
        }
        assert_eq!(g.symlink("/proc/self/comm", "/data/l40"), 0);
        assert_eq!(read(g, -100, "/data/l2"), Ok(comm));
        assert_eq!(read(g, -100, "/data/l1"), Err(-ELOOP));
        g.exit(0);
    });
}

/// statfs(2) answers for the file system a path is on: the image's as before (`TMPFS_MAGIC`),
/// proc's and sysfs's own magic numbers, and a tmpfs's size and use; `f_flags` holds the
/// mount's flags and `ST_VALID`.
#[test]
fn statfs_answers_for_the_path_s_file_system() {
    run(|g| {
        let buf = g.alloc(120);
        let statfs = |g: &mut Guest, path: &str| {
            let p = g.cstr(path);
            assert_eq!(g.syscall(Sysno::statfs, &[p, buf]), 0, "{path}");
            let at = |g: &mut Guest, i: u64| g.u64_at(buf + 8 * i);
            // f_type, f_blocks, f_bfree, f_files, f_ffree, f_flags.
            [at(g, 0), at(g, 2), at(g, 3), at(g, 5), at(g, 6), at(g, 10)]
        };
        for path in ["/", "/tmp", "/dev/shm", "/data"] {
            assert_eq!(statfs(g, path)[0], 0x0102_1994, "{path}: TMPFS_MAGIC");
        }
        // ST_VALID 0x20, ST_RDONLY 1, ST_NOSUID 2, ST_NODEV 4, ST_NOEXEC 8, ST_RELATIME 0x1000.
        assert_eq!(statfs(g, "/proc/self"), [0x9fa0, 0, 0, 0, 0, 0x102e]);
        assert_eq!(statfs(g, "/sys/kernel"), [0x6265_6572, 0, 0, 0, 0, 0x102f]);
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(
            mount(
                g,
                "x",
                "/data/m",
                "tmpfs",
                MS_NOSUID,
                "size=1m,nr_inodes=10"
            ),
            0
        );
        assert_eq!(statfs(g, "/data/m"), [0x0102_1994, 256, 256, 10, 9, 0x1022]);
        assert_eq!(write_file(g, "/data/m/f", &"x".repeat(5000)), 0);
        assert_eq!(
            statfs(g, "/data/m/f"),
            [0x0102_1994, 256, 254, 10, 8, 0x1022]
        );
        let fd = g.open("/data/m", O_RDONLY | O_DIRECTORY);
        assert_eq!(g.syscall(Sysno::fstatfs, &[fd as u64, buf]), 0);
        assert_eq!(g.u64_at(buf + 16), 256);
        g.exit(0);
    });
}

/// `/proc/<pid>/mounts` and `mountinfo` (proc(5)) list the mounts in the tree in the order
/// they were attached, with each mount's source, place, type and options (a tmpfs's where
/// they are not its defaults), and the names' blanks escaped; a mount taken out of the tree
/// is gone from both.
#[test]
fn mounts_and_mountinfo_follow_the_table() {
    run(|g| {
        assert_eq!(g.mkdir("/data/a b", 0o755), 0);
        assert_eq!(
            mount(
                g,
                "my src",
                "/data/a b",
                "tmpfs",
                MS_NOSUID,
                "size=1m,mode=0755"
            ),
            0
        );
        assert_eq!(mount(g, "none", "/proc/sys", "tmpfs", MS_RDONLY, ""), 0);
        let mounts = read(g, -100, "/proc/self/mounts").unwrap();
        let lines: Vec<&str> = mounts.lines().collect();
        assert_eq!(
            lines[3..],
            [
                "my\\040src /data/a\\040b tmpfs rw,nosuid,relatime,size=1024k,mode=755,inode64 0 0",
                "none /proc/sys tmpfs ro,relatime,inode64 0 0",
            ]
        );
        assert_eq!(read(g, -100, "/proc/mounts"), Ok(mounts.clone()));
        let info = read(g, -100, "/proc/self/mountinfo").unwrap();
        let rows: Vec<Vec<&str>> = info.lines().map(|l| l.split(' ').collect()).collect();
        assert_eq!(rows.len(), 5, "{info}");
        // The root is its own parent; every other's parent is listed before it.
        assert_eq!(rows[0][0], rows[0][1]);
        assert_eq!(rows[0][4], "/");
        assert_eq!(rows[4][1], rows[1][0], "/proc/sys is in proc");
        assert_eq!(rows[3][1], rows[0][0]);
        let dev = g.stat("/data/a b").1.dev;
        assert_eq!(rows[3][2], format!("{}:{}", (dev >> 8) & 0xfff, dev & 0xff));
        assert_eq!(
            rows[3][3..],
            [
                "/",
                "/data/a\\040b",
                "rw,nosuid,relatime",
                "-",
                "tmpfs",
                "my\\040src",
                "rw,size=1024k,mode=755,inode64"
            ]
        );
        assert_eq!(
            rows[1][3..],
            [
                "/",
                "/proc",
                "rw,nosuid,nodev,noexec,relatime",
                "-",
                "proc",
                "proc",
                "rw"
            ]
        );
        assert_eq!(rows[4][5], "ro,relatime");
        assert_eq!(
            rows[4][9], "ro,inode64",
            "a new read-only mount's superblock is read-only too"
        );
        assert_eq!(umount(g, "/data/a b", MNT_DETACH), 0);
        assert_eq!(
            read(g, -100, "/proc/self/mounts").unwrap().lines().count(),
            4
        );
        g.exit(0);
    });
}

/// `/proc/sys/fs/mount-max` bounds the mounts in the tree (`ENOSPC` past it); root sets it
/// with a decimal number of at least 1.
#[test]
fn mount_max_bounds_the_tree() {
    use wasmshim_linux_abi::consts::open::O_WRONLY;
    run(|g| {
        assert_eq!(
            read(g, -100, "/proc/sys/fs/mount-max"),
            Ok("100000\n".to_owned())
        );
        assert_eq!(g.stat("/proc/sys/fs/mount-max").1.mode, 0o100644);
        let set = |g: &mut Guest, text: &str| {
            let fd = g.openat(-100, "/proc/sys/fs/mount-max", O_WRONLY, 0);
            assert!(fd >= 0, "{fd}");
            let r = g.write_all(fd, text.as_bytes());
            g.close(fd);
            r
        };
        assert_eq!(set(g, "0\n"), -EINVAL);
        assert_eq!(set(g, "many\n"), -EINVAL);
        assert_eq!(set(g, "-1"), -EINVAL);
        assert_eq!(set(g, "4\n"), 2);
        assert_eq!(
            read(g, -100, "/proc/sys/fs/mount-max"),
            Ok("4\n".to_owned())
        );
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), -ENOSPC);
        assert_eq!(umount(g, "/data/m", 0), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
        assert_eq!(
            g.openat(-100, "/proc/sys/fs/mount-max", O_WRONLY, 0),
            -EACCES
        );
        g.exit(0);
    });
}

/// A link of a proc mounted elsewhere goes on in that proc, whatever covers `/proc`.
#[test]
fn a_second_proc_s_links_stay_in_it() {
    run(|g| {
        assert_eq!(g.mkdir("/data/p", 0o555), 0);
        assert_eq!(mount(g, "proc", "/data/p", "proc", 0, ""), 0);
        let mounts = read(g, -100, "/proc/mounts").unwrap();
        assert_eq!(mount(g, "x", "/proc", "tmpfs", 0, ""), 0);
        let now = read(g, -100, "/data/p/mounts").unwrap();
        assert!(now.starts_with(&mounts), "{now}");
        assert!(
            now.ends_with("x /proc tmpfs rw,relatime,inode64 0 0\n"),
            "{now}"
        );
        assert_eq!(
            read(g, -100, "/data/p/self/cwd/etc/hostname"),
            Ok("testhost\n".to_owned())
        );
        let cwd = g.open("/data/p/self/cwd", O_RDONLY | O_DIRECTORY);
        assert!(cwd >= 0, "{cwd}");
        assert_eq!(g.fstat(cwd).1.ino, g.stat("/").1.ino);
        g.exit(0);
    });
}

/// A tmpfs holds at most its `size` in bytes of files and its `nr_inodes` inodes, its root
/// among them (tmpfs(5)): a write past the size writes what fits (a short count, as Linux 6.12
/// does) and is `ENOSPC` once nothing fits; a truncation or a new name past either is `ENOSPC`;
/// what is removed is free again.
#[test]
fn a_tmpfs_holds_its_size_and_its_inodes() {
    use wasmshim_linux_abi::consts::open::{O_CREAT, O_WRONLY};
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(
            mount(g, "x", "/data/m", "tmpfs", 0, "size=8k,nr_inodes=4"),
            0
        );
        let fd = g.openat(-100, "/data/m/a", O_WRONLY | O_CREAT, 0o644);
        assert_eq!(g.write_all(fd, &[7; 10000]), 8192);
        assert_eq!(g.write_all(fd, b"x"), -ENOSPC);
        let p = g.cstr("/data/m/a");
        assert_eq!(g.syscall(Sysno::truncate, &[p, 8193]), -ENOSPC);
        assert_eq!(g.syscall(Sysno::truncate, &[p, 4096]), 0);
        assert_eq!(g.lseek(fd, 4096, 0), 4096);
        assert_eq!(g.write_all(fd, &[7; 100]), 100);
        g.close(fd);
        assert_eq!(g.mkdir("/data/m/d", 0o755), 0);
        assert_eq!(g.symlink("a", "/data/m/l"), 0);
        assert_eq!(g.mkdir("/data/m/e", 0o755), -ENOSPC);
        assert_eq!(
            g.openat(-100, "/data/m/b", O_WRONLY | O_CREAT, 0o644),
            -ENOSPC
        );
        assert_eq!(g.unlinkat(-100, "/data/m/l", 0), 0);
        assert_eq!(g.mkdir("/data/m/e", 0o755), 0);
        assert_eq!(g.unlinkat(-100, "/data/m/a", 0), 0);
        let fd = g.openat(-100, "/data/m/b", O_WRONLY | O_CREAT, 0o644);
        assert_eq!(g.write_all(fd, &[7; 8192]), 8192);
        g.exit(0);
    });
}

/// Mounting, writing and taking a mount away again and again holds nothing more: the mount's
/// number, its device and the bytes written are those of the first time.
#[test]
fn mounting_again_and_again_holds_nothing_more() {
    use wasmshim_linux_abi::consts::open::{O_CREAT, O_RDWR};
    let out = run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        // Buffers made once: the scratch arena does not grow back.
        let (src, point, ty) = (g.cstr("x"), g.cstr("/data/m"), g.cstr("tmpfs"));
        let (data, info_path) = (g.put(&[1; 65536]), g.cstr("/proc/self/mountinfo"));
        let buf = g.alloc(8192);
        let mut first = None;
        for i in 0..300 {
            assert_eq!(g.syscall(Sysno::mount, &[src, point, ty, 0, 0]), 0);
            let dev = g.stat("/data/m").1.dev;
            let fd = g.syscall(Sysno::openat, &[-100i64 as u64, info_path, O_RDONLY, 0]);
            let n = g.read(fd, buf, 8192);
            g.close(fd);
            let info = String::from_utf8(g.bytes(buf, n)).unwrap();
            let id = info
                .lines()
                .last()
                .unwrap()
                .split(' ')
                .next()
                .unwrap()
                .to_owned();
            assert_eq!(
                *first.get_or_insert((id.clone(), dev)),
                (id, dev),
                "round {i}"
            );
            let fd = g.syscall(Sysno::openat, &[-100i64 as u64, point, O_RDONLY, 0]);
            let f = g.openat(fd as i32, "f", O_RDWR | O_CREAT, 0o644);
            g.close(fd);
            assert_eq!(g.write(f, data, 65536), 65536);
            // Taken away while the file is open; gone when it is closed.
            assert_eq!(g.syscall(Sysno::umount2, &[point, MNT_DETACH]), 0);
            assert_eq!(g.write(f, data, 4096), 4096);
            g.close(f);
        }
        g.exit(0);
    });
    assert_eq!(out.kernel.vfs.written_bytes(), 0);
}

/// rmdir(2), unlink(2) and rename(2) of a mountpoint, or rename onto one, are `EBUSY`.
#[test]
fn a_mountpoint_is_busy() {
    run(|g| {
        for d in ["/data/m", "/data/n"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.unlinkat(-100, "/data/m", 0x200), -EBUSY);
        assert_eq!(g.rename("/data/m", "/data/x"), -EBUSY);
        assert_eq!(g.rename("/data/n", "/data/m"), -EBUSY);
        assert_eq!(umount(g, "/data/m", 0), 0);
        assert_eq!(g.rename("/data/n", "/data/m"), 0);
        assert_eq!(g.unlinkat(-100, "/data/m", 0x200), 0);
        g.exit(0);
    });
}

/// A read-only mount, or one whose superblock is read-only, refuses every change to its
/// files (`EROFS`); a mount made read-only by itself (`MS_BIND`) waits for its writers.
#[test]
fn a_read_only_mount_refuses_changes() {
    use wasmshim_linux_abi::consts::open::{O_TRUNC, O_WRONLY};
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(write_file(g, "/data/m/f", "x"), 0);
        let rdonly = g.open("/data/m/f", O_RDONLY);
        for (flags, what) in [
            (MS_REMOUNT | MS_RDONLY, "superblock"),
            (MS_REMOUNT | MS_BIND | MS_RDONLY, "mount"),
        ] {
            assert_eq!(mount(g, "x", "/data/m", "tmpfs", flags, ""), 0, "{what}");
            assert_eq!(g.open("/data/m/f", O_WRONLY), -EROFS, "{what}");
            assert_eq!(g.open("/data/m/f", O_RDONLY | O_TRUNC), -EROFS, "{what}");
            assert!(g.open("/data/m/f", O_RDONLY) >= 0, "{what}");
            let (p, name, value) = (g.cstr("/data/m/f"), g.cstr("user.a"), g.put(b"v"));
            assert_eq!(g.syscall(Sysno::truncate, &[p, 0]), -EROFS, "{what}");
            assert_eq!(
                g.syscall(Sysno::fchmodat, &[-100i64 as u64, p, 0o600]),
                -EROFS
            );
            assert_eq!(g.syscall(Sysno::fchmod, &[rdonly as u64, 0o600]), -EROFS);
            assert_eq!(
                g.syscall(Sysno::fchownat, &[-100i64 as u64, p, 1, 1, 0]),
                -EROFS
            );
            assert_eq!(
                g.syscall(Sysno::utimensat, &[-100i64 as u64, p, 0, 0]),
                -EROFS
            );
            assert_eq!(g.syscall(Sysno::setxattr, &[p, name, value, 1, 0]), -EROFS);
            assert_eq!(g.syscall(Sysno::removexattr, &[p, name]), -EROFS);
            assert_eq!(g.mkdir("/data/m/d", 0o755), -EROFS);
            assert_eq!(g.unlinkat(-100, "/data/m/f", 0), -EROFS);
            assert_eq!(mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT, ""), 0);
        }
        // Read-only by itself, while a file is open for writing through it: EBUSY.
        let w = g.open("/data/m/f", O_WRONLY);
        assert!(w >= 0);
        assert_eq!(
            mount(
                g,
                "x",
                "/data/m",
                "tmpfs",
                MS_REMOUNT | MS_BIND | MS_RDONLY,
                ""
            ),
            -EBUSY
        );
        g.close(w);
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

/// A `noexec` mount's files are not run (execve(2): `EACCES`, a script too) nor mapped
/// executable (mmap(2): `EPERM`).
#[test]
fn a_noexec_mount_runs_nothing() {
    use wasmshim_linux_abi::consts::map::MAP_PRIVATE;
    use wasmshim_linux_abi::consts::prot::{PROT_EXEC, PROT_READ};
    const MS_NOEXEC: u64 = 8;
    run(|g| {
        for (d, flags) in [("/data/x", MS_NOEXEC), ("/data/y", 0)] {
            assert_eq!(g.mkdir(d, 0o755), 0);
            assert_eq!(mount(g, "x", d, "tmpfs", flags, ""), 0);
            let f = format!("{d}/script");
            assert_eq!(write_file(g, &f, "#!/bin/prog\n"), 0);
            let p = g.cstr(&f);
            assert_eq!(g.syscall(Sysno::fchmodat, &[-100i64 as u64, p, 0o755]), 0);
        }
        assert_eq!(
            g.execve("/data/x/script", &["script"], |g| g.exit(9)),
            -EACCES
        );
        let fd = g.open("/data/x/script", O_RDONLY);
        let exec = PROT_READ | PROT_EXEC;
        assert_eq!(g.mmap(0, 4096, exec, MAP_PRIVATE, fd, 0), -EPERM);
        assert!(g.mmap(0, 4096, PROT_READ, MAP_PRIVATE, fd, 0) > 0);
        let fd = g.open("/data/y/script", O_RDONLY);
        assert!(g.mmap(0, 4096, exec, MAP_PRIVATE, fd, 0) > 0);
        g.exit(0);
    });
}

/// tmpfs's `size=0` and `nr_inodes=0` are no bound (tmpfs(5)).
#[test]
fn a_tmpfs_of_size_zero_is_unbounded() {
    use wasmshim_linux_abi::consts::open::{O_CREAT, O_RDWR};
    run(|g| {
        assert_eq!(g.mkdir("/data/z", 0o755), 0);
        assert_eq!(
            mount(g, "x", "/data/z", "tmpfs", 0, "size=0,nr_inodes=0"),
            0
        );
        let fd = g.open("/data/z/a", O_RDWR | O_CREAT);
        let buf = g.alloc(64 * 1024);
        assert_eq!(g.write(fd, buf, 64 * 1024), 64 * 1024);
        g.close(fd);
        for k in 0..20 {
            assert_eq!(write_file(g, &format!("/data/z/f{k}"), ""), 0, "{k}");
        }
        g.exit(0);
    });
}

/// A symbolic link met in a `nosymfollow` mount is not followed (mount(2): `ELOOP`), in the
/// middle of a path or at its end, nor are proc's links; reading one still works.
#[test]
fn a_nosymfollow_mount_follows_no_link() {
    const MS_NOSYMFOLLOW: u64 = 256;
    run(|g| {
        for d in ["/data/z", "/data/p"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "x", "/data/z", "tmpfs", MS_NOSYMFOLLOW, ""), 0);
        assert_eq!(g.mkdir("/data/z/dir", 0o755), 0);
        assert_eq!(write_file(g, "/data/z/dir/f", "x"), 0);
        assert_eq!(g.symlink("dir", "/data/z/rel"), 0);
        assert_eq!(g.symlink("/data/z/dir/f", "/data/z/abs"), 0);
        assert_eq!(g.open("/data/z/abs", O_RDONLY), -ELOOP);
        assert_eq!(g.open("/data/z/rel/f", O_RDONLY), -ELOOP);
        let buf = g.alloc(64);
        let p = g.cstr("/data/z/abs");
        assert_eq!(
            g.syscall(Sysno::readlinkat, &[-100i64 as u64, p, buf, 64]),
            13
        );
        // A link elsewhere into the mount is followed: what counts is where the link is.
        assert_eq!(g.symlink("/data/z/dir/f", "/data/l"), 0);
        assert!(g.open("/data/l", O_RDONLY) >= 0);
        assert_eq!(mount(g, "proc", "/data/p", "proc", MS_NOSYMFOLLOW, ""), 0);
        assert_eq!(g.open("/data/p/self/status", O_RDONLY), -ELOOP);
        assert_eq!(g.open("/data/p/1/fd/0", O_RDONLY), -ELOOP);
        assert!(g.open("/data/p/1/status", O_RDONLY) >= 0);
        g.exit(0);
    });
}

/// A mount unmounted lazily from inside is out of the tree: it is no longer unmounted, and
/// nothing is mounted in it (`EINVAL`).
#[test]
fn a_detached_mount_takes_no_mount() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.mkdir("/data/m/sub", 0o755), 0);
        let p = g.cstr("/data/m");
        assert_eq!(g.syscall(Sysno::chdir, &[p]), 0);
        assert_eq!(umount(g, "/data/m", MNT_DETACH), 0);
        assert_eq!(umount(g, ".", 0), -EINVAL);
        assert_eq!(mount(g, "x", ".", "tmpfs", 0, ""), -ENOENT);
        assert_eq!(mount(g, "x", "sub", "tmpfs", 0, ""), -ENOENT);
        assert_eq!(mount(g, "x", ".", "tmpfs", MS_REMOUNT, ""), -EINVAL);
        g.exit(0);
    });
}

/// With `RESOLVE_NO_XDEV`, an absolute symbolic link met in another mount than the root's
/// jumps across mounts (`EXDEV`), even to a file of its own mount; an absolute path given to
/// the call is no such jump.
#[test]
fn no_xdev_refuses_an_absolute_link_out_of_a_mount() {
    const NO_XDEV: u64 = 0x01;
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(write_file(g, "/data/m/f", "x"), 0);
        assert_eq!(g.symlink("/data/m/f", "/data/m/abs"), 0);
        assert_eq!(g.symlink("f", "/data/m/rel"), 0);
        assert_eq!(g.symlink("/etc/hostname", "/data/m/out"), 0);
        assert_eq!(g.symlink("/etc/hostname", "/data/abs"), 0);
        let m = g.open("/data/m", O_RDONLY | O_DIRECTORY);
        assert!(openat2(g, m, "rel", NO_XDEV) >= 0);
        assert_eq!(openat2(g, m, "abs", NO_XDEV), -EXDEV);
        // To a file of the root's mount: the jump itself is the crossing.
        assert_eq!(openat2(g, m, "out", NO_XDEV), -EXDEV);
        let root = g.open("/", O_RDONLY | O_DIRECTORY);
        assert!(openat2(g, root, "data/abs", NO_XDEV) >= 0);
        assert!(openat2(g, m, "/etc/hostname", NO_XDEV) >= 0);
        g.exit(0);
    });
}

/// The access time mode: `strictatime` wins over `noatime`; `nodiratime` goes with the mode,
/// kept by a remount that names none and replaced by one that names any.
#[test]
fn a_remount_keeps_the_whole_access_time_mode() {
    const MS_NOATIME: u64 = 1024;
    const MS_NODIRATIME: u64 = 2048;
    const MS_STRICTATIME: u64 = 1 << 24;
    let opts = |g: &mut Guest| -> String {
        let mounts = read(g, -100, "/proc/self/mounts").unwrap();
        let line = mounts.lines().find(|l| l.contains(" /data/m ")).unwrap();
        line.split(' ').nth(3).unwrap().to_string()
    };
    run(move |g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(
            mount(g, "x", "/data/m", "tmpfs", MS_NOATIME | MS_STRICTATIME, ""),
            0
        );
        assert_eq!(opts(g), "rw,inode64");
        assert_eq!(
            mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT | MS_NODIRATIME, ""),
            0
        );
        assert_eq!(opts(g), "rw,nodiratime,relatime,inode64");
        assert_eq!(
            mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT | MS_NOSUID, ""),
            0
        );
        assert_eq!(opts(g), "rw,nosuid,nodiratime,relatime,inode64");
        assert_eq!(
            mount(g, "x", "/data/m", "tmpfs", MS_REMOUNT | MS_NOATIME, ""),
            0
        );
        assert_eq!(opts(g), "rw,noatime,inode64");
        g.exit(0);
    });
}

/// A descriptor in flight (`SCM_RIGHTS`) keeps its mount: a proc directory sent, closed by
/// the sender and its mount detached, still names that proc when received, and its mount's
/// id is not handed to a new mount meanwhile.
#[test]
fn a_descriptor_in_flight_keeps_its_mount() {
    const PROC_MAGIC: u64 = 0x9fa0;
    run(|g| {
        for d in ["/data/p", "/data/q"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "proc", "/data/p", "proc", 0, ""), 0);
        let dir = g.open("/data/p", O_RDONLY | O_DIRECTORY);
        let sv = g.alloc(8);
        assert_eq!(g.syscall(Sysno::socketpair, &[1, 1, 0, sv]), 0);
        let (a, b) = (g.i32_at(sv), g.i32_at(sv + 4));
        // One byte, and the descriptor in a control message (cmsghdr: len, level, type).
        let byte = g.put(b"x");
        let iov = g.put(&[byte.to_le_bytes(), 1u64.to_le_bytes()].concat());
        let mut cmsg = [0u8; 24];
        cmsg[..8].copy_from_slice(&20u64.to_le_bytes());
        cmsg[8..12].copy_from_slice(&1u32.to_le_bytes());
        cmsg[12..16].copy_from_slice(&1u32.to_le_bytes());
        cmsg[16..20].copy_from_slice(&(dir as i32).to_le_bytes());
        let control = g.put(&cmsg);
        let msghdr = |g: &mut Guest, control: u64| {
            let mut h = [0u8; 56];
            h[16..24].copy_from_slice(&iov.to_le_bytes());
            h[24..32].copy_from_slice(&1u64.to_le_bytes());
            h[32..40].copy_from_slice(&control.to_le_bytes());
            h[40..48].copy_from_slice(&24u64.to_le_bytes());
            g.put(&h)
        };
        let msg = msghdr(g, control);
        assert_eq!(g.syscall(Sysno::sendmsg, &[a as u64, msg, 0]), 1);
        g.close(dir);
        assert_eq!(umount(g, "/data/p", MNT_DETACH), 0);
        assert_eq!(mount(g, "x", "/data/q", "tmpfs", 0, ""), 0);
        let space = g.alloc(24);
        let msg = msghdr(g, space);
        assert_eq!(g.syscall(Sysno::recvmsg, &[b as u64, msg, 0]), 1);
        let got = i64::from(g.i32_at(space + 16));
        let st = g.alloc(120);
        assert_eq!(g.syscall(Sysno::fstatfs, &[got as u64, st]), 0);
        assert_eq!(g.u64_at(st), PROC_MAGIC);
        g.exit(0);
    });
}

/// Tens of thousands of mounts are made, listed and unmounted in a time linear in their
/// number (each step is a lookup, not a scan of the table or of the inodes).
#[test]
fn thirty_thousand_mounts() {
    const N: usize = 30_000;
    // A whole file, read 64 KiB at a time into one buffer.
    let read_whole = |g: &mut Guest, buf: u64, path: &str| -> String {
        let fd = g.open(path, O_RDONLY);
        let mut out = Vec::new();
        loop {
            let n = g.read(fd, buf, 65536);
            assert!(n >= 0, "{n}");
            if n == 0 {
                break;
            }
            out.extend(g.bytes(buf, n as usize));
        }
        g.close(fd);
        String::from_utf8(out).unwrap()
    };
    run(move |g| {
        let buf = g.alloc(65536);
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        let started = std::time::Instant::now();
        for i in 0..N {
            let d = format!("/data/m/{i}");
            assert_eq!(g.mkdir(&d, 0o755), 0);
            assert_eq!(mount(g, "x", &d, "tmpfs", 0, ""), 0, "{i}");
        }
        let mounts = read_whole(g, buf, "/proc/self/mounts");
        assert!(mounts.lines().count() > N);
        let info = read_whole(g, buf, "/proc/self/mountinfo");
        assert!(info.lines().count() > N);
        // Half unmounted at once, half lazily (each then forgotten, nothing using it).
        for i in 0..N {
            let d = format!("/data/m/{i}");
            let flags = if i % 2 == 0 { 0 } else { MNT_DETACH };
            assert_eq!(umount(g, &d, flags), 0, "{i}");
        }
        let mounts = read_whole(g, buf, "/proc/self/mounts");
        assert!(!mounts.contains("/data/m/"));
        eprintln!(
            "{N} mounts made, listed and unmounted in {:?}",
            started.elapsed()
        );
        // About 5 s in a debug build; a table scanned at each step took minutes.
        assert!(started.elapsed() < std::time::Duration::from_secs(60));
        g.exit(0);
    });
}

/// A watch on a file system's inode hears `IN_UNMOUNT` when the file system goes, then
/// `IN_IGNORED`, and ends (inotify(7)).
#[test]
fn an_unmount_ends_a_watch() {
    const IN_UNMOUNT: u32 = 0x2000;
    const IN_IGNORED: u32 = 0x8000;
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.mkdir("/data/m/d", 0o755), 0);
        let fd = g.syscall(Sysno::inotify_init1, &[0o4000]);
        assert!(fd >= 0);
        let p = g.cstr("/data/m/d");
        let wd = g.syscall(Sysno::inotify_add_watch, &[fd as u64, p, 0x100]);
        assert!(wd >= 0);
        assert_eq!(umount(g, "/data/m", 0), 0);
        let buf = g.alloc(256);
        assert_eq!(g.read(fd, buf, 256), 32);
        let ev = g.bytes(buf, 32usize);
        let field = |at: usize| u32::from_le_bytes(ev[at..at + 4].try_into().unwrap());
        assert_eq!((field(0), field(4)), (wd as u32, IN_UNMOUNT));
        assert_eq!((field(16), field(20)), (wd as u32, IN_IGNORED));
        assert_eq!(
            g.syscall(Sysno::inotify_rm_watch, &[fd as u64, wd as u64]),
            -EINVAL
        );
        g.exit(0);
    });
}

/// A directory renamed within a mounted file system moves (its root ends the check that it
/// does not move into itself), and out of it is `EXDEV` (rename(2)).
#[test]
fn a_directory_moves_within_a_mount() {
    run(|g| {
        assert_eq!(g.mkdir("/data/m", 0o755), 0);
        assert_eq!(mount(g, "x", "/data/m", "tmpfs", 0, ""), 0);
        assert_eq!(g.mkdir("/data/m/in", 0o755), 0);
        assert_eq!(g.rename("/data/m/in", "/data/m/in2"), 0);
        assert_eq!(g.rename("/data/m/in2", "/data/in"), -EXDEV);
        g.exit(0);
    });
}

/// What Linux 6.12 answers on read-only and noexec mounts and in proc: `access` with `W_OK`
/// is `EROFS` and with `X_OK` on a noexec mount `EACCES`; a name removed on a read-only mount
/// is `EROFS` before it is looked up; `unlink` of a directory is `EISDIR` though a mount is on
/// it; a rename to a name proc lacks is `ENOENT`; a proc file opened for writing on a
/// read-only proc is `EROFS`.
#[test]
fn answers_on_read_only_mounts_and_in_proc() {
    use wasmshim_linux_abi::consts::open::{O_CREAT, O_WRONLY};
    const MS_NOEXEC: u64 = 8;
    run(|g| {
        let access = |g: &mut Guest, path: &str, mode: u64| {
            let p = g.cstr(path);
            g.syscall(Sysno::faccessat, &[-100i64 as u64, p, mode, 0])
        };
        for d in ["/data/r", "/data/x", "/data/p"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "x", "/data/r", "tmpfs", 0, ""), 0);
        assert_eq!(write_file(g, "/data/r/f", "x"), 0);
        assert_eq!(
            mount(g, "x", "/data/r", "tmpfs", MS_REMOUNT | MS_RDONLY, ""),
            0
        );
        assert_eq!(access(g, "/data/r/f", 2), -EROFS);
        assert_eq!(access(g, "/data/r/f", 4), 0);
        assert_eq!(g.unlinkat(-100, "/data/r/none", 0x200), -EROFS);
        assert_eq!(g.unlinkat(-100, "/data/r/none", 0), -EROFS);
        assert_eq!(mount(g, "x", "/data/x", "tmpfs", MS_NOEXEC, "inode64"), 0);
        let fd = g.openat(-100, "/data/x/f", O_WRONLY | O_CREAT, 0o755);
        g.close(fd);
        assert_eq!(access(g, "/data/x/f", 1), -EACCES);
        assert_eq!(access(g, "/data/x", 1), 0);
        assert_eq!(g.unlinkat(-100, "/data/x", 0), -EISDIR);
        assert_eq!(g.rename("/proc/self/comm", "/proc/self/x"), -ENOENT);
        assert_eq!(mount(g, "proc", "/data/p", "proc", MS_RDONLY, ""), 0);
        assert_eq!(g.open("/data/p/self/comm", O_WRONLY), -EROFS);
        g.exit(0);
    });
}

/// `MS_BIND | MS_REC` copies a mount on a directory of a generated file system too, under the
/// copy of that file system's mount, at the same place in it.
#[test]
fn a_recursive_bind_takes_mounts_on_generated_directories() {
    run(|g| {
        for d in ["/data/r", "/data/r/sys", "/data/s"] {
            assert_eq!(g.mkdir(d, 0o755), 0);
        }
        assert_eq!(mount(g, "x", "/data/r/sys", "sysfs", 0, ""), 0);
        assert_eq!(mount(g, "x", "/data/r/sys/fs/cgroup", "tmpfs", 0, ""), 0);
        assert_eq!(write_file(g, "/data/r/sys/fs/cgroup/f", "c"), 0);
        assert_eq!(mount(g, "/data/r", "/data/s", "", MS_BIND | MS_REC, ""), 0);
        assert_eq!(g.stat("/data/s/sys/kernel").0, 0);
        assert_eq!(read(g, -100, "/data/s/sys/fs/cgroup/f"), Ok("c".to_owned()));
        let info = read(g, -100, "/proc/self/mountinfo").unwrap();
        assert!(
            info.lines().any(|l| l.contains(" /data/s/sys/fs/cgroup ")),
            "{info}"
        );
        assert_eq!(umount(g, "/data/s", MNT_DETACH), 0);
        assert_eq!(g.stat("/data/s/sys").0, -ENOENT);
        assert_eq!(read(g, -100, "/data/r/sys/fs/cgroup/f"), Ok("c".to_owned()));
        g.exit(0);
    });
}
