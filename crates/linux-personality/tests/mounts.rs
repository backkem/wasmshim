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
