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
