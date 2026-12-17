//! Paths through `/proc`'s magic links: `/proc/<pid>/fd/<n>` (also as `/proc/self`,
//! `/proc/thread-self`, `task/<tid>/` and `/dev/fd/<n>`), `cwd` and `root` are followed as
//! directories in the middle of a path, by every call that takes one, to the open file and not
//! to the path it was opened by (proc(5); `nd_jump_link`, fs/namei.c). The edges are Linux's:
//! `ENOTDIR` behind a descriptor that is not a directory, `ENOENT` behind one that is not open,
//! `..` is the directory's parent, and `O_NOFOLLOW` refuses only the link as the last component.

mod support;

use support::*;
use wasmshim_linux::ExitStatus;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::at::{AT_REMOVEDIR, AT_SYMLINK_NOFOLLOW};
use wasmshim_linux_abi::consts::mode::{S_IFDIR, S_IFREG, S_IFSOCK};
use wasmshim_linux_abi::consts::open::*;

/// `rest` behind `/proc/self/fd/<fd>/`.
fn via(fd: i64, rest: &str) -> String {
    format!("/proc/self/fd/{fd}/{rest}")
}

/// `/tmp/d`, held open the way a program that pins a directory by descriptor holds it.
fn pinned(g: &mut Guest) -> i64 {
    assert_eq!(g.mkdir("/tmp/d", 0o755), 0);
    let fd = g.open("/tmp/d", O_RDONLY | O_DIRECTORY | O_NOFOLLOW);
    assert!(fd >= 0, "{fd}");
    fd
}

/// Creates an empty file at `path`.
fn touch(g: &mut Guest, path: &str) {
    let fd = g.openat(AT_FDCWD, path, O_CREAT | O_WRONLY, 0o644);
    assert!(fd >= 0, "create {path}: {fd}");
    g.close(fd);
}

/// The names in directory `path`, without `.` and `..`, sorted.
fn names(g: &mut Guest, path: &str) -> Vec<String> {
    let fd = g.open(path, O_RDONLY | O_DIRECTORY);
    assert!(fd >= 0, "open {path}: {fd}");
    let mut names: Vec<String> = g
        .list_dir(fd)
        .into_iter()
        .map(|(n, _)| n)
        .filter(|n| n != "." && n != "..")
        .collect();
    names.sort();
    g.close(fd);
    names
}

#[test]
fn every_call_that_takes_a_path_goes_on_in_the_directory_behind_a_descriptor() {
    run(|g| {
        let d = pinned(g);
        // O_NOFOLLOW is about the last component only: the link in the middle is followed.
        let f = g.openat(
            AT_FDCWD,
            &via(d, "a.output"),
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW,
            0o600,
        );
        assert!(f >= 0, "{f}");
        assert_eq!(g.write_all(f, b"hi\n"), 3);
        g.close(f);
        let (r, st) = g.stat("/tmp/d/a.output");
        assert_eq!((r, st.mode), (0, S_IFREG | 0o600));
        let (r, l) = g.stat_at(AT_FDCWD, &via(d, "a.output"), AT_SYMLINK_NOFOLLOW);
        assert_eq!((r, l.ino), (0, st.ino), "lstat");
        assert_eq!(g.stat(&via(d, "a.output")).1.ino, st.ino);
        let f = g.open(&via(d, "a.output"), O_WRONLY | O_APPEND);
        assert_eq!(g.write_all(f, b"more\n"), 5);
        g.close(f);
        let f = g.open(&via(d, "a.output"), O_RDONLY);
        assert_eq!(g.read_vec(f, 64), b"hi\nmore\n");
        g.close(f);
        let p = g.cstr(&via(d, "a.output"));
        assert_eq!(g.syscall(Sysno::faccessat, &[AT_FDCWD as u64, p, 0, 0]), 0);

        assert_eq!(g.rename(&via(d, "a.output"), &via(d, "b")), 0);
        let (o, n) = (g.cstr(&via(d, "b")), g.cstr(&via(d, "c")));
        let linkat = [AT_FDCWD as u64, o, AT_FDCWD as u64, n, 0];
        assert_eq!(g.syscall(Sysno::linkat, &linkat), 0);
        assert_eq!(g.stat("/tmp/d/c").1.nlink, 2);
        assert_eq!(g.symlink("b", &via(d, "s")), 0);
        assert_eq!(g.readlink(&via(d, "s")), (1, b"b".to_vec()));
        assert_eq!(g.mkdir(&via(d, "sub"), 0o755), 0);
        assert_eq!(g.mkdir(&via(d, "sub"), 0o755), -EEXIST);
        assert_eq!(names(g, &via(d, "")), ["b", "c", "s", "sub"]);
        assert_eq!(g.unlinkat(AT_FDCWD, &via(d, "c"), 0), 0);
        assert_eq!(g.unlinkat(AT_FDCWD, &via(d, "sub"), AT_REMOVEDIR), 0);
        assert_eq!(names(g, "/tmp/d"), ["b", "s"]);

        assert_eq!(g.chdir(&via(d, "")), 0);
        assert_eq!(g.getcwd().1, b"/tmp/d");
    });
}

#[test]
fn the_link_is_the_same_by_every_name() {
    run(|g| {
        let d = pinned(g);
        touch(g, "/tmp/d/x");
        let ino = g.stat("/tmp/d/x").1.ino;
        let pid = g.syscall(Sysno::getpid, &[]);
        let tid = g.syscall(Sysno::gettid, &[]);
        for path in [
            format!("/proc/{pid}/fd/{d}/x"),
            format!("/proc/thread-self/fd/{d}/x"),
            format!("/proc/{pid}/task/{tid}/fd/{d}/x"),
            format!("/dev/fd/{d}/x"),
            format!("/proc/self/fd/{d}/../d/x"),
            format!("/proc/self/fd/{d}/./x"),
        ] {
            let (r, st) = g.stat(&path);
            assert_eq!((r, st.ino), (0, ino), "{path}");
        }
        // Relative to an open /proc directory.
        let me = g.open("/proc/self", O_RDONLY | O_DIRECTORY);
        let (r, st) = g.stat_at(me as i32, &format!("fd/{d}/x"), 0);
        assert_eq!((r, st.ino), (0, ino));
    });
}

#[test]
fn the_edges_are_linuxs() {
    run(|g| {
        let d = pinned(g);
        let tmp = g.stat("/tmp").1.ino;
        // `..` behind the link is the directory's parent, not /proc/self/fd.
        assert_eq!(g.stat(&via(d, "..")).1.ino, tmp);
        assert_eq!(g.stat(&via(d, ".")).1.ino, g.stat("/tmp/d").1.ino);
        // A descriptor that is not a directory.
        let file = g.open("/etc/hostname", O_RDONLY);
        let (_, rd, _) = g.pipe2(0);
        for fd in [file, rd] {
            assert_eq!(g.stat(&via(fd, "x")).0, -ENOTDIR);
            assert_eq!(
                g.openat(AT_FDCWD, &via(fd, "x"), O_CREAT | O_WRONLY, 0o644),
                -ENOTDIR
            );
            assert_eq!(g.mkdir(&via(fd, "x"), 0o755), -ENOTDIR);
            assert_eq!(
                g.stat(&via(fd, "")).0,
                -ENOTDIR,
                "a trailing slash follows too"
            );
        }
        assert_eq!(g.stat("/proc/self/exe/x").0, -ENOTDIR);
        // A descriptor that is not open, a process that does not exist, a descriptor that is
        // not spelled as /proc spells it.
        assert_eq!(g.stat(&via(99, "x")).0, -ENOENT);
        assert_eq!(
            g.openat(AT_FDCWD, &via(99, "x"), O_CREAT | O_WRONLY, 0o644),
            -ENOENT
        );
        assert_eq!(g.stat(&format!("/proc/9999/fd/{d}/x")).0, -ENOENT);
        assert_eq!(g.stat(&format!("/proc/self/fd/0{d}/x")).0, -ENOENT);
        // O_NOFOLLOW refuses the link as the last component; a trailing slash follows it.
        let link = format!("/proc/self/fd/{d}");
        assert_eq!(g.open(&link, O_RDONLY | O_DIRECTORY | O_NOFOLLOW), -ELOOP);
        assert!(g.open(&link, O_RDONLY | O_DIRECTORY) >= 0);
        assert!(g.open(&via(d, ""), O_RDONLY | O_DIRECTORY | O_NOFOLLOW) >= 0);
        // openat2's RESOLVE_NO_MAGICLINKS refuses it in the middle too.
        touch(g, "/tmp/d/a");
        let how = g.put(&[O_RDONLY, 0, 0x02].map(u64::to_le_bytes).concat());
        let p = g.cstr(&via(d, "a"));
        assert_eq!(
            g.syscall(Sysno::openat2, &[AT_FDCWD as u64, p, how, 24]),
            -ELOOP
        );
        let p = g.cstr("/tmp/d/a");
        assert!(g.syscall(Sysno::openat2, &[AT_FDCWD as u64, p, how, 24]) >= 0);
    });
}

#[test]
fn the_link_follows_the_open_directory_not_its_path() {
    run(|g| {
        let d = pinned(g);
        assert_eq!(g.rename("/tmp/d", "/tmp/e"), 0);
        assert_eq!(g.mkdir("/tmp/d", 0o755), 0);
        touch(g, &via(d, "x"));
        assert_eq!(names(g, "/tmp/e"), ["x"]);
        assert_eq!(names(g, "/tmp/d"), Vec::<String>::new());
        // Removed while held: nothing can be made in it, and its `..` is where it was.
        assert_eq!(g.unlinkat(AT_FDCWD, "/tmp/e/x", 0), 0);
        assert_eq!(g.unlinkat(AT_FDCWD, "/tmp/e", AT_REMOVEDIR), 0);
        assert_eq!(
            g.openat(AT_FDCWD, &via(d, "y"), O_CREAT | O_WRONLY, 0o644),
            -ENOENT
        );
        assert_eq!(g.mkdir(&via(d, "y"), 0o755), -ENOENT);
        assert_eq!(g.stat(&via(d, "y")).0, -ENOENT);
        let (r, st) = g.stat(&via(d, "."));
        assert_eq!((r, st.kind(), st.nlink), (0, S_IFDIR, 0));
        assert_eq!(g.stat(&via(d, "..")).1.ino, g.stat("/tmp").1.ino);
    });
}

#[test]
fn cwd_and_root_are_followed_too() {
    run(|g| {
        let d = pinned(g);
        assert_eq!(g.chdir("/data"), 0);
        assert_eq!(g.stat("/proc/self/cwd/big"), g.stat("/data/big"));
        touch(g, "/proc/self/cwd/new");
        assert_eq!(g.stat("/data/new").0, 0);
        let f = g.open("/proc/self/root/etc/hostname", O_RDONLY);
        assert_eq!(g.read_vec(f, 64), b"testhost\n");
        assert_eq!(
            g.stat("/proc/self/root/../etc/hostname"),
            g.stat("/etc/hostname")
        );
        // Back into /proc from the root, and on through a descriptor.
        touch(g, "/tmp/d/x");
        let back = format!("/proc/self/root/proc/self/fd/{d}/x");
        assert_eq!(g.stat(&back), g.stat("/tmp/d/x"));
    });
}

#[test]
fn a_descriptor_of_a_proc_directory_leads_back_into_proc() {
    run(|g| {
        let proc = g.open("/proc", O_RDONLY | O_DIRECTORY);
        let f = g.open(&via(proc, "self/status"), O_RDONLY);
        assert!(f >= 0, "{f}");
        assert!(g.read_vec(f, 4096).starts_with(b"Name:"));
    });
}

#[test]
fn a_socket_is_bound_and_reached_through_the_link() {
    run(|g| {
        const AF_UNIX: u64 = 1;
        const SOCK_STREAM: u64 = 1;
        let d = pinned(g);
        let addr = |g: &mut Guest| {
            let mut sun = 1u16.to_le_bytes().to_vec();
            sun.extend_from_slice(via(d, "sock").as_bytes());
            sun.push(0);
            (g.put(&sun), sun.len() as u64)
        };
        let s = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        let (a, len) = addr(g);
        assert_eq!(g.syscall(Sysno::bind, &[s as u64, a, len]), 0);
        assert_eq!(g.stat("/tmp/d/sock").1.kind(), S_IFSOCK);
        assert_eq!(g.syscall(Sysno::listen, &[s as u64, 1]), 0);
        let c = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        assert_eq!(g.syscall(Sysno::connect, &[c as u64, a, len]), 0);
    });
}

#[test]
fn a_program_runs_from_behind_the_link() {
    let out = Machine::default().run(|g| {
        let bin = g.open("/bin", O_RDONLY | O_DIRECTORY);
        let r = g.execve(&via(bin, "prog"), &["prog"], |n| {
            assert_eq!(n.readlink("/proc/self/exe"), (9, b"/bin/prog".to_vec()));
            n.exit(7);
        });
        unreachable!("execve returned {r}");
    });
    assert_eq!(out.status, ExitStatus::Code(7));
}

#[test]
fn o_path_follows_the_link_unless_told_not_to() {
    run(|g| {
        // How a C library's `realpath` asks which file a path names.
        let real = |g: &mut Guest, path: &str| {
            let fd = g.open(path, O_PATH | O_CLOEXEC);
            assert!(fd >= 0, "open {path}: {fd}");
            let (ino, name) = (
                g.fstat(fd).1.ino,
                g.readlink(&format!("/proc/self/fd/{fd}")).1,
            );
            g.close(fd);
            (ino, String::from_utf8(name).unwrap())
        };
        let exe = String::from_utf8(g.readlink("/proc/self/exe").1).unwrap();
        let ino = g.stat(&exe).1.ino;
        assert_eq!(real(g, "/proc/self/exe"), (ino, exe));
        let d = pinned(g);
        let ino = g.stat("/tmp/d").1.ino;
        let through = real(g, &format!("/proc/self/fd/{d}"));
        assert_eq!(through, (ino, "/tmp/d".to_owned()));
        assert_eq!(g.open("/proc/self/exe", O_RDONLY | O_NOFOLLOW), -ELOOP);
    });
}

/// A descriptor of a generated file reads back as the file's path through the mount it was
/// opened by, as Linux's `/proc/<pid>/fd/<n>` does: `/proc/kmsg`, a setting, and a process's file
/// named through `self` as that process's (a program handed a descriptor checks it by this).
#[test]
fn a_generated_files_descriptor_names_its_path() {
    run(|g| {
        let pid = g.syscall(Sysno::getpid, &[]);
        for (open, link) in [
            ("/proc/kmsg".to_owned(), "/proc/kmsg".to_owned()),
            (
                "/proc/sys/kernel/dmesg_restrict".to_owned(),
                "/proc/sys/kernel/dmesg_restrict".to_owned(),
            ),
            (
                "/proc/self/status".to_owned(),
                format!("/proc/{pid}/status"),
            ),
        ] {
            let fd = g.open(&open, O_RDONLY);
            assert!(fd >= 0, "{open}: {fd}");
            let (n, target) = g.readlink(&format!("/proc/self/fd/{fd}"));
            assert!(n > 0, "{open}: {n}");
            assert_eq!(String::from_utf8(target).unwrap(), link);
            g.close(fd);
        }
        g.exit(0);
    });
}
