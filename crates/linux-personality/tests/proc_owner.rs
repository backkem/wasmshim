//! Who owns a process's `/proc/<pid>` entries, their modes, and whether the process is dumpable
//! (`PR_GET_DUMPABLE`), as Linux 6.18 gives them.
//!
//! * The process's directory, `task`, `task/<tid>` and the other directories of mode 0555 belong
//!   to its effective user and group. Every other entry belongs to them while the process is
//!   dumpable, and to root while it is not.
//! * A change of the effective or file system ids makes a process not dumpable, at once; a
//!   change of the real or saved ids alone does not. `PR_SET_DUMPABLE` takes 0 or 1 only.
//! * `execve` makes it dumpable again when the effective ids are the real ones and no permitted
//!   capability was gained, and not dumpable otherwise. `fork` keeps it.
//! * Modes: `fd` 0500, `ns` 0511, `environ` and `auxv` 0400, `comm` and `oom_score_adj` 0644,
//!   the other files 0444, links 0777 but a descriptor's, which has its file's access (0500 read,
//!   0300 write, 0700 both, none for `O_PATH`).

mod support;

use support::*;
use wasmshim_linux_abi::consts::mode::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use wasmshim_linux_abi::consts::open::{O_CREAT, O_PATH, O_RDONLY, O_RDWR, O_WRONLY};

const PR_GET_DUMPABLE: u64 = 3;
const PR_SET_DUMPABLE: u64 = 4;
const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
const EINVAL: i64 = 22;
const KEEP: u64 = u32::MAX as u64;

fn prctl(g: &mut Guest, option: u64, arg: u64) -> i64 {
    g.syscall(Sysno::prctl, &[option, arg, 0, 0, 0])
}

fn dumpable(g: &mut Guest) -> i64 {
    prctl(g, PR_GET_DUMPABLE, 0)
}

/// The mode (type and permission bits) and owner of `path`, not following a last link.
fn entry(g: &mut Guest, path: &str) -> (u32, u32, u32) {
    let (r, st) = g.stat_at(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW);
    assert_eq!(r, 0, "{path}");
    (st.mode, st.uid, st.gid)
}

/// The owner of `path`.
fn owner(g: &mut Guest, path: &str) -> (u32, u32) {
    let (_, uid, gid) = entry(g, path);
    (uid, gid)
}

fn ids(g: &mut Guest, uid: u64, gid: u64) {
    assert_eq!(g.syscall(Sysno::setresgid, &[gid, gid, gid]), 0);
    assert_eq!(g.syscall(Sysno::setresuid, &[uid, uid, uid]), 0);
}

fn in_child(g: &mut Guest, body: impl FnOnce(&mut Guest) + Send + 'static) {
    let child = g.fork(body);
    assert_eq!(g.wait4(child, 0), (child, 0), "the child failed");
}

#[test]
fn a_process_directory_has_linux_s_modes() {
    run(|g| {
        for (path, mode) in [
            ("/proc/self/", S_IFDIR | 0o555),
            ("/proc/self/task", S_IFDIR | 0o555),
            ("/proc/self/fd", S_IFDIR | 0o500),
            ("/proc/self/ns", S_IFDIR | 0o511),
            ("/proc/self/status", S_IFREG | 0o444),
            ("/proc/self/maps", S_IFREG | 0o444),
            ("/proc/self/cmdline", S_IFREG | 0o444),
            ("/proc/self/environ", S_IFREG | 0o400),
            ("/proc/self/auxv", S_IFREG | 0o400),
            ("/proc/self/comm", S_IFREG | 0o644),
            ("/proc/self/oom_score_adj", S_IFREG | 0o644),
            ("/proc/self/cwd", S_IFLNK | 0o777),
            ("/proc/self/exe", S_IFLNK | 0o777),
            ("/proc/self/ns/mnt", S_IFLNK | 0o777),
        ] {
            assert_eq!(entry(g, path), (mode, 0, 0), "{path}");
        }
        let tid = g.syscall(Sysno::gettid, &[]);
        assert_eq!(
            entry(g, &format!("/proc/self/task/{tid}/fd")),
            (S_IFDIR | 0o500, 0, 0)
        );
        for (flags, bits) in [
            (O_RDONLY, 0o500),
            (O_WRONLY, 0o300),
            (O_RDWR, 0o700),
            (O_PATH, 0),
        ] {
            let create = if flags == O_PATH { 0 } else { O_CREAT };
            let fd = g.openat(AT_FDCWD, "/tmp/f", flags | create, 0o644);
            assert!(fd >= 0);
            let (mode, _, _) = entry(g, &format!("/proc/self/fd/{fd}"));
            assert_eq!(mode, S_IFLNK | bits, "flags {flags:o}");
            // The descriptor's own `fstat` is its file's.
            assert_eq!(g.fstat(fd).1.mode & S_IFMT, S_IFREG);
            g.close(fd);
        }
    });
}

/// Another process's entries, looked at by its pid (as `ps` does), are that process's owner's,
/// not the reader's: its directory its effective user's, the rest root's until it is dumpable.
#[test]
fn another_process_s_entries_carry_its_owner() {
    run(|g| {
        let (_, ready_r, ready_w) = g.pipe2(0);
        let (_, go_r, go_w) = g.pipe2(0);
        let child = g.fork(move |g| {
            ids(g, 1036, 1037);
            assert_eq!(g.write_all(ready_w, b"1"), 1);
            assert_eq!(g.read_vec(go_r, 1), b"g");
            assert_eq!(prctl(g, PR_SET_DUMPABLE, 1), 0);
            assert_eq!(g.write_all(ready_w, b"2"), 1);
            assert_eq!(g.read_vec(go_r, 1), b"g");
            g.exit(0);
        });
        let dir = format!("/proc/{child}/");
        let status = format!("/proc/{child}/status");
        let fd = format!("/proc/{child}/fd");
        let task = format!("/proc/{child}/task/{child}");
        assert_eq!(g.read_vec(ready_r, 1), b"1");
        assert_eq!(owner(g, &dir), (1036, 1037));
        assert_eq!(owner(g, &task), (1036, 1037));
        assert_eq!(owner(g, &status), (0, 0));
        assert_eq!(owner(g, &fd), (0, 0));
        assert_eq!(g.write_all(go_w, b"g"), 1);
        assert_eq!(g.read_vec(ready_r, 1), b"2");
        for p in [&dir, &status, &fd] {
            assert_eq!(owner(g, p), (1036, 1037), "{p}");
        }
        assert_eq!(g.write_all(go_w, b"g"), 1);
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// A process that takes other ids is no longer dumpable: its directory is its new effective
/// user's, the rest root's until it says it is dumpable again. An open entry's `fstat` says
/// the same.
#[test]
fn new_ids_leave_a_process_s_entries_to_root_until_it_is_dumpable() {
    run(|g| {
        in_child(g, |g| {
            assert_eq!(dumpable(g), 1);
            ids(g, 1036, 1037);
            assert_eq!(dumpable(g), 0);
            let tid = g.syscall(Sysno::gettid, &[]);
            let task = format!("/proc/self/task/{tid}");
            for p in ["/proc/self/", "/proc/self/task", &task] {
                assert_eq!(owner(g, p), (1036, 1037), "{p}");
            }
            let fd_dir = format!("{task}/fd");
            for p in [
                "/proc/self/status",
                "/proc/self/fd",
                "/proc/self/ns",
                &fd_dir,
            ] {
                assert_eq!(owner(g, p), (0, 0), "{p}");
            }
            let status = g.open("/proc/self/status", O_RDONLY);
            assert_eq!(g.fstat(status).1.uid, 0);
            assert_eq!(prctl(g, PR_SET_DUMPABLE, 1), 0);
            assert_eq!(dumpable(g), 1);
            for p in [
                "/proc/self/status",
                "/proc/self/fd",
                "/proc/self/ns",
                &fd_dir,
            ] {
                assert_eq!(owner(g, p), (1036, 1037), "{p}");
            }
            assert_eq!((g.fstat(status).1.uid, g.fstat(status).1.gid), (1036, 1037));
            g.exit(0);
        });
    });
}

/// The effective ids show at once; the real and saved ids alone leave dumpable as it was; the
/// file system ids clear it.
#[test]
fn which_id_changes_clear_dumpable() {
    run(|g| {
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresuid, &[KEEP, 1036, KEEP]), 0);
            assert_eq!(dumpable(g), 0);
            assert_eq!(owner(g, "/proc/self/"), (1036, 0));
            assert_eq!(owner(g, "/proc/self/status"), (0, 0));
            assert_eq!(prctl(g, PR_SET_DUMPABLE, 1), 0);
            assert_eq!(owner(g, "/proc/self/status"), (1036, 0));
            assert_eq!(g.syscall(Sysno::setresuid, &[KEEP, 0, KEEP]), 0);
            assert_eq!(owner(g, "/proc/self/"), (0, 0));
            assert_eq!(dumpable(g), 0);
            g.exit(0);
        });
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresuid, &[KEEP, KEEP, 1037]), 0);
            assert_eq!(g.syscall(Sysno::setresgid, &[1037, KEEP, KEEP]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[0, 0, 0]), 0);
            assert_eq!(dumpable(g), 1);
            g.syscall(Sysno::setfsuid, &[1037]);
            assert_eq!(dumpable(g), 0);
            assert_eq!(prctl(g, PR_SET_DUMPABLE, 1), 0);
            g.syscall(Sysno::setfsgid, &[1037]);
            assert_eq!(dumpable(g), 0);
            g.exit(0);
        });
    });
}

/// `PR_SET_DUMPABLE` takes 0 and 1; `fork` keeps the value.
#[test]
fn dumpable_is_set_by_the_process_and_kept_by_fork() {
    run(|g| {
        for v in [2, 3] {
            assert_eq!(prctl(g, PR_SET_DUMPABLE, v), -EINVAL);
        }
        assert_eq!(dumpable(g), 1);
        in_child(g, |g| {
            assert_eq!(prctl(g, PR_SET_DUMPABLE, 0), 0);
            in_child(g, |g| {
                assert_eq!(dumpable(g), 0);
                g.exit(0);
            });
            g.exit(0);
        });
    });
}

/// `execve` makes a process dumpable when it runs with its real ids and gained no permitted
/// capability: after `setresuid` yes, a set-user-ID program no, root's capabilities given back
/// no.
#[test]
fn execve_decides_dumpable_again() {
    run(|g| {
        in_child(g, |g| {
            ids(g, 1036, 1036);
            assert_eq!(dumpable(g), 0);
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(dumpable(g), 1);
                assert_eq!(owner(g, "/proc/self/status"), (1036, 1036));
                g.exit(0);
            });
        });
        in_child(g, |g| {
            // Without CAP_NET_ADMIN (12) in the permitted set.
            let hdr = g.put(&[0x22, 0x05, 0x08, 0x20, 0, 0, 0, 0]);
            let full = (1u64 << 41) - 1;
            let set = full & !(1 << 12);
            let mut data = Vec::new();
            for w in [
                set as u32,
                set as u32,
                0,
                (set >> 32) as u32,
                (set >> 32) as u32,
                0,
            ] {
                data.extend_from_slice(&w.to_le_bytes());
            }
            let data = g.put(&data);
            assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
            assert_eq!(dumpable(g), 1);
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(dumpable(g), 0);
                g.exit(0);
            });
        });
        let p = g.cstr(PROGRAM);
        assert_eq!(
            g.syscall(Sysno::fchmodat, &[AT_FDCWD as u64, p, 0o4755, 0]),
            0
        );
        in_child(g, |g| {
            ids(g, 1036, 1036);
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(dumpable(g), 0);
                assert_eq!(owner(g, "/proc/self/"), (0, 1036));
                assert_eq!(owner(g, "/proc/self/status"), (0, 0));
                g.exit(0);
            });
        });
    });
}
