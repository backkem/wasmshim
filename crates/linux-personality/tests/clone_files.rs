//! A thread made by `clone` without `CLONE_FILES` has a copy of its process's descriptor table,
//! as a new process does: what it closes and opens is its own, and its copies close when it
//! ends. With `CLONE_FILES` it shares the table. `unshare(CLONE_FILES)` and `close_range`'s
//! `CLOSE_RANGE_UNSHARE` give a thread a table of its own the same way.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::clone::*;
use wasmshim_linux_abi::consts::open::{O_CREAT, O_DIRECTORY, O_NONBLOCK, O_RDONLY, O_RDWR};

const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const FD_CLOEXEC: u64 = 1;
const CLOSE_RANGE_UNSHARE: u64 = 2;
/// A thread made with everything shared but the descriptor table.
const NO_FILES: u64 = CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD | CLONE_SYSVSEM;

fn open_now(g: &mut Guest, fd: i64) -> bool {
    g.syscall(Sysno::fcntl, &[fd as u64, F_GETFD]) >= 0
}

/// Lets the threads made run to their end.
fn let_run(g: &mut Guest) {
    assert_eq!(g.nanosleep(1_000_000), 0);
}

#[test]
fn a_thread_without_clone_files_closes_its_own_copy() {
    run(|g| {
        let (r, rd, wr) = g.pipe2(0);
        assert_eq!(r, 0);
        let null = g.open("/dev/null", O_RDONLY);
        assert!(null >= 0, "{null}");
        g.spawn_thread_with(NO_FILES, move |t| {
            // As a crash handler's thread does: every descriptor closed, /dev/null reopened.
            assert_eq!(t.syscall(Sysno::close_range, &[0, u32::MAX as u64, 0]), 0);
            assert!(!open_now(t, rd) && !open_now(t, null));
            assert_eq!(t.open("/dev/null", O_RDONLY), 0);
        });
        let_run(g);
        // The process's table is as it was; the thread's /dev/null was its own.
        assert!(open_now(g, rd) && open_now(g, wr) && open_now(g, null));
        // The same thread with CLONE_FILES closes the process's.
        g.spawn_thread_with(NO_FILES | CLONE_FILES, move |t| {
            assert_eq!(t.close(null), 0);
        });
        let_run(g);
        assert!(!open_now(g, null));
    });
}

#[test]
fn a_threads_own_copies_close_when_it_ends() {
    run(|g| {
        let (_, rd, wr) = g.pipe2(0);
        g.spawn_thread_with(NO_FILES, |t| {
            // Holds its copy of the write end a while, then ends.
            assert_eq!(t.nanosleep(1_000_000), 0);
        });
        assert_eq!(g.close(wr), 0);
        // The thread still holds a writer: nothing to read yet, and no end of file.
        let buf = g.alloc(8);
        assert_eq!(g.syscall(Sysno::fcntl, &[rd as u64, 4, 0o4000]), 0);
        assert_eq!(g.read(rd, buf, 8), -EAGAIN);
        let_run(g);
        let_run(g);
        // It ended, and its copy closed with it: the end of the file.
        assert_eq!(g.read(rd, buf, 8), 0);
    });
}

#[test]
fn unshare_and_close_range_give_a_thread_its_own_table() {
    run(|g| {
        let a = g.open("/dev/null", O_RDONLY);
        let b = g.open("/dev/null", O_RDONLY);
        g.spawn_thread(move |t| {
            assert_eq!(t.syscall(Sysno::unshare, &[CLONE_FILES]), 0);
            assert_eq!(t.close(a), 0);
        });
        g.spawn_thread(move |t| {
            assert_eq!(
                t.syscall(
                    Sysno::close_range,
                    &[b as u64, b as u64, CLOSE_RANGE_UNSHARE]
                ),
                0
            );
            assert!(!open_now(t, b));
        });
        let_run(g);
        assert!(open_now(g, a) && open_now(g, b));
        assert_eq!(
            g.syscall(Sysno::close_range, &[0, 10, 8]),
            -EINVAL,
            "a flag close_range does not know"
        );
    });
}

const F_SETLK: u64 = 6;
const F_WRLCK: u16 = 1;

/// `F_SETLK` of a write lock over `[start, start + len)` through `fd`.
fn lock(g: &mut Guest, fd: i64, start: u64, len: u64) -> i64 {
    let mut b = [0u8; 32];
    b[..2].copy_from_slice(&F_WRLCK.to_le_bytes());
    b[8..16].copy_from_slice(&start.to_le_bytes());
    b[16..24].copy_from_slice(&len.to_le_bytes());
    let l = g.put(&b);
    g.syscall(Sysno::fcntl, &[fd as u64, F_SETLK, l])
}

/// POSIX record locks belong to a descriptor table, as a reference arm64 machine (Linux 6.12)
/// keeps them: a thread with a table of its own is another owner, which meets the process's
/// locks and whose own go with its table; its close of a copy leaves the process's, and the
/// process's own close of one takes them.
#[test]
fn a_threads_own_table_holds_its_own_record_locks() {
    run(|g| {
        let fd = g.openat(AT_FDCWD, "/data/locked", O_RDWR | O_CREAT, 0o644);
        assert!(fd >= 0, "{fd}");
        assert_eq!(lock(g, fd, 0, 10), 0);
        g.spawn_thread_with(NO_FILES, move |t| {
            assert_eq!(lock(t, fd, 0, 10), -EAGAIN);
            assert_eq!(lock(t, fd, 100, 10), 0);
            assert_eq!(t.close(fd), 0);
        });
        let_run(g);
        g.spawn_thread_with(NO_FILES, move |t| {
            assert_eq!(lock(t, fd, 0, 10), -EAGAIN, "the process's lock stays");
            assert_eq!(lock(t, fd, 100, 10), 0, "the other thread's went with it");
        });
        let_run(g);
        let dup = g.syscall(Sysno::dup, &[fd as u64]);
        assert_eq!(g.close(dup), 0);
        g.spawn_thread_with(NO_FILES, move |t| {
            assert_eq!(lock(t, fd, 0, 10), 0, "the process's close took its lock");
        });
        let_run(g);
    });
}

/// The process's table closes when the last thread using it ends, though threads with tables
/// of their own run on (a reference arm64 machine, Linux 6.12): a pipe's write end only it held
/// reads as closed.
#[test]
fn the_processs_table_closes_with_its_last_thread() {
    run(|g| {
        let child = g.fork(|g| {
            let (r, rd, wr) = g.pipe2(O_NONBLOCK);
            assert_eq!(r, 0);
            g.spawn_thread_with(NO_FILES, move |t| {
                assert_eq!(t.close(wr), 0);
                // The main thread ends meanwhile.
                assert_eq!(t.nanosleep(2_000_000), 0);
                let buf = t.alloc(8);
                let n = t.read(rd, buf, 8);
                t.syscall(Sysno::exit_group, &[if n == 0 { 0 } else { 7 }]);
            });
            g.syscall(Sysno::exit, &[0]);
        });
        let (r, status) = g.wait4(child, 0);
        assert_eq!(r, child);
        assert_eq!(status, 0, "the write end stayed open");
    });
}

/// An `execve` by a thread with a table of its own: the process's old table goes, closing what
/// only it held, and the thread's becomes the process's.
#[test]
fn an_exec_from_a_thread_with_its_own_table_closes_the_old_one() {
    run(|g| {
        let child = g.fork(|g| {
            let (r, rd, wr) = g.pipe2(O_NONBLOCK);
            assert_eq!(r, 0);
            g.spawn_thread_with(NO_FILES, move |t| {
                assert_eq!(t.close(wr), 0);
                t.execve(PROGRAM, &[PROGRAM], move |g| {
                    let buf = g.alloc(8);
                    let n = g.read(rd, buf, 8);
                    g.exit(if n == 0 { 0 } else { 7 });
                });
            });
            assert_eq!(g.nanosleep(100_000_000), 0);
            unreachable!("the exec ends this thread");
        });
        let (r, status) = g.wait4(child, 0);
        assert_eq!(r, child);
        assert_eq!(status, 0, "the old table's write end stayed open");
    });
}

/// An `execve` by a thread with a table of its own closes its close-on-exec descriptors: a
/// pipe's write end only its table held reads as closed after.
#[test]
fn an_exec_from_a_thread_with_its_own_table_closes_its_cloexec_descriptors() {
    run(|g| {
        let (r, rd, wr) = g.pipe2(O_NONBLOCK);
        assert_eq!(r, 0);
        let child = g.fork(move |g| {
            assert_eq!(g.close(rd), 0);
            g.spawn_thread_with(NO_FILES, move |t| {
                // The main thread closes its copy meanwhile.
                assert_eq!(t.nanosleep(2_000_000), 0);
                assert_eq!(
                    t.syscall(Sysno::fcntl, &[wr as u64, F_SETFD, FD_CLOEXEC]),
                    0
                );
                t.execve(PROGRAM, &[PROGRAM], |g| g.exit(0));
            });
            assert_eq!(g.close(wr), 0);
            assert_eq!(g.nanosleep(100_000_000), 0);
            unreachable!("the exec ends this thread");
        });
        assert_eq!(g.close(wr), 0);
        let (r, status) = g.wait4(child, 0);
        assert_eq!((r, status), (child, 0));
        let buf = g.alloc(8);
        assert_eq!(g.read(rd, buf, 8), 0, "the write end stayed open");
    });
}

/// A thread's own table shared with a process it made (`CLONE_FILES`): the thread's record
/// locks stay while that process holds the table, and go with the table when it ends.
#[test]
fn an_own_tables_locks_go_with_its_last_holder() {
    run(|g| {
        let fd = g.openat(AT_FDCWD, "/data/held", O_RDWR | O_CREAT, 0o644);
        assert!(fd >= 0, "{fd}");
        g.spawn_thread_with(NO_FILES, move |t| {
            assert_eq!(lock(t, fd, 0, 10), 0);
            let c = t.clone_with(CLONE_FILES, |c| {
                assert_eq!(c.nanosleep(4_000_000), 0);
                c.exit(0);
            });
            assert!(c > 0, "{c}");
        });
        // The thread has ended; the process it made holds its table.
        assert_eq!(g.nanosleep(2_000_000), 0);
        assert_eq!(lock(g, fd, 0, 10), -EAGAIN, "the shared table's lock stays");
        let (r, _) = g.wait4(-1, 0);
        assert!(r > 0, "{r}");
        assert_eq!(
            lock(g, fd, 0, 10),
            0,
            "the table went, and its lock with it"
        );
    });
}

/// `/proc/<pid>/task/<tid>/fd` shows the table that thread uses, `/proc/<pid>/fd` the first
/// thread's.
#[test]
fn proc_shows_a_threads_own_table() {
    run(|g| {
        let opened = g.open("/dev/null", O_RDONLY);
        assert!(opened >= 0, "{opened}");
        // A number the directory opened below cannot take.
        let null: i64 = 40;
        assert_eq!(
            g.syscall(Sysno::dup3, &[opened as u64, null as u64, 0]),
            null
        );
        let pid = g.syscall(Sysno::getpid, &[]);
        g.spawn_thread_with(NO_FILES, move |t| {
            assert_eq!(t.close(null), 0);
            let tid = t.syscall(Sysno::gettid, &[]);
            let names = |t: &mut Guest, path: String| {
                let d = t.open(&path, O_RDONLY | O_DIRECTORY);
                assert!(d >= 0, "{path}: {d}");
                let names: Vec<String> = t.list_dir(d).into_iter().map(|(n, _)| n).collect();
                t.close(d);
                names
            };
            let own = names(t, format!("/proc/{pid}/task/{tid}/fd"));
            assert!(!own.contains(&null.to_string()), "{own:?}");
            let first = names(t, format!("/proc/{pid}/fd"));
            assert!(first.contains(&null.to_string()), "{first:?}");
        });
        let_run(g);
    });
}
