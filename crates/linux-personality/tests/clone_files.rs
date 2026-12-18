//! A thread made by `clone` without `CLONE_FILES` has a copy of its process's descriptor table,
//! as a new process does: what it closes and opens is its own, and its copies close when it
//! ends. With `CLONE_FILES` it shares the table. `unshare(CLONE_FILES)` and `close_range`'s
//! `CLOSE_RANGE_UNSHARE` give a thread a table of its own the same way.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::clone::*;
use wasmshim_linux_abi::consts::open::O_RDONLY;

const F_GETFD: u64 = 1;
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
