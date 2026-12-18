//! Priority-inheriting futexes: `FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI` and
//! `FUTEX_UNLOCK_PI` keep futex(2)'s protocol on the word.

mod support;

use support::*;
use wasmshim_linux_abi::consts::futex::*;
use wasmshim_linux_abi::consts::signal::SIGUSR1;

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const EAGAIN: i64 = -11;
const EDEADLK: i64 = -35;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;
const EPERM: i64 = -1;
const ESRCH: i64 = -3;
const ETIMEDOUT: i64 = -110;

fn lock(g: &mut Guest, word: u64, op: u64, timeout: u64) -> i64 {
    g.syscall(Sysno::futex, &[word, op, 0, timeout, 0, 0])
}

fn unlock(g: &mut Guest, word: u64) -> i64 {
    g.syscall(
        Sysno::futex,
        &[word, FUTEX_UNLOCK_PI | FUTEX_PRIVATE_FLAG, 0, 0, 0, 0],
    )
}

fn gettid(g: &mut Guest) -> u32 {
    g.syscall(Sysno::gettid, &[]) as u32
}

/// A word no one holds is taken in place; its owner may not take it again, others may not give it
/// back; given back with no one waiting it is 0.
#[test]
fn an_unheld_lock_is_taken_and_given_back() {
    run(|g| {
        let me = gettid(g);
        let word = g.put(&0u32.to_le_bytes());
        for op in [FUTEX_LOCK_PI, FUTEX_LOCK_PI2, FUTEX_TRYLOCK_PI] {
            assert_eq!(lock(g, word, op | FUTEX_PRIVATE_FLAG, 0), 0, "{op}");
            assert_eq!(g.u32_at(word), me);
            for again in [FUTEX_LOCK_PI, FUTEX_LOCK_PI2, FUTEX_TRYLOCK_PI] {
                assert_eq!(lock(g, word, again, 0), EDEADLK, "{again}");
            }
            assert_eq!(unlock(g, word), 0);
            assert_eq!(g.u32_at(word), 0);
            assert_eq!(unlock(g, word), EPERM);
        }
        // Another's word is not ours to give back.
        g.write_mem(word, &(me + 1).to_le_bytes());
        assert_eq!(unlock(g, word), EPERM);
        // An owner that is no thread: a try leaves the word; a lock sets the waiters' bit first.
        g.write_mem(word, &0x3fff_0000u32.to_le_bytes());
        assert_eq!(lock(g, word, FUTEX_TRYLOCK_PI, 0), ESRCH);
        assert_eq!(g.u32_at(word), 0x3fff_0000);
        for op in [FUTEX_LOCK_PI, FUTEX_LOCK_PI2] {
            assert_eq!(lock(g, word, op, 0), ESRCH, "{op}");
            assert_eq!(g.u32_at(word), 0x3fff_0000 | FUTEX_WAITERS);
        }
        // A word whose owner died is taken, the death still said, the waiters' bit dropped.
        g.write_mem(word, &(FUTEX_OWNER_DIED | FUTEX_WAITERS).to_le_bytes());
        assert_eq!(lock(g, word, FUTEX_LOCK_PI, 0), 0);
        assert_eq!(g.u32_at(word), me | FUTEX_OWNER_DIED);
        assert_eq!(unlock(g, word), 0);
        assert_eq!(g.u32_at(word), 0);
        // The wall clock is for the waits and `FUTEX_LOCK_PI2` alone.
        for op in [FUTEX_LOCK_PI, FUTEX_TRYLOCK_PI, FUTEX_UNLOCK_PI] {
            assert_eq!(lock(g, word, op | FUTEX_CLOCK_REALTIME, 0), ENOSYS, "{op}");
        }
        // Requeueing to a priority-inheriting futex is not there.
        for op in [FUTEX_WAIT_REQUEUE_PI, FUTEX_CMP_REQUEUE_PI] {
            assert_eq!(lock(g, word, op, 0), ENOSYS, "{op}");
        }
    });
}

/// A held lock: a try is `EAGAIN`; a lock waits, the waiters' bit set; the unlock hands it to the
/// first waiter, then the next, each finding its id in the word.
#[test]
fn an_unlock_hands_the_lock_to_the_first_waiter() {
    run(|g| {
        let me = gettid(g);
        let word = g.put(&0u32.to_le_bytes());
        // Each waiter's result and the word it saw, and the order they got it.
        let out = g.put(&[0u8; 32]);
        assert_eq!(lock(g, word, FUTEX_LOCK_PI, 0), 0);
        let mut tids = Vec::new();
        for i in 0..2u64 {
            tids.push(g.spawn_thread(move |t| {
                let tid = t.syscall(Sysno::gettid, &[]) as u32;
                assert_eq!(lock(t, word, FUTEX_TRYLOCK_PI, 0), EAGAIN);
                let r = lock(t, word, FUTEX_LOCK_PI2 | FUTEX_PRIVATE_FLAG, 0);
                let seen = t.u32_at(word);
                t.write_mem(out + 8 * i, &(r as i32).to_le_bytes());
                t.write_mem(out + 8 * i + 4, &seen.to_le_bytes());
                assert_eq!(seen & FUTEX_TID_MASK, tid);
                t.nanosleep(1_000_000);
                assert_eq!(unlock(t, word), 0);
            }) as u32);
            g.nanosleep(1_000_000);
        }
        assert_eq!(g.u32_at(word), me | FUTEX_WAITERS);
        // A plain wake is refused while they wait (Linux 6.12 seen).
        assert_eq!(
            g.syscall(Sysno::futex, &[word, FUTEX_WAKE, 10, 0, 0, 0]),
            EINVAL
        );
        assert_eq!(unlock(g, word), 0);
        assert_eq!(g.u32_at(word), tids[0] | FUTEX_WAITERS);
        g.nanosleep(100_000_000);
        assert_eq!(g.u32_at(out), 0);
        assert_eq!(g.u32_at(out + 4), tids[0] | FUTEX_WAITERS);
        assert_eq!(g.u32_at(out + 8), 0);
        assert_eq!(g.u32_at(out + 12), tids[1] | FUTEX_WAITERS);
        // The last one gave it back with no one waiting.
        assert_eq!(g.u32_at(word), 0);
    });
}

/// `FUTEX_LOCK_PI`'s timeout is absolute on the wall clock, `FUTEX_LOCK_PI2`'s on the monotonic
/// clock unless `FUTEX_CLOCK_REALTIME`.
#[test]
fn a_lock_times_out_on_its_clock() {
    run(|g| {
        let word = g.put(&0u32.to_le_bytes());
        let holder = g.spawn_thread(move |t| {
            assert_eq!(lock(t, word, FUTEX_LOCK_PI, 0), 0);
            t.nanosleep(100_000_000_000);
        });
        g.nanosleep(1_000_000);
        assert_eq!(g.u32_at(word), holder as u32);
        for (op, clock) in [
            (FUTEX_LOCK_PI, CLOCK_REALTIME),
            (FUTEX_LOCK_PI2, CLOCK_MONOTONIC),
            (FUTEX_LOCK_PI2 | FUTEX_CLOCK_REALTIME, CLOCK_REALTIME),
        ] {
            let start = g.clock_ns(CLOCK_MONOTONIC);
            let at = g.clock_ns(clock) + 1_000_000_000;
            let ts = g.put(&timespec(at));
            assert_eq!(lock(g, word, op, ts), ETIMEDOUT, "{op}");
            let took = g.clock_ns(CLOCK_MONOTONIC) - start;
            assert!(
                (1_000_000_000..1_100_000_000).contains(&took),
                "{op}: {took}"
            );
            // The waiters' bit stays set: the unlock finds no one and leaves 0.
            assert_eq!(g.u32_at(word), holder as u32 | FUTEX_WAITERS);
        }
        // A try ignores its timeout argument.
        assert_eq!(lock(g, word, FUTEX_TRYLOCK_PI, 1), EAGAIN);
    });
}

/// A signal handled while a thread waits for the lock runs the call again: it never ends in
/// `EINTR`.
#[test]
fn a_signal_does_not_end_a_lock() {
    run(|g| {
        let word = g.put(&0u32.to_le_bytes());
        let out = g.put(&[0xffu8; 8]);
        assert_eq!(g.handle(SIGUSR1, 0), 0);
        assert_eq!(lock(g, word, FUTEX_LOCK_PI, 0), 0);
        let pid = g.syscall(Sysno::getpid, &[]) as u64;
        let waiter = g.spawn_thread(move |t| {
            let r = lock(t, word, FUTEX_LOCK_PI, 0);
            t.write_mem(out, &(r as i32).to_le_bytes());
            let sigs = t.signals();
            t.write_mem(out + 4, &(sigs.len() as u32).to_le_bytes());
            assert_eq!(unlock(t, word), 0);
        });
        g.nanosleep(1_000_000);
        assert_eq!(
            g.syscall(Sysno::tgkill, &[pid, waiter as u64, u64::from(SIGUSR1)]),
            0
        );
        g.nanosleep(1_000_000);
        assert_eq!(g.i32_at(out), -1, "still waiting");
        assert_eq!(unlock(g, word), 0);
        g.nanosleep(1_000_000);
        assert_eq!(g.i32_at(out), 0);
        assert_eq!(g.u32_at(out + 4), 1, "the handler ran");
        assert_eq!(g.u32_at(word), 0);
    });
}

/// A thread that ends holding a lock hands it to its first waiter, its death said in the word; with
/// no one waiting, the word names a thread that is gone and a lock is `ESRCH`.
#[test]
fn an_owner_that_ends_hands_the_lock_on() {
    run(|g| {
        let me = gettid(g);
        let word = g.put(&0u32.to_le_bytes());
        g.spawn_thread(move |t| {
            assert_eq!(lock(t, word, FUTEX_LOCK_PI, 0), 0);
            t.nanosleep(1_000_000_000);
        });
        g.nanosleep(1_000_000);
        assert_eq!(lock(g, word, FUTEX_LOCK_PI, 0), 0);
        assert_eq!(g.u32_at(word), me | FUTEX_WAITERS | FUTEX_OWNER_DIED);
        assert_eq!(unlock(g, word), 0);
        let gone = g.spawn_thread(move |t| {
            assert_eq!(lock(t, word, FUTEX_LOCK_PI, 0), 0);
        }) as u32;
        g.nanosleep(1_000_000);
        assert_eq!(g.u32_at(word), gone);
        assert_eq!(lock(g, word, FUTEX_LOCK_PI, 0), ESRCH);
        assert_eq!(g.u32_at(word), gone | FUTEX_WAITERS);
    });
}

/// A process-shared lock: the child waits for its parent's lock in memory they share and gets it
/// when the parent gives it back.
#[test]
fn a_shared_lock_crosses_processes() {
    run(|g| {
        let me = gettid(g);
        let mem = g.mmap(0, 4096, 3, 0x21, -1, 0) as u64;
        assert_eq!(lock(g, mem, FUTEX_LOCK_PI, 0), 0);
        let child = g.fork(move |c| {
            let tid = c.syscall(Sysno::gettid, &[]) as u32;
            assert_eq!(lock(c, mem, FUTEX_LOCK_PI, 0), 0);
            assert_eq!(c.u32_at(mem), tid | FUTEX_WAITERS);
            assert_eq!(unlock(c, mem), 0);
        });
        g.nanosleep(1_000_000);
        assert_eq!(g.u32_at(mem), me | FUTEX_WAITERS);
        assert_eq!(unlock(g, mem), 0);
        assert_eq!(g.u32_at(mem), child as u32 | FUTEX_WAITERS);
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(g.u32_at(mem), 0);
    });
}
