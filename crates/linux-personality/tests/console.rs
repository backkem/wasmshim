//! The console's output: by default every write is handed to the host at once
//! (`Host::stdout`), whatever its size. Bounded (`Kernel::set_console_output_capacity`), it
//! waits in a queue the embedder drains (`Kernel::drain_console`): a writer blocks while the
//! queue is full and a signal ends the wait, virtual time moves on while it does, `poll` says
//! the console is not writable while full, `tcdrain` waits for the queue, stdout and stderr share
//! it in order, and the same run gives the same bytes at the same instants.

mod support;

use support::*;
use wasmshim_linux::ExitStatus;
use wasmshim_linux_abi::consts::clock::CLOCK_MONOTONIC;
use wasmshim_linux_abi::consts::ioctl::TCSBRK;
use wasmshim_linux_abi::consts::open::O_NONBLOCK;
use wasmshim_linux_abi::consts::signal::SIGINT;

const MS: u64 = 1_000_000;
const POLLOUT: u16 = 0x4;
const F_SETFL: u64 = 4;
/// The bounded console's queue, and its drain: 100 bytes a millisecond (100 kB/s).
const CAPACITY: usize = 1000;
const DRAIN: (usize, u64) = (100, MS);

fn console(capacity: Option<usize>, drain: (usize, u64), typed: Vec<(u64, Vec<u8>)>) -> Machine {
    Machine {
        console: Some(Console {
            typed,
            capacity,
            drain,
        }),
        ..Machine::default()
    }
}

/// Writes all of `data` to `fd`, as stdio does: again after each short count. Answers the
/// total, or the first error.
fn write_fully(g: &mut Guest, fd: i64, data: &[u8]) -> i64 {
    let buf = g.put(data);
    let mut done = 0u64;
    while done < data.len() as u64 {
        let r = g.write(fd, buf + done, data.len() as u64 - done);
        if r < 0 {
            return r;
        }
        done += r as u64;
    }
    done as i64
}

fn ppoll_out(g: &mut Guest, fd: i64, timeout: Option<u64>) -> (i64, u16) {
    let raw: Vec<u8> = [(fd as i32).to_le_bytes(), [POLLOUT as u8, 0, 0, 0]].concat();
    let p = g.put(&raw);
    let tmo = match timeout {
        Some(ns) => g.put(&timespec(ns)),
        None => 0,
    };
    let r = g.syscall(Sysno::ppoll, &[p, 1, tmo, 0, 8]);
    let rev = u16::from_le_bytes(g.bytes(p + 6, 2).try_into().expect("two bytes"));
    (r, rev)
}

#[test]
fn an_unbounded_console_takes_any_write_at_once() {
    let out = console(None, DRAIN, Vec::new()).run(|g| {
        let t0 = g.clock_ns(CLOCK_MONOTONIC);
        assert_eq!(g.write_all(1, &vec![b'x'; 1 << 20]), 1 << 20);
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC), t0, "no time passes");
    });
    assert_eq!(out.status, ExitStatus::Code(0));
    assert_eq!(out.stdout.len(), 1 << 20);
    assert!(out.drains.is_empty());
}

#[test]
fn a_bounded_console_keeps_its_drain_and_time_moves_on() {
    let run = || {
        console(Some(CAPACITY), DRAIN, Vec::new()).run(|g| {
            let t0 = g.clock_ns(CLOCK_MONOTONIC);
            // A write takes what fits; the rest waits for the drain, time moving on meanwhile.
            assert_eq!(
                g.write_all(1, &[b'x'; 5000]),
                CAPACITY as i64,
                "a short count"
            );
            assert_eq!(write_fully(g, 1, &[b'y'; 4000]), 4000);
            let waited = g.clock_ns(CLOCK_MONOTONIC) - t0;
            // 5000 bytes, 1000 queued at once: the other 4000 enter as the queue drains, 100 a
            // millisecond.
            assert_eq!(waited, 40 * MS);
        })
    };
    let out = run();
    assert_eq!(out.status, ExitStatus::Code(0));
    let mut want = vec![b'x'; CAPACITY];
    want.extend([b'y'; 4000]);
    assert_eq!(out.stdout, want);
    // Never more than the drain allows: 100 bytes in any millisecond.
    for w in out.drains.windows(2) {
        assert!(w[1].0 - w[0].0 >= MS || w[1].1 == 0, "{w:?}");
    }
    assert!(out.drains.iter().all(|d| d.1 <= DRAIN.0));
    // The same run, the same bytes at the same instants.
    let again = run();
    assert_eq!(again.drains, out.drains);
    assert_eq!(again.stdout, out.stdout);
}

#[test]
fn a_signal_ends_a_blocked_console_write() {
    // The queue drains once a minute; ^C is typed 5 ms in.
    let typed = vec![(START_NS + 5 * MS, vec![0x03])];
    let out = console(Some(CAPACITY), (1, 60_000 * MS), typed).run(|g| {
        assert_eq!(g.handle(SIGINT, 0), 0);
        assert_eq!(g.write_all(1, &[b'x'; CAPACITY]), CAPACITY as i64);
        let t0 = g.clock_ns(CLOCK_MONOTONIC);
        assert_eq!(g.write_all(1, b"more"), -EINTR, "blocked, then interrupted");
        assert_eq!(g.signals(), vec![SIGINT]);
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC) - t0, 5 * MS);
    });
    assert_eq!(out.status, ExitStatus::Code(0));

    // Without a handler, ^C ends the writer (as it ends `yes`).
    let typed = vec![(START_NS + 5 * MS, vec![0x03])];
    let out = console(Some(CAPACITY), (1, 60_000 * MS), typed).run(|g| {
        loop {
            g.write_all(1, &[b'y'; 4096]);
        }
    });
    assert_eq!(out.status, ExitStatus::Signal(SIGINT));
    assert_eq!(out.now, START_NS + 5 * MS);
}

#[test]
fn poll_and_nonblocking_writes_see_a_full_console() {
    let out = console(Some(CAPACITY), DRAIN, Vec::new()).run(|g| {
        assert_eq!(g.syscall(Sysno::fcntl, &[1, F_SETFL, O_NONBLOCK]), 0);
        assert_eq!(ppoll_out(g, 1, Some(0)), (1, POLLOUT), "empty: writable");
        assert_eq!(g.write_all(1, &[b'x'; CAPACITY]), CAPACITY as i64);
        assert_eq!(g.write_all(1, b"x"), -EAGAIN, "full: EAGAIN");
        assert_eq!(ppoll_out(g, 1, Some(0)), (0, 0), "full: not writable");
        let t0 = g.clock_ns(CLOCK_MONOTONIC);
        assert_eq!(ppoll_out(g, 1, None), (1, POLLOUT), "writable once drained");
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC) - t0, MS);
        assert_eq!(
            g.write_all(1, &[b'x'; 200]),
            100,
            "what the drain made room for"
        );
    });
    assert_eq!(out.status, ExitStatus::Code(0));
}

#[test]
fn tcdrain_waits_for_the_console_queue() {
    let out = console(Some(CAPACITY), DRAIN, Vec::new()).run(|g| {
        assert_eq!(g.write_all(1, &[b'x'; CAPACITY]), CAPACITY as i64);
        let t0 = g.clock_ns(CLOCK_MONOTONIC);
        assert_eq!(g.syscall(Sysno::ioctl, &[1, TCSBRK, 1]), 0);
        assert_eq!(
            g.clock_ns(CLOCK_MONOTONIC) - t0,
            10 * MS,
            "ten drains of 100"
        );
        // The queue is empty: a full one's worth fits at once.
        assert_eq!(g.write_all(1, &[b'y'; CAPACITY]), CAPACITY as i64);
    });
    assert_eq!(out.status, ExitStatus::Code(0));
    // Unbounded, there is nothing to wait for.
    let out = console(None, DRAIN, Vec::new()).run(|g| {
        g.write_all(1, b"x");
        let t0 = g.clock_ns(CLOCK_MONOTONIC);
        assert_eq!(g.syscall(Sysno::ioctl, &[1, TCSBRK, 1]), 0);
        assert_eq!(g.clock_ns(CLOCK_MONOTONIC), t0);
    });
    assert_eq!(out.status, ExitStatus::Code(0));
}

#[test]
fn stdout_and_stderr_share_the_console_in_order() {
    for capacity in [None, Some(CAPACITY)] {
        let out = console(capacity, DRAIN, Vec::new()).run(|g| {
            for (fd, s) in [(1, "out1 "), (2, "err1 "), (1, "out2 "), (2, "err2")] {
                assert_eq!(write_fully(g, fd, s.as_bytes()), s.len() as i64);
            }
        });
        assert_eq!(out.status, ExitStatus::Code(0));
        assert_eq!(out.stdout, b"out1 err1 out2 err2", "{capacity:?}");
        assert!(out.stderr.is_empty());
    }
}
