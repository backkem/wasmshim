//! Input typed at virtual times (`Kernel::type_at`), as a program sees it on standard input:
//! a blocking read waits for the next bytes (the time moves on to their instant), a
//! nonblocking one says `EAGAIN` while more is to come, `poll` and `epoll` say readable when
//! there are bytes and hang-up after the last, and every read after the last is end of file.

mod support;

use support::*;
use wasmshim_linux_abi::consts::clock::CLOCK_MONOTONIC;

const MS: u64 = 1_000_000;
const EAGAIN: i64 = -11;
const F_SETFL: u64 = 4;
const O_NONBLOCK: u64 = 0o4000;
const POLLIN: u16 = 0x1;
const POLLHUP: u16 = 0x10;
const EPOLLIN: u32 = 0x1;
const EPOLLHUP: u32 = 0x10;

/// A machine with `hello\n` typed at 10 ms and `world\n` at 30 ms after it starts.
fn typed() -> Machine {
    Machine {
        setup: Some(Box::new(|k| {
            k.type_at(START_NS + 10 * MS, b"hello\n".to_vec());
            k.type_at(START_NS + 30 * MS, b"world\n".to_vec());
        })),
        ..Machine::default()
    }
}

fn poll_in(g: &mut Guest, timeout_ns: Option<u64>) -> (i64, u16) {
    let raw: Vec<u8> = [0i32.to_le_bytes(), [POLLIN as u8, 0, 0, 0]].concat();
    let p = g.put(&raw);
    let tmo = match timeout_ns {
        Some(ns) => g.put(&timespec(ns)),
        None => 0,
    };
    let r = g.syscall(Sysno::ppoll, &[p, 1, tmo, 0, 8]);
    let rev = u16::from_le_bytes(g.bytes(p + 6, 2).try_into().expect("two bytes"));
    (r, rev)
}

/// A blocking read waits for what is typed: the clock reads at least the instant it was typed,
/// a read takes what one instant typed, and after the last bytes a read is end of file.
#[test]
fn a_blocking_read_waits_for_each_instants_bytes_then_reads_end_of_file() {
    typed().run(|g| {
        assert_eq!(g.read_vec(0, 64), b"hello\n");
        assert!(g.clock_ns(CLOCK_MONOTONIC) >= START_NS + 10 * MS);
        assert_eq!(g.read_vec(0, 3), b"wor");
        assert_eq!(g.read_vec(0, 64), b"ld\n");
        assert!(g.clock_ns(CLOCK_MONOTONIC) >= START_NS + 30 * MS);
        assert_eq!(g.read_vec(0, 64), b"");
        assert_eq!(g.read_vec(0, 64), b"");
    });
}

/// A nonblocking read says `EAGAIN` before the first bytes; `poll` times out before them, says
/// readable once they are typed, and says hung up as well once the last bytes are typed and read.
#[test]
fn a_nonblocking_read_and_poll_follow_what_is_typed() {
    typed().run(|g| {
        assert_eq!(g.syscall(Sysno::fcntl, &[0, F_SETFL, O_NONBLOCK]), 0);
        let buf = g.alloc(64);
        assert_eq!(g.read(0, buf, 64), EAGAIN);
        assert_eq!(poll_in(g, Some(5 * MS)), (0, 0));
        assert_eq!(poll_in(g, None), (1, POLLIN));
        assert!(g.clock_ns(CLOCK_MONOTONIC) >= START_NS + 10 * MS);
        assert_eq!(g.read(0, buf, 64), 6);
        assert_eq!(g.read(0, buf, 64), EAGAIN);
        assert_eq!(g.nanosleep(30 * MS), 0);
        assert_eq!(poll_in(g, Some(0)), (1, POLLIN));
        assert_eq!(g.read(0, buf, 64), 6);
        assert_eq!(g.bytes(buf, 6usize), b"world\n");
        assert_eq!(poll_in(g, Some(0)), (1, POLLIN | POLLHUP));
        assert_eq!(g.read(0, buf, 64), 0);
    });
}

/// `epoll` waits for what is typed as `poll` does: nothing before the first bytes, readable
/// once typed, and hang-up once the last is typed and read.
#[test]
fn epoll_waits_for_what_is_typed() {
    typed().run(|g| {
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        assert!(ep >= 0, "{ep}");
        let mut raw = EPOLLIN.to_le_bytes().to_vec();
        raw.resize(16, 0);
        let ev = g.put(&raw);
        assert_eq!(g.syscall(Sysno::epoll_ctl, &[ep as u64, 1, 0, ev]), 0);
        let out = g.alloc(16 * 4);
        let wait = |g: &mut Guest, ms: i64| {
            let n = g.syscall(Sysno::epoll_pwait, &[ep as u64, out, 4, ms as u64, 0, 8]);
            let events = u32::from_le_bytes(g.bytes(out, 4).try_into().expect("four bytes"));
            (n, if n > 0 { events } else { 0 })
        };
        assert_eq!(wait(g, 5), (0, 0));
        assert_eq!(wait(g, -1), (1, EPOLLIN));
        assert_eq!(g.read_vec(0, 64), b"hello\n");
        assert_eq!(wait(g, -1), (1, EPOLLIN));
        assert_eq!(g.read_vec(0, 64), b"world\n");
        assert_eq!(wait(g, 0), (1, EPOLLIN | EPOLLHUP));
    });
}
