//! Closing a local datagram socket (`net/unix/af_unix.c`, `unix_release_sock` and
//! `unix_dgram_poll`): unlike a stream's, it shuts nothing of the socket it sent to.
//!
//! * A socket bound at a path hears from many senders. One that connected, sent and closed
//!   leaves it as it was: its datagrams are read, then a read finds nothing (`EAGAIN`, never an
//!   end of file), `poll` says neither readable nor hung up, and the next sender is heard.
//! * Of a pair, the end left behind reads what is queued, then nothing; its next send is
//!   `ECONNREFUSED`.
//! * A sender whose receiver closed is told so once, `ECONNREFUSED`; from then on, as before it
//!   connected, it is `ENOTCONN`.

mod support;

use support::*;
use wasmshim_linux_abi::consts::open::O_NONBLOCK;

const AF_UNIX: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const MSG_DONTWAIT: u64 = 0x40;
const POLLIN: u16 = 0x1;
const POLLHUP: u16 = 0x10;
const ECONNREFUSED: i64 = 111;
const ENOTCONN: i64 = 107;

fn socket(g: &mut Guest) -> i64 {
    let fd = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_DGRAM, 0]);
    assert!(fd >= 0, "{fd}");
    fd
}

/// A `struct sockaddr_un` for `path`, and its length.
fn addr(g: &mut Guest, path: &str) -> (u64, u64) {
    let mut a = vec![0u8; 110];
    a[..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
    a[2..2 + path.len()].copy_from_slice(path.as_bytes());
    (g.put(&a), (2 + path.len() + 1) as u64)
}

fn recv(g: &mut Guest, fd: i64) -> Result<Vec<u8>, i64> {
    let buf = g.alloc(64);
    let n = g.syscall(Sysno::recvfrom, &[fd as u64, buf, 64, MSG_DONTWAIT, 0, 0]);
    if n < 0 {
        Err(n)
    } else {
        Ok(g.bytes(buf, n as usize))
    }
}

/// What `poll` says of `fd` at once.
fn revents(g: &mut Guest, fd: i64) -> u16 {
    let mut p = [0u8; 8];
    p[..4].copy_from_slice(&(fd as i32).to_le_bytes());
    p[4..6].copy_from_slice(&(POLLIN | POLLHUP).to_le_bytes());
    let pfd = g.put(&p);
    let zero = g.put(&[0u8; 16]);
    let n = g.syscall(Sysno::ppoll, &[pfd, 1, zero, 0, 8]);
    assert!(n >= 0, "{n}");
    u16::from_le_bytes(g.bytes(pfd + 6, 2usize).try_into().unwrap())
}

#[test]
fn a_sender_that_closes_leaves_the_bound_socket_as_it_was() {
    run(|g| {
        let rx = socket(g);
        let (a, len) = addr(g, "/tmp/log");
        assert_eq!(g.syscall(Sysno::bind, &[rx as u64, a, len]), 0);

        let tx = socket(g);
        assert_eq!(g.syscall(Sysno::connect, &[tx as u64, a, len]), 0);
        assert_eq!(g.write_all(tx, b"first"), 5);
        g.close(tx);

        assert_eq!(revents(g, rx), POLLIN, "the datagram, and no hang-up");
        assert_eq!(recv(g, rx), Ok(b"first".to_vec()));
        assert_eq!(recv(g, rx), Err(-EAGAIN), "nothing, not an end of file");
        assert_eq!(revents(g, rx), 0, "neither readable nor hung up");

        let tx = socket(g);
        assert_eq!(g.syscall(Sysno::connect, &[tx as u64, a, len]), 0);
        assert_eq!(g.write_all(tx, b"second"), 6);
        assert_eq!(
            recv(g, rx),
            Ok(b"second".to_vec()),
            "the next sender is heard"
        );
    });
}

#[test]
fn the_end_of_a_pair_left_behind_reads_nothing_and_cannot_send() {
    run(|g| {
        let sv = g.alloc(8);
        let ty = SOCK_DGRAM | O_NONBLOCK;
        assert_eq!(g.syscall(Sysno::socketpair, &[AF_UNIX, ty, 0, sv]), 0);
        let (a, b) = (i64::from(g.i32_at(sv)), i64::from(g.i32_at(sv + 4)));
        assert_eq!(g.write_all(a, b"queued"), 6);
        g.close(a);

        assert_eq!(recv(g, b), Ok(b"queued".to_vec()));
        assert_eq!(recv(g, b), Err(-EAGAIN));
        assert_eq!(revents(g, b), 0);
        let buf = g.put(b"x");
        let n = g.syscall(Sysno::sendto, &[b as u64, buf, 1, 0, 0, 0]);
        assert_eq!(n, -ECONNREFUSED);
    });
}

#[test]
fn a_sender_learns_that_its_receiver_closed() {
    run(|g| {
        let rx = socket(g);
        let (a, len) = addr(g, "/tmp/log");
        assert_eq!(g.syscall(Sysno::bind, &[rx as u64, a, len]), 0);
        let tx = socket(g);
        assert_eq!(g.write_all(tx, b"x"), -ENOTCONN, "never connected");
        assert_eq!(g.syscall(Sysno::connect, &[tx as u64, a, len]), 0);
        g.close(rx);
        assert_eq!(g.write_all(tx, b"x"), -ECONNREFUSED, "told once");
        assert_eq!(g.write_all(tx, b"x"), -ENOTCONN, "then it has no peer");
    });
}
