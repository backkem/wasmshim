//! A UDP socket connected to a port of this host that nothing is bound to. `connect` sends
//! nothing, so it succeeds; a datagram there is lost, and the socket's next call, whichever it is,
//! is told once (udp(7), `ECONNREFUSED`). musl's `getaddrinfo` connects such a socket to every
//! address it found, to order them by the source each would have.
//!
//! Every step below was seen on Linux 6.18.

mod support;

use support::*;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCK_DGRAM: u64 = 2;
const MSG_DONTWAIT: u64 = 0x40;
const SOL_SOCKET: u64 = 1;
const SO_ERROR: u64 = 4;
const EPOLLERR: i16 = 8;
const REFUSED: i64 = -111;
const EAGAIN: i64 = -11;

fn run(body: impl FnOnce(&mut Guest) + Send + 'static) {
    let out = Machine::default().run(body);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.shell_code(), 0, "{err}");
}

/// The loopback address of `family` at `port`, as a `struct sockaddr`.
fn loopback(family: u16, port: u16) -> Vec<u8> {
    let mut b = family.to_le_bytes().to_vec();
    b.extend(port.to_be_bytes());
    if family == AF_INET {
        b.extend([127, 0, 0, 1]);
        b.extend([0; 8]);
    } else {
        b.extend([0; 19]);
        b.extend([1, 0, 0, 0, 0]);
    }
    b
}

/// `connect` (or `bind`) of `fd` at the loopback's `port`.
fn at(g: &mut Guest, call: Sysno, fd: u64, family: u16, port: u16) -> i64 {
    let a = loopback(family, port);
    let p = g.put(&a);
    g.syscall(call, &[fd, p, a.len() as u64])
}

fn udp(g: &mut Guest, family: u16) -> u64 {
    let fd = g.syscall(Sysno::socket, &[u64::from(family), SOCK_DGRAM, 0]);
    u64::try_from(fd).unwrap()
}

fn send(g: &mut Guest, fd: u64, data: &[u8]) -> i64 {
    g.write_all(fd as i64, data)
}

fn recv(g: &mut Guest, fd: u64) -> i64 {
    let buf = g.alloc(16);
    g.syscall(Sysno::recvfrom, &[fd, buf, 16, MSG_DONTWAIT, 0, 0])
}

/// `getsockname` or `getpeername`.
fn name(g: &mut Guest, call: Sysno, fd: u64) -> Result<Vec<u8>, i64> {
    let a = g.alloc(28);
    let len = g.put(&28u32.to_le_bytes());
    match g.syscall(call, &[fd, a, len]) {
        0 => {
            let n = u32::from_le_bytes(g.bytes(len, 4).try_into().unwrap());
            Ok(g.bytes(a, n as usize))
        }
        e => Err(e),
    }
}

fn so_error(g: &mut Guest, fd: u64) -> u32 {
    let v = g.alloc(4);
    let len = g.put(&4u32.to_le_bytes());
    assert_eq!(
        g.syscall(Sysno::getsockopt, &[fd, SOL_SOCKET, SO_ERROR, v, len]),
        0
    );
    u32::from_le_bytes(g.bytes(v, 4).try_into().unwrap())
}

/// Connected, named and told: what `getaddrinfo` asks for, then what a sender learns.
#[test]
fn a_connect_to_nobody_succeeds_and_a_later_call_is_refused() {
    run(|g| {
        for family in [AF_INET, AF_INET6] {
            let fd = udp(g, family);
            assert_eq!(at(g, Sysno::connect, fd, family, 65_535), 0);
            let own = name(g, Sysno::getsockname, fd).unwrap();
            assert_eq!(own[4..], loopback(family, 0)[4..], "its own address");
            assert_eq!(
                name(g, Sysno::getpeername, fd),
                Ok(loopback(family, 65_535))
            );

            assert_eq!(recv(g, fd), EAGAIN, "nothing was sent yet");
            assert_eq!(send(g, fd, b"1"), 1);
            assert_eq!(send(g, fd, b"2"), REFUSED, "told of the first, not sent");
            assert_eq!(send(g, fd, b"3"), 1);
            assert_eq!(recv(g, fd), REFUSED);
            assert_eq!(recv(g, fd), EAGAIN, "told once");
            assert_eq!(send(g, fd, b"4"), 1);
            assert_eq!(so_error(g, fd), 111);
            assert_eq!(so_error(g, fd), 0);
        }
    });
}

/// It is connected to an address, not to a socket: whoever binds the port hears it, and is
/// missed once gone. What arrived before is still there after the refusal.
#[test]
fn whoever_binds_the_port_later_is_heard() {
    run(|g| {
        let fd = udp(g, AF_INET);
        assert_eq!(at(g, Sysno::connect, fd, AF_INET, 9_000), 0);
        let own = name(g, Sysno::getsockname, fd).unwrap();
        for _ in 0..2 {
            let server = udp(g, AF_INET);
            assert_eq!(at(g, Sysno::bind, server, AF_INET, 9_000), 0);
            assert_eq!(send(g, fd, b"in"), 2);
            assert_eq!(recv(g, server), 2);
            let (to, data) = (g.put(&own), g.put(b"out"));
            assert_eq!(
                g.syscall(Sysno::sendto, &[server, data, 3, 0, to, own.len() as u64]),
                3
            );
            assert_eq!(g.syscall(Sysno::close, &[server]), 0);
            assert_eq!(send(g, fd, b"x"), 1);
            assert_eq!(recv(g, fd), REFUSED);
            assert_eq!(recv(g, fd), 3);
        }
        // An untold refusal outlives another `connect`.
        let other = udp(g, AF_INET);
        assert_eq!(at(g, Sysno::bind, other, AF_INET, 9_001), 0);
        assert_eq!(send(g, fd, b"x"), 1);
        assert_eq!(at(g, Sysno::connect, fd, AF_INET, 9_001), 0);
        assert_eq!(send(g, fd, b"y"), REFUSED);
        assert_eq!(send(g, fd, b"z"), 1);
        assert_eq!(recv(g, other), 1);
    });
}

/// `poll` says there is an error to take.
#[test]
fn a_refusal_is_polled() {
    run(|g| {
        let fd = udp(g, AF_INET);
        assert_eq!(at(g, Sysno::connect, fd, AF_INET, 9_000), 0);
        assert_eq!(send(g, fd, b"x"), 1);
        let mut p = (fd as u32).to_le_bytes().to_vec();
        p.extend([0; 4]);
        let (p, zero) = (g.put(&p), g.put(&[0; 16]));
        assert_eq!(g.syscall(Sysno::ppoll, &[p, 1, zero, 0, 0]), 1);
        let got = g.bytes(p + 6, 2);
        assert_eq!(i16::from_le_bytes([got[0], got[1]]), EPOLLERR);
    });
}
