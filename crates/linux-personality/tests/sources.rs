//! The address a socket is heard from on this host. One bound to the unspecified address names
//! none, so Linux chooses it by the route: the source the destination's `local` route prefers
//! (ip-route(8), `src`; Linux 6.12's own such routes are in `rtnetlink/linux-6.12.txt`), for IPv6
//! the destination itself (RFC 6724, section 5, rule 1). A datagram carries it, and `connect`
//! gives it to the socket as its name.
//!
//! Every row below was seen on Linux 6.18, in a network namespace of its own with the addresses
//! of [`machine`].

mod support;

use std::net::{IpAddr, SocketAddr};

use support::*;
use wasmshim_linux::{Config, NetInterface};

const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const MSG_DONTWAIT: u64 = 0x40;

/// (the receiver's family, the destination, the source it hears). The sender's family is the
/// destination's.
const SEEN: [(u16, &str, &str); 12] = [
    (AF_INET, "127.0.0.1", "127.0.0.1"),
    // All of 127.0.0.0/8 is one route, from 127.0.0.1.
    (AF_INET, "127.0.0.53", "127.0.0.1"),
    (AF_INET, "0.0.0.0", "127.0.0.1"),
    (AF_INET, "10.0.0.2", "10.0.0.2"),
    // A later address of the same subnet is secondary to the first.
    (AF_INET, "10.0.0.3", "10.0.0.2"),
    (AF_INET6, "127.0.0.1", "::ffff:127.0.0.1"),
    (AF_INET6, "::1", "::1"),
    (AF_INET6, "::", "::1"),
    (AF_INET6, "2001:db8::2", "2001:db8::2"),
    (AF_INET6, "::ffff:127.0.0.1", "::ffff:127.0.0.1"),
    (AF_INET6, "::ffff:10.0.0.2", "::ffff:10.0.0.2"),
    (AF_INET, "::ffff:127.0.0.1", "127.0.0.1"),
];

/// A machine with one interface besides `lo`.
fn machine() -> Machine {
    let eth0 = NetInterface::parse(
        "eth0,mac=02:00:00:00:05:01,addr=10.0.0.2/24,addr=10.0.0.3/24,addr=2001:db8::2/64",
    )
    .unwrap();
    let base = Machine::default();
    Machine {
        config: Config {
            interfaces: vec![eth0],
            ..base.config
        },
        ..base
    }
}

fn run(body: impl FnOnce(&mut Guest) + Send + 'static) {
    let out = machine().run(body);
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    assert_eq!(out.status.shell_code(), 0, "{err}");
}

/// A `struct sockaddr_in` or `sockaddr_in6`, and its length.
fn sockaddr(g: &mut Guest, a: SocketAddr) -> (u64, u64) {
    let mut b = Vec::new();
    match a.ip() {
        IpAddr::V4(ip) => {
            b.extend(AF_INET.to_le_bytes());
            b.extend(a.port().to_be_bytes());
            b.extend(ip.octets());
            b.extend([0; 8]);
        }
        IpAddr::V6(ip) => {
            b.extend(AF_INET6.to_le_bytes());
            b.extend(a.port().to_be_bytes());
            b.extend([0; 4]);
            b.extend(ip.octets());
            b.extend([0; 4]);
        }
    }
    (g.put(&b), b.len() as u64)
}

/// The address a call wrote at `at`.
fn address(g: &mut Guest, at: u64) -> SocketAddr {
    let b = g.bytes(at, 28);
    let port = u16::from_be_bytes([b[2], b[3]]);
    match u16::from_le_bytes([b[0], b[1]]) {
        AF_INET => SocketAddr::new(<[u8; 4]>::try_from(&b[4..8]).unwrap().into(), port),
        AF_INET6 => SocketAddr::new(<[u8; 16]>::try_from(&b[8..24]).unwrap().into(), port),
        f => panic!("family {f}"),
    }
}

fn at(ip: &str, port: u16) -> SocketAddr {
    SocketAddr::new(ip.parse().unwrap(), port)
}

/// A socket bound to the unspecified address of `family` at `port`.
fn wildcard(g: &mut Guest, family: u16, ty: u64, port: u16) -> i64 {
    let fd = g.syscall(Sysno::socket, &[u64::from(family), ty, 0]);
    assert!(fd >= 0, "socket: {fd}");
    let any = if family == AF_INET { "0.0.0.0" } else { "::" };
    let (a, len) = sockaddr(g, at(any, port));
    assert_eq!(g.syscall(Sysno::bind, &[fd as u64, a, len]), 0);
    fd
}

fn connect(g: &mut Guest, fd: i64, to: SocketAddr) -> i64 {
    let (a, len) = sockaddr(g, to);
    g.syscall(Sysno::connect, &[fd as u64, a, len])
}

fn send_to(g: &mut Guest, fd: i64, to: SocketAddr) {
    let (a, len) = sockaddr(g, to);
    let msg = g.put(b"check");
    assert_eq!(g.syscall(Sysno::sendto, &[fd as u64, msg, 5, 0, a, len]), 5);
}

/// Whom the next datagram is from, or the errno.
fn heard(g: &mut Guest, fd: i64) -> Result<SocketAddr, i64> {
    let (buf, from) = (g.alloc(64), g.alloc(28));
    let len = g.put(&28u32.to_le_bytes());
    let n = g.syscall(
        Sysno::recvfrom,
        &[fd as u64, buf, 64, MSG_DONTWAIT, from, len],
    );
    if n < 0 { Err(n) } else { Ok(address(g, from)) }
}

/// `getsockname`.
fn name(g: &mut Guest, fd: i64) -> SocketAddr {
    let a = g.alloc(28);
    let len = g.put(&28u32.to_le_bytes());
    assert_eq!(g.syscall(Sysno::getsockname, &[fd as u64, a, len]), 0);
    address(g, a)
}

fn family_of(dst: &str) -> (u16, &'static str) {
    if dst.contains(':') {
        (AF_INET6, "::")
    } else {
        (AF_INET, "0.0.0.0")
    }
}

/// A datagram is heard from the source Linux chooses for its destination, and the sender keeps
/// its unspecified name: its next one may go elsewhere.
#[test]
fn a_datagram_carries_the_source_of_its_destination() {
    run(|g| {
        for (i, (receiver, dst, source)) in SEEN.into_iter().enumerate() {
            let (q, p) = (20_000 + 2 * i as u16, 20_001 + 2 * i as u16);
            let (family, any) = family_of(dst);
            let rx = wildcard(g, receiver, SOCK_DGRAM, q);
            let tx = wildcard(g, family, SOCK_DGRAM, p);
            send_to(g, tx, at(dst, q));
            assert_eq!(heard(g, rx), Ok(at(source, p)), "{dst}");
            assert_eq!(name(g, tx), at(any, p), "{dst}");
        }
    });
}

/// One socket, two destinations: each datagram has its own source.
#[test]
fn the_source_follows_the_destination() {
    run(|g| {
        let rx = wildcard(g, AF_INET, SOCK_DGRAM, 20_000);
        let tx = wildcard(g, AF_INET, SOCK_DGRAM, 20_001);
        for ip in ["127.0.0.1", "10.0.0.2", "127.0.0.1"] {
            send_to(g, tx, at(ip, 20_000));
            assert_eq!(heard(g, rx), Ok(at(ip, 20_001)));
        }
    });
}

/// `connect` gives the socket that source as its name, whatever it later sends elsewhere, and
/// an answer to that name arrives.
#[test]
fn a_connected_socket_has_the_source_as_its_name() {
    run(|g| {
        for (i, (receiver, dst, source)) in SEEN.into_iter().enumerate() {
            let (q, p) = (20_000 + 2 * i as u16, 20_001 + 2 * i as u16);
            let (family, _) = family_of(dst);
            let rx = wildcard(g, receiver, SOCK_DGRAM, q);
            let tx = wildcard(g, family, SOCK_DGRAM, p);
            assert_eq!(connect(g, tx, at(dst, q)), 0, "{dst}");
            let own = name(g, tx);
            assert_eq!(own.port(), p);
            assert_eq!(own.ip().to_canonical(), at(source, p).ip().to_canonical());
            assert_eq!(own.is_ipv6(), family == AF_INET6);
            assert_eq!(g.write_all(tx, b"check"), 5);
            assert_eq!(heard(g, rx), Ok(at(source, p)), "{dst}");
            send_to(g, rx, at(source, p));
            assert!(heard(g, tx).is_ok(), "the answer to {dst}");
        }
        let rx = wildcard(g, AF_INET, SOCK_DGRAM, 30_000);
        let tx = wildcard(g, AF_INET, SOCK_DGRAM, 30_001);
        assert_eq!(connect(g, tx, at("127.0.0.1", 30_000)), 0);
        send_to(g, tx, at("10.0.0.2", 30_000));
        assert_eq!(heard(g, rx), Ok(at("127.0.0.1", 30_001)));
    });
}

/// A TCP client's name and what its server is told of it, bound to the unspecified address and
/// not bound.
#[test]
fn a_tcp_client_has_the_source_as_its_name() {
    run(|g| {
        for (i, (dst, source)) in [
            ("127.0.0.1", "127.0.0.1"),
            ("127.0.0.53", "127.0.0.1"),
            ("10.0.0.2", "10.0.0.2"),
        ]
        .into_iter()
        .enumerate()
        {
            let (q, p) = (20_000 + 2 * i as u16, 20_001 + 2 * i as u16);
            let listener = wildcard(g, AF_INET, SOCK_STREAM, q);
            assert_eq!(g.syscall(Sysno::listen, &[listener as u64, 2]), 0);
            let bound = wildcard(g, AF_INET, SOCK_STREAM, p);
            let free = g.syscall(Sysno::socket, &[u64::from(AF_INET), SOCK_STREAM, 0]);
            for client in [bound, free] {
                assert_eq!(connect(g, client, at(dst, q)), 0);
                let own = name(g, client);
                assert_eq!(own.ip(), at(source, p).ip(), "{dst}");
                let peer = g.alloc(28);
                let len = g.put(&28u32.to_le_bytes());
                let conn = g.syscall(Sysno::accept4, &[listener as u64, peer, len, 0]);
                assert!(conn >= 0, "accept: {conn}");
                assert_eq!(address(g, peer), own, "{dst}");
            }
            assert_eq!(name(g, bound).port(), p);
        }
    });
}
