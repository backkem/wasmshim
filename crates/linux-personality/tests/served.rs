//! Addresses of this host a network provider serves (`Network::serves`): a port of the loopback
//! that nobody in the node bound is reached like another host's when the provider stands in for
//! a service there (the node's DNS stub at `127.0.0.53:53`, say), and stays the kernel's
//! otherwise. Each test states what the guest sees.

mod support;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::rc::Rc;

use support::*;
use wasmshim_linux::net::{NetOption, NetRef, NetState, Network, Proto};

const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const MSG_DONTWAIT: u64 = 0x40;

/// The address the provider serves.
const SERVED: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 53), 53);

/// What the provider saw: each datagram it was handed, with its destination.
type Seen = Rc<RefCell<Vec<(Vec<u8>, SocketAddr)>>>;

/// A provider that serves UDP at [`SERVED`] by echoing each datagram back from there, upper-cased,
/// and records every datagram it is handed.
struct Echo {
    seen: Seen,
    changed: BTreeSet<u64>,
    next_port: u16,
}

impl Network for Echo {
    fn bind(&mut self, sock: &NetRef, addr: SocketAddr) -> Result<(), Errno> {
        let port = if addr.port() == 0 {
            self.next_port += 1;
            self.next_port
        } else {
            addr.port()
        };
        sock.borrow_mut().local = Some(SocketAddr::new(addr.ip(), port));
        Ok(())
    }

    fn listen(&mut self, _sock: &NetRef) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }

    fn connect(&mut self, sock: &NetRef, addr: SocketAddr) -> Result<(), Errno> {
        let mut s = sock.borrow_mut();
        if s.proto != Proto::Udp {
            return Err(Errno::ECONNREFUSED);
        }
        s.remote = Some(addr);
        s.state = NetState::Connected;
        // As a host's stack picks a source by route: the loopback for a loopback peer.
        if let Some(local) = s.local.filter(|l| l.ip().is_unspecified())
            && addr.ip().is_loopback()
        {
            s.local = Some(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), local.port()));
        }
        Ok(())
    }

    fn kick(&mut self, sock: &NetRef) {
        let mut s = sock.borrow_mut();
        let remote = s.remote;
        while let Some((data, to)) = s.dgrams_out.pop_front() {
            let Some(to) = to.or(remote) else { continue };
            self.seen.borrow_mut().push((data.clone(), to));
            if to == SocketAddr::V4(SERVED) {
                s.push_datagram(data.to_ascii_uppercase(), to);
                self.changed.insert(s.id);
            }
        }
    }

    fn set_option(&mut self, _sock: &NetRef, _opt: NetOption) -> Result<(), Errno> {
        Ok(())
    }

    fn take_changed(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.changed).into_iter().collect()
    }

    fn serves(&self, addr: SocketAddr, proto: Proto) -> bool {
        proto == Proto::Udp && addr == SocketAddr::V4(SERVED)
    }
}

/// Runs `body` with the [`Echo`] provider attached; answers what the provider saw.
fn with_provider(body: impl FnOnce(&mut Guest) + Send + 'static) -> Vec<(Vec<u8>, SocketAddr)> {
    let seen = Seen::default();
    let out = Machine {
        network: Some(Box::new(Echo {
            seen: seen.clone(),
            changed: BTreeSet::new(),
            next_port: 49_999,
        })),
        ..Machine::default()
    }
    .run(body);
    assert_eq!(
        out.status.shell_code(),
        0,
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    seen.take()
}

/// A `struct sockaddr_in`.
fn sin(g: &mut Guest, a: SocketAddrV4) -> u64 {
    let mut b = [0u8; 16];
    b[0..2].copy_from_slice(&2u16.to_le_bytes());
    b[2..4].copy_from_slice(&a.port().to_be_bytes());
    b[4..8].copy_from_slice(&a.ip().octets());
    g.put(&b)
}

fn udp(g: &mut Guest) -> i64 {
    let fd = g.syscall(Sysno::socket, &[AF_INET, SOCK_DGRAM, 0]);
    assert!(fd >= 0, "socket: {fd}");
    fd
}

/// `recvfrom`: the bytes and the sender, or the errno.
fn recv_from(g: &mut Guest, fd: i64, flags: u64) -> Result<(Vec<u8>, SocketAddrV4), i64> {
    let buf = g.alloc(64);
    let from = g.alloc(16);
    let len = g.put(&16u32.to_le_bytes());
    let n = g.syscall(Sysno::recvfrom, &[fd as u64, buf, 64, flags, from, len]);
    if n < 0 {
        return Err(n);
    }
    let a = g.bytes(from, 16);
    let addr = SocketAddrV4::new(
        Ipv4Addr::new(a[4], a[5], a[6], a[7]),
        u16::from_be_bytes([a[2], a[3]]),
    );
    Ok((g.bytes(buf, n), addr))
}

/// A datagram to a served port goes to the provider, and its answer comes back from that address,
/// as from another host.
#[test]
fn a_served_port_answers_like_another_host() {
    let seen = with_provider(|g| {
        let fd = udp(g);
        let to = sin(g, SERVED);
        let msg = g.put(b"query");
        assert_eq!(g.syscall(Sysno::sendto, &[fd as u64, msg, 5, 0, to, 16]), 5);
        assert_eq!(recv_from(g, fd, 0), Ok((b"QUERY".to_vec(), SERVED)));
    });
    assert_eq!(seen, [(b"query".to_vec(), SocketAddr::V4(SERVED))]);
}

/// A socket bound to the unspecified address has, once connected through the provider, the
/// address the provider sends from.
#[test]
fn a_connected_socket_takes_the_providers_source_as_its_name() {
    with_provider(|g| {
        let fd = udp(g);
        let any = sin(g, SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 40_000));
        assert_eq!(g.syscall(Sysno::bind, &[fd as u64, any, 16]), 0);
        let to = sin(g, SERVED);
        assert_eq!(g.syscall(Sysno::connect, &[fd as u64, to, 16]), 0);
        let (name, len) = (g.alloc(16), g.put(&16u32.to_le_bytes()));
        assert_eq!(g.syscall(Sysno::getsockname, &[fd as u64, name, len]), 0);
        assert_eq!(g.bytes(name + 2, 6), [0x9c, 0x40, 127, 0, 0, 1]);
    });
}

/// `connect` to a served port, then `send` and `recv`: the same, through the default peer.
#[test]
fn a_connected_socket_reaches_it_too() {
    let seen = with_provider(|g| {
        let fd = udp(g);
        let to = sin(g, SERVED);
        assert_eq!(g.syscall(Sysno::connect, &[fd as u64, to, 16]), 0);
        let msg = g.put(b"again");
        assert_eq!(g.syscall(Sysno::sendto, &[fd as u64, msg, 5, 0, 0, 0]), 5);
        assert_eq!(recv_from(g, fd, 0), Ok((b"AGAIN".to_vec(), SERVED)));
    });
    assert_eq!(seen.len(), 1);
}

/// A port of this host nobody serves stays the kernel's, as on Linux: the datagram is lost and
/// the provider never sees it; a TCP connect to a served UDP port is refused.
#[test]
fn what_is_not_served_is_unchanged() {
    let seen = with_provider(|g| {
        let fd = udp(g);
        let other = sin(g, SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 53), 54));
        let msg = g.put(b"lost");
        assert_eq!(
            g.syscall(Sysno::sendto, &[fd as u64, msg, 4, 0, other, 16]),
            4
        );
        assert_eq!(
            recv_from(g, fd, MSG_DONTWAIT),
            Err(-i64::from(Errno::EAGAIN.0))
        );
        let tcp = g.syscall(Sysno::socket, &[AF_INET, SOCK_STREAM, 0]);
        let to = sin(g, SERVED);
        assert_eq!(
            g.syscall(Sysno::connect, &[tcp as u64, to, 16]),
            -i64::from(Errno::ECONNREFUSED.0)
        );
    });
    assert!(seen.is_empty(), "{seen:?}");
}

/// A guest socket bound to the served address and port takes precedence, as a daemon listening
/// there would: the datagram stays in the node.
#[test]
fn a_guest_listener_comes_first() {
    let seen = with_provider(|g| {
        let server = udp(g);
        let at = sin(g, SERVED);
        assert_eq!(g.syscall(Sysno::bind, &[server as u64, at, 16]), 0);
        let fd = udp(g);
        let msg = g.put(b"local");
        assert_eq!(g.syscall(Sysno::sendto, &[fd as u64, msg, 5, 0, at, 16]), 5);
        let (data, _) = recv_from(g, server, 0).expect("the guest's own server receives it");
        assert_eq!(data, b"local");
    });
    assert!(seen.is_empty(), "{seen:?}");
}

/// `write` and `read` on a socket `connect`ed to a served port: the datagram goes where `sendto`
/// sends it, and the answer is read back. Go's resolver does exactly this. Before, `write` took
/// the in-kernel path, which knows only a peer in this node, and failed `EDESTADDRREQ`. On an
/// unconnected socket `write` still fails so, as on Linux (`udp(7)`).
#[test]
fn write_and_read_on_a_connected_socket() {
    let seen = with_provider(|g| {
        let fd = udp(g);
        assert_eq!(g.write_all(fd, b"early"), -i64::from(Errno::EDESTADDRREQ.0));
        let to = sin(g, SERVED);
        assert_eq!(g.syscall(Sysno::connect, &[fd as u64, to, 16]), 0);
        assert_eq!(g.write_all(fd, b"query"), 5);
        assert_eq!(g.read_vec(fd, 64), b"QUERY");
    });
    assert_eq!(seen, [(b"query".to_vec(), SocketAddr::V4(SERVED))]);
}

/// `writev` gathers its buffers into one datagram to the default peer, and `sendmsg` with no
/// address sends to it too.
#[test]
fn writev_and_sendmsg_on_a_connected_socket() {
    let seen = with_provider(|g| {
        let fd = udp(g);
        let to = sin(g, SERVED);
        assert_eq!(g.syscall(Sysno::connect, &[fd as u64, to, 16]), 0);
        let (a, b) = (g.put(b"gath"), g.put(b"ered"));
        let mut iov = Vec::new();
        for (base, len) in [(a, 4u64), (b, 4)] {
            iov.extend_from_slice(&base.to_le_bytes());
            iov.extend_from_slice(&len.to_le_bytes());
        }
        let iov = g.put(&iov);
        assert_eq!(g.syscall(Sysno::writev, &[fd as u64, iov, 2]), 8);
        assert_eq!(g.read_vec(fd, 64), b"GATHERED");
        // struct msghdr: name, namelen (and padding), iov, iovlen, control, controllen, flags.
        let one = g.put(&[a.to_le_bytes(), 4u64.to_le_bytes()].concat());
        let mut msg = [0u8; 56];
        msg[16..24].copy_from_slice(&one.to_le_bytes());
        msg[24..32].copy_from_slice(&1u64.to_le_bytes());
        let msg = g.put(&msg);
        assert_eq!(g.syscall(Sysno::sendmsg, &[fd as u64, msg, 0]), 4);
        assert_eq!(recv_from(g, fd, 0), Ok((b"GATH".to_vec(), SERVED)));
    });
    assert_eq!(
        seen,
        [
            (b"gathered".to_vec(), SocketAddr::V4(SERVED)),
            (b"gath".to_vec(), SocketAddr::V4(SERVED)),
        ]
    );
}

/// A socket `connect`ed to another host is the same: `write` reaches that host.
#[test]
fn write_on_a_socket_connected_to_another_host() {
    let far = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 53);
    let seen = with_provider(move |g| {
        let fd = udp(g);
        let to = sin(g, far);
        assert_eq!(g.syscall(Sysno::connect, &[fd as u64, to, 16]), 0);
        assert_eq!(g.write_all(fd, b"far"), 3);
    });
    assert_eq!(seen, [(b"far".to_vec(), SocketAddr::V4(far))]);
}
