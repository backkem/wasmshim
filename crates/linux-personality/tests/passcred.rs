//! Credentials on local sockets (`SO_PASSCRED`, `SCM_CREDENTIALS`; unix(7)), as Linux 6.18
//! gives them.
//!
//! * A socket that asks receives, with each message, its sender's credentials: the process and
//!   its real user and group, or those the sender claimed. A message sent while neither end
//!   asked and with no claim carries none, and is read with process 0 and the overflow ids.
//! * A sender may claim its own process, or any with `CAP_SYS_ADMIN`; one of its real,
//!   effective and saved user ids, or any with `CAP_SETUID`; likewise for groups and
//!   `CAP_SETGID`: otherwise `EPERM`. A process that does not exist is `ESRCH`; an id of -1 or a
//!   claim of the wrong size `EINVAL`; of two claims, the last counts.
//! * The credentials come first in the control buffer, before descriptions, and are cut short
//!   as `put_cmsg` cuts a control message (`MSG_CTRUNC`). A peek is told them too.
//! * While the receiver asks, a stream read stops where the credentials change.
//! * A socket that asks and has no name gets an abstract one when it connects or sends a
//!   datagram; an accepted socket asks as its listener did when the connection was made.
//! * A stream's end of file is told credentials of zeros.
//! * `SO_PEERCRED` names the peer's process and effective ids as of the connection.

mod support;

use support::*;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;
const SOCK_SEQPACKET: u64 = 5;
const SOL_SOCKET: u64 = 1;
const SO_PASSCRED: u64 = 16;
const SO_PEERCRED: u64 = 17;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
const MSG_PEEK: u64 = 0x2;
const MSG_CTRUNC: u32 = 0x8;
const MSG_DONTWAIT: u64 = 0x40;
const EPERM: i64 = 1;
const ESRCH: i64 = 3;
const EINVAL: i64 = 22;
const EOPNOTSUPP: i64 = 95;

/// (pid, uid, gid).
type Ucred = (u32, u32, u32);

/// What a message sent with no credentials is read with.
const NONE: Ucred = (0, 65534, 65534);

/// What `recvmsg` gave: the bytes, the control messages (level, type, data as far as given),
/// the control length and whether it said `MSG_CTRUNC`.
#[derive(Debug, PartialEq)]
struct Got {
    data: Vec<u8>,
    control: Vec<(u32, u32, Vec<u8>)>,
    controllen: u64,
    ctrunc: bool,
}

impl Got {
    /// The credentials it came with, if any.
    fn creds(&self) -> Option<Ucred> {
        self.control
            .iter()
            .find(|c| (c.0, c.1) == (1, SCM_CREDENTIALS))
            .map(|(_, _, d)| {
                let w = |i: usize| u32::from_le_bytes(d[i..i + 4].try_into().unwrap());
                (w(0), w(4), w(8))
            })
    }
}

fn pair(g: &mut Guest, ty: u64) -> (i64, i64) {
    let sv = g.alloc(8);
    assert_eq!(g.syscall(Sysno::socketpair, &[AF_UNIX, ty, 0, sv]), 0);
    (i64::from(g.i32_at(sv)), i64::from(g.i32_at(sv + 4)))
}

fn passcred(g: &mut Guest, fd: i64, on: bool) {
    let v = g.put(&u32::from(on).to_le_bytes());
    let r = g.syscall(
        Sysno::setsockopt,
        &[fd as u64, SOL_SOCKET, SO_PASSCRED, v, 4],
    );
    assert_eq!(r, 0);
}

fn cmsg(ty: u32, data: &[u8]) -> Vec<u8> {
    let mut c = ((16 + data.len()) as u64).to_le_bytes().to_vec();
    c.extend((SOL_SOCKET as u32).to_le_bytes());
    c.extend(ty.to_le_bytes());
    c.extend(data);
    c.resize(c.len().next_multiple_of(8), 0);
    c
}

fn claim((pid, uid, gid): Ucred) -> Vec<u8> {
    let data = [pid, uid, gid].map(u32::to_le_bytes).concat();
    cmsg(SCM_CREDENTIALS, &data)
}

/// `sendmsg` of `data` with control bytes `ctl`.
fn send(g: &mut Guest, fd: i64, data: &[u8], ctl: &[u8]) -> i64 {
    let buf = g.put(data);
    let iov = g.put(&[buf.to_le_bytes(), (data.len() as u64).to_le_bytes()].concat());
    let (control, len) = if ctl.is_empty() {
        (0, 0)
    } else {
        (g.put(ctl), ctl.len() as u64)
    };
    let mut hdr = Vec::new();
    for v in [0, 0, iov, 1, control, len, 0] {
        hdr.extend(v.to_le_bytes());
    }
    let msg = g.put(&hdr);
    g.syscall(Sysno::sendmsg, &[fd as u64, msg, 0])
}

/// `recvmsg` with a control buffer of `room` bytes, not waiting.
fn recv(g: &mut Guest, fd: i64, flags: u64, room: u64) -> Result<Got, i64> {
    let buf = g.alloc(256);
    let control = g.alloc(256);
    let iov = g.put(&[buf.to_le_bytes(), 256u64.to_le_bytes()].concat());
    let mut hdr = Vec::new();
    for v in [0, 0, iov, 1, control, room, 0] {
        hdr.extend(v.to_le_bytes());
    }
    let msg = g.put(&hdr);
    let n = g.syscall(Sysno::recvmsg, &[fd as u64, msg, flags | MSG_DONTWAIT]);
    if n < 0 {
        return Err(n);
    }
    let controllen = g.u64_at(msg + 40);
    let bytes = g.bytes(control, controllen);
    let mut parts = Vec::new();
    let mut at = 0;
    while at + 16 <= bytes.len() {
        let len = u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()) as usize;
        let level = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
        let ty = u32::from_le_bytes(bytes[at + 12..at + 16].try_into().unwrap());
        parts.push((
            level,
            ty,
            bytes[at + 16..(at + len).min(bytes.len())].to_vec(),
        ));
        at += len.next_multiple_of(8);
    }
    Ok(Got {
        data: g.bytes(buf, n),
        control: parts,
        controllen,
        ctrunc: g.u32_at(msg + 48) & MSG_CTRUNC != 0,
    })
}

/// Runs `body` in a child and checks that it exited with 0.
fn in_child(g: &mut Guest, body: impl FnOnce(&mut Guest) + Send + 'static) {
    let child = g.fork(body);
    assert_eq!(g.wait4(child, 0), (child, 0), "the child failed");
}

fn getpid(g: &mut Guest) -> u32 {
    g.syscall(Sysno::getpid, &[]) as u32
}

/// The socket's name, as `getsockname` gives it.
fn name(g: &mut Guest, fd: i64) -> Vec<u8> {
    let a = g.alloc(112);
    let len = g.put(&112u32.to_le_bytes());
    assert_eq!(g.syscall(Sysno::getsockname, &[fd as u64, a, len]), 0);
    let n = g.u32_at(len) as usize;
    g.bytes(a, n)
}

#[test]
fn a_receiver_that_asks_is_told_its_senders_real_ids() {
    run(|g| {
        for ty in [SOCK_DGRAM, SOCK_SEQPACKET, SOCK_STREAM] {
            in_child(g, move |g| {
                let (a, b) = pair(g, ty);
                assert_eq!(g.syscall(Sysno::setresgid, &[3000, 4000, 5000]), 0);
                assert_eq!(g.syscall(Sysno::setresuid, &[1000, 2000, 0]), 0);
                assert_eq!(send(g, a, b"plain", &[]), 5);
                let got = recv(g, b, 0, 64).unwrap();
                assert_eq!((got.creds(), got.controllen), (None, 0), "it did not ask");
                passcred(g, b, true);
                assert_eq!(send(g, a, b"asked", &[]), 5);
                let got = recv(g, b, 0, 64).unwrap();
                assert_eq!(got.data, b"asked");
                let pid = getpid(g);
                assert_eq!(got.creds(), Some((pid, 1000, 3000)), "type {ty}");
                assert!(!got.ctrunc);
            });
        }
    });
}

#[test]
fn what_a_message_carries_is_decided_when_it_is_sent() {
    run(|g| {
        let (a, b) = pair(g, SOCK_DGRAM);
        let pid = getpid(g);
        assert_eq!(send(g, a, b"none", &[]), 4);
        passcred(g, a, true);
        assert_eq!(send(g, a, b"sender", &[]), 6);
        passcred(g, a, false);
        assert_eq!(send(g, a, b"claimed", &claim((pid, 7, 8))), 7);
        passcred(g, b, true);
        let got = [0; 3].map(|_| recv(g, b, 0, 64).unwrap().creds());
        assert_eq!(got, [Some(NONE), Some((pid, 0, 0)), Some((pid, 7, 8))]);
    });
}

#[test]
fn what_a_sender_may_claim() {
    run(|g| {
        let (a, b) = pair(g, SOCK_DGRAM);
        passcred(g, b, true);
        let pid = getpid(g);
        // With every capability: another process that exists, and any ids.
        assert_eq!(send(g, a, b"x", &claim((1, 42, 43))), 1);
        assert_eq!(recv(g, b, 0, 64).unwrap().creds(), Some((1, 42, 43)));
        assert_eq!(send(g, a, b"x", &claim((999_999, 0, 0))), -ESRCH);
        assert_eq!(send(g, a, b"x", &claim((0, 0, 0))), -ESRCH);
        assert_eq!(send(g, a, b"x", &claim((pid, u32::MAX, 0))), -EINVAL);
        assert_eq!(send(g, a, b"x", &claim((pid, 0, u32::MAX))), -EINVAL);
        let short = cmsg(
            SCM_CREDENTIALS,
            &[pid.to_le_bytes(), 1u32.to_le_bytes()].concat(),
        );
        assert_eq!(send(g, a, b"x", &short), -EINVAL);
        let two = [claim((pid, 1, 1)), claim((pid, 2, 2))].concat();
        assert_eq!(send(g, a, b"x", &two), 1);
        assert_eq!(recv(g, b, 0, 64).unwrap().creds(), Some((pid, 2, 2)));
        assert_eq!(
            recv(g, b, 0, 64),
            Err(-EAGAIN),
            "nothing refused was queued"
        );

        // Without capabilities: its own process and ids only.
        in_child(g, |g| {
            let (a, b) = pair(g, SOCK_DGRAM);
            passcred(g, b, true);
            assert_eq!(g.syscall(Sysno::setresgid, &[3000, 4000, 5000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 2000, 2500]), 0);
            let pid = getpid(g);
            for ok in [(pid, 1000, 3000), (pid, 2000, 4000), (pid, 2500, 5000)] {
                assert_eq!(send(g, a, b"x", &claim(ok)), 1, "{ok:?}");
                assert_eq!(recv(g, b, 0, 64).unwrap().creds(), Some(ok));
            }
            for bad in [
                (1, 1000, 3000),
                (0, 1000, 3000),
                (999_999, 1000, 3000),
                (pid, 0, 3000),
                (pid, 1000, 0),
            ] {
                assert_eq!(send(g, a, b"x", &claim(bad)), -EPERM, "{bad:?}");
            }
            assert_eq!(send(g, a, b"x", &claim((pid, u32::MAX, 3000))), -EINVAL);
        });
    });
}

#[test]
fn credentials_come_first_and_are_cut_short_like_any_control_message() {
    run(|g| {
        let (a, b) = pair(g, SOCK_DGRAM);
        passcred(g, b, true);
        let pid = getpid(g);
        let (_, r, _w) = g.pipe2(0);
        let rights = cmsg(SCM_RIGHTS, &(r as i32).to_le_bytes());
        assert_eq!(
            send(g, a, b"both", &[rights, claim((pid, 5, 6))].concat()),
            4
        );
        let got = recv(g, b, 0, 64).unwrap();
        let kinds: Vec<_> = got.control.iter().map(|c| c.1).collect();
        assert_eq!(kinds, [SCM_CREDENTIALS, SCM_RIGHTS], "credentials first");
        assert_eq!(got.creds(), Some((pid, 5, 6)));

        for (room, controllen, data) in [(8, 0, None), (16, 16, Some(0)), (24, 24, Some(8))] {
            assert_eq!(send(g, a, b"x", &[]), 1);
            let got = recv(g, b, 0, room).unwrap();
            assert!(got.ctrunc, "room {room}");
            assert_eq!(got.controllen, controllen, "room {room}");
            assert_eq!(got.control.first().map(|c| c.2.len()), data, "room {room}");
        }
    });
}

#[test]
fn a_peek_is_told_the_credentials_too() {
    run(|g| {
        for ty in [SOCK_DGRAM, SOCK_STREAM] {
            let (a, b) = pair(g, ty);
            passcred(g, b, true);
            let pid = getpid(g);
            assert_eq!(send(g, a, b"look", &[]), 4);
            assert_eq!(recv(g, b, MSG_PEEK, 64).unwrap().creds(), Some((pid, 0, 0)));
            let got = recv(g, b, 0, 64).unwrap();
            assert_eq!(
                (got.data.as_slice(), got.creds()),
                (&b"look"[..], Some((pid, 0, 0)))
            );
        }
    });
}

#[test]
fn a_stream_read_stops_where_the_credentials_change_while_they_are_asked() {
    run(|g| {
        let (a, b) = pair(g, SOCK_STREAM);
        let pid = getpid(g);
        passcred(g, b, true);
        for (data, c) in [
            (&b"one"[..], (pid, 0, 0)),
            (b"two", (pid, 0, 0)),
            (b"three", (pid, 9, 9)),
        ] {
            assert_eq!(send(g, a, data, &claim(c)), data.len() as i64);
        }
        passcred(g, b, false);
        // Sent while nobody asked: no credentials.
        assert_eq!(send(g, a, b"four", &[]), 4);
        passcred(g, b, true);
        let reads: Vec<_> = (0..3)
            .map(|_| {
                let got = recv(g, b, 0, 64).unwrap();
                let creds = got.creds();
                (got.data, creds)
            })
            .collect();
        assert_eq!(
            reads,
            [
                (b"onetwo".to_vec(), Some((pid, 0, 0))),
                (b"three".to_vec(), Some((pid, 9, 9))),
                (b"four".to_vec(), Some(NONE)),
            ]
        );

        // Not asked: the bytes run together.
        for (data, c) in [(&b"five"[..], (pid, 1, 1)), (b"six", (pid, 2, 2))] {
            assert_eq!(send(g, a, data, &claim(c)), data.len() as i64);
        }
        passcred(g, b, false);
        let got = recv(g, b, 0, 64).unwrap();
        assert_eq!((got.data.as_slice(), got.controllen), (&b"fivesix"[..], 0));
    });
}

#[test]
fn a_socket_that_asks_gets_a_name_when_it_connects_or_sends() {
    run(|g| {
        let is_autobound =
            |n: &[u8]| n.len() == 8 && n[2] == 0 && n[3..].iter().all(|c| c.is_ascii_hexdigit());
        // A datagram socket: asking alone names nothing; its send does.
        let (a, _b) = pair(g, SOCK_DGRAM);
        passcred(g, a, true);
        assert_eq!(name(g, a).len(), 2, "unnamed");
        assert_eq!(send(g, a, b"x", &[]), 1);
        assert!(is_autobound(&name(g, a)), "{:?}", name(g, a));

        // A connect, of a datagram socket and of a stream.
        let srv = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        let addr = |path: &[u8]| {
            let mut a = (AF_UNIX as u16).to_le_bytes().to_vec();
            a.extend(path);
            a
        };
        let sa = addr(b"/tmp/srv\0");
        let (p, plen) = (g.put(&sa), sa.len() as u64);
        assert_eq!(g.syscall(Sysno::bind, &[srv as u64, p, plen]), 0);
        assert_eq!(g.syscall(Sysno::listen, &[srv as u64, 4]), 0);
        let dsrv = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_DGRAM, 0]);
        let da = addr(b"/tmp/dsrv\0");
        let (dp, dplen) = (g.put(&da), da.len() as u64);
        assert_eq!(g.syscall(Sysno::bind, &[dsrv as u64, dp, dplen]), 0);
        for (ty, to, len) in [(SOCK_STREAM, p, plen), (SOCK_DGRAM, dp, dplen)] {
            let c = g.syscall(Sysno::socket, &[AF_UNIX, ty, 0]);
            passcred(g, c, true);
            assert_eq!(g.syscall(Sysno::connect, &[c as u64, to, len]), 0);
            assert!(is_autobound(&name(g, c)), "type {ty}: {:?}", name(g, c));
            let quiet = g.syscall(Sysno::socket, &[AF_UNIX, ty, 0]);
            assert_eq!(g.syscall(Sysno::connect, &[quiet as u64, to, len]), 0);
            assert_eq!(name(g, quiet).len(), 2, "type {ty}: not asked, not named");
        }

        // `bind` with the family alone asks for such a name, two of them different.
        let fam = g.put(&(AF_UNIX as u16).to_le_bytes());
        let (x, y) = (
            g.syscall(Sysno::socket, &[AF_UNIX, SOCK_DGRAM, 0]),
            g.syscall(Sysno::socket, &[AF_UNIX, SOCK_DGRAM, 0]),
        );
        assert_eq!(g.syscall(Sysno::bind, &[x as u64, fam, 2]), 0);
        assert_eq!(g.syscall(Sysno::bind, &[y as u64, fam, 2]), 0);
        let (nx, ny) = (name(g, x), name(g, y));
        assert!(
            is_autobound(&nx) && is_autobound(&ny) && nx != ny,
            "{nx:?} {ny:?}"
        );
    });
}

#[test]
fn an_accepted_socket_asks_as_its_listener_did_at_the_connection() {
    run(|g| {
        let pid = getpid(g);
        let mut sa = (AF_UNIX as u16).to_le_bytes().to_vec();
        sa.extend(b"/tmp/l\0");
        let (p, plen) = (g.put(&sa), sa.len() as u64);
        let l = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        assert_eq!(g.syscall(Sysno::bind, &[l as u64, p, plen]), 0);
        assert_eq!(g.syscall(Sysno::listen, &[l as u64, 4]), 0);
        let opt = |g: &mut Guest, fd: i64| {
            let v = g.alloc(4);
            let len = g.put(&4u32.to_le_bytes());
            let r = g.syscall(
                Sysno::getsockopt,
                &[fd as u64, SOL_SOCKET, SO_PASSCRED, v, len],
            );
            assert_eq!(r, 0);
            g.u32_at(v)
        };

        // Asked after the connection: the accepted socket does not ask.
        let c = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        assert_eq!(g.syscall(Sysno::connect, &[c as u64, p, plen]), 0);
        assert_eq!(send(g, c, b"early", &[]), 5);
        passcred(g, l, true);
        assert_eq!(opt(g, l), 1);
        let s = g.syscall(Sysno::accept4, &[l as u64, 0, 0, 0]);
        assert_eq!(opt(g, s), 0);
        assert_eq!(recv(g, s, 0, 64).unwrap().controllen, 0);

        // Asked at the connection, no longer at the `accept`: it asks, and what was sent
        // before carries the client's credentials.
        let c = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        assert_eq!(g.syscall(Sysno::connect, &[c as u64, p, plen]), 0);
        assert_eq!(send(g, c, b"x", &[]), 1);
        passcred(g, l, false);
        let s = g.syscall(Sysno::accept4, &[l as u64, 0, 0, 0]);
        assert_eq!(opt(g, s), 1);
        assert_eq!(recv(g, s, 0, 64).unwrap().creds(), Some((pid, 0, 0)));
    });
}

#[test]
fn only_local_sockets_take_the_option() {
    run(|g| {
        let s = g.syscall(Sysno::socket, &[AF_INET, SOCK_DGRAM, 0]);
        let v = g.put(&1u32.to_le_bytes());
        let r = g.syscall(
            Sysno::setsockopt,
            &[s as u64, SOL_SOCKET, SO_PASSCRED, v, 4],
        );
        assert_eq!(r, -EOPNOTSUPP);
    });
}

/// `SO_PEERCRED`: the peer's process and effective ids.
fn peercred(g: &mut Guest, fd: i64) -> Ucred {
    let v = g.alloc(12);
    let len = g.put(&12u32.to_le_bytes());
    let r = g.syscall(
        Sysno::getsockopt,
        &[fd as u64, SOL_SOCKET, SO_PEERCRED, v, len],
    );
    assert_eq!(r, 0);
    (g.u32_at(v), g.u32_at(v + 4), g.u32_at(v + 8))
}

/// A `struct sockaddr_un` for `path`, and its length.
fn path_addr(g: &mut Guest, path: &[u8]) -> (u64, u64) {
    let mut a = (AF_UNIX as u16).to_le_bytes().to_vec();
    a.extend(path);
    a.push(0);
    (g.put(&a), a.len() as u64)
}

#[test]
fn the_peers_credentials_are_its_effective_ids_as_of_the_connection() {
    run(|g| {
        const NO_PEER: Ucred = (0, u32::MAX, u32::MAX);
        for ty in [SOCK_STREAM, SOCK_DGRAM] {
            let s = g.syscall(Sysno::socket, &[AF_UNIX, ty, 0]);
            assert_eq!(
                peercred(g, s),
                NO_PEER,
                "an unconnected socket of type {ty}"
            );
        }
        let (rx, rxlen) = path_addr(g, b"/tmp/dgram");
        let d = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_DGRAM, 0]);
        assert_eq!(g.syscall(Sysno::bind, &[d as u64, rx, rxlen]), 0);
        let c = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_DGRAM, 0]);
        assert_eq!(g.syscall(Sysno::connect, &[c as u64, rx, rxlen]), 0);
        assert_eq!(peercred(g, c), NO_PEER, "a connected datagram socket");

        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresgid, &[3000, 4000, 5000]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 2000, 2500]), 0);
            let pid = getpid(g);
            for ty in [SOCK_STREAM, SOCK_DGRAM] {
                let (a, b) = pair(g, ty);
                assert_eq!(
                    (peercred(g, a), peercred(g, b)),
                    ((pid, 2000, 4000), (pid, 2000, 4000))
                );
            }
            let (a, _b) = pair(g, SOCK_STREAM);
            let (l, llen) = path_addr(g, b"/tmp/listener");
            let s = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
            assert_eq!(g.syscall(Sysno::bind, &[s as u64, l, llen]), 0);
            assert_eq!(g.syscall(Sysno::listen, &[s as u64, 4]), 0);
            assert_eq!(peercred(g, s), (pid, 2000, 4000), "a listener's own");

            // Changed after: what was kept stays.
            assert_eq!(g.syscall(Sysno::setresuid, &[u64::MAX, 2500, u64::MAX]), 0);
            assert_eq!(peercred(g, a), (pid, 2000, 4000));
            let c = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
            assert_eq!(g.syscall(Sysno::connect, &[c as u64, l, llen]), 0);
            assert_eq!(
                peercred(g, c),
                (pid, 2000, 4000),
                "the listener's as of listen"
            );
            let srv = g.syscall(Sysno::accept4, &[s as u64, 0, 0, 0]);
            assert_eq!(
                peercred(g, srv),
                (pid, 2500, 4000),
                "the client's as of connect"
            );
        });

        // A peer that has exited and been reaped is still named.
        let (l, llen) = path_addr(g, b"/tmp/gone");
        let s = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
        assert_eq!(g.syscall(Sysno::bind, &[s as u64, l, llen]), 0);
        assert_eq!(g.syscall(Sysno::listen, &[s as u64, 4]), 0);
        let child = g.fork(move |g| {
            let c = g.syscall(Sysno::socket, &[AF_UNIX, SOCK_STREAM, 0]);
            assert_eq!(g.syscall(Sysno::connect, &[c as u64, l, llen]), 0);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        let srv = g.syscall(Sysno::accept4, &[s as u64, 0, 0, 0]);
        assert_eq!(peercred(g, srv), (child as u32, 0, 0));
    });
}

#[test]
fn a_streams_end_of_file_is_told_credentials_of_zeros() {
    run(|g| {
        let pid = getpid(g);
        let (a, b) = pair(g, SOCK_STREAM);
        passcred(g, b, true);
        assert_eq!(send(g, a, b"hi", &[]), 2);
        g.close(a);
        let got = recv(g, b, 0, 64).unwrap();
        assert_eq!(
            (got.data.as_slice(), got.creds()),
            (&b"hi"[..], Some((pid, 0, 0)))
        );
        let got = recv(g, b, 0, 64).unwrap();
        assert_eq!((got.data.len(), got.creds()), (0, Some((0, 0, 0))));
        let (a, b) = pair(g, SOCK_STREAM);
        g.close(a);
        let got = recv(g, b, 0, 64).unwrap();
        assert_eq!(
            (got.data.len(), got.controllen),
            (0, 0),
            "not asked: nothing"
        );
    });
}
