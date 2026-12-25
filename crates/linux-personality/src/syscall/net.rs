//! Socket syscalls.
//!
//! * In-kernel local sockets: AF_UNIX, and AF_INET/AF_INET6 on the loopback (127.0.0.0/8,
//!   `::1`, and the unspecified addresses as "this host"). Both families share one
//!   implementation (`objects::unix`): a connected pair of receive queues, a listener's accept
//!   queue, datagram queues. They differ only in naming: paths and abstract names, or ports with
//!   deterministic ephemeral allocation (from 49152).
//! * Everything else goes to the network provider (`crate::net`): a TCP `connect` to
//!   another host turns the description into a provider connection (`FileKind::Inet`), and a
//!   listener or UDP socket bound beyond the loopback gets a network half next to its local
//!   name, so it serves both in-node and remote peers. Without a provider such traffic is
//!   `ENETUNREACH`.

use std::cell::RefCell;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{at, open, signal};
use wasmshim_linux_abi::structs::{Iovec, Timespec};

use super::SysResult;
use crate::fd::{FileKind, FileRef, open_file};
use crate::host::Host;
use crate::kernel::{Kernel, Tid, WaitKey};
use crate::net::{NetOption, NetRef, NetSocket, NetState, Proto};
use crate::objects::unix::{
    Scm, SockName, SockType, Ucred, UnixMsg, UnixName, UnixRef, UnixSocket, UnixState, touch,
};
use crate::uaccess::{read_array, read_bytes, write_bytes, write_u32};
use crate::vfs::Node;

const AF_UNIX: u16 = 1;
const AF_INET: u16 = 2;
const AF_INET6: u16 = 10;
use super::netlink::AF_NETLINK;
const SOCK_TYPE_MASK: u64 = 0xf;
const SOCK_RAW: u64 = 3;
const IPPROTO_ICMP: u64 = 1;
const IPPROTO_ICMPV6: u64 = 58;
const SOCK_NONBLOCK: u64 = open::O_NONBLOCK;
const SOCK_CLOEXEC: u64 = open::O_CLOEXEC;
const MSG_PEEK: u64 = 0x2;
const MSG_TRUNC: u64 = 0x20;
const MSG_DONTWAIT: u64 = 0x40;
const MSG_NOSIGNAL: u64 = 0x4000;
const SOL_SOCKET: u64 = 1;
const SCM_RIGHTS: u32 = 1;
const SCM_CREDENTIALS: u32 = 2;
/// Most descriptions one `SCM_RIGHTS` message may carry (Linux's `SCM_MAX_FD`).
const SCM_MAX_FD: usize = 253;
const MSG_CTRUNC: u32 = 0x8;
const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;
/// `sizeof(struct cmsghdr)` on 64-bit: `cmsg_len` (8), `cmsg_level` (4), `cmsg_type` (4).
const CMSG_HDR: usize = 16;

/// Where a send on an in-kernel socket goes.
enum Route {
    /// Into this socket's receive queue, heard from this name (`None`: the connected peer, from
    /// the sender's own name).
    Socket(Option<(UnixRef, Option<SockName>)>),
    /// Already handled elsewhere (a network datagram, or lost): this many bytes.
    Done(usize),
}

/// What a receive of `n` bytes from a message of `full` bytes returns: recv(2), MSG_TRUNC
/// "return the real length of the packet or datagram, even when it was longer than the passed
/// buffer".
fn received(n: usize, full: usize, flags: u64) -> u64 {
    if flags & MSG_TRUNC != 0 {
        full.max(n) as u64
    } else {
        n as u64
    }
}

/// `CMSG_ALIGN`: control messages are 8-byte aligned on 64-bit.
fn cmsg_align(n: usize) -> usize {
    (n + 7) & !7
}

/// What `recvmsg` writes to a message's control buffer: control messages one after the other,
/// each as Linux's `put_cmsg` writes it, so one that does not fit is cut short (its header and
/// what fits of its data, `cmsg_len` the room it had) or left out (no room for a header), and
/// `MSG_CTRUNC` is said.
struct ControlOut {
    /// The buffer's address (0: none).
    control: u64,
    /// Its length.
    cap: usize,
    /// What goes there.
    out: Vec<u8>,
    /// Something did not fit.
    ctrunc: bool,
}

impl ControlOut {
    fn new(h: &[u8; MSGHDR_SIZE]) -> Self {
        let get = |at: usize| u64::from_le_bytes(h[at..at + 8].try_into().unwrap_or_default());
        let control = get(32);
        Self {
            control,
            cap: if control == 0 {
                0
            } else {
                crate::uaccess::host_len(get(40))
            },
            out: Vec::new(),
            ctrunc: false,
        }
    }

    /// The bytes left.
    fn room(&self) -> usize {
        self.cap.saturating_sub(self.out.len())
    }

    /// Puts one control message.
    fn put(&mut self, level: u32, ty: u32, data: &[u8]) {
        let room = self.room();
        if room < CMSG_HDR {
            self.ctrunc = true;
            return;
        }
        let whole = CMSG_HDR + data.len();
        let len = if whole > room {
            self.ctrunc = true;
            room
        } else {
            whole
        };
        let start = self.out.len();
        self.out.extend_from_slice(&(len as u64).to_le_bytes());
        self.out.extend_from_slice(&level.to_le_bytes());
        self.out.extend_from_slice(&ty.to_le_bytes());
        self.out.extend_from_slice(&data[..len - CMSG_HDR]);
        // The aligned space used, but never more than the buffer holds.
        self.out.resize(start + cmsg_align(whole).min(room), 0);
    }
}
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_KEEPALIVE: u64 = 9;
const SO_LINGER: u64 = 13;
const SO_RCVTIMEO: u64 = 20;
const SO_SNDTIMEO: u64 = 21;
const SO_RCVTIMEO_NEW: u64 = 66;
const SO_SNDTIMEO_NEW: u64 = 67;
const SO_PASSCRED: u64 = 16;
const SO_PEERCRED: u64 = 17;
/// `SO_PEERSEC` (socket(7); the value from knowledge, unchecked).
const SO_PEERSEC: u64 = 31;
const SO_ACCEPTCONN: u64 = 30;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
const SO_BINDTODEVICE: u64 = 25;
const IPPROTO_IP: u64 = 0;
const IP_TTL: u64 = 2;
const IPPROTO_TCP: u64 = 6;
const TCP_NODELAY: u64 = 1;
const TCP_CONGESTION: u64 = 13;
const TCP_ULP: u64 = 31;
const TCP_FASTOPEN_KEY: u64 = 33;
const IPPROTO_IPV6: u64 = 41;
const IPV6_UNICAST_HOPS: u64 = 16;
const IPV6_V6ONLY: u64 = 26;
/// IPv6 options a zero length removes: `IPV6_2292PKTOPTIONS`, `IPV6_HOPOPTS`,
/// `IPV6_RTHDRDSTOPTS`, `IPV6_RTHDR`, `IPV6_DSTOPTS`.
const IPV6_STICKY_OPTIONS: [u64; 5] = [6, 54, 55, 57, 59];
const SUN_PATH_MAX: usize = 108;
/// `struct msghdr` on LP64.
const MSGHDR_SIZE: usize = 56;
/// First ephemeral port (`net.ipv4.ip_local_port_range`'s usual start).
const EPHEMERAL_START: u16 = 49152;

/// `setsockopt`'s length check for integer options: `optlen < sizeof(int)` is EINVAL at the
/// socket, TCP, UDP and IPv6 levels (net/core/sock.c `sk_setsockopt`, net/ipv4/tcp.c
/// `do_tcp_setsockopt`, net/ipv4/udp.c `udp_lib_setsockopt`, net/ipv6/ipv6_sockglue.c). The IP
/// level takes a single byte, and a length of 0 as the value 0 (net/ipv4/ip_sockglue.c
/// `do_ip_setsockopt`). Options that take a string, or a length of 0 to remove them, are not
/// integers.
fn sockopt_int_len(level: u64, opt: u64, len: u32) -> Result<(), Errno> {
    /// `IPPROTO_UDP`.
    const IPPROTO_UDP: u64 = 17;
    let integer = match level {
        SOL_SOCKET => opt != SO_BINDTODEVICE,
        IPPROTO_TCP => !matches!(opt, TCP_CONGESTION | TCP_ULP | TCP_FASTOPEN_KEY),
        IPPROTO_UDP => true,
        IPPROTO_IPV6 => !(len == 0 && IPV6_STICKY_OPTIONS.contains(&opt)),
        _ => false,
    };
    if integer && len < 4 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

fn sock_type(raw: u64) -> Result<SockType, Errno> {
    match raw & SOCK_TYPE_MASK {
        1 => Ok(SockType::Stream),
        2 => Ok(SockType::Dgram),
        5 => Ok(SockType::SeqPacket),
        _ => Err(Errno::ESOCKTNOSUPPORT),
    }
}

/// Is this address "this host" (loopback or unspecified)?
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_unspecified(),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6
                    .to_ipv4_mapped()
                    .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified())
        }
    }
}

/// Encodes an address for a socket of `family` (an unnamed socket encodes as the family's
/// "nothing": `sa_family` alone, or the unspecified address and port 0).
fn encode(name: Option<&SockName>, family: u16) -> Vec<u8> {
    if family == AF_NETLINK {
        // Everything a netlink socket receives comes from the kernel (port 0).
        return super::netlink::sockaddr_nl(0, 0);
    }
    let mut out = family.to_le_bytes().to_vec();
    match (name, family) {
        (Some(SockName::Unix(path)), _) => {
            out.extend_from_slice(path);
            if path.first() != Some(&0) {
                out.push(0);
            }
        }
        (inet, AF_INET) => {
            let a = match inet {
                Some(SockName::Inet(SocketAddr::V4(a))) => *a,
                Some(SockName::Inet(SocketAddr::V6(a))) => SocketAddrV4::new(
                    a.ip().to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED),
                    a.port(),
                ),
                _ => SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            };
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&[0; 8]);
        }
        (inet, AF_INET6) => {
            let a = match inet {
                Some(SockName::Inet(SocketAddr::V6(a))) => *a,
                Some(SockName::Inet(SocketAddr::V4(a))) => {
                    SocketAddrV6::new(a.ip().to_ipv6_mapped(), a.port(), 0, 0)
                }
                _ => SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0),
            };
            out.extend_from_slice(&a.port().to_be_bytes());
            out.extend_from_slice(&a.flowinfo().to_be_bytes());
            out.extend_from_slice(&a.ip().octets());
            out.extend_from_slice(&a.scope_id().to_le_bytes());
        }
        _ => {}
    }
    out
}

/// The protocol of an in-kernel socket, as `SO_PROTOCOL` gives it.
pub(crate) fn sock_protocol(b: &UnixSocket) -> u32 {
    match (b.family, b.ty) {
        (AF_UNIX, _) => 0,
        (AF_INET6, _) if b.icmp => IPPROTO_ICMPV6 as u32,
        _ if b.icmp => IPPROTO_ICMP as u32,
        (_, SockType::Dgram) => 17,
        _ => 6,
    }
}

/// Where a `setsockopt` value is read from.
pub(crate) enum OptSrc {
    /// The caller's memory, at this address.
    User(u64),
    /// Bytes the kernel holds (what a program left).
    #[cfg_attr(not(feature = "bpf"), allow(dead_code))]
    Kernel(Vec<u8>),
}

/// A socket behind a descriptor.
enum Sock {
    /// In-kernel (maybe with a network half).
    Local(UnixRef),
    /// A provider TCP connection.
    Net(NetRef),
}

/// The address a provider sees: IPv4-mapped IPv6 addresses become plain IPv4 (WASI rejects
/// mapped addresses; an `AF_INET6` socket reaches IPv4 peers that way).
fn unmap(a: SocketAddr) -> SocketAddr {
    match a {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::new(IpAddr::V4(v4), v6.port()),
            None => a,
        },
        v4 => v4,
    }
}

/// The unspecified address of a family.
fn wildcard(family: u16) -> IpAddr {
    if family == AF_INET6 {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    }
}

/// Is this a loopback address (including IPv4-mapped loopback)?
fn is_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback())
        }
    }
}

impl Kernel {
    /// Is `ip` one of this node's interface addresses (`cfg.interfaces`, IPv4-mapped included)?
    /// Linux routes those through `lo` (the `local` table), so they are "this host" too: a
    /// program that connects to its own interface address (K3s' supervisor dialling its
    /// advertise address) reaches its own listeners in the kernel.
    fn own_addr(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        self.cfg
            .interfaces
            .iter()
            .any(|i| i.addrs.iter().any(|(a, _)| *a == ip))
    }

    /// Is this address "this host": loopback, unspecified, or an address of our own interfaces?
    fn this_host(&self, ip: IpAddr) -> bool {
        is_local(ip) || self.own_addr(ip)
    }

    /// The source Linux chooses for what is sent to `dst`, an address of this host, by a socket
    /// that names none (Linux 6.18 seen for each case): the source its `local` route prefers,
    /// which is 127.0.0.1 for all of 127.0.0.0/8, and an interface's own address for itself, or
    /// for a secondary address (a later one of the same subnet) the subnet's first; for IPv6 the
    /// destination itself (RFC 6724, section 5, rule 1). The unspecified address is the loopback.
    fn source_for(&self, dst: IpAddr) -> IpAddr {
        let v4 = match dst {
            IpAddr::V4(a) => a,
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(a) => a,
                None if a.is_unspecified() => return IpAddr::V6(Ipv6Addr::LOCALHOST),
                None => return dst,
            },
        };
        let src = if is_local(IpAddr::V4(v4)) {
            Ipv4Addr::LOCALHOST
        } else {
            self.first_of_subnet(v4)
        };
        match dst {
            IpAddr::V4(_) => IpAddr::V4(src),
            IpAddr::V6(_) => IpAddr::V6(src.to_ipv6_mapped()),
        }
    }

    /// The first address of `ip`'s subnet on the interface that has `ip`: `ip` itself, or the
    /// primary address `ip` is secondary to.
    fn first_of_subnet(&self, ip: Ipv4Addr) -> Ipv4Addr {
        let subnet = |a: &(IpAddr, u8)| match a {
            (IpAddr::V4(a), len) => {
                let host = u32::MAX.checked_shr(u32::from(*len)).unwrap_or(0);
                Some((u32::from(*a) & !host, *len))
            }
            _ => None,
        };
        for i in &self.cfg.interfaces {
            let Some(own) = i.addrs.iter().find(|(a, _)| *a == ip) else {
                continue;
            };
            let first = i.addrs.iter().find(|a| subnet(a) == subnet(own));
            if let Some((IpAddr::V4(a), _)) = first {
                return *a;
            }
        }
        ip
    }

    /// The name `s` is heard from at `dst`, a socket of this host: its own, with the source for
    /// `dst` where it is bound to the unspecified address.
    fn heard_from(&self, s: &UnixRef, dst: &SockName) -> Option<SockName> {
        match (s.borrow().name.clone(), dst) {
            (Some(SockName::Inet(a)), SockName::Inet(d)) if a.ip().is_unspecified() => Some(
                SockName::Inet(SocketAddr::new(self.source_for(d.ip()), a.port())),
            ),
            (name, _) => name,
        }
    }

    fn sock_of(&self, tid: Tid, fd: u64) -> Result<(UnixRef, bool), Errno> {
        match self.any_sock(tid, fd)? {
            (Sock::Local(s), nb) => Ok((s, nb)),
            // A provider connection is connected and bound: what local-only calls want fails.
            (Sock::Net(_), _) => Err(Errno::EINVAL),
        }
    }

    fn any_sock(&self, tid: Tid, fd: u64) -> Result<(Sock, bool), Errno> {
        let file = self.file(tid, fd)?;
        let f = file.borrow();
        let nb = f.flags & open::O_NONBLOCK != 0;
        match &f.kind {
            FileKind::Unix(s) if s.borrow().is_key() => Err(Errno::EOPNOTSUPP),
            FileKind::Unix(s) => Ok((Sock::Local(s.clone()), nb)),
            FileKind::Inet(s) => Ok((Sock::Net(s.clone()), nb)),
            _ => Err(Errno::ENOTSOCK),
        }
    }

    fn install_net(&mut self, tid: Tid, s: NetRef, flags: u64) -> SysResult {
        let file = open_file(
            FileKind::Inet(s),
            open::O_RDWR | (flags & SOCK_NONBLOCK),
            b"socket:",
        );
        Ok(self
            .fds(tid)
            .borrow_mut()
            .insert(file, flags & SOCK_CLOEXEC != 0, 0)? as u64)
    }

    /// Gives `s` (an AF_INET/AF_INET6 socket bound beyond the loopback, or about to talk to
    /// another host) its network half, bound to `addr` (port 0: the provider chooses).
    fn attach_net(&mut self, s: &UnixRef, addr: SocketAddr) -> Result<NetRef, Errno> {
        if let Some(n) = s.borrow().net.clone() {
            return Ok(n);
        }
        let (id, proto, v6) = {
            let b = s.borrow();
            let proto = if b.icmp {
                Proto::Icmp
            } else if b.ty == SockType::Dgram {
                Proto::Udp
            } else {
                Proto::Tcp
            };
            (b.id, proto, b.family == AF_INET6)
        };
        let ns = NetSocket::new(id, proto, v6).shared();
        inherit_options(&s.borrow(), &mut ns.borrow_mut());
        let net = self.net.as_mut().ok_or(Errno::ENETUNREACH)?;
        if let Err(e) = net.bind(&ns, unmap(addr)) {
            ns.borrow_mut().closed = true;
            net.kick(&ns);
            return Err(e);
        }
        s.borrow_mut().net = Some(ns.clone());
        Ok(ns)
    }

    /// Binds an AF_INET/AF_INET6 socket. Loopback addresses stay in the kernel; with a provider,
    /// the unspecified address (and an address of our own interfaces) binds both the loopback
    /// name and a network half (provider first, so that it may choose the port), and another
    /// host address binds only the network half.
    fn bind_inet(&mut self, s: &UnixRef, a: SocketAddr) -> Result<(), Errno> {
        if s.borrow().icmp {
            return self.bind_icmp(s, a);
        }
        let (family, stream, v6only) = {
            let b = s.borrow();
            (b.family, b.ty != SockType::Dgram, b.v6only)
        };
        let v6 = family == AF_INET6;
        if self.net.is_none() || is_loopback(a.ip()) {
            if !self.this_host(a.ip()) {
                return Err(Errno::EADDRNOTAVAIL);
            }
            if a.port() == 0 {
                return self.autobind(s, a.ip());
            }
            if !self.port_free(stream, v6, a.port(), a.ip(), v6only) {
                return Err(Errno::EADDRINUSE);
            }
            return self.register_inet(s, a);
        }
        // The unspecified address and our own interface addresses are reachable from this host
        // too (through the kernel) as well as from the network.
        let both = a.ip().is_unspecified() || self.own_addr(a.ip());
        if both && a.port() != 0 && !self.port_free(stream, v6, a.port(), a.ip(), v6only) {
            return Err(Errno::EADDRINUSE);
        }
        let ns = self.attach_net(s, a)?;
        let port = ns.borrow().local.map_or(a.port(), |l| l.port());
        let name = SocketAddr::new(a.ip(), port);
        if both {
            if !self.port_free(stream, v6, port, a.ip(), v6only) {
                s.borrow_mut().net = None;
                self.inet_closed(&ns);
                return Err(Errno::EADDRINUSE);
            }
            self.register_inet(s, name)
        } else {
            s.borrow_mut().name = Some(SockName::Inet(name));
            Ok(())
        }
    }

    /// Registers a loopback name for `s`.
    fn register_inet(&mut self, s: &UnixRef, a: SocketAddr) -> Result<(), Errno> {
        let key = {
            let mut b = s.borrow_mut();
            let key = UnixName::Port(b.ty != SockType::Dgram, b.family == AF_INET6, a.port());
            b.name = Some(SockName::Inet(a));
            b.reg = Some(key.clone());
            key
        };
        self.unix_names.insert(key, Rc::downgrade(s));
        Ok(())
    }

    /// Does loopback traffic without an in-node peer go to the provider (`Config::host_loopback`)?
    fn host_loopback(&self) -> bool {
        self.cfg.host_loopback && self.net.is_some()
    }

    /// Does traffic to `to`, a port of this host nobody in the node bound, go to the provider:
    /// `host_loopback`, or a service the provider stands in for ([`crate::net::Network::serves`])?
    fn to_provider(&self, to: &SockName, stream: bool) -> bool {
        let SockName::Inet(a) = to else {
            return false;
        };
        let proto = if stream { Proto::Tcp } else { Proto::Udp };
        self.host_loopback()
            || self
                .net
                .as_ref()
                .is_some_and(|n| n.serves(unmap(*a), proto))
    }

    /// A destination the provider can reach: the unspecified address means this host.
    fn concrete(a: SocketAddr, family: u16) -> SocketAddr {
        if a.ip().is_unspecified() {
            SocketAddr::new(Self::loopback(family), a.port())
        } else {
            a
        }
    }

    /// Takes back the bind of an `AF_INET` or `AF_INET6` socket (a post-bind program refused
    /// it): its name, its registration and its network half go.
    #[cfg(feature = "bpf")]
    pub(crate) fn unbind_inet(&mut self, s: &UnixRef) {
        let key = {
            let mut b = s.borrow_mut();
            b.name = None;
            b.reg.take()
        };
        if let Some(key) = key
            && self
                .unix_names
                .get(&key)
                .is_some_and(|w| std::ptr::eq(w.as_ptr(), Rc::as_ptr(s)))
        {
            self.unix_names.remove(&key);
        }
        self.detach_net(s);
    }

    /// Drops a socket's network half (it now talks only to this host).
    fn detach_net(&mut self, s: &UnixRef) {
        let net = s.borrow_mut().net.take();
        if let Some(net) = net {
            self.inet_closed(&net);
        }
    }

    pub(crate) fn install_sock(&mut self, tid: Tid, s: UnixRef, flags: u64) -> SysResult {
        let file = open_file(
            FileKind::Unix(s),
            open::O_RDWR | (flags & SOCK_NONBLOCK),
            b"socket:",
        );
        Ok(self
            .fds(tid)
            .borrow_mut()
            .insert(file, flags & SOCK_CLOEXEC != 0, 0)? as u64)
    }

    /// Reads a socket address of the socket's `family` from user memory.
    fn read_addr(&self, tid: Tid, addr: u64, len: u64, family: u16) -> Result<SockName, Errno> {
        if !(2..=128).contains(&len) {
            return Err(Errno::EINVAL);
        }
        let raw = read_bytes(self.mm(tid).borrow_mut().mem.as_mut(), addr, len as usize)?;
        let fam = u16::from_le_bytes([raw[0], raw[1]]);
        let port = |r: &[u8]| u16::from_be_bytes([r[2], r[3]]);
        match (fam, family) {
            (AF_UNIX, AF_UNIX) => {
                let path = &raw[2..raw.len().min(2 + SUN_PATH_MAX)];
                match path.first() {
                    None => Err(Errno::EINVAL),
                    Some(0) => Ok(SockName::Unix(path.to_vec())),
                    Some(_) => Ok(SockName::Unix(
                        path[..path.iter().position(|&b| b == 0).unwrap_or(path.len())].to_vec(),
                    )),
                }
            }
            (AF_INET, AF_INET | AF_INET6) if raw.len() >= 8 => {
                let ip = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
                Ok(SockName::Inet(SocketAddr::V4(SocketAddrV4::new(
                    ip,
                    port(&raw),
                ))))
            }
            (AF_INET6, AF_INET6) if raw.len() >= 24 => {
                let mut o = [0u8; 16];
                o.copy_from_slice(&raw[8..24]);
                Ok(SockName::Inet(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(o),
                    port(&raw),
                    0,
                    0,
                ))))
            }
            _ => Err(Errno::EAFNOSUPPORT),
        }
    }

    /// Writes an address to (`addr`, `*addrlen`), truncating like the kernel.
    pub(super) fn put_sockaddr(
        &self,
        tid: Tid,
        addr: u64,
        addrlen: u64,
        bytes: &[u8],
    ) -> Result<(), Errno> {
        if addr == 0 || addrlen == 0 {
            return Ok(());
        }
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let cap = mm.mem.read_u32(addrlen).map_err(|_| Errno::EFAULT)? as usize;
        write_bytes(mm.mem.as_mut(), addr, &bytes[..bytes.len().min(cap)])?;
        write_u32(mm.mem.as_mut(), addrlen, bytes.len() as u32)
    }

    /// The live socket registered under `key`, if any.
    fn registered(&self, key: &UnixName) -> Option<UnixRef> {
        self.unix_names.get(key).and_then(std::rc::Weak::upgrade)
    }

    /// The socket bound to a local inet `dst`, applying Linux's matching rules: a socket bound to
    /// a specific address only receives traffic for that address; one bound to the unspecified
    /// address receives all of its family; a dual-stack (not `IPV6_V6ONLY`) `[::]` socket also
    /// receives IPv4.
    fn lookup_inet(&self, dst: SocketAddr, stream: bool) -> Option<UnixRef> {
        let v4 = match dst.ip() {
            IpAddr::V4(a) => Some(a),
            IpAddr::V6(a) => a.to_ipv4_mapped(),
        };
        let matches = |s: &UnixRef, ip: IpAddr| match &s.borrow().name {
            Some(SockName::Inet(bound)) => bound.ip().is_unspecified() || unmap(*bound).ip() == ip,
            _ => false,
        };
        if let Some(v4) = v4 {
            if let Some(s) = self.registered(&UnixName::Port(stream, false, dst.port()))
                && matches(&s, IpAddr::V4(v4))
            {
                return Some(s);
            }
            return self
                .registered(&UnixName::Port(stream, true, dst.port()))
                .filter(|s| !s.borrow().v6only && matches(s, IpAddr::V4(v4)));
        }
        self.registered(&UnixName::Port(stream, true, dst.port()))
            .filter(|s| matches(s, dst.ip()))
    }

    fn lookup_sock(&self, tid: Tid, name: &SockName, stream: bool) -> Result<UnixRef, Errno> {
        let key = match name {
            SockName::Inet(a) if self.this_host(a.ip()) => {
                return self.lookup_inet(*a, stream).ok_or(Errno::ECONNREFUSED);
            }
            SockName::Inet(_) => return Err(Errno::ENETUNREACH),
            SockName::Unix(p) if p.first() == Some(&0) => UnixName::Abstract(p.clone()),
            SockName::Unix(p) => {
                let crate::walk::Place::Vfs(at) =
                    self.find_at(tid, at::AT_FDCWD as u64, p, true)?
                else {
                    return Err(Errno::ECONNREFUSED);
                };
                let ino = at.ino;
                if !matches!(self.vfs.inode(ino).node, Node::Socket) {
                    return Err(Errno::ECONNREFUSED);
                }
                UnixName::Ino(ino)
            }
        };
        self.registered(&key).ok_or(Errno::ECONNREFUSED)
    }

    /// Can a socket of family `v6` (with `v6only`) bind `ip:port`? The two families share ports
    /// only through dual-stack wildcard sockets.
    fn port_free(&self, stream: bool, v6: bool, port: u16, ip: IpAddr, v6only: bool) -> bool {
        if self.registered(&UnixName::Port(stream, v6, port)).is_some() {
            return false;
        }
        match self.registered(&UnixName::Port(stream, !v6, port)) {
            None => true,
            Some(other) => {
                let o = other.borrow();
                let other_wild =
                    matches!(&o.name, Some(SockName::Inet(a)) if a.ip().is_unspecified());
                if v6 {
                    // A dual-stack wildcard v6 socket collides with any v4 user of the port.
                    v6only || !ip.is_unspecified()
                } else {
                    // A v4 socket collides with a dual-stack wildcard v6 socket.
                    o.v6only || !other_wild
                }
            }
        }
    }

    /// Gives an unbound inet socket an ephemeral port on `ip`.
    fn autobind(&mut self, s: &UnixRef, ip: IpAddr) -> Result<(), Errno> {
        if s.borrow().name.is_some() {
            return Ok(());
        }
        let (stream, v6, v6only) = {
            let b = s.borrow();
            (b.ty != SockType::Dgram, b.family == AF_INET6, b.v6only)
        };
        let mut port = self.next_ephemeral.max(EPHEMERAL_START);
        for _ in 0..(u16::MAX - EPHEMERAL_START) {
            if self.port_free(stream, v6, port, ip, v6only) {
                self.next_ephemeral = if port == u16::MAX {
                    EPHEMERAL_START
                } else {
                    port + 1
                };
                let key = UnixName::Port(stream, v6, port);
                let mut b = s.borrow_mut();
                b.name = Some(SockName::Inet(SocketAddr::new(ip, port)));
                b.reg = Some(key.clone());
                drop(b);
                self.unix_names.insert(key, Rc::downgrade(s));
                return Ok(());
            }
            port = if port == u16::MAX {
                EPHEMERAL_START
            } else {
                port + 1
            };
        }
        Err(Errno::EADDRINUSE)
    }

    /// Gives an AF_UNIX socket with no name an abstract one of its own, a NUL and five hex
    /// digits (Linux's autobind, Linux 6.18 seen): the first such name that is free, where Linux
    /// starts from a random one. None free: `ENOSPC` (from knowledge, unchecked).
    fn unix_autobind(&mut self, s: &UnixRef) -> Result<(), Errno> {
        if s.borrow().name.is_some() {
            return Ok(());
        }
        for n in 0..=0xf_ffffu32 {
            let mut path = vec![0u8];
            path.extend_from_slice(format!("{n:05x}").as_bytes());
            let key = UnixName::Abstract(path.clone());
            if self
                .unix_names
                .get(&key)
                .is_some_and(|w| w.strong_count() > 0)
            {
                continue;
            }
            {
                let mut b = s.borrow_mut();
                b.name = Some(SockName::Unix(path));
                b.reg = Some(key.clone());
            }
            self.unix_names.insert(key, Rc::downgrade(s));
            return Ok(());
        }
        Err(Errno::ENOSPC)
    }

    /// [`Kernel::unix_autobind`] for a socket that asks for credentials (`SO_PASSCRED`), as its
    /// `connect` and its datagrams' sends do: its receiver can then answer.
    fn unix_autobind_for_creds(&mut self, s: &UnixRef) -> Result<(), Errno> {
        if s.borrow().passcred {
            self.unix_autobind(s)
        } else {
            Ok(())
        }
    }

    fn loopback(family: u16) -> IpAddr {
        if family == AF_INET6 {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        } else {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        }
    }

    pub(crate) fn sys_socket(&mut self, tid: Tid, domain: u64, ty: u64, proto: u64) -> SysResult {
        let family = u16::try_from(domain).map_err(|_| Errno::EAFNOSUPPORT)?;
        if family == AF_NETLINK {
            return self.netlink_socket(tid, ty, proto);
        }
        if family == crate::objects::unix::AF_KEY {
            return self.key_socket(tid, ty, proto);
        }
        if matches!(family, AF_INET | AF_INET6) && ty & SOCK_TYPE_MASK == SOCK_RAW {
            // Raw sockets are refused to every process, whatever its capabilities, as Linux
            // refuses one without CAP_NET_RAW: EPERM, so ping falls back to an ICMP datagram
            // socket.
            return Err(Errno::EPERM);
        }
        let kind = sock_type(ty)?;
        let mut icmp = false;
        match family {
            AF_UNIX => {}
            AF_INET | AF_INET6 => {
                if kind == SockType::SeqPacket {
                    return Err(Errno::ESOCKTNOSUPPORT);
                }
                // Unprivileged ICMP echo ("ping") sockets (net/ipv4/ping.c).
                let icmp_proto = if family == AF_INET6 {
                    IPPROTO_ICMPV6
                } else {
                    IPPROTO_ICMP
                };
                icmp = kind == SockType::Dgram && proto == icmp_proto;
                if !icmp && !matches!(proto, 0 | 6 | 17) {
                    return Err(Errno::EPROTONOSUPPORT);
                }
            }
            _ => return Err(Errno::EAFNOSUPPORT),
        }
        let id = self.new_object_id();
        let mut sock = UnixSocket::new(id, family, kind);
        if family == AF_UNIX {
            sock.sid = self.socket_sid(tid);
        }
        sock.icmp = icmp;
        // Programs of socket creation, while any program is attached (one test else).
        #[cfg(feature = "bpf")]
        if self.bpf.attached() != 0 && family != AF_UNIX {
            return self.bpf_socket_made(tid, sock, ty);
        }
        self.install_sock(tid, Rc::new(RefCell::new(sock)), ty)
    }

    /// A PF_KEY socket (`AF_KEY`, RFC 2367's key management for IPsec), as Linux makes one:
    /// for a caller with `CAP_NET_ADMIN` (`EPERM` else), of type `SOCK_RAW` (`ESOCKTNOSUPPORT`
    /// else) and protocol `PF_KEY_V2` (`EPROTONOSUPPORT` else; the checks' order from general
    /// knowledge, not checked). Nothing here keeps a security association or a policy, so it is
    /// a socket that opens and closes and does nothing else: no message arrives on it, and
    /// every other call on it, a read and a write among them, is refused (`EOPNOTSUPP`). A
    /// program that opens one and closes it at once, as one does to wait for the kernel's RCU
    /// grace period after it changes a BPF map, needs no more: a change is seen at once here.
    fn key_socket(&mut self, tid: Tid, ty: u64, proto: u64) -> SysResult {
        const PF_KEY_V2: u64 = 2;
        if !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_NET_ADMIN) {
            return Err(Errno::EPERM);
        }
        if ty & SOCK_TYPE_MASK != SOCK_RAW {
            return Err(Errno::ESOCKTNOSUPPORT);
        }
        if proto != PF_KEY_V2 {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let id = self.new_object_id();
        let sock = UnixSocket::new(id, crate::objects::unix::AF_KEY, SockType::Dgram);
        self.install_sock(tid, Rc::new(RefCell::new(sock)), ty)
    }

    pub(crate) fn sys_socketpair(
        &mut self,
        tid: Tid,
        domain: u64,
        ty: u64,
        _proto: u64,
        sv: u64,
    ) -> SysResult {
        if domain != u64::from(AF_UNIX) {
            return Err(Errno::EOPNOTSUPP);
        }
        let kind = sock_type(ty)?;
        let (ia, ib) = (self.new_object_id(), self.new_object_id());
        let a = Rc::new(RefCell::new(UnixSocket::new(ia, AF_UNIX, kind)));
        let b = Rc::new(RefCell::new(UnixSocket::new(ib, AF_UNIX, kind)));
        // Both ends have the maker's label and credentials, and each knows the other's.
        let sid = self.socket_sid(tid);
        let cred = self.peer_ucred(tid);
        for s in [&a, &b] {
            let mut s = s.borrow_mut();
            (s.sid, s.peer_sid) = (sid, sid);
            s.peer_cred = Some(cred);
        }
        Self::unix_pair(&a, &b);
        let fa = self.install_sock(tid, a, ty)? as i32;
        let fb = self.install_sock(tid, b, ty)? as i32;
        let mut out = [0u8; 8];
        out[..4].copy_from_slice(&fa.to_le_bytes());
        out[4..].copy_from_slice(&fb.to_le_bytes());
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), sv, &out)?;
        Ok(0)
    }

    pub(crate) fn sys_bind(
        &mut self,
        tid: Tid,
        fd: u64,
        addr: u64,
        len: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        if let Some((n, _)) = self.netlink_of(tid, fd)? {
            return self.netlink_bind(tid, &n, addr, len);
        }
        let (s, _) = self.sock_of(tid, fd)?;
        if s.borrow().name.is_some() {
            return Err(Errno::EINVAL);
        }
        let family = s.borrow().family;
        // An AF_UNIX address that is only its family asks for a name of the kernel's choosing.
        if family == AF_UNIX && len == 2 {
            let raw = read_array::<2>(self.mm(tid).borrow_mut().mem.as_mut(), addr)?;
            if u16::from_le_bytes(raw) == AF_UNIX {
                return self.unix_autobind(&s).map(|()| 0);
            }
        }
        let name = self.read_addr(tid, addr, len, family)?;
        let (name, key) = match name {
            SockName::Unix(p) if p.first() == Some(&0) => {
                let key = UnixName::Abstract(p.clone());
                if self
                    .unix_names
                    .get(&key)
                    .is_some_and(|w| w.strong_count() > 0)
                {
                    return Err(Errno::EADDRINUSE);
                }
                (SockName::Unix(p), key)
            }
            SockName::Unix(p) => {
                let (at, base) =
                    self.parent_of(tid, at::AT_FDCWD as u64, &p, crate::walk::Change::Mknod)?;
                let dir = at.ino;
                if self.vfs.lookup(dir, &base).is_ok() {
                    return Err(Errno::EADDRINUSE);
                }
                self.report_dir_change(tid, at, &base, crate::refusals::DirChange::Add);
                let now = Timespec::from_nanos(host.realtime_ns());
                let umask = self.procs[&self.pid_of(tid)].umask;
                #[cfg(feature = "selinux")]
                let label =
                    self.sel_new_label(tid, dir, &base, wasmshim_linux_selinux::Class::SockFile)?;
                let ino = self.vfs.mksock(dir, &base, 0o777 & !umask, now)?;
                self.own_new(tid, dir, ino);
                #[cfg(feature = "selinux")]
                self.sel_set_label(ino, label, now);
                self.report_made(tid, ino);
                (SockName::Unix(p), UnixName::Ino(ino))
            }
            SockName::Inet(a) => {
                #[cfg(feature = "bpf")]
                let a = self.bpf_bind_addr(tid, &s, a)?;
                self.bind_inet(&s, a)?;
                #[cfg(feature = "bpf")]
                self.bpf_post_bind(tid, &s)?;
                return Ok(0);
            }
        };
        {
            let mut b = s.borrow_mut();
            b.name = Some(name);
            b.reg = Some(key.clone());
        }
        self.unix_names.insert(key, Rc::downgrade(&s));
        Ok(0)
    }

    pub(crate) fn sys_listen(&mut self, tid: Tid, fd: u64, backlog: u64) -> SysResult {
        let (s, _) = self.sock_of(tid, fd)?;
        let (family, ty) = {
            let b = s.borrow();
            (b.family, b.ty)
        };
        if ty == SockType::Dgram {
            return Err(Errno::EOPNOTSUPP);
        }
        if family != AF_UNIX && s.borrow().name.is_none() {
            self.bind_inet(&s, SocketAddr::new(wildcard(family), 0))?;
        }
        let backlog = (backlog as i32).clamp(1, 4096) as usize;
        let cred = self.peer_ucred(tid);
        let net = {
            let mut b = s.borrow_mut();
            if b.name.is_none() || matches!(b.state, UnixState::Connected) {
                return Err(Errno::EINVAL);
            }
            // A local listener's credentials are its own as of `listen`: its clients are given
            // them (Linux 6.18 seen).
            if family == AF_UNIX {
                b.peer_cred = Some(cred);
            }
            if let UnixState::Listening {
                backlog: current, ..
            } = &mut b.state
            {
                *current = backlog;
            } else {
                b.state = UnixState::Listening {
                    backlog,
                    queue: Default::default(),
                };
            }
            b.net.clone()
        };
        if let Some(ns) = net {
            let fresh = {
                let mut n = ns.borrow_mut();
                n.backlog = backlog;
                n.state != NetState::Listening
            };
            if fresh {
                if let Some(provider) = self.net.as_mut() {
                    provider.listen(&ns)?;
                }
            } else {
                self.net_kick(&ns);
            }
        }
        Ok(0)
    }

    pub(crate) fn sys_accept4(
        &mut self,
        tid: Tid,
        fd: u64,
        addr: u64,
        addrlen: u64,
        flags: u64,
    ) -> SysResult {
        if flags & !(SOCK_NONBLOCK | SOCK_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        let (s, nonblock) = self.sock_of(tid, fd)?;
        let conn = {
            let mut b = s.borrow_mut();
            let UnixState::Listening { queue, .. } = &mut b.state else {
                return Err(Errno::EINVAL);
            };
            match queue.pop_front() {
                Some(c) => c,
                None => {
                    // A connection from another host?
                    let remote = b
                        .net
                        .as_ref()
                        .and_then(|n| n.borrow_mut().accepted.pop_front());
                    if let Some(c) = remote {
                        let (v6, listener) = (b.family == AF_INET6, b.net.clone());
                        drop(b);
                        c.borrow_mut().v6 = v6;
                        if let Some(l) = listener {
                            l.borrow_mut().touch();
                            self.net_kick(&l); // room in the backlog
                        }
                        let peer = c.borrow().remote.map(SockName::Inet);
                        let family = if v6 { AF_INET6 } else { AF_INET };
                        self.put_sockaddr(tid, addr, addrlen, &encode(peer.as_ref(), family))?;
                        return self.install_net(tid, c, flags);
                    }
                    if nonblock {
                        return Err(Errno::EAGAIN);
                    }
                    let (id, timeout) = (b.id, b.rcvtimeo);
                    drop(b);
                    return Err(self.wait_sock(id, timeout));
                }
            }
        };
        touch(self, &s);
        let family = s.borrow().family;
        let peer = conn.borrow().peer_name.clone();
        self.put_sockaddr(tid, addr, addrlen, &encode(peer.as_ref(), family))?;
        self.install_sock(tid, conn, flags)
    }

    pub(crate) fn sys_connect(&mut self, tid: Tid, fd: u64, addr: u64, len: u64) -> SysResult {
        if self.netlink_of(tid, fd)?.is_some() {
            // Only the kernel answers; a default destination changes nothing.
            return Ok(0);
        }
        let (s, nonblock) = match self.any_sock(tid, fd)? {
            (Sock::Local(s), nb) => (s, nb),
            (Sock::Net(ns), nb) => return self.connect_again(&ns, nb),
        };
        let (family, ty) = {
            let b = s.borrow();
            (b.family, b.ty)
        };
        let name = self.read_addr(tid, addr, len, family)?;
        #[cfg(feature = "bpf")]
        let name = self.bpf_connect_addr(tid, &s, name)?;
        if s.borrow().icmp {
            return self.connect_icmp(&s, name).map(|()| 0);
        }
        if family == AF_UNIX {
            self.unix_autobind_for_creds(&s)?;
        }
        if let SockName::Inet(a) = &name
            && !self.this_host(a.ip())
        {
            return self.connect_remote(tid, fd, &s, *a, nonblock);
        }
        let target = match self.lookup_sock(tid, &name, ty != SockType::Dgram) {
            Ok(t) => Some(t),
            Err(Errno::ECONNREFUSED) if self.to_provider(&name, ty != SockType::Dgram) => {
                if let SockName::Inet(a) = name {
                    return self.connect_remote(tid, fd, &s, Self::concrete(a, family), nonblock);
                }
                return Err(Errno::ECONNREFUSED);
            }
            // A UDP socket connects to a port nothing is bound to; what it sends is refused.
            Err(Errno::ECONNREFUSED) if family != AF_UNIX && ty == SockType::Dgram => None,
            Err(e) => return Err(e),
        };
        if family != AF_UNIX {
            // It talks to this host from now on.
            self.detach_net(&s);
        }
        if let SockName::Inet(a) = &name {
            self.autobind(&s, self.source_for(a.ip()))?;
        }
        // Connected, a socket bound to the unspecified address has the address it is heard from
        // (Linux 6.18 seen).
        let own = self.heard_from(&s, &name);
        if ty == SockType::Dgram {
            // A default destination.
            let mut b = s.borrow_mut();
            b.peer = target
                .as_ref()
                .map_or_else(std::rc::Weak::new, Rc::downgrade);
            if let SockName::Inet(a) = name {
                b.peer_name = Some(SockName::Inet(Self::concrete(a, family)));
                b.peer_gone = false;
            }
            b.name = own;
            return Ok(0);
        }
        let target = target.ok_or(Errno::ECONNREFUSED)?;
        if matches!(s.borrow().state, UnixState::Connected) {
            return Err(Errno::EISCONN);
        }
        {
            let t = target.borrow();
            if t.ty != ty {
                return Err(Errno::EPROTOTYPE);
            }
            let UnixState::Listening { backlog, queue } = &t.state else {
                return Err(Errno::ECONNREFUSED);
            };
            if queue.len() >= *backlog {
                if nonblock {
                    return Err(Errno::EAGAIN);
                }
                let id = t.id;
                drop(t);
                return Err(self.wait_for(WaitKey::Object(id), None, None));
            }
        }
        s.borrow_mut().name = own;
        // The server side of the connection, waiting in the listener's queue. Its local name
        // is the address the client actually reached.
        let id = self.new_object_id();
        let (tfamily, tname, tsid, tpasscred, tcred) = {
            let t = target.borrow();
            (t.family, t.name.clone(), t.sid, t.passcred, t.peer_cred)
        };
        let server = Rc::new(RefCell::new(UnixSocket::new(id, tfamily, ty)));
        // Each end of a local connection knows the other's credentials: the server's end the
        // client's now, the client the listener's.
        if tfamily == AF_UNIX {
            server.borrow_mut().peer_cred = Some(self.peer_ucred(tid));
            s.borrow_mut().peer_cred = tcred;
        }
        // The server's end asks for credentials as its listener does now, at the connection,
        // whatever the listener asks later (Linux 6.18 seen): what the client sends before the
        // `accept` carries them.
        server.borrow_mut().passcred = tpasscred;
        // The server's end has the listener's label; each end's peer label is the other's.
        {
            let (mut sv, mut cl) = (server.borrow_mut(), s.borrow_mut());
            sv.sid = tsid;
            sv.peer_sid = cl.sid;
            cl.peer_sid = tsid;
        }
        server.borrow_mut().name = match (&tname, &name) {
            (Some(SockName::Inet(l)), SockName::Inet(dst)) => {
                let ip = if dst.ip().is_unspecified() {
                    Self::loopback(tfamily)
                } else {
                    dst.ip()
                };
                Some(SockName::Inet(SocketAddr::new(ip, l.port())))
            }
            _ => tname,
        };
        Self::unix_pair(&s, &server);
        if let UnixState::Listening { queue, .. } = &mut target.borrow_mut().state {
            queue.push_back(server);
        }
        touch(self, &target);
        Ok(0)
    }

    /// `connect` to another host, through the provider. A TCP socket becomes a provider
    /// connection (its description switches to `FileKind::Inet`, so every descriptor and epoll
    /// interest follows); a UDP socket gets a remote default peer on its network half.
    fn connect_remote(
        &mut self,
        tid: Tid,
        fd: u64,
        s: &UnixRef,
        a: SocketAddr,
        nonblock: bool,
    ) -> SysResult {
        if self.net.is_none() {
            return Err(Errno::ENETUNREACH);
        }
        let dst = unmap(a);
        let (family, ty, bound) = {
            let b = s.borrow();
            let bound = match &b.name {
                Some(SockName::Inet(l)) => Some(*l),
                _ => None,
            };
            (b.family, b.ty, bound)
        };
        if bound.is_some_and(|l| is_loopback(l.ip())) && !is_loopback(dst.ip()) {
            // A socket bound to the loopback cannot reach other hosts.
            return Err(Errno::EINVAL);
        }
        let any = SocketAddr::new(wildcard(family), 0);
        if ty == SockType::Dgram {
            let ns = self.attach_net(s, bound.unwrap_or(any))?;
            if let Some(provider) = self.net.as_mut() {
                provider.connect(&ns, dst)?;
            }
            let local = ns.borrow().local;
            let mut b = s.borrow_mut();
            b.peer = std::rc::Weak::new();
            b.peer_name = None;
            let named = matches!(&b.name, Some(SockName::Inet(a)) if !a.ip().is_unspecified());
            if !named && local.is_some() {
                b.name = local.map(SockName::Inet);
            }
            return Ok(0);
        }
        if matches!(s.borrow().state, UnixState::Connected) {
            return Err(Errno::EISCONN);
        }
        if matches!(s.borrow().state, UnixState::Listening { .. }) {
            return Err(Errno::EINVAL);
        }
        let half = s.borrow_mut().net.take();
        let ns = match half {
            Some(ns) => ns,
            None => {
                let b = s.borrow();
                let ns = NetSocket::new(b.id, Proto::Tcp, family == AF_INET6).shared();
                inherit_options(&b, &mut ns.borrow_mut());
                ns
            }
        };
        // No longer a loopback name: it is a connection to another host now.
        let reg = s.borrow_mut().reg.take();
        if let Some(key) = reg {
            self.unix_names.remove(&key);
        }
        let started = match self.net.as_mut() {
            Some(provider) => provider.connect(&ns, dst),
            None => Err(Errno::ENETUNREACH),
        };
        if let Err(e) = started {
            self.inet_closed(&ns);
            return Err(e);
        }
        self.file(tid, fd)?.borrow_mut().kind = FileKind::Inet(ns.clone());
        if nonblock {
            return Err(Errno::EINPROGRESS);
        }
        let id = {
            let mut n = ns.borrow_mut();
            n.connect_waiter = true;
            n.id
        };
        Err(self.wait_for(WaitKey::Object(id), None, None))
    }

    /// `connect` on a provider connection: a blocking `connect` restarting, or a repeated one.
    fn connect_again(&mut self, ns: &NetRef, nonblock: bool) -> SysResult {
        let mut n = ns.borrow_mut();
        match n.state {
            NetState::Connecting if n.connect_waiter && !nonblock => {
                let id = n.id;
                drop(n);
                Err(self.wait_for(WaitKey::Object(id), None, None))
            }
            NetState::Connecting => Err(Errno::EALREADY),
            NetState::Connected if n.connect_waiter => {
                n.connect_waiter = false;
                Ok(0)
            }
            NetState::Failed => {
                n.connect_waiter = false;
                Err(n.error.take().unwrap_or(Errno::ECONNREFUSED))
            }
            _ => Err(Errno::EISCONN),
        }
    }

    pub(crate) fn sys_getsockname(
        &mut self,
        tid: Tid,
        fd: u64,
        addr: u64,
        addrlen: u64,
        peer: bool,
    ) -> SysResult {
        if let Some((n, _)) = self.netlink_of(tid, fd)? {
            return self.netlink_name(tid, &n, addr, addrlen, peer);
        }
        let s = match self.any_sock(tid, fd)? {
            (Sock::Local(s), _) => s,
            (Sock::Net(ns), _) => {
                let n = ns.borrow();
                let family = if n.v6 { AF_INET6 } else { AF_INET };
                let name = if peer {
                    if n.state != NetState::Connected {
                        return Err(Errno::ENOTCONN);
                    }
                    n.remote
                } else {
                    n.local
                };
                drop(n);
                let bytes = encode(name.map(SockName::Inet).as_ref(), family);
                self.put_sockaddr(tid, addr, addrlen, &bytes)?;
                return Ok(0);
            }
        };
        let family = s.borrow().family;
        let name = if peer {
            let b = s.borrow();
            let remote_peer = b.net.as_ref().and_then(|n| {
                let n = n.borrow();
                (n.state == NetState::Connected)
                    .then_some(n.remote)
                    .flatten()
            });
            if let Some(r) = remote_peer.or(b.udp_peer()) {
                Some(SockName::Inet(r))
            } else if !matches!(b.state, UnixState::Connected) && b.peer.upgrade().is_none() {
                return Err(Errno::ENOTCONN);
            } else {
                b.peer
                    .upgrade()
                    .and_then(|p| p.borrow().name.clone())
                    .or_else(|| b.peer_name.clone())
            }
        } else {
            s.borrow().name.clone()
        };
        self.put_sockaddr(tid, addr, addrlen, &encode(name.as_ref(), family))?;
        Ok(0)
    }

    /// Common send path (`sendto`, `sendmsg`).
    fn sock_send(
        &mut self,
        tid: Tid,
        fd: u64,
        data: &[u8],
        flags: u64,
        dest: Option<SockName>,
        scm: Scm,
    ) -> SysResult {
        #[cfg(feature = "bpf")]
        let dest = match self.bpf_send_addr(tid, fd, dest) {
            Ok(d) => d,
            Err(e) => {
                self.release_files(scm.fds);
                return Err(e);
            }
        };
        let (sock, nb) = self.any_sock(tid, fd)?;
        let nonblock = nb || flags & MSG_DONTWAIT != 0;
        let result = match sock {
            Sock::Net(ns) => {
                self.release_files(scm.fds);
                self.inet_send(&ns, data, nonblock)
            }
            Sock::Local(s) => self.local_send(tid, &s, data, nonblock, dest, scm),
        };
        match result {
            Err(Errno::EPIPE) => {
                if flags & MSG_NOSIGNAL == 0 {
                    let _ = self.send_to_thread(tid, signal::SIGPIPE);
                }
                Err(Errno::EPIPE)
            }
            r => r.map(|n| n as u64),
        }
    }

    /// Sends on an in-kernel socket (a UDP datagram for another host goes to its network half).
    /// `write` and its kin come here too, with no destination and nothing beside the bytes.
    pub(super) fn local_send(
        &mut self,
        tid: Tid,
        s: &UnixRef,
        data: &[u8],
        nonblock: bool,
        dest: Option<SockName>,
        scm: Scm,
    ) -> Result<usize, Errno> {
        // Unless delivered in-kernel, descriptions in flight go nowhere.
        match self.local_route(tid, s, data, nonblock, dest) {
            Ok(Route::Socket(to)) => self.unix_send_with(tid, s, data, to, nonblock, scm),
            Ok(Route::Done(n)) => {
                self.release_files(scm.fds);
                Ok(n)
            }
            Err(e) => {
                self.release_files(scm.fds);
                Err(e)
            }
        }
    }

    /// Where [`Kernel::local_send`] delivers.
    fn local_route(
        &mut self,
        tid: Tid,
        s: &UnixRef,
        data: &[u8],
        nonblock: bool,
        dest: Option<SockName>,
    ) -> Result<Route, Errno> {
        let (family, ty, icmp) = {
            let b = s.borrow();
            (b.family, b.ty, b.icmp)
        };
        if icmp {
            return self.icmp_send(s, data, dest, nonblock).map(Route::Done);
        }
        // A local datagram or seqpacket sent by a socket that asks for credentials and has no
        // name gets one, so that its receiver can answer (Linux 6.18 seen).
        if family == AF_UNIX && ty != SockType::Stream {
            self.unix_autobind_for_creds(s)?;
        }
        if ty == SockType::Dgram && std::mem::take(&mut s.borrow_mut().reset_pending) {
            return Err(Errno::ECONNREFUSED);
        }
        // A connected UDP socket sends to an address: whoever is bound there now.
        let connected = match (&dest, Self::remote_peer(s)) {
            (None, None) => s.borrow().udp_peer(),
            _ => None,
        };
        if let Some(a) = connected
            && !s.borrow().write_shut
        {
            return Ok(match self.lookup_inet(a, false) {
                Some(t) => {
                    let own = s.borrow().name.clone();
                    Route::Socket(Some((t, own)))
                }
                None => {
                    // The datagram is lost, and the socket's next call is told.
                    s.borrow_mut().reset_pending = true;
                    touch(self, s);
                    Route::Done(data.len())
                }
            });
        }
        let to = match dest {
            Some(SockName::Inet(a)) if ty == SockType::Dgram && !self.this_host(a.ip()) => {
                return self
                    .udp_send_remote(s, data, Some(unmap(a)), nonblock)
                    .map(Route::Done);
            }
            Some(name) if ty == SockType::Dgram => {
                if let SockName::Inet(a) = &name {
                    self.autobind(s, self.source_for(a.ip()))?;
                }
                match self.lookup_sock(tid, &name, false) {
                    Ok(t) => Some((t, self.heard_from(s, &name))),
                    Err(Errno::ECONNREFUSED)
                        if family != AF_UNIX && self.to_provider(&name, false) =>
                    {
                        if let SockName::Inet(a) = name {
                            let to = unmap(Self::concrete(a, family));
                            return self
                                .udp_send_remote(s, data, Some(to), nonblock)
                                .map(Route::Done);
                        }
                        return Ok(Route::Done(data.len()));
                    }
                    // UDP to a closed local port: the datagram is lost.
                    Err(Errno::ECONNREFUSED) if family != AF_UNIX => {
                        return Ok(Route::Done(data.len()));
                    }
                    Err(e) => return Err(e),
                }
            }
            Some(_) if family == AF_UNIX => return Err(Errno::EISCONN),
            None if ty == SockType::Dgram && Self::remote_peer(s).is_some() => {
                return self
                    .udp_send_remote(s, data, None, nonblock)
                    .map(Route::Done);
            }
            _ => None,
        };
        Ok(Route::Socket(to))
    }

    /// The remote default peer of a UDP socket connected to another host.
    fn remote_peer(s: &UnixRef) -> Option<SocketAddr> {
        let b = s.borrow();
        let n = b.net.as_ref()?.borrow();
        (n.state == NetState::Connected)
            .then_some(n.remote)
            .flatten()
    }

    /// Queues a datagram for another host on `s`'s network half (attached on first use).
    fn udp_send_remote(
        &mut self,
        s: &UnixRef,
        data: &[u8],
        to: Option<SocketAddr>,
        nonblock: bool,
    ) -> Result<usize, Errno> {
        /// The largest UDP payload over IPv4.
        const MAX_DATAGRAM: usize = 65_507;
        if data.len() > MAX_DATAGRAM {
            return Err(Errno::EMSGSIZE);
        }
        let (family, bound) = {
            let b = s.borrow();
            let bound = match &b.name {
                Some(SockName::Inet(l)) => Some(*l),
                _ => None,
            };
            (b.family, bound)
        };
        // A socket bound to the loopback reaches only the loopback; with no address, the
        // destination is the connected peer's.
        let dest = to.or_else(|| Self::remote_peer(s));
        if bound.is_some_and(|l| is_loopback(l.ip())) && dest.is_none_or(|t| !is_loopback(t.ip())) {
            return Err(Errno::EINVAL);
        }
        if self.net.is_none() {
            return Err(Errno::ENETUNREACH);
        }
        let ns = self.attach_net(s, bound.unwrap_or(SocketAddr::new(wildcard(family), 0)))?;
        if bound.is_none() {
            // Implicitly bound now: the provider chose the port.
            let local = ns.borrow().local;
            s.borrow_mut().name = local.map(SockName::Inet);
        }
        {
            let mut n = ns.borrow_mut();
            if n.dgrams_out.len() >= crate::net::DGRAM_QUEUE {
                if nonblock {
                    return Err(Errno::EAGAIN);
                }
                let (id, timeout) = (n.id, n.sndtimeo);
                drop(n);
                return Err(self.wait_sock(id, timeout));
            }
            n.dgrams_out.push_back((data.to_vec(), to));
            n.touch();
        }
        self.net_kick(&ns);
        Ok(data.len())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_sendto(
        &mut self,
        tid: Tid,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        dest: u64,
        destlen: u64,
    ) -> SysResult {
        if let Some((n, _)) = self.netlink_of(tid, fd)? {
            let data = read_bytes(
                self.mm(tid).borrow_mut().mem.as_mut(),
                buf,
                crate::uaccess::io_len(len),
            )?;
            return self.netlink_send(tid, &n, &data).map(|n| n as u64);
        }
        let family = self.sock_family(tid, fd)?;
        let data = read_bytes(
            self.mm(tid).borrow_mut().mem.as_mut(),
            buf,
            crate::uaccess::io_len(len),
        )?;
        let dest = if dest == 0 {
            None
        } else {
            Some(self.read_addr(tid, dest, destlen, family)?)
        };
        self.sock_send(tid, fd, &data, flags, dest, Scm::default())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_recvfrom(
        &mut self,
        tid: Tid,
        fd: u64,
        buf: u64,
        len: u64,
        flags: u64,
        src: u64,
        srclen: u64,
    ) -> SysResult {
        let mut data = vec![0u8; crate::uaccess::io_len(len)];
        let mut scm = Scm::default();
        let r = self.sock_recv(tid, fd, &mut data, flags, &mut scm);
        // No control buffer: descriptions in flight are discarded, as on Linux.
        self.release_files(scm.fds);
        let (n, from, full, family) = r?;
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &data[..n])?;
        if src != 0 {
            #[cfg(feature = "bpf")]
            let from = self.bpf_recv_addr(tid, fd, from)?;
            let addr = match self.netlink_of(tid, fd)? {
                Some((nl, _)) => Self::netlink_source(&nl),
                None => encode(from.as_ref(), family),
            };
            self.put_sockaddr(tid, src, srclen, &addr)?;
        }
        Ok(received(n, full, flags))
    }

    /// The address family of a socket descriptor.
    fn sock_family(&self, tid: Tid, fd: u64) -> Result<u16, Errno> {
        Ok(match self.any_sock(tid, fd)? {
            (Sock::Local(s), _) => s.borrow().family,
            (Sock::Net(n), _) => {
                if n.borrow().v6 {
                    AF_INET6
                } else {
                    AF_INET
                }
            }
        })
    }

    /// Common receive path (`recvfrom`, `recvmsg`): (bytes, source, the message's whole length,
    /// family). A datagram longer than `buf` was truncated to it.
    fn sock_recv(
        &mut self,
        tid: Tid,
        fd: u64,
        buf: &mut [u8],
        flags: u64,
        scm: &mut Scm,
    ) -> Result<(usize, Option<SockName>, usize, u16), Errno> {
        if let Some((n, nb)) = self.netlink_of(tid, fd)? {
            let nonblock = nb || flags & MSG_DONTWAIT != 0;
            let (len, full) = self.netlink_recv(&n, buf, flags & MSG_PEEK != 0, nonblock)?;
            return Ok((len, None, full, super::netlink::AF_NETLINK));
        }
        let (sock, nb) = self.any_sock(tid, fd)?;
        let nonblock = nb || flags & MSG_DONTWAIT != 0;
        let peek = flags & MSG_PEEK != 0;
        match sock {
            Sock::Net(ns) => {
                let n = self.inet_recv(&ns, buf, peek, nonblock)?;
                let b = ns.borrow();
                let family = if b.v6 { AF_INET6 } else { AF_INET };
                Ok((n, b.remote.map(SockName::Inet), n, family))
            }
            Sock::Local(s) => {
                let family = s.borrow().family;
                let (n, from, full) = self.unix_recv_with(&s, buf, peek, nonblock, scm)?;
                let from = from.or_else(|| {
                    s.borrow()
                        .peer
                        .upgrade()
                        .and_then(|p| p.borrow().name.clone())
                });
                Ok((n, from, full, family))
            }
        }
    }

    fn msghdr(&self, tid: Tid, msg: u64) -> Result<[u8; MSGHDR_SIZE], Errno> {
        read_array(self.mm(tid).borrow_mut().mem.as_mut(), msg)
    }

    fn msg_iovs(&self, tid: Tid, h: &[u8; MSGHDR_SIZE]) -> Result<Vec<Iovec>, Errno> {
        let get = |at: usize| u64::from_le_bytes(h[at..at + 8].try_into().unwrap_or_default());
        let (iov, cnt) = (get(16), get(24));
        if cnt > 1024 {
            return Err(Errno::EMSGSIZE);
        }
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        (0..cnt)
            .map(|i| {
                Ok(Iovec::from_bytes(&read_array::<16>(
                    mm.mem.as_mut(),
                    iov + 16 * i,
                )?))
            })
            .collect()
    }

    pub(crate) fn sys_sendmsg(&mut self, tid: Tid, fd: u64, msg: u64, flags: u64) -> SysResult {
        let netlink = self.netlink_of(tid, fd)?;
        let family = match netlink {
            Some(_) => super::netlink::AF_NETLINK,
            None => self.sock_family(tid, fd)?,
        };
        let h = self.msghdr(tid, msg)?;
        let get = |at: usize| u64::from_le_bytes(h[at..at + 8].try_into().unwrap_or_default());
        let (name, namelen) = (
            get(0),
            u64::from(u32::from_le_bytes(h[8..12].try_into().unwrap_or_default())),
        );
        // Gathered whole like `writev`, and capped like it: at most `MAX_IO` bytes in all.
        let mut data = Vec::new();
        for v in self.msg_iovs(tid, &h)? {
            let room = crate::uaccess::MAX_IO.saturating_sub(data.len());
            data.extend(read_bytes(
                self.mm(tid).borrow_mut().mem.as_mut(),
                v.base,
                crate::uaccess::io_len(v.len).min(room),
            )?);
        }
        let scm = if get(40) == 0 {
            Scm::default()
        } else if netlink.is_none() && family == AF_UNIX {
            self.scm_in(tid, get(32), get(40))?
        } else {
            // Ancillary data on other families (IP_PKTINFO, ...) is not supported.
            return Err(Errno::EOPNOTSUPP);
        };
        if let Some((n, _)) = netlink {
            // The destination can only be the kernel.
            let _ = (name, namelen);
            return self.netlink_send(tid, &n, &data).map(|n| n as u64);
        }
        let dest = if name == 0 {
            None
        } else {
            match self.read_addr(tid, name, namelen, family) {
                Ok(a) => Some(a),
                Err(e) => {
                    self.release_files(scm.fds);
                    return Err(e);
                }
            }
        };
        self.sock_send(tid, fd, &data, flags, dest, scm)
    }

    /// What a `sendmsg` on a local socket passes beside its bytes, from its control buffer: the
    /// descriptions (`SCM_RIGHTS`) and the credentials it claims (`SCM_CREDENTIALS`; of several,
    /// the last).
    fn scm_in(&mut self, tid: Tid, control: u64, len: u64) -> Result<Scm, Errno> {
        if len > 64 * 1024 {
            return Err(Errno::ENOBUFS);
        }
        let buf = read_bytes(
            self.mm(tid).borrow_mut().mem.as_mut(),
            control,
            len as usize,
        )?;
        let mut scm = Scm::default();
        let mut at = 0;
        let mut bad = None;
        while at + CMSG_HDR <= buf.len() {
            let word = |i: usize| u32::from_le_bytes(buf[i..i + 4].try_into().unwrap_or_default());
            let clen = u64::from_le_bytes(buf[at..at + 8].try_into().unwrap_or_default());
            let (level, ty) = (u64::from(word(at + 8)), word(at + 12));
            let Some(end) = usize::try_from(clen)
                .ok()
                .filter(|&c| c >= CMSG_HDR)
                .and_then(|c| at.checked_add(c))
                .filter(|&e| e <= buf.len())
            else {
                bad = Some(Errno::EINVAL);
                break;
            };
            match (level, ty) {
                (SOL_SOCKET, SCM_RIGHTS) => {
                    for raw in buf[at + CMSG_HDR..end].as_chunks::<4>().0 {
                        if scm.fds.len() >= SCM_MAX_FD {
                            bad = Some(Errno::EINVAL);
                            break;
                        }
                        let fd = i32::from_le_bytes(*raw);
                        match self.fds(tid).borrow().get(fd) {
                            Ok(f) => scm.fds.push(f),
                            Err(e) => {
                                bad = Some(e);
                                break;
                            }
                        }
                    }
                }
                (SOL_SOCKET, SCM_CREDENTIALS) => match buf[at + CMSG_HDR..end] {
                    [p0, p1, p2, p3, u0, u1, u2, u3, g0, g1, g2, g3] => {
                        let claim = Ucred {
                            pid: u32::from_le_bytes([p0, p1, p2, p3]),
                            uid: u32::from_le_bytes([u0, u1, u2, u3]),
                            gid: u32::from_le_bytes([g0, g1, g2, g3]),
                        };
                        match self.may_claim(tid, claim) {
                            Ok(()) => scm.creds = Some(claim),
                            Err(e) => bad = Some(e),
                        }
                    }
                    // Exactly one `struct ucred` (Linux 6.18 seen).
                    _ => bad = Some(Errno::EINVAL),
                },
                _ => bad = Some(Errno::EINVAL),
            }
            if bad.is_some() {
                break;
            }
            at += cmsg_align(end - at);
        }
        match bad {
            Some(e) => {
                self.release_files(scm.fds);
                Err(e)
            }
            None => Ok(scm),
        }
    }

    /// Whether thread `tid` may send credentials `claim` (Linux 6.18 seen): its own process,
    /// or any with `CAP_SYS_ADMIN`; one of its real, effective and saved user ids, or any with
    /// `CAP_SETUID`; likewise its group ids and `CAP_SETGID`. Otherwise `EPERM`; a process that
    /// does not exist, `ESRCH`. An id of -1 is no id: `EINVAL`, before anything else.
    fn may_claim(&mut self, tid: Tid, claim: Ucred) -> Result<(), Errno> {
        use wasmshim_linux_abi::consts::capability::{CAP_SETGID, CAP_SETUID, CAP_SYS_ADMIN};
        if claim.uid == u32::MAX || claim.gid == u32::MAX {
            return Err(Errno::EINVAL);
        }
        let own = self.pid_of(tid);
        let c = self.creds(tid);
        let (uid_own, gid_own) = (
            [c.ruid, c.euid, c.suid].contains(&claim.uid),
            [c.rgid, c.egid, c.sgid].contains(&claim.gid),
        );
        // The capabilities are asked only where they are needed, as Linux asks them.
        let allowed = (claim.pid == own || self.capable(tid, CAP_SYS_ADMIN))
            && (uid_own || self.capable(tid, CAP_SETUID))
            && (gid_own || self.capable(tid, CAP_SETGID));
        if !allowed {
            return Err(Errno::EPERM);
        }
        if !self.procs.contains_key(&claim.pid) {
            return Err(Errno::ESRCH);
        }
        Ok(())
    }

    /// Delivers received descriptions (`SCM_RIGHTS`) into the receiver's descriptor table and
    /// puts their control message after what `ctl` holds, as many as fit (Linux's
    /// `scm_detach_fds`): those that do not are closed, and `ctl` says it was cut short.
    fn rights_out(&mut self, tid: Tid, ctl: &mut ControlOut, mut fds: Vec<FileRef>, flags: u64) {
        if fds.is_empty() {
            return;
        }
        let room = ctl.room().saturating_sub(CMSG_HDR) / 4;
        if fds.len() > room {
            ctl.ctrunc = true;
        }
        let dropped = fds.split_off(fds.len().min(room));
        self.release_files(dropped);
        let cloexec = flags & MSG_CMSG_CLOEXEC != 0;
        let mut installed = Vec::with_capacity(fds.len());
        for f in fds {
            let r = self.fds(tid).borrow_mut().insert(f.clone(), cloexec, 0);
            match r {
                Ok(fd) => installed.push(fd),
                Err(_) => self.release_file(&f),
            }
        }
        if !installed.is_empty() {
            let data: Vec<u8> = installed.iter().flat_map(|fd| fd.to_le_bytes()).collect();
            ctl.put(SOL_SOCKET as u32, SCM_RIGHTS, &data);
        }
    }

    /// `IP_RECVTTL` / `IPV6_RECVHOPLIMIT`: after a datagram whose TTL / hop limit is known, the
    /// `IP_TTL` / `IPV6_HOPLIMIT` control message (an `int`) the socket asked for, as (level,
    /// type, value).
    fn hop_limit(&self, tid: Tid, fd: u64) -> Option<(u32, u32, i32)> {
        /// `IP_RECVTTL` and the `IP_TTL` control message; `IPV6_RECVHOPLIMIT`, `IPV6_HOPLIMIT`.
        const IP_RECVTTL: u64 = 12;
        const IPV6_RECVHOPLIMIT: u64 = 51;
        const IPV6_HOPLIMIT: u32 = 52;
        const IPV6_2292HOPLIMIT: u32 = 8;
        let Ok((Sock::Local(s), _)) = self.any_sock(tid, fd) else {
            return None;
        };
        let b = s.borrow();
        let hops = i32::from(b.last_hops?);
        let asked = |level, opt| b.opts.get(&(level, opt)).is_some_and(|&v| v != 0);
        match b.family {
            AF_INET if asked(IPPROTO_IP, IP_RECVTTL) => {
                Some((IPPROTO_IP as u32, IP_TTL as u32, hops))
            }
            AF_INET6 if asked(IPPROTO_IPV6, IPV6_RECVHOPLIMIT) => {
                Some((IPPROTO_IPV6 as u32, IPV6_HOPLIMIT, hops))
            }
            // RFC 2292's older API, which busybox `ping -6` uses: the control message has the
            // option's own number.
            AF_INET6 if asked(IPPROTO_IPV6, u64::from(IPV6_2292HOPLIMIT)) => {
                Some((IPPROTO_IPV6 as u32, IPV6_2292HOPLIMIT, hops))
            }
            _ => None,
        }
    }

    pub(crate) fn sys_recvmsg(&mut self, tid: Tid, fd: u64, msg: u64, flags: u64) -> SysResult {
        let h = self.msghdr(tid, msg)?;
        let iovs = self.msg_iovs(tid, &h)?;
        // The guest's lengths may add up past 2^64: the sum saturates (it is capped anyway).
        let total = iovs.iter().fold(0u64, |t, v| t.saturating_add(v.len));
        let mut data = vec![0u8; crate::uaccess::io_len(total)];
        let mut scm = Scm::default();
        let (n, from, full, family) = self.sock_recv(tid, fd, &mut data, flags, &mut scm)?;
        let trunc = full > n;
        let netlink = self.netlink_of(tid, fd)?.map(|(nl, _)| nl);
        // The credentials first, then the descriptions, whatever order they were sent in
        // (Linux 6.18 seen). A netlink socket's messages come from the kernel.
        let mut ctl = ControlOut::new(&h);
        let creds = match &netlink {
            Some(nl) => nl.borrow().passcred.then_some(Ucred::ZERO),
            None => scm.creds,
        };
        if let Some(c) = creds {
            ctl.put(SOL_SOCKET as u32, SCM_CREDENTIALS, &c.to_bytes());
        }
        self.rights_out(tid, &mut ctl, scm.fds, flags);
        if let Some((level, ty, hops)) = self.hop_limit(tid, fd) {
            ctl.put(level, ty, &hops.to_le_bytes());
        }
        {
            let mm = self.mm(tid);
            let mut m = mm.borrow_mut();
            if !ctl.out.is_empty() {
                write_bytes(m.mem.as_mut(), ctl.control, &ctl.out)?;
            }
            crate::uaccess::write_u64(m.mem.as_mut(), msg + 40, ctl.out.len() as u64)?;
        }
        let ctrunc = if ctl.ctrunc { MSG_CTRUNC } else { 0 };
        let mut off = 0;
        for v in &iovs {
            if off >= n {
                break;
            }
            let take = crate::uaccess::host_len(v.len).min(n - off);
            write_bytes(
                self.mm(tid).borrow_mut().mem.as_mut(),
                v.base,
                &data[off..off + take],
            )?;
            off += take;
        }
        let name = u64::from_le_bytes(h[0..8].try_into().unwrap_or_default());
        #[cfg(feature = "bpf")]
        let from = if name != 0 && netlink.is_none() {
            self.bpf_recv_addr(tid, fd, from)?
        } else {
            from
        };
        let mm = self.mm(tid);
        let mut m = mm.borrow_mut();
        if name != 0 {
            let addr = match &netlink {
                Some(nl) => Self::netlink_source(nl),
                None => encode(from.as_ref(), family),
            };
            let cap = u32::from_le_bytes(h[8..12].try_into().unwrap_or_default()) as usize;
            write_bytes(m.mem.as_mut(), name, &addr[..addr.len().min(cap)])?;
            write_u32(m.mem.as_mut(), msg + 8, addr.len() as u32)?;
        }
        write_u32(
            m.mem.as_mut(),
            msg + 48,
            if trunc { MSG_TRUNC as u32 } else { 0 } | ctrunc,
        )?;
        Ok(received(n, full, flags))
    }

    pub(crate) fn sys_shutdown(&mut self, tid: Tid, fd: u64, how: u64) -> SysResult {
        let s = match self.any_sock(tid, fd)? {
            (Sock::Local(s), _) => s,
            (Sock::Net(ns), _) => return self.inet_shutdown(&ns, how),
        };
        if !matches!(s.borrow().state, UnixState::Connected) {
            return Err(Errno::ENOTCONN);
        }
        let peer = s.borrow().peer.upgrade();
        match how {
            0 => s.borrow_mut().read_shut = true,
            1 => s.borrow_mut().write_shut = true,
            2 => {
                let mut b = s.borrow_mut();
                b.read_shut = true;
                b.write_shut = true;
            }
            _ => return Err(Errno::EINVAL),
        }
        if how >= 1
            && let Some(p) = &peer
        {
            p.borrow_mut().read_shut = true;
            touch(self, p);
        }
        touch(self, &s);
        Ok(0)
    }

    /// `getsockopt(fd, level, opt, val, len)`: the kernel's own answer, and the programs
    /// attached for it, if any (one test else).
    pub(crate) fn sys_getsockopt(
        &mut self,
        tid: Tid,
        fd: u64,
        level: u64,
        opt: u64,
        val: u64,
        len: u64,
    ) -> SysResult {
        #[cfg(feature = "bpf")]
        if self.bpf.attached() & (1 << wasmshim_linux_bpf::attach::GETSOCKOPT) != 0 {
            return self.bpf_getsockopt(tid, fd, level, opt, val, len);
        }
        self.getsockopt_own(tid, fd, level, opt, val, len)
    }

    /// `setsockopt(fd, level, opt, val, len)`: the programs attached for it, if any (one
    /// test else), and the kernel's own.
    pub(crate) fn sys_setsockopt(
        &mut self,
        tid: Tid,
        fd: u64,
        level: u64,
        opt: u64,
        val: u64,
        len: u64,
    ) -> SysResult {
        #[cfg(feature = "bpf")]
        if self.bpf.attached() & (1 << wasmshim_linux_bpf::attach::SETSOCKOPT) != 0 {
            return self.bpf_setsockopt(tid, fd, level, opt, val, len);
        }
        self.setsockopt_own(tid, fd, level, opt, &OptSrc::User(val), len)
    }

    /// `n` bytes of a `setsockopt` value, from `off`.
    fn opt_bytes(&self, tid: Tid, src: &OptSrc, off: u64, n: usize) -> Result<Vec<u8>, Errno> {
        match src {
            OptSrc::User(at) => read_bytes(
                self.mm(tid).borrow_mut().mem.as_mut(),
                at.wrapping_add(off),
                n,
            ),
            OptSrc::Kernel(b) => usize::try_from(off)
                .ok()
                .and_then(|o| b.get(o..o.checked_add(n)?))
                .map(<[u8]>::to_vec)
                .ok_or(Errno::EFAULT),
        }
    }

    fn opt_array<const N: usize>(
        &self,
        tid: Tid,
        src: &OptSrc,
        off: u64,
    ) -> Result<[u8; N], Errno> {
        let v = self.opt_bytes(tid, src, off, N)?;
        <[u8; N]>::try_from(v.as_slice()).map_err(|_| Errno::EFAULT)
    }

    fn opt_u32(&self, tid: Tid, src: &OptSrc, off: u64) -> Result<u32, Errno> {
        Ok(u32::from_le_bytes(self.opt_array::<4>(tid, src, off)?))
    }

    /// `getsockopt`, the kernel's own.
    pub(crate) fn getsockopt_own(
        &mut self,
        tid: Tid,
        fd: u64,
        level: u64,
        opt: u64,
        val: u64,
        len: u64,
    ) -> SysResult {
        let int = |v: u32| v.to_le_bytes().to_vec();
        if let Some((n, _)) = self.netlink_of(tid, fd)? {
            return self.netlink_getsockopt(tid, &n, level, opt, val, len);
        }
        let (sock, _) = self.any_sock(tid, fd)?;
        let bytes: Vec<u8> = match sock {
            Sock::Net(ns) => {
                let mut n = ns.borrow_mut();
                match (level, opt) {
                    (SOL_SOCKET, SO_TYPE) => int(1),
                    (SOL_SOCKET, SO_ERROR) => int(u32::from(n.error.take().map_or(0, |e| e.0))),
                    (SOL_SOCKET, SO_SNDBUF) => int(n.tx_cap as u32),
                    (SOL_SOCKET, SO_RCVBUF) => int(n.rx_cap as u32),
                    (SOL_SOCKET, SO_KEEPALIVE) => int(u32::from(n.keepalive)),
                    (SOL_SOCKET, SO_LINGER) => {
                        let mut l = int(u32::from(n.linger_zero));
                        l.extend_from_slice(&[0; 4]);
                        l
                    }
                    (SOL_SOCKET, SO_DOMAIN) => {
                        int(u32::from(if n.v6 { AF_INET6 } else { AF_INET }))
                    }
                    (SOL_SOCKET, SO_PROTOCOL) => int(6),
                    (SOL_SOCKET, SO_PEERSEC) => return Err(Errno::ENOPROTOOPT),
                    (IPPROTO_TCP, TCP_NODELAY) => int(u32::from(n.nodelay)),
                    (SOL_SOCKET, SO_RCVTIMEO | SO_RCVTIMEO_NEW) => timeval(n.rcvtimeo),
                    (SOL_SOCKET, SO_SNDTIMEO | SO_SNDTIMEO_NEW) => timeval(n.sndtimeo),
                    (IPPROTO_IPV6, IPV6_V6ONLY) => int(u32::from(n.v6only)),
                    (SOL_SOCKET, _) | (IPPROTO_TCP, _) | (IPPROTO_IP | IPPROTO_IPV6, _) => {
                        int(n.opts.get(&(level, opt)).copied().unwrap_or(0))
                    }
                    _ => return Err(Errno::ENOPROTOOPT),
                }
            }
            Sock::Local(s) => {
                let mut b = s.borrow_mut();
                match (level, opt) {
                    (SOL_SOCKET, SO_TYPE) => int(b.ty.raw()),
                    (SOL_SOCKET, SO_ERROR)
                        if b.ty == SockType::Dgram && std::mem::take(&mut b.reset_pending) =>
                    {
                        int(u32::from(Errno::ECONNREFUSED.0))
                    }
                    (SOL_SOCKET, SO_ERROR) => int(0),
                    (SOL_SOCKET, SO_SNDBUF | SO_RCVBUF) => {
                        int(crate::objects::unix::UNIX_BUF as u32)
                    }
                    (SOL_SOCKET, SO_ACCEPTCONN) => {
                        int(u32::from(matches!(b.state, UnixState::Listening { .. })))
                    }
                    (SOL_SOCKET, SO_DOMAIN) => int(u32::from(b.family)),
                    (SOL_SOCKET, SO_PROTOCOL) => int(sock_protocol(&b)),
                    (SOL_SOCKET, SO_PEERSEC) => {
                        let context = self.peer_context(&b)?;
                        drop(b);
                        return self.put_peersec(tid, val, len, &context);
                    }
                    (SOL_SOCKET, SO_PASSCRED) if b.family == AF_UNIX => int(u32::from(b.passcred)),
                    (SOL_SOCKET, SO_PEERCRED) => {
                        b.peer_cred.unwrap_or(Ucred::NO_PEER).to_bytes().to_vec()
                    }
                    (IPPROTO_TCP, TCP_NODELAY) => int(u32::from(b.nodelay)),
                    (SOL_SOCKET, SO_RCVTIMEO | SO_RCVTIMEO_NEW) => timeval(b.rcvtimeo),
                    (SOL_SOCKET, SO_SNDTIMEO | SO_SNDTIMEO_NEW) => timeval(b.sndtimeo),
                    (IPPROTO_IPV6, IPV6_V6ONLY) => int(u32::from(b.v6only)),
                    (SOL_SOCKET, _) | (IPPROTO_TCP, _) | (IPPROTO_IP | IPPROTO_IPV6, _) => {
                        int(b.opts.get(&(level, opt)).copied().unwrap_or(0))
                    }
                    _ => return Err(Errno::ENOPROTOOPT),
                }
            }
        };
        self.put_sockopt(tid, level, val, len, &bytes)?;
        Ok(0)
    }

    /// The label of `s`'s peer, as `SO_PEERSEC` gives it: its context and a NUL. A connected
    /// AF_UNIX stream or seqpacket socket has one (both ends of a pair, the ends of a
    /// connection); anything else, or a machine without SELinux, is `ENOPROTOOPT`.
    fn peer_context(&self, s: &UnixSocket) -> Result<Vec<u8>, Errno> {
        if s.family != AF_UNIX || s.ty == SockType::Dgram || s.peer_sid == 0 {
            return Err(Errno::ENOPROTOOPT);
        }
        #[cfg(feature = "selinux")]
        return Ok(self.sel_context(s.peer_sid));
        #[cfg(not(feature = "selinux"))]
        Err(Errno::ENOPROTOOPT)
    }

    /// Copies a peer's label out as socket(7) says of `SO_PEERSEC`: a buffer shorter than the
    /// label is `ERANGE`, and `*optlen` says the length it needs.
    fn put_peersec(&self, tid: Tid, val: u64, lenp: u64, context: &[u8]) -> SysResult {
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let cap = mm.mem.read_u32(lenp).map_err(|_| Errno::EFAULT)? as i32;
        let cap = usize::try_from(cap).map_err(|_| Errno::EINVAL)?;
        let n = context.len() as u32;
        if cap < context.len() {
            write_u32(mm.mem.as_mut(), lenp, n)?;
            return Err(Errno::ERANGE);
        }
        write_bytes(mm.mem.as_mut(), val, context)?;
        write_u32(mm.mem.as_mut(), lenp, n)?;
        Ok(0)
    }

    /// The label a new AF_UNIX socket of `tid` gets: its `sockcreate` attribute, else its
    /// context (0 without SELinux).
    fn socket_sid(&self, tid: Tid) -> u32 {
        #[cfg(feature = "selinux")]
        return self.sel_socket_sid(tid);
        #[cfg(not(feature = "selinux"))]
        {
            let _ = tid;
            0
        }
    }

    /// Copies an option's value out like Linux: `*optlen` (an int; negative is EINVAL) caps the
    /// bytes written, and the length written back is what was copied (net/core/sock.c
    /// `sk_getsockopt`: `if (len > lv) len = lv`). At the IP level a buffer shorter than an
    /// int gets a value below 256 as one byte (net/ipv4/ip_sockglue.c `do_ip_getsockopt`).
    pub(super) fn put_sockopt(
        &self,
        tid: Tid,
        level: u64,
        val: u64,
        lenp: u64,
        bytes: &[u8],
    ) -> Result<(), Errno> {
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let cap = mm.mem.read_u32(lenp).map_err(|_| Errno::EFAULT)? as i32;
        let cap = usize::try_from(cap).map_err(|_| Errno::EINVAL)?;
        let small = <[u8; 4]>::try_from(bytes).is_ok_and(|v| u32::from_le_bytes(v) < 256);
        let n = if level == IPPROTO_IP && small && (1..4).contains(&cap) {
            1
        } else {
            bytes.len().min(cap)
        };
        write_bytes(mm.mem.as_mut(), val, &bytes[..n])?;
        write_u32(mm.mem.as_mut(), lenp, n as u32)
    }

    /// `setsockopt`, the kernel's own: the value read from `src`, `len` bytes long.
    pub(crate) fn setsockopt_own(
        &mut self,
        tid: Tid,
        fd: u64,
        level: u64,
        opt: u64,
        src: &OptSrc,
        len: u64,
    ) -> SysResult {
        /// `SOL_NETLINK`, `IPPROTO_UDP`, `IPPROTO_RAW`.
        const SOL_NETLINK: u64 = 270;
        const IPPROTO_UDP: u64 = 17;
        const IPPROTO_RAW: u64 = 255;
        let netlink = self.netlink_of(tid, fd)?;
        // `optlen` is an int; a negative one is EINVAL (net/socket.c, `__sys_setsockopt`).
        let len = u32::try_from(len as i32).map_err(|_| Errno::EINVAL)?;
        // `SO_ATTACH_BPF`, `SO_ATTACH_REUSEPORT_EBPF`: a program's descriptor, taken to the one
        // place a program is attached, which refuses.
        #[cfg(feature = "bpf")]
        if level == SOL_SOCKET && (opt == 50 || opt == 52) {
            if netlink.is_none() {
                self.any_sock(tid, fd)?;
            }
            if len < 4 {
                return Err(Errno::EINVAL);
            }
            let prog = self.opt_array::<4>(tid, src, 0)?;
            return Err(self.bpf_attach_socket(tid, u32::from_le_bytes(prog), opt == 52));
        }
        if let Some((n, _)) = netlink {
            // The receive buffer, `SO_PASSCRED` and the groups joined are kept; the rest is
            // accepted and tunes nothing. A level the socket has no options at is ENOPROTOOPT
            // (net/netlink/af_netlink.c, `netlink_setsockopt`).
            return match level {
                SOL_SOCKET => {
                    sockopt_int_len(level, opt, len)?;
                    if len >= 4 {
                        let v = self.opt_u32(tid, src, 0)?;
                        self.netlink_setsockopt(tid, &n, opt, v as i32)?;
                    }
                    Ok(0)
                }
                SOL_NETLINK => {
                    let v = if len >= 4 {
                        self.opt_u32(tid, src, 0)?
                    } else {
                        0
                    };
                    self.netlink_membership(tid, &n, opt, v)?;
                    Ok(0)
                }
                _ => Err(Errno::ENOPROTOOPT),
            };
        }
        let (sock, _) = self.any_sock(tid, fd)?;
        // Options at a level the socket does not have: AF_UNIX sockets have only SOL_SOCKET's
        // (net/socket.c: no protocol `setsockopt`, EOPNOTSUPP); IP sockets have the IP,
        // transport and ICMPv6 levels too (anything else is ENOPROTOOPT).
        let unix = matches!(&sock, Sock::Local(s) if s.borrow().family == AF_UNIX);
        match level {
            SOL_SOCKET => {}
            _ if unix => return Err(Errno::EOPNOTSUPP),
            IPPROTO_IP | IPPROTO_IPV6 | IPPROTO_TCP | IPPROTO_UDP | IPPROTO_ICMPV6
            | IPPROTO_RAW => {}
            _ => return Err(Errno::ENOPROTOOPT),
        }
        sockopt_int_len(level, opt, len)?;
        // Credentials pass on local sockets only (Linux 6.18 seen).
        if (level, opt) == (SOL_SOCKET, SO_PASSCRED) && !unix {
            return Err(Errno::EOPNOTSUPP);
        }
        let int = match len {
            // The IP level reads a single byte when that is all there is.
            1..=3 if level == IPPROTO_IP => self
                .opt_bytes(tid, src, 0, 1)?
                .first()
                .copied()
                .map_or(0, u32::from),
            0..=3 => 0,
            _ => self.opt_u32(tid, src, 0)?,
        };
        // SO_RCVTIMEO / SO_SNDTIMEO: a 64-bit `struct timeval` (old and new numbers alike).
        let timeout = if matches!(
            (level, opt),
            (
                SOL_SOCKET,
                SO_RCVTIMEO | SO_SNDTIMEO | SO_RCVTIMEO_NEW | SO_SNDTIMEO_NEW
            )
        ) {
            if len < 16 {
                return Err(Errno::EINVAL);
            }
            let tv: [u8; 16] = self.opt_array::<16>(tid, src, 0)?;
            let sec = i64::from_le_bytes(tv[..8].try_into().unwrap_or_default());
            let usec = i64::from_le_bytes(tv[8..].try_into().unwrap_or_default());
            if sec < 0 || !(0..1_000_000).contains(&usec) {
                return Err(Errno::EDOM);
            }
            let ns = (sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(usec as u64 * 1000);
            Some((ns > 0).then_some(ns))
        } else {
            None
        };
        let receive = matches!(opt, SO_RCVTIMEO | SO_RCVTIMEO_NEW);
        // Integer options are remembered for getsockopt; boolean ones read back as 0 or 1.
        let remembered = (len == 4
            && matches!(level, SOL_SOCKET | IPPROTO_TCP | IPPROTO_IP | IPPROTO_IPV6))
        .then(|| {
            let boolean = matches!(
                (level, opt),
                (SOL_SOCKET, 2 | 6 | 10 | 15) | (IPPROTO_TCP, 3)
            );
            if boolean { u32::from(int != 0) } else { int }
        });
        // The provider half this option applies to, if any.
        let net = match &sock {
            Sock::Net(n) => Some(n.clone()),
            Sock::Local(s) => {
                let mut b = s.borrow_mut();
                let passcred = b.family == AF_UNIX && (level, opt) == (SOL_SOCKET, SO_PASSCRED);
                if let Some(v) = remembered.filter(|_| !passcred) {
                    b.opts.insert((level, opt), v);
                }
                match (level, opt) {
                    _ if passcred => b.passcred = int != 0,
                    (IPPROTO_IPV6, IPV6_V6ONLY) => b.v6only = int != 0,
                    (IPPROTO_TCP, TCP_NODELAY) => b.nodelay = int != 0,
                    _ => {}
                }
                if let Some(t) = timeout {
                    if receive {
                        b.rcvtimeo = t;
                    } else {
                        b.sndtimeo = t;
                    }
                }
                b.net.clone()
            }
        };
        if let (Some(t), Some(n)) = (timeout, &net) {
            let mut b = n.borrow_mut();
            if receive {
                b.rcvtimeo = t;
            } else {
                b.sndtimeo = t;
            }
        }
        // Everything else is accepted: the loopback has no knobs (SO_REUSEADDR is implicit).
        let Some(n) = net else {
            return Ok(0);
        };
        if let Some(v) = remembered {
            n.borrow_mut().opts.insert((level, opt), v);
        }
        let option = match (level, opt) {
            (IPPROTO_TCP, TCP_NODELAY) => {
                n.borrow_mut().nodelay = int != 0;
                Some(NetOption::NoDelay(int != 0))
            }
            (SOL_SOCKET, SO_KEEPALIVE) => {
                n.borrow_mut().keepalive = int != 0;
                Some(NetOption::KeepAlive(int != 0))
            }
            (SOL_SOCKET, SO_LINGER) if len >= 8 => {
                let secs = self.opt_u32(tid, src, 4)?;
                n.borrow_mut().linger_zero = int != 0 && secs == 0;
                None
            }
            (SOL_SOCKET, SO_SNDBUF) => {
                n.borrow_mut().tx_cap = (int as usize).clamp(4096, 4 << 20);
                None
            }
            (SOL_SOCKET, SO_RCVBUF) => {
                n.borrow_mut().rx_cap = (int as usize).clamp(4096, 4 << 20);
                None
            }
            (IPPROTO_IP, IP_TTL) | (IPPROTO_IPV6, IPV6_UNICAST_HOPS) if int <= 255 => {
                Some(NetOption::HopLimit(int as u8))
            }
            _ => None,
        };
        if let Some(o) = option
            && let Some(provider) = self.net.as_mut()
        {
            provider.set_option(&n, o)?;
        }
        Ok(0)
    }
}

// ---- ICMP echo ("ping") sockets ----
//
// Linux's unprivileged ping sockets (net/ipv4/ping.c): `SOCK_DGRAM` + `IPPROTO_ICMP` (AF_INET)
// or `IPPROTO_ICMPV6` (AF_INET6). The guest sends ICMP echo requests, header first, and
// receives echo replies, header first; the port of the bound address is the echo identifier,
// which the kernel overwrites in every request together with the checksum. Requests to "this
// host" are answered in the kernel; everything else goes to the provider's ICMP socket
// (`Proto::Icmp`), whose identifier is the one on the wire.
//
// Not modelled: the error queue (`IP_RECVERR` is accepted, `MSG_ERRQUEUE` finds nothing), a
// connected socket's `SO_ERROR` from ICMP errors, and identifier clashes between sockets that
// bound the same identifier explicitly on the loopback.

/// The Internet checksum (RFC 1071) of `parts`, concatenated.
fn inet_checksum(parts: &[&[u8]]) -> u16 {
    let mut sum: u32 = 0;
    let mut odd: Option<u8> = None;
    for part in parts {
        for &byte in *part {
            match odd.take() {
                Some(hi) => sum += u32::from(u16::from_be_bytes([hi, byte])),
                None => odd = Some(byte),
            }
        }
    }
    if let Some(hi) = odd {
        sum += u32::from(u16::from_be_bytes([hi, 0]));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

impl Kernel {
    /// `bind` on an ICMP socket: the port is the echo identifier (0: the kernel or the provider
    /// picks one). Loopback addresses stay in the kernel; others bind the provider's socket.
    fn bind_icmp(&mut self, s: &UnixRef, a: SocketAddr) -> Result<(), Errno> {
        if s.borrow().name.is_some() {
            return Err(Errno::EINVAL);
        }
        if self.net.is_some() && !is_loopback(a.ip()) {
            let ns = self.attach_net(s, a)?;
            let ident = ns.borrow().local.map_or(a.port(), |l| l.port());
            s.borrow_mut().name = Some(SockName::Inet(SocketAddr::new(a.ip(), ident)));
            return Ok(());
        }
        if !self.this_host(a.ip()) {
            return Err(Errno::EADDRNOTAVAIL);
        }
        let ident = match a.port() {
            0 => Self::icmp_ident(s),
            i => i,
        };
        s.borrow_mut().name = Some(SockName::Inet(SocketAddr::new(a.ip(), ident)));
        Ok(())
    }

    /// The identifier the kernel picks for a loopback ICMP socket: derived from its object id,
    /// so deterministic, never 0.
    fn icmp_ident(s: &UnixRef) -> u16 {
        (s.borrow().id % 0xffff) as u16 + 1
    }

    /// `connect` on an ICMP socket: a default destination (no traffic).
    fn connect_icmp(&mut self, s: &UnixRef, name: SockName) -> Result<(), Errno> {
        let SockName::Inet(a) = name else {
            return Err(Errno::EINVAL);
        };
        let local = if self.this_host(a.ip()) {
            Self::loopback(s.borrow().family)
        } else {
            wildcard(s.borrow().family)
        };
        if s.borrow().name.is_none() {
            self.bind_icmp(s, SocketAddr::new(local, 0))?;
        }
        s.borrow_mut().peer_name = Some(SockName::Inet(SocketAddr::new(a.ip(), 0)));
        Ok(())
    }

    /// Sends one ICMP echo request on an ICMP socket.
    fn icmp_send(
        &mut self,
        s: &UnixRef,
        data: &[u8],
        dest: Option<SockName>,
        nonblock: bool,
    ) -> Result<usize, Errno> {
        let (family, peer) = {
            let b = s.borrow();
            (b.family, b.peer_name.clone())
        };
        let v6 = family == AF_INET6;
        let request = if v6 { 128 } else { 8 };
        if data.len() < 8 || data[0] != request || data[1] != 0 {
            return Err(Errno::EINVAL);
        }
        let dst = match dest.or(peer) {
            Some(SockName::Inet(a)) => a.ip(),
            Some(_) => return Err(Errno::EINVAL),
            None => return Err(Errno::EDESTADDRREQ),
        };
        if !self.this_host(dst) {
            let to = unmap(SocketAddr::new(dst, 0));
            return self.udp_send_remote(s, data, Some(to), nonblock);
        }
        // This host answers by itself. An unbound socket binds the unspecified address, as
        // Linux's autobind does.
        if s.borrow().name.is_none() {
            self.bind_icmp(s, SocketAddr::new(wildcard(family), 0))?;
        }
        let ident = match &s.borrow().name {
            Some(SockName::Inet(l)) => l.port(),
            _ => 0,
        };
        let from = if dst.is_unspecified() {
            Self::loopback(family)
        } else {
            dst
        };
        let mut reply = data.to_vec();
        reply[0] = if v6 { 129 } else { 0 };
        reply[2..4].fill(0);
        reply[4..6].copy_from_slice(&ident.to_be_bytes());
        let sum = match from {
            IpAddr::V6(a) => {
                // The ICMPv6 pseudo-header: source, destination, length, next header.
                let len = (reply.len() as u32).to_be_bytes();
                inet_checksum(&[&a.octets(), &a.octets(), &len, &[0, 0, 0, 58], &reply])
            }
            IpAddr::V4(_) => inet_checksum(&[&reply]),
        };
        reply[2..4].copy_from_slice(&sum.to_be_bytes());
        {
            let mut b = s.borrow_mut();
            if b.queued() + reply.len() > crate::objects::unix::UNIX_BUF {
                // A full receive queue drops the reply, as Linux does.
                return Ok(data.len());
            }
            b.msgs.push_back(UnixMsg {
                data: reply,
                from: Some(SockName::Inet(SocketAddr::new(from, 0))),
                fds: Vec::new(),
                creds: None,
            });
        }
        touch(self, s);
        Ok(data.len())
    }
}

/// Options set on a socket before it had a network half carry over to it.
fn inherit_options(s: &UnixSocket, n: &mut NetSocket) {
    n.opts = s.opts.clone();
    n.v6only = s.v6only;
    n.nodelay = s.nodelay;
    n.rcvtimeo = s.rcvtimeo;
    n.sndtimeo = s.sndtimeo;
}

/// A timeout as a 64-bit `struct timeval` (zero: none).
fn timeval(ns: Option<u64>) -> Vec<u8> {
    let ns = ns.unwrap_or(0);
    let mut v = (ns / 1_000_000_000).to_le_bytes().to_vec();
    v.extend_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
    v
}

/// `recvmmsg`: after the first datagram, take only what is already queued.
const MSG_WAITFORONE: u64 = 0x10000;
/// `sizeof(struct mmsghdr)`: a `msghdr` (56 bytes) and `msg_len`, padded.
const MMSGHDR_SIZE: u64 = 64;
/// Most messages per call (`UIO_MAXIOV`).
const MMSG_MAX: u64 = 1024;

impl Kernel {
    /// `sendmmsg(fd, msgvec, vlen, flags)`: sends each message like `sendmsg`, recording its
    /// length in `msg_len`. Stops at the first failure: its error if nothing was sent, else the
    /// count (a later message that would block ends the call too).
    pub(crate) fn sys_sendmmsg(
        &mut self,
        tid: Tid,
        fd: u64,
        vec: u64,
        vlen: u64,
        flags: u64,
    ) -> SysResult {
        let mut sent = 0;
        for i in 0..vlen.min(MMSG_MAX) {
            let at = vec + i * MMSGHDR_SIZE;
            match self.sys_sendmsg(tid, fd, at, flags) {
                Ok(n) => {
                    crate::uaccess::write_u32(
                        self.mm(tid).borrow_mut().mem.as_mut(),
                        at + 56,
                        n as u32,
                    )?;
                    sent += 1;
                }
                Err(e) if sent == 0 => return Err(e),
                Err(_) => {
                    // A wait set up by the failed send is not taken.
                    self.cancel_wait();
                    break;
                }
            }
        }
        Ok(sent)
    }

    /// `recvmmsg(fd, msgvec, vlen, flags, timeout)`: receives into each message like `recvmsg`.
    /// Only the first receive may block (and restart); later ones take what is queued, as with
    /// `MSG_WAITFORONE`. The timeout is checked for validity (Linux only looks at it between
    /// datagrams, so it never ends a wait).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sys_recvmmsg(
        &mut self,
        tid: Tid,
        fd: u64,
        vec: u64,
        vlen: u64,
        flags: u64,
        timeout: u64,
    ) -> SysResult {
        if timeout != 0 {
            let ts = wasmshim_linux_abi::structs::Timespec::from_bytes(
                &crate::uaccess::read_array(self.mm(tid).borrow_mut().mem.as_mut(), timeout)?,
            );
            ts.to_nanos_saturating().ok_or(Errno::EINVAL)?;
        }
        let flags = flags & !MSG_WAITFORONE;
        let mut got = 0;
        for i in 0..vlen.min(MMSG_MAX) {
            let at = vec + i * MMSGHDR_SIZE;
            let f = if got == 0 {
                flags
            } else {
                flags | MSG_DONTWAIT
            };
            match self.sys_recvmsg(tid, fd, at, f) {
                Ok(n) => {
                    crate::uaccess::write_u32(
                        self.mm(tid).borrow_mut().mem.as_mut(),
                        at + 56,
                        n as u32,
                    )?;
                    got += 1;
                }
                Err(e) if got == 0 => return Err(e),
                Err(_) => {
                    self.cancel_wait();
                    break;
                }
            }
        }
        Ok(got)
    }
}
