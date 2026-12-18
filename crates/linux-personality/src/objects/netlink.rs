//! `AF_NETLINK` sockets: `NETLINK_ROUTE`, `NETLINK_KOBJECT_UEVENT` and `NETLINK_XFRM`. Route
//! sockets: enough of rtnetlink for programs to list the node's network interfaces and
//! addresses (glibc's `getifaddrs`, so libuv's `uv_interface_addresses`, Node's
//! `os.networkInterfaces()`, Python's `socket.if_nameindex`, `ip link`/`ip addr`).
//!
//! A request is a sequence of `nlmsghdr` messages written with `sendto`/`sendmsg`/`write`;
//! answers are queued as datagrams and read back with `recvmsg`/`recvfrom`/`read`. Implemented:
//! `RTM_GETLINK`, `RTM_GETADDR` and `RTM_GETROUTE` dumps (`NLM_F_DUMP`), which answer with one
//! `RTM_NEWLINK` per interface (one `RTM_NEWADDR` per address, one `RTM_NEWROUTE` per route of
//! the main table, [`routes`]) and then `NLMSG_DONE`. Any other request is answered with
//! `NLMSG_ERROR` `EOPNOTSUPP`, or `EINVAL` for a malformed one. Nothing changes the interfaces,
//! so there are no notifications (multicast groups are accepted and stay silent).
//!
//! A uevent socket (`NETLINK_KOBJECT_UEVENT`) bound to its one multicast group receives the
//! kernel's uevents ([`crate::sysdev`]): from port 0 and group 1, with the kernel's credentials
//! when it asked for them (`SO_PASSCRED`). A message that comes while what is queued is past its
//! receive buffer (`SO_RCVBUF`, `SO_RCVBUFFORCE`; see [`Netlink::multicast`]) is dropped, and a
//! receive once the queue is empty says so once (`ENOBUFS`), as Linux 6.12 was seen to. What a
//! program writes to it is taken and dropped (Linux passes a privileged sender's message on to
//! the group's listeners).
//!
//! An XFRM socket (`NETLINK_XFRM`) sees an empty database of security associations and
//! policies: see [`Netlink::xfrm_request`].

use std::collections::VecDeque;
use std::net::IpAddr;

use wasmshim_linux_abi::Errno;

use crate::objects::{EPOLLERR, EPOLLIN, EPOLLOUT, EPOLLRDNORM, EPOLLWRNORM};

pub const NETLINK_ROUTE: u64 = 0;
/// `NETLINK_KOBJECT_UEVENT`.
pub const NETLINK_KOBJECT_UEVENT: u64 = 15;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const RTM_NEWLINK: u16 = 16;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const NLM_F_MULTI: u16 = 0x2;

const NLM_F_DUMP: u16 = 0x300;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;

const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;
const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;
const IFF_MULTICAST: u32 = 0x1000;
const IFF_LOWER_UP: u32 = 0x1_0000;
const IF_OPER_UP: u8 = 6;
const IF_OPER_UNKNOWN: u8 = 0;
const IFA_F_PERMANENT: u8 = 0x80;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const RTA_DST: u16 = 1;
const RTA_OIF: u16 = 4;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;
const RT_TABLE_MAIN: u8 = 254;
const RTPROT_KERNEL: u8 = 2;
const RTN_UNICAST: u8 = 1;
/// The metric the kernel gives an IPv6 prefix route (`IP6_RT_PRIO_ADDRCONF`).
const IP6_RT_PRIO: u32 = 256;

/// A route of the main table, as Linux makes one for an address it configures: the address's
/// subnet on its interface (`fib_add_ifaddr`, `addrconf_prefix_route`). No gateway is known, so
/// there is no default route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// The network: the address with its host bits cleared.
    pub dst: IpAddr,
    pub dst_len: u8,
    /// The interface index (`lo` is 1).
    pub index: u32,
    pub name: String,
    /// IPv4: the address the route was made for (`src` in `ip route`); IPv6 has none.
    pub prefsrc: Option<IpAddr>,
    /// `RT_SCOPE_LINK` for an IPv4 subnet route, `RT_SCOPE_UNIVERSE` for IPv6.
    pub scope: u8,
    /// IPv6: [`IP6_RT_PRIO`]; IPv4: none (0).
    pub metric: Option<u32>,
}

/// `addr` with the bits past `len` cleared.
fn network(addr: IpAddr, len: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let mask = u32::MAX
                .checked_shl(32 - u32::from(len.min(32)))
                .unwrap_or(0);
            IpAddr::V4((u32::from(a) & mask).into())
        }
        IpAddr::V6(a) => {
            let mask = u128::MAX
                .checked_shl(128 - u32::from(len.min(128)))
                .unwrap_or(0);
            IpAddr::V6((u128::from(a) & mask).into())
        }
    }
}

/// The main table: IPv4 routes first, then IPv6, each in interface and address order, without
/// duplicates. As on Linux, the loopback's IPv4 routes live in the local table (not listed
/// here), and its IPv6 `::1/128` in the main one.
pub fn routes(ifaces: &[NetInterface]) -> Vec<Route> {
    let mut out: Vec<Route> = Vec::new();
    for want_v4 in [true, false] {
        for (index, f, lo) in all(ifaces) {
            for &(addr, len) in &f.addrs {
                if addr.is_ipv4() != want_v4 || (lo && addr.is_ipv4()) {
                    continue;
                }
                let r = Route {
                    dst: network(addr, len),
                    dst_len: len,
                    index,
                    name: f.name.clone(),
                    prefsrc: addr.is_ipv4().then_some(addr),
                    scope: if addr.is_ipv4() {
                        RT_SCOPE_LINK
                    } else {
                        RT_SCOPE_UNIVERSE
                    },
                    metric: (!addr.is_ipv4()).then_some(IP6_RT_PRIO),
                };
                if !out
                    .iter()
                    .any(|o| o.dst == r.dst && o.dst_len == r.dst_len && o.index == r.index)
                {
                    out.push(r);
                }
            }
        }
    }
    out
}

/// An `rtmsg` and its attributes for `r`.
fn route_body(r: &Route) -> Vec<u8> {
    let mut b = vec![
        if r.dst.is_ipv4() { AF_INET } else { AF_INET6 },
        r.dst_len,
        0, // rtm_src_len
        0, // rtm_tos
        RT_TABLE_MAIN,
        RTPROT_KERNEL,
        r.scope,
        RTN_UNICAST,
    ];
    b.extend_from_slice(&0u32.to_le_bytes()); // rtm_flags
    attr(&mut b, RTA_TABLE, &u32::from(RT_TABLE_MAIN).to_le_bytes());
    match r.dst {
        IpAddr::V4(a) => attr(&mut b, RTA_DST, &a.octets()),
        IpAddr::V6(a) => attr(&mut b, RTA_DST, &a.octets()),
    }
    if let Some(m) = r.metric {
        attr(&mut b, RTA_PRIORITY, &m.to_le_bytes());
    }
    if let Some(IpAddr::V4(src)) = r.prefsrc {
        attr(&mut b, RTA_PREFSRC, &src.octets());
    }
    attr(&mut b, RTA_OIF, &r.index.to_le_bytes());
    b
}

/// One network interface as the node presents it (`lo` is always index 1, and implicit).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetInterface {
    pub name: String,
    pub mac: [u8; 6],
    pub mtu: u32,
    /// Addresses with their prefix lengths.
    pub addrs: Vec<(IpAddr, u8)>,
}

impl NetInterface {
    /// `NAME,mac=02:00:00:00:00:01[,mtu=N][,addr=A/P]...` (wasmshim-linux-node's `--iface`).
    pub fn parse(spec: &str) -> Result<Self, String> {
        let mut parts = spec.split(',');
        let name = parts.next().unwrap_or_default().to_owned();
        if name.is_empty() || name.len() > 15 || name == "lo" {
            return Err(format!(
                "--iface {spec}: a name of 1 to 15 bytes other than lo"
            ));
        }
        let mut iface = Self {
            name,
            mac: [0; 6],
            mtu: 1500,
            addrs: Vec::new(),
        };
        for p in parts {
            let (k, v) = p
                .split_once('=')
                .ok_or(format!("--iface {spec}: {p} is not key=value"))?;
            match k {
                "mac" => {
                    let bytes: Vec<u8> = v
                        .split(':')
                        .map(|b| u8::from_str_radix(b, 16))
                        .collect::<Result<_, _>>()
                        .map_err(|_| format!("--iface {spec}: bad mac {v}"))?;
                    iface.mac = bytes
                        .try_into()
                        .map_err(|_| format!("--iface {spec}: bad mac {v}"))?;
                }
                "mtu" => iface.mtu = v.parse().map_err(|_| format!("--iface {spec}: bad mtu"))?,
                "addr" => {
                    let (a, len) = v.split_once('/').unwrap_or((v, ""));
                    let addr: IpAddr = a
                        .parse()
                        .map_err(|_| format!("--iface {spec}: bad address {v}"))?;
                    let max = if addr.is_ipv4() { 32 } else { 128 };
                    let len = if len.is_empty() {
                        max
                    } else {
                        len.parse::<u8>()
                            .ok()
                            .filter(|l| *l <= max)
                            .ok_or(format!("--iface {spec}: bad prefix in {v}"))?
                    };
                    iface.addrs.push((addr, len));
                }
                _ => return Err(format!("--iface {spec}: unknown key {k}")),
            }
        }
        Ok(iface)
    }
}

/// An `AF_NETLINK` socket's state: its port id and the datagrams waiting to be read.
#[derive(Debug, Default)]
pub struct Netlink {
    /// Object id (readiness waits).
    pub id: u64,
    /// The port id (`nl_pid`): set by `bind`, or the process id on first use.
    pub port: u32,
    pub groups: u32,
    /// The protocol: [`NETLINK_ROUTE`], [`NETLINK_KOBJECT_UEVENT`], [`NETLINK_XFRM`] or (the
    /// `netfilter` feature) `NETLINK_NETFILTER`.
    pub protocol: u64,
    pub queue: VecDeque<Vec<u8>>,
    /// Bumped whenever an answer is queued (edge-triggered epoll).
    pub generation: u64,
    /// `SO_PASSCRED`: each message received carries the sender's credentials.
    pub passcred: bool,
    /// The receive buffer as `SO_RCVBUF` reports it, when set (the default else).
    pub rcvbuf: Option<u32>,
    /// A message was dropped for want of room, not yet reported (`ENOBUFS`).
    pub overrun: bool,
}

/// The receive buffer a socket has by default, as `SO_RCVBUF` reports it (Linux's
/// `rmem_default`).
pub const RCVBUF_DEFAULT: u32 = 212_992;

/// What a queued uevent message is charged against the receive buffer beyond its own bytes:
/// the buffer Linux builds one in (`UEVENT_BUFFER_SIZE`; from knowledge, unchecked). Linux
/// charges its buffers' whole size, which is somewhat more.
pub(crate) const UEVENT_BUFFER_SIZE: usize = 2048;

/// What any queued datagram is charged beyond its own bytes: a uevent's buffer, the same for
/// the kernel's answers, whose buffers Linux sizes otherwise (an approximation).
const OVERHEAD: usize = UEVENT_BUFFER_SIZE;

/// The most datagrams one answer queues together: a dump's messages and its `NLMSG_DONE`.
const ANSWER_DATAGRAMS: usize = 2;

impl Netlink {
    /// What its queued messages are charged against its receive buffer.
    fn charged(&self) -> usize {
        self.queue
            .iter()
            .map(|m| m.len().saturating_add(OVERHEAD))
            .fold(0, usize::saturating_add)
    }

    /// Whether its queue is within what [`Netlink::multicast`] and the answers let it hold: all
    /// but its last answer (at most [`ANSWER_DATAGRAMS`]) within its receive buffer, which is
    /// within its bounds (a checkpoint's is checked).
    pub(crate) fn within_its_buffer(&self) -> bool {
        let buf = self.rcvbuf.unwrap_or(RCVBUF_DEFAULT);
        let last = self
            .queue
            .iter()
            .rev()
            .take(ANSWER_DATAGRAMS)
            .map(|m| m.len().saturating_add(OVERHEAD))
            .fold(0, usize::saturating_add);
        (2304..=i32::MAX as u32).contains(&buf) && self.charged() - last <= buf as usize
    }

    /// Queues `datagrams` together, as Linux queues what it sends a socket while what is
    /// queued is within the receive buffer: else they are dropped and the drop remembered, for
    /// the next receive to say (`ENOBUFS`, netlink(7)). One rule for every protocol: a
    /// multicast message, an acknowledgement, an error, an answer, a dump (which Linux makes a
    /// part at a time as it is read, and here whole).
    fn queue_within(&mut self, datagrams: impl IntoIterator<Item = Vec<u8>>) {
        if self.charged() > self.rcvbuf.unwrap_or(RCVBUF_DEFAULT) as usize {
            self.overrun = true;
        } else {
            self.queue.extend(datagrams);
        }
    }

    /// Queues a multicast message under [`Netlink::queue_within`]'s rule. Linux 6.12 was seen to
    /// queue two uevents at the least buffer and drop the rest.
    pub(crate) fn multicast(&mut self, message: &[u8]) {
        self.queue_within([message.to_vec()]);
        self.generation += 1;
    }
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

/// The length of the message whose header starts `data`, if it is well formed: at least a
/// header and no longer than `data` (`NLMSG_OK`, include/uapi/linux/netlink.h). Compared as
/// `u64`, never added to a position, so a length near 2^32 cannot wrap on a 32-bit host.
fn message_len(data: &[u8]) -> Option<usize> {
    let h: &[u8; 4] = data.get(..4)?.try_into().ok()?;
    let len = u32::from_le_bytes(*h);
    (len >= 16 && u64::from(len) <= data.len() as u64).then_some(len as usize)
}

/// How far the next message starts after one of `len` bytes, with `rest` bytes left:
/// `NLMSG_ALIGN(len)`, at most `rest` (net/netlink/af_netlink.c, `netlink_rcv_skb`).
fn message_advance(len: usize, rest: usize) -> usize {
    len.checked_add(3).map_or(rest, |n| n & !3).min(rest)
}

/// Appends one route attribute.
fn attr(out: &mut Vec<u8>, ty: u16, data: &[u8]) {
    out.extend_from_slice(&((4 + data.len()) as u16).to_le_bytes());
    out.extend_from_slice(&ty.to_le_bytes());
    out.extend_from_slice(data);
    out.resize(align4(out.len()), 0);
}

/// One message: header (length filled in) and body.
fn message(ty: u16, flags: u16, seq: u32, port: u32, body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + body.len());
    m.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    m.extend_from_slice(&ty.to_le_bytes());
    m.extend_from_slice(&flags.to_le_bytes());
    m.extend_from_slice(&seq.to_le_bytes());
    m.extend_from_slice(&port.to_le_bytes());
    m.extend_from_slice(body);
    m.resize(align4(m.len()), 0);
    m
}

/// `NETLINK_XFRM`.
pub const NETLINK_XFRM: u64 = 6;
const XFRM_MSG_NEWSA: u16 = 16;
const XFRM_MSG_GETSA: u16 = 18;
const XFRM_MSG_GETPOLICY: u16 = 21;
const XFRM_MSG_ALLOCSPI: u16 = 22;
const XFRM_MSG_UPDPOLICY: u16 = 25;
const XFRM_MSG_UPDSA: u16 = 26;
const XFRM_MSG_FLUSHSA: u16 = 28;
const XFRM_MSG_FLUSHPOLICY: u16 = 29;
const XFRM_MSG_NEWAE: u16 = 30;
const XFRM_MSG_GETAE: u16 = 31;
const XFRM_MSG_MIGRATE: u16 = 33;
const XFRM_MSG_NEWSADINFO: u16 = 34;
const XFRM_MSG_GETSADINFO: u16 = 35;
const XFRM_MSG_NEWSPDINFO: u16 = 36;
const XFRM_MSG_GETSPDINFO: u16 = 37;
const XFRM_MSG_SETDEFAULT: u16 = 39;
const XFRM_MSG_GETDEFAULT: u16 = 40;
/// `struct xfrm_usersa_id`'s size: an address, an SPI, a family and a protocol.
const XFRM_USERSA_ID: usize = 24;
/// `struct xfrm_userpolicy_id`'s size: a selector, an index and a direction.
const XFRM_USERPOLICY_ID: usize = 64;
const NLM_F_ACK: u16 = 0x4;

/// What an XFRM message does here.
enum XfrmKind {
    /// A dump of a kind (`NLM_F_DUMP`), else a get of one by its key.
    Dump,
    /// A flush: the database is empty already.
    Flush,
    /// A count of the database, answered with its reply's type.
    Info(u16),
    /// A message that would add or change state, or ask the kernel for keys: this kernel has no
    /// IPsec transform.
    Refused,
}

/// An XFRM message's least body and what it does here, by its type (`XFRM_MSG_*`,
/// include/uapi/linux/xfrm.h; the least body is the size of the type's structure); `None` for
/// a type outside the family's or one only the kernel sends.
fn xfrm_kind(ty: u16) -> Option<(usize, XfrmKind)> {
    use XfrmKind::*;
    Some(match ty {
        XFRM_MSG_GETSA => (XFRM_USERSA_ID, Dump),
        XFRM_MSG_GETPOLICY => (XFRM_USERPOLICY_ID, Dump),
        XFRM_MSG_FLUSHSA => (1, Flush),
        XFRM_MSG_FLUSHPOLICY => (0, Flush),
        XFRM_MSG_GETSADINFO => (4, Info(XFRM_MSG_NEWSADINFO)),
        XFRM_MSG_GETSPDINFO => (4, Info(XFRM_MSG_NEWSPDINFO)),
        XFRM_MSG_NEWSA..=XFRM_MSG_ALLOCSPI
        | XFRM_MSG_UPDPOLICY..=XFRM_MSG_UPDSA
        | XFRM_MSG_NEWAE..=XFRM_MSG_GETAE
        | XFRM_MSG_MIGRATE
        | XFRM_MSG_NEWSPDINFO
        | XFRM_MSG_SETDEFAULT..=XFRM_MSG_GETDEFAULT => (0, Refused),
        _ => return None,
    })
}

/// The attributes of an empty database's count, as Linux 6.12 was seen to give them at boot:
/// for the associations (`XFRM_MSG_NEWSADINFO`) a count of 0 (`XFRMA_SAD_CNT`) and the hash's
/// buckets, 8 of at most 1048576 (`XFRMA_SAD_HINFO`); for the policies the six counts at 0
/// (`XFRMA_SPD_INFO`), the hash's buckets, 7 of at most 1048576 (`XFRMA_SPD_HINFO`), and the
/// prefix lengths hashed, 32 and 32 for IPv4, 128 and 128 for IPv6 (`XFRMA_SPD_IPV4_HTHRESH`,
/// `XFRMA_SPD_IPV6_HTHRESH`).
fn xfrm_info(b: &mut Vec<u8>, reply: u16) {
    let pair = |a: u32, c: u32| [a.to_le_bytes(), c.to_le_bytes()].concat();
    if reply == XFRM_MSG_NEWSADINFO {
        attr(b, 1, &0u32.to_le_bytes());
        attr(b, 2, &pair(8, 1 << 20));
    } else {
        attr(b, 1, &[0; 24]);
        attr(b, 2, &pair(7, 1 << 20));
        attr(b, 3, &[32, 32]);
        attr(b, 4, &[128, 128]);
    }
}

/// `lo` (index 1) and the configured interfaces (index 2, 3, ...).
pub(crate) fn all(ifaces: &[NetInterface]) -> Vec<(u32, NetInterface, bool)> {
    let lo = NetInterface {
        name: "lo".into(),
        mac: [0; 6],
        mtu: 65536,
        addrs: vec![
            (IpAddr::V4([127, 0, 0, 1].into()), 8),
            (IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 128),
        ],
    };
    std::iter::once((1, lo, true))
        .chain(
            ifaces
                .iter()
                .enumerate()
                .map(|(i, f)| (i as u32 + 2, f.clone(), false)),
        )
        .collect()
}

fn link_body(index: u32, f: &NetInterface, lo: bool) -> Vec<u8> {
    let link = link_facts(lo);
    let mut b = Vec::new();
    b.push(0); // ifi_family: AF_UNSPEC
    b.push(0);
    b.extend_from_slice(&link.ty.to_le_bytes());
    b.extend_from_slice(&(index as i32).to_le_bytes());
    b.extend_from_slice(&link.flags.to_le_bytes());
    b.extend_from_slice(&0u32.to_le_bytes()); // ifi_change
    let mut name = f.name.as_bytes().to_vec();
    name.push(0);
    attr(&mut b, IFLA_IFNAME, &name);
    attr(&mut b, IFLA_MTU, &f.mtu.to_le_bytes());
    attr(&mut b, IFLA_TXQLEN, &link.txqlen.to_le_bytes());
    attr(&mut b, IFLA_OPERSTATE, &[link.operstate]);
    attr(&mut b, IFLA_ADDRESS, &f.mac);
    attr(&mut b, IFLA_BROADCAST, &link.broadcast);
    b
}

/// What a link is beyond its name, address and MTU: one answer for rtnetlink and for `/sys`
/// ([`crate::sysnet`]).
pub(crate) struct LinkFacts {
    /// `ARPHRD_*`.
    pub(crate) ty: u16,
    /// The flags rtnetlink reports (`ifi_flags`), the kernel's state among them
    /// ([`IFF_KERNEL_STATE`]).
    pub(crate) flags: u32,
    /// `IF_OPER_*`, and its name in `/sys`.
    pub(crate) operstate: u8,
    pub(crate) operstate_name: &'static str,
    pub(crate) txqlen: u32,
    pub(crate) broadcast: [u8; 6],
}

/// The flags rtnetlink adds from the link's state to those set on it (`IFF_RUNNING`,
/// `IFF_LOWER_UP`, `IFF_DORMANT`): `/sys`'s `flags` shows only the ones set.
pub(crate) const IFF_KERNEL_STATE: u32 = IFF_RUNNING | IFF_LOWER_UP | 0x2_0000;

/// The facts of `lo` (if `lo`) or of an interface of the configuration: an Ethernet that is up.
pub(crate) fn link_facts(lo: bool) -> LinkFacts {
    if lo {
        LinkFacts {
            ty: ARPHRD_LOOPBACK,
            flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP,
            operstate: IF_OPER_UNKNOWN,
            operstate_name: "unknown",
            txqlen: 1000,
            broadcast: [0; 6],
        }
    } else {
        LinkFacts {
            ty: ARPHRD_ETHER,
            flags: IFF_UP | IFF_BROADCAST | IFF_RUNNING | IFF_MULTICAST | IFF_LOWER_UP,
            operstate: IF_OPER_UP,
            operstate_name: "up",
            txqlen: 1000,
            broadcast: [0xff; 6],
        }
    }
}

fn addr_body(index: u32, f: &NetInterface, lo: bool, addr: IpAddr, len: u8) -> Vec<u8> {
    let mut b = Vec::new();
    let scope = if lo {
        RT_SCOPE_HOST
    } else if matches!(addr, IpAddr::V6(a) if (a.segments()[0] & 0xffc0) == 0xfe80) {
        RT_SCOPE_LINK
    } else {
        RT_SCOPE_UNIVERSE
    };
    b.push(if addr.is_ipv4() { AF_INET } else { AF_INET6 });
    b.push(len);
    b.push(IFA_F_PERMANENT);
    b.push(scope);
    b.extend_from_slice(&index.to_le_bytes());
    match addr {
        IpAddr::V4(a) => {
            attr(&mut b, IFA_ADDRESS, &a.octets());
            attr(&mut b, IFA_LOCAL, &a.octets());
            if !lo && len < 31 {
                let bcast = u32::from(a) | (u32::MAX >> len);
                attr(&mut b, IFA_BROADCAST, &bcast.to_be_bytes());
            }
            let mut label = f.name.as_bytes().to_vec();
            label.push(0);
            attr(&mut b, IFA_LABEL, &label);
        }
        IpAddr::V6(a) => attr(&mut b, IFA_ADDRESS, &a.octets()),
    }
    b
}

impl Netlink {
    /// Handles the messages of one write, queueing the answers. `Err` only for a write too
    /// short to hold a header.
    pub fn request(&mut self, data: &[u8], ifaces: &[NetInterface]) -> Result<(), Errno> {
        if data.len() < 16 {
            return Err(Errno::EINVAL);
        }
        let mut at = 0;
        while data.len() - at >= 16 {
            let h = &data[at..];
            let ty = u16::from_le_bytes([h[4], h[5]]);
            let flags = u16::from_le_bytes([h[6], h[7]]);
            let seq = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
            let Some(len) = message_len(h) else {
                self.error(seq, &h[..16], Errno::EINVAL);
                break;
            };
            let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
            match ty {
                RTM_GETLINK | RTM_GETADDR if dump => {
                    // Asked for one family only (`rtgenmsg`/`ifaddrmsg` family byte)?
                    let family = h.get(16).copied().filter(|_| len > 16).unwrap_or(0);
                    let mut datagram = Vec::new();
                    for (index, f, lo) in all(ifaces) {
                        if ty == RTM_GETLINK {
                            datagram.extend(message(
                                RTM_NEWLINK,
                                NLM_F_MULTI,
                                seq,
                                self.port,
                                &link_body(index, &f, lo),
                            ));
                            continue;
                        }
                        for &(addr, plen) in &f.addrs {
                            let fam = if addr.is_ipv4() { AF_INET } else { AF_INET6 };
                            if family == 0 || family == fam {
                                datagram.extend(message(
                                    RTM_NEWADDR,
                                    NLM_F_MULTI,
                                    seq,
                                    self.port,
                                    &addr_body(index, &f, lo, addr, plen),
                                ));
                            }
                        }
                    }
                    self.dump(datagram, seq);
                }
                RTM_GETROUTE if dump => {
                    // `rtmsg`'s family byte asks for one family only.
                    let family = h.get(16).copied().filter(|_| len > 16).unwrap_or(0);
                    let mut datagram = Vec::new();
                    for r in routes(ifaces) {
                        let fam = if r.dst.is_ipv4() { AF_INET } else { AF_INET6 };
                        if family == 0 || family == fam {
                            datagram.extend(message(
                                RTM_NEWROUTE,
                                NLM_F_MULTI,
                                seq,
                                self.port,
                                &route_body(&r),
                            ));
                        }
                    }
                    self.dump(datagram, seq);
                }
                _ => self.error(seq, &h[..16], Errno::EOPNOTSUPP),
            }
            // `len` is at least a header, so every message moves `at` forward.
            at += message_advance(len, h.len());
        }
        self.generation += 1;
        Ok(())
    }

    /// Handles the messages of one write to an XFRM socket ([`NETLINK_XFRM`]): the database of
    /// security associations and policies, which is empty and stays so. `admin`: whether the
    /// writer holds `CAP_NET_ADMIN`, which every message needs (`EPERM`). A flush is taken; a
    /// dump of either kind answers `NLMSG_DONE` alone, whatever its body; a get of one by its
    /// key finds none (`ESRCH`, from knowledge, unchecked); the counts are answered
    /// (`xfrm_info`); a message that would add or change state, or ask for a key, is
    /// `EOPNOTSUPP`: this kernel has no IPsec transform (Linux checks such a message's length
    /// first, and was seen to answer `EINVAL` for a short `XFRM_MSG_NEWSA`). A type outside the
    /// family's, or a body shorter than its type's structure, is `EINVAL`. A message is
    /// acknowledged only when it asks (`NLM_F_ACK`) or fails, as Linux 6.12 was seen to. `Err`
    /// only for a write too short to hold a header.
    pub fn xfrm_request(&mut self, data: &[u8], admin: bool) -> Result<(), Errno> {
        if data.len() < 16 {
            return Err(Errno::EINVAL);
        }
        let mut at = 0;
        while data.len() - at >= 16 {
            let h = &data[at..];
            let ty = u16::from_le_bytes([h[4], h[5]]);
            let flags = u16::from_le_bytes([h[6], h[7]]);
            let seq = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
            let Some(len) = message_len(h) else {
                self.error(seq, &h[..16], Errno::EINVAL);
                break;
            };
            let body = len - 16;
            let answer = match xfrm_kind(ty) {
                None => Err(Errno::EINVAL),
                Some(_) if !admin => Err(Errno::EPERM),
                // A dump takes any body (Linux 6.12 was seen to dump on an empty one).
                Some((_, XfrmKind::Dump)) if flags & NLM_F_DUMP == NLM_F_DUMP => {
                    self.dump(Vec::new(), seq);
                    Ok(false)
                }
                Some((min, _)) if body < min => Err(Errno::EINVAL),
                // One of each kind is asked for by its key: there is none.
                Some((_, XfrmKind::Dump)) => Err(Errno::ESRCH),
                Some((_, XfrmKind::Flush)) => Ok(true),
                Some((_, XfrmKind::Info(reply))) => {
                    let mut b = 0u32.to_le_bytes().to_vec();
                    xfrm_info(&mut b, reply);
                    self.queue_within([message(reply, 0, seq, self.port, &b)]);
                    Ok(false)
                }
                Some((_, XfrmKind::Refused)) => Err(Errno::EOPNOTSUPP),
            };
            match answer {
                Err(e) => self.error(seq, &h[..16], e),
                Ok(true) if flags & NLM_F_ACK != 0 => self.ack(seq, &h[..16]),
                Ok(_) => {}
            }
            at += message_advance(len, h.len());
        }
        self.generation += 1;
        Ok(())
    }

    /// Handles the messages of one write to a `NETLINK_NETFILTER` socket: each goes to the
    /// log groups' configuration (`log`; [`crate::nflog`]) and needs `CAP_NET_ADMIN`
    /// (`admin`; seen), netlink's own types (below `NLMSG_MIN_TYPE`) passed over (gk). A message
    /// is acknowledged only when it asks (`NLM_F_ACK`) or fails. `Err` only for a write too short
    /// to hold a header.
    #[cfg(feature = "netfilter")]
    pub(crate) fn netfilter_request(
        &mut self,
        data: &[u8],
        admin: bool,
        log: &mut crate::nflog::Nflog,
    ) -> Result<(), Errno> {
        if data.len() < 16 {
            return Err(Errno::EINVAL);
        }
        let mut at = 0;
        while data.len() - at >= 16 {
            let h = &data[at..];
            let ty = u16::from_le_bytes([h[4], h[5]]);
            let flags = u16::from_le_bytes([h[6], h[7]]);
            let seq = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
            let Some(len) = message_len(h) else {
                self.error(seq, &h[..16], Errno::EINVAL);
                break;
            };
            let answer = if ty < 16 {
                Ok(false)
            } else if !admin {
                Err(Errno::EPERM)
            } else {
                log.message(self.id, ty, &h[16..len]).map(|()| true)
            };
            match answer {
                Err(e) => self.error(seq, &h[..16], e),
                Ok(true) if flags & NLM_F_ACK != 0 => self.ack(seq, &h[..16]),
                Ok(_) => {}
            }
            at += message_advance(len, h.len());
        }
        self.generation += 1;
        Ok(())
    }

    /// Queues a dump's answer: its messages in one datagram (none when it has none), then
    /// `NLMSG_DONE` in another, together under [`Netlink::queue_within`]'s rule.
    fn dump(&mut self, messages: Vec<u8>, seq: u32) {
        let done = message(NLMSG_DONE, NLM_F_MULTI, seq, self.port, &0i32.to_le_bytes());
        let messages = Some(messages).filter(|m| !m.is_empty());
        self.queue_within(messages.into_iter().chain([done]));
    }

    /// Queues the acknowledgement asked for (`NLM_F_ACK`) of the request whose header is
    /// `header`: an `NLMSG_ERROR` of 0.
    fn ack(&mut self, seq: u32, header: &[u8]) {
        let mut body = 0i32.to_le_bytes().to_vec();
        body.extend_from_slice(header);
        self.queue_within([message(NLMSG_ERROR, 0, seq, self.port, &body)]);
    }

    /// Queues an `NLMSG_ERROR` for the request whose header is `header`.
    fn error(&mut self, seq: u32, header: &[u8], e: Errno) {
        let mut body = (-i32::from(e.0)).to_le_bytes().to_vec();
        body.extend_from_slice(header);
        self.queue_within([message(NLMSG_ERROR, 0, seq, self.port, &body)]);
    }

    /// Readiness: readable while answers wait; always writable.
    pub fn events(&self) -> (u32, u64) {
        let mut ev = EPOLLOUT | EPOLLWRNORM;
        if !self.queue.is_empty() {
            ev |= EPOLLIN | EPOLLRDNORM;
        }
        if self.overrun {
            ev |= EPOLLERR;
        }
        (ev, self.generation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(ty: u16, family: u8) -> Vec<u8> {
        let mut body = vec![family, 0, 0, 0];
        body.resize(16, 0);
        message(ty, 1 | NLM_F_DUMP, 7, 0, &body)
    }

    /// (type, flags, seq, port, body) of every message in a datagram.
    fn messages(d: &[u8]) -> Vec<(u16, u16, u32, u32, Vec<u8>)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at + 16 <= d.len() {
            let len = u32::from_le_bytes(d[at..at + 4].try_into().unwrap()) as usize;
            out.push((
                u16::from_le_bytes([d[at + 4], d[at + 5]]),
                u16::from_le_bytes([d[at + 6], d[at + 7]]),
                u32::from_le_bytes(d[at + 8..at + 12].try_into().unwrap()),
                u32::from_le_bytes(d[at + 12..at + 16].try_into().unwrap()),
                d[at + 16..at + len].to_vec(),
            ));
            at += align4(len);
        }
        out
    }

    fn eth0() -> NetInterface {
        NetInterface::parse("eth0,mac=02:00:00:00:00:02,addr=10.0.0.2/24,addr=fd00::2/64").unwrap()
    }

    #[test]
    fn parses_interfaces() {
        let f = eth0();
        assert_eq!(f.mac, [2, 0, 0, 0, 0, 2]);
        assert_eq!(f.mtu, 1500);
        assert_eq!(f.addrs.len(), 2);
        assert!(NetInterface::parse("lo,mac=00:00:00:00:00:00").is_err());
        assert!(NetInterface::parse("eth0,addr=10.0.0.1/33").is_err());
        assert!(NetInterface::parse("eth0,colour=blue").is_err());
    }

    /// Whatever is asked of a socket that reads nothing, its queue stays within what a
    /// checkpoint takes back: all but its last answer within its buffer. A dump past it is
    /// dropped whole, never its end alone.
    #[test]
    fn answers_stop_at_the_buffer_and_a_dump_goes_whole() {
        for rcvbuf in [2304, 9000, RCVBUF_DEFAULT] {
            let mut nl = Netlink {
                rcvbuf: Some(rcvbuf),
                ..Netlink::default()
            };
            for i in 0..300u32 {
                if i % 3 == 0 {
                    nl.xfrm_request(&message(XFRM_MSG_GETSA, 1 | NLM_F_DUMP, i, 0, &[]), true)
                        .unwrap();
                } else {
                    nl.request(&request(RTM_GETLINK, 0), &[eth0()]).unwrap();
                }
                assert!(nl.within_its_buffer(), "{rcvbuf} {i}");
            }
            assert!(nl.overrun);
            let last = messages(nl.queue.back().unwrap());
            assert_eq!(last[0].0, NLMSG_DONE, "{rcvbuf}");
        }
    }

    #[test]
    fn dumps_links_then_done() {
        let mut nl = Netlink {
            port: 42,
            ..Netlink::default()
        };
        nl.request(&request(RTM_GETLINK, 0), &[eth0()]).unwrap();
        assert_eq!(nl.queue.len(), 2);
        let links = messages(&nl.queue[0]);
        assert_eq!(links.len(), 2);
        assert!(
            links
                .iter()
                .all(|m| m.0 == RTM_NEWLINK && m.2 == 7 && m.3 == 42)
        );
        // ifinfomsg: index 2 is eth0, an Ethernet device.
        assert_eq!(
            u16::from_le_bytes([links[1].4[2], links[1].4[3]]),
            ARPHRD_ETHER
        );
        assert_eq!(i32::from_le_bytes(links[1].4[4..8].try_into().unwrap()), 2);
        assert!(links[1].4.windows(5).any(|w| w == b"eth0\0"));
        let done = messages(&nl.queue[1]);
        assert_eq!(done[0].0, NLMSG_DONE);
    }

    #[test]
    fn dumps_addresses_by_family() {
        let mut nl = Netlink::default();
        nl.request(&request(RTM_GETADDR, 0), &[eth0()]).unwrap();
        let addrs = messages(&nl.queue[0]);
        // lo: 127.0.0.1 and ::1; eth0: 10.0.0.2/24 and fd00::2/64.
        assert_eq!(addrs.len(), 4);
        assert_eq!(&addrs[2].4[..2], &[AF_INET, 24]);
        assert!(addrs[2].4.windows(4).any(|w| w == [10, 0, 0, 255]));
        nl.queue.clear();
        nl.request(&request(RTM_GETADDR, AF_INET6), &[eth0()])
            .unwrap();
        assert_eq!(messages(&nl.queue[0]).len(), 2);
    }

    /// `ip route` / toybox `route`: the subnet of each address, then `NLMSG_DONE` (a reader
    /// that gets an error instead waits for the `NLMSG_DONE` forever).
    #[test]
    fn dumps_routes_by_family() {
        let mut nl = Netlink::default();
        nl.request(&request(RTM_GETROUTE, 0), &[eth0()]).unwrap();
        let r = messages(&nl.queue[0]);
        // 10.0.0.0/24 dev eth0 src 10.0.0.2; ::1 dev lo; fd00::/64 dev eth0.
        assert_eq!(r.len(), 3);
        assert!(r.iter().all(|m| m.0 == RTM_NEWROUTE));
        assert_eq!(
            &r[0].4[..8],
            &[
                AF_INET,
                24,
                0,
                0,
                RT_TABLE_MAIN,
                RTPROT_KERNEL,
                RT_SCOPE_LINK,
                RTN_UNICAST
            ]
        );
        assert!(r[0].4.windows(4).any(|w| w == [10, 0, 0, 0]));
        assert!(r[0].4.windows(4).any(|w| w == [10, 0, 0, 2]), "prefsrc");
        assert_eq!(&r[1].4[..2], &[AF_INET6, 128]);
        assert_eq!(&r[2].4[..2], &[AF_INET6, 64]);
        assert_eq!(messages(&nl.queue[1])[0].0, NLMSG_DONE);
        let mut v6 = Netlink::default();
        v6.request(&request(RTM_GETROUTE, AF_INET6), &[eth0()])
            .unwrap();
        assert_eq!(messages(&v6.queue[0]).len(), 2);
    }

    #[test]
    fn routes_are_subnets_without_duplicates() {
        let f = NetInterface::parse(
            "eth0,mac=02:00:00:00:00:02,addr=10.0.0.160/24,addr=10.0.0.161/24,addr=192.168.1.9/0",
        )
        .unwrap();
        let r = routes(&[f]);
        let v4: Vec<(IpAddr, u8)> = r
            .iter()
            .filter(|r| r.dst.is_ipv4())
            .map(|r| (r.dst, r.dst_len))
            .collect();
        assert_eq!(
            v4,
            [
                (IpAddr::V4([10, 0, 0, 0].into()), 24),
                (IpAddr::V4([0, 0, 0, 0].into()), 0)
            ]
        );
    }

    #[test]
    fn other_requests_get_an_error() {
        let mut nl = Netlink::default();
        nl.request(&message(24, 1, 3, 0, &[0; 12]), &[]).unwrap();
        let e = messages(&nl.queue[0]);
        assert_eq!(e[0].0, NLMSG_ERROR);
        assert_eq!(
            i32::from_le_bytes(e[0].4[..4].try_into().unwrap()),
            -i32::from(Errno::EOPNOTSUPP.0)
        );
        assert!(nl.request(&[0; 8], &[]).is_err());
    }

    #[test]
    fn a_length_past_the_data_ends_the_request() {
        // NLMSG_OK: a length below the header or beyond the data is malformed. Lengths near
        // 2^32 (which wrap a 32-bit position) are refused like any other.
        for bad in [0u32, 15, 33, 0xffff_fff0, 0xffff_fffc, u32::MAX] {
            let mut nl = Netlink::default();
            let mut data = request(RTM_GETLINK, 0);
            let mut second = request(RTM_GETLINK, 0);
            second[..4].copy_from_slice(&bad.to_le_bytes());
            data.extend_from_slice(&second);
            nl.request(&data, &[]).unwrap();
            // The first request's dump and its end, then one error, and nothing more.
            assert_eq!(nl.queue.len(), 3, "length {bad:#x}");
            let e = messages(&nl.queue[2]);
            assert_eq!(e[0].0, NLMSG_ERROR);
            assert_eq!(
                i32::from_le_bytes(e[0].4[..4].try_into().unwrap()),
                -i32::from(Errno::EINVAL.0)
            );
        }
    }

    #[test]
    fn message_arithmetic_holds_at_the_limits_of_usize() {
        // A message ending the data, unaligned: the next position is the end.
        assert_eq!(message_advance(17, 17), 17);
        assert_eq!(message_advance(16, 40), 16);
        assert_eq!(message_advance(17, 40), 20);
        // On a 32-bit host a guest's length can be `usize::MAX`: aligning it must not wrap.
        assert_eq!(message_advance(usize::MAX, 64), 64);
        assert_eq!(message_advance(usize::MAX - 2, 64), 64);
        let mut h = [0u8; 16];
        h[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(message_len(&h), None);
        h[..4].copy_from_slice(&16u32.to_le_bytes());
        assert_eq!(message_len(&h), Some(16));
        assert_eq!(message_len(&h[..15]), None);
    }
}
