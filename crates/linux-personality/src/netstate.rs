//! The machine's network configuration as rtnetlink and the interface ioctls see and change it:
//! its links, its policy rules and its routing tables.
//!
//! **State only.** Rules and routes are stored, dumped and announced, and `RTM_GETROUTE` looks
//! them up (as Linux does, through the rules into the tables); nothing else consults them. The
//! socket provider routes every connection whatever they say. A link's flags, MTU, address and
//! queue length likewise change what is reported (rtnetlink, `/sys/class/net`, the interface
//! ioctls, `/proc/net`) and nothing the provider does. The addresses are the configuration's and
//! do not change.
//!
//! Links: `lo` (index 1), the interfaces of the configuration (2, 3, ...; the provider's: they
//! are brought down and up and changed like any link, and not deleted, `EOPNOTSUPP` as for `lo`),
//! and dummy links a program makes (`RTM_NEWLINK` with kind `dummy`) and deletes. Indexes are
//! handed out in turn and not reused. A dummy link's address is a locally administered one made
//! from its index, where Linux draws one at random.
//!
//! What follows Linux 6.12 as it was seen to answer (the requests, their errors, the attributes
//! and their order, the notifications) is said so in the code; what follows its documentation or
//! general knowledge is marked "gk". Not made here: the IPv6 link-local address an interface gets
//! when it comes up and the routes Linux makes for it (`fe80::/64`, `ff00::/8`), the per-family
//! link messages and `netconf` notifications, the deferred link-watch messages Linux sends after a
//! change of carrier, multipath routes, nexthop objects, the rule actions `goto` and the
//! attributes `l3mdev`, `tun_id`, `flow`, `suppress_ifgroup` and `dscp` (`EOPNOTSUPP`), and the
//! multicast routing rules but the one of each family a dump lists.
//!
//! Every table is bounded ([`MAX_LINKS`], [`MAX_RULES`], [`MAX_ROUTES`], [`MAX_TABLES`]): past a
//! bound a request gets the error Linux gives when it cannot allocate one more (`ENOMEM`, and
//! `ENOBUFS` for an IPv4 route or a new table; gk).

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::net::IpAddr;

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::Errno;

use crate::objects::netlink::{NetInterface, attr, message};

/// The most links: `lo`, the configured interfaces and the dummy links made.
pub(crate) const MAX_LINKS: usize = 1024;
/// The most policy rules of one family.
pub(crate) const MAX_RULES: usize = 8192;
/// The most routes added by programs, both families together.
pub(crate) const MAX_ROUTES: usize = 65536;
/// The most routing tables of one family.
pub(crate) const MAX_TABLES: usize = 8192;

pub(crate) const RTM_NEWLINK: u16 = 16;
const RTM_DELLINK: u16 = 17;
const RTM_GETLINK: u16 = 18;
const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const NLM_F_MULTI: u16 = 0x2;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_APPEND: u16 = 0x800;

/// Multicast groups (`RTNLGRP_*`).
pub(crate) const RTNLGRP_LINK: u32 = 1;
const RTNLGRP_IPV4_ROUTE: u32 = 7;
const RTNLGRP_IPV4_RULE: u32 = 8;
const RTNLGRP_IPV6_ROUTE: u32 = 11;
const RTNLGRP_IPV6_RULE: u32 = 19;

const IFLA_ADDRESS: u16 = 1;
const IFLA_BROADCAST: u16 = 2;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13;
const IFLA_OPERSTATE: u16 = 16;
const IFLA_LINKMODE: u16 = 17;
const IFLA_LINKINFO: u16 = 18;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_GROUP: u16 = 27;
const IFLA_PROMISCUITY: u16 = 30;
const IFLA_NUM_TX_QUEUES: u16 = 31;
const IFLA_NUM_RX_QUEUES: u16 = 32;
const IFLA_CARRIER: u16 = 33;
const IFLA_MIN_MTU: u16 = 50;
const IFLA_MAX_MTU: u16 = 51;
const IFLA_ALT_IFNAME: u16 = 53;
const IFLA_ALLMULTI: u16 = 61;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;
const IFA_LABEL: u16 = 3;
const IFA_BROADCAST: u16 = 4;
const IFA_F_PERMANENT: u8 = 0x80;

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_FLOW: u16 = 11;
const FRA_TUN_ID: u16 = 12;
const FRA_SUPPRESS_IFGROUP: u16 = 13;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_L3MDEV: u16 = 19;
const FRA_UID_RANGE: u16 = 20;
const FRA_PROTOCOL: u16 = 21;
const FRA_IP_PROTO: u16 = 22;
const FRA_SPORT_RANGE: u16 = 23;
const FRA_DPORT_RANGE: u16 = 24;
const FRA_DSCP: u16 = 25;
const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_GOTO: u8 = 2;
const FR_ACT_NOP: u8 = 3;
const FR_ACT_BLACKHOLE: u8 = 6;
const FR_ACT_UNREACHABLE: u8 = 7;
const FR_ACT_PROHIBIT: u8 = 8;
/// `fib_rule_hdr.flags`: the rule's input or output link is not there.
const FIB_RULE_IIF_DETACHED: u32 = 0x8;
const FIB_RULE_OIF_DETACHED: u32 = 0x10;
const FIB_RULE_INVERT: u32 = 0x2;
/// A rule's table in its header when it does not fit in a byte (`RT_TABLE_COMPAT`).
const RT_TABLE_COMPAT: u8 = 252;

const RTA_DST: u16 = 1;
const RTA_SRC: u16 = 2;
const RTA_IIF: u16 = 3;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_METRICS: u16 = 8;
const RTA_MULTIPATH: u16 = 9;
const RTA_FLOW: u16 = 11;
const RTA_CACHEINFO: u16 = 12;
const RTA_TABLE: u16 = 15;
const RTA_MARK: u16 = 16;
const RTA_VIA: u16 = 18;
const RTA_PREF: u16 = 20;
const RTA_ENCAP_TYPE: u16 = 21;
const RTA_ENCAP: u16 = 22;
const RTA_EXPIRES: u16 = 23;
const RTA_UID: u16 = 25;
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;
const RTA_NH_ID: u16 = 30;

const RTN_UNSPEC: u8 = 0;
const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_BROADCAST: u8 = 3;
const RTN_BLACKHOLE: u8 = 6;
const RTN_UNREACHABLE: u8 = 7;
const RTN_PROHIBIT: u8 = 8;
const RTN_THROW: u8 = 9;
const RTN_MAX: u8 = 11;
const RTPROT_KERNEL: u8 = 2;
const RTPROT_BOOT: u8 = 3;
const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;
const RT_SCOPE_NOWHERE: u8 = 255;
const RT_TABLE_DEFAULT: u32 = 253;
const RT_TABLE_MAIN: u32 = 254;
const RT_TABLE_LOCAL: u32 = 255;
const RTNH_F_ONLINK: u32 = 0x4;
/// `rtm_flags` of a lookup's answer: a route made for it, and the table to be named.
const RTM_F_CLONED: u32 = 0x200;
const RTM_F_LOOKUP_TABLE: u32 = 0x1000;
/// A lookup's answer leaves the machine by `lo` (`RTCF_LOCAL`).
const RTCF_LOCAL: u32 = 0x8000_0000;
/// The metric an IPv6 route gets when it is given none (`IP6_RT_PRIO_USER`), and the one of a
/// prefix route of an address (`IP6_RT_PRIO_ADDRCONF`).
const IP6_RT_PRIO_USER: u32 = 1024;
const IP6_RT_PRIO_ADDRCONF: u32 = 256;

const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;
pub(crate) const IFF_UP: u32 = 0x1;
const IFF_BROADCAST: u32 = 0x2;
const IFF_LOOPBACK: u32 = 0x8;
const IFF_RUNNING: u32 = 0x40;
const IFF_NOARP: u32 = 0x80;
const IFF_MULTICAST: u32 = 0x1000;
const IFF_LOWER_UP: u32 = 0x1_0000;
/// The flags rtnetlink adds from the link's state to those set on it: `/sys`'s `flags` shows
/// only the ones set.
pub(crate) const IFF_KERNEL_STATE: u32 = IFF_RUNNING | IFF_LOWER_UP | 0x2_0000;
const IF_OPER_UNKNOWN: u8 = 0;
const IF_OPER_DOWN: u8 = 2;
const IF_OPER_UP: u8 = 6;
/// How a link got its address (`addr_assign_type`): permanent, at random, set by a program.
const NET_ADDR_PERM: u8 = 0;
const NET_ADDR_RANDOM: u8 = 1;
const NET_ADDR_SET: u8 = 3;
/// How a link got its name (`name_assign_type`): unknown, enumerated, predictable, given by a
/// program, renamed.
const NET_NAME_UNKNOWN: u8 = 0;
const NET_NAME_ENUM: u8 = 1;
const NET_NAME_PREDICTABLE: u8 = 2;
const NET_NAME_USER: u8 = 3;
const NET_NAME_RENAMED: u8 = 4;

/// An address family of rules and routes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fam {
    V4,
    V6,
}

impl Fam {
    fn of(af: u8) -> Option<Self> {
        match af {
            2 => Some(Self::V4),
            10 => Some(Self::V6),
            _ => None,
        }
    }

    fn af(self) -> u8 {
        match self {
            Self::V4 => 2,
            Self::V6 => 10,
        }
    }

    fn i(self) -> usize {
        match self {
            Self::V4 => 0,
            Self::V6 => 1,
        }
    }

    fn bits(self) -> u8 {
        match self {
            Self::V4 => 32,
            Self::V6 => 128,
        }
    }

    fn route_group(self) -> u32 {
        match self {
            Self::V4 => RTNLGRP_IPV4_ROUTE,
            Self::V6 => RTNLGRP_IPV6_ROUTE,
        }
    }

    fn rule_group(self) -> u32 {
        match self {
            Self::V4 => RTNLGRP_IPV4_RULE,
            Self::V6 => RTNLGRP_IPV6_RULE,
        }
    }

    /// An address attribute of this family, which must be exactly its size.
    fn addr(self, b: &[u8]) -> Result<u128, Errno> {
        match (self, b.len()) {
            (Self::V4, 4) => Ok(u128::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))),
            (Self::V6, 16) => {
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                Ok(u128::from_be_bytes(a))
            }
            _ => Err(Errno::EINVAL),
        }
    }

    fn bytes(self, a: u128) -> Vec<u8> {
        match self {
            Self::V4 => (a as u32).to_be_bytes().to_vec(),
            Self::V6 => a.to_be_bytes().to_vec(),
        }
    }

    /// The high `len` bits of an address of this family.
    fn mask(self, len: u8) -> u128 {
        let bits = u32::from(self.bits());
        let len = u32::from(len).min(bits);
        if len == 0 {
            return 0;
        }
        (u128::MAX << (128 - len)) >> (128 - bits)
    }

    fn of_ip(a: IpAddr) -> (Self, u128) {
        match a {
            IpAddr::V4(v) => (Self::V4, u128::from(u32::from(v))),
            IpAddr::V6(v) => (Self::V6, u128::from(v)),
        }
    }
}

/// Is `a` inside `net/len`?
fn within(fam: Fam, net: u128, len: u8, a: u128) -> bool {
    (net ^ a) & fam.mask(len) == 0
}

/// What a link is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkKind {
    Loopback,
    /// An interface of the configuration: the provider's.
    Configured,
    Dummy,
}

/// One link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Link {
    pub(crate) name: String,
    pub(crate) kind: LinkKind,
    pub(crate) mac: [u8; 6],
    pub(crate) mtu: u32,
    pub(crate) txqlen: u32,
    pub(crate) up: bool,
    /// Its addresses with their prefix lengths: the configuration's.
    pub(crate) addrs: Vec<(IpAddr, u8)>,
    /// `addr_assign_type`, `NET_ADDR_*`.
    pub(crate) addr_assign: u8,
    /// `name_assign_type`, `NET_NAME_*`.
    pub(crate) name_assign: u8,
}

impl Link {
    /// `ARPHRD_*`.
    pub(crate) fn ty(&self) -> u16 {
        if self.kind == LinkKind::Loopback {
            ARPHRD_LOOPBACK
        } else {
            ARPHRD_ETHER
        }
    }

    /// The flags rtnetlink reports (`ifi_flags`): those set on the link and, while it is up, the
    /// kernel's state ([`IFF_KERNEL_STATE`]).
    pub(crate) fn flags(&self) -> u32 {
        let set = match self.kind {
            LinkKind::Loopback => IFF_LOOPBACK,
            LinkKind::Configured => IFF_BROADCAST | IFF_MULTICAST,
            LinkKind::Dummy => IFF_BROADCAST | IFF_NOARP,
        };
        if self.up {
            set | IFF_UP | IFF_RUNNING | IFF_LOWER_UP
        } else {
            set
        }
    }

    /// `IF_OPER_*` and its name in `/sys`: `lo` and a dummy link up are "unknown" (they have no
    /// carrier to report), as Linux 6.12 was seen to say.
    pub(crate) fn operstate(&self) -> (u8, &'static str) {
        match (self.up, self.kind) {
            (false, _) => (IF_OPER_DOWN, "down"),
            (true, LinkKind::Configured) => (IF_OPER_UP, "up"),
            (true, _) => (IF_OPER_UNKNOWN, "unknown"),
        }
    }

    pub(crate) fn broadcast(&self) -> [u8; 6] {
        if self.kind == LinkKind::Loopback {
            [0; 6]
        } else {
            [0xff; 6]
        }
    }

    /// The least and the most MTU (0: no most): `lo` and a dummy link take any (seen), an
    /// Ethernet 68 to 65535 (gk).
    fn mtu_bounds(&self) -> (u32, u32) {
        match self.kind {
            LinkKind::Configured => (68, 65535),
            _ => (0, 0),
        }
    }
}

/// A policy rule (`fib_rule`).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct Rule {
    pref: u32,
    table: u32,
    action: u8,
    /// `fib_rule_hdr.flags` as given (the detached bits are the links', at each dump).
    flags: u32,
    tos: u8,
    dst: u128,
    dst_len: u8,
    src: u128,
    src_len: u8,
    /// The input and output links by name; empty for none.
    iif: String,
    oif: String,
    mark: u32,
    mask: u32,
    suppress_prefixlen: u32,
    uid_range: Option<(u32, u32)>,
    ip_proto: u8,
    sport: Option<(u16, u16)>,
    dport: Option<(u16, u16)>,
    protocol: u8,
}

/// A route (`fib_alias` and its `fib_info`, `fib6_info`).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Route {
    table: u32,
    dst: u128,
    dst_len: u8,
    tos: u8,
    protocol: u8,
    scope: u8,
    kind: u8,
    /// Its next hop's flags (`RTNH_F_ONLINK`).
    flags: u32,
    priority: u32,
    /// The link it leaves by; 0 for none (a route of an error type).
    oif: u32,
    gateway: Option<u128>,
    prefsrc: Option<u128>,
    /// `RTA_METRICS` as given: its attributes, unread.
    metrics: Vec<u8>,
    /// IPv6's router preference (`RTA_PREF`).
    pref: u8,
}

impl Route {
    /// A route of nothing: every field 0 or none.
    fn none() -> Self {
        Self {
            table: 0,
            dst: 0,
            dst_len: 0,
            tos: 0,
            protocol: 0,
            scope: 0,
            kind: 0,
            flags: 0,
            priority: 0,
            oif: 0,
            gateway: None,
            prefsrc: None,
            metrics: Vec::new(),
            pref: 0,
        }
    }
}

/// The error a route of type `kind` gives a lookup that ends at it; `EAGAIN` for a `throw`,
/// which sends the lookup on to the next rule (`fib_props`; gk).
fn type_error(kind: u8) -> Option<Errno> {
    match kind {
        RTN_BLACKHOLE => Some(Errno::EINVAL),
        RTN_UNREACHABLE => Some(Errno::EHOSTUNREACH),
        RTN_PROHIBIT => Some(Errno::EACCES),
        RTN_THROW => Some(Errno::EAGAIN),
        10 | 11 => Some(Errno::EINVAL),
        _ => None,
    }
}

/// The least scope a route of IPv4 type `kind` may have (`fib_props[].scope`; gk).
fn type_scope(kind: u8) -> u8 {
    match kind {
        RTN_UNSPEC | 10 | 11 => RT_SCOPE_NOWHERE,
        RTN_LOCAL => RT_SCOPE_HOST,
        RTN_BROADCAST | 4 => RT_SCOPE_LINK,
        _ => RT_SCOPE_UNIVERSE,
    }
}

/// Who asks: whether they hold `CAP_NET_ADMIN`, their user id (a lookup's default) and their
/// socket's port (what the notifications of their change carry).
pub(crate) struct Asker {
    pub(crate) admin: bool,
    pub(crate) uid: u32,
    pub(crate) port: u32,
}

/// What a request answers, beside its notifications.
pub(crate) enum Answer {
    /// Done: acknowledged if asked (`NLM_F_ACK`).
    Done,
    /// One message, of this type and body.
    Reply(u16, Vec<u8>),
    /// A dump's messages, then `NLMSG_DONE` in a datagram of its own.
    Dump(Vec<u8>),
    /// A dump's messages with `NLMSG_DONE` after them in the same datagram, as Linux 6.12 ends
    /// the dumps that do not ask to end apart (`RTNL_FLAG_DUMP_SPLIT_NLM_DONE`: links,
    /// addresses and routes do; rules do not; seen).
    DumpWithDone(Vec<u8>),
}

/// What a change sends besides its answer: notifications to multicast groups, and uevents.
#[derive(Default)]
pub(crate) struct Effects {
    /// (group, message).
    pub(crate) notices: Vec<(u32, Vec<u8>)>,
    /// (device path, its variables, action), each from the link's directory under
    /// `/sys/devices/virtual/net`.
    pub(crate) uevents: Vec<(String, Vec<String>, &'static str)>,
}

/// A lookup's flow: what is asked of the rules and tables.
#[derive(Clone, Copy, Default)]
struct Flow {
    dst: u128,
    src: u128,
    iif: u32,
    oif: u32,
    mark: u32,
    uid: u32,
    scope: u8,
    tos: u8,
    ip_proto: u8,
    sport: u16,
    dport: u16,
}

/// One line of `/proc/net/route`.
pub(crate) struct ProcRoute {
    /// The link's name, `*` for none.
    pub(crate) name: String,
    pub(crate) dst: u32,
    pub(crate) dst_len: u8,
    pub(crate) gateway: u32,
    /// `RTF_*`.
    pub(crate) flags: u32,
    pub(crate) metric: u32,
}

/// The machine's links, rules and routes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NetState {
    /// By index.
    pub(crate) links: BTreeMap<u32, Link>,
    next_index: u32,
    /// Each family's rules, in the order they are consulted.
    rules: [Vec<Rule>; 2],
    /// Each family's routes added by programs, each table's in the order its dump lists them.
    routes: [Routes; 2],
    /// Each family's tables, in the order they were made (Linux keeps a table once made).
    tables: [Vec<u32>; 2],
}

/// A rule of the kernel's (protocol `kernel`) to `table` at `pref`.
fn kernel_rule(pref: u32, table: u32) -> Rule {
    Rule {
        pref,
        table,
        action: FR_ACT_TO_TBL,
        suppress_prefixlen: u32::MAX,
        protocol: RTPROT_KERNEL,
        ..Rule::default()
    }
}

impl NetState {
    /// A fresh machine's: `lo` up, the configured interfaces up, Linux's default rules (IPv4:
    /// `local` at 0, `main` at 32766, `default` at 32767; IPv6: `local` and `main`), no route of
    /// a program's.
    pub(crate) fn new(ifaces: &[NetInterface]) -> Self {
        let mut links = BTreeMap::new();
        links.insert(
            1,
            Link {
                name: "lo".into(),
                kind: LinkKind::Loopback,
                mac: [0; 6],
                mtu: 65536,
                txqlen: 1000,
                up: true,
                addrs: vec![
                    (IpAddr::V4([127, 0, 0, 1].into()), 8),
                    (IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), 128),
                ],
                addr_assign: NET_ADDR_PERM,
                name_assign: NET_NAME_PREDICTABLE,
            },
        );
        for (i, f) in ifaces.iter().enumerate().take(MAX_LINKS - 1) {
            links.insert(
                i as u32 + 2,
                Link {
                    name: f.name.clone(),
                    kind: LinkKind::Configured,
                    mac: f.mac,
                    mtu: f.mtu,
                    txqlen: 1000,
                    up: true,
                    addrs: f.addrs.clone(),
                    addr_assign: NET_ADDR_PERM,
                    name_assign: NET_NAME_UNKNOWN,
                },
            );
        }
        let next_index = links.len() as u32 + 1;
        Self {
            links,
            next_index,
            rules: [
                vec![
                    kernel_rule(0, RT_TABLE_LOCAL),
                    kernel_rule(32766, RT_TABLE_MAIN),
                    kernel_rule(32767, RT_TABLE_DEFAULT),
                ],
                vec![
                    kernel_rule(0, RT_TABLE_LOCAL),
                    kernel_rule(32766, RT_TABLE_MAIN),
                ],
            ],
            routes: [Routes::default(), Routes::default()],
            tables: [
                vec![RT_TABLE_LOCAL, RT_TABLE_MAIN, RT_TABLE_DEFAULT],
                vec![RT_TABLE_MAIN, RT_TABLE_LOCAL],
            ],
        }
    }

    /// The link named `name`.
    pub(crate) fn by_name(&self, name: &str) -> Option<(u32, &Link)> {
        self.links
            .iter()
            .find(|(_, l)| l.name == name)
            .map(|(i, l)| (*i, l))
    }

    /// Handles one rtnetlink request (`ty`, `flags`, `seq` and `body` of its header), what it
    /// changes announced into `fx`.
    pub(crate) fn request(
        &mut self,
        ty: u16,
        flags: u16,
        seq: u32,
        body: &[u8],
        who: &Asker,
        fx: &mut Effects,
    ) -> Result<Answer, Errno> {
        // Netlink's own types are passed over, acknowledged when asked (`netlink_rcv_skb`; gk).
        if ty < RTM_NEWLINK {
            return Ok(Answer::Done);
        }
        // Every kind but a get needs CAP_NET_ADMIN, before anything is read
        // (`rtnetlink_rcv_msg`; seen).
        if ty & 3 != 2 && !who.admin {
            return Err(Errno::EPERM);
        }
        let dump = flags & NLM_F_DUMP == NLM_F_DUMP;
        match ty {
            RTM_GETLINK if dump => Ok(Answer::Dump(self.dump_links(seq, who.port))),
            RTM_GETLINK => self.get_link(body),
            RTM_NEWLINK => self.new_link(flags, body, fx).map(|()| Answer::Done),
            RTM_DELLINK => self.del_link(body, fx).map(|()| Answer::Done),
            RTM_GETADDR if dump => {
                let family = body.first().copied().unwrap_or(0);
                Ok(Answer::Dump(self.dump_addrs(family, seq, who.port)))
            }
            RTM_GETRULE if dump => {
                let family = body.first().copied().unwrap_or(0);
                self.dump_rules(family, seq, who.port)
                    .map(Answer::DumpWithDone)
            }
            RTM_NEWRULE => self
                .new_rule(flags, seq, body, who, fx)
                .map(|()| Answer::Done),
            RTM_DELRULE => self.del_rule(seq, body, who, fx).map(|()| Answer::Done),
            RTM_GETROUTE if dump => Ok(Answer::Dump(self.dump_routes(body, seq, who.port))),
            RTM_GETROUTE => self.get_route(body, who),
            RTM_NEWROUTE => self
                .new_route(flags, seq, body, who, fx)
                .map(|()| Answer::Done),
            RTM_DELROUTE => self.del_route(seq, body, who, fx).map(|()| Answer::Done),
            _ => Err(Errno::EOPNOTSUPP),
        }
    }
}

/// Does a write to a route socket hold a message that changes something (any but a get, of
/// rtnetlink's types), the ones that need `CAP_NET_ADMIN`?
pub(crate) fn holds_a_change(data: &[u8]) -> bool {
    let mut at = 0usize;
    while let Some(h) = data.get(at..at.saturating_add(16)) {
        let len = u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize;
        let ty = u16::from_le_bytes([h[4], h[5]]);
        if ty >= RTM_NEWLINK && ty & 3 != 2 {
            return true;
        }
        if len < 16 {
            return false;
        }
        at = at.saturating_add((len.saturating_add(3)) & !3);
    }
    false
}

// ---- Attributes ----

/// The attributes of `data` by type, the nested and byte-order bits cleared (the last of a type
/// wins, as `nla_parse` keeps it); `EINVAL` for one whose length is under a header or runs past
/// the data. Bytes left over too few for a header are passed over.
fn attrs(data: &[u8]) -> Result<BTreeMap<u16, &[u8]>, Errno> {
    let mut out = BTreeMap::new();
    let mut at = 0usize;
    while data.len().saturating_sub(at) >= 4 {
        let len = usize::from(u16::from_le_bytes([data[at], data[at + 1]]));
        let ty = u16::from_le_bytes([data[at + 2], data[at + 3]]) & 0x3fff;
        if len < 4 || len > data.len() - at {
            return Err(Errno::EINVAL);
        }
        out.insert(ty, &data[at + 4..at + len]);
        at = at.saturating_add((len + 3) & !3);
    }
    Ok(out)
}

fn u32_of(a: &[u8]) -> Result<u32, Errno> {
    a.get(..4)
        .and_then(|b| b.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or(Errno::EINVAL)
}

fn u8_of(a: &[u8]) -> Result<u8, Errno> {
    a.first().copied().ok_or(Errno::EINVAL)
}

/// A link's name in an attribute: at most 15 bytes after one trailing NUL is dropped (`ERANGE`
/// past them, the policy's `NLA_STRING` bound; seen), up to its first NUL.
fn name_of(a: &[u8]) -> Result<String, Errno> {
    let a = a.strip_suffix(&[0]).unwrap_or(a);
    if a.len() > 15 {
        return Err(Errno::ERANGE);
    }
    let end = a.iter().position(|&b| b == 0).unwrap_or(a.len());
    String::from_utf8(a[..end].to_vec()).map_err(|_| Errno::EINVAL)
}

/// Is `name` a name a link may take (`dev_valid_name`): 1 to 15 bytes, not `.` or `..`, with no
/// `/`, `:` or white space (gk; `/` seen).
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name != "."
        && name != ".."
        && !name
            .bytes()
            .any(|b| b == b'/' || b == b':' || b.is_ascii_whitespace())
}

fn cstr(s: &str) -> Vec<u8> {
    let mut v = s.as_bytes().to_vec();
    v.push(0);
    v
}

// ---- Links ----

/// `ifinfomsg`: (index, flags, change).
fn ifinfo(body: &[u8]) -> Result<(i32, u32, u32), Errno> {
    let b = body.get(..16).ok_or(Errno::EINVAL)?;
    Ok((
        i32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ))
}

impl NetState {
    /// An `ifinfomsg` and its attributes for link `index`, `change` its `ifi_change`. The
    /// attributes are a part of Linux 6.12's, in its order: those whose value this kernel knows.
    pub(crate) fn link_body(&self, index: u32, change: u32) -> Vec<u8> {
        let Some(l) = self.links.get(&index) else {
            return Vec::new();
        };
        let mut b = vec![0, 0];
        b.extend_from_slice(&l.ty().to_le_bytes());
        b.extend_from_slice(&index.to_le_bytes());
        b.extend_from_slice(&l.flags().to_le_bytes());
        b.extend_from_slice(&change.to_le_bytes());
        attr(&mut b, IFLA_IFNAME, &cstr(&l.name));
        attr(&mut b, IFLA_TXQLEN, &l.txqlen.to_le_bytes());
        attr(&mut b, IFLA_OPERSTATE, &[l.operstate().0]);
        attr(&mut b, IFLA_LINKMODE, &[0]);
        attr(&mut b, IFLA_MTU, &l.mtu.to_le_bytes());
        let (min, max) = l.mtu_bounds();
        attr(&mut b, IFLA_MIN_MTU, &min.to_le_bytes());
        attr(&mut b, IFLA_MAX_MTU, &max.to_le_bytes());
        attr(&mut b, IFLA_GROUP, &0u32.to_le_bytes());
        attr(&mut b, IFLA_PROMISCUITY, &0u32.to_le_bytes());
        attr(&mut b, IFLA_ALLMULTI, &0u32.to_le_bytes());
        attr(&mut b, IFLA_NUM_TX_QUEUES, &1u32.to_le_bytes());
        attr(&mut b, IFLA_NUM_RX_QUEUES, &1u32.to_le_bytes());
        attr(&mut b, IFLA_CARRIER, &[1]);
        attr(&mut b, IFLA_ADDRESS, &l.mac);
        attr(&mut b, IFLA_BROADCAST, &l.broadcast());
        if l.kind == LinkKind::Dummy {
            let mut info = Vec::new();
            attr(&mut info, IFLA_INFO_KIND, b"dummy\0");
            attr(&mut b, IFLA_LINKINFO, &info);
        }
        b
    }

    fn dump_links(&self, seq: u32, port: u32) -> Vec<u8> {
        let mut out = Vec::new();
        for &index in self.links.keys() {
            out.extend(message(
                RTM_NEWLINK,
                NLM_F_MULTI,
                seq,
                port,
                &self.link_body(index, 0),
            ));
        }
        out
    }

    /// The link a request names: by its index when it gives one, else by `IFLA_IFNAME` (or
    /// `IFLA_ALT_IFNAME`); `Ok(None)` when it names none that is there.
    fn named(&self, index: i32, at: &BTreeMap<u16, &[u8]>) -> Result<Option<u32>, Errno> {
        if index < 0 {
            return Err(Errno::EINVAL);
        }
        if index > 0 {
            let i = index as u32;
            return Ok(self.links.contains_key(&i).then_some(i));
        }
        match at.get(&IFLA_IFNAME).or_else(|| at.get(&IFLA_ALT_IFNAME)) {
            Some(n) => {
                let name = name_of(n)?;
                Ok(self.by_name(&name).map(|(i, _)| i))
            }
            None => Err(Errno::EINVAL),
        }
    }

    /// `RTM_GETLINK` of one link: by index or name, `ENODEV` for none there (seen).
    fn get_link(&self, body: &[u8]) -> Result<Answer, Errno> {
        let (index, _, _) = ifinfo(body)?;
        let at = attrs(&body[16..])?;
        let i = self.named(index, &at)?.ok_or(Errno::ENODEV)?;
        Ok(Answer::Reply(RTM_NEWLINK, self.link_body(i, 0)))
    }

    /// The notification of link `index`'s change (`ifi_change` `change`), from the kernel.
    fn link_notice(&self, index: u32, change: u32, fx: &mut Effects) {
        let m = message(RTM_NEWLINK, 0, 0, 0, &self.link_body(index, change));
        fx.notices.push((RTNLGRP_LINK, m));
    }

    /// `RTM_NEWLINK`: makes a dummy link, or changes one that is there (seen):
    /// - The link is named by its index, else by `IFLA_IFNAME`. Found, with `NLM_F_EXCL`, it is
    ///   `EEXIST` (`NLM_F_REPLACE` `EOPNOTSUPP`, gk); else it is changed: `IFLA_IFNAME` (by
    ///   index) renames it, `IFLA_MTU`, `IFLA_ADDRESS` and `IFLA_TXQLEN` set those, and
    ///   `ifi_flags` under `ifi_change` (0 for all) brings it up or down. Each change is
    ///   announced, a change of nothing not.
    /// - Not found: an index given, or no `NLM_F_CREATE`, is `ENODEV`; a kind other than
    ///   `dummy`, or none, `EOPNOTSUPP`. A name with `%d` takes the first number free, no name
    ///   `dummy%d`.
    ///
    /// Everything asked is checked before anything changes, where Linux may apply the first
    /// settings of a request whose later ones fail.
    fn new_link(&mut self, flags: u16, body: &[u8], fx: &mut Effects) -> Result<(), Errno> {
        let (index, ifi_flags, change) = ifinfo(body)?;
        let at = attrs(&body[16..])?;
        let name = at.get(&IFLA_IFNAME).map(|n| name_of(n)).transpose()?;
        let mtu = at.get(&IFLA_MTU).map(|v| u32_of(v)).transpose()?;
        let mac = match at.get(&IFLA_ADDRESS) {
            Some(a) if a.len() < 6 => return Err(Errno::EINVAL),
            Some(a) => {
                let mut m = [0u8; 6];
                m.copy_from_slice(&a[..6]);
                Some(m)
            }
            None => None,
        };
        let txqlen = at.get(&IFLA_TXQLEN).map(|v| u32_of(v)).transpose()?;
        let kind = match at.get(&IFLA_LINKINFO) {
            Some(info) => attrs(info)?
                .get(&IFLA_INFO_KIND)
                .map(|k| k.strip_suffix(&[0]).unwrap_or(k).to_vec()),
            None => None,
        };
        let found = if index > 0 {
            let i = index as u32;
            self.links.contains_key(&i).then_some(i)
        } else if index < 0 {
            return Err(Errno::EINVAL);
        } else {
            name.as_ref().and_then(|n| self.by_name(n).map(|(i, _)| i))
        };
        // The flags change only when the request gives flags or a mask of them (`do_setlink`).
        let up = |cur: bool| {
            if ifi_flags == 0 && change == 0 {
                return cur;
            }
            let mask = if change == 0 { u32::MAX } else { change };
            if mask & IFF_UP != 0 {
                ifi_flags & IFF_UP != 0
            } else {
                cur
            }
        };
        if let Some(i) = found {
            if flags & NLM_F_EXCL != 0 {
                return Err(Errno::EEXIST);
            }
            if flags & NLM_F_REPLACE != 0 {
                return Err(Errno::EOPNOTSUPP);
            }
            let rename = if index > 0 { name.clone() } else { None };
            let link = &self.links[&i];
            let new_name = match rename {
                Some(n) if n != link.name => Some(self.free_name(&n)?),
                _ => None,
            };
            if let Some(m) = mtu {
                let (min, max) = link.mtu_bounds();
                if (m as i32) < min as i32 || (max != 0 && m > max) {
                    return Err(Errno::EINVAL);
                }
            }
            let want_up = up(link.up);
            if let Some(n) = new_name {
                let l = self.links.get_mut(&i).ok_or(Errno::ENODEV)?;
                let old = std::mem::replace(&mut l.name, n.clone());
                l.name_assign = NET_NAME_RENAMED;
                self.link_notice(i, 0, fx);
                fx.uevents.push((
                    format!("/devices/virtual/net/{n}"),
                    vec![
                        format!("DEVPATH_OLD=/devices/virtual/net/{old}"),
                        format!("INTERFACE={n}"),
                        format!("IFINDEX={i}"),
                    ],
                    "move",
                ));
            }
            let l = self.links.get_mut(&i).ok_or(Errno::ENODEV)?;
            let mut changed = Vec::new();
            if let Some(m) = mtu.filter(|m| *m != l.mtu) {
                l.mtu = m;
                changed.push(());
            }
            if let Some(m) = mac.filter(|m| *m != l.mac) {
                l.mac = m;
                l.addr_assign = NET_ADDR_SET;
                changed.push(());
            }
            if let Some(q) = txqlen.filter(|q| *q != l.txqlen) {
                l.txqlen = q;
                changed.push(());
            }
            for () in changed {
                self.link_notice(i, 0, fx);
            }
            self.set_up(i, want_up, IFF_UP, fx);
            return Ok(());
        }
        if index > 0 || flags & NLM_F_CREATE == 0 {
            return Err(Errno::ENODEV);
        }
        if kind.as_deref() != Some(b"dummy") {
            return Err(Errno::EOPNOTSUPP);
        }
        if self.links.len() >= MAX_LINKS {
            return Err(Errno::ENOMEM);
        }
        let (name, assign) = match name {
            Some(n) if n.contains('%') => (self.free_name(&n)?, NET_NAME_ENUM),
            Some(n) if self.by_name(&n).is_some() => return Err(Errno::EEXIST),
            Some(n) if !valid_name(&n) => return Err(Errno::EINVAL),
            Some(n) => (n, NET_NAME_USER),
            None => (self.free_name("dummy%d")?, NET_NAME_ENUM),
        };
        if let Some(m) = mtu
            && (m as i32) < 0
        {
            return Err(Errno::EINVAL);
        }
        let i = self.next_index;
        self.next_index = self.next_index.checked_add(1).ok_or(Errno::ENOMEM)?;
        let derived = [self.derived(Fam::V4), self.derived(Fam::V6)];
        self.links.insert(
            i,
            Link {
                name: name.clone(),
                kind: LinkKind::Dummy,
                mac: mac.unwrap_or([0x02, 0x5d, 0, (i >> 16) as u8, (i >> 8) as u8, i as u8]),
                mtu: mtu.unwrap_or(1500),
                txqlen: txqlen.unwrap_or(1000),
                up: up(false),
                addrs: Vec::new(),
                addr_assign: if mac.is_some() {
                    NET_ADDR_SET
                } else {
                    NET_ADDR_RANDOM
                },
                name_assign: assign,
            },
        );
        self.link_notice(i, u32::MAX, fx);
        self.announce_derived(derived, fx);
        fx.uevents.push((
            format!("/devices/virtual/net/{name}"),
            vec![format!("INTERFACE={name}"), format!("IFINDEX={i}")],
            "add",
        ));
        Ok(())
    }

    /// The name `want` gives a link: itself if it is free and valid (`EEXIST`, `EINVAL`), or with
    /// its one `%d` the first number free (`EINVAL` for another `%`; gk).
    fn free_name(&self, want: &str) -> Result<String, Errno> {
        let Some(at) = want.find('%') else {
            if !valid_name(want) {
                return Err(Errno::EINVAL);
            }
            if self.by_name(want).is_some() {
                return Err(Errno::EEXIST);
            }
            return Ok(want.to_owned());
        };
        let (head, tail) = want.split_at(at);
        let tail = tail.strip_prefix("%d").ok_or(Errno::EINVAL)?;
        if tail.contains('%') {
            return Err(Errno::EINVAL);
        }
        for n in 0..=MAX_LINKS {
            let name = format!("{head}{n}{tail}");
            if !valid_name(&name) {
                return Err(Errno::EINVAL);
            }
            if self.by_name(&name).is_none() {
                return Ok(name);
            }
        }
        Err(Errno::ENFILE)
    }

    /// Brings link `index` up or down (nothing when it is so already), announced with
    /// `ifi_change` `change`: a link going down loses the routes through it, IPv4's silently and
    /// IPv6's each announced, as do the routes of its addresses that go with it (seen).
    fn set_up(&mut self, index: u32, up: bool, change: u32, fx: &mut Effects) {
        let Some(l) = self.links.get(&index) else {
            return;
        };
        if l.up == up {
            return;
        }
        let derived = [self.derived(Fam::V4), self.derived(Fam::V6)];
        if let Some(l) = self.links.get_mut(&index) {
            l.up = up;
        }
        self.link_notice(index, change, fx);
        if !up {
            self.drop_routes_through(index, fx);
        }
        self.announce_derived(derived, fx);
    }

    /// Takes away the routes of programs through link `index`: IPv4's silently, IPv6's each
    /// announced (seen).
    fn drop_routes_through(&mut self, index: u32, fx: &mut Effects) {
        for fam in [Fam::V4, Fam::V6] {
            let gone = self.routes[fam.i()].take(|r| r.oif == index);
            if fam == Fam::V6 {
                for r in gone {
                    let m = message(RTM_DELROUTE, 0, 0, 0, &route_body(fam, &r));
                    fx.notices.push((fam.route_group(), m));
                }
            }
        }
    }

    /// Announces how the routes of the addresses changed from `before`: those added, of both
    /// families, and those gone of IPv6 (IPv4's go silently; seen).
    fn announce_derived(&self, before: [Vec<Route>; 2], fx: &mut Effects) {
        for fam in [Fam::V4, Fam::V6] {
            let after = self.derived(fam);
            let was = &before[fam.i()];
            if fam == Fam::V6 {
                for r in was.iter().filter(|r| !after.contains(r)) {
                    let m = message(RTM_DELROUTE, 0, 0, 0, &route_body(fam, r));
                    fx.notices.push((fam.route_group(), m));
                }
            }
            for r in after.iter().filter(|r| !was.contains(r)) {
                let m = message(
                    RTM_NEWROUTE,
                    NLM_F_CREATE | NLM_F_EXCL,
                    0,
                    0,
                    &route_body(fam, r),
                );
                fx.notices.push((fam.route_group(), m));
            }
        }
    }

    /// `RTM_DELLINK`: deletes a dummy link, named by index or name (neither: `EINVAL`), `ENODEV`
    /// for none there and `EOPNOTSUPP` for `lo` or an interface of the configuration (seen). A
    /// link that is up goes down first (`ifi_change` `IFF_UP | IFF_RUNNING`), then its
    /// `RTM_DELLINK` is sent and its uevent.
    fn del_link(&mut self, body: &[u8], fx: &mut Effects) -> Result<(), Errno> {
        let (index, _, _) = ifinfo(body)?;
        let at = attrs(&body[16..])?;
        let i = self.named(index, &at)?.ok_or(Errno::ENODEV)?;
        if self.links[&i].kind != LinkKind::Dummy {
            return Err(Errno::EOPNOTSUPP);
        }
        self.set_up(i, false, IFF_UP | IFF_RUNNING, fx);
        let m = message(RTM_DELLINK_TYPE, 0, 0, 0, &self.link_body(i, u32::MAX));
        fx.notices.push((RTNLGRP_LINK, m));
        let name = self.links.remove(&i).map(|l| l.name).unwrap_or_default();
        fx.uevents.push((
            format!("/devices/virtual/net/{name}"),
            vec![format!("INTERFACE={name}"), format!("IFINDEX={i}")],
            "remove",
        ));
        Ok(())
    }

    /// `RTM_GETADDR`'s dump: each link's addresses, of `family` alone unless it is 0.
    fn dump_addrs(&self, family: u8, seq: u32, port: u32) -> Vec<u8> {
        let mut out = Vec::new();
        for (&index, l) in &self.links {
            for &(addr, len) in &l.addrs {
                let fam = if addr.is_ipv4() { 2 } else { 10 };
                if family == 0 || family == fam {
                    out.extend(message(
                        RTM_NEWADDR,
                        NLM_F_MULTI,
                        seq,
                        port,
                        &addr_body(index, l, addr, len),
                    ));
                }
            }
        }
        out
    }
}

/// `RTM_DELLINK`'s type, for its notification.
const RTM_DELLINK_TYPE: u16 = RTM_DELLINK;

/// An `ifaddrmsg` and its attributes for one address of link `l`.
fn addr_body(index: u32, l: &Link, addr: IpAddr, len: u8) -> Vec<u8> {
    let lo = l.kind == LinkKind::Loopback;
    let scope = if lo {
        RT_SCOPE_HOST
    } else if matches!(addr, IpAddr::V6(a) if (a.segments()[0] & 0xffc0) == 0xfe80) {
        RT_SCOPE_LINK
    } else {
        RT_SCOPE_UNIVERSE
    };
    let mut b = vec![
        if addr.is_ipv4() { 2 } else { 10 },
        len,
        IFA_F_PERMANENT,
        scope,
    ];
    b.extend_from_slice(&index.to_le_bytes());
    match addr {
        IpAddr::V4(a) => {
            attr(&mut b, IFA_ADDRESS, &a.octets());
            attr(&mut b, IFA_LOCAL, &a.octets());
            if !lo && len < 31 {
                let bcast = u32::from(a) | (u32::MAX >> len);
                attr(&mut b, IFA_BROADCAST, &bcast.to_be_bytes());
            }
            attr(&mut b, IFA_LABEL, &cstr(&l.name));
        }
        IpAddr::V6(a) => attr(&mut b, IFA_ADDRESS, &a.octets()),
    }
    b
}

// ---- Rules ----

/// A parsed rule request: the rule, and whether it named its priority.
struct RuleAsk {
    rule: Rule,
    pref_given: bool,
    table_given: bool,
}

/// `fib_rule_hdr` and its attributes as a rule (`fib_nl2rule`; gk where not seen): a family
/// of IPv4 or IPv6 (`EAFNOSUPPORT`), prefixes no longer than the family's and with their
/// addresses (`EINVAL`), a uid range and port ranges that are ranges (`EINVAL`), the attributes
/// this kernel does not keep `EOPNOTSUPP`, others unknown passed over (seen).
fn parse_rule(body: &[u8]) -> Result<(Fam, RuleAsk), Errno> {
    let h = body.get(..12).ok_or(Errno::EINVAL)?;
    let fam = Fam::of(h[0]).ok_or(Errno::EAFNOSUPPORT)?;
    let at = attrs(&body[12..])?;
    for unkept in [
        FRA_GOTO,
        FRA_FLOW,
        FRA_TUN_ID,
        FRA_SUPPRESS_IFGROUP,
        FRA_L3MDEV,
        FRA_DSCP,
    ] {
        if at.contains_key(&unkept) {
            return Err(Errno::EOPNOTSUPP);
        }
    }
    let mut r = Rule {
        dst_len: h[1],
        src_len: h[2],
        tos: h[3],
        table: u32::from(h[4]),
        action: h[7],
        flags: u32::from_le_bytes([h[8], h[9], h[10], h[11]]),
        suppress_prefixlen: u32::MAX,
        ..Rule::default()
    };
    // The detached bits are the kernel's to say.
    r.flags &= !(FIB_RULE_IIF_DETACHED | FIB_RULE_OIF_DETACHED);
    if r.dst_len > fam.bits() || r.src_len > fam.bits() {
        return Err(Errno::EINVAL);
    }
    if r.dst_len > 0 {
        r.dst = fam.addr(at.get(&FRA_DST).ok_or(Errno::EINVAL)?)?;
    }
    if r.src_len > 0 {
        r.src = fam.addr(at.get(&FRA_SRC).ok_or(Errno::EINVAL)?)?;
    }
    if r.action == FR_ACT_GOTO {
        return Err(Errno::EINVAL);
    }
    let table_given = at.contains_key(&FRA_TABLE) || r.table != 0;
    if let Some(t) = at.get(&FRA_TABLE) {
        r.table = u32_of(t)?;
    }
    let pref_given = at.contains_key(&FRA_PRIORITY);
    if let Some(p) = at.get(&FRA_PRIORITY) {
        r.pref = u32_of(p)?;
    }
    if let Some(n) = at.get(&FRA_IIFNAME) {
        r.iif = name_of(n)?;
    }
    if let Some(n) = at.get(&FRA_OIFNAME) {
        r.oif = name_of(n)?;
    }
    if let Some(m) = at.get(&FRA_FWMARK) {
        r.mark = u32_of(m)?;
        if r.mark != 0 {
            r.mask = u32::MAX;
        }
    }
    if let Some(m) = at.get(&FRA_FWMASK) {
        r.mask = u32_of(m)?;
    }
    if let Some(s) = at.get(&FRA_SUPPRESS_PREFIXLEN) {
        r.suppress_prefixlen = u32_of(s)?;
    }
    if let Some(u) = at.get(&FRA_UID_RANGE) {
        let start = u32_of(u)?;
        let end = u32_of(u.get(4..).ok_or(Errno::EINVAL)?)?;
        if start > end || end == u32::MAX {
            return Err(Errno::EINVAL);
        }
        r.uid_range = Some((start, end));
    }
    if let Some(p) = at.get(&FRA_PROTOCOL) {
        r.protocol = u8_of(p)?;
    }
    if let Some(p) = at.get(&FRA_IP_PROTO) {
        r.ip_proto = u8_of(p)?;
    }
    let ports = |a: &[u8]| -> Result<(u16, u16), Errno> {
        let b = a.get(..4).ok_or(Errno::EINVAL)?;
        let (s, e) = (
            u16::from_le_bytes([b[0], b[1]]),
            u16::from_le_bytes([b[2], b[3]]),
        );
        if s == 0 || e == 0 || e == u16::MAX || s > e {
            return Err(Errno::EINVAL);
        }
        Ok((s, e))
    };
    if let Some(p) = at.get(&FRA_SPORT_RANGE) {
        r.sport = Some(ports(p)?);
    }
    if let Some(p) = at.get(&FRA_DPORT_RANGE) {
        r.dport = Some(ports(p)?);
    }
    Ok((
        fam,
        RuleAsk {
            rule: r,
            pref_given,
            table_given,
        },
    ))
}

/// A rule's body as Linux 6.12 was seen to give it: the header (its table there when it fits
/// in a byte, else `RT_TABLE_COMPAT`; the detached bits of a link not there), then the table,
/// the prefix length suppressed, the protocol, the links' names, the priority (when not 0), the
/// mark and mask, the uid range, the port ranges, the IP protocol, and the family's prefixes.
fn rule_body(fam: Fam, r: &Rule, links: &BTreeMap<u32, Link>) -> Vec<u8> {
    let present = |n: &str| links.values().any(|l| l.name == n);
    let mut flags = r.flags;
    if !r.iif.is_empty() && !present(&r.iif) {
        flags |= FIB_RULE_IIF_DETACHED;
    }
    if !r.oif.is_empty() && !present(&r.oif) {
        flags |= FIB_RULE_OIF_DETACHED;
    }
    let table = u8::try_from(r.table).unwrap_or(RT_TABLE_COMPAT);
    let mut b = vec![fam.af(), r.dst_len, r.src_len, r.tos, table, 0, 0, r.action];
    b.extend_from_slice(&flags.to_le_bytes());
    attr(&mut b, FRA_TABLE, &r.table.to_le_bytes());
    attr(
        &mut b,
        FRA_SUPPRESS_PREFIXLEN,
        &r.suppress_prefixlen.to_le_bytes(),
    );
    attr(&mut b, FRA_PROTOCOL, &[r.protocol]);
    if !r.iif.is_empty() {
        attr(&mut b, FRA_IIFNAME, &cstr(&r.iif));
    }
    if !r.oif.is_empty() {
        attr(&mut b, FRA_OIFNAME, &cstr(&r.oif));
    }
    if r.pref != 0 {
        attr(&mut b, FRA_PRIORITY, &r.pref.to_le_bytes());
    }
    if r.mark != 0 {
        attr(&mut b, FRA_FWMARK, &r.mark.to_le_bytes());
    }
    if r.mark != 0 || r.mask != 0 {
        attr(&mut b, FRA_FWMASK, &r.mask.to_le_bytes());
    }
    if let Some((s, e)) = r.uid_range {
        attr(
            &mut b,
            FRA_UID_RANGE,
            &[s.to_le_bytes(), e.to_le_bytes()].concat(),
        );
    }
    for (ty, range) in [(FRA_SPORT_RANGE, r.sport), (FRA_DPORT_RANGE, r.dport)] {
        if let Some((s, e)) = range {
            attr(&mut b, ty, &[s.to_le_bytes(), e.to_le_bytes()].concat());
        }
    }
    if r.ip_proto != 0 {
        attr(&mut b, FRA_IP_PROTO, &[r.ip_proto]);
    }
    if r.dst_len > 0 {
        attr(&mut b, FRA_DST, &fam.bytes(r.dst));
    }
    if r.src_len > 0 {
        attr(&mut b, FRA_SRC, &fam.bytes(r.src));
    }
    b
}

/// The multicast routing rules a dump of every family lists between IPv4's and IPv6's (`ipmr`,
/// `ip6mr`), as Linux 6.12 gave them; this kernel keeps no multicast routes.
fn mr_rule_body(af: u8, table: u32) -> Vec<u8> {
    let mut r = kernel_rule(32767, table);
    r.flags = 0;
    let mut b = rule_body(Fam::V4, &r, &BTreeMap::new());
    b[0] = af;
    b
}

/// Is `r` the rule `ask` names for a deletion: every field the request gives is the rule's
/// (`rule_find`; seen for the priority, the table, the mark and mask, the link and nothing).
fn rule_matches_ask(r: &Rule, ask: &RuleAsk) -> bool {
    let a = &ask.rule;
    (a.action == 0 || r.action == a.action)
        && (a.table == 0 || r.table == a.table)
        && (!ask.pref_given || r.pref == a.pref)
        && (a.iif.is_empty() || r.iif == a.iif)
        && (a.oif.is_empty() || r.oif == a.oif)
        && (a.mark == 0 || r.mark == a.mark)
        && (a.suppress_prefixlen == u32::MAX || r.suppress_prefixlen == a.suppress_prefixlen)
        && (a.mask == 0 || r.mask == a.mask)
        && (a.uid_range.is_none() || r.uid_range == a.uid_range)
        && (a.ip_proto == 0 || r.ip_proto == a.ip_proto)
        && (a.protocol == 0 || r.protocol == a.protocol)
        && (a.sport.is_none() || r.sport == a.sport)
        && (a.dport.is_none() || r.dport == a.dport)
        && (a.src_len == 0 || (r.src_len == a.src_len && r.src == a.src))
        && (a.dst_len == 0 || (r.dst_len == a.dst_len && r.dst == a.dst))
        && (a.tos == 0 || r.tos == a.tos)
}

/// Is a rule like `r` there already, for `NLM_F_EXCL` (`rule_exists`; gk): every field the
/// same, its protocol aside.
fn rule_same(a: &Rule, r: &Rule) -> bool {
    Rule {
        protocol: 0,
        flags: 0,
        ..a.clone()
    } == Rule {
        protocol: 0,
        flags: 0,
        ..r.clone()
    }
}

impl NetState {
    /// `RTM_GETRULE`'s dump: IPv4's or IPv6's rules, or every family's (IPv4's, the multicast
    /// routing rules, IPv6's; seen); another family `EAFNOSUPPORT` (gk).
    fn dump_rules(&self, family: u8, seq: u32, port: u32) -> Result<Vec<u8>, Errno> {
        let mut out = Vec::new();
        let mut put = |b: Vec<u8>| out.extend(message(RTM_NEWRULE, NLM_F_MULTI, seq, port, &b));
        match family {
            0 => {
                for r in &self.rules[0] {
                    put(rule_body(Fam::V4, r, &self.links));
                }
                put(mr_rule_body(128, RT_TABLE_DEFAULT));
                put(mr_rule_body(129, RT_TABLE_MAIN));
                for r in &self.rules[1] {
                    put(rule_body(Fam::V6, r, &self.links));
                }
            }
            128 => put(mr_rule_body(128, RT_TABLE_DEFAULT)),
            129 => put(mr_rule_body(129, RT_TABLE_MAIN)),
            f => {
                let fam = Fam::of(f).ok_or(Errno::EAFNOSUPPORT)?;
                for r in &self.rules[fam.i()] {
                    put(rule_body(fam, r, &self.links));
                }
            }
        }
        Ok(out)
    }

    /// `RTM_NEWRULE` (seen unless marked): with no priority, one below the second rule's (the
    /// first after `local`'s), 0 if that is 0 (`fib_default_rule_pref`); with `NLM_F_EXCL`, one
    /// the same already there `EEXIST` (without it a second is added). An IPv4 rule to table 0
    /// gets a new empty table, the first number free (`fib_empty_table`), an IPv6 one is
    /// `EINVAL`. The rule goes after the last of its priority or below, and is announced with
    /// the asker's sequence number and port.
    fn new_rule(
        &mut self,
        flags: u16,
        seq: u32,
        body: &[u8],
        who: &Asker,
        fx: &mut Effects,
    ) -> Result<(), Errno> {
        let (fam, ask) = parse_rule(body)?;
        let mut r = ask.rule;
        let rules = &self.rules[fam.i()];
        if !ask.pref_given {
            r.pref = match rules.get(1) {
                Some(second) if second.pref > 0 => second.pref - 1,
                _ => 0,
            };
        }
        if r.action == FR_ACT_TO_TBL && r.table == 0 {
            if fam == Fam::V6 {
                return Err(Errno::EINVAL);
            }
            let t = (1..RT_TABLE_COMPAT as u32)
                .chain(256..u32::MAX)
                .find(|t| !self.tables[0].contains(t))
                .ok_or(Errno::ENOBUFS)?;
            self.make_table(fam, t)?;
            r.table = t;
        } else if fam == Fam::V6 && r.action == FR_ACT_TO_TBL {
            // An IPv6 rule makes its table (`fib6_rule_configure`; gk).
            self.make_table(fam, r.table)?;
        }
        let _ = ask.table_given;
        let rules = &self.rules[fam.i()];
        if flags & NLM_F_EXCL != 0 && rules.iter().any(|x| rule_same(x, &r)) {
            return Err(Errno::EEXIST);
        }
        if rules.len() >= MAX_RULES {
            return Err(Errno::ENOMEM);
        }
        let at = rules
            .iter()
            .position(|x| x.pref > r.pref)
            .unwrap_or(rules.len());
        let m = message(
            RTM_NEWRULE,
            0,
            seq,
            who.port,
            &rule_body(fam, &r, &self.links),
        );
        self.rules[fam.i()].insert(at, r);
        fx.notices.push((fam.rule_group(), m));
        Ok(())
    }

    /// `RTM_DELRULE`: the first rule every field of the request matches goes and is announced
    /// (`ENOENT` for none; seen, the `local` rule too when nothing is given).
    fn del_rule(
        &mut self,
        seq: u32,
        body: &[u8],
        who: &Asker,
        fx: &mut Effects,
    ) -> Result<(), Errno> {
        let (fam, ask) = parse_rule(body)?;
        let at = self.rules[fam.i()]
            .iter()
            .position(|r| rule_matches_ask(r, &ask))
            .ok_or(Errno::ENOENT)?;
        let r = self.rules[fam.i()].remove(at);
        let m = message(
            RTM_DELRULE,
            0,
            seq,
            who.port,
            &rule_body(fam, &r, &self.links),
        );
        fx.notices.push((fam.rule_group(), m));
        Ok(())
    }

    /// Makes table `t` of `fam` if it is not there (`ENOBUFS` past [`MAX_TABLES`]).
    fn make_table(&mut self, fam: Fam, t: u32) -> Result<(), Errno> {
        let tables = &mut self.tables[fam.i()];
        if !tables.contains(&t) {
            if tables.len() >= MAX_TABLES {
                return Err(Errno::ENOBUFS);
            }
            tables.push(t);
        }
        Ok(())
    }
}

// ---- Routes ----

/// A route's body as Linux 6.12 was seen to give it. IPv4: the header (the table there when it
/// fits in a byte, else `RT_TABLE_COMPAT`; the next hop's flags), the table, the destination
/// (when its length is not 0), the priority (when not 0), the metrics, the preferred source,
/// the gateway and the link. IPv6: the same but the priority always, and a cache record and the
/// router preference after.
fn route_body(fam: Fam, r: &Route) -> Vec<u8> {
    let table = u8::try_from(r.table).unwrap_or(RT_TABLE_COMPAT);
    let mut b = vec![
        fam.af(),
        r.dst_len,
        0,
        r.tos,
        table,
        r.protocol,
        r.scope,
        r.kind,
    ];
    b.extend_from_slice(&r.flags.to_le_bytes());
    attr(&mut b, RTA_TABLE, &r.table.to_le_bytes());
    if r.dst_len > 0 {
        attr(&mut b, RTA_DST, &fam.bytes(r.dst));
    }
    if fam == Fam::V4 {
        if r.priority != 0 {
            attr(&mut b, RTA_PRIORITY, &r.priority.to_le_bytes());
        }
        if !r.metrics.is_empty() {
            attr(&mut b, RTA_METRICS, &r.metrics);
        }
        if let Some(s) = r.prefsrc {
            attr(&mut b, RTA_PREFSRC, &fam.bytes(s));
        }
    } else {
        if let Some(s) = r.prefsrc {
            attr(&mut b, RTA_PREFSRC, &fam.bytes(s));
        }
        if !r.metrics.is_empty() {
            attr(&mut b, RTA_METRICS, &r.metrics);
        }
        attr(&mut b, RTA_PRIORITY, &r.priority.to_le_bytes());
    }
    if let Some(g) = r.gateway {
        attr(&mut b, RTA_GATEWAY, &fam.bytes(g));
    }
    if r.oif != 0 {
        attr(&mut b, RTA_OIF, &r.oif.to_le_bytes());
    }
    if fam == Fam::V6 {
        attr(&mut b, RTA_CACHEINFO, &[0; 32]);
        attr(&mut b, RTA_PREF, &[r.pref]);
    }
    b
}

/// Where a route sits in its family's tables: its table, then the table's order. IPv4: by
/// destination, longer prefixes first, higher TOS first, then lower priority (the trie's order,
/// seen for the destinations and priorities). IPv6: a walk of the prefix tree that gives a prefix
/// after those inside it and the 0 branch before the 1 (seen), then lower metric first: the
/// destination with the bits past its prefix set orders it so. Routes of one key keep the order
/// they were put in.
type RouteKey = (u32, u128, Reverse<u8>, Reverse<u8>, u32);

fn route_key(fam: Fam, r: &Route) -> RouteKey {
    let at = match fam {
        Fam::V4 => r.dst,
        Fam::V6 => r.dst | !fam.mask(r.dst_len),
    };
    (r.table, at, Reverse(r.dst_len), Reverse(r.tos), r.priority)
}

/// One family's routes added by programs, by [`RouteKey`].
#[derive(Clone, Debug, PartialEq, Eq, Default)]
struct Routes {
    groups: BTreeMap<RouteKey, Vec<Route>>,
    len: usize,
}

impl Routes {
    /// Every route, in its tables' order.
    fn iter(&self) -> impl Iterator<Item = &Route> {
        self.groups.values().flatten()
    }

    /// The routes of table `t`, in its order.
    fn of_table(&self, t: u32) -> impl Iterator<Item = &Route> {
        let low = (t, 0, Reverse(u8::MAX), Reverse(u8::MAX), 0);
        let high = (t, u128::MAX, Reverse(0), Reverse(0), u32::MAX);
        self.groups.range(low..=high).flat_map(|(_, g)| g)
    }

    /// The routes of table `t` whose prefix is `len` bits of `dst`'s, in its order.
    fn at(&self, fam: Fam, t: u32, dst: u128, len: u8) -> impl Iterator<Item = &Route> {
        let probe = Route {
            table: t,
            dst: dst & fam.mask(len),
            dst_len: len,
            ..Route::none()
        };
        let (t, at, l, _, _) = route_key(fam, &probe);
        let low = (t, at, l, Reverse(u8::MAX), 0);
        let high = (t, at, l, Reverse(0), u32::MAX);
        self.groups.range(low..=high).flat_map(|(_, g)| g)
    }

    /// The routes of `r`'s key.
    fn group(&self, fam: Fam, r: &Route) -> &[Route] {
        self.groups
            .get(&route_key(fam, r))
            .map_or(&[], Vec::as_slice)
    }

    /// Puts `r` among those of its key: first, or after them.
    fn insert(&mut self, fam: Fam, r: Route, first: bool) {
        let g = self.groups.entry(route_key(fam, &r)).or_default();
        if first {
            g.insert(0, r);
        } else {
            g.push(r);
        }
        self.len += 1;
    }

    /// Puts `r` in the place of the first of its key.
    fn replace_first(&mut self, fam: Fam, r: Route) {
        if let Some(slot) = self
            .groups
            .get_mut(&route_key(fam, &r))
            .and_then(|g| g.first_mut())
        {
            *slot = r;
        }
    }

    /// Takes away the first route of table `t` and prefix `dst/len` that `pick` takes.
    fn remove_first(
        &mut self,
        fam: Fam,
        t: u32,
        dst: u128,
        len: u8,
        pick: impl Fn(&Route) -> bool,
    ) -> Option<Route> {
        let key = self
            .at(fam, t, dst, len)
            .find(|r| pick(r))
            .map(|r| (route_key(fam, r), r.clone()))?;
        let g = self.groups.get_mut(&key.0)?;
        let i = g.iter().position(|r| *r == key.1)?;
        let r = g.remove(i);
        if g.is_empty() {
            self.groups.remove(&key.0);
        }
        self.len -= 1;
        Some(r)
    }

    /// Takes away every route `gone` takes, returning them in order.
    fn take(&mut self, gone: impl Fn(&Route) -> bool) -> Vec<Route> {
        let mut out = Vec::new();
        self.groups.retain(|_, g| {
            let (taken, kept): (Vec<Route>, Vec<Route>) =
                std::mem::take(g).into_iter().partition(&gone);
            out.extend(taken);
            *g = kept;
            !g.is_empty()
        });
        self.len -= out.len();
        out
    }
}

/// A route request read: its family, the route it names and its attributes by type.
type ParsedRoute<'a> = (Fam, Route, BTreeMap<u16, &'a [u8]>);

/// A route request's header and attributes as a route, its own fields filled where the request
/// leaves them (the table `main`; an IPv6 metric 1024 and protocol `boot`; gk). The attributes
/// this kernel does not keep are `EOPNOTSUPP`, others unknown passed over (gk).
fn parse_route(body: &[u8]) -> Result<ParsedRoute<'_>, Errno> {
    let h = body.get(..12).ok_or(Errno::EINVAL)?;
    let fam = Fam::of(h[0]).ok_or(Errno::EOPNOTSUPP)?;
    let at = attrs(&body[12..])?;
    for unkept in [
        RTA_MULTIPATH,
        RTA_FLOW,
        RTA_VIA,
        RTA_ENCAP_TYPE,
        RTA_ENCAP,
        RTA_EXPIRES,
        RTA_NH_ID,
    ] {
        if at.contains_key(&unkept) {
            return Err(Errno::EOPNOTSUPP);
        }
    }
    let (dst_len, src_len) = (h[1], h[2]);
    if dst_len > fam.bits() || src_len > fam.bits() {
        return Err(Errno::EINVAL);
    }
    // Source routes need IPv6 subtrees and are no IPv4 thing (gk).
    if src_len != 0 {
        return Err(Errno::EINVAL);
    }
    let mut r = Route {
        table: u32::from(h[4]),
        dst: 0,
        dst_len,
        tos: h[3],
        protocol: h[5],
        scope: h[6],
        kind: h[7],
        flags: u32::from_le_bytes([h[8], h[9], h[10], h[11]]) & RTNH_F_ONLINK,
        priority: 0,
        oif: 0,
        gateway: None,
        prefsrc: None,
        metrics: Vec::new(),
        pref: 0,
    };
    if let Some(t) = at.get(&RTA_TABLE) {
        r.table = u32_of(t)?;
    }
    if r.table == 0 {
        r.table = RT_TABLE_MAIN;
    }
    if let Some(d) = at.get(&RTA_DST) {
        r.dst = fam.addr(d)?;
    }
    if let Some(o) = at.get(&RTA_OIF) {
        r.oif = u32_of(o)?;
    }
    if let Some(g) = at.get(&RTA_GATEWAY) {
        r.gateway = Some(fam.addr(g)?);
    }
    if let Some(p) = at.get(&RTA_PRIORITY) {
        r.priority = u32_of(p)?;
    }
    if let Some(s) = at.get(&RTA_PREFSRC) {
        r.prefsrc = Some(fam.addr(s)?);
    }
    if let Some(m) = at.get(&RTA_METRICS) {
        attrs(m)?;
        if m.len() > 256 {
            return Err(Errno::EINVAL);
        }
        r.metrics = m.to_vec();
    }
    if fam == Fam::V6 {
        // The bits past the prefix are dropped (gk).
        r.dst &= fam.mask(dst_len);
        if let Some(p) = at.get(&RTA_PREF) {
            r.pref = match u8_of(p)? {
                p @ (1 | 3) => p,
                _ => 0,
            };
        }
    }
    Ok((fam, r, at))
}

/// Is `b` the same next hop and settings as `a` beside them in their table (`fib_info`'s
/// equality, and `rt6_duplicate_nexthop`; gk)?
fn same_info(fam: Fam, a: &Route, b: &Route) -> bool {
    match fam {
        Fam::V4 => {
            a.kind == b.kind
                && a.protocol == b.protocol
                && a.scope == b.scope
                && a.prefsrc == b.prefsrc
                && a.oif == b.oif
                && a.gateway == b.gateway
                && a.flags == b.flags
                && a.metrics == b.metrics
        }
        Fam::V6 => a.oif == b.oif && a.gateway == b.gateway,
    }
}

impl NetState {
    /// The routes the addresses make (`fib_add_ifaddr`, `addrconf`): IPv4, for each address, a
    /// `local` route in table `local` (and `lo`'s whole prefix), whether the link is up or not,
    /// and while it is up the subnet's broadcast and (but on `lo`) the subnet in `main`; IPv6,
    /// while the link is up, a `local` route of metric 0 and (but on `lo`) the prefix in `main`,
    /// metric 256 (seen for `lo`).
    fn derived(&self, fam: Fam) -> Vec<Route> {
        let mut out: Vec<Route> = Vec::new();
        let base = Route {
            table: RT_TABLE_LOCAL,
            dst: 0,
            dst_len: 0,
            tos: 0,
            protocol: RTPROT_KERNEL,
            scope: RT_SCOPE_HOST,
            kind: RTN_LOCAL,
            flags: 0,
            priority: 0,
            oif: 0,
            gateway: None,
            prefsrc: None,
            metrics: Vec::new(),
            pref: 0,
        };
        for (&index, l) in &self.links {
            let lo = l.kind == LinkKind::Loopback;
            for &(ip, len) in &l.addrs {
                let (f, a) = Fam::of_ip(ip);
                if f != fam {
                    continue;
                }
                let net = a & fam.mask(len);
                let mut put = |r: Route| {
                    if !out.contains(&r) {
                        out.push(r);
                    }
                };
                match fam {
                    Fam::V4 => {
                        let src = Some(a);
                        if lo {
                            put(Route {
                                dst: net,
                                dst_len: len,
                                oif: index,
                                prefsrc: src,
                                ..base.clone()
                            });
                        }
                        put(Route {
                            dst: a,
                            dst_len: 32,
                            oif: index,
                            prefsrc: src,
                            ..base.clone()
                        });
                        if l.up && len < 31 {
                            put(Route {
                                dst: a | (!fam.mask(len) & 0xffff_ffff),
                                dst_len: 32,
                                scope: RT_SCOPE_LINK,
                                kind: RTN_BROADCAST,
                                oif: index,
                                prefsrc: src,
                                ..base.clone()
                            });
                        }
                        if l.up && !lo && len < 32 {
                            put(Route {
                                table: RT_TABLE_MAIN,
                                dst: net,
                                dst_len: len,
                                scope: RT_SCOPE_LINK,
                                kind: RTN_UNICAST,
                                oif: index,
                                prefsrc: src,
                                ..base.clone()
                            });
                        }
                    }
                    Fam::V6 if l.up => {
                        put(Route {
                            dst: a,
                            dst_len: 128,
                            scope: RT_SCOPE_UNIVERSE,
                            oif: index,
                            ..base.clone()
                        });
                        if !lo && len < 128 {
                            put(Route {
                                table: RT_TABLE_MAIN,
                                dst: net,
                                dst_len: len,
                                scope: RT_SCOPE_UNIVERSE,
                                kind: RTN_UNICAST,
                                priority: IP6_RT_PRIO_ADDRCONF,
                                oif: index,
                                ..base.clone()
                            });
                        }
                    }
                    Fam::V6 => {}
                }
            }
        }
        out
    }

    /// Table `t` of `fam` as its dump lists it: the routes of the addresses and the programs'
    /// in the table's order (the programs' among those of one key in the order they were put).
    fn table(&self, fam: Fam, t: u32) -> Vec<Route> {
        let mut all: Vec<Route> = self
            .derived(fam)
            .into_iter()
            .filter(|r| r.table == t)
            .collect();
        all.extend(self.routes[fam.i()].of_table(t).cloned());
        all.sort_by_key(|r| route_key(fam, r));
        all
    }

    /// Each family's tables in the order a dump visits them: by the table's number modulo 256,
    /// the later made first among equals (the tables' hash; seen for the first).
    fn table_order(&self, fam: Fam) -> Vec<u32> {
        let mut t: Vec<(usize, u32)> = self.tables[fam.i()].iter().copied().enumerate().collect();
        t.sort_by_key(|&(made, id)| (id & 0xff, std::cmp::Reverse(made)));
        t.into_iter().map(|(_, id)| id).collect()
    }

    /// `RTM_GETROUTE`'s dump: IPv4's, IPv6's or both (IPv4's first), every table; none with
    /// `RTM_F_CLONED`, which asks for the route cache (gk).
    fn dump_routes(&self, body: &[u8], seq: u32, port: u32) -> Vec<u8> {
        let family = body.first().copied().unwrap_or(0);
        let cloned = body
            .get(8..12)
            .is_some_and(|f| u32::from_le_bytes([f[0], f[1], f[2], f[3]]) & RTM_F_CLONED != 0);
        let mut out = Vec::new();
        if cloned {
            return out;
        }
        for fam in [Fam::V4, Fam::V6] {
            if family != 0 && family != fam.af() {
                continue;
            }
            for t in self.table_order(fam) {
                for r in self.table(fam, t) {
                    out.extend(message(
                        RTM_NEWROUTE,
                        NLM_F_MULTI,
                        seq,
                        port,
                        &route_body(fam, &r),
                    ));
                }
            }
        }
        out
    }

    /// Is link `index` there and up (`ENODEV`, `ENETDOWN`)?
    fn link_up(&self, index: u32) -> Result<(), Errno> {
        match self.links.get(&index) {
            None => Err(Errno::ENODEV),
            Some(l) if !l.up => Err(Errno::ENETDOWN),
            Some(_) => Ok(()),
        }
    }

    /// Is `a` an address of this machine's of `fam`?
    fn ours(&self, fam: Fam, a: u128) -> bool {
        self.links
            .values()
            .any(|l| l.addrs.iter().any(|&(ip, _)| Fam::of_ip(ip) == (fam, a)))
    }

    /// Checks route `r`'s next hop and fills in what it leaves (`fib_create_info`, `fib_check_nh`,
    /// `ip6_route_info_create`; seen where marked):
    /// - IPv4: a type past `RTN_MAX`, or a scope below the type's, `EINVAL`; a type that is an
    ///   error (unreachable, prohibit, blackhole, throw) takes no link or gateway (`EINVAL`).
    ///   IPv6: such a route leaves by `lo` (seen).
    /// - A gateway on link (`RTNH_F_ONLINK`) needs a link, up (`ENODEV`, `ENETDOWN`; seen); one
    ///   that is not is looked up, as a destination of scope link at least through the link
    ///   given, first in the route's table then through the rules: the lookup's error (seen
    ///   `ENETUNREACH`; IPv6 `EHOSTUNREACH`, seen), and its link the route's (seen). An IPv6
    ///   link-local gateway needs no lookup (seen).
    /// - No gateway: a link, up (`ENODEV`, seen; `ENETDOWN`, seen).
    /// - A preferred source not of this machine's: `EINVAL`.
    fn check_next_hop(&self, fam: Fam, r: &mut Route) -> Result<(), Errno> {
        if fam == Fam::V4 {
            if r.kind > RTN_MAX || r.scope > RT_SCOPE_HOST || type_scope(r.kind) > r.scope {
                return Err(Errno::EINVAL);
            }
            if type_error(r.kind).is_some() {
                if r.oif != 0 || r.gateway.is_some() {
                    return Err(Errno::EINVAL);
                }
                return Ok(());
            }
        } else if type_error(r.kind).is_some() {
            r.oif = 1;
            r.gateway = None;
            return Ok(());
        }
        if let Some(p) = r.prefsrc
            && !self.ours(fam, p)
        {
            return Err(Errno::EINVAL);
        }
        let Some(gw) = r.gateway else {
            if r.oif == 0 {
                return Err(Errno::ENODEV);
            }
            return self.link_up(r.oif);
        };
        let link_local = fam == Fam::V6 && gw >> 118 == 0x3fa;
        let multicast = match fam {
            Fam::V4 => gw >> 28 == 0xe || gw == 0 || gw == 0xffff_ffff,
            Fam::V6 => gw >> 120 == 0xff || gw == 0,
        };
        if multicast {
            return Err(Errno::EINVAL);
        }
        if r.flags & RTNH_F_ONLINK != 0 || link_local {
            if r.oif == 0 {
                return Err(if link_local {
                    Errno::ENODEV
                } else {
                    Errno::EINVAL
                });
            }
            self.link_up(r.oif)?;
            if fam == Fam::V4 && r.scope >= RT_SCOPE_LINK {
                return Err(Errno::EINVAL);
            }
            return Ok(());
        }
        if r.oif != 0 {
            self.link_up(r.oif)?;
        }
        let flow = Flow {
            dst: gw,
            iif: 1,
            oif: r.oif,
            scope: r.scope.saturating_add(1).max(RT_SCOPE_LINK),
            ..Flow::default()
        };
        let in_table = (r.table != RT_TABLE_MAIN)
            .then(|| self.table_lookup(fam, r.table, &flow, true))
            .flatten();
        let hit = match in_table {
            Some(h) => h,
            None => match self.lookup(fam, &flow, true) {
                Ok((_, h)) => h,
                Err(e) if fam == Fam::V6 => {
                    let _ = e;
                    return Err(Errno::EHOSTUNREACH);
                }
                Err(e) => return Err(e),
            },
        };
        if type_error(hit.kind).is_some() || !(hit.kind == RTN_UNICAST || hit.kind == RTN_LOCAL) {
            return Err(if fam == Fam::V6 {
                Errno::EHOSTUNREACH
            } else {
                Errno::EINVAL
            });
        }
        if fam == Fam::V6 && hit.gateway.is_some() {
            return Err(Errno::EHOSTUNREACH);
        }
        if r.oif == 0 {
            r.oif = hit.oif;
        }
        self.link_up(r.oif)
    }

    /// `RTM_NEWROUTE` (seen unless marked). IPv4: a destination with bits past its prefix, or a
    /// prefix past the family's, `EINVAL`. Beside routes of the same destination, TOS and
    /// priority: `NLM_F_EXCL` `EEXIST`; `NLM_F_REPLACE` puts it in the first one's place
    /// (announced `NLM_F_REPLACE`), and is nothing when the first is the same; one the same
    /// otherwise `EEXIST`; else it goes before them, or after with `NLM_F_APPEND` (announced
    /// `NLM_F_CREATE`, with `NLM_F_APPEND`). A new destination is announced `NLM_F_CREATE |
    /// NLM_F_EXCL`, and needs `NLM_F_CREATE` (`ENOENT`, gk). IPv6, beside routes of the same
    /// destination: one of the same metric and next hop `EEXIST` (with `NLM_F_EXCL`, any of the
    /// same metric); `NLM_F_REPLACE` replaces the first of the same metric (announced, the same
    /// route too); else it goes after those of its metric or below.
    fn new_route(
        &mut self,
        flags: u16,
        seq: u32,
        body: &[u8],
        who: &Asker,
        fx: &mut Effects,
    ) -> Result<(), Errno> {
        let (fam, mut r, _) = parse_route(body)?;
        match fam {
            Fam::V4 => {
                if r.dst & !fam.mask(r.dst_len) != 0 {
                    return Err(Errno::EINVAL);
                }
            }
            Fam::V6 => {
                if r.priority == 0 {
                    r.priority = IP6_RT_PRIO_USER;
                }
                if r.protocol == 0 {
                    r.protocol = RTPROT_BOOT;
                }
            }
        }
        self.check_next_hop(fam, &mut r)?;
        let group = self.routes[fam.i()].group(fam, &r);
        let mut nlflags = NLM_F_EXCL;
        let mut first = false;
        if let Some(head) = group.first() {
            if flags & NLM_F_EXCL != 0 {
                return Err(Errno::EEXIST);
            }
            let matched = group.iter().position(|x| same_info(fam, x, &r));
            if flags & NLM_F_REPLACE != 0 {
                // IPv4 keeps a route the same as the first in place, silently; IPv6 announces
                // it all the same.
                if fam == Fam::V4 && matched.is_some() {
                    return if matched == Some(0) {
                        Ok(())
                    } else {
                        Err(Errno::EEXIST)
                    };
                }
                let _ = head;
                let m = message(
                    RTM_NEWROUTE,
                    NLM_F_REPLACE,
                    seq,
                    who.port,
                    &route_body(fam, &r),
                );
                self.routes[fam.i()].replace_first(fam, r);
                fx.notices.push((fam.route_group(), m));
                return Ok(());
            }
            if matched.is_some() {
                return Err(Errno::EEXIST);
            }
            nlflags &= !NLM_F_EXCL;
            if flags & NLM_F_APPEND != 0 {
                nlflags |= NLM_F_APPEND;
            } else {
                // IPv4 puts a route before those of its key, IPv6 after.
                first = fam == Fam::V4;
            }
        }
        if fam == Fam::V4 && flags & NLM_F_CREATE == 0 {
            return Err(Errno::ENOENT);
        }
        nlflags |= NLM_F_CREATE;
        if self.routes[0].len + self.routes[1].len >= MAX_ROUTES {
            return Err(if fam == Fam::V4 {
                Errno::ENOBUFS
            } else {
                Errno::ENOMEM
            });
        }
        self.make_table(fam, r.table)?;
        let m = message(RTM_NEWROUTE, nlflags, seq, who.port, &route_body(fam, &r));
        self.routes[fam.i()].insert(fam, r, first);
        fx.notices.push((fam.route_group(), m));
        Ok(())
    }

    /// `RTM_DELROUTE`: the first route of the table, destination (and IPv4 TOS) that every
    /// field the request gives matches goes, announced; `ESRCH` for none (seen). IPv4 compares
    /// the type and protocol when not 0, the scope unless it is `RT_SCOPE_NOWHERE` (what `ip
    /// route del` sends; a request of scope 0 finds only routes of scope 0), the priority, the
    /// link, the gateway and the preferred source when given. IPv6 compares the link, the
    /// gateway, the metric and the protocol when given. Routes of the addresses are not taken.
    fn del_route(
        &mut self,
        seq: u32,
        body: &[u8],
        who: &Asker,
        fx: &mut Effects,
    ) -> Result<(), Errno> {
        let (fam, a, at) = parse_route(body)?;
        let given = |t| at.contains_key(&t);
        let r = self.routes[fam.i()]
            .remove_first(fam, a.table, a.dst, a.dst_len, |r| {
                let own = match fam {
                    Fam::V4 => {
                        r.tos == a.tos
                            && (a.kind == 0 || r.kind == a.kind)
                            && (a.scope == RT_SCOPE_NOWHERE || r.scope == a.scope)
                            && (a.protocol == 0 || r.protocol == a.protocol)
                            && (a.priority == 0 || r.priority == a.priority)
                            && (a.prefsrc.is_none() || r.prefsrc == a.prefsrc)
                    }
                    Fam::V6 => {
                        (a.priority == 0 || r.priority == a.priority)
                            && (a.protocol == 0 || r.protocol == a.protocol)
                    }
                };
                own && r.dst == a.dst
                    && (!given(RTA_OIF) || r.oif == a.oif)
                    && (a.gateway.is_none() || r.gateway == a.gateway)
            })
            .ok_or(Errno::ESRCH)?;
        let m = message(RTM_DELROUTE, 0, seq, who.port, &route_body(fam, &r));
        fx.notices.push((fam.route_group(), m));
        Ok(())
    }
}

// ---- Lookups ----

/// Does rule `r` of `fam` take `flow` (`fib_rule_match` and the family's; gk but for the links,
/// the mark and the uid range, seen)?
fn rule_takes(fam: Fam, r: &Rule, flow: &Flow, links: &BTreeMap<u32, Link>) -> bool {
    let index_of = |n: &str| links.iter().find(|(_, l)| l.name == n).map(|(i, _)| *i);
    let link_ok = |name: &str, want: u32| name.is_empty() || index_of(name) == Some(want);
    let taken = link_ok(&r.iif, flow.iif)
        && link_ok(&r.oif, flow.oif)
        && (flow.mark ^ r.mark) & r.mask == 0
        && r.uid_range.is_none_or(|(s, e)| (s..=e).contains(&flow.uid))
        && (r.ip_proto == 0 || r.ip_proto == flow.ip_proto)
        && r.sport.is_none_or(|(s, e)| (s..=e).contains(&flow.sport))
        && r.dport.is_none_or(|(s, e)| (s..=e).contains(&flow.dport))
        && (r.dst_len == 0 || within(fam, r.dst, r.dst_len, flow.dst))
        && (r.src_len == 0 || within(fam, r.src, r.src_len, flow.src))
        && (r.tos == 0 || r.tos == flow.tos);
    taken != (r.flags & FIB_RULE_INVERT != 0)
}

impl NetState {
    /// The route of table `t` that takes `flow`: the longest prefix holding its destination
    /// whose route passes, the first of those in the table's order. A route passes if its scope
    /// is the flow's or wider and, when the flow names a link, it leaves by that link (a route
    /// of an error type passes whatever its link; `fib_table_lookup`; gk). `next_hops`: a
    /// lookup of a gateway, which takes only routes with no gateway of their own in IPv6.
    fn table_lookup(&self, fam: Fam, t: u32, flow: &Flow, next_hops: bool) -> Option<Route> {
        let passes = |r: &Route| {
            let error = type_error(r.kind).is_some();
            !(fam == Fam::V4 && r.scope < flow.scope
                || fam == Fam::V4 && r.tos != 0 && r.tos != flow.tos
                || !error && flow.oif != 0 && r.oif != flow.oif
                || next_hops && fam == Fam::V6 && r.gateway.is_some())
        };
        let mut derived: Vec<Route> = self
            .derived(fam)
            .into_iter()
            .filter(|r| r.table == t && within(fam, r.dst, r.dst_len, flow.dst))
            .collect();
        derived.sort_by_key(|r| route_key(fam, r));
        // Longest prefix first: at each length, the routes of the addresses, then the programs'.
        for len in (0..=fam.bits()).rev() {
            let found = derived
                .iter()
                .filter(|r| r.dst_len == len)
                .chain(self.routes[fam.i()].at(fam, t, flow.dst, len))
                .find(|r| passes(r));
            if let Some(r) = found {
                return Some(r.clone());
            }
        }
        None
    }

    /// Looks `flow` up through `fam`'s rules: the first rule that takes it decides: a rule to a
    /// table answers with its route unless the table has none, the route is a `throw`, or its
    /// prefix is no longer than the rule's `suppress_prefixlength` (each sends the lookup on); a
    /// route of an error type answers its error; `unreachable` is `ENETUNREACH`, `prohibit`
    /// `EACCES`, `blackhole` and any other action `EINVAL`, `nop` goes on. No rule answering is
    /// `ENETUNREACH` (seen for each but `nop` and the suppression). (table, route).
    fn lookup(&self, fam: Fam, flow: &Flow, next_hops: bool) -> Result<(u32, Route), Errno> {
        for r in &self.rules[fam.i()] {
            if !rule_takes(fam, r, flow, &self.links) {
                continue;
            }
            match r.action {
                FR_ACT_TO_TBL => {
                    let Some(hit) = self.table_lookup(fam, r.table, flow, next_hops) else {
                        continue;
                    };
                    match type_error(hit.kind) {
                        Some(Errno::EAGAIN) => continue,
                        Some(e) => return Err(e),
                        None => {}
                    }
                    if r.suppress_prefixlen != u32::MAX
                        && i64::from(hit.dst_len) <= i64::from(r.suppress_prefixlen as i32)
                    {
                        continue;
                    }
                    return Ok((r.table, hit));
                }
                FR_ACT_NOP => continue,
                FR_ACT_UNREACHABLE => return Err(Errno::ENETUNREACH),
                FR_ACT_PROHIBIT => return Err(Errno::EACCES),
                FR_ACT_BLACKHOLE => return Err(Errno::EINVAL),
                _ => return Err(Errno::EINVAL),
            }
        }
        Err(Errno::ENETUNREACH)
    }

    /// The source address a route through link `oif` takes: its preferred source, else the
    /// first address of the family on the link that is not `lo`'s, else the first such of any
    /// link up (`inet_select_addr`, `ipv6_dev_get_saddr`, roughly; gk). `lo`'s own are taken
    /// only for IPv6 when the route leaves by `lo` (seen: `::1`).
    fn source(&self, fam: Fam, r: &Route) -> Option<u128> {
        if let Some(s) = r.prefsrc {
            return Some(s);
        }
        let of = |l: &Link| {
            l.addrs
                .iter()
                .filter_map(|&(ip, _)| {
                    let (f, a) = Fam::of_ip(ip);
                    (f == fam).then_some(a)
                })
                .next()
        };
        let link = self.links.get(&r.oif)?;
        if link.kind == LinkKind::Loopback {
            return if fam == Fam::V6 { of(link) } else { None };
        }
        of(link).or_else(|| {
            self.links
                .values()
                .filter(|l| l.up && l.kind != LinkKind::Loopback)
                .find_map(of)
        })
    }

    /// `RTM_GETROUTE` of one destination (seen unless marked): looked up through the rules as a
    /// program's packet would be (from `lo`, the asker's uid or `RTA_UID`, `RTA_MARK`). A
    /// destination of 0 is the machine itself, through `lo` from `127.0.0.1`. A lookup that
    /// fails is its error, but with a link given (`RTA_OIF`, which must be there, `ENODEV`, and
    /// up, `ENETUNREACH`) an IPv4 destination is taken to be on that link. An input route
    /// (`RTA_IIF`) is not simulated (`EOPNOTSUPP`). IPv4's answer names table `main` unless
    /// asked for the table (`RTM_F_LOOKUP_TABLE`); IPv6's names its table.
    fn get_route(&self, body: &[u8], who: &Asker) -> Result<Answer, Errno> {
        let h = body.get(..12).ok_or(Errno::EINVAL)?;
        let fam = Fam::of(h[0]).ok_or(Errno::EOPNOTSUPP)?;
        let rtm_flags = u32::from_le_bytes([h[8], h[9], h[10], h[11]]);
        let at = attrs(&body[12..])?;
        if at.contains_key(&RTA_IIF) {
            return Err(Errno::EOPNOTSUPP);
        }
        let get = |t| at.get(&t).map(|v| u32_of(v)).transpose();
        let addr = |t| at.get(&t).map(|v| fam.addr(v)).transpose();
        let flow = Flow {
            dst: addr(RTA_DST)?.unwrap_or(0),
            src: addr(RTA_SRC)?.unwrap_or(0),
            iif: 1,
            oif: get(RTA_OIF)?.unwrap_or(0),
            mark: get(RTA_MARK)?.unwrap_or(0),
            uid: get(RTA_UID)?.unwrap_or(who.uid),
            scope: RT_SCOPE_UNIVERSE,
            tos: h[3],
            ip_proto: at
                .get(&RTA_IP_PROTO)
                .map(|v| u8_of(v))
                .transpose()?
                .unwrap_or(0),
            sport: at
                .get(&RTA_SPORT)
                .and_then(|v| v.get(..2))
                .map_or(0, |p| u16::from_be_bytes([p[0], p[1]])),
            dport: at
                .get(&RTA_DPORT)
                .and_then(|v| v.get(..2))
                .map_or(0, |p| u16::from_be_bytes([p[0], p[1]])),
        };
        if flow.oif != 0 {
            match self.links.get(&flow.oif) {
                None => return Err(Errno::ENODEV),
                Some(l) if !l.up => return Err(Errno::ENETUNREACH),
                Some(_) => {}
            }
        }
        match fam {
            Fam::V4 => self.get_route_v4(flow, rtm_flags, at.contains_key(&RTA_SRC)),
            Fam::V6 => self.get_route_v6(flow),
        }
    }

    fn get_route_v4(&self, flow: Flow, rtm_flags: u32, src_given: bool) -> Result<Answer, Errno> {
        let fam = Fam::V4;
        let (table, kind, oif, gateway, src, mut flags) = if flow.dst == 0 {
            (None, RTN_LOCAL, 1, None, Some(0x7f00_0001), RTCF_LOCAL)
        } else {
            match self.lookup(fam, &flow, false) {
                Ok((t, r)) => {
                    let oif = if r.kind == RTN_LOCAL { 1 } else { r.oif };
                    let src = if r.kind == RTN_LOCAL {
                        Some(r.prefsrc.unwrap_or(flow.dst))
                    } else {
                        self.source(fam, &Route { oif, ..r.clone() })
                    };
                    let flags = if oif == 1 { RTCF_LOCAL } else { 0 };
                    (Some(t), r.kind, oif, r.gateway, src, flags)
                }
                Err(_) if flow.oif != 0 => {
                    let probe = Route {
                        kind: RTN_UNICAST,
                        oif: flow.oif,
                        ..Route::none()
                    };
                    let flags = if flow.oif == 1 { RTCF_LOCAL } else { 0 };
                    (
                        None,
                        RTN_UNICAST,
                        flow.oif,
                        None,
                        self.source(fam, &probe),
                        flags,
                    )
                }
                Err(e) => return Err(e),
            }
        };
        flags |= RTM_F_CLONED;
        let t = if rtm_flags & RTM_F_LOOKUP_TABLE != 0 {
            table.unwrap_or(0)
        } else {
            RT_TABLE_MAIN
        };
        let mut b = vec![
            2,
            32,
            if src_given { 32 } else { 0 },
            flow.tos,
            u8::try_from(t).unwrap_or(RT_TABLE_COMPAT),
            0,
            0,
            kind,
        ];
        b.extend_from_slice(&flags.to_le_bytes());
        attr(&mut b, RTA_TABLE, &t.to_le_bytes());
        attr(&mut b, RTA_DST, &fam.bytes(flow.dst));
        if src_given {
            attr(&mut b, RTA_SRC, &fam.bytes(flow.src));
        }
        attr(&mut b, RTA_OIF, &oif.to_le_bytes());
        if let Some(s) = src.filter(|s| *s != flow.src) {
            attr(&mut b, RTA_PREFSRC, &fam.bytes(s));
        }
        if let Some(g) = gateway {
            attr(&mut b, RTA_GATEWAY, &fam.bytes(g));
        }
        if flow.mark != 0 {
            attr(&mut b, RTA_MARK, &flow.mark.to_le_bytes());
        }
        attr(&mut b, RTA_UID, &flow.uid.to_le_bytes());
        attr(&mut b, RTA_CACHEINFO, &[0; 32]);
        Ok(Answer::Reply(RTM_NEWROUTE, b))
    }

    fn get_route_v6(&self, flow: Flow) -> Result<Answer, Errno> {
        let fam = Fam::V6;
        let (table, r) = self.lookup(fam, &flow, false)?;
        let mut b = vec![
            10,
            128,
            128,
            0,
            u8::try_from(table).unwrap_or(RT_TABLE_COMPAT),
            r.protocol,
            0,
            r.kind,
        ];
        b.extend_from_slice(&0u32.to_le_bytes());
        attr(&mut b, RTA_TABLE, &table.to_le_bytes());
        attr(&mut b, RTA_DST, &fam.bytes(flow.dst));
        attr(&mut b, RTA_SRC, &fam.bytes(flow.src));
        if let Some(s) = self.source(fam, &r) {
            attr(&mut b, RTA_PREFSRC, &fam.bytes(s));
        }
        if !r.metrics.is_empty() {
            attr(&mut b, RTA_METRICS, &r.metrics);
        }
        attr(&mut b, RTA_PRIORITY, &r.priority.to_le_bytes());
        if let Some(g) = r.gateway {
            attr(&mut b, RTA_GATEWAY, &fam.bytes(g));
        }
        attr(&mut b, RTA_OIF, &r.oif.to_le_bytes());
        attr(&mut b, RTA_CACHEINFO, &[0; 32]);
        attr(&mut b, RTA_PREF, &[r.pref]);
        Ok(Answer::Reply(RTM_NEWROUTE, b))
    }

    /// The IPv4 routes of table `main` but its broadcast and multicast ones, for
    /// `/proc/net/route`.
    pub(crate) fn main_v4(&self) -> Vec<ProcRoute> {
        const RTF_UP: u32 = 0x1;
        const RTF_GATEWAY: u32 = 0x2;
        const RTF_HOST: u32 = 0x4;
        const RTF_REJECT: u32 = 0x200;
        self.table(Fam::V4, RT_TABLE_MAIN)
            .into_iter()
            .filter(|r| r.kind != RTN_BROADCAST && r.kind != 5)
            .map(|r| {
                let mut flags = RTF_UP;
                if matches!(r.kind, RTN_UNREACHABLE | RTN_PROHIBIT) {
                    flags |= RTF_REJECT;
                }
                if r.gateway.is_some() {
                    flags |= RTF_GATEWAY;
                }
                if r.dst_len == 32 {
                    flags |= RTF_HOST;
                }
                ProcRoute {
                    name: self
                        .links
                        .get(&r.oif)
                        .map_or_else(|| "*".into(), |l| l.name.clone()),
                    dst: r.dst as u32,
                    dst_len: r.dst_len,
                    gateway: r.gateway.unwrap_or(0) as u32,
                    flags,
                    metric: r.priority,
                }
            })
            .collect()
    }
}

// ---- Checkpoints ----

impl Ckpt for Link {
    fn save(&self, w: &mut Writer) {
        w.bytes(self.name.as_bytes());
        let kind = match self.kind {
            LinkKind::Loopback => 0u8,
            LinkKind::Configured => 1,
            LinkKind::Dummy => 2,
        };
        (kind, self.mac, self.mtu).save(w);
        (self.txqlen, self.up, self.addr_assign).save(w);
        self.name_assign.save(w);
        (self.addrs.len() as u64).save(w);
        for &(ip, len) in &self.addrs {
            let (fam, a) = Fam::of_ip(ip);
            (fam.af(), a, len).save(w);
        }
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        let bad = || CkptError::new("a network link out of its bounds");
        let name = String::from_utf8(r.bytes()?.to_vec()).map_err(|_| bad())?;
        let (kind, mac, mtu): (u8, [u8; 6], u32) = Ckpt::load(r)?;
        let (txqlen, up, addr_assign) = Ckpt::load(r)?;
        let name_assign = Ckpt::load(r)?;
        let n = u64::load(r)?;
        if n > 64 {
            return Err(bad());
        }
        let mut addrs = Vec::new();
        for _ in 0..n {
            let (af, a, len): (u8, u128, u8) = Ckpt::load(r)?;
            let fam = Fam::of(af).ok_or_else(bad)?;
            if len > fam.bits() || (fam == Fam::V4 && a > u128::from(u32::MAX)) {
                return Err(bad());
            }
            let ip = match fam {
                Fam::V4 => IpAddr::V4((a as u32).into()),
                Fam::V6 => IpAddr::V6(a.into()),
            };
            addrs.push((ip, len));
        }
        let kind = match kind {
            0 => LinkKind::Loopback,
            1 => LinkKind::Configured,
            2 => LinkKind::Dummy,
            _ => return Err(bad()),
        };
        if !valid_name(&name) {
            return Err(bad());
        }
        Ok(Self {
            name,
            kind,
            mac,
            mtu,
            txqlen,
            up,
            addrs,
            addr_assign,
            name_assign,
        })
    }
}

impl Ckpt for Rule {
    fn save(&self, w: &mut Writer) {
        (self.pref, self.table, self.action).save(w);
        (self.flags, self.tos, self.protocol).save(w);
        (self.dst, self.dst_len, self.src).save(w);
        self.src_len.save(w);
        w.bytes(self.iif.as_bytes());
        w.bytes(self.oif.as_bytes());
        (self.mark, self.mask, self.suppress_prefixlen).save(w);
        (self.uid_range, self.ip_proto).save(w);
        (self.sport, self.dport).save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        let bad = || CkptError::new("a policy rule out of its bounds");
        let (pref, table, action) = Ckpt::load(r)?;
        let (flags, tos, protocol) = Ckpt::load(r)?;
        let (dst, dst_len, src) = Ckpt::load(r)?;
        let src_len = Ckpt::load(r)?;
        let iif = String::from_utf8(r.bytes()?.to_vec()).map_err(|_| bad())?;
        let oif = String::from_utf8(r.bytes()?.to_vec()).map_err(|_| bad())?;
        let (mark, mask, suppress_prefixlen) = Ckpt::load(r)?;
        let (uid_range, ip_proto) = Ckpt::load(r)?;
        let (sport, dport) = Ckpt::load(r)?;
        if iif.len() > 15 || oif.len() > 15 {
            return Err(bad());
        }
        Ok(Self {
            pref,
            table,
            action,
            flags,
            tos,
            dst,
            dst_len,
            src,
            src_len,
            iif,
            oif,
            mark,
            mask,
            suppress_prefixlen,
            uid_range,
            ip_proto,
            sport,
            dport,
            protocol,
        })
    }
}

impl Ckpt for Route {
    fn save(&self, w: &mut Writer) {
        (self.table, self.dst, self.dst_len).save(w);
        (self.tos, self.protocol, self.scope).save(w);
        (self.kind, self.flags, self.priority).save(w);
        (self.oif, self.gateway, self.prefsrc).save(w);
        w.bytes(&self.metrics);
        self.pref.save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        let (table, dst, dst_len) = Ckpt::load(r)?;
        let (tos, protocol, scope) = Ckpt::load(r)?;
        let (kind, flags, priority) = Ckpt::load(r)?;
        let (oif, gateway, prefsrc) = Ckpt::load(r)?;
        let metrics = r.bytes()?.to_vec();
        let pref = Ckpt::load(r)?;
        if metrics.len() > 256 || attrs(&metrics).is_err() {
            return Err(CkptError::new("a route's metrics out of their bounds"));
        }
        Ok(Self {
            table,
            dst,
            dst_len,
            tos,
            protocol,
            scope,
            kind,
            flags,
            priority,
            oif,
            gateway,
            prefsrc,
            metrics,
            pref,
        })
    }
}

impl NetState {
    /// The state's checkpoint bytes.
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.links.save(&mut w);
        self.next_index.save(&mut w);
        for fam in [Fam::V4, Fam::V6] {
            self.rules[fam.i()].save(&mut w);
            let routes: Vec<Route> = self.routes[fam.i()].iter().cloned().collect();
            routes.save(&mut w);
            self.tables[fam.i()].save(&mut w);
        }
        w.into_bytes()
    }

    /// A state from [`NetState::encode`]'s bytes, checked against its bounds and its own rules:
    /// `lo` at 1 and the configuration's interfaces (`ifaces`) at 2, 3, ... with their
    /// addresses, every other link a dummy one with none, names unique, indexes below the next
    /// one, prefixes within their family, every route's table made and its link up.
    pub(crate) fn decode(bytes: &[u8], ifaces: &[NetInterface]) -> Result<Self, CkptError> {
        let bad = |what: &str| CkptError(format!("the network state: {what}"));
        let r = &mut Reader::new(bytes);
        let links: BTreeMap<u32, Link> = Ckpt::load(r)?;
        let next_index: u32 = Ckpt::load(r)?;
        let mut rules: [Vec<Rule>; 2] = [Vec::new(), Vec::new()];
        let mut routes: [Vec<Route>; 2] = [Vec::new(), Vec::new()];
        let mut tables: [Vec<u32>; 2] = [Vec::new(), Vec::new()];
        for fam in [Fam::V4, Fam::V6] {
            rules[fam.i()] = Ckpt::load(r)?;
            routes[fam.i()] = Ckpt::load(r)?;
            tables[fam.i()] = Ckpt::load(r)?;
        }
        if !r.done() {
            return Err(bad("bytes past its end"));
        }
        let fresh = Self::new(ifaces);
        if links.len() > MAX_LINKS || links.keys().any(|&i| i == 0 || i >= next_index) {
            return Err(bad("a link's index"));
        }
        for (i, l) in &fresh.links {
            let Some(s) = links.get(i) else {
                return Err(bad("a link of the machine's missing"));
            };
            if s.kind != l.kind || s.addrs != l.addrs {
                return Err(bad("a link that is not the machine's"));
            }
        }
        if links.iter().any(|(i, l)| {
            !fresh.links.contains_key(i) && (l.kind != LinkKind::Dummy || !l.addrs.is_empty())
        }) {
            return Err(bad("a link that is not a dummy one"));
        }
        let mut names: Vec<&str> = links.values().map(|l| l.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err(bad("two links of one name"));
        }
        for fam in [Fam::V4, Fam::V6] {
            let (ru, ro, ta) = (&rules[fam.i()], &routes[fam.i()], &tables[fam.i()]);
            if ru.len() > MAX_RULES || ta.len() > MAX_TABLES {
                return Err(bad("too many rules or tables"));
            }
            if ru.windows(2).any(|w| w[0].pref > w[1].pref)
                || ru
                    .iter()
                    .any(|x| x.dst_len > fam.bits() || x.src_len > fam.bits())
            {
                return Err(bad("a rule out of order or of its family"));
            }
            for x in ro {
                let link_ok = x.oif == 0 || links.get(&x.oif).is_some_and(|l| l.up);
                let prefix = x.dst_len <= fam.bits() && x.dst & !fam.mask(x.dst_len) == 0;
                if !prefix || !ta.contains(&x.table) || !link_ok {
                    return Err(bad("a route out of its bounds"));
                }
            }
        }
        if routes[0].len() + routes[1].len() > MAX_ROUTES {
            return Err(bad("too many routes"));
        }
        let mut keyed = [Routes::default(), Routes::default()];
        for fam in [Fam::V4, Fam::V6] {
            for x in std::mem::take(&mut routes[fam.i()]) {
                keyed[fam.i()].insert(fam, x, false);
            }
        }
        Ok(Self {
            links,
            next_index,
            rules,
            routes: keyed,
            tables,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: Asker = Asker {
        admin: true,
        uid: 0,
        port: 7,
    };

    fn eth0() -> NetInterface {
        NetInterface::parse("eth0,mac=02:00:00:00:00:02,addr=10.0.0.2/24,addr=fd00::2/64").unwrap()
    }

    fn ask(n: &mut NetState, ty: u16, flags: u16, body: &[u8]) -> Result<Answer, Errno> {
        n.request(ty, flags, 1, body, &ROOT, &mut Effects::default())
    }

    fn dummy(name: &str) -> Vec<u8> {
        let mut b = vec![0; 16];
        attr(&mut b, IFLA_IFNAME, &cstr(name));
        let mut info = Vec::new();
        attr(&mut info, IFLA_INFO_KIND, b"dummy");
        attr(&mut b, IFLA_LINKINFO, &info);
        b
    }

    fn rule(pref: u32, table: u32) -> Vec<u8> {
        let mut b = vec![2, 0, 0, 0, 0, 0, 0, FR_ACT_TO_TBL, 0, 0, 0, 0];
        attr(&mut b, FRA_PRIORITY, &pref.to_le_bytes());
        attr(&mut b, FRA_TABLE, &table.to_le_bytes());
        b
    }

    /// An IPv4 or IPv6 unreachable route to `dst/len` in table 1000.
    fn unreachable(v6: bool, dst: u128, len: u8) -> Vec<u8> {
        let fam = if v6 { Fam::V6 } else { Fam::V4 };
        let mut b = vec![fam.af(), len, 0, 0, 0, 4, 0, RTN_UNREACHABLE, 0, 0, 0, 0];
        attr(&mut b, RTA_TABLE, &1000u32.to_le_bytes());
        attr(&mut b, RTA_DST, &fam.bytes(dst));
        b
    }

    const NEW: u16 = NLM_F_CREATE | NLM_F_EXCL;

    /// Each table stops at its bound with Linux's error for want of room, and takes one more
    /// once one is taken away.
    #[test]
    fn every_table_is_bounded() {
        let mut n = NetState::new(&[]);
        for i in n.links.len()..MAX_LINKS {
            assert!(ask(&mut n, RTM_NEWLINK, NEW, &dummy(&format!("d{i}"))).is_ok());
        }
        let past = ask(&mut n, RTM_NEWLINK, NEW, &dummy("past"));
        assert_eq!(past.err(), Some(Errno::ENOMEM));
        assert!(ask(&mut n, RTM_DELLINK, 0, &dummy("d5")).is_ok());
        assert!(ask(&mut n, RTM_NEWLINK, NEW, &dummy("past")).is_ok());

        let mut n = NetState::new(&[]);
        for i in n.rules[0].len()..MAX_RULES {
            assert!(ask(&mut n, RTM_NEWRULE, 0, &rule(100 + i as u32, 1000)).is_ok());
        }
        let past = ask(&mut n, RTM_NEWRULE, 0, &rule(1, 1000));
        assert_eq!(past.err(), Some(Errno::ENOMEM));

        let mut n = NetState::new(&[]);
        for i in 0..MAX_ROUTES as u128 {
            let (v6, dst) = if i % 2 == 0 {
                (false, i << 8)
            } else {
                (true, i << 64)
            };
            let r = unreachable(v6, dst, if v6 { 64 } else { 24 });
            assert!(ask(&mut n, RTM_NEWROUTE, NEW, &r).is_ok(), "{i}");
        }
        let v4 = unreachable(false, 0xffff_ff00, 24);
        let v6 = unreachable(true, u128::MAX << 64, 64);
        assert_eq!(
            ask(&mut n, RTM_NEWROUTE, NEW, &v4).err(),
            Some(Errno::ENOBUFS)
        );
        assert_eq!(
            ask(&mut n, RTM_NEWROUTE, NEW, &v6).err(),
            Some(Errno::ENOMEM)
        );
    }

    /// Whatever is added and then taken away again, the state is a fresh machine's but for the
    /// tables made and the indexes handed out.
    #[test]
    fn what_is_added_and_taken_away_leaves_the_rules_and_routes_as_they_were() {
        let fresh = NetState::new(&[eth0()]);
        let mut n = fresh.clone();
        for i in 0..50u32 {
            assert!(ask(&mut n, RTM_NEWRULE, 0, &rule(500 + i % 7, 1000 + i)).is_ok());
            let r = unreachable(
                i % 2 == 1,
                u128::from(i) << if i % 2 == 1 { 120 } else { 24 },
                8,
            );
            assert!(ask(&mut n, RTM_NEWROUTE, NEW, &r).is_ok());
            assert!(ask(&mut n, RTM_NEWLINK, NEW, &dummy(&format!("x{i}"))).is_ok());
        }
        for i in (0..50u32).rev() {
            assert!(ask(&mut n, RTM_DELRULE, 0, &rule(500 + i % 7, 1000 + i)).is_ok());
            let r = unreachable(
                i % 2 == 1,
                u128::from(i) << if i % 2 == 1 { 120 } else { 24 },
                8,
            );
            assert!(ask(&mut n, RTM_DELROUTE, 0, &r).is_ok());
            assert!(ask(&mut n, RTM_DELLINK, 0, &dummy(&format!("x{i}"))).is_ok());
        }
        assert_eq!(
            (&n.links, &n.rules, &n.routes),
            (&fresh.links, &fresh.rules, &fresh.routes)
        );
        assert_eq!(n.next_index, fresh.next_index + 50);
    }

    /// A state's checkpoint bytes give the same state back; bytes that do not hold together are
    /// refused.
    #[test]
    fn a_checkpoint_round_trips_and_refuses_what_does_not_hold_together() {
        let mut n = NetState::new(&[eth0()]);
        assert!(ask(&mut n, RTM_NEWLINK, NEW, &dummy("d0")).is_ok());
        assert!(ask(&mut n, RTM_NEWRULE, 0, &rule(7, 1003)).is_ok());
        assert!(ask(&mut n, RTM_NEWROUTE, NEW, &unreachable(true, 1 << 120, 8)).is_ok());
        let mut b = vec![0; 16];
        b[4..8].copy_from_slice(&1u32.to_le_bytes());
        assert!(ask(&mut n, RTM_NEWLINK, 0, &b).is_ok());
        let bytes = n.encode();
        assert_eq!(NetState::decode(&bytes, &[eth0()]), Ok(n.clone()));
        // Another configuration's machine, a byte short, a byte more.
        assert!(NetState::decode(&bytes, &[]).is_err());
        assert!(NetState::decode(&bytes[..bytes.len() - 1], &[eth0()]).is_err());
        let mut more = bytes.clone();
        more.push(0);
        assert!(NetState::decode(&more, &[eth0()]).is_err());
        // Two links of one name.
        let mut two = n.clone();
        two.links.get_mut(&3).unwrap().name = "eth0".into();
        assert!(NetState::decode(&two.encode(), &[eth0()]).is_err());
        // A route through a link that is down.
        let mut down = n.clone();
        let through = Route {
            oif: 3,
            ..down.derived(Fam::V4)[0].clone()
        };
        down.routes[0].insert(Fam::V4, through, false);
        down.links.get_mut(&3).unwrap().up = false;
        assert!(NetState::decode(&down.encode(), &[eth0()]).is_err());
    }

    /// Every change needs `CAP_NET_ADMIN`, before anything is read; a dump does not.
    #[test]
    fn a_change_needs_the_capability() {
        let mut n = NetState::new(&[]);
        let user = Asker {
            admin: false,
            uid: 1000,
            port: 7,
        };
        for ty in [
            RTM_NEWLINK,
            RTM_DELLINK,
            RTM_NEWRULE,
            RTM_DELRULE,
            RTM_NEWROUTE,
            99,
        ] {
            let r = n.request(ty, 0, 1, &[], &user, &mut Effects::default());
            assert_eq!(r.err(), Some(Errno::EPERM), "{ty}");
        }
        let r = n.request(
            RTM_GETRULE,
            NLM_F_DUMP,
            1,
            &[2],
            &user,
            &mut Effects::default(),
        );
        assert!(r.is_ok());
        assert!(holds_a_change(&crate::objects::netlink::message(
            RTM_NEWRULE,
            0,
            1,
            0,
            &[]
        )));
        assert!(!holds_a_change(&crate::objects::netlink::message(
            RTM_GETROUTE,
            NLM_F_DUMP,
            1,
            0,
            &[]
        )));
    }
}
