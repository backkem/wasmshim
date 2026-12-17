//! The one place a program is attached: every way of attaching one (`BPF_PROG_ATTACH`,
//! `BPF_LINK_CREATE`, `BPF_RAW_TRACEPOINT_OPEN`, `SO_ATTACH_BPF` on a socket) asks
//! [`admit`], and nothing attaches a program anywhere else.
//!
//! The attach points that exist here are in [`ATTACHABLE`]: a cgroup's hooks of a socket's
//! creation and release, `bind` (before and after), `connect`, a UDP send to an address and a
//! UDP receive's source, `getsockopt` and `setsockopt`, whose programs run, and its per-packet
//! hooks and `sock_ops`, whose programs are attached and never run (no packet passes through this
//! kernel, and no TCP segment is made in it). Any other point is refused: one that does not
//! exist here (a tracepoint by name) is `ENOENT`, as Linux answers for a name it does not know;
//! a hook that exists here (a cgroup's other hooks, a socket's filter) and would run the
//! program is `EOPNOTSUPP`.

use wasmshim_linux_abi::Errno;

use crate::ProgType;

/// Where a program would be attached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Point<'a> {
    /// A raw tracepoint, by name (`BPF_RAW_TRACEPOINT_OPEN`).
    RawTracepoint(&'a [u8]),
    /// A cgroup's hook of this attach type (`BPF_PROG_ATTACH`, `BPF_LINK_CREATE`).
    Cgroup(u32),
    /// A socket's filter (`SO_ATTACH_BPF`), or a reuseport group's (`SO_ATTACH_REUSEPORT_EBPF`).
    Socket {
        /// The reuseport group's, not the socket's own.
        reuseport: bool,
    },
}

/// A kind of attach point that exists here and may take a program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Attachable {
    /// A cgroup's hook of this attach type (`enum bpf_attach_type`).
    Cgroup {
        /// The attach type.
        attach_type: u32,
        /// Whether a program attached there runs: `false` for the hooks of packets and
        /// segments, which have no event here.
        runs: bool,
    },
}

/// `BPF_CGROUP_INET_INGRESS`: a cgroup skb program, of packets received.
pub const INET_INGRESS: u32 = 0;
/// `BPF_CGROUP_INET_EGRESS`: a cgroup skb program, of packets sent.
pub const INET_EGRESS: u32 = 1;
/// `BPF_CGROUP_INET_SOCK_CREATE`: a socket program, at `socket()`.
pub const INET_SOCK_CREATE: u32 = 2;
/// `BPF_CGROUP_SOCK_OPS`: a `sock_ops` program, of TCP's segments and states.
pub const SOCK_OPS: u32 = 3;
/// `BPF_CGROUP_INET4_BIND`: address programs, before `bind()`.
pub const INET4_BIND: u32 = 8;
/// The same, of IPv6.
pub const INET6_BIND: u32 = 9;
/// `BPF_CGROUP_INET4_CONNECT`: address programs, before
/// `connect()`.
pub const INET4_CONNECT: u32 = 10;
/// The same, of IPv6.
pub const INET6_CONNECT: u32 = 11;
/// `BPF_CGROUP_INET4_POST_BIND`: socket programs, after
/// `bind()`.
pub const INET4_POST_BIND: u32 = 12;
/// The same, of IPv6.
pub const INET6_POST_BIND: u32 = 13;
/// `BPF_CGROUP_UDP4_SENDMSG`: address programs, of a UDP send
/// to an address.
pub const UDP4_SENDMSG: u32 = 14;
/// The same, of IPv6.
pub const UDP6_SENDMSG: u32 = 15;
/// `BPF_CGROUP_UDP4_RECVMSG`: address programs, of the source a
/// UDP receive reports.
pub const UDP4_RECVMSG: u32 = 19;
/// The same, of IPv6.
pub const UDP6_RECVMSG: u32 = 20;
/// `BPF_CGROUP_INET_SOCK_RELEASE`: a socket program, at a socket's last close.
pub const INET_SOCK_RELEASE: u32 = 34;
/// `BPF_CGROUP_GETSOCKOPT`: an option program, after `getsockopt`'s own answer.
pub const GETSOCKOPT: u32 = 21;
/// `BPF_CGROUP_SETSOCKOPT`: an option program, before `setsockopt` is carried out.
pub const SETSOCKOPT: u32 = 22;

/// The attach points programs may be attached to here.
pub const ATTACHABLE: &[Attachable] = &[
    Attachable::Cgroup {
        attach_type: INET_INGRESS,
        runs: false,
    },
    Attachable::Cgroup {
        attach_type: INET_EGRESS,
        runs: false,
    },
    Attachable::Cgroup {
        attach_type: INET_SOCK_CREATE,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: SOCK_OPS,
        runs: false,
    },
    Attachable::Cgroup {
        attach_type: INET4_BIND,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: INET6_BIND,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: INET4_CONNECT,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: INET6_CONNECT,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: INET4_POST_BIND,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: INET6_POST_BIND,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: UDP4_SENDMSG,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: UDP6_SENDMSG,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: UDP4_RECVMSG,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: UDP6_RECVMSG,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: GETSOCKOPT,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: SETSOCKOPT,
        runs: true,
    },
    Attachable::Cgroup {
        attach_type: INET_SOCK_RELEASE,
        runs: true,
    },
];

/// Whether a program attached to a cgroup for `attach_type` runs here.
pub fn runs(attach_type: u32) -> bool {
    ATTACHABLE.iter().any(
        |a| matches!(*a, Attachable::Cgroup { attach_type: t, runs: true } if t == attach_type),
    )
}

/// The program type an attach type of a cgroup takes, if this machine loads it (gk: the uapi
/// header's `enum bpf_attach_type` and the types Linux pairs with them).
pub fn cgroup_prog_type(attach_type: u32) -> Option<ProgType> {
    Some(match attach_type {
        0 | 1 => ProgType::CgroupSkb,
        2 | 12 | 13 | 34 => ProgType::CgroupSock,
        3 => ProgType::SockOps,
        8..=11 | 14 | 15 | 19 | 20 | 29..=32 => ProgType::CgroupSockAddr,
        21 | 22 => ProgType::CgroupSockopt,
        _ => return None,
    })
}

/// Whether a program of type `prog` may be attached at `point`: `Ok` for a point of
/// [`ATTACHABLE`] that takes the type; `EINVAL` for a program of the wrong type for the point,
/// `ENOENT` for a point that does not exist here, `EOPNOTSUPP` for a hook that would run the
/// program and is not one of them.
pub fn admit(point: &Point<'_>, prog: Option<ProgType>) -> Result<(), Errno> {
    match *point {
        Point::RawTracepoint(_) => {
            if prog != Some(ProgType::RawTracepoint) {
                return Err(Errno::EINVAL);
            }
            Err(Errno::ENOENT)
        }
        Point::Cgroup(attach_type) => {
            if cgroup_prog_type(attach_type).is_none() || cgroup_prog_type(attach_type) != prog {
                return Err(Errno::EINVAL);
            }
            if ATTACHABLE.iter().any(
                |a| matches!(*a, Attachable::Cgroup { attach_type: t, .. } if t == attach_type),
            ) {
                return Ok(());
            }
            Err(Errno::EOPNOTSUPP)
        }
        Point::Socket { .. } => {
            if prog != Some(ProgType::SocketFilter) {
                return Err(Errno::EINVAL);
            }
            Err(Errno::EOPNOTSUPP)
        }
    }
}
