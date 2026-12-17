//! The one place a program is attached: every way of attaching one (`BPF_PROG_ATTACH`,
//! `BPF_LINK_CREATE`, `BPF_RAW_TRACEPOINT_OPEN`, `SO_ATTACH_BPF` on a socket) asks
//! [`admit`], and nothing attaches a program anywhere else.
//!
//! The list of attach points that exist here, [`ATTACHABLE`], is empty: no program is ever
//! attached, so none is ever run. A program is translated at load into the form this machine
//! would execute, but that form is not machine code and nothing runs it yet. So every attach is
//! refused: a point that does not exist here (a tracepoint by name) is `ENOENT`, as Linux
//! answers for a name it does not know; a hook that exists here (a cgroup's, a socket's) and
//! would run the program is `EOPNOTSUPP`.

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
pub enum Attachable {}

/// The attach points programs may be attached to here: none.
pub const ATTACHABLE: &[Attachable] = &[];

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

/// Whether a program of type `prog` may be attached at `point`. Never `Ok` while
/// [`ATTACHABLE`] is empty: `EINVAL` for a program of the wrong type for the point, `ENOENT`
/// for a point that does not exist here, `EOPNOTSUPP` for a hook that would run the program.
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
