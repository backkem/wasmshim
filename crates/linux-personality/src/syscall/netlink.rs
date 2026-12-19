//! `AF_NETLINK` sockets (route, uevent, XFRM and netfilter): the syscall side of
//! [`crate::objects::netlink`]. The socket calls of `net.rs` hand a netlink descriptor here
//! first.

use std::cell::RefCell;
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::open;

use super::SysResult;
use crate::fd::{FileKind, open_file};
use crate::kernel::{Kernel, Tid};
use crate::objects::netlink::{NETLINK_KOBJECT_UEVENT, NETLINK_ROUTE, NETLINK_XFRM, Netlink};
use crate::uaccess::read_bytes;

pub(super) const AF_NETLINK: u16 = 16;
const SOCK_TYPE_MASK: u64 = 0xf;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOL_SOCKET: u64 = 1;
const SO_TYPE: u64 = 3;
const SO_ERROR: u64 = 4;
const SO_SNDBUF: u64 = 7;
const SO_RCVBUF: u64 = 8;
const SO_PASSCRED: u64 = 16;
const SO_PROTOCOL: u64 = 38;
const SO_DOMAIN: u64 = 39;
/// The send buffer's size reported (Linux's default).
const BUF: u32 = 212_992;

pub(super) type NetlinkRef = Rc<RefCell<Netlink>>;

/// `struct sockaddr_nl` of port `pid` with multicast `groups`.
pub(super) fn sockaddr_nl(pid: u32, groups: u32) -> Vec<u8> {
    let mut a = AF_NETLINK.to_le_bytes().to_vec();
    a.extend_from_slice(&[0, 0]);
    a.extend_from_slice(&pid.to_le_bytes());
    a.extend_from_slice(&groups.to_le_bytes());
    a
}

impl Kernel {
    /// `socket(AF_NETLINK, type, proto)`.
    pub(super) fn netlink_socket(&mut self, tid: Tid, ty: u64, proto: u64) -> SysResult {
        if !matches!(ty & SOCK_TYPE_MASK, SOCK_DGRAM | SOCK_RAW) {
            return Err(Errno::ESOCKTNOSUPPORT);
        }
        #[cfg(feature = "netfilter")]
        let netfilter = proto == crate::nflog::NETLINK_NETFILTER;
        #[cfg(not(feature = "netfilter"))]
        let netfilter = false;
        if ![NETLINK_ROUTE, NETLINK_KOBJECT_UEVENT, NETLINK_XFRM].contains(&proto) && !netfilter {
            return Err(Errno::EPROTONOSUPPORT);
        }
        let s = Rc::new(RefCell::new(Netlink {
            id: self.new_object_id(),
            protocol: proto,
            ..Netlink::default()
        }));
        let file = open_file(
            FileKind::Netlink(s),
            open::O_RDWR | (ty & open::O_NONBLOCK),
            b"socket:",
        );
        Ok(self
            .fds(tid)
            .borrow_mut()
            .insert(file, ty & open::O_CLOEXEC != 0, 0)? as u64)
    }

    /// The netlink socket behind `fd`, if it is one (and whether it is non-blocking).
    pub(super) fn netlink_of(
        &self,
        tid: Tid,
        fd: u64,
    ) -> Result<Option<(NetlinkRef, bool)>, Errno> {
        let file = self.file(tid, fd)?;
        let f = file.borrow();
        Ok(match &f.kind {
            FileKind::Netlink(n) => Some((n.clone(), f.flags & open::O_NONBLOCK != 0)),
            _ => None,
        })
    }

    /// The port a socket that was never bound gets on first use: the process id.
    fn netlink_autobind(&self, tid: Tid, n: &NetlinkRef) {
        let mut s = n.borrow_mut();
        if s.port == 0 {
            s.port = self.pid_of(tid);
        }
    }

    /// `bind`: `nl_pid` 0 means "the process id".
    pub(super) fn netlink_bind(&self, tid: Tid, n: &NetlinkRef, addr: u64, len: u64) -> SysResult {
        if len < 12 {
            return Err(Errno::EINVAL);
        }
        let raw = read_bytes(self.mm(tid).borrow_mut().mem.as_mut(), addr, 12)?;
        if u16::from_le_bytes([raw[0], raw[1]]) != AF_NETLINK {
            return Err(Errno::EINVAL);
        }
        let pid = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]);
        let groups = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        {
            let mut s = n.borrow_mut();
            // The uevent protocol has one group: the rest of the mask is dropped (`netlink_bind`
            // keeps the groups the protocol has; from knowledge, unchecked).
            let groups = if s.protocol == NETLINK_KOBJECT_UEVENT {
                groups & 1
            } else {
                groups
            };
            s.port = pid;
            s.groups = groups;
        }
        self.netlink_autobind(tid, n);
        Ok(0)
    }

    /// `getsockname` (this socket) or `getpeername` (the kernel, port 0).
    pub(super) fn netlink_name(
        &self,
        tid: Tid,
        n: &NetlinkRef,
        addr: u64,
        addrlen: u64,
        peer: bool,
    ) -> SysResult {
        self.netlink_autobind(tid, n);
        let s = n.borrow();
        let bytes = if peer {
            sockaddr_nl(0, 0)
        } else {
            sockaddr_nl(s.port, s.groups)
        };
        drop(s);
        self.put_sockaddr(tid, addr, addrlen, &bytes)?;
        Ok(0)
    }

    /// A request to the kernel (`sendto`, `sendmsg`, `write`); every byte is consumed.
    pub(crate) fn netlink_send(
        &mut self,
        tid: Tid,
        n: &NetlinkRef,
        data: &[u8],
    ) -> Result<usize, Errno> {
        self.netlink_autobind(tid, n);
        let mut fx = crate::netstate::Effects::default();
        let id = {
            // A route socket asks for `CAP_NET_ADMIN` only when the write holds a change, so a
            // dump by a program without it is not audited as refused (Linux checks each change).
            let protocol = n.borrow().protocol;
            let asks = match protocol {
                NETLINK_KOBJECT_UEVENT => false,
                NETLINK_ROUTE => crate::netstate::holds_a_change(data),
                _ => true,
            };
            let admin =
                asks && self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_NET_ADMIN);
            let mut s = n.borrow_mut();
            match s.protocol {
                NETLINK_KOBJECT_UEVENT => return Ok(data.len()),
                NETLINK_XFRM => s.xfrm_request(data, admin)?,
                #[cfg(feature = "netfilter")]
                crate::nflog::NETLINK_NETFILTER => {
                    s.netfilter_request(data, admin, &mut self.nflog)?
                }
                _ => {
                    let who = crate::netstate::Asker {
                        admin,
                        uid: self.creds(tid).ruid,
                        port: s.port,
                    };
                    s.request(data, &mut self.netstate, &who, &mut fx)?
                }
            }
            s.id
        };
        self.object_changed(id);
        self.net_effects(fx);
        Ok(data.len())
    }

    /// The next answer (one datagram), cut to `buf`: (bytes, the datagram's whole length).
    pub(crate) fn netlink_recv(
        &mut self,
        n: &NetlinkRef,
        buf: &mut [u8],
        peek: bool,
        nonblock: bool,
    ) -> Result<(usize, usize), Errno> {
        let mut s = n.borrow_mut();
        let Some(d) = (if peek {
            s.queue.front().cloned()
        } else {
            s.queue.pop_front()
        }) else {
            // A message dropped for want of room is said once, after those still queued.
            if s.overrun {
                s.overrun = false;
                return Err(Errno::ENOBUFS);
            }
            let id = s.id;
            drop(s);
            return Err(if nonblock {
                Errno::EAGAIN
            } else {
                self.wait_sock(id, None)
            });
        };
        let len = d.len().min(buf.len());
        buf[..len].copy_from_slice(&d[..len]);
        Ok((len, d.len()))
    }

    /// `getsockopt` on a netlink socket: the `SOL_SOCKET` basics.
    pub(super) fn netlink_getsockopt(
        &self,
        tid: Tid,
        n: &NetlinkRef,
        level: u64,
        name: u64,
        val: u64,
        lenp: u64,
    ) -> SysResult {
        if level != SOL_SOCKET {
            return Err(Errno::ENOPROTOOPT);
        }
        let v = match name {
            SO_TYPE => SOCK_RAW as u32,
            SO_ERROR => 0,
            SO_SNDBUF => BUF,
            SO_RCVBUF => n
                .borrow()
                .rcvbuf
                .unwrap_or(crate::objects::netlink::RCVBUF_DEFAULT),
            SO_PASSCRED => u32::from(n.borrow().passcred),
            SO_PROTOCOL => n.borrow().protocol as u32,
            SO_DOMAIN => u32::from(AF_NETLINK),
            _ => return Err(Errno::ENOPROTOOPT),
        };
        self.put_sockopt(tid, level, val, lenp, &v.to_le_bytes())?;
        Ok(0)
    }
}

impl Kernel {
    /// `setsockopt` at `SOL_SOCKET` on a netlink socket: the receive buffer (`SO_RCVBUF`, twice
    /// the value asked, from 2304 to twice `rmem_max`; `SO_RCVBUFFORCE` with `CAP_NET_ADMIN`
    /// and no upper bound) and `SO_PASSCRED` are kept; the rest is taken and changes nothing.
    /// The bounds are socket(7)'s, with Linux's defaults for `rmem_max`.
    pub(super) fn netlink_setsockopt(
        &mut self,
        tid: Tid,
        n: &NetlinkRef,
        opt: u64,
        value: i32,
    ) -> Result<(), Errno> {
        const SO_RCVBUFFORCE: u64 = 33;
        const RMEM_MAX: u64 = 212_992;
        const MIN_RCVBUF: u64 = 2304;
        let twice =
            |v: i32, max: u64| (u64::from(v.max(0) as u32) * 2).clamp(MIN_RCVBUF, max) as u32;
        match opt {
            SO_RCVBUF => n.borrow_mut().rcvbuf = Some(twice(value, RMEM_MAX * 2)),
            SO_RCVBUFFORCE => {
                if !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_NET_ADMIN) {
                    return Err(Errno::EPERM);
                }
                n.borrow_mut().rcvbuf = Some(twice(value, u64::from(i32::MAX as u32)));
            }
            SO_PASSCRED => n.borrow_mut().passcred = value != 0,
            _ => {}
        }
        Ok(())
    }

    /// `setsockopt` at `SOL_NETLINK`: `NETLINK_ADD_MEMBERSHIP` and `NETLINK_DROP_MEMBERSHIP` of
    /// a route socket join and leave group `group` (1 to 32 kept; up to `RTNLGRP_MAX`, 36,
    /// taken and not kept, gk; 0 or past it `EINVAL`), the multicast routing groups 30 and 31
    /// only with `CAP_NET_ADMIN` (`EPERM`; seen); a uevent socket's group 1 likewise, its others
    /// to 32 taken. Every other option, and every other protocol's, is taken and changes nothing.
    pub(super) fn netlink_membership(
        &mut self,
        tid: Tid,
        n: &NetlinkRef,
        opt: u64,
        group: u32,
    ) -> Result<(), Errno> {
        const NETLINK_ADD_MEMBERSHIP: u64 = 1;
        const NETLINK_DROP_MEMBERSHIP: u64 = 2;
        if opt != NETLINK_ADD_MEMBERSHIP && opt != NETLINK_DROP_MEMBERSHIP {
            return Ok(());
        }
        let protocol = n.borrow().protocol;
        let most = match protocol {
            NETLINK_ROUTE => 36,
            NETLINK_KOBJECT_UEVENT => 32,
            _ => return Ok(()),
        };
        if group == 0 || group > most {
            return Err(Errno::EINVAL);
        }
        if protocol == NETLINK_ROUTE
            && opt == NETLINK_ADD_MEMBERSHIP
            && (group == 30 || group == 31)
            && !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_NET_ADMIN)
        {
            return Err(Errno::EPERM);
        }
        let kept = if protocol == NETLINK_KOBJECT_UEVENT {
            1
        } else {
            32
        };
        if group <= kept {
            let bit = 1u32 << (group - 1);
            let mut s = n.borrow_mut();
            if opt == NETLINK_ADD_MEMBERSHIP {
                s.groups |= bit;
            } else {
                s.groups &= !bit;
            }
        }
        Ok(())
    }

    /// Delivers what a change of the network state sends: each notification to every route
    /// socket that joined its group, and each uevent of a link.
    pub(crate) fn net_effects(&mut self, fx: crate::netstate::Effects) {
        if fx.notices.is_empty() && fx.uevents.is_empty() {
            return;
        }
        let mut ids = Vec::new();
        if !fx.notices.is_empty() {
            let mut seen = std::collections::BTreeSet::new();
            for table in self.all_tables() {
                for (_, slot) in table.borrow().iter() {
                    let file = slot.file.borrow();
                    let FileKind::Netlink(n) = &file.kind else {
                        continue;
                    };
                    let mut s = n.borrow_mut();
                    if s.protocol != NETLINK_ROUTE || s.groups == 0 || !seen.insert(s.id) {
                        continue;
                    }
                    let mut got = false;
                    for (group, m) in &fx.notices {
                        if s.groups & (1 << (group - 1)) != 0 {
                            s.multicast(m);
                            got = true;
                        }
                    }
                    if got {
                        ids.push(s.id);
                    }
                }
            }
        }
        for id in ids {
            self.object_changed(id);
        }
        for (path, env, action) in fx.uevents {
            self.uevent_send_of(&path, "net", &env, action, None);
        }
    }

    /// Where what a netlink socket receives comes from: the kernel (port 0), to the uevent
    /// group when the socket is a uevent socket.
    pub(super) fn netlink_source(n: &NetlinkRef) -> Vec<u8> {
        let groups = u32::from(n.borrow().protocol == NETLINK_KOBJECT_UEVENT);
        sockaddr_nl(0, groups)
    }
}
