//! The interface ioctls on a socket (`SIOCGIF*`, `SIOCSIF*`, netdevice(7)): what `ifconfig`,
//! `route` and busybox's `ip` ask about the machine's links and how they change them, from and
//! into the same state rtnetlink answers from ([`crate::netstate`]). Linux answers them for a
//! socket of any family (`sock_ioctl`, `dev_ioctl`).
//!
//! The requests that change a link need `CAP_NET_ADMIN` (`EPERM`, before the link is looked up;
//! seen for the flags) and are made as the `RTM_NEWLINK` of the same change, with its
//! notification: the flags (`SIOCSIFFLAGS`: up or down, the rest taken), the MTU, the queue
//! length, the hardware address and the name. Those of addresses (`SIOCSIFADDR`, the destination,
//! broadcast and netmask) and of routes (`SIOCADDRT`, `SIOCDELRT`), and `SIOCSIFMETRIC` and
//! `SIOCSIFMAP`, are `EPERM`: the addresses are the configuration's. Not modelled: the counters,
//! `SIOCGIFPFLAGS`, `SIOCETHTOOL`, wireless requests, `SIOCGIFSLAVE` and the like (`ENOTTY`, as for
//! an unknown request).

use std::net::{IpAddr, Ipv4Addr};

use wasmshim_linux_abi::Errno;

use crate::kernel::{Kernel, Tid};
use crate::netstate::{Asker, Effects, Link, LinkKind, RTM_NEWLINK};
use crate::objects::netlink::attr;
use crate::uaccess;

use super::SysResult;

/// `struct ifreq` on LP64: `ifr_name[IFNAMSIZ]`, then a 24-byte union.
const IFREQ: usize = 40;
const IFNAMSIZ: usize = 16;

const SIOCGIFNAME: u64 = 0x8910;
const SIOCGIFCONF: u64 = 0x8912;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFDSTADDR: u64 = 0x8917;
const SIOCGIFBRDADDR: u64 = 0x8919;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCGIFMETRIC: u64 = 0x891d;
const SIOCGIFMTU: u64 = 0x8921;
const SIOCSIFMTU: u64 = 0x8922;
const SIOCSIFNAME: u64 = 0x8923;
const SIOCSIFHWADDR: u64 = 0x8924;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCGIFTXQLEN: u64 = 0x8942;
const SIOCSIFTXQLEN: u64 = 0x8943;
const SIOCGIFMAP: u64 = 0x8970;
/// The requests that change a route or an address, or a link's metric or map: `SIOCADDRT`,
/// `SIOCDELRT`, and `SIOCSIF` address, destination, broadcast, netmask, metric and map.
const REFUSED: [u64; 8] = [
    0x890b, 0x890c, 0x8916, 0x8918, 0x891a, 0x891c, 0x891e, 0x8971,
];
/// The link attributes of `RTM_NEWLINK` a change by ioctl sets.
const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_TXQLEN: u16 = 13;

const AF_INET: u16 = 2;
const IFF_UP: u32 = 0x1;
/// Is `req` one of the interface requests (`SIOCxIF*`, 0x8910 to 0x89ff)?
pub(super) fn is_interface_request(req: u64) -> bool {
    (0x890b..=0x89ff).contains(&req)
}

/// A `struct sockaddr_in` for `a`, in the union's 16 bytes.
fn sockaddr_in(a: Ipv4Addr) -> [u8; 16] {
    let mut s = [0u8; 16];
    s[..2].copy_from_slice(&AF_INET.to_le_bytes());
    s[4..8].copy_from_slice(&a.octets());
    s
}

/// The first IPv4 address of link `l` and its prefix length.
fn ipv4(l: &Link) -> Option<(Ipv4Addr, u8)> {
    l.addrs.iter().find_map(|&(a, len)| match a {
        IpAddr::V4(v4) => Some((v4, len)),
        IpAddr::V6(_) => None,
    })
}

fn mask(len: u8) -> Ipv4Addr {
    u32::MAX
        .checked_shl(32 - u32::from(len.min(32)))
        .unwrap_or(0)
        .into()
}

/// The link `ifr` names, with its index (`ENODEV` for none).
fn named<'a>(links: &'a [(u32, Link)], ifr: &[u8; IFREQ]) -> Result<&'a (u32, Link), Errno> {
    let name = &ifr[..IFNAMSIZ];
    let end = name.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
    links
        .iter()
        .find(|(_, l)| l.name.as_bytes() == &name[..end])
        .ok_or(Errno::ENODEV)
}

impl Kernel {
    /// `ioctl(socket, SIOC*IF*, arg)`.
    pub(super) fn interface_ioctl(&mut self, tid: Tid, req: u64, arg: u64) -> SysResult {
        let links: Vec<(u32, Link)> = self
            .netstate
            .links
            .iter()
            .map(|(i, l)| (*i, l.clone()))
            .collect();
        if req == SIOCGIFCONF {
            return self.ifconf(tid, &links, arg);
        }
        let mut ifr: [u8; IFREQ] =
            uaccess::read_array(self.mm(tid).borrow_mut().mem.as_mut(), arg)?;
        if matches!(
            req,
            SIOCSIFFLAGS | SIOCSIFMTU | SIOCSIFNAME | SIOCSIFHWADDR | SIOCSIFTXQLEN
        ) {
            return self.interface_change(tid, req, &links, &ifr);
        }
        let union = IFNAMSIZ..IFREQ;
        match req {
            SIOCGIFNAME => {
                let index = i32::from_le_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
                let (_, l) = links
                    .iter()
                    .find(|(i, _)| i64::from(*i) == i64::from(index))
                    .ok_or(Errno::ENODEV)?;
                ifr[..IFNAMSIZ].fill(0);
                let name = &l.name.as_bytes()[..l.name.len().min(IFNAMSIZ - 1)];
                ifr[..name.len()].copy_from_slice(name);
            }
            SIOCGIFINDEX => {
                let (index, _) = named(&links, &ifr)?;
                let index = *index;
                ifr[union].fill(0);
                ifr[16..20].copy_from_slice(&index.to_le_bytes());
            }
            SIOCGIFFLAGS => {
                // `ifr_flags` is a `short`, so `IFF_LOWER_UP` does not fit (as on Linux).
                let flags = named(&links, &ifr)?.1.flags() as u16;
                ifr[union].fill(0);
                ifr[16..18].copy_from_slice(&flags.to_le_bytes());
            }
            SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK => {
                let (_, l) = named(&links, &ifr)?;
                let lo = l.kind == LinkKind::Loopback;
                let (addr, len) = ipv4(l).ok_or(Errno::EADDRNOTAVAIL)?;
                let value = match req {
                    SIOCGIFNETMASK => mask(len),
                    // The loopback has no broadcast address; a /31 or /32 none either.
                    SIOCGIFBRDADDR if lo || len >= 31 => Ipv4Addr::UNSPECIFIED,
                    SIOCGIFBRDADDR => (u32::from(addr) | !u32::from(mask(len))).into(),
                    _ => addr,
                };
                ifr[union].fill(0);
                ifr[16..32].copy_from_slice(&sockaddr_in(value));
            }
            SIOCGIFMETRIC | SIOCGIFMTU | SIOCGIFTXQLEN => {
                let (_, l) = named(&links, &ifr)?;
                let value = match req {
                    SIOCGIFMTU => l.mtu,
                    SIOCGIFTXQLEN => l.txqlen,
                    _ => 0,
                };
                ifr[union].fill(0);
                ifr[16..20].copy_from_slice(&value.to_le_bytes());
            }
            SIOCGIFHWADDR => {
                let (_, l) = named(&links, &ifr)?;
                let (ty, mac) = (l.ty(), l.mac);
                ifr[union].fill(0);
                ifr[16..18].copy_from_slice(&ty.to_le_bytes());
                ifr[18..24].copy_from_slice(&mac);
            }
            SIOCGIFMAP => {
                named(&links, &ifr)?;
                ifr[union].fill(0);
            }
            r if REFUSED.contains(&r) => return Err(Errno::EPERM),
            _ => return Err(Errno::ENOTTY),
        }
        uaccess::write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), arg, &ifr)?;
        Ok(0)
    }

    /// A `SIOCSIF*` request that changes a link: `CAP_NET_ADMIN` first (`EPERM`), then the link
    /// by name (`ENODEV`), then the change as its `RTM_NEWLINK` ([`crate::netstate`]), announced.
    /// A hardware address of another family than the link's is `EINVAL` (`dev_ifsioc`; gk).
    fn interface_change(
        &mut self,
        tid: Tid,
        req: u64,
        links: &[(u32, Link)],
        ifr: &[u8; IFREQ],
    ) -> SysResult {
        if !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_NET_ADMIN) {
            return Err(Errno::EPERM);
        }
        let (index, l) = named(links, ifr)?;
        let int = i32::from_le_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]) as u32;
        let (mut flags, mut change) = (0u32, 0u32);
        let mut attrs = Vec::new();
        match req {
            SIOCSIFFLAGS => {
                flags = u32::from(u16::from_le_bytes([ifr[16], ifr[17]]));
                change = IFF_UP;
            }
            SIOCSIFMTU => attr(&mut attrs, IFLA_MTU, &int.to_le_bytes()),
            SIOCSIFTXQLEN => {
                // A negative length is `EINVAL` (`dev_ifsioc`; gk).
                if (int as i32) < 0 {
                    return Err(Errno::EINVAL);
                }
                attr(&mut attrs, IFLA_TXQLEN, &int.to_le_bytes());
            }
            SIOCSIFHWADDR => {
                if u16::from_le_bytes([ifr[16], ifr[17]]) != l.ty() {
                    return Err(Errno::EINVAL);
                }
                attr(&mut attrs, IFLA_ADDRESS, &ifr[18..24]);
            }
            _ => {
                let name = &ifr[16..32];
                let end = name.iter().position(|&b| b == 0).unwrap_or(16);
                let mut v = name[..end].to_vec();
                v.push(0);
                attr(&mut attrs, IFLA_IFNAME, &v);
            }
        }
        let mut body = vec![0u8, 0, 0, 0];
        body.extend_from_slice(&index.to_le_bytes());
        body.extend_from_slice(&flags.to_le_bytes());
        body.extend_from_slice(&change.to_le_bytes());
        body.extend_from_slice(&attrs);
        let who = Asker {
            admin: true,
            uid: 0,
            port: 0,
        };
        let mut fx = Effects::default();
        let done = self
            .netstate
            .request(RTM_NEWLINK, 0, 0, &body, &who, &mut fx);
        self.net_effects(fx);
        done.map(|_| 0)
    }

    /// `SIOCGIFCONF`: one `struct ifreq` per IPv4 address (`inet_gifconf`), as many as fit in
    /// `ifc_len`; with `ifc_buf` null, only the length all of them need.
    fn ifconf(&mut self, tid: Tid, links: &[(u32, Link)], arg: u64) -> SysResult {
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let mem = mm.mem.as_mut();
        // struct ifconf { int ifc_len; (padding) union { char *ifc_buf; ... } }
        let head: [u8; 16] = uaccess::read_array(mem, arg)?;
        let len = i32::from_le_bytes([head[0], head[1], head[2], head[3]]);
        let buf = u64::from_le_bytes([
            head[8], head[9], head[10], head[11], head[12], head[13], head[14], head[15],
        ]);
        let mut entries = Vec::new();
        for (_, f) in links {
            for &(a, _) in &f.addrs {
                if let IpAddr::V4(v4) = a {
                    let mut ifr = [0u8; IFREQ];
                    let name = &f.name.as_bytes()[..f.name.len().min(IFNAMSIZ - 1)];
                    ifr[..name.len()].copy_from_slice(name);
                    ifr[16..32].copy_from_slice(&sockaddr_in(v4));
                    entries.push(ifr);
                }
            }
        }
        let written = if buf == 0 {
            entries.len() * IFREQ
        } else {
            let room = usize::try_from(len.max(0)).unwrap_or(0) / IFREQ;
            let n = room.min(entries.len());
            let bytes: Vec<u8> = entries[..n].iter().flatten().copied().collect();
            uaccess::write_bytes(mem, buf, &bytes)?;
            n * IFREQ
        };
        let written = i32::try_from(written).map_err(|_| Errno::EINVAL)?;
        uaccess::write_bytes(mem, arg, &written.to_le_bytes())?;
        Ok(0)
    }
}
