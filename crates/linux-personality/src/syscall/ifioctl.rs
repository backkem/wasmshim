//! The interface ioctls on a socket (`SIOCGIF*`, netdevice(7)): what `ifconfig`, `route` and
//! busybox's `ip` ask about the node's interfaces (`lo` and `Config::interfaces`, as netlink
//! reports them). Linux answers them for a socket of any family (`sock_ioctl`, `dev_ioctl`).
//!
//! Every `SIOCS*` request is `EPERM`: the node's interfaces are its provider's, and nothing in the
//! guest changes them (Linux would let root). Not modelled: the counters, `SIOCGIFPFLAGS`,
//! `SIOCETHTOOL`, wireless requests, `SIOCGIFSLAVE` and the like (`ENOTTY`, as for an unknown
//! request).

use std::net::{IpAddr, Ipv4Addr};

use wasmshim_linux_abi::Errno;

use crate::kernel::{Kernel, Tid};
use crate::objects::netlink::{self, NetInterface};
use crate::uaccess;

use super::SysResult;

/// `struct ifreq` on LP64: `ifr_name[IFNAMSIZ]`, then a 24-byte union.
const IFREQ: usize = 40;
const IFNAMSIZ: usize = 16;

const SIOCGIFNAME: u64 = 0x8910;
const SIOCGIFCONF: u64 = 0x8912;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFDSTADDR: u64 = 0x8917;
const SIOCGIFBRDADDR: u64 = 0x8919;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCGIFMETRIC: u64 = 0x891d;
const SIOCGIFMTU: u64 = 0x8921;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCGIFTXQLEN: u64 = 0x8942;
const SIOCGIFMAP: u64 = 0x8970;
/// The requests that change a route or an interface: `SIOCADDRT`, `SIOCDELRT`, and `SIOCSIF`
/// flags, address, destination, broadcast, netmask, metric, MTU, name, hardware address,
/// transmit queue length and map.
const SETTERS: [u64; 13] = [
    0x890b, 0x890c, 0x8914, 0x8916, 0x8918, 0x891a, 0x891c, 0x891e, 0x8922, 0x8923, 0x8924, 0x8943,
    0x8971,
];

const AF_INET: u16 = 2;
const ARPHRD_ETHER: u16 = 1;
const ARPHRD_LOOPBACK: u16 = 772;
/// `IFF_UP | IFF_LOOPBACK | IFF_RUNNING` and `IFF_UP | IFF_BROADCAST | IFF_RUNNING |
/// IFF_MULTICAST`: `ifr_flags` is a `short`, so `IFF_LOWER_UP` does not fit (as on Linux).
const LO_FLAGS: u16 = 0x1 | 0x8 | 0x40;
const ETH_FLAGS: u16 = 0x1 | 0x2 | 0x40 | 0x1000;
/// The transmit queue length every interface reports (`IFLA_TXQLEN` says the same).
const TXQLEN: u32 = 1000;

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

/// The first IPv4 address of `f` and its prefix length.
fn ipv4(f: &NetInterface) -> Option<(Ipv4Addr, u8)> {
    f.addrs.iter().find_map(|&(a, len)| match a {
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

impl Kernel {
    /// `ioctl(socket, SIOC*IF*, arg)`.
    pub(super) fn interface_ioctl(&mut self, tid: Tid, req: u64, arg: u64) -> SysResult {
        let ifaces = netlink::all(&self.cfg.interfaces);
        if req == SIOCGIFCONF {
            return self.ifconf(tid, &ifaces, arg);
        }
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        let mem = mm.mem.as_mut();
        let mut ifr: [u8; IFREQ] = uaccess::read_array(mem, arg)?;
        let named = |ifr: &[u8; IFREQ]| {
            let name = &ifr[..IFNAMSIZ];
            let end = name.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
            ifaces
                .iter()
                .find(|(_, f, _)| f.name.as_bytes() == &name[..end])
                .cloned()
                .ok_or(Errno::ENODEV)
        };
        let union = IFNAMSIZ..IFREQ;
        match req {
            SIOCGIFNAME => {
                let index = i32::from_le_bytes([ifr[16], ifr[17], ifr[18], ifr[19]]);
                let (_, f, _) = ifaces
                    .iter()
                    .find(|(i, ..)| i64::from(*i) == i64::from(index))
                    .ok_or(Errno::ENODEV)?;
                ifr[..IFNAMSIZ].fill(0);
                let name = &f.name.as_bytes()[..f.name.len().min(IFNAMSIZ - 1)];
                ifr[..name.len()].copy_from_slice(name);
            }
            SIOCGIFINDEX => {
                let (index, ..) = named(&ifr)?;
                ifr[union].fill(0);
                ifr[16..20].copy_from_slice(&index.to_le_bytes());
            }
            SIOCGIFFLAGS => {
                let (_, _, lo) = named(&ifr)?;
                ifr[union].fill(0);
                let flags = if lo { LO_FLAGS } else { ETH_FLAGS };
                ifr[16..18].copy_from_slice(&flags.to_le_bytes());
            }
            SIOCGIFADDR | SIOCGIFDSTADDR | SIOCGIFBRDADDR | SIOCGIFNETMASK => {
                let (_, f, lo) = named(&ifr)?;
                let (addr, len) = ipv4(&f).ok_or(Errno::EADDRNOTAVAIL)?;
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
                let (_, f, _) = named(&ifr)?;
                let value = match req {
                    SIOCGIFMTU => f.mtu,
                    SIOCGIFTXQLEN => TXQLEN,
                    _ => 0,
                };
                ifr[union].fill(0);
                ifr[16..20].copy_from_slice(&value.to_le_bytes());
            }
            SIOCGIFHWADDR => {
                let (_, f, lo) = named(&ifr)?;
                ifr[union].fill(0);
                let family = if lo { ARPHRD_LOOPBACK } else { ARPHRD_ETHER };
                ifr[16..18].copy_from_slice(&family.to_le_bytes());
                ifr[18..24].copy_from_slice(&f.mac);
            }
            SIOCGIFMAP => {
                named(&ifr)?;
                ifr[union].fill(0);
            }
            // Every SIOCS* request: changing an interface.
            r if SETTERS.contains(&r) => return Err(Errno::EPERM),
            _ => return Err(Errno::ENOTTY),
        }
        uaccess::write_bytes(mem, arg, &ifr)?;
        Ok(0)
    }

    /// `SIOCGIFCONF`: one `struct ifreq` per IPv4 address (`inet_gifconf`), as many as fit in
    /// `ifc_len`; with `ifc_buf` null, only the length all of them need.
    fn ifconf(&mut self, tid: Tid, ifaces: &[(u32, NetInterface, bool)], arg: u64) -> SysResult {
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
        for (_, f, _) in ifaces {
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
