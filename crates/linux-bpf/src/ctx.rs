//! The contexts a cgroup program runs on, as the uapi `linux/bpf.h` lays them out:
//! `struct bpf_sock` for a socket program, `struct bpf_sock_addr` for an address program and
//! `struct bpf_sockopt` for an option program. Each field a program may read or write is in a
//! table here, by offset; an access anywhere else, or of a width the field does not take, is
//! a fault. What may be written depends on where the program is attached (its expected attach
//! type), as Linux's checks decide at load (gk where the uapi comments are silent).

use alloc::vec::Vec;

use crate::vm::{Region, Val};

/// A socket as a program sees it (`struct bpf_sock`). Addresses are in network order, as
/// their bytes; ports as numbers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sock {
    /// What `bpf_get_socket_cookie` answers and what keeps its storage: unique while the
    /// socket lives, never 0.
    pub cookie: u64,
    /// `bound_dev_if`.
    pub bound_dev_if: u32,
    /// `family` (`AF_INET`, `AF_INET6`, ...).
    pub family: u32,
    /// `type` (`SOCK_STREAM`, ...).
    pub ty: u32,
    /// `protocol`.
    pub protocol: u32,
    /// `mark`.
    pub mark: u32,
    /// `priority`.
    pub priority: u32,
    /// The local IPv4 address.
    pub src_ip4: [u8; 4],
    /// The local IPv6 address.
    pub src_ip6: [u8; 16],
    /// The local port.
    pub src_port: u16,
    /// The remote port.
    pub dst_port: u16,
    /// The remote IPv4 address.
    pub dst_ip4: [u8; 4],
    /// The remote IPv6 address.
    pub dst_ip6: [u8; 16],
    /// TCP's state as Linux numbers it (`BPF_TCP_*`), 0 for none.
    pub state: u32,
    /// `rx_queue_mapping`: -1, as for a socket that received nothing on a device queue.
    pub rx_queue_mapping: i32,
}

/// An address a call is about to use, and the socket (`struct bpf_sock_addr`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SockAddr {
    /// The address's family as the caller gave it.
    pub user_family: u32,
    /// Its IPv4 address.
    pub user_ip4: [u8; 4],
    /// Its IPv6 address.
    pub user_ip6: [u8; 16],
    /// Its port.
    pub user_port: u16,
    /// A UDP send's source address (IPv4), which a send program may set.
    pub msg_src_ip4: [u8; 4],
    /// A UDP send's source address (IPv6).
    pub msg_src_ip6: [u8; 16],
    /// The socket.
    pub sock: Sock,
}

/// A socket option on its way (`struct bpf_sockopt`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sockopt {
    /// The socket.
    pub sock: Sock,
    /// `level`.
    pub level: i32,
    /// `optname`.
    pub optname: i32,
    /// `optlen`: what the program reports (or reads) as the option's length.
    pub optlen: i32,
    /// `retval` (`getsockopt` only): the kernel's own answer, 0 or a negative errno.
    pub retval: i32,
    /// The bytes between `optval` and `optval_end`: at most a page of the caller's buffer.
    pub optval: Vec<u8>,
}

/// What a program runs on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Context {
    /// A socket program's (`BPF_PROG_TYPE_CGROUP_SOCK`).
    Sock(Sock),
    /// An address program's (`BPF_PROG_TYPE_CGROUP_SOCK_ADDR`).
    SockAddr(SockAddr),
    /// An option program's (`BPF_PROG_TYPE_CGROUP_SOCKOPT`).
    Sockopt(Sockopt),
}

impl Context {
    /// Its size, as the uapi structure's.
    pub(crate) fn size(&self) -> u64 {
        match self {
            Self::Sock(_) => SOCK_SIZE,
            Self::SockAddr(_) => 72,
            Self::Sockopt(_) => 40,
        }
    }

    /// The socket it is about.
    pub(crate) fn sock(&self) -> &Sock {
        match self {
            Self::Sock(s) => s,
            Self::SockAddr(a) => &a.sock,
            Self::Sockopt(o) => &o.sock,
        }
    }
}

/// `struct bpf_sock`'s size.
pub(crate) const SOCK_SIZE: u64 = 80;

// Attach types (`enum bpf_attach_type`) whose fields differ.
const SOCK_CREATE: u32 = 2;
const BIND4: u32 = 8;
const BIND6: u32 = 9;
const CONNECT4: u32 = 10;
const CONNECT6: u32 = 11;
const SENDMSG4: u32 = 14;
const SENDMSG6: u32 = 15;
const RECVMSG4: u32 = 19;
const RECVMSG6: u32 = 20;
const GETSOCKOPT: u32 = 21;
const SETSOCKOPT: u32 = 22;

/// A socket's fields as its 80 bytes: twenty 32-bit words.
fn sock_bytes(s: &Sock) -> [u8; 80] {
    let mut b = [0u8; 80];
    let mut put = |at: usize, v: &[u8]| {
        if let Some(d) = b.get_mut(at..at + v.len()) {
            d.copy_from_slice(v);
        }
    };
    put(0, &s.bound_dev_if.to_le_bytes());
    put(4, &s.family.to_le_bytes());
    put(8, &s.ty.to_le_bytes());
    put(12, &s.protocol.to_le_bytes());
    put(16, &s.mark.to_le_bytes());
    put(20, &s.priority.to_le_bytes());
    put(24, &s.src_ip4);
    put(28, &s.src_ip6);
    // `src_port` in host order, `dst_port` in network order in the word's first two bytes.
    put(44, &u32::from(s.src_port).to_le_bytes());
    put(48, &s.dst_port.to_be_bytes());
    put(52, &s.dst_ip4);
    put(56, &s.dst_ip6);
    put(72, &s.state.to_le_bytes());
    put(76, &s.rx_queue_mapping.to_le_bytes());
    b
}

/// A load of `size` bytes at `off` of 32-bit words: within one word, aligned to its size (a
/// narrow load of a field is taken, as Linux takes one).
fn word_load(bytes: &[u8], off: u64, size: u64) -> Result<Val, &'static str> {
    if size > 4 || !off.is_multiple_of(size) || off / 4 != (off + size - 1) / 4 {
        return Err("a context field read at a width it does not take");
    }
    let at = usize::try_from(off).map_err(|_| "a context read out of bounds")?;
    let mut v = [0u8; 8];
    let src = bytes
        .get(at..at + size as usize)
        .ok_or("a context read out of bounds")?;
    v[..src.len()].copy_from_slice(src);
    Ok(Val::Num(u64::from_le_bytes(v)))
}

/// A load from a socket's fields.
pub(crate) fn sock_load(s: &Sock, off: u64, size: u64) -> Result<Val, &'static str> {
    word_load(&sock_bytes(s), off, size)
}

/// `struct bpf_sock_addr`'s scalar fields as bytes (the `sk` pointer's place left zero).
fn addr_bytes(a: &SockAddr) -> [u8; 64] {
    let mut b = [0u8; 64];
    let mut put = |at: usize, v: &[u8]| {
        if let Some(d) = b.get_mut(at..at + v.len()) {
            d.copy_from_slice(v);
        }
    };
    put(0, &a.user_family.to_le_bytes());
    put(4, &a.user_ip4);
    put(8, &a.user_ip6);
    // `user_port` in network order in the word's first two bytes.
    put(24, &a.user_port.to_be_bytes());
    put(28, &a.sock.family.to_le_bytes());
    put(32, &a.sock.ty.to_le_bytes());
    put(36, &a.sock.protocol.to_le_bytes());
    put(40, &a.msg_src_ip4);
    put(44, &a.msg_src_ip6);
    b
}

/// A program's load of `size` bytes at `off` of its context, attached as `attach`.
pub(crate) fn load(ctx: &Context, attach: u32, off: u64, size: u64) -> Result<Val, &'static str> {
    match ctx {
        Context::Sock(s) => sock_load(s, off, size),
        Context::SockAddr(a) => match off {
            64 if size == 8 => Ok(Val::Ptr(Region::Sock, 0)),
            0..60 => word_load(&addr_bytes(a), off, size),
            _ => Err("a context field that is not there"),
        },
        Context::Sockopt(o) => match (off, size) {
            (0, 8) => Ok(Val::Ptr(Region::Sock, 0)),
            (8, 8) => Ok(Val::Ptr(Region::Optval, 0)),
            (16, 8) => Ok(Val::Ptr(Region::Optval, o.optval.len() as i64)),
            (24..36, _) => {
                let mut b = [0u8; 16];
                b[0..4].copy_from_slice(&o.level.to_le_bytes());
                b[4..8].copy_from_slice(&o.optname.to_le_bytes());
                b[8..12].copy_from_slice(&o.optlen.to_le_bytes());
                word_load(&b, off - 24, size)
            }
            (36..40, _) if attach == GETSOCKOPT => {
                word_load(&o.retval.to_le_bytes(), off - 36, size)
            }
            _ => Err("a context field that is not there"),
        },
    }
}

/// A program's store of the low `size` bytes of `v` at `off` of its context, attached as
/// `attach`: whole 32-bit fields only, and only those its attach point lets it write.
pub(crate) fn store(
    ctx: &mut Context,
    attach: u32,
    off: u64,
    size: u64,
    v: u64,
) -> Result<(), &'static str> {
    const NO: &str = "a context field this program may not write";
    if size != 4 || !off.is_multiple_of(4) {
        return Err(NO);
    }
    let w = v as u32;
    let bytes = w.to_le_bytes();
    let ip6 = |a: &mut [u8; 16], at: u64| {
        let i = (at as usize) * 4;
        a[i..i + 4].copy_from_slice(&bytes);
    };
    match ctx {
        Context::Sock(s) if attach == SOCK_CREATE => match off {
            0 => s.bound_dev_if = w,
            16 => s.mark = w,
            20 => s.priority = w,
            _ => return Err(NO),
        },
        Context::SockAddr(a) => {
            let v4 = matches!(attach, BIND4 | CONNECT4 | SENDMSG4 | RECVMSG4);
            let v6 = matches!(attach, BIND6 | CONNECT6 | SENDMSG6 | RECVMSG6);
            match off {
                4 if v4 => a.user_ip4 = bytes,
                8..24 if v6 => ip6(&mut a.user_ip6, (off - 8) / 4),
                24 if v4 || v6 => a.user_port = u16::from_be_bytes([bytes[0], bytes[1]]),
                40 if attach == SENDMSG4 => a.msg_src_ip4 = bytes,
                44..60 if attach == SENDMSG6 => ip6(&mut a.msg_src_ip6, (off - 44) / 4),
                _ => return Err(NO),
            }
        }
        Context::Sockopt(o) => match off {
            24 if attach == SETSOCKOPT => o.level = w as i32,
            28 if attach == SETSOCKOPT => o.optname = w as i32,
            32 => o.optlen = w as i32,
            36 if attach == GETSOCKOPT => o.retval = w as i32,
            _ => return Err(NO),
        },
        _ => return Err(NO),
    }
    Ok(())
}
