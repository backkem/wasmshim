//! Where a socket call runs the programs attached to its cgroup (the `bpf` feature): at
//! `socket()` of an `AF_INET` or `AF_INET6` socket and at its last close; at `bind()` (before
//! and after), `connect()`, a UDP send to an address and a UDP receive that reports its source;
//! after `getsockopt`'s own answer and before `setsockopt` is carried out. The programs and their
//! rules are [`wasmshim_linux_bpf`]'s ([`Bpf::run_hook`]); here are a socket's facts, its group,
//! the memory of the ring buffers its programs write, and what their answer does to the call.
//!
//! A call pays nothing for this while no program that runs is attached anywhere: each hook
//! tests one bit of [`Bpf::attached`] before anything else, and looks up no group and makes
//! nothing until the bit is set.
//!
//! [`Bpf::run_hook`]: wasmshim_linux_bpf::Bpf::run_hook
//! [`Bpf::attached`]: wasmshim_linux_bpf::Bpf::attached

use std::collections::BTreeMap;
use std::net::{SocketAddr, SocketAddrV6};

use wasmshim_linux_abi::Errno;
use wasmshim_linux_bpf::ctx::{Sock, SockAddr, Sockopt};
use wasmshim_linux_bpf::{Context, Hooked, ObjId, RunEnv, Task, attach};
use wasmshim_linux_cgroup::GroupId;

use crate::fd::{FileKind, FileRef};
use crate::kernel::{Kernel, Pid, Tid, WaitKey};
use crate::net::Proto;
use crate::objects::unix::{SockName, UnixRef, UnixSocket};
use crate::syscall::{OptSrc, SysResult};
use crate::uaccess::{read_bytes, write_bytes, write_u32};

/// The most bytes of an option's value a program sees: a page.
const PAGE: usize = 4096;
/// `SOL_SOCKET`, and its options a socket program at creation may set: `SO_PRIORITY`,
/// `SO_MARK`, `SO_BINDTOIFINDEX`.
const SOL_SOCKET: u64 = 1;
const SO_PRIORITY: u64 = 12;
const SO_MARK: u64 = 36;
const SO_BINDTOIFINDEX: u64 = 62;

/// The memory of the ring buffers a hook's programs write.
struct HookRings(BTreeMap<ObjId, crate::shm::MemRef>);

impl RunEnv for HookRings {
    fn ring_read(&mut self, ring: ObjId, at: u64, buf: &mut [u8]) -> bool {
        self.0
            .get(&ring)
            .is_some_and(|m| m.pages.read(at, buf).is_ok())
    }

    fn ring_write(&mut self, ring: ObjId, at: u64, data: &[u8]) -> bool {
        self.0
            .get(&ring)
            .is_some_and(|m| m.pages.write(at, data).is_ok())
    }
}

/// The errno of a hook's negative answer: `EPERM` for one that names none.
fn refusal(retval: i32) -> Errno {
    u16::try_from(retval.unsigned_abs())
        .ok()
        .filter(|&e| e != 0)
        .map_or(Errno::EPERM, Errno)
}

/// An address's bytes and port into a socket's fields.
fn put_addr(a: SocketAddr, ip4: &mut [u8; 4], ip6: &mut [u8; 16]) -> u16 {
    match a {
        SocketAddr::V4(v4) => *ip4 = v4.ip().octets(),
        SocketAddr::V6(v6) => *ip6 = v6.ip().octets(),
    }
    a.port()
}

/// A socket of the host's network (the network half of an `AF_INET` or `AF_INET6` socket,
/// or one accepted there) as a program sees it.
pub(crate) fn net_facts(b: &crate::net::NetSocket) -> Sock {
    let (ty, protocol) = match b.proto {
        Proto::Tcp => (1, 6),
        Proto::Udp => (2, 17),
        Proto::Icmp if b.v6 => (2, 58),
        Proto::Icmp => (2, 1),
    };
    let mut s = Sock {
        cookie: b.id,
        family: if b.v6 { 10 } else { 2 },
        ty,
        protocol,
        rx_queue_mapping: -1,
        state: net_state(b),
        ..Sock::default()
    };
    if let Some(a) = b.local {
        s.src_port = put_addr(a, &mut s.src_ip4, &mut s.src_ip6);
    }
    if let Some(a) = b.remote {
        s.dst_port = put_addr(a, &mut s.dst_ip4, &mut s.dst_ip6);
    }
    s
}

// A socket's state as Linux numbers it for programs (`BPF_TCP_*`): a socket that is no TCP
// one, and a local one, is `ESTABLISHED` when connected and `CLOSE` otherwise, as Linux keeps
// a UDP or local socket's `sk_state`.
const TCP_ESTABLISHED: u32 = 1;
const TCP_SYN_SENT: u32 = 2;
const TCP_CLOSE: u32 = 7;
const TCP_LISTEN: u32 = 10;

/// A provider's socket's state as a program sees it.
fn net_state(b: &crate::net::NetSocket) -> u32 {
    use crate::net::NetState;
    match b.state {
        // A datagram socket given a default peer.
        NetState::Idle if b.proto != Proto::Tcp && b.remote.is_some() => TCP_ESTABLISHED,
        NetState::Idle | NetState::Failed => TCP_CLOSE,
        NetState::Connecting => TCP_SYN_SENT,
        NetState::Connected => TCP_ESTABLISHED,
        NetState::Listening => TCP_LISTEN,
    }
}

/// An in-kernel socket as a program sees it.
pub(crate) fn unix_facts(b: &UnixSocket) -> Sock {
    let mut s = Sock {
        cookie: b.id,
        family: u32::from(b.family),
        ty: b.ty.raw(),
        protocol: crate::syscall::sock_protocol(b),
        rx_queue_mapping: -1,
        state: match b.state {
            // A datagram socket given a peer is connected for Linux.
            crate::objects::unix::UnixState::Unconnected
                if b.peer.strong_count() > 0 || b.udp_peer().is_some() =>
            {
                TCP_ESTABLISHED
            }
            crate::objects::unix::UnixState::Unconnected => TCP_CLOSE,
            crate::objects::unix::UnixState::Listening { .. } => TCP_LISTEN,
            crate::objects::unix::UnixState::Connected => TCP_ESTABLISHED,
        },
        ..Sock::default()
    };
    if let Some(SockName::Inet(a)) = &b.name {
        s.src_port = put_addr(*a, &mut s.src_ip4, &mut s.src_ip6);
    }
    if let Some(SockName::Inet(a)) = &b.peer_name {
        s.dst_port = put_addr(*a, &mut s.dst_ip4, &mut s.dst_ip6);
    }
    s
}

impl Kernel {
    /// The chain of group `g`: it, then each ancestor up to the root.
    pub(crate) fn bpf_chain(&self, g: GroupId) -> Vec<u64> {
        let mut chain = vec![u64::from(g.raw())];
        let mut at = g;
        while let Some(p) = self.cgroups.h.parent(at) {
            chain.push(u64::from(p.raw()));
            at = p;
        }
        chain
    }

    /// The group behind descriptor `fd`: a directory of a cgroup2 file system, else `EBADF`.
    pub(crate) fn bpf_group_of_fd(&self, tid: Tid, fd: u32) -> Result<GroupId, Errno> {
        let file = self.file(tid, u64::from(fd))?;
        let f = file.borrow();
        if let FileKind::ProcDir { path, .. } = &f.kind
            && let Some(Ok(crate::cgroupfs::Node::Dir(g))) = self.cgroup_node(path)
        {
            return Ok(g);
        }
        Err(Errno::EBADF)
    }

    /// A group is gone: its programs are detached, and its sockets' programs are its
    /// parent's from now on.
    pub(crate) fn bpf_group_gone(&mut self, g: GroupId, parent: GroupId) {
        self.bpf.group_gone(u64::from(g.raw()));
        for at in self.bpf_socks.values_mut() {
            if *at == g {
                *at = parent;
            }
        }
    }

    /// The group whose programs run for socket `id`: the one kept for it, or else `tid`'s,
    /// kept from now on.
    fn bpf_sock_group(&mut self, tid: Tid, id: u64) -> GroupId {
        if let Some(g) = self.bpf_socks.get(&id) {
            return *g;
        }
        let g = self
            .cgroups
            .h
            .group_of(self.pid_of(tid))
            .unwrap_or(GroupId::ROOT);
        self.bpf_socks.insert(id, g);
        g
    }

    /// Descriptions are let go of by `tid`'s call from here until [`Kernel::bpf_closing_done`]: a
    /// socket's release programs run as it. Nothing is looked up while no socket is kept.
    pub(crate) fn bpf_closing(&mut self, tid: Tid) {
        let tgid = self.pid_of(tid);
        self.bpf_closing_as(tid, tgid);
    }

    /// [`Kernel::bpf_closing`] for thread `tid` of process `tgid`, named where the thread is no
    /// longer in the task table (a thread that ends).
    pub(crate) fn bpf_closing_as(&mut self, tid: Tid, tgid: Pid) {
        if self.bpf_socks.is_empty() {
            return;
        }
        let Some(p) = self.procs.get(&tgid) else {
            return;
        };
        self.bpf_closer = Some(Task {
            pid: tid,
            tgid,
            uid: p.creds.ruid,
            gid: p.creds.rgid,
            now_ns: 0,
        });
    }

    /// The call that let go of descriptions is over.
    pub(crate) fn bpf_closing_done(&mut self) {
        if self.bpf_closer.is_some() {
            self.bpf_closer = None;
        }
    }

    /// Socket `id`'s last description is closed: the release programs of its group run on
    /// `facts` (an `AF_INET` or `AF_INET6` socket's), and what programs kept for it goes. They
    /// run as the task whose call closed it ([`Kernel::bpf_closing`]), or as the kernel (pid 0)
    /// where none is named. A socket whose group was never kept (made while nothing was
    /// attached, and no program ran for it) runs none.
    pub(crate) fn bpf_sock_closed(&mut self, id: u64, facts: impl FnOnce() -> Option<Sock>) {
        if self.bpf_socks.is_empty() {
            return;
        }
        let Some(g) = self.bpf_socks.remove(&id) else {
            return;
        };
        if self.bpf.attached() & 1 << attach::INET_SOCK_RELEASE != 0
            && let Some(sock) = facts()
            && matches!(sock.family, 2 | 10)
        {
            let task = Task {
                now_ns: self.core.slice_now,
                ..self.bpf_closer.unwrap_or_default()
            };
            // A release cannot be refused: the programs' answer is not asked.
            self.bpf_run(g, task, attach::INET_SOCK_RELEASE, &mut Context::Sock(sock));
        }
        self.bpf.sock_gone(id);
    }

    /// Runs the programs attached for `attach_type` for socket `id` on `ctx`: what they
    /// decided. A fault and its line in the kernel's log are the crate's; the ring buffers
    /// they wrote wake their readers.
    fn bpf_hook(&mut self, tid: Tid, id: u64, attach_type: u32, ctx: &mut Context) -> Hooked {
        let g = self.bpf_sock_group(tid, id);
        let creds = self.creds(tid);
        let task = Task {
            pid: tid,
            tgid: self.pid_of(tid),
            uid: creds.ruid,
            gid: creds.rgid,
            now_ns: self.core.slice_now,
        };
        self.bpf_run(g, task, attach_type, ctx)
    }

    /// Runs the programs attached for `attach_type` for group `g` on `ctx`, as `task`.
    fn bpf_run(&mut self, g: GroupId, task: Task, attach_type: u32, ctx: &mut Context) -> Hooked {
        let chain = self.bpf_chain(g);
        let mut rings = BTreeMap::new();
        for (obj, bytes) in self.bpf.hook_rings(&chain, attach_type) {
            if let Ok(mem) = self.bpf_ring_memory(obj, bytes) {
                rings.insert(obj, mem);
            }
        }
        let now = task.now_ns;
        let mut env = HookRings(rings);
        let h = self.bpf.run_hook(&chain, attach_type, ctx, task, &mut env);
        drop(env);
        #[cfg(test)]
        {
            self.bpf_hook_runs += 1;
        }
        for line in self.bpf.take_notes() {
            self.printk(4, line.as_bytes(), now);
        }
        if !h.wake.is_empty() {
            self.wake(WaitKey::AnyIo, usize::MAX, u32::MAX);
        }
        self.bpf_rings_sweep();
        h
    }

    /// The socket behind `file` as a program sees it: `None` for a description that is no
    /// socket.
    fn bpf_sock_of(file: &FileRef) -> Option<Sock> {
        let f = file.borrow();
        Some(match &f.kind {
            FileKind::Unix(u) => unix_facts(&u.borrow()),
            FileKind::Inet(n) => net_facts(&n.borrow()),
            FileKind::Netlink(n) => {
                let b = n.borrow();
                Sock {
                    cookie: b.id,
                    family: 16,
                    // gk: what a netlink socket is mostly made as.
                    ty: 3,
                    protocol: u32::try_from(b.protocol).unwrap_or(u32::MAX),
                    rx_queue_mapping: -1,
                    ..Sock::default()
                }
            }
            _ => return None,
        })
    }

    /// `socket()` of an `AF_INET` or `AF_INET6` socket while a program is attached somewhere:
    /// the socket keeps its maker's group, and the programs of socket creation run before its
    /// descriptor is made. A refusal drops the socket; the fields they set are its options.
    pub(crate) fn bpf_socket_made(&mut self, tid: Tid, sock: UnixSocket, flags: u64) -> SysResult {
        let id = sock.id;
        self.bpf_sock_group(tid, id);
        let s = std::rc::Rc::new(std::cell::RefCell::new(sock));
        if self.bpf.attached() & (1 << attach::INET_SOCK_CREATE) != 0 {
            let mut ctx = Context::Sock(unix_facts(&s.borrow()));
            let h = self.bpf_hook(tid, id, attach::INET_SOCK_CREATE, &mut ctx);
            if h.retval < 0 {
                self.bpf_sock_closed(id, || None);
                return Err(refusal(h.retval));
            }
            if let Context::Sock(c) = ctx {
                let mut b = s.borrow_mut();
                for (opt, v) in [
                    (SO_MARK, c.mark),
                    (SO_PRIORITY, c.priority),
                    (SO_BINDTOIFINDEX, c.bound_dev_if),
                ] {
                    if v != 0 {
                        b.opts.insert((SOL_SOCKET, opt), v);
                    }
                }
            }
        }
        let out = self.install_sock(tid, s, flags);
        if out.is_err() {
            self.bpf_sock_closed(id, || None);
        }
        out
    }

    /// `getsockopt` with programs attached for it: the kernel's own answer, then the programs
    /// on it (`Documentation/bpf/prog_cgroup_sockopt.rst`). They see at most a page of the
    /// caller's buffer, the length and the kernel's error, and may change all three; a length
    /// past the caller's buffer is `EFAULT`. With a length of 0, or a buffer larger than a page
    /// and the length left as it was, the kernel's answer stands as it was written.
    pub(crate) fn bpf_getsockopt(
        &mut self,
        tid: Tid,
        fd: u64,
        level: u64,
        opt: u64,
        val: u64,
        lenp: u64,
    ) -> SysResult {
        let sock = self.file(tid, fd).ok().and_then(|f| Self::bpf_sock_of(&f));
        let max = self.mm(tid).borrow().mem.read_u32(lenp).ok();
        let (Some(sock), Some(max)) = (sock, max.map(|m| m as i32)) else {
            return self.getsockopt_own(tid, fd, level, opt, val, lenp);
        };
        let own = self.getsockopt_own(tid, fd, level, opt, val, lenp);
        if max < 0 {
            return own;
        }
        let (retval, optlen) = match own {
            Ok(_) => {
                let n = self.mm(tid).borrow().mem.read_u32(lenp);
                (0, n.map_err(|_| Errno::EFAULT)? as i32)
            }
            Err(e) => (-i32::from(e.0), max),
        };
        let room = (max as usize).min(PAGE);
        let mut optval = vec![0u8; room];
        let n = usize::try_from(optlen).unwrap_or(0).min(room);
        if n > 0 {
            let got = read_bytes(self.mm(tid).borrow_mut().mem.as_mut(), val, n)?;
            optval[..n].copy_from_slice(&got);
        }
        let id = sock.cookie;
        let mut ctx = Context::Sockopt(Sockopt {
            sock,
            level: level as i32,
            optname: opt as i32,
            optlen,
            retval,
            optval,
        });
        let h = self.bpf_hook(tid, id, attach::GETSOCKOPT, &mut ctx);
        if h.retval < 0 {
            return Err(refusal(h.retval));
        }
        let Context::Sockopt(o) = ctx else {
            return Err(Errno::EPERM);
        };
        // A length of 0, or one left as it was past a page: the kernel's answer stands.
        if o.optlen == 0 || (max as usize > PAGE && o.optlen == optlen) {
            return Ok(0);
        }
        let len = usize::try_from(o.optlen).map_err(|_| Errno::EFAULT)?;
        let Some(bytes) = o.optval.get(..len) else {
            return Err(Errno::EFAULT);
        };
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        write_bytes(mm.mem.as_mut(), val, bytes)?;
        write_u32(mm.mem.as_mut(), lenp, len as u32)?;
        Ok(0)
    }

    /// `setsockopt` with programs attached for it: the programs first, then the kernel's own
    /// with what they left (`Documentation/bpf/prog_cgroup_sockopt.rst`). They see at most a
    /// page of the value and may change the level, the name, the value and its length; a
    /// length of -1 skips the kernel's own and answers 0, one past what they saw is `EFAULT`.
    /// With a length of 0, or a value larger than a page and the length left as it was, the
    /// kernel reads the caller's value.
    pub(crate) fn bpf_setsockopt(
        &mut self,
        tid: Tid,
        fd: u64,
        level: u64,
        opt: u64,
        val: u64,
        len: u64,
    ) -> SysResult {
        let user = OptSrc::User(val);
        let sock = self.file(tid, fd).ok().and_then(|f| Self::bpf_sock_of(&f));
        let optlen = len as i32;
        let (Some(sock), true) = (sock, optlen >= 0) else {
            return self.setsockopt_own(tid, fd, level, opt, &user, len);
        };
        let room = (optlen as usize).min(PAGE);
        let optval = read_bytes(self.mm(tid).borrow_mut().mem.as_mut(), val, room)?;
        let id = sock.cookie;
        let mut ctx = Context::Sockopt(Sockopt {
            sock,
            level: level as i32,
            optname: opt as i32,
            optlen,
            retval: 0,
            optval,
        });
        let h = self.bpf_hook(tid, id, attach::SETSOCKOPT, &mut ctx);
        if h.retval < 0 {
            return Err(refusal(h.retval));
        }
        let Context::Sockopt(o) = ctx else {
            return Err(Errno::EPERM);
        };
        let level = if o.level == level as i32 {
            level
        } else {
            u64::from(o.level as u32)
        };
        let opt = if o.optname == opt as i32 {
            opt
        } else {
            u64::from(o.optname as u32)
        };
        if o.optlen == -1 {
            return Ok(0);
        }
        // A length of 0, or one left as it was past a page: the caller's value.
        if o.optlen == 0 || (optlen as usize > PAGE && o.optlen == optlen) {
            return self.setsockopt_own(tid, fd, level, opt, &user, len);
        }
        let n = usize::try_from(o.optlen).map_err(|_| Errno::EFAULT)?;
        let Some(bytes) = o.optval.get(..n) else {
            return Err(Errno::EFAULT);
        };
        let src = OptSrc::Kernel(bytes.to_vec());
        self.setsockopt_own(tid, fd, level, opt, &src, n as u64)
    }

    /// Runs the address programs of `attach_type` for `sock` on `to`: the address they left,
    /// or their refusal. A send program's source address is not taken (the docs say so).
    fn bpf_addr(
        &mut self,
        tid: Tid,
        sock: Sock,
        attach_type: u32,
        to: SocketAddr,
    ) -> Result<SocketAddr, Errno> {
        let id = sock.cookie;
        let mut a = SockAddr {
            user_family: sock.family,
            sock,
            ..SockAddr::default()
        };
        a.user_port = put_addr(to, &mut a.user_ip4, &mut a.user_ip6);
        let mut ctx = Context::SockAddr(a);
        let h = self.bpf_hook(tid, id, attach_type, &mut ctx);
        if h.retval < 0 {
            return Err(refusal(h.retval));
        }
        let Context::SockAddr(a) = ctx else {
            return Err(Errno::EPERM);
        };
        Ok(match to {
            SocketAddr::V4(_) => SocketAddr::from((a.user_ip4, a.user_port)),
            SocketAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(
                a.user_ip6.into(),
                a.user_port,
                v6.flowinfo(),
                v6.scope_id(),
            )),
        })
    }

    /// The facts of an in-kernel `AF_INET` or `AF_INET6` socket and the one of a pair of
    /// attach types (IPv4, IPv6) for its family, if a program is attached for it.
    fn bpf_addr_hook(&self, s: &UnixRef, pair: (u32, u32)) -> Option<(Sock, u32)> {
        let m = self.bpf.attached();
        if m & (1 << pair.0 | 1 << pair.1) == 0 {
            return None;
        }
        let b = s.borrow();
        let t = match b.family {
            2 => pair.0,
            10 => pair.1,
            _ => return None,
        };
        (m & 1 << t != 0 && !b.icmp).then(|| (unix_facts(&b), t))
    }

    /// `bind()` of an `AF_INET` or `AF_INET6` socket to `to`: the address its bind programs
    /// leave, or their refusal.
    pub(crate) fn bpf_bind_addr(
        &mut self,
        tid: Tid,
        s: &UnixRef,
        to: SocketAddr,
    ) -> Result<SocketAddr, Errno> {
        match self.bpf_addr_hook(s, (attach::INET4_BIND, attach::INET6_BIND)) {
            Some((sock, t)) => self.bpf_addr(tid, sock, t, to),
            None => Ok(to),
        }
    }

    /// After `bind()` of an `AF_INET` or `AF_INET6` socket: its post-bind programs, on the
    /// socket as it is bound. A refusal takes the bind back.
    pub(crate) fn bpf_post_bind(&mut self, tid: Tid, s: &UnixRef) -> Result<(), Errno> {
        let Some((sock, t)) =
            self.bpf_addr_hook(s, (attach::INET4_POST_BIND, attach::INET6_POST_BIND))
        else {
            return Ok(());
        };
        let id = sock.cookie;
        let h = self.bpf_hook(tid, id, t, &mut Context::Sock(sock));
        if h.retval < 0 {
            self.unbind_inet(s);
            return Err(refusal(h.retval));
        }
        Ok(())
    }

    /// `connect()` of an `AF_INET` or `AF_INET6` socket to `to`: the address its connect
    /// programs leave, or their refusal.
    pub(crate) fn bpf_connect_addr(
        &mut self,
        tid: Tid,
        s: &UnixRef,
        to: SockName,
    ) -> Result<SockName, Errno> {
        let SockName::Inet(a) = to else {
            return Ok(to);
        };
        match self.bpf_addr_hook(s, (attach::INET4_CONNECT, attach::INET6_CONNECT)) {
            Some((sock, t)) => self.bpf_addr(tid, sock, t, a).map(SockName::Inet),
            _ => Ok(SockName::Inet(a)),
        }
    }

    /// The UDP socket behind `fd` and the attach type of its family of a pair, if a program is
    /// attached for it.
    fn bpf_udp_hook(&self, tid: Tid, fd: u64, pair: (u32, u32)) -> Option<(Sock, u32)> {
        let m = self.bpf.attached();
        if m & (1 << pair.0 | 1 << pair.1) == 0 {
            return None;
        }
        let sock = Self::bpf_sock_of(&self.file(tid, fd).ok()?)?;
        let t = match sock.family {
            2 => pair.0,
            10 => pair.1,
            _ => return None,
        };
        (m & 1 << t != 0 && sock.protocol == 17).then_some((sock, t))
    }

    /// A UDP send to `dest`: the destination its send programs leave, or their refusal. A
    /// send with no address (on a connected socket) runs none.
    pub(crate) fn bpf_send_addr(
        &mut self,
        tid: Tid,
        fd: u64,
        dest: Option<SockName>,
    ) -> Result<Option<SockName>, Errno> {
        let Some(SockName::Inet(a)) = dest else {
            return Ok(dest);
        };
        match self.bpf_udp_hook(tid, fd, (attach::UDP4_SENDMSG, attach::UDP6_SENDMSG)) {
            Some((sock, t)) => Ok(Some(SockName::Inet(self.bpf_addr(tid, sock, t, a)?))),
            None => Ok(dest),
        }
    }

    /// A UDP receive whose caller asked for the source: the source its receive programs
    /// report. They cannot refuse; one that faults or answers 0 refuses the call, the
    /// datagram taken.
    pub(crate) fn bpf_recv_addr(
        &mut self,
        tid: Tid,
        fd: u64,
        from: Option<SockName>,
    ) -> Result<Option<SockName>, Errno> {
        let Some(SockName::Inet(a)) = from else {
            return Ok(from);
        };
        match self.bpf_udp_hook(tid, fd, (attach::UDP4_RECVMSG, attach::UDP6_RECVMSG)) {
            Some((sock, t)) => Ok(Some(SockName::Inet(self.bpf_addr(tid, sock, t, a)?))),
            None => Ok(from),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::tests::{machine, restored, saved};

    struct Clock;
    impl crate::host::Host for Clock {
        fn monotonic_ns(&mut self) -> u64 {
            5
        }
        fn realtime_ns(&mut self) -> u64 {
            5
        }
        fn random(&mut self, buf: &mut [u8]) {
            buf.fill(0);
        }
        fn stdout(&mut self, _: &[u8]) {}
        fn stderr(&mut self, _: &[u8]) {}
        fn stdin(&mut self, _: &mut [u8]) -> usize {
            0
        }
        fn diag(&mut self, _: &str) {}
    }

    // AArch64's numbers.
    const MKDIRAT: u64 = 34;
    const MOUNT: u64 = 40;
    const OPENAT: u64 = 56;
    const CLOSE: u64 = 57;
    const WRITE: u64 = 64;
    const SOCKET: u64 = 198;
    const BIND: u64 = 200;
    const CONNECT: u64 = 203;
    const GETSOCKNAME: u64 = 204;
    const GETPEERNAME: u64 = 205;
    const SENDTO: u64 = 206;
    const RECVFROM: u64 = 207;
    const SETSOCKOPT: u64 = 208;
    const GETSOCKOPT: u64 = 209;
    const BPF: u64 = 280;
    const AT_FDCWD: u64 = -100i64 as u64;
    const SCRATCH: u64 = 0x10000;
    const IPPROTO_TCP: u64 = 6;
    const SO_KEEPALIVE: u64 = 9;
    /// An option no kernel knows, as a service answers it by its programs.
    const OWN: u64 = 0xAD0_1D01;

    fn call(k: &mut Kernel, number: u64, args: [u64; 6]) -> i64 {
        let frame = wasmshim_cpu::SyscallFrame {
            number,
            pc: 0,
            args,
        };
        match k.dispatch(1, frame, &mut Clock) {
            wasmshim_kernel::sched::Flow::Ret(v) => v as i64,
            _ => panic!("a call that does not return"),
        }
    }

    fn put(k: &Kernel, at: u64, data: &[u8]) {
        k.procs[&1].mm.borrow_mut().mem.write(at, data).unwrap();
    }

    fn get(k: &Kernel, at: u64, len: usize) -> Vec<u8> {
        let mut b = vec![0u8; len];
        k.procs[&1].mm.borrow_mut().mem.read(at, &mut b).unwrap();
        b
    }

    fn cstr(k: &Kernel, at: u64, s: &str) -> u64 {
        let mut b = s.as_bytes().to_vec();
        b.push(0);
        put(k, at, &b);
        at
    }

    fn ins(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
        u64::from(code)
            | u64::from(dst) << 8
            | u64::from(src) << 12
            | u64::from(off as u16) << 16
            | u64::from(imm as u32) << 32
    }

    const RET1: [u64; 2] = [0xb7 | 1 << 32, 0x95];

    /// Loads a program of type `ty` for attach type `attach`: its descriptor.
    fn load(k: &mut Kernel, ty: u32, attach: u32, insns: &[u64]) -> u64 {
        let code: Vec<u8> = insns.iter().flat_map(|i| i.to_le_bytes()).collect();
        put(k, SCRATCH + 0x1000, &code);
        cstr(k, SCRATCH + 0x1800, "GPL");
        let mut a = vec![0u8; 144];
        a[0..4].copy_from_slice(&ty.to_le_bytes());
        a[4..8].copy_from_slice(&(insns.len() as u32).to_le_bytes());
        a[8..16].copy_from_slice(&(SCRATCH + 0x1000).to_le_bytes());
        a[16..24].copy_from_slice(&(SCRATCH + 0x1800).to_le_bytes());
        a[48..52].copy_from_slice(b"hook");
        a[68..72].copy_from_slice(&attach.to_le_bytes());
        put(k, SCRATCH, &a);
        let fd = call(k, BPF, [5, SCRATCH, 144, 0, 0, 0]);
        assert!(fd >= 0, "load: {fd}");
        fd as u64
    }

    /// `BPF_PROG_ATTACH` of `prog` to the group behind `cg`.
    fn attach(k: &mut Kernel, cg: u64, prog: u64, at: u32, flags: u32) -> i64 {
        let mut a = vec![0u8; 32];
        for (o, v) in [(0, cg as u32), (4, prog as u32), (8, at), (12, flags)] {
            a[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        put(k, SCRATCH, &a);
        call(k, BPF, [8, SCRATCH, 32, 0, 0, 0])
    }

    /// `BPF_PROG_DETACH` of `prog` from the group behind `cg`.
    fn detach(k: &mut Kernel, cg: u64, prog: u64, at: u32) -> i64 {
        let mut a = vec![0u8; 32];
        for (o, v) in [(0, cg as u32), (4, prog as u32), (8, at)] {
            a[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        put(k, SCRATCH, &a);
        call(k, BPF, [9, SCRATCH, 32, 0, 0, 0])
    }

    /// A machine with cgroup2 at `/cg`: it, and a descriptor of its root.
    fn with_cgroups() -> (Kernel, u64) {
        let mut k = machine();
        let at = cstr(&k, SCRATCH, "/cg");
        assert_eq!(call(&mut k, MKDIRAT, [AT_FDCWD, at, 0o755, 0, 0, 0]), 0);
        let (none, kind) = (
            cstr(&k, SCRATCH + 16, "none"),
            cstr(&k, SCRATCH + 32, "cgroup2"),
        );
        assert_eq!(call(&mut k, MOUNT, [none, at, kind, 0, 0, 0]), 0);
        let flags = wasmshim_linux_abi::consts::open::O_DIRECTORY;
        let cg = call(&mut k, OPENAT, [AT_FDCWD, at, flags, 0, 0, 0]);
        assert!(cg >= 0, "the group's directory: {cg}");
        (k, cg as u64)
    }

    fn tcp(k: &mut Kernel) -> i64 {
        call(k, SOCKET, [2, 1, 0, 0, 0, 0])
    }

    /// `getsockopt(s, level, opt)` into a buffer of `room`: the result, the length, the bytes.
    fn getopt(k: &mut Kernel, s: i64, level: u64, opt: u64, room: u32) -> (i64, u32, Vec<u8>) {
        let (val, lenp) = (SCRATCH + 0x200, SCRATCH + 0x100);
        put(k, val, &[0xee; 16]);
        put(k, lenp, &room.to_le_bytes());
        let r = call(k, GETSOCKOPT, [s as u64, level, opt, val, lenp, 0]);
        let len = u32::from_le_bytes(get(k, lenp, 4).try_into().unwrap());
        (r, len, get(k, val, len.min(16) as usize))
    }

    fn setopt(k: &mut Kernel, s: i64, level: u64, opt: u64, v: u32) -> i64 {
        put(k, SCRATCH + 0x300, &v.to_le_bytes());
        call(k, SETSOCKOPT, [s as u64, level, opt, SCRATCH + 0x300, 4, 0])
    }

    /// The kernel's log lines that say `what`.
    fn said(k: &Kernel, what: &str) -> usize {
        k.kmsg
            .records
            .iter()
            .filter(|r| String::from_utf8_lossy(&r.text).contains(what))
            .count()
    }

    /// A socket, an option set and read, its close; two UDP sockets bound, one connected to
    /// the other, a datagram each way, their close.
    fn socket_calls(k: &mut Kernel) {
        let s = tcp(k);
        assert!(s >= 0);
        assert_eq!(setopt(k, s, SOL_SOCKET, SO_KEEPALIVE, 1), 0);
        assert_eq!(getopt(k, s, SOL_SOCKET, SO_KEEPALIVE, 4).0, 0);
        assert_eq!(call(k, CLOSE, [s as u64, 0, 0, 0, 0, 0]), 0);
        let (a, b) = (udp(k), udp(k));
        assert_eq!(bind(k, a, 5000), 0);
        assert_eq!(bind(k, b, 5001), 0);
        assert_eq!(connect(k, b, 5000), 0);
        assert_eq!(sendto(k, a, 5001), 1);
        assert_eq!(recvfrom(k, b), (1, 5000));
        assert_eq!(sendto(k, b, 0), 1);
        assert_eq!(recvfrom(k, a), (1, 5001));
        for s in [a, b] {
            assert_eq!(call(k, CLOSE, [s as u64, 0, 0, 0, 0, 0]), 0);
        }
    }

    fn udp(k: &mut Kernel) -> i64 {
        call(k, SOCKET, [2, 2, 0, 0, 0, 0])
    }

    /// `127.0.0.1:port` at `at`.
    fn sin(k: &Kernel, at: u64, port: u16) -> u64 {
        let mut a = [0u8; 16];
        a[0] = 2;
        a[2..4].copy_from_slice(&port.to_be_bytes());
        a[4..8].copy_from_slice(&[127, 0, 0, 1]);
        put(k, at, &a);
        at
    }

    fn bind(k: &mut Kernel, s: i64, port: u16) -> i64 {
        let a = sin(k, SCRATCH + 0x400, port);
        call(k, BIND, [s as u64, a, 16, 0, 0, 0])
    }

    fn connect(k: &mut Kernel, s: i64, port: u16) -> i64 {
        let a = sin(k, SCRATCH + 0x400, port);
        call(k, CONNECT, [s as u64, a, 16, 0, 0, 0])
    }

    /// One byte to `127.0.0.1:port`, or (port 0) to the socket's peer.
    fn sendto(k: &mut Kernel, s: i64, port: u16) -> i64 {
        put(k, SCRATCH + 0x500, b"x");
        let (a, n) = if port == 0 {
            (0, 0)
        } else {
            (sin(k, SCRATCH + 0x400, port), 16)
        };
        call(k, SENDTO, [s as u64, SCRATCH + 0x500, 1, 0, a, n])
    }

    /// A datagram's length and its source's port.
    fn recvfrom(k: &mut Kernel, s: i64) -> (i64, u16) {
        put(k, SCRATCH + 0x600, &16u32.to_le_bytes());
        let n = call(
            k,
            RECVFROM,
            [
                s as u64,
                SCRATCH + 0x500,
                16,
                0x40,
                SCRATCH + 0x610,
                SCRATCH + 0x600,
            ],
        );
        let p = get(k, SCRATCH + 0x612, 2);
        (n, u16::from_be_bytes([p[0], p[1]]))
    }

    /// The port of the socket's own name (`getsockname`) or its peer's (`getpeername`).
    fn port_of(k: &mut Kernel, s: i64, which: u64) -> u16 {
        put(k, SCRATCH + 0x700, &16u32.to_le_bytes());
        put(k, SCRATCH + 0x710, &[0; 16]);
        call(
            k,
            which,
            [s as u64, SCRATCH + 0x710, SCRATCH + 0x700, 0, 0, 0],
        );
        let p = get(k, SCRATCH + 0x712, 2);
        u16::from_be_bytes([p[0], p[1]])
    }

    /// An address program that makes the port `port`, then answers `ret`.
    fn to_port(port: u16, ret: i32) -> Vec<u64> {
        let be = i32::from(u16::from_le_bytes(port.to_be_bytes()));
        vec![ins(0x62, 1, 0, 24, be), ins(0xb7, 0, 0, 0, ret), 0x95]
    }

    #[test]
    fn with_nothing_attached_no_call_enters_the_machine() {
        let (mut k, cg) = with_cgroups();
        socket_calls(&mut k);
        assert_eq!(k.bpf_hook_runs, 0);
        assert!(k.bpf_socks.is_empty(), "no group looked up");
        // A program that never runs leaves the calls as they were.
        let ops = load(&mut k, 13, 0, &RET1);
        assert_eq!(attach(&mut k, cg, ops, 3, 0), 0);
        assert_eq!(said(&k, "never runs"), 1);
        socket_calls(&mut k);
        assert_eq!((k.bpf_hook_runs, k.bpf_socks.len()), (0, 0));
        // One that runs at getsockopt: the socket is the group's from its making, its
        // getsockopt enters the machine, and its close lets go of it.
        let get = load(&mut k, 25, 21, &RET1);
        assert_eq!(attach(&mut k, cg, get, 21, 0), 0);
        let s = tcp(&mut k);
        assert_eq!(k.bpf_socks.len(), 1);
        assert_eq!(setopt(&mut k, s, SOL_SOCKET, SO_KEEPALIVE, 1), 0);
        assert_eq!(k.bpf_hook_runs, 0);
        assert_eq!(
            getopt(&mut k, s, SOL_SOCKET, SO_KEEPALIVE, 4),
            (0, 4, vec![1, 0, 0, 0])
        );
        assert_eq!(k.bpf_hook_runs, 1);
        assert_eq!(call(&mut k, CLOSE, [s as u64, 0, 0, 0, 0, 0]), 0);
        assert!(k.bpf_socks.is_empty());
    }

    /// Answers option `OWN` at any level: 8 bytes, `0x1122`, and no error.
    fn answer_own() -> Vec<u64> {
        vec![
            ins(0x61, 2, 1, 28, 0),         // r2 = optname
            ins(0x55, 2, 0, 8, OWN as i32), // if r2 != OWN goto out
            ins(0x79, 3, 1, 8, 0),          // r3 = optval
            ins(0x79, 4, 1, 16, 0),         // r4 = optval_end
            ins(0xbf, 5, 3, 0, 0),          // r5 = r3
            ins(0x07, 5, 0, 0, 8),          // r5 += 8
            ins(0x2d, 5, 4, 3, 0),          // if r5 > r4 goto out
            ins(0x7a, 3, 0, 0, 0x1122),     // *(u64 *)r3 = 0x1122
            ins(0x62, 1, 0, 32, 8),         // optlen = 8
            ins(0x62, 1, 0, 36, 0),         // retval = 0
            RET1[0],
            RET1[1],
        ]
    }

    /// At option `OWN`, skips the kernel's own; at `OWN + 1`, makes the value 9.
    fn set_own() -> Vec<u64> {
        vec![
            ins(0x61, 2, 1, 28, 0),             // r2 = optname
            ins(0x55, 2, 0, 2, OWN as i32),     // if r2 != OWN goto next
            ins(0x62, 1, 0, 32, -1),            // optlen = -1
            ins(0x05, 0, 0, 7, 0),              // goto out
            ins(0x55, 2, 0, 6, OWN as i32 + 1), // next: if r2 != OWN + 1 goto out
            ins(0x79, 3, 1, 8, 0),              // r3 = optval
            ins(0x79, 4, 1, 16, 0),             // r4 = optval_end
            ins(0xbf, 5, 3, 0, 0),              // r5 = r3
            ins(0x07, 5, 0, 0, 4),              // r5 += 4
            ins(0x2d, 5, 4, 1, 0),              // if r5 > r4 goto out
            ins(0x62, 3, 0, 0, 9),              // *(u32 *)r3 = 9
            RET1[0],
            RET1[1],
        ]
    }

    /// Answers option `OWN` with the socket's state as programs see it.
    fn answer_state() -> Vec<u64> {
        vec![
            ins(0x61, 2, 1, 28, 0),          // r2 = optname
            ins(0x55, 2, 0, 10, OWN as i32), // if r2 != OWN goto out
            ins(0x79, 6, 1, 0, 0),           // r6 = sk
            ins(0x61, 6, 6, 72, 0),          // r6 = sk->state
            ins(0x79, 3, 1, 8, 0),           // r3 = optval
            ins(0x79, 4, 1, 16, 0),          // r4 = optval_end
            ins(0xbf, 5, 3, 0, 0),           // r5 = r3
            ins(0x07, 5, 0, 0, 4),           // r5 += 4
            ins(0x2d, 5, 4, 3, 0),           // if r5 > r4 goto out
            ins(0x63, 3, 6, 0, 0),           // *(u32 *)r3 = r6
            ins(0x62, 1, 0, 32, 4),          // optlen = 4
            ins(0x62, 1, 0, 36, 0),          // retval = 0
            RET1[0],
            RET1[1],
        ]
    }

    /// A program reads a socket's state as Linux numbers it: `CLOSE` (7) made, `LISTEN` (10)
    /// listening, `ESTABLISHED` (1) for a connected datagram socket. A service tells a
    /// listening socket from a connected one by it.
    #[test]
    fn a_program_sees_the_sockets_state() {
        const LISTEN: u64 = 201;
        let (mut k, cg) = with_cgroups();
        let get = load(&mut k, 25, 21, &answer_state());
        assert_eq!(attach(&mut k, cg, get, 21, 0), 0);
        let state = |k: &mut Kernel, s: i64| getopt(k, s, IPPROTO_TCP, OWN, 4).2;
        let s = tcp(&mut k);
        assert_eq!(state(&mut k, s), [7, 0, 0, 0]);
        assert_eq!(bind(&mut k, s, 6000), 0);
        assert_eq!(state(&mut k, s), [7, 0, 0, 0]);
        assert_eq!(call(&mut k, LISTEN, [s as u64, 1, 0, 0, 0, 0]), 0);
        assert_eq!(state(&mut k, s), [10, 0, 0, 0]);
        let (u, peer) = (udp(&mut k), udp(&mut k));
        assert_eq!(bind(&mut k, peer, 6001), 0);
        assert_eq!(state(&mut k, u), [7, 0, 0, 0]);
        assert_eq!(connect(&mut k, u, 6001), 0);
        assert_eq!(state(&mut k, u), [1, 0, 0, 0]);
    }

    #[test]
    fn option_programs_answer_and_change_options() {
        let (mut k, cg) = with_cgroups();
        let s = tcp(&mut k);
        let get = load(&mut k, 25, 21, &answer_own());
        let set = load(&mut k, 25, 22, &set_own());
        assert_eq!(attach(&mut k, cg, get, 21, 0), 0);
        assert_eq!(attach(&mut k, cg, set, 22, 0), 0);
        // Answered by the program, in place of the kernel's.
        let want = 0x1122u64.to_le_bytes().to_vec();
        assert_eq!(
            getopt(&mut k, s, IPPROTO_TCP, OWN, 16),
            (0, 8, want.clone())
        );
        // A buffer too small for it: the kernel's own answer stands.
        let (r, len, _) = getopt(&mut k, s, IPPROTO_TCP, OWN, 7);
        assert_eq!((r, len), (0, 4));
        // Set: skipped, so the kernel keeps nothing; changed to 9 on its way.
        assert_eq!(setopt(&mut k, s, IPPROTO_TCP, 0x7777, 5), 0);
        assert_eq!(
            getopt(&mut k, s, IPPROTO_TCP, 0x7777, 4).2,
            vec![5, 0, 0, 0]
        );
        assert_eq!(setopt(&mut k, s, IPPROTO_TCP, OWN, 5), 0);
        assert_eq!(setopt(&mut k, s, IPPROTO_TCP, OWN + 1, 5), 0);
        assert_eq!(
            getopt(&mut k, s, IPPROTO_TCP, OWN + 1, 4).2,
            vec![9, 0, 0, 0]
        );
        // A checkpoint keeps the attachments and the socket's group.
        let bytes = saved(&mut k);
        let mut back = restored(&bytes).unwrap();
        assert_eq!(saved(&mut back), bytes);
        assert_eq!(back.bpf_socks, k.bpf_socks);
        assert_eq!(getopt(&mut back, s, IPPROTO_TCP, OWN, 16), (0, 8, want));
    }

    #[test]
    fn a_refusal_or_a_fault_at_creation_refuses_the_socket() {
        let (mut k, cg) = with_cgroups();
        let no = load(&mut k, 9, 2, &[0xb7, 0x95]);
        assert_eq!(attach(&mut k, cg, no, 2, 0), 0);
        assert_eq!(tcp(&mut k), -1, "EPERM");
        assert!(k.bpf_socks.is_empty(), "nothing kept of a socket refused");
        // A local socket is no socket program's.
        let u = call(&mut k, SOCKET, [1, 1, 0, 0, 0, 0]);
        assert!(u >= 0);
        // A fault: refused, said once with the program's name.
        let bad = load(&mut k, 9, 2, &[ins(0x61, 2, 1, 200, 0), RET1[0], RET1[1]]);
        assert_eq!(attach(&mut k, cg, bad, 2, 0), 0);
        assert_eq!(tcp(&mut k), -1);
        assert_eq!(tcp(&mut k), -1);
        assert_eq!(said(&k, "program hook"), 1);
        // One that marks: the socket's option.
        let mark = load(&mut k, 9, 2, &[ins(0x62, 1, 0, 16, 77), RET1[0], RET1[1]]);
        assert_eq!(attach(&mut k, cg, mark, 2, 0), 0);
        let s = tcp(&mut k);
        assert!(s >= 0);
        assert_eq!(
            getopt(&mut k, s, SOL_SOCKET, SO_MARK, 4).2,
            vec![77, 0, 0, 0]
        );
    }

    #[test]
    fn a_removed_groups_sockets_run_its_parents_programs() {
        let (mut k, cg) = with_cgroups();
        // The test's machine made its process without the hierarchy.
        k.cgroups.h.new_process(1, GroupId::ROOT).unwrap();
        let get = load(&mut k, 25, 21, &RET1);
        assert_eq!(attach(&mut k, cg, get, 21, 0), 0);
        let child = cstr(&k, SCRATCH, "/cg/child");
        assert_eq!(call(&mut k, MKDIRAT, [AT_FDCWD, child, 0o755, 0, 0, 0]), 0);
        let procs = cstr(&k, SCRATCH + 64, "/cg/child/cgroup.procs");
        let flags = wasmshim_linux_abi::consts::open::O_WRONLY;
        let f = call(&mut k, OPENAT, [AT_FDCWD, procs, flags, 0, 0, 0]);
        put(&k, SCRATCH + 128, b"1");
        assert_eq!(
            call(&mut k, WRITE, [f as u64, SCRATCH + 128, 1, 0, 0, 0]),
            1
        );
        let s = tcp(&mut k);
        let g = *k.bpf_socks.values().next().unwrap();
        assert_ne!(g, GroupId::ROOT);
        let root = cstr(&k, SCRATCH + 64, "/cg/cgroup.procs");
        let f = call(&mut k, OPENAT, [AT_FDCWD, root, flags, 0, 0, 0]);
        assert_eq!(
            call(&mut k, WRITE, [f as u64, SCRATCH + 128, 1, 0, 0, 0]),
            1
        );
        let rmdir = 0x200;
        assert_eq!(call(&mut k, 35, [AT_FDCWD, child, rmdir, 0, 0, 0]), 0);
        assert_eq!(k.bpf_socks.values().next(), Some(&GroupId::ROOT));
        assert_eq!(getopt(&mut k, s, SOL_SOCKET, SO_KEEPALIVE, 4).0, 0);
        assert_eq!(k.bpf_hook_runs, 1);
    }

    #[test]
    fn address_programs_move_binds_connects_sends_and_sources() {
        let (mut k, cg) = with_cgroups();
        let (a, b, c) = (udp(&mut k), udp(&mut k), udp(&mut k));
        // Bind to 5000, put at 7000.
        let p = load(&mut k, 18, 8, &to_port(7000, 1));
        assert_eq!(attach(&mut k, cg, p, 8, 0), 0);
        assert_eq!(bind(&mut k, a, 5000), 0);
        assert_eq!(port_of(&mut k, a, GETSOCKNAME), 7000);
        // Connect to 5001, connected to 7000.
        let p = load(&mut k, 18, 10, &to_port(7000, 1));
        assert_eq!(attach(&mut k, cg, p, 10, 0), 0);
        assert_eq!(connect(&mut k, b, 5001), 0);
        assert_eq!(port_of(&mut k, b, GETPEERNAME), 7000);
        assert_eq!(sendto(&mut k, b, 0), 1);
        assert_eq!(recvfrom(&mut k, a).0, 1);
        // A send to 5002, sent to 7000; a send with no address runs none.
        let p = load(&mut k, 18, 14, &to_port(7000, 1));
        assert_eq!(attach(&mut k, cg, p, 14, 0), 0);
        let runs = k.bpf_hook_runs;
        assert_eq!(sendto(&mut k, b, 0), 1);
        assert_eq!(k.bpf_hook_runs, runs);
        assert_eq!(sendto(&mut k, c, 5002), 1);
        assert_eq!(recvfrom(&mut k, a).0, 1);
        // The source a receive reports: 1234.
        let p = load(&mut k, 18, 19, &to_port(1234, 1));
        assert_eq!(attach(&mut k, cg, p, 19, 0), 0);
        assert_eq!(recvfrom(&mut k, a), (1, 1234));
        // Across a checkpoint.
        let bytes = saved(&mut k);
        let mut k = restored(&bytes).unwrap();
        assert_eq!(sendto(&mut k, c, 5002), 1);
        assert_eq!(recvfrom(&mut k, a), (1, 1234));
    }

    #[test]
    fn a_refused_bind_connect_or_send_leaves_the_socket_as_it_was() {
        let (mut k, cg) = with_cgroups();
        let s = udp(&mut k);
        let no = load(&mut k, 18, 8, &to_port(6000, 0));
        assert_eq!(attach(&mut k, cg, no, 8, 0), 0);
        assert_eq!(bind(&mut k, s, 5000), -1, "EPERM");
        assert_eq!(port_of(&mut k, s, GETSOCKNAME), 0);
        assert_eq!(detach(&mut k, cg, no, 8), 0);
        // After the bind: the bind is taken back, its port free again.
        let post = load(&mut k, 9, 12, &[0xb7, 0x95]);
        assert_eq!(attach(&mut k, cg, post, 12, 0), 0);
        assert_eq!(bind(&mut k, s, 5000), -1);
        assert_eq!(port_of(&mut k, s, GETSOCKNAME), 0);
        assert_eq!(detach(&mut k, cg, post, 12), 0);
        assert_eq!(bind(&mut k, s, 5000), 0);
        let t = udp(&mut k);
        assert_eq!(bind(&mut k, t, 5001), 0);
        // A connect and a send refused; a fault said once.
        let no = load(&mut k, 18, 10, &to_port(6000, 0));
        assert_eq!(attach(&mut k, cg, no, 10, 0), 0);
        assert_eq!(connect(&mut k, t, 5000), -1);
        assert_eq!(port_of(&mut k, t, GETPEERNAME), 0);
        let bad = load(&mut k, 18, 14, &[ins(0x61, 2, 1, 200, 0), RET1[0], RET1[1]]);
        assert_eq!(attach(&mut k, cg, bad, 14, 0), 0);
        assert_eq!(sendto(&mut k, t, 5000), -1);
        assert_eq!(sendto(&mut k, t, 5000), -1);
        assert_eq!(said(&k, "program hook"), 1);
        assert_eq!(recvfrom(&mut k, s).0, -11, "nothing sent");
    }

    #[test]
    fn release_programs_run_at_the_last_close_and_refuse_nothing() {
        let (mut k, cg) = with_cgroups();
        let bad = load(&mut k, 9, 34, &[ins(0x61, 2, 1, 200, 0), RET1[0], RET1[1]]);
        assert_eq!(attach(&mut k, cg, bad, 34, 0), 0);
        let s = udp(&mut k);
        let d = call(&mut k, 23, [s as u64, 0, 0, 0, 0, 0]);
        assert_eq!(call(&mut k, CLOSE, [s as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(k.bpf_hook_runs, 0, "not the last close");
        assert_eq!(call(&mut k, CLOSE, [d as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(k.bpf_hook_runs, 1);
        assert_eq!(said(&k, "program hook"), 1);
        // A local socket and a refusing program: closed all the same, nothing run.
        let u = call(&mut k, SOCKET, [1, 2, 0, 0, 0, 0]);
        assert_eq!(call(&mut k, CLOSE, [u as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(k.bpf_hook_runs, 1);
        let no = load(&mut k, 9, 34, &[0xb7, 0x95]);
        assert_eq!(detach(&mut k, cg, bad, 34), 0);
        assert_eq!(attach(&mut k, cg, no, 34, 0), 0);
        let s = udp(&mut k);
        assert_eq!(call(&mut k, CLOSE, [s as u64, 0, 0, 0, 0, 0]), 0);
        assert_eq!(k.bpf_hook_runs, 2);
        assert!(k.bpf_socks.is_empty());
    }

    #[test]
    fn an_option_program_that_leaves_no_length_keeps_the_callers_value_and_the_kernels_answer() {
        let (mut k, cg) = with_cgroups();
        let none = [ins(0x62, 1, 0, 32, 0), RET1[0], RET1[1]];
        let set = load(&mut k, 25, 22, &none);
        let get = load(&mut k, 25, 21, &none);
        let s = tcp(&mut k);
        assert_eq!(attach(&mut k, cg, set, 22, 0), 0);
        assert_eq!(setopt(&mut k, s, SOL_SOCKET, SO_KEEPALIVE, 1), 0);
        assert_eq!(attach(&mut k, cg, get, 21, 0), 0);
        assert_eq!(
            getopt(&mut k, s, SOL_SOCKET, SO_KEEPALIVE, 16),
            (0, 4, vec![1, 0, 0, 0])
        );
    }

    #[test]
    fn a_release_program_runs_as_the_task_that_closes() {
        let (mut k, cg) = with_cgroups();
        let mut a = vec![0u8; 32];
        for (o, v) in [(0, 2u32), (4, 4), (8, 8), (12, 1)] {
            a[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        put(&k, SCRATCH, &a);
        let m = call(&mut k, BPF, [0, SCRATCH, 32, 0, 0, 0]);
        assert!(m >= 0, "the map: {m}");
        let rel = load(
            &mut k,
            9,
            34,
            &[
                ins(0x85, 0, 0, 0, 14), // r0 = pid and tgid
                ins(0x7b, 10, 0, -8, 0),
                ins(0x62, 10, 0, -12, 0),
                ins(0x18, 1, 1, 0, m as i32), // r1 = the map
                0,
                ins(0xbf, 2, 10, 0, 0),
                ins(0x07, 2, 0, 0, -12),
                ins(0xbf, 3, 10, 0, 0),
                ins(0x07, 3, 0, 0, -8),
                ins(0xb7, 4, 0, 0, 0),
                ins(0x85, 0, 0, 0, 2), // map_update_elem
                RET1[0],
                RET1[1],
            ],
        );
        assert_eq!(attach(&mut k, cg, rel, 34, 0), 0);
        let s = udp(&mut k);
        assert_eq!(call(&mut k, CLOSE, [s as u64, 0, 0, 0, 0, 0]), 0);
        assert!(k.bpf_closer.is_none());
        let mut a = vec![0u8; 32];
        a[0..4].copy_from_slice(&(m as u32).to_le_bytes());
        a[8..16].copy_from_slice(&(SCRATCH + 0x100).to_le_bytes());
        a[16..24].copy_from_slice(&(SCRATCH + 0x200).to_le_bytes());
        put(&k, SCRATCH + 0x100, &[0; 4]);
        put(&k, SCRATCH, &a);
        assert_eq!(call(&mut k, BPF, [1, SCRATCH, 32, 0, 0, 0]), 0);
        assert_eq!(get(&k, SCRATCH + 0x200, 8), (1u64 << 32 | 1).to_le_bytes());
    }

    /// A thread with a table of its own that ends closes what only that table held: a socket's
    /// release programs run as it, not as the kernel.
    #[test]
    fn a_release_program_runs_as_the_thread_whose_end_closes() {
        const CLONE: u64 = 220;
        // CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD: a table of its own.
        const NO_FILES: u64 = 0x100 | 0x200 | 0x800 | 0x10000;
        let (mut k, cg) = with_cgroups();
        let mut a = vec![0u8; 32];
        for (o, v) in [(0, 2u32), (4, 4), (8, 8), (12, 1)] {
            a[o..o + 4].copy_from_slice(&v.to_le_bytes());
        }
        put(&k, SCRATCH, &a);
        let m = call(&mut k, BPF, [0, SCRATCH, 32, 0, 0, 0]);
        assert!(m >= 0, "the map: {m}");
        let rel = load(
            &mut k,
            9,
            34,
            &[
                ins(0x85, 0, 0, 0, 14), // r0 = pid and tgid
                ins(0x7b, 10, 0, -8, 0),
                ins(0x62, 10, 0, -12, 0),
                ins(0x18, 1, 1, 0, m as i32), // r1 = the map
                0,
                ins(0xbf, 2, 10, 0, 0),
                ins(0x07, 2, 0, 0, -12),
                ins(0xbf, 3, 10, 0, 0),
                ins(0x07, 3, 0, 0, -8),
                ins(0xb7, 4, 0, 0, 0),
                ins(0x85, 0, 0, 0, 2), // map_update_elem
                RET1[0],
                RET1[1],
            ],
        );
        assert_eq!(attach(&mut k, cg, rel, 34, 0), 0);
        let s = udp(&mut k);
        let frame = |number, args| wasmshim_cpu::SyscallFrame {
            number,
            pc: 0,
            args,
        };
        let flow = k.dispatch(
            1,
            frame(CLONE, [NO_FILES, SCRATCH + 0x8000, 0, 0, 0, 0]),
            &mut Clock,
        );
        let wasmshim_kernel::sched::Flow::Ret(t) = flow else {
            panic!("clone does not return")
        };
        assert!(t > 1, "clone: {}", t as i64);
        // The socket is the thread's alone; its end closes it.
        assert_eq!(call(&mut k, CLOSE, [s as u64, 0, 0, 0, 0, 0]), 0);
        k.exit_thread(t as u32, 0);
        assert!(!k.core.tasks.contains_key(&(t as u32)), "the thread ended");
        assert!(k.bpf_closer.is_none());
        let mut a = vec![0u8; 32];
        a[0..4].copy_from_slice(&(m as u32).to_le_bytes());
        a[8..16].copy_from_slice(&(SCRATCH + 0x100).to_le_bytes());
        a[16..24].copy_from_slice(&(SCRATCH + 0x200).to_le_bytes());
        put(&k, SCRATCH + 0x100, &[0; 4]);
        put(&k, SCRATCH, &a);
        assert_eq!(call(&mut k, BPF, [1, SCRATCH, 32, 0, 0, 0]), 0);
        assert_eq!(get(&k, SCRATCH + 0x200, 8), (1u64 << 32 | t).to_le_bytes());
    }
}
