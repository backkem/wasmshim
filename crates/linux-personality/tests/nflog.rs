//! nfnetlink_log's configuration as a guest sees it (`NETLINK_NETFILTER`, the uapi headers
//! `linux/netfilter/nfnetlink.h` and `nfnetlink_log.h`), with the feature `netfilter`: log
//! groups bound, held by their socket, refused to others and freed, each answer as Linux 6.12
//! gave it. Without the feature, the protocol is not there. The configuration's own rules are
//! the tests of the personality's `nflog`.

mod support;

use support::*;

const AF_NETLINK: u64 = 16;
const SOCK_RAW: u64 = 3;
const NETLINK_NFLOG: u64 = 5;
const NETLINK_NETFILTER: u64 = 12;
const EPROTONOSUPPORT: i64 = -93;

/// `NETLINK_NFLOG`, the old ULOG target's protocol, is not there with the feature or without.
#[test]
fn the_old_log_protocol_is_not_there() {
    let out = run(|g| {
        let s = g.syscall(Sysno::socket, &[AF_NETLINK, SOCK_RAW, NETLINK_NFLOG]);
        assert_eq!(s, EPROTONOSUPPORT);
        if !cfg!(feature = "netfilter") {
            let s = g.syscall(Sysno::socket, &[AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER]);
            assert_eq!(s, EPROTONOSUPPORT);
        }
    });
    assert_eq!(out.status.shell_code(), 0);
}

#[cfg(feature = "netfilter")]
mod with {
    use super::*;

    const SOCK_NONBLOCK: u64 = 0o4000;
    /// `NFNL_SUBSYS_ULOG << 8 | NFULNL_MSG_CONFIG`.
    const CONFIG: u16 = 4 << 8 | 1;
    const REQUEST: u16 = 1;
    const ACK: u16 = 4;
    const BIND: u8 = 1;
    const UNBIND: u8 = 2;
    const PF_BIND: u8 = 3;
    const PF_UNBIND: u8 = 4;
    const EPERM: i32 = -1;
    const ENODEV: i32 = -19;
    const EBUSY: i32 = -16;
    const EINVAL: i32 = -22;
    const ENOTSUPP: i32 = -524;

    fn attr(ty: u16, v: &[u8]) -> Vec<u8> {
        let mut a = ((4 + v.len()) as u16).to_le_bytes().to_vec();
        a.extend(ty.to_le_bytes());
        a.extend(v);
        a.resize((a.len() + 3) & !3, 0);
        a
    }

    /// A message of `ty` for `group` with `attrs`, after `nfgenmsg` of family `family`.
    fn message(ty: u16, flags: u16, seq: u32, family: u8, group: u16, attrs: &[u8]) -> Vec<u8> {
        let mut body = vec![family, 0];
        body.extend(group.to_be_bytes());
        body.extend(attrs);
        let mut m = ((16 + body.len()) as u32).to_le_bytes().to_vec();
        m.extend(ty.to_le_bytes());
        m.extend(flags.to_le_bytes());
        m.extend(seq.to_le_bytes());
        m.extend(0u32.to_le_bytes());
        m.extend(body);
        m
    }

    fn command(c: u8) -> Vec<u8> {
        attr(1, &[c])
    }

    /// Sends `m` on `s` and reads back what it brings: each `NLMSG_ERROR`'s (seq, code).
    fn exchange(g: &mut Guest, s: i64, m: &[u8]) -> Vec<(u32, i32)> {
        let p = g.put(m);
        assert_eq!(g.write(s, p, m.len() as u64), m.len() as i64);
        let buf = g.alloc(4096);
        let mut out = Vec::new();
        loop {
            let n = g.read(s, buf, 4096);
            if n < 0 {
                assert_eq!(n, -11);
                return out;
            }
            let d = g.bytes(buf, n);
            assert_eq!(u16::from_le_bytes([d[4], d[5]]), 2, "an NLMSG_ERROR");
            let seq = u32::from_le_bytes(d[8..12].try_into().unwrap());
            out.push((seq, i32::from_le_bytes(d[16..20].try_into().unwrap())));
        }
    }

    fn socket(g: &mut Guest) -> i64 {
        let s = g.syscall(
            Sysno::socket,
            &[AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, NETLINK_NETFILTER],
        );
        assert!(s >= 0, "{s}");
        s
    }

    /// The configuration a network service gives at its start: the protocol families bound,
    /// groups bound with their copy mode and settings, unacknowledged unless asked; then each
    /// refusal as Linux 6.12 gave it, and a group freed by an unbind and by a close.
    #[test]
    fn log_groups_are_bound_held_and_freed() {
        let out = run(|g| {
            let a = socket(g);
            let b = socket(g);
            let cfg =
                |seq, group, attrs: &[u8]| message(CONFIG, REQUEST | ACK, seq, 0, group, attrs);
            // The families, twice, and with no acknowledgement asked, none.
            assert_eq!(exchange(g, a, &cfg(1, 0, &command(PF_UNBIND))), [(1, 0)]);
            assert_eq!(exchange(g, a, &cfg(2, 0, &command(PF_BIND))), [(2, 0)]);
            assert_eq!(exchange(g, a, &cfg(3, 0, &command(PF_BIND))), [(3, 0)]);
            let quiet = message(CONFIG, REQUEST, 4, 2, 0, &command(PF_BIND));
            assert_eq!(exchange(g, a, &quiet), []);
            // Three groups bound, as a service binds them, without acknowledgements; one with
            // its settings in the same message.
            let mut mode = 0xffffu32.to_be_bytes().to_vec();
            mode.extend([2, 0]);
            for group in [0, 1, 2] {
                let mut attrs = command(BIND);
                if group == 2 {
                    attrs.extend(attr(2, &mode));
                    attrs.extend(attr(4, &100u32.to_be_bytes()));
                    attrs.extend(attr(6, &1u16.to_be_bytes()));
                }
                let m = message(CONFIG, REQUEST, 5, 0, group, &attrs);
                assert_eq!(exchange(g, a, &m), []);
            }
            // Settings alone to a group it holds; no attribute at all.
            let qthresh = attr(5, &10u32.to_be_bytes());
            assert_eq!(exchange(g, a, &cfg(6, 1, &qthresh)), [(6, 0)]);
            assert_eq!(exchange(g, a, &cfg(7, 9, &[])), [(7, 0)]);
            // Its own group again; another socket's group, for anything; no group; an unknown
            // command; another ULOG message; another subsystem; an unknown one.
            assert_eq!(exchange(g, a, &cfg(8, 0, &command(BIND))), [(8, EBUSY)]);
            assert_eq!(exchange(g, b, &cfg(9, 0, &command(BIND))), [(9, EPERM)]);
            assert_eq!(exchange(g, b, &cfg(10, 0, &command(UNBIND))), [(10, EPERM)]);
            assert_eq!(exchange(g, b, &cfg(11, 1, &qthresh)), [(11, EPERM)]);
            assert_eq!(
                exchange(g, b, &cfg(12, 5, &command(UNBIND))),
                [(12, ENODEV)]
            );
            assert_eq!(exchange(g, b, &cfg(13, 5, &qthresh)), [(13, ENODEV)]);
            assert_eq!(exchange(g, a, &cfg(14, 0, &command(9))), [(14, ENOTSUPP)]);
            for (seq, ty) in [(15, 4 << 8), (16, 1 << 8 | 1), (17, 9 << 8)] {
                let m = message(ty, REQUEST | ACK, seq, 0, 0, &command(BIND));
                assert_eq!(exchange(g, b, &m), [(seq, EINVAL)]);
            }
            // An unbind frees a group for another socket.
            assert_eq!(exchange(g, a, &cfg(18, 1, &command(UNBIND))), [(18, 0)]);
            assert_eq!(exchange(g, b, &cfg(19, 1, &command(BIND))), [(19, 0)]);
            // A close frees what the socket held: another takes its groups.
            let c = socket(g);
            assert_eq!(g.close(a), 0);
            for (seq, group) in [(20, 0), (21, 2)] {
                assert_eq!(exchange(g, c, &cfg(seq, group, &command(BIND))), [(seq, 0)]);
            }
            assert_eq!(exchange(g, c, &cfg(22, 1, &command(BIND))), [(22, EPERM)]);
            // Without CAP_NET_ADMIN, every message is refused.
            assert_eq!(g.syscall(Sysno::setresuid, &[65534, 65534, 65534]), 0);
            assert_eq!(
                exchange(g, c, &cfg(23, 0, &command(PF_BIND))),
                [(23, EPERM)]
            );
            assert_eq!(exchange(g, c, &cfg(24, 0, &command(UNBIND))), [(24, EPERM)]);
        });
        assert_eq!(out.status.shell_code(), 0);
    }
}
