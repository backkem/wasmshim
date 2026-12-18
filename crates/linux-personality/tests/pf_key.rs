//! A PF_KEY socket (`AF_KEY`, RFC 2367): made as Linux makes one, for a caller with
//! `CAP_NET_ADMIN`, of type `SOCK_RAW` and protocol `PF_KEY_V2`; it opens and closes and does
//! nothing else, every other call on it refused (`EOPNOTSUPP`): no key management is here.

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;

const AF_KEY: u64 = 15;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_CLOEXEC: u64 = 0o2000000;
const PF_KEY_V2: u64 = 2;
const S_IFSOCK: u32 = 0o140000;
const ESOCKTNOSUPPORT: i64 = Errno::ESOCKTNOSUPPORT.0 as i64;
const EPROTONOSUPPORT: i64 = Errno::EPROTONOSUPPORT.0 as i64;

fn key_socket(g: &mut Guest, ty: u64, proto: u64) -> i64 {
    g.syscall(Sysno::socket, &[AF_KEY, ty, proto])
}

#[test]
fn a_pf_key_socket_opens_and_closes_and_does_nothing_else() {
    run(|g| {
        let s = key_socket(g, SOCK_RAW | SOCK_CLOEXEC, PF_KEY_V2);
        assert!(s >= 0, "{s}");
        let buf = g.alloc(128);
        assert_eq!(g.syscall(Sysno::fstat, &[s as u64, buf]), 0);
        assert_eq!(g.u32_at(buf + 16) & 0o170000, S_IFSOCK);
        // An SADB message's header, sent: refused, as is everything else.
        let msg = g.put(&[2, 7, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(g.write(s, msg, 16), -EOPNOTSUPP);
        assert_eq!(g.read(s, buf, 128), -EOPNOTSUPP);
        assert_eq!(
            g.syscall(Sysno::sendto, &[s as u64, msg, 16, 0, 0, 0]),
            -EOPNOTSUPP
        );
        assert_eq!(
            g.syscall(Sysno::recvfrom, &[s as u64, buf, 128, 0x40, 0, 0]),
            -EOPNOTSUPP
        );
        assert_eq!(g.close(s), 0);
        assert_eq!(key_socket(g, SOCK_DGRAM, PF_KEY_V2), -ESOCKTNOSUPPORT);
        assert_eq!(key_socket(g, SOCK_RAW, 1), -EPROTONOSUPPORT);
        // Without `CAP_NET_ADMIN`, none.
        let child = g.fork(|c| {
            assert_eq!(c.syscall(Sysno::setuid, &[1000]), 0);
            let r = key_socket(c, SOCK_RAW, PF_KEY_V2);
            c.exit(if r == -EPERM { 0 } else { 1 });
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}
