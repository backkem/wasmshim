//! The node's interfaces as the tools of a Linux system read them: `/proc/net/dev`,
//! `/proc/net/route` and `/proc/net/if_inet6` (`ifconfig`, `route`, `netstat -i`), and the
//! interface ioctls (`SIOCGIF*`, netdevice(7)). Each test states what Linux gives.

mod support;

use support::*;
use wasmshim_linux::{Config, NetInterface};
use wasmshim_linux_abi::consts::open::O_RDONLY;

const AF_INET: u64 = 2;
const SOCK_DGRAM: u64 = 2;
const SIOCGIFCONF: u64 = 0x8912;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCGIFADDR: u64 = 0x8915;
const SIOCGIFBRDADDR: u64 = 0x8919;
const SIOCGIFNETMASK: u64 = 0x891b;
const SIOCGIFMTU: u64 = 0x8921;
const SIOCGIFHWADDR: u64 = 0x8927;
const SIOCGIFINDEX: u64 = 0x8933;
const SIOCGIFTXQLEN: u64 = 0x8942;
const SIOCADDRT: u64 = 0x890b;

/// A machine with one interface besides `lo`.
fn machine() -> Machine {
    let eth0 =
        NetInterface::parse("eth0,mac=02:00:00:00:05:01,addr=10.0.0.160/24,addr=fd00:1a::a0/64")
            .unwrap();
    let base = Machine::default();
    Machine {
        config: Config {
            interfaces: vec![eth0],
            ..base.config
        },
        ..base
    }
}

fn read_file(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let mut out = Vec::new();
    loop {
        let chunk = g.read_vec(fd, 4096);
        if chunk.is_empty() {
            break;
        }
        out.extend(chunk);
    }
    g.close(fd);
    String::from_utf8(out).unwrap()
}

/// `struct ifreq` for `name`, the union zero.
fn ifreq(g: &mut Guest, name: &str) -> u64 {
    let mut b = [0u8; 40];
    b[..name.len()].copy_from_slice(name.as_bytes());
    g.put(&b)
}

#[test]
fn proc_net_lists_the_interfaces_and_routes() {
    let out = machine().run(|g| {
        let dev = read_file(g, "/proc/net/dev");
        let lines: Vec<&str> = dev.lines().collect();
        assert_eq!(lines.len(), 4, "{dev}");
        assert!(lines[0].starts_with("Inter-|   Receive"));
        assert!(lines[2].starts_with("    lo:       0       0"), "{dev}");
        assert!(lines[3].starts_with("  eth0:"), "{dev}");

        // The subnet route only: the interfaces know no gateway. Each line is 127 columns.
        let route = read_file(g, "/proc/net/route");
        let lines: Vec<&str> = route.lines().collect();
        assert_eq!(lines.len(), 2, "{route}");
        assert!(lines.iter().all(|l| l.len() == 127));
        assert!(lines[0].starts_with("Iface\tDestination\tGateway \tFlags"));
        assert!(
            lines[1].starts_with("eth0\t0000000A\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0"),
            "{route}"
        );

        let v6 = read_file(g, "/proc/net/if_inet6");
        assert_eq!(
            v6,
            "00000000000000000000000000000001 01 80 10 80       lo\n\
             fd00001a0000000000000000000000a0 02 40 00 80     eth0\n"
        );
    });
    assert_eq!(out.status.shell_code(), 0);
}

#[test]
fn the_interface_ioctls_answer_as_linux_does() {
    let out = machine().run(|g| {
        let fd = g.syscall(Sysno::socket, &[AF_INET, SOCK_DGRAM, 0]) as u64;
        let ioctl = |g: &mut Guest, req: u64, name: &str| -> (i64, Vec<u8>) {
            let r = ifreq(g, name);
            let rc = g.syscall(Sysno::ioctl, &[fd, req, r]);
            (rc, g.bytes(r, 40))
        };
        let (rc, r) = ioctl(g, SIOCGIFADDR, "eth0");
        assert_eq!(
            (rc, &r[16..18], &r[20..24]),
            (0, &[2u8, 0][..], &[10u8, 0, 0, 160][..])
        );
        let (_, r) = ioctl(g, SIOCGIFNETMASK, "eth0");
        assert_eq!(&r[20..24], &[255, 255, 255, 0]);
        let (_, r) = ioctl(g, SIOCGIFBRDADDR, "eth0");
        assert_eq!(&r[20..24], &[10, 0, 0, 255]);
        let (_, r) = ioctl(g, SIOCGIFHWADDR, "eth0");
        assert_eq!(
            (&r[16..18], &r[18..24]),
            (&[1u8, 0][..], &[2u8, 0, 0, 0, 5, 1][..])
        );
        let (_, r) = ioctl(g, SIOCGIFFLAGS, "eth0");
        assert_eq!(u16::from_le_bytes([r[16], r[17]]), 0x1043);
        let (_, r) = ioctl(g, SIOCGIFFLAGS, "lo");
        assert_eq!(u16::from_le_bytes([r[16], r[17]]), 0x49);
        let (_, r) = ioctl(g, SIOCGIFMTU, "eth0");
        assert_eq!(u32::from_le_bytes([r[16], r[17], r[18], r[19]]), 1500);
        let (_, r) = ioctl(g, SIOCGIFINDEX, "eth0");
        assert_eq!(u32::from_le_bytes([r[16], r[17], r[18], r[19]]), 2);
        let (_, r) = ioctl(g, SIOCGIFTXQLEN, "lo");
        assert_eq!(u32::from_le_bytes([r[16], r[17], r[18], r[19]]), 1000);
        // An interface nobody has; a change of address or route (only the provider's to make).
        assert_eq!(
            ioctl(g, SIOCGIFADDR, "wlan0").0,
            -i64::from(Errno::ENODEV.0)
        );
        assert_eq!(ioctl(g, SIOCSIFADDR, "eth0").0, -i64::from(Errno::EPERM.0));
        assert_eq!(ioctl(g, SIOCADDRT, "eth0").0, -i64::from(Errno::EPERM.0));

        // SIOCGIFCONF: the length every IPv4 address needs, then the entries in a buffer.
        let conf = g.put(&[0u8; 16]);
        assert_eq!(g.syscall(Sysno::ioctl, &[fd, SIOCGIFCONF, conf]), 0);
        assert_eq!(g.i32_at(conf), 80);
        let buf = g.alloc(80);
        let mut head = [0u8; 16];
        head[..4].copy_from_slice(&80i32.to_le_bytes());
        head[8..].copy_from_slice(&buf.to_le_bytes());
        g.write_mem(conf, &head);
        assert_eq!(g.syscall(Sysno::ioctl, &[fd, SIOCGIFCONF, conf]), 0);
        let entries = g.bytes(buf, 80);
        assert_eq!(&entries[..3], b"lo\0");
        assert_eq!(&entries[40..45], b"eth0\0");
        assert_eq!(&entries[60..64], &[10, 0, 0, 160]);
    });
    assert_eq!(out.status.shell_code(), 0);
}

/// A uevent socket (`NETLINK_KOBJECT_UEVENT`), as a hotplug listener opens one: made, bound to
/// every group (the protocol has one, so `getsockname` shows group 1), its protocol read back,
/// and nothing to read: no device is added and no `uevent` written. A protocol the kernel has no family for is
/// `EPROTONOSUPPORT`.
#[test]
fn a_uevent_socket_binds_and_hears_nothing() {
    const AF_NETLINK: u64 = 16;
    const NETLINK_KOBJECT_UEVENT: u64 = 15;
    const SOCK_NONBLOCK: u64 = 0o4000;
    run(|g| {
        let s = g.syscall(
            Sysno::socket,
            &[
                AF_NETLINK,
                SOCK_DGRAM | SOCK_NONBLOCK,
                NETLINK_KOBJECT_UEVENT,
            ],
        );
        assert!(s >= 0, "{s}");
        let mut addr = 16u16.to_le_bytes().to_vec();
        addr.extend([0, 0]);
        addr.extend(0u32.to_le_bytes());
        addr.extend(u32::MAX.to_le_bytes());
        let a = g.put(&addr);
        assert_eq!(g.syscall(Sysno::bind, &[s as u64, a, 12]), 0);
        let name = g.alloc(12);
        let len = g.put(&12u32.to_le_bytes());
        assert_eq!(g.syscall(Sysno::getsockname, &[s as u64, name, len]), 0);
        assert_eq!(g.u32_at(name + 8), 1);
        let val = g.alloc(4);
        let vlen = g.put(&4u32.to_le_bytes());
        assert_eq!(
            g.syscall(Sysno::getsockopt, &[s as u64, 1, 38, val, vlen]),
            0
        );
        assert_eq!(g.u32_at(val), 15);
        let buf = g.alloc(256);
        assert_eq!(g.read(s, buf, 256), -11);
        assert_eq!(g.write(s, buf, 32), 32);
        assert_eq!(g.read(s, buf, 256), -11);
        assert_eq!(g.syscall(Sysno::socket, &[AF_NETLINK, SOCK_DGRAM, 16]), -93);
    });
}
