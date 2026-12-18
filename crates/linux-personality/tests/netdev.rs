//! The node's interfaces as the tools of a Linux system read them: `/proc/net/dev`,
//! `/proc/net/route` and `/proc/net/if_inet6` (`ifconfig`, `route`, `netstat -i`), and the
//! interface ioctls (`SIOCGIF*`, netdevice(7)). Each test states what Linux gives.

mod support;

use support::*;
use wasmshim_linux::{Config, NetInterface};
use wasmshim_linux_abi::consts::open::{O_RDONLY, O_WRONLY};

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

/// `/sys/class/net` links each interface to its directory under `/sys/devices/virtual/net`,
/// which holds its attributes from the table rtnetlink answers from: `lo` and the configured
/// `eth0`, each value as Linux prints it. Nothing there changes an interface.
#[test]
fn sys_class_net_shows_the_interfaces() {
    let out = machine().run(|g| {
        let fd = g.open("/sys/class/net", O_RDONLY);
        let mut names: Vec<(String, u8)> = g.list_dir(fd);
        g.close(fd);
        names.retain(|(n, _)| !n.starts_with('.'));
        names.sort();
        assert_eq!(names, [("eth0".into(), 10), ("lo".into(), 10)]);
        assert_eq!(
            g.readlink("/sys/class/net/lo").1,
            b"../../devices/virtual/net/lo"
        );
        assert_eq!(
            g.readlink("/sys/class/net/eth0/subsystem").1,
            b"../../../../class/net"
        );
        let attr =
            |g: &mut Guest, i: &str, a: &str| read_file(g, &format!("/sys/class/net/{i}/{a}"));
        for (a, lo, eth0) in [
            ("ifindex", "1\n", "2\n"),
            ("iflink", "1\n", "2\n"),
            ("type", "772\n", "1\n"),
            ("address", "00:00:00:00:00:00\n", "02:00:00:00:05:01\n"),
            ("broadcast", "00:00:00:00:00:00\n", "ff:ff:ff:ff:ff:ff\n"),
            ("addr_len", "6\n", "6\n"),
            ("mtu", "65536\n", "1500\n"),
            ("flags", "0x9\n", "0x1003\n"),
            ("operstate", "unknown\n", "up\n"),
            ("carrier", "1\n", "1\n"),
            ("tx_queue_len", "1000\n", "1000\n"),
            ("ifalias", "", ""),
            ("dev_id", "0x0\n", "0x0\n"),
            ("threaded", "0\n", "0\n"),
            (
                "uevent",
                "INTERFACE=lo\nIFINDEX=1\n",
                "INTERFACE=eth0\nIFINDEX=2\n",
            ),
        ] {
            assert_eq!((a, attr(g, "lo", a).as_str()), (a, lo));
            assert_eq!((a, attr(g, "eth0", a).as_str()), (a, eth0));
        }
        assert_eq!(attr(g, "lo", "name_assign_type"), "2\n");
        // How eth0 was named is the provider's: Linux answers EINVAL for a name of unknown origin.
        assert_eq!(
            g.stat("/sys/class/net/eth0/name_assign_type").0,
            -i64::from(Errno::ENOENT.0)
        );
        // lo's directory, as Linux 6.12 lists it, but for what is left out.
        let fd = g.open("/sys/class/net/lo/", O_RDONLY);
        let mut entries: Vec<String> = g.list_dir(fd).into_iter().map(|(n, _)| n).collect();
        g.close(fd);
        entries.retain(|n| !n.starts_with('.'));
        entries.sort();
        assert_eq!(
            entries.join(" "),
            "addr_assign_type addr_len address broadcast carrier carrier_changes dev_id dev_port \
             dormant flags gro_flush_timeout ifalias ifindex iflink link_mode mtu \
             name_assign_type napi_defer_hard_irqs netdev_group operstate proto_down subsystem \
             testing threaded tx_queue_len type uevent"
        );
        // Read-only: the interfaces are the provider's (Linux lets root write mtu). The machine
        // mounts /sys read-only; a sysfs mounted writable shows the files' own refusal.
        let (r, st) = g.stat("/sys/devices/virtual/net/eth0/mtu");
        assert_eq!((r, st.mode & 0o170777), (0, 0o100444));
        assert_eq!(
            g.open("/sys/class/net/eth0/mtu", O_WRONLY),
            -i64::from(Errno::EROFS.0)
        );
        assert_eq!(g.mkdir("/tmp/sys", 0o755), 0);
        let (src, target, fstype) = (g.cstr("sysfs"), g.cstr("/tmp/sys"), g.cstr("sysfs"));
        assert_eq!(g.syscall(Sysno::mount, &[src, target, fstype, 0, 0]), 0);
        assert_eq!(read_file(g, "/tmp/sys/class/net/eth0/mtu"), "1500\n");
        assert_eq!(
            g.open("/tmp/sys/class/net/eth0/mtu", O_WRONLY),
            -i64::from(Errno::EACCES.0)
        );
        assert_eq!(
            g.stat("/sys/class/net/wlan0").0,
            -i64::from(Errno::ENOENT.0)
        );
        assert_eq!(
            g.stat("/sys/class/net/lo/statistics").0,
            -i64::from(Errno::ENOENT.0)
        );
        let fd = g.open("/sys/class", O_RDONLY);
        let classes = g.list_dir(fd);
        g.close(fd);
        assert!(classes.iter().any(|(n, _)| n == "net"), "{classes:?}");
    });
    assert_eq!(out.status.shell_code(), 0);
}

/// One netlink message: header and body.
fn nlmsg(ty: u16, flags: u16, seq: u32, body: &[u8]) -> Vec<u8> {
    let mut m = ((16 + body.len()) as u32).to_le_bytes().to_vec();
    m.extend(ty.to_le_bytes());
    m.extend(flags.to_le_bytes());
    m.extend(seq.to_le_bytes());
    m.extend(0u32.to_le_bytes());
    m.extend(body);
    m.resize((m.len() + 3) & !3, 0);
    m
}

/// Sends `m` on `s` and reads back each datagram it brings: `(type, seq, error)` for each
/// message, the error being `NLMSG_ERROR`'s code (0 an acknowledgement).
fn exchange(g: &mut Guest, s: i64, m: &[u8]) -> Vec<(u16, u32, Option<i32>)> {
    let p = g.put(m);
    assert_eq!(g.write(s, p, m.len() as u64), m.len() as i64);
    let buf = g.alloc(8192);
    let mut out = Vec::new();
    loop {
        let n = g.read(s, buf, 8192);
        if n < 0 {
            assert_eq!(n, -11);
            return out;
        }
        let d = g.bytes(buf, n);
        let mut at = 0;
        while at + 16 <= d.len() {
            let len = u32::from_le_bytes(d[at..at + 4].try_into().unwrap()) as usize;
            let ty = u16::from_le_bytes([d[at + 4], d[at + 5]]);
            let seq = u32::from_le_bytes(d[at + 8..at + 12].try_into().unwrap());
            let err =
                (ty == 2).then(|| i32::from_le_bytes(d[at + 16..at + 20].try_into().unwrap()));
            out.push((ty, seq, err));
            at += (len + 3) & !3;
        }
    }
}

/// An XFRM socket (`NETLINK_XFRM`), as a network service opens one to clear the database of
/// security associations and policies at its start: the flushes taken, acknowledged only when
/// asked; dumps empty; the counts answered; a new association refused (no IPsec transform);
/// every message refused without `CAP_NET_ADMIN`.
#[test]
fn an_xfrm_socket_sees_an_empty_database() {
    const AF_NETLINK: u64 = 16;
    const SOCK_RAW: u64 = 3;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const NETLINK_XFRM: u64 = 6;
    const ACK: u16 = 1 | 4;
    const DUMP: u16 = 1 | 0x300;
    let out = run(|g| {
        let s = g.syscall(
            Sysno::socket,
            &[AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, NETLINK_XFRM],
        );
        assert!(s >= 0, "{s}");
        assert_eq!(
            exchange(g, s, &nlmsg(28, ACK, 1, &[255])),
            [(2, 1, Some(0))]
        );
        assert_eq!(exchange(g, s, &nlmsg(28, 1, 2, &[255])), []);
        assert_eq!(exchange(g, s, &nlmsg(29, ACK, 3, &[])), [(2, 3, Some(0))]);
        assert_eq!(exchange(g, s, &nlmsg(29, 1, 4, &[])), []);
        // A flush shorter than its structure.
        assert_eq!(
            exchange(g, s, &nlmsg(28, ACK, 13, &[])),
            [(2, 13, Some(-22))]
        );
        // Dumps, of any body, hold nothing; a get by key finds nothing.
        assert_eq!(exchange(g, s, &nlmsg(18, DUMP, 5, &[])), [(3, 5, None)]);
        assert_eq!(exchange(g, s, &nlmsg(21, DUMP, 6, &[])), [(3, 6, None)]);
        assert_eq!(
            exchange(g, s, &nlmsg(18, ACK, 14, &[0; 24])),
            [(2, 14, Some(-3))]
        );
        // The counts, byte for byte as Linux 6.12 gave them at boot.
        let counts = |g: &mut Guest, ty: u16| {
            let m = nlmsg(ty, 1, 7, &[0; 4]);
            let p = g.put(&m);
            assert_eq!(g.write(s, p, m.len() as u64), m.len() as i64);
            let buf = g.alloc(256);
            let n = g.read(s, buf, 256);
            assert!(n > 16, "{n}");
            let d = g.bytes(buf, n);
            (u16::from_le_bytes([d[4], d[5]]), d[16..].to_vec())
        };
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let (ty, sad) = counts(g, 35);
        assert_eq!(
            (ty, hex(&sad)),
            (
                34,
                "0000000008000100000000000c0002000800000000001000".to_string()
            )
        );
        let (ty, spd) = counts(g, 37);
        assert_eq!(
            (ty, hex(&spd)),
            (
                36,
                "000000001c000100000000000000000000000000000000000000000000000000\
                 0c000200070000000000100006000300202000000600040080800000"
                    .to_string()
            )
        );
        assert_eq!(
            exchange(g, s, &nlmsg(16, ACK, 9, &[0; 8])),
            [(2, 9, Some(-95))]
        );
        assert_eq!(
            exchange(g, s, &nlmsg(99, ACK, 10, &[])),
            [(2, 10, Some(-22))]
        );
        assert_eq!(g.syscall(Sysno::setresuid, &[65534, 65534, 65534]), 0);
        assert_eq!(
            exchange(g, s, &nlmsg(28, ACK, 11, &[255])),
            [(2, 11, Some(-1))]
        );
        assert_eq!(
            exchange(g, s, &nlmsg(18, DUMP, 12, &[0; 24])),
            [(2, 12, Some(-1))]
        );
    });
    assert_eq!(out.status.shell_code(), 0);
}

/// Answers a socket never reads stop at its receive buffer: those past it are dropped, the
/// drop said once (`ENOBUFS`) after what was queued is read, and the socket answers again
/// (netlink(7)). One rule for a route socket's dumps and an XFRM socket's acknowledgements, as
/// for uevents.
#[test]
fn unread_answers_stop_at_the_receive_buffer() {
    const AF_NETLINK: u64 = 16;
    const SOCK_RAW: u64 = 3;
    const SOCK_NONBLOCK: u64 = 0o4000;
    const NETLINK_XFRM: u64 = 6;
    const SOL_SOCKET: u64 = 1;
    const SO_RCVBUF: u64 = 8;
    const ENOBUFS: i64 = -105;
    const EAGAIN: i64 = -11;
    let out = machine().run(|g| {
        let route = g.syscall(Sysno::socket, &[AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, 0]);
        let xfrm = g.syscall(
            Sysno::socket,
            &[AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, NETLINK_XFRM],
        );
        assert!(route >= 0 && xfrm >= 0, "{route} {xfrm}");
        // The least buffer: one dump (its links and its end) is queued, the rest dropped.
        let one = g.put(&1i32.to_le_bytes());
        assert_eq!(
            g.syscall(
                Sysno::setsockopt,
                &[route as u64, SOL_SOCKET, SO_RCVBUF, one, 4]
            ),
            0
        );
        let dump = nlmsg(18, 1 | 0x300, 1, &[0; 16]);
        let p = g.put(&dump);
        for _ in 0..3 {
            assert_eq!(g.write(route, p, dump.len() as u64), dump.len() as i64);
        }
        let buf = g.alloc(8192);
        let mut types = Vec::new();
        let ends = loop {
            let n = g.read(route, buf, 8192);
            if n < 0 {
                break n;
            }
            types.push(u16::from_le_bytes([g.bytes(buf, 6)[4], g.bytes(buf, 6)[5]]));
        };
        assert_eq!((types, ends), (vec![16, 3], ENOBUFS));
        assert_eq!(g.read(route, buf, 8192), EAGAIN, "said once");
        assert_eq!(g.write(route, p, dump.len() as u64), dump.len() as i64);
        assert!(g.read(route, buf, 8192) > 0, "answered again");
        // The default buffer: a flush acknowledged many times, never read, keeps some.
        let flush = nlmsg(28, 1 | 4, 2, &[255]);
        let p = g.put(&flush);
        for _ in 0..400 {
            assert_eq!(g.write(xfrm, p, flush.len() as u64), flush.len() as i64);
        }
        let mut acks = 0;
        let ends = loop {
            let n = g.read(xfrm, buf, 8192);
            if n < 0 {
                break n;
            }
            acks += 1;
        };
        assert!((50..400).contains(&acks), "{acks}");
        assert_eq!(ends, ENOBUFS);
        assert_eq!(g.read(xfrm, buf, 8192), EAGAIN);
    });
    assert_eq!(out.status.shell_code(), 0);
}
