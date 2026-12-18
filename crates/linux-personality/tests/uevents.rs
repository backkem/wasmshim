//! The devices in `/sys` and their uevents, as a device manager in user space finds them: the
//! links of `/sys/class`, `/sys/block` and `/sys/dev` to each device's directory, its `dev` and
//! `uevent`, the message a write of an action to `uevent` sends to a listening socket (with the
//! kernel's address and credentials), a loop device's messages when it is added and removed, a
//! listener's receive buffer filling, a loop device's two queue settings, and with the `drm`
//! feature an attached display's devices. Each compared with what Linux 6.12 was seen to do,
//! but the display's, which are from knowledge (gk).

mod support;

use support::*;
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_RDONLY, O_WRONLY};

const AF_NETLINK: u64 = 16;
const SOCK_DGRAM: u64 = 2;
const SOCK_NONBLOCK: u64 = 0o4000;
const NETLINK_KOBJECT_UEVENT: u64 = 15;
const SOL_SOCKET: u64 = 1;
const SO_RCVBUF: u64 = 8;
const SO_PASSCRED: u64 = 16;
const EACCES: i64 = 13;
const EAGAIN: i64 = 11;
const EEXIST: i64 = 17;
const EINVAL: i64 = 22;
const ENOBUFS: i64 = 105;
const ENODEV: i64 = 19;
const ENOMEM: i64 = 12;
const LOOP_CTL_ADD: u64 = 0x4C80;
const LOOP_CTL_REMOVE: u64 = 0x4C81;

fn read_file(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let bytes = g.read_vec(fd, 4096);
    g.close(fd);
    String::from_utf8(bytes).unwrap()
}

/// Writes `data` to the file at `path`: what the write returned (or the open's error).
fn write_file(g: &mut Guest, path: &str, data: &[u8]) -> i64 {
    let fd = g.open(path, O_WRONLY);
    if fd < 0 {
        return fd;
    }
    let r = g.write_all(fd, data);
    g.close(fd);
    r
}

fn setsockopt(g: &mut Guest, s: i64, opt: u64, v: u32) -> i64 {
    let val = g.put(&v.to_le_bytes());
    g.syscall(Sysno::setsockopt, &[s as u64, SOL_SOCKET, opt, val, 4])
}

fn getsockopt(g: &mut Guest, s: i64, opt: u64) -> u32 {
    let val = g.alloc(4);
    let len = g.put(&4u32.to_le_bytes());
    assert_eq!(
        g.syscall(Sysno::getsockopt, &[s as u64, SOL_SOCKET, opt, val, len]),
        0
    );
    g.u32_at(val)
}

/// `/sys` made writable: the machine mounts it read-only, a device manager's system mounts its
/// own.
fn sys_writable(g: &mut Guest) {
    const MS_REMOUNT: u64 = 32;
    let (s, t) = (g.cstr("sysfs"), g.cstr("/sys"));
    assert_eq!(g.syscall(Sysno::mount, &[s, t, 0, MS_REMOUNT, 0]), 0);
}

/// A non-blocking uevent socket bound to its group, as a device manager opens one.
fn listener(g: &mut Guest) -> i64 {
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
    addr.extend(1u32.to_le_bytes());
    let a = g.put(&addr);
    assert_eq!(g.syscall(Sysno::bind, &[s as u64, a, 12]), 0);
    s
}

/// One message received by `recvmsg`, its variables split at each NUL: (the message or the
/// error, its source's `nl_pid` and `nl_groups`, the credentials' uid if a control message
/// carried them).
struct Received {
    message: Result<Vec<String>, i64>,
    source: (u32, u32),
    cred_uid: Option<u32>,
}

fn receive(g: &mut Guest, s: i64) -> Received {
    let buf = g.alloc(4096);
    let name = g.alloc(12);
    let control = g.alloc(64);
    let iov = g.put(&[buf.to_le_bytes(), 4096u64.to_le_bytes()].concat());
    let mut hdr = Vec::new();
    for v in [name, 12, iov, 1, control, 64, 0] {
        hdr.extend(v.to_le_bytes());
    }
    let msg = g.put(&hdr);
    let n = g.syscall(Sysno::recvmsg, &[s as u64, msg, 0]);
    if n < 0 {
        return Received {
            message: Err(n),
            source: (0, 0),
            cred_uid: None,
        };
    }
    let text = String::from_utf8(g.bytes(buf, n)).unwrap();
    let controllen = g.u64_at(msg + 40);
    // `SCM_CREDENTIALS` (level 1, type 2): pid, uid, gid after the 16-byte header.
    let cred_uid = (controllen >= 28 && g.u32_at(control + 8) == 1 && g.u32_at(control + 12) == 2)
        .then(|| g.u32_at(control + 20));
    Received {
        message: Ok(text
            .split('\0')
            .filter(|v| !v.is_empty())
            .map(String::from)
            .collect()),
        source: (g.u32_at(name + 4), g.u32_at(name + 8)),
        cred_uid,
    }
}

/// A message's variables without its sequence number, and that number.
fn without_seqnum(mut m: Vec<String>) -> (Vec<String>, u64) {
    let last = m.pop().unwrap();
    let seq = last.strip_prefix("SEQNUM=").unwrap().parse().unwrap();
    (m, seq)
}

fn strings(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// `/sys/class`, `/sys/block` and `/sys/dev` link to each device's directory; that holds `dev`,
/// `uevent` and `subsystem`, and the built-in `/dev` has the same devices.
#[test]
fn devices_in_sys() {
    run(|g| {
        let class = g.open("/sys/class/mem", O_RDONLY);
        let mut names: Vec<String> = g
            .list_dir(class)
            .into_iter()
            .map(|(n, _)| n)
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        g.close(class);
        assert_eq!(
            names,
            strings(&["full", "kmsg", "null", "random", "urandom", "zero"])
        );
        for (link, target) in [
            ("/sys/class/mem/null", "../../devices/virtual/mem/null"),
            (
                "/sys/class/misc/loop-control",
                "../../devices/virtual/misc/loop-control",
            ),
            ("/sys/block/loop0", "../devices/virtual/block/loop0"),
            ("/sys/dev/char/1:3", "../../devices/virtual/mem/null"),
            ("/sys/dev/block/7:0", "../../devices/virtual/block/loop0"),
            (
                "/sys/devices/virtual/tty/console/subsystem",
                "../../../../class/tty",
            ),
        ] {
            assert_eq!(
                g.readlink(link),
                (target.len() as i64, target.into()),
                "{link}"
            );
        }
        assert_eq!(
            read_file(g, "/sys/class/mem/null/uevent"),
            "MAJOR=1\nMINOR=3\nDEVNAME=null\nDEVMODE=0666\n"
        );
        assert_eq!(read_file(g, "/sys/dev/char/1:3/dev"), "1:3\n");
        assert_eq!(
            read_file(g, "/sys/devices/virtual/tty/console/uevent"),
            "MAJOR=5\nMINOR=1\nDEVNAME=console\n"
        );
        assert_eq!(
            read_file(g, "/sys/block/loop0/uevent"),
            "MAJOR=7\nMINOR=0\nDEVNAME=loop0\nDEVTYPE=disk\n"
        );
        let (r, st) = g.stat("/sys/devices/virtual/mem/null/uevent");
        assert_eq!((r, st.mode & 0o7777), (0, 0o644));
        let (r, st) = g.stat("/sys/devices/virtual/mem/null/dev");
        assert_eq!((r, st.mode & 0o7777), (0, 0o444));
        // The built-in /dev, from the same table.
        for (path, kind, perm, rdev) in [
            ("/dev/random", 0o020000, 0o666, (1u64, 8u64)),
            ("/dev/console", 0o020000, 0o600, (5, 1)),
            ("/dev/loop-control", 0o020000, 0o600, (10, 237)),
            ("/dev/loop7", 0o060000, 0o600, (7, 7)),
        ] {
            let (r, st) = g.stat(path);
            assert_eq!(
                (r, st.mode & 0o170000, st.mode & 0o7777, st.rdev),
                (0, kind, perm, (rdev.0 << 8) | rdev.1),
                "{path}"
            );
        }
    });
}

/// A write of an action to a device's `uevent` sends its message to a listener, from the
/// kernel (port 0, group 1), with credentials of uid 0 when it asked; each with the next
/// sequence number. A word that is no action is `EINVAL`; an empty write sends nothing.
#[test]
fn a_written_action_is_heard() {
    run(|g| {
        sys_writable(g);
        let s = listener(g);
        assert_eq!(setsockopt(g, s, SO_PASSCRED, 1), 0);
        let null = "/sys/devices/virtual/mem/null/uevent";
        assert_eq!(write_file(g, null, b"add"), 3);
        let r = receive(g, s);
        let (vars, first) = without_seqnum(r.message.unwrap());
        assert_eq!(
            vars,
            strings(&[
                "add@/devices/virtual/mem/null",
                "ACTION=add",
                "DEVPATH=/devices/virtual/mem/null",
                "SUBSYSTEM=mem",
                "SYNTH_UUID=0",
                "MAJOR=1",
                "MINOR=3",
                "DEVNAME=null",
                "DEVMODE=0666",
            ])
        );
        assert_eq!((r.source, r.cred_uid), ((0, 1), Some(0)));

        let uuid = "01234567-89ab-cdef-0123-456789abcdef";
        let line = format!("change {uuid} A=B\n");
        assert_eq!(
            write_file(g, "/sys/class/block/loop1/uevent", line.as_bytes()),
            line.len() as i64
        );
        let (vars, second) = without_seqnum(receive(g, s).message.unwrap());
        assert_eq!(second, first + 1);
        assert_eq!(
            vars,
            strings(&[
                "change@/devices/virtual/block/loop1",
                "ACTION=change",
                "DEVPATH=/devices/virtual/block/loop1",
                "SUBSYSTEM=block",
                &format!("SYNTH_UUID={uuid}"),
                "SYNTH_ARG_A=B",
                "MAJOR=7",
                "MINOR=1",
                "DEVNAME=loop1",
                "DEVTYPE=disk",
            ])
        );

        for bad in [&b"bogus"[..], b"add extra"] {
            assert_eq!(write_file(g, null, bad), -EINVAL);
        }
        // Arguments past the buffer a message is built in.
        let long = format!("add {uuid} A={}", "b".repeat(2048));
        assert_eq!(write_file(g, null, long.as_bytes()), -ENOMEM);
        assert_eq!(write_file(g, null, b""), 0);
        assert_eq!(receive(g, s).message, Err(-EAGAIN));

        // Without `SO_PASSCRED`, no credentials.
        assert_eq!(setsockopt(g, s, SO_PASSCRED, 0), 0);
        assert_eq!(write_file(g, null, b"online"), 6);
        assert_eq!(receive(g, s).cred_uid, None);

        // Only root opens it to write.
        let child = g.fork(move |g| {
            assert_eq!(g.syscall(Sysno::setuid, &[1000]), 0);
            let r = write_file(g, null, b"add");
            g.exit(if r == -EACCES { 0 } else { 1 });
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// `LOOP_CTL_ADD` and `LOOP_CTL_REMOVE` send the device's `add` and `remove`, with no
/// synthetic UUID; the device's directory comes and goes with it.
#[test]
fn a_loop_device_added_and_removed() {
    run(|g| {
        let s = listener(g);
        let ctl = g.open("/dev/loop-control", O_RDONLY);
        assert!(ctl >= 0, "{ctl}");
        assert_eq!(g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_ADD, 30]), 30);
        let (vars, first) = without_seqnum(receive(g, s).message.unwrap());
        assert_eq!(
            vars,
            strings(&[
                "add@/devices/virtual/block/loop30",
                "ACTION=add",
                "DEVPATH=/devices/virtual/block/loop30",
                "SUBSYSTEM=block",
                "MAJOR=7",
                "MINOR=30",
                "DEVNAME=loop30",
                "DEVTYPE=disk",
            ])
        );
        assert_eq!(read_file(g, "/sys/dev/block/7:30/dev"), "7:30\n");
        assert_eq!(
            g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_ADD, 30]),
            -EEXIST
        );
        assert_eq!(
            g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_REMOVE, 30]),
            0
        );
        let (vars, second) = without_seqnum(receive(g, s).message.unwrap());
        assert_eq!(second, first + 1);
        assert_eq!(vars[0], "remove@/devices/virtual/block/loop30");
        assert_eq!(g.stat("/sys/block/loop30").0, -2);
        assert_eq!(
            g.syscall(Sysno::ioctl, &[ctl as u64, LOOP_CTL_REMOVE, 30]),
            -ENODEV
        );
        assert_eq!(receive(g, s).message, Err(-EAGAIN));
    });
}

/// `SO_RCVBUF` of 1 gives the least buffer, 2304; 200 messages then leave two queued, the
/// drop said once by `ENOBUFS`, and the next message heard, as Linux 6.12 was seen to.
#[test]
fn a_full_receive_buffer() {
    run(|g| {
        sys_writable(g);
        let s = listener(g);
        assert_eq!(getsockopt(g, s, SO_RCVBUF), 212_992);
        assert_eq!(setsockopt(g, s, SO_RCVBUF, 1), 0);
        assert_eq!(getsockopt(g, s, SO_RCVBUF), 2304);
        let null = "/sys/devices/virtual/mem/null/uevent";
        for _ in 0..200 {
            assert_eq!(write_file(g, null, b"change"), 6);
        }
        assert!(receive(g, s).message.is_ok());
        assert!(receive(g, s).message.is_ok());
        assert_eq!(receive(g, s).message, Err(-ENOBUFS));
        assert_eq!(receive(g, s).message, Err(-EAGAIN));
        assert_eq!(write_file(g, null, b"change"), 6);
        let (_, seq) = without_seqnum(receive(g, s).message.unwrap());
        assert_eq!(seq, 201);
    });
}

/// A loop device's `queue/scheduler` has `none` alone and takes only it; its `nr_requests` is
/// kept, raised to 4, and refused above 128.
#[test]
fn a_loop_devices_queue() {
    run(|g| {
        sys_writable(g);
        let q = "/sys/block/loop0/queue";
        let sched = format!("{q}/scheduler");
        assert_eq!(read_file(g, &sched), "[none] \n");
        assert_eq!(write_file(g, &sched, b"none\n"), 5);
        assert_eq!(write_file(g, &sched, b"mq-deadline"), -EINVAL);
        let nr = format!("{q}/nr_requests");
        assert_eq!(read_file(g, &nr), "128\n");
        assert_eq!(write_file(g, &nr, b"64"), 2);
        assert_eq!(read_file(g, &nr), "64\n");
        assert_eq!(write_file(g, &nr, b"1"), 1);
        assert_eq!(read_file(g, &nr), "4\n");
        for bad in [&b"100000"[..], b"x"] {
            assert_eq!(write_file(g, &nr, bad), -EINVAL);
        }
        assert_eq!(read_file(g, "/sys/block/loop1/queue/nr_requests"), "128\n");
    });
}

/// An attached display's devices are in the table: the card and render node in class `drm`,
/// the system heap in class `dma_heap`, each `uevent` naming its node below `/dev` as their
/// drivers do; a written action is heard with that name.
#[cfg(feature = "drm")]
#[test]
fn a_displays_devices() {
    use wasmshim_linux::ExitStatus;
    use wasmshim_linux::devices::FbMode;
    const MODE: FbMode = FbMode {
        width: 16,
        height: 8,
        refresh_num: 60,
        refresh_den: 1,
    };
    let out = Machine {
        setup: Some(Box::new(|k| {
            assert_eq!(k.attach_drm(MODE, START_NS), Ok(0));
        })),
        ..Machine::default()
    }
    .run(|g| {
        let names = |g: &mut Guest, dir: &str| {
            let fd = g.open(dir, O_RDONLY);
            assert!(fd >= 0, "{dir}: {fd}");
            let mut names: Vec<String> = g
                .list_dir(fd)
                .into_iter()
                .map(|(n, _)| n)
                .filter(|n| !n.starts_with('.'))
                .collect();
            names.sort();
            g.close(fd);
            names
        };
        assert_eq!(
            names(g, "/sys/class/drm"),
            strings(&["card0", "renderD128"])
        );
        assert_eq!(names(g, "/sys/class/dma_heap"), strings(&["system"]));
        for (link, target) in [
            ("/sys/class/drm/card0", "../../devices/virtual/drm/card0"),
            (
                "/sys/dev/char/226:128",
                "../../devices/virtual/drm/renderD128",
            ),
            (
                "/sys/dev/char/242:0",
                "../../devices/virtual/dma_heap/system",
            ),
        ] {
            assert_eq!(
                g.readlink(link),
                (target.len() as i64, target.into()),
                "{link}"
            );
        }
        for (path, uevent) in [
            (
                "/sys/class/drm/card0/uevent",
                "MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n",
            ),
            (
                "/sys/class/drm/renderD128/uevent",
                "MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n",
            ),
            (
                "/sys/class/dma_heap/system/uevent",
                "MAJOR=242\nMINOR=0\nDEVNAME=dma_heap/system\n",
            ),
        ] {
            assert_eq!(read_file(g, path), uevent, "{path}");
        }
        sys_writable(g);
        let s = listener(g);
        assert_eq!(write_file(g, "/sys/class/drm/card0/uevent", b"add"), 3);
        let (vars, _) = without_seqnum(receive(g, s).message.unwrap());
        assert_eq!(
            vars,
            strings(&[
                "add@/devices/virtual/drm/card0",
                "ACTION=add",
                "DEVPATH=/devices/virtual/drm/card0",
                "SUBSYSTEM=drm",
                "SYNTH_UUID=0",
                "MAJOR=226",
                "MINOR=0",
                "DEVNAME=dri/card0",
                "DEVTYPE=drm_minor",
            ])
        );
        g.exit(0);
    });
    assert_eq!(out.status, ExitStatus::Code(0), "{:?}", out.diag);
}

/// Without a display, no class of its own.
#[test]
fn no_display_no_drm_class() {
    run(|g| {
        assert_eq!(g.stat("/sys/class/drm").0, -2);
        assert_eq!(g.stat("/sys/class/dma_heap").0, -2);
    });
}
