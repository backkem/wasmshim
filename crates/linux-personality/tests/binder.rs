//! Linux's binder driver and binderfs (`drivers/android/`), with the `binder` feature, as
//! Documentation/admin-guide/binderfs.rst, `include/uapi/linux/android/binder.h` and
//! `binderfs.h`, and drivers/android/binder.c and binderfs.c have them:
//!
//! * `mount -t binder` makes an instance: `binder-control`, the devices `binder`, `hwbinder`
//!   and `vndbinder` (character devices, mode 0600) and `features/`, whose files read `1`;
//!   `max=` bounds its devices and `BINDER_CTL_ADD` adds one;
//! * a device answers `BINDER_VERSION` (8) and `BINDER_SET_MAX_THREADS`; its area is mapped
//!   read-only, once, by the process that opened it, and a `fork`'s child has none of it;
//! * two processes call and reply through it: the context manager at handle 0, an object sent
//!   becomes a handle, a descriptor sent is installed in the receiver, `poll` says when there
//!   is work, and a death notice comes when a process holding an object exits.
//!
//! The driver's own cases, one by one and as laws over random commands, are the tests of
//! `wasmshim-linux-binder`; these check the kernel around it.

#![cfg(feature = "binder")]

mod support;

use support::*;
use wasmshim_linux_abi::consts::map::*;
use wasmshim_linux_abi::consts::open::{O_CLOEXEC, O_CREAT, O_NONBLOCK, O_RDONLY, O_RDWR};
use wasmshim_linux_abi::consts::prot::*;
use wasmshim_linux_binder::uapi::{
    FlatObject, TransactionData, WriteRead, bc, br, flat_flags, ioctl, object, tf,
};

const EINVAL: i64 = -22;
const EPERM: i64 = -1;
const EBUSY: i64 = -16;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const ENOSPC: i64 = -28;
const ENOTDIR: i64 = -20;
const ESPIPE: i64 = -29;
const EXDEV: i64 = -18;
const EAGAIN: i64 = -11;

/// The size libbinder maps: 1 MiB less two pages.
const AREA: u64 = (1 << 20) - 2 * 4096;

fn mount(g: &mut Guest, target: &str, fstype: &str, data: Option<&str>) -> i64 {
    let src = g.cstr("binder");
    let target = g.cstr(target);
    let fstype = g.cstr(fstype);
    let data = data.map_or(0, |d| g.cstr(d));
    g.syscall(Sysno::mount, &[src, target, fstype, 0, data])
}

/// A binderfs instance at `/dev/binderfs`, as Android's init mounts it.
fn binderfs(g: &mut Guest) {
    assert_eq!(g.mkdir("/dev/binderfs", 0o755), 0);
    assert_eq!(mount(g, "/dev/binderfs", "binder", Some("stats=global")), 0);
}

fn ioctl_ptr(g: &mut Guest, fd: i64, req: u32, data: &[u8]) -> (i64, u64) {
    let at = g.put(data);
    (
        g.syscall(Sysno::ioctl, &[fd as u64, u64::from(req), at]),
        at,
    )
}

/// An opened device with its area mapped, as libbinder's `ProcessState` makes one.
fn open_binder(g: &mut Guest) -> (i64, u64) {
    let fd = g.open("/dev/binderfs/binder", O_RDWR | O_CLOEXEC);
    assert!(fd >= 0, "{fd}");
    let (r, at) = ioctl_ptr(g, fd, ioctl::BINDER_VERSION, &[0; 4]);
    assert_eq!((r, g.i32_at(at)), (0, 8));
    assert_eq!(
        ioctl_ptr(g, fd, ioctl::BINDER_SET_MAX_THREADS, &15u32.to_le_bytes()).0,
        0
    );
    let area = g.mmap(0, AREA, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, fd, 0);
    assert!(area > 0, "{area}");
    (fd, area as u64)
}

/// What a read returned.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Ret {
    Noop,
    Complete,
    Txn(TransactionData),
    Reply(TransactionData),
    Node(u32, u64, u64),
    Dead(u64),
    Error(u32),
    Other(u32),
}

fn parse(b: &[u8]) -> Vec<Ret> {
    let mut out = Vec::new();
    let mut i = 0;
    let u32_at = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap());
    let u64_at = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap());
    while i + 4 <= b.len() {
        let cmd = u32_at(i);
        i += 4;
        out.push(match cmd {
            br::NOOP => Ret::Noop,
            br::TRANSACTION_COMPLETE => Ret::Complete,
            br::TRANSACTION | br::REPLY => {
                let t = TransactionData::parse(b[i..i + 64].try_into().unwrap());
                i += 64;
                if cmd == br::TRANSACTION {
                    Ret::Txn(t)
                } else {
                    Ret::Reply(t)
                }
            }
            br::INCREFS | br::ACQUIRE | br::RELEASE | br::DECREFS => {
                i += 16;
                Ret::Node(cmd, u64_at(i - 16), u64_at(i - 8))
            }
            br::DEAD_BINDER => {
                i += 8;
                Ret::Dead(u64_at(i - 8))
            }
            br::DEAD_REPLY | br::FAILED_REPLY => Ret::Error(cmd),
            other => Ret::Other(other),
        });
    }
    out
}

/// `BINDER_WRITE_READ` with `write` and a read buffer of 256 bytes: the result and what was
/// read.
fn wr(g: &mut Guest, fd: i64, write: &[u8]) -> (i64, Vec<Ret>) {
    let wbuf = g.put(write);
    let rbuf = g.alloc(256);
    let bwr = WriteRead {
        write_size: write.len() as u64,
        write_buffer: wbuf,
        read_size: 256,
        read_buffer: rbuf,
        ..WriteRead::default()
    };
    let at = g.put(&bwr.bytes());
    let r = g.syscall(
        Sysno::ioctl,
        &[fd as u64, u64::from(ioctl::BINDER_WRITE_READ), at],
    );
    let back = WriteRead::parse(g.bytes(at, 48).as_slice().try_into().unwrap());
    let got = g.bytes(rbuf, back.read_consumed);
    (r, parse(&got))
}

fn cmd(c: u32, args: &[u64], wide: bool) -> Vec<u8> {
    let mut b = c.to_le_bytes().to_vec();
    for a in args {
        if wide {
            b.extend(a.to_le_bytes());
        } else {
            b.extend((*a as u32).to_le_bytes());
        }
    }
    b
}

/// A `BC_TRANSACTION`/`BC_REPLY` of `data` with objects at `offsets`, put in guest memory.
fn txn(
    g: &mut Guest,
    c: u32,
    handle: u32,
    code: u32,
    flags: u32,
    data: &[u8],
    offsets: &[u64],
) -> Vec<u8> {
    let d = g.put(data);
    let off: Vec<u8> = offsets.iter().flat_map(|o| o.to_le_bytes()).collect();
    let o = g.put(&off);
    let t = TransactionData {
        target: u64::from(handle),
        code,
        flags,
        data_size: data.len() as u64,
        offsets_size: off.len() as u64,
        buffer: d,
        offsets: o,
        ..TransactionData::default()
    };
    let mut b = c.to_le_bytes().to_vec();
    b.extend(t.bytes());
    b
}

#[test]
fn binderfs_mounts_with_its_devices_and_features() {
    run(|g| {
        // A type no file system has: ENODEV.
        assert_eq!(g.mkdir("/mnt", 0o755), 0);
        assert_eq!(mount(g, "/mnt", "nosuchfs", None), -19);
        // Options binderfs does not know, and a `max` above its limit.
        assert_eq!(mount(g, "/mnt", "binder", Some("stats=local")), EINVAL);
        assert_eq!(mount(g, "/mnt", "binder", Some("mode=0755")), EINVAL);
        assert_eq!(mount(g, "/mnt", "binder", Some("max=1048577")), EINVAL);
        // Three devices do not fit in two.
        assert_eq!(mount(g, "/mnt", "binder", Some("max=2")), ENOSPC);
        assert_eq!(mount(g, "/dev/null", "binder", None), ENOTDIR);
        binderfs(g);
        // Each mount is an instance of its own, over whatever the directory held.
        assert_eq!(mount(g, "/etc", "binder", Some("max=4")), 0);
        assert!(g.open("/etc/hostname", O_RDONLY) < 0);
        assert!(g.open("/etc/binder", O_RDONLY) >= 0);
        let fd = g.open("/proc/self/mounts", O_RDONLY);
        let mounts = String::from_utf8(g.read_vec(fd, 1 << 16)).unwrap();
        g.close(fd);
        assert!(
            mounts.contains("binder /dev/binderfs binder rw,relatime,stats=global 0 0\n")
                && mounts.contains("binder /etc binder rw,relatime,max=4 0 0\n"),
            "{mounts}"
        );
        let at = g.cstr("/etc");
        assert_eq!(g.syscall(Sysno::umount2, &[at, 2]), 0);
        assert!(g.open("/etc/hostname", O_RDONLY) >= 0);
        let dir = g.open("/dev/binderfs", O_RDONLY);
        let mut names: Vec<String> = g.list_dir(dir).into_iter().map(|(n, _)| n).collect();
        names.retain(|n| n != "." && n != "..");
        names.sort();
        assert_eq!(
            names,
            [
                "binder",
                "binder-control",
                "features",
                "hwbinder",
                "vndbinder"
            ]
        );
        for dev in ["binder", "hwbinder", "vndbinder", "binder-control"] {
            let (r, st) = g.stat(&format!("/dev/binderfs/{dev}"));
            assert_eq!(r, 0);
            assert_eq!(st.mode, 0o020600, "{dev}");
            assert_eq!(
                rdev(g, &format!("/dev/binderfs/{dev}")) >> 8,
                240,
                "{dev}'s major"
            );
        }
        let (_, st) = g.stat("/dev/binderfs");
        assert_eq!(st.mode & 0o7777, 0o755);
        for f in ["oneway_spam_detection", "extended_error"] {
            let fd = g.open(&format!("/dev/binderfs/features/{f}"), O_RDONLY);
            assert_eq!(g.read_vec(fd, 16), b"1\n");
            let (_, st) = g.fstat(fd);
            assert_eq!(st.mode, 0o100444);
        }
        // Android's init makes these links.
        assert_eq!(g.symlink("/dev/binderfs/binder", "/dev/binder"), 0);
        assert!(g.open("/dev/binder", O_RDWR) >= 0);
        // A second instance has devices of its own.
        assert_eq!(g.mkdir("/dev/second", 0o755), 0);
        assert_eq!(mount(g, "/dev/second", "binder", Some("max=4")), 0);
        let a = rdev(g, "/dev/binderfs/binder");
        let b = rdev(g, "/dev/second/binder");
        assert_ne!(a, b);
    });
}

#[test]
fn binder_control_adds_devices() {
    run(|g| {
        assert_eq!(g.mkdir("/dev/binderfs", 0o755), 0);
        assert_eq!(mount(g, "/dev/binderfs", "binder", Some("max=5")), 0);
        let ctl = g.open("/dev/binderfs/binder-control", O_RDWR);
        assert!(ctl >= 0);
        let mut dev = [0u8; 264];
        dev[..4].copy_from_slice(b"mine");
        let (r, at) = ioctl_ptr(g, ctl, ioctl::BINDER_CTL_ADD, &dev);
        assert_eq!(r, 0);
        let (major, minor) = (g.u32_at(at + 256), g.u32_at(at + 260));
        assert_eq!(major, 240);
        let (r, st) = g.stat("/dev/binderfs/mine");
        assert_eq!(r, 0);
        assert_eq!(rdev(g, "/dev/binderfs/mine"), u64::from(major << 8 | minor));
        assert_eq!(st.mode, 0o020600);
        let fd = g.open("/dev/binderfs/mine", O_RDWR);
        assert!(fd >= 0);
        // The same name again, and names lookup refuses.
        assert_eq!(ioctl_ptr(g, ctl, ioctl::BINDER_CTL_ADD, &dev).0, EEXIST);
        for bad in [&b""[..], b".", b"..", b"a/b"] {
            let mut d = [0u8; 264];
            d[..bad.len()].copy_from_slice(bad);
            assert_eq!(
                ioctl_ptr(g, ctl, ioctl::BINDER_CTL_ADD, &d).0,
                EACCES,
                "{bad:?}"
            );
        }
        dev[..4].copy_from_slice(b"more");
        assert_eq!(ioctl_ptr(g, ctl, ioctl::BINDER_CTL_ADD, &dev).0, 0);
        // The instance is full: Linux counts before it looks at the name.
        dev[..4].copy_from_slice(b"last");
        assert_eq!(ioctl_ptr(g, ctl, ioctl::BINDER_CTL_ADD, &dev).0, ENOSPC);
        dev[..4].copy_from_slice(b"mine");
        assert_eq!(ioctl_ptr(g, ctl, ioctl::BINDER_CTL_ADD, &dev).0, ENOSPC);
        // Only `BINDER_CTL_ADD`, and no `read`.
        assert_eq!(ioctl_ptr(g, ctl, ioctl::BINDER_VERSION, &[0; 4]).0, EINVAL);
        let buf = g.alloc(4);
        assert_eq!(g.read(ctl, buf, 4), EINVAL);
    });
}

#[test]
fn a_device_answers_and_maps_as_linuxs() {
    run(|g| {
        binderfs(g);
        let fd = g.open("/dev/binderfs/binder", O_RDWR | O_CLOEXEC);
        assert!(fd >= 0);
        let (r, at) = ioctl_ptr(g, fd, ioctl::BINDER_VERSION, &[0; 4]);
        assert_eq!((r, g.i32_at(at)), (0, 8));
        assert_eq!(
            ioctl_ptr(g, fd, ioctl::BINDER_SET_MAX_THREADS, &15u32.to_le_bytes()).0,
            0
        );
        assert_eq!(ioctl_ptr(g, fd, ioctl::BINDER_FREEZE, &[0; 12]).0, EINVAL);
        assert_eq!(ioctl_ptr(g, fd, 0x6201_0000, &[0; 4]).0, EINVAL);
        let buf = g.alloc(8);
        assert_eq!(g.read(fd, buf, 8), EINVAL);
        assert_eq!(g.write(fd, buf, 8), EINVAL);
        assert_eq!(g.lseek(fd, 0, 0), ESPIPE);
        // Never writable; once.
        let w = g.mmap(0, AREA, PROT_READ | PROT_WRITE, MAP_PRIVATE, fd, 0);
        assert_eq!(w, EPERM);
        let area = g.mmap(0, AREA, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, fd, 0);
        assert!(area > 0, "{area}");
        let area = area as u64;
        assert_eq!(g.mmap(0, AREA, PROT_READ, MAP_PRIVATE, fd, 0), EBUSY);
        assert_eq!(
            g.syscall(Sysno::mprotect, &[area, 4096, PROT_READ | PROT_WRITE]),
            EACCES
        );
        assert!(!g.try_write_mem(area, b"x"));
        assert_eq!(g.try_bytes(area, 4), Some(vec![0; 4]));
        // A child has no area and may not map the parent's open.
        let child = g.fork(move |g| {
            assert_eq!(g.try_bytes(area, 1), None, "VM_DONTCOPY");
            assert_eq!(g.mmap(0, AREA, PROT_READ, MAP_PRIVATE, fd, 0), EINVAL);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(g.try_bytes(area, 4), Some(vec![0; 4]));
        // Nothing to read: a non-blocking read says so.
        let fl = g.syscall(Sysno::fcntl, &[fd as u64, 4 /* F_SETFL */, O_NONBLOCK]);
        assert_eq!(fl, 0);
        let (r, got) = wr(g, fd, &[]);
        assert_eq!(
            (r, got),
            (0, vec![Ret::Noop]),
            "a new thread returns at once"
        );
        assert_eq!(wr(g, fd, &[]).0, EAGAIN);
    });
}

#[test]
fn two_processes_call_reply_pass_a_descriptor_and_hear_a_death() {
    run(|g| {
        binderfs(g);
        let (fd, _) = open_binder(g);
        // The context manager, which takes descriptors.
        let mgr = FlatObject {
            flags: flat_flags::ACCEPTS_FDS,
            ..FlatObject::default()
        };
        assert_eq!(
            ioctl_ptr(g, fd, ioctl::BINDER_SET_CONTEXT_MGR_EXT, &mgr.bytes()).0,
            0
        );
        send(g, fd, &cmd(bc::ENTER_LOOPER, &[], false));
        let child = g.fork(|g| {
            let (fd, _) = open_binder(g);
            let (_, r, w) = g.pipe2(0);
            assert_eq!(g.write_all(w, b"through the pipe"), 16);
            // Its own object and the pipe's read end, to the manager.
            let mut data = FlatObject {
                kind: object::BINDER,
                binder: 0xb0b,
                cookie: 0xc00c,
                ..FlatObject::default()
            }
            .bytes()
            .to_vec();
            data.extend(
                FlatObject {
                    kind: object::FD,
                    binder: r as u64,
                    ..FlatObject::default()
                }
                .bytes(),
            );
            data.extend(b"ping");
            let call = txn(g, bc::TRANSACTION, 0, 7, 0, &data, &[0, 24]);
            // A call waits for its reply (its completion is deferred, as Linux's is); the
            // driver asks it, meanwhile, to hold the object it sent.
            let mut seen = Vec::new();
            let mut write = call;
            let reply = loop {
                let (res, got) = wr(g, fd, &write);
                assert_eq!(res, 0);
                write.clear();
                if got.contains(&Ret::Node(br::INCREFS, 0xb0b, 0xc00c)) {
                    write.extend(cmd(bc::INCREFS_DONE, &[0xb0b, 0xc00c], true));
                    write.extend(cmd(bc::ACQUIRE_DONE, &[0xb0b, 0xc00c], true));
                }
                seen.extend(got.clone());
                if let Some(t) = got.iter().find_map(|r| match r {
                    Ret::Reply(t) => Some(*t),
                    _ => None,
                }) {
                    break t;
                }
            };
            assert!(seen.contains(&Ret::Complete), "{seen:?}");
            assert!(
                seen.contains(&Ret::Node(br::ACQUIRE, 0xb0b, 0xc00c)),
                "{seen:?}"
            );
            assert_eq!(g.bytes(reply.buffer, reply.data_size), b"pong");
            // Exits holding its object: the manager hears of its death.
        });
        // The call: blocks until it comes.
        let mut reads = 0;
        let pfd = g.put(&[fd.to_le_bytes()[..4].to_vec(), vec![1, 0, 0, 0]].concat());
        let t = loop {
            let (res, got) = wr(g, fd, &[]);
            assert_eq!(res, 0);
            if let Some(t) = got.iter().find_map(|r| match r {
                Ret::Txn(t) => Some(*t),
                _ => None,
            }) {
                break t;
            }
            reads += 1;
        };
        assert!(reads < 4, "{reads} reads");
        assert_eq!((t.code, t.sender_pid), (7, child as i32));
        let body = g.bytes(t.buffer, t.data_size);
        assert_eq!(&body[48..], b"ping");
        let h = FlatObject::parse(body[..24].try_into().unwrap());
        assert_eq!((h.kind, h.binder), (object::HANDLE, 1));
        let f = FlatObject::parse(body[24..48].try_into().unwrap());
        assert_eq!(f.kind, object::FD);
        assert_eq!(g.read_vec(f.binder as u32 as i64, 64), b"through the pipe");
        // Hold the handle, ask to hear of its death, free the buffer, reply.
        let mut cmds = cmd(bc::ACQUIRE, &[1], false);
        cmds.extend(bc::REQUEST_DEATH_NOTIFICATION.to_le_bytes());
        cmds.extend(1u32.to_le_bytes());
        cmds.extend(0xdeadu64.to_le_bytes());
        cmds.extend(cmd(bc::FREE_BUFFER, &[t.buffer], true));
        cmds.extend(txn(g, bc::REPLY, 0, 0, 0, b"pong", &[]));
        let (res, got) = wr(g, fd, &cmds);
        assert_eq!(res, 0);
        assert!(got.contains(&Ret::Complete), "{got:?}");
        assert_eq!(g.wait4(child, 0), (child, 0));
        // `poll` says there is work, and the read is the death.
        let r = g.syscall(Sysno::ppoll, &[pfd, 1, 0, 0, 8]);
        assert_eq!(r, 1);
        let (_, got) = wr(g, fd, &[]);
        assert!(got.contains(&Ret::Dead(0xdead)), "{got:?}");
    });
}

/// `st_rdev` of `path`.
fn rdev(g: &mut Guest, path: &str) -> u64 {
    let p = g.cstr(path);
    let buf = g.alloc(128);
    let at_fdcwd = -100i64 as u64;
    assert_eq!(g.syscall(Sysno::newfstatat, &[at_fdcwd, p, buf, 0]), 0);
    g.u64_at(buf + 32)
}

/// `BINDER_WRITE_READ` that only writes.
fn send(g: &mut Guest, fd: i64, write: &[u8]) {
    let wbuf = g.put(write);
    let bwr = WriteRead {
        write_size: write.len() as u64,
        write_buffer: wbuf,
        ..WriteRead::default()
    };
    let at = g.put(&bwr.bytes());
    let r = g.syscall(
        Sysno::ioctl,
        &[fd as u64, u64::from(ioctl::BINDER_WRITE_READ), at],
    );
    assert_eq!(r, 0);
}

/// `BINDER_CTL_ADD` of `name` on `ctl`.
fn add(g: &mut Guest, ctl: i64, name: &str) -> i64 {
    let mut dev = [0u8; 264];
    dev[..name.len()].copy_from_slice(name.as_bytes());
    ioctl_ptr(g, ctl, ioctl::BINDER_CTL_ADD, &dev).0
}

fn link(g: &mut Guest, from: &str, to: &str) -> i64 {
    let (from, to) = (g.cstr(from), g.cstr(to));
    let at_cwd = -100i64 as u64;
    g.syscall(Sysno::linkat, &[at_cwd, from, at_cwd, to, 0])
}

/// An instance's nodes go and move only as binderfs's inode operations let them: its root is a
/// mount point (`EBUSY`), its edge another file system (`EXDEV`), `binder-control` neither
/// unlinked nor renamed and nothing made in it (`EPERM`; `EACCES` for `O_CREAT`), so the
/// directory a `binder-control` adds to cannot go. A device unlinked or renamed over goes from
/// the count when its inode does: at once, or at the close of its last open description, which
/// works until then.
#[test]
fn an_instances_nodes_go_as_linux_lets_them() {
    run(|g| {
        assert_eq!(g.mkdir("/dev/binderfs", 0o755), 0);
        assert_eq!(mount(g, "/dev/binderfs", "binder", Some("max=4")), 0);
        let ctl = g.open("/dev/binderfs/binder-control", O_RDWR | O_CLOEXEC);
        assert!(ctl >= 0, "{ctl}");
        let at_cwd = -100;
        // The root, a mount point: also while it is a process's working directory.
        assert_eq!(g.chdir("/dev/binderfs"), 0);
        assert_eq!(g.unlinkat(at_cwd, "/dev/binderfs", 0x200), EBUSY);
        assert_eq!(g.rename("/dev/binderfs", "/dev/elsewhere"), EBUSY);
        assert_eq!(g.mkdir("/dev/empty", 0o755), 0);
        assert_eq!(g.rename("/dev/empty", "/dev/binderfs"), EBUSY);
        assert_eq!(g.chdir("/"), 0);
        // `binder-control`, `features/`, and nothing made.
        assert_eq!(g.unlinkat(at_cwd, "/dev/binderfs/binder-control", 0), EPERM);
        assert_eq!(
            g.rename("/dev/binderfs/binder-control", "/dev/binderfs/c"),
            EPERM
        );
        assert_eq!(
            g.rename("/dev/binderfs/binder", "/dev/binderfs/binder-control"),
            EPERM
        );
        assert_eq!(
            g.unlinkat(at_cwd, "/dev/binderfs/features/extended_error", 0),
            EPERM
        );
        assert_eq!(g.unlinkat(at_cwd, "/dev/binderfs/features", 0x200), EPERM);
        assert_eq!(
            g.unlinkat(at_cwd, "/dev/binderfs/features", 0),
            -21,
            "EISDIR"
        );
        assert_eq!(g.unlinkat(at_cwd, "/dev/binderfs/none", 0), -2, "ENOENT");
        assert_eq!(g.mkdir("/dev/binderfs/d", 0o755), EPERM);
        assert_eq!(g.mkdir("/dev/binderfs/features", 0o755), EEXIST);
        assert_eq!(g.symlink("/tmp", "/dev/binderfs/s"), EPERM);
        assert_eq!(
            g.openat(at_cwd, "/dev/binderfs/f", O_RDWR | O_CREAT, 0o644),
            EACCES
        );
        // Its edge: another file system.
        let f = g.openat(at_cwd, "/tmp/f", O_RDWR | O_CREAT, 0o644);
        assert!(f >= 0, "{f}");
        assert_eq!(g.rename("/tmp/f", "/dev/binderfs/f"), EXDEV);
        assert_eq!(g.rename("/dev/binderfs/binder", "/tmp/b"), EXDEV);
        assert_eq!(link(g, "/dev/binderfs/binder", "/tmp/b"), EXDEV);
        assert_eq!(link(g, "/tmp/f", "/dev/binderfs/f"), EXDEV);
        assert_eq!(link(g, "/dev/binderfs/binder", "/dev/binderfs/b"), EPERM);
        // The count: three devices and one more fill it.
        assert_eq!(add(g, ctl, "one"), 0);
        assert_eq!(add(g, ctl, "two"), ENOSPC);
        // A device unlinked while open still counts, and answers, until its last close.
        let fd = g.open("/dev/binderfs/binder", O_RDWR | O_CLOEXEC);
        assert!(fd >= 0, "{fd}");
        assert_eq!(g.unlinkat(at_cwd, "/dev/binderfs/binder", 0), 0);
        assert_eq!(add(g, ctl, "two"), ENOSPC);
        let (r, at) = ioctl_ptr(g, fd, ioctl::BINDER_VERSION, &[0; 4]);
        assert_eq!((r, g.i32_at(at)), (0, 8));
        assert_eq!(g.fstat(fd).0, 0);
        assert_eq!(g.close(fd), 0);
        assert_eq!(add(g, ctl, "two"), 0);
        // Renamed: the old name is free and the count the same; renamed over another: that
        // one goes.
        assert_eq!(g.rename("/dev/binderfs/hwbinder", "/dev/binderfs/hw"), 0);
        assert_eq!(add(g, ctl, "hwbinder"), ENOSPC);
        assert_eq!(g.rename("/dev/binderfs/vndbinder", "/dev/binderfs/hw"), 0);
        assert_eq!(add(g, ctl, "hw"), EEXIST);
        assert_eq!(add(g, ctl, "hwbinder"), 0);
        assert_eq!(
            {
                let d = g.open("/dev/binderfs", O_RDONLY);
                g.list_dir(d).len()
            },
            [
                ".",
                "..",
                "binder-control",
                "features",
                "hw",
                "hwbinder",
                "one",
                "two"
            ]
            .len()
        );
    });
}

/// A device's descriptor opened again through `/proc/self/fd` is a new process of the driver,
/// as Linux opens the device again: each maps its own area, and either closes alone.
#[test]
fn a_device_reopened_through_proc_is_a_new_process() {
    run(|g| {
        binderfs(g);
        let (fd, _) = open_binder(g);
        let again = g.open(&format!("/proc/self/fd/{fd}"), O_RDWR | O_CLOEXEC);
        assert!(again >= 0, "{again}");
        let area = g.mmap(0, AREA, PROT_READ, MAP_PRIVATE | MAP_NORESERVE, again, 0);
        assert!(area > 0, "{area}");
        assert_eq!(g.close(fd), 0);
        let (r, at) = ioctl_ptr(g, again, ioctl::BINDER_VERSION, &[0; 4]);
        assert_eq!((r, g.i32_at(at)), (0, 8));
        assert_eq!(g.close(again), 0);
    });
}

/// Calls `handle 0` with `code` from a thread that entered the looper, sending an object of
/// its own if `object`, and reads until the call ends; what ended it.
fn call_and_wait(g: &mut Guest, fd: i64, code: u32, object: bool) -> Ret {
    let data = if object {
        FlatObject {
            kind: object::BINDER,
            binder: 0xb0b,
            cookie: 0xc00c,
            ..FlatObject::default()
        }
        .bytes()
        .to_vec()
    } else {
        b"plain".to_vec()
    };
    let offsets: &[u64] = if object { &[0] } else { &[] };
    let mut write = cmd(bc::ENTER_LOOPER, &[], false);
    write.extend(txn(g, bc::TRANSACTION, 0, code, 0, &data, offsets));
    loop {
        let (res, got) = wr(g, fd, &write);
        assert_eq!(res, 0);
        write.clear();
        if got.contains(&Ret::Node(br::INCREFS, 0xb0b, 0xc00c)) {
            write.extend(cmd(bc::INCREFS_DONE, &[0xb0b, 0xc00c], true));
            write.extend(cmd(bc::ACQUIRE_DONE, &[0xb0b, 0xc00c], true));
        }
        if let Some(end) = got
            .into_iter()
            .find(|r| matches!(r, Ret::Reply(_) | Ret::Error(_)))
        {
            return end;
        }
    }
}

/// Two threads that wait for replies cannot take their process's work: a one-way call queued
/// for it wakes them once, and they wait again without waking each other, so the machine goes
/// idle and the clock moves on (Linux wakes a thread that can take the work, or pollers).
#[test]
fn threads_waiting_for_replies_leave_one_way_work_and_go_idle() {
    run(|g| {
        binderfs(g);
        let (fd, _) = open_binder(g);
        assert_eq!(
            ioctl_ptr(
                g,
                fd,
                ioctl::BINDER_SET_CONTEXT_MGR_EXT,
                &FlatObject::default().bytes()
            )
            .0,
            0
        );
        let child = g.fork(move |g| {
            // The manager's descriptor, inherited, would keep it alive.
            assert_eq!(g.close(fd), 0);
            let (fd, _) = open_binder(g);
            g.spawn_thread(move |g| {
                assert_eq!(call_and_wait(g, fd, 2, false), Ret::Error(br::DEAD_REPLY));
            });
            assert_eq!(call_and_wait(g, fd, 1, true), Ret::Error(br::DEAD_REPLY));
        });
        // The manager reads nothing: both calls wait for replies. Its handle 1 is the object
        // the first sent.
        assert_eq!(g.nanosleep(10_000_000), 0);
        let oneway = txn(g, bc::TRANSACTION, 1, 3, tf::ONE_WAY, b"later", &[]);
        send(g, fd, &oneway);
        let before = g.clock_ns(1);
        assert_eq!(g.nanosleep(10_000_000), 0);
        assert!(g.clock_ns(1) >= before + 10_000_000);
        // The manager goes: both calls end in a dead reply.
        assert_eq!(g.close(fd), 0);
        assert_eq!(g.wait4(child, 0), (child, 0));
    });
}

/// A thread whose wait for its process's work a signal ends is no longer waiting: the next
/// looper's read asks for another thread, as Linux's does (`binder_wait_for_work` takes it off
/// the waiting threads however the wait ends; without `SA_RESTART` the call is `EINTR`).
#[test]
fn a_wait_a_signal_ends_waits_no_more() {
    run(|g| {
        const SIGUSR1: u32 = 10;
        binderfs(g);
        let (fd, _) = open_binder(g);
        assert_eq!(
            ioctl_ptr(
                g,
                fd,
                ioctl::BINDER_SET_CONTEXT_MGR_EXT,
                &FlatObject::default().bytes()
            )
            .0,
            0
        );
        assert_eq!(
            ioctl_ptr(g, fd, ioctl::BINDER_SET_MAX_THREADS, &0u32.to_le_bytes()).0,
            0
        );
        assert_eq!(g.handle(SIGUSR1, 0), 0);
        let (_, r, w) = g.pipe2(0);
        let pid = g.syscall(Sysno::getpid, &[]) as u64;
        let waiter = g.spawn_thread(move |g| {
            // A new thread's first read returns at once (`looper_need_return`); the next waits.
            assert_eq!(wr(g, fd, &cmd(bc::ENTER_LOOPER, &[], false)).0, 0);
            let (res, got) = wr(g, fd, &[]);
            assert_eq!((res, got), (-4, vec![]), "EINTR");
            assert_eq!(g.signals(), [SIGUSR1]);
            // Waits elsewhere now.
            assert_eq!(g.read_vec(r, 1), b"x");
        });
        assert_eq!(g.nanosleep(1_000_000), 0);
        assert_eq!(
            g.syscall(Sysno::tgkill, &[pid, waiter as u64, u64::from(SIGUSR1)]),
            0
        );
        let child = g.fork(move |g| {
            assert_eq!(g.close(fd), 0);
            let (fd, _) = open_binder(g);
            let oneway = txn(g, bc::TRANSACTION, 0, 5, tf::ONE_WAY, b"work", &[]);
            send(g, fd, &oneway);
        });
        assert_eq!(g.wait4(child, 0), (child, 0));
        assert_eq!(
            ioctl_ptr(g, fd, ioctl::BINDER_SET_MAX_THREADS, &2u32.to_le_bytes()).0,
            0
        );
        let (res, got) = wr(g, fd, &cmd(bc::ENTER_LOOPER, &[], false));
        assert_eq!(res, 0);
        assert_eq!(got[0], Ret::Other(br::SPAWN_LOOPER), "{got:?}");
        assert!(matches!(got[1], Ret::Txn(t) if t.code == 5), "{got:?}");
        assert_eq!(g.write_all(w, b"x"), 1);
    });
}

/// With SELinux, the policy answers binder's hooks: the context manager is
/// `binder:set_context_mgr`, a call `binder:call`, an object passed `binder:transfer`, each
/// between the domains of the processes that opened the device; a refusal is `EACCES` to the
/// would-be manager and `BR_FAILED_REPLY` (`EPERM`) to a caller, with its audit line in the
/// kernel's log; a manager that asks gets its caller's context.
#[cfg(feature = "selinux")]
#[test]
fn the_policy_answers_binders_hooks() {
    use wasmshim_linux_selinux::testing::{base, write};
    const PROCESS: [&str; 24] = [
        "fork",
        "transition",
        "sigchld",
        "sigkill",
        "sigstop",
        "signull",
        "signal",
        "ptrace",
        "getsched",
        "setsched",
        "getsession",
        "getpgid",
        "setpgid",
        "getcap",
        "setcap",
        "share",
        "getattr",
        "setexec",
        "setfscreate",
        "noatsecure",
        "siginh",
        "setrlimit",
        "rlimitinh",
        "dyntransition",
    ];
    // The test policy's types: kernel 1, init 2, sm 4. init may call sm, and sm be the
    // manager; init may not pass objects to sm. The kernel's domain may load the policy and
    // move itself to init or sm.
    let mut s = base();
    s.classes[1].2 = [&PROCESS[..], &["setcurrent"]].concat();
    let mut allow = |src: u16, tgt: u16, class: u16, perms: u32| match s
        .rules
        .iter_mut()
        .find(|r| (r.0, r.1, r.2, r.3) == (src, tgt, class, 1))
    {
        Some(r) => r.4 |= perms,
        None => s.rules.push((src, tgt, class, 1, perms)),
    };
    allow(1, 1, 1, 0b111); // security: all three
    allow(1, 1, 2, 1 << 24); // process: setcurrent
    allow(1, 2, 2, 1 << 23); // dyntransition to init
    allow(1, 4, 2, 1 << 23); // and to sm
    // binderfs by genfscon: its devices other, `binder` itself sm_exec.
    s.genfs.push(("binder", "/", 0, 1, 1, 8));
    s.genfs.push(("binder", "/binder", 0, 1, 1, 5));
    // The kernel's log, read through `/dev/kmsg` from each domain: `system:syslog_read`.
    s.classes.push((
        "system",
        0,
        vec!["ipc_info", "syslog_read", "syslog_mod", "syslog_console"],
        vec![],
    ));
    let system = s.classes.len() as u16;
    for domain in [1, 2, 4] {
        s.rules.push((domain, 1, system, 1, 1 << 1));
    }
    let policy = write(&s);

    fn set_current(g: &mut Guest, ctx: &str) {
        let fd = g.open("/proc/self/attr/current", O_RDWR);
        assert_eq!(g.write_all(fd, ctx.as_bytes()), ctx.len() as i64);
        g.close(fd);
    }
    fn kernel_log(g: &mut Guest) -> String {
        let fd = g.open("/dev/kmsg", O_RDONLY | O_NONBLOCK);
        let mut out = String::new();
        loop {
            let buf = g.alloc(2048);
            let n = g.read(fd, buf, 2048);
            if n < 0 {
                break;
            }
            out.push_str(&String::from_utf8_lossy(&g.bytes(buf, n as usize)));
        }
        g.close(fd);
        out
    }

    run(move |g| {
        let src = g.cstr("selinuxfs");
        let target = g.cstr("/sys/fs/selinux");
        assert_eq!(g.syscall(Sysno::mount, &[src, target, src, 0, 0]), 0);
        let fd = g.open("/sys/fs/selinux/load", O_RDWR);
        assert_eq!(g.write_all(fd, &policy), policy.len() as i64);
        g.close(fd);
        let fd = g.open("/sys/fs/selinux/enforce", O_RDWR);
        assert_eq!(g.write_all(fd, b"1"), 1);
        g.close(fd);
        binderfs(g);
        let label = |g: &mut Guest, path: &str| {
            let (p, name, buf) = (g.cstr(path), g.cstr("security.selinux"), g.alloc(64));
            let n = g.syscall(Sysno::getxattr, &[p, name, buf, 64]);
            g.bytes(buf, n as usize)
        };
        assert_eq!(label(g, "/dev/binderfs/binder"), b"u:object_r:sm_exec:s0\0");
        assert_eq!(label(g, "/dev/binderfs/hwbinder"), b"u:object_r:other:s0\0");

        // In the kernel's domain the policy does not let it be the manager.
        let mgr = FlatObject {
            flags: flat_flags::TXN_SECURITY_CTX,
            ..FlatObject::default()
        };
        let (fd, _) = open_binder(g);
        let set =
            |g: &mut Guest, fd| ioctl_ptr(g, fd, ioctl::BINDER_SET_CONTEXT_MGR_EXT, &mgr.bytes()).0;
        assert_eq!(set(g, fd), EACCES);
        assert!(
            kernel_log(g).contains(
                "avc:  denied  { set_context_mgr } for  pid=1 comm=\"prog\" \
                 scontext=u:r:kernel:s0 tcontext=u:r:kernel:s0 tclass=binder permissive=0"
            ),
            "{}",
            kernel_log(g)
        );
        g.close(fd);

        // As sm, opened again (the opener's domain is the process's at the open), it may.
        let (_, r, w) = g.pipe2(0);
        let child = g.fork(move |g| {
            set_current(g, "u:r:init:s0");
            g.read_vec(r, 1);
            let (fd, _) = open_binder(g);
            let call = txn(g, bc::TRANSACTION, 0, 7, tf::ONE_WAY, b"ping", &[]);
            let (res, got) = wr(g, fd, &call);
            assert_eq!(res, 0);
            assert!(got.contains(&Ret::Complete), "{got:?}");
            // Its own object: init may not pass it to sm.
            let mut data = FlatObject {
                kind: object::BINDER,
                binder: 0xb0b,
                cookie: 0xc00c,
                ..FlatObject::default()
            }
            .bytes()
            .to_vec();
            data.extend(b"pong");
            let call = txn(g, bc::TRANSACTION, 0, 8, tf::ONE_WAY, &data, &[0]);
            let (res, got) = wr(g, fd, &call);
            assert_eq!(res, 0);
            assert!(got.contains(&Ret::Error(br::FAILED_REPLY)), "{got:?}");
            let (r, at) = ioctl_ptr(g, fd, ioctl::BINDER_GET_EXTENDED_ERROR, &[0; 12]);
            assert_eq!(r, 0);
            assert_eq!(g.i32_at(at + 8), EPERM as i32);
            g.exit(0);
        });
        set_current(g, "u:r:sm:s0");
        let (fd, _) = open_binder(g);
        assert_eq!(set(g, fd), 0);
        send(g, fd, &cmd(bc::ENTER_LOOPER, &[], false));
        assert_eq!(g.write_all(w, b"x"), 1);
        // The call arrives with the caller's context.
        let rbuf = g.alloc(256);
        let ctx = loop {
            let bwr = WriteRead {
                read_size: 256,
                read_buffer: rbuf,
                ..WriteRead::default()
            };
            let at = g.put(&bwr.bytes());
            let req = u64::from(ioctl::BINDER_WRITE_READ);
            assert_eq!(g.syscall(Sysno::ioctl, &[fd as u64, req, at]), 0);
            let back = WriteRead::parse(g.bytes(at, 48).as_slice().try_into().unwrap());
            let got = g.bytes(rbuf, back.read_consumed);
            if let Some(i) = got
                .windows(4)
                .position(|c| c == br::TRANSACTION_SEC_CTX.to_le_bytes())
            {
                let at = u64::from_le_bytes(got[i + 4 + 64..i + 4 + 72].try_into().unwrap());
                break g.bytes(at, 12);
            }
        };
        assert_eq!(ctx, b"u:r:init:s0\0");
        assert_eq!(g.wait4(child, 0), (child, 0));
        let log = kernel_log(g);
        assert!(
            log.contains(
                "avc:  denied  { transfer } for  pid=2 comm=\"prog\" scontext=u:r:init:s0 \
                 tcontext=u:r:sm:s0 tclass=binder permissive=0"
            ),
            "{log}"
        );
    });
}

/// binderfs's devices are opened through its own inodes only: a node made elsewhere with the
/// number of one of them, of its `binder-control`, or of a minor number none has, is `ENXIO`
/// (Linux registers no character device for binderfs's numbers).
#[test]
fn binderfs_numbers_open_nothing_elsewhere() {
    run(|g| {
        binderfs(g);
        let devices = ["/dev/binderfs/binder", "/dev/binderfs/binder-control"];
        for (k, path) in devices.into_iter().enumerate() {
            let rdev = g.stat(path).1.rdev;
            let copy = format!("/tmp/copy{k}");
            let p = g.cstr(&copy);
            assert_eq!(
                g.syscall(Sysno::mknodat, &[-100i64 as u64, p, 0o20_600, rdev]),
                0
            );
            assert_eq!(g.open(&copy, O_RDWR), -ENXIO, "{path}");
        }
        let major = g.stat("/dev/binderfs/binder").1.rdev >> 8 & 0xfff;
        // Minor 999: its low 8 bits, then the rest from bit 20.
        let dev = (major << 8) | (999 & 0xff) | ((999 & !0xff) << 12);
        let p = g.cstr("/tmp/none");
        assert_eq!(
            g.syscall(Sysno::mknodat, &[-100i64 as u64, p, 0o20_600, dev]),
            0
        );
        assert_eq!(g.open("/tmp/none", O_RDWR), -ENXIO);
        // The devices themselves open as before.
        assert!(g.open("/dev/binderfs/binder", O_RDWR) >= 0);
        g.exit(0);
    });
}
