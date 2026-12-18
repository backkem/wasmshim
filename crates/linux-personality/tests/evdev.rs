//! `/dev/input/event<n>` (feature `evdev`): devices the embedder attaches as a device manager
//! and an input reader find them (the node, its directories in `/sys`, the uevent its `uevent`
//! sends), the queries a reader asks, and events scheduled for a time or for a time after the
//! device's first open, read with their times, blocking, by `epoll`, and by one reader while it
//! holds a grab.

#![cfg(feature = "evdev")]

mod support;

use support::*;
use wasmshim_linux::evdev::{Capabilities, Event, uapi};
use wasmshim_linux_abi::Sysno;
use wasmshim_linux_abi::consts::open::{O_DIRECTORY, O_NONBLOCK, O_RDONLY, O_RDWR, O_WRONLY};

const EAGAIN: i64 = -11;
const EPOLLIN: u32 = 1;
const EVENT: usize = 24;

/// A touch screen of 720 by 1280 with ten slots, then a power key and the volume keys.
fn machine(schedule: impl FnOnce(&mut wasmshim_linux::Kernel) + 'static) -> Machine {
    Machine {
        setup: Some(Box::new(|k| {
            let touch = Capabilities::touchscreen("test touch", 720, 1280, 10);
            assert_eq!(k.attach_input(touch), Ok(0));
            let keys = [uapi::KEY_VOLUMEDOWN, uapi::KEY_VOLUMEUP, uapi::KEY_POWER];
            assert_eq!(
                k.attach_input(Capabilities::buttons("test keys", &keys)),
                Ok(1)
            );
            schedule(k);
        })),
        ..Machine::default()
    }
}

/// A finger down at (x, y) in slot 0, as one frame.
fn down(x: i32, y: i32) -> Vec<Event> {
    vec![
        Event::new(uapi::EV_ABS, uapi::ABS_MT_TRACKING_ID, 1),
        Event::new(uapi::EV_ABS, uapi::ABS_MT_POSITION_X, x),
        Event::new(uapi::EV_ABS, uapi::ABS_MT_POSITION_Y, y),
        Event::new(uapi::EV_KEY, uapi::BTN_TOUCH, 1),
        Event::report(),
    ]
}

fn key(code: u16, value: i32) -> Vec<Event> {
    vec![Event::new(uapi::EV_KEY, code, value), Event::report()]
}

fn read_file(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let bytes = g.read_vec(fd, 4096);
    g.close(fd);
    String::from_utf8(bytes).unwrap()
}

/// The events of `bytes`: (time in ns, type, code, value).
fn events(bytes: &[u8]) -> Vec<(u64, u16, u16, i32)> {
    bytes
        .chunks(EVENT)
        .map(|e| {
            let n = |i: usize| u64::from_le_bytes(e[i..i + 8].try_into().unwrap());
            let h = |i: usize| u16::from_le_bytes(e[i..i + 2].try_into().unwrap());
            let value = i32::from_le_bytes(e[20..24].try_into().unwrap());
            (n(0) * 1_000_000_000 + n(8) * 1000, h(16), h(18), value)
        })
        .collect()
}

fn ioctl(g: &mut Guest, fd: i64, cmd: u32, arg: u64) -> i64 {
    g.syscall(Sysno::ioctl, &[fd as u64, u64::from(cmd), arg])
}

/// Times on the monotonic clock, as an input reader asks.
fn monotonic(g: &mut Guest, fd: i64) {
    let clock = g.put(&uapi::CLOCK_MONOTONIC.to_le_bytes());
    assert_eq!(ioctl(g, fd, uapi::EVIOCSCLOCKID, clock), 0);
}

/// The nodes, their numbers, their directories in `/sys` and the uevent a write of `add` to one
/// sends: what a device manager makes the node from and what a reader reads of the device.
#[test]
fn a_device_is_found_where_a_device_manager_looks() {
    machine(|_| {}).run(|g| {
        let (r, st) = g.stat("/dev/input/event0");
        assert_eq!(r, 0);
        assert_eq!((st.kind(), st.rdev), (0o020000, (13 << 8) | 64));
        let (r, st) = g.stat("/dev/input/event1");
        assert_eq!((r, st.rdev), (0, (13 << 8) | 65));
        let fd = g.open("/sys/class/input", O_RDONLY);
        let mut names: Vec<String> = g.list_dir(fd).into_iter().map(|e| e.0).collect();
        names.retain(|n| !n.starts_with('.'));
        names.sort();
        assert_eq!(names, ["event0", "event1", "input0", "input1"]);
        assert_eq!(read_file(g, "/sys/class/input/event0/dev"), "13:64\n");
        assert_eq!(
            read_file(g, "/sys/class/input/event0/device/name"),
            "test touch\n"
        );
        assert_eq!(read_file(g, "/sys/class/input/input1/name"), "test keys\n");
        assert_eq!(read_file(g, "/sys/class/input/input0/properties"), "2\n");
        let uevent = read_file(g, "/sys/class/input/event0/uevent");
        for var in ["MAJOR=13", "MINOR=64", "DEVNAME=input/event0"] {
            assert!(uevent.lines().any(|l| l == var), "{var} in {uevent:?}");
        }
        assert_eq!(
            g.readlink("/sys/class/input/event0").1,
            b"../../devices/virtual/input/input0/event0"
        );
        // The device manager's coldplug: `add` written to `uevent` is heard on the socket.
        const MS_REMOUNT: u64 = 32;
        let (s, t) = (g.cstr("sysfs"), g.cstr("/sys"));
        assert_eq!(g.syscall(Sysno::mount, &[s, t, 0, MS_REMOUNT, 0]), 0);
        let sock = g.syscall(Sysno::socket, &[16, 2 | 0o4000, 15]);
        let mut addr = 16u16.to_le_bytes().to_vec();
        addr.extend([0, 0, 0, 0, 0, 0]);
        addr.extend(1u32.to_le_bytes());
        let a = g.put(&addr);
        assert_eq!(g.syscall(Sysno::bind, &[sock as u64, a, 12]), 0);
        let fd = g.open("/sys/class/input/event0/uevent", O_WRONLY);
        assert_eq!(g.write_all(fd, b"add"), 3);
        let got = g.read_vec(sock, 4096);
        let vars: Vec<&str> = std::str::from_utf8(&got).unwrap().split('\0').collect();
        assert_eq!(vars[0], "add@/devices/virtual/input/input0/event0");
        for var in [
            "SUBSYSTEM=input",
            "DEVNAME=input/event0",
            "MAJOR=13",
            "MINOR=64",
        ] {
            assert!(vars.contains(&var), "{var} in {vars:?}");
        }
    });
}

/// A device manager's coldboot walks `/sys/devices` by `readdir` alone, never following a link:
/// every entry it lists is there (`lstat`), and the walk reaches each device's `uevent` and its
/// event handler's.
#[test]
fn a_walk_of_sys_devices_reaches_every_input_uevent() {
    machine(|_| {}).run(|g| {
        const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
        const DT_DIR: u8 = 4;
        let mut uevents = Vec::new();
        let mut todo = vec!["/sys/devices".to_owned()];
        while let Some(d) = todo.pop() {
            let fd = g.open(&d, O_RDONLY | O_DIRECTORY);
            assert!(fd >= 0, "{d}: {fd}");
            for (name, ty) in g.list_dir(fd) {
                if name == "." || name == ".." {
                    continue;
                }
                let path = format!("{d}/{name}");
                let (r, _) = g.stat_at(AT_FDCWD, &path, AT_SYMLINK_NOFOLLOW);
                assert_eq!(r, 0, "{path} is listed and not there");
                if ty == DT_DIR {
                    todo.push(path);
                } else if name == "uevent" {
                    uevents.push(path);
                }
            }
            g.close(fd);
        }
        for want in [
            "/sys/devices/virtual/input/input0/uevent",
            "/sys/devices/virtual/input/input0/event0/uevent",
            "/sys/devices/virtual/input/input1/uevent",
            "/sys/devices/virtual/input/input1/event1/uevent",
        ] {
            assert!(uevents.iter().any(|u| u == want), "{want} not reached");
        }
    });
}

/// `/proc/bus/input/devices` describes each device as input tools read it.
#[test]
fn proc_lists_the_input_devices() {
    machine(|_| {}).run(|g| {
        let text = read_file(g, "/proc/bus/input/devices");
        let devices: Vec<&str> = text.split("\n\n").filter(|d| !d.is_empty()).collect();
        assert_eq!(devices.len(), 2, "{text:?}");
        let touch: Vec<&str> = devices[0].lines().collect();
        assert_eq!(touch[1], "N: Name=\"test touch\"");
        assert_eq!(touch[3], "S: Sysfs=/devices/virtual/input/input0");
        assert_eq!(touch[5], "H: Handlers=event0 ");
        assert_eq!(touch[6], "B: PROP=2");
        assert!(touch.iter().any(|l| l.starts_with("B: ABS=")), "{touch:?}");
        let keys: Vec<&str> = devices[1].lines().collect();
        assert_eq!(keys[1], "N: Name=\"test keys\"");
        assert!(keys.iter().any(|l| l.starts_with("B: KEY=")), "{keys:?}");
        assert!(!keys.iter().any(|l| l.starts_with("B: ABS=")), "{keys:?}");
        assert_eq!(
            read_file(g, "/proc/bus/input/handlers"),
            "N: Number=0 Name=evdev Minor=64\n"
        );
    });
}

/// A reader's queries: the version, the name, the identity, the properties and an axis.
#[test]
fn a_reader_asks_what_the_device_is() {
    machine(|_| {}).run(|g| {
        let fd = g.open("/dev/input/event0", O_RDONLY);
        assert!(fd >= 0);
        let buf = g.alloc(64);
        assert_eq!(ioctl(g, fd, uapi::EVIOCGVERSION, buf), 0);
        assert_eq!(g.u32_at(buf), 0x010001);
        let n = ioctl(g, fd, uapi::eviocg(0x06, 64), buf);
        assert_eq!(g.bytes(buf, n), b"test touch\0");
        assert_eq!(ioctl(g, fd, uapi::EVIOCGID, buf), 0);
        assert_eq!(
            u16::from_le_bytes([g.bytes(buf, 2)[0], g.bytes(buf, 2)[1]]),
            6
        );
        assert_eq!(ioctl(g, fd, uapi::eviocg(0x09, 4), buf), 4);
        assert_eq!(g.u32_at(buf), 1 << uapi::INPUT_PROP_DIRECT);
        assert_eq!(
            ioctl(g, fd, uapi::eviocgabs(uapi::ABS_MT_POSITION_X), buf),
            0
        );
        // value, minimum, maximum.
        assert_eq!((g.i32_at(buf + 4), g.i32_at(buf + 8)), (0, 719));
        assert_eq!(
            ioctl(g, fd, uapi::eviocgabs(uapi::ABS_MT_POSITION_Y), buf),
            0
        );
        assert_eq!(g.i32_at(buf + 8), 1279);
    });
}

/// A frame scheduled for a time is read at that time with that time; a non-blocking read before
/// it is `EAGAIN`, and `epoll` says when there is one.
#[test]
fn a_scheduled_frame_is_read_at_its_time() {
    let at = START_NS + 250_000_000;
    machine(move |k| {
        k.input_at(at, 0, down(100, 200));
        k.input_at(at + 1_000_000, 1, key(uapi::KEY_POWER, 1));
    })
    .run(move |g| {
        let fd = g.open("/dev/input/event0", O_RDONLY | O_NONBLOCK);
        monotonic(g, fd);
        let buf = g.alloc(EVENT * 16);
        assert_eq!(g.read(fd, buf, (EVENT * 16) as u64), EAGAIN);
        let ep = g.syscall(Sysno::epoll_create1, &[0]);
        // `struct epoll_event`: its events, four bytes of padding, its data.
        let mut e = EPOLLIN.to_le_bytes().to_vec();
        e.extend([0; 4]);
        e.extend(7u64.to_le_bytes());
        let ev = g.put(&e);
        assert_eq!(
            g.syscall(Sysno::epoll_ctl, &[ep as u64, 1, fd as u64, ev]),
            0
        );
        let out = g.alloc(16);
        assert_eq!(
            g.syscall(Sysno::epoll_pwait, &[ep as u64, out, 1, u64::MAX, 0, 8]),
            1
        );
        assert_eq!(g.clock_ns(1), at);
        let n = g.read(fd, buf, (EVENT * 16) as u64);
        let got = events(&g.bytes(buf, n));
        // The frame, at its time, the single-touch axes the input core adds among it.
        assert!(got.iter().all(|e| e.0 == at), "{got:?}");
        for e in [
            (at, uapi::EV_ABS, uapi::ABS_MT_TRACKING_ID, 1),
            (at, uapi::EV_ABS, uapi::ABS_MT_POSITION_X, 100),
            (at, uapi::EV_ABS, uapi::ABS_MT_POSITION_Y, 200),
            (at, uapi::EV_KEY, uapi::BTN_TOUCH, 1),
        ] {
            assert!(got.contains(&e), "{e:?} in {got:?}");
        }
        assert_eq!(got.last(), Some(&(at, uapi::EV_SYN, uapi::SYN_REPORT, 0)));
        // The key, read by a blocking reader of the other device.
        let keys = g.open("/dev/input/event1", O_RDONLY);
        monotonic(g, keys);
        let n = g.read(keys, buf, (EVENT * 16) as u64);
        assert_eq!(
            events(&g.bytes(buf, n)),
            [
                (at + 1_000_000, uapi::EV_KEY, uapi::KEY_POWER, 1),
                (at + 1_000_000, uapi::EV_SYN, uapi::SYN_REPORT, 0),
            ]
        );
    });
}

/// A frame scheduled after the device's first open comes that long after it, however late the
/// open; a reader that holds a grab is the only one that reads it.
#[test]
fn a_frame_after_the_first_open_waits_for_it() {
    machine(|k| k.input_after_open(30_000_000, 1, key(uapi::KEY_VOLUMEUP, 1))).run(|g| {
        assert_eq!(g.nanosleep(2_000_000_000), 0);
        let opened = g.clock_ns(1);
        let first = g.open("/dev/input/event1", O_RDONLY);
        let second = g.open("/dev/input/event1", O_RDWR | O_NONBLOCK);
        monotonic(g, first);
        assert_eq!(ioctl(g, first, uapi::EVIOCGRAB, 1), 0);
        let buf = g.alloc(EVENT * 4);
        let n = g.read(first, buf, (EVENT * 4) as u64);
        assert_eq!(
            events(&g.bytes(buf, n)),
            [
                (opened + 30_000_000, uapi::EV_KEY, uapi::KEY_VOLUMEUP, 1),
                (opened + 30_000_000, uapi::EV_SYN, uapi::SYN_REPORT, 0),
            ]
        );
        assert_eq!(g.read(second, buf, (EVENT * 4) as u64), EAGAIN);
    });
}
