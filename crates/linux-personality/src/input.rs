//! The input devices (feature `evdev`): Linux's input event interface, `/dev/input/event<n>`,
//! for devices the embedder attaches ([`Kernel::attach_input`]).
//!
//! A device's rules (what it says of itself, what it keeps, what a reader reads and asks) are
//! [`wasmshim_linux_evdev`]'s; here are its node and its descriptions, each one reader of the
//! device; blocking reads and `poll`; its directories in `/sys` and its uevents; and the two
//! ways events reach it, which both enter it as evdev frames at a virtual time:
//!
//! * **The schedule** ([`Kernel::input_at`], [`Kernel::input_after_open`]): frames held by the
//!   kernel until their time, a deadline of the run as a timer is, and kept in a checkpoint. A
//!   frame may wait for the device's first open and come so long after it, which keeps a script
//!   independent of how long the machine takes to boot. The schedule is among the run's inputs:
//!   the same schedule gives the same run.
//! * **The live feed** ([`Kernel::input_now`]): frames a host hands over as they happen (a
//!   browser's pointer events, a control of its own), taken at the virtual time of the call. A
//!   host calls it where it hands over console input, between runs when every task waits, and
//!   keeps what it handed over and when with the run's other live inputs, so that a replay
//!   hands over the same frames at the same virtual times.
//!
//! In `/sys` a device is `/sys/devices/virtual/input/input<n>`, as Linux has a device with no
//! parent: its `name`, `phys`, `uniq`, `id/`, `capabilities/`, `properties`, `modalias`,
//! `uevent` and `subsystem`, and its event handler's `event<n>`, holding `dev`, `uevent`,
//! `subsystem` and `device` (up to `input<n>`); `/sys/class/input` links both. Attaching one
//! sends `add` for each, `input<n>` first, as Linux registers them; a device manager makes the
//! node from `event<n>`'s (`SUBSYSTEM=input`, `DEVNAME=input/event<n>`). What Linux has and
//! this does not: the `power` directories, `inhibited`, and a parent device (a bus).
//!
//! Not modelled: a timestamp on the wall clock is the event's monotonic time moved by the wall
//! clock's offset at the read, where Linux takes it at the event (they differ only when the
//! wall clock is set in between); the device numbers past the first 32 (Linux allocates them
//! dynamically: here a 33rd device is refused); `fasync` (`SIGIO`); a device going away.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::{Rc, Weak};

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::dtype;
use wasmshim_linux_evdev::{Capabilities, ClientId, Env, Event, Times, uapi};

use crate::fd::FileKind;
use crate::kernel::{Kernel, Tid, WaitKey};
use crate::objects::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLRDNORM, EPOLLWRNORM};
use crate::procfs::ProcNode;
use crate::syscall::SysResult;
use crate::sysdev::Dev;
use crate::vfs::{Device, Ino};

/// `INPUT_MAJOR`.
const MAJOR: u32 = 13;
/// `EVDEV_MINOR_BASE`: event handler `n`'s minor is this plus `n`.
const MINOR_BASE: u32 = 64;
/// `EVDEV_MINORS`: the fixed minors there are.
const MINORS: u32 = 32;

/// Device `n`'s node's number.
pub(crate) fn rdev(n: u32) -> (u32, u32) {
    (MAJOR, MINOR_BASE + n)
}

/// An attached device.
#[derive(Debug)]
pub(crate) struct InputDev {
    pub(crate) dev: wasmshim_linux_evdev::Device,
    pub(crate) opens: Vec<Weak<RefCell<EvdevOpen>>>,
    /// When it was first opened (virtual ns), once it has been.
    pub(crate) first_open: Option<u64>,
}

/// One open description of `/dev/input/event<n>`: one reader of the device.
#[derive(Debug)]
pub(crate) struct EvdevOpen {
    /// Its wait key.
    pub(crate) id: u64,
    /// The device.
    pub(crate) n: u32,
    /// The reader it is.
    pub(crate) client: ClientId,
    /// The inode it was opened through (`fstat`).
    pub(crate) ino: Ino,
    pub(crate) generation: u64,
}

pub(crate) type EvdevRef = Rc<RefCell<EvdevOpen>>;

/// The frames the kernel holds for its devices.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Schedule {
    /// By virtual time and the order they were given: the device and its events.
    pub(crate) due: BTreeMap<(u64, u64), (u32, Vec<Event>)>,
    /// Waiting for their device's first open: the device, the time after it, the order and the
    /// events.
    pub(crate) after_open: Vec<(u32, u64, u64, Vec<Event>)>,
    /// The next order.
    pub(crate) next: u64,
}

/// An event as a checkpoint holds it.
pub(crate) fn event_tuple(e: &Event) -> (u16, u16, i32) {
    (e.ty, e.code, e.value)
}

/// What [`event_tuple`] gave.
pub(crate) fn tuple_event((ty, code, value): (u16, u16, i32)) -> Event {
    Event::new(ty, code, value)
}

/// What an ioctl reaches of the caller: its memory.
struct Caller<'a> {
    mem: &'a mut dyn wasmshim_cpu::GuestMemory,
}

impl Env for Caller<'_> {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        self.mem.read(addr, buf).map_err(|_| Errno::EFAULT)
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        crate::uaccess::write_bytes(self.mem, addr, data)
    }
}

/// Device `n`'s event handler in the table of devices ([`crate::sysdev`]): `event<n>` in class
/// `input`, below `input<n>`, its node `input/event<n>` with no mode of its driver's.
pub(crate) fn event_dev(n: u32) -> Dev {
    Dev {
        subsystem: "input",
        name: format!("event{n}"),
        device: Device::Input(n),
        rdev: rdev(n),
        devmode: None,
        devname: Some(format!("input/event{n}")),
        parent: Some(input_path(n)),
        part: None,
    }
}

/// `input<n>`'s path below `/sys`.
fn input_path(n: u32) -> String {
    format!("/devices/virtual/input/input{n}")
}

/// `input<n>` from its name.
fn input_number(name: &str) -> Option<u32> {
    let n = name.strip_prefix("input")?;
    (!n.starts_with('0') || n == "0")
        .then(|| n.parse().ok())
        .flatten()
}

fn dir(entries: impl IntoIterator<Item = (String, u8)>) -> ProcNode {
    ProcNode::Dir(
        entries
            .into_iter()
            .map(|(n, t)| (n.into_bytes(), t))
            .collect(),
    )
}

impl Kernel {
    /// Plugs in an input device that says `caps` of itself as `/dev/input/event<n>`, with its
    /// directories in `/sys` and its uevents; answers `n`. Devices count from 0 in the order they
    /// are attached; `ENOSPC` past 32.
    pub fn attach_input(&mut self, caps: Capabilities) -> Result<u32, Errno> {
        let n = u32::try_from(self.input.len()).map_err(|_| Errno::ENOSPC)?;
        if n >= MINORS {
            return Err(Errno::ENOSPC);
        }
        self.vfs.add_device(
            format!("input/event{n}").as_bytes(),
            Device::Input(n),
            0o600,
        );
        self.input.push(InputDev {
            dev: wasmshim_linux_evdev::Device::new(caps),
            opens: Vec::new(),
            first_open: None,
        });
        self.input_uevent_send(n, "add", None);
        self.uevent_send(&event_dev(n), "add", None);
        Ok(n)
    }

    /// What the attached devices say of themselves, in `/dev/input/event<n>` order.
    pub fn input_devices(&self) -> Vec<Capabilities> {
        self.input
            .iter()
            .map(|d| d.dev.capabilities().clone())
            .collect()
    }

    /// Has device `dev` send `events` at virtual time `at` (ns since boot; a time past is the
    /// next moment the machine runs). Frames end in `SYN_REPORT`; events after the last one wait
    /// for the device's next. Frames of one time are sent in the order they were given. Nothing
    /// for a device that is not attached.
    pub fn input_at(&mut self, at: u64, dev: u32, events: Vec<Event>) {
        if (dev as usize) >= self.input.len() {
            return;
        }
        let order = self.input_schedule.next;
        self.input_schedule.next += 1;
        self.input_schedule.due.insert((at, order), (dev, events));
    }

    /// As [`Kernel::input_at`], at `after` ns after device `dev` is first opened (at once if it
    /// has been).
    pub fn input_after_open(&mut self, after: u64, dev: u32, events: Vec<Event>) {
        let Some(d) = self.input.get(dev as usize) else {
            return;
        };
        match d.first_open {
            Some(t) => self.input_at(t.saturating_add(after), dev, events),
            None => {
                let order = self.input_schedule.next;
                self.input_schedule.next += 1;
                self.input_schedule
                    .after_open
                    .push((dev, after, order, events));
            }
        }
    }

    /// The live feed: device `dev` sends `events` now (the host's monotonic clock). See the
    /// module's documentation for when a host calls it.
    pub fn input_now(&mut self, dev: u32, events: &[Event], host: &mut dyn crate::Host) {
        let now = host.monotonic_ns();
        self.input_emit(dev, events, now);
    }

    /// Device `n` sends `events` at `at`; the readers that got a packet are woken.
    pub(crate) fn input_emit(&mut self, n: u32, events: &[Event], at: u64) {
        let Some(d) = self.input.get_mut(n as usize) else {
            return;
        };
        let woken = d.dev.emit(events, at);
        self.input_wake(n, &woken);
    }

    /// Wakes the descriptions of device `n` whose readers are `clients`.
    fn input_wake(&mut self, n: u32, clients: &[ClientId]) {
        if clients.is_empty() {
            return;
        }
        let Some(d) = self.input.get_mut(n as usize) else {
            return;
        };
        d.opens.retain(|w| w.strong_count() > 0);
        let mut ids = Vec::new();
        for o in d.opens.iter().filter_map(Weak::upgrade) {
            let mut o = o.borrow_mut();
            if clients.contains(&o.client) {
                o.generation += 1;
                ids.push(o.id);
            }
        }
        for id in ids {
            self.object_changed(id);
        }
    }

    /// The scheduled frames due by `now` are sent, in order.
    pub(crate) fn expire_input(&mut self, now: u64) {
        while let Some(entry) = self.input_schedule.due.first_entry() {
            let (at, _) = *entry.key();
            if at > now {
                break;
            }
            let (dev, events) = entry.remove();
            self.input_emit(dev, &events, now);
        }
    }

    /// When the next scheduled frame is due.
    pub(crate) fn next_input(&self) -> Option<u64> {
        self.input_schedule.due.keys().next().map(|&(at, _)| at)
    }

    /// An open of `/dev/input/event<n>` through `ino` at `now`: a new reader. The device's
    /// first open starts the frames waiting for it.
    pub(crate) fn evdev_open(&mut self, n: u32, ino: Ino, now: u64) -> Result<FileKind, Errno> {
        let id = self.new_object_id();
        let d = self.input.get_mut(n as usize).ok_or(Errno::ENODEV)?;
        let client = d.dev.open();
        let open = Rc::new(RefCell::new(EvdevOpen {
            id,
            n,
            client,
            ino,
            generation: 0,
        }));
        d.opens.push(Rc::downgrade(&open));
        if d.first_open.is_none() {
            d.first_open = Some(now);
            let waiting = std::mem::take(&mut self.input_schedule.after_open);
            let (now_due, still): (Vec<_>, Vec<_>) =
                waiting.into_iter().partition(|(dev, ..)| *dev == n);
            self.input_schedule.after_open = still;
            for (dev, after, order, events) in now_due {
                self.input_schedule
                    .due
                    .insert((now.saturating_add(after), order), (dev, events));
            }
        }
        Ok(FileKind::Evdev(open))
    }

    /// `/proc/<pid>/fd/<n>` of a description of the device opens the device again: a new
    /// reader.
    pub(crate) fn evdev_reopen(&mut self, o: &EvdevRef, now: u64) -> Result<FileKind, Errno> {
        let (n, ino) = {
            let o = o.borrow();
            (o.n, o.ino)
        };
        self.evdev_open(n, ino, now)
    }

    /// The last descriptor of a description is closed: its reader goes, its grab with it.
    pub(crate) fn evdev_release(&mut self, o: &EvdevRef) {
        let (n, client) = {
            let o = o.borrow();
            (o.n, o.client)
        };
        if let Some(d) = self.input.get_mut(n as usize) {
            d.dev.close(client);
        }
    }

    /// `poll` of a description: readable with a whole packet, writable always; `EPOLLHUP` and
    /// `EPOLLERR` once revoked (gk: `evdev_poll`).
    pub(crate) fn evdev_events(&self, o: &EvdevOpen) -> (u32, u64) {
        let Some(d) = self.input.get(o.n as usize) else {
            return (EPOLLHUP | EPOLLERR, o.generation);
        };
        let mut ev = if d.dev.revoked(o.client) {
            EPOLLHUP | EPOLLERR
        } else {
            EPOLLOUT | EPOLLWRNORM
        };
        if d.dev.readable(o.client) && !d.dev.revoked(o.client) {
            ev |= EPOLLIN | EPOLLRDNORM;
        }
        (ev, o.generation)
    }

    /// The clocks now, as a read gives an event's time on them: boot time is the monotonic
    /// clock here (the machine never suspends).
    fn input_clocks(host: &mut dyn crate::Host) -> Times {
        let monotonic = host.monotonic_ns();
        Times {
            realtime: host.realtime_ns(),
            monotonic,
            boottime: monotonic,
        }
    }

    /// `read(2)` of a description: whole events of whole packets; a blocking read waits for
    /// one.
    pub(crate) fn evdev_read(
        &mut self,
        o: &EvdevRef,
        buf: &mut [u8],
        nonblock: bool,
        host: &mut dyn crate::Host,
    ) -> Result<usize, Errno> {
        let (n, client, id) = {
            let o = o.borrow();
            (o.n, o.client, o.id)
        };
        let now = Self::input_clocks(host);
        let d = self.input.get_mut(n as usize).ok_or(Errno::ENODEV)?;
        match d.dev.read(client, buf.len(), now) {
            Ok(bytes) => {
                buf[..bytes.len()].copy_from_slice(&bytes);
                o.borrow_mut().generation += 1;
                Ok(bytes.len())
            }
            Err(Errno::EAGAIN) if !nonblock => Err(self.wait_for(WaitKey::Object(id), None, None)),
            Err(e) => Err(e),
        }
    }

    /// `write(2)` of a description: events injected into the device now.
    pub(crate) fn evdev_write(
        &mut self,
        o: &EvdevRef,
        data: &[u8],
        host: &mut dyn crate::Host,
    ) -> Result<usize, Errno> {
        let (n, client) = {
            let o = o.borrow();
            (o.n, o.client)
        };
        let now = host.monotonic_ns();
        let d = self.input.get_mut(n as usize).ok_or(Errno::ENODEV)?;
        let (taken, woken) = d.dev.write(client, data, now)?;
        self.input_wake(n, &woken);
        Ok(taken)
    }

    /// An ioctl on a description.
    pub(crate) fn evdev_ioctl(&mut self, tid: Tid, o: &EvdevRef, req: u64, arg: u64) -> SysResult {
        let req = u32::try_from(req).map_err(|_| Errno::EINVAL)?;
        let (n, client, id) = {
            let o = o.borrow();
            (o.n, o.client, o.id)
        };
        let r = {
            let mm = self.mm(tid);
            let mut mm = mm.borrow_mut();
            let mut caller = Caller {
                mem: mm.mem.as_mut(),
            };
            let d = self.input.get_mut(n as usize).ok_or(Errno::ENODEV)?;
            d.dev.ioctl(client, req, arg, &mut caller)?
        };
        // A revoke hangs the description up; a new clock may leave `SYN_DROPPED` to read.
        if matches!(req, uapi::EVIOCREVOKE | uapi::EVIOCSCLOCKID) {
            o.borrow_mut().generation += 1;
            self.object_changed(id);
        }
        Ok(r)
    }

    // ---- /sys ----

    /// Sends `input<n>`'s `action`, as [`Kernel::uevent_send`] sends a device's.
    pub(crate) fn input_uevent_send(
        &mut self,
        n: u32,
        action: &str,
        synth: Option<(&str, &[String])>,
    ) {
        let Some(d) = self.input.get(n as usize) else {
            return;
        };
        let env = d.dev.capabilities().uevent_vars();
        self.uevent_send_of(&input_path(n), "input", &env, action, synth);
    }

    /// A write to `input<n>`'s `uevent`.
    pub(crate) fn input_uevent_write(&mut self, n: u32, data: &[u8]) -> Result<(), Errno> {
        let env = self
            .input
            .get(n as usize)
            .ok_or(Errno::ENODEV)?
            .dev
            .capabilities()
            .uevent_vars();
        self.uevent_write_of(&input_path(n), "input", &env, data)
    }

    /// The node at `/sys/devices/virtual/input/<rest...>`, if the devices make it.
    pub(crate) fn input_sys(&self, rest: &[&str]) -> Result<ProcNode, Errno> {
        let file = |s: String| Ok(ProcNode::File(s.into_bytes()));
        let [name, rest @ ..] = rest else {
            return Ok(dir(
                (0..self.input.len()).map(|n| (format!("input{n}"), dtype::DT_DIR))
            ));
        };
        let n = input_number(name).ok_or(Errno::ENOENT)?;
        let caps = self
            .input
            .get(n as usize)
            .ok_or(Errno::ENOENT)?
            .dev
            .capabilities();
        let text = |s: &[u8]| format!("{}\n", String::from_utf8_lossy(s));
        match rest {
            [] => Ok(dir([
                ("capabilities".to_string(), dtype::DT_DIR),
                (format!("event{n}"), dtype::DT_DIR),
                ("id".to_string(), dtype::DT_DIR),
                ("modalias".to_string(), dtype::DT_REG),
                ("name".to_string(), dtype::DT_REG),
                ("phys".to_string(), dtype::DT_REG),
                ("properties".to_string(), dtype::DT_REG),
                ("subsystem".to_string(), dtype::DT_LNK),
                ("uevent".to_string(), dtype::DT_REG),
                ("uniq".to_string(), dtype::DT_REG),
            ])),
            ["name"] => file(text(&caps.name)),
            ["phys"] => file(text(&caps.phys)),
            ["uniq"] => file(text(&caps.uniq)),
            ["modalias"] => file(format!("{}\n", caps.modalias())),
            ["properties"] => file(format!("{}\n", caps.props_text())),
            ["uevent"] => file(
                caps.uevent_vars()
                    .iter()
                    .map(|v| format!("{v}\n"))
                    .collect(),
            ),
            ["subsystem"] => Ok(ProcNode::Link("../../../../class/input".into())),
            ["id"] => {
                Ok(dir(["bustype", "product", "vendor", "version"]
                    .map(|f| (f.to_string(), dtype::DT_REG))))
            }
            ["id", f] => {
                let id = caps.id;
                let v = match *f {
                    "bustype" => id.bustype,
                    "vendor" => id.vendor,
                    "product" => id.product,
                    "version" => id.version,
                    _ => return Err(Errno::ENOENT),
                };
                file(format!("{v:04x}\n"))
            }
            ["capabilities"] => Ok(dir(
                CAPABILITY_FILES.map(|(f, _)| (f.to_string(), dtype::DT_REG))
            )),
            ["capabilities", f] => {
                let ty = CAPABILITY_FILES
                    .iter()
                    .find(|(name, _)| name == f)
                    .ok_or(Errno::ENOENT)?
                    .1;
                file(format!("{}\n", caps.bitmap_text(ty)))
            }
            [ev, rest @ ..] if *ev == format!("event{n}") => {
                let d = event_dev(n);
                match rest {
                    ["device"] => Ok(ProcNode::Link(format!("../../input{n}").into())),
                    [] => match self.device_node(&d, rest)? {
                        ProcNode::Dir(mut e) => {
                            e.push((b"device".to_vec(), dtype::DT_LNK));
                            e.sort();
                            Ok(ProcNode::Dir(e))
                        }
                        other => Ok(other),
                    },
                    _ => self.device_node(&d, rest),
                }
            }
            _ => Err(Errno::ENOENT),
        }
    }

    /// The entries of `/sys/class/input`: each device and its event handler.
    pub(crate) fn input_class(&self) -> Vec<(String, u8)> {
        (0..self.input.len())
            .flat_map(|n| [format!("event{n}"), format!("input{n}")])
            .map(|name| (name, dtype::DT_LNK))
            .collect()
    }

    /// `/sys/class/input/<name>`: the link to it.
    pub(crate) fn input_class_link(&self, name: &str) -> Result<ProcNode, Errno> {
        let devpath = if let Some(n) = input_number(name) {
            input_path(n)
        } else {
            let n: u32 = name
                .strip_prefix("event")
                .filter(|n| !n.starts_with('0') || *n == "0")
                .and_then(|n| n.parse().ok())
                .ok_or(Errno::ENOENT)?;
            event_dev(n).devpath()
        };
        let n = devpath
            .rsplit('/')
            .find_map(input_number)
            .ok_or(Errno::ENOENT)?;
        if (n as usize) >= self.input.len() {
            return Err(Errno::ENOENT);
        }
        Ok(ProcNode::Link(format!("../..{devpath}").into()))
    }

    /// What `/sys/devices/virtual/input/<rest...>`'s writable file is: `input<n>`'s `uevent`
    /// or its event handler's.
    pub(crate) fn input_ctl(&self, rest: &[&str]) -> Option<crate::procfs::Ctl> {
        let n = input_number(rest.first()?)?;
        if (n as usize) >= self.input.len() {
            return None;
        }
        match &rest[1..] {
            ["uevent"] => Some(crate::procfs::Ctl::InputUevent { n }),
            [ev, "uevent"] if *ev == format!("event{n}") => Some(crate::procfs::Ctl::Uevent {
                block: false,
                rdev: rdev(n),
            }),
            _ => None,
        }
    }

    /// `/proc/bus/input/devices`: each device as input tools read it (the input core's format, gk:
    /// its identity, name, physical path, sysfs path, unique id, handlers, and the bitmaps of the
    /// properties and of each event type it has), a blank line after each.
    pub(crate) fn proc_input_devices(&self) -> String {
        let mut s = String::new();
        for (n, d) in self.input.iter().enumerate() {
            let caps = d.dev.capabilities();
            let id = caps.id;
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            s += &format!(
                "I: Bus={:04x} Vendor={:04x} Product={:04x} Version={:04x}\nN: Name=\"{}\"\nP: Phys={}\nS: Sysfs={}\nU: Uniq={}\nH: Handlers=event{n} \nB: PROP={}\nB: EV={}\n",
                id.bustype,
                id.vendor,
                id.product,
                id.version,
                text(&caps.name),
                text(&caps.phys),
                input_path(n as u32),
                text(&caps.uniq),
                caps.props_text(),
                caps.bitmap_text(uapi::EV_SYN),
            );
            for (name, ty) in PROC_BITMAPS {
                let bits = caps.bitmap_text(ty);
                if bits != "0" {
                    s += &format!("B: {name}={bits}\n");
                }
            }
            s.push('\n');
        }
        s
    }

    /// The event handlers' devices, for the table of devices.
    pub(crate) fn input_devs(&self) -> Vec<Dev> {
        (0..self.input.len() as u32).map(event_dev).collect()
    }
}

/// The bitmaps `/proc/bus/input/devices` prints after `EV`, in its order (gk), each when the
/// device has events of its type.
const PROC_BITMAPS: [(&str, u16); 8] = [
    ("KEY", uapi::EV_KEY),
    ("REL", uapi::EV_REL),
    ("ABS", uapi::EV_ABS),
    ("MSC", uapi::EV_MSC),
    ("LED", uapi::EV_LED),
    ("SND", uapi::EV_SND),
    ("FF", uapi::EV_FF),
    ("SW", uapi::EV_SW),
];

/// The files of a device's `capabilities` directory and the type each one's bitmap is of.
const CAPABILITY_FILES: [(&str, u16); 9] = [
    ("abs", uapi::EV_ABS),
    ("ev", uapi::EV_SYN),
    ("ff", uapi::EV_FF),
    ("key", uapi::EV_KEY),
    ("led", uapi::EV_LED),
    ("msc", uapi::EV_MSC),
    ("rel", uapi::EV_REL),
    ("snd", uapi::EV_SND),
    ("sw", uapi::EV_SW),
];
