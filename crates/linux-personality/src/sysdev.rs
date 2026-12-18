//! The machine's devices as one table: the nodes of the built-in `/dev`, the device
//! directories of `/sys` and the uevents a device manager in user space hears of them.
//!
//! Each device but the disk is a virtual one, as Linux has its memory devices, terminals and
//! loop devices: `/sys/devices/virtual/<subsystem>/<name>`, holding `dev`, `uevent` and a
//! `subsystem` link, with the links to it from `/sys/class/<subsystem>`, `/sys/block` (a block device) and
//! `/sys/dev/{char,block}/<major>:<minor>`. A loop device has a `queue` directory of the two
//! settings a device manager tunes and, while it is bound, a `loop` directory that says to what.
//! The table holds the fixed devices and the loop devices there are now (`LOOP_CTL_ADD` and
//! `LOOP_CTL_REMOVE` change it, each with its uevent).
//!
//! A write of an action to a device's `uevent` sends that action's message to every uevent
//! socket listening ([`crate::objects::netlink`]), as Linux's synthetic uevents are, with the
//! next sequence number. What Linux 6.12 has and this table does not: the `power` directory of
//! each device and the console's `active`, any attribute of a loop device but `dev`, `uevent`,
//! its two queue settings and, while it is bound, its `loop` directory, the disk sequence
//! number (`DISKSEQ`, and `BLKGETDISKSEQ`), the backing-device directory
//! (`/sys/devices/virtual/bdi`) and its messages, a loop device's `change` messages when it
//! is bound and cleared, and the framebuffers and HID devices the embedder attaches, which
//! have nodes in `/dev` and nothing in `/sys`.
//!
//! An attached display (`Kernel::attach_drm`, with the `drm` feature) is in the table: its
//! card, its render node and the system heap, each with its `add` when it is attached. Its
//! devices are virtual here too, where Linux has them under their parent device (a platform or
//! PCI device's `drm` directory); a device manager names their nodes by `DEVNAME`, not by
//! that path.
//!
//! The disk held in memory ([`crate::memdisk`]) and its partitions are on a bus, as a virtual
//! machine's disk is: their directories are under their PCI device, each partition in its
//! disk's, and their `uevent` says a partition's number and name.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::dtype;

use crate::kernel::Kernel;
use crate::objects::netlink::UEVENT_BUFFER_SIZE;
use crate::procfs::ProcNode;
use crate::vfs::Device;

/// One device of the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Dev {
    /// Its class: `mem`, `tty`, `misc`, `block`, or the display's `drm` and `dma_heap`.
    pub(crate) subsystem: &'static str,
    /// Its name, in `/dev` and `/sys`.
    pub(crate) name: String,
    /// The device behind its node.
    pub(crate) device: Device,
    /// Its device number.
    pub(crate) rdev: (u32, u32),
    /// The mode its driver gives its node (`DEVMODE`), if any: 0600 else.
    pub(crate) devmode: Option<u32>,
    /// Its node's path below `/dev` (`DEVNAME`) when that is not its name: `dri/card0`.
    pub(crate) devname: Option<String>,
    /// The directory of `/sys` it is in when it is not a virtual device: its parent device's
    /// (the disk's, [`crate::memdisk`]).
    pub(crate) parent: Option<String>,
    /// For a partition, its number (`PARTN`) and name (`PARTNAME`).
    pub(crate) part: Option<(u32, String)>,
}

impl Dev {
    /// Whether it is a block device.
    pub(crate) fn block(&self) -> bool {
        self.subsystem == "block"
    }

    /// The mode of its node in `/dev`.
    pub(crate) fn perm(&self) -> u32 {
        self.devmode.unwrap_or(0o600)
    }

    /// Its path under `/sys`, as `DEVPATH` gives it.
    pub(crate) fn devpath(&self) -> String {
        match &self.parent {
            Some(p) => format!("{p}/{}", self.name),
            None => format!("/devices/virtual/{}/{}", self.subsystem, self.name),
        }
    }

    /// Its path's components below `/sys/devices`.
    fn below_devices(&self) -> Vec<String> {
        self.devpath()
            .split('/')
            .filter(|c| !c.is_empty())
            .skip(1)
            .map(String::from)
            .collect()
    }

    /// What its `uevent` file holds, one variable a line, and its messages after their
    /// `SUBSYSTEM` (and synthetic arguments): as Linux 6.12 gives them for these devices.
    fn env(&self) -> Vec<String> {
        let mut env = vec![
            format!("MAJOR={}", self.rdev.0),
            format!("MINOR={}", self.rdev.1),
            format!("DEVNAME={}", self.devname.as_deref().unwrap_or(&self.name)),
        ];
        match &self.part {
            // A partition says its number and, as a GPT or `blkdevparts=` gives it, its name.
            Some((n, name)) => {
                env.push("DEVTYPE=partition".into());
                env.push(format!("PARTN={n}"));
                env.push(format!("PARTNAME={name}"));
            }
            None if self.block() => env.push("DEVTYPE=disk".into()),
            None => {}
        }
        // A DRM device is one of its card's minors (`drm_sysfs_device_minor`; gk).
        if self.subsystem == "drm" {
            env.push("DEVTYPE=drm_minor".into());
        }
        if let Some(m) = self.devmode {
            env.push(format!("DEVMODE=0{m:o}"));
        }
        env
    }
}

/// A fixed device: its subsystem, name, device, number and `DEVMODE`.
type Fixed = (&'static str, &'static str, Device, (u32, u32), Option<u32>);

/// The fixed devices, as Linux 6.12 has them.
const FIXED: [Fixed; 10] = [
    ("mem", "null", Device::Null, (1, 3), Some(0o666)),
    ("mem", "zero", Device::Zero, (1, 5), Some(0o666)),
    ("mem", "full", Device::Full, (1, 7), Some(0o666)),
    ("mem", "random", Device::Random, (1, 8), Some(0o666)),
    ("mem", "urandom", Device::Random, (1, 9), Some(0o666)),
    ("mem", "kmsg", Device::Kmsg, (1, 11), Some(0o644)),
    ("tty", "tty", Device::Tty, (5, 0), Some(0o666)),
    ("tty", "console", Device::Console, (5, 1), None),
    ("tty", "ptmx", Device::Ptmx, (5, 2), Some(0o666)),
    (
        "misc",
        "loop-control",
        Device::LoopControl,
        crate::block::LOOP_CONTROL,
        None,
    ),
];

/// The table of a machine whose loop devices are `loops`, with the display's devices when one
/// is attached (`display`).
fn table(loops: impl Iterator<Item = u32>, display: bool) -> Vec<Dev> {
    let fixed = FIXED
        .iter()
        .map(|&(subsystem, name, device, rdev, devmode)| Dev {
            subsystem,
            name: name.into(),
            device,
            rdev,
            devmode,
            devname: None,
            parent: None,
            part: None,
        });
    let display = display.then(display_devs).into_iter().flatten();
    #[cfg(feature = "ashmem")]
    let fixed = fixed.chain([crate::ashmem::sys_dev()]);
    fixed.chain(loops.map(loop_dev)).chain(display).collect()
}

/// The display's devices ([`Kernel::attach_drm`]): its card and render node in class `drm` and
/// the system heap in class `dma_heap`, their nodes in directories of `/dev` as their drivers
/// name them, with no mode of their own (Linux 6.18's vkms and system heap; gk).
#[cfg(feature = "drm")]
fn display_devs() -> Vec<Dev> {
    let dev = |subsystem, name: &str, devname, device: Device| Dev {
        subsystem,
        name: name.into(),
        device,
        rdev: device.rdev(),
        devmode: None,
        devname: Some(String::from(devname)),
        parent: None,
        part: None,
    };
    vec![
        dev("drm", "card0", "dri/card0", Device::DrmCard),
        dev("drm", "renderD128", "dri/renderD128", Device::DrmRender),
        dev("dma_heap", "system", "dma_heap/system", Device::DmaHeap),
    ]
}

#[cfg(not(feature = "drm"))]
fn display_devs() -> Vec<Dev> {
    Vec::new()
}

/// Loop device `n`.
pub(crate) fn loop_dev(n: u32) -> Dev {
    Dev {
        subsystem: "block",
        name: format!("loop{n}"),
        device: Device::Loop(n),
        rdev: (crate::block::LOOP_MAJOR, n),
        devmode: None,
        devname: None,
        parent: None,
        part: None,
    }
}

/// The devices at boot: the nodes of the built-in `/dev`.
pub(crate) fn at_boot() -> Vec<Dev> {
    table(crate::block::Loops::default().0.into_keys(), false)
}

/// The actions a `uevent` file takes (`kobject_action_type`; Linux 6.12 was seen to take
/// `add`, `change`, `remove` and `online`, the rest from knowledge, unchecked).
const ACTIONS: [&str; 8] = [
    "add", "remove", "change", "move", "online", "offline", "bind", "unbind",
];

/// A written action: the word, its UUID (`0` when none) and its `KEY=VALUE` arguments.
/// `EINVAL` for a word not an action, a UUID not of the form, or an argument without `=` or
/// with a key not of letters and digits (from knowledge, unchecked). A newline after it is
/// taken, as Linux 6.12 was seen to.
fn written_action(data: &[u8]) -> Result<(&'static str, String, Vec<String>), Errno> {
    let text = std::str::from_utf8(data).map_err(|_| Errno::EINVAL)?;
    let text = text.strip_suffix('\n').unwrap_or(text);
    let mut words = text.split(' ');
    let word = words.next().unwrap_or_default();
    let action = ACTIONS
        .iter()
        .copied()
        .find(|a| *a == word)
        .ok_or(Errno::EINVAL)?;
    let uuid = match words.next() {
        None => "0".to_string(),
        Some(u) if is_uuid(u) => u.to_string(),
        Some(_) => return Err(Errno::EINVAL),
    };
    let mut args = Vec::new();
    for arg in words {
        let (key, value) = arg.split_once('=').ok_or(Errno::EINVAL)?;
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(Errno::EINVAL);
        }
        args.push(format!("SYNTH_ARG_{key}={value}"));
    }
    Ok((action, uuid, args))
}

/// Whether `s` is a UUID's text: 8-4-4-4-12 hexadecimal digits.
fn is_uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

/// A uevent message: `<action>@<devpath>`, then its variables, each ended by a NUL.
#[cfg(test)]
fn message(dev: &Dev, action: &str, synth: Option<(&str, &[String])>, seqnum: u64) -> Vec<u8> {
    message_of(
        &dev.devpath(),
        dev.subsystem,
        &dev.env(),
        action,
        synth,
        seqnum,
    )
}

/// A uevent message of the device at `path` in `subsystem` whose own variables are `env`:
/// `<action>@<devpath>`, then its variables, each ended by a NUL.
fn message_of(
    path: &str,
    subsystem: &str,
    env: &[String],
    action: &str,
    synth: Option<(&str, &[String])>,
    seqnum: u64,
) -> Vec<u8> {
    let mut vars = vec![
        format!("ACTION={action}"),
        format!("DEVPATH={path}"),
        format!("SUBSYSTEM={subsystem}"),
    ];
    if let Some((uuid, args)) = synth {
        vars.push(format!("SYNTH_UUID={uuid}"));
        vars.extend(args.iter().cloned());
    }
    vars.extend(env.iter().cloned());
    vars.push(format!("SEQNUM={seqnum}"));
    let mut m = format!("{action}@{path}").into_bytes();
    m.push(0);
    for v in vars {
        m.extend_from_slice(v.as_bytes());
        m.push(0);
    }
    m
}

/// The files of a bound loop device's `loop` directory (Linux's `loop` attribute group; gk).
const LOOP_ATTRS: [&str; 6] = [
    "autoclear",
    "backing_file",
    "dio",
    "offset",
    "partscan",
    "sizelimit",
];

/// A loop device's `queue/scheduler` with no scheduler but `none`: what Linux 6.12 reads
/// while no other is loaded. A loop device here has no queue to schedule.
const SCHEDULER: &str = "[none] \n";

/// `queue/nr_requests`' least value (`BLKDEV_MIN_RQ`), to which a smaller one is raised, as
/// Linux 6.12 was seen to.
const MIN_REQUESTS: u32 = 4;

/// `queue/nr_requests`' value at boot and its most: a loop device's queue depth (Linux's
/// default `hw_queue_depth`; from knowledge, unchecked). Linux 6.12 was seen to refuse 100000.
pub(crate) const NR_REQUESTS: u32 = 128;

fn dir(entries: impl IntoIterator<Item = (String, u8)>) -> ProcNode {
    ProcNode::Dir(
        entries
            .into_iter()
            .map(|(n, t)| (n.into_bytes(), t))
            .collect(),
    )
}

impl Kernel {
    /// Whether a display is attached (its devices are in the table).
    fn has_display(&self) -> bool {
        #[cfg(feature = "drm")]
        return self.drm.is_some();
        #[cfg(not(feature = "drm"))]
        false
    }

    /// The devices there are now.
    pub(crate) fn devices_now(&self) -> Vec<Dev> {
        let mut t = table(self.loops.0.keys().copied(), self.has_display());
        t.extend(self.disk_devs());
        #[cfg(feature = "evdev")]
        t.extend(self.input_devs());
        t
    }

    /// The display's devices were added: each one's `add` sent, as their drivers send it when
    /// they register them.
    #[cfg(feature = "drm")]
    pub(crate) fn display_uevents(&mut self) {
        for d in display_devs() {
            self.uevent_send(&d, "add", None);
        }
    }

    /// The device of the table at `subsystem` and `name`.
    fn device_named(&self, subsystem: &str, name: &str) -> Option<Dev> {
        self.devices_now()
            .into_iter()
            .find(|d| d.subsystem == subsystem && d.name == name)
    }

    /// The node at `/sys/<parts...>` that the table makes, if it makes it. The root and
    /// `devices` are the skeleton's ([`crate::sysfs`]) with the table's entries added by
    /// [`Kernel::sysdev_entries`].
    pub(crate) fn sysdev_lookup(&self, parts: &[&str]) -> Option<Result<ProcNode, Errno>> {
        if let Some(node) = self.sysnet_lookup(parts) {
            return Some(node);
        }
        let devs = self.devices_now();
        let subsystems = || {
            let mut s: Vec<&str> = devs.iter().map(|d| d.subsystem).collect();
            // The network interfaces ([`crate::sysnet`]), `lo` always among them.
            s.push("net");
            s.sort_unstable();
            s.dedup();
            s
        };
        let found = |sub: &str, name: &str| {
            devs.iter()
                .find(|d| d.subsystem == sub && d.name == name)
                .cloned()
                .ok_or(Errno::ENOENT)
        };
        let node = match parts {
            ["devices", "virtual"] | ["class"] => Ok(dir(subsystems()
                .into_iter()
                .map(|s| (s.to_string(), dtype::DT_DIR)))),
            // The input devices: each `input<n>` with its event handler below it (before the
            // listing by subsystem, which would list the handlers).
            #[cfg(feature = "evdev")]
            ["devices", "virtual", "input", rest @ ..] if !self.input.is_empty() => {
                self.input_sys(rest)
            }
            ["devices", "virtual", sub] => {
                let names: Vec<(String, u8)> = devs
                    .iter()
                    .filter(|d| d.subsystem == *sub)
                    .map(|d| (d.name.clone(), dtype::DT_DIR))
                    .collect();
                if names.is_empty() {
                    Err(Errno::ENOENT)
                } else {
                    Ok(dir(names))
                }
            }
            #[cfg(feature = "evdev")]
            ["class", "input"] if !self.input.is_empty() => Ok(dir(self.input_class())),
            #[cfg(feature = "evdev")]
            ["class", "input", name] if !self.input.is_empty() => self.input_class_link(name),
            ["devices", "virtual", sub, name, rest @ ..] => {
                found(sub, name).and_then(|d| self.device_node(&d, rest))
            }
            ["class", sub] => {
                let links: Vec<(String, u8)> = devs
                    .iter()
                    .filter(|d| d.subsystem == *sub)
                    .map(|d| (d.name.clone(), dtype::DT_LNK))
                    .collect();
                if links.is_empty() {
                    Err(Errno::ENOENT)
                } else {
                    Ok(dir(links))
                }
            }
            ["class", sub, name] => {
                found(sub, name).map(|d| ProcNode::Link(format!("../..{}", d.devpath()).into()))
            }
            ["block"] => Ok(dir(devs
                .iter()
                .filter(|d| d.block() && d.part.is_none())
                .map(|d| (d.name.clone(), dtype::DT_LNK)))),
            // Disks only: a partition is in its disk's directory.
            ["block", name] => found("block", name)
                .and_then(|d| d.part.is_none().then_some(d).ok_or(Errno::ENOENT))
                .map(|d| ProcNode::Link(format!("..{}", d.devpath()).into())),
            ["dev"] => Ok(dir(
                ["block", "char"].map(|n| (n.to_string(), dtype::DT_DIR))
            )),
            ["dev", kind @ ("block" | "char")] => Ok(dir(devs
                .iter()
                .filter(|d| d.block() == (*kind == "block"))
                .map(|d| (format!("{}:{}", d.rdev.0, d.rdev.1), dtype::DT_LNK)))),
            ["dev", kind @ ("block" | "char"), number] => devs
                .iter()
                .find(|d| {
                    d.block() == (*kind == "block")
                        && format!("{}:{}", d.rdev.0, d.rdev.1) == *number
                })
                .map(|d| ProcNode::Link(format!("../..{}", d.devpath()).into()))
                .ok_or(Errno::ENOENT),
            // The devices on a bus (the disk), and the directories on the way to them.
            ["devices", rest @ ..]
                if !rest.is_empty() && !matches!(rest[0], "virtual" | "system") =>
            {
                return self.bus_node(&devs, rest);
            }
            ["class", ..] | ["block", ..] | ["dev", ..] => Err(Errno::ENOENT),
            _ => return None,
        };
        Some(node)
    }

    /// The target of the link of sysfs at `key`, if it is one the table makes: what a walk
    /// through it follows.
    pub(crate) fn sys_link(&self, key: &[u8]) -> Option<Vec<u8>> {
        let text = std::str::from_utf8(key.strip_prefix(b"/sys/")?).ok()?;
        let parts: Vec<&str> = text.split('/').collect();
        match self.sysdev_lookup(&parts)? {
            Ok(ProcNode::Link(target)) => Some(target),
            _ => None,
        }
    }

    /// The entries the table adds to the skeleton's directory at `parts`.
    pub(crate) fn sysdev_entries(&self, parts: &[&str]) -> Vec<String> {
        match parts {
            [] => ["block", "class", "dev"].map(String::from).to_vec(),
            ["devices"] => {
                let mut e = vec!["virtual".to_string()];
                for d in self.disk_devs() {
                    if let Some(first) = d.below_devices().into_iter().next()
                        && !e.contains(&first)
                    {
                        e.push(first);
                    }
                }
                e
            }
            _ => Vec::new(),
        }
    }

    /// The device of `devs` on a bus whose directory `q` (below `/sys/devices`) is in, with
    /// the number of `q`'s components its path takes: the deepest one.
    fn bus_owner(devs: &[Dev], q: &[&str]) -> Option<(Dev, usize)> {
        devs.iter()
            .filter(|d| d.parent.is_some())
            .map(|d| (d, d.below_devices()))
            .filter(|(_, c)| c.len() <= q.len() && c.iter().zip(q).all(|(a, b)| a == b))
            .max_by_key(|(_, c)| c.len())
            .map(|(d, c)| (d.clone(), c.len()))
    }

    /// The node at `/sys/devices/<q...>` below a device on a bus: its directory (with the
    /// directories of the devices in it), a node of it, or a directory on the way to one.
    /// `None` for a path no device on a bus is on.
    fn bus_node(&self, devs: &[Dev], q: &[&str]) -> Option<Result<ProcNode, Errno>> {
        if let Some((d, n)) = Self::bus_owner(devs, q) {
            let rest = &q[n..];
            let mut node = self.device_node(&d, rest);
            if rest.is_empty()
                && let Ok(ProcNode::Dir(e)) = &mut node
            {
                for c in devs
                    .iter()
                    .filter(|c| c.parent.as_deref() == Some(&*d.devpath()))
                {
                    e.push((c.name.clone().into_bytes(), dtype::DT_DIR));
                }
                e.sort();
            }
            return Some(node);
        }
        let mut next: Vec<String> = devs
            .iter()
            .filter(|d| d.parent.is_some())
            .map(Dev::below_devices)
            .filter(|c| c.len() > q.len() && c.iter().zip(q).all(|(a, b)| a == b))
            .map(|c| c[q.len()].clone())
            .collect();
        if next.is_empty() {
            return None;
        }
        next.sort();
        next.dedup();
        Some(Ok(dir(next.into_iter().map(|n| (n, dtype::DT_DIR)))))
    }

    /// The file and window loop device `d` is bound to, if it is a bound loop device.
    fn loop_bound(&self, d: &Dev) -> Option<&crate::block::Bound> {
        match d.device {
            Device::Loop(n) => self.loops.0.get(&n)?.bound.as_ref(),
            _ => None,
        }
    }

    /// A file of a bound loop device's `loop` directory, as Linux shows it: the backing file's
    /// path (as `/proc/<pid>/fd` named it to the process that bound it), the window's offset and
    /// size limit in bytes, and three of its flags as `0` or `1`. `None` for a name not of the
    /// group.
    fn loop_attr(b: &crate::block::Bound, attr: &str) -> Option<Vec<u8>> {
        use crate::block::lo::{AUTOCLEAR, DIRECT_IO, PARTSCAN};
        let flag = |f: u32| format!("{}\n", u8::from(b.flags & f != 0)).into_bytes();
        Some(match attr {
            "backing_file" => {
                let mut p = b.file.borrow().path.clone();
                p.push(b'\n');
                p
            }
            "offset" => format!("{}\n", b.offset).into_bytes(),
            "sizelimit" => format!("{}\n", b.sizelimit).into_bytes(),
            "autoclear" => flag(AUTOCLEAR),
            "partscan" => flag(PARTSCAN),
            "dio" => flag(DIRECT_IO),
            _ => return None,
        })
    }

    /// A node in device `d`'s directory, at `rest` below it.
    pub(crate) fn device_node(&self, d: &Dev, rest: &[&str]) -> Result<ProcNode, Errno> {
        let file = |s: String| Ok(ProcNode::File(s.into_bytes()));
        match rest {
            [] => {
                let mut entries = vec![
                    ("dev".to_string(), dtype::DT_REG),
                    ("subsystem".to_string(), dtype::DT_LNK),
                    ("uevent".to_string(), dtype::DT_REG),
                ];
                if matches!(d.device, Device::Loop(_)) {
                    entries.push(("queue".to_string(), dtype::DT_DIR));
                }
                // The disk and its partitions: their size and read-only flag; a partition its
                // number and first sector.
                if let Device::Disk(_) = d.device {
                    entries.push(("ro".to_string(), dtype::DT_REG));
                    entries.push(("size".to_string(), dtype::DT_REG));
                    if d.part.is_some() {
                        entries.push(("partition".to_string(), dtype::DT_REG));
                        entries.push(("start".to_string(), dtype::DT_REG));
                    }
                    entries.sort();
                }
                // Linux adds the group when it binds the device and takes it away when it is
                // cleared.
                if self.loop_bound(d).is_some() {
                    entries.push(("loop".to_string(), dtype::DT_DIR));
                }
                Ok(dir(entries))
            }
            ["loop"] if self.loop_bound(d).is_some() => {
                Ok(dir(LOOP_ATTRS.map(|n| (n.to_string(), dtype::DT_REG))))
            }
            ["loop", attr] => self
                .loop_bound(d)
                .and_then(|b| Self::loop_attr(b, attr))
                .map(ProcNode::File)
                .ok_or(Errno::ENOENT),
            ["dev"] => file(format!("{}:{}\n", d.rdev.0, d.rdev.1)),
            ["uevent"] => file(d.env().iter().map(|v| format!("{v}\n")).collect()),
            // Up from its directory to `/sys`, then its class.
            ["subsystem"] => Ok(ProcNode::Link(
                format!(
                    "{}class/{}",
                    "../".repeat(d.below_devices().len() + 1),
                    d.subsystem
                )
                .into(),
            )),
            ["size"] | ["ro"] | ["partition"] | ["start"]
                if matches!(d.device, Device::Disk(_)) =>
            {
                let Device::Disk(p) = d.device else {
                    return Err(Errno::ENOENT);
                };
                let disk = self.disk.as_ref().ok_or(Errno::ENOENT)?;
                match (rest[0], &d.part) {
                    ("size", _) => file(format!("{}\n", disk.size_of(p) / 512)),
                    ("ro", _) => file(format!("{}\n", u8::from(disk.read_only(p)))),
                    ("partition", Some((n, _))) => file(format!("{n}\n")),
                    ("start", Some(_)) => file(format!("{}\n", disk.start_of(p))),
                    _ => Err(Errno::ENOENT),
                }
            }
            ["queue"] if matches!(d.device, Device::Loop(_)) => {
                Ok(dir(
                    ["nr_requests", "scheduler"].map(|n| (n.to_string(), dtype::DT_REG))
                ))
            }
            ["queue", "scheduler"] if matches!(d.device, Device::Loop(_)) => file(SCHEDULER.into()),
            ["queue", "nr_requests"] => match d.device {
                Device::Loop(n) => file(format!(
                    "{}\n",
                    self.loops.0.get(&n).map_or(NR_REQUESTS, |l| l.nr_requests)
                )),
                _ => Err(Errno::ENOENT),
            },
            _ => Err(Errno::ENOENT),
        }
    }

    /// What generated file `key` under `/sys` is, if its writes change the kernel: a device's
    /// `uevent`, a loop device's queue setting.
    pub(crate) fn sysdev_ctl(&self, key: &[u8]) -> Option<crate::procfs::Ctl> {
        use crate::procfs::Ctl;
        let text = std::str::from_utf8(key.strip_prefix(b"/sys/")?).ok()?;
        let parts: Vec<&str> = text.split('/').collect();
        match parts.as_slice() {
            #[cfg(feature = "evdev")]
            ["devices", "virtual", "input", rest @ ..] => self.input_ctl(rest),
            ["devices", "virtual", sub, name, rest @ ..] => {
                let d = self.device_named(sub, name)?;
                match (rest, d.device) {
                    (["uevent"], _) => Some(Ctl::Uevent {
                        block: d.block(),
                        rdev: d.rdev,
                    }),
                    (["queue", "scheduler"], Device::Loop(n)) => Some(Ctl::Scheduler { n }),
                    (["queue", "nr_requests"], Device::Loop(n)) => Some(Ctl::NrRequests { n }),
                    _ => None,
                }
            }
            // A device on a bus: its `uevent`.
            ["devices", rest @ ..] => {
                let (d, n) = Self::bus_owner(&self.devices_now(), rest)?;
                (rest[n..] == ["uevent"]).then_some(Ctl::Uevent {
                    block: d.block(),
                    rdev: d.rdev,
                })
            }
            _ => None,
        }
    }

    /// The device of the table with this number, if it is still there.
    fn device_numbered(&self, block: bool, rdev: (u32, u32)) -> Option<Dev> {
        self.devices_now()
            .into_iter()
            .find(|d| d.block() == block && d.rdev == rdev)
    }

    /// A write to a device's `uevent`: the action's message sent. Nothing for an empty write;
    /// `ENODEV` for a device that has gone; `ENOMEM` for arguments that make a message larger
    /// than the buffer Linux builds one in (from knowledge, unchecked).
    pub(crate) fn uevent_write(
        &mut self,
        block: bool,
        rdev: (u32, u32),
        data: &[u8],
    ) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let d = self.device_numbered(block, rdev).ok_or(Errno::ENODEV)?;
        self.uevent_write_of(&d.devpath(), d.subsystem, &d.env(), data)
    }

    /// A write of `data` to the `uevent` of the device at `path` in `subsystem` whose own
    /// variables are `env`, as [`Kernel::uevent_write`] takes one.
    pub(crate) fn uevent_write_of(
        &mut self,
        path: &str,
        subsystem: &str,
        env: &[String],
        data: &[u8],
    ) -> Result<(), Errno> {
        if data.is_empty() {
            return Ok(());
        }
        let (action, uuid, args) = written_action(data)?;
        let synth = Some((uuid.as_str(), args.as_slice()));
        if message_of(path, subsystem, env, action, synth, self.uevent_seqnum).len()
            > UEVENT_BUFFER_SIZE
        {
            return Err(Errno::ENOMEM);
        }
        self.uevent_send_of(path, subsystem, env, action, synth);
        Ok(())
    }

    /// A write to a loop device's `queue/scheduler`: `none`, the one it has, is taken (and
    /// changes nothing); any other name is `EINVAL`, as on a Linux without that scheduler.
    pub(crate) fn scheduler_write(&mut self, n: u32, data: &[u8]) -> Result<(), Errno> {
        if !self.loops.0.contains_key(&n) {
            return Err(Errno::ENODEV);
        }
        let text = data.strip_suffix(b"\n").unwrap_or(data);
        if text == b"none" {
            Ok(())
        } else {
            Err(Errno::EINVAL)
        }
    }

    /// A write to a loop device's `queue/nr_requests`: a decimal number, raised to 4 and at
    /// most 128 (`EINVAL` above), kept and read back. A loop device here does its reads and
    /// writes as they are asked, with no queue, so it changes nothing.
    pub(crate) fn nr_requests_write(&mut self, n: u32, data: &[u8]) -> Result<(), Errno> {
        let v = crate::procfs::written_int(data)?;
        let v = u32::try_from(v.max(0))
            .ok()
            .filter(|&v| v <= NR_REQUESTS)
            .ok_or(Errno::EINVAL)?
            .max(MIN_REQUESTS);
        self.loops.0.get_mut(&n).ok_or(Errno::ENODEV)?.nr_requests = v;
        Ok(())
    }

    /// Sends device `d`'s `action` to every uevent socket bound to its group, with the next
    /// sequence number: a synthetic one (written to `uevent`) carries its UUID and arguments.
    pub(crate) fn uevent_send(&mut self, d: &Dev, action: &str, synth: Option<(&str, &[String])>) {
        self.uevent_send_of(&d.devpath(), d.subsystem, &d.env(), action, synth);
    }

    /// Sends the `action` of the device at `path` in `subsystem` whose own variables are `env`,
    /// as [`Kernel::uevent_send`] sends a device's.
    pub(crate) fn uevent_send_of(
        &mut self,
        path: &str,
        subsystem: &str,
        env: &[String],
        action: &str,
        synth: Option<(&str, &[String])>,
    ) {
        self.uevent_seqnum = self.uevent_seqnum.wrapping_add(1);
        let m = message_of(path, subsystem, env, action, synth, self.uevent_seqnum);
        let mut seen = std::collections::BTreeSet::new();
        let mut ids = Vec::new();
        for table in self.all_tables() {
            for (_, slot) in table.borrow().iter() {
                let file = slot.file.borrow();
                let crate::fd::FileKind::Netlink(n) = &file.kind else {
                    continue;
                };
                let mut s = n.borrow_mut();
                if s.protocol != crate::objects::netlink::NETLINK_KOBJECT_UEVENT
                    || s.groups & 1 == 0
                    || !seen.insert(s.id)
                {
                    continue;
                }
                s.multicast(&m);
                ids.push(s.id);
            }
        }
        for id in ids {
            self.object_changed(id);
        }
    }

    /// Loop device `n` was added (`add`) or removed (`remove`): its message sent.
    pub(crate) fn loop_uevent(&mut self, n: u32, action: &str) {
        self.uevent_send(&loop_dev(n), action, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_is_as_linux_gives_it() {
        let null = &at_boot()[0];
        assert_eq!(
            message(null, "add", Some(("0", &[])), 2049),
            b"add@/devices/virtual/mem/null\0ACTION=add\0DEVPATH=/devices/virtual/mem/null\0\
              SUBSYSTEM=mem\0SYNTH_UUID=0\0MAJOR=1\0MINOR=3\0DEVNAME=null\0DEVMODE=0666\0\
              SEQNUM=2049\0"
        );
        assert_eq!(
            message(&loop_dev(30), "add", None, 2071),
            b"add@/devices/virtual/block/loop30\0ACTION=add\0DEVPATH=/devices/virtual/block/loop30\0\
              SUBSYSTEM=block\0MAJOR=7\0MINOR=30\0DEVNAME=loop30\0DEVTYPE=disk\0SEQNUM=2071\0"
        );
    }

    #[test]
    fn written_actions() {
        assert_eq!(written_action(b"change\n").unwrap().0, "change");
        let (a, uuid, args) =
            written_action(b"add 01234567-89ab-cdef-0123-456789abcdef A=B").unwrap();
        assert_eq!(
            (a, uuid.as_str(), args),
            (
                "add",
                "01234567-89ab-cdef-0123-456789abcdef",
                vec!["SYNTH_ARG_A=B".to_string()]
            )
        );
        for bad in [&b"bogus"[..], b"add extra", b"\n", b"add 0123"] {
            assert_eq!(written_action(bad), Err(Errno::EINVAL), "{bad:?}");
        }
    }

    #[test]
    fn the_boot_table_has_each_number_once() {
        let t = at_boot();
        let mut numbers: Vec<_> = t.iter().map(|d| (d.block(), d.rdev)).collect();
        numbers.sort_unstable();
        numbers.dedup();
        assert_eq!(numbers.len(), t.len());
        // The fixed devices, eight loop devices and, with its feature, `ashmem`.
        assert_eq!(
            t.len(),
            FIXED.len() + 8 + usize::from(cfg!(feature = "ashmem"))
        );
    }
}
