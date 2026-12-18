//! Linux's input event interface (evdev, `/dev/input/event<n>`): an input device, the state it
//! is in, and the readers of its events, as a state machine a Linux personality embeds.
//!
//! A [`Device`] says what it is ([`Capabilities`]: its name, ids, properties and the codes it
//! sends, with each axis's range) and holds what it last said (the keys down, each axis's value,
//! each multi-touch slot's values). The kernel that embeds it hands it frames of events
//! ([`Device::emit`]), each ending in `SYN_REPORT`, with the time on each clock; the device keeps
//! what changed and passes it to its readers, each an open of the device node ([`ClientId`]),
//! each with its own queue of whole packets and the clock it asked for. A reader that falls
//! behind loses its queue and reads `SYN_DROPPED` in its place. The kernel owns the node, its
//! descriptors, blocking and waking: [`Device::read`] says when nothing is ready, and
//! [`Device::readable`] says when a reader is.
//!
//! # Where the facts come from
//!
//! The records, codes and ioctl numbers are the uapi's (`linux/input.h`,
//! `linux/input-event-codes.h`), as libevdev (MIT) carries them; what a reader does with them,
//! from libevdev and the kernel's input documentation (`Documentation/input/input.rst`,
//! `event-codes.rst`, `multi-touch-protocol.rst`): packets end in `SYN_REPORT`, `SYN_DROPPED`
//! means the queue overflowed and the reader must ask the device's state again, protocol B's
//! slots. What the kernel does beyond that is general knowledge of Linux's input core and evdev
//! handler, unchecked against their source and marked "gk" where it is used: which events of a
//! frame are dropped as no change, the order of a slot change, a reader queue's size, the answers
//! of the variable-length queries, and the errors of the rest.
//!
//! What a process sends is untrusted: every length and code is checked, and no input panics.

pub mod script;
pub mod uapi;

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use wasmshim_linux_abi::Errno;

use uapi::*;

/// The codes of one event type a device sends, or the keys, LEDs or switches that are on.
pub type Bits = BTreeSet<u16>;

/// `struct input_id`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InputId {
    /// `BUS_*`.
    pub bustype: u16,
    /// The vendor's id.
    pub vendor: u16,
    /// The product's id.
    pub product: u16,
    /// The product's version.
    pub version: u16,
}

/// `struct input_absinfo`: an axis's range and current value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AbsInfo {
    /// The value now (for a multi-touch axis, the current slot's).
    pub value: i32,
    /// The least value.
    pub minimum: i32,
    /// The greatest value.
    pub maximum: i32,
    /// Noise the device's values carry (0: none).
    pub fuzz: i32,
    /// The dead zone around the centre (0: none).
    pub flat: i32,
    /// Units per millimetre (0: not said).
    pub resolution: i32,
}

/// What a device says of itself.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Capabilities {
    /// Its name (`EVIOCGNAME`, sysfs's `name`).
    pub name: Vec<u8>,
    /// Where it is attached (`EVIOCGPHYS`); empty: none.
    pub phys: Vec<u8>,
    /// Its unique id (`EVIOCGUNIQ`); empty: none.
    pub uniq: Vec<u8>,
    /// Its ids.
    pub id: InputId,
    /// `INPUT_PROP_*`.
    pub props: Bits,
    /// The key and button codes it sends.
    pub keys: Bits,
    /// Its absolute axes, each with its range (the value is where it starts).
    pub abs: BTreeMap<u16, AbsInfo>,
    /// The `MSC_*` codes it sends.
    pub msc: Bits,
    /// Its multi-touch slots (protocol B); 0 for a device without.
    pub slots: u16,
}

impl Capabilities {
    /// The event types it sends: `EV_SYN` and one for each kind of code it has.
    pub fn types(&self) -> Bits {
        let mut t = Bits::from([EV_SYN]);
        for (ty, has) in [
            (EV_KEY, !self.keys.is_empty()),
            (EV_ABS, !self.abs.is_empty()),
            (EV_MSC, !self.msc.is_empty()),
        ] {
            if has {
                t.insert(ty);
            }
        }
        t
    }

    /// The codes it sends of type `ty`.
    pub fn codes(&self, ty: u16) -> Bits {
        match ty {
            EV_SYN => self.types(),
            EV_KEY => self.keys.clone(),
            EV_ABS => self.abs.keys().copied().collect(),
            EV_MSC => self.msc.clone(),
            _ => Bits::new(),
        }
    }

    /// A multi-touch screen of `width` by `height` pixels with `slots` slots (protocol B), its
    /// coordinates the screen's (`INPUT_PROP_DIRECT`): `BTN_TOUCH` and `BTN_TOOL_FINGER`,
    /// `ABS_X`/`ABS_Y` (the first contact, for single-touch readers), and per slot
    /// `ABS_MT_POSITION_X`/`_Y`, `ABS_MT_TRACKING_ID`, `ABS_MT_PRESSURE` and
    /// `ABS_MT_TOUCH_MAJOR`, on the virtual bus.
    pub fn touchscreen(name: &str, width: u32, height: u32, slots: u16) -> Self {
        let axis = |max: u32| AbsInfo {
            maximum: i32::try_from(max.saturating_sub(1)).unwrap_or(i32::MAX),
            ..AbsInfo::default()
        };
        let slots = slots.max(1);
        let mut abs = BTreeMap::new();
        abs.insert(ABS_X, axis(width));
        abs.insert(ABS_Y, axis(height));
        abs.insert(ABS_MT_SLOT, axis(u32::from(slots)));
        abs.insert(ABS_MT_TOUCH_MAJOR, axis(256));
        abs.insert(ABS_MT_POSITION_X, axis(width));
        abs.insert(ABS_MT_POSITION_Y, axis(height));
        abs.insert(ABS_MT_TRACKING_ID, axis(65_536));
        abs.insert(ABS_MT_PRESSURE, axis(256));
        Capabilities {
            name: name.as_bytes().to_vec(),
            id: InputId {
                bustype: BUS_VIRTUAL,
                ..InputId::default()
            },
            props: Bits::from([INPUT_PROP_DIRECT]),
            keys: Bits::from([BTN_TOOL_FINGER, BTN_TOUCH]),
            abs,
            slots,
            ..Capabilities::default()
        }
    }

    /// Buttons of the machine itself (`keys`: `KEY_POWER`, `KEY_VOLUMEUP`, ...), on the host bus.
    pub fn buttons(name: &str, keys: &[u16]) -> Self {
        Capabilities {
            name: name.as_bytes().to_vec(),
            id: InputId {
                bustype: BUS_HOST,
                ..InputId::default()
            },
            keys: keys.iter().copied().filter(|&k| k <= KEY_MAX).collect(),
            ..Capabilities::default()
        }
    }

    /// The bitmap of the codes it has of type `ty` (`EV_SYN`: its types) as its sysfs files and
    /// uevent give it (gk): 64-bit words in hexadecimal, the highest that is not zero first, down
    /// to the lowest, separated by spaces; `0` when there is none.
    pub fn bitmap_text(&self, ty: u16) -> String {
        Self::words_text(&self.codes(ty))
    }

    /// `properties`' bitmap, as [`Capabilities::bitmap_text`] gives one.
    pub fn props_text(&self) -> String {
        Self::words_text(&self.props)
    }

    fn words_text(bits: &Bits) -> String {
        let Some(&top) = bits.last() else {
            return "0".into();
        };
        let mut words = vec![0u64; usize::from(top / 64) + 1];
        for &b in bits {
            words[usize::from(b / 64)] |= 1 << (b % 64);
        }
        words
            .iter()
            .rev()
            .map(|w| format!("{w:x}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// Its `modalias` (gk): `input:b<bus>v<vendor>p<product>e<version>-`, then for each of
    /// `e`, `k`, `r`, `a`, `m`, `l`, `s`, `f`, `w` the letter and each code it has of that type
    /// in hexadecimal with a comma after it; keys from `KEY_MIN_INTERESTING` (`KEY_MUTE`) on.
    pub fn modalias(&self) -> String {
        let id = self.id;
        let mut s = format!(
            "input:b{:04X}v{:04X}p{:04X}e{:04X}-",
            id.bustype, id.vendor, id.product, id.version
        );
        for (letter, ty) in [
            ('e', EV_SYN),
            ('k', EV_KEY),
            ('r', EV_REL),
            ('a', EV_ABS),
            ('m', EV_MSC),
            ('l', EV_LED),
            ('s', EV_SND),
            ('f', EV_FF),
            ('w', EV_SW),
        ] {
            s.push(letter);
            let from = if ty == EV_KEY { KEY_MIN_INTERESTING } else { 0 };
            for c in self.codes(ty).range(from..) {
                s.push_str(&format!("{c:X},"));
            }
        }
        s
    }

    /// The variables of its uevent (gk): `PRODUCT`, `NAME`, `PHYS` and `UNIQ` where it has
    /// them, `PROP`, `EV`, the bitmap of each type it sends that has one, and `MODALIAS`.
    pub fn uevent_vars(&self) -> Vec<String> {
        let id = self.id;
        let mut v = vec![format!(
            "PRODUCT={:x}/{:x}/{:x}/{:x}",
            id.bustype, id.vendor, id.product, id.version
        )];
        for (key, s) in [
            ("NAME", &self.name),
            ("PHYS", &self.phys),
            ("UNIQ", &self.uniq),
        ] {
            if !s.is_empty() {
                v.push(format!("{key}=\"{}\"", String::from_utf8_lossy(s)));
            }
        }
        v.push(format!("PROP={}", self.props_text()));
        v.push(format!("EV={}", self.bitmap_text(EV_SYN)));
        let types = self.types();
        for (key, ty) in [
            ("KEY", EV_KEY),
            ("REL", EV_REL),
            ("ABS", EV_ABS),
            ("MSC", EV_MSC),
            ("LED", EV_LED),
            ("SND", EV_SND),
            ("FF", EV_FF),
            ("SW", EV_SW),
        ] {
            if types.contains(&ty) {
                v.push(format!("{key}={}", self.bitmap_text(ty)));
            }
        }
        v.push(format!("MODALIAS={}", self.modalias()));
        v
    }

    /// How many events a packet of this device can hold at most (the kernel's hint; gk).
    fn packet_hint(&self) -> usize {
        let mt = self
            .abs
            .keys()
            .filter(|&&c| (ABS_MT_TOUCH_MAJOR..=ABS_MT_TOOL_Y).contains(&c))
            .count();
        let st = self.abs.len() - mt;
        usize::from(self.slots) * (mt + 1) + st + self.keys.len().min(8) + self.msc.len() + 1
    }
}

/// An event: type, code and value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    /// `EV_*`.
    pub ty: u16,
    /// The code within the type.
    pub code: u16,
    /// The value.
    pub value: i32,
}

impl Event {
    /// An event.
    pub const fn new(ty: u16, code: u16, value: i32) -> Self {
        Event { ty, code, value }
    }
    /// `SYN_REPORT`, the end of a packet.
    pub const fn report() -> Self {
        Event::new(EV_SYN, SYN_REPORT, 0)
    }
}

/// What each clock a reader may choose reads now, in nanoseconds: a read gives an event's time on
/// the reader's clock as that clock now less the time since the event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    /// `CLOCK_REALTIME`.
    pub realtime: u64,
    /// `CLOCK_MONOTONIC`.
    pub monotonic: u64,
    /// `CLOCK_BOOTTIME`.
    pub boottime: u64,
}

/// A reader of a device: one open of its node.
pub type ClientId = u32;

/// What a reader's ioctl needs of the kernel: the caller's memory.
pub trait Env {
    /// Reads the caller's memory (`copy_from_user`); `EFAULT` where it cannot.
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno>;
    /// Writes the caller's memory (`copy_to_user`); `EFAULT` where it cannot.
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno>;
}

/// An event queued for a reader, with its time on the monotonic clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Queued {
    event: Event,
    at: u64,
}

/// One reader.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Client {
    /// `CLOCK_*`, the clock its events' times are on.
    clock: i32,
    queue: VecDeque<Queued>,
    /// How many events at the queue's front make whole packets (what `read` may take).
    ready: usize,
    revoked: bool,
}

impl Client {
    fn new() -> Self {
        Client {
            clock: CLOCK_REALTIME,
            queue: VecDeque::new(),
            ready: 0,
            revoked: false,
        }
    }

    /// Empties the queue and leaves `SYN_DROPPED` in it, a packet of its own (gk).
    fn drop_queue(&mut self, at: u64) {
        self.queue.clear();
        self.queue.push_back(Queued {
            event: Event::new(EV_SYN, SYN_DROPPED, 0),
            at,
        });
        self.ready = 1;
    }
}

/// The ways a saved state does not fit the device it is loaded into.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bad;

/// An input device, its state and its readers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    caps: Capabilities,
    /// The keys down.
    keys_down: Bits,
    /// Each axis's value; for a multi-touch axis, the value last passed in any slot is not kept
    /// here but in `mt`.
    abs: BTreeMap<u16, i32>,
    /// The slot that multi-touch events go to.
    slot: u16,
    /// The slot readers were last told of (`ABS_MT_SLOT`'s value).
    told_slot: u16,
    /// Per slot, its multi-touch values from `ABS_MT_TOUCH_MAJOR` on.
    mt: Vec<[i32; MT_VALUES]>,
    clients: BTreeMap<ClientId, Client>,
    next_client: ClientId,
    grab: Option<ClientId>,
    /// A reader queue's size in events.
    capacity: usize,
    /// The events of the frame being passed, held until its `SYN_REPORT`.
    pending: Vec<Event>,
}

/// The multi-touch values a slot holds: `ABS_MT_TOUCH_MAJOR` to `ABS_MT_TOOL_Y`.
const MT_VALUES: usize = (ABS_MT_TOOL_Y - ABS_MT_TOUCH_MAJOR + 1) as usize;

fn is_mt(code: u16) -> bool {
    (ABS_MT_TOUCH_MAJOR..=ABS_MT_TOOL_Y).contains(&code)
}

/// The bytes of a bitmap of codes up to `max`, as the kernel copies it: whole 64-bit words,
/// little-endian.
fn bitmap(bits: &Bits, max: u16) -> Vec<u8> {
    let words = (usize::from(max) + 1).div_ceil(64);
    let mut out = vec![0u8; words * 8];
    for &b in bits.iter().filter(|&&b| b <= max) {
        out[usize::from(b / 8)] |= 1 << (b % 8);
    }
    out
}

impl Device {
    /// A device that says `caps` of itself, at rest: no key down, every axis at its starting
    /// value, every slot without a contact.
    pub fn new(caps: Capabilities) -> Self {
        let abs = caps.abs.iter().map(|(&c, a)| (c, a.value)).collect();
        let mut empty = [0; MT_VALUES];
        empty[usize::from(ABS_MT_TRACKING_ID - ABS_MT_TOUCH_MAJOR)] = -1;
        let mt = vec![empty; usize::from(caps.slots)];
        // The queue holds eight packets, at least 64 events, a power of two (gk).
        let capacity = (caps.packet_hint() * 8).max(64).next_power_of_two();
        Device {
            caps,
            keys_down: Bits::new(),
            abs,
            slot: 0,
            told_slot: 0,
            mt,
            clients: BTreeMap::new(),
            next_client: 1,
            grab: None,
            capacity,
            pending: Vec::new(),
        }
    }

    /// What the device says of itself.
    pub fn capabilities(&self) -> &Capabilities {
        &self.caps
    }

    /// A reader queue's size, in events.
    #[cfg(test)]
    fn capacity(&self) -> usize {
        self.capacity
    }

    /// A new reader (an open of the node).
    pub fn open(&mut self) -> ClientId {
        let id = self.next_client;
        self.next_client = self.next_client.wrapping_add(1).max(1);
        self.clients.insert(id, Client::new());
        id
    }

    /// The reader is gone (its last descriptor closed); its grab with it.
    pub fn close(&mut self, client: ClientId) {
        self.clients.remove(&client);
        if self.grab == Some(client) {
            self.grab = None;
        }
    }

    /// Whether `client` is one of its readers.
    pub fn is_reader(&self, client: ClientId) -> bool {
        self.clients.contains_key(&client)
    }

    /// Takes one event of a frame (gk: the input core's filtering): an event that changes
    /// nothing is dropped, a slot change is told only before the next multi-touch value of
    /// another slot, and `SYN_REPORT` passes the frame to the readers if anything in it
    /// survived. The readers that got a whole packet are added to `woken`.
    ///
    /// A frame is held up to its bound, the most events a packet of the device holds and two
    /// more (gk: the input core's buffer). One that reaches it without a `SYN_REPORT` (a writer
    /// that never sends one) is passed then with a `SYN_REPORT` of the device's own, as the
    /// input core flushes a full buffer (gk), and the events after it start the next: none is
    /// lost, and what is held stays bounded.
    fn handle(&mut self, e: Event, at: u64, woken: &mut Vec<ClientId>) {
        match e.ty {
            EV_SYN if e.code == SYN_REPORT => {
                if self.pending.is_empty() {
                    return;
                }
                self.pending.push(e);
                let frame = std::mem::take(&mut self.pending);
                self.pass(&frame, at, woken);
            }
            EV_KEY if self.caps.keys.contains(&e.code) => {
                let down = self.keys_down.contains(&e.code);
                match e.value {
                    0 if down => {
                        self.keys_down.remove(&e.code);
                    }
                    2 if down => {}
                    v if v != 0 && v != 2 && !down => {
                        self.keys_down.insert(e.code);
                    }
                    _ => return,
                }
                let value = if e.value == 0 || e.value == 2 {
                    e.value
                } else {
                    1
                };
                self.pending.push(Event::new(EV_KEY, e.code, value));
            }
            EV_ABS if e.code == ABS_MT_SLOT && self.caps.slots > 0 => {
                if let Ok(s) = u16::try_from(e.value)
                    && s < self.caps.slots
                {
                    self.slot = s;
                }
            }
            EV_ABS if self.caps.abs.contains_key(&e.code) => {
                if is_mt(e.code) && self.caps.slots > 0 {
                    let i = usize::from(e.code - ABS_MT_TOUCH_MAJOR);
                    let Some(values) = self.mt.get_mut(usize::from(self.slot)) else {
                        return;
                    };
                    if values[i] == e.value {
                        return;
                    }
                    values[i] = e.value;
                    if self.slot != self.told_slot {
                        self.told_slot = self.slot;
                        self.pending
                            .push(Event::new(EV_ABS, ABS_MT_SLOT, i32::from(self.slot)));
                    }
                } else {
                    let v = self.abs.entry(e.code).or_default();
                    if *v == e.value {
                        return;
                    }
                    *v = e.value;
                }
                self.pending.push(e);
            }
            EV_MSC if self.caps.msc.contains(&e.code) => self.pending.push(e),
            _ => {}
        }
        if self.pending.len() + 1 >= self.frame_bound() {
            self.pending.push(Event::report());
            let frame = std::mem::take(&mut self.pending);
            self.pass(&frame, at, woken);
        }
    }

    /// The most events a frame holds, its `SYN_REPORT` included.
    fn frame_bound(&self) -> usize {
        self.caps.packet_hint() + 2
    }

    /// Queues a whole frame for every reader that gets it: the grabbing one alone while there is
    /// one.
    fn pass(&mut self, frame: &[Event], at: u64, woken: &mut Vec<ClientId>) {
        let cap = self.capacity;
        for (&id, c) in self.clients.iter_mut() {
            if c.revoked || self.grab.is_some_and(|g| g != id) {
                continue;
            }
            for &event in frame {
                if c.queue.len() >= cap {
                    c.drop_queue(at);
                }
                c.queue.push_back(Queued { event, at });
            }
            c.ready = c.queue.len();
            if !woken.contains(&id) {
                woken.push(id);
            }
        }
    }

    /// Hands the device a sequence of events at `at` (ns on the monotonic clock): the frames
    /// that end in `SYN_REPORT` go to its readers; events after the last `SYN_REPORT` wait for
    /// the next call. Answers the readers that got a whole packet (wake their waiters).
    pub fn emit(&mut self, events: &[Event], at: u64) -> Vec<ClientId> {
        let mut woken = Vec::new();
        for &e in events {
            self.handle(e, at, &mut woken);
        }
        woken
    }

    /// Whether `client` has a whole packet to read, or has been revoked (a read answers at
    /// once either way).
    pub fn readable(&self, client: ClientId) -> bool {
        self.clients
            .get(&client)
            .is_some_and(|c| c.revoked || c.ready > 0)
    }

    /// Whether `client` was revoked (`EVIOCREVOKE`): `poll` says `POLLHUP | POLLERR`.
    pub fn revoked(&self, client: ClientId) -> bool {
        self.clients.get(&client).is_none_or(|c| c.revoked)
    }

    /// `read(2)` of up to `len` bytes at `now`: whole `input_event` records of whole packets,
    /// on the reader's clock. `EINVAL` below one record, `ENODEV` once revoked, `EAGAIN` when no
    /// packet is ready (the kernel blocks or answers so).
    pub fn read(&mut self, client: ClientId, len: usize, now: Times) -> Result<Vec<u8>, Errno> {
        if len < EVENT_SIZE {
            return Err(Errno::EINVAL);
        }
        let c = self.clients.get_mut(&client).ok_or(Errno::EBADF)?;
        if c.revoked {
            return Err(Errno::ENODEV);
        }
        if c.ready == 0 {
            return Err(Errno::EAGAIN);
        }
        let clock_now = match c.clock {
            CLOCK_MONOTONIC => now.monotonic,
            CLOCK_BOOTTIME => now.boottime,
            _ => now.realtime,
        };
        let n = c.ready.min(len / EVENT_SIZE);
        let mut out = Vec::with_capacity(n * EVENT_SIZE);
        for q in c.queue.drain(..n) {
            let ns = clock_now.saturating_sub(now.monotonic.saturating_sub(q.at));
            out.extend_from_slice(&(ns / 1_000_000_000).to_le_bytes());
            out.extend_from_slice(&((ns % 1_000_000_000) / 1000).to_le_bytes());
            out.extend_from_slice(&q.event.ty.to_le_bytes());
            out.extend_from_slice(&q.event.code.to_le_bytes());
            out.extend_from_slice(&q.event.value.to_le_bytes());
        }
        c.ready -= n;
        Ok(out)
    }

    /// `write(2)`: whole `input_event` records the reader injects into the device at `at`, as
    /// if the device sent them (their own times are ignored). They reach the readers as the
    /// device's own do, the grabbing one alone while there is one (gk: a write goes through
    /// the device's one handle, which a grab does not shut). `EINVAL` below one record,
    /// `ENODEV` once revoked. Answers the bytes taken and the readers that got a whole packet.
    pub fn write(
        &mut self,
        client: ClientId,
        data: &[u8],
        at: u64,
    ) -> Result<(usize, Vec<ClientId>), Errno> {
        if data.len() < EVENT_SIZE {
            return Err(Errno::EINVAL);
        }
        let c = self.clients.get(&client).ok_or(Errno::EBADF)?;
        if c.revoked {
            return Err(Errno::ENODEV);
        }
        let records = data.as_chunks::<EVENT_SIZE>().0;
        let mut woken = Vec::new();
        for r in records {
            let ty = u16::from_le_bytes([r[16], r[17]]);
            let code = u16::from_le_bytes([r[18], r[19]]);
            let value = i32::from_le_bytes([r[20], r[21], r[22], r[23]]);
            self.handle(Event::new(ty, code, value), at, &mut woken);
        }
        Ok((records.len() * EVENT_SIZE, woken))
    }

    /// The bytes a variable-length string query answers (gk: the string and its NUL, cut to the
    /// buffer; `ENOENT` when the device has none).
    fn string(s: &[u8], len: usize, arg: u64, env: &mut dyn Env) -> Result<u64, Errno> {
        if s.is_empty() {
            return Err(Errno::ENOENT);
        }
        let mut b = s.to_vec();
        b.push(0);
        b.truncate(len);
        env.write(arg, &b)?;
        Ok(b.len() as u64)
    }

    /// The bytes a bitmap query answers: the bitmap cut to the buffer; its length.
    fn bits(bits: &Bits, max: u16, len: usize, arg: u64, env: &mut dyn Env) -> Result<u64, Errno> {
        let mut b = bitmap(bits, max);
        b.truncate(len);
        env.write(arg, &b)?;
        Ok(b.len() as u64)
    }

    /// An axis's `input_absinfo`, its value the current slot's for a multi-touch axis, and for
    /// `ABS_MT_SLOT` the slot readers were last told.
    fn absinfo(&self, code: u16) -> AbsInfo {
        let mut a = self.caps.abs.get(&code).copied().unwrap_or_default();
        // The slot readers were last told: a reader that resyncs applies the next change there.
        a.value = if code == ABS_MT_SLOT {
            i32::from(self.told_slot)
        } else if is_mt(code) && self.caps.slots > 0 {
            self.mt
                .get(usize::from(self.slot))
                .map_or(0, |v| v[usize::from(code - ABS_MT_TOUCH_MAJOR)])
        } else {
            self.abs.get(&code).copied().unwrap_or(0)
        };
        a
    }

    /// An ioctl of `client` on the node: `cmd` and its argument (an address, or for
    /// `EVIOCGRAB` and `EVIOCREVOKE` the value itself). Answers the call's return value.
    pub fn ioctl(
        &mut self,
        client: ClientId,
        cmd: u32,
        arg: u64,
        env: &mut dyn Env,
    ) -> Result<u64, Errno> {
        let c = self.clients.get(&client).ok_or(Errno::EBADF)?;
        if c.revoked {
            return Err(Errno::ENODEV);
        }
        match cmd {
            EVIOCGVERSION => {
                env.write(arg, &EV_VERSION.to_le_bytes())?;
                return Ok(0);
            }
            EVIOCGID => {
                let id = self.caps.id;
                let mut b = Vec::with_capacity(ID_SIZE);
                for v in [id.bustype, id.vendor, id.product, id.version] {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                env.write(arg, &b)?;
                return Ok(0);
            }
            // No autorepeat (`EV_REP`) on these devices, to read or to set (gk: `ENOSYS`).
            EVIOCGREP | EVIOCSREP => return Err(Errno::ENOSYS),
            // No force feedback: none play at once.
            EVIOCGEFFECTS => {
                env.write(arg, &0i32.to_le_bytes())?;
                return Ok(0);
            }
            EVIOCGRAB => {
                if arg != 0 {
                    if self.grab.is_some() {
                        return Err(Errno::EBUSY);
                    }
                    self.grab = Some(client);
                } else {
                    if self.grab != Some(client) {
                        return Err(Errno::EINVAL);
                    }
                    self.grab = None;
                }
                return Ok(0);
            }
            EVIOCREVOKE => {
                if arg != 0 {
                    return Err(Errno::EINVAL);
                }
                if self.grab == Some(client) {
                    self.grab = None;
                }
                if let Some(c) = self.clients.get_mut(&client) {
                    c.revoked = true;
                    c.queue.clear();
                    c.ready = 0;
                }
                return Ok(0);
            }
            EVIOCSCLOCKID => {
                let mut b = [0u8; 4];
                env.read(arg, &mut b)?;
                let clock = i32::from_le_bytes(b);
                if ![CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME].contains(&clock) {
                    return Err(Errno::EINVAL);
                }
                if let Some(c) = self.clients.get_mut(&client)
                    && c.clock != clock
                {
                    c.clock = clock;
                    // What is queued is on the old clock (gk: flushed, and said so).
                    if !c.queue.is_empty() {
                        let at = c.queue.back().map_or(0, |q| q.at);
                        c.drop_queue(at);
                    }
                }
                return Ok(0);
            }
            _ => {}
        }
        let (dir, size, nr) = ioc_parts(cmd);
        if (cmd >> 8) & 0xff != IOC_TYPE || dir != 2 {
            return Err(Errno::EINVAL);
        }
        let len = size as usize;
        match nr {
            NR_GNAME => Self::string(&self.caps.name, len, arg, env),
            NR_GPHYS => Self::string(&self.caps.phys, len, arg, env),
            NR_GUNIQ => Self::string(&self.caps.uniq, len, arg, env),
            NR_GPROP => Self::bits(&self.caps.props, INPUT_PROP_MAX, len, arg, env),
            NR_GKEY => Self::bits(&self.keys_down, KEY_MAX, len, arg, env),
            NR_GLED => Self::bits(&Bits::new(), LED_MAX, len, arg, env),
            NR_GSND => Self::bits(&Bits::new(), SND_MAX, len, arg, env),
            NR_GSW => Self::bits(&Bits::new(), SW_MAX, len, arg, env),
            NR_GMTSLOTS => {
                if len < 4 {
                    return Err(Errno::EINVAL);
                }
                let mut b = [0u8; 4];
                env.read(arg, &mut b)?;
                let code = u32::from_le_bytes(b);
                let code = u16::try_from(code).map_err(|_| Errno::EINVAL)?;
                if self.caps.slots == 0 || !is_mt(code) || !self.caps.abs.contains_key(&code) {
                    return Err(Errno::EINVAL);
                }
                let i = usize::from(code - ABS_MT_TOUCH_MAJOR);
                let out: Vec<u8> = self
                    .mt
                    .iter()
                    .take(len / 4 - 1)
                    .flat_map(|v| v[i].to_le_bytes())
                    .collect();
                env.write(arg.checked_add(4).ok_or(Errno::EFAULT)?, &out)?;
                Ok(0)
            }
            n if (NR_GBIT..=NR_GBIT + EV_MAX as u32).contains(&n) => {
                let ty = (n - NR_GBIT) as u16;
                let max = match ty {
                    EV_SYN => EV_MAX,
                    EV_KEY => KEY_MAX,
                    EV_REL => REL_MAX,
                    EV_ABS => ABS_MAX,
                    EV_MSC => MSC_MAX,
                    EV_LED => LED_MAX,
                    EV_SND => SND_MAX,
                    EV_FF => FF_MAX,
                    EV_SW => SW_MAX,
                    _ => return Err(Errno::EINVAL),
                };
                Self::bits(&self.caps.codes(ty), max, len, arg, env)
            }
            n if (NR_GABS..=NR_GABS + ABS_MAX as u32).contains(&n) => {
                if self.caps.abs.is_empty() || len == 0 {
                    return Err(Errno::EINVAL);
                }
                let a = self.absinfo((n - NR_GABS) as u16);
                let mut b = Vec::with_capacity(ABSINFO_SIZE);
                for v in [a.value, a.minimum, a.maximum, a.fuzz, a.flat, a.resolution] {
                    b.extend_from_slice(&v.to_le_bytes());
                }
                b.truncate(len);
                env.write(arg, &b)?;
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }

    /// The device, its state and its readers, as bytes: what a checkpoint keeps.
    pub fn save(&self) -> Vec<u8> {
        let mut w = Vec::new();
        let u32w = |w: &mut Vec<u8>, v: u32| w.extend_from_slice(&v.to_le_bytes());
        let u64w = |w: &mut Vec<u8>, v: u64| w.extend_from_slice(&v.to_le_bytes());
        let c = &self.caps;
        for s in [&c.name, &c.phys, &c.uniq] {
            u32w(&mut w, s.len() as u32);
            w.extend_from_slice(s);
        }
        for v in [
            c.id.bustype,
            c.id.vendor,
            c.id.product,
            c.id.version,
            c.slots,
        ] {
            u32w(&mut w, u32::from(v));
        }
        for bits in [&c.props, &c.keys, &c.msc] {
            u32w(&mut w, bits.len() as u32);
            for &b in bits {
                u32w(&mut w, u32::from(b));
            }
        }
        u32w(&mut w, c.abs.len() as u32);
        for (&code, a) in &c.abs {
            u32w(&mut w, u32::from(code));
            for v in [a.value, a.minimum, a.maximum, a.fuzz, a.flat, a.resolution] {
                u32w(&mut w, v as u32);
            }
        }
        u32w(&mut w, self.keys_down.len() as u32);
        for &k in &self.keys_down {
            u32w(&mut w, u32::from(k));
        }
        u32w(&mut w, self.abs.len() as u32);
        for (&c, &v) in &self.abs {
            u32w(&mut w, u32::from(c));
            u32w(&mut w, v as u32);
        }
        u32w(&mut w, u32::from(self.slot));
        u32w(&mut w, u32::from(self.told_slot));
        for s in &self.mt {
            for &v in s {
                u32w(&mut w, v as u32);
            }
        }
        u32w(&mut w, self.next_client);
        u32w(&mut w, self.grab.unwrap_or(0));
        u32w(&mut w, self.pending.len() as u32);
        for e in &self.pending {
            u32w(&mut w, u32::from(e.ty) << 16 | u32::from(e.code));
            u32w(&mut w, e.value as u32);
        }
        u32w(&mut w, self.clients.len() as u32);
        for (&id, c) in &self.clients {
            u32w(&mut w, id);
            u32w(&mut w, c.clock as u32);
            u32w(&mut w, u32::from(c.revoked));
            u32w(&mut w, c.ready as u32);
            u32w(&mut w, c.queue.len() as u32);
            for q in &c.queue {
                u32w(
                    &mut w,
                    u32::from(q.event.ty) << 16 | u32::from(q.event.code),
                );
                u32w(&mut w, q.event.value as u32);
                u64w(&mut w, q.at);
            }
        }
        w
    }

    /// The device [`Device::save`] wrote; [`Bad`] for bytes it could not have written (a code
    /// past its type's largest, a key or axis the device lacks, a slot past its slots, a queue
    /// past its capacity, trailing bytes).
    pub fn load(b: &[u8]) -> Result<Self, Bad> {
        let mut r = Reader { b, at: 0 };
        let mut caps = Capabilities::default();
        for s in [&mut caps.name, &mut caps.phys, &mut caps.uniq] {
            let n = r.count(1)?;
            *s = r.take(n)?.to_vec();
        }
        let mut ids = [0u16; 5];
        for v in ids.iter_mut() {
            *v = u16::try_from(r.u32()?).map_err(|_| Bad)?;
        }
        let [bustype, vendor, product, version, slots] = ids;
        caps.id = InputId {
            bustype,
            vendor,
            product,
            version,
        };
        caps.slots = slots;
        for (bits, max) in [
            (&mut caps.props, INPUT_PROP_MAX),
            (&mut caps.keys, KEY_MAX),
            (&mut caps.msc, MSC_MAX),
        ] {
            for _ in 0..r.count(4)? {
                let b = u16::try_from(r.u32()?).map_err(|_| Bad)?;
                if b > max || !bits.insert(b) {
                    return Err(Bad);
                }
            }
        }
        for _ in 0..r.count(28)? {
            let code = u16::try_from(r.u32()?).map_err(|_| Bad)?;
            let mut v = [0i32; 6];
            for x in v.iter_mut() {
                *x = r.u32()? as i32;
            }
            let [value, minimum, maximum, fuzz, flat, resolution] = v;
            let a = AbsInfo {
                value,
                minimum,
                maximum,
                fuzz,
                flat,
                resolution,
            };
            if code > ABS_MAX || caps.abs.insert(code, a).is_some() {
                return Err(Bad);
            }
        }
        // The slots' values must be there before they are made.
        if usize::from(slots) * MT_VALUES * 4 > b.len() - r.at {
            return Err(Bad);
        }
        let mut d = Device::new(caps);
        for _ in 0..r.count(4)? {
            let k = u16::try_from(r.u32()?).map_err(|_| Bad)?;
            if !d.caps.keys.contains(&k) {
                return Err(Bad);
            }
            d.keys_down.insert(k);
        }
        for _ in 0..r.count(8)? {
            let c = u16::try_from(r.u32()?).map_err(|_| Bad)?;
            if !d.abs.contains_key(&c) {
                return Err(Bad);
            }
            d.abs.insert(c, r.u32()? as i32);
        }
        d.slot = u16::try_from(r.u32()?).map_err(|_| Bad)?;
        d.told_slot = u16::try_from(r.u32()?).map_err(|_| Bad)?;
        if d.caps.slots > 0 && (d.slot >= d.caps.slots || d.told_slot >= d.caps.slots) {
            return Err(Bad);
        }
        for s in d.mt.iter_mut() {
            for v in s.iter_mut() {
                *v = r.u32()? as i32;
            }
        }
        d.next_client = r.u32()?;
        let grab = r.u32()?;
        for _ in 0..r.count(8)? {
            let tc = r.u32()?;
            let value = r.u32()? as i32;
            d.pending
                .push(Event::new((tc >> 16) as u16, tc as u16, value));
        }
        // A frame is passed at its bound: one held is shorter.
        if d.pending.len() >= d.frame_bound() {
            return Err(Bad);
        }
        for _ in 0..r.count(20)? {
            let id = r.u32()?;
            let clock = r.u32()? as i32;
            let revoked = match r.u32()? {
                0 => false,
                1 => true,
                _ => return Err(Bad),
            };
            let ready = r.u32()? as usize;
            let n = r.count(16)?;
            if n > d.capacity + 1 || ready > n || id == 0 || id >= d.next_client {
                return Err(Bad);
            }
            if ![CLOCK_REALTIME, CLOCK_MONOTONIC, CLOCK_BOOTTIME].contains(&clock) {
                return Err(Bad);
            }
            let mut queue = VecDeque::with_capacity(n);
            for _ in 0..n {
                let tc = r.u32()?;
                let value = r.u32()? as i32;
                let at = r.u64()?;
                queue.push_back(Queued {
                    event: Event::new((tc >> 16) as u16, tc as u16, value),
                    at,
                });
            }
            let c = Client {
                clock,
                queue,
                ready,
                revoked,
            };
            if d.clients.insert(id, c).is_some() {
                return Err(Bad);
            }
        }
        if grab != 0 {
            if !d.clients.contains_key(&grab) {
                return Err(Bad);
            }
            d.grab = Some(grab);
        }
        if r.at != b.len() {
            return Err(Bad);
        }
        Ok(d)
    }
}

/// A cursor over saved bytes.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> Result<&[u8], Bad> {
        let end = self.at.checked_add(n).ok_or(Bad)?;
        let s = self.b.get(self.at..end).ok_or(Bad)?;
        self.at = end;
        Ok(s)
    }
    fn u32(&mut self) -> Result<u32, Bad> {
        let s = self.take(4)?;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn u64(&mut self) -> Result<u64, Bad> {
        let s = self.take(8)?;
        let mut a = [0u8; 8];
        a.copy_from_slice(s);
        Ok(u64::from_le_bytes(a))
    }
    /// A count of items of at least `each` bytes that the rest can hold.
    fn count(&mut self, each: usize) -> Result<usize, Bad> {
        let n = self.u32()? as usize;
        if n.checked_mul(each).ok_or(Bad)? > self.b.len() - self.at {
            return Err(Bad);
        }
        Ok(n)
    }
}

#[cfg(test)]
mod tests;
