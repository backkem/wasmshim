//! The input uapi: event types and codes, properties, bus types, ioctl numbers and record sizes,
//! as Linux's `linux/input.h` and `linux/input-event-codes.h` define them (the values a program
//! compiles against; libevdev carries the same).

/// `_IOC(dir, 'E', nr, size)` as Linux's `asm-generic/ioctl.h` builds it.
const fn ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | ((b'E' as u32) << 8) | nr
}
const NONE: u32 = 0;
const WRITE: u32 = 1;
const READ: u32 = 2;

/// The ioctls' type, `'E'`.
pub const IOC_TYPE: u32 = b'E' as u32;
/// An ioctl number's direction, size and number: `(dir, size, nr)`.
pub const fn ioc_parts(cmd: u32) -> (u32, u32, u32) {
    (cmd >> 30, (cmd >> 16) & 0x3fff, cmd & 0xff)
}

/// `EV_VERSION`, what `EVIOCGVERSION` answers.
pub const EV_VERSION: i32 = 0x01_0001;

/// `sizeof(struct input_event)` on a 64-bit machine: a `timeval` of two 64-bit words, type,
/// code and value.
pub const EVENT_SIZE: usize = 24;
/// `sizeof(struct input_absinfo)`: six 32-bit words.
pub const ABSINFO_SIZE: usize = 24;
/// `sizeof(struct input_id)`: four 16-bit words.
pub const ID_SIZE: usize = 8;

/// `EVIOCGVERSION`: `_IOR('E', 0x01, int)`.
pub const EVIOCGVERSION: u32 = ioc(READ, 0x01, 4);
/// `EVIOCGID`: `_IOR('E', 0x02, struct input_id)`.
pub const EVIOCGID: u32 = ioc(READ, 0x02, ID_SIZE as u32);
/// `EVIOCGREP`: `_IOR('E', 0x03, unsigned int[2])`.
pub const EVIOCGREP: u32 = ioc(READ, 0x03, 8);
/// `EVIOCSREP`: `_IOW('E', 0x03, unsigned int[2])`.
pub const EVIOCSREP: u32 = ioc(WRITE, 0x03, 8);
/// `EVIOCGRAB`: `_IOW('E', 0x90, int)`, the argument the value itself.
pub const EVIOCGRAB: u32 = ioc(WRITE, 0x90, 4);
/// `EVIOCREVOKE`: `_IOW('E', 0x91, int)`, the argument the value itself (0).
pub const EVIOCREVOKE: u32 = ioc(WRITE, 0x91, 4);
/// `EVIOCSCLOCKID`: `_IOW('E', 0xa0, int)`, the argument a pointer to the clock's id.
pub const EVIOCSCLOCKID: u32 = ioc(WRITE, 0xa0, 4);
/// `EVIOCGEFFECTS`: `_IOR('E', 0x84, int)`, how many force-feedback effects play at once.
pub const EVIOCGEFFECTS: u32 = ioc(READ, 0x84, 4);

/// The numbers of the variable-length reads, `_IOC(_IOC_READ, 'E', nr, len)`.
pub const NR_GNAME: u32 = 0x06;
/// `EVIOCGPHYS(len)`.
pub const NR_GPHYS: u32 = 0x07;
/// `EVIOCGUNIQ(len)`.
pub const NR_GUNIQ: u32 = 0x08;
/// `EVIOCGPROP(len)`.
pub const NR_GPROP: u32 = 0x09;
/// `EVIOCGMTSLOTS(len)`.
pub const NR_GMTSLOTS: u32 = 0x0a;
/// `EVIOCGKEY(len)`: the keys down.
pub const NR_GKEY: u32 = 0x18;
/// `EVIOCGLED(len)`.
pub const NR_GLED: u32 = 0x19;
/// `EVIOCGSND(len)`.
pub const NR_GSND: u32 = 0x1a;
/// `EVIOCGSW(len)`.
pub const NR_GSW: u32 = 0x1b;
/// `EVIOCGBIT(ev, len)`: `0x20 + ev`.
pub const NR_GBIT: u32 = 0x20;
/// `EVIOCGABS(abs)`: `_IOR('E', 0x40 + abs, struct input_absinfo)`.
pub const NR_GABS: u32 = 0x40;

/// `EVIOCGNAME(len)` and its kin for a buffer of `len` bytes.
pub const fn eviocg(nr: u32, len: u32) -> u32 {
    ioc(READ, nr, len)
}
/// `EVIOCGABS(abs)`.
pub const fn eviocgabs(abs: u16) -> u32 {
    ioc(READ, NR_GABS + abs as u32, ABSINFO_SIZE as u32)
}
/// `EVIOCGBIT(ev, len)`.
pub const fn eviocgbit(ev: u16, len: u32) -> u32 {
    ioc(READ, NR_GBIT + ev as u32, len)
}
/// An ioctl that is `_IOC_NONE`: none of evdev's are.
pub const fn is_none_dir(cmd: u32) -> bool {
    cmd >> 30 == NONE
}

// ---- event types ------------------------------------------------------------------------------

/// `EV_SYN`.
pub const EV_SYN: u16 = 0x00;
/// `EV_KEY`.
pub const EV_KEY: u16 = 0x01;
/// `EV_REL`.
pub const EV_REL: u16 = 0x02;
/// `EV_ABS`.
pub const EV_ABS: u16 = 0x03;
/// `EV_MSC`.
pub const EV_MSC: u16 = 0x04;
/// `EV_SW`.
pub const EV_SW: u16 = 0x05;
/// `EV_LED`.
pub const EV_LED: u16 = 0x11;
/// `EV_SND`.
pub const EV_SND: u16 = 0x12;
/// `EV_REP`.
pub const EV_REP: u16 = 0x14;
/// `EV_FF`.
pub const EV_FF: u16 = 0x15;
/// `EV_MAX`.
pub const EV_MAX: u16 = 0x1f;

/// `SYN_REPORT`: the end of a packet.
pub const SYN_REPORT: u16 = 0;
/// `SYN_DROPPED`: the reader's queue overflowed and events were lost.
pub const SYN_DROPPED: u16 = 3;

/// The largest code of each type with a bitmap (`KEY_MAX`, `REL_MAX`, ...).
pub const KEY_MAX: u16 = 0x2ff;
/// `REL_MAX`.
pub const REL_MAX: u16 = 0x0f;
/// `ABS_MAX`.
pub const ABS_MAX: u16 = 0x3f;
/// `MSC_MAX`.
pub const MSC_MAX: u16 = 0x07;
/// `SW_MAX`.
pub const SW_MAX: u16 = 0x10;
/// `LED_MAX`.
pub const LED_MAX: u16 = 0x0f;
/// `SND_MAX`.
pub const SND_MAX: u16 = 0x07;
/// `FF_MAX`.
pub const FF_MAX: u16 = 0x7f;
/// `INPUT_PROP_MAX`.
pub const INPUT_PROP_MAX: u16 = 0x1f;

// ---- codes ------------------------------------------------------------------------------------

/// `KEY_MIN_INTERESTING` (`KEY_MUTE`): the first key a `modalias` names.
pub const KEY_MIN_INTERESTING: u16 = 113;
/// `KEY_VOLUMEDOWN`.
pub const KEY_VOLUMEDOWN: u16 = 114;
/// `KEY_VOLUMEUP`.
pub const KEY_VOLUMEUP: u16 = 115;
/// `KEY_POWER`.
pub const KEY_POWER: u16 = 116;
/// `BTN_TOUCH`.
pub const BTN_TOUCH: u16 = 0x14a;
/// `BTN_TOOL_FINGER`.
pub const BTN_TOOL_FINGER: u16 = 0x145;

/// `ABS_X`.
pub const ABS_X: u16 = 0x00;
/// `ABS_Y`.
pub const ABS_Y: u16 = 0x01;
/// `ABS_PRESSURE`.
pub const ABS_PRESSURE: u16 = 0x18;
/// `ABS_MT_SLOT`.
pub const ABS_MT_SLOT: u16 = 0x2f;
/// `ABS_MT_TOUCH_MAJOR`, the first value a slot holds.
pub const ABS_MT_TOUCH_MAJOR: u16 = 0x30;
/// `ABS_MT_POSITION_X`.
pub const ABS_MT_POSITION_X: u16 = 0x35;
/// `ABS_MT_POSITION_Y`.
pub const ABS_MT_POSITION_Y: u16 = 0x36;
/// `ABS_MT_TRACKING_ID`.
pub const ABS_MT_TRACKING_ID: u16 = 0x39;
/// `ABS_MT_PRESSURE`.
pub const ABS_MT_PRESSURE: u16 = 0x3a;
/// `ABS_MT_TOOL_Y`, the last value a slot holds.
pub const ABS_MT_TOOL_Y: u16 = 0x3d;

/// `MSC_TIMESTAMP`.
pub const MSC_TIMESTAMP: u16 = 0x05;

/// `INPUT_PROP_DIRECT`: the device's coordinates are the screen's.
pub const INPUT_PROP_DIRECT: u16 = 0x01;

/// `BUS_VIRTUAL`.
pub const BUS_VIRTUAL: u16 = 0x06;
/// `BUS_HOST`: a device of the machine itself (its buttons).
pub const BUS_HOST: u16 = 0x19;

/// `CLOCK_REALTIME`, `CLOCK_MONOTONIC` and `CLOCK_BOOTTIME`: the clocks a reader may choose.
pub const CLOCK_REALTIME: i32 = 0;
/// `CLOCK_MONOTONIC`.
pub const CLOCK_MONOTONIC: i32 = 1;
/// `CLOCK_BOOTTIME`.
pub const CLOCK_BOOTTIME: i32 = 7;
