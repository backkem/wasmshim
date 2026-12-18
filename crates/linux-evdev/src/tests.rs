use super::*;

/// A caller's memory: a flat buffer from address 0x1000.
struct Mem(Vec<u8>);

impl Env for Mem {
    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Errno> {
        let at = usize::try_from(addr).map_err(|_| Errno::EFAULT)?;
        let s = at.checked_sub(0x1000).ok_or(Errno::EFAULT)?;
        let src = self.0.get(s..s + buf.len()).ok_or(Errno::EFAULT)?;
        buf.copy_from_slice(src);
        Ok(())
    }
    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Errno> {
        let at = usize::try_from(addr).map_err(|_| Errno::EFAULT)?;
        let s = at.checked_sub(0x1000).ok_or(Errno::EFAULT)?;
        let dst = self.0.get_mut(s..s + data.len()).ok_or(Errno::EFAULT)?;
        dst.copy_from_slice(data);
        Ok(())
    }
}

fn mem() -> Mem {
    Mem(vec![0xaa; 4096])
}

/// `ms` on the monotonic clock.
fn at(ms: u64) -> u64 {
    ms * 1_000_000
}

/// The clocks at `ms`: the wall clock 1.7e9 s ahead, boot time 5 ns ahead.
fn now(ms: u64) -> Times {
    Times {
        realtime: 1_700_000_000_000_000_000 + ms * 1_000_000,
        monotonic: ms * 1_000_000,
        boottime: ms * 1_000_000 + 5,
    }
}

fn screen() -> Device {
    Device::new(Capabilities::touchscreen("touch", 720, 1280, 10))
}

/// The events of a read: `(type, code, value, sec, usec)`.
fn events(b: &[u8]) -> Vec<(u16, u16, i32, u64, u64)> {
    assert_eq!(b.len() % EVENT_SIZE, 0);
    b.chunks(EVENT_SIZE)
        .map(|r| {
            let w = |i: usize| u64::from_le_bytes(r[i..i + 8].try_into().unwrap());
            (
                u16::from_le_bytes([r[16], r[17]]),
                u16::from_le_bytes([r[18], r[19]]),
                i32::from_le_bytes([r[20], r[21], r[22], r[23]]),
                w(0),
                w(8),
            )
        })
        .collect()
}

fn tcv(b: &[u8]) -> Vec<(u16, u16, i32)> {
    events(b)
        .into_iter()
        .map(|(t, c, v, _, _)| (t, c, v))
        .collect()
}

/// A finger put down in `slot` with `id` at `(x, y)`.
fn down(slot: i32, id: i32, x: i32, y: i32) -> Vec<Event> {
    vec![
        Event::new(EV_ABS, ABS_MT_SLOT, slot),
        Event::new(EV_ABS, ABS_MT_TRACKING_ID, id),
        Event::new(EV_ABS, ABS_MT_POSITION_X, x),
        Event::new(EV_ABS, ABS_MT_POSITION_Y, y),
        Event::new(EV_KEY, BTN_TOUCH, 1),
        Event::new(EV_ABS, ABS_X, x),
        Event::new(EV_ABS, ABS_Y, y),
        Event::report(),
    ]
}

#[test]
fn a_touch_reaches_every_reader_as_one_packet_on_its_clock() {
    let mut d = screen();
    let a = d.open();
    let b = d.open();
    let mut m = mem();
    m.write(0x1000, &CLOCK_MONOTONIC.to_le_bytes()).unwrap();
    assert_eq!(d.ioctl(b, EVIOCSCLOCKID, 0x1000, &mut m), Ok(0));
    assert!(!d.readable(a));
    assert_eq!(d.read(a, 240, now(20_000)), Err(Errno::EAGAIN));
    assert_eq!(d.emit(&down(0, 7, 100, 200), at(1500)), vec![a, b]);
    assert!(d.readable(a) && d.readable(b));
    let want = vec![
        (EV_ABS, ABS_MT_TRACKING_ID, 7),
        (EV_ABS, ABS_MT_POSITION_X, 100),
        (EV_ABS, ABS_MT_POSITION_Y, 200),
        (EV_KEY, BTN_TOUCH, 1),
        (EV_ABS, ABS_X, 100),
        (EV_ABS, ABS_Y, 200),
        (EV_SYN, SYN_REPORT, 0),
    ];
    let ra = d.read(a, 4096, now(20_000)).unwrap();
    assert_eq!(
        tcv(&ra),
        want,
        "slot 0 is already the current slot: not told"
    );
    assert_eq!(events(&ra)[0].3, 1_700_000_001);
    assert_eq!(events(&ra)[0].4, 500_000);
    let rb = d.read(b, 4096, now(20_000)).unwrap();
    assert_eq!((events(&rb)[0].3, events(&rb)[0].4), (1, 500_000));
    assert_eq!(d.read(a, 4096, now(20_000)), Err(Errno::EAGAIN));
    assert_eq!(d.read(a, 23, now(20_000)), Err(Errno::EINVAL));
}

#[test]
fn what_changes_nothing_is_not_passed_and_a_slot_is_told_before_its_values() {
    let mut d = screen();
    let a = d.open();
    d.emit(&down(0, 7, 100, 200), at(0));
    d.read(a, 4096, now(20_000)).unwrap();
    // The same position again: an empty frame, nothing at all.
    let same = [
        Event::new(EV_ABS, ABS_MT_POSITION_X, 100),
        Event::new(EV_ABS, ABS_MT_POSITION_Y, 200),
        Event::report(),
    ];
    assert!(d.emit(&same, at(16)).is_empty());
    assert!(!d.readable(a));
    // A second finger: its slot is told, once, before its values.
    d.emit(&down(1, 8, 300, 400)[..4], at(32));
    assert!(!d.readable(a), "no packet before SYN_REPORT");
    d.emit(&[Event::report()], at(32));
    assert_eq!(
        tcv(&d.read(a, 4096, now(20_000)).unwrap()),
        vec![
            (EV_ABS, ABS_MT_SLOT, 1),
            (EV_ABS, ABS_MT_TRACKING_ID, 8),
            (EV_ABS, ABS_MT_POSITION_X, 300),
            (EV_ABS, ABS_MT_POSITION_Y, 400),
            (EV_SYN, SYN_REPORT, 0),
        ]
    );
    // Lifting the first: back to slot 0; BTN_TOUCH stays until the last finger is up.
    d.emit(
        &[
            Event::new(EV_ABS, ABS_MT_SLOT, 0),
            Event::new(EV_ABS, ABS_MT_TRACKING_ID, -1),
            Event::report(),
        ],
        at(48),
    );
    assert_eq!(
        tcv(&d.read(a, 4096, now(20_000)).unwrap()),
        vec![
            (EV_ABS, ABS_MT_SLOT, 0),
            (EV_ABS, ABS_MT_TRACKING_ID, -1),
            (EV_SYN, SYN_REPORT, 0),
        ]
    );
}

#[test]
fn a_reader_that_falls_behind_reads_syn_dropped_then_whole_packets() {
    let mut d = screen();
    let a = d.open();
    let cap = d.capacity();
    assert!(cap >= 64 && cap.is_power_of_two());
    let mut x = 0;
    while d.clients[&a].queue.len() + 8 < cap {
        x += 1;
        d.emit(
            &[
                Event::new(EV_ABS, ABS_MT_POSITION_X, x),
                Event::new(EV_ABS, ABS_X, x),
                Event::report(),
            ],
            at(x as u64),
        );
    }
    for _ in 0..8 {
        x += 1;
        d.emit(
            &[
                Event::new(EV_ABS, ABS_MT_POSITION_X, x),
                Event::new(EV_ABS, ABS_X, x),
                Event::report(),
            ],
            at(x as u64),
        );
    }
    let got = tcv(&d.read(a, 1 << 20, now(20_000)).unwrap());
    assert_eq!(got[0], (EV_SYN, SYN_DROPPED, 0));
    assert_eq!(*got.last().unwrap(), (EV_SYN, SYN_REPORT, 0));
    assert!(got.len() < cap);
    // A short read takes whole events only, the rest stays ready.
    d.emit(&down(2, 9, 5, 6), at(9999));
    let one = d.read(a, 30, now(20_000)).unwrap();
    assert_eq!(one.len(), EVENT_SIZE);
    assert!(d.readable(a));
}

#[test]
fn keys_pass_on_change_and_their_state_is_asked() {
    let mut d = Device::new(Capabilities::buttons(
        "keys",
        &[KEY_POWER, KEY_VOLUMEDOWN, KEY_VOLUMEUP],
    ));
    let a = d.open();
    let mut m = mem();
    assert_eq!(
        d.emit(&[Event::new(EV_KEY, KEY_POWER, 1), Event::report()], at(1)),
        vec![a]
    );
    assert!(
        d.emit(&[Event::new(EV_KEY, KEY_POWER, 1), Event::report()], at(2))
            .is_empty()
    );
    assert!(
        d.emit(&[Event::new(EV_KEY, 30, 1), Event::report()], at(3))
            .is_empty(),
        "not its key"
    );
    assert_eq!(d.ioctl(a, eviocg(NR_GKEY, 96), 0x1000, &mut m), Ok(96));
    assert_eq!(m.0[usize::from(KEY_POWER / 8)], 1 << (KEY_POWER % 8));
    d.emit(&[Event::new(EV_KEY, KEY_POWER, 0), Event::report()], at(4));
    assert_eq!(
        tcv(&d.read(a, 4096, now(20_000)).unwrap()),
        vec![
            (EV_KEY, KEY_POWER, 1),
            (EV_SYN, SYN_REPORT, 0),
            (EV_KEY, KEY_POWER, 0),
            (EV_SYN, SYN_REPORT, 0),
        ]
    );
}

#[test]
fn the_queries_say_what_the_device_is() {
    let mut d = screen();
    let a = d.open();
    let mut m = mem();
    assert_eq!(d.ioctl(a, EVIOCGVERSION, 0x1000, &mut m), Ok(0));
    assert_eq!(m.0[..4], 0x01_0001i32.to_le_bytes());
    assert_eq!(d.ioctl(a, EVIOCGID, 0x1000, &mut m), Ok(0));
    assert_eq!(m.0[..8], [6, 0, 0, 0, 0, 0, 0, 0]);
    // The name and its NUL, cut to the buffer; none: ENOENT.
    assert_eq!(d.ioctl(a, eviocg(NR_GNAME, 256), 0x1000, &mut m), Ok(6));
    assert_eq!(&m.0[..6], b"touch\0");
    assert_eq!(d.ioctl(a, eviocg(NR_GNAME, 3), 0x1000, &mut m), Ok(3));
    assert_eq!(
        d.ioctl(a, eviocg(NR_GPHYS, 256), 0x1000, &mut m),
        Err(Errno::ENOENT)
    );
    // Bitmaps in whole 64-bit words.
    assert_eq!(d.ioctl(a, eviocgbit(0, 8), 0x1000, &mut m), Ok(8));
    assert_eq!(m.0[0], (1 << EV_SYN) | (1 << EV_KEY) | (1 << EV_ABS));
    assert_eq!(d.ioctl(a, eviocgbit(EV_ABS, 64), 0x1000, &mut m), Ok(8));
    let abs = u64::from_le_bytes(m.0[..8].try_into().unwrap());
    for c in [
        ABS_X,
        ABS_Y,
        ABS_MT_SLOT,
        ABS_MT_POSITION_X,
        ABS_MT_POSITION_Y,
        ABS_MT_TRACKING_ID,
    ] {
        assert_ne!(abs & (1 << c), 0, "{c:#x}");
    }
    assert_eq!(d.ioctl(a, eviocgbit(EV_KEY, 200), 0x1000, &mut m), Ok(96));
    assert_ne!(m.0[usize::from(BTN_TOUCH / 8)] & (1 << (BTN_TOUCH % 8)), 0);
    assert_eq!(d.ioctl(a, eviocg(NR_GPROP, 8), 0x1000, &mut m), Ok(8));
    assert_eq!(m.0[0], 1 << INPUT_PROP_DIRECT);
    assert_eq!(
        d.ioctl(a, eviocgbit(EV_REP, 8), 0x1000, &mut m),
        Err(Errno::EINVAL)
    );
    // An axis's range and value.
    d.emit(&down(0, 3, 719, 1279), at(0));
    assert_eq!(
        d.ioctl(a, eviocgabs(ABS_MT_POSITION_X), 0x1000, &mut m),
        Ok(0)
    );
    let w = |m: &Mem, i: usize| i32::from_le_bytes(m.0[i * 4..i * 4 + 4].try_into().unwrap());
    assert_eq!((w(&m, 0), w(&m, 1), w(&m, 2)), (719, 0, 719));
    assert_eq!(d.ioctl(a, eviocgabs(ABS_MT_SLOT), 0x1000, &mut m), Ok(0));
    assert_eq!((w(&m, 0), w(&m, 2)), (0, 9));
    // Every slot's tracking id.
    m.0[..4].copy_from_slice(&u32::from(ABS_MT_TRACKING_ID).to_le_bytes());
    assert_eq!(
        d.ioctl(a, eviocg(NR_GMTSLOTS, 4 + 4 * 10), 0x1000, &mut m),
        Ok(0)
    );
    assert_eq!((w(&m, 1), w(&m, 2), w(&m, 10)), (3, -1, -1));
    m.0[..4].copy_from_slice(&0x99u32.to_le_bytes());
    assert_eq!(
        d.ioctl(a, eviocg(NR_GMTSLOTS, 44), 0x1000, &mut m),
        Err(Errno::EINVAL)
    );
    // What is not evdev's, or a write the device has no use for.
    assert_eq!(d.ioctl(a, 0x5401, 0x1000, &mut m), Err(Errno::EINVAL));
    assert_eq!(d.ioctl(a, EVIOCGREP, 0x1000, &mut m), Err(Errno::ENOSYS));
    assert_eq!(d.ioctl(a, EVIOCSREP, 0x1000, &mut m), Err(Errno::ENOSYS));
    assert_eq!(d.ioctl(a, EVIOCGVERSION, 0x10, &mut m), Err(Errno::EFAULT));
}

#[test]
fn a_grab_takes_every_event_and_a_revoked_reader_gets_none() {
    let mut d = screen();
    let a = d.open();
    let b = d.open();
    let mut m = mem();
    assert_eq!(d.ioctl(a, EVIOCGRAB, 1, &mut m), Ok(0));
    assert_eq!(d.ioctl(b, EVIOCGRAB, 1, &mut m), Err(Errno::EBUSY));
    assert_eq!(d.ioctl(b, EVIOCGRAB, 0, &mut m), Err(Errno::EINVAL));
    d.emit(&down(0, 1, 1, 1), at(0));
    assert!(d.readable(a) && !d.readable(b));
    d.close(a);
    d.emit(&down(0, 2, 2, 2), at(1));
    assert!(d.readable(b), "the grab went with its reader");
    assert_eq!(d.ioctl(b, EVIOCREVOKE, 1, &mut m), Err(Errno::EINVAL));
    assert_eq!(d.ioctl(b, EVIOCREVOKE, 0, &mut m), Ok(0));
    assert!(d.revoked(b) && d.readable(b));
    assert_eq!(d.read(b, 4096, now(20_000)), Err(Errno::ENODEV));
    assert_eq!(
        d.ioctl(b, EVIOCGVERSION, 0x1000, &mut m),
        Err(Errno::ENODEV)
    );
}

#[test]
fn a_clock_change_flushes_what_is_queued() {
    let mut d = screen();
    let a = d.open();
    let mut m = mem();
    d.emit(&down(0, 1, 1, 1), at(5));
    m.write(0x1000, &CLOCK_BOOTTIME.to_le_bytes()).unwrap();
    assert_eq!(d.ioctl(a, EVIOCSCLOCKID, 0x1000, &mut m), Ok(0));
    assert_eq!(
        tcv(&d.read(a, 4096, now(20_000)).unwrap()),
        vec![(EV_SYN, SYN_DROPPED, 0)]
    );
    m.write(0x1000, &2i32.to_le_bytes()).unwrap();
    assert_eq!(
        d.ioctl(a, EVIOCSCLOCKID, 0x1000, &mut m),
        Err(Errno::EINVAL)
    );
}

#[test]
fn written_events_are_the_devices_own() {
    let mut d = screen();
    let a = d.open();
    let mut rec = Vec::new();
    for e in [Event::new(EV_ABS, ABS_X, 42), Event::report()] {
        rec.extend_from_slice(&[0u8; 16]);
        rec.extend_from_slice(&e.ty.to_le_bytes());
        rec.extend_from_slice(&e.code.to_le_bytes());
        rec.extend_from_slice(&e.value.to_le_bytes());
    }
    assert_eq!(d.write(a, &rec, at(1)), Ok((48, vec![a])));
    assert_eq!(
        tcv(&d.read(a, 4096, now(20_000)).unwrap()),
        vec![(EV_ABS, ABS_X, 42), (EV_SYN, SYN_REPORT, 0)]
    );
    assert_eq!(d.write(a, &rec[..10], at(1)), Err(Errno::EINVAL));
}

#[test]
fn the_state_round_trips_and_a_wrong_one_is_refused() {
    let mut d = screen();
    let a = d.open();
    let b = d.open();
    let mut m = mem();
    d.ioctl(b, EVIOCGRAB, 1, &mut m).unwrap();
    d.emit(&down(3, 11, 10, 20), at(7));
    d.emit(&[Event::new(EV_ABS, ABS_X, 99)], at(8));
    let bytes = d.save();
    let e = Device::load(&bytes).unwrap();
    assert_eq!(e, d);
    assert_eq!(e.save(), bytes);
    for n in 0..bytes.len() {
        assert_eq!(Device::load(&bytes[..n]), Err(Bad), "prefix of {n}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(Device::load(&longer), Err(Bad));
    let keys = Device::new(Capabilities::buttons("k", &[KEY_POWER]));
    assert_eq!(Device::load(&keys.save()), Ok(keys));
    let _ = a;
}

#[test]
fn untrusted_lengths_and_codes_never_panic() {
    let mut d = screen();
    let a = d.open();
    let mut m = mem();
    for nr in 0..=0xffu32 {
        for dir in 0..4u32 {
            for size in [0u32, 1, 3, 4, 8, 23, 24, 25, 4095, 0x3fff] {
                let cmd = (dir << 30) | (size << 16) | (u32::from(b'E') << 8) | nr;
                let _ = d.ioctl(a, cmd, 0x1000, &mut m);
                let _ = d.ioctl(a, cmd, u64::MAX, &mut m);
            }
        }
    }
    for v in [i32::MIN, -1, 0, 9, 10, i32::MAX] {
        d.emit(
            &[
                Event::new(EV_ABS, ABS_MT_SLOT, v),
                Event::new(EV_ABS, ABS_MT_POSITION_X, v),
            ],
            at(0),
        );
    }
    d.emit(&[Event::new(0xffff, 0xffff, -1), Event::report()], at(0));
}

#[test]
fn sysfs_says_the_bitmaps_and_the_modalias() {
    let t = Capabilities::touchscreen("touch", 720, 1280, 10);
    assert_eq!(t.bitmap_text(EV_SYN), "b");
    assert_eq!(t.bitmap_text(EV_KEY), "420 0 0 0 0 0");
    assert_eq!(t.bitmap_text(EV_ABS), "661800000000003");
    assert_eq!(t.bitmap_text(EV_REL), "0");
    assert_eq!(t.props_text(), "2");
    assert_eq!(
        t.modalias(),
        "input:b0006v0000p0000e0000-e0,1,3,k145,14A,ra0,1,2F,30,35,36,39,3A,mlsfw"
    );
    let k = Capabilities::buttons("keys", &[KEY_POWER, KEY_VOLUMEDOWN, KEY_VOLUMEUP]);
    assert_eq!(
        k.uevent_vars(),
        [
            "PRODUCT=19/0/0/0",
            "NAME=\"keys\"",
            "PROP=0",
            "EV=3",
            "KEY=1c000000000000 0",
            "MODALIAS=input:b0019v0000p0000e0000-e0,1,k72,73,74,ramlsfw",
        ]
    );
}

/// A script's taps, swipes and keys are the frames a device sends for them, at their times or
/// after the first open; a command it cannot take is refused in words.
#[test]
fn a_script_is_frames_at_their_times() {
    use crate::script::{Target, When, parse};
    let ms = |n: u64| n * 1_000_000;
    let steps = parse(
        "tap 2000 10 20 # a tap\n key 3000 power; after-open 5 key volumeup",
        Some((720, 1280)),
    )
    .unwrap();
    let when: Vec<(When, Target)> = steps.iter().map(|s| (s.when, s.target)).collect();
    assert_eq!(
        when,
        [
            (When::At(ms(2000)), Target::Touch),
            (When::At(ms(2100)), Target::Touch),
            (When::At(ms(3000)), Target::Keys),
            (When::At(ms(3100)), Target::Keys),
            (When::AfterOpen(ms(5)), Target::Keys),
            (When::AfterOpen(ms(105)), Target::Keys),
        ]
    );
    assert!(
        steps[0]
            .events
            .contains(&Event::new(EV_ABS, ABS_MT_TRACKING_ID, 1))
    );
    assert!(
        steps[0]
            .events
            .contains(&Event::new(EV_ABS, ABS_MT_POSITION_Y, 20))
    );
    assert!(
        steps[1]
            .events
            .contains(&Event::new(EV_ABS, ABS_MT_TRACKING_ID, -1))
    );
    assert_eq!(
        steps[2].events,
        [Event::new(EV_KEY, KEY_POWER, 1), Event::report()]
    );
    assert_eq!(steps[5].events[0], Event::new(EV_KEY, KEY_VOLUMEUP, 0));
    // A swipe of 25 ms: down, moves at 10, 20 and 25 ms (the last at its end), up; each a frame.
    let swipe = parse("swipe 0 0 0 100 50 25", Some((720, 1280))).unwrap();
    let at: Vec<When> = swipe.iter().map(|s| s.when).collect();
    assert_eq!(at, [0, 10, 20, 25, 25].map(|t| When::At(ms(t))));
    assert!(
        swipe[1]
            .events
            .contains(&Event::new(EV_ABS, ABS_MT_POSITION_X, 40))
    );
    assert!(
        swipe[3]
            .events
            .contains(&Event::new(EV_ABS, ABS_MT_POSITION_Y, 50))
    );
    assert!(
        swipe
            .iter()
            .all(|s| s.events.last() == Some(&Event::report()))
    );
    // A second contact has the next id.
    let two = parse("tap 0 1 1; tap 500 2 2", Some((720, 1280))).unwrap();
    assert!(
        two[2]
            .events
            .contains(&Event::new(EV_ABS, ABS_MT_TRACKING_ID, 2))
    );
    for (bad, why) in [
        ("tap 0 720 0", "off the screen"),
        ("tap x 1 1", "whole milliseconds"),
        ("key 0 home", "a key is"),
        ("swipe 0 1 1 2 2 0", "a duration"),
        ("press 0 1", "not a command"),
        ("tap", "needs a time"),
    ] {
        let e = parse(bad, Some((720, 1280))).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
    assert!(
        parse("tap 0 1 1", None)
            .unwrap_err()
            .contains("no touch screen")
    );
    assert_eq!(parse(" ; # nothing\n\n", None), Ok(Vec::new()));
}

#[test]
fn a_resyncing_reader_is_told_the_slot_it_was_last_told() {
    let mut d = screen();
    let a = d.open();
    let mut m = mem();
    d.emit(&down(0, 7, 100, 200), at(0));
    d.read(a, 4096, now(20_000)).unwrap();
    // Slot 1 chosen, nothing of it changed: no packet, and readers still think slot 0.
    assert!(
        d.emit(
            &[Event::new(EV_ABS, ABS_MT_SLOT, 1), Event::report()],
            at(16)
        )
        .is_empty()
    );
    assert_eq!(d.ioctl(a, eviocgabs(ABS_MT_SLOT), 0x1000, &mut m), Ok(0));
    assert_eq!(i32::from_le_bytes(m.0[..4].try_into().unwrap()), 0);
    // Once slot 1's value passes, its slot is told, and asked.
    d.emit(
        &[Event::new(EV_ABS, ABS_MT_TRACKING_ID, 8), Event::report()],
        at(32),
    );
    assert_eq!(d.ioctl(a, eviocgabs(ABS_MT_SLOT), 0x1000, &mut m), Ok(0));
    assert_eq!(i32::from_le_bytes(m.0[..4].try_into().unwrap()), 1);
}

#[test]
fn a_frame_without_its_report_is_passed_at_its_bound() {
    let mut d = Device::new(Capabilities::buttons("keys", &[KEY_POWER]));
    let a = d.open();
    let bound = d.frame_bound();
    // A writer that never sends SYN_REPORT: the key down and up, again and again.
    let mut rec = Vec::new();
    for i in 0..10_000i32 {
        rec.extend_from_slice(&[0u8; 16]);
        rec.extend_from_slice(&EV_KEY.to_le_bytes());
        rec.extend_from_slice(&KEY_POWER.to_le_bytes());
        rec.extend_from_slice(&(1 - i % 2).to_le_bytes());
    }
    let (n, woken) = d.write(a, &rec, at(1)).unwrap();
    assert_eq!(n, rec.len());
    assert_eq!(woken, vec![a]);
    assert!(d.pending.len() < bound, "{} held", d.pending.len());
    // What reached the reader is whole frames, each its keys then the device's SYN_REPORT.
    let got = tcv(&d.read(a, 1 << 20, now(20_000)).unwrap());
    assert!(got.len() >= bound, "{got:?}");
    for frame in got.split_inclusive(|e| *e == (EV_SYN, SYN_REPORT, 0)) {
        assert!(frame.len() <= bound, "{frame:?}");
    }
}

#[test]
fn a_checkpoint_holding_a_frame_past_its_bound_is_refused() {
    let mut d = Device::new(Capabilities::buttons("keys", &[KEY_POWER]));
    let bound = d.frame_bound();
    d.pending = vec![Event::new(EV_KEY, KEY_POWER, 1); bound - 1];
    assert!(Device::load(&d.save()).is_ok());
    d.pending.push(Event::new(EV_KEY, KEY_POWER, 0));
    assert!(Device::load(&d.save()).is_err());
}

/// A scripted swipe read as a device manager's reader reads it: opened, asked what the device
/// is, then read in batches as packets come. The contact presses (`BTN_TOUCH` and a pressure
/// in the down packet, before its `SYN_REPORT`), the key state asked mid-touch has `BTN_TOUCH`
/// down and the slot's pressure is the contact's, and the up packet lifts both.
#[test]
fn a_scripted_swipe_presses_as_a_reader_sees_it() {
    let mut d = screen();
    let mut m = mem();
    let r = d.open();
    // What a reader asks at open: name, ids, bits, axes, properties, the keys down.
    for cmd in [
        eviocg(NR_GNAME, 80),
        EVIOCGID,
        eviocgbit(0, 8),
        eviocgbit(EV_KEY, 96),
        eviocgbit(EV_ABS, 8),
        eviocg(NR_GPROP, 4),
        eviocgabs(ABS_MT_PRESSURE),
        eviocg(NR_GKEY, 96),
    ] {
        d.ioctl(r, cmd, 0x1000, &mut m).unwrap();
    }
    assert_eq!(m.0[..96], [0; 96], "no key down at open");
    let key_down = |d: &mut Device, m: &mut Mem| {
        d.ioctl(r, eviocg(NR_GKEY, 96), 0x1000, m).unwrap();
        m.0[usize::from(BTN_TOUCH / 8)] & (1 << (BTN_TOUCH % 8)) != 0
    };
    let pressure = |d: &mut Device, m: &mut Mem| {
        m.0[..4].copy_from_slice(&u32::from(ABS_MT_PRESSURE).to_le_bytes());
        d.ioctl(r, eviocg(NR_GMTSLOTS, 8), 0x1000, m).unwrap();
        i32::from_le_bytes(m.0[4..8].try_into().unwrap())
    };
    let steps = crate::script::parse("swipe 9000 360 1100 360 300 300", Some((720, 1280))).unwrap();
    let mut packets = Vec::new();
    for (i, s) in steps.iter().enumerate() {
        let crate::script::When::At(t) = s.when else {
            unreachable!()
        };
        d.emit(&s.events, t);
        let got = tcv(&d.read(r, 256 * EVENT_SIZE, now(t / 1_000_000)).unwrap());
        assert!(!got.contains(&(EV_SYN, SYN_DROPPED, 0)));
        if i + 1 < steps.len() {
            assert!(key_down(&mut d, &mut m), "BTN_TOUCH down after packet {i}");
            assert_eq!(
                pressure(&mut d, &mut m),
                128,
                "the slot's pressure after packet {i}"
            );
        }
        packets.push(got);
    }
    let first = &packets[0];
    let report = first
        .iter()
        .position(|&e| e == (EV_SYN, SYN_REPORT, 0))
        .unwrap();
    for want in [(EV_KEY, BTN_TOUCH, 1), (EV_ABS, ABS_MT_PRESSURE, 128)] {
        assert!(
            first[..report].contains(&want),
            "{want:?} in the down packet: {first:?}"
        );
    }
    let last = packets.last().unwrap();
    assert!(
        last.contains(&(EV_KEY, BTN_TOUCH, 0)) && last.contains(&(EV_ABS, ABS_MT_TRACKING_ID, -1))
    );
    assert!(
        !key_down(&mut d, &mut m),
        "BTN_TOUCH up after the up packet"
    );
}
