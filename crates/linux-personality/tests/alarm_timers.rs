//! The alarm clocks as timers (timerfd_create(2), timer_create(2)): `CLOCK_REALTIME_ALARM` and
//! `CLOCK_BOOTTIME_ALARM` for a caller with `CAP_WAKE_ALARM`, `EPERM` without it, each firing as
//! its plain clock does (this machine never suspends); and `timerfd_settime`'s flags, of which
//! `TFD_TIMER_CANCEL_ON_SET` is taken.

mod support;

use support::*;

const CLOCK_REALTIME: u64 = 0;
const CLOCK_MONOTONIC: u64 = 1;
const CLOCK_REALTIME_ALARM: u64 = 8;
const CLOCK_BOOTTIME_ALARM: u64 = 9;
const CAP_WAKE_ALARM: u32 = 35;
const TFD_NONBLOCK: u64 = 0o4000;
const TFD_TIMER_ABSTIME: u64 = 1;
const TFD_TIMER_CANCEL_ON_SET: u64 = 2;
const SIGEV_NONE: i32 = 1;

const EPERM: i64 = Errno::EPERM.0 as i64;
const EINVAL: i64 = Errno::EINVAL.0 as i64;
const EAGAIN: i64 = Errno::EAGAIN.0 as i64;

/// Takes `CAP_WAKE_ALARM` out of the caller's effective set (`capset`, version 3).
fn without_wake_alarm(g: &mut Guest) {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&0x2008_0522u32.to_le_bytes());
    let hdr = g.put(&h);
    let data = g.alloc(24);
    assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), 0);
    let effective_high = g.u32_at(data + 12) & !(1 << (CAP_WAKE_ALARM - 32));
    g.write_mem(data + 12, &effective_high.to_le_bytes());
    assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
}

/// An `itimerspec`: an interval and a first expiry, in nanoseconds.
fn itimerspec(g: &mut Guest, interval: u64, value: u64) -> u64 {
    let mut b = Vec::new();
    b.extend_from_slice(&timespec(interval));
    b.extend_from_slice(&timespec(value));
    g.put(&b)
}

/// Expirations a timerfd has counted (its 8-byte read), or the error.
fn expirations(g: &mut Guest, fd: i64) -> i64 {
    let buf = g.alloc(8);
    let r = g.read(fd, buf, 8);
    if r < 0 { r } else { g.u64_at(buf) as i64 }
}

#[test]
fn an_alarm_timerfd_fires_as_its_plain_clock() {
    run(|g| {
        for clock in [CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM] {
            let fd = g.syscall(Sysno::timerfd_create, &[clock, TFD_NONBLOCK]);
            assert!(fd >= 0, "clock {clock}: {fd}");
            let spec = itimerspec(g, 0, 20_000_000);
            assert_eq!(
                g.syscall(Sysno::timerfd_settime, &[fd as u64, 0, spec, 0]),
                0
            );
            assert_eq!(expirations(g, fd), -EAGAIN, "clock {clock}: not yet");
            assert_eq!(g.nanosleep(30_000_000), 0);
            assert_eq!(expirations(g, fd), 1, "clock {clock}: once");
            assert_eq!(g.close(fd), 0);
        }
    });
}

#[test]
fn a_realtime_alarm_at_an_absolute_time_waits_for_the_wall_clock() {
    run(|g| {
        let fd = g.syscall(Sysno::timerfd_create, &[CLOCK_REALTIME_ALARM, TFD_NONBLOCK]);
        assert!(fd >= 0);
        let at = g.clock_ns(CLOCK_REALTIME) + 20_000_000;
        let spec = itimerspec(g, 0, at);
        let flags = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
        assert_eq!(
            g.syscall(Sysno::timerfd_settime, &[fd as u64, flags, spec, 0]),
            0
        );
        assert_eq!(expirations(g, fd), -EAGAIN);
        assert_eq!(g.nanosleep(30_000_000), 0);
        // Nothing can set the clock, so the timer is never cancelled: it fires.
        assert_eq!(expirations(g, fd), 1);
    });
}

#[test]
fn an_alarm_clock_needs_cap_wake_alarm() {
    run(|g| {
        without_wake_alarm(g);
        for clock in [CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM] {
            assert_eq!(g.syscall(Sysno::timerfd_create, &[clock, 0]), -EPERM);
            let id = g.alloc(4);
            assert_eq!(g.syscall(Sysno::timer_create, &[clock, 0, id]), -EPERM);
        }
        // The plain clocks need nothing.
        let fd = g.syscall(Sysno::timerfd_create, &[CLOCK_MONOTONIC, 0]);
        assert!(fd >= 0);
        // A clock that is no clock is refused before the capability is asked.
        assert_eq!(g.syscall(Sysno::timerfd_create, &[10, 0]), -EINVAL);
    });
}

#[test]
fn timerfd_settime_refuses_flags_it_does_not_know() {
    run(|g| {
        let fd = g.syscall(Sysno::timerfd_create, &[CLOCK_MONOTONIC, 0]);
        assert!(fd >= 0);
        let spec = itimerspec(g, 0, 0);
        assert_eq!(
            g.syscall(Sysno::timerfd_settime, &[fd as u64, 4, spec, 0]),
            -EINVAL
        );
        let flags = TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET;
        assert_eq!(
            g.syscall(Sysno::timerfd_settime, &[fd as u64, flags, spec, 0]),
            0
        );
    });
}

#[test]
fn a_posix_timer_on_an_alarm_clock_expires_as_its_plain_clock() {
    run(|g| {
        for clock in [CLOCK_REALTIME_ALARM, CLOCK_BOOTTIME_ALARM] {
            // Expiries counted, no signal (`SIGEV_NONE`).
            let mut ev = [0u8; 64];
            ev[12..16].copy_from_slice(&SIGEV_NONE.to_le_bytes());
            let ev = g.put(&ev);
            let id = g.alloc(4);
            assert_eq!(
                g.syscall(Sysno::timer_create, &[clock, ev, id]),
                0,
                "clock {clock}"
            );
            let timer = u64::from(g.u32_at(id));
            let spec = itimerspec(g, 0, 20_000_000);
            assert_eq!(g.syscall(Sysno::timer_settime, &[timer, 0, spec, 0]), 0);
            assert_eq!(g.nanosleep(30_000_000), 0);
            let cur = g.alloc(32);
            assert_eq!(g.syscall(Sysno::timer_gettime, &[timer, cur]), 0);
            assert_eq!(
                (g.u64_at(cur + 16), g.u64_at(cur + 24)),
                (0, 0),
                "clock {clock}: expired"
            );
            assert_eq!(g.syscall(Sysno::timer_delete, &[timer]), 0);
        }
    });
}
