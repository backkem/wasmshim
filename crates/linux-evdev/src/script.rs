//! Input scripts: taps, swipes and key presses at virtual times, as the frames a touch screen
//! ([`Capabilities::touchscreen`](crate::Capabilities::touchscreen), protocol B, slot 0) and
//! buttons ([`Capabilities::buttons`](crate::Capabilities::buttons)) send for them.
//!
//! One command per line or between `;`; blank ones and those from `#` to the end of the line are
//! skipped. Times are milliseconds of virtual time since boot:
//!
//! * `tap MS X Y`: a finger down at (`X`, `Y`) at `MS`, up 100 ms later.
//! * `swipe MS X1 Y1 X2 Y2 DURATION`: a finger down at (`X1`, `Y1`) at `MS`, moved in a straight
//!   line every 10 ms to (`X2`, `Y2`), which it reaches `DURATION` ms later, and up there.
//! * `key MS NAME`: a key pressed at `MS` and released 100 ms later. `NAME` is `power`,
//!   `volumeup`, `volumedown` or a key code.
//! * `after-open MS COMMAND ARGS`: `COMMAND` with its time left out, at `MS` after its device is
//!   first opened. Any open counts: a device manager that opens the node to look at it (to name
//!   it, label it or read its bits) starts the time, not only the reader that will take the
//!   events; where that matters, give the time since boot.
//!
//! A contact presses with a fixed pressure and width. The 100 ms of a press, the 10 ms between
//! moves and the pressure and width are this module's choice, not a device's.

use crate::Event;
use crate::uapi::*;

/// When a step's frame is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum When {
    /// At this virtual time (ns since boot).
    At(u64),
    /// This long (ns) after the device's first open.
    AfterOpen(u64),
}

/// Which device a step is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Target {
    /// The touch screen.
    Touch,
    /// The buttons.
    Keys,
}

/// One frame of a script: when, for which device, its events (ending in `SYN_REPORT`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// When it is sent.
    pub when: When,
    /// Which device sends it.
    pub target: Target,
    /// Its events.
    pub events: Vec<Event>,
}

/// How long a tap or a key is held (ms).
const PRESS_MS: u64 = 100;
/// The time between a swipe's moves (ms).
const MOVE_MS: u64 = 10;
/// A contact's pressure (`ABS_MT_PRESSURE`, of 0 to 255). The screen says it has a pressure
/// axis, and a reader may take a contact whose pressure is 0 for one hovering above the screen.
const PRESSURE: i32 = 128;
/// A contact's width (`ABS_MT_TOUCH_MAJOR`, in the screen's units).
const TOUCH_MAJOR: i32 = 8;

/// The frames of `script` for a touch screen of `screen` (width, height) pixels, if there is
/// one, in the order the commands give them; an error names the command it could not take.
pub fn parse(script: &str, screen: Option<(u32, u32)>) -> Result<Vec<Step>, String> {
    let mut steps = Vec::new();
    // Each contact's tracking id, rising from 1.
    let mut id = 0i32;
    for command in script
        .lines()
        .flat_map(|l| l.split('#').next().unwrap_or("").split(';'))
    {
        let words: Vec<&str> = command.split_whitespace().collect();
        if words.is_empty() {
            continue;
        }
        let bad = |why: &str| format!("input script: {why}: `{}`", words.join(" "));
        let ms = |w: &str| -> Result<u64, String> {
            w.parse::<u64>()
                .ok()
                .and_then(|n| n.checked_mul(1_000_000))
                .ok_or_else(|| bad("a time is whole milliseconds"))
        };
        let (base, after_open, words) = match words.as_slice() {
            ["after-open", t, rest @ ..] => (ms(t)?, true, rest.to_vec()),
            [cmd, t, rest @ ..] => {
                let mut w = vec![*cmd];
                w.extend_from_slice(rest);
                (ms(t)?, false, w)
            }
            _ => return Err(bad("a command needs a time")),
        };
        let when = |offset_ms: u64| {
            let t = base.saturating_add(offset_ms * 1_000_000);
            if after_open {
                When::AfterOpen(t)
            } else {
                When::At(t)
            }
        };
        let point = |x: &str, y: &str| -> Result<(i32, i32), String> {
            let (w, h) = screen.ok_or_else(|| bad("there is no touch screen"))?;
            let n = |v: &str, max: u32| {
                v.parse::<u32>()
                    .ok()
                    .filter(|&n| n < max)
                    .and_then(|n| i32::try_from(n).ok())
            };
            match (n(x, w), n(y, h)) {
                (Some(x), Some(y)) => Ok((x, y)),
                _ => Err(bad("a point is off the screen")),
            }
        };
        let mut touch = |at: u64, events: Vec<Event>| {
            steps.push(Step {
                when: when(at),
                target: Target::Touch,
                events,
            })
        };
        match words.as_slice() {
            ["tap", x, y] => {
                let p = point(x, y)?;
                id += 1;
                touch(0, down(id, p));
                touch(PRESS_MS, up());
            }
            ["swipe", x1, y1, x2, y2, duration] => {
                let (from, to) = (point(x1, y1)?, point(x2, y2)?);
                let duration: u64 = duration
                    .parse()
                    .ok()
                    .filter(|&d| d > 0 && d <= 3_600_000)
                    .ok_or_else(|| bad("a duration is from 1 to 3,600,000 ms"))?;
                id += 1;
                touch(0, down(id, from));
                let along = |a: i32, b: i32, t: u64| {
                    let d = i64::from(b) - i64::from(a);
                    let t = i64::try_from(t).unwrap_or(0);
                    let total = i64::try_from(duration).unwrap_or(1);
                    i32::try_from(i64::from(a) + d * t / total).unwrap_or(a)
                };
                let mut t = MOVE_MS.min(duration);
                loop {
                    let p = (along(from.0, to.0, t), along(from.1, to.1, t));
                    touch(t, moved(p));
                    if t == duration {
                        break;
                    }
                    t = (t + MOVE_MS).min(duration);
                }
                touch(duration, up());
            }
            ["key", name] => {
                let code = match *name {
                    "power" => KEY_POWER,
                    "volumeup" => KEY_VOLUMEUP,
                    "volumedown" => KEY_VOLUMEDOWN,
                    n => n
                        .parse::<u16>()
                        .ok()
                        .filter(|&c| c <= KEY_MAX)
                        .ok_or_else(|| bad("a key is power, volumeup, volumedown or a code"))?,
                };
                for (at, value) in [(0, 1), (PRESS_MS, 0)] {
                    steps.push(Step {
                        when: when(at),
                        target: Target::Keys,
                        events: vec![Event::new(EV_KEY, code, value), Event::report()],
                    });
                }
            }
            _ => return Err(bad("not a command (tap, swipe, key, after-open)")),
        }
    }
    Ok(steps)
}

/// Contact `id` down at `p` in slot 0, pressing ([`PRESSURE`], [`TOUCH_MAJOR`]), and the
/// single-touch axes and keys with it.
fn down(id: i32, (x, y): (i32, i32)) -> Vec<Event> {
    vec![
        Event::new(EV_ABS, ABS_MT_SLOT, 0),
        Event::new(EV_ABS, ABS_MT_TRACKING_ID, id),
        Event::new(EV_ABS, ABS_MT_POSITION_X, x),
        Event::new(EV_ABS, ABS_MT_POSITION_Y, y),
        Event::new(EV_ABS, ABS_MT_PRESSURE, PRESSURE),
        Event::new(EV_ABS, ABS_MT_TOUCH_MAJOR, TOUCH_MAJOR),
        Event::new(EV_KEY, BTN_TOUCH, 1),
        Event::new(EV_KEY, BTN_TOOL_FINGER, 1),
        Event::new(EV_ABS, ABS_X, x),
        Event::new(EV_ABS, ABS_Y, y),
        Event::report(),
    ]
}

/// Slot 0's contact moved to `p`.
fn moved((x, y): (i32, i32)) -> Vec<Event> {
    vec![
        Event::new(EV_ABS, ABS_MT_POSITION_X, x),
        Event::new(EV_ABS, ABS_MT_POSITION_Y, y),
        Event::new(EV_ABS, ABS_X, x),
        Event::new(EV_ABS, ABS_Y, y),
        Event::report(),
    ]
}

/// Slot 0's contact lifted.
fn up() -> Vec<Event> {
    vec![
        Event::new(EV_ABS, ABS_MT_TRACKING_ID, -1),
        Event::new(EV_KEY, BTN_TOUCH, 0),
        Event::new(EV_KEY, BTN_TOOL_FINGER, 0),
        Event::report(),
    ]
}
