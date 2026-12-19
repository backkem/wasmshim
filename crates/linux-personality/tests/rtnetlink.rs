//! rtnetlink held to Linux 6.12: the requests a probe sent a Linux machine (links brought down
//! and up, renamed, made and deleted; policy rules and routes added, listed, looked up and
//! deleted; the same refused to an unprivileged process) are sent again here, in order, and every
//! answer, notification and uevent is compared with what Linux gave, recorded in
//! `rtnetlink/linux-6.12.txt`.
//!
//! What this kernel does not make is left out of Linux's side before the comparison, each kind
//! named in [`unmade`]: the per-family link messages, addresses, neighbours and `netconf`, and the
//! routes of an interface's IPv6 link-local address, and the source an IPv6 lookup's answer
//! takes from that address. A link notification of Linux's that says nothing new of a link in
//! the attributes this kernel sends (link watch's, a second or later; udev's, setting a dummy
//! link's address) may be missing here. A link message may hold fewer attributes than Linux's, in
//! Linux's order and with Linux's values (a dummy link's address aside: Linux draws one at
//! random, and udev set it again on the probe's machine); every other message is compared byte
//! for byte, a route's cache record by its length. What was compared is counted, so a change
//! that passed some over shows.

mod support;

use std::collections::BTreeMap;

use support::*;

const TRANSCRIPT: &str = include_str!("rtnetlink/linux-6.12.txt");

const AF_NETLINK: u64 = 16;
const AF_INET: u64 = 2;
const SOCK_DGRAM: u64 = 2;
const SOCK_RAW: u64 = 3;
const SOCK_NONBLOCK: u64 = 0o4000;
const SOL_NETLINK: u64 = 270;
const NETLINK_ADD_MEMBERSHIP: u64 = 1;
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCGIFINDEX: u64 = 0x8933;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One message as the transcript gives it, or as read here.
#[derive(Clone, Debug, PartialEq)]
struct Msg {
    ty: u16,
    flags: u16,
    /// Its sequence number is not 0.
    seq: bool,
    /// From the requester's port, not the kernel's.
    port: bool,
    body: Vec<u8>,
}

/// A step of the transcript.
#[derive(Default, Debug)]
struct Step {
    title: String,
    /// Lines printed before its title (an unprivileged monitor's refused groups).
    before: Vec<String>,
    request: Option<(u16, u16, Vec<u8>)>,
    answers: Vec<Vec<Msg>>,
    notices: Vec<Vec<Msg>>,
    uevents: Vec<String>,
    sys: Vec<String>,
}

fn field<'a>(line: &'a str, key: &str) -> &'a str {
    line.split(' ')
        .find_map(|w| w.strip_prefix(key))
        .unwrap_or_else(|| panic!("{key} in {line}"))
}

/// A transcript line after its mark (`<` or `!`): a message, or `None` for a datagram's end.
fn parse_msg(rest: &str) -> Option<Msg> {
    if rest.starts_with("(datagram") {
        return None;
    }
    let seq = !rest.contains(" seq0");
    let port = rest.contains("pid=port");
    let flags = u16::from_str_radix(field(rest, "flags=0x"), 16).unwrap();
    Some(if let Some(e) = rest.strip_prefix("ERROR ") {
        let code: i32 = e.split(' ').next().unwrap().parse().unwrap();
        let mut body = code.to_le_bytes().to_vec();
        body.extend(hex(field(rest, "echo=")));
        Msg {
            ty: 2,
            flags,
            seq,
            port,
            body,
        }
    } else if rest.starts_with("DONE") {
        Msg {
            ty: 3,
            flags,
            seq,
            port: true,
            body: hex(field(rest, "body=")),
        }
    } else {
        Msg {
            ty: field(rest, "type=").parse().unwrap(),
            flags,
            seq,
            port,
            body: hex(field(rest, "body=")),
        }
    })
}

fn steps() -> Vec<Step> {
    let mut out: Vec<Step> = Vec::new();
    let mut before = Vec::new();
    let mut open: Option<Vec<Msg>> = None;
    for line in TRANSCRIPT.lines().map(str::trim_end) {
        if line.starts_with('#') || line.is_empty() || line == "done" {
            continue;
        }
        if let Some(t) = line.strip_prefix("== ") {
            out.push(Step {
                title: t.to_owned(),
                before: std::mem::take(&mut before),
                ..Step::default()
            });
            continue;
        }
        let Some(s) = out.last_mut() else {
            before.push(line.to_owned());
            continue;
        };
        if let Some(r) = line.strip_prefix("  > ") {
            let ty = field(r, "type=").parse().unwrap();
            let flags = u16::from_str_radix(field(r, "flags=0x"), 16).unwrap();
            s.request = Some((ty, flags, hex(field(r, "body="))));
        } else if let Some(r) = line
            .strip_prefix("  < ")
            .or_else(|| line.strip_prefix("  ! "))
        {
            let list = if line.starts_with("  <") {
                &mut s.answers
            } else {
                &mut s.notices
            };
            match parse_msg(r) {
                Some(m) => open.get_or_insert_with(Vec::new).push(m),
                None => list.push(open.take().unwrap_or_default()),
            }
        } else if let Some(u) = line.strip_prefix("  u ") {
            s.uevents.push(u.to_owned());
        } else if let Some(u) = line.strip_prefix("  sys ") {
            s.sys.push(u.to_owned());
        } else if line.starts_with("monitor:") || line.starts_with("port distinct") {
            before.push(line.to_owned());
        } else {
            panic!("a line the transcript should not hold: {line}");
        }
    }
    out
}

/// The attributes of `b` after a header of `skip` bytes: (type, payload).
fn attrs(b: &[u8], skip: usize) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    let mut at = skip;
    while at + 4 <= b.len() {
        let len = u16::from_le_bytes([b[at], b[at + 1]]) as usize;
        let ty = u16::from_le_bytes([b[at + 2], b[at + 3]]);
        assert!(
            len >= 4 && at + len <= b.len(),
            "an attribute past its message"
        );
        out.push((ty, b[at + 4..at + len].to_vec()));
        at += (len + 3) & !3;
    }
    out
}

/// The length of a message type's fixed header.
fn header_len(ty: u16) -> usize {
    match ty {
        16 | 17 => 16,
        20 | 21 => 8,
        _ => 12,
    }
}

/// The link attributes this kernel sends but the address: what tells whether a link message of
/// Linux's says anything new.
const LINK_ATTRS: [u16; 14] = [3, 13, 16, 17, 4, 50, 51, 27, 30, 61, 31, 32, 33, 2];

/// `m`, an IPv6 route lookup's answer without its source when that is a link-local address,
/// which this kernel does not make.
fn without_link_local_source(m: &Msg) -> Msg {
    if m.ty != 24 || m.body[0] != 10 || m.body[2] != 128 {
        return m.clone();
    }
    let mut body = m.body[..12].to_vec();
    for (t, v) in attrs(&m.body, 12) {
        if t == 7 && v[0] == 0xfe && v[1] & 0xc0 == 0x80 {
            continue;
        }
        body.extend(((4 + v.len()) as u16).to_le_bytes());
        body.extend(t.to_le_bytes());
        body.extend(&v);
        body.resize((body.len() + 3) & !3, 0);
    }
    Msg { body, ..m.clone() }
}

/// Is `m` of a kind this kernel does not make? The per-family link messages (`IFLA_AF_SPEC`'s
/// sender, family not 0), addresses (20, 21), neighbours (28, 29) and `netconf` (80, 81), and
/// IPv6 routes to or of a link-local or multicast prefix (`fe80::/64`, `ff00::/8` and the
/// interface's own link-local address).
fn unmade(m: &Msg) -> bool {
    match m.ty {
        16 | 17 => m.body[0] != 0,
        24 | 25 if m.body[0] == 10 => attrs(&m.body, 12)
            .iter()
            .any(|(t, v)| *t == 1 && (v[0] == 0xff || (v[0] == 0xfe && v[1] & 0xc0 == 0x80))),
        20 | 21 | 28 | 29 | 80 | 81 => true,
        _ => false,
    }
}

/// Are this kernel's message `ours` and Linux's `theirs` the same? `seq` is the sequence number
/// of the step's request, `port` the requester's.
fn same(ours: &Msg, theirs: &Msg) -> Result<(), String> {
    let say = |what: &str| {
        Err(format!(
            "{what}\n  ours   {} {:#x} {}\n  linux  {} {:#x} {}",
            ours.ty,
            ours.flags,
            to_hex(&ours.body),
            theirs.ty,
            theirs.flags,
            to_hex(&theirs.body)
        ))
    };
    if (ours.ty, ours.flags, ours.seq, ours.port)
        != (theirs.ty, theirs.flags, theirs.seq, theirs.port)
    {
        return say("type, flags, sequence or port");
    }
    match ours.ty {
        2 | 3 => {
            if ours.body != theirs.body {
                return say("body");
            }
        }
        16 | 17 => {
            if ours.body.get(..16) != theirs.body.get(..16) {
                return say("ifinfomsg");
            }
            let dummy = theirs.body[2..4] == [1, 0];
            let mut linux = attrs(&theirs.body, 16).into_iter();
            for (t, v) in attrs(&ours.body, 16) {
                let found = linux.by_ref().find(|(lt, _)| *lt == t);
                match found {
                    Some((_, lv)) if lv == v || (t == 1 && dummy && lv.len() == v.len()) => {}
                    Some(_) => return say(&format!("attribute {t}'s value")),
                    None => return say(&format!("attribute {t} not in Linux's, or not in order")),
                }
            }
        }
        _ => {
            let h = header_len(ours.ty);
            if ours.body.get(..h) != theirs.body.get(..h) {
                return say("header");
            }
            let (a, b) = (attrs(&ours.body, h), attrs(&theirs.body, h));
            let eq = a.len() == b.len()
                && a.iter().zip(&b).all(|((ta, va), (tb, vb))| {
                    ta == tb && (va == vb || (*ta == 12 && ours.ty >= 24 && va.len() == vb.len()))
                });
            if !eq {
                return say("attributes");
            }
        }
    }
    Ok(())
}

/// Reads every datagram waiting on `s` into `buf` (64 KiB of guest memory): its messages.
fn read_all(g: &mut Guest, buf: u64, s: i64, seq: u32) -> Vec<Vec<Msg>> {
    let mut out = Vec::new();
    loop {
        let n = g.read(s, buf, 65536);
        if n < 0 {
            assert_eq!(n, -11, "a read's error");
            return out;
        }
        let d = g.bytes(buf, n);
        let mut at = 0;
        let mut msgs = Vec::new();
        while at + 16 <= d.len() {
            let len = u32::from_le_bytes(d[at..at + 4].try_into().unwrap()) as usize;
            let m_seq = u32::from_le_bytes(d[at + 8..at + 12].try_into().unwrap());
            let pid = u32::from_le_bytes(d[at + 12..at + 16].try_into().unwrap());
            assert!(m_seq == 0 || m_seq == seq, "sequence {m_seq}, asked {seq}");
            msgs.push(Msg {
                ty: u16::from_le_bytes([d[at + 4], d[at + 5]]),
                flags: u16::from_le_bytes([d[at + 6], d[at + 7]]),
                seq: m_seq != 0,
                port: pid != 0,
                body: d[at + 16..at + len].to_vec(),
            });
            at += (len + 3) & !3;
        }
        out.push(msgs);
    }
}

fn route_socket(g: &mut Guest) -> i64 {
    let s = g.syscall(Sysno::socket, &[AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK, 0]);
    assert!(s >= 0, "{s}");
    let sa = g.put(&[16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(g.syscall(Sysno::bind, &[s as u64, sa, 12]), 0);
    s
}

/// Joins groups 1 to 31: the refused ones, with their errors.
fn join_all(g: &mut Guest, s: i64) -> Vec<String> {
    let mut refused = Vec::new();
    for group in 1u32..=31 {
        let v = g.put(&group.to_le_bytes());
        let r = g.syscall(
            Sysno::setsockopt,
            &[s as u64, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP, v, 4],
        );
        if r != 0 {
            refused.push(format!("monitor: group {group} err {}", -r));
        }
    }
    refused
}

fn ifreq(g: &mut Guest, name: &str, flags: u16) -> u64 {
    let mut r = [0u8; 40];
    r[..name.len()].copy_from_slice(name.as_bytes());
    r[16..18].copy_from_slice(&flags.to_le_bytes());
    g.put(&r)
}

/// The ioctl steps: `<name>: SIOCGIFFLAGS <r> flags=<f>`, `<name>: SIOCSIFFLAGS down|up <r>`,
/// `x: dummy4 is <i>, dummy5 <i>, d0 <i>`, and the unprivileged `SIOCSIFFLAGS` of `lo`.
fn ioctl_step(g: &mut Guest, inet: i64, title: &str) -> bool {
    let words: Vec<&str> = title.split(' ').collect();
    let name = words[0].trim_end_matches(':');
    if let Some(at) = words.iter().position(|w| *w == "SIOCGIFFLAGS") {
        let r = ifreq(g, name, 0);
        let got = g.syscall(Sysno::ioctl, &[inet as u64, SIOCGIFFLAGS, r]);
        assert_eq!(got.to_string(), words[at + 1], "{title}");
        if let Some(f) = words.get(at + 2) {
            let flags = u16::from_le_bytes(g.bytes(r + 16, 2).try_into().unwrap());
            assert_eq!(format!("flags={flags:#x}"), *f, "{title}");
        }
        return true;
    }
    if let Some(at) = words.iter().position(|w| *w == "SIOCSIFFLAGS") {
        let (name, flags, expect) = match words[at + 1] {
            "down" | "up" => {
                let target = if words[1] == "dummy4" { "dummy4" } else { name };
                let r = ifreq(g, target, 0);
                assert_eq!(g.syscall(Sysno::ioctl, &[inet as u64, SIOCGIFFLAGS, r]), 0);
                let now = u16::from_le_bytes(g.bytes(r + 16, 2).try_into().unwrap());
                let flags = if words[at + 1] == "up" {
                    now | 1
                } else {
                    now & !1
                };
                (target, flags, words[at + 2])
            }
            // The unprivileged process asks `lo` down.
            r => ("lo", 0x8, r),
        };
        let r = ifreq(g, name, flags);
        let got = g.syscall(Sysno::ioctl, &[inet as u64, SIOCSIFFLAGS, r]);
        assert_eq!(got.to_string(), expect, "{title}");
        return true;
    }
    if title.starts_with("x: dummy4 is ") {
        let mut got = Vec::new();
        for n in ["dummy4", "dummy5", "d0"] {
            let r = ifreq(g, n, 0);
            let e = g.syscall(Sysno::ioctl, &[inet as u64, SIOCGIFINDEX, r]);
            got.push(if e == 0 { g.u32_at(r + 16) } else { 0 });
        }
        let said = format!("x: dummy4 is {}, dummy5 {}, d0 {}", got[0], got[1], got[2]);
        assert_eq!(said, title);
        return true;
    }
    false
}

/// The files of `/sys/class/net/<name>` as the transcript's `sys` lines give them, read again
/// here: each value but a dummy link's address and how it got it (udev set it again on the
/// probe's machine), errors by their number. The directory's listing is not compared (Linux
/// lists more).
fn check_sys(g: &mut Guest, lines: &[String]) -> usize {
    let mut name = String::new();
    let mut compared = 0;
    for line in lines {
        if let Some(d) = line.strip_prefix("/sys/class/net/") {
            name = d.split(':').next().unwrap().to_owned();
            continue;
        }
        let dir = format!("/sys/class/net/{name}");
        if let Some(l) = line.strip_prefix("link: ") {
            let p = g.cstr(&dir);
            let buf = g.alloc(256);
            let n = g.syscall(Sysno::readlinkat, &[-100i64 as u64, p, buf, 256]);
            let said = if n >= 0 {
                format!("Ok({:?})", String::from_utf8(g.bytes(buf, n)).unwrap())
            } else {
                format!("Err(Os {{ code: {}", -n)
            };
            assert!(l.starts_with(&said), "{dir}: link {said}, Linux {l}");
            continue;
        }
        let (attr, linux) = match line.split_once('=') {
            Some((a, v)) if !a.contains(':') => (a, v.to_owned()),
            _ => {
                let (a, e) = line.split_once(": ").unwrap();
                (a, format!("error {e}"))
            }
        };
        if name != "lo"
            && (attr == "address" || attr == "addr_assign_type")
            && !linux.starts_with("error")
        {
            continue;
        }
        let path = format!("{dir}/{attr}");
        let fd = g.open(&path, 0);
        let ours = if fd < 0 {
            format!("error {}", -fd)
        } else {
            let v = g.read_vec(fd, 4096);
            g.close(fd);
            format!("{:?}", String::from_utf8(v).unwrap())
        };
        assert_eq!(ours, linux, "{path}");
        compared += 1;
    }
    compared
}

/// Every step of the transcript, played in order on a machine with no interface but `lo`, as the
/// probe's had: each answer the same, each notification Linux sent that this kernel makes sent
/// (and nothing else), each uevent of a link's own the same, each file of `/sys/class/net` the
/// same, each ioctl's result the same.
#[test]
fn rtnetlink_answers_as_linux_did() {
    let out = run(|g| {
        let nl = route_socket(g);
        let mon = route_socket(g);
        assert!(join_all(g, mon).is_empty());
        let uev = g.syscall(Sysno::socket, &[AF_NETLINK, SOCK_DGRAM | SOCK_NONBLOCK, 15]);
        let sa = g.put(&[16, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(g.syscall(Sysno::bind, &[uev as u64, sa, 12]), 0);
        let inet = g.syscall(Sysno::socket, &[AF_INET, SOCK_DGRAM, 0]);
        let rx = g.alloc(65536);
        let mut seq = 1000u32;
        let mut failures = Vec::new();
        // What was compared: answers, notifications, uevents and files.
        let mut compared = [0usize; 4];
        // The last link message Linux sent of each index (its attributes but the address), so a
        // message that says nothing new (link watch's, udev's address) is known.
        let mut last_link: BTreeMap<u32, Vec<(u16, Vec<u8>)>> = BTreeMap::new();
        let link_key = |m: &Msg| {
            let mut a = attrs(&m.body, 16);
            a.retain(|(t, _)| LINK_ATTRS.contains(t));
            (u32::from_le_bytes(m.body[4..8].try_into().unwrap()), a)
        };
        for step in steps() {
            let t = step.title.clone();
            let mut fail = |what: String| failures.push(format!("== {t}: {what}"));
            if let Some((ty, flags, body)) = &step.request {
                seq += 1;
                let mut m = ((16 + body.len()) as u32).to_le_bytes().to_vec();
                m.extend(ty.to_le_bytes());
                m.extend(flags.to_le_bytes());
                m.extend(seq.to_le_bytes());
                m.extend(0u32.to_le_bytes());
                m.extend(body);
                let p = g.put(&m);
                assert_eq!(g.write(nl, p, m.len() as u64), m.len() as i64, "{t}");
            } else if t.starts_with("x: setresuid") {
                let r = g.syscall(Sysno::setresuid, &[65534, 65534, 65534]);
                assert_eq!(format!("x: setresuid {r}"), t);
            } else if t == "x: unpriv monitor port true" {
                let m = route_socket(g);
                assert_eq!(join_all(g, m), step.before, "{t}");
            } else if !ioctl_step(g, inet, &t) {
                // A step that only names what follows.
                assert!(step.answers.is_empty() && step.notices.is_empty(), "{t}");
            }
            // The answers, datagram by datagram.
            let ours = read_all(g, rx, nl, seq);
            let linux: Vec<Vec<Msg>> = step
                .answers
                .iter()
                .map(|d| {
                    d.iter()
                        .filter(|m| !unmade(m))
                        .map(without_link_local_source)
                        .collect::<Vec<_>>()
                })
                .filter(|d| !d.is_empty())
                .collect();
            if ours.len() != linux.len() {
                fail(format!("{} datagrams, Linux {}", ours.len(), linux.len()));
            }
            for (o, l) in ours.iter().zip(&linux) {
                if o.len() != l.len() {
                    fail(format!("{} messages, Linux {}", o.len(), l.len()));
                }
                for (a, b) in o.iter().zip(l) {
                    compared[0] += 1;
                    if let Err(e) = same(a, b) {
                        fail(e);
                    }
                }
            }
            // The notifications: ours, in order, among Linux's; what of Linux's is passed over
            // is of a kind this kernel does not make or says nothing new of a link.
            let ours: Vec<Msg> = read_all(g, rx, mon, seq).into_iter().flatten().collect();
            let mut next = ours.iter().peekable();
            for l in step.notices.iter().flatten() {
                if let Some(o) = next.peek()
                    && same(o, l).is_ok()
                {
                    next.next();
                    compared[1] += 1;
                    if l.ty == 16 {
                        let (i, a) = link_key(l);
                        last_link.insert(i, a);
                    }
                    continue;
                }
                let stale = l.ty == 16 && l.body[0] == 0 && {
                    let (i, a) = link_key(l);
                    last_link.get(&i) == Some(&a) && l.body[12..16] == [0; 4]
                };
                if !(unmade(l) || stale) {
                    fail(format!(
                        "Linux's notification {} {:#x} {} not sent{}",
                        l.ty,
                        l.flags,
                        to_hex(&l.body),
                        next.peek()
                            .map(|o| format!("; ours next {} {}", o.ty, to_hex(&o.body)))
                            .unwrap_or_default()
                    ));
                }
                if l.ty == 16 && l.body[0] == 0 {
                    let (i, a) = link_key(l);
                    last_link.insert(i, a);
                }
            }
            for o in next {
                fail(format!(
                    "notification {} {} not Linux's",
                    o.ty,
                    to_hex(&o.body)
                ));
            }
            // The links' own uevents, their sequence numbers aside.
            let buf = rx;
            let mut ours = Vec::new();
            loop {
                let n = g.read(uev, buf, 8192);
                if n < 0 {
                    break;
                }
                let s: String = g
                    .bytes(buf, n)
                    .iter()
                    .map(|&b| if b == 0 { '|' } else { b as char })
                    .collect();
                ours.push(s);
            }
            let unseq = |s: &str| -> String {
                s.split('|')
                    .filter(|v| !v.starts_with("SEQNUM="))
                    .collect::<Vec<_>>()
                    .join("|")
            };
            let linux: Vec<String> = step
                .uevents
                .iter()
                .filter(|u| u.contains("|SUBSYSTEM=net|"))
                .map(|u| unseq(u))
                .collect();
            let ours: Vec<String> = ours.iter().map(|u| unseq(u)).collect();
            compared[2] += ours.len();
            if ours != linux {
                fail(format!("uevents {ours:?}, Linux {linux:?}"));
            }
            compared[3] += check_sys(g, &step.sys);
        }
        // Every one of them: a change that made the comparison pass over some would show here.
        assert_eq!(
            compared,
            [608, 133, 16, 120],
            "answers, notifications, uevents, files"
        );
        assert!(
            failures.is_empty(),
            "{} differences:\n{}",
            failures.len(),
            failures.join("\n")
        );
    });
    assert_eq!(out.status.shell_code(), 0);
}
