//! Capabilities as Linux keeps them (capabilities(7), capget(2), prctl(2)): each thread's
//! permitted, effective, inheritable, bounding and ambient sets and its securebits; `capget` and
//! `capset`; the `prctl` options that read and change them, and `no_new_privs`; what a change of
//! user id and an `execve` do to them; and the calls that ask for a capability rather than for
//! an effective user id of 0.

mod support;

use support::*;
use wasmshim_linux_abi::consts::open::O_RDONLY;

const V1: u32 = 0x1998_0330;
const V3: u32 = 0x2008_0522;
/// Every capability up to `CAP_LAST_CAP` (40).
const FULL: u64 = (1 << 41) - 1;

const PR_GET_KEEPCAPS: u64 = 7;
const PR_SET_KEEPCAPS: u64 = 8;
const PR_CAPBSET_READ: u64 = 23;
const PR_CAPBSET_DROP: u64 = 24;
const PR_GET_SECUREBITS: u64 = 27;
const PR_SET_SECUREBITS: u64 = 28;
const PR_SET_NO_NEW_PRIVS: u64 = 38;
const PR_GET_NO_NEW_PRIVS: u64 = 39;
const PR_CAP_AMBIENT: u64 = 47;
const AMBIENT_IS_SET: u64 = 1;
const AMBIENT_RAISE: u64 = 2;
const AMBIENT_LOWER: u64 = 3;
const AMBIENT_CLEAR_ALL: u64 = 4;

const SECBIT_NO_SETUID_FIXUP: u64 = 1 << 2;
const SECBIT_KEEP_CAPS: u64 = 1 << 4;
const SECBIT_KEEP_CAPS_LOCKED: u64 = 1 << 5;
const SECBIT_NO_CAP_AMBIENT_RAISE: u64 = 1 << 6;

const CAP_CHOWN: u32 = 0;
const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
const CAP_SETPCAP: u32 = 8;
const CAP_SYS_ADMIN: u32 = 21;
const CAP_SYS_BOOT: u32 = 22;
const CAP_SYS_RESOURCE: u32 = 24;
const CAP_MKNOD: u32 = 27;
const CAP_SETFCAP: u32 = 31;

const AT_UID: u64 = 11;
const AT_EUID: u64 = 12;
const AT_SECURE: u64 = 23;

const ENODATA: i64 = Errno::ENODATA.0 as i64;

fn bit(cap: u32) -> u64 {
    1 << cap
}

fn prctl(g: &mut Guest, option: u64, args: &[u64]) -> i64 {
    let mut a = [option, 0, 0, 0, 0];
    a[1..=args.len()].copy_from_slice(args);
    g.syscall(Sysno::prctl, &a)
}

/// `capget` of `pid` (0: the caller), version 3: the result and (effective, permitted,
/// inheritable).
fn capget(g: &mut Guest, pid: i64) -> (i64, [u64; 3]) {
    let hdr = header(g, V3, pid);
    let data = g.alloc(24);
    let r = g.syscall(Sysno::capget, &[hdr, data]);
    let w: Vec<u64> = (0..6).map(|i| u64::from(g.u32_at(data + 4 * i))).collect();
    (r, [w[0] | w[3] << 32, w[1] | w[4] << 32, w[2] | w[5] << 32])
}

fn caps(g: &mut Guest) -> [u64; 3] {
    let (r, c) = capget(g, 0);
    assert_eq!(r, 0);
    c
}

fn header(g: &mut Guest, version: u32, pid: i64) -> u64 {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&version.to_le_bytes());
    h[4..].copy_from_slice(&(pid as i32).to_le_bytes());
    g.put(&h)
}

/// `capset` of the caller, version 3.
fn capset(g: &mut Guest, effective: u64, permitted: u64, inheritable: u64) -> i64 {
    let hdr = header(g, V3, 0);
    let mut d = Vec::new();
    for word in [0, 32] {
        for set in [effective, permitted, inheritable] {
            d.extend_from_slice(&((set >> word) as u32).to_le_bytes());
        }
    }
    let data = g.put(&d);
    g.syscall(Sysno::capset, &[hdr, data])
}

/// Takes `cap` out of the effective set only.
fn lower(g: &mut Guest, cap: u32) {
    let [e, p, i] = caps(g);
    assert_eq!(capset(g, e & !bit(cap), p, i), 0);
}

fn read_file(g: &mut Guest, path: &str) -> String {
    let fd = g.open(path, O_RDONLY);
    assert!(fd >= 0, "{path}: {fd}");
    let mut out = Vec::new();
    loop {
        let chunk = g.read_vec(fd, 4096);
        if chunk.is_empty() {
            break;
        }
        out.extend(chunk);
    }
    g.close(fd);
    String::from_utf8(out).unwrap()
}

/// The value of `field` in a `/proc/.../status`.
fn field(status: &str, name: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix(&format!("{name}:\t")))
        .unwrap_or_else(|| panic!("no {name} in {status}"))
        .to_owned()
}

/// An entry of `/proc/self/auxv`.
fn auxv(g: &mut Guest, key: u64) -> u64 {
    let fd = g.open("/proc/self/auxv", O_RDONLY);
    let raw = g.read_vec(fd, 4096);
    g.close(fd);
    raw.as_chunks::<16>()
        .0
        .iter()
        .find(|e| u64::from_le_bytes(e[..8].try_into().unwrap()) == key)
        .map(|e| u64::from_le_bytes(e[8..].try_into().unwrap()))
        .unwrap_or_else(|| panic!("no auxv entry {key}"))
}

fn resuid(g: &mut Guest) -> [u32; 3] {
    let p = g.alloc(12);
    assert_eq!(g.syscall(Sysno::getresuid, &[p, p + 4, p + 8]), 0);
    [g.u32_at(p), g.u32_at(p + 4), g.u32_at(p + 8)]
}

/// Runs `body` in a child and checks that it exited with 0.
fn in_child(g: &mut Guest, body: impl FnOnce(&mut Guest) + Send + 'static) {
    let child = g.fork(body);
    assert_eq!(g.wait4(child, 0), (child, 0), "the child failed");
}

fn setxattr(g: &mut Guest, path: &str, name: &str, value: &[u8]) -> i64 {
    let p = g.cstr(path);
    let n = g.cstr(name);
    let v = g.put(value);
    g.syscall(Sysno::setxattr, &[p, n, v, value.len() as u64, 0])
}

/// A `security.capability` value of revision 2: the flags word, then permitted and
/// inheritable of the low and of the high word.
fn vfs_caps(effective: bool, permitted: u64, inheritable: u64) -> Vec<u8> {
    let mut v = (0x0200_0000u32 | u32::from(effective))
        .to_le_bytes()
        .to_vec();
    for word in [0, 32] {
        v.extend_from_slice(&((permitted >> word) as u32).to_le_bytes());
        v.extend_from_slice(&((inheritable >> word) as u32).to_le_bytes());
    }
    v
}

#[test]
fn root_starts_with_every_capability() {
    run(|g| {
        assert_eq!(caps(g), [FULL, FULL, 0]);
        let s = read_file(g, "/proc/self/status");
        assert_eq!(field(&s, "CapInh"), "0000000000000000");
        assert_eq!(field(&s, "CapPrm"), "000001ffffffffff");
        assert_eq!(field(&s, "CapEff"), "000001ffffffffff");
        assert_eq!(field(&s, "CapBnd"), "000001ffffffffff");
        assert_eq!(field(&s, "CapAmb"), "0000000000000000");
        assert_eq!(field(&s, "NoNewPrivs"), "0");
    });
}

/// capset(2): the permitted set only shrinks, the effective set stays within it, and the
/// inheritable set within the inheritable and bounding sets (or the permitted set too, with
/// `CAP_SETPCAP`). A capability out of the effective set is refused even to user id 0.
#[test]
fn capset_only_lowers_and_a_lowered_capability_is_refused() {
    run(|g| {
        let no_boot = FULL & !bit(CAP_SYS_BOOT);
        assert_eq!(
            capset(g, FULL, no_boot, 0),
            -EPERM,
            "effective beyond permitted"
        );
        assert_eq!(capset(g, no_boot, FULL, 0), 0);
        assert_eq!(caps(g), [no_boot, FULL, 0]);
        assert_eq!(g.syscall(Sysno::geteuid, &[]), 0);
        assert_eq!(
            g.syscall(Sysno::reboot, &[0xfee1_dead, 0x2812_1969, 0x4321_fedc, 0]),
            -EPERM,
            "CAP_SYS_BOOT is not effective"
        );
        assert_eq!(capset(g, no_boot, no_boot, 0), 0);
        assert_eq!(
            capset(g, no_boot, FULL, 0),
            -EPERM,
            "the permitted set never grows"
        );
        // The inheritable set: within the old inheritable and bounding sets; without
        // CAP_SETPCAP within the old inheritable and permitted sets too.
        let boot = bit(CAP_SYS_BOOT);
        assert_eq!(prctl(g, PR_CAPBSET_DROP, &[u64::from(CAP_CHOWN)]), 0);
        assert_eq!(
            capset(g, no_boot, no_boot, bit(CAP_CHOWN)),
            -EPERM,
            "not bounded"
        );
        assert_eq!(capset(g, no_boot, no_boot, boot), 0, "beyond permitted");
        assert_eq!(caps(g), [no_boot, no_boot, boot]);
        assert_eq!(capset(g, no_boot, no_boot, 0), 0);
        // CAP_SETPCAP is asked of the sets before the call: lower it first.
        let e = no_boot & !bit(CAP_SETPCAP);
        assert_eq!(capset(g, e, no_boot, 0), 0);
        assert_eq!(
            capset(g, e, no_boot, boot),
            -EPERM,
            "beyond permitted, no CAP_SETPCAP"
        );
        assert_eq!(capset(g, e, no_boot, bit(CAP_SYS_ADMIN)), 0);
        assert_eq!(caps(g), [e, no_boot, bit(CAP_SYS_ADMIN)]);
        assert_eq!(capset(g, e, no_boot, 0), 0);
        assert_eq!(caps(g), [e, no_boot, 0]);
        // Bits past CAP_LAST_CAP are no capability: they are dropped.
        assert_eq!(capset(g, e | (1 << 50), no_boot, 0), 0);
        assert_eq!(caps(g), [e, no_boot, 0]);
    });
}

#[test]
fn capget_and_capset_check_their_header() {
    run(|g| {
        // An unknown version: the kernel's is written back, EINVAL (0 with no data).
        let hdr = header(g, 0x1234, 0);
        let data = g.alloc(24);
        assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), -EINVAL);
        assert_eq!(g.u32_at(hdr), V3);
        let hdr = header(g, 0x1234, 0);
        assert_eq!(g.syscall(Sysno::capget, &[hdr, 0]), 0);
        assert_eq!(g.u32_at(hdr), V3);
        assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), 0, "now version 3");
        let hdr = header(g, 0x1234, 0);
        assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), -EINVAL);
        // Another thread's sets are read by its id; nobody's is ESRCH, a negative id EINVAL.
        assert_eq!(capget(g, 99_999).0, -ESRCH);
        assert_eq!(capget(g, -1).0, -EINVAL);
        let me = g.syscall(Sysno::getpid, &[]);
        assert_eq!(capget(g, me), (0, [FULL, FULL, 0]));
        // capset changes only the caller.
        let hdr = header(g, V3, 2);
        let data = g.put(&[0; 24]);
        assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), -EPERM);
        // Version 1 has one word per set: capget writes three words, capset sets the low word
        // and empties the high one.
        let hdr = header(g, V1, 0);
        let data = g.put(&[0xaa; 24]);
        assert_eq!(g.syscall(Sysno::capget, &[hdr, data]), 0);
        assert_eq!(
            g.bytes(data, 16usize),
            [[0xff; 4].as_slice(), &[0xff; 4], &[0; 4], &[0xaa; 4]].concat()
        );
        let data = g.put(&[[0xff; 4], [0xff; 4], [0; 4]].concat());
        assert_eq!(g.syscall(Sysno::capset, &[hdr, data]), 0);
        assert_eq!(caps(g), [0xffff_ffff, 0xffff_ffff, 0]);
    });
}

/// The bounding set: read and dropped one capability at a time, as a program does to find the
/// last capability; `CAP_SETPCAP` needed to drop one; an `exec` by root gets what is left.
#[test]
fn the_bounding_set_is_dropped_one_by_one() {
    run(|g| {
        for n in 0..=40 {
            assert_eq!(prctl(g, PR_CAPBSET_READ, &[n]), 1, "{n}");
            assert_eq!(prctl(g, PR_CAPBSET_DROP, &[n]), 0, "{n}");
            assert_eq!(prctl(g, PR_CAPBSET_READ, &[n]), 0, "{n}");
        }
        assert_eq!(prctl(g, PR_CAPBSET_READ, &[41]), -EINVAL);
        assert_eq!(prctl(g, PR_CAPBSET_DROP, &[41]), -EINVAL);
        for n in [32, 48, 40, 44, 42, 41] {
            let want = if n <= 40 { 0 } else { -EINVAL };
            assert_eq!(prctl(g, PR_CAPBSET_READ, &[n]), want, "{n}");
        }
        assert_eq!(caps(g), [FULL, FULL, 0], "the other sets are left");
        let s = read_file(g, "/proc/self/status");
        assert_eq!(field(&s, "CapBnd"), "0000000000000000");
        in_child(g, |g| {
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(
                    caps(g),
                    [0, 0, 0],
                    "root's exec: what the bounding set holds"
                );
                g.exit(0);
            });
        });
    });
    run(|g| {
        lower(g, CAP_SETPCAP);
        assert_eq!(prctl(g, PR_CAPBSET_DROP, &[3]), -EPERM);
        assert_eq!(prctl(g, PR_CAPBSET_READ, &[3]), 1);
    });
}

/// Leaving user id 0 for good clears the permitted and effective sets, unless the thread keeps
/// them (`PR_SET_KEEPCAPS`): then only the effective set goes. An effective id of 0 and back
/// moves the effective set alone.
#[test]
fn changes_of_user_id_move_the_sets() {
    run(|g| {
        assert_eq!(prctl(g, PR_GET_KEEPCAPS, &[]), 0);
        assert_eq!(prctl(g, PR_SET_KEEPCAPS, &[2]), -EINVAL);
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(caps(g), [0, 0, 0]);
            assert_eq!(g.syscall(Sysno::setresuid, &[0, 0, 0]), -EPERM);
        });
        in_child(g, |g| {
            assert_eq!(prctl(g, PR_SET_KEEPCAPS, &[1]), 0);
            assert_eq!(prctl(g, PR_GET_KEEPCAPS, &[]), 1);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(caps(g), [0, FULL, 0]);
            assert_eq!(
                g.syscall(Sysno::setresuid, &[0, 0, 0]),
                -EPERM,
                "not effective"
            );
            assert_eq!(capset(g, bit(CAP_SETUID), FULL, 0), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[0, 0, 0]), 0);
            assert_eq!(
                caps(g),
                [FULL, FULL, 0],
                "back to 0: effective is permitted"
            );
        });
        in_child(g, |g| {
            let keep = u64::MAX;
            assert_eq!(g.syscall(Sysno::setresuid, &[keep, 1000, keep]), 0);
            assert_eq!(caps(g), [0, FULL, 0], "the saved id is still 0");
            assert_eq!(g.syscall(Sysno::setresuid, &[keep, 0, keep]), 0);
            assert_eq!(caps(g), [FULL, FULL, 0]);
        });
        in_child(g, |g| {
            // SECBIT_NO_SETUID_FIXUP: nothing moves.
            assert_eq!(prctl(g, PR_SET_SECUREBITS, &[SECBIT_NO_SETUID_FIXUP]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(caps(g), [FULL, FULL, 0]);
        });
    });
}

/// The file system's capabilities follow the file system user id.
#[test]
fn setfsuid_moves_the_file_system_capabilities() {
    run(|g| {
        let fs = [0u32, 1, 2, 3, 4, 9, 27, 32]
            .iter()
            .fold(0, |m, &c| m | bit(c));
        assert_eq!(g.syscall(Sysno::setfsuid, &[1000]), 0, "the old id");
        assert_eq!(caps(g), [FULL & !fs, FULL, 0]);
        assert_eq!(g.syscall(Sysno::setfsuid, &[0]), 1000);
        assert_eq!(caps(g), [FULL, FULL, 0]);
    });
}

/// The specialisation of a system service as it is done: keep the capabilities, take every
/// one, drop the bounding set, become another user, keep a few.
#[test]
fn a_service_keeps_a_few_capabilities_as_another_user() {
    run(|g| {
        assert_eq!(prctl(g, PR_SET_KEEPCAPS, &[1]), 0);
        // The inheritable set first: once the bounding set is empty it can only shrink.
        let kept = 0x1a_0688_7c20;
        assert_eq!(capset(g, FULL, FULL, kept), 0);
        let mut n = 0;
        while prctl(g, PR_CAPBSET_READ, &[n]) >= 0 {
            assert_eq!(prctl(g, PR_CAPBSET_DROP, &[n]), 0);
            n += 1;
        }
        assert_eq!(n, 41);
        let groups = g.put(&1000u32.to_le_bytes());
        assert_eq!(g.syscall(Sysno::setgroups, &[1, groups]), 0);
        assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
        assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
        assert_eq!(
            capset(g, kept, kept, FULL),
            -EPERM,
            "the bounding set is empty"
        );
        assert_eq!(capset(g, kept, kept, kept), 0);
        assert_eq!(caps(g), [kept, kept, kept]);
        assert_eq!(g.syscall(Sysno::setresuid, &[0, 0, 0]), -EPERM);
        let s = read_file(g, "/proc/self/status");
        assert_eq!(field(&s, "CapInh"), "0000001a06887c20");
        assert_eq!(field(&s, "CapPrm"), "0000001a06887c20");
        assert_eq!(field(&s, "CapEff"), "0000001a06887c20");
        assert_eq!(field(&s, "CapBnd"), "0000000000000000");
    });
}

/// The ambient set: raised only from what is both permitted and inheritable, lost with either,
/// and what a program run by another user than root starts with.
#[test]
fn the_ambient_set() {
    run(|g| {
        let a = u64::from(CAP_SYS_ADMIN);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, a]), -EPERM);
        assert_eq!(capset(g, FULL, FULL, bit(CAP_SYS_ADMIN)), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, a]), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_IS_SET, a]), 1);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_IS_SET, a + 1]), 0);
        let s = read_file(g, "/proc/self/status");
        assert_eq!(field(&s, "CapAmb"), "0000000000200000");
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_LOWER, a]), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_IS_SET, a]), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, a]), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_CLEAR_ALL, 0]), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_IS_SET, a]), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, 41]), -EINVAL);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, a, 1]), -EINVAL);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_CLEAR_ALL, 1]), -EINVAL);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[9, a]), -EINVAL);
        // Lost with the inheritable bit.
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, a]), 0);
        assert_eq!(capset(g, FULL, FULL, 0), 0);
        assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_IS_SET, a]), 0);
        // Refused while SECBIT_NO_CAP_AMBIENT_RAISE is set.
        in_child(g, move |g| {
            assert_eq!(capset(g, FULL, FULL, bit(CAP_SYS_ADMIN)), 0);
            assert_eq!(
                prctl(g, PR_SET_SECUREBITS, &[SECBIT_NO_CAP_AMBIENT_RAISE]),
                0
            );
            assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, a]), -EPERM);
        });
        // A user other than root runs a program with its ambient set, and no more.
        for raise in [true, false] {
            in_child(g, move |g| {
                assert_eq!(prctl(g, PR_SET_KEEPCAPS, &[1]), 0);
                assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
                assert_eq!(capset(g, 0, FULL, bit(CAP_SYS_ADMIN)), 0);
                if raise {
                    assert_eq!(prctl(g, PR_CAP_AMBIENT, &[AMBIENT_RAISE, a]), 0);
                }
                g.execve(PROGRAM, &[PROGRAM], move |g| {
                    let amb = if raise { bit(CAP_SYS_ADMIN) } else { 0 };
                    assert_eq!(caps(g), [amb, amb, bit(CAP_SYS_ADMIN)]);
                    assert_eq!(prctl(g, PR_GET_KEEPCAPS, &[]), 0, "cleared by exec");
                    assert_eq!(auxv(g, AT_SECURE), 0);
                    g.exit(0);
                });
            });
        }
    });
}

#[test]
fn securebits_and_their_locks() {
    run(|g| {
        assert_eq!(prctl(g, PR_GET_SECUREBITS, &[]), 0);
        assert_eq!(prctl(g, PR_SET_SECUREBITS, &[SECBIT_KEEP_CAPS]), 0);
        assert_eq!(prctl(g, PR_GET_KEEPCAPS, &[]), 1);
        assert_eq!(prctl(g, PR_SET_KEEPCAPS, &[0]), 0);
        assert_eq!(prctl(g, PR_GET_SECUREBITS, &[]), 0);
        assert_eq!(
            prctl(g, PR_SET_SECUREBITS, &[1 << 8]),
            -EPERM,
            "no such bit"
        );
        in_child(g, |g| {
            lower(g, CAP_SETPCAP);
            assert_eq!(prctl(g, PR_SET_SECUREBITS, &[SECBIT_KEEP_CAPS]), -EPERM);
        });
        let locked = SECBIT_KEEP_CAPS | SECBIT_KEEP_CAPS_LOCKED;
        assert_eq!(prctl(g, PR_SET_SECUREBITS, &[locked]), 0);
        assert_eq!(prctl(g, PR_GET_SECUREBITS, &[]), locked as i64);
        assert_eq!(prctl(g, PR_SET_KEEPCAPS, &[0]), -EPERM);
        assert_eq!(
            prctl(g, PR_SET_SECUREBITS, &[SECBIT_KEEP_CAPS]),
            -EPERM,
            "unlocking"
        );
        assert_eq!(
            prctl(g, PR_SET_SECUREBITS, &[SECBIT_KEEP_CAPS_LOCKED]),
            -EPERM
        );
        // Kept by fork.
        in_child(g, move |g| {
            assert_eq!(prctl(g, PR_GET_SECUREBITS, &[]), locked as i64);
        });
    });
}

#[test]
fn no_new_privs_is_set_once_and_kept() {
    run(|g| {
        assert_eq!(prctl(g, PR_GET_NO_NEW_PRIVS, &[]), 0);
        assert_eq!(prctl(g, PR_GET_NO_NEW_PRIVS, &[1]), -EINVAL);
        assert_eq!(prctl(g, PR_SET_NO_NEW_PRIVS, &[0]), -EINVAL);
        assert_eq!(prctl(g, PR_SET_NO_NEW_PRIVS, &[1, 1]), -EINVAL);
        assert_eq!(prctl(g, PR_SET_NO_NEW_PRIVS, &[1]), 0);
        assert_eq!(prctl(g, PR_GET_NO_NEW_PRIVS, &[]), 1);
        let s = read_file(g, "/proc/self/status");
        assert_eq!(field(&s, "NoNewPrivs"), "1");
        in_child(g, |g| {
            assert_eq!(prctl(g, PR_GET_NO_NEW_PRIVS, &[]), 1);
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(prctl(g, PR_GET_NO_NEW_PRIVS, &[]), 1);
                g.exit(0);
            });
        });
    });
}

/// Each thread has its own sets; another thread's are read by its id.
#[test]
fn capabilities_belong_to_a_thread() {
    run(|g| {
        let tid = g.spawn_thread(move |g| {
            lower(g, CAP_SYS_BOOT);
            // Stays while the first thread looks.
            g.nanosleep(10_000_000_000);
        });
        g.nanosleep(1_000_000);
        assert_eq!(caps(g), [FULL, FULL, 0]);
        assert_eq!(capget(g, tid), (0, [FULL & !bit(CAP_SYS_BOOT), FULL, 0]));
        let s = read_file(g, &format!("/proc/self/task/{tid}/status"));
        assert_eq!(field(&s, "CapEff"), "000001ffffbfffff");
        let s = read_file(g, "/proc/self/status");
        assert_eq!(field(&s, "CapEff"), "000001ffffffffff");
        // fork copies the caller's sets.
        lower(g, CAP_CHOWN);
        in_child(g, |g| {
            assert_eq!(caps(g), [FULL & !bit(CAP_CHOWN), FULL, 0]);
        });
    });
}

/// The calls that asked for an effective user id of 0 ask for their capability: user id 0
/// without it is refused.
#[test]
fn calls_ask_for_their_capability() {
    run(|g| {
        in_child(g, |g| {
            lower(g, CAP_SETUID);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), -EPERM);
            assert_eq!(g.syscall(Sysno::setuid, &[1000]), -EPERM);
            assert_eq!(
                g.syscall(Sysno::setfsuid, &[1000]),
                0,
                "the old id, unchanged"
            );
            assert_eq!(g.syscall(Sysno::setfsuid, &[0]), 0);
        });
        in_child(g, |g| {
            lower(g, CAP_SETGID);
            let groups = g.put(&5u32.to_le_bytes());
            assert_eq!(g.syscall(Sysno::setgroups, &[1, groups]), -EPERM);
            assert_eq!(g.syscall(Sysno::setresgid, &[5, 5, 5]), -EPERM);
        });
        assert_eq!(setxattr(g, "/etc/hostname", "trusted.t", b"v"), 0);
        in_child(g, |g| {
            lower(g, CAP_SYS_ADMIN);
            assert_eq!(setxattr(g, "/etc/hostname", "trusted.u", b"v"), -EPERM);
            let (p, n) = (g.cstr("/etc/hostname"), g.cstr("trusted.t"));
            let buf = g.alloc(16);
            assert_eq!(g.syscall(Sysno::getxattr, &[p, n, buf, 16]), -ENODATA);
            assert_eq!(g.syscall(Sysno::listxattr, &[p, buf, 16]), 0);
            // mount and umount2 ask for CAP_SYS_ADMIN, after the target is looked up.
            let (s, t, ty) = (g.cstr("x"), g.cstr("/tmp"), g.cstr("tmpfs"));
            assert_eq!(g.syscall(Sysno::mount, &[s, t, ty, 0, 0]), -EPERM);
            let missing = g.cstr("/no/such");
            assert_eq!(g.syscall(Sysno::mount, &[s, missing, ty, 0, 0]), -ENOENT);
            let proc_ = g.cstr("/proc");
            assert_eq!(g.syscall(Sysno::umount2, &[proc_, 0]), -EPERM);
        });
        // Another user that kept CAP_SYS_ADMIN mounts and unmounts.
        in_child(g, |g| {
            assert_eq!(prctl(g, PR_SET_KEEPCAPS, &[1]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            let [_, p, _] = caps(g);
            assert_eq!(capset(g, bit(CAP_SYS_ADMIN), p, 0), 0);
            let (s, t, ty) = (g.cstr("x"), g.cstr("/tmp"), g.cstr("tmpfs"));
            assert_eq!(g.syscall(Sysno::mount, &[s, t, ty, 0, 0]), 0);
            assert_eq!(g.syscall(Sysno::umount2, &[t, 0]), 0);
        });
        in_child(g, |g| {
            lower(g, CAP_SETFCAP);
            let v = vfs_caps(true, 1, 0);
            assert_eq!(
                setxattr(g, "/etc/hostname", "security.capability", &v),
                -EPERM
            );
        });
        in_child(g, |g| {
            lower(g, CAP_SYS_RESOURCE);
            let fds = g.alloc(8);
            assert_eq!(g.syscall(Sysno::pipe2, &[fds, 0]), 0);
            let fd = u64::from(g.u32_at(fds));
            // F_SETPIPE_SZ: up to /proc/sys/fs/pipe-max-size (1 MiB) without it.
            assert_eq!(g.syscall(Sysno::fcntl, &[fd, 1031, 1 << 20]), 1 << 20);
            assert_eq!(g.syscall(Sysno::fcntl, &[fd, 1031, 2 << 20]), -EPERM);
        });
        in_child(g, |g| {
            lower(g, CAP_SYS_BOOT);
            assert_eq!(
                g.syscall(Sysno::reboot, &[0xfee1_dead, 0x2812_1969, 0x4321_fedc, 0]),
                -EPERM
            );
        });
    });
}

/// A set-user-ID program: its owner's id becomes the effective id, and with it root's sets;
/// `AT_SECURE` says so. With `no_new_privs` the bit is ignored.
#[test]
fn a_set_user_id_root_program() {
    run(|g| {
        let p = g.cstr(PROGRAM);
        assert_eq!(
            g.syscall(Sysno::fchmodat, &[AT_FDCWD as u64, p, 0o4755, 0]),
            0
        );
        for nnp in [false, true] {
            in_child(g, move |g| {
                assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
                if nnp {
                    assert_eq!(prctl(g, PR_SET_NO_NEW_PRIVS, &[1]), 0);
                }
                g.execve(PROGRAM, &[PROGRAM], move |g| {
                    if nnp {
                        assert_eq!(resuid(g), [1000, 1000, 1000]);
                        assert_eq!(caps(g), [0, 0, 0]);
                        assert_eq!(auxv(g, AT_SECURE), 0);
                    } else {
                        assert_eq!(resuid(g), [1000, 0, 0]);
                        assert_eq!(caps(g), [FULL, FULL, 0]);
                        assert_eq!(auxv(g, AT_SECURE), 1);
                        assert_eq!((auxv(g, AT_UID), auxv(g, AT_EUID)), (1000, 0));
                    }
                    g.exit(0);
                });
            });
        }
    });
}

/// File capabilities (`security.capability`): a program's permitted set comes from its file's,
/// within the bounding set; under `no_new_privs` it gains nothing; a malformed attribute fails
/// the `exec`, as does an effective file whose capabilities the bounding set lacks.
#[test]
fn file_capabilities_at_exec() {
    run(|g| {
        let boot = bit(CAP_SYS_BOOT);
        assert_eq!(
            setxattr(g, PROGRAM, "security.capability", &vfs_caps(true, boot, 0)),
            0
        );
        for nnp in [false, true] {
            in_child(g, move |g| {
                assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
                if nnp {
                    assert_eq!(prctl(g, PR_SET_NO_NEW_PRIVS, &[1]), 0);
                }
                g.execve(PROGRAM, &[PROGRAM], move |g| {
                    let want = if nnp { 0 } else { boot };
                    assert_eq!(caps(g), [want, want, 0]);
                    // The file's effective bit makes it secure, gained or not.
                    assert_eq!(auxv(g, AT_SECURE), 1);
                    g.exit(0);
                });
            });
        }
        // Root gets every capability in its bounding set, whatever the file says.
        in_child(g, |g| {
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(caps(g), [FULL, FULL, 0]);
                g.exit(0);
            });
        });
        // The file's permitted set must be had when its effective bit is set.
        in_child(g, |g| {
            assert_eq!(prctl(g, PR_CAPBSET_DROP, &[u64::from(CAP_SYS_BOOT)]), 0);
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            assert_eq!(g.execve(PROGRAM, &[PROGRAM], |_| unreachable!()), -EPERM);
        });
        // A revision 3 attribute for another user namespace's root is no capability here.
        let mut v3 = vfs_caps(true, boot, 0);
        v3[3] = 3;
        v3.extend_from_slice(&1000u32.to_le_bytes());
        assert_eq!(setxattr(g, PROGRAM, "security.capability", &v3), 0);
        in_child(g, |g| {
            assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
            g.execve(PROGRAM, &[PROGRAM], |g| {
                assert_eq!(caps(g), [0, 0, 0]);
                g.exit(0);
            });
        });
        // One for this namespace's root (root id 0) is stored as revision 2.
        let mut v30 = vfs_caps(true, boot, 0);
        v30[3] = 3;
        v30.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(setxattr(g, PROGRAM, "security.capability", &v30), 0);
        let (p, n) = (g.cstr(PROGRAM), g.cstr("security.capability"));
        let out = g.alloc(64);
        assert_eq!(g.syscall(Sysno::getxattr, &[p, n, out, 64]), 20);
        assert_eq!(g.bytes(out, 20), vfs_caps(true, boot, 0));
        // A malformed one is refused, and so is revision 1, which is read but not written.
        assert_eq!(
            setxattr(g, PROGRAM, "security.capability", &[1, 2, 3]),
            -EINVAL
        );
        let v1 = [&0x0100_0001u32.to_le_bytes()[..], &[0; 8]].concat();
        assert_eq!(setxattr(g, PROGRAM, "security.capability", &v1), -EINVAL);
    });
}

/// A write or a truncate takes a file's privileges away, as Linux's `file_remove_privs` does:
/// its `security.capability` always, its set-user-ID bit and its set-group-ID bit (with group
/// execute) unless the writer has `CAP_FSETID`.
#[test]
fn a_write_takes_privileges_away() {
    const CAP_FSETID: u32 = 4;
    const O_WRONLY: u64 = 1;
    const O_CREAT: u64 = 0o100;
    const O_TRUNC: u64 = 0o1000;
    run(|g| {
        let path = "/tmp/priv";
        let make = |g: &mut Guest, mode: u64| {
            let fd = g.openat(-100, path, O_WRONLY | O_CREAT, 0o755);
            assert!(fd >= 0);
            g.close(fd);
            let p = g.cstr(path);
            assert_eq!(g.syscall(Sysno::fchmodat, &[-100i64 as u64, p, mode]), 0);
            assert_eq!(
                setxattr(g, path, "security.capability", &vfs_caps(true, 1, 0)),
                0
            );
        };
        let has_caps = |g: &mut Guest| {
            let (p, n) = (g.cstr(path), g.cstr("security.capability"));
            g.syscall(Sysno::getxattr, &[p, n, 0, 0]) == 20
        };
        let mode = |g: &mut Guest| g.stat(path).1.mode & 0o7777;
        // Root, with CAP_FSETID: the attribute goes, the bits stay.
        make(g, 0o6755);
        let fd = g.open(path, O_WRONLY);
        assert_eq!(g.write_all(fd, b"x"), 1);
        assert!(!has_caps(g));
        assert_eq!(mode(g), 0o6755);
        // An empty write takes nothing.
        make(g, 0o6755);
        assert_eq!(g.write(fd, 0, 0), 0);
        assert!(has_caps(g));
        g.close(fd);
        in_child(g, move |g| {
            lower(g, CAP_FSETID);
            make(g, 0o6755);
            let fd = g.open(path, O_WRONLY);
            assert_eq!(g.write_all(fd, b"x"), 1);
            assert!(!has_caps(g));
            assert_eq!(mode(g), 0o755, "both bits");
            // Set-group-ID without group execute is mandatory locking's mark, and stays.
            make(g, 0o6745);
            assert_eq!(g.syscall(Sysno::ftruncate, &[fd as u64, 0]), 0);
            assert_eq!(mode(g), 0o2745);
            assert!(!has_caps(g));
            g.close(fd);
            make(g, 0o4755);
            let p = g.cstr(path);
            assert_eq!(g.syscall(Sysno::truncate, &[p, 1]), 0);
            assert_eq!(mode(g), 0o755);
            make(g, 0o4755);
            let fd = g.open(path, O_WRONLY | O_TRUNC);
            assert_eq!(mode(g), 0o755, "open with O_TRUNC");
            assert!(!has_caps(g));
            g.close(fd);
        });
    });
}

/// On a `nosuid` mount a program's set-user-ID and set-group-ID bits and its file capabilities
/// count for nothing at `execve` (mount(2), `MS_NOSUID`); the same file elsewhere keeps them.
#[test]
fn a_nosuid_mount_gives_no_privileges() {
    const O_WRONLY: u64 = 1;
    const O_CREAT: u64 = 0o100;
    const MS_NOSUID: u64 = 2;
    run(|g| {
        let program = {
            let fd = g.open(PROGRAM, O_RDONLY);
            let mut out = Vec::new();
            loop {
                let chunk = g.read_vec(fd, 65536);
                if chunk.is_empty() {
                    break;
                }
                out.extend(chunk);
            }
            g.close(fd);
            out
        };
        let boot = bit(CAP_SYS_BOOT);
        for (dir, flags) in [("/plain", 0), ("/nosuid", MS_NOSUID)] {
            assert_eq!(g.mkdir(dir, 0o755), 0);
            let (s, t, ty) = (g.cstr("x"), g.cstr(dir), g.cstr("tmpfs"));
            assert_eq!(g.syscall(Sysno::mount, &[s, t, ty, flags, 0]), 0);
            for (name, mode, xattr) in [("suid", 0o6755, false), ("fcaps", 0o755, true)] {
                let path = format!("{dir}/{name}");
                let fd = g.openat(-100, &path, O_WRONLY | O_CREAT, 0o755);
                assert!(fd >= 0);
                assert_eq!(g.write_all(fd, &program), program.len() as i64);
                g.close(fd);
                let p = g.cstr(&path);
                assert_eq!(
                    g.syscall(Sysno::fchmodat, &[AT_FDCWD as u64, p, mode, 0]),
                    0
                );
                if xattr {
                    let v = vfs_caps(true, boot, 0);
                    assert_eq!(setxattr(g, &path, "security.capability", &v), 0);
                }
            }
        }
        for (dir, gains) in [("/plain", true), ("/nosuid", false)] {
            let suid = format!("{dir}/suid");
            in_child(g, move |g| {
                assert_eq!(g.syscall(Sysno::setresgid, &[1000, 1000, 1000]), 0);
                assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
                let path = suid.clone();
                g.execve(&path, &[&path], move |g| {
                    let ids = if gains {
                        [1000, 0, 0]
                    } else {
                        [1000, 1000, 1000]
                    };
                    assert_eq!(resuid(g), ids, "{suid}");
                    let (p, e, s) = (g.alloc(4), g.alloc(4), g.alloc(4));
                    assert_eq!(g.syscall(Sysno::getresgid, &[p, e, s]), 0);
                    assert_eq!(g.u32_at(e), if gains { 0 } else { 1000 });
                    let want = if gains { FULL } else { 0 };
                    assert_eq!(caps(g), [want, want, 0]);
                    assert_eq!(auxv(g, AT_SECURE), u64::from(gains));
                    g.exit(0);
                });
            });
            let fcaps = format!("{dir}/fcaps");
            in_child(g, move |g| {
                assert_eq!(g.syscall(Sysno::setresuid, &[1000, 1000, 1000]), 0);
                let path = fcaps.clone();
                g.execve(&path, &[&path], move |g| {
                    let want = if gains { boot } else { 0 };
                    assert_eq!(caps(g), [want, want, 0], "{fcaps}");
                    assert_eq!(auxv(g, AT_SECURE), u64::from(gains));
                    g.exit(0);
                });
            });
        }
    });
}

/// mknod(2): a device node asks for `CAP_MKNOD`; a FIFO or a regular file asks for nothing.
#[test]
fn a_device_node_asks_for_cap_mknod() {
    const EPERM: i64 = -1;
    let mknod = |g: &mut Guest, path: &str, mode: u64| {
        let p = g.cstr(path);
        g.syscall(Sysno::mknodat, &[-100i64 as u64, p, mode, (1 << 8) | 3])
    };
    run(move |g| {
        assert_eq!(mknod(g, "/tmp/null", 0o20_666), 0);
        in_child(g, move |g| {
            lower(g, CAP_MKNOD);
            assert_eq!(mknod(g, "/tmp/null2", 0o20_666), EPERM);
            assert_eq!(mknod(g, "/tmp/disk", 0o60_600), EPERM);
            assert_eq!(mknod(g, "/tmp/fifo", 0o10_600), 0);
            assert_eq!(mknod(g, "/tmp/plain", 0o100_600), 0);
            g.exit(0);
        });
        g.exit(0);
    });
}
