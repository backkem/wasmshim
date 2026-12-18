//! The crate's laws, over states and inputs from a small deterministic generator, and a few
//! cases worked by hand from capabilities(7).

use super::*;

fn ids(uid: u32) -> Ids {
    Ids {
        uid: [uid; 4],
        gid: [uid; 4],
    }
}

/// Capabilities as no user other than root has after dropping root: nothing but the bounding
/// set.
fn none() -> Caps {
    Caps::from_parts([0, 0, 0, CAP_VALID, 0], 0).unwrap()
}

fn plain() -> ExecFile<'static> {
    ExecFile {
        mode: 0o100_755,
        uid: 0,
        gid: 0,
        caps: None,
    }
}

fn words(rev: u32, w: &[u32]) -> Vec<u8> {
    std::iter::once(rev)
        .chain(w.iter().copied())
        .flat_map(u32::to_le_bytes)
        .collect()
}

/// A xorshift generator: the same states every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn caps(&mut self) -> Caps {
        let permitted = self.next() & CAP_VALID;
        let inheritable = self.next() & CAP_VALID;
        let sets = [
            permitted,
            permitted & self.next(),
            inheritable,
            self.next() & CAP_VALID,
            permitted & inheritable & self.next(),
        ];
        let bits = (self.next() as u32) & (SECURE_ALL_BITS | SECURE_ALL_LOCKS);
        Caps::from_parts(sets, bits).unwrap()
    }

    fn id(&mut self) -> u32 {
        if self.next().is_multiple_of(3) {
            0
        } else {
            1000
        }
    }

    fn ids(&mut self) -> Ids {
        let mut i = Ids::default();
        for k in 0..4 {
            i.uid[k] = self.id();
            i.gid[k] = self.id();
        }
        i
    }
}

fn valid(c: &Caps) -> bool {
    let (sets, bits) = c.parts();
    Caps::from_parts(sets, bits) == Some(*c)
}

/// Every change keeps the invariants (the effective set within the permitted set, the ambient
/// set within the permitted and inheritable sets, nothing past the last capability), and only
/// `exec` can grow the permitted set.
#[test]
fn every_change_keeps_the_invariants() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    for _ in 0..20_000 {
        let c = r.caps();
        if let Ok(n) = c.capset(r.next(), r.next(), r.next()) {
            assert!(valid(&n), "{c:?} -> {n:?}");
            assert_eq!(n.permitted() & !c.permitted(), 0);
            assert_eq!(n.bounding(), c.bounding());
        }
        let same = c.capset(c.effective(), c.permitted(), c.inheritable());
        if let Ok(n) = same {
            assert_eq!(n, c, "setting what is there changes nothing");
        }
        let (old, new) = (r.ids(), r.ids());
        let mut n = c;
        n.fix_setuid(
            [old.uid[0], old.uid[1], old.uid[2]],
            [new.uid[0], new.uid[1], new.uid[2]],
        );
        assert!(valid(&n));
        assert_eq!(n.permitted() & !c.permitted(), 0);
        let mut n = c;
        n.fix_setfsuid(old.uid[3], new.uid[3]);
        assert!(valid(&n));
        let a = c.for_access(old.uid[0]);
        assert!(valid(&a));
        assert_eq!(a.permitted(), c.permitted());
        let mut n = c;
        let option = 20 + r.next() % 30;
        let args = [r.next() % 50, r.next() % 50, r.next() % 2, 0];
        let _ = n.prctl(option, args, &mut |cap| c.has(cap));
        assert!(valid(&n), "prctl {option} {args:?}: {c:?} -> {n:?}");
        assert_eq!(n.permitted(), c.permitted());
        assert_eq!(
            n.bounding() & !c.bounding(),
            0,
            "the bounding set only shrinks"
        );
        let v2 = words(
            0x0200_0000 | (r.next() as u32 & 1),
            &[
                r.next() as u32,
                r.next() as u32,
                r.next() as u32,
                r.next() as u32,
            ],
        );
        let file = ExecFile {
            mode: 0o100_755 | (r.next() as u32 & 0o6000),
            uid: r.id(),
            gid: r.id(),
            caps: r.next().is_multiple_of(2).then_some(&v2[..]),
        };
        let nnp = r.next().is_multiple_of(2);
        if let Ok(e) = exec(&c, &old, nnp, &file) {
            assert!(valid(&e.caps), "{c:?} -> {:?}", e.caps);
            assert_eq!(e.caps.bounding(), c.bounding());
            assert_eq!(e.caps.inheritable(), c.inheritable());
            assert_eq!(e.ids.uid[2], e.ids.uid[1]);
            assert_eq!(e.ids.uid[3], e.ids.uid[1]);
            assert_eq!((e.ids.uid[0], e.ids.gid[0]), (old.uid[0], old.gid[0]));
            if nnp {
                assert_eq!(
                    e.caps.permitted() & !c.permitted(),
                    0,
                    "no_new_privs gains nothing"
                );
            }
        }
    }
}

#[test]
fn root_execs_with_its_bounding_set() {
    let c = Caps::from_parts([CAP_VALID, CAP_VALID, 0, CAP_VALID & !bit(5), 0], 0).unwrap();
    let e = exec(&c, &ids(0), false, &plain()).unwrap();
    assert_eq!(e.caps.permitted(), CAP_VALID & !bit(5));
    assert_eq!(e.caps.effective(), e.caps.permitted());
    assert!(!e.secure);
    // A real id of 0 alone: permitted, not effective.
    let mut half = ids(1000);
    half.uid[0] = 0;
    let e = exec(&c, &half, false, &plain()).unwrap();
    assert_eq!(
        (e.caps.permitted(), e.caps.effective()),
        (CAP_VALID & !bit(5), 0)
    );
    // SECBIT_NOROOT: root is no one special.
    let c = Caps::from_parts([CAP_VALID, CAP_VALID, 0, CAP_VALID, 0], SECBIT_NOROOT).unwrap();
    let e = exec(&c, &ids(0), false, &plain()).unwrap();
    assert_eq!((e.caps.permitted(), e.caps.effective()), (0, 0));
}

#[test]
fn the_ambient_set_crosses_exec_for_another_user() {
    let a = bit(21);
    let c = Caps::from_parts([CAP_VALID, 0, a, CAP_VALID, a], 0).unwrap();
    let e = exec(&c, &ids(1000), false, &plain()).unwrap();
    assert_eq!(e.caps.parts().0, [a, a, a, CAP_VALID, a]);
    assert!(!e.secure);
    // A set-user-ID program clears it.
    let file = ExecFile {
        mode: 0o104_755,
        uid: 2000,
        ..plain()
    };
    let e = exec(&c, &ids(1000), false, &file).unwrap();
    assert_eq!(e.caps.parts().0, [0, 0, a, CAP_VALID, 0]);
    assert_eq!(e.ids.uid, [1000, 2000, 2000, 2000]);
    assert!(e.secure);
}

#[test]
fn file_capabilities_are_read_by_revision() {
    assert_eq!(
        file_caps(&words(0x0100_0001, &[5, 6])),
        Ok(Some(FileCaps {
            permitted: 5,
            inheritable: 6,
            effective: true
        }))
    );
    assert_eq!(
        file_caps(&words(0x0200_0000, &[1, 2, 0x1ff, 0xffff])),
        Ok(Some(FileCaps {
            permitted: 1 | 0x1ff << 32,
            inheritable: 2 | 0x1ff << 32,
            effective: false
        }))
    );
    assert!(matches!(
        file_caps(&words(0x0300_0000, &[1, 0, 0, 0, 0])),
        Ok(Some(_))
    ));
    assert_eq!(file_caps(&words(0x0300_0000, &[1, 0, 0, 0, 7])), Ok(None));
    for bad in [
        vec![],
        vec![0, 0, 0],
        words(0x0200_0000, &[1, 2, 3]),
        words(0x0100_0000, &[1, 2, 3, 4]),
        words(0x0400_0000, &[0; 4]),
        words(0, &[0; 4]),
    ] {
        assert_eq!(file_caps(&bad), Err(Errno::EINVAL), "{bad:?}");
    }
    let good = words(0x0300_0001, &[1, 2, 3, 4, 0]);
    for n in 0..good.len() {
        assert!(file_caps(&good[..n]).is_err(), "every prefix is refused");
    }
    let stored = |v: &[u8]| writable_file_caps(v).map(|s| s.as_bytes().to_vec());
    let v2 = words(0x0200_0001, &[1, 2, 3, 4]);
    assert_eq!(stored(&v2), Some(v2.clone()));
    let other = words(0x0300_0001, &[1, 2, 3, 4, 1000]);
    assert_eq!(
        stored(&other),
        Some(other.clone()),
        "another root's is kept"
    );
    // Root id 0 is this namespace's own root: stored as revision 2.
    assert_eq!(stored(&words(0x0300_0001, &[1, 2, 3, 4, 0])), Some(v2));
    assert_eq!(stored(&words(0x0100_0000, &[0; 2])), None);
    assert_eq!(stored(&other[..20]), None);
    assert_eq!(stored(&[]), None);
    // A malformed attribute fails the exec.
    let file = ExecFile {
        caps: Some(&[1, 2, 3]),
        ..plain()
    };
    assert_eq!(exec(&none(), &ids(1000), false, &file), Err(Errno::EINVAL));
}

#[test]
fn file_capabilities_give_what_they_name() {
    let boot = bit(22);
    let v = words(0x0200_0001, &[boot as u32, 0, 0, 0]);
    let file = ExecFile {
        caps: Some(&v),
        ..plain()
    };
    let e = exec(&none(), &ids(1000), false, &file).unwrap();
    assert_eq!((e.caps.permitted(), e.caps.effective()), (boot, boot));
    assert!(e.secure);
    // Under no_new_privs nothing is gained; the effective bit still makes it secure.
    let e = exec(&none(), &ids(1000), true, &file).unwrap();
    assert_eq!((e.caps.permitted(), e.caps.effective()), (0, 0));
    assert!(e.secure);
    // Not in the bounding set: the effective file cannot run.
    let c = Caps::from_parts([0, 0, 0, CAP_VALID & !boot, 0], 0).unwrap();
    assert_eq!(exec(&c, &ids(1000), false, &file), Err(Errno::EPERM));
    // A set-user-ID-root program with file capabilities, run by another user: the file's.
    let suid = ExecFile {
        mode: 0o104_755,
        ..file
    };
    let e = exec(&none(), &ids(1000), false, &suid).unwrap();
    assert_eq!(e.ids.uid[1], 0);
    assert_eq!((e.caps.permitted(), e.caps.effective()), (boot, boot));
    // Run by root, root's rules.
    let e = exec(&Caps::INIT, &ids(0), false, &suid).unwrap();
    assert_eq!(e.caps.permitted(), CAP_VALID);
}

#[test]
fn from_parts_refuses_what_no_thread_holds() {
    let ok = [CAP_VALID, 1, 3, CAP_VALID, 1];
    assert!(Caps::from_parts(ok, 0).is_some());
    for (sets, bits) in [
        ([1, CAP_VALID, 3, CAP_VALID, 1], 0),
        ([CAP_VALID, 1, 3, CAP_VALID, 4], 0),
        ([CAP_VALID, 1, 3, u64::MAX, 1], 0),
        ([CAP_VALID, 1, 3, CAP_VALID, 1], 1 << 9),
    ] {
        assert_eq!(Caps::from_parts(sets, bits), None, "{sets:?} {bits:#x}");
    }
}

#[test]
fn keepcaps_keeps_permitted_through_leaving_root() {
    let mut c = Caps::INIT;
    assert_eq!(
        c.prctl(prctl::PR_SET_KEEPCAPS, [1, 0, 0, 0], &mut |_| true),
        Ok(0)
    );
    c.fix_setuid([0, 0, 0], [1000, 1000, 1000]);
    assert_eq!(c.parts().0, [CAP_VALID, 0, 0, CAP_VALID, 0]);
    let mut c = Caps::INIT;
    c.fix_setuid([0, 0, 0], [1000, 1000, 1000]);
    assert_eq!(c.parts().0, [0, 0, 0, CAP_VALID, 0]);
}

/// `access(2)` checks root's permitted set and nothing for another real user, whatever the
/// effective set; with `SECBIT_NO_SETUID_FIXUP` the effective set as it is.
#[test]
fn access_checks_root_by_its_permitted_set() {
    let p = bit(CAP_DAC_OVERRIDE) | bit(CAP_DAC_READ_SEARCH);
    let c = Caps::from_parts([p, 0, 0, CAP_VALID, 0], 0).unwrap();
    assert!(c.for_access(0).has(CAP_DAC_OVERRIDE));
    let c = Caps::from_parts([p, p, 0, CAP_VALID, 0], 0).unwrap();
    assert!(!c.for_access(1000).has(CAP_DAC_READ_SEARCH));
    let fixed = Caps::from_parts(
        [p, bit(CAP_DAC_READ_SEARCH), 0, CAP_VALID, 0],
        SECBIT_NO_SETUID_FIXUP,
    )
    .unwrap();
    assert_eq!(fixed.for_access(1000), fixed);
    assert_eq!(fixed.for_access(0), fixed);
}
