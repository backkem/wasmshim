//! Readable examples over a small policy written by hand, and laws: hostile policy bytes, a
//! check's cost, the table's growth, and a decision the same after save and load.

use crate::classes::Class;
use crate::context;
use crate::policy::{self, Policy};
use crate::security::{Kind, Security, isid};
use crate::services::{self, Walk};
use crate::testing::{Spec, base, write};
use wasmshim_linux_abi::Errno;

fn loaded(spec: &Spec) -> Security {
    let mut s = Security::new();
    s.load_policy(&write(spec)).expect("the policy loads");
    s.set_enforcing(true);
    s
}

fn sid(s: &mut Security, c: &str) -> u32 {
    s.context_to_sid(c.as_bytes()).expect(c)
}

const CALL: u32 = 0b10;
const SET_CONTEXT_MGR: u32 = 0b100;

#[test]
fn the_base_policy_reads_to_its_end() {
    let bytes = write(&base());
    let (p, used) = policy::read_counting(&bytes).unwrap();
    assert_eq!(used, bytes.len());
    assert_eq!(p.version, 33);
    assert!(p.mls);
    assert_eq!(p.types.len(), 10);
    assert_eq!(p.te.len(), 16);
    assert_eq!(p.process_class, 2);
    assert_eq!(p.process_trans_perms, 0b10 | (1 << 23));
}

#[test]
fn contexts_read_and_write_back() {
    let p = Policy::read(&write(&base())).unwrap();
    for (s, canon) in [
        ("u:r:init:s0", "u:r:init:s0"),
        ("u:r:init:s0-s0", "u:r:init:s0"),
        ("u:r:init:s0-s0:c0,c1,c2", "u:r:init:s0-s0:c0.c2"),
        ("u:r:init:s0-s0:c0.c3", "u:r:init:s0-s0:c0.c3"),
        ("u:r:init:s0-s0:c0,c2.c3", "u:r:init:s0-s0:c0,c2.c3"),
        ("u:object_r:file_t:s0\0", "u:object_r:file_t:s0"),
    ] {
        let c = context::parse(&p, s.as_bytes(), None).unwrap();
        assert_eq!(context::format(&p, &c), canon.as_bytes(), "{s}");
        assert!(context::valid(&p, &c), "{s}");
    }
    for bad in [
        "u:r:init",
        "u:r:nobody:s0",
        "u:r:domain:s0",
        "u:r:init:s1",
        "u:r:init:s0:c9",
    ] {
        assert!(context::parse(&p, bad.as_bytes(), None).is_err(), "{bad}");
    }
    // Names that exist but do not go together.
    for invalid in [
        "u:object_r:init:s0:c0-s0",
        "u:r:file_t:s0",
        "u:r:init:s0:c0-s0",
    ] {
        let ok = context::parse(&p, invalid.as_bytes(), None).is_ok_and(|c| context::valid(&p, &c));
        assert!(!ok, "{invalid}");
    }
}

#[test]
fn before_a_policy_everything_is_the_kernels_and_allowed() {
    let mut s = Security::new();
    assert!(!s.initialized());
    assert_eq!(s.sid_to_context(isid::KERNEL), b"kernel");
    assert_eq!(s.context_to_sid(b"u:r:init:s0").unwrap(), isid::KERNEL);
    let d = s.has_perm(isid::KERNEL, isid::FILE, Class::File, 0b10);
    assert!(d.allowed && d.audit.is_none());
    let a = s.compute_av_user(b"a", b"b", 3).unwrap();
    assert_eq!(a.allowed, !0);
}

#[test]
fn rules_attributes_and_dontaudit_decide() {
    let mut s = loaded(&base());
    let init = sid(&mut s, "u:r:init:s0");
    let sm = sid(&mut s, "u:r:sm:s0");
    let other = sid(&mut s, "u:r:other:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    // Through the attribute `domain`: sm reads file_t.
    assert!(s.has_perm(sm, file, Class::File, 0b10).allowed);
    // sm may not write it: refused and audited.
    let d = s.has_perm(sm, file, Class::File, 0b100);
    assert!(!d.allowed);
    let a = d.audit.unwrap();
    assert_eq!(
        a.line(42, b"sm", " name=\"x\""),
        "avc:  denied  { write } for  pid=42 comm=\"sm\" name=\"x\" scontext=u:r:sm:s0 \
         tcontext=u:object_r:file_t:s0 tclass=file permissive=0"
    );
    // init calls sm, audited as granted; init's refused call to other is not audited.
    let d = s.has_perm(init, sm, Class::Binder, CALL);
    assert!(d.allowed);
    assert!(
        d.audit
            .as_ref()
            .is_some_and(|a| !a.denied && a.perms == ["call"])
    );
    let d = s.has_perm(init, other, Class::Binder, CALL);
    assert_eq!((d.allowed, d.audit), (false, None));
    // sm may be the context manager; init may not.
    assert!(s.has_perm(sm, sm, Class::Binder, SET_CONTEXT_MGR).allowed);
    assert!(
        !s.has_perm(init, init, Class::Binder, SET_CONTEXT_MGR)
            .allowed
    );
}

/// What a check would refuse, asked and not enforced: the refused permissions alone, whether the
/// policy audits them, and nothing remembered (a permissive refusal asked does not quiet the
/// check that follows).
#[test]
fn what_would_be_refused_is_asked_without_a_trace() {
    let mut s = loaded(&base());
    let init = sid(&mut s, "u:r:init:s0");
    let sm = sid(&mut s, "u:r:sm:s0");
    let other = sid(&mut s, "u:r:other:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    assert!(s.would_refuse(sm, file, Class::File, 0b10).is_none());
    assert!(s.would_refuse(sm, file, Class::File, 0).is_none());
    let (a, audited) = s.would_refuse(sm, file, Class::File, 0b110).unwrap();
    assert!(audited);
    assert_eq!(
        a.line(42, b"sm", ""),
        "avc:  denied  { write } for  pid=42 comm=\"sm\" scontext=u:r:sm:s0 \
         tcontext=u:object_r:file_t:s0 tclass=file permissive=0"
    );
    // A refusal the policy does not audit is said so.
    let (_, audited) = s.would_refuse(init, other, Class::Binder, CALL).unwrap();
    assert!(!audited);
    // Permissive: asked twice, then checked; the check still writes its line.
    s.set_enforcing(false);
    for _ in 0..2 {
        let (a, _) = s.would_refuse(sm, file, Class::File, 0b100).unwrap();
        assert!(a.permissive);
    }
    let d = s.has_perm(sm, file, Class::File, 0b100);
    assert!(d.allowed && d.audit.is_some());
    // The check remembered it let the write through; asking still says it would refuse.
    assert!(s.would_refuse(sm, file, Class::File, 0b100).is_some());
    assert!(s.has_perm(sm, file, Class::File, 0b100).audit.is_none());
}

#[test]
fn a_class_or_permission_the_policy_lacks_follows_handle_unknown() {
    // The base policy lacks `fd`, and `process`'s `setcurrent`: refused (deny unknown).
    let mut s = loaded(&base());
    let init = sid(&mut s, "u:r:init:s0");
    assert!(!s.has_perm(init, init, Class::Fd, 1).allowed);
    let setcurrent = Class::Process.bit("setcurrent").unwrap();
    assert!(!s.has_perm(init, init, Class::Process, setcurrent).allowed);
    // Under allow unknown, both are allowed; what the policy names is still decided by it.
    let mut spec = base();
    spec.config = 1 | 4;
    let mut s = loaded(&spec);
    let init = sid(&mut s, "u:r:init:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    assert!(s.has_perm(init, init, Class::Fd, 1).allowed);
    assert!(s.has_perm(init, init, Class::Process, setcurrent).allowed);
    assert!(!s.has_perm(init, file, Class::File, 0b100).allowed);
    // Under reject unknown, a policy without `fd` is refused.
    let mut spec = base();
    spec.config = 1 | 2;
    assert_eq!(
        Security::new().load_policy(&write(&spec)),
        Err(Errno::EINVAL)
    );
}

#[test]
fn permissive_lets_through_and_audits_once() {
    let mut s = loaded(&base());
    s.set_enforcing(false);
    let sm = sid(&mut s, "u:r:sm:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    let d = s.has_perm(sm, file, Class::File, 0b100);
    assert!(d.allowed);
    assert!(d.audit.as_ref().is_some_and(|a| a.denied && a.permissive));
    let d = s.has_perm(sm, file, Class::File, 0b100);
    assert_eq!((d.allowed, d.audit), (true, None));
    // `enforce` on again: refused, and audited again.
    s.set_enforcing(true);
    let d = s.has_perm(sm, file, Class::File, 0b100);
    assert!(!d.allowed && d.audit.is_some_and(|a| !a.permissive));
    // A permissive domain under `enforce`.
    let mut spec = base();
    spec.permissive = vec![4];
    let mut s = loaded(&spec);
    let sm = sid(&mut s, "u:r:sm:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    let d = s.has_perm(sm, file, Class::File, 0b100);
    assert!(d.allowed && d.audit.is_some_and(|a| a.permissive));
    assert_eq!(
        s.compute_av_user(b"u:r:sm:s0", b"u:r:sm:s0", 4)
            .unwrap()
            .flags,
        1
    );
}

#[test]
fn transitions_by_type_name_and_class() {
    let mut s = loaded(&base());
    let kernel = isid::KERNEL;
    let init_exec = sid(&mut s, "u:object_r:init_exec:s0");
    let sm_exec = sid(&mut s, "u:object_r:sm_exec:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    let init = s
        .compute_sid(kernel, init_exec, Class::Process, Kind::Transition, None)
        .unwrap();
    assert_eq!(s.sid_to_context(init), b"u:r:init:s0");
    let sm = s
        .compute_sid(init, sm_exec, Class::Process, Kind::Transition, None)
        .unwrap();
    assert_eq!(s.sid_to_context(sm), b"u:r:sm:s0");
    // No rule: the process keeps its context.
    let same = s
        .compute_sid(sm, file, Class::Process, Kind::Transition, None)
        .unwrap();
    assert_eq!(same, sm);
    // A file init makes under file_t: by the type rule, and by its name.
    let f = s
        .compute_sid(init, file, Class::File, Kind::Transition, None)
        .unwrap();
    assert_eq!(s.sid_to_context(f), b"u:object_r:init_exec:s0");
    let f = s
        .compute_sid(init, file, Class::File, Kind::Transition, Some(b"special"))
        .unwrap();
    assert_eq!(s.sid_to_context(f), b"u:object_r:sm_exec:s0");
    // A file sm makes there: the directory's type, the object role, sm's low level.
    let f = s
        .compute_sid(sm, file, Class::File, Kind::Transition, None)
        .unwrap();
    assert_eq!(s.sid_to_context(f), b"u:object_r:file_t:s0");
    // The same through `create`, which keeps nothing.
    let held = s.sids_held();
    let c = s
        .compute_user(
            b"u:r:init:s0",
            b"u:object_r:file_t:s0",
            3,
            Kind::Transition,
            None,
        )
        .unwrap();
    assert_eq!(c, b"u:object_r:init_exec:s0");
    assert_eq!(s.sids_held(), held);
}

#[test]
fn a_change_of_role_needs_a_role_allow() {
    // A process transition to a context of another role: `transition` taken away.
    let mut spec = base();
    spec.roles.push(("r2", vec![4]));
    spec.users[0].1.push(3);
    let p = Policy::read(&write(&spec)).unwrap();
    let s = context::parse(&p, b"u:r:init:s0", None).unwrap();
    let t = context::parse(&p, b"u:r2:sm:s0", None).unwrap();
    assert_eq!(services::compute_av(&p, &s, &t, 2).allowed & 0b10, 0);
    spec.role_allow.push((2, 3));
    let p = Policy::read(&write(&spec)).unwrap();
    assert_eq!(services::compute_av(&p, &s, &t, 2).allowed & 0b10, 0b10);
}

#[test]
fn a_bounded_type_may_do_no_more_than_its_bound() {
    let mut s = loaded(&base());
    let b = sid(&mut s, "u:r:bounded:s0");
    let sm = sid(&mut s, "u:r:sm:s0");
    // Its rule allows call and set_context_mgr; init, its bound, only call.
    assert!(s.has_perm(b, sm, Class::Binder, CALL).allowed);
    assert!(!s.has_perm(b, sm, Class::Binder, SET_CONTEXT_MGR).allowed);
}

#[test]
fn constraints_take_away() {
    // On binder `call`: the source's type must equal the target's, or be sm.
    let mut spec = base();
    let t1_eq_t2 = (4, 4, 1, vec![]); // CEXPR_ATTR, CEXPR_TYPE, ==
    let t1_is_sm = (5, 4, 1, vec![3]); // CEXPR_NAMES, CEXPR_TYPE, == {sm}
    let or = (3, 0, 0, vec![]);
    spec.classes[3].3.push((CALL, vec![t1_eq_t2, t1_is_sm, or]));
    let mut s = loaded(&spec);
    let init = sid(&mut s, "u:r:init:s0");
    let sm = sid(&mut s, "u:r:sm:s0");
    assert!(!s.has_perm(init, sm, Class::Binder, CALL).allowed);
    // MLS: the low level of a source dominating the target's.
    let mut spec = base();
    spec.rules.push((4, 2, 4, 1, CALL));
    spec.classes[3].3.push((CALL, vec![(4, 32, 3, vec![])])); // l1 dom l2
    let mut s = loaded(&spec);
    let sm_c0 = sid(&mut s, "u:r:sm:s0:c0-s0:c0.c3");
    let init = sid(&mut s, "u:r:init:s0");
    let init_c1 = sid(&mut s, "u:r:init:s0:c1-s0:c0.c3");
    assert!(s.has_perm(sm_c0, init, Class::Binder, CALL).allowed);
    assert!(!s.has_perm(sm_c0, init_c1, Class::Binder, CALL).allowed);
}

#[test]
fn access_create_and_context_keep_nothing() {
    let s = loaded(&base());
    let before = s.sids_held();
    for i in 0..200u32 {
        let a = format!("u:r:init:s0-s0:c{}", i % 4);
        let b = format!("u:r:sm:s0-s0:c0.c{}", i % 4);
        let _ = s.compute_av_user(a.as_bytes(), b.as_bytes(), 4);
        let _ = s.compute_user(a.as_bytes(), b.as_bytes(), 3, Kind::Transition, None);
        let _ = s.canonical(a.as_bytes());
    }
    assert_eq!(s.sids_held(), before);
    // A decision through `access` in the policy's bits.
    let a = s.compute_av_user(b"u:r:init:s0", b"u:r:sm:s0", 4).unwrap();
    assert_eq!(a.allowed, CALL);
    assert_eq!(a.auditallow, CALL);
    assert_eq!(
        s.compute_av_user(b"u:r:init:s0", b"u:r:nobody:s0", 4),
        Err(Errno::EINVAL)
    );
}

#[test]
fn the_table_is_bounded_with_enomem() {
    // Contexts that differ by categories: 4 categories, 2^4 sets as low and high each.
    let mut spec = base();
    spec.cats = 20;
    let mut s = loaded(&spec);
    let mut made = 0usize;
    let mut i = 0u32;
    let err = loop {
        let cats: Vec<String> = (0..20)
            .filter(|b| i & (1 << b) != 0)
            .map(|b| format!("c{b}"))
            .collect();
        let c = if cats.is_empty() {
            "u:r:init:s0-s0".to_string()
        } else {
            format!("u:r:init:s0-s0:{}", cats.join(","))
        };
        match s.context_to_sid(c.as_bytes()) {
            Ok(_) => made += 1,
            Err(e) => break e,
        }
        i += 1;
    };
    assert_eq!(err, Errno::ENOMEM);
    assert_eq!(s.sids_held(), crate::SIDS_MAX);
    assert!(made >= crate::SIDS_MAX);
    // What is held still answers.
    let init = sid(&mut s, "u:r:init:s0");
    assert_eq!(s.sid_to_context(init), b"u:r:init:s0");
}

#[test]
fn labels_from_files_and_file_systems() {
    let mut s = loaded(&base());
    let f = s.label_to_sid(b"u:object_r:sm_exec:s0", isid::FILE);
    assert_eq!(s.sid_to_context(f), b"u:object_r:sm_exec:s0");
    // A label the policy does not know is unlabeled; one with no level takes the default's.
    assert_eq!(
        s.label_to_sid(b"u:object_r:nothing:s0", isid::FILE),
        isid::UNLABELED
    );
    let f = s.label_to_sid(b"u:object_r:sm_exec", isid::FILE);
    assert_eq!(s.sid_to_context(f), b"u:object_r:sm_exec:s0");
    let proc_sys = s.genfs_sid(b"proc", b"/sys/kernel", Class::File).unwrap();
    assert_eq!(s.sid_to_context(proc_sys), b"u:object_r:other:s0");
    let proc_root = s.genfs_sid(b"proc", b"/1/stat", Class::File).unwrap();
    assert_eq!(s.sid_to_context(proc_root), b"u:object_r:file_t:s0");
    assert!(s.genfs_sid(b"sysfs", b"/", Class::File).is_none());
    assert!(matches!(s.fs_use(b"ext4"), Some(crate::FsUse::Xattr(_))));
    assert!(matches!(s.fs_use(b"tmpfs"), Some(crate::FsUse::Trans(_))));
}

#[test]
fn a_second_policy_carries_contexts_by_name() {
    let mut s = loaded(&base());
    let sm = sid(&mut s, "u:r:sm:s0");
    let other = sid(&mut s, "u:r:other:s0");
    // The second policy has no `other`: its SID is checked as unlabeled, its string kept.
    let mut spec = base();
    spec.types[7].0 = "renamed";
    s.load_policy(&write(&spec)).unwrap();
    assert_eq!(s.sid_to_context(sm), b"u:r:sm:s0");
    assert_eq!(s.sid_to_context(other), b"u:r:other:s0");
    assert!(!s.has_perm(other, sm, Class::Binder, CALL).allowed);
    // Back again: mapped once more.
    s.load_policy(&write(&base())).unwrap();
    assert_eq!(s.sid_to_context(other), b"u:r:other:s0");
    assert_eq!(s.policyload(), 3);
}

/// A small deterministic generator (xorshift64*), for the laws below.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// Hostile bytes: a policy cut at every length is refused, and any byte changed anywhere is
/// read or refused, never a panic, and a policy that reads answers checks.
#[test]
fn law_hostile_policy_bytes_are_read_or_refused() {
    let good = write(&base());
    for n in 0..good.len() {
        assert!(
            policy::read_counting(&good[..n]).is_err(),
            "cut at {n} read"
        );
    }
    let mut g = Rng(0x9e37_79b9_7f4a_7c15);
    let mut read = 0;
    for _ in 0..6_000 {
        let mut b = good.clone();
        for _ in 0..=g.below(4) {
            let i = g.below(b.len() as u64) as usize;
            b[i] = match g.below(4) {
                0 => g.next() as u8,
                1 => 0xff,
                2 => 0,
                _ => b[i] ^ (1 << g.below(8)),
            };
        }
        let mut s = Security::new();
        if s.load_policy(&b).is_ok() {
            read += 1;
            s.set_enforcing(true);
            for c in ["u:r:init:s0", "u:r:sm:s0", "u:object_r:file_t:s0"] {
                let _ = s.context_to_sid(c.as_bytes());
            }
            for a in 1..32 {
                for b in [1, 3, 5, 27, 28, 29, 30] {
                    for &class in &crate::classes::CLASSES {
                        let _ = s.has_perm(a, b, class, !0);
                        let _ = s.compute_sid(a, b, class, Kind::Transition, Some(b"special"));
                    }
                }
            }
            for c in 0..8 {
                let _ = s.compute_av_user(b"u:r:init:s0", b"u:r:sm:s0", c);
            }
            let saved = s.save();
            assert_eq!(Security::load(&saved).map(|l| l.save()), Ok(saved));
        }
    }
    assert!(
        read > 100,
        "only {read} changed policies read; the law tests little"
    );
}

/// Counts that promise more than the bytes hold are refused before anything is allocated.
#[test]
fn law_counts_are_bounded_by_the_input() {
    let good = write(&base());
    // Each u32 in turn set to a huge count.
    for at in (0..good.len().saturating_sub(4)).step_by(4) {
        for v in [u32::MAX, 0x1000_0000, 0x00ff_ffff] {
            let mut b = good.clone();
            b[at..at + 4].copy_from_slice(&v.to_le_bytes());
            let t = std::time::Instant::now();
            let _ = policy::read_counting(&b);
            assert!(
                t.elapsed().as_millis() < 500,
                "{v:#x} at {at} took {:?}",
                t.elapsed()
            );
        }
    }
}

#[test]
fn constraint_expressions_are_bounded_at_load() {
    let term = (4, 1, 1, vec![]);
    let and = (2, 0, 0, vec![]);
    // Five deep is the limit: a stack of five, then four ands.
    let mut spec = base();
    let mut deep = vec![term.clone(); 5];
    deep.extend(vec![and.clone(); 4]);
    spec.classes[3].3.push((CALL, deep.clone()));
    assert!(Policy::read(&write(&spec)).is_ok());
    let mut spec = base();
    let mut deeper = vec![term.clone(); 6];
    deeper.extend(vec![and.clone(); 5]);
    spec.classes[3].3.push((CALL, deeper));
    assert!(Policy::read(&write(&spec)).is_err());
    // Long but shallow: up to the bound.
    let long = |n: usize| {
        let mut e = vec![term.clone()];
        for _ in 1..n.div_ceil(2) {
            e.push(term.clone());
            e.push(and.clone());
        }
        e
    };
    let mut spec = base();
    spec.classes[3]
        .3
        .push((CALL, long(policy::CEXPR_MAXLEN as usize - 1)));
    assert!(Policy::read(&write(&spec)).is_ok());
    let mut spec = base();
    spec.classes[3]
        .3
        .push((CALL, long(policy::CEXPR_MAXLEN as usize + 3)));
    assert!(Policy::read(&write(&spec)).is_err());
    // Not, and an operator, with nothing to work on.
    let mut spec = base();
    spec.classes[3].3.push((CALL, vec![(1, 0, 0, vec![])]));
    assert!(Policy::read(&write(&spec)).is_err());
}

/// A policy whose types each have many attributes, and few rules: a check by attribute pairs
/// would cost thousands times thousands of searches. The decision is the same either way, and
/// the work of one check stays within the policy's rules.
#[test]
fn law_a_check_costs_no_more_than_the_policy() {
    const ATTRS: u32 = 1500;
    let mut spec = base();
    let first = spec.types.len() as u32 + 1;
    let names: Vec<&'static str> = (0..ATTRS)
        .map(|i| &*Box::leak(format!("a{i}").into_boxed_str()))
        .collect();
    for n in &names {
        spec.types.push((n, true, 0));
    }
    let all: Vec<u32> = (first..first + ATTRS).collect();
    spec.type_attr[1] = all.clone(); // init
    spec.type_attr[3] = all; // sm
    let mut g = Rng(7);
    for _ in 0..300 {
        let a = (first + g.below(u64::from(ATTRS)) as u32) as u16;
        let b = (first + g.below(u64::from(ATTRS)) as u32) as u16;
        let spec_kind = [1u16, 2, 4][g.below(3) as usize];
        if !spec
            .rules
            .iter()
            .any(|r| (r.0, r.1, r.2, r.3) == (a, b, 4, spec_kind))
        {
            spec.rules.push((a, b, 4, spec_kind, 1 << g.below(4)));
        }
    }
    let p = Policy::read(&write(&spec)).unwrap();
    let s = context::parse(&p, b"u:r:init:s0", None).unwrap();
    let t = context::parse(&p, b"u:r:sm:s0", None).unwrap();
    let (mut auto, mut rules) = (0, 0);
    let a = services::compute_av_with(&p, &s, &t, 4, Walk::Auto, &mut auto);
    let r = services::compute_av_with(&p, &s, &t, 4, Walk::Rules, &mut rules);
    assert_eq!(a, r);
    assert!(
        auto <= p.te.len() as u64 + 64,
        "auto looked at {auto} for {} rules",
        p.te.len()
    );
    // On the small policy both ways agree too, for every pair and class.
    let p = Policy::read(&write(&base())).unwrap();
    for st in 1..=10u32 {
        for tt in 1..=10u32 {
            let ctx = |ty| policy::Context {
                user: 1,
                role: 2,
                ty,
                range: Default::default(),
            };
            for class in 1..=5 {
                let (mut w1, mut w2) = (0, 0);
                let x =
                    services::compute_av_with(&p, &ctx(st), &ctx(tt), class, Walk::Pairs, &mut w1);
                let y =
                    services::compute_av_with(&p, &ctx(st), &ctx(tt), class, Walk::Rules, &mut w2);
                assert_eq!(x, y, "{st} {tt} {class}");
            }
        }
    }
}

/// The state saved and loaded answers every check as before, and saves to the same bytes.
#[test]
fn law_a_decision_is_the_same_after_save_and_load() {
    let mut g = Rng(0x51ed);
    for round in 0..40 {
        let mut spec = base();
        if round % 3 == 1 {
            spec.permissive = vec![4];
        }
        let mut s = Security::new();
        if round % 5 != 4 {
            s.load_policy(&write(&spec)).unwrap();
        }
        s.set_enforcing(round % 2 == 0);
        let names = ["init", "sm", "other", "kernel", "bounded"];
        let mut sids = vec![isid::KERNEL, isid::FILE];
        for _ in 0..10 {
            let n = names[g.below(names.len() as u64) as usize];
            let c = format!("u:r:{n}:s0-s0:c0.c{}", g.below(4));
            if let Ok(x) = s.context_to_sid(c.as_bytes()) {
                sids.push(x);
            }
        }
        // Some decisions made first, so the cache holds something, permissive ones too.
        for _ in 0..30 {
            let a = sids[g.below(sids.len() as u64) as usize];
            let b = sids[g.below(sids.len() as u64) as usize];
            let _ = s.has_perm(a, b, Class::Binder, 1 << g.below(4));
        }
        let saved = s.save();
        let mut t = Security::load(&saved).unwrap();
        assert_eq!(t.save(), saved, "round {round}");
        for &a in &sids {
            for &b in &sids {
                for &class in &crate::classes::CLASSES {
                    let perms = 1 << g.below(8);
                    assert_eq!(
                        s.has_perm(a, b, class, perms),
                        t.has_perm(a, b, class, perms)
                    );
                    assert_eq!(
                        s.compute_sid(a, b, class, Kind::Transition, None),
                        t.compute_sid(a, b, class, Kind::Transition, None)
                    );
                }
            }
        }
        assert!(Security::load(&saved[..saved.len() - 1]).is_err());
    }
}

// ---- a measure ----

/// Reads the policies named in `SELINUX_POLICY_FILES` (separated by `;`) and prints what
/// they hold, and of the types and classes named in `SELINUX_POLICY_NAMES` their attributes
/// and permissions. A measure, not a check.
#[test]
#[ignore]
fn count() {
    let Ok(files) = std::env::var("SELINUX_POLICY_FILES") else {
        return;
    };
    for f in files.split(';') {
        let bytes = std::fs::read(f).unwrap();
        let t = std::time::Instant::now();
        let (p, n) = policy::read_counting(&bytes).unwrap();
        let el = t.elapsed();
        let attrs = p.types.iter().filter(|t| t.attribute).count();
        let xperm_rules: usize = p.te.xperms().values().map(Vec::len).sum();
        let by_spec = |m: u16| {
            p.te.rules()
                .iter()
                .filter(|r| r.0.specified & m != 0)
                .count()
                + p.te
                    .xperms()
                    .keys()
                    .filter(|k| k.specified & m != 0)
                    .count()
        };
        let ft: usize = p.filename_trans.values().map(Vec::len).sum();
        let attr_sizes: Vec<u32> = p.type_attr.iter().map(|e| e.len()).collect();
        let max_attrs = attr_sizes.iter().max().copied().unwrap_or(0);
        let mean_attrs = attr_sizes.iter().map(|&x| u64::from(x)).sum::<u64>() as f64
            / attr_sizes.len().max(1) as f64;
        println!(
            "{f}: {} bytes, read {n} in {el:?}; version {} config {:#x} mls {} unknown {:?}",
            bytes.len(),
            p.version,
            p.config,
            p.mls,
            p.unknown
        );
        println!(
            "  polcaps {:?} permissive {}",
            p.polcaps.iter().collect::<Vec<_>>(),
            p.permissive.len()
        );
        println!(
            "  commons {} classes {} roles {} types {} (attributes {attrs}, aliases {}) users {} bools {} sens {} cats {}",
            p.commons.len(),
            p.classes.len(),
            p.roles.len(),
            p.types.len(),
            p.type_names.len() - p.types.len(),
            p.users.len(),
            p.bools.len(),
            p.sens.len(),
            p.cats.len()
        );
        let cons: usize = p.classes.iter().map(|c| c.constraints.len()).sum();
        let vt: usize = p.classes.iter().map(|c| c.validatetrans.len()).sum();
        println!(
            "  avtab {} keys: allow {} auditallow {} auditdeny {} transition {} member {} change {} xperms keys {} xperm rules {xperm_rules}",
            p.te.len(),
            by_spec(policy::AVTAB_ALLOWED),
            by_spec(policy::AVTAB_AUDITALLOW),
            by_spec(policy::AVTAB_AUDITDENY),
            by_spec(policy::AVTAB_TRANSITION),
            by_spec(policy::AVTAB_MEMBER),
            by_spec(policy::AVTAB_CHANGE),
            by_spec(policy::AVTAB_XPERMS),
        );
        println!(
            "  conds {} constraints {cons} validatetrans {vt} role_trans {} role_allow {} filename_trans keys {} rules {ft} range_trans {} genfs {} ({} paths)",
            p.conds.len(),
            p.role_trans.len(),
            p.role_allow.len(),
            p.filename_trans.len(),
            p.range_trans.len(),
            p.genfs.len(),
            p.genfs.iter().map(|g| g.paths.len()).sum::<usize>()
        );
        println!(
            "  ocons {:?}",
            p.ocons.iter().map(Vec::len).collect::<Vec<_>>()
        );
        let longest = p
            .classes
            .iter()
            .flat_map(|c| c.constraints.iter().chain(&c.validatetrans))
            .map(|c| c.expr.len())
            .max();
        println!(
            "  permissive bits {:?}, su = {:?}",
            p.permissive.iter().collect::<Vec<_>>(),
            p.type_names.get(b"su".as_slice())
        );
        println!("  longest constraint expression {longest:?}");
        println!("  attributes per type: max {max_attrs} mean {mean_attrs:.1}");
        // The types and classes named in `SELINUX_POLICY_NAMES` (separated by `;`).
        let names = std::env::var("SELINUX_POLICY_NAMES").unwrap_or_default();
        for name in names.split(';').filter(|n| !n.is_empty()) {
            if let Some(&v) = p.type_names.get(name.as_bytes()) {
                println!("  {name}: {} attributes", p.type_attr[v as usize - 1].len());
            }
            if let Some(&v) = p.class_names.get(name.as_bytes()) {
                let c = &p.classes[v as usize - 1];
                println!(
                    "  class {name} = {v}: {} own perms, common {:?}, {} constraints",
                    c.perms.by_name.len(),
                    c.common,
                    c.constraints.len()
                );
            }
        }
    }
}

// ---- the review's cases ----

/// A check of no permission is refused, before a policy and after: a permission the kernel
/// names wrongly must never be a silent yes.
#[test]
fn a_check_of_no_permission_is_refused() {
    let mut s = Security::new();
    assert!(
        !s.has_perm(isid::KERNEL, isid::KERNEL, Class::File, 0)
            .allowed
    );
    s.load_policy(&write(&base())).unwrap();
    let init = sid(&mut s, "u:r:init:s0");
    let d = s.has_perm(init, init, Class::Process, 0);
    assert!(!d.allowed && d.audit.is_none());
}

/// `create` for a socket class gives the maker's type and role (Linux's socket classes take
/// them), where any other class takes the target's type under `object_r`.
#[test]
fn a_socket_takes_its_makers_type_and_role() {
    // `dir` (5) has no rule here; `tcp_socket` is 6.
    let mut spec = base();
    spec.classes.push(("tcp_socket", 0, vec!["create"], vec![]));
    let s = loaded(&spec);
    let make = |class| {
        s.compute_user(
            b"u:r:init:s0",
            b"u:object_r:file_t:s0",
            class,
            Kind::Transition,
            None,
        )
        .unwrap()
    };
    assert_eq!(make(6), b"u:r:init:s0");
    assert_eq!(make(5), b"u:object_r:file_t:s0");
}

/// The table is bounded by bytes too: contexts of many categories reach `ENOMEM` long before
/// the count does.
#[test]
fn the_table_is_bounded_in_bytes() {
    let mut spec = base();
    spec.cats = 20_000;
    let mut s = loaded(&spec);
    let mut made = 0usize;
    let err = loop {
        // Every category but one: each context near 2,500 bytes of words.
        let k = made + 2;
        let c = format!("u:r:init:s0-s0:c0.c{},c{}.c19999", k - 1, k + 1);
        match s.context_to_sid(c.as_bytes()) {
            Ok(_) => made += 1,
            Err(e) => break e,
        }
    };
    assert_eq!(err, Errno::ENOMEM);
    assert!((1_000..crate::SIDS_MAX).contains(&made), "{made}");
    // What is held still answers, and a label past the bound is unlabeled.
    let init = sid(&mut s, "u:r:init:s0");
    assert_eq!(s.sid_to_context(init), b"u:r:init:s0");
    assert_eq!(
        s.label_to_sid(b"u:object_r:file_t:s0-s0:c0.c19000", isid::FILE),
        isid::UNLABELED
    );
}

/// A genfs path or file system given twice is refused, found once the paths are sorted.
#[test]
fn a_genfs_path_given_twice_is_refused() {
    let mut spec = base();
    spec.genfs.push(("proc", "/sys", 0, 1, 1, 6));
    assert!(Security::new().load_policy(&write(&spec)).is_err());
    let mut spec = base();
    spec.genfs.push(("proc", "/x", 0, 1, 1, 6));
    spec.genfs.push(("proc", "/x", 3, 1, 1, 6));
    assert!(Security::new().load_policy(&write(&spec)).is_ok());
}

/// A refusal asked for `access(2)` is audited as any other, unless the policy does not audit
/// `audit_access` for the pair; a refusal asked otherwise is audited all the same.
#[test]
fn a_dontaudit_of_audit_access_quiets_access_probes() {
    let mut spec = base();
    // `file`'s own permissions gain `audit_access` (its ninth bit in this policy).
    spec.classes[2].2.push("audit_access");
    let mut s = loaded(&spec);
    let sm = sid(&mut s, "u:r:sm:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    let write = Class::File.bit("write").unwrap();
    let probe = Class::File.bit("audit_access").unwrap();
    let d = s.has_perm_access(sm, file, Class::File, write, probe);
    assert!(!d.allowed && d.audit.is_some_and(|a| a.denied && a.perms == ["write"]));
    // dontaudit sm file_t:file audit_access;
    spec.rules.push((4, 6, 3, 4, !(1 << 8)));
    let mut s = loaded(&spec);
    let sm = sid(&mut s, "u:r:sm:s0");
    let file = sid(&mut s, "u:object_r:file_t:s0");
    let d = s.has_perm_access(sm, file, Class::File, write, probe);
    assert_eq!((d.allowed, d.audit), (false, None));
    let d = s.has_perm(sm, file, Class::File, write);
    assert!(!d.allowed && d.audit.is_some());
}
