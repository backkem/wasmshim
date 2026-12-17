//! The hierarchy's laws over random sequences of operations, and its refusals as examples.

use super::*;
use alloc::vec;

/// A xorshift generator: the same sequences every run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Option<T> {
        if items.is_empty() {
            return None;
        }
        items.get(self.below(items.len())).copied()
    }
}

fn groups(h: &Hierarchy) -> Vec<GroupId> {
    h.groups.keys().copied().collect()
}

fn text(h: &Hierarchy, g: GroupId, f: File) -> String {
    String::from_utf8(h.read(g, f).unwrap()).unwrap()
}

/// Each group's `cgroup.events`: populated, and frozen by its own `cgroup.freeze` or an
/// ancestor's (found from the parts).
fn populated(h: &Hierarchy) -> BTreeMap<GroupId, (bool, bool)> {
    h.groups
        .iter()
        .map(|(&g, group)| {
            let mut frozen = false;
            let mut at = Some(g);
            while let Some(a) = at {
                frozen |= h.groups[&a].freeze;
                at = h.groups[&a].parent;
            }
            (g, (group.subtree_tasks != 0, frozen))
        })
        .collect()
}

/// Every invariant a hierarchy keeps, checked from its parts.
fn check(h: &Hierarchy) {
    assert!(h.groups.len() <= MAX_GROUPS);
    assert!(h.groups.contains_key(&GroupId::ROOT));
    let freezing = h.groups.values().filter(|g| g.freeze).count();
    assert_eq!(h.freezing as usize, freezing, "the count of frozen groups");
    assert_eq!(h.any_frozen(), freezing != 0);
    for (&id, g) in &h.groups {
        assert!(id.0 < h.next);
        // The kept state is the walk to the root.
        let mut walk = false;
        let mut at = Some(id);
        while let Some(a) = at {
            walk |= h.groups[&a].freeze;
            at = h.groups[&a].parent;
        }
        assert_eq!(g.frozen, walk, "the frozen state of {id:?}");
        // The tree: a parent below the child's id, listing the child under its name.
        match g.parent {
            None => assert_eq!(id, GroupId::ROOT),
            Some(p) => {
                assert!(p < id);
                assert_eq!(h.groups[&p].children.get(&g.name), Some(&id));
                assert!(valid_name(&g.name));
                let clash = File::by_name(&g.name).is_some_and(|f| h.has_file(p, f));
                assert!(!clash, "a group named as a file of its parent");
            }
        }
        for (name, c) in &g.children {
            assert_eq!(h.groups[c].parent, Some(id));
            assert_eq!(&h.groups[c].name, name);
        }
        // Controllers come from the parent.
        assert_eq!(g.subtree_control & !h.controllers(id), 0);
        if h.has_pids(id) {
            assert!(g.pids_peak >= g.subtree_tasks, "the peak of {id:?}");
            assert!(g.pids_events_local_max <= g.pids_events_max);
        } else {
            let state = (
                g.pids_max,
                g.pids_peak,
                g.pids_events_max,
                g.pids_events_local_max,
            );
            assert_eq!(state, (None, 0, 0, 0));
        }
        // Members agree with the maps.
        let mut threads = 0;
        for p in &g.procs {
            assert_eq!(h.procs[p].group, id);
            threads += h.procs[p].threads.len() as u64;
        }
        assert_eq!(g.threads, threads, "the threads of {id:?}");
    }
    // Each group's count is the threads of its subtree.
    let mut below: BTreeMap<GroupId, u64> = BTreeMap::new();
    for (&id, g) in &h.groups {
        let mut at = Some(id);
        while let Some(a) = at {
            *below.entry(a).or_default() += g.threads;
            at = h.parent(a);
        }
    }
    for (&id, g) in &h.groups {
        assert_eq!(g.subtree_tasks, below[&id], "the count of {id:?}");
    }
    for (&t, &p) in &h.tasks {
        assert!(h.procs[&p].threads.contains(&t));
        // An id is one task's: a thread never has another process's.
        assert!(!h.procs.contains_key(&t) || t == p);
    }
    for (&p, proc_) in &h.procs {
        assert!(h.groups[&proc_.group].procs.contains(&p));
        assert!(!proc_.threads.is_empty(), "process {p} without a thread");
        assert!(proc_.threads.iter().all(|t| h.tasks.get(t) == Some(&p)));
    }
}

/// Every group's `pids.events.local`, summed.
fn local_events(h: &Hierarchy) -> u64 {
    h.groups.values().map(|g| g.pids_events_local_max).sum()
}

/// Whether a new task in `g` fits, from the files alone.
fn fits(h: &Hierarchy, g: GroupId) -> bool {
    let mut at = Some(g);
    while let Some(a) = at {
        if h.has_file(a, File::PidsMax) {
            let max = text(h, a, File::PidsMax);
            let cur: u64 = text(h, a, File::PidsCurrent).trim().parse().unwrap();
            if max.trim() != "max" && cur >= max.trim().parse::<u64>().unwrap() {
                return false;
            }
        }
        at = h.parent(a);
    }
    true
}

/// One random operation, with the laws an operation keeps checked around it.
fn step(h: &mut Hierarchy, r: &mut Rng, next_id: &mut u32) {
    let gs = groups(h);
    let g = r.pick(&gs).unwrap();
    let pids: Vec<u32> = h.procs.keys().copied().collect();
    let tids: Vec<u32> = h.tasks.keys().copied().collect();
    let before = populated(h);
    h.take_changes();
    match r.below(13) {
        0 | 1 => {
            let names: [&[u8]; 8] = [
                b"a",
                b"b",
                b"c",
                b"d",
                b"e",
                b"f",
                b"pids.max",
                b"pids.peak",
            ];
            let name = names[r.below(names.len())];
            let _ = h.mkdir(g, name);
        }
        2 => {
            let _ = h.rmdir(g);
        }
        3 | 4 => {
            let id = *next_id;
            let fit = fits(h, g);
            let local = local_events(h);
            let got = h.new_process(id, g);
            assert_eq!(got.is_ok(), fit, "pids.max decides a new process");
            if got.is_ok() {
                *next_id += 1;
            } else {
                assert_eq!(got, Err(Errno::EAGAIN));
                assert_eq!(local_events(h), local + 1, "one group's limit refused it");
            }
        }
        5 => {
            if let Some(p) = r.pick(&pids) {
                let id = *next_id;
                let at = h.group_of(p).unwrap();
                let fit = fits(h, at);
                let got = h.new_thread(id, p);
                assert_eq!(got.is_ok(), fit, "pids.max decides a new thread");
                if got.is_ok() {
                    *next_id += 1;
                }
            }
        }
        6 | 7 => {
            if let Some(t) = r.pick(&tids) {
                h.exit_task(t);
            }
        }
        8 => {
            if let Some(p) = r.pick(&pids) {
                let _ = h.attach(p, g);
            }
        }
        9 => {
            let word: &[u8] = if r.below(2) == 0 { b"+pids" } else { b"-pids" };
            let _ = h.write(g, File::SubtreeControl, word);
        }
        11 => {
            let value: &[u8] = if r.below(2) == 0 { b"1" } else { b"0" };
            let _ = h.write(g, File::Freeze, value);
        }
        10 => {
            let value = match r.below(4) {
                0 => b"max".to_vec(),
                n => alloc::format!("{}", n - 1).into_bytes(),
            };
            let _ = h.write(g, File::PidsMax, &value);
        }
        _ => {
            let meta = Meta {
                uid: r.below(3) as u32,
                gid: 0,
                mode: 0o700,
                label: (r.below(2) == 0).then(|| b"u:object_r:cgroup:s0".to_vec()),
            };
            let file = r.pick(&FILES).filter(|_| r.below(2) == 0);
            let _ = h.set_meta(g, file, meta);
        }
    }
    check(h);
    // Exactly the groups whose `populated` or `frozen` flipped (the root has no cgroup.events)
    // are told.
    let after = populated(h);
    let flipped: BTreeSet<GroupId> = after
        .iter()
        .filter(|&(&g, &now)| g != GroupId::ROOT && before.get(&g).is_some_and(|&b| b != now))
        .map(|(&g, _)| g)
        .collect();
    let told: BTreeSet<GroupId> = h
        .changes
        .iter()
        .filter(|&&(_, f)| f == File::Events)
        .map(|&(g, _)| g)
        .collect();
    assert_eq!(told, flipped, "cgroup.events changes");
    assert!(h.changes.iter().all(|&(g, f)| h.has_file(g, f)));
}

#[test]
fn every_operation_keeps_the_laws() {
    for seed in 1..=64u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut h = Hierarchy::new();
        let mut id = 1;
        for _ in 0..250 {
            step(&mut h, &mut r, &mut id);
        }
    }
}

#[test]
fn bytes_round_trip_and_are_canonical() {
    for seed in 1..=24u64 {
        let mut r = Rng(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) | 1);
        let mut h = Hierarchy::new();
        let mut id = 1;
        for _ in 0..r.below(250) {
            step(&mut h, &mut r, &mut id);
        }
        h.take_changes();
        let bytes = h.encode();
        let back = Hierarchy::decode(&bytes).unwrap();
        assert_eq!(back, h);
        // Every change of one byte, and every cut, is refused or read as the one encoding.
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 1 << r.below(8);
            if let Ok(d) = Hierarchy::decode(&b) {
                assert_eq!(d.encode(), b, "a second encoding at byte {i}");
                check(&d);
            }
            assert!(Hierarchy::decode(&bytes[..i]).is_err());
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(Hierarchy::decode(&longer).is_err());
    }
}

#[test]
fn random_bytes_never_panic() {
    let mut r = Rng(0x1234_5678_9abc_def1);
    for _ in 0..20_000 {
        let len = r.below(96);
        let mut b: Vec<u8> = (0..len).map(|_| r.next() as u8).collect();
        if r.below(2) == 0 && b.len() >= 5 {
            b[..5].copy_from_slice(b"CGv2\x01");
        }
        if let Ok(h) = Hierarchy::decode(&b) {
            check(&h);
            assert_eq!(h.encode(), b);
        }
    }
}

#[test]
fn a_group_is_made_and_removed() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    assert_eq!(h.path(a), b"/a");
    assert_eq!(h.path(GroupId::ROOT), b"/");
    let b = h.mkdir(a, b"b").unwrap();
    assert_eq!(h.path(b), b"/a/b");
    assert_eq!(h.child(a, b"b"), Some(b));
    assert_eq!(h.mkdir(a, b"b"), Err(Errno::EEXIST));
    assert_eq!(h.mkdir(a, b"."), Err(Errno::EEXIST));
    assert_eq!(h.mkdir(a, b".."), Err(Errno::EEXIST));
    // A file's name is taken only where the file is: `a` has cgroup.procs, and no pids.max
    // as its parent enables nothing. A group of that name then keeps pids from `a`'s
    // children: their pids.max could not be made.
    assert_eq!(h.mkdir(a, b"cgroup.procs"), Err(Errno::EEXIST));
    let odd = h.mkdir(a, b"pids.max").unwrap();
    assert_eq!(
        h.write(GroupId::ROOT, File::SubtreeControl, b"+pids"),
        Err(Errno::EEXIST)
    );
    assert_eq!(text(&h, GroupId::ROOT, File::SubtreeControl), "\n");
    h.rmdir(odd).unwrap();
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    assert_eq!(
        h.mkdir(a, b"pids.max"),
        Err(Errno::EEXIST),
        "`a` has it now"
    );
    h.write(GroupId::ROOT, File::SubtreeControl, b"-pids")
        .unwrap();
    assert_eq!(h.mkdir(a, b"x/y"), Err(Errno::EINVAL));
    assert_eq!(h.mkdir(a, b"x\ny"), Err(Errno::EINVAL));
    assert_eq!(h.mkdir(a, b""), Err(Errno::EINVAL));
    assert_eq!(h.mkdir(a, &[b'n'; 256]), Err(Errno::ENAMETOOLONG));
    assert!(h.mkdir(a, &[b'n'; 255]).is_ok());
    assert_eq!(h.rmdir(a), Err(Errno::EBUSY), "a group with children");
    assert_eq!(h.rmdir(GroupId::ROOT), Err(Errno::EBUSY));
    h.new_process(1, b).unwrap();
    assert_eq!(h.rmdir(b), Err(Errno::EBUSY), "a group with a process");
    h.exit_task(1);
    h.rmdir(b).unwrap();
    assert_eq!(h.rmdir(b), Err(Errno::ENOENT));
    assert_eq!(h.mkdir(b, b"c"), Err(Errno::ENOENT));
    // A removed group's id is not given again.
    let b2 = h.mkdir(a, b"b").unwrap();
    assert_ne!(b2, b);
}

#[test]
fn groups_stop_at_the_bound() {
    let mut h = Hierarchy::new();
    for i in 1..MAX_GROUPS {
        h.mkdir(GroupId::ROOT, alloc::format!("g{i}").as_bytes())
            .unwrap();
    }
    assert_eq!(h.mkdir(GroupId::ROOT, b"one-more"), Err(Errno::EAGAIN));
    let g = h.child(GroupId::ROOT, b"g1").unwrap();
    h.rmdir(g).unwrap();
    assert!(h.mkdir(GroupId::ROOT, b"one-more").is_ok());
    let back = Hierarchy::decode(&h.encode()).unwrap();
    assert_eq!(back, h);
}

#[test]
fn a_directory_lists_its_files_and_children() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let names = |h: &Hierarchy, g| -> Vec<String> {
        h.entries(g)
            .into_iter()
            .map(|(n, _)| String::from_utf8(n).unwrap())
            .collect()
    };
    assert_eq!(
        names(&h, GroupId::ROOT),
        [
            "cgroup.controllers",
            "cgroup.procs",
            "cgroup.stat",
            "cgroup.subtree_control",
            "cgroup.threads",
            "a"
        ]
    );
    assert_eq!(names(&h, a).len(), 9);
    assert!(!h.has_file(a, File::PidsMax));
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    assert!(h.has_file(a, File::PidsMax));
    assert_eq!(names(&h, a).len(), 14);
    assert!(
        h.entries(GroupId::ROOT)
            .iter()
            .any(|e| e == &(b"a".to_vec(), true))
    );
    // The root never has pids' files or the files of a child group.
    assert!(!h.has_file(GroupId::ROOT, File::PidsMax));
    assert_eq!(h.read(GroupId::ROOT, File::Events), Err(Errno::ENOENT));
}

#[test]
fn files_read_as_linux_writes_them() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    h.new_process(7, a).unwrap();
    h.new_thread(9, 7).unwrap();
    h.new_process(3, a).unwrap();
    assert_eq!(text(&h, a, File::Procs), "3\n7\n");
    assert_eq!(text(&h, a, File::Threads), "3\n7\n9\n");
    assert_eq!(text(&h, GroupId::ROOT, File::Controllers), "pids\n");
    assert_eq!(text(&h, a, File::Controllers), "\n");
    assert_eq!(text(&h, a, File::SubtreeControl), "\n");
    assert_eq!(text(&h, a, File::Events), "populated 1\nfrozen 0\n");
    assert_eq!(text(&h, b, File::Events), "populated 0\nfrozen 0\n");
    assert_eq!(text(&h, a, File::Type), "domain\n");
    assert_eq!(
        text(&h, GroupId::ROOT, File::Stat),
        "nr_descendants 2\nnr_subsys_pids 1\nnr_dying_descendants 0\nnr_dying_subsys_pids 0\n"
    );
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    h.write(a, File::SubtreeControl, b"+pids").unwrap();
    // Each group with the controller counts, the root always (Linux 6.12, since 6.11).
    assert_eq!(
        text(&h, GroupId::ROOT, File::Stat),
        "nr_descendants 2\nnr_subsys_pids 3\nnr_dying_descendants 0\nnr_dying_subsys_pids 0\n"
    );
    assert_eq!(
        text(&h, a, File::Stat),
        "nr_descendants 1\nnr_subsys_pids 2\nnr_dying_descendants 0\nnr_dying_subsys_pids 0\n"
    );
    h.write(a, File::SubtreeControl, b"-pids").unwrap();
    h.write(GroupId::ROOT, File::SubtreeControl, b"-pids")
        .unwrap();
    assert_eq!(h.read(a, File::Kill), Err(Errno::EINVAL));
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    assert_eq!(text(&h, a, File::PidsMax), "max\n");
    assert_eq!(text(&h, a, File::PidsCurrent), "3\n");
    assert_eq!(text(&h, a, File::PidsEvents), "max 0\n");
}

#[test]
fn subtree_control_takes_pids_alone() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    let r = GroupId::ROOT;
    for word in [
        &b"+memory"[..],
        b"+cpu",
        b"+io",
        b"+cpuset",
        b"+nonsense",
        b"pids",
        b"*pids",
    ] {
        assert_eq!(h.write(r, File::SubtreeControl, word), Err(Errno::EINVAL));
    }
    // Nothing of a refused write is taken.
    assert_eq!(
        h.write(r, File::SubtreeControl, b"+pids +memory"),
        Err(Errno::EINVAL)
    );
    assert_eq!(text(&h, r, File::SubtreeControl), "\n");
    // Not offered to `a` yet.
    assert_eq!(
        h.write(a, File::SubtreeControl, b"+pids"),
        Err(Errno::ENOENT)
    );
    h.write(r, File::SubtreeControl, b"  +pids\n").unwrap();
    // The last word for a name counts; an empty write changes nothing.
    h.write(a, File::SubtreeControl, b"-pids +pids").unwrap();
    assert_eq!(text(&h, a, File::SubtreeControl), "pids\n");
    h.write(a, File::SubtreeControl, b"").unwrap();
    assert_eq!(text(&h, a, File::SubtreeControl), "pids\n");
    // A child enables it, so its parent cannot take it away.
    h.write(b, File::SubtreeControl, b"+pids").unwrap();
    assert_eq!(
        h.write(a, File::SubtreeControl, b"-pids"),
        Err(Errno::EBUSY)
    );
    h.write(b, File::SubtreeControl, b"-pids").unwrap();
    h.write(a, File::SubtreeControl, b"-pids").unwrap();
    // `pids` is a threaded controller: a group with a process gives it out (Linux 6.12).
    h.new_process(1, a).unwrap();
    h.write(a, File::SubtreeControl, b"+pids").unwrap();
    h.new_process(2, r).unwrap();
    h.write(r, File::SubtreeControl, b"-pids +pids").unwrap();
}

#[test]
fn processes_where_pids_is_given_out() {
    // "No internal processes" binds domain controllers alone; `pids` is threaded, so a group
    // that gives it out still takes processes (Linux 6.12).
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    h.write(a, File::SubtreeControl, b"+pids").unwrap();
    h.new_process(1, a).unwrap();
    h.new_process(2, b).unwrap();
    h.attach(2, a).unwrap();
    h.attach(1, b).unwrap();
    assert_eq!(text(&h, a, File::Procs), "2\n");
    h.take_changes();
    let back = Hierarchy::decode(&h.encode()).unwrap();
    assert_eq!(back, h);
}

#[test]
fn pids_max_refuses_past_it_and_counts() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    assert_eq!(h.write(a, File::PidsMax, b"2"), Err(Errno::ENOENT));
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    h.write(a, File::PidsMax, b"2\n").unwrap();
    h.write(a, File::SubtreeControl, b"+pids").unwrap();
    h.new_process(1, b).unwrap();
    h.new_thread(2, 1).unwrap();
    h.take_changes();
    // The limit above refuses one more anywhere below it.
    assert_eq!(h.new_thread(3, 1), Err(Errno::EAGAIN));
    assert_eq!(h.new_process(3, b), Err(Errno::EAGAIN));
    // Counted where the limit is and above it, not in `b`, below.
    assert_eq!(text(&h, a, File::PidsEvents), "max 2\n");
    assert_eq!(text(&h, a, File::PidsEventsLocal), "max 2\n");
    assert_eq!(text(&h, b, File::PidsEvents), "max 0\n");
    assert_eq!(
        h.take_changes(),
        BTreeSet::from([(a, File::PidsEvents), (a, File::PidsEventsLocal)])
    );
    // `b`'s own limit refusing: `b` counts it in both files, `a` in pids.events.
    h.write(b, File::PidsMax, b"2").unwrap();
    assert_eq!(h.new_thread(3, 1), Err(Errno::EAGAIN));
    assert_eq!(text(&h, b, File::PidsEventsLocal), "max 1\n");
    assert_eq!(text(&h, b, File::PidsEvents), "max 1\n");
    assert_eq!(text(&h, a, File::PidsEvents), "max 3\n");
    assert_eq!(text(&h, a, File::PidsEventsLocal), "max 2\n");
    // The refusals by `a`'s limit raised `b`'s peak; its own limit refused before it.
    assert_eq!(text(&h, b, File::PidsPeak), "3\n");
    h.take_changes();
    // A move is never refused: the count may stand above the limit.
    h.new_process(5, GroupId::ROOT).unwrap();
    h.attach(5, b).unwrap();
    assert_eq!(text(&h, a, File::PidsCurrent), "3\n");
    h.exit_task(2);
    h.exit_task(5);
    h.new_thread(6, 1).unwrap();
    // max, in kstrtoll's forms, and the refusals.
    h.write(b, File::PidsMax, b"0x10").unwrap();
    assert_eq!(text(&h, b, File::PidsMax), "16\n");
    h.write(b, File::PidsMax, b"010").unwrap();
    assert_eq!(text(&h, b, File::PidsMax), "8\n");
    h.write(b, File::PidsMax, b"max").unwrap();
    assert_eq!(text(&h, b, File::PidsMax), "max\n");
    for bad in [&b"-1"[..], b"\n", b"1x", b"MAX", b"4194305"] {
        assert_eq!(
            h.write(b, File::PidsMax, bad),
            Err(Errno::EINVAL),
            "{bad:?}"
        );
    }
    // The overflow is found before what follows the digits (Linux 6.12).
    for big in [&b"99999999999999999999"[..], b"99999999999999999999x"] {
        assert_eq!(
            h.write(b, File::PidsMax, big),
            Err(Errno::ERANGE),
            "{big:?}"
        );
    }
    h.write(b, File::PidsMax, b"4194304").unwrap();
    // `a` gives pids to `b`, so the root cannot take it away; `a` can, processes or not.
    assert_eq!(
        h.write(GroupId::ROOT, File::SubtreeControl, b"-pids"),
        Err(Errno::EBUSY)
    );
    h.write(a, File::SubtreeControl, b"-pids").unwrap();
    assert!(!h.has_file(b, File::PidsMax));
    assert_eq!(text(&h, a, File::PidsCurrent), "2\n");
}

#[test]
fn a_controller_turned_off_and_on_starts_afresh() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    h.write(a, File::PidsMax, b"0").unwrap();
    h.new_process(1, GroupId::ROOT).unwrap();
    assert_eq!(h.new_process(2, a), Err(Errno::EAGAIN));
    h.set_meta(
        a,
        Some(File::PidsMax),
        Meta {
            uid: 5,
            gid: 5,
            mode: 0o600,
            label: None,
        },
    )
    .unwrap();
    h.write(GroupId::ROOT, File::SubtreeControl, b"-pids")
        .unwrap();
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    assert_eq!(text(&h, a, File::PidsMax), "max\n");
    assert_eq!(text(&h, a, File::PidsEvents), "max 0\n");
    assert_eq!(h.meta(a, Some(File::PidsMax)).uid, 0);
    h.new_process(2, a).unwrap();
}

#[test]
fn writes_to_procs_and_threads_are_commands() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(GroupId::ROOT, b"b").unwrap();
    assert_eq!(h.write(a, File::Procs, b"42\n"), Ok(Command::Attach(42)));
    assert_eq!(h.write(a, File::Procs, b"0"), Ok(Command::Attach(0)));
    assert_eq!(
        h.write(a, File::Threads, b"7"),
        Ok(Command::AttachThread(7))
    );
    for bad in [&b"x"[..], b"-1", b"4294967296", b"2147483648", b"1 2"] {
        assert_eq!(h.write(a, File::Procs, bad), Err(Errno::EINVAL), "{bad:?}");
    }
    h.new_process(1, a).unwrap();
    h.new_thread(2, 1).unwrap();
    assert_eq!(h.attach(9, b), Err(Errno::ESRCH));
    // A thread's process moves whole.
    h.attach(h.process_of(2).unwrap(), b).unwrap();
    assert_eq!(text(&h, b, File::Threads), "1\n2\n");
    assert_eq!(text(&h, a, File::Threads), "");
    assert_eq!(h.attach_thread(2, b), Ok(()));
    assert_eq!(h.attach_thread(2, a), Err(Errno::EOPNOTSUPP));
    assert_eq!(h.attach_thread(9, a), Err(Errno::ESRCH));
}

#[test]
fn kill_and_type() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    h.new_process(1, a).unwrap();
    h.new_process(2, b).unwrap();
    h.new_process(3, GroupId::ROOT).unwrap();
    assert_eq!(h.write(a, File::Kill, b"1\n"), Ok(Command::Kill));
    assert_eq!(h.subtree_procs(a), [1, 2]);
    assert_eq!(h.write(a, File::Kill, b"0"), Err(Errno::ERANGE));
    assert_eq!(h.write(a, File::Kill, b"2"), Err(Errno::ERANGE));
    assert_eq!(h.write(a, File::Kill, b"yes"), Err(Errno::EINVAL));
    // An int: past it, out of range before it is compared with 1.
    assert_eq!(h.write(a, File::Kill, b"4294967297"), Err(Errno::ERANGE));
    assert_eq!(h.write(a, File::Kill, b"-1"), Err(Errno::ERANGE));
    assert_eq!(h.write(GroupId::ROOT, File::Kill, b"1"), Err(Errno::ENOENT));
    assert_eq!(h.write(a, File::Type, b"threaded"), Err(Errno::EOPNOTSUPP));
    assert_eq!(h.write(a, File::Type, b"domain"), Err(Errno::EINVAL));
    for f in [File::Controllers, File::Events, File::Stat] {
        assert!(!f.writable());
        assert_eq!(h.write(a, f, b"1"), Err(Errno::EINVAL));
    }
    assert!(!File::Kill.readable());
    assert_eq!(File::Kill.default_mode(), 0o200);
}

#[test]
fn a_long_write_is_refused() {
    let mut h = Hierarchy::new();
    let mut long = vec![b' '; WRITE_MAX];
    long.extend_from_slice(b"+pids");
    assert_eq!(
        h.write(GroupId::ROOT, File::SubtreeControl, &long),
        Err(Errno::E2BIG)
    );
    long.truncate(WRITE_MAX);
    assert_eq!(
        h.write(GroupId::ROOT, File::SubtreeControl, &long),
        Ok(Command::Done)
    );
}

#[test]
fn events_change_when_populated_does() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    let c = h.mkdir(GroupId::ROOT, b"c").unwrap();
    h.take_changes();
    h.new_process(1, b).unwrap();
    assert_eq!(
        h.take_changes(),
        BTreeSet::from([(a, File::Events), (b, File::Events)])
    );
    h.new_thread(2, 1).unwrap();
    assert!(h.take_changes().is_empty(), "populated already");
    h.attach(1, c).unwrap();
    assert_eq!(
        h.take_changes(),
        BTreeSet::from([(a, File::Events), (b, File::Events), (c, File::Events)])
    );
    h.exit_task(1);
    assert!(h.take_changes().is_empty());
    h.exit_task(2);
    assert_eq!(h.take_changes(), BTreeSet::from([(c, File::Events)]));
    assert_eq!(h.group_of(1), None);
}

#[test]
fn owners_modes_and_labels_are_kept() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    assert_eq!(h.meta(GroupId::ROOT, None).mode, 0o555);
    assert_eq!(h.meta(a, None).mode, 0o755);
    assert_eq!(h.meta(a, Some(File::Kill)).mode, 0o200);
    assert_eq!(h.meta(a, Some(File::Procs)).mode, 0o644);
    assert_eq!(h.meta(a, Some(File::Events)).mode, 0o444);
    let m = Meta {
        uid: 1000,
        gid: 1000,
        mode: 0o775,
        label: Some(b"u:object_r:x:s0".to_vec()),
    };
    h.set_meta(a, None, m.clone()).unwrap();
    h.set_meta(a, Some(File::Procs), m.clone()).unwrap();
    assert_eq!(h.meta(a, None), m);
    assert_eq!(h.meta(a, Some(File::Procs)), m);
    assert_eq!(
        h.set_meta(a, Some(File::PidsMax), m.clone()),
        Err(Errno::ENOENT)
    );
    assert_eq!(
        h.set_meta(
            a,
            None,
            Meta {
                mode: 0o10000,
                ..m.clone()
            }
        ),
        Err(Errno::EINVAL)
    );
    assert_eq!(
        h.set_meta(
            a,
            None,
            Meta {
                label: Some(vec![b'x'; LABEL_MAX + 1]),
                ..m.clone()
            }
        ),
        Err(Errno::E2BIG)
    );
    let back = Hierarchy::decode(&h.encode()).unwrap();
    assert_eq!(back.meta(a, Some(File::Procs)), m);
}

#[test]
fn a_task_is_held_once() {
    let mut h = Hierarchy::new();
    h.new_process(1, GroupId::ROOT).unwrap();
    assert_eq!(h.new_process(1, GroupId::ROOT), Err(Errno::EEXIST));
    assert_eq!(h.new_thread(1, 1), Err(Errno::EEXIST));
    h.new_thread(2, 1).unwrap();
    assert_eq!(h.new_process(2, GroupId::ROOT), Err(Errno::EEXIST));
    assert_eq!(h.new_thread(3, 9), Err(Errno::ESRCH));
    assert_eq!(h.new_process(3, GroupId(77)), Err(Errno::ENOENT));
    // The first thread may end before the others: the process stays.
    h.exit_task(1);
    assert_eq!(h.group_of(1), Some(GroupId::ROOT));
    assert_eq!(text(&h, GroupId::ROOT, File::Procs), "1\n");
    h.exit_task(2);
    assert_eq!(text(&h, GroupId::ROOT, File::Procs), "");
    h.exit_task(2);
}

#[test]
fn numbers_are_read_as_kstrtoll_reads_them() {
    assert_eq!(kstrtoll(b"0"), Ok(0));
    assert_eq!(kstrtoll(b"10"), Ok(10));
    assert_eq!(kstrtoll(b"010"), Ok(8));
    assert_eq!(kstrtoll(b"0x1f"), Ok(31));
    assert_eq!(kstrtoll(b"0X1F"), Ok(31));
    assert_eq!(kstrtoll(b"+5"), Ok(5));
    assert_eq!(kstrtoll(b"-5"), Ok(-5));
    assert_eq!(kstrtoll(b"9223372036854775807"), Ok(i64::MAX));
    assert_eq!(kstrtoll(b"-9223372036854775808"), Ok(i64::MIN));
    for bad in [&b""[..], b"-", b"0x", b"08", b"1 ", b" 1", b"1e3"] {
        assert_eq!(kstrtoll(bad), Err(Errno::EINVAL), "{bad:?}");
    }
    for big in [
        &b"9223372036854775808"[..],
        b"99999999999999999999x",
        b"99999999999999999999x9",
        b"-9223372036854775809",
        b"0x8000000000000000",
    ] {
        assert_eq!(kstrtoll(big), Err(Errno::ERANGE), "{big:?}");
    }
    assert_eq!(kstrtoint(b"2147483647"), Ok(i32::MAX));
    assert_eq!(kstrtoint(b"2147483648"), Err(Errno::ERANGE));
    assert_eq!(kstrtoint(b"x"), Err(Errno::EINVAL));
    assert_eq!(strip(b" \t\n1\n\n"), b"1");
    assert_eq!(strip(b"   "), b"");
}

#[test]
fn bytes_that_no_hierarchy_has_are_refused() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    h.new_process(1, a).unwrap();
    let good = h.encode();
    assert!(Hierarchy::decode(&good).is_ok());
    assert!(Hierarchy::decode(b"").is_err());
    assert!(Hierarchy::decode(b"CGv2\x02").is_err());
    // The name of `a` made a file's name, `/` or empty.
    let at = good
        .windows(5)
        .position(|w| w == [1, 0, 0, 0, b'a'])
        .unwrap()
        + 4;
    for name in [b'/', b'\n', 0] {
        let mut b = good.clone();
        b[at] = name;
        assert!(Hierarchy::decode(&b).is_err(), "name {name}");
    }
}

#[test]
fn a_thread_never_has_another_process_id() {
    let mut h = Hierarchy::new();
    h.new_process(1, GroupId::ROOT).unwrap();
    h.new_process(3, GroupId::ROOT).unwrap();
    h.new_thread(4, 3).unwrap();
    // Process 3 lives on in thread 4 after its first thread ends; its id stays its own.
    h.exit_task(3);
    assert_eq!(h.group_of(3), Some(GroupId::ROOT));
    assert_eq!(h.new_thread(3, 1), Err(Errno::EEXIST));
    assert_eq!(h.new_process(3, GroupId::ROOT), Err(Errno::EEXIST));
    // The same, written as bytes: a thread 3 of process 1 beside a process 3.
    let mut h = Hierarchy::new();
    h.new_process(1, GroupId::ROOT).unwrap();
    h.new_process(3, GroupId::ROOT).unwrap();
    h.new_thread(4, 3).unwrap();
    let mut bytes = h.encode();
    let task = [3, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0, 3, 0, 0, 0];
    let at = bytes.len() - task.len();
    assert_eq!(bytes[at..], task);
    bytes[at + 4] = 1;
    assert_eq!(
        Hierarchy::decode(&bytes),
        Err(DecodeError("a thread with another process's id"))
    );
}

#[test]
fn ids_and_files_have_numbers_that_name_them_again() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    assert_eq!(GroupId::from_raw(a.raw()), a);
    let codes: BTreeSet<u8> = FILES.into_iter().map(File::code).collect();
    assert_eq!(codes.len(), FILES.len(), "one number per file");
    for f in FILES {
        assert_eq!(File::from_code(f.code()), Some(f));
    }
    assert_eq!(File::from_code(0), None);
    // A number no group has answers as a removed group does.
    let gone = GroupId::from_raw(a.raw() + 1);
    assert!(!h.exists(gone));
    assert_eq!(h.read(gone, File::Procs), Err(Errno::ENOENT));
}

#[test]
fn a_refused_task_counts_in_the_peaks_below_the_limit() {
    // Linux charges from the task's group up and stops at the limit that refuses it: the
    // groups below that limit saw the task in their peak (Linux 6.12: b's peak 3, a's 2).
    let mut h = Hierarchy::new();
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    h.write(a, File::SubtreeControl, b"+pids").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    h.write(a, File::PidsMax, b"2").unwrap();
    h.new_process(1, b).unwrap();
    h.new_thread(2, 1).unwrap();
    assert_eq!(h.new_process(3, b), Err(Errno::EAGAIN));
    assert_eq!(text(&h, b, File::PidsPeak), "3\n");
    assert_eq!(text(&h, a, File::PidsPeak), "2\n");
    assert_eq!(text(&h, b, File::PidsCurrent), "2\n");
    assert_eq!(h.new_thread(3, 1), Err(Errno::EAGAIN));
    assert_eq!(text(&h, b, File::PidsPeak), "3\n");
}

#[test]
fn a_write_of_no_bytes_changes_nothing() {
    // Linux 6.12 answered 0 for an empty write to cgroup.procs, cgroup.kill and pids.max.
    let mut h = Hierarchy::new();
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    h.write(a, File::PidsMax, b"8").unwrap();
    let before = h.encode();
    for f in [
        File::Procs,
        File::Threads,
        File::Kill,
        File::PidsMax,
        File::SubtreeControl,
    ] {
        assert_eq!(h.write(a, f, b""), Ok(Command::Done), "{f:?}");
    }
    assert_eq!(h.encode(), before);
    assert_eq!(h.write(GroupId::ROOT, File::Kill, b""), Err(Errno::ENOENT));
}

#[test]
fn freezing_reaches_every_group_below() {
    let mut h = Hierarchy::new();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let b = h.mkdir(a, b"b").unwrap();
    let c = h.mkdir(GroupId::ROOT, b"c").unwrap();
    h.new_process(1, b).unwrap();
    h.take_changes();
    assert!(
        !h.has_file(GroupId::ROOT, File::Freeze),
        "the root is never frozen"
    );
    assert_eq!(text(&h, a, File::Freeze), "0\n");
    assert_eq!(h.write(a, File::Freeze, b"1\n"), Ok(Command::Done));
    assert_eq!(text(&h, a, File::Freeze), "1\n");
    assert_eq!(
        text(&h, b, File::Freeze),
        "0\n",
        "a child's own setting is its own"
    );
    assert_eq!(text(&h, b, File::Events), "populated 1\nfrozen 1\n");
    assert_eq!(text(&h, c, File::Events), "populated 0\nfrozen 0\n");
    assert!(h.frozen(b) && h.task_frozen(1) && !h.frozen(c));
    assert_eq!(
        h.take_changes(),
        BTreeSet::from([(a, File::Events), (b, File::Events)])
    );
    // b frozen on its own as well: nothing it reports changes.
    h.write(b, File::Freeze, b"1").unwrap();
    assert!(h.take_changes().is_empty());
    // A group made below a frozen one is frozen from the start.
    let d = h.mkdir(b, b"d").unwrap();
    assert!(h.frozen(d));
    // a thawed: b stays frozen by its own setting, d with it.
    h.write(a, File::Freeze, b"0").unwrap();
    assert_eq!(h.take_changes(), BTreeSet::from([(a, File::Events)]));
    assert!(h.frozen(b) && h.frozen(d) && !h.frozen(a));
    // A process moved out is no longer frozen, one moved in is.
    h.attach(1, c).unwrap();
    assert!(!h.task_frozen(1));
    h.new_process(2, d).unwrap();
    assert!(h.task_frozen(2));
    h.write(b, File::Freeze, b"0").unwrap();
    assert!(!h.task_frozen(2) && !h.frozen(d));
    // An `int`, 0 or 1.
    for (w, e) in [
        (&b"2"[..], Errno::ERANGE),
        (b"-1", Errno::ERANGE),
        (b"x", Errno::EINVAL),
        (b"\n", Errno::EINVAL),
        (b"2147483648", Errno::ERANGE),
    ] {
        assert_eq!(h.write(a, File::Freeze, w), Err(e), "{w:?}");
    }
    assert_eq!(
        h.write(GroupId::ROOT, File::Freeze, b"1"),
        Err(Errno::ENOENT)
    );
    assert_eq!(h.meta(a, Some(File::Freeze)).mode, 0o644);
    // Kept in the bytes; a frozen root is refused.
    h.write(a, File::Freeze, b"1").unwrap();
    let back = Hierarchy::decode(&h.encode()).unwrap();
    assert!(back.frozen(b) && back.task_frozen(2));
}

#[test]
fn an_owner_on_every_file_round_trips() {
    let mut h = Hierarchy::new();
    h.write(GroupId::ROOT, File::SubtreeControl, b"+pids")
        .unwrap();
    let a = h.mkdir(GroupId::ROOT, b"a").unwrap();
    let meta = Meta {
        uid: 1000,
        gid: 1000,
        mode: 0o600,
        label: None,
    };
    h.set_meta(a, None, meta.clone()).unwrap();
    for f in FILES {
        h.set_meta(a, Some(f), meta.clone()).unwrap();
    }
    let bytes = h.encode();
    let back = Hierarchy::decode(&bytes).unwrap();
    assert_eq!(back, h);
    assert_eq!(back.encode(), bytes);
}

/// A chain as deep as the hierarchy allows: a freeze at its top reaches its bottom, a group
/// made below it is frozen at once, and a thaw reaches every group again.
#[test]
fn a_freeze_reaches_the_bottom_of_the_deepest_chain() {
    let mut h = Hierarchy::new();
    let mut chain = Vec::from([GroupId::ROOT]);
    while let Ok(g) = h.mkdir(*chain.last().unwrap(), b"g") {
        chain.push(g);
    }
    assert_eq!(chain.len(), MAX_GROUPS);
    let top = chain[1];
    assert_eq!(h.write(top, File::Freeze, b"1"), Ok(Command::Done));
    assert!(chain[1..].iter().all(|&g| h.frozen(g)));
    assert!(!h.frozen(GroupId::ROOT));
    let changed = h.take_changes();
    assert_eq!(changed.len(), MAX_GROUPS - 1, "each group's events, once");
    h.rmdir(*chain.last().unwrap()).unwrap();
    let again = h.mkdir(chain[chain.len() - 2], b"g").unwrap();
    assert!(h.frozen(again));
    assert_eq!(h.write(top, File::Freeze, b"0"), Ok(Command::Done));
    assert!(chain.iter().all(|&g| !h.frozen(g)));
    assert!(!h.frozen(again));
    check(&h);
}
