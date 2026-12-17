//! The laws over random sequences of changes, against a naive model that keeps a master on
//! every mount and computes the receivers from scratch; and the transitions as examples.

use super::*;
use alloc::vec;

/// The naive model: each mount's group, master (a shared one's too) and unbindable.
#[derive(Clone, Debug, Default)]
struct Naive {
    m: BTreeMap<MntId, State>,
}

impl Naive {
    fn st(&self, m: MntId) -> State {
        self.m.get(&m).copied().unwrap_or_default()
    }

    fn put(&mut self, m: MntId, s: State) {
        if s == State::default() {
            self.m.remove(&m);
        } else {
            self.m.insert(m, s);
        }
    }

    fn groups(&self) -> BTreeSet<GroupId> {
        self.m.values().filter_map(|s| s.group).collect()
    }

    /// `m` leaves its group; if that empties it, every mount whose master it was takes its
    /// master.
    fn leave(&mut self, m: MntId) {
        let s = self.st(m);
        let Some(g) = s.group else { return };
        self.put(m, State { group: None, ..s });
        if self.m.values().any(|t| t.group == Some(g)) {
            return;
        }
        let ms: Vec<MntId> = self.m.keys().copied().collect();
        for x in ms {
            let t = self.st(x);
            if t.master == Some(g) {
                self.put(
                    x,
                    State {
                        master: s.master,
                        ..t
                    },
                );
            }
        }
    }

    fn shared(&mut self, m: MntId) {
        let s = self.st(m);
        if s.group.is_some() {
            return;
        }
        let used = self.groups();
        let g = (1..).find(|g| !used.contains(g)).unwrap_or(0);
        self.put(
            m,
            State {
                group: Some(g),
                master: s.master,
                unbindable: false,
            },
        );
    }

    fn slave(&mut self, m: MntId) {
        let s = self.st(m);
        let Some(g) = s.group else { return };
        let peers = self.m.iter().filter(|(_, t)| t.group == Some(g)).count();
        let master = if peers > 1 { Some(g) } else { s.master };
        self.leave(m);
        self.put(
            m,
            State {
                group: None,
                master,
                unbindable: false,
            },
        );
    }

    fn private(&mut self, m: MntId, unbindable: bool) {
        self.leave(m);
        self.put(
            m,
            State {
                unbindable,
                ..State::default()
            },
        );
    }

    fn join(&mut self, new: MntId, g: GroupId) {
        let master = self
            .m
            .values()
            .find(|t| t.group == Some(g))
            .and_then(|t| t.master);
        self.put(
            new,
            State {
                group: Some(g),
                master,
                unbindable: false,
            },
        );
    }

    fn receivers(&self, m: MntId) -> BTreeSet<(MntId, Option<GroupId>, Option<GroupId>)> {
        let mut out = BTreeSet::new();
        let Some(g) = self.st(m).group else {
            return out;
        };
        for (&p, t) in &self.m {
            if t.group == Some(g) && p != m {
                out.insert((p, None, None));
            }
        }
        let mut reached = BTreeSet::from([g]);
        loop {
            let mut more = false;
            for (&s, t) in &self.m {
                let Some(x) = t.master else { continue };
                if !reached.contains(&x) || t.group.is_some_and(|h| reached.contains(&h)) {
                    continue;
                }
                match t.group {
                    Some(h) => {
                        reached.insert(h);
                        more = true;
                    }
                    None => {
                        out.insert((s, Some(x), None));
                    }
                }
            }
            if !more {
                break;
            }
        }
        // Members of every slave group reached, with that group's master.
        for (&s, t) in &self.m {
            if let (Some(h), Some(x)) = (t.group, t.master)
                && h != g
                && reached.contains(&h)
            {
                out.insert((s, Some(x), Some(h)));
            }
        }
        out
    }
}

fn as_set(rs: &[Receiver]) -> BTreeSet<(MntId, Option<GroupId>, Option<GroupId>)> {
    rs.iter()
        .map(|r| match r.via {
            Via::Peer => (r.mnt, None, None),
            Via::Slave { master, group } => (r.mnt, Some(master), group),
        })
        .collect()
}

/// The invariants the crate keeps, from its own maps.
fn check_invariants(g: &Groups) {
    for (&id, grp) in &g.groups {
        assert!(!grp.members.is_empty(), "group {id} has no member");
        for &m in &grp.members {
            assert_eq!(g.mounts[&m].group, Some(id));
        }
        for &s in &grp.slaves {
            assert_eq!(g.mounts[&s].master, Some(id));
            assert_eq!(g.mounts[&s].group, None);
        }
        for h in &grp.slave_groups {
            assert_eq!(g.groups[h].master, Some(id));
        }
        if let Some(x) = grp.master {
            assert!(g.groups[&x].slave_groups.contains(&id));
        }
        // No chain of masters goes round.
        let mut at = grp.master;
        let mut steps = 0;
        while let Some(x) = at {
            assert_ne!(x, id, "masters go round");
            steps += 1;
            assert!(steps <= g.groups.len());
            at = g.groups[&x].master;
        }
    }
    for (&m, e) in &g.mounts {
        assert_ne!(*e, Entry::default());
        assert!(!(e.group.is_some() && e.master.is_some()));
        assert!(!(e.unbindable && (e.group.is_some() || e.master.is_some())));
        if let Some(x) = e.master {
            assert!(g.groups[&x].slaves.contains(&m));
        }
    }
    // Ids are the lowest free: the next is one past the highest in use, the free ones the gaps.
    assert_eq!(g.ids, Ids::of(g.groups.keys().copied()));
}

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// After every step of a random sequence of changes: each mount's state is the naive
/// model's, the receivers are the naive closure, the invariants hold, and the bytes round-trip.
#[test]
fn random_changes_agree_with_the_naive_model() {
    for seed in 0..300 {
        let mut rng = Rng(seed);
        let mut g = Groups::new();
        let mut n = Naive::default();
        let mut alive: Vec<MntId> = (1..=4).collect();
        let mut next: MntId = 5;
        for _ in 0..120 {
            let m = alive[rng.below(alive.len() as u64) as usize];
            match rng.below(9) {
                0 | 1 => {
                    g.make_shared(m);
                    n.shared(m);
                }
                2 => {
                    g.make_slave(m);
                    n.slave(m);
                }
                3 => {
                    g.make_private(m);
                    n.private(m, false);
                }
                4 => {
                    g.make_unbindable(m);
                    n.private(m, true);
                }
                5 | 6 => {
                    // A copy, as a bind or a namespace's copy makes.
                    let new = next;
                    next += 1;
                    alive.push(new);
                    let s = n.st(m);
                    g.copy_state(new, m);
                    n.put(new, s);
                }
                7 => {
                    // A copy as a slave of m's group, made shared at once (a propagated copy
                    // at a shared receiver).
                    if let Some(grp) = g.state(m).group {
                        let new = next;
                        next += 1;
                        alive.push(new);
                        assert!(g.enslave(new, grp));
                        n.put(
                            new,
                            State {
                                master: Some(grp),
                                ..State::default()
                            },
                        );
                        if rng.below(2) == 0 {
                            g.make_shared(new);
                            n.shared(new);
                        }
                        // Another copy joins the first's group, if it has one.
                        if let Some(h) = g.state(new).group {
                            let peer = next;
                            next += 1;
                            alive.push(peer);
                            assert!(g.join(peer, h));
                            n.join(peer, h);
                        }
                    }
                }
                _ => {
                    if alive.len() > 1 {
                        g.remove(m);
                        n.private(m, false);
                        n.m.remove(&m);
                        alive.retain(|&a| a != m);
                    }
                }
            }
            check_invariants(&g);
            for &a in &alive {
                assert_eq!(g.state(a), n.st(a), "seed {seed}, mount {a}");
                let rs = g.receivers(a);
                assert_eq!(as_set(&rs), n.receivers(a), "seed {seed}, receivers of {a}");
                assert_eq!(rs.len(), as_set(&rs).len(), "a receiver twice");
                assert!(rs.iter().all(|r| r.mnt != a));
                // Breadth first: a slave's master group is reached before it.
                let mut reached: BTreeSet<GroupId> = g.state(a).group.into_iter().collect();
                for r in &rs {
                    if let Via::Slave { master, group } = r.via {
                        assert!(reached.contains(&master), "seed {seed}: out of order");
                        reached.extend(group);
                    }
                }
            }
            assert_eq!(g.group_count(), n.groups().len());
            let bytes = g.encode();
            assert_eq!(Groups::decode(&bytes, u32::MAX, 1 << 16), Ok(g.clone()));
        }
    }
}

#[test]
fn the_transitions_of_sharedsubtree_rst() {
    let mut g = Groups::new();
    // shared: make-slave with peers is a slave of the group; alone, private.
    let a = g.make_shared(1);
    assert!(g.join(2, a));
    g.make_slave(2);
    assert_eq!(
        g.state(2),
        State {
            master: Some(a),
            ..State::default()
        }
    );
    g.make_slave(1);
    assert_eq!(g.state(1), State::default());
    // The group went with its last member, and its slave with it: private.
    assert_eq!(g.state(2), State::default());
    // slave: make-shared gives shared and slave; make-slave then is slave again.
    let x = g.make_shared(10);
    assert!(g.enslave(11, x));
    let h = g.make_shared(11);
    assert_eq!(g.state(11).master, Some(x));
    assert_ne!(h, x);
    g.make_slave(11);
    assert_eq!(
        g.state(11),
        State {
            master: Some(x),
            ..State::default()
        }
    );
    // unbindable: make-slave changes nothing, make-shared shares it.
    g.make_unbindable(20);
    g.make_slave(20);
    assert!(g.state(20).unbindable);
    g.make_shared(20);
    assert!(!g.state(20).unbindable && g.state(20).group.is_some());
    // A group's slaves pass to its master when its last member goes.
    let top = g.make_shared(30);
    assert!(g.enslave(31, top));
    let mid = g.make_shared(31);
    assert!(g.enslave(32, mid));
    g.remove(31);
    assert_eq!(g.state(32).master, Some(top));
    assert_eq!(
        g.receivers(30),
        vec![Receiver {
            mnt: 32,
            via: Via::Slave {
                master: top,
                group: None
            }
        }]
    );
}

#[test]
fn group_ids_are_the_lowest_free() {
    let mut g = Groups::new();
    assert_eq!(g.make_shared(1), 1);
    assert_eq!(g.make_shared(2), 2);
    assert_eq!(g.make_shared(3), 3);
    g.make_private(2);
    assert_eq!(g.make_shared(4), 2);
    g.make_private(3);
    g.make_private(4);
    assert_eq!(g.make_shared(5), 2);
}

#[test]
fn decoding_refuses_what_no_state_gives() {
    let mut g = Groups::new();
    let a = g.make_shared(1);
    g.enslave(2, a);
    g.make_shared(2);
    g.make_unbindable(3);
    let bytes = g.encode();
    for n in 0..bytes.len() {
        assert!(
            Groups::decode(&bytes[..n], u32::MAX, 1 << 16).is_err(),
            "{n} bytes"
        );
    }
    let mut more = bytes.clone();
    more.push(0);
    assert!(Groups::decode(&more, u32::MAX, 1 << 16).is_err());
    assert!(Groups::decode(&bytes, 1, u32::MAX).is_err());
    // Two groups each the other's master.
    let raw = |groups: &[(u32, u32)], mounts: &[(u32, u32, u32, u8)]| {
        let mut w = Vec::new();
        w.extend_from_slice(MAGIC);
        w.extend_from_slice(&(groups.len() as u32).to_le_bytes());
        for &(g, x) in groups {
            w.extend_from_slice(&g.to_le_bytes());
            w.extend_from_slice(&x.to_le_bytes());
        }
        w.extend_from_slice(&(mounts.len() as u32).to_le_bytes());
        for &(m, g, x, u) in mounts {
            for v in [m, g, x] {
                w.extend_from_slice(&v.to_le_bytes());
            }
            w.push(u);
        }
        w
    };
    let fine = raw(&[(1, 0), (2, 1)], &[(1, 1, 0, 0), (2, 2, 0, 0)]);
    assert!(Groups::decode(&fine, u32::MAX, 1 << 16).is_ok());
    for wrong in [
        raw(&[(1, 2), (2, 1)], &[(1, 1, 0, 0), (2, 2, 0, 0)]),
        raw(&[(1, 1)], &[(1, 1, 0, 0)]),
        raw(&[(1, 0), (2, 1)], &[(1, 1, 0, 0)]),
        raw(&[(1, 0)], &[(1, 1, 1, 0)]),
        raw(&[(1, 0)], &[(1, 1, 0, 1)]),
        raw(&[(1, 0)], &[(1, 1, 0, 0), (2, 0, 0, 0)]),
        raw(&[(1, 0)], &[(2, 1, 0, 0), (1, 0, 1, 0)]),
        raw(&[(1, 0)], &[(1, 1, 0, 0), (2, 0, 3, 0)]),
        raw(&[(1, 0)], &[(1, 1, 0, 2)]),
        raw(&[(0, 0)], &[(1, 0, 0, 1)]),
    ] {
        assert!(
            Groups::decode(&wrong, u32::MAX, 1 << 16).is_err(),
            "{wrong:?}"
        );
    }
    // Every byte changed in turn: refused or another state, never a panic.
    for i in 0..bytes.len() {
        for v in [0u8, 1, 2, 0xff] {
            let mut b = bytes.clone();
            b[i] = v;
            if let Ok(d) = Groups::decode(&b, u32::MAX, 1 << 16) {
                check_invariants(&d);
            }
        }
    }
}

/// A group number past the bound is refused before its free numbers are rebuilt (one numbered
/// `u32::MAX` would have meant four billion of them); a state whose last group outlived 99
/// others, numbered past the groups there are, still loads.
#[test]
fn group_numbers_are_bounded() {
    let mut g = Groups::new();
    for m in 1..=100 {
        g.make_shared(m);
    }
    for m in 1..100 {
        g.make_private(m);
    }
    assert_eq!(g.state(100).group, Some(100));
    let bytes = g.encode();
    assert_eq!(Groups::decode(&bytes, 1, 100), Ok(g.clone()));
    assert!(Groups::decode(&bytes, 1, 99).is_err());
    // The same, its group numbered u32::MAX: in the groups' list (after the magic and the
    // count) and as the one mount's group (its entry the last 13 bytes).
    let mut crafted = bytes.clone();
    let max = u32::MAX.to_le_bytes();
    crafted[8..12].copy_from_slice(&max);
    let entry = crafted.len() - 13;
    crafted[entry + 4..entry + 8].copy_from_slice(&max);
    assert_eq!(
        Groups::decode(&crafted, 1, 1 << 20),
        Err(DecodeError("a group number past the bound"))
    );
}
