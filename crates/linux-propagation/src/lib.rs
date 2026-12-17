//! Mount propagation (mount_namespaces(7), the kernel's
//! `Documentation/filesystems/sharedsubtree.rst`): which mounts are peers, which are slaves of
//! which peer group, which are unbindable, how `mount(2)`'s `MS_SHARED`, `MS_SLAVE`,
//! `MS_PRIVATE` and `MS_UNBINDABLE` change that, and which mounts an event at one mount
//! reaches.
//!
//! A Linux personality keeps one [`Groups`] beside its mount table, and asks it where Linux
//! propagates: before a mount, a bind, a move or an unmount under a mount, [`Groups::receivers`]
//! names every mount the event reaches and how (as a peer, or as a slave of which group); the
//! personality makes its copies and tells [`Groups`] what each copy is ([`Groups::join`],
//! [`Groups::enslave`], [`Groups::make_shared`]). The crate knows mounts only as numbers: whether
//! a mountpoint is visible in a receiving mount, and the trees, are the personality's.
//!
//! # The model
//!
//! * A shared mount is in one peer group ([`GroupId`], the number `mountinfo` shows as
//!   `shared:N`; ids are the lowest free from 1). An event at a member reaches every member.
//! * A slave is a slave of a peer group, not of one mount: an event at any member reaches the
//!   group's slaves, so which member Linux names as its master changes nothing that can be seen
//!   but `master:N`, which is the group. A shared mount may also be a slave (shared and slave):
//!   then its whole group is a slave of that group, and every member has the same master.
//! * Unbindable is private and may not be bound; it is neither in a group nor a slave.
//! * A group that loses its last member hands its slaves to its own master, or, with none, sets
//!   them free (a slave with no master is private; a slave group with none is shared only).
//!
//! Every mount not named here is private: a machine that never asks for propagation keeps two
//! empty maps.
//!
//! The transitions are sharedsubtree.rst's table (section 5a). Which state a slave takes when its
//! master group goes, and that a slave of a group is the same as a slave of any one of its
//! members, are general knowledge of Linux, not stated there; the personality's probe checks
//! them against a Linux machine.
//!
//! Nothing here panics; the maps hold one entry per mount that is not private and one per group,
//! and the personality bounds the mounts.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::vec::Vec;

#[cfg(test)]
mod tests;

/// A mount, by the number the personality gives it.
pub type MntId = u32;
/// A peer group, as `mountinfo` numbers it (`shared:N`, `master:N`).
pub type GroupId = u32;

/// A mount's propagation state.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The peer group it is in, if it is shared.
    pub group: Option<GroupId>,
    /// The group it is a slave of, if it is a slave (for a shared mount, its group's).
    pub master: Option<GroupId>,
    /// Whether it is unbindable (then neither shared nor a slave).
    pub unbindable: bool,
}

/// How a mount receives an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// As a peer of the mount the event is at.
    Peer,
    /// As a slave of group `master`; `group` is its own if it is shared too.
    Slave {
        /// The group it is a slave of.
        master: GroupId,
        /// Its own group, if it is shared and slave.
        group: Option<GroupId>,
    },
}

/// One mount an event reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Receiver {
    /// The mount.
    pub mnt: MntId,
    /// How the event reaches it.
    pub via: Via,
}

/// What [`Groups::decode`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecodeError(pub &'static str);

/// A mount's own entry: its group, or (if not shared) its master, and unbindable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Entry {
    group: Option<GroupId>,
    /// Only for a mount that is not shared: a shared one's master is its group's.
    master: Option<GroupId>,
    unbindable: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Group {
    members: BTreeSet<MntId>,
    master: Option<GroupId>,
    /// Groups whose master this is.
    slave_groups: BTreeSet<GroupId>,
    /// Mounts not shared whose master this is.
    slaves: BTreeSet<MntId>,
}

/// Group ids handed out lowest free first.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ids {
    free: BTreeSet<u32>,
    next: u32,
}

impl Default for Ids {
    fn default() -> Self {
        Self {
            free: BTreeSet::new(),
            next: 1,
        }
    }
}

impl Ids {
    fn take(&mut self) -> u32 {
        match self.free.pop_first() {
            Some(id) => id,
            None => {
                let id = self.next;
                self.next = self.next.saturating_add(1);
                id
            }
        }
    }

    fn give_back(&mut self, id: u32) {
        if id.checked_add(1) == Some(self.next) {
            self.next = id;
            while self.next > 1 && self.free.remove(&(self.next - 1)) {
                self.next -= 1;
            }
        } else if id < self.next {
            self.free.insert(id);
        }
    }

    fn of(used: impl Iterator<Item = u32>) -> Self {
        let mut ids = Self::default();
        for k in used {
            ids.free.extend(ids.next..k);
            ids.next = k.saturating_add(1).max(ids.next);
        }
        ids
    }
}

/// The propagation state of every mount of a machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Groups {
    mounts: BTreeMap<MntId, Entry>,
    groups: BTreeMap<GroupId, Group>,
    ids: Ids,
}

impl Groups {
    /// No mount shared, a slave or unbindable.
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether every mount is private.
    pub fn is_empty(&self) -> bool {
        self.mounts.is_empty()
    }

    /// Mount `m`'s state.
    pub fn state(&self, m: MntId) -> State {
        let e = self.mounts.get(&m).copied().unwrap_or_default();
        State {
            group: e.group,
            master: match e.group {
                Some(g) => self.groups.get(&g).and_then(|g| g.master),
                None => e.master,
            },
            unbindable: e.unbindable,
        }
    }

    /// The master of group `g`, if it is a slave group.
    pub fn master_of(&self, g: GroupId) -> Option<GroupId> {
        self.groups.get(&g).and_then(|g| g.master)
    }

    /// The members of group `g`, in order.
    pub fn members(&self, g: GroupId) -> impl Iterator<Item = MntId> + '_ {
        self.groups
            .get(&g)
            .into_iter()
            .flat_map(|g| g.members.iter().copied())
    }

    /// How many groups there are.
    pub fn group_count(&self) -> usize {
        self.groups.len()
    }

    fn set(&mut self, m: MntId, e: Entry) {
        if e == Entry::default() {
            self.mounts.remove(&m);
        } else {
            self.mounts.insert(m, e);
        }
    }

    /// Takes `m` out of the group it is in, or off the master it is a slave of; a group left
    /// empty goes ([`Groups::dissolve`]). `m`'s entry is left as it was.
    fn unlink(&mut self, m: MntId) {
        let e = self.mounts.get(&m).copied().unwrap_or_default();
        if let Some(g) = e.group {
            let empty = match self.groups.get_mut(&g) {
                Some(grp) => {
                    grp.members.remove(&m);
                    grp.members.is_empty()
                }
                None => false,
            };
            if empty {
                self.dissolve(g);
            }
        } else if let Some(x) = e.master
            && let Some(grp) = self.groups.get_mut(&x)
        {
            grp.slaves.remove(&m);
        }
    }

    /// Group `g` has no member left: its slaves become slaves of its master (or free), and
    /// its id is free.
    fn dissolve(&mut self, g: GroupId) {
        let Some(grp) = self.groups.remove(&g) else {
            return;
        };
        let up = grp.master;
        if let Some(x) = up
            && let Some(xg) = self.groups.get_mut(&x)
        {
            xg.slave_groups.remove(&g);
            xg.slave_groups.extend(grp.slave_groups.iter().copied());
            xg.slaves.extend(grp.slaves.iter().copied());
        }
        for h in &grp.slave_groups {
            if let Some(hg) = self.groups.get_mut(h) {
                hg.master = up;
            }
        }
        for &s in &grp.slaves {
            let e = self.mounts.get(&s).copied().unwrap_or_default();
            self.set(s, Entry { master: up, ..e });
        }
        self.ids.give_back(g);
    }

    /// `MS_SHARED`: `m` gets a peer group of its own unless it has one. A slave stays the
    /// slave of the same group (shared and slave); an unbindable mount is no longer one.
    pub fn make_shared(&mut self, m: MntId) -> GroupId {
        let e = self.mounts.get(&m).copied().unwrap_or_default();
        if let Some(g) = e.group {
            return g;
        }
        let g = self.ids.take();
        let mut grp = Group {
            master: e.master,
            ..Group::default()
        };
        grp.members.insert(m);
        if let Some(x) = e.master
            && let Some(xg) = self.groups.get_mut(&x)
        {
            xg.slaves.remove(&m);
            xg.slave_groups.insert(g);
        }
        self.groups.insert(g, grp);
        self.set(
            m,
            Entry {
                group: Some(g),
                master: None,
                unbindable: false,
            },
        );
        g
    }

    /// `MS_SLAVE`: a shared mount with peers becomes a slave of its group; one without peers
    /// keeps the master its group had, or becomes private. A mount that is not shared is left
    /// as it is.
    pub fn make_slave(&mut self, m: MntId) {
        let e = self.mounts.get(&m).copied().unwrap_or_default();
        let Some(g) = e.group else {
            return;
        };
        let alone = self.groups.get(&g).is_none_or(|grp| grp.members.len() <= 1);
        let master = if alone { self.master_of(g) } else { Some(g) };
        self.unlink(m);
        if let Some(x) = master
            && let Some(xg) = self.groups.get_mut(&x)
        {
            xg.slaves.insert(m);
        }
        self.set(
            m,
            Entry {
                group: None,
                master,
                unbindable: false,
            },
        );
    }

    /// `MS_PRIVATE`: `m` leaves its group and its master.
    pub fn make_private(&mut self, m: MntId) {
        self.unlink(m);
        self.mounts.remove(&m);
    }

    /// `MS_UNBINDABLE`: private, and not to be bound.
    pub fn make_unbindable(&mut self, m: MntId) {
        self.unlink(m);
        self.set(
            m,
            Entry {
                unbindable: true,
                ..Entry::default()
            },
        );
    }

    /// Mount `m` is gone: as [`Groups::make_private`].
    pub fn remove(&mut self, m: MntId) {
        self.make_private(m);
    }

    /// New mount `new` joins group `g` (a copy made as a peer). `false` if `g` is no group.
    pub fn join(&mut self, new: MntId, g: GroupId) -> bool {
        if !self.groups.contains_key(&g) {
            return false;
        }
        self.unlink(new);
        let Some(grp) = self.groups.get_mut(&g) else {
            return false;
        };
        grp.members.insert(new);
        self.set(
            new,
            Entry {
                group: Some(g),
                ..Entry::default()
            },
        );
        true
    }

    /// New mount `new` is a slave of group `g` and not shared. `false` if `g` is no group.
    pub fn enslave(&mut self, new: MntId, g: GroupId) -> bool {
        if !self.groups.contains_key(&g) {
            return false;
        }
        self.unlink(new);
        let Some(grp) = self.groups.get_mut(&g) else {
            return false;
        };
        grp.slaves.insert(new);
        self.set(
            new,
            Entry {
                master: Some(g),
                ..Entry::default()
            },
        );
        true
    }

    /// New mount `new` is in the state `old` is in: a peer of it, a slave of its master, or
    /// unbindable (a copy of a namespace keeps every state).
    pub fn copy_state(&mut self, new: MntId, old: MntId) {
        let e = self.mounts.get(&old).copied().unwrap_or_default();
        if let Some(g) = e.group {
            self.join(new, g);
        } else if let Some(x) = e.master {
            self.enslave(new, x);
        } else if e.unbindable {
            self.make_unbindable(new);
        }
    }

    /// The mounts an event at `m` reaches, each once and never `m`: if `m` is shared, its
    /// peers, then, breadth first, the members of each group that is a slave of a group
    /// reached and the slaves that are not shared, each set in order of its numbers (groups
    /// and mounts). A mount that is not shared reaches nothing.
    pub fn receivers(&self, m: MntId) -> Vec<Receiver> {
        let mut out = Vec::new();
        let Some(g) = self.mounts.get(&m).and_then(|e| e.group) else {
            return out;
        };
        let Some(grp) = self.groups.get(&g) else {
            return out;
        };
        out.extend(grp.members.iter().filter(|&&p| p != m).map(|&p| Receiver {
            mnt: p,
            via: Via::Peer,
        }));
        let mut todo = VecDeque::from([g]);
        // A group is reached once: masters form no cycle, but a guard costs nothing.
        let mut seen = BTreeSet::from([g]);
        while let Some(x) = todo.pop_front() {
            let Some(xg) = self.groups.get(&x) else {
                continue;
            };
            for &h in &xg.slave_groups {
                if !seen.insert(h) {
                    continue;
                }
                if let Some(hg) = self.groups.get(&h) {
                    out.extend(hg.members.iter().map(|&s| Receiver {
                        mnt: s,
                        via: Via::Slave {
                            master: x,
                            group: Some(h),
                        },
                    }));
                }
                todo.push_back(h);
            }
            out.extend(xg.slaves.iter().map(|&s| Receiver {
                mnt: s,
                via: Via::Slave {
                    master: x,
                    group: None,
                },
            }));
        }
        out
    }

    /// The mounts that are not private, with their states, in order.
    pub fn entries(&self) -> impl Iterator<Item = (MntId, State)> + '_ {
        self.mounts.keys().map(|&m| (m, self.state(m)))
    }
}

const MAGIC: &[u8; 4] = b"PRP1";

impl Groups {
    /// Bytes for a checkpoint: each group with its master, then each mount that is not
    /// private with its group, master (not shared) and whether it is unbindable.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&(self.groups.len() as u32).to_le_bytes());
        for (&g, grp) in &self.groups {
            out.extend_from_slice(&g.to_le_bytes());
            out.extend_from_slice(&grp.master.unwrap_or(0).to_le_bytes());
        }
        out.extend_from_slice(&(self.mounts.len() as u32).to_le_bytes());
        for (&m, e) in &self.mounts {
            out.extend_from_slice(&m.to_le_bytes());
            out.extend_from_slice(&e.group.unwrap_or(0).to_le_bytes());
            out.extend_from_slice(&e.master.unwrap_or(0).to_le_bytes());
            out.push(u8::from(e.unbindable));
        }
        out
    }

    /// Reads [`Groups::encode`]'s bytes as untrusted: ids in rising order and not 0, at most
    /// `max` groups and mounts, no group numbered above `max_id`, every group with a member
    /// and a master that is a group, no chain of masters that goes round, a shared mount's
    /// master its group's, an unbindable mount neither shared nor a slave, no private mount
    /// listed, no byte left over. Numbers are the lowest free, so none is above the most groups
    /// there can ever have been at once; the free numbers below the highest are rebuilt, so
    /// `max_id` bounds the memory a load takes.
    pub fn decode(bytes: &[u8], max: u32, max_id: u32) -> Result<Self, DecodeError> {
        let bad = |what| Err(DecodeError(what));
        let mut r = bytes
            .strip_prefix(MAGIC.as_slice())
            .ok_or(DecodeError("not propagation state"))?;
        fn u32_(r: &mut &[u8]) -> Result<u32, DecodeError> {
            let (b, rest) = r.split_first_chunk::<4>().ok_or(DecodeError("cut short"))?;
            *r = rest;
            Ok(u32::from_le_bytes(*b))
        }
        let n = u32_(&mut r)?;
        if n > max {
            return bad("too many groups");
        }
        let mut groups = BTreeMap::new();
        let mut last = 0;
        for _ in 0..n {
            let g = u32_(&mut r)?;
            let master = u32_(&mut r)?;
            if g <= last {
                return bad("group ids out of order");
            }
            if g > max_id {
                return bad("a group number past the bound");
            }
            last = g;
            groups.insert(
                g,
                Group {
                    master: (master != 0).then_some(master),
                    ..Group::default()
                },
            );
        }
        let n = u32_(&mut r)?;
        if n > max {
            return bad("too many mounts");
        }
        let mut mounts = BTreeMap::new();
        let mut last = 0;
        for _ in 0..n {
            let m = u32_(&mut r)?;
            let group = u32_(&mut r)?;
            let master = u32_(&mut r)?;
            let (&unb, rest) = r.split_first().ok_or(DecodeError("cut short"))?;
            r = rest;
            if m <= last {
                return bad("mount ids out of order");
            }
            last = m;
            let e = Entry {
                group: (group != 0).then_some(group),
                master: (master != 0).then_some(master),
                unbindable: match unb {
                    0 => false,
                    1 => true,
                    _ => return bad("bad unbindable"),
                },
            };
            if e == Entry::default() {
                return bad("a private mount listed");
            }
            if e.group.is_some() && e.master.is_some() {
                return bad("a shared mount with a master of its own");
            }
            if e.unbindable && (e.group.is_some() || e.master.is_some()) {
                return bad("an unbindable mount shared or a slave");
            }
            match (e.group, e.master) {
                (Some(g), _) => match groups.get_mut(&g) {
                    Some(grp) => {
                        grp.members.insert(m);
                    }
                    None => return bad("a mount in no group"),
                },
                (None, Some(x)) => match groups.get_mut(&x) {
                    Some(grp) => {
                        grp.slaves.insert(m);
                    }
                    None => return bad("a slave of no group"),
                },
                (None, None) => {}
            }
            mounts.insert(m, e);
        }
        if !r.is_empty() {
            return bad("bytes left over");
        }
        let links: Vec<(GroupId, GroupId)> = groups
            .iter()
            .filter_map(|(&g, grp)| grp.master.map(|x| (g, x)))
            .collect();
        for (g, x) in links {
            match groups.get_mut(&x) {
                Some(xg) if x != g => {
                    xg.slave_groups.insert(g);
                }
                _ => return bad("a group's master is no group"),
            }
        }
        if groups.values().any(|g| g.members.is_empty()) {
            return bad("a group with no member");
        }
        // Masters go round if a chain is longer than the groups: each group walked from once,
        // stopping at one known to end.
        let mut ends = BTreeSet::new();
        for &g in groups.keys() {
            let mut chain = Vec::new();
            let mut at = Some(g);
            while let Some(x) = at {
                if ends.contains(&x) {
                    break;
                }
                if chain.len() > groups.len() {
                    return bad("masters go round");
                }
                chain.push(x);
                at = groups.get(&x).and_then(|grp| grp.master);
            }
            ends.extend(chain);
        }
        Ok(Self {
            ids: Ids::of(groups.keys().copied()),
            mounts,
            groups,
        })
    }
}
