//! Propagation on the table (sharedsubtree.rst, mount_namespaces(7)): `MS_SHARED`, `MS_SLAVE`,
//! `MS_PRIVATE` and `MS_UNBINDABLE`; a mount, a bind or a move onto a shared mount copied to
//! every mount the event reaches where its mountpoint is seen; an unmount taking the mounts
//! propagated there; and `MS_MOVE`. Which mounts an event reaches and how is
//! [`wasmshim_linux_propagation`]'s; where a copy goes is here.
//!
//! Every bound is counted before anything changes ([`Kernel::plan_propagation`]): the mounts
//! each namespace would hold after (`fs.mount-max`, `ENOSPC`), and the machine's mounts in all
//! (what a checkpoint holds, `ENOMEM`).

use std::collections::{BTreeMap, BTreeSet};

use wasmshim_linux_abi::Errno;
use wasmshim_linux_propagation::{GroupId, Via};

use super::{MS_PROPAGATION, MS_REC, Target};
use crate::kernel::{Kernel, Tid};
use crate::syscall::SysResult;
use crate::vfs::Ino;
use crate::vfs::mounts::{MAX_SAVED_MOUNTS, MntId, NsId, Point};

const MS_SILENT: u64 = 32768;
const MS_UNBINDABLE: u64 = 1 << 17;
const MS_PRIVATE: u64 = 1 << 18;
const MS_SLAVE: u64 = 1 << 19;
const MS_SHARED: u64 = 1 << 20;
/// Where a tree is attached: the mount it is attached under, and where.
pub(super) struct Dest {
    pub parent: MntId,
    pub point: Point,
}

impl Dest {
    /// The place a new mount at `at` is attached.
    pub(super) fn of(at: &Target) -> Self {
        match at {
            Target::Loc(l) => Self {
                parent: l.mnt,
                point: Point::Ino(l.ino),
            },
            Target::Key(g) => Self {
                parent: g.mnt,
                point: Point::Key(g.key.clone()),
            },
        }
    }
}

/// The mounts a tree attached at a place is copied to, found before anything changes.
pub(super) struct Plan {
    receivers: Vec<(MntId, Via)>,
}

impl Kernel {
    /// Whether mount `mnt` is in `tid`'s namespace.
    pub(super) fn in_my_ns(&self, tid: Tid, mnt: MntId) -> bool {
        let ns = self.procs.get(&self.pid_of(tid)).map(|p| p.mnt_ns);
        ns.is_some() && self.vfs.mounts.ns_of(mnt) == ns
    }

    /// Whether inode `ino` is directory `dir` or under it.
    fn inode_under(&self, mut ino: Ino, dir: Ino) -> bool {
        loop {
            if ino == dir {
                return true;
            }
            let parent = self.vfs.inode(ino).parent;
            if parent == ino {
                return false;
            }
            ino = parent;
        }
    }

    /// The receivers of an event at `dest.parent` where `dest.point` is seen (the receiver
    /// shows the same superblock, from a directory the point is under), with the bounds
    /// checked: `n_here` new mounts in the destination's namespace and `n_each` at each
    /// receiver. `ENOSPC` if a namespace would hold more than `mount-max`, `ENOMEM` if the
    /// machine would hold more than a checkpoint may.
    pub(super) fn plan_propagation(
        &self,
        dest: &Dest,
        n_here: u64,
        n_each: u64,
    ) -> Result<Plan, Errno> {
        let m = &self.vfs.mounts;
        let ns = m.ns_of(dest.parent).ok_or(Errno::EINVAL)?;
        let mut adds: BTreeMap<NsId, u64> = BTreeMap::from([(ns, n_here)]);
        let mut receivers = Vec::new();
        if m.prop.state(dest.parent).group.is_some() {
            let sb = m.get(dest.parent).map(|p| p.sb);
            for r in m.prop.receivers(dest.parent) {
                let Some(rm) = m.get(r.mnt) else { continue };
                let seen = Some(rm.sb) == sb
                    && match &dest.point {
                        Point::Ino(p) => self.inode_under(*p, rm.root),
                        Point::Key(_) => true,
                    };
                let Some(rns) = m.ns_of(r.mnt) else { continue };
                if !seen {
                    continue;
                }
                let a = adds.entry(rns).or_default();
                *a = a.saturating_add(n_each);
                receivers.push((r.mnt, r.via));
            }
        }
        let total = adds.values().fold(0u64, |s, &a| s.saturating_add(a));
        for (&ns, &a) in &adds {
            if m.ns_mounts(ns).saturating_add(a) > self.vfs.mount_max {
                return Err(Errno::ENOSPC);
            }
        }
        if (m.count() as u64).saturating_add(total) > MAX_SAVED_MOUNTS {
            return Err(Errno::ENOMEM);
        }
        Ok(Plan { receivers })
    }

    /// After tree `tree` (in tree order, its top first) was attached: if it is attached under
    /// a shared mount, each of its mounts becomes shared, and the tree is copied to every
    /// receiver of `plan`, beneath what the receiver had there. A copy at a peer of the
    /// destination is a peer of its original; one at a slave is a slave of the copies made at
    /// that slave's master group (or the nearest group up its chain of masters that has one),
    /// and the copies at the members of one shared slave group are peers of each other.
    pub(super) fn propagate_tree(&mut self, tree: &[MntId], plan: Plan) {
        let Some(&top) = tree.first() else { return };
        let Some(tm) = self.vfs.mounts.get(top).cloned() else {
            return;
        };
        let Some(pg) = self.vfs.mounts.prop.state(tm.parent).group else {
            return;
        };
        for &t in tree {
            self.vfs.mounts.prop.make_shared(t);
        }
        let index: BTreeMap<MntId, usize> = tree.iter().enumerate().map(|(i, &t)| (t, i)).collect();
        // The group of the copies of tree[i] at the members of each receiving group.
        let mut k: BTreeMap<(GroupId, usize), GroupId> = BTreeMap::new();
        for (i, &t) in tree.iter().enumerate() {
            if let Some(g) = self.vfs.mounts.prop.state(t).group {
                k.insert((pg, i), g);
            }
        }
        for (r, via) in plan.receivers {
            let mut copies: Vec<MntId> = Vec::with_capacity(tree.len());
            for (i, &t) in tree.iter().enumerate() {
                let Some(om) = self.vfs.mounts.get(t).cloned() else {
                    continue;
                };
                let (parent, point) = if i == 0 {
                    (r, tm.point.clone())
                } else {
                    match index.get(&om.parent).and_then(|&j| copies.get(j)) {
                        Some(&p) => (p, om.point.clone()),
                        None => continue,
                    }
                };
                let c = self
                    .vfs
                    .mounts
                    .attach_beneath(parent, point, om.sb, om.root, om.flags);
                self.vfs.mounts.set_source(c, &om.source);
                let own = k.get(&(pg, i)).copied();
                match via {
                    Via::Peer => {
                        if let Some(g) = own {
                            self.vfs.mounts.prop.join(c, g);
                        }
                    }
                    Via::Slave { master, group } => {
                        let mut x = Some(master);
                        let mut mg = own;
                        while let Some(g) = x {
                            if let Some(&found) = k.get(&(g, i)) {
                                mg = Some(found);
                                break;
                            }
                            x = self.vfs.mounts.prop.master_of(g);
                        }
                        if let Some(mg) = mg {
                            self.vfs.mounts.prop.enslave(c, mg);
                        }
                        if let Some(h) = group {
                            match k.get(&(h, i)) {
                                Some(&kg) => {
                                    self.vfs.mounts.prop.join(c, kg);
                                }
                                None => {
                                    let kg = self.vfs.mounts.prop.make_shared(c);
                                    k.insert((h, i), kg);
                                }
                            }
                        }
                    }
                }
                copies.push(c);
            }
        }
        self.object_changed(crate::objects::MOUNT_TABLE);
    }

    /// The mounts an unmount of `set` takes with it through propagation: at each receiver of
    /// a mount's parent, the mount attached at the same point, unless it has a mount under it
    /// that is not taken too, but for one on its root (a mount the copy went beneath, which
    /// goes back to the copy's place: the second list, with the copy it tops).
    pub(super) fn umount_propagated(
        &self,
        set: &BTreeSet<MntId>,
    ) -> (BTreeSet<MntId>, Vec<(MntId, MntId)>) {
        let m = &self.vfs.mounts;
        let mut taken = BTreeSet::new();
        if m.prop.is_empty() {
            return (taken, Vec::new());
        }
        // What stays above `c`: its children neither in `set` nor taken.
        let above = |c: MntId, taken: &BTreeSet<MntId>| -> Vec<MntId> {
            m.children(c)
                .filter(|k| !set.contains(k) && !taken.contains(k))
                .collect()
        };
        let topper = |c: MntId, above: &[MntId]| -> Option<MntId> {
            let root = m.get(c)?.root;
            match above {
                [k] if m.get(*k).is_some_and(|km| km.point == Point::Ino(root)) => Some(*k),
                _ => None,
            }
        };
        for &x in set {
            let Some(xm) = m.get(x) else { continue };
            if m.prop.state(xm.parent).group.is_none() {
                continue;
            }
            for r in m.prop.receivers(xm.parent) {
                if let Some(c) = m.child_at(r.mnt, &xm.point)
                    && !set.contains(&c)
                {
                    taken.insert(c);
                }
            }
        }
        // A mount with one under it that stays, stays; and then so may its parent.
        loop {
            let stay: Vec<MntId> = taken
                .iter()
                .copied()
                .filter(|&c| {
                    let a = above(c, &taken);
                    !a.is_empty() && topper(c, &a).is_none()
                })
                .collect();
            if stay.is_empty() {
                break;
            }
            for c in stay {
                taken.remove(&c);
            }
        }
        let toppers = taken
            .iter()
            .filter_map(|&c| topper(c, &above(c, &taken)).map(|k| (c, k)))
            .collect();
        (taken, toppers)
    }

    /// `MS_SHARED`, `MS_SLAVE`, `MS_PRIVATE` or `MS_UNBINDABLE` (one of them, with `MS_REC`
    /// every mount under the target as well) on the mount whose root `target` names, in the
    /// caller's namespace; groups for `MS_SHARED` numbered in the order of the tree.
    pub(super) fn change_type(&mut self, tid: Tid, target: u64, flags: u64) -> SysResult {
        let ty = flags & !(MS_REC | MS_SILENT);
        if ty & !MS_PROPAGATION != 0 || !ty.is_power_of_two() {
            return Err(Errno::EINVAL);
        }
        let at = self.mount_root_at(tid, target, true)?;
        if !self.in_my_ns(tid, at.mnt) {
            return Err(Errno::EINVAL);
        }
        let mounts = if flags & MS_REC != 0 {
            self.vfs.mounts.tree_order(at.mnt)
        } else {
            vec![at.mnt]
        };
        let p = &mut self.vfs.mounts.prop;
        for m in mounts {
            match ty {
                MS_SHARED => {
                    p.make_shared(m);
                }
                MS_SLAVE => p.make_slave(m),
                MS_PRIVATE => p.make_private(m),
                MS_UNBINDABLE => p.make_unbindable(m),
                _ => {}
            }
        }
        self.object_changed(crate::objects::MOUNT_TABLE);
        Ok(0)
    }

    /// `MS_MOVE`: the mount whose root `source` names, and every mount under it, to `target`:
    /// both in the caller's namespace and the source a mount's root (`EINVAL`), the target not
    /// under it (`ELOOP`, the namespace's root so), the source not under a shared mount
    /// (`EINVAL`); onto a shared mount it is propagated as a bind is, and an unbindable mount
    /// is not moved there (`EINVAL`).
    pub(super) fn move_mount(&mut self, tid: Tid, source: &[u8], target: u64) -> SysResult {
        let at = self.mount_target(tid, target)?;
        if source.is_empty() {
            return Err(Errno::ENOENT);
        }
        let place = self.find_at(
            tid,
            wasmshim_linux_abi::consts::at::AT_FDCWD as u64,
            source,
            true,
        )?;
        let from = self.loc_of(&place).ok_or(Errno::EINVAL)?;
        let m = &self.vfs.mounts;
        let dest = Dest::of(&at);
        let Some(fm) = m.get(from.mnt).cloned() else {
            return Err(Errno::EINVAL);
        };
        if !m.is_mount_root(from)
            || !m.attached(from.mnt)
            || !self.in_my_ns(tid, from.mnt)
            || !self.in_my_ns(tid, dest.parent)
        {
            return Err(Errno::EINVAL);
        }
        // The target under the source (the source itself among them).
        let mut p = dest.parent;
        loop {
            if p == from.mnt {
                return Err(Errno::ELOOP);
            }
            match m.get(p) {
                Some(pm) if pm.parent != p => p = pm.parent,
                _ => break,
            }
        }
        // Not the namespace's root (which every target is under: `ELOOP` above), nor from
        // under a shared mount.
        if fm.parent == from.mnt || m.prop.state(fm.parent).group.is_some() {
            return Err(Errno::EINVAL);
        }
        let tree = m.tree_order(from.mnt);
        let shared = m.prop.state(dest.parent).group.is_some();
        if shared && tree.iter().any(|&t| m.prop.state(t).unbindable) {
            return Err(Errno::EINVAL);
        }
        let plan = self.plan_propagation(&dest, 0, tree.len() as u64)?;
        // Stacked on top of what is at the target.
        let (parent, point) = match &at {
            Target::Loc(l) => {
                let top = self.vfs.mounts.enter(*l);
                (top.mnt, Point::Ino(top.ino))
            }
            Target::Key(g) => match self.vfs.mounts.enter_key(g.mnt, &g.key) {
                Some(top) => (top.mnt, Point::Ino(top.ino)),
                None => (g.mnt, Point::Key(g.key.clone())),
            },
        };
        self.vfs.mounts.move_mount(from.mnt, parent, point);
        self.propagate_tree(&tree, plan);
        self.object_changed(crate::objects::MOUNT_TABLE);
        Ok(0)
    }
}
