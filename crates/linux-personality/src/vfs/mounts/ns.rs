//! Mount namespaces (mount_namespaces(7)): each a tree of mounts of the one table, with a root
//! mount that is its own parent.
//!
//! Mount ids are the machine's, as Linux's are: a namespace's copy is new mounts with new ids,
//! attached under each other as the originals are, so a walk goes from mount to mount and never
//! asks which namespace it is in. While there is one namespace nothing here is consulted on a
//! walk, and the table holds no entry of its own for it but its root.

use super::*;

/// A mount namespace's id.
pub type NsId = u32;
/// The machine's first mount namespace, whose root is [`ROOT_MNT`]; it is never freed.
pub const INIT_NS: NsId = 1;
/// The first namespace's inode number (`/proc/<pid>/ns/mnt`), the one Linux 6.12 gave it on the
/// machine compared; the others follow it.
const INUM_BASE: u32 = 0xF000_0001;

/// One mount namespace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ns {
    /// Its root mount, its own parent.
    pub root: MntId,
    /// What keeps it: the processes in it, the open files of its `nsfs` inode and the mounts
    /// of that inode. Not saved: a restore counts them again.
    pub(crate) refs: u64,
}

/// The namespaces of a machine that made none.
pub(super) fn first() -> BTreeMap<NsId, Ns> {
    BTreeMap::from([(
        INIT_NS,
        Ns {
            root: ROOT_MNT,
            refs: 0,
        },
    )])
}

impl Mounts {
    /// Which namespace each mount is in and how many each holds, from the tree.
    pub(super) fn count_namespaces(&mut self) {
        self.ns_of.clear();
        self.ns_mounts.clear();
        let mut others = 0u64;
        let roots: Vec<(NsId, MntId)> = self
            .nss
            .iter()
            .filter(|&(&id, _)| id != INIT_NS)
            .map(|(&id, n)| (id, n.root))
            .collect();
        for (ns, root) in roots {
            let tree = self.tree_order(root);
            others += tree.len() as u64;
            self.ns_mounts.insert(ns, tree.len() as u64);
            for m in tree {
                self.ns_of.insert(m, ns);
            }
        }
        let attached = (self.mounts.len() - self.out_of_tree.len()) as u64;
        self.ns_mounts
            .insert(INIT_NS, attached.saturating_sub(others));
    }

    /// Mount `id` was attached under `parent`: it is in `parent`'s namespace.
    pub(super) fn joined(&mut self, id: MntId, parent: MntId) {
        let ns = self.ns_of.get(&parent).copied().unwrap_or(INIT_NS);
        if ns != INIT_NS {
            self.ns_of.insert(id, ns);
        }
        *self.ns_mounts.entry(ns).or_default() += 1;
    }

    /// Mount `id` is taken out of the tree: out of its namespace and its peer group.
    pub(super) fn left(&mut self, id: MntId) {
        let ns = self.ns_of.remove(&id).unwrap_or(INIT_NS);
        if let Some(n) = self.ns_mounts.get_mut(&ns) {
            *n = n.saturating_sub(1);
        }
        self.prop.remove(id);
    }

    /// The namespace mount `mnt` is in, if it is in the tree.
    pub fn ns_of(&self, mnt: MntId) -> Option<NsId> {
        if !self.attached(mnt) {
            return None;
        }
        Some(self.ns_of.get(&mnt).copied().unwrap_or(INIT_NS))
    }

    /// Namespace `ns`'s root mount.
    pub fn ns_root(&self, ns: NsId) -> Option<MntId> {
        self.nss.get(&ns).map(|n| n.root)
    }

    /// Whether `ns` is a namespace.
    pub fn ns_exists(&self, ns: NsId) -> bool {
        self.nss.contains_key(&ns)
    }

    /// Namespace `ns`'s inode number, as `/proc/<pid>/ns/mnt` and its `nsfs` file give it.
    pub fn ns_inum(ns: NsId) -> u32 {
        INUM_BASE.saturating_add(ns.saturating_sub(INIT_NS))
    }

    /// How many mounts in the tree namespace `ns` holds.
    pub fn ns_mounts(&self, ns: NsId) -> u64 {
        self.ns_mounts.get(&ns).copied().unwrap_or(0)
    }

    /// Whether the running counts of each namespace's mounts, and which namespace each mount
    /// is in, are what a count from the tree gives.
    #[cfg(test)]
    pub(crate) fn counts_hold(&self) -> bool {
        let mut c = self.clone();
        c.count_namespaces();
        let some = |m: &BTreeMap<NsId, u64>| -> BTreeMap<NsId, u64> {
            m.iter()
                .filter(|(_, n)| **n > 0)
                .map(|(k, v)| (*k, *v))
                .collect()
        };
        some(&c.ns_mounts) == some(&self.ns_mounts) && c.ns_of == self.ns_of
    }

    /// How many namespaces there are.
    pub fn namespaces(&self) -> usize {
        self.nss.len()
    }

    /// The namespaces, in order of their ids.
    pub fn ns_ids(&self) -> impl Iterator<Item = NsId> + '_ {
        self.nss.keys().copied()
    }

    /// The mounts of namespace `ns`, in the order they were attached.
    pub fn in_ns_order(&self, ns: NsId) -> Vec<MntId> {
        let all = self.in_order();
        if self.nss.len() == 1 {
            return all;
        }
        all.into_iter()
            .filter(|&m| self.ns_of.get(&m).copied().unwrap_or(INIT_NS) == ns)
            .collect()
    }

    /// The mounts under `top`, `top` first, each before the mounts under it and those under
    /// one mount in the order they were attached (a depth-first walk; no recursion).
    pub(crate) fn tree_order(&self, top: MntId) -> Vec<MntId> {
        let mut out = Vec::new();
        let mut todo = vec![top];
        while let Some(m) = todo.pop() {
            out.push(m);
            let mut kids: Vec<(u64, MntId)> = self
                .children(m)
                .filter_map(|c| self.mounts.get(&c).map(|cm| (cm.seq, c)))
                .collect();
            kids.sort_unstable();
            todo.extend(kids.into_iter().rev().map(|(_, c)| c));
        }
        out
    }

    /// A copy of namespace `from` (`unshare(CLONE_NEWNS)`): every mount of its tree again,
    /// with new ids, in the same places, each in the propagation state of its original (a
    /// shared one a peer of it). Returns the new namespace and each original's copy; `None` if
    /// `from` is no namespace. The caller has checked the bounds.
    pub(crate) fn copy_ns(&mut self, from: NsId) -> Option<(NsId, BTreeMap<MntId, MntId>)> {
        let root = self.ns_root(from)?;
        let order = self.tree_order(root);
        let ns = self.ns_ids.take();
        let mut copies = BTreeMap::new();
        for o in order {
            let Some(om) = self.mounts.get(&o).cloned() else {
                continue;
            };
            let id = self.mnt_ids.take();
            let (parent, point) = if o == root {
                (id, Point::Ino(om.root))
            } else {
                match copies.get(&om.parent) {
                    Some(&p) => (p, om.point.clone()),
                    None => {
                        self.mnt_ids.give_back(id);
                        continue;
                    }
                }
            };
            self.mounts.insert(
                id,
                Mount {
                    parent,
                    point: point.clone(),
                    seq: self.next_seq,
                    ..om
                },
            );
            self.next_seq = self.next_seq.saturating_add(1);
            *self.sb_mounts.entry(om.sb).or_default() += 1;
            if o != root {
                self.index(id, parent, point);
            }
            self.ns_of.insert(id, ns);
            self.prop.copy_state(id, o);
            copies.insert(o, id);
        }
        let root_copy = copies.get(&root).copied()?;
        self.ns_mounts.insert(ns, copies.len() as u64);
        self.nss.insert(
            ns,
            Ns {
                root: root_copy,
                refs: 0,
            },
        );
        self.event = self.event.wrapping_add(1);
        Some((ns, copies))
    }

    /// One more holder of namespace `ns`.
    pub(crate) fn hold_ns(&mut self, ns: NsId) {
        if let Some(n) = self.nss.get_mut(&ns) {
            n.refs = n.refs.saturating_add(1);
        }
    }

    /// One fewer holder of namespace `ns`: `true` if none is left and it is not the first (the
    /// caller then frees it, [`Mounts::drop_ns`]).
    pub(crate) fn unhold_ns(&mut self, ns: NsId) -> bool {
        match self.nss.get_mut(&ns) {
            Some(n) => {
                n.refs = n.refs.saturating_sub(1);
                n.refs == 0 && ns != INIT_NS
            }
            None => false,
        }
    }

    /// How many hold namespace `ns`.
    pub fn ns_refs(&self, ns: NsId) -> u64 {
        self.nss.get(&ns).map_or(0, |n| n.refs)
    }

    /// Frees namespace `ns` (not the first): its whole tree is taken out, as `MNT_DETACH` takes
    /// it but not propagated, each mount kept while it is used. Returns the mounts taken out.
    pub(crate) fn drop_ns(&mut self, ns: NsId) -> Vec<MntId> {
        if ns == INIT_NS {
            return Vec::new();
        }
        let Some(n) = self.nss.remove(&ns) else {
            return Vec::new();
        };
        let mut out = self.detach(n.root);
        self.left(n.root);
        self.out_of_tree.insert(n.root);
        out.push(n.root);
        self.ns_mounts.remove(&ns);
        self.ns_ids.give_back(ns);
        out
    }

    /// The namespaces but the first (id and root mount), then the propagation state, as
    /// [`wasmshim_linux_propagation::Groups::encode`] gives it.
    pub(super) fn save_namespaces(&self, w: &mut Writer) {
        ((self.nss.len() as u64).saturating_sub(1)).save(w);
        for (&id, n) in self.nss.iter().filter(|&(&id, _)| id != INIT_NS) {
            id.save(w);
            n.root.save(w);
        }
        let bytes = self.prop.encode();
        (bytes.len() as u64).save(w);
        for b in bytes {
            b.save(w);
        }
    }

    /// Reads what [`Mounts::save_namespaces`] wrote, as untrusted: ids other than the first's
    /// and each once, each root a mount of `mounts` that is its own parent at its own root,
    /// not the first's, and the root of no other.
    pub(super) fn load_namespaces(
        r: &mut Reader<'_>,
        mounts: &BTreeMap<MntId, Mount>,
    ) -> Result<(BTreeMap<NsId, Ns>, Vec<u8>), CkptError> {
        let bad = |what| Err(CkptError::new(what));
        let n = u64::load(r)?;
        if n > mounts.len() as u64 {
            return bad("too many mount namespaces");
        }
        let mut nss = first();
        let mut roots = BTreeSet::from([ROOT_MNT]);
        for _ in 0..n {
            let id = NsId::load(r)?;
            let root = MntId::load(r)?;
            let ok = id > INIT_NS
                && id <= MAX_NAMESPACES
                && mounts
                    .get(&root)
                    .is_some_and(|m| m.parent == root && m.point == Point::Ino(m.root))
                && roots.insert(root);
            if !ok || nss.insert(id, Ns { root, refs: 0 }).is_some() {
                return bad("bad mount namespace");
            }
        }
        let len = u64::load(r)?;
        // Every group and every mount at most once each, and their headers.
        let most = 16u64.saturating_add((mounts.len() as u64).saturating_mul(21));
        if len > most {
            return bad("propagation state too long");
        }
        let mut bytes = Vec::with_capacity(len as usize);
        for _ in 0..len {
            bytes.push(u8::load(r)?);
        }
        Ok((nss, bytes))
    }

    /// The propagation state read with the table: refused unless every mount it names is in
    /// the tree; and every namespace at most `max_mounts` mounts.
    pub(super) fn set_loaded_prop(
        &mut self,
        bytes: Vec<u8>,
        max_mounts: u64,
    ) -> Result<(), CkptError> {
        let most = u32::try_from(self.mounts.len()).unwrap_or(u32::MAX);
        // Group numbers are the lowest free, so none is above the most mounts there can have been
        // at once.
        let most_ids = u32::try_from(MAX_SAVED_MOUNTS).unwrap_or(u32::MAX);
        let prop = wasmshim_linux_propagation::Groups::decode(&bytes, most, most_ids)
            .map_err(|e| CkptError::new(e.0))?;
        if prop.entries().any(|(m, _)| !self.attached(m)) {
            return Err(CkptError::new(
                "propagation state of a mount not in the tree",
            ));
        }
        if self.ns_mounts.values().any(|&n| n > max_mounts) {
            return Err(CkptError::new(
                "a namespace holds more mounts than mount-max",
            ));
        }
        self.prop = prop;
        Ok(())
    }
}

/// The most mount namespaces a machine holds at once (Linux's `user.max_mnt_namespaces` is
/// set per machine; this is a hard bound under it).
pub const MAX_NAMESPACES: NsId = 1 << 16;

impl Mounts {
    /// One step of [`Mounts::leave`]: out of `at`'s mount through its mountpoint if `at` is
    /// that mount's root and it is attached at an inode; else `at`.
    pub fn leave_once(&self, at: Loc) -> Loc {
        match self.mounts.get(&at.mnt) {
            Some(m) if m.root == at.ino && m.parent != at.mnt => match m.point {
                Point::Ino(ino) => Loc { mnt: m.parent, ino },
                Point::Key(_) => at,
            },
            _ => at,
        }
    }
}

impl super::super::Vfs {
    /// `mountinfo`'s optional fields of mount `id` as a process of namespace `ns` with root
    /// `from` reads them (proc(5)): `shared:N`, `master:N`, `propagate_from:N` (the nearest group
    /// up the chain of masters with a member in `ns` under `from`, when it is not the master)
    /// and `unbindable`, each after a space.
    pub(super) fn optional_fields(
        &self,
        out: &mut Vec<u8>,
        id: MntId,
        ns: NsId,
        from: Option<Loc>,
        names: &mut super::super::Names,
    ) {
        let t = &self.mounts;
        if t.prop.is_empty() {
            return;
        }
        let s = t.prop.state(id);
        if let Some(g) = s.group {
            out.extend_from_slice(format!(" shared:{g}").as_bytes());
        }
        if let Some(x) = s.master {
            out.extend_from_slice(format!(" master:{x}").as_bytes());
            let mut at = Some(x);
            // Masters form no cycle; the bound only keeps a damaged table from looping.
            let mut steps = t.prop.group_count();
            while let Some(g) = at {
                let seen = t.prop.members(g).any(|p| {
                    t.ns_of(p) == Some(ns)
                        && t.get(p).is_some_and(|pm| {
                            from.is_none()
                                || self
                                    .path_rooted(
                                        Loc {
                                            mnt: p,
                                            ino: pm.root,
                                        },
                                        from,
                                        names,
                                    )
                                    .1
                        })
                });
                if seen {
                    if g != x {
                        out.extend_from_slice(format!(" propagate_from:{g}").as_bytes());
                    }
                    break;
                }
                if steps == 0 {
                    break;
                }
                steps -= 1;
                at = t.prop.master_of(g);
            }
        }
        if s.unbindable {
            out.extend_from_slice(b" unbindable");
        }
    }
}

impl Mounts {
    /// Sets what holds namespace `ns`, as a restore counts it.
    pub(crate) fn set_ns_refs(&mut self, ns: NsId, refs: u64) {
        if let Some(n) = self.nss.get_mut(&ns) {
            n.refs = refs;
        }
    }
}

impl Mounts {
    /// The mount attached directly at `point` of mount `parent`, if any.
    pub fn child_at(&self, parent: MntId, point: &Point) -> Option<MntId> {
        match point {
            Point::Ino(ino) => self.over.get(&(*ino, parent)).copied(),
            Point::Key(key) => self.over_key.get(&(parent, key.clone())).copied(),
        }
    }

    /// Attaches superblock `sb` (from `root`) at `point` of mount `parent` itself, not on top
    /// of what is there: a mount already at that point is moved onto the new one's root (a
    /// propagated mount goes beneath what the receiving mount had there).
    pub(crate) fn attach_beneath(
        &mut self,
        parent: MntId,
        point: Point,
        sb: SbId,
        root: Ino,
        flags: u32,
    ) -> MntId {
        let over = self.child_at(parent, &point);
        if let Some(e) = over {
            self.unindex(e);
        }
        let id = self.attach_at(parent, point, sb, root, flags);
        if let Some(e) = over {
            self.reindex(e, id, Point::Ino(root));
        }
        id
    }

    /// Takes mount `id` from where it is attached (its index entries only).
    fn unindex(&mut self, id: MntId) {
        let Some(m) = self.mounts.get(&id) else {
            return;
        };
        let (parent, point) = (m.parent, m.point.clone());
        match point {
            Point::Ino(ino) => self.over.remove(&(ino, parent)),
            Point::Key(key) => self.over_key.remove(&(parent, key)),
        };
        if let Some(c) = self.children.get_mut(&parent) {
            c.remove(&id);
            if c.is_empty() {
                self.children.remove(&parent);
            }
        }
    }

    /// Attaches mount `id`, unindexed, at `point` of `parent`.
    fn reindex(&mut self, id: MntId, parent: MntId, point: Point) {
        if let Some(m) = self.mounts.get_mut(&id) {
            m.parent = parent;
            m.point = point.clone();
        }
        self.index(id, parent, point);
    }

    /// `MS_MOVE`: mount `id`, and every mount under it, from where it is to `point` of mount
    /// `parent`, which is in the same namespace and not under it (the caller has checked).
    /// The order of the table stays: mountinfo lists a moved mount where it was.
    pub(crate) fn move_mount(&mut self, id: MntId, parent: MntId, point: Point) {
        self.unindex(id);
        self.reindex(id, parent, point);
        self.event = self.event.wrapping_add(1);
    }

    /// Detaches mount `c` and puts mount `k`, attached on its root, in its place.
    pub(crate) fn lift_topper(&mut self, c: MntId, k: MntId) {
        let Some((parent, point)) = self.mounts.get(&c).map(|m| (m.parent, m.point.clone())) else {
            return;
        };
        self.unindex(k);
        self.detach(c);
        self.reindex(k, parent, point);
    }
}
