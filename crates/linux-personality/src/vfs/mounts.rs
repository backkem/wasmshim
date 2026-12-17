//! Mounts: file system instances (superblocks) and where they are attached (mounts), in one
//! mount table (Linux's mount namespace; there is one).
//!
//! A walk stands at a [`Loc`], a mount and an inode of that mount's superblock (Linux's
//! `struct path`): the same inode can be reached through more than one mount, and the mount is
//! what `..` leaves by, what a mount is attached under, and whose flags apply. A mount is
//! attached at a mountpoint, an inode as seen through its parent mount, so a mountpoint is
//! keyed by (parent mount, inode). Mounts stacked on one mountpoint hide each other: the walk
//! enters the last.
//!
//! Superblocks whose files are inodes of the [`super::Vfs`] (the root's, and later tmpfs,
//! devpts and binderfs instances) keep them in the one inode map.

use std::collections::{BTreeMap, BTreeSet};

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};

use super::{Ino, ROOT};

/// A mount's id, as `/proc/<pid>/mountinfo` shows it.
pub type MntId = u32;
/// A superblock's id.
pub type SbId = u32;

/// Where a walk stands: a mount and an inode of its superblock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Loc {
    /// The mount the walk came through.
    pub mnt: MntId,
    /// The inode, of that mount's superblock.
    pub ino: Ino,
}

impl Loc {
    /// An inode of the root file system as the root mount shows it.
    pub const fn root_fs(ino: Ino) -> Self {
        Self { mnt: ROOT_MNT, ino }
    }
}

/// The root mount, the image's file system on `/`.
pub const ROOT_MNT: MntId = 1;
/// The root superblock.
pub const ROOT_SB: SbId = 1;
/// The root directory as a walk sees it.
pub const ROOT_LOC: Loc = Loc {
    mnt: ROOT_MNT,
    ino: ROOT,
};

/// What a superblock is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FsKind {
    /// The image and what is written over it (`rootfs`).
    Rootfs,
    /// `proc`, generated from the kernel's state.
    Proc,
    /// `sysfs`, generated from the kernel's state.
    Sysfs,
}

impl FsKind {
    /// For a generated file system, the path its generator names its files by: a walk that
    /// enters one goes on in the generator, as this path and the rest.
    pub fn generated(self) -> Option<&'static [u8]> {
        match self {
            Self::Rootfs => None,
            Self::Proc => Some(b"/proc"),
            Self::Sysfs => Some(b"/sys"),
        }
    }

    fn code(self) -> u8 {
        match self {
            Self::Rootfs => 0,
            Self::Proc => 1,
            Self::Sysfs => 2,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::Rootfs,
            1 => Self::Proc,
            2 => Self::Sysfs,
            _ => return None,
        })
    }
}

/// Ids handed out lowest free first, in logarithmic time: the ids below `next` that are free.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Ids {
    free: BTreeSet<u32>,
    next: u32,
}

impl Ids {
    /// The free ids of a map whose keys are the ids in use (from 1).
    fn of<V>(used: &BTreeMap<u32, V>) -> Self {
        let next = used.keys().next_back().map_or(1, |&k| k.saturating_add(1));
        let mut free = BTreeSet::new();
        let mut want = 1;
        for &k in used.keys() {
            free.extend(want..k);
            want = k.saturating_add(1);
        }
        Self { free, next }
    }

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

    #[cfg_attr(not(test), allow(dead_code))]
    fn give_back(&mut self, id: u32) {
        if id.checked_add(1) == Some(self.next) {
            self.next = id;
            while self.next > 1 && self.free.remove(&(self.next - 1)) {
                self.next -= 1;
            }
        } else {
            self.free.insert(id);
        }
    }
}

/// A file system instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Superblock {
    /// Its type.
    pub kind: FsKind,
    /// `st_dev` of its files.
    pub dev: u64,
    /// Its root directory.
    pub root: Ino,
}

/// One mount: a superblock (from `root` down) attached at a mountpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// The mount it is attached under (the root mount is its own parent).
    pub parent: MntId,
    /// The mountpoint, an inode as seen through `parent` (the root mount's is its root).
    pub point: Ino,
    /// The superblock it shows.
    pub sb: SbId,
    /// The directory of the superblock it shows (its root, but for a bind mount).
    pub root: Ino,
}

/// The mount table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mounts {
    pub(crate) sbs: BTreeMap<SbId, Superblock>,
    pub(crate) mounts: BTreeMap<MntId, Mount>,
    /// The mount on top of each mountpoint, by (parent mount, inode).
    pub(crate) over: BTreeMap<(MntId, Ino), MntId>,
    sb_ids: Ids,
    mnt_ids: Ids,
}

impl Default for Mounts {
    fn default() -> Self {
        Self::new()
    }
}

impl Mounts {
    /// The table of a machine that mounted nothing: the root superblock on `/`.
    pub fn new() -> Self {
        let mut sbs = BTreeMap::new();
        sbs.insert(
            ROOT_SB,
            Superblock {
                kind: FsKind::Rootfs,
                dev: super::DEV,
                root: ROOT,
            },
        );
        let mut mounts = BTreeMap::new();
        mounts.insert(
            ROOT_MNT,
            Mount {
                parent: ROOT_MNT,
                point: ROOT,
                sb: ROOT_SB,
                root: ROOT,
            },
        );
        Self {
            sb_ids: Ids::of(&sbs),
            mnt_ids: Ids::of(&mounts),
            sbs,
            mounts,
            over: BTreeMap::new(),
        }
    }

    /// `at` as a walk enters it: the root of the mount on top of it, if it is a mountpoint
    /// (through every mount stacked there).
    pub fn enter(&self, mut at: Loc) -> Loc {
        while let Some(&m) = self.over.get(&(at.mnt, at.ino)) {
            match self.mounts.get(&m) {
                Some(mount) => {
                    at = Loc {
                        mnt: m,
                        ino: mount.root,
                    }
                }
                None => break,
            }
        }
        at
    }

    /// Where `..` of a mount's root leads before the parent directory is taken: the
    /// mountpoint it is attached at, through every mount it sits on. The root mount's root
    /// stays where it is.
    pub fn leave(&self, mut at: Loc) -> Loc {
        while at.mnt != ROOT_MNT {
            match self.mounts.get(&at.mnt) {
                Some(m) if m.root == at.ino => {
                    at = Loc {
                        mnt: m.parent,
                        ino: m.point,
                    }
                }
                _ => break,
            }
        }
        at
    }

    /// The generator's path of mount `mnt`'s file system, if it is a generated one
    /// ([`FsKind::generated`]).
    pub fn generated(&self, mnt: MntId) -> Option<&'static [u8]> {
        let m = self.mounts.get(&mnt)?;
        self.sbs.get(&m.sb)?.kind.generated()
    }

    /// Whether `at` is the root of its mount.
    pub fn is_mount_root(&self, at: Loc) -> bool {
        self.mounts.get(&at.mnt).is_some_and(|m| m.root == at.ino)
    }

    /// Adds a superblock; its id is the lowest free one.
    pub(crate) fn add_superblock(&mut self, sb: Superblock) -> SbId {
        let id = self.sb_ids.take();
        self.sbs.insert(id, sb);
        id
    }

    /// Attaches superblock `sb` (from its directory `root` down) on top of what is at `at`,
    /// the mount on top of `at` first if there is one; the new mount's id is the lowest free one.
    pub(crate) fn attach(&mut self, at: Loc, sb: SbId, root: Ino) -> MntId {
        let at = self.enter(at);
        let id = self.mnt_ids.take();
        self.mounts.insert(
            id,
            Mount {
                parent: at.mnt,
                point: at.ino,
                sb,
                root,
            },
        );
        self.over.insert((at.mnt, at.ino), id);
        id
    }
}

impl Ckpt for Loc {
    fn save(&self, w: &mut Writer) {
        self.mnt.save(w);
        self.ino.save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(Self {
            mnt: Ckpt::load(r)?,
            ino: Ckpt::load(r)?,
        })
    }
}

/// The most mounts a checkpoint may hold: more than any table a guest can make.
const MAX_SAVED_MOUNTS: u64 = 1 << 20;

impl Mounts {
    /// Saves the superblocks and the mounts; which mount is on which mountpoint follows from
    /// them.
    pub(crate) fn save(&self, w: &mut Writer) {
        (self.sbs.len() as u64).save(w);
        for (id, sb) in &self.sbs {
            id.save(w);
            sb.kind.code().save(w);
            sb.dev.save(w);
            sb.root.save(w);
        }
        (self.mounts.len() as u64).save(w);
        for (id, m) in &self.mounts {
            id.save(w);
            m.parent.save(w);
            m.point.save(w);
            m.sb.save(w);
            m.root.save(w);
        }
    }

    /// Loads a saved table, as untrusted bytes: every mount's superblock and parent exist,
    /// every chain of parents ends at the root mount, no two mounts sit on one mountpoint, and
    /// `exists` knows every inode the table names.
    pub(crate) fn load(
        r: &mut Reader<'_>,
        exists: impl Fn(Ino) -> bool,
    ) -> Result<Self, CkptError> {
        let bad = |what| Err(CkptError::new(what));
        let n = u64::load(r)?;
        if n > MAX_SAVED_MOUNTS {
            return bad("too many superblocks");
        }
        let mut sbs = BTreeMap::new();
        for _ in 0..n {
            let id = SbId::load(r)?;
            let Some(kind) = FsKind::from_code(u8::load(r)?) else {
                return bad("bad file system type");
            };
            let sb = Superblock {
                kind,
                dev: Ckpt::load(r)?,
                root: Ckpt::load(r)?,
            };
            if !exists(sb.root) || sbs.insert(id, sb).is_some() {
                return bad("bad superblock");
            }
        }
        let n = u64::load(r)?;
        if n > MAX_SAVED_MOUNTS {
            return bad("too many mounts");
        }
        let mut mounts = BTreeMap::new();
        for _ in 0..n {
            let id = MntId::load(r)?;
            let m = Mount {
                parent: Ckpt::load(r)?,
                point: Ckpt::load(r)?,
                sb: Ckpt::load(r)?,
                root: Ckpt::load(r)?,
            };
            if !sbs.contains_key(&m.sb)
                || !exists(m.point)
                || !exists(m.root)
                || mounts.insert(id, m).is_some()
            {
                return bad("bad mount");
            }
        }
        match (mounts.get(&ROOT_MNT), sbs.get(&ROOT_SB)) {
            (Some(m), Some(sb))
                if m.parent == ROOT_MNT && m.sb == ROOT_SB && m.root == ROOT && sb.root == ROOT => {
            }
            _ => return bad("no root mount"),
        }
        // Every chain of parents ends at the root mount. Each mount is walked from once: a
        // chain stops at a mount already known to reach the root, so the whole check is
        // linear in the mounts; a chain that comes back to a mount of its own walk is a cycle.
        let mut reach = BTreeSet::from([ROOT_MNT]);
        for &id in mounts.keys() {
            let mut chain = Vec::new();
            let mut p = id;
            while !reach.contains(&p) {
                if chain.len() > mounts.len() {
                    return bad("a mount does not lead to the root mount");
                }
                chain.push(p);
                p = match mounts.get(&p) {
                    Some(m) => m.parent,
                    None => return bad("a mount does not lead to the root mount"),
                };
            }
            reach.extend(chain);
        }
        let mut over = BTreeMap::new();
        for (&id, m) in &mounts {
            if id == ROOT_MNT {
                continue;
            }
            if over.insert((m.parent, m.point), id).is_some() {
                return bad("two mounts on one mountpoint");
            }
        }
        Ok(Self {
            sb_ids: Ids::of(&sbs),
            mnt_ids: Ids::of(&mounts),
            sbs,
            mounts,
            over,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp_sb(root: Ino) -> Superblock {
        Superblock {
            kind: FsKind::Rootfs,
            dev: 0x99,
            root,
        }
    }

    fn saved(m: &Mounts) -> Vec<u8> {
        let mut w = Writer::new();
        m.save(&mut w);
        w.into_bytes()
    }

    fn load(bytes: &[u8], known: &[Ino]) -> Result<Mounts, CkptError> {
        Mounts::load(&mut Reader::new(bytes), |i| known.contains(&i))
    }

    #[test]
    fn a_walk_enters_the_top_mount_and_leaves_through_the_mountpoint() {
        let mut m = Mounts::new();
        let point = Loc::root_fs(5);
        let lower = m.add_superblock(tmp_sb(100));
        let a = m.attach(point, lower, 100);
        // A second mount on the same place goes on top of the first.
        let upper = m.add_superblock(tmp_sb(200));
        let b = m.attach(point, upper, 200);
        assert_eq!((a, b), (2, 3));
        assert_eq!(m.enter(point), Loc { mnt: b, ino: 200 });
        assert_eq!(m.leave(Loc { mnt: b, ino: 200 }), point);
        // Below a mount's root nothing is left.
        assert_eq!(m.leave(Loc { mnt: b, ino: 201 }), Loc { mnt: b, ino: 201 });
        assert_eq!(m.leave(ROOT_LOC), ROOT_LOC);
        assert!(m.is_mount_root(Loc { mnt: a, ino: 100 }));
        // The same inode through another parent mount is another mountpoint.
        assert_eq!(m.enter(Loc { mnt: a, ino: 5 }), Loc { mnt: a, ino: 5 });
    }

    #[test]
    fn a_table_round_trips() {
        let mut m = Mounts::new();
        let sb = m.add_superblock(tmp_sb(100));
        let a = m.attach(Loc::root_fs(5), sb, 100);
        m.attach(Loc { mnt: a, ino: 101 }, sb, 100);
        let bytes = saved(&m);
        assert_eq!(load(&bytes, &[ROOT, 5, 100, 101]), Ok(m));
        assert_eq!(
            saved(&Mounts::new()),
            saved(&load(&saved(&Mounts::new()), &[ROOT]).unwrap())
        );
    }

    #[test]
    fn a_saved_table_is_checked() {
        let fine = || {
            let mut m = Mounts::new();
            let sb = m.add_superblock(tmp_sb(100));
            m.attach(Loc::root_fs(5), sb, 100);
            m
        };
        let known = [ROOT, 5, 100];
        assert!(load(&saved(&fine()), &known).is_ok());
        // An inode the filesystem does not hold.
        assert!(load(&saved(&fine()), &[ROOT, 100]).is_err());
        // A superblock that is not there.
        let mut m = fine();
        m.mounts.get_mut(&2).unwrap().sb = 7;
        assert!(load(&saved(&m), &known).is_err());
        // A parent that is not there, and a cycle of parents.
        let mut m = fine();
        m.mounts.get_mut(&2).unwrap().parent = 9;
        assert!(load(&saved(&m), &known).is_err());
        let mut m = fine();
        m.mounts.get_mut(&2).unwrap().parent = 2;
        assert!(load(&saved(&m), &known).is_err());
        // Two mounts on one mountpoint.
        let mut m = fine();
        let again = m.mounts[&2].clone();
        m.mounts.insert(3, again);
        assert!(load(&saved(&m), &known).is_err());
        // No root mount, or one that is not the root's.
        let mut m = fine();
        m.mounts.remove(&ROOT_MNT);
        assert!(load(&saved(&m), &known).is_err());
        let mut m = fine();
        m.mounts.get_mut(&ROOT_MNT).unwrap().root = 5;
        assert!(load(&saved(&m), &known).is_err());
        // A count past the bound, and bytes cut short.
        let mut w = Writer::new();
        (MAX_SAVED_MOUNTS + 1).save(&mut w);
        assert!(load(&w.into_bytes(), &known).is_err());
        let bytes = saved(&fine());
        for n in 0..bytes.len() {
            assert!(load(&bytes[..n], &known).is_err(), "{n} bytes");
        }
    }

    /// Ids handed out and given back in any order stay the lowest free ones, and the
    /// allocator equals one rebuilt from the ids in use.
    #[test]
    fn ids_are_the_lowest_free() {
        let mut ids = Ids::of(&BTreeMap::<u32, ()>::new());
        let mut used = BTreeMap::new();
        let mut seed = 7u64;
        for _ in 0..2000 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            if seed >> 62 == 0 && !used.is_empty() {
                let nth = (seed >> 20) as usize % used.len();
                let id = *used.keys().nth(nth).unwrap();
                used.remove(&id);
                ids.give_back(id);
            } else {
                let lowest = (1..).find(|i| !used.contains_key(i)).unwrap();
                assert_eq!(ids.take(), lowest);
                used.insert(lowest, ());
            }
            assert_eq!(ids, Ids::of(&used));
        }
    }

    /// One long chain of mounts loads in linear time (a quadratic check would take minutes).
    #[test]
    fn a_long_chain_of_mounts_loads_quickly() {
        let mut m = Mounts::new();
        let sb = m.add_superblock(Superblock {
            kind: FsKind::Rootfs,
            dev: 0x99,
            root: 100,
        });
        let mut at = Loc::root_fs(5);
        for _ in 0..200_000 {
            let id = m.attach(at, sb, 100);
            at = Loc { mnt: id, ino: 5 };
        }
        let mut w = Writer::new();
        m.save(&mut w);
        let bytes = w.into_bytes();
        let loaded = Mounts::load(&mut Reader::new(&bytes), |i| [ROOT, 5, 100].contains(&i));
        assert_eq!(loaded, Ok(m));
    }
}
