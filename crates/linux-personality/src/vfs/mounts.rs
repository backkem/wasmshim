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
//! Superblocks whose files are inodes of the [`super::Vfs`] (the root's, tmpfs and devpts
//! instances) keep them in the one inode map, each inode marked with its superblock, which
//! counts its inodes, its open files and its bytes (a tmpfs's `size` and `nr_inodes` bound
//! them). Generated file systems (proc, sysfs) hold no inodes: a walk goes on in their
//! generator ([`FsKind::generated`]).
//!
//! A read-only file system whose inodes are read on demand from a reader (an image or a disk)
//! is not built, and the table leaves room for it: a type of its own here and a superblock
//! holding the reader; nothing in a superblock or a mount assumes its inodes were all made at
//! mount. [`super::Vfs::lookup`] takes the VFS shared, so such a type would make a directory's
//! inodes the first time a walk reaches it through a cell of its own.

use std::collections::{BTreeMap, BTreeSet};

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};

use super::{Ino, ROOT};

mod ns;
pub use ns::{INIT_NS, MAX_NAMESPACES, Ns, NsId};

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
    /// `tmpfs`: files in memory.
    Tmpfs,
    /// `devpts`: the pseudoterminals' nodes (one instance, whatever mounts it).
    Devpts,
    /// `selinuxfs`: SELinux's interface, generated (one instance, whatever mounts it).
    Selinuxfs,
    /// `binder`: binderfs, a set of binder devices of its own for each mount.
    Binderfs,
    /// `cgroup2`: the cgroup v2 hierarchy (one instance, whatever mounts it).
    Cgroup2,
    /// `ext4`, read-only, from a loop device (the `ext4` feature).
    Ext4,
    /// `bpf`: pins of bpf(2) objects, an instance of its own for each mount (the `bpf` feature).
    Bpf,
    /// `erofs`, read-only, from a loop device (the `erofs` feature).
    Erofs,
}

impl FsKind {
    /// For a generated file system, the path its generator names its files by: a walk that
    /// enters one goes on in the generator, as this path and the rest.
    pub fn generated(self) -> Option<&'static [u8]> {
        match self {
            Self::Proc => Some(b"/proc"),
            Self::Sysfs => Some(b"/sys"),
            // A key of its own: sysfs's `fs/selinux` is an empty directory, mounted on or not.
            Self::Selinuxfs => Some(b"/selinuxfs"),
            Self::Cgroup2 => Some(crate::cgroupfs::ROOT_KEY),
            Self::Rootfs
            | Self::Tmpfs
            | Self::Devpts
            | Self::Binderfs
            | Self::Ext4
            | Self::Bpf
            | Self::Erofs => None,
        }
    }

    /// The name `mount(2)` takes and `/proc/mounts` shows.
    pub fn name(self) -> &'static str {
        match self {
            Self::Rootfs => "rootfs",
            Self::Proc => "proc",
            Self::Sysfs => "sysfs",
            Self::Tmpfs => "tmpfs",
            Self::Devpts => "devpts",
            Self::Selinuxfs => "selinuxfs",
            Self::Binderfs => "binder",
            Self::Cgroup2 => "cgroup2",
            Self::Ext4 => "ext4",
            Self::Bpf => "bpf",
            Self::Erofs => "erofs",
        }
    }

    /// The type `mount(2)` names, if it is one that can be mounted.
    pub fn by_name(name: &[u8]) -> Option<Self> {
        Some(match name {
            b"proc" => Self::Proc,
            b"sysfs" => Self::Sysfs,
            b"tmpfs" => Self::Tmpfs,
            b"devpts" => Self::Devpts,
            #[cfg(feature = "selinux")]
            b"selinuxfs" => Self::Selinuxfs,
            #[cfg(feature = "binder")]
            b"binder" => Self::Binderfs,
            b"cgroup2" => Self::Cgroup2,
            #[cfg(feature = "ext4")]
            b"ext4" => Self::Ext4,
            #[cfg(feature = "bpf")]
            b"bpf" => Self::Bpf,
            #[cfg(feature = "erofs")]
            b"erofs" => Self::Erofs,
            _ => return None,
        })
    }

    fn code(self) -> u8 {
        match self {
            Self::Rootfs => 0,
            Self::Proc => 1,
            Self::Sysfs => 2,
            Self::Tmpfs => 3,
            Self::Devpts => 4,
            Self::Selinuxfs => 5,
            Self::Binderfs => 6,
            Self::Cgroup2 => 7,
            Self::Ext4 => 8,
            Self::Bpf => 9,
            Self::Erofs => 10,
        }
    }

    fn from_code(c: u8) -> Option<Self> {
        Some(match c {
            0 => Self::Rootfs,
            1 => Self::Proc,
            2 => Self::Sysfs,
            3 => Self::Tmpfs,
            4 => Self::Devpts,
            5 => Self::Selinuxfs,
            6 => Self::Binderfs,
            7 => Self::Cgroup2,
            8 => Self::Ext4,
            9 => Self::Bpf,
            10 => Self::Erofs,
            _ => return None,
        })
    }
}

/// The minor number of `dev` if it is an anonymous device (major 0, not 0:0), as
/// [`Mounts::new_dev`] gives them.
fn anon_minor(dev: u64) -> Option<u32> {
    let d = u32::try_from(dev).ok()?;
    match super::decode_dev(d) {
        (0, minor) if minor > 0 => Some(minor),
        _ => None,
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
        Self::of_keys(used.keys().copied())
    }

    /// The free ids from 1 among `used`, given in rising order.
    fn of_keys(used: impl Iterator<Item = u32>) -> Self {
        let mut free = BTreeSet::new();
        let mut want = 1;
        for k in used {
            free.extend(want..k);
            want = k.saturating_add(1).max(want);
        }
        Self { free, next: want }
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

    /// Marks `id` as in use.
    fn mark(&mut self, id: u32) {
        if id >= self.next {
            self.free.extend(self.next..id);
            self.next = id.saturating_add(1);
        } else {
            self.free.remove(&id);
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
}

/// cgroup2's own mount options, in the order `/proc/mounts` shows them (Linux 6.18's
/// `cgroup2_fs_parameters`; gk). Each is a flag of the one hierarchy that every mount of it
/// shows; none changes anything here, as none of the delegation, controllers or events they
/// are about is here.
pub const CGROUP2_OPTIONS: [&str; 6] = [
    "nsdelegate",
    "favordynmods",
    "memory_localevents",
    "memory_recursiveprot",
    "memory_hugetlb_accounting",
    "pids_localevents",
];

/// A superblock's options, as `mount(2)`'s data gave them and `/proc/mounts` shows them.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SbOpts {
    /// None of its own.
    None,
    /// tmpfs(5): the most bytes and inodes it holds, its root's mode, owner and group.
    Tmpfs {
        size: u64,
        nr_inodes: u64,
        mode: u32,
        uid: u32,
        gid: u32,
    },
    /// proc(5): `hidepid` (0 to 2, or 4 for `ptraceable`) and `gid`.
    Proc { hidepid: u8, gid: Option<u32> },
    /// devpts: the mode and group of new pseudoterminals, and the mode of `ptmx`.
    Devpts {
        mode: u32,
        ptmxmode: u32,
        gid: Option<u32>,
    },
    /// binderfs: the most binder devices it holds (`max`, if named) and whether it shows the
    /// driver's statistics (`stats=global`).
    Binderfs { max: Option<u32>, stats: bool },
    /// bpf: its root's permission bits (`mode`, 0777 unless named; the root is sticky too).
    Bpf { mode: u32 },
    /// cgroup2: the hierarchy's options, a bit each of [`CGROUP2_OPTIONS`].
    Cgroup2 { flags: u8 },
    /// ext4: the loop device it was mounted from, and what its superblock says of its size
    /// (its blocks and inodes, and how many are free).
    Ext4 {
        device: u32,
        block_size: u32,
        blocks: u64,
        free_blocks: u64,
        inodes: u32,
        free_inodes: u32,
    },
    /// erofs: the loop device it was mounted from, and what its superblock says of its size
    /// (nothing of it is free).
    Erofs {
        device: u32,
        block_size: u32,
        blocks: u64,
        inodes: u64,
    },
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
    /// Read-only (`SB_RDONLY`): no mount of it may change it.
    pub ro: bool,
    /// Its options.
    pub opts: SbOpts,
}

/// Mount flags, as statfs(2)'s `f_flags` has them.
pub mod flags {
    /// `ST_RDONLY`.
    pub const RDONLY: u32 = 1;
    /// `ST_NOSUID`.
    pub const NOSUID: u32 = 2;
    /// `ST_NODEV`.
    pub const NODEV: u32 = 4;
    /// `ST_NOEXEC`.
    pub const NOEXEC: u32 = 8;
    /// `ST_NOATIME`.
    pub const NOATIME: u32 = 1024;
    /// `ST_NODIRATIME`.
    pub const NODIRATIME: u32 = 2048;
    /// `ST_RELATIME`.
    pub const RELATIME: u32 = 4096;
    /// `ST_NOSYMFOLLOW`.
    pub const NOSYMFOLLOW: u32 = 8192;
    /// All of them.
    pub const ALL: u32 =
        RDONLY | NOSUID | NODEV | NOEXEC | NOATIME | NODIRATIME | RELATIME | NOSYMFOLLOW;
}

/// Where a mount is attached.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Point {
    /// An inode, as seen through the parent mount.
    Ino(Ino),
    /// A directory of a generated file system (the parent mount's), by its generator's key
    /// (`/proc/sys/fs/binfmt_misc`).
    Key(Vec<u8>),
}

/// One mount: a superblock (from `root` down) attached at a mountpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// The mount it is attached under. The root mount and a detached mount
    /// (`umount2(MNT_DETACH)` while something still uses it) are their own parent.
    pub parent: MntId,
    /// The mountpoint, as seen through `parent` (the root mount's is its root).
    pub point: Point,
    /// The superblock it shows.
    pub sb: SbId,
    /// The directory of the superblock it shows (its root, but for a bind mount).
    pub root: Ino,
    /// Its flags ([`flags`]; `RDONLY` here is the mount's, the superblock has its own).
    pub flags: u32,
    /// When it was attached, in the table's order: `/proc/<pid>/mounts` lists in that order.
    pub seq: u64,
    /// The source `mount(2)` was given (`/proc/<pid>/mounts`'s first field).
    pub source: Vec<u8>,
}

/// The mount table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mounts {
    pub(crate) sbs: BTreeMap<SbId, Superblock>,
    pub(crate) mounts: BTreeMap<MntId, Mount>,
    /// The mount on top of each mountpoint, by (point, parent mount): all the mounts on an
    /// inode, through whichever mount, are one range.
    over: BTreeMap<(Ino, MntId), MntId>,
    over_key: BTreeMap<(MntId, Vec<u8>), MntId>,
    /// The mounts attached under each mount.
    children: BTreeMap<MntId, BTreeSet<MntId>>,
    sb_ids: Ids,
    mnt_ids: Ids,
    /// Minor numbers of anonymous devices (`st_dev` 0:n) for new superblocks.
    devs: Ids,
    /// Mounts `umount2(MNT_EXPIRE)` marked (not saved: a restored machine marks again).
    expiring: BTreeSet<MntId>,
    /// The next mount's [`Mount::seq`].
    next_seq: u64,
    /// The mounts taken out of the tree and not yet forgotten.
    out_of_tree: BTreeSet<MntId>,
    /// How many superblocks have each device number.
    dev_users: BTreeMap<u64, u64>,
    /// How many mounts, in the tree or out of it, show each superblock.
    sb_mounts: BTreeMap<SbId, u64>,
    /// How many open file descriptions were opened through each mount, and how many of
    /// those for writing (not saved: a restore counts them again as it loads them).
    uses: BTreeMap<MntId, (u64, u64)>,
    /// How often the tree changed: a mount attached or detached, or its flags set (Linux's
    /// namespace event, which `/proc/<pid>/mounts` and `mountinfo` report to `poll`). Not
    /// saved: a restored machine counts from 0, and its open files of the table with it.
    pub(crate) event: u64,
    /// The mount namespaces, the first ([`INIT_NS`], whose root is [`ROOT_MNT`]) among them.
    nss: BTreeMap<NsId, Ns>,
    /// The namespace of each mount in the tree that is not in the first (empty while there is
    /// one namespace).
    ns_of: BTreeMap<MntId, NsId>,
    /// How many mounts in the tree each namespace holds, its root among them.
    ns_mounts: BTreeMap<NsId, u64>,
    ns_ids: Ids,
    /// Which mounts are shared, slaves or unbindable (none, until a mount says so).
    pub(crate) prop: wasmshim_linux_propagation::Groups,
}

impl Default for Mounts {
    fn default() -> Self {
        Self::new()
    }
}

/// The root superblock.
fn root_sb() -> Superblock {
    Superblock {
        kind: FsKind::Rootfs,
        dev: super::DEV,
        root: ROOT,
        ro: false,
        opts: SbOpts::None,
    }
}

impl Mounts {
    /// The table of a machine that mounted nothing: the root superblock on `/`.
    pub fn new() -> Self {
        let mut sbs = BTreeMap::new();
        sbs.insert(ROOT_SB, root_sb());
        let mut mounts = BTreeMap::new();
        mounts.insert(
            ROOT_MNT,
            Mount {
                parent: ROOT_MNT,
                point: Point::Ino(ROOT),
                sb: ROOT_SB,
                root: ROOT,
                flags: 0,
                seq: 0,
                source: b"rootfs".to_vec(),
            },
        );
        Self::indexed(sbs, mounts, ns::first())
    }

    /// A table with its indexes built from its superblocks, mounts and namespaces.
    fn indexed(
        sbs: BTreeMap<SbId, Superblock>,
        mounts: BTreeMap<MntId, Mount>,
        nss: BTreeMap<NsId, Ns>,
    ) -> Self {
        let roots: BTreeSet<MntId> = nss.values().map(|n| n.root).collect();
        // An anonymous minor is at most 20 bits ([`super::decode_dev`]), so its free numbers are
        // bounded as a mount's are.
        let devs: BTreeSet<u32> = sbs.values().filter_map(|sb| anon_minor(sb.dev)).collect();
        let mut t = Self {
            sb_ids: Ids::of(&sbs),
            mnt_ids: Ids::of(&mounts),
            devs: Ids::of_keys(devs.into_iter()),
            sbs,
            mounts,
            over: BTreeMap::new(),
            over_key: BTreeMap::new(),
            children: BTreeMap::new(),
            expiring: BTreeSet::new(),
            next_seq: 0,
            dev_users: BTreeMap::new(),
            out_of_tree: BTreeSet::new(),
            sb_mounts: BTreeMap::new(),
            uses: BTreeMap::new(),
            event: 0,
            ns_ids: Ids::of(&nss),
            nss,
            ns_of: BTreeMap::new(),
            ns_mounts: BTreeMap::new(),
            prop: Default::default(),
        };
        for s in t.sbs.values() {
            *t.dev_users.entry(s.dev).or_default() += 1;
        }
        for (&id, m) in &t.mounts {
            *t.sb_mounts.entry(m.sb).or_default() += 1;
            if m.parent == id && !roots.contains(&id) {
                t.out_of_tree.insert(id);
            }
        }
        t.next_seq = t
            .mounts
            .values()
            .map(|m| m.seq.saturating_add(1))
            .max()
            .unwrap_or(0);
        let attached: Vec<(MntId, MntId, Point)> = t
            .mounts
            .iter()
            .filter(|(id, m)| m.parent != **id)
            .map(|(&id, m)| (id, m.parent, m.point.clone()))
            .collect();
        for (id, parent, point) in attached {
            t.index(id, parent, point);
        }
        t.count_namespaces();
        t
    }

    fn index(&mut self, id: MntId, parent: MntId, point: Point) {
        match point {
            Point::Ino(ino) => self.over.insert((ino, parent), id),
            Point::Key(key) => self.over_key.insert((parent, key), id),
        };
        self.children.entry(parent).or_default().insert(id);
    }

    /// How many mounts there are, the root's and detached ones included.
    pub fn count(&self) -> usize {
        self.mounts.len()
    }

    /// A mount.
    pub fn get(&self, mnt: MntId) -> Option<&Mount> {
        self.mounts.get(&mnt)
    }

    /// Superblock `sb`.
    pub fn superblock(&self, sb: SbId) -> Option<&Superblock> {
        self.sbs.get(&sb)
    }

    /// The superblock a mount shows.
    pub fn sb_of(&self, mnt: MntId) -> Option<&Superblock> {
        self.sbs.get(&self.mounts.get(&mnt)?.sb)
    }

    /// Whether `mnt` is attached in the tree (the root mount, or one whose parents lead to it).
    pub fn attached(&self, mnt: MntId) -> bool {
        // Nothing is mounted in a mount out of the tree, and taking one out takes out all
        // under it: a mount is in the tree unless it was taken out itself.
        self.mounts.contains_key(&mnt) && !self.out_of_tree.contains(&mnt)
    }

    /// The mounts attached directly under `mnt`.
    pub fn children(&self, mnt: MntId) -> impl Iterator<Item = MntId> + '_ {
        self.children.get(&mnt).into_iter().flatten().copied()
    }

    /// `at` as a walk enters it: the root of the mount on top of it, if it is a mountpoint
    /// (through every mount stacked there).
    pub fn enter(&self, mut at: Loc) -> Loc {
        while let Some(&m) = self.over.get(&(at.ino, at.mnt)) {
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

    /// The mount on top of directory `key` of generated mount `mnt`, entered as
    /// [`Mounts::enter`] enters one: `None` if nothing is mounted there.
    pub fn enter_key(&self, mnt: MntId, key: &[u8]) -> Option<Loc> {
        if self.over_key.is_empty() {
            return None;
        }
        let &m = self.over_key.get(&(mnt, key.to_vec()))?;
        let mount = self.mounts.get(&m)?;
        Some(self.enter(Loc {
            mnt: m,
            ino: mount.root,
        }))
    }

    /// Whether some mount is attached in a generated directory of mount `mnt`.
    pub fn has_key_points(&self) -> bool {
        !self.over_key.is_empty()
    }

    /// Where `..` of a mount's root leads before the parent directory is taken: the
    /// mountpoint it is attached at, through every mount it sits on. The root mount's root,
    /// and a detached mount's, stay where they are, and so does the root of a mount attached
    /// in a generated directory ([`Mounts::key_point`] says where that is).
    pub fn leave(&self, mut at: Loc) -> Loc {
        while at.mnt != ROOT_MNT {
            match self.mounts.get(&at.mnt) {
                Some(m) if m.root == at.ino && m.parent != at.mnt => match m.point {
                    Point::Ino(ino) => at = Loc { mnt: m.parent, ino },
                    Point::Key(_) => break,
                },
                _ => break,
            }
        }
        at
    }

    /// If `at` is the root of a mount attached in a generated directory: that mount's parent
    /// and the directory's key.
    pub fn key_point(&self, at: Loc) -> Option<(MntId, &[u8])> {
        match self.mounts.get(&at.mnt)? {
            Mount {
                parent,
                point: Point::Key(key),
                root,
                ..
            } if *root == at.ino && *parent != at.mnt => Some((*parent, key)),
            _ => None,
        }
    }

    /// The generator's path of mount `mnt`'s file system, if it is a generated one
    /// ([`FsKind::generated`]).
    pub fn generated(&self, mnt: MntId) -> Option<&'static [u8]> {
        self.sb_of(mnt)?.kind.generated()
    }

    /// Whether `at` is the root of its mount.
    pub fn is_mount_root(&self, at: Loc) -> bool {
        self.mounts.get(&at.mnt).is_some_and(|m| m.root == at.ino)
    }

    /// Whether inode `ino` is a mountpoint of namespace `ns`: what `rmdir`, `unlink` and
    /// `rename` refuse with `EBUSY` (Linux's `is_local_mountpoint`). A mount on it in another
    /// namespace does not make it busy.
    pub fn is_local_mountpoint_inode(&self, ino: Ino, ns: NsId) -> bool {
        self.mounts_on_inode(ino)
            .any(|top| self.ns_of(top) == Some(ns))
    }

    /// The mounts attached on inode `ino`, in any namespace.
    pub fn mounts_on_inode(&self, ino: Ino) -> impl Iterator<Item = MntId> + '_ {
        self.over
            .range((ino, 0)..=(ino, MntId::MAX))
            .map(|(_, &top)| top)
    }

    /// Whether mount `mnt` has flag `flag` ([`flags`]).
    pub fn has_flag(&self, mnt: MntId, flag: u32) -> bool {
        self.mounts.get(&mnt).is_some_and(|m| m.flags & flag != 0)
    }

    /// Whether the mount `mnt` or its superblock is read-only.
    pub fn read_only(&self, mnt: MntId) -> bool {
        match self.mounts.get(&mnt) {
            Some(m) => m.flags & flags::RDONLY != 0 || self.sbs.get(&m.sb).is_some_and(|s| s.ro),
            None => false,
        }
    }

    /// Whether mount `mnt`'s file system itself is read-only (not only this mount of it).
    pub fn fs_read_only(&self, mnt: MntId) -> bool {
        self.mounts
            .get(&mnt)
            .is_some_and(|m| self.sbs.get(&m.sb).is_some_and(|s| s.ro))
    }

    /// Adds a superblock; its id is the lowest free one.
    pub(crate) fn add_superblock(&mut self, sb: Superblock) -> SbId {
        if let Some(d) = anon_minor(sb.dev) {
            self.devs.mark(d);
        }
        *self.dev_users.entry(sb.dev).or_default() += 1;
        let id = self.sb_ids.take();
        self.sbs.insert(id, sb);
        id
    }

    /// A device number for a new superblock: an anonymous one (major 0), the lowest free minor
    /// number.
    pub(crate) fn new_dev(&mut self) -> u64 {
        super::encode_dev((0, self.devs.take()))
    }

    /// Drops superblock `sb`, which no mount shows any more.
    pub(crate) fn drop_superblock(&mut self, sb: SbId) -> Option<Superblock> {
        let s = self.sbs.remove(&sb)?;
        self.sb_ids.give_back(sb);
        let last = match self.dev_users.get_mut(&s.dev) {
            Some(n) if *n > 1 => {
                *n -= 1;
                false
            }
            _ => {
                self.dev_users.remove(&s.dev);
                true
            }
        };
        if let Some(d) = anon_minor(s.dev)
            && last
        {
            self.devs.give_back(d);
        }
        Some(s)
    }

    /// Whether some mount shows superblock `sb`.
    pub fn sb_in_use(&self, sb: SbId) -> bool {
        self.sb_mounts.get(&sb).is_some_and(|&n| n > 0)
    }

    /// Attaches superblock `sb` (from its directory `root` down) on top of what is at `at`,
    /// the mount on top of `at` first if there is one; the new mount's id is the lowest free one.
    pub(crate) fn attach(&mut self, at: Loc, sb: SbId, root: Ino, flags: u32) -> MntId {
        let at = self.enter(at);
        self.attach_at(at.mnt, Point::Ino(at.ino), sb, root, flags)
    }

    /// [`Mounts::attach`] in directory `key` of generated mount `mnt`.
    pub(crate) fn attach_key(
        &mut self,
        mnt: MntId,
        key: &[u8],
        sb: SbId,
        root: Ino,
        flags: u32,
    ) -> MntId {
        match self.enter_key(mnt, key) {
            Some(top) => self.attach_at(top.mnt, Point::Ino(top.ino), sb, root, flags),
            None => self.attach_at(mnt, Point::Key(key.to_vec()), sb, root, flags),
        }
    }

    fn attach_at(&mut self, parent: MntId, point: Point, sb: SbId, root: Ino, flags: u32) -> MntId {
        let id = self.mnt_ids.take();
        self.mounts.insert(
            id,
            Mount {
                parent,
                point: point.clone(),
                sb,
                root,
                flags,
                seq: self.next_seq,
                source: Vec::new(),
            },
        );
        *self.sb_mounts.entry(sb).or_default() += 1;
        self.next_seq = self.next_seq.saturating_add(1);
        self.event = self.event.wrapping_add(1);
        self.index(id, parent, point);
        self.joined(id, parent);
        id
    }

    /// Sets the source mount `mnt` was given.
    pub(crate) fn set_source(&mut self, mnt: MntId, source: &[u8]) {
        if let Some(m) = self.mounts.get_mut(&mnt) {
            m.source = source.to_vec();
        }
    }

    /// The mounts in the tree, in the order they were attached.
    pub fn in_order(&self) -> Vec<MntId> {
        let mut out: Vec<(u64, MntId)> = self
            .mounts
            .iter()
            .filter(|&(id, _)| !self.out_of_tree.contains(id))
            .map(|(&id, m)| (m.seq, id))
            .collect();
        out.sort_unstable();
        out.into_iter().map(|(_, id)| id).collect()
    }

    /// Sets mount `mnt`'s flags.
    pub(crate) fn set_flags(&mut self, mnt: MntId, flags: u32) {
        if let Some(m) = self.mounts.get_mut(&mnt) {
            m.flags = flags;
        }
        self.event = self.event.wrapping_add(1);
    }

    /// The superblock `sb`, to change its options.
    pub(crate) fn sb_mut(&mut self, sb: SbId) -> Option<&mut Superblock> {
        self.sbs.get_mut(&sb)
    }

    /// Takes mount `mnt` out of the tree, and with it every mount under it: each becomes its
    /// own parent, kept while something uses it ([`Mounts::forget`]). Returns them.
    pub(crate) fn detach(&mut self, mnt: MntId) -> Vec<MntId> {
        self.event = self.event.wrapping_add(1);
        let mut todo = vec![mnt];
        let mut out = Vec::new();
        while let Some(id) = todo.pop() {
            todo.extend(self.children(id).collect::<Vec<_>>());
            let Some(m) = self.mounts.get(&id) else {
                continue;
            };
            if m.parent == id {
                continue;
            }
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
            if let Some(m) = self.mounts.get_mut(&id) {
                m.parent = id;
                m.point = Point::Ino(m.root);
            }
            self.left(id);
            self.out_of_tree.insert(id);
            out.push(id);
        }
        out
    }

    /// Marks mount `mnt` as expiring for `umount2(MNT_EXPIRE)`: `true` if it was not yet.
    pub(crate) fn mark_expiring(&mut self, mnt: MntId) -> bool {
        self.expiring.insert(mnt)
    }

    /// Forgets detached mount `mnt`, which nothing uses any more; returns its superblock if
    /// no other mount shows it.
    pub(crate) fn forget(&mut self, mnt: MntId) -> Option<SbId> {
        let m = self.mounts.get(&mnt)?;
        if m.parent != mnt || mnt == ROOT_MNT || !self.out_of_tree.contains(&mnt) {
            return None;
        }
        let sb = m.sb;
        self.mounts.remove(&mnt);
        self.expiring.remove(&mnt);
        self.out_of_tree.remove(&mnt);
        self.uses.remove(&mnt);
        if let Some(n) = self.sb_mounts.get_mut(&sb) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.sb_mounts.remove(&sb);
            }
        }
        self.mnt_ids.give_back(mnt);
        (!self.sb_in_use(sb)).then_some(sb)
    }

    /// The detached mounts.
    pub fn detached(&self) -> impl Iterator<Item = MntId> + '_ {
        self.out_of_tree.iter().copied()
    }

    /// How many mounts are detached.
    pub fn detached_count(&self) -> usize {
        self.out_of_tree.len()
    }

    /// How many mounts show superblock `sb`.
    pub fn sb_mount_count(&self, sb: SbId) -> u64 {
        self.sb_mounts.get(&sb).copied().unwrap_or(0)
    }

    /// One more open file description through mount `mnt` (`write`: one open for writing).
    pub(crate) fn hold(&mut self, mnt: MntId, write: bool) {
        let u = self.uses.entry(mnt).or_default();
        u.0 += 1;
        u.1 += u64::from(write);
    }

    /// One fewer open file description through mount `mnt`; `true` if none is left.
    pub(crate) fn unhold(&mut self, mnt: MntId, write: bool) -> bool {
        let Some(u) = self.uses.get_mut(&mnt) else {
            return true;
        };
        u.0 = u.0.saturating_sub(1);
        u.1 = u.1.saturating_sub(u64::from(write));
        if u.0 == 0 {
            self.uses.remove(&mnt);
            return true;
        }
        false
    }

    /// How many open file descriptions were opened through mount `mnt`.
    pub fn uses(&self, mnt: MntId) -> u64 {
        self.uses.get(&mnt).map_or(0, |u| u.0)
    }

    /// Whether a file open for writing was opened through mount `mnt`.
    pub fn written_through(&self, mnt: MntId) -> bool {
        self.uses.get(&mnt).is_some_and(|u| u.1 > 0)
    }

    /// Whether a file open for writing was opened through a mount of superblock `sb`.
    pub fn sb_written(&self, sb: SbId) -> bool {
        self.uses
            .iter()
            .any(|(m, u)| u.1 > 0 && self.mounts.get(m).is_some_and(|m| m.sb == sb))
    }

    /// The mounts attached in generated directories of mount `mnt` whose key starts with
    /// `prefix` and a slash, or is `prefix`.
    pub fn key_points_under(&self, mnt: MntId, prefix: &[u8]) -> Vec<MntId> {
        self.over_key
            .range((mnt, prefix.to_vec())..)
            .take_while(|((m, k), _)| {
                *m == mnt
                    && k.strip_prefix(prefix)
                        .is_some_and(|r| r.is_empty() || r.starts_with(b"/"))
            })
            .map(|(_, &id)| id)
            .collect()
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
pub(crate) const MAX_SAVED_MOUNTS: u64 = 1 << 20;
/// The longest key of a mountpoint in a generated directory a checkpoint may hold.
pub(crate) const MAX_KEY: usize = 4096;

impl SbOpts {
    fn save(&self, w: &mut Writer) {
        match *self {
            Self::None => 0u8.save(w),
            Self::Tmpfs {
                size,
                nr_inodes,
                mode,
                uid,
                gid,
            } => {
                1u8.save(w);
                size.save(w);
                nr_inodes.save(w);
                mode.save(w);
                uid.save(w);
                gid.save(w);
            }
            Self::Proc { hidepid, gid } => {
                2u8.save(w);
                hidepid.save(w);
                gid.save(w);
            }
            Self::Devpts {
                mode,
                ptmxmode,
                gid,
            } => {
                3u8.save(w);
                mode.save(w);
                ptmxmode.save(w);
                gid.save(w);
            }
            Self::Binderfs { max, stats } => {
                4u8.save(w);
                max.save(w);
                stats.save(w);
            }
            Self::Bpf { mode } => {
                6u8.save(w);
                mode.save(w);
            }
            Self::Cgroup2 { flags } => {
                8u8.save(w);
                flags.save(w);
            }
            // A file system on a loop device: its device and what its superblock says (its
            // files' bytes are read from the device again).
            Self::Ext4 {
                device,
                block_size,
                blocks,
                free_blocks,
                inodes,
                free_inodes,
            } => {
                5u8.save(w);
                (device, block_size).save(w);
                (blocks, free_blocks).save(w);
                (inodes, free_inodes).save(w);
            }
            Self::Erofs {
                device,
                block_size,
                blocks,
                inodes,
            } => {
                7u8.save(w);
                (device, block_size).save(w);
                (blocks, inodes).save(w);
            }
        }
    }

    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(match u8::load(r)? {
            0 => Self::None,
            1 => Self::Tmpfs {
                size: Ckpt::load(r)?,
                nr_inodes: Ckpt::load(r)?,
                mode: Ckpt::load(r)?,
                uid: Ckpt::load(r)?,
                gid: Ckpt::load(r)?,
            },
            2 => Self::Proc {
                hidepid: Ckpt::load(r)?,
                gid: Ckpt::load(r)?,
            },
            3 => Self::Devpts {
                mode: Ckpt::load(r)?,
                ptmxmode: Ckpt::load(r)?,
                gid: Ckpt::load(r)?,
            },
            4 => Self::Binderfs {
                max: Ckpt::load(r)?,
                stats: Ckpt::load(r)?,
            },
            6 => Self::Bpf {
                mode: Ckpt::load(r)?,
            },
            8 => Self::Cgroup2 {
                flags: Ckpt::load(r)?,
            },
            5 => {
                let (device, block_size) = Ckpt::load(r)?;
                let (blocks, free_blocks) = Ckpt::load(r)?;
                let (inodes, free_inodes) = Ckpt::load(r)?;
                Self::Ext4 {
                    device,
                    block_size,
                    blocks,
                    free_blocks,
                    inodes,
                    free_inodes,
                }
            }
            7 => {
                let (device, block_size) = Ckpt::load(r)?;
                let (blocks, inodes) = Ckpt::load(r)?;
                Self::Erofs {
                    device,
                    block_size,
                    blocks,
                    inodes,
                }
            }
            _ => return Err(CkptError::new("bad superblock options")),
        })
    }
}

/// Whether `key` is a generator's key as a walk leaves it: absolute, no empty, `.` or `..`
/// component, no trailing slash, at most [`MAX_KEY`] bytes, and under `prefix`.
pub(crate) fn key_is_normal(key: &[u8], prefix: &[u8]) -> bool {
    key.len() <= MAX_KEY
        && key
            .strip_prefix(prefix)
            .is_some_and(|r| r.is_empty() || r.starts_with(b"/"))
        && key.starts_with(b"/")
        && key[1..]
            .split(|&b| b == b'/')
            .all(|c| !c.is_empty() && c != b"." && c != b"..")
}

/// Bytes of at most [`MAX_KEY`], as saved.
fn load_bytes(r: &mut Reader<'_>, too_long: &'static str) -> Result<Vec<u8>, CkptError> {
    let len = u64::load(r)?;
    if len > MAX_KEY as u64 {
        return Err(CkptError::new(too_long));
    }
    let mut out = Vec::with_capacity(len as usize);
    for _ in 0..len {
        out.push(u8::load(r)?);
    }
    Ok(out)
}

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
            sb.ro.save(w);
            sb.opts.save(w);
        }
        (self.mounts.len() as u64).save(w);
        for (id, m) in &self.mounts {
            id.save(w);
            m.parent.save(w);
            match &m.point {
                Point::Ino(ino) => {
                    0u8.save(w);
                    ino.save(w);
                }
                Point::Key(key) => {
                    1u8.save(w);
                    key.save(w);
                }
            }
            m.sb.save(w);
            m.root.save(w);
            m.flags.save(w);
            m.seq.save(w);
            m.source.save(w);
        }
        self.save_namespaces(w);
    }

    /// Loads a saved table, as untrusted bytes: every mount's superblock and parent exist,
    /// every chain of parents ends at the root mount or at a detached mount, no two mounts sit
    /// on one mountpoint, a mountpoint in a generated directory has a normal key in a generated
    /// mount, there are at most `max_mounts` mounts, and `exists` knows every inode the table
    /// names. That an inode is of the right superblock is the caller's to check.
    pub(crate) fn load(
        r: &mut Reader<'_>,
        max_mounts: u64,
        exists: impl Fn(Ino) -> bool,
    ) -> Result<Self, CkptError> {
        let bad = |what| Err(CkptError::new(what));
        // `max_mounts` bounds each namespace ([`Mounts::set_loaded_prop`] checks); all of them
        // together hold at most what any checkpoint may.
        let max = MAX_SAVED_MOUNTS;
        let n = u64::load(r)?;
        if n > max {
            return bad("too many superblocks");
        }
        let mut sbs = BTreeMap::new();
        for _ in 0..n {
            let id = SbId::load(r)?;
            // Numbers are the lowest free, so none is past the most there can have been at once;
            // the free ones below the highest are rebuilt ([`Ids::of`]).
            if u64::from(id) > max {
                return bad("a superblock numbered past the bound");
            }
            let Some(kind) = FsKind::from_code(u8::load(r)?) else {
                return bad("bad file system type");
            };
            let sb = Superblock {
                kind,
                dev: Ckpt::load(r)?,
                root: Ckpt::load(r)?,
                ro: Ckpt::load(r)?,
                opts: SbOpts::load(r)?,
            };
            if id == 0 || !exists(sb.root) || sbs.insert(id, sb).is_some() {
                return bad("bad superblock");
            }
        }
        let n = u64::load(r)?;
        if n > max {
            return bad("too many mounts");
        }
        let mut mounts = BTreeMap::new();
        for _ in 0..n {
            let id = MntId::load(r)?;
            if u64::from(id) > max {
                return bad("a mount numbered past the bound");
            }
            let parent = Ckpt::load(r)?;
            let point = match u8::load(r)? {
                0 => Point::Ino(Ckpt::load(r)?),
                1 => Point::Key(load_bytes(r, "a mountpoint's key is too long")?),
                _ => return bad("bad mountpoint"),
            };
            let m = Mount {
                parent,
                point,
                sb: Ckpt::load(r)?,
                root: Ckpt::load(r)?,
                flags: Ckpt::load(r)?,
                seq: Ckpt::load(r)?,
                source: load_bytes(r, "a mount's source is too long")?,
            };
            let point_ok = match &m.point {
                Point::Ino(ino) => exists(*ino),
                Point::Key(_) => true,
            };
            if id == 0
                || !sbs.contains_key(&m.sb)
                || !point_ok
                || !exists(m.root)
                || m.flags & !flags::ALL != 0
                || mounts.insert(id, m).is_some()
            {
                return bad("bad mount");
            }
        }
        let (nss, prop) = Self::load_namespaces(r, &mounts)?;
        match (mounts.get(&ROOT_MNT), sbs.get(&ROOT_SB)) {
            (Some(m), Some(sb))
                if m.parent == ROOT_MNT
                    && m.sb == ROOT_SB
                    && m.root == ROOT
                    && m.point == Point::Ino(ROOT)
                    && *sb == root_sb() => {}
            _ => return bad("no root mount"),
        }
        // A detached mount is its own parent, and nothing is mounted in it; every other
        // chain of parents ends at the root mount. Each mount is walked from once: a chain
        // stops at a mount already known to end well, so the whole check is linear in the
        // mounts; a chain longer than the table is a cycle.
        let mut ends: BTreeSet<MntId> = nss.values().map(|n| n.root).collect();
        for (&id, m) in &mounts {
            if m.parent == id {
                continue;
            }
            let mut chain = Vec::new();
            let mut p = id;
            while !ends.contains(&p) {
                if chain.len() > mounts.len() {
                    return bad("a mount's parents go round");
                }
                chain.push(p);
                p = match mounts.get(&p) {
                    Some(m) if m.parent == p => return bad("a mount under a detached mount"),
                    Some(m) => m.parent,
                    None => return bad("a mount's parent is not there"),
                };
            }
            ends.extend(chain);
        }
        let mut points = BTreeSet::new();
        for (&id, m) in &mounts {
            if m.parent == id {
                continue;
            }
            if let Point::Key(key) = &m.point {
                let prefix = mounts
                    .get(&m.parent)
                    .and_then(|p| sbs.get(&p.sb))
                    .and_then(|s| s.kind.generated());
                // The generator's top is a mount's root, which a mount on it is attached at
                // by its inode: no walk makes it a key.
                if !prefix.is_some_and(|p| key_is_normal(key, p) && key != p) {
                    return bad("a mountpoint's key is not one of a generated mount");
                }
            }
            if !points.insert((m.parent, m.point.clone())) {
                return bad("two mounts on one mountpoint");
            }
        }
        let mut t = Self::indexed(sbs, mounts, nss);
        t.set_loaded_prop(prop, max_mounts)?;
        Ok(t)
    }
}

/// tmpfs's defaults, as Linux derives them for a machine of `MemTotal` 4 GiB (tmpfs(5): half
/// of the RAM, and half of its pages as inodes).
pub(crate) const TMPFS_SIZE: u64 = 2 << 30;
/// See [`TMPFS_SIZE`].
pub(crate) const TMPFS_INODES: u64 = 524_288;

/// Bytes of a field of `/proc/<pid>/mounts` and `mountinfo`, with space, tab, newline and
/// backslash written as octal escapes (`\040`), as proc(5) has them.
fn escaped(out: &mut Vec<u8>, field: &[u8]) {
    for &b in field {
        match b {
            b' ' | b'\t' | b'\n' | b'\\' => out.extend_from_slice(format!("\\{b:03o}").as_bytes()),
            _ => out.push(b),
        }
    }
}

/// A mount's own options: `ro` or `rw`, then the flags set.
fn mount_opts(out: &mut Vec<u8>, mnt_flags: u32, ro: bool) {
    out.extend_from_slice(if ro { b"ro" } else { b"rw" });
    for (flag, name) in [
        (flags::NOSUID, "nosuid"),
        (flags::NODEV, "nodev"),
        (flags::NOEXEC, "noexec"),
        (flags::NOATIME, "noatime"),
        (flags::NODIRATIME, "nodiratime"),
        (flags::RELATIME, "relatime"),
        (flags::NOSYMFOLLOW, "nosymfollow"),
    ] {
        if mnt_flags & flag != 0 {
            out.push(b',');
            out.extend_from_slice(name.as_bytes());
        }
    }
}

/// A superblock's options of its type, each after a comma; a tmpfs's only where they are
/// not the defaults, and `inode64`.
fn type_opts(out: &mut Vec<u8>, opts: &SbOpts) {
    let s = match *opts {
        SbOpts::None => String::new(),
        SbOpts::Tmpfs {
            size,
            nr_inodes,
            mode,
            uid,
            gid,
        } => {
            let mut s = String::new();
            if size != TMPFS_SIZE {
                s += &format!(",size={}k", size / 1024);
            }
            if nr_inodes != TMPFS_INODES {
                s += &format!(",nr_inodes={nr_inodes}");
            }
            if mode != 0o1777 {
                s += &format!(",mode={mode:03o}");
            }
            if uid != 0 {
                s += &format!(",uid={uid}");
            }
            if gid != 0 {
                s += &format!(",gid={gid}");
            }
            // Inode numbers are 64 bits wide (Linux 6.12 lists it always).
            s += ",inode64";
            s
        }
        SbOpts::Proc { hidepid, gid } => {
            let mut s = String::new();
            if hidepid != 0 {
                s += &format!(",hidepid={hidepid}");
            }
            if let Some(gid) = gid {
                s += &format!(",gid={gid}");
            }
            s
        }
        SbOpts::Devpts {
            mode,
            ptmxmode,
            gid,
        } => {
            let mut s = String::new();
            if let Some(gid) = gid {
                s += &format!(",gid={gid}");
            }
            s + &format!(",mode={mode:03o},ptmxmode={ptmxmode:03o}")
        }
        SbOpts::Binderfs { max, stats } => {
            let mut s = String::new();
            if let Some(max) = max {
                s += &format!(",max={max}");
            }
            if stats {
                s += ",stats=global";
            }
            s
        }
        SbOpts::Bpf { mode } if mode != 0o777 => format!(",mode={mode:o}"),
        SbOpts::Bpf { .. } => String::new(),
        SbOpts::Cgroup2 { flags } => CGROUP2_OPTIONS
            .iter()
            .enumerate()
            .filter(|(i, _)| flags & (1 << i) != 0)
            .map(|(_, name)| format!(",{name}"))
            .collect(),
        SbOpts::Ext4 { .. } | SbOpts::Erofs { .. } => String::new(),
    };
    out.extend_from_slice(s.as_bytes());
}

impl super::Vfs {
    /// `/proc/<pid>/mounts` (`info` false) or `/proc/<pid>/mountinfo` (proc(5)): the mounts in
    /// namespace `ns`, in the order they were attached, their mountpoints from `from` (the
    /// process's root, `None` while every root is `/`), those outside it left out.
    pub fn mounts_text(&self, info: bool, ns: NsId, from: Option<Loc>) -> Vec<u8> {
        let t = &self.mounts;
        let mut out = Vec::new();
        let mut names = super::Names::default();
        let ns_root = t.ns_root(ns).unwrap_or(ROOT_MNT);
        for id in t.in_ns_order(ns) {
            let (Some(m), Some(sb)) = (t.get(id), t.sb_of(id)) else {
                continue;
            };
            let here = super::Loc {
                mnt: id,
                ino: m.root,
            };
            let point = if from.is_none() && id == ns_root {
                b"/".to_vec()
            } else {
                match self.path_rooted(here, from, &mut names) {
                    (_, false) if from.is_some() => continue,
                    (p, _) => p,
                }
            };
            let source: &[u8] = if m.source.is_empty() {
                b"none"
            } else {
                &m.source
            };
            if info {
                let parent = if id == ns_root { id } else { m.parent };
                let (major, minor) = super::decode_dev(sb.dev as u32);
                out.extend_from_slice(format!("{id} {parent} {major}:{minor} ").as_bytes());
                let root = self.path_in_sb(m.root, &mut names);
                escaped(&mut out, &root);
                out.push(b' ');
                escaped(&mut out, &point);
                out.push(b' ');
                mount_opts(&mut out, m.flags, m.flags & flags::RDONLY != 0);
                self.optional_fields(&mut out, id, ns, from, &mut names);
                out.extend_from_slice(b" - ");
                out.extend_from_slice(sb.kind.name().as_bytes());
                out.push(b' ');
                escaped(&mut out, source);
                out.push(b' ');
                mount_opts(&mut out, 0, sb.ro);
                type_opts(&mut out, &sb.opts);
            } else {
                escaped(&mut out, source);
                out.push(b' ');
                escaped(&mut out, &point);
                out.push(b' ');
                out.extend_from_slice(sb.kind.name().as_bytes());
                out.push(b' ');
                mount_opts(&mut out, m.flags, sb.ro || m.flags & flags::RDONLY != 0);
                type_opts(&mut out, &sb.opts);
                out.extend_from_slice(b" 0 0");
            }
            out.push(b'\n');
        }
        out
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
            ro: false,
            opts: SbOpts::None,
        }
    }

    /// `m` as a restore gives it back: its count of changes is not saved.
    fn as_restored(m: &Mounts) -> Mounts {
        Mounts {
            event: 0,
            ..m.clone()
        }
    }

    fn saved(m: &Mounts) -> Vec<u8> {
        let mut w = Writer::new();
        m.save(&mut w);
        w.into_bytes()
    }

    fn load(bytes: &[u8], known: &[Ino]) -> Result<Mounts, CkptError> {
        Mounts::load(&mut Reader::new(bytes), u64::MAX, |i| known.contains(&i))
    }

    #[test]
    fn a_walk_enters_the_top_mount_and_leaves_through_the_mountpoint() {
        let mut m = Mounts::new();
        let point = Loc::root_fs(5);
        let lower = m.add_superblock(tmp_sb(100));
        let a = m.attach(point, lower, 100, 0);
        // A second mount on the same place goes on top of the first.
        let upper = m.add_superblock(tmp_sb(200));
        let b = m.attach(point, upper, 200, 0);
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
        let a = m.attach(Loc::root_fs(5), sb, 100, 0);
        m.set_source(a, b"a source");
        m.attach(Loc { mnt: a, ino: 101 }, sb, 100, 0);
        let bytes = saved(&m);
        let back = load(&bytes, &[ROOT, 5, 100, 101]).unwrap();
        assert_eq!(back.in_order(), m.in_order());
        assert_eq!(back, as_restored(&m));
        assert_eq!(
            saved(&Mounts::new()),
            saved(&load(&saved(&Mounts::new()), &[ROOT]).unwrap())
        );
    }

    #[test]
    fn a_saved_table_is_checked() {
        // A source longer than any saved key.
        let mut m = Mounts::new();
        let sb = m.add_superblock(tmp_sb(100));
        let a = m.attach(Loc::root_fs(5), sb, 100, 0);
        m.set_source(a, &[b's'; MAX_KEY + 1]);
        assert!(load(&saved(&m), &[ROOT, 5, 100]).is_err());
        let fine = || {
            let mut m = Mounts::new();
            let sb = m.add_superblock(tmp_sb(100));
            m.attach(Loc::root_fs(5), sb, 100, 0);
            m
        };
        let known = [ROOT, 5, 100];
        assert!(load(&saved(&fine()), &known).is_ok());
        // An inode the filesystem does not hold.
        assert!(load(&saved(&fine()), &[ROOT, 100]).is_err());
        // A superblock or a mount numbered past the bound (numbers are the lowest free, so no
        // table has one; the free numbers below are rebuilt on load).
        let mut m = fine();
        let sb = m.sbs.remove(&2).unwrap();
        m.sbs.insert(u32::MAX, sb);
        m.mounts.get_mut(&2).unwrap().sb = u32::MAX;
        assert_eq!(
            load(&saved(&m), &known),
            Err(CkptError::new("a superblock numbered past the bound"))
        );
        let mut m = fine();
        let mnt = m.mounts.remove(&2).unwrap();
        m.mounts.insert(u32::MAX, mnt);
        assert_eq!(
            load(&saved(&m), &known),
            Err(CkptError::new("a mount numbered past the bound"))
        );
        // A superblock that is not there.
        let mut m = fine();
        m.mounts.get_mut(&2).unwrap().sb = 7;
        assert!(load(&saved(&m), &known).is_err());
        // A parent that is not there, and a cycle of parents.
        let mut m = fine();
        m.mounts.get_mut(&2).unwrap().parent = 9;
        assert!(load(&saved(&m), &known).is_err());
        let mut m = fine();
        let mut other = m.mounts[&2].clone();
        other.parent = 2;
        m.mounts.insert(3, other);
        m.mounts.get_mut(&2).unwrap().parent = 3;
        assert!(load(&saved(&m), &known).is_err());
        // A detached mount is its own parent.
        let mut m = fine();
        m.detach(2);
        assert_eq!(load(&saved(&m), &known), Ok(as_restored(&m)));
        // Nothing is mounted in a detached mount.
        let mut child = m.mounts[&2].clone();
        child.parent = 2;
        child.point = Point::Ino(100);
        m.mounts.insert(3, child);
        assert_eq!(
            load(&saved(&m), &known),
            Err(CkptError::new("a mount under a detached mount"))
        );
        // A mountpoint in a generated directory: only in a generated mount, by a normal key.
        let gen_table = |key: &[u8], kind| {
            let mut m = fine();
            let sb = m.add_superblock(Superblock {
                kind,
                ..tmp_sb(100)
            });
            let p = m.attach(Loc::root_fs(ROOT), sb, 100, 0);
            m.attach_key(p, key, 1, ROOT, 0);
            saved(&m)
        };
        assert!(load(&gen_table(b"/proc/sys/fs", FsKind::Proc), &known).is_ok());
        for key in [
            &b"/proc"[..],
            b"/proc/sys/../fs",
            b"/proc/./sys",
            b"/proc//sys",
            b"/proc/sys/",
            b"/procfs",
            b"/sys/fs",
            b"proc",
        ] {
            assert!(load(&gen_table(key, FsKind::Proc), &known).is_err());
        }
        assert!(load(&gen_table(b"/proc/sys", FsKind::Tmpfs), &known).is_err());
        let long = [&b"/proc/"[..], &[b'a'; MAX_KEY]].concat();
        assert!(load(&gen_table(&long, FsKind::Proc), &known).is_err());
        // A mount-max below the table's count.
        assert!(
            Mounts::load(&mut Reader::new(&saved(&fine())), 1, |i| known.contains(&i)).is_err()
        );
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
        let sb = m.add_superblock(tmp_sb(100));
        let mut at = Loc::root_fs(5);
        for _ in 0..200_000 {
            let id = m.attach(at, sb, 100, 0);
            at = Loc { mnt: id, ino: 5 };
        }
        let mut w = Writer::new();
        m.save(&mut w);
        let bytes = w.into_bytes();
        let loaded = Mounts::load(&mut Reader::new(&bytes), u64::MAX, |i| {
            [ROOT, 5, 100].contains(&i)
        });
        assert_eq!(loaded, Ok(as_restored(&m)));
    }
}
