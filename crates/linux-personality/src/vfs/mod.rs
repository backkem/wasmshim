//! The virtual filesystem: one in-memory inode tree whose initial contents come from a
//! read-only tar image.
//!
//! Regular files from the image keep their bytes in the blob (`FileData::Image`) and are read
//! lazily. The first write copies a file into memory (`FileData::Mem`), so the image itself is
//! never modified; that is the writable overlay, without a second tree.
//! Everything the guest creates lives in memory and disappears with the instance.
//!
//! The guest runs as root, so permission bits are recorded but not enforced, except that
//! `execve` needs an execute bit.
//!
//! Walks go through the mount table ([`mounts`]): a walk stands at a [`Loc`], a mount and an
//! inode.

pub mod acl;
pub(crate) mod ckpt;
// Its makers are the file systems of features (`ext4`, `erofs`).
#[cfg_attr(not(any(feature = "ext4", feature = "erofs")), allow(dead_code))]
pub(crate) mod disk;
pub mod index;
pub mod mounts;
mod pages;
pub mod tar;

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{dtype, mode, seal};
use wasmshim_linux_abi::structs::{Stat, Timespec};

use crate::host::Blob;
pub use mounts::{Loc, MntId, Mounts, ROOT_LOC, ROOT_MNT};
pub use pages::FileContents;
use pages::SharedBlob;
pub(crate) use pages::clean_pages;

/// An inode number.
pub type Ino = u64;

/// The root directory's inode.
pub const ROOT: Ino = 1;
/// Maximum symlinks followed while resolving one path (Linux: 40).
const MAX_SYMLINKS: usize = 40;
/// Maximum length of one path component.
const NAME_MAX: usize = 255;
/// Maximum length of a path.
pub const PATH_MAX: usize = 4096;
/// Limits on file data ([`crate::Limits`]'s file fields).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataLimits {
    /// The largest regular file.
    pub file_bytes: u64,
    /// The most bytes of written files held in memory.
    pub total_bytes: u64,
}

impl Default for DataLimits {
    fn default() -> Self {
        let limits = crate::Limits::default();
        Self {
            file_bytes: limits.file_bytes,
            total_bytes: limits.total_file_bytes,
        }
    }
}
/// `st_dev` for every file (one filesystem).
const DEV: u64 = 0x2a;
/// `/proc/sys/fs/mount-max` at boot, as Linux has it.
pub const DEFAULT_MOUNT_MAX: u64 = 100_000;

/// Devices the VFS implements itself: character devices, and the block devices of loops.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Device {
    /// `/dev/null`
    Null,
    /// `/dev/zero`
    Zero,
    /// `/dev/random`, `/dev/urandom` (seeded by the host).
    Random,
    /// `/dev/kmsg`: the kernel's log, one record a write and a read.
    Kmsg,
    /// `/dev/full`
    Full,
    /// `/dev/tty`: the opener's controlling terminal.
    Tty,
    /// `/dev/console`: the node's console terminal when one is attached, else the host's
    /// plain stdio.
    Console,
    /// `/dev/ptmx`: each open creates a pseudo-terminal pair and returns its master.
    Ptmx,
    /// `/dev/pts/<n>`: a pseudo-terminal slave.
    Pts(u32),
    /// `/dev/hidraw<n>`: a HID device the embedder attached.
    HidRaw(u32),
    /// `/dev/fb<n>`: a framebuffer the embedder attached.
    Fb(u32),
    /// A binder device of a binderfs instance (`binder`, `hwbinder`, `BINDER_CTL_ADD`'s): its
    /// minor number, which names its context in the driver.
    #[cfg(feature = "binder")]
    Binder(u32),
    /// A binderfs instance's `binder-control`, by its minor number.
    #[cfg(feature = "binder")]
    BinderControl(u32),
    /// `/dev/dri/card0`: the DRM display's primary node.
    #[cfg(feature = "drm")]
    DrmCard,
    /// `/dev/dri/renderD128`: its render node.
    #[cfg(feature = "drm")]
    DrmRender,
    /// `/dev/dma_heap/system`: the DMA-BUF system heap.
    #[cfg(feature = "drm")]
    DmaHeap,
    /// `/dev/loop<n>`, a block device.
    Loop(u32),
    /// `/dev/loop-control`.
    LoopControl,
    /// The disk held in memory: itself (0) or its partition `n`.
    Disk(u32),
    /// `/dev/ashmem`: each open a new anonymous shared memory region.
    #[cfg(feature = "ashmem")]
    Ashmem,
    /// `/dev/input/event<n>`: input device `n` the embedder attached.
    #[cfg(feature = "evdev")]
    Input(u32),
}

/// A device number as `stat` gives it, Linux's 32-bit `dev_t` (the minor number's low 8 bits,
/// 12 bits of the major number, the minor number's next 12), which `mknod` takes too.
pub(crate) fn encode_dev((major, minor): (u32, u32)) -> u64 {
    u64::from(minor & 0xff) | (u64::from(major & 0xfff) << 8) | (u64::from(minor & !0xff) << 12)
}

/// The device number [`encode_dev`] gives.
pub(crate) fn decode_dev(dev: u32) -> (u32, u32) {
    ((dev >> 8) & 0xfff, (dev & 0xff) | ((dev >> 12) & 0xf_ff00))
}

impl Device {
    /// Its device number: major and minor.
    pub(crate) fn rdev(self) -> (u32, u32) {
        match self {
            Self::Null => (1, 3),
            Self::Zero => (1, 5),
            Self::Full => (1, 7),
            Self::Random => (1, 9),
            Self::Kmsg => (1, 11),
            Self::Tty => (5, 0),
            Self::Console => (5, 1),
            Self::Ptmx => (5, 2),
            Self::Pts(n) => (136, n),
            // hidraw's major is allocated at boot on Linux; this is a fixed stand-in.
            Self::HidRaw(n) => (241, n),
            Self::Fb(n) => (29, n),
            Self::Loop(n) => (crate::block::LOOP_MAJOR, n),
            Self::LoopControl => crate::block::LOOP_CONTROL,
            Self::Disk(p) if p < 16 => (crate::memdisk::MAJOR, p),
            Self::Disk(p) => (crate::memdisk::EXT_MAJOR, p - 16),
            // binderfs's major is allocated at boot on Linux; this is a fixed stand-in.
            #[cfg(feature = "binder")]
            Self::Binder(n) | Self::BinderControl(n) => (crate::binder::MAJOR, n),
            #[cfg(feature = "drm")]
            Self::DrmCard => (crate::drm::MAJOR, 0),
            #[cfg(feature = "drm")]
            Self::DrmRender => (crate::drm::MAJOR, crate::drm::RENDER_MINOR),
            #[cfg(feature = "drm")]
            Self::DmaHeap => (crate::drm::HEAP_MAJOR, 0),
            #[cfg(feature = "ashmem")]
            Self::Ashmem => crate::ashmem::DEV,
            #[cfg(feature = "evdev")]
            Self::Input(n) => crate::input::rdev(n),
        }
    }
}

/// Where a regular file's bytes are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileData {
    /// Still in the image blob.
    Image { offset: u64, len: u64 },
    /// In memory (created by the guest, or copied up on first write). Shared with the file's
    /// mappings, which keep the contents of the moment they were made (copy on write).
    Mem(Rc<Vec<u8>>),
    /// In a memory object: the file's page cache, made when it was first mapped
    /// `MAP_SHARED` (or for a memfd), so its shared mappings and `read`/`write` see the same
    /// bytes. `len` is the file's length; the object is zero past it.
    Pages { mem: crate::shm::MemRef, len: u64 },
    /// On a block device a file system was mounted from: its number there (`file`), read
    /// through the file system's reader, and its size.
    Disk {
        disk: disk::Disk,
        file: u32,
        len: u64,
    },
}

/// Where the bytes of a file that became a page-cache object were ([`Vfs::set_file_pages`]):
/// the object's baseline, which a checkpoint compares its pages with and a restore reads the
/// rest of the object from again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PageOrigin {
    /// In the image blob.
    Image { offset: u64, len: u64 },
    /// On a mounted disk: its file `file`, `len` bytes.
    Disk {
        disk: disk::Disk,
        file: u32,
        len: u64,
    },
}

/// What an inode is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    /// A directory: names to inodes (without `.` and `..`).
    Dir(BTreeMap<Vec<u8>, Ino>),
    File(FileData),
    Symlink(Vec<u8>),
    Device(Device),
    /// A FIFO or socket node from the image (opening it is not supported yet).
    Special,
    /// An AF_UNIX socket bound to this path (the kernel maps the inode to the socket).
    Socket,
    /// A pin of a bpf(2) object in a bpf file system: the object's handle
    /// (`wasmshim_linux_bpf::ObjId`), which the pin holds until its inode is freed: after its
    /// last name is gone (unlink, or the unmount of its instance) and no open file, an `O_PATH`
    /// descriptor among them, keeps the inode.
    #[cfg(feature = "bpf")]
    Bpf(u32),
}

/// One inode.
#[derive(Clone, Debug)]
pub struct Inode {
    pub ino: Ino,
    /// File type and permission bits (`st_mode`).
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub nlink: u32,
    pub rdev: (u32, u32),
    pub atime: Timespec,
    pub mtime: Timespec,
    pub ctime: Timespec,
    /// The superblock it belongs to.
    pub sb: mounts::SbId,
    /// The containing directory (for `..`); the root is its own parent.
    pub parent: Ino,
    /// Open file descriptions referring to this inode (it outlives its last name while open).
    pub opens: u32,
    /// `F_ADD_SEALS` seals; `None` for a file that cannot be sealed (only memfds can).
    pub seals: Option<u32>,
    /// Extended attributes by full name (`user.mime_type`), in name order.
    pub xattrs: BTreeMap<Vec<u8>, Vec<u8>>,
    pub node: Node,
}

impl Inode {
    /// `true` for directories.
    pub fn is_dir(&self) -> bool {
        matches!(self.node, Node::Dir(_))
    }
}

/// A directory entry as `getdents64` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: Vec<u8>,
    pub ino: Ino,
    pub dtype: u8,
}

/// What a superblock holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SbUse {
    /// Its inodes.
    pub inodes: u64,
    /// Open file descriptions of its inodes.
    pub opens: u64,
    /// Bytes of its written files held in memory (as [`Vfs::written_bytes`] counts them).
    pub bytes: u64,
}

/// The filesystem.
pub struct Vfs {
    inodes: BTreeMap<Ino, Inode>,
    next_ino: Ino,
    blob: Option<SharedBlob>,
    /// Change notifications for inotify, recorded only while someone watches (`Some`).
    events: Option<Vec<FsEvent>>,
    next_cookie: u32,
    /// Page-cache objects made from a file of the image or of a mounted disk, by object id: where
    /// the file's bytes were ([`PageOrigin`]). A checkpoint saves only the pages that differ
    /// from them; a restore reads the rest from there again.
    origins: BTreeMap<u64, PageOrigin>,
    /// Directories removed (`rmdir`, or replaced by `rename`) that are kept, empty and with no
    /// links, while something may still refer to them: an open descriptor or a working
    /// directory. [`Vfs::reap_dead_dirs`] frees the ones nothing refers to. Not saved: a
    /// restore finds them again (directories with no links).
    dead_dirs: BTreeSet<Ino>,
    limits: DataLimits,
    /// Bytes of written files held in memory: the lengths of the `FileData::Mem` files, kept
    /// up to date wherever one grows, shrinks, appears or goes ([`Vfs::recount_written`] is the
    /// same number counted from scratch).
    written: u64,
    /// The mount table: which file system instances are attached where.
    pub(crate) mounts: Mounts,
    /// What each superblock holds ([`SbUse`]), kept as inodes come and go and open.
    sb_use: BTreeMap<mounts::SbId, SbUse>,
    /// The most mounts there may be (`/proc/sys/fs/mount-max`).
    pub(crate) mount_max: u64,
    /// The objects of pins freed since the kernel last asked ([`Vfs::take_dropped_pins`]).
    #[cfg(feature = "bpf")]
    dropped_pins: Vec<u32>,
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

fn dtype_of(mode: u32) -> u8 {
    match mode & mode::S_IFMT {
        mode::S_IFDIR => dtype::DT_DIR,
        mode::S_IFREG => dtype::DT_REG,
        mode::S_IFLNK => dtype::DT_LNK,
        mode::S_IFCHR => dtype::DT_CHR,
        mode::S_IFBLK => dtype::DT_BLK,
        mode::S_IFIFO => dtype::DT_FIFO,
        mode::S_IFSOCK => dtype::DT_SOCK,
        _ => dtype::DT_UNKNOWN,
    }
}

/// Splits a path into components, dropping empty ones.
fn components(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|&b| b == b'/').filter(|c| !c.is_empty())
}

impl Vfs {
    /// A filesystem with an empty root, `/dev` (null, zero, full, random, urandom, tty,
    /// console) and a sticky `/tmp`.
    pub fn new() -> Self {
        let mut vfs = Self {
            inodes: BTreeMap::new(),
            next_ino: ROOT,
            blob: None,
            events: None,
            next_cookie: 0,
            origins: BTreeMap::new(),
            dead_dirs: BTreeSet::new(),
            limits: DataLimits::default(),
            written: 0,
            mounts: Mounts::new(),
            mount_max: DEFAULT_MOUNT_MAX,
            sb_use: BTreeMap::new(),
            #[cfg(feature = "bpf")]
            dropped_pins: Vec::new(),
        };
        let epoch = Timespec::default();
        let root = vfs.alloc(
            mode::S_IFDIR | 0o755,
            ROOT,
            Node::Dir(BTreeMap::new()),
            epoch,
        );
        debug_assert_eq!(root, ROOT);
        vfs.inode_mut(ROOT).nlink = 2;
        let dev = vfs.mkdir_at(ROOT, b"dev", 0o755, epoch).unwrap_or(ROOT);
        // The devices there are at boot, as devtmpfs makes their nodes: their names, numbers
        // and modes from the one table ([`crate::sysdev`]).
        for d in crate::sysdev::at_boot() {
            let kind = if d.block() {
                mode::S_IFBLK
            } else {
                mode::S_IFCHR
            };
            let ino = vfs.alloc(kind | d.perm(), dev, Node::Device(d.device), epoch);
            vfs.inode_mut(ino).rdev = d.rdev;
            vfs.link_into(dev, d.name.as_bytes(), ino);
        }
        // devpts: slaves appear here while their pty exists.
        let _ = vfs.mkdir_at(dev, b"pts", 0o755, epoch);
        // As udev/devtmpfs set them up: the stdio aliases (`curl -D /dev/stderr`), `/dev/fd`,
        // and a sticky `/dev/shm` (POSIX shared memory lives there).
        for (name, target) in [
            (&b"stdin"[..], &b"/proc/self/fd/0"[..]),
            (b"stdout", b"/proc/self/fd/1"),
            (b"stderr", b"/proc/self/fd/2"),
            (b"fd", b"/proc/self/fd"),
        ] {
            let _ = vfs.symlink(dev, name, target, epoch);
        }
        let _ = vfs.mkdir_at(dev, b"shm", 0o1777, epoch);
        let _ = vfs.mkdir_at(ROOT, b"tmp", 0o1777, epoch);
        vfs
    }

    fn alloc(&mut self, mode: u32, parent: Ino, node: Node, now: Timespec) -> Ino {
        let ino = self.next_ino;
        self.next_ino += 1;
        let sb = self.inodes.get(&parent).map_or(mounts::ROOT_SB, |p| p.sb);
        self.sb_use.entry(sb).or_default().inodes += 1;
        let nlink = if matches!(node, Node::Dir(_)) { 2 } else { 1 };
        let rdev = (0, 0);
        self.inodes.insert(
            ino,
            Inode {
                ino,
                mode,
                uid: 0,
                gid: 0,
                nlink,
                rdev,
                atime: now,
                mtime: now,
                ctime: now,
                parent,
                sb,
                opens: 0,
                seals: None,
                xattrs: BTreeMap::new(),
                node,
            },
        );
        ino
    }

    /// Whether `ino` is a directory (`false` for a number that names nothing).
    pub fn is_dir(&self, ino: Ino) -> bool {
        self.inodes.get(&ino).is_some_and(Inode::is_dir)
    }

    /// The inode `ino`. Panics only on a dangling number, which would be a VFS bug.
    pub(crate) fn inode(&self, ino: Ino) -> &Inode {
        &self.inodes[&ino]
    }

    fn inode_mut(&mut self, ino: Ino) -> &mut Inode {
        self.inodes.get_mut(&ino).expect("dangling inode number")
    }

    fn dir_mut(&mut self, dir: Ino) -> Result<&mut BTreeMap<Vec<u8>, Ino>, Errno> {
        match &mut self.inode_mut(dir).node {
            Node::Dir(entries) => Ok(entries),
            _ => Err(Errno::ENOTDIR),
        }
    }

    fn link_into(&mut self, dir: Ino, name: &[u8], ino: Ino) {
        if let Ok(entries) = self.dir_mut(dir) {
            entries.insert(name.to_vec(), ino);
        }
        if self.inode(ino).is_dir() {
            self.inode_mut(ino).parent = dir;
            self.inode_mut(dir).nlink += 1;
        }
    }

    /// Looks `name` up in directory `dir`.
    pub fn lookup(&self, dir: Ino, name: &[u8]) -> Result<Ino, Errno> {
        match &self.inode(dir).node {
            Node::Dir(entries) => match name {
                b"." => Ok(dir),
                b".." => Ok(self.inode(dir).parent),
                _ => entries.get(name).copied().ok_or(Errno::ENOENT),
            },
            _ => Err(Errno::ENOTDIR),
        }
    }

    /// Whether `at` is a place a walk could stand: its mount is there and its inode is of
    /// that mount's file system (a directory if `dir`). What `path_of` and `..` rely on, for
    /// the places a checkpoint holds.
    pub(crate) fn loc_ok(&self, at: Loc, dir: bool) -> bool {
        let Some(m) = self.mounts.get(at.mnt) else {
            return false;
        };
        self.inodes
            .get(&at.ino)
            .is_some_and(|i| i.sb == m.sb && (!dir || i.is_dir()))
    }

    /// The inode at absolute `path`, through the root mount (for tests).
    #[cfg(test)]
    pub(crate) fn ino_at(&self, path: &[u8], follow: bool) -> Result<Ino, Errno> {
        self.resolve(ROOT_LOC, path, follow).map(|at| at.ino)
    }

    /// A new superblock of `kind`: its root a directory of its own (`mode`, owned by `uid` and
    /// `gid`) that nothing names, its device an anonymous one unless `dev` is given.
    pub(crate) fn new_superblock(
        &mut self,
        kind: mounts::FsKind,
        dev: Option<u64>,
        ro: bool,
        opts: mounts::SbOpts,
        (mode, uid, gid): (u32, u32, u32),
        now: Timespec,
    ) -> (mounts::SbId, Ino) {
        let root = self.alloc(
            mode::S_IFDIR | (mode & 0o7777),
            ROOT,
            Node::Dir(BTreeMap::new()),
            now,
        );
        let dev = dev.unwrap_or_else(|| self.mounts.new_dev());
        let sb = self.mounts.add_superblock(mounts::Superblock {
            kind,
            dev,
            root,
            ro,
            opts,
        });
        let i = self.inode_mut(root);
        i.parent = root;
        i.sb = sb;
        i.uid = uid;
        i.gid = gid;
        if let Some(u) = self.sb_use.get_mut(&mounts::ROOT_SB) {
            u.inodes = u.inodes.saturating_sub(1);
        }
        self.sb_use.entry(sb).or_default().inodes += 1;
        (sb, root)
    }

    /// Mounts a generated file system of `kind` on `/<name>` at boot, making the directory
    /// (mode 0555) where the image has none. Its root is a directory of its own that nothing
    /// names: a walk goes on in the generator from there.
    pub(crate) fn mount_generated(
        &mut self,
        name: &[u8],
        kind: mounts::FsKind,
        dev: u64,
        opts: mounts::SbOpts,
        flags: u32,
    ) {
        let epoch = Timespec::default();
        let point = match self.lookup(ROOT, name) {
            Ok(ino) if self.inode(ino).is_dir() => ino,
            Ok(_) => return,
            Err(_) => match self.mkdir_at(ROOT, name, 0o555, epoch) {
                Ok(ino) => ino,
                Err(_) => return,
            },
        };
        let (sb, root) = self.new_superblock(kind, Some(dev), false, opts, (0o555, 0, 0), epoch);
        let mnt = self.mounts.attach(Loc::root_fs(point), sb, root, flags);
        self.mounts.set_source(mnt, kind.name().as_bytes());
    }

    /// One step of a walk from directory `cur`: `.`, `..` (from a mount's root, through the
    /// mountpoint it is attached at) or a name, then into what is mounted there.
    pub fn step(&self, cur: Loc, name: &[u8]) -> Result<Loc, Errno> {
        let from = match name {
            b"." => return self.lookup(cur.ino, name).map(|_| cur),
            b".." => self.mounts.leave(cur),
            _ => cur,
        };
        let ino = self.lookup(from.ino, name)?;
        Ok(self.mounts.enter(Loc { mnt: from.mnt, ino }))
    }

    /// Where a walk standing at `cur` goes on in a generator: if `cur` is on a generated file
    /// system (`/proc`, `/sys`; its root, the only place of it a walk can stand) and `name` is
    /// a name, the generator's path of `name` and the rest after it.
    fn generated_rest(
        &self,
        cur: Loc,
        name: &[u8],
        todo: &VecDeque<Vec<u8>>,
        trailing_slash: bool,
    ) -> Option<Vec<u8>> {
        if matches!(name, b"." | b"..") {
            return None;
        }
        let mut rest = self.mounts.generated(cur.mnt)?.to_vec();
        for c in std::iter::once(name).chain(todo.iter().map(Vec::as_slice)) {
            rest.push(b'/');
            rest.extend_from_slice(c);
        }
        if trailing_slash {
            rest.push(b'/');
        }
        Some(rest)
    }

    /// Resolves `path` relative to `cwd`. Symlinks in the middle are always followed; the
    /// last component's symlink only if `follow`. A path that goes on inside `/proc` or `/sys`
    /// (generated, not in the VFS) ends in `ENOENT` here: the kernel's walk goes on in the
    /// generator (`walk.rs`).
    pub fn resolve(&self, cwd: Loc, path: &[u8], follow: bool) -> Result<Loc, Errno> {
        self.resolve_in(ROOT_LOC, cwd, path, follow)
    }

    /// [`Vfs::resolve`] for a process whose root is `root`: an absolute path or link starts
    /// there, and `..` at it stays.
    pub fn resolve_in(&self, root: Loc, cwd: Loc, path: &[u8], follow: bool) -> Result<Loc, Errno> {
        match self.walk(root, cwd, path, follow)? {
            Resolved::Loc(at) => Ok(at),
            Resolved::Escape(_) => Err(Errno::ENOENT),
        }
    }

    /// [`Vfs::resolve`]'s walk, which ends at a generated mount's root when the path does.
    fn walk(&self, root: Loc, cwd: Loc, path: &[u8], follow: bool) -> Result<Resolved, Errno> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        if path.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        let trailing_slash = path.ends_with(b"/");
        let mut cur = if path[0] == b'/' { root } else { cwd };
        let mut todo: VecDeque<Vec<u8>> = components(path).map(<[u8]>::to_vec).collect();
        let mut links = 0;
        while let Some(name) = todo.pop_front() {
            if name.len() > NAME_MAX {
                return Err(Errno::ENAMETOOLONG);
            }
            // `..` at a process's own root stays (the first root's goes through `step`, as
            // before roots were added).
            if cur == root && root != ROOT_LOC && name == b".." {
                continue;
            }
            if let Some(rest) = self.generated_rest(cur, &name, &todo, trailing_slash) {
                return Ok(Resolved::Escape(rest));
            }
            let next = self.step(cur, &name)?;
            let is_last = todo.is_empty();
            if let Node::Symlink(target) = &self.inode(next.ino).node
                && (!is_last || follow || trailing_slash)
            {
                links += 1;
                if links > MAX_SYMLINKS {
                    return Err(Errno::ELOOP);
                }
                if target.first() == Some(&b'/') {
                    cur = root;
                }
                for c in components(target).rev() {
                    todo.push_front(c.to_vec());
                }
                continue;
            }
            cur = next;
        }
        if trailing_slash && !self.inode(cur.ino).is_dir() {
            return Err(Errno::ENOTDIR);
        }
        Ok(Resolved::Loc(cur))
    }

    /// Resolves everything but the last component: returns the parent directory and the final
    /// name (which may not exist). `ENOENT` for `/` itself or an empty path.
    pub fn resolve_parent(&self, cwd: Loc, path: &[u8]) -> Result<(Loc, Vec<u8>), Errno> {
        self.resolve_parent_in(ROOT_LOC, cwd, path)
    }

    /// [`Vfs::resolve_parent`] from root `root` ([`Vfs::resolve_in`]).
    pub fn resolve_parent_in(
        &self,
        root: Loc,
        cwd: Loc,
        path: &[u8],
    ) -> Result<(Loc, Vec<u8>), Errno> {
        let trimmed = {
            let mut p = path;
            while p.len() > 1 && p.ends_with(b"/") {
                p = &p[..p.len() - 1];
            }
            p
        };
        let (dir_path, name) = match trimmed.iter().rposition(|&b| b == b'/') {
            Some(i) => (&trimmed[..i.max(1)], &trimmed[i + 1..]),
            None => (&b"."[..], trimmed),
        };
        if name.is_empty() {
            return Err(Errno::ENOENT);
        }
        if name.len() > NAME_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        let dir = if trimmed.starts_with(b"/") && dir_path == b"/" {
            root
        } else {
            self.resolve_in(root, cwd, dir_path, true)?
        };
        if !self.inode(dir.ino).is_dir() {
            return Err(Errno::ENOTDIR);
        }
        Ok((dir, name.to_vec()))
    }

    /// Mounts a tar image as the initial contents: every member is created (parents too),
    /// later members replace earlier ones. Returns the number of members. An image that starts
    /// with an index ([`index`]) is mounted from it, without reading every header.
    pub fn mount_image(&mut self, mut blob: Box<dyn Blob>) -> Result<usize, tar::TarError> {
        let entries = index::entries(blob.as_mut())?;
        // A hard link names a member archived before it (tar(5)), but archives sorted by path
        // can list a link before its target. Such links are made once the rest is in place,
        // unless a later member took their name.
        let mut later = Vec::new();
        for e in &entries {
            if !self.add_image_entry(e, true) {
                later.push(e);
            }
        }
        while !later.is_empty() {
            let before = later.len();
            later.retain(|e| !self.add_image_entry(e, false));
            if later.len() == before {
                break;
            }
        }
        self.blob = Some(Rc::new(RefCell::new(blob)));
        Ok(entries.len())
    }

    /// Adds one member, replacing what has its name (or, unless `replace`, leaving it).
    /// `false` for a hard link whose target is not there (yet).
    fn add_image_entry(&mut self, e: &tar::Entry, replace: bool) -> bool {
        let now = Timespec {
            sec: e.mtime,
            nsec: 0,
        };
        let parts: Vec<&[u8]> = components(&e.path).filter(|c| *c != b".").collect();
        let Some((name, dirs)) = parts.split_last() else {
            // The root itself ("./"): take its mode.
            if e.kind == tar::EntryKind::Dir {
                self.inode_mut(ROOT).mode = mode::S_IFDIR | e.mode;
            }
            return true;
        };
        if parts.iter().any(|c| *c == b"..") {
            return true;
        }
        let mut dir = ROOT;
        for d in dirs {
            dir = match self.lookup(dir, d) {
                Ok(ino) if self.inode(ino).is_dir() => ino,
                _ => match self.mkdir_at(dir, d, 0o755, now) {
                    Ok(ino) => ino,
                    Err(_) => return true,
                },
            };
        }
        if e.kind == tar::EntryKind::Dir
            && let Ok(existing) = self.lookup(dir, name)
            && self.inode(existing).is_dir()
        {
            let i = self.inode_mut(existing);
            i.mode = mode::S_IFDIR | e.mode;
            i.uid = e.uid;
            i.gid = e.gid;
            i.mtime = now;
            i.xattrs = e.xattrs.iter().cloned().collect();
            return true;
        }
        if let Ok(old) = self.lookup(dir, name) {
            if !replace {
                return true;
            }
            let _ = self.unlink_any(dir, name);
            // A replaced directory: nothing can refer to it while an image mounts.
            if self.dead_dirs.remove(&old) {
                self.forget(old);
            }
        }
        let ino = match e.kind {
            tar::EntryKind::Dir => match self.mkdir_at(dir, name, e.mode, now) {
                Ok(ino) => ino,
                Err(_) => return true,
            },
            tar::EntryKind::HardLink => {
                let Ok(Loc { ino: target, .. }) = self.resolve(ROOT_LOC, &e.link, false) else {
                    return false;
                };
                if self.inode(target).is_dir() {
                    return true;
                }
                self.link_into(dir, name, target);
                self.inode_mut(target).nlink += 1;
                return true;
            }
            tar::EntryKind::File => {
                let ino = self.alloc(
                    mode::S_IFREG | e.mode,
                    dir,
                    Node::File(FileData::Image {
                        offset: e.data_offset,
                        len: e.size,
                    }),
                    now,
                );
                self.link_into(dir, name, ino);
                ino
            }
            tar::EntryKind::Symlink => {
                let ino = self.alloc(
                    mode::S_IFLNK | 0o777,
                    dir,
                    Node::Symlink(e.link.clone()),
                    now,
                );
                self.link_into(dir, name, ino);
                ino
            }
            tar::EntryKind::CharDev | tar::EntryKind::BlockDev | tar::EntryKind::Fifo => {
                let ty = match e.kind {
                    tar::EntryKind::CharDev => mode::S_IFCHR,
                    tar::EntryKind::BlockDev => mode::S_IFBLK,
                    _ => mode::S_IFIFO,
                };
                let ino = self.alloc(ty | e.mode, dir, Node::Special, now);
                self.inode_mut(ino).rdev = (e.dev_major, e.dev_minor);
                self.link_into(dir, name, ino);
                ino
            }
        };
        let i = self.inode_mut(ino);
        i.uid = e.uid;
        i.gid = e.gid;
        i.xattrs = e.xattrs.iter().cloned().collect();
        true
    }

    fn mkdir_at(&mut self, dir: Ino, name: &[u8], perm: u32, now: Timespec) -> Result<Ino, Errno> {
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.room_for_inode(dir)?;
        let ino = self.alloc(
            mode::S_IFDIR | (perm & 0o7777),
            dir,
            Node::Dir(BTreeMap::new()),
            now,
        );
        self.link_into(dir, name, ino);
        Ok(ino)
    }

    /// `mkdir`.
    pub fn mkdir(&mut self, dir: Ino, name: &[u8], perm: u32, now: Timespec) -> Result<Ino, Errno> {
        if name == b"." || name == b".." {
            return Err(Errno::EEXIST);
        }
        self.dir_mut(dir)?;
        self.check_live(dir)?;
        let ino = self.mkdir_at(dir, name, perm, now)?;
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        Ok(ino)
    }

    /// Where an `O_CREAT` open of `name` in `dir` creates its file when `name` does not
    /// resolve: `name` itself if it does not exist, else the missing name a chain of dangling
    /// symlinks ends at (Linux follows a trailing symlink to create; up to [`MAX_SYMLINKS`]).
    pub(crate) fn creation_target(
        &self,
        mut dir: Loc,
        mut name: Vec<u8>,
    ) -> Result<(Loc, Vec<u8>), Errno> {
        for _ in 0..=MAX_SYMLINKS {
            let ino = match self.lookup(dir.ino, &name) {
                Err(Errno::ENOENT) => return Ok((dir, name)),
                Err(e) => return Err(e),
                Ok(ino) => ino,
            };
            let Node::Symlink(target) = &self.inode(ino).node else {
                return Err(Errno::ENOENT);
            };
            (dir, name) = self.resolve_parent(dir, target)?;
        }
        Err(Errno::ELOOP)
    }

    /// Creates an empty regular file (`O_CREAT`).
    pub fn create(
        &mut self,
        dir: Ino,
        name: &[u8],
        perm: u32,
        now: Timespec,
    ) -> Result<Ino, Errno> {
        if name == b"." || name == b".." {
            return Err(Errno::EISDIR);
        }
        self.dir_mut(dir)?;
        self.check_live(dir)?;
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.room_for_inode(dir)?;
        let ino = self.alloc(
            mode::S_IFREG | (perm & 0o7777),
            dir,
            Node::File(FileData::Mem(Rc::default())),
            now,
        );
        self.link_into(dir, name, ino);
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        Ok(ino)
    }

    /// A regular file with no name (a memfd): it lives while open file descriptions refer to
    /// it ([`Vfs::retain`]), with `data` as its contents.
    pub fn create_unlinked(&mut self, perm: u32, data: FileData, now: Timespec) -> Ino {
        let bytes = match &data {
            FileData::Mem(v) => v.len() as u64,
            _ => 0,
        };
        let ino = self.alloc(mode::S_IFREG | (perm & 0o7777), ROOT, Node::File(data), now);
        self.add_written(self.inode(ino).sb, bytes);
        self.inode_mut(ino).nlink = 0;
        ino
    }

    /// Sets the seals of `ino` (see [`Inode::seals`]).
    pub fn set_seals(&mut self, ino: Ino, seals: Option<u32>) {
        self.inode_mut(ino).seals = seals;
    }

    /// Creates the inode a `bind` to a path makes.
    pub fn mksock(
        &mut self,
        dir: Ino,
        name: &[u8],
        perm: u32,
        now: Timespec,
    ) -> Result<Ino, Errno> {
        self.dir_mut(dir)?;
        self.check_live(dir)?;
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.room_for_inode(dir)?;
        let ino = self.alloc(mode::S_IFSOCK | (perm & 0o7777), dir, Node::Socket, now);
        self.link_into(dir, name, ino);
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        Ok(ino)
    }

    /// A pin of bpf(2) object `obj` named `name` in `dir` (a regular file to `stat`).
    #[cfg(feature = "bpf")]
    pub(crate) fn mkpin(
        &mut self,
        dir: Ino,
        name: &[u8],
        perm: u32,
        obj: u32,
        now: Timespec,
    ) -> Result<Ino, Errno> {
        self.dir_mut(dir)?;
        self.check_live(dir)?;
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.room_for_inode(dir)?;
        let ino = self.alloc(mode::S_IFREG | (perm & 0o7777), dir, Node::Bpf(obj), now);
        self.link_into(dir, name, ino);
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        Ok(ino)
    }

    /// The objects of the pins freed since the last call: each one reference fewer.
    #[cfg(feature = "bpf")]
    pub(crate) fn take_dropped_pins(&mut self) -> Vec<u32> {
        std::mem::take(&mut self.dropped_pins)
    }

    /// The objects of the pins there are, one for each pin.
    #[cfg(feature = "bpf")]
    pub(crate) fn pins(&self) -> impl Iterator<Item = u32> + '_ {
        self.inodes.values().filter_map(|i| match i.node {
            Node::Bpf(o) => Some(o),
            _ => None,
        })
    }

    /// `mknod` of a FIFO or a device (`ty` its type, `rdev` its number): a node like those of
    /// the image.
    pub(crate) fn mknod(
        &mut self,
        dir: Ino,
        name: &[u8],
        ty: u32,
        perm: u32,
        rdev: (u32, u32),
        now: Timespec,
    ) -> Result<Ino, Errno> {
        self.dir_mut(dir)?;
        self.check_live(dir)?;
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.room_for_inode(dir)?;
        let ino = self.alloc(ty | (perm & 0o7777), dir, Node::Special, now);
        self.inode_mut(ino).rdev = rdev;
        self.link_into(dir, name, ino);
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        Ok(ino)
    }

    /// `symlink`.
    pub fn symlink(
        &mut self,
        dir: Ino,
        name: &[u8],
        target: &[u8],
        now: Timespec,
    ) -> Result<Ino, Errno> {
        self.dir_mut(dir)?;
        self.check_live(dir)?;
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.room_for_inode(dir)?;
        let ino = self.alloc(
            mode::S_IFLNK | 0o777,
            dir,
            Node::Symlink(target.to_vec()),
            now,
        );
        self.link_into(dir, name, ino);
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        Ok(ino)
    }

    /// `link`: a new name for a non-directory.
    pub fn link(&mut self, ino: Ino, dir: Ino, name: &[u8], now: Timespec) -> Result<(), Errno> {
        if self.inode(ino).is_dir() {
            return Err(Errno::EPERM);
        }
        self.dir_mut(dir)?;
        self.check_live(dir)?;
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        self.link_into(dir, name, ino);
        let i = self.inode_mut(ino);
        i.nlink += 1;
        i.ctime = now;
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        self.note(ino, fsmask::IN_ATTRIB);
        Ok(())
    }

    /// `unlink` (non-directories) or `rmdir` (empty directories), as selected by `want_dir`.
    pub fn remove(
        &mut self,
        dir: Ino,
        name: &[u8],
        want_dir: bool,
        now: Timespec,
    ) -> Result<(), Errno> {
        if name == b"." {
            return Err(Errno::EINVAL);
        }
        if name == b".." {
            return Err(Errno::ENOTEMPTY);
        }
        let ino = self.lookup(dir, name)?;
        let is_dir = self.inode(ino).is_dir();
        match (want_dir, is_dir) {
            (true, false) => return Err(Errno::ENOTDIR),
            (false, true) => return Err(Errno::EISDIR),
            (true, true) => {
                if matches!(&self.inode(ino).node, Node::Dir(e) if !e.is_empty()) {
                    return Err(Errno::ENOTEMPTY);
                }
            }
            (false, false) => {}
        }
        let gone = is_dir || self.inode(ino).nlink <= 1;
        // Linux's order: the link count (IN_ATTRIB) for a file, the parent's IN_DELETE, then
        // IN_DELETE_SELF once the inode has no names left.
        if !is_dir {
            self.note(ino, fsmask::IN_ATTRIB);
        }
        self.note_child(dir, name, ino, fsmask::IN_DELETE, 0);
        self.unlink_any(dir, name)?;
        self.touch(dir, now);
        if gone {
            self.note(ino, fsmask::IN_DELETE_SELF);
        }
        Ok(())
    }

    fn unlink_any(&mut self, dir: Ino, name: &[u8]) -> Result<(), Errno> {
        let ino = self.dir_mut(dir)?.remove(name).ok_or(Errno::ENOENT)?;
        let is_dir = self.inode(ino).is_dir();
        if is_dir {
            self.inode_mut(dir).nlink -= 1;
            // Drop the subtree's inodes (only reachable through this name; `rmdir` and
            // `rename` only remove empty directories, a mounting image may replace a full one).
            let entries = match &mut self.inode_mut(ino).node {
                Node::Dir(entries) => std::mem::take(entries),
                _ => BTreeMap::new(),
            };
            let mut stack: Vec<Ino> = entries
                .values()
                .copied()
                .filter(|&c| self.inode(c).is_dir() || self.inode(c).nlink <= 1)
                .collect();
            while let Some(i) = stack.pop() {
                if let Some(inode) = self.inodes.get(&i)
                    && let Node::Dir(entries) = &inode.node
                {
                    stack.extend(
                        entries
                            .values()
                            .copied()
                            .filter(|&c| self.inode(c).is_dir() || self.inode(c).nlink <= 1),
                    );
                }
                self.forget(i);
            }
            // The directory itself stays, empty and with no links, while a descriptor or a
            // working directory may still refer to it (rmdir(2) does not wait for them); see
            // `reap_dead_dirs`.
            self.inode_mut(ino).nlink = 0;
            self.dead_dirs.insert(ino);
        } else {
            let i = self.inode_mut(ino);
            i.nlink = i.nlink.saturating_sub(1);
            // An inode with no names left is freed now, or when its last open file
            // description closes (see `release`).
            if i.nlink == 0 && i.opens == 0 {
                self.forget(ino);
            }
        }
        Ok(())
    }

    /// devpts: creates `/dev/pts/<n>` (mode 0620, as `grantpt` would leave it).
    pub fn add_pts(&mut self, n: u32, now: Timespec) -> Result<Ino, Errno> {
        let dir = self.resolve(ROOT_LOC, b"/dev/pts", true)?.ino;
        let name = n.to_string().into_bytes();
        if self.lookup(dir, &name).is_ok() {
            return Err(Errno::EEXIST);
        }
        let d = Device::Pts(n);
        let ino = self.alloc(mode::S_IFCHR | 0o620, dir, Node::Device(d), now);
        self.inode_mut(ino).rdev = d.rdev();
        self.link_into(dir, &name, ino);
        Ok(ino)
    }

    /// Adds a device node `/dev/<name>` (an embedder attaching hardware: hidraw, fb). A name
    /// with `/` makes the directories before its last part (`dri/card0`), as devtmpfs does.
    pub fn add_device(&mut self, name: &[u8], d: Device, perm: u32) {
        self.add_node(name, d, mode::S_IFCHR | perm);
    }

    /// Adds a block device node `/dev/<name>`, as [`Vfs::add_device`] adds a character one.
    pub(crate) fn add_block_device(&mut self, name: &[u8], d: Device, perm: u32) {
        self.add_node(name, d, mode::S_IFBLK | perm);
    }

    fn add_node(&mut self, name: &[u8], d: Device, mode: u32) {
        let Ok(Loc { ino: mut dir, .. }) = self.resolve(ROOT_LOC, b"/dev", true) else {
            return;
        };
        let mut parts: Vec<&[u8]> = name.split(|&c| c == b'/').collect();
        let Some(name) = parts.pop() else {
            return;
        };
        for part in parts {
            dir = match self.lookup(dir, part) {
                Ok(ino) if self.inode(ino).is_dir() => ino,
                Ok(_) => return,
                Err(_) => match self.mkdir_at(dir, part, 0o755, Timespec::default()) {
                    Ok(ino) => ino,
                    Err(_) => return,
                },
            };
        }
        if self.lookup(dir, name).is_ok() {
            return;
        }
        let ino = self.alloc(mode, dir, Node::Device(d), Timespec::default());
        self.inode_mut(ino).rdev = d.rdev();
        self.link_into(dir, name, ino);
    }

    /// binderfs: a node the kernel makes in directory `dir` (a device, a directory or a file
    /// with `data`), as a filesystem's own inodes appear when it is mounted.
    #[cfg(feature = "binder")]
    pub(crate) fn add_kernel_node(
        &mut self,
        dir: Ino,
        name: &[u8],
        mode: u32,
        node: Node,
        now: Timespec,
    ) -> Result<Ino, Errno> {
        self.dir_mut(dir)?;
        if self.lookup(dir, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        let rdev = match &node {
            Node::Device(d) => d.rdev(),
            _ => (0, 0),
        };
        self.room_for_inode(dir)?;
        let bytes = match &node {
            Node::File(FileData::Mem(v)) => v.len() as u64,
            _ => 0,
        };
        let ino = self.alloc(mode, dir, node, now);
        self.add_written(self.inode(ino).sb, bytes);
        self.inode_mut(ino).rdev = rdev;
        self.link_into(dir, name, ino);
        self.touch(dir, now);
        self.note_child(dir, name, ino, fsmask::IN_CREATE, 0);
        Ok(ino)
    }

    /// devpts: removes `/dev/pts/<n>` (the pty is gone; open slaves keep the inode).
    pub fn remove_pts(&mut self, n: u32) {
        if let Ok(Loc { ino: dir, .. }) = self.resolve(ROOT_LOC, b"/dev/pts", true) {
            let name = n.to_string().into_bytes();
            if matches!(self.lookup(dir, &name).map(|i| &self.inode(i).node), Ok(Node::Device(Device::Pts(m))) if *m == n)
            {
                let _ = self.unlink_any(dir, &name);
            }
        }
    }

    /// Records one more open file description of `ino`.
    pub fn retain(&mut self, ino: Ino) {
        if let Some(i) = self.inodes.get_mut(&ino) {
            i.opens += 1;
            self.sb_use.entry(i.sb).or_default().opens += 1;
        }
    }

    /// Drops one open file description; frees the inode if it has no names left either.
    pub fn release(&mut self, ino: Ino) {
        if let Some(i) = self.inodes.get_mut(&ino) {
            if i.opens > 0
                && let Some(u) = self.sb_use.get_mut(&i.sb)
            {
                u.opens = u.opens.saturating_sub(1);
            }
            i.opens = i.opens.saturating_sub(1);
            if i.opens == 0 && i.nlink == 0 && !i.is_dir() {
                self.forget(ino);
            }
        }
    }

    /// `true` if the inode still exists.
    pub fn exists(&self, ino: Ino) -> bool {
        self.inodes.contains_key(&ino)
    }

    /// `true` for a directory that was removed while in use (Linux's `IS_DEADDIR`).
    pub(crate) fn is_dead_dir(&self, ino: Ino) -> bool {
        self.dead_dirs.contains(&ino)
    }

    /// `ENOENT` if `dir` was removed: nothing can be created in a deleted directory.
    fn check_live(&self, dir: Ino) -> Result<(), Errno> {
        if self.is_dead_dir(dir) {
            Err(Errno::ENOENT)
        } else {
            Ok(())
        }
    }

    /// Frees the removed directories nothing refers to any more: no open file description,
    /// and not `in_use` (a working directory). A kept one keeps its removed ancestors too,
    /// since its `..` still leads there.
    pub(crate) fn reap_dead_dirs(&mut self, in_use: impl Fn(Ino) -> bool) {
        if self.dead_dirs.is_empty() {
            return;
        }
        let mut keep = BTreeSet::new();
        for &d in &self.dead_dirs {
            if self.inodes.get(&d).is_some_and(|i| i.opens > 0) || in_use(d) {
                let mut x = d;
                while self.dead_dirs.contains(&x) && keep.insert(x) {
                    x = self.inodes.get(&x).map_or(ROOT, |i| i.parent);
                }
            }
        }
        let gone: Vec<Ino> = self.dead_dirs.difference(&keep).copied().collect();
        for d in gone {
            self.dead_dirs.remove(&d);
            self.forget(d);
        }
    }

    /// Finds the removed directories again after a restore (directories with no links).
    pub(crate) fn find_dead_dirs(&mut self) {
        self.dead_dirs = self
            .inodes
            .values()
            .filter(|i| i.is_dir() && i.nlink == 0)
            .map(|i| i.ino)
            .collect();
    }

    /// `rename`.
    pub fn rename(
        &mut self,
        odir: Ino,
        oname: &[u8],
        ndir: Ino,
        nname: &[u8],
        now: Timespec,
    ) -> Result<(), Errno> {
        let ino = self.lookup(odir, oname)?;
        if matches!(oname, b"." | b"..") || matches!(nname, b"." | b"..") {
            return Err(Errno::EBUSY);
        }
        self.check_live(ndir)?;
        if self.inode(ino).is_dir() {
            // A directory cannot move into its own subtree.
            let mut d = ndir;
            loop {
                if d == ino {
                    return Err(Errno::EINVAL);
                }
                // Up to a file system's root, which is its own parent (the image's, or a
                // mounted one's).
                let up = self.inode(d).parent;
                if d == ROOT || up == d {
                    break;
                }
                d = up;
            }
        }
        if let Ok(existing) = self.lookup(ndir, nname) {
            if existing == ino {
                return Ok(());
            }
            let (src_dir, dst_dir) = (self.inode(ino).is_dir(), self.inode(existing).is_dir());
            if src_dir && !dst_dir {
                return Err(Errno::ENOTDIR);
            }
            if !src_dir && dst_dir {
                return Err(Errno::EISDIR);
            }
            if dst_dir && matches!(&self.inode(existing).node, Node::Dir(e) if !e.is_empty()) {
                return Err(Errno::ENOTEMPTY);
            }
            self.unlink_any(ndir, nname)?;
        }
        self.dir_mut(odir)?.remove(oname);
        if self.inode(ino).is_dir() {
            self.inode_mut(odir).nlink -= 1;
        }
        self.link_into(ndir, nname, ino);
        if self.events.is_some() {
            self.next_cookie = self.next_cookie.wrapping_add(1).max(1);
            let cookie = self.next_cookie;
            self.note_child(odir, oname, ino, fsmask::IN_MOVED_FROM, cookie);
            self.note_child(ndir, nname, ino, fsmask::IN_MOVED_TO, cookie);
            self.note(ino, fsmask::IN_MOVE_SELF);
        }
        self.touch(odir, now);
        self.touch(ndir, now);
        self.inode_mut(ino).ctime = now;
        Ok(())
    }

    fn touch(&mut self, ino: Ino, now: Timespec) {
        let i = self.inode_mut(ino);
        i.mtime = now;
        i.ctime = now;
    }

    /// Symlink target.
    pub fn readlink(&self, ino: Ino) -> Result<&[u8], Errno> {
        match &self.inode(ino).node {
            Node::Symlink(t) => Ok(t),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Size in bytes (`st_size`).
    pub fn size(&self, ino: Ino) -> u64 {
        match &self.inode(ino).node {
            Node::File(FileData::Image { len, .. }) => *len,
            Node::File(FileData::Mem(v)) => v.len() as u64,
            Node::File(FileData::Pages { len, .. }) => *len,
            Node::File(FileData::Disk { len, .. }) => *len,
            Node::Symlink(t) => t.len() as u64,
            Node::Dir(_) => 4096,
            _ => 0,
        }
    }

    /// Reads file bytes at `offset`; returns how many were read (0 at or past the end).
    pub fn read(&mut self, ino: Ino, offset: u64, buf: &mut [u8]) -> Result<usize, Errno> {
        let blob = &self.blob;
        match &self.inodes.get(&ino).ok_or(Errno::EBADF)?.node {
            Node::File(FileData::Mem(v)) => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX).min(v.len());
                let n = buf.len().min(v.len() - start);
                buf[..n].copy_from_slice(&v[start..start + n]);
                Ok(n)
            }
            Node::File(FileData::Image { offset: base, len }) => {
                if offset >= *len {
                    return Ok(0);
                }
                let n = buf.len().min((len - offset) as usize);
                let blob = blob.as_ref().ok_or(Errno::EIO)?;
                let mut blob = blob.try_borrow_mut().map_err(|_| Errno::EIO)?;
                blob.read_at(base + offset, &mut buf[..n])
                    .map_err(|_| Errno::EIO)?;
                Ok(n)
            }
            Node::File(FileData::Pages { mem, len }) => {
                if offset >= *len {
                    return Ok(0);
                }
                let n = buf.len().min((len - offset) as usize);
                mem.pages
                    .read(offset, &mut buf[..n])
                    .map_err(|_| Errno::EIO)?;
                Ok(n)
            }
            Node::File(FileData::Disk { disk, file, len }) => {
                if offset >= *len {
                    return Ok(0);
                }
                let n = buf.len().min((len - offset) as usize);
                disk.read(*file, offset, &mut buf[..n])
            }
            Node::Dir(_) => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    /// The contents of regular file `ino`, for mappings. Nothing is read or copied. Those of a
    /// file of the image, in memory or of a disk are as they are now (a later write copies the
    /// file first); those of a file in a memory object are read from it as a page is asked for,
    /// as Linux's private mappings read a file's pages not yet written to.
    pub fn file_contents(&self, ino: Ino) -> Result<FileContents, Errno> {
        match &self.inodes.get(&ino).ok_or(Errno::EBADF)?.node {
            Node::File(FileData::Mem(v)) => Ok(FileContents::Mem(v.clone())),
            Node::File(FileData::Image { offset, len }) => Ok(FileContents::Image {
                blob: self.blob.clone().ok_or(Errno::EIO)?,
                base: *offset,
                len: *len,
            }),
            Node::File(FileData::Pages { mem, len }) => Ok(FileContents::Pages {
                mem: mem.clone(),
                len: *len,
            }),
            Node::File(FileData::Disk { disk, file, len }) => Ok(FileContents::Disk {
                disk: disk.clone(),
                file: *file,
                len: *len,
            }),
            Node::Dir(_) => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Every page-cache object (a file mapped shared, a memfd) with its file's length, by inode
    /// order (a checkpoint saves them ahead of the filesystem).
    pub fn page_objects(&self) -> Vec<(crate::shm::MemRef, u64)> {
        self.inodes
            .values()
            .filter_map(|i| match &i.node {
                Node::File(FileData::Pages { mem, len }) => Some((mem.clone(), *len)),
                _ => None,
            })
            .collect()
    }

    /// The memory object holding file `ino`, if it has one.
    pub fn file_pages(&self, ino: Ino) -> Option<crate::shm::MemRef> {
        match &self.inodes.get(&ino)?.node {
            Node::File(FileData::Pages { mem, .. }) => Some(mem.clone()),
            _ => None,
        }
    }

    /// Moves regular file `ino` into the memory object `mem`, which must already hold its
    /// current bytes (see [`Vfs::file_contents`]): from now on the object is the file.
    pub fn set_file_pages(&mut self, ino: Ino, mem: crate::shm::MemRef) -> Result<(), Errno> {
        let len = self.size(ino);
        let id = mem.id;
        let (origin, in_memory) = match &mut self.inode_mut(ino).node {
            node @ Node::File(_) => {
                let (origin, in_memory) = match node {
                    Node::File(FileData::Image { offset, len }) => (
                        Some(PageOrigin::Image {
                            offset: *offset,
                            len: *len,
                        }),
                        0,
                    ),
                    Node::File(FileData::Disk { disk, file, len }) => (
                        Some(PageOrigin::Disk {
                            disk: disk.clone(),
                            file: *file,
                            len: *len,
                        }),
                        0,
                    ),
                    Node::File(FileData::Mem(v)) => (None, v.len() as u64),
                    _ => (None, 0),
                };
                *node = Node::File(FileData::Pages { mem, len });
                (origin, in_memory)
            }
            Node::Dir(_) => return Err(Errno::EISDIR),
            _ => return Err(Errno::EINVAL),
        };
        // The bytes live in the memory object now.
        self.uncharge(self.inode(ino).sb, in_memory);
        if let Some(o) = origin {
            self.origins.insert(id, o);
        }
        Ok(())
    }

    /// Where page-cache object `id` came from, if it was made from a file of the image or of a
    /// mounted disk (its baseline).
    pub(crate) fn page_origin(&self, id: u64) -> Option<&PageOrigin> {
        self.origins.get(&id)
    }

    /// Records where page-cache object `id` came from (a restore).
    pub(crate) fn set_page_origin(&mut self, id: u64, origin: PageOrigin) {
        self.origins.insert(id, origin);
    }

    /// The bytes at `origin` as pages, zeros after: the baseline of a page-cache object made
    /// from a file of the image or of a disk. `None` for the image's without an image.
    pub(crate) fn origin_pages(
        &self,
        origin: &PageOrigin,
    ) -> Option<Rc<dyn wasmshim_cpu::PageSource>> {
        let (c, len) = match origin {
            PageOrigin::Image { offset, len } => (
                FileContents::Image {
                    blob: self.blob.clone()?,
                    base: *offset,
                    len: *len,
                },
                *len,
            ),
            PageOrigin::Disk { disk, file, len } => (
                FileContents::Disk {
                    disk: disk.clone(),
                    file: *file,
                    len: *len,
                },
                *len,
            ),
        };
        Some(c.pages(0, len))
    }

    /// Reads a whole regular file.
    pub fn read_all(&mut self, ino: Ino) -> Result<Vec<u8>, Errno> {
        let size = usize::try_from(self.size(ino)).map_err(|_| Errno::EFBIG)?;
        let mut buf = vec![0; size];
        let n = self.read(ino, 0, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Sets the limits on file data. They apply to what is written from now on.
    pub fn set_limits(&mut self, limits: DataLimits) {
        self.limits = limits;
    }

    /// Bytes of written files held in memory, the number [`DataLimits::total_bytes`] bounds:
    /// files created or modified since the image was mounted. Files still read from the image
    /// do not count, and neither do page-cache objects (a file mapped shared, a memfd), which
    /// hold only the pages that were touched.
    pub fn written_bytes(&self) -> u64 {
        self.written
    }

    /// [`Vfs::written_bytes`] counted from the inodes (after a restore, and in tests).
    pub fn recount_written(&self) -> u64 {
        self.inodes
            .values()
            .map(|i| match &i.node {
                Node::File(FileData::Mem(v)) => v.len() as u64,
                _ => 0,
            })
            .sum()
    }

    /// Accounts for `bytes` more of written data of file `ino`, or fails with `ENOSPC` at
    /// the limit of all written files or at the `size` of the tmpfs it is in.
    fn charge(&mut self, ino: Ino, bytes: u64) -> Result<(), Errno> {
        let total = self.written.checked_add(bytes).ok_or(Errno::ENOSPC)?;
        if total > self.limits.total_bytes {
            return Err(Errno::ENOSPC);
        }
        let sb = self.inode(ino).sb;
        let held = self
            .sb_use(sb)
            .bytes
            .checked_add(bytes)
            .ok_or(Errno::ENOSPC)?;
        if let Some(mounts::SbOpts::Tmpfs { size, .. }) = self.mounts.sbs.get(&sb).map(|s| &s.opts)
            && *size != 0
            && held > *size
        {
            return Err(Errno::ENOSPC);
        }
        self.add_written(sb, bytes);
        Ok(())
    }

    /// How many bytes of file data `ino`'s file system may still take: what is left of the
    /// bound on all written files and of a tmpfs's `size`.
    fn room(&self, ino: Ino) -> u64 {
        let all = self.limits.total_bytes.saturating_sub(self.written);
        let sb = self.inode(ino).sb;
        match self.mounts.sbs.get(&sb).map(|s| &s.opts) {
            Some(mounts::SbOpts::Tmpfs { size, .. }) if *size != 0 => {
                all.min(size.saturating_sub(self.sb_use(sb).bytes))
            }
            _ => all,
        }
    }

    /// Accounts for `bytes` more of written data of superblock `sb`, unbounded (what the
    /// kernel makes, or a restore).
    fn add_written(&mut self, sb: mounts::SbId, bytes: u64) {
        self.written += bytes;
        self.sb_use.entry(sb).or_default().bytes += bytes;
    }

    /// Accounts for `bytes` fewer of written data of superblock `sb`.
    fn uncharge(&mut self, sb: mounts::SbId, bytes: u64) {
        self.written = self.written.saturating_sub(bytes);
        if let Some(u) = self.sb_use.get_mut(&sb) {
            u.bytes = u.bytes.saturating_sub(bytes);
        }
    }

    /// `ENOSPC` if directory `dir`'s file system holds all the inodes it may (a tmpfs's
    /// `nr_inodes`).
    fn room_for_inode(&self, dir: Ino) -> Result<(), Errno> {
        let sb = self.inode(dir).sb;
        if let Some(mounts::SbOpts::Tmpfs { nr_inodes, .. }) =
            self.mounts.sbs.get(&sb).map(|s| &s.opts)
            && *nr_inodes != 0
            && self.sb_use(sb).inodes >= *nr_inodes
        {
            return Err(Errno::ENOSPC);
        }
        Ok(())
    }

    /// Removes inode `ino` for good.
    fn forget(&mut self, ino: Ino) {
        let Some(i) = self.inodes.remove(&ino) else {
            return;
        };
        if let Some(u) = self.sb_use.get_mut(&i.sb) {
            u.inodes = u.inodes.saturating_sub(1);
            u.opens = u.opens.saturating_sub(u64::from(i.opens));
        }
        if let Node::File(FileData::Mem(v)) = &i.node {
            self.uncharge(i.sb, v.len() as u64);
        }
        #[cfg(feature = "bpf")]
        if let Node::Bpf(obj) = i.node {
            self.dropped_pins.push(obj);
        }
    }

    /// What each superblock holds, counted from the inodes (after a restore).
    fn recount_sb_use(&self) -> BTreeMap<mounts::SbId, SbUse> {
        let mut out: BTreeMap<mounts::SbId, SbUse> = BTreeMap::new();
        for i in self.inodes.values() {
            let u = out.entry(i.sb).or_default();
            u.inodes += 1;
            u.opens += u64::from(i.opens);
            if let Node::File(FileData::Mem(v)) = &i.node {
                u.bytes += v.len() as u64;
            }
        }
        out
    }

    /// What superblock `sb` holds.
    pub(crate) fn sb_use(&self, sb: mounts::SbId) -> SbUse {
        self.sb_use.get(&sb).copied().unwrap_or_default()
    }

    /// Frees superblock `sb`, which no mount shows and no open file description refers to:
    /// every inode of it, and its entry in the table.
    pub(crate) fn free_superblock(&mut self, sb: mounts::SbId) {
        if sb == mounts::ROOT_SB {
            return;
        }
        // Its inodes are its root's tree; one no name reaches any more (a file removed while
        // mapped) is found by a scan of all, only when some are left.
        let Some(root) = self.mounts.sbs.get(&sb).map(|s| s.root) else {
            return;
        };
        let mut todo = vec![root];
        let mut seen = BTreeSet::new();
        while let Some(ino) = todo.pop() {
            match self.inodes.get(&ino) {
                Some(i) if i.sb == sb && seen.insert(ino) => {
                    if let Node::Dir(entries) = &i.node {
                        todo.extend(entries.values().copied());
                    }
                }
                _ => {}
            }
        }
        // Each watch on one of its inodes hears `IN_UNMOUNT` and ends (inotify(7)).
        for &ino in &seen {
            self.note(ino, fsmask::IN_UNMOUNT);
        }
        for ino in seen {
            self.dead_dirs.remove(&ino);
            self.forget(ino);
        }
        if self.sb_use(sb).inodes > 0 {
            let left: Vec<Ino> = self
                .inodes
                .values()
                .filter(|i| i.sb == sb)
                .map(|i| i.ino)
                .collect();
            for &ino in &left {
                self.note(ino, fsmask::IN_UNMOUNT);
            }
            for ino in left {
                self.dead_dirs.remove(&ino);
                self.forget(ino);
            }
        }
        self.sb_use.remove(&sb);
        self.mounts.drop_superblock(sb);
    }

    /// Copies a file of the image or of a disk into memory so it can be modified.
    fn copy_up(&mut self, ino: Ino) -> Result<&mut Vec<u8>, Errno> {
        if let Node::File(FileData::Image { len, .. } | FileData::Disk { len, .. }) =
            self.inode(ino).node
        {
            self.charge(ino, len)?;
            let sb = self.inode(ino).sb;
            let data = match self.read_all(ino) {
                Ok(data) => data,
                Err(e) => {
                    self.uncharge(sb, len);
                    return Err(e);
                }
            };
            // A short read (a damaged image) holds less than was reserved.
            self.uncharge(sb, len - data.len() as u64);
            self.inode_mut(ino).node = Node::File(FileData::Mem(Rc::new(data)));
        }
        match &mut self.inode_mut(ino).node {
            Node::File(FileData::Mem(v)) => Ok(Rc::make_mut(v)),
            Node::Dir(_) => Err(Errno::EISDIR),
            _ => Err(Errno::EINVAL),
        }
    }

    /// Checks a write of `[offset, end)` to `ino` against its seals (`memfd`): `EPERM` if the
    /// file is write-sealed, or the write would grow a grow-sealed file.
    fn check_write_seals(&self, ino: Ino, end: u64) -> Result<(), Errno> {
        let seals = self.inode(ino).seals.unwrap_or(0);
        if seals & (seal::F_SEAL_WRITE | seal::F_SEAL_FUTURE_WRITE) != 0
            || (seals & seal::F_SEAL_GROW != 0 && end > self.size(ino))
        {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Writes at `offset` (extending with zeros if needed).
    pub fn write(
        &mut self,
        ino: Ino,
        offset: u64,
        data: &[u8],
        now: Timespec,
    ) -> Result<usize, Errno> {
        let start = usize::try_from(offset).map_err(|_| Errno::EFBIG)?;
        let mut end = start.checked_add(data.len()).ok_or(Errno::EFBIG)?;
        if end as u64 > self.limits.file_bytes {
            return Err(Errno::EFBIG);
        }
        self.check_write_seals(ino, end as u64)?;
        if let Node::File(FileData::Pages { mem, len }) = &mut self.inode_mut(ino).node {
            if end as u64 > *len {
                // What a mapping stored past the old end does not become file data.
                mem.pages.zero_from(*len).map_err(|_| Errno::EIO)?;
                *len = end as u64;
            }
            mem.pages.write(offset, data).map_err(|_| Errno::EIO)?;
        } else {
            let old = self.copy_up(ino)?.len();
            if old < end
                && let Err(e) = self.charge(ino, (end - old) as u64)
            {
                // As much as fits is written, a short count (write(2)); ENOSPC if nothing does.
                let room = usize::try_from(self.room(ino)).unwrap_or(usize::MAX);
                let fits = old.saturating_add(room);
                if e != Errno::ENOSPC || fits <= start {
                    return Err(e);
                }
                end = fits;
                self.charge(ino, (end - old) as u64)?;
            }
            let v = self.copy_up(ino)?;
            if old < end {
                v.resize(end, 0);
            }
            v[start..end].copy_from_slice(&data[..end - start]);
        }
        self.touch(ino, now);
        self.note(ino, fsmask::IN_MODIFY);
        Ok(end - start)
    }

    /// Sets the file size.
    pub fn truncate(&mut self, ino: Ino, len: u64, now: Timespec) -> Result<(), Errno> {
        if len > self.limits.file_bytes {
            return Err(Errno::EFBIG);
        }
        let seals = self.inode(ino).seals.unwrap_or(0);
        let size = self.size(ino);
        if (len < size && seals & seal::F_SEAL_SHRINK != 0)
            || (len > size && seals & seal::F_SEAL_GROW != 0)
        {
            return Err(Errno::EPERM);
        }
        if let Node::File(FileData::Pages { mem, len: old }) = &mut self.inode_mut(ino).node {
            // Shrinking clears the tail; growing clears what mappings stored past the old end.
            mem.pages.zero_from(len.min(*old)).map_err(|_| Errno::EIO)?;
            *old = len;
        } else {
            let len = usize::try_from(len).map_err(|_| Errno::EFBIG)?;
            let old = self.copy_up(ino)?.len();
            if old < len {
                self.charge(ino, (len - old) as u64)?;
            } else {
                self.uncharge(self.inode(ino).sb, (old - len) as u64);
            }
            self.copy_up(ino)?.resize(len, 0);
        }
        self.touch(ino, now);
        self.note(ino, fsmask::IN_MODIFY);
        Ok(())
    }

    /// Changes permission bits, and an access list's entries with them ([`acl::chmod`]).
    pub fn chmod(&mut self, ino: Ino, perm: u32, now: Timespec) {
        let i = self.inode_mut(ino);
        i.mode = (i.mode & mode::S_IFMT) | (perm & 0o7777);
        if let Some(list) = i.xattrs.get(acl::ACCESS).and_then(|v| acl::chmod(v, perm)) {
            i.xattrs.insert(acl::ACCESS.to_vec(), list);
        }
        i.ctime = now;
        self.note(ino, fsmask::IN_ATTRIB);
    }

    /// Gives an inode just made its owner, user `uid` and group `gid`, and the set-group-ID bit
    /// with `setgid` (a directory made in a set-group-ID directory): no event, as its making
    /// was one.
    pub fn init_owner(&mut self, ino: Ino, uid: u32, gid: u32, setgid: bool) {
        let i = self.inode_mut(ino);
        i.uid = uid;
        i.gid = gid;
        if setgid {
            i.mode |= 0o2000;
        }
    }

    /// Changes ownership (`u32::MAX` keeps a field).
    pub fn chown(&mut self, ino: Ino, uid: u32, gid: u32, now: Timespec) {
        let i = self.inode_mut(ino);
        if uid != u32::MAX {
            i.uid = uid;
        }
        if gid != u32::MAX {
            i.gid = gid;
        }
        i.ctime = now;
        self.note(ino, fsmask::IN_ATTRIB);
    }

    /// Sets access and modification times (`None` keeps one).
    pub fn set_times(
        &mut self,
        ino: Ino,
        atime: Option<Timespec>,
        mtime: Option<Timespec>,
        now: Timespec,
    ) {
        let i = self.inode_mut(ino);
        if let Some(a) = atime {
            i.atime = a;
        }
        if let Some(m) = mtime {
            i.mtime = m;
        }
        i.ctime = now;
        self.note(ino, fsmask::IN_ATTRIB);
    }

    /// `struct stat` for an inode.
    pub fn stat(&self, ino: Ino) -> Stat {
        let i = self.inode(ino);
        let size = self.size(ino);
        Stat {
            dev: self.mounts.sbs.get(&i.sb).map_or(DEV, |s| s.dev),
            ino,
            mode: i.mode,
            nlink: i.nlink,
            uid: i.uid,
            gid: i.gid,
            rdev: encode_dev(i.rdev),
            size: size as i64,
            blksize: 4096,
            blocks: size.div_ceil(512) as i64,
            atime: i.atime,
            mtime: i.mtime,
            ctime: i.ctime,
        }
    }

    /// Directory listing including `.` and `..`, in name order after those two.
    pub fn readdir(&self, ino: Ino) -> Result<Vec<DirEntry>, Errno> {
        let i = self.inode(ino);
        let Node::Dir(entries) = &i.node else {
            return Err(Errno::ENOTDIR);
        };
        // Listing a removed directory is ENOENT (fs/readdir.c: `IS_DEADDIR`).
        self.check_live(ino)?;
        let mut out = vec![
            DirEntry {
                name: b".".to_vec(),
                ino,
                dtype: dtype::DT_DIR,
            },
            DirEntry {
                name: b"..".to_vec(),
                ino: i.parent,
                dtype: dtype::DT_DIR,
            },
        ];
        for (name, &child) in entries {
            out.push(DirEntry {
                name: name.clone(),
                ino: child,
                dtype: dtype_of(self.inode(child).mode),
            });
        }
        Ok(out)
    }

    /// The canonical absolute path of `path` (all symlinks resolved), like `realpath(3)`.
    pub fn realpath(&self, cwd: Loc, path: &[u8]) -> Result<Vec<u8>, Errno> {
        self.realpath_in(ROOT_LOC, cwd, path)
    }

    /// [`Vfs::realpath`] of a path walked from root `root` ([`Vfs::resolve_in`]); the path
    /// given is the machine's own, from the first root.
    pub fn realpath_in(&self, root: Loc, cwd: Loc, path: &[u8]) -> Result<Vec<u8>, Errno> {
        let mut path = path.to_vec();
        let mut base = cwd;
        for _ in 0..MAX_SYMLINKS {
            let (dir, name) = self.resolve_parent_in(root, base, &path)?;
            let ino = self.lookup(dir.ino, &name)?;
            if let Node::Symlink(target) = &self.inode(ino).node {
                path = target.clone();
                base = dir;
                continue;
            }
            let mut out = self.path_of(dir);
            if out != b"/" {
                out.push(b'/');
            }
            if name != b"." {
                out.extend_from_slice(&name);
            }
            return Ok(out);
        }
        Err(Errno::ELOOP)
    }

    /// The absolute path of a directory (for `getcwd`): up through its parents, and from a
    /// mount's root through the mountpoint it is attached at.
    pub fn path_of(&self, dir: Loc) -> Vec<u8> {
        self.path_with(dir, &mut Names::default())
    }

    /// [`Vfs::path_of`], finding each name in `names`, which holds the names of each
    /// directory met by its inode: a path of many directories with names in one, as the
    /// mount table's, searches that one once.
    pub(crate) fn path_with(&self, dir: Loc, names: &mut Names) -> Vec<u8> {
        self.path_rooted(dir, None, names).0
    }

    /// The path of `dir` from `root` (a process's root), and whether `root` was met on the way
    /// up: a directory outside it is not (`getcwd`'s `(unreachable)`). With no `root`, the
    /// path from the first directory met that is a root file system's top ([`ROOT`]), as
    /// [`Vfs::path_with`] has it.
    pub(crate) fn path_rooted(
        &self,
        dir: Loc,
        root: Option<Loc>,
        names: &mut Names,
    ) -> (Vec<u8>, bool) {
        let leave = |at: Loc| match root {
            None => self.mounts.leave(at),
            Some(r) => {
                let mut at = at;
                while at != r {
                    let out = self.mounts.leave_once(at);
                    if out == at {
                        break;
                    }
                    at = out;
                }
                at
            }
        };
        let mut parts = Vec::new();
        let mut at = leave(dir);
        let mut reached = false;
        loop {
            if root.map_or(at.ino == ROOT, |r| at == r) {
                reached = true;
                break;
            }
            // The root of a mount in a generated directory: on through the generator's path
            // of that directory, then the generated mount's own place.
            if let Some((parent, key)) = self.mounts.key_point(at) {
                let top = self.mounts.generated(parent).unwrap_or(b"");
                let rest = key.strip_prefix(top).unwrap_or(key);
                for c in rest.split(|&b| b == b'/').filter(|c| !c.is_empty()).rev() {
                    parts.push(c.to_vec());
                }
                let Some(m) = self.mounts.get(parent) else {
                    break;
                };
                at = leave(Loc {
                    mnt: parent,
                    ino: m.root,
                });
                continue;
            }
            // From a given root: a mount that cannot be left (another namespace's root, a
            // mount out of the tree) ends the path short of it.
            if root.is_some() && self.mounts.is_mount_root(at) {
                break;
            }
            let d = at.ino;
            let parent = self.inode(d).parent;
            // A directory that is its own parent (a file system's root out of the tree) is
            // where the path ends.
            if parent == d {
                break;
            }
            let Node::Dir(entries) = &self.inode(parent).node else {
                break;
            };
            let of_parent = names
                .entry(parent)
                .or_insert_with(|| entries.iter().map(|(n, &i)| (i, n.clone())).collect());
            match of_parent.get(&d) {
                Some(name) => parts.push(name.clone()),
                None => break,
            }
            at = leave(Loc {
                mnt: at.mnt,
                ino: parent,
            });
        }
        if parts.is_empty() {
            return (b"/".to_vec(), reached);
        }
        let mut out = Vec::new();
        for p in parts.iter().rev() {
            out.push(b'/');
            out.extend_from_slice(p);
        }
        (out, reached)
    }
}

impl Vfs {
    /// The path of directory `dir` from its superblock's root (`/` for the root): a bind
    /// mount's root as mountinfo shows it.
    pub(crate) fn path_in_sb(&self, mut dir: Ino, names: &mut Names) -> Vec<u8> {
        let mut parts = Vec::new();
        loop {
            let parent = self.inode(dir).parent;
            if parent == dir {
                break;
            }
            let Node::Dir(entries) = &self.inode(parent).node else {
                break;
            };
            let of_parent = names
                .entry(parent)
                .or_insert_with(|| entries.iter().map(|(n, &i)| (i, n.clone())).collect());
            match of_parent.get(&dir) {
                Some(name) => parts.push(name.clone()),
                None => break,
            }
            dir = parent;
        }
        if parts.is_empty() {
            return b"/".to_vec();
        }
        let mut out = Vec::new();
        for p in parts.iter().rev() {
            out.push(b'/');
            out.extend_from_slice(p);
        }
        out
    }
}

/// The names of directories' entries by inode, per directory, for [`Vfs::path_with`].
pub(crate) type Names = BTreeMap<Ino, BTreeMap<Ino, Vec<u8>>>;

#[cfg(test)]
mod tests {
    use super::tar::tests::{MemBlob, build_tar};
    use super::*;

    #[test]
    fn changes_are_recorded_only_while_watched_and_in_linux_order() {
        let mut v = image();
        let t = Timespec::default();
        let tmp = v.ino_at(b"/tmp", true).expect("tmp");
        v.create(tmp, b"quiet", 0o644, t).expect("create");
        assert!(
            v.take_events().is_empty(),
            "nothing recorded before a watch"
        );
        v.watch_events();
        let f = v.create(tmp, b"a", 0o644, t).expect("create");
        v.write(f, 0, b"x", t).expect("write");
        v.rename(tmp, b"a", tmp, b"b", t).expect("rename");
        v.remove(tmp, b"b", false, t).expect("unlink");
        let masks: Vec<u32> = v
            .take_events()
            .iter()
            .map(|e| match e {
                FsEvent::Child { mask, .. } | FsEvent::Inode { mask, .. } => *mask,
            })
            .collect();
        use fsmask::*;
        assert_eq!(
            masks,
            [
                IN_CREATE,
                IN_MODIFY,
                IN_MOVED_FROM,
                IN_MOVED_TO,
                IN_MOVE_SELF,
                IN_ATTRIB,
                IN_DELETE,
                IN_DELETE_SELF
            ]
        );
    }

    fn image() -> Vfs {
        let tar = build_tar(&[
            ("./", b'5', 0o755, b""),
            ("./bin/", b'5', 0o755, b""),
            ("./bin/busybox", b'0', 0o755, b"ELF..."),
            ("./bin/sh", b'2', 0o777, b"busybox"),
            ("./bin/ls", b'1', 0o755, b"./bin/busybox"),
            ("./etc/hostname", b'0', 0o644, b"box\n"),
            ("./lib", b'2', 0o777, b"/usr/lib"),
            ("./usr/lib/libc.so", b'0', 0o755, b"libc"),
        ]);
        let mut vfs = Vfs::new();
        assert_eq!(vfs.mount_image(Box::new(MemBlob(tar))).unwrap(), 8);
        vfs
    }

    #[test]
    fn a_hard_link_listed_before_its_target_is_made() {
        // Path order puts `bin/a` before `bin/zz`, the file it links to; `bin/b` links to a
        // file that never comes; `bin/c` links to `bin/zz` but a later member takes its name.
        let tar = build_tar(&[
            ("bin/", b'5', 0o755, b""),
            ("bin/a", b'1', 0o755, b"bin/zz"),
            ("bin/b", b'1', 0o755, b"bin/nowhere"),
            ("bin/c", b'1', 0o755, b"bin/zz"),
            ("bin/c", b'2', 0o777, b"zz"),
            ("bin/zz", b'0', 0o755, b"the file"),
        ]);
        let mut vfs = Vfs::new();
        assert_eq!(vfs.mount_image(Box::new(MemBlob(tar))).unwrap(), 6);
        let zz = vfs.ino_at(b"/bin/zz", true).unwrap();
        assert_eq!(vfs.ino_at(b"/bin/a", false), Ok(zz));
        assert_eq!(vfs.inode(zz).nlink, 2);
        assert_eq!(vfs.ino_at(b"/bin/b", false), Err(Errno::ENOENT));
        // The later symlink keeps its name.
        let c = vfs.ino_at(b"/bin/c", false).unwrap();
        assert!(matches!(vfs.inode(c).node, Node::Symlink(_)));
    }

    #[test]
    fn resolves_paths_and_symlinks() {
        let vfs = image();
        let bb = vfs.ino_at(b"/bin/busybox", true).unwrap();
        assert_eq!(vfs.ino_at(b"/bin/sh", true), Ok(bb));
        assert_eq!(vfs.ino_at(b"bin/ls", true), Ok(bb));
        assert_eq!(vfs.inode(bb).nlink, 2);
        assert_ne!(vfs.ino_at(b"/bin/sh", false), Ok(bb));
        assert!(vfs.ino_at(b"/lib/libc.so", true).is_ok());
        assert_eq!(vfs.ino_at(b"/etc/hostname/", true), Err(Errno::ENOTDIR));
        assert_eq!(vfs.ino_at(b"/nope", true), Err(Errno::ENOENT));
        let etc = vfs.ino_at(b"/etc", true).unwrap();
        let etc = Loc::root_fs(etc);
        assert_eq!(
            vfs.resolve(etc, b"../bin/./busybox", true),
            Ok(Loc::root_fs(bb))
        );
        assert_eq!(vfs.ino_at(b"/..", true), Ok(ROOT));
        assert_eq!(vfs.path_of(etc), b"/etc");
        assert_eq!(
            vfs.resolve_parent(ROOT_LOC, b"/tmp/x"),
            Ok((
                Loc::root_fs(vfs.ino_at(b"/tmp", true).unwrap()),
                b"x".to_vec()
            ))
        );
        assert_eq!(
            vfs.resolve_parent(ROOT_LOC, b"x"),
            Ok((ROOT_LOC, b"x".to_vec()))
        );
    }

    #[test]
    fn a_walk_crosses_mounts_both_ways() {
        let mut vfs = image();
        let now = Timespec::default();
        let (sb, other) = vfs.new_superblock(
            mounts::FsKind::Tmpfs,
            None,
            false,
            mounts::SbOpts::None,
            (0o755, 0, 0),
            now,
        );
        let inner = vfs.mkdir(other, b"inner", 0o755, now).unwrap();
        assert_eq!(vfs.inode(inner).sb, sb);
        let tmp = vfs.ino_at(b"/tmp", true).unwrap();
        let m = vfs.mounts.attach(Loc::root_fs(tmp), sb, other, 0);
        let on = |ino| Loc { mnt: m, ino };
        assert_eq!(vfs.resolve(ROOT_LOC, b"/tmp", true), Ok(on(other)));
        assert_eq!(vfs.resolve(ROOT_LOC, b"/tmp/inner", true), Ok(on(inner)));
        assert_eq!(vfs.resolve(on(inner), b"../..", true), Ok(ROOT_LOC));
        assert_eq!(vfs.resolve(on(other), b"../tmp", true), Ok(on(other)));
        assert_eq!(vfs.path_of(on(inner)), b"/tmp/inner");
        assert_eq!(vfs.path_of(on(other)), b"/tmp");
        assert_eq!(vfs.realpath(on(other), b"inner").unwrap(), b"/tmp/inner");
        assert_eq!(
            vfs.resolve_parent(ROOT_LOC, b"/tmp/inner/x"),
            Ok((on(inner), b"x".to_vec()))
        );
    }

    #[test]
    fn a_superblock_freed_leaves_nothing_behind() {
        let mut vfs = Vfs::new();
        let t = Timespec::default();
        let tmp = vfs.ino_at(b"/tmp", true).unwrap();
        let opts = |size| mounts::SbOpts::Tmpfs {
            size,
            nr_inodes: 100,
            mode: 0o1777,
            uid: 0,
            gid: 0,
        };
        let held = |vfs: &Vfs| {
            (
                vfs.inodes.len(),
                vfs.written,
                vfs.sb_use.clone(),
                vfs.mounts.sbs.clone(),
                vfs.mounts.mounts.clone(),
            )
        };
        let before = held(&vfs);
        for _ in 0..1000 {
            let (sb, root) = vfs.new_superblock(
                mounts::FsKind::Tmpfs,
                None,
                false,
                opts(1 << 20),
                (0o1777, 0, 0),
                t,
            );
            let mnt = vfs.mounts.attach(Loc::root_fs(tmp), sb, root, 0);
            let d = vfs.mkdir(root, b"d", 0o755, t).unwrap();
            let f = vfs.create(d, b"f", 0o644, t).unwrap();
            vfs.write(f, 0, &[1; 5000], t).unwrap();
            assert_eq!(vfs.sb_use(sb).bytes, 5000);
            assert_eq!(vfs.write(f, 1 << 20, &[1; 10], t), Err(Errno::ENOSPC));
            vfs.mounts.detach(mnt);
            assert_eq!(vfs.mounts.forget(mnt), Some(sb));
            vfs.free_superblock(sb);
        }
        assert_eq!(held(&vfs), before);
    }

    /// The path of a detached file system's root ends there, even where a crafted
    /// checkpoint gave that root an entry naming itself.
    #[test]
    fn a_detached_roots_path_ends() {
        let mut vfs = Vfs::new();
        let t = Timespec::default();
        let tmp = vfs.ino_at(b"/tmp", true).unwrap();
        let opts = mounts::SbOpts::Tmpfs {
            size: 0,
            nr_inodes: 0,
            mode: 0o1777,
            uid: 0,
            gid: 0,
        };
        let (sb, root) =
            vfs.new_superblock(mounts::FsKind::Tmpfs, None, false, opts, (0o1777, 0, 0), t);
        let mnt = vfs.mounts.attach(Loc::root_fs(tmp), sb, root, 0);
        vfs.mounts.detach(mnt);
        if let Node::Dir(e) = &mut vfs.inode_mut(root).node {
            e.insert(b"me".to_vec(), root);
        }
        assert_eq!(vfs.path_of(Loc { mnt, ino: root }), b"/");
    }

    #[test]
    fn symlink_loops_are_detected() {
        let mut vfs = Vfs::new();
        vfs.symlink(ROOT, b"a", b"b", Timespec::default()).unwrap();
        vfs.symlink(ROOT, b"b", b"a", Timespec::default()).unwrap();
        assert_eq!(vfs.ino_at(b"/a", true), Err(Errno::ELOOP));
    }

    #[test]
    fn copy_up_on_write_leaves_the_image_alone() {
        let mut vfs = image();
        let host = vfs.ino_at(b"/etc/hostname", true).unwrap();
        assert_eq!(vfs.read_all(host).unwrap(), b"box\n");
        vfs.write(host, 4, b"x", Timespec::default()).unwrap();
        assert_eq!(vfs.read_all(host).unwrap(), b"box\nx");
        vfs.truncate(host, 2, Timespec::default()).unwrap();
        assert_eq!(vfs.read_all(host).unwrap(), b"bo");
    }

    #[test]
    fn create_rename_remove() {
        let mut vfs = image();
        let now = Timespec::default();
        let tmp = vfs.ino_at(b"/tmp", true).unwrap();
        let f = vfs.create(tmp, b"x", 0o644, now).unwrap();
        vfs.write(f, 0, b"hi\n", now).unwrap();
        assert_eq!(vfs.create(tmp, b"x", 0o644, now), Err(Errno::EEXIST));
        let d = vfs.mkdir(tmp, b"d", 0o755, now).unwrap();
        vfs.rename(tmp, b"x", d, b"y", now).unwrap();
        assert_eq!(vfs.ino_at(b"/tmp/d/y", true), Ok(f));
        assert_eq!(vfs.remove(tmp, b"d", true, now), Err(Errno::ENOTEMPTY));
        assert_eq!(vfs.rename(tmp, b"d", d, b"inner", now), Err(Errno::EINVAL));
        vfs.remove(d, b"y", false, now).unwrap();
        vfs.remove(tmp, b"d", true, now).unwrap();
        let names: Vec<_> = vfs
            .readdir(tmp)
            .unwrap()
            .into_iter()
            .map(|e| e.name)
            .collect();
        assert_eq!(names, [b".".to_vec(), b"..".to_vec()]);
        let devnull = vfs.ino_at(b"/dev/null", true).unwrap();
        assert_eq!(vfs.stat(devnull).rdev, 0x103);
    }
}

/// Where [`Vfs::resolve`]'s walk ends.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Resolved {
    /// The path names this inode, reached through this mount.
    Loc(Loc),
    /// A symlink led out of the VFS, into `/proc`: continue with this absolute path.
    Escape(Vec<u8>),
}

/// inotify event bits (`<linux/inotify.h>`), as the VFS and the kernel report them.
pub mod fsmask {
    pub const IN_ACCESS: u32 = 0x1;
    pub const IN_MODIFY: u32 = 0x2;
    pub const IN_ATTRIB: u32 = 0x4;
    pub const IN_CLOSE_WRITE: u32 = 0x8;
    pub const IN_CLOSE_NOWRITE: u32 = 0x10;
    pub const IN_OPEN: u32 = 0x20;
    pub const IN_MOVED_FROM: u32 = 0x40;
    pub const IN_MOVED_TO: u32 = 0x80;
    pub const IN_CREATE: u32 = 0x100;
    pub const IN_DELETE: u32 = 0x200;
    pub const IN_DELETE_SELF: u32 = 0x400;
    pub const IN_MOVE_SELF: u32 = 0x800;
    pub const IN_UNMOUNT: u32 = 0x2000;
    pub const IN_Q_OVERFLOW: u32 = 0x4000;
    pub const IN_IGNORED: u32 = 0x8000;
    pub const IN_ONLYDIR: u32 = 0x0100_0000;
    pub const IN_DONT_FOLLOW: u32 = 0x0200_0000;
    pub const IN_EXCL_UNLINK: u32 = 0x0400_0000;
    pub const IN_MASK_CREATE: u32 = 0x1000_0000;
    pub const IN_MASK_ADD: u32 = 0x2000_0000;
    pub const IN_ISDIR: u32 = 0x4000_0000;
    pub const IN_ONESHOT: u32 = 0x8000_0000;
    /// Every event a watch can ask for.
    pub const IN_ALL_EVENTS: u32 = 0xfff;
}

/// A change in the VFS, as inotify sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FsEvent {
    /// Something happened to `name` (inode `ino`) in directory `dir`: watchers of `dir` get
    /// it with the name, watchers of `ino` without.
    Child {
        dir: Ino,
        name: Vec<u8>,
        ino: Ino,
        mask: u32,
        cookie: u32,
    },
    /// Something happened to `ino` itself (written, attributes, opened, closed, deleted).
    /// `parent` is the directory entry it was reached by when the event happened (its
    /// watchers hear about it by name); `None` for the self-only events.
    Inode {
        ino: Ino,
        mask: u32,
        isdir: bool,
        parent: Option<(Ino, Vec<u8>)>,
    },
}

impl Vfs {
    /// Starts (or keeps) recording change events for inotify.
    pub fn watch_events(&mut self) {
        self.events.get_or_insert_with(Vec::new);
    }

    /// Takes the recorded events (empty when nobody watches).
    pub fn take_events(&mut self) -> Vec<FsEvent> {
        self.events.as_mut().map(std::mem::take).unwrap_or_default()
    }

    /// `true` if events are recorded.
    pub fn has_events(&self) -> bool {
        self.events.as_ref().is_some_and(|e| !e.is_empty())
    }

    /// Records an event on `ino` itself.
    pub fn note(&mut self, ino: Ino, mask: u32) {
        if self.events.is_none() {
            return;
        }
        let selfish =
            mask & (fsmask::IN_DELETE_SELF | fsmask::IN_MOVE_SELF | fsmask::IN_UNMOUNT) != 0;
        let parent = if selfish {
            None
        } else {
            self.name_in_parent(ino)
        };
        let isdir = self.inodes.get(&ino).is_some_and(Inode::is_dir);
        if let Some(ev) = self.events.as_mut() {
            ev.push(FsEvent::Inode {
                ino,
                mask,
                isdir,
                parent,
            });
        }
    }

    fn note_child(&mut self, dir: Ino, name: &[u8], ino: Ino, mask: u32, cookie: u32) {
        if self.events.is_none() {
            return;
        }
        let isdir = if self.inodes.get(&ino).is_some_and(Inode::is_dir) {
            fsmask::IN_ISDIR
        } else {
            0
        };
        if let Some(ev) = self.events.as_mut() {
            ev.push(FsEvent::Child {
                dir,
                name: name.to_vec(),
                ino,
                mask: mask | isdir,
                cookie,
            });
        }
    }

    /// One name of `ino` in its parent directory, if it has one (for events reported to the
    /// parent's watchers when only the inode is known).
    pub fn name_in_parent(&self, ino: Ino) -> Option<(Ino, Vec<u8>)> {
        let parent = self.inodes.get(&ino)?.parent;
        if parent == ino {
            return None;
        }
        match &self.inodes.get(&parent)?.node {
            Node::Dir(entries) => entries
                .iter()
                .find(|(_, i)| **i == ino)
                .map(|(n, _)| (parent, n.clone())),
            _ => None,
        }
    }

    /// The path of `ino` from its superblock's root (`/` for the root): its names up through
    /// its directories, as a file system labelled by path (`genfscon`) sees it.
    #[cfg(all(feature = "selinux", any(feature = "binder", feature = "bpf")))]
    pub(crate) fn path_in_superblock(&self, ino: Ino) -> Vec<u8> {
        let mut names = Vec::new();
        let mut at = ino;
        while let Some((parent, name)) = self.name_in_parent(at) {
            names.push(name);
            at = parent;
        }
        let mut path = Vec::new();
        for name in names.iter().rev() {
            path.push(b'/');
            path.extend_from_slice(name);
        }
        if path.is_empty() {
            path.push(b'/');
        }
        path
    }
}

/// `openat2`'s `RESOLVE_*` rules, which the kernel's walk keeps.
#[derive(Clone, Copy, Debug, Default)]
pub struct Restrict {
    /// `RESOLVE_BENEATH`: the walk may not leave the start directory (`EXDEV`).
    pub beneath: bool,
    /// `RESOLVE_IN_ROOT`: the start directory is the root (absolute paths and `..` stay in).
    pub in_root: bool,
    /// `RESOLVE_NO_SYMLINKS`: following any symlink is `ELOOP`.
    pub no_symlinks: bool,
    /// `RESOLVE_NO_XDEV`: entering another mount (`/proc`) is `EXDEV`.
    pub no_xdev: bool,
}

impl Vfs {
    /// The inodes without extended attribute `name`, each with its superblock's kind.
    #[cfg(feature = "selinux")]
    pub(crate) fn without_xattr(&self, name: &[u8]) -> Vec<(Ino, mounts::FsKind)> {
        self.inodes
            .values()
            .filter(|i| !i.xattrs.contains_key(name))
            .filter_map(|i| Some((i.ino, self.mounts.superblock(i.sb)?.kind)))
            .collect()
    }

    /// Sets extended attribute `name` of `ino` as the kernel itself gives it: its change time
    /// stays and no watch hears of it.
    #[cfg(feature = "selinux")]
    pub(crate) fn put_xattr(&mut self, ino: Ino, name: &[u8], value: Vec<u8>) {
        self.inode_mut(ino).xattrs.insert(name.to_vec(), value);
    }

    /// The value of extended attribute `name` of `ino`.
    pub fn get_xattr(&self, ino: Ino, name: &[u8]) -> Option<&[u8]> {
        self.inode(ino).xattrs.get(name).map(Vec::as_slice)
    }

    /// Sets (`Some`) or removes (`None`) extended attribute `name` of `ino`.
    pub fn set_xattr(&mut self, ino: Ino, name: &[u8], value: Option<Vec<u8>>, now: Timespec) {
        let i = self.inode_mut(ino);
        match value {
            Some(v) => {
                i.xattrs.insert(name.to_vec(), v);
            }
            None => {
                i.xattrs.remove(name);
            }
        }
        i.ctime = now;
        self.note(ino, fsmask::IN_ATTRIB);
    }

    /// Zeroes `[offset, offset + len)` of regular file `ino`, within its size (a punched hole).
    pub fn zero_range(
        &mut self,
        ino: Ino,
        offset: u64,
        len: u64,
        now: Timespec,
    ) -> Result<(), Errno> {
        let end = offset.saturating_add(len).min(self.size(ino));
        let zeros = [0u8; 4096];
        let mut at = offset;
        while at < end {
            let n = (end - at).min(zeros.len() as u64) as usize;
            self.write(ino, at, &zeros[..n], now)?;
            at += n as u64;
        }
        Ok(())
    }
}
