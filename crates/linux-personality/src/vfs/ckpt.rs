//! Checkpoints of the filesystem: every inode as it is, files still in the
//! image as references into it (the restored machine mounts the same image first), files in
//! memory with their bytes.

use std::collections::BTreeMap;
use std::rc::Rc;

use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::structs::Timespec;

use super::{Device, FileData, FsEvent, Inode, Node, Vfs};

/// Saves a [`Timespec`] (a foreign type: no [`Ckpt`] impl).
pub(crate) fn save_time(t: &Timespec, w: &mut Writer) {
    t.sec.save(w);
    t.nsec.save(w);
}

/// Loads what [`save_time`] wrote.
pub(crate) fn load_time(r: &mut Reader<'_>) -> Result<Timespec, CkptError> {
    Ok(Timespec {
        sec: Ckpt::load(r)?,
        nsec: Ckpt::load(r)?,
    })
}

impl Ckpt for Device {
    fn save(&self, w: &mut Writer) {
        let (tag, n) = match self {
            Self::Null => (0u8, 0),
            Self::Zero => (1, 0),
            Self::Random => (2, 0),
            Self::Full => (3, 0),
            Self::Tty => (4, 0),
            Self::Console => (5, 0),
            Self::Ptmx => (6, 0),
            Self::Pts(n) => (7, *n),
            Self::HidRaw(n) => (8, *n),
            Self::Fb(n) => (9, *n),
            Self::Kmsg => (12, 0),
            #[cfg(feature = "binder")]
            Self::Binder(n) => (10, *n),
            #[cfg(feature = "binder")]
            Self::BinderControl(n) => (11, *n),
            #[cfg(feature = "drm")]
            Self::DrmCard => (15, 0),
            #[cfg(feature = "drm")]
            Self::DrmRender => (16, 0),
            #[cfg(feature = "drm")]
            Self::DmaHeap => (17, 0),
            Self::Loop(n) => (13, *n),
            Self::LoopControl => (14, 0),
            Self::Disk(p) => (19, *p),
            #[cfg(feature = "ashmem")]
            Self::Ashmem => (18, 0),
            #[cfg(feature = "evdev")]
            Self::Input(n) => (20, *n),
        };
        tag.save(w);
        n.save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        let tag = u8::load(r)?;
        let n = u32::load(r)?;
        Ok(match tag {
            0 => Self::Null,
            1 => Self::Zero,
            2 => Self::Random,
            3 => Self::Full,
            4 => Self::Tty,
            5 => Self::Console,
            6 => Self::Ptmx,
            7 => Self::Pts(n),
            8 => Self::HidRaw(n),
            9 => Self::Fb(n),
            12 => Self::Kmsg,
            #[cfg(feature = "binder")]
            10 => Self::Binder(n),
            #[cfg(feature = "binder")]
            11 => Self::BinderControl(n),
            #[cfg(feature = "drm")]
            15 => Self::DrmCard,
            #[cfg(feature = "drm")]
            16 => Self::DrmRender,
            #[cfg(feature = "drm")]
            17 => Self::DmaHeap,
            13 => Self::Loop(n),
            14 => Self::LoopControl,
            19 => Self::Disk(n),
            #[cfg(feature = "ashmem")]
            18 => Self::Ashmem,
            #[cfg(feature = "evdev")]
            20 => Self::Input(n),
            _ => return Err(CkptError::new("bad device")),
        })
    }
}

thread_local! {
    /// The page-cache objects a restore made before loading the filesystem, by id
    /// ([`crate::kernel::Kernel::restore`] reads them first; files and shared mappings name them).
    pub(crate) static RESTORED_PAGES: std::cell::RefCell<std::collections::BTreeMap<u64, crate::shm::MemRef>> =
        const { std::cell::RefCell::new(std::collections::BTreeMap::new()) };
    /// The disks a restore made for the files of mounted file systems, by loop device, from the
    /// list [`Vfs::save`] wrote first: each one's reader is given once the loop devices are back
    /// ([`crate::vfs::disk::Pending`]).
    pub(crate) static RESTORED_DISKS: std::cell::RefCell<
        BTreeMap<u32, (super::disk::Disk, Rc<super::disk::Pending>)>,
    > = const { std::cell::RefCell::new(BTreeMap::new()) };
}

/// The disk of a restore at `o.device`, made as a reader to come if this restore has none
/// there yet ([`RESTORED_DISKS`]): a page-cache object made from a disk's file is restored
/// before the filesystem that names the disk. Fails if the device has another disk.
pub(crate) fn pending_disk(o: super::disk::Origin) -> Result<super::disk::Disk, CkptError> {
    RESTORED_DISKS.with(|m| {
        let mut m = m.borrow_mut();
        let (disk, _) = m
            .entry(o.device)
            .or_insert_with(|| super::disk::Disk::pending(o));
        if disk.origin() == o {
            Ok(disk.clone())
        } else {
            Err(CkptError::new("one loop device's disk saved twice"))
        }
    })
}

/// A file's data. A page-cache object (`FileData::Pages`: a file mapped shared, a memfd) is
/// named by its id; the kernel's checkpoint saves the objects ahead of the filesystem.
fn save_data(d: &FileData, w: &mut Writer) -> Result<(), CkptError> {
    match d {
        FileData::Image { offset, len } => {
            0u8.save(w);
            offset.save(w);
            len.save(w);
        }
        FileData::Mem(v) => {
            1u8.save(w);
            w.bytes(v);
        }
        FileData::Pages { mem, len } => {
            2u8.save(w);
            (mem.id, *len).save(w);
        }
        // A file of a mounted file system: its loop device names its disk, whose reader a
        // restore makes again over the restored device.
        FileData::Disk { disk, file, len } => {
            3u8.save(w);
            disk.origin().device.save(w);
            file.save(w);
            len.save(w);
        }
    }
    Ok(())
}

fn load_data(r: &mut Reader<'_>) -> Result<FileData, CkptError> {
    Ok(match u8::load(r)? {
        0 => FileData::Image {
            offset: Ckpt::load(r)?,
            len: Ckpt::load(r)?,
        },
        1 => FileData::Mem(Rc::new(r.bytes()?.to_vec())),
        2 => {
            let (id, len): (u64, u64) = Ckpt::load(r)?;
            let mem = RESTORED_PAGES
                .with(|m| m.borrow().get(&id).cloned())
                .ok_or_else(|| CkptError::new("a file in a page-cache object not saved"))?;
            FileData::Pages { mem, len }
        }
        3 => {
            let device: u32 = Ckpt::load(r)?;
            let disk = RESTORED_DISKS
                .with(|m| m.borrow().get(&device).map(|(d, _)| d.clone()))
                .ok_or_else(|| CkptError::new("a file of a disk not saved"))?;
            FileData::Disk {
                disk,
                file: Ckpt::load(r)?,
                len: Ckpt::load(r)?,
            }
        }
        _ => return Err(CkptError::new("bad file data")),
    })
}

fn save_node(n: &Node, w: &mut Writer) -> Result<(), CkptError> {
    match n {
        Node::Dir(entries) => {
            0u8.save(w);
            entries.save(w);
        }
        Node::File(d) => {
            1u8.save(w);
            save_data(d, w)?;
        }
        Node::Symlink(t) => {
            2u8.save(w);
            t.save(w);
        }
        Node::Device(d) => {
            3u8.save(w);
            d.save(w);
        }
        Node::Special => 4u8.save(w),
        Node::Socket => 5u8.save(w),
        #[cfg(feature = "bpf")]
        Node::Bpf(obj) => {
            6u8.save(w);
            obj.save(w);
        }
    }
    Ok(())
}

fn load_node(r: &mut Reader<'_>) -> Result<Node, CkptError> {
    Ok(match u8::load(r)? {
        0 => Node::Dir(Ckpt::load(r)?),
        1 => Node::File(load_data(r)?),
        2 => Node::Symlink(Ckpt::load(r)?),
        3 => Node::Device(Ckpt::load(r)?),
        4 => Node::Special,
        5 => Node::Socket,
        #[cfg(feature = "bpf")]
        6 => Node::Bpf(Ckpt::load(r)?),
        _ => return Err(CkptError::new("bad inode")),
    })
}

fn save_inode(i: &Inode, w: &mut Writer) -> Result<(), CkptError> {
    i.ino.save(w);
    i.mode.save(w);
    i.uid.save(w);
    i.gid.save(w);
    i.nlink.save(w);
    i.rdev.save(w);
    save_time(&i.atime, w);
    save_time(&i.mtime, w);
    save_time(&i.ctime, w);
    i.parent.save(w);
    i.sb.save(w);
    i.opens.save(w);
    i.seals.save(w);
    i.xattrs.save(w);
    save_node(&i.node, w)
}

fn load_inode(r: &mut Reader<'_>) -> Result<Inode, CkptError> {
    Ok(Inode {
        ino: Ckpt::load(r)?,
        mode: Ckpt::load(r)?,
        uid: Ckpt::load(r)?,
        gid: Ckpt::load(r)?,
        nlink: Ckpt::load(r)?,
        rdev: Ckpt::load(r)?,
        atime: load_time(r)?,
        mtime: load_time(r)?,
        ctime: load_time(r)?,
        parent: Ckpt::load(r)?,
        sb: Ckpt::load(r)?,
        opens: Ckpt::load(r)?,
        seals: Ckpt::load(r)?,
        xattrs: Ckpt::load(r)?,
        node: load_node(r)?,
    })
}

impl Ckpt for FsEvent {
    fn save(&self, w: &mut Writer) {
        match self {
            Self::Child {
                dir,
                name,
                ino,
                mask,
                cookie,
            } => {
                0u8.save(w);
                dir.save(w);
                name.save(w);
                ino.save(w);
                mask.save(w);
                cookie.save(w);
            }
            Self::Inode {
                ino,
                mask,
                isdir,
                parent,
            } => {
                1u8.save(w);
                ino.save(w);
                mask.save(w);
                isdir.save(w);
                parent.save(w);
            }
        }
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(match u8::load(r)? {
            0 => Self::Child {
                dir: Ckpt::load(r)?,
                name: Ckpt::load(r)?,
                ino: Ckpt::load(r)?,
                mask: Ckpt::load(r)?,
                cookie: Ckpt::load(r)?,
            },
            1 => Self::Inode {
                ino: Ckpt::load(r)?,
                mask: Ckpt::load(r)?,
                isdir: Ckpt::load(r)?,
                parent: Ckpt::load(r)?,
            },
            _ => return Err(CkptError::new("bad filesystem event")),
        })
    }
}

/// Checks that every directory's chain of parents (`..`) is made of directories and ends at the
/// root of a file system (`roots`: the root, and each superblock's), as it does in a filesystem the VFS built (a removed directory still in use keeps its
/// removed ancestors). Walks such as `getcwd` follow these chains and would never end on a
/// cycle. Every parent is known to exist.
fn reach_the_root(
    inodes: &BTreeMap<super::Ino, Inode>,
    roots: impl Iterator<Item = super::Ino>,
) -> Result<(), CkptError> {
    let mut reach: std::collections::BTreeSet<_> = roots.collect();
    reach.insert(super::ROOT);
    for dir in inodes.values().filter(|i| i.is_dir()) {
        let mut chain = Vec::new();
        let mut d = dir;
        while !reach.contains(&d.ino) {
            // A chain longer than the inodes there are has a cycle.
            if chain.len() > inodes.len() {
                return Err(CkptError::new("a directory does not lead to the root"));
            }
            chain.push(d.ino);
            d = match inodes.get(&d.parent) {
                Some(p) if p.is_dir() => p,
                _ => return Err(CkptError::new("a directory's parent is not a directory")),
            };
        }
        reach.extend(chain);
    }
    Ok(())
}

/// Checks that the inodes and the mount table agree: every inode is of a superblock there is,
/// a directory's entries and every inode's parent are of its own superblock, each
/// superblock's root is a directory of it that is its own parent, and each mount's root is of
/// the superblock it shows and its mountpoint of its parent's, both directories.
fn check_superblocks(
    inodes: &BTreeMap<super::Ino, Inode>,
    mounts: &super::Mounts,
) -> Result<(), CkptError> {
    let bad = |what| Err(CkptError::new(what));
    let sb_of = |ino| inodes.get(&ino).map(|i: &Inode| i.sb);
    for i in inodes.values() {
        if !mounts.sbs.contains_key(&i.sb) || sb_of(i.parent) != Some(i.sb) {
            return bad("an inode is not of its parent's file system");
        }
        if let Node::Dir(entries) = &i.node
            && entries.values().any(|&e| sb_of(e) != Some(i.sb))
        {
            return bad("a directory names an inode of another file system");
        }
    }
    for (&id, sb) in &mounts.sbs {
        match inodes.get(&sb.root) {
            Some(r) if r.sb == id && r.is_dir() && r.parent == r.ino => {}
            _ => return bad("a file system's root is not its own"),
        }
    }
    let is_dir_of = |ino, sb| inodes.get(&ino).is_some_and(|i| i.sb == sb && i.is_dir());
    for (&id, m) in &mounts.mounts {
        if !is_dir_of(m.root, m.sb) {
            return bad("a mount's root is not of its file system");
        }
        if let super::mounts::Point::Ino(p) = m.point
            && m.parent != id
        {
            let parent_sb = mounts.mounts.get(&m.parent).map(|pm| pm.sb);
            if !parent_sb.is_some_and(|s| is_dir_of(p, s)) {
                return bad("a mountpoint is not of its parent mount's file system");
            }
        }
    }
    Ok(())
}

impl Ckpt for super::disk::Origin {
    fn save(&self, w: &mut Writer) {
        use super::disk::Format;
        let format = match self.format {
            Format::Erofs => 0u8,
            Format::Ext4 => 1,
        };
        (self.device, self.depth, format).save(w);
    }

    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        use super::disk::Format;
        let (device, depth, format): (u32, u32, u8) = Ckpt::load(r)?;
        let format = match format {
            0 => Format::Erofs,
            1 => Format::Ext4,
            _ => return Err(CkptError::new("a disk of an unknown format")),
        };
        if depth == 0 || depth > super::disk::MAX_DEPTH {
            return Err(CkptError::new("a disk nested too deep"));
        }
        Ok(Self {
            device,
            depth,
            format,
        })
    }
}

impl Vfs {
    /// The disks its files are read from (file systems mounted from loop devices, and gone
    /// ones whose files are still held) and those page-cache objects were made from, by loop
    /// device. Fails if one device has had two (a checkpoint names a disk by its device).
    pub(crate) fn disks(&self) -> Result<BTreeMap<u32, super::disk::Disk>, CkptError> {
        let mut seen: BTreeMap<u32, super::disk::Disk> = BTreeMap::new();
        let files = self.inodes.values().filter_map(|i| match &i.node {
            Node::File(FileData::Disk { disk, .. }) => Some(disk),
            _ => None,
        });
        let origins = self.origins.values().filter_map(|o| match o {
            super::PageOrigin::Disk { disk, .. } => Some(disk),
            super::PageOrigin::Image { .. } => None,
        });
        for disk in files.chain(origins) {
            let d = seen
                .entry(disk.origin().device)
                .or_insert_with(|| disk.clone());
            if d != disk {
                return Err(CkptError::new(
                    "files of two file systems mounted from one loop device",
                ));
            }
        }
        Ok(seen)
    }

    /// Saves every inode and the counters, after the disks files are read from (a restore
    /// makes each one's reader again once its loop device is back). Fails on what is not
    /// checkpointed yet.
    pub fn save(&self, w: &mut Writer) -> Result<(), CkptError> {
        self.blob.is_some().save(w);
        let disks: Vec<super::disk::Origin> = self
            .disks()?
            .values()
            .map(super::disk::Disk::origin)
            .collect();
        disks.save(w);
        (self.inodes.len() as u64).save(w);
        for i in self.inodes.values() {
            save_inode(i, w)?;
        }
        self.next_ino.save(w);
        self.events.save(w);
        self.next_cookie.save(w);
        self.mount_max.save(w);
        self.mounts.save(w);
        Ok(())
    }

    /// Replaces this filesystem's inodes and counters with saved ones. If the checkpoint was
    /// taken with an image, this filesystem must have mounted the same image (its files'
    /// bytes are read from it).
    pub fn load_saved(&mut self, r: &mut Reader<'_>) -> Result<(), CkptError> {
        let had_image = bool::load(r)?;
        if had_image && self.blob.is_none() {
            return Err(CkptError::new("the checkpoint needs its image mounted"));
        }
        // The disks, each a reader to come; the files below name them by device. The page-cache
        // objects restored before made those they came from already ([`pending_disk`]).
        let disks: Vec<super::disk::Origin> = Ckpt::load(r)?;
        let mut seen = std::collections::BTreeSet::new();
        for o in disks {
            if !seen.insert(o.device) {
                return Err(CkptError::new("one loop device's disk saved twice"));
            }
            pending_disk(o)?;
        }
        if RESTORED_DISKS.with(|m| m.borrow().keys().any(|d| !seen.contains(d))) {
            return Err(CkptError::new(
                "a page cache made from a disk the filesystem does not name",
            ));
        }
        let n = u64::load(r)?;
        let mut inodes = BTreeMap::new();
        for _ in 0..n {
            let i = load_inode(r)?;
            if inodes.insert(i.ino, i).is_some() {
                return Err(CkptError::new("duplicate inode"));
            }
        }
        let next_ino = Ckpt::load(r)?;
        let events = Ckpt::load(r)?;
        let next_cookie = Ckpt::load(r)?;
        // `/proc/sys/fs/mount-max`, as a write could set it.
        let mount_max: u64 = Ckpt::load(r)?;
        if !(1..=i32::MAX as u64).contains(&mount_max) {
            return Err(CkptError::new("a bad mount-max"));
        }
        let mounts = super::Mounts::load(r, mount_max, |ino| inodes.contains_key(&ino))?;
        // Every name and parent must point at an inode.
        let known = |ino| inodes.contains_key(&ino);
        for i in inodes.values() {
            let dangling = match &i.node {
                Node::Dir(entries) => entries.values().any(|&e| !known(e)),
                _ => false,
            };
            if dangling || !known(i.parent) {
                return Err(CkptError::new("a directory entry names a missing inode"));
            }
        }
        if !inodes.get(&super::ROOT).is_some_and(Inode::is_dir) {
            return Err(CkptError::new("no root directory"));
        }
        reach_the_root(&inodes, mounts.sbs.values().map(|sb| sb.root))?;
        check_superblocks(&inodes, &mounts)?;
        self.inodes = inodes;
        self.written = self.recount_written();
        self.next_ino = next_ino;
        self.events = events;
        self.next_cookie = next_cookie;
        self.mounts = mounts;
        self.mount_max = mount_max;
        self.sb_use = self.recount_sb_use();
        self.find_dead_dirs();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::tar::tests::{MemBlob, build_tar};

    fn now() -> Timespec {
        Timespec { sec: 5, nsec: 6 }
    }

    fn image() -> Vec<u8> {
        build_tar(&[
            ("bin/", b'5', 0o755, b""),
            ("bin/hello", b'0', 0o755, b"hello from the image"),
        ])
    }

    fn saved(v: &Vfs) -> Vec<u8> {
        let mut w = Writer::new();
        v.save(&mut w).unwrap();
        w.into_bytes()
    }

    #[test]
    fn a_filesystem_round_trips_over_its_image() {
        let mut v = Vfs::new();
        v.mount_image(Box::new(MemBlob(image()))).unwrap();
        let bin = v.ino_at(b"/bin", true).unwrap();
        let f = v.create(bin, b"new", 0o644, now()).unwrap();
        v.write(f, 3, b"abc", now()).unwrap();
        v.mkdir(super::super::ROOT, b"work", 0o700, now()).unwrap();
        v.symlink(super::super::ROOT, b"link", b"/bin/hello", now())
            .unwrap();
        v.set_xattr(f, b"user.x", Some(b"y".to_vec()), now());
        v.watch_events();
        let hello = v.ino_at(b"/bin/hello", true).unwrap();
        v.note(hello, 2);
        v.mount_max = 7;
        let bytes = saved(&v);

        let mut d = Vfs::new();
        d.mount_image(Box::new(MemBlob(image()))).unwrap();
        d.load_saved(&mut Reader::new(&bytes)).unwrap();
        assert_eq!(saved(&d), bytes);
        assert_eq!(d.mount_max, 7);
        assert_eq!(d.read_all(f).unwrap(), b"\0\0\0abc");
        assert_eq!(d.read_all(hello).unwrap(), b"hello from the image");
        assert_eq!(
            d.realpath(super::super::ROOT_LOC, b"/link").unwrap(),
            b"/bin/hello"
        );
        assert_eq!(d.take_events(), v.take_events());
        // A new file gets the next inode number, as it would have.
        let a = v.create(super::super::ROOT, b"a", 0o644, now()).unwrap();
        let b = d.create(super::super::ROOT, b"a", 0o644, now()).unwrap();
        assert_eq!(a, b);
    }

    #[test]
    fn a_removed_directory_in_use_survives_a_restore() {
        let root = super::super::ROOT;
        let mut v = Vfs::new();
        v.mount_image(Box::new(MemBlob(image()))).unwrap();
        let d = v.mkdir(root, b"gone", 0o755, now()).unwrap();
        v.retain(d);
        v.remove(root, b"gone", true, now()).unwrap();
        v.reap_dead_dirs(|_| false);
        assert!(v.is_dead_dir(d), "an open description keeps it");
        let bytes = saved(&v);

        let mut r = Vfs::new();
        r.mount_image(Box::new(MemBlob(image()))).unwrap();
        r.load_saved(&mut Reader::new(&bytes)).unwrap();
        assert!(r.is_dead_dir(d));
        assert_eq!(r.stat(d).nlink, 0);
        assert_eq!(
            r.create(d, b"f", 0o644, now()),
            Err(wasmshim_linux_abi::Errno::ENOENT)
        );
        r.release(d);
        r.reap_dead_dirs(|_| false);
        assert!(!r.exists(d), "freed once nothing refers to it");
    }

    #[test]
    fn restoring_needs_the_image_and_whole_bytes() {
        let mut v = Vfs::new();
        v.mount_image(Box::new(MemBlob(image()))).unwrap();
        let bytes = saved(&v);
        assert!(Vfs::new().load_saved(&mut Reader::new(&bytes)).is_err());
        for n in 0..bytes.len() {
            let mut d = Vfs::new();
            d.mount_image(Box::new(MemBlob(image()))).unwrap();
            assert!(d.load_saved(&mut Reader::new(&bytes[..n])).is_err());
        }
    }

    #[test]
    fn directories_that_never_reach_the_root_are_refused() {
        let root = super::super::ROOT;
        let mut v = Vfs::new();
        let a = v.mkdir(root, b"a", 0o755, now()).unwrap();
        let b = v.mkdir(a, b"b", 0o755, now()).unwrap();
        let f = v.create(b, b"f", 0o644, now()).unwrap();
        // A legitimate tree loads.
        let good = saved(&v);
        assert!(Vfs::new().load_saved(&mut Reader::new(&good)).is_ok());
        // `b` lists `a`, and `a`'s parent is `b`: `..` goes round for ever, and so would
        // `getcwd` in either. Every name still points at an inode.
        let Node::Dir(entries) = &mut v.inode_mut(b).node else {
            unreachable!()
        };
        entries.insert(b"a".to_vec(), a);
        v.inode_mut(a).parent = b;
        let cycle = saved(&v);
        assert!(Vfs::new().load_saved(&mut Reader::new(&cycle)).is_err());
        // A directory whose parent is a file.
        v.inode_mut(a).parent = f;
        let bad = saved(&v);
        assert!(Vfs::new().load_saved(&mut Reader::new(&bad)).is_err());
    }

    /// Inodes and the mount table must agree on which file system each inode is of.
    #[test]
    fn inodes_of_another_file_system_are_refused() {
        use super::super::mounts::{FsKind, SbOpts};
        use super::super::{Loc, ROOT};
        let fresh = || {
            let mut v = Vfs::new();
            let (sb, top) = v.new_superblock(
                FsKind::Tmpfs,
                None,
                false,
                SbOpts::None,
                (0o755, 0, 0),
                now(),
            );
            let d = v.mkdir(top, b"d", 0o755, now()).unwrap();
            let tmp = v.ino_at(b"/tmp", true).unwrap();
            let m = v.mounts.attach(Loc::root_fs(tmp), sb, top, 0);
            (v, sb, top, d, m)
        };
        let load = |v: &Vfs| Vfs::new().load_saved(&mut Reader::new(&saved(v)));
        let (v, sb, top, d, m) = fresh();
        assert!(load(&v).is_ok());
        assert!(v.loc_ok(Loc { mnt: m, ino: d }, true));
        assert!(!v.loc_ok(Loc { mnt: m, ino: ROOT }, true));
        assert!(!v.loc_ok(Loc::root_fs(d), false));
        assert!(!v.loc_ok(Loc { mnt: 99, ino: d }, false));
        // An inode of a file system there is not.
        let (mut v, ..) = fresh();
        v.inode_mut(d).sb = 42;
        assert!(load(&v).is_err());
        // A directory of the root file system that names an inode of the other.
        let (mut v, ..) = fresh();
        v.link_into(ROOT, b"stray", d);
        assert!(load(&v).is_err());
        // A file system whose root is a directory of another.
        let (mut v, ..) = fresh();
        v.inode_mut(top).sb = super::super::mounts::ROOT_SB;
        assert!(load(&v).is_err());
        // A mount of the root file system whose root is the other's.
        let (mut v, _, top, ..) = fresh();
        let tmp = v.ino_at(b"/dev", true).unwrap();
        v.mounts
            .attach(Loc::root_fs(tmp), super::super::mounts::ROOT_SB, top, 0);
        assert!(load(&v).is_err());
        let _ = sb;
    }
}
