//! Path walks across the mount table: one walk through the VFS's inodes and the generated file
//! systems (`proc`, `sysfs`), wherever either is mounted.
//!
//! A walk stands at a [`Place`]: a directory of the VFS as a mount shows it ([`Loc`]), or a
//! directory of a generated file system, named by the mount it was reached through and its
//! generator's key ([`GenLoc`]). The key (`/proc/<pid>/fd`) is only what the generator names
//! its files by; which mount the walk is in is the mount's own, so a proc mounted on
//! `/mnt/p` is walked as itself whatever covers `/proc`. A mount on a generated directory
//! (`/proc/sys/fs/binfmt_misc`) is entered as any other, and `..` from its root goes back into
//! the generator.
//!
//! The walk keeps one count of symlinks (40, path_resolution(7)), the generator's links
//! (`self`, `thread-self`) and magic links (`fd/<n>`, `cwd`, `root`, `exe`) among them, and one
//! set of `openat2(2)`'s rules for the whole path.

use std::collections::VecDeque;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::at;

use crate::fd::FileKind;
use crate::kernel::{Kernel, Tid};
use crate::vfs::mounts::MntId;
use crate::vfs::mounts::flags::NOSYMFOLLOW;
use crate::vfs::{Loc, Node, PATH_MAX, ROOT_LOC, Restrict};

/// Most symlinks one walk follows (path_resolution(7)).
const MAX_LINKS: u32 = 40;
/// The longest name of one component.
const NAME_MAX: usize = 255;

/// A directory (or file) of a generated file system: the mount it was reached through and the
/// generator's key, absolute and normalised (`/proc/12/fd`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GenLoc {
    pub mnt: MntId,
    pub key: Vec<u8>,
}

/// Where a walk stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    /// An inode of the VFS, through a mount.
    Vfs(Loc),
    /// A node of a generated file system.
    Gen(GenLoc),
}

impl Place {
    /// The mount the walk is in.
    pub fn mnt(&self) -> MntId {
        match self {
            Self::Vfs(l) => l.mnt,
            Self::Gen(g) => g.mnt,
        }
    }
}

/// The rules a walk keeps from its start to its end.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Rules {
    /// `openat2(2)`'s `RESOLVE_BENEATH`, `RESOLVE_IN_ROOT`, `RESOLVE_NO_SYMLINKS` and
    /// `RESOLVE_NO_XDEV`.
    pub restrict: Restrict,
    /// `RESOLVE_NO_MAGICLINKS`: following a magic link is `ELOOP`.
    pub no_magiclinks: bool,
    /// Search permission checked on each directory of the VFS a name is looked up in, as the
    /// caller by these ids (`EACCES` where it has none); unchecked without (path_resolution(7)).
    /// A generated file system's directories are not checked.
    pub search: Option<crate::dac::As>,
}

/// What a magic link followed in the middle of a path leads to.
pub(crate) enum MagicLink {
    /// A directory of the VFS (an open directory, a working directory).
    Dir(Loc),
    /// The root.
    Root,
    /// An open directory of a generated file system.
    Gen(GenLoc),
    /// A namespace (`/proc/<pid>/ns/mnt`): no directory.
    Ns(crate::vfs::mounts::NsId),
}

fn components(path: &[u8]) -> impl DoubleEndedIterator<Item = &[u8]> {
    path.split(|&b| b == b'/').filter(|c| !c.is_empty())
}

/// The key of `name` in generated directory `key`.
pub(crate) fn child_key(key: &[u8], name: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(key.len() + 1 + name.len());
    k.extend_from_slice(key);
    k.push(b'/');
    k.extend_from_slice(name);
    k
}

/// The key of the directory `key` is in (`key` not a generator's top).
pub(crate) fn parent_key(key: &[u8]) -> Vec<u8> {
    match key.iter().rposition(|&b| b == b'/') {
        Some(0) | None => b"/".to_vec(),
        Some(i) => key[..i].to_vec(),
    }
}

impl Kernel {
    /// The place a walk stands at in `at`: the root of a generated mount is its generator's
    /// top (`/proc`).
    pub(crate) fn place(&self, at: Loc) -> Place {
        match self.vfs.mounts.generated(at.mnt) {
            Some(prefix) => Place::Gen(GenLoc {
                mnt: at.mnt,
                key: prefix.to_vec(),
            }),
            None => Place::Vfs(at),
        }
    }

    /// `g` as a walk enters it: the mount on top of it if it is a mountpoint.
    fn enter_gen(&self, g: GenLoc) -> Place {
        match self.vfs.mounts.enter_key(g.mnt, &g.key) {
            Some(at) => self.place(at),
            None => Place::Gen(g),
        }
    }

    /// The VFS place of `p` if it has one: a directory of the VFS, or a generated mount's root.
    pub(crate) fn loc_of(&self, p: &Place) -> Option<Loc> {
        match p {
            Place::Vfs(l) => Some(*l),
            Place::Gen(g) => {
                let m = self.vfs.mounts.get(g.mnt)?;
                (self.vfs.mounts.generated(g.mnt) == Some(&g.key[..])).then_some(Loc {
                    mnt: g.mnt,
                    ino: m.root,
                })
            }
        }
    }

    /// The path of `g` from the root, through the mount it is in (`/mnt/p/self` for a proc
    /// mounted on `/mnt/p`).
    pub(crate) fn gen_path(&self, g: &GenLoc) -> Vec<u8> {
        let top = self.vfs.mounts.generated(g.mnt).unwrap_or(b"");
        let mut out = match self.vfs.mounts.get(g.mnt) {
            Some(m) => self.vfs.path_of(Loc {
                mnt: g.mnt,
                ino: m.root,
            }),
            None => b"/".to_vec(),
        };
        let rest = g.key.strip_prefix(top).unwrap_or(&g.key);
        if out == b"/" && !rest.is_empty() {
            out.clear();
        }
        out.extend_from_slice(rest);
        out
    }

    /// Where `..` of `p` leads: the parent directory, out of a mount's root through its
    /// mountpoint (back into a generator for a mount on a generated directory).
    fn up(&self, p: Place) -> Result<Place, Errno> {
        let mut p = p;
        // Out of each generated mount and mount in turn, until a directory of the VFS whose
        // parent is in the same mount: a loop, so that no chain of mounts deepens the stack.
        'out: loop {
            let mut at = match p {
                Place::Gen(g) => {
                    if self.vfs.mounts.generated(g.mnt) != Some(&g.key[..]) {
                        return Ok(self.enter_gen(GenLoc {
                            mnt: g.mnt,
                            key: parent_key(&g.key),
                        }));
                    }
                    let root = self.vfs.mounts.get(g.mnt).ok_or(Errno::ENOENT)?.root;
                    Loc {
                        mnt: g.mnt,
                        ino: root,
                    }
                }
                Place::Vfs(l) => l,
            };
            // Out through every mount whose root this is.
            loop {
                let left = self.vfs.mounts.leave(at);
                if let Some((parent, key)) = self.vfs.mounts.key_point(left) {
                    p = Place::Gen(GenLoc {
                        mnt: parent,
                        key: key.to_vec(),
                    });
                    continue 'out;
                }
                if left == at {
                    break;
                }
                at = left;
            }
            let parent = self.vfs.lookup(at.ino, b"..")?;
            return Ok(self.place(self.vfs.mounts.enter(Loc {
                mnt: at.mnt,
                ino: parent,
            })));
        }
    }

    /// Where a `*at` call starts: the root for an absolute path (the descriptor not even
    /// checked, openat(2)), else the working directory or the directory `dirfd` holds.
    pub(crate) fn start_place(&self, tid: Tid, dirfd: u64, path: &[u8]) -> Result<Place, Errno> {
        if path.starts_with(b"/") {
            return Ok(self.place(self.root_of(tid)));
        }
        if dirfd as i32 == at::AT_FDCWD {
            return Ok(self.place(self.procs[&self.pid_of(tid)].cwd));
        }
        let file = self.file(tid, dirfd)?;
        let f = file.borrow();
        match &f.kind {
            FileKind::Inode { mnt, ino, .. }
                if self.vfs.exists(*ino) && self.vfs.inode(*ino).is_dir() =>
            {
                Ok(self.place(Loc {
                    mnt: *mnt,
                    ino: *ino,
                }))
            }
            FileKind::ProcDir { mnt, path } => Ok(Place::Gen(GenLoc {
                mnt: *mnt,
                key: path.clone(),
            })),
            _ => Err(Errno::ENOTDIR),
        }
    }

    /// Resolves `(dirfd, path)` to the place it names. Symlinks in the middle are followed,
    /// the last one only if `follow`; a magic link as the last component is never followed
    /// here (its caller decides, as for `/proc/self/fd/<n>`).
    pub(crate) fn find(
        &self,
        tid: Tid,
        dirfd: u64,
        path: &[u8],
        follow: bool,
        rules: Rules,
    ) -> Result<Place, Errno> {
        let start = self.start_place(tid, dirfd, path)?;
        match self.walk(tid, start, path, follow, rules, false)? {
            (place, None) => Ok(place),
            (_, Some(_)) => Err(Errno::ENOENT),
        }
    }

    /// Resolves all of `(dirfd, path)` but the last component: the directory it is in and its
    /// name (which may not exist). `ENOENT` for `/` and an empty path.
    pub(crate) fn find_parent(
        &self,
        tid: Tid,
        dirfd: u64,
        path: &[u8],
        rules: Rules,
    ) -> Result<(Place, Vec<u8>), Errno> {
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
        let search = rules.search;
        let start = self.start_place(tid, dirfd, path)?;
        // Walked as a directory: a magic link last in it is followed, as one in the middle is.
        let mut dir_path = dir_path.to_vec();
        dir_path.push(b'/');
        let dir = match self.walk(tid, start, &dir_path, true, rules, false)? {
            (place, None) => place,
            (_, Some(_)) => return Err(Errno::ENOENT),
        };
        if let Place::Vfs(l) = &dir
            && !self.vfs.inode(l.ino).is_dir()
        {
            return Err(Errno::ENOTDIR);
        }
        // The directory is searched for the name before its length counts, as a reference machine
        // (Linux 6.12) answered: `EACCES` first.
        if name.len() > NAME_MAX {
            if let (Place::Vfs(l), Some(ids)) = (&dir, search)
                && !self.dac_permits(&self.dac_subject(tid, ids), l.ino, crate::dac::MAY_EXEC)
            {
                return Err(Errno::EACCES);
            }
            return Err(Errno::ENAMETOOLONG);
        }
        Ok((dir, name.to_vec()))
    }

    /// Resolves `path` from `start` for `openat2(2)` under its rules: the place it names, or
    /// (`Some(name)`) the directory a last component that does not exist would be made in.
    pub(crate) fn find_restricted(
        &self,
        tid: Tid,
        start: Place,
        path: &[u8],
        follow: bool,
        rules: Rules,
    ) -> Result<(Place, Option<Vec<u8>>), Errno> {
        self.walk(tid, start, path, follow, rules, true)
    }

    /// The walk. With `may_miss`, a last component that does not exist ends it at its
    /// directory with the name; without, that is `ENOENT`.
    fn walk(
        &self,
        tid: Tid,
        start: Place,
        path: &[u8],
        follow: bool,
        rules: Rules,
        may_miss: bool,
    ) -> Result<(Place, Option<Vec<u8>>), Errno> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        if path.len() >= PATH_MAX {
            return Err(Errno::ENAMETOOLONG);
        }
        let r = rules.restrict;
        let confined = r.beneath || r.in_root;
        let anchor = start.clone();
        // The process's root: `/`, and where `..` stops (only asked once some root moved).
        let root = self.root_of(tid);
        let at_root = |p: &Place| self.roots_moved && *p == self.place(root);
        // The places walked from the anchor, for `..` of a confined walk.
        let mut stack: Vec<Place> = Vec::new();
        let mut cur = start;
        // A jump to the root: an absolute path, or an absolute link met on the way (`link`),
        // which with RESOLVE_NO_XDEV is EXDEV from another mount than the root's.
        let restart = |stack: &mut Vec<Place>, cur: &mut Place, link: bool| -> Result<(), Errno> {
            if r.beneath {
                return Err(Errno::EXDEV);
            }
            let root = if r.in_root {
                anchor.clone()
            } else {
                self.place(root)
            };
            if link && r.no_xdev && cur.mnt() != root.mnt() {
                return Err(Errno::EXDEV);
            }
            stack.clear();
            *cur = root;
            Ok(())
        };
        // RESOLVE_NO_XDEV: a step onto another mount, down or up, is EXDEV.
        let crossing = |from: &Place, to: Place| -> Result<Place, Errno> {
            if r.no_xdev && from.mnt() != to.mnt() {
                return Err(Errno::EXDEV);
            }
            Ok(to)
        };
        if path[0] == b'/' {
            restart(&mut stack, &mut cur, false)?;
        }
        let trailing_slash = path.ends_with(b"/");
        let mut todo: VecDeque<Vec<u8>> = components(path).map(<[u8]>::to_vec).collect();
        let mut links = 0;
        let searcher = rules.search.map(|ids| self.dac_subject(tid, ids));
        // A link met in a `nosymfollow` mount is not followed (mount(2): `ELOOP`), as
        // `RESOLVE_NO_SYMLINKS` follows none.
        let link = |n: &mut u32, symlink: bool, mnt: MntId| -> Result<(), Errno> {
            if (symlink && r.no_symlinks) || self.vfs.mounts.has_flag(mnt, NOSYMFOLLOW) {
                return Err(Errno::ELOOP);
            }
            *n += 1;
            if *n > MAX_LINKS {
                return Err(Errno::ELOOP);
            }
            Ok(())
        };
        while let Some(name) = todo.pop_front() {
            let is_last = todo.is_empty();
            if let Place::Vfs(l) = &cur
                && !self.vfs.inode(l.ino).is_dir()
            {
                return Err(Errno::ENOTDIR);
            }
            if let (Place::Vfs(l), Some(s)) = (&cur, &searcher)
                && !self.dac_permits(s, l.ino, crate::dac::MAY_EXEC)
            {
                return Err(Errno::EACCES);
            }
            // Report-only (`refusals.rs`): what a walk with no search rule would be refused.
            if searcher.is_none()
                && let Place::Vfs(l) = &cur
            {
                self.report_search(tid, *l);
            }
            // After the search permission, as a reference machine (Linux 6.12) answered.
            if name.len() > NAME_MAX {
                return Err(Errno::ENAMETOOLONG);
            }
            match name.as_slice() {
                b"." => continue,
                b".." => {
                    if let Some(up) = stack.pop() {
                        cur = crossing(&cur, up)?;
                    } else if confined {
                        if r.beneath {
                            return Err(Errno::EXDEV);
                        }
                        // IN_ROOT: `..` of the root is the root.
                    } else if !at_root(&cur) {
                        let up = self.up(cur.clone())?;
                        cur = crossing(&cur, up)?;
                    }
                    continue;
                }
                _ => {}
            }
            let next = match &cur {
                Place::Vfs(l) => match self.vfs.lookup(l.ino, &name) {
                    Ok(ino) => {
                        let at = self.vfs.mounts.enter(Loc { mnt: l.mnt, ino });
                        if let Node::Symlink(target) = &self.vfs.inode(at.ino).node
                            && (!is_last || follow || trailing_slash)
                        {
                            link(&mut links, true, at.mnt)?;
                            if target.first() == Some(&b'/') {
                                restart(&mut stack, &mut cur, true)?;
                            }
                            for c in components(target).rev() {
                                todo.push_front(c.to_vec());
                            }
                            continue;
                        }
                        self.place(at)
                    }
                    Err(Errno::ENOENT) if is_last && may_miss => return Ok((cur, Some(name))),
                    Err(e) => return Err(e),
                },
                Place::Gen(g) => {
                    // `self` and `thread-self` are links of proc's top to the caller's
                    // directories, expanded where they stand (as the last component too).
                    if self.vfs.mounts.generated(g.mnt) == Some(&b"/proc"[..])
                        && g.key == b"/proc"
                        && (name == b"self" || name == b"thread-self")
                    {
                        link(&mut links, true, g.mnt)?;
                        let pid = self.pid_of(tid).to_string().into_bytes();
                        let target = if name == b"self" {
                            vec![pid]
                        } else {
                            vec![pid, b"task".to_vec(), tid.to_string().into_bytes()]
                        };
                        for c in target.into_iter().rev() {
                            todo.push_front(c);
                        }
                        continue;
                    }
                    let key = child_key(&g.key, &name);
                    // A link of sysfs (`/sys/class/mem/null`) goes on from its directory, as a
                    // symlink of the VFS does.
                    if (!is_last || follow || trailing_slash)
                        && let Some(target) = self.sys_link(&key)
                    {
                        link(&mut links, true, g.mnt)?;
                        if target.first() == Some(&b'/') {
                            restart(&mut stack, &mut cur, true)?;
                        }
                        for c in components(&target).rev() {
                            todo.push_front(c.to_vec());
                        }
                        continue;
                    }
                    if !is_last || trailing_slash {
                        match self.magic_link(&key) {
                            None => {}
                            Some(found) => {
                                if rules.no_magiclinks {
                                    return Err(Errno::ELOOP);
                                }
                                // openat2(2): a confined walk follows no magic link.
                                if confined {
                                    return Err(Errno::EXDEV);
                                }
                                link(&mut links, false, g.mnt)?;
                                let to = match found? {
                                    MagicLink::Dir(at) => self.place(at),
                                    MagicLink::Root => self.place(ROOT_LOC),
                                    MagicLink::Gen(g) => Place::Gen(g),
                                    MagicLink::Ns(_) => return Err(Errno::ENOTDIR),
                                };
                                cur = crossing(&cur, to)?;
                                stack.clear();
                                continue;
                            }
                        }
                    }
                    self.enter_gen(GenLoc { mnt: g.mnt, key })
                }
            };
            let next = crossing(&cur, next)?;
            if confined {
                stack.push(std::mem::replace(&mut cur, next));
            } else {
                cur = next;
            }
        }
        if trailing_slash
            && let Place::Vfs(l) = &cur
            && !self.vfs.inode(l.ino).is_dir()
        {
            return Err(Errno::ENOTDIR);
        }
        Ok((cur, None))
    }
}

/// What a `*at` call's `(dirfd, path)` names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    /// An inode of the VFS.
    Loc(Loc),
    /// A node of a generated file system.
    Gen(GenLoc),
    /// The descriptor itself (`AT_EMPTY_PATH`), which is no file of either (stdio, a pipe).
    Desc,
}

/// A change to a directory's entries, as [`Kernel::may_change`] is asked about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// `mkdir`.
    Mkdir,
    /// `open` with `O_CREAT`.
    Create,
    /// `mknod`, `bind` of a socket.
    Mknod,
    /// `symlink`.
    Symlink,
    /// `link`'s new name.
    Link,
    /// `unlink`, `rmdir`, and `rename`'s old name.
    Remove,
    /// `rename`'s new name.
    RenameTo,
}

impl Change {
    /// Whether the change makes the name.
    fn makes(self) -> bool {
        !matches!(self, Self::Remove | Self::RenameTo)
    }
}

impl Kernel {
    /// Whether the change `change` of `name` in directory `dir` may be made, and the
    /// directory it is made in. In the VFS: `EROFS` on a read-only mount (after `EEXIST` for a
    /// name made that exists; a name removed is refused before it is looked up, as Linux 6.12
    /// answers). In a generated directory the file system's type answers: the place a
    /// type whose directories take changes plugs in. None does here, and these are their
    /// refusals: proc's own lookup says `ENOENT` for a name it does not have, so making
    /// anything is `ENOENT` (`EEXIST` for one it has); a sysfs (or selinuxfs) name made is
    /// `EEXIST` if it exists, else `EROFS` read-only, else `EACCES` for `open(O_CREAT)` and
    /// `EPERM` for the rest; a name removed or renamed over is `ENOENT` if it does not exist
    /// (proc), else `EROFS` read-only, else `EPERM`.
    pub(crate) fn may_change(
        &self,
        dir: &Place,
        name: &[u8],
        change: Change,
    ) -> Result<Loc, Errno> {
        let ro = self.vfs.mounts.read_only(dir.mnt());
        match dir {
            Place::Vfs(l) => {
                if ro {
                    let exists = self.vfs.lookup(l.ino, name).is_ok();
                    let refuse = match change {
                        Change::Remove | Change::RenameTo => true,
                        _ => !exists,
                    };
                    if refuse {
                        return Err(Errno::EROFS);
                    }
                }
                Ok(*l)
            }
            Place::Gen(g) => {
                let proc = self.vfs.mounts.generated(g.mnt) == Some(&b"/proc"[..]);
                // A name in a directory that is not there (a group of cgroup2 or a directory of /sys
                // that has none of that name): the walk ends at the directory, as on Linux.
                if !proc && self.proc_lookup(&g.key, 0, 0).is_err() {
                    return Err(Errno::ENOENT);
                }
                let exists = matches!(name, b"." | b"..")
                    || (proc && g.key == b"/proc" && matches!(name, b"self" | b"thread-self"))
                    || self.proc_lookup(&child_key(&g.key, name), 0, 0).is_ok();
                Err(if change.makes() {
                    if exists {
                        Errno::EEXIST
                    } else if proc {
                        Errno::ENOENT
                    } else if ro {
                        Errno::EROFS
                    } else if change == Change::Create {
                        Errno::EACCES
                    } else {
                        Errno::EPERM
                    }
                } else if !exists && (proc || change == Change::Remove) {
                    Errno::ENOENT
                } else if ro {
                    Errno::EROFS
                } else {
                    Errno::EPERM
                })
            }
        }
    }
}

/// Where an open walks from, and under which rules.
#[derive(Clone, Debug)]
pub(crate) struct OpenWalk {
    pub start: Place,
    pub rules: Rules,
}

impl Kernel {
    /// `st_dev` of the files of generated mount `mnt`.
    pub(crate) fn gen_dev(&self, mnt: MntId) -> u64 {
        self.vfs
            .mounts
            .sb_of(mnt)
            .map_or(crate::procfs::PROC_DEV, |s| s.dev)
    }
}
