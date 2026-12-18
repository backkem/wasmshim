//! `mount(2)` and `umount2(2)` on the mount table ([`crate::vfs::mounts`]).
//!
//! New mounts of `tmpfs`, `proc`, `sysfs` and `devpts` (and `ext4` from a loop device, with the
//! `ext4` feature), bind mounts of directories, remounts (of a superblock, and of one mount's
//! flags with `MS_BIND`), and unmounts, lazy ones included. Move mounts and propagation changes
//! are `EINVAL` for now.

use std::collections::BTreeSet;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN;
use wasmshim_linux_abi::consts::{at, open};
use wasmshim_linux_abi::structs::Timespec;

use super::SysResult;
use crate::fd::{FileKind, FileRef};
use crate::kernel::{Kernel, Tid};
use crate::uaccess::read_cstr_max;
use crate::vfs::Loc;
use crate::vfs::mounts::{FsKind, MntId, ROOT_MNT, SbOpts, TMPFS_INODES, TMPFS_SIZE, flags};
use crate::walk::{GenLoc, Place};

mod propagate;

// mount(2)'s flags.
const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_NOSYMFOLLOW: u64 = 256;
const MS_NOATIME: u64 = 1024;
const MS_NODIRATIME: u64 = 2048;
const MS_BIND: u64 = 4096;
const MS_MOVE: u64 = 8192;
const MS_REC: u64 = 16384;
const MS_PROPAGATION: u64 = (1 << 17) | (1 << 18) | (1 << 19) | (1 << 20);
const MS_RELATIME: u64 = 1 << 21;
const MS_STRICTATIME: u64 = 1 << 24;
/// The magic number old programs put in the high half (mount(2): "ignored").
const MS_MGC_MSK: u64 = 0xffff_0000;
const MS_MGC_VAL: u64 = 0xc0ed_0000;

// umount2(2)'s flags.
const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 2;
const MNT_EXPIRE: u64 = 4;
const UMOUNT_NOFOLLOW: u64 = 8;

/// The RAM `size=<n>%` is a share of.
const MEM_TOTAL: u64 = 4 << 30;

/// The mount flags (the table's, [`flags`]) that mount(2)'s `flags` ask for.
fn mount_flags(ms: u64) -> u32 {
    let mut f = 0;
    for (m, x) in [
        (MS_RDONLY, flags::RDONLY),
        (MS_NOSUID, flags::NOSUID),
        (MS_NODEV, flags::NODEV),
        (MS_NOEXEC, flags::NOEXEC),
        (MS_NOSYMFOLLOW, flags::NOSYMFOLLOW),
    ] {
        if ms & m != 0 {
            f |= x;
        }
    }
    f | atime_flags(ms)
}

/// The access time mode `ms` gives: `relatime` unless `noatime`, `nodiratime` with either,
/// and `strictatime` taking away `relatime` and `noatime` both (it wins over `noatime`).
fn atime_flags(ms: u64) -> u32 {
    let mut f = if ms & MS_NOATIME != 0 {
        flags::NOATIME
    } else {
        flags::RELATIME
    };
    if ms & MS_NODIRATIME != 0 {
        f |= flags::NODIRATIME;
    }
    if ms & MS_STRICTATIME != 0 {
        f &= !(flags::RELATIME | flags::NOATIME);
    }
    f
}

/// A number as mount options give them: decimal, or octal with a leading 0 for a mode.
fn number(v: &[u8], radix: u32) -> Result<u64, Errno> {
    let s = std::str::from_utf8(v).map_err(|_| Errno::EINVAL)?;
    if s.is_empty() || s.starts_with('+') {
        return Err(Errno::EINVAL);
    }
    u64::from_str_radix(s, radix).map_err(|_| Errno::EINVAL)
}

/// A size with an optional `k`, `m`, `g`, `t`, `p` or `e` suffix (tmpfs(5)).
fn sized(v: &[u8]) -> Result<u64, Errno> {
    let (digits, shift) = match v.last() {
        Some(b'k' | b'K') => (&v[..v.len() - 1], 10),
        Some(b'm' | b'M') => (&v[..v.len() - 1], 20),
        Some(b'g' | b'G') => (&v[..v.len() - 1], 30),
        Some(b't' | b'T') => (&v[..v.len() - 1], 40),
        Some(b'p' | b'P') => (&v[..v.len() - 1], 50),
        Some(b'e' | b'E') => (&v[..v.len() - 1], 60),
        _ => (v, 0),
    };
    let n = number(digits, 10)?;
    n.checked_mul(1 << shift).ok_or(Errno::EINVAL)
}

/// `key=value` pairs of a mount's data, separated by commas.
fn options(data: &[u8]) -> impl Iterator<Item = (&[u8], Option<&[u8]>)> {
    data.split(|&b| b == b',')
        .filter(|o| !o.is_empty())
        .map(|o| match o.iter().position(|&b| b == b'=') {
            Some(i) => (&o[..i], Some(&o[i + 1..])),
            None => (o, None),
        })
}

/// Applies `data` to a superblock's options of its type: `EINVAL` for an option the type does
/// not take or a value it refuses. `fresh` is a new superblock (`mode`, `uid` and `gid` of
/// tmpfs's root are taken only then).
fn parse_options(opts: &mut SbOpts, data: &[u8], fresh: bool) -> Result<(), Errno> {
    for (key, value) in options(data) {
        match (opts as &mut SbOpts, key, value) {
            (SbOpts::Tmpfs { size, .. }, b"size", Some(v)) => {
                *size = match v.strip_suffix(b"%") {
                    Some(p) => {
                        let p = number(p, 10)?;
                        MEM_TOTAL
                            .checked_mul(p)
                            .map(|b| (b / 100).next_multiple_of(4096))
                            .ok_or(Errno::EINVAL)?
                    }
                    None => sized(v)?.next_multiple_of(4096),
                }
            }
            (SbOpts::Tmpfs { nr_inodes, .. }, b"nr_inodes", Some(v)) => *nr_inodes = sized(v)?,
            // Inode numbers are 64 bits wide here, as tmpfs(5)'s `inode64` asks.
            (SbOpts::Tmpfs { .. }, b"inode64", None) => {}
            (SbOpts::Tmpfs { mode, .. }, b"mode", Some(v)) => {
                let m = number(v, 8)?;
                if fresh {
                    *mode = (m & 0o7777) as u32;
                }
            }
            (SbOpts::Tmpfs { uid, .. }, b"uid", Some(v)) => {
                let n = u32::try_from(number(v, 10)?).map_err(|_| Errno::EINVAL)?;
                if fresh {
                    *uid = n;
                }
            }
            (SbOpts::Tmpfs { gid, .. }, b"gid", Some(v)) => {
                let n = u32::try_from(number(v, 10)?).map_err(|_| Errno::EINVAL)?;
                if fresh {
                    *gid = n;
                }
            }
            (SbOpts::Proc { hidepid, .. }, b"hidepid", Some(v)) => {
                *hidepid = match v {
                    b"0" | b"off" => 0,
                    b"1" | b"noaccess" => 1,
                    b"2" | b"invisible" => 2,
                    b"4" | b"ptraceable" => 4,
                    _ => return Err(Errno::EINVAL),
                }
            }
            (SbOpts::Proc { gid, .. }, b"gid", Some(v)) => {
                *gid = Some(u32::try_from(number(v, 10)?).map_err(|_| Errno::EINVAL)?);
            }
            (SbOpts::Devpts { mode, .. }, b"mode", Some(v)) => {
                *mode = (number(v, 8)? & 0o777) as u32
            }
            (SbOpts::Devpts { ptmxmode, .. }, b"ptmxmode", Some(v)) => {
                *ptmxmode = (number(v, 8)? & 0o777) as u32;
            }
            (SbOpts::Devpts { gid, .. }, b"gid", Some(v)) => {
                *gid = Some(u32::try_from(number(v, 10)?).map_err(|_| Errno::EINVAL)?);
            }
            // Every devpts mount is the one instance here, as `newinstance` would not make it.
            (SbOpts::Devpts { .. }, b"newinstance", None) => {}
            #[cfg(feature = "binder")]
            (SbOpts::Binderfs { max, .. }, b"max", Some(v)) => {
                *max = Some(crate::binder::binderfs_max(v)?);
            }
            // Whether it shows the statistics is fixed when it is made.
            (SbOpts::Binderfs { stats, .. }, b"stats", Some(b"global")) if fresh => *stats = true,
            // cgroup2's own options, each a word alone.
            (SbOpts::Cgroup2 { flags }, key, None) if cgroup2_bit(key) != 0 => {
                *flags |= cgroup2_bit(key);
            }
            // gk: bpf takes `mode` (octal, its permission bits) and nothing else in 6.6.
            (SbOpts::Bpf { mode }, b"mode", Some(v)) => *mode = (number(v, 8)? & 0o7777) as u32,
            _ => return Err(Errno::EINVAL),
        }
    }
    Ok(())
}

/// The bit of cgroup2's option `key` in [`SbOpts::Cgroup2`]'s flags, 0 for a word not one of
/// them.
fn cgroup2_bit(key: &[u8]) -> u8 {
    crate::vfs::mounts::CGROUP2_OPTIONS
        .iter()
        .position(|o| o.as_bytes() == key)
        .map_or(0, |i| 1 << i)
}

/// Where a new mount goes.
enum Target {
    /// On a directory of the VFS (a generated mount's root among them).
    Loc(Loc),
    /// On a directory of a generated file system.
    Key(GenLoc),
}

impl Kernel {
    /// The mount an open file description was opened through, and whether it is open for
    /// writing, if it is a file of a mount.
    pub(crate) fn file_mount(file: &FileRef) -> Option<(MntId, bool)> {
        let f = file.borrow();
        let write = f.flags & open::O_ACCMODE != open::O_RDONLY && f.flags & open::O_PATH == 0;
        match f.kind {
            FileKind::Inode { mnt, .. } => Some((mnt, write)),
            FileKind::Proc { mnt, .. } | FileKind::ProcDir { mnt, .. } => Some((mnt, false)),
            // A named FIFO opened for writing writes nothing of its file system.
            FileKind::Pipe { fifo: Some(at), .. } => Some((at.mnt, false)),
            _ => None,
        }
    }

    /// Counts a new open file description against the mount it was opened through.
    pub(crate) fn hold_mount(&mut self, file: &FileRef) {
        if let Some((mnt, write)) = Self::file_mount(file) {
            self.vfs.mounts.hold(mnt, write);
        }
    }

    /// Counts a closed open file description off its mount: `true` if it was the last use
    /// of a detached mount, which [`Kernel::reap_mounts`] may then forget.
    pub(crate) fn unhold_mount(&mut self, file: &FileRef) -> bool {
        Self::file_mount(file).is_some_and(|(mnt, write)| {
            self.vfs.mounts.unhold(mnt, write) && !self.vfs.mounts.attached(mnt)
        })
    }

    /// The mounts a working directory is in.
    fn cwd_mounts(&self) -> BTreeSet<MntId> {
        self.root_and_cwd_mounts()
    }

    /// Whether mount `mnt` is busy for `umount2`: mounts under it, a working directory
    /// (`cwds`) or an open file description in it, or an open file of its superblock when no
    /// other mount shows that.
    fn mount_busy(&self, mnt: MntId, cwds: &BTreeSet<MntId>) -> bool {
        let m = &self.vfs.mounts;
        if m.children(mnt).next().is_some() {
            return true;
        }
        self.mount_held(mnt, cwds)
    }

    /// [`Kernel::mount_busy`] but for the mounts under it.
    fn mount_held(&self, mnt: MntId, cwds: &BTreeSet<MntId>) -> bool {
        let m = &self.vfs.mounts;
        if m.uses(mnt) > 0 || cwds.contains(&mnt) {
            return true;
        }
        let Some(sb) = m.get(mnt).map(|m| m.sb) else {
            return false;
        };
        m.sb_mount_count(sb) == 1 && self.vfs.sb_use(sb).opens > 0
    }

    /// Forgets the detached mounts nothing uses any more, and frees the superblocks no
    /// mount shows then (a no-op while there are none).
    pub(crate) fn reap_mounts(&mut self) {
        if self.vfs.mounts.detached_count() == 0 {
            return;
        }
        let cwds = self.cwd_mounts();
        let idle: Vec<MntId> = self
            .vfs
            .mounts
            .detached()
            .filter(|&m| !self.mount_busy(m, &cwds))
            .collect();
        for m in idle {
            if let Some(sb) = self.vfs.mounts.forget(m) {
                #[cfg(any(feature = "ext4", feature = "erofs"))]
                if let Some(opts) = self.vfs.mounts.sbs.get(&sb).map(|s| s.opts.clone()) {
                    self.loop_freed(&opts);
                }
                self.vfs.free_superblock(sb);
            }
        }
        #[cfg(feature = "binder")]
        self.binderfs_forget_freed();
    }

    /// The directory `mount(2)`'s `target` names, on the topmost mount there (a walk that ends
    /// at a root, `/` among them, stays under what is mounted over it; a mount goes on top, as
    /// Linux's does, and is propagated as the topmost is). In a generated file system it must be a
    /// directory there, and not one of a process (`/proc/<pid>/...`): Linux drops such a mount
    /// with the directory; here it is refused (`EINVAL`), so a reused pid never has one.
    fn mount_target(&self, tid: Tid, target: u64) -> Result<Target, Errno> {
        let path = self.read_path_arg(tid, target)?;
        let place = self.find_at(tid, at::AT_FDCWD as u64, &path, true)?;
        // A mount out of the tree takes no mount (ENOENT, as Linux 6.12 answers).
        if !self.vfs.mounts.attached(place.mnt()) {
            return Err(Errno::ENOENT);
        }
        if let Some(at) = self.loc_of(&place) {
            if !self.vfs.inode(at.ino).is_dir() {
                return Err(Errno::ENOTDIR);
            }
            return Ok(Target::Loc(self.vfs.mounts.enter(at)));
        }
        let Place::Gen(g) = place else {
            return Err(Errno::ENOENT);
        };
        match self.proc_lookup(&g.key, 0, 0)? {
            crate::procfs::ProcNode::Dir(_) => {}
            _ => return Err(Errno::ENOTDIR),
        }
        let mut parts = g.key.split(|&b| b == b'/').filter(|c| !c.is_empty());
        if parts.next() == Some(b"proc")
            && parts
                .next()
                .is_some_and(|p| p.iter().all(u8::is_ascii_digit))
        {
            return Err(Errno::EINVAL);
        }
        if g.key.len() > crate::vfs::mounts::MAX_KEY {
            return Err(Errno::ENAMETOOLONG);
        }
        Ok(match self.vfs.mounts.enter_key(g.mnt, &g.key) {
            Some(top) => Target::Loc(top),
            None => Target::Key(g),
        })
    }

    /// The mount root `target` names, for a remount or an unmount: `EINVAL` for a place that
    /// is no mount's root, or the root of a mount out of the tree (detached).
    fn mount_root_at(&self, tid: Tid, target: u64, follow: bool) -> Result<Loc, Errno> {
        let path = self.read_path_arg(tid, target)?;
        let place = self.find_at(tid, at::AT_FDCWD as u64, &path, follow)?;
        let at = self.loc_of(&place).ok_or(Errno::EINVAL)?;
        if !self.vfs.mounts.is_mount_root(at) || !self.vfs.mounts.attached(at.mnt) {
            return Err(Errno::EINVAL);
        }
        Ok(at)
    }

    /// `mount(2)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_mount(
        &mut self,
        tid: Tid,
        source: u64,
        target: u64,
        fstype: u64,
        flags: u64,
        data: u64,
        now: Timespec,
    ) -> SysResult {
        let flags = if flags & MS_MGC_MSK == MS_MGC_VAL {
            flags & !MS_MGC_MSK
        } else {
            flags
        };
        let read = |k: &Self, addr: u64| -> Result<Vec<u8>, Errno> {
            if addr == 0 {
                return Ok(Vec::new());
            }
            let mm = k.mm(tid);
            let mm = mm.borrow();
            read_cstr_max(mm.mem.as_ref(), addr, 4096)
        };
        // The target is looked up first: its errors come before EPERM, and before a type's.
        let path = self.read_path_arg(tid, target)?;
        self.find_at(tid, at::AT_FDCWD as u64, &path, true)?;
        if !self.capable(tid, CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        if flags & MS_REMOUNT != 0 {
            let data = read(self, data)?;
            return self.remount(tid, target, flags, &data);
        }
        // In Linux's order: a bind, a change of propagation type, a move, a new mount.
        if flags & MS_BIND != 0 {
            let source = read(self, source)?;
            return self.bind_mount(tid, &source, target, flags & MS_REC != 0);
        }
        if flags & MS_PROPAGATION != 0 {
            return self.change_type(tid, target, flags);
        }
        if flags & MS_MOVE != 0 {
            let source = read(self, source)?;
            return self.move_mount(tid, &source, target);
        }
        // A new mount names its type (EINVAL); an unknown one is ENODEV below.
        if fstype == 0 {
            return Err(Errno::EINVAL);
        }
        let ty = read(self, fstype)?;
        let source = read(self, source)?;
        let kind = FsKind::by_name(&ty).ok_or(Errno::ENODEV)?;
        let data = read(self, data)?;
        let at = self.mount_target(tid, target)?;
        let dest = propagate::Dest::of(&at);
        if !self.in_my_ns(tid, dest.parent) {
            return Err(Errno::EINVAL);
        }
        // The new mount, and its copies where it is propagated, counted before any is made.
        let plan = self.plan_propagation(&dest, 1, 1)?;
        let ro = flags & MS_RDONLY != 0;
        #[cfg(feature = "ext4")]
        if kind == FsKind::Ext4 {
            let n = self.loop_source(tid, &source)?;
            if !options(&data).all(|(k, v)| crate::ext4::takes_option(k, v)) {
                return Err(Errno::EINVAL);
            }
            // Nothing is written to a device here: a mount must say it is read-only.
            if !ro {
                return Err(Errno::EACCES);
            }
            let made = self.ext4_mount(n, now)?;
            let mnt = self.attach_new(at, made, mount_flags(flags), &source);
            self.propagate_tree(&[mnt], plan);
            return Ok(0);
        }
        #[cfg(feature = "erofs")]
        if kind == FsKind::Erofs {
            let n = self.loop_source(tid, &source)?;
            if !options(&data).all(|(k, v)| crate::erofs::takes_option(k, v)) {
                return Err(Errno::EINVAL);
            }
            // EROFS has no way to write: a mount that does not say read-only is made one
            // (general knowledge of Linux's erofs, not checked).
            let made = self.erofs_mount(n, now)?;
            let mnt = self.attach_new(at, made, mount_flags(flags | MS_RDONLY), &source);
            self.propagate_tree(&[mnt], plan);
            return Ok(0);
        }
        let mut opts = match kind {
            FsKind::Tmpfs => SbOpts::Tmpfs {
                size: TMPFS_SIZE,
                nr_inodes: TMPFS_INODES,
                mode: 0o1777,
                uid: 0,
                gid: 0,
            },
            FsKind::Proc => SbOpts::Proc {
                hidepid: 0,
                gid: None,
            },
            FsKind::Devpts => SbOpts::Devpts {
                mode: 0o600,
                ptmxmode: 0o000,
                gid: None,
            },
            FsKind::Binderfs => SbOpts::Binderfs {
                max: None,
                stats: false,
            },
            FsKind::Bpf => SbOpts::Bpf { mode: 0o777 },
            FsKind::Cgroup2 => SbOpts::Cgroup2 { flags: 0 },
            _ => SbOpts::None,
        };
        // A shared instance (sysfs, devpts, selinuxfs, cgroup2) takes no options from a second mount.
        let shared = match kind {
            FsKind::Sysfs | FsKind::Devpts | FsKind::Selinuxfs | FsKind::Cgroup2 => self
                .vfs
                .mounts
                .sbs
                .iter()
                .find(|(_, s)| s.kind == kind)
                .map(|(&id, s)| (id, s.root)),
            _ => None,
        };
        parse_options(&mut opts, &data, shared.is_none())?;
        // cgroup2's options are its one hierarchy's: each mount sets them to the ones it names, as
        // Linux sets its unified hierarchy's from a mount in the first cgroup namespace (the one
        // here; gk).
        if let (Some((sb, _)), SbOpts::Cgroup2 { .. }) = (shared, &opts)
            && let Some(s) = self.vfs.mounts.sb_mut(sb)
        {
            s.opts = opts.clone();
        }
        let (sb, root) = match shared {
            Some(found) => found,
            None => {
                let (mode, uid, gid) = match opts {
                    SbOpts::Tmpfs { mode, uid, gid, .. } => (mode, uid, gid),
                    SbOpts::Bpf { mode } => (0o1000 | mode, 0, 0),
                    _ => (0o755, 0, 0),
                };
                let mode = if kind.generated().is_some() {
                    0o555
                } else {
                    mode
                };
                let made =
                    self.vfs
                        .new_superblock(kind, None, ro, opts.clone(), (mode, uid, gid), now);
                self.fill_superblock(kind, made, &opts, now)?;
                #[cfg(feature = "selinux")]
                self.sel_new_superblock(tid, kind, made.1);
                made
            }
        };
        let mnt = self.attach_new(at, (sb, root), mount_flags(flags), &source);
        self.propagate_tree(&[mnt], plan);
        Ok(0)
    }

    /// Attaches a new mount of `sb` from `root` at `at`, with `flags` (the table's) and
    /// `source`.
    fn attach_new(
        &mut self,
        at: Target,
        (sb, root): (crate::vfs::mounts::SbId, crate::vfs::Ino),
        flags: u32,
        source: &[u8],
    ) -> MntId {
        let mnt = match at {
            Target::Loc(at) => self.vfs.mounts.attach(at, sb, root, flags),
            Target::Key(g) => self.vfs.mounts.attach_key(g.mnt, &g.key, sb, root, flags),
        };
        self.vfs.mounts.set_source(mnt, source);
        self.object_changed(crate::objects::MOUNT_TABLE);
        mnt
    }

    /// `MS_BIND`: the directory `source` names, mounted again at `target` with its mount's
    /// flags and source (the call's other flags are a remount's to change), and with
    /// `MS_REC` the mounts under it too. A source in a generated file system (`/proc`,
    /// `/sys`), out of the tree, or no directory is `EINVAL` here (Linux binds files).
    fn bind_mount(&mut self, tid: Tid, source: &[u8], target: u64, rec: bool) -> SysResult {
        let at = self.mount_target(tid, target);
        if source.is_empty() {
            return Err(Errno::ENOENT);
        }
        let place = self.find_at(tid, at::AT_FDCWD as u64, source, true)?;
        // A file onto a file is a bind of a file, which is not made (`EINVAL`, docs); a directory
        // onto one is Linux's `ENOTDIR`.
        let at = match at {
            Err(Errno::ENOTDIR)
                if !self
                    .loc_of(&place)
                    .is_some_and(|l| self.vfs.inode(l.ino).is_dir()) =>
            {
                return Err(Errno::EINVAL);
            }
            at => at?,
        };
        let from = self.loc_of(&place).ok_or(Errno::EINVAL)?;
        let m = &self.vfs.mounts;
        if !m.attached(from.mnt)
            || m.generated(from.mnt).is_some()
            || !self.vfs.inode(from.ino).is_dir()
            || m.prop.state(from.mnt).unbindable
            || !self.in_my_ns(tid, from.mnt)
        {
            return Err(Errno::EINVAL);
        }
        // The mounts to copy, each after the one it is under, found before any is made (the
        // new mount may be under the source).
        let mut under = Vec::new();
        if rec {
            let mut todo: Vec<MntId> = self
                .vfs
                .mounts
                .children(from.mnt)
                .filter(|&c| self.mount_under(c, from.ino))
                .collect();
            todo.reverse();
            while let Some(c) = todo.pop() {
                // An unbindable mount is left out, and every mount under it.
                if self.vfs.mounts.prop.state(c).unbindable {
                    continue;
                }
                under.push(c);
                let mut next: Vec<MntId> = self.vfs.mounts.children(c).collect();
                next.reverse();
                todo.extend(next);
            }
        }
        let dest = propagate::Dest::of(&at);
        if !self.in_my_ns(tid, dest.parent) {
            return Err(Errno::EINVAL);
        }
        let n = 1 + under.len() as u64;
        let plan = self.plan_propagation(&dest, n, n)?;
        let Some(m) = self.vfs.mounts.get(from.mnt).cloned() else {
            return Err(Errno::EINVAL);
        };
        let top = self.attach_new(at, (m.sb, from.ino), m.flags, &m.source);
        self.vfs.mounts.prop.copy_state(top, from.mnt);
        let mut tree = vec![top];
        let mut copies = std::collections::BTreeMap::from([(from.mnt, top)]);
        for c in under {
            let Some(cm) = self.vfs.mounts.get(c).cloned() else {
                continue;
            };
            let Some(&parent) = copies.get(&cm.parent) else {
                continue;
            };
            // On a directory of the copied parent: by its inode, or by its generator's key
            // (`/sys/fs/cgroup` on a sysfs).
            let at = match cm.point {
                crate::vfs::mounts::Point::Ino(ino) => Target::Loc(Loc { mnt: parent, ino }),
                crate::vfs::mounts::Point::Key(key) => Target::Key(GenLoc { mnt: parent, key }),
            };
            let copy = self.attach_new(at, (cm.sb, cm.root), cm.flags, &cm.source);
            self.vfs.mounts.prop.copy_state(copy, c);
            tree.push(copy);
            copies.insert(c, copy);
        }
        self.propagate_tree(&tree, plan);
        Ok(0)
    }

    /// Whether mount `mnt` is attached at a place under directory `dir` of its parent's
    /// superblock (`dir` itself included).
    fn mount_under(&self, mnt: MntId, dir: crate::vfs::Ino) -> bool {
        let Some(crate::vfs::mounts::Point::Ino(mut ino)) =
            self.vfs.mounts.get(mnt).map(|m| m.point.clone())
        else {
            return false;
        };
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

    /// What a new superblock of `kind` holds from the start: binderfs's devices; selinuxfs
    /// marks SELinux's state as one a checkpoint keeps. On failure the superblock is freed.
    fn fill_superblock(
        &mut self,
        kind: FsKind,
        (sb, root): (crate::vfs::mounts::SbId, crate::vfs::Ino),
        opts: &SbOpts,
        now: Timespec,
    ) -> Result<(), Errno> {
        let _ = (sb, root, opts, now);
        match kind {
            #[cfg(feature = "binder")]
            FsKind::Binderfs => {
                let &SbOpts::Binderfs { max, stats } = opts else {
                    return Ok(());
                };
                if let Err(e) = self.binderfs_new(root, max, stats, now) {
                    self.vfs.free_superblock(sb);
                    self.binderfs_forget_freed();
                    return Err(e);
                }
            }
            #[cfg(feature = "selinux")]
            FsKind::Selinuxfs => self.selinux.mounted = true,
            _ => {}
        }
        Ok(())
    }

    /// `MS_REMOUNT`: the flags of the mount at `target` (with `MS_BIND`), or those of its
    /// superblock and options of its type, and the mount's flags with them.
    fn remount(&mut self, tid: Tid, target: u64, ms: u64, data: &[u8]) -> SysResult {
        let at = self.mount_root_at(tid, target, true)?;
        let Some(m) = self.vfs.mounts.get(at.mnt).cloned() else {
            return Err(Errno::EINVAL);
        };
        // Unless the call names an access time mode, the mount keeps its own.
        let atime_mask = flags::NOATIME | flags::NODIRATIME | flags::RELATIME;
        let keep = ms & (MS_NOATIME | MS_NODIRATIME | MS_RELATIME | MS_STRICTATIME) == 0;
        let mut new = mount_flags(ms) & !atime_mask;
        new |= if keep {
            m.flags & atime_mask
        } else {
            mount_flags(ms) & atime_mask
        };
        // A mount made read-only waits for the files written through it, as its superblock does.
        if new & flags::RDONLY != 0
            && m.flags & flags::RDONLY == 0
            && self.vfs.mounts.written_through(at.mnt)
        {
            return Err(Errno::EBUSY);
        }
        if ms & MS_BIND == 0 {
            let Some(sb) = self.vfs.mounts.sbs.get(&m.sb).cloned() else {
                return Err(Errno::EINVAL);
            };
            let ro = ms & MS_RDONLY != 0;
            if ro && !sb.ro && self.vfs.mounts.sb_written(m.sb) {
                return Err(Errno::EBUSY);
            }
            let mut opts = sb.opts.clone();
            // A remount of cgroup2 sets its options to the ones it names, as a mount does.
            if let SbOpts::Cgroup2 { flags } = &mut opts {
                *flags = 0;
            }
            parse_options(&mut opts, data, false)?;
            if let SbOpts::Tmpfs {
                size, nr_inodes, ..
            } = opts
            {
                let used = self.vfs.sb_use(m.sb);
                let bytes = self.vfs.sb_use(m.sb).bytes;
                if (nr_inodes != 0 && used.inodes > nr_inodes) || (size != 0 && bytes > size) {
                    return Err(Errno::EINVAL);
                }
            }
            #[cfg(feature = "binder")]
            if let SbOpts::Binderfs { max, .. } = opts {
                self.binderfs_set_max(sb.root, max);
            }
            if let Some(s) = self.vfs.mounts.sb_mut(m.sb) {
                s.ro = ro;
                s.opts = opts;
            }
        }
        self.vfs.mounts.set_flags(at.mnt, new);
        self.object_changed(crate::objects::MOUNT_TABLE);
        Ok(0)
    }

    /// `umount2(2)`.
    pub(super) fn sys_umount2(&mut self, tid: Tid, target: u64, flags: u64) -> SysResult {
        if flags & !(MNT_FORCE | MNT_DETACH | MNT_EXPIRE | UMOUNT_NOFOLLOW) != 0
            || (flags & MNT_EXPIRE != 0 && flags & (MNT_FORCE | MNT_DETACH) != 0)
        {
            return Err(Errno::EINVAL);
        }
        // The target is looked up before EPERM.
        let path = self.read_path_arg(tid, target)?;
        self.find_at(
            tid,
            at::AT_FDCWD as u64,
            &path,
            flags & UMOUNT_NOFOLLOW == 0,
        )?;
        if !self.capable(tid, CAP_SYS_ADMIN) {
            return Err(Errno::EPERM);
        }
        let at = self.mount_root_at(tid, target, flags & UMOUNT_NOFOLLOW == 0)?;
        if !self.in_my_ns(tid, at.mnt) {
            return Err(Errno::EINVAL);
        }
        let mine = self
            .procs
            .get(&self.pid_of(tid))
            .map(|p| (p.mnt_ns, p.root.mnt));
        // The caller's own root is not unmounted but made read-only (umount(2)), unless the
        // unmount is lazy; it cannot expire.
        if mine.is_some_and(|(_, root)| root == at.mnt) {
            if flags & MNT_EXPIRE != 0 {
                return Err(Errno::EINVAL);
            }
            if flags & MNT_DETACH == 0 {
                return self.umount_root(at.mnt);
            }
        }
        // A namespace's root stays (Linux detaches it lazily; docs).
        if at.mnt == ROOT_MNT
            || mine.is_some_and(|(ns, _)| self.vfs.mounts.ns_root(ns) == Some(at.mnt))
        {
            return Err(Errno::EBUSY);
        }
        let cwds = self.cwd_mounts();
        if flags & MNT_EXPIRE != 0 {
            if self.mount_busy(at.mnt, &cwds) {
                return Err(Errno::EBUSY);
            }
            if self.vfs.mounts.mark_expiring(at.mnt) {
                return Err(Errno::EAGAIN);
            }
        } else if flags & MNT_DETACH == 0 && self.mount_busy(at.mnt, &cwds) {
            return Err(Errno::EBUSY);
        }
        // What propagation takes with it: a lazy unmount takes every mount under the target,
        // and so their copies too; any other is refused if one of those it takes is busy.
        let set: BTreeSet<MntId> = if flags & MNT_DETACH != 0 {
            self.vfs.mounts.tree_order(at.mnt).into_iter().collect()
        } else {
            BTreeSet::from([at.mnt])
        };
        let (taken, toppers) = self.umount_propagated(&set);
        // A taken mount is busy as any is, its mounts under it apart (a mount on its root goes
        // back to its place; any other was taken too).
        if flags & MNT_DETACH == 0 && taken.iter().any(|&c| self.mount_held(c, &cwds)) {
            return Err(Errno::EBUSY);
        }
        for (c, k) in toppers {
            self.vfs.mounts.lift_topper(c, k);
        }
        self.vfs.mounts.detach(at.mnt);
        for c in taken {
            self.vfs.mounts.detach(c);
        }
        self.reap_mounts();
        self.object_changed(crate::objects::MOUNT_TABLE);
        Ok(0)
    }
}

impl Kernel {
    /// `umount2` of the caller's own root: its file system remounted read-only, `EBUSY` while
    /// a file is open for writing on it.
    fn umount_root(&mut self, mnt: MntId) -> SysResult {
        let Some(sb) = self.vfs.mounts.get(mnt).map(|m| m.sb) else {
            return Err(Errno::EINVAL);
        };
        if self.vfs.mounts.sbs.get(&sb).is_some_and(|s| !s.ro) {
            if self.vfs.mounts.sb_written(sb) {
                return Err(Errno::EBUSY);
            }
            if let Some(s) = self.vfs.mounts.sb_mut(sb) {
                s.ro = true;
            }
            self.object_changed(crate::objects::MOUNT_TABLE);
        }
        Ok(0)
    }
}
