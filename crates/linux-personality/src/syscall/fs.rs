//! File and filesystem syscalls.

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{access, at, fcntl, ioctl, mode, open, rwf, seek};
use wasmshim_linux_abi::structs::{Dirent64, Iovec, Stat, Statx, Timespec};

use super::SysResult;
use crate::fd::{FileKind, FileRef, OpenFile, Stdio, open_file};
use crate::host::Host;
use crate::kernel::{Kernel, Tid};
use crate::objects::ObjectWait;
use crate::pipe::PIPE_BUF;
use crate::refusals::DirChange;
use crate::uaccess::{io_len, read_array, read_bytes, read_path, write_bytes, write_u64};
use crate::vfs::{Device, Ino, Loc, Node, ROOT_LOC};
use crate::walk::{Change, Found, GenLoc, MagicLink, OpenWalk, Place, Rules};
#[cfg(feature = "selinux")]
use wasmshim_linux_selinux::Class as SelClass;

const UTIME_NOW: i64 = (1 << 30) - 1;
const UTIME_OMIT: i64 = (1 << 30) - 2;
const RENAME_NOREPLACE: u64 = 1;
const TMPFS_MAGIC: u64 = 0x0102_1994;
/// statfs(2)'s `f_type` of proc, sysfs and devpts.
const PROC_SUPER_MAGIC: u64 = 0x9fa0;
const SYSFS_MAGIC: u64 = 0x6265_6572;
const DEVPTS_SUPER_MAGIC: u64 = 0x1cd1;
/// statfs(2)'s `f_type` of selinuxfs and binderfs.
const SELINUX_MAGIC: u64 = 0xf97c_ff8c;
const BINDERFS_SUPER_MAGIC: u64 = 0x6c6f_6f70;
const EXT4_SUPER_MAGIC: u64 = 0xef53;
/// `EROFS_SUPER_MAGIC_V1`, the same number as the superblock's.
const EROFS_SUPER_MAGIC: u64 = 0xe0f5_e1e2;
/// `ST_VALID`: `f_flags` holds the mount's flags (statfs(2)).
const ST_VALID: u64 = 0x20;

/// What `statfs(2)` says of a file system.
#[derive(Clone, Copy, Debug, Default)]
struct FsStat {
    magic: u64,
    blocks: u64,
    bfree: u64,
    files: u64,
    ffree: u64,
    flags: u64,
}
const POLLIN: u16 = 0x1;
const POLLERR: u16 = 0x8;
const POLLHUP: u16 = 0x10;
const POLLNVAL: u16 = 0x20;
const MAX_IOV: u64 = 1024;

pub(super) fn writable(f: &OpenFile) -> bool {
    matches!(f.flags & open::O_ACCMODE, open::O_WRONLY | open::O_RDWR)
        && f.flags & open::O_PATH == 0
}

pub(super) fn readable(f: &OpenFile) -> bool {
    matches!(f.flags & open::O_ACCMODE, open::O_RDONLY | open::O_RDWR)
        && f.flags & open::O_PATH == 0
}

/// pread(2), preadv(2): `EINVAL` for a negative position (checked before the descriptor).
fn check_offset(off: Option<u64>) -> Result<(), Errno> {
    match off {
        Some(o) if (o as i64) < 0 => Err(Errno::EINVAL),
        _ => Ok(()),
    }
}

/// Where a name sorts in a directory listing: `.`, then `..`, then every other name in byte
/// order.
fn dirent_key(name: &[u8]) -> (u8, &[u8]) {
    let rank = match name {
        b"." => 0,
        b".." => 1,
        _ => 2,
    };
    (rank, name)
}

/// A `stat` for one of the host stdio streams: a pipe, which is what a captured stream is.
fn stdio_stat(s: Stdio) -> Stat {
    Stat {
        dev: 0xc,
        ino: 1 + s as u64,
        mode: mode::S_IFIFO | 0o600,
        nlink: 1,
        blksize: 4096,
        ..Stat::default()
    }
}

impl Kernel {
    pub(crate) fn cwd(&self, tid: Tid) -> Loc {
        self.procs[&self.pid_of(tid)].cwd
    }

    /// Frees the removed directories that no descriptor and no working directory refers to
    /// any more (a no-op unless a directory was removed while in use).
    pub(crate) fn reap_dirs(&mut self) {
        let procs = &self.procs;
        self.vfs
            .reap_dead_dirs(|ino| procs.values().any(|p| p.cwd.ino == ino));
        self.reap_mounts();
    }

    pub(crate) fn umask_of(&self, tid: Tid) -> u32 {
        self.procs[&self.pid_of(tid)].umask
    }

    /// The directory a `*at` call starts from, if it is one of the VFS.
    pub(super) fn dir_loc(&self, tid: Tid, dirfd: u64) -> Result<Loc, Errno> {
        if dirfd as i32 == at::AT_FDCWD {
            return Ok(self.cwd(tid));
        }
        let file = self.file(tid, dirfd)?;
        let f = file.borrow();
        match f.kind {
            FileKind::Inode { mnt, ino, .. }
                if self.vfs.exists(ino) && self.vfs.inode(ino).is_dir() =>
            {
                Ok(Loc { mnt, ino })
            }
            _ => Err(Errno::ENOTDIR),
        }
    }

    /// Resolves `(dirfd, path)` ([`Kernel::find`]), `/dev/stdin` and the other stdio links
    /// taken into `/proc/self/fd` where the image has no such links.
    pub(crate) fn find_at(
        &self,
        tid: Tid,
        dirfd: u64,
        path: &[u8],
        follow: bool,
    ) -> Result<Place, Errno> {
        self.find_at_by(tid, dirfd, path, follow, Rules::default())
    }

    /// [`Kernel::find_at`] under `rules`.
    pub(crate) fn find_at_by(
        &self,
        tid: Tid,
        dirfd: u64,
        path: &[u8],
        follow: bool,
        rules: Rules,
    ) -> Result<Place, Errno> {
        match Self::dev_alias(path, follow) {
            Some(alias) => self.find(tid, at::AT_FDCWD as u64, &alias, follow, rules),
            None => self.find(tid, dirfd, path, follow, rules),
        }
    }

    pub(super) fn read_path_arg(&self, tid: Tid, ptr: u64) -> Result<Vec<u8>, Errno> {
        read_path(self.mm(tid).borrow_mut().mem.as_mut(), ptr)
    }

    /// Resolves `(dirfd, path)` for a `*at` call that takes `AT_SYMLINK_NOFOLLOW` and
    /// `AT_EMPTY_PATH` in `flags`: an empty path names `dirfd` itself.
    pub(crate) fn found_at(
        &self,
        tid: Tid,
        dirfd: u64,
        path_ptr: u64,
        flags: u64,
    ) -> Result<Found, Errno> {
        self.found_at_by(tid, dirfd, path_ptr, flags, Rules::default())
    }

    /// [`Kernel::found_at`] under `rules`.
    pub(crate) fn found_at_by(
        &self,
        tid: Tid,
        dirfd: u64,
        path_ptr: u64,
        flags: u64,
        rules: Rules,
    ) -> Result<Found, Errno> {
        let path = self.read_path_arg(tid, path_ptr)?;
        if path.is_empty() {
            if flags & at::AT_EMPTY_PATH == 0 {
                return Err(Errno::ENOENT);
            }
            if dirfd as i32 == at::AT_FDCWD {
                return Ok(Found::Loc(self.cwd(tid)));
            }
            let file = self.file(tid, dirfd)?;
            return Ok(match &file.borrow().kind {
                FileKind::Inode { mnt, ino, .. } => Found::Loc(Loc {
                    mnt: *mnt,
                    ino: *ino,
                }),
                FileKind::ProcDir { mnt, path } => Found::Gen(GenLoc {
                    mnt: *mnt,
                    key: path.clone(),
                }),
                _ => Found::Desc,
            });
        }
        let follow = flags & at::AT_SYMLINK_NOFOLLOW == 0;
        Ok(match self.find_at_by(tid, dirfd, &path, follow, rules)? {
            Place::Vfs(l) => Found::Loc(l),
            Place::Gen(g) => Found::Gen(g),
        })
    }

    /// [`Kernel::found_at`] for a call that works on the VFS's inodes only: a generated
    /// mount's root is its directory there, anything else of a generated file system `ENOENT`.
    /// `Ok(None)` for a descriptor that is not an inode (stdio).
    pub(crate) fn lookup_at(
        &self,
        tid: Tid,
        dirfd: u64,
        path_ptr: u64,
        flags: u64,
    ) -> Result<Option<Loc>, Errno> {
        let found = self.found_at(tid, dirfd, path_ptr, flags)?;
        self.loc_found(found)
    }

    /// The VFS place of what a walk found ([`Kernel::lookup_at`]).
    fn loc_found(&self, found: Found) -> Result<Option<Loc>, Errno> {
        match found {
            Found::Loc(l) => Ok(Some(l)),
            Found::Gen(g) => self.loc_of(&Place::Gen(g)).map(Some).ok_or(Errno::ENOENT),
            Found::Desc => Ok(None),
        }
    }

    /// The directory `path` would be made in or removed from, and its last component, for a
    /// `change` there: refused as the file system's type refuses it ([`Kernel::may_change`]).
    pub(super) fn parent_at(
        &self,
        tid: Tid,
        dirfd: u64,
        path_ptr: u64,
        change: Change,
    ) -> Result<(Loc, Vec<u8>), Errno> {
        let path = self.read_path_arg(tid, path_ptr)?;
        self.parent_of(tid, dirfd, &path, change)
    }

    /// [`Kernel::parent_at`] for a path already read.
    pub(crate) fn parent_of(
        &self,
        tid: Tid,
        dirfd: u64,
        path: &[u8],
        change: Change,
    ) -> Result<(Loc, Vec<u8>), Errno> {
        let (dir, name) = self.find_parent(tid, dirfd, path, Rules::default())?;
        let dir = self.may_change(&dir, &name, change)?;
        Ok((dir, name))
    }

    fn file_stat(&self, file: &FileRef) -> Stat {
        match file.borrow().kind {
            // nsfs: a read-only regular file whose inode number is the namespace's.
            FileKind::MntNs { ns } => ns_stat(ns),
            FileKind::Unix(_) | FileKind::Inet(_) | FileKind::Netlink(_) => Stat {
                dev: 0x8,
                ino: 1,
                mode: mode::S_IFSOCK | 0o777,
                nlink: 1,
                blksize: 4096,
                ..Stat::default()
            },
            FileKind::EventFd(_)
            | FileKind::TimerFd(_)
            | FileKind::Epoll(_)
            | FileKind::SignalFd(_)
            | FileKind::PidFd { .. }
            | FileKind::Userfaultfd(_)
            | FileKind::MQueue(_)
            | FileKind::Inotify(_) => Stat {
                dev: 0xe,
                ino: 1,
                mode: 0o600,
                nlink: 1,
                blksize: 4096,
                ..Stat::default()
            },
            FileKind::Stdio(s) => stdio_stat(s),
            #[cfg(feature = "binder")]
            FileKind::Binder { ino, .. } => self.vfs.stat(ino),
            #[cfg(feature = "ashmem")]
            FileKind::Ashmem(ref a) => self.vfs.stat(a.borrow().ino),
            #[cfg(feature = "drm")]
            FileKind::Drm { ino, .. } => self.vfs.stat(ino),
            // The dma-buf filesystem's inode of the buffer: its own number, the buffer's size.
            #[cfg(feature = "drm")]
            FileKind::DmaBuf(ref mem) => Stat {
                dev: 0xd,
                ino: mem.id,
                mode: 0o600,
                nlink: 1,
                size: mem.size.unwrap_or(0) as i64,
                blksize: 4096,
                ..Stat::default()
            },
            #[cfg(feature = "drm")]
            FileKind::SyncFile { .. } => Stat {
                dev: 0xe,
                ino: 1,
                mode: 0o600,
                nlink: 1,
                blksize: 4096,
                ..Stat::default()
            },
            #[cfg(feature = "bpf")]
            FileKind::Bpf { .. } => Stat {
                dev: 0xe,
                ino: 1,
                mode: 0o600,
                nlink: 1,
                blksize: 4096,
                ..Stat::default()
            },
            FileKind::HidRaw(ref h) => self.vfs.stat(h.borrow().ino),
            #[cfg(feature = "evdev")]
            FileKind::Evdev(ref o) => self.vfs.stat(o.borrow().ino),
            FileKind::Tty { ino, ref tty, .. } => {
                if self.vfs.exists(ino) {
                    self.vfs.stat(ino)
                } else {
                    Stat {
                        dev: 0x16,
                        ino,
                        mode: mode::S_IFCHR | 0o620,
                        nlink: 1,
                        rdev: tty.borrow().rdev(),
                        blksize: 1024,
                        ..Stat::default()
                    }
                }
            }
            FileKind::Proc {
                mnt,
                ref key,
                ref data,
                ctl,
                ..
            } => {
                let st = crate::procfs::ProcNode::File(data.to_vec()).stat(&file.borrow().path);
                let st = Stat {
                    dev: self.gen_dev(mnt),
                    ..st
                };
                self.pid_stat(key, self.ctl_stat(ctl, st))
            }
            #[cfg(feature = "selinux")]
            FileKind::Selinux(ref s) => {
                crate::procfs::ProcNode::File(s.data.clone()).stat(&file.borrow().path)
            }
            FileKind::ProcDir { mnt, ref path } => self.pid_stat(
                path,
                self.gen_dir_stat(
                    path,
                    Stat {
                        dev: self.gen_dev(mnt),
                        ..crate::procfs::ProcNode::Dir(Vec::new()).stat(path)
                    },
                ),
            ),
            FileKind::Inode { ino, .. } => self.vfs.stat(ino),
            // A named FIFO is its inode.
            FileKind::Pipe { fifo: Some(at), .. } => self.vfs.stat(at.ino),
            FileKind::Pipe { ref pipe, .. } => Stat {
                dev: 0xd,
                ino: pipe.borrow().id,
                mode: mode::S_IFIFO | 0o600,
                nlink: 1,
                blksize: 4096,
                ..Stat::default()
            },
        }
    }

    // ---- reading and writing ----

    pub(super) fn read_file(
        &mut self,
        file: &FileRef,
        buf: &mut [u8],
        at_offset: Option<u64>,
        host: &mut dyn Host,
    ) -> Result<usize, Errno> {
        let mut f = file.borrow_mut();
        if !readable(&f) {
            return Err(Errno::EBADF);
        }
        match f.kind.clone() {
            // `/proc/kmsg`: what the readers' shared position gives, wherever the description is.
            FileKind::Proc {
                ctl: Some(crate::procfs::Ctl::Kmsg),
                ..
            } => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                let tid = self.core.current;
                let text = self.proc_kmsg_read(tid, buf.len(), nonblock, host)?;
                buf[..text.len()].copy_from_slice(&text);
                Ok(text.len())
            }
            FileKind::Proc {
                mnt,
                key,
                mut data,
                ctl,
                watch,
            } => {
                let at = at_offset.unwrap_or(f.offset);
                // A cgroup interface file is read afresh at offset 0, as seq_file reads, and is
                // `ENODEV` once gone.
                if let Some(c @ crate::procfs::Ctl::Cgroup { .. }) = ctl {
                    let (fresh, seen) = self.cgroup_reading(c, at == 0)?;
                    if let Some(d) = fresh {
                        data = std::rc::Rc::new(d);
                    }
                    f.kind = FileKind::Proc {
                        mnt,
                        key,
                        data: data.clone(),
                        ctl: Some(seen),
                        watch,
                    };
                } else if at == 0 || crate::procfs::made_at_every_read(&key) {
                    // Any other file is made again from its start by the generator that made
                    // it at open, as Linux's handlers make their text at each read from the
                    // start (`uuid` at every read). The description is let go meanwhile: what
                    // is made may read it.
                    drop(f);
                    let fresh = self.proc_reading(&key, host)?;
                    f = file.borrow_mut();
                    if let Some(d) = fresh {
                        data = std::rc::Rc::new(d);
                        if let FileKind::Proc { data: held, .. } = &mut f.kind {
                            *held = data.clone();
                        }
                    }
                }
                let pos = at_offset.unwrap_or(f.offset).min(data.len() as u64) as usize;
                let n = buf.len().min(data.len() - pos);
                buf[..n].copy_from_slice(&data[pos..pos + n]);
                if at_offset.is_none() {
                    f.offset += n as u64;
                }
                Ok(n)
            }
            #[cfg(feature = "selinux")]
            FileKind::Selinux(s) => {
                let data = &s.data;
                let pos = at_offset.unwrap_or(f.offset).min(data.len() as u64) as usize;
                let n = buf.len().min(data.len() - pos);
                buf[..n].copy_from_slice(&data[pos..pos + n]);
                if at_offset.is_none() {
                    f.offset += n as u64;
                }
                Ok(n)
            }
            FileKind::ProcDir { .. } => Err(Errno::EISDIR),
            FileKind::EventFd(e) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.eventfd_read(&e, buf, nonblock)
            }
            FileKind::TimerFd(t) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                let now = host.monotonic_ns();
                self.timerfd_read(&t, buf, nonblock, now)
            }
            FileKind::Inotify(i) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.inotify_read(&i, buf, nonblock)
            }
            FileKind::SignalFd(s) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.signalfd_read(&s, buf, nonblock)
            }
            FileKind::Userfaultfd(u) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.userfaultfd_read(&u, buf, nonblock)
            }
            // No `read` in its file operations.
            #[cfg(feature = "binder")]
            FileKind::Binder { .. } => Err(Errno::EINVAL),
            #[cfg(feature = "ashmem")]
            FileKind::Ashmem(a) => {
                let pos = at_offset.unwrap_or(f.offset);
                let got = Kernel::ashmem_read(&a, pos, buf)?;
                if at_offset.is_none() {
                    f.offset = pos + got as u64;
                }
                Ok(got)
            }
            #[cfg(feature = "drm")]
            FileKind::Drm { id, .. } => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.drm_read(id, buf, nonblock).map(|n| n as usize)
            }
            #[cfg(feature = "drm")]
            FileKind::DmaBuf(_) | FileKind::SyncFile { .. } => Err(Errno::EINVAL),
            // No `read` and no `write` in an object's file operations (gk).
            #[cfg(feature = "bpf")]
            FileKind::Bpf { .. } => Err(Errno::EINVAL),
            FileKind::PidFd { .. } | FileKind::MntNs { .. } => Err(Errno::EINVAL),
            FileKind::MQueue(q) => {
                let data = q.borrow().status();
                let pos = at_offset.unwrap_or(f.offset).min(data.len() as u64) as usize;
                let n = buf.len().min(data.len() - pos);
                buf[..n].copy_from_slice(&data[pos..pos + n]);
                if at_offset.is_none() {
                    f.offset += n as u64;
                }
                Ok(n)
            }
            FileKind::Epoll(_) => Err(Errno::EINVAL),
            FileKind::Unix(s) => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                if s.borrow().is_key() {
                    return Err(Errno::EOPNOTSUPP);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.unix_recv(&s, buf, false, nonblock).map(|(n, _, _)| n)
            }
            FileKind::Inet(s) => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.inet_recv(&s, buf, false, nonblock)
            }
            FileKind::Netlink(n) => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.netlink_recv(&n, buf, false, nonblock)
                    .map(|(len, _)| len)
            }
            FileKind::Stdio(Stdio::In) => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                if self.typing() {
                    let nonblock = f.flags & open::O_NONBLOCK != 0;
                    drop(f);
                    self.typed_read(buf, nonblock)
                } else {
                    Ok(host.stdin(buf))
                }
            }
            FileKind::Stdio(_) => Err(Errno::EBADF),
            FileKind::Tty { tty, master, .. } => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.tty_read(&tty, master, buf, nonblock, host.monotonic_ns())
            }
            FileKind::Pipe { pipe, end, .. } if end.reads() => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.pipe_read(&pipe, buf, nonblock)
            }
            FileKind::Pipe { .. } => Err(Errno::EBADF),
            FileKind::HidRaw(h) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.hidraw_read(&h, buf, nonblock)
            }
            #[cfg(feature = "evdev")]
            FileKind::Evdev(o) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.evdev_read(&o, buf, nonblock, host)
            }
            FileKind::Inode {
                device: Some(Device::Kmsg),
                ..
            } => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                let (got, seq) = self.kmsg_read(f.offset, buf.len(), nonblock);
                f.offset = seq;
                let bytes = got?;
                buf[..bytes.len()].copy_from_slice(&bytes);
                Ok(bytes.len())
            }
            FileKind::Inode {
                device: Some(Device::Fb(n)),
                ..
            } => {
                let pos = at_offset.unwrap_or(f.offset);
                let got = self.fb_read(n, pos, buf)?;
                if at_offset.is_none() {
                    f.offset = pos + got as u64;
                }
                Ok(got)
            }
            FileKind::Inode {
                device: Some(Device::Loop(n)),
                ..
            } => {
                let pos = at_offset.unwrap_or(f.offset);
                let got = self.loop_read(n, pos, buf)?;
                if at_offset.is_none() {
                    f.offset = pos + got as u64;
                }
                Ok(got)
            }
            FileKind::Inode {
                device: Some(Device::Disk(p)),
                ..
            } => {
                let pos = at_offset.unwrap_or(f.offset);
                let got = self.disk_read(p, pos, buf)?;
                if at_offset.is_none() {
                    f.offset = pos + got as u64;
                }
                Ok(got)
            }
            // `/dev/console` without an attached console while input is typed at virtual times.
            FileKind::Inode {
                device: Some(Device::Tty | Device::Console),
                ..
            } if self.typing() => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.typed_read(buf, nonblock)
            }
            FileKind::Inode {
                device: Some(d), ..
            } => Ok(match d {
                Device::Null => 0,
                Device::Zero | Device::Full => {
                    buf.fill(0);
                    buf.len()
                }
                Device::Random => {
                    host.random(buf);
                    buf.len()
                }
                // `/dev/console` without an attached console: the host's plain stdin.
                Device::Tty | Device::Console => host.stdin(buf),
                Device::Ptmx | Device::Pts(_) => return Err(Errno::EIO),
                // Opened by an `O_PATH` description only (`read` is EBADF before this).
                Device::HidRaw(_) | Device::Fb(_) | Device::Kmsg => return Err(Errno::EBADF),
                #[cfg(feature = "evdev")]
                Device::Input(_) => return Err(Errno::EBADF),
                #[cfg(feature = "binder")]
                Device::Binder(_) => return Err(Errno::EBADF),
                // `loop-control` has no `read` (a loop device's are above).
                Device::LoopControl | Device::Loop(_) | Device::Disk(_) => {
                    return Err(Errno::EINVAL);
                }
                #[cfg(feature = "binder")]
                Device::BinderControl(_) => return Err(Errno::EINVAL),
                #[cfg(feature = "drm")]
                Device::DrmCard | Device::DrmRender => return Err(Errno::EBADF),
                #[cfg(feature = "drm")]
                Device::DmaHeap => return Err(Errno::EINVAL),
                // Opened by an `O_PATH` description only (each other open is a region).
                #[cfg(feature = "ashmem")]
                Device::Ashmem => return Err(Errno::EBADF),
            }),
            FileKind::Inode {
                ino, device: None, ..
            } => {
                if self.vfs.inode(ino).is_dir() {
                    return Err(Errno::EISDIR);
                }
                let pos = at_offset.unwrap_or(f.offset);
                let n = self.vfs.read(ino, pos, buf)?;
                if n > 0 {
                    self.vfs.note(ino, crate::vfs::fsmask::IN_ACCESS);
                }
                if at_offset.is_none() {
                    f.offset += n as u64;
                }
                Ok(n)
            }
        }
    }

    /// Writes to a description. `at_offset` is `pwrite`'s position (`None`: the file
    /// offset); `rw_flags` holds `pwritev2`'s `RWF_APPEND`/`RWF_NOAPPEND`. As on Linux, a
    /// positioned write to an `O_APPEND` file appends, unless `RWF_NOAPPEND`.
    pub(super) fn write_file(
        &mut self,
        tid: Tid,
        file: &FileRef,
        data: &[u8],
        at_offset: Option<u64>,
        rw_flags: u64,
        host: &mut dyn Host,
    ) -> Result<usize, Errno> {
        self.core.work(data.len());
        let mut f = file.borrow_mut();
        if !writable(&f) {
            return Err(Errno::EBADF);
        }
        match f.kind.clone() {
            FileKind::Proc { ctl: Some(ctl), .. } => {
                drop(f);
                self.ctl_write(tid, ctl, data)?;
                // A pressure file's description keeps the trigger it was given.
                if let FileKind::Proc {
                    ctl: Some(crate::procfs::Ctl::Pressure { trigger, .. }),
                    ..
                } = &mut file.borrow_mut().kind
                {
                    *trigger = crate::procfs::pressure_trigger(data, true).ok();
                }
                Ok(data.len())
            }
            FileKind::Proc { .. } | FileKind::ProcDir { .. } => Err(Errno::EACCES),
            // Linux's selinuxfs and attribute writes leave the offset where it was: a
            // transaction's answer is read from its start.
            #[cfg(feature = "selinux")]
            FileKind::Selinux(mut s) => {
                let pos = at_offset.unwrap_or(f.offset);
                drop(f);
                let r = self.sel_write(tid, &mut s, pos, data, host);
                if let FileKind::Selinux(slot) = &mut file.borrow_mut().kind {
                    slot.data = s.data;
                }
                r
            }
            FileKind::EventFd(e) => {
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.eventfd_write(&e, data, nonblock)
            }
            FileKind::TimerFd(_)
            | FileKind::Epoll(_)
            | FileKind::Inotify(_)
            | FileKind::SignalFd(_)
            | FileKind::MQueue(_)
            | FileKind::Userfaultfd(_)
            | FileKind::PidFd { .. }
            | FileKind::MntNs { .. } => Err(Errno::EINVAL),
            #[cfg(feature = "binder")]
            FileKind::Binder { .. } => Err(Errno::EINVAL),
            // No `write` in its file operations.
            #[cfg(feature = "ashmem")]
            FileKind::Ashmem(_) => Err(Errno::EINVAL),
            #[cfg(feature = "drm")]
            FileKind::Drm { .. } | FileKind::DmaBuf(_) | FileKind::SyncFile { .. } => {
                Err(Errno::EINVAL)
            }
            #[cfg(feature = "bpf")]
            FileKind::Bpf { .. } => Err(Errno::EINVAL),
            FileKind::Unix(s) => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                if s.borrow().is_key() {
                    return Err(Errno::EOPNOTSUPP);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                // As `send` with no flags (`send(2)`: "the only difference ... is the presence of
                // flags"): a datagram socket connected to another host, or to a port the network
                // provider serves, sends to that default peer through its network half.
                match self.local_send(tid, &s, data, nonblock, None, Default::default()) {
                    Err(Errno::EPIPE) => {
                        let _ =
                            self.send_to_thread(tid, wasmshim_linux_abi::consts::signal::SIGPIPE);
                        Err(Errno::EPIPE)
                    }
                    r => r,
                }
            }
            FileKind::Inet(s) => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                match self.inet_send(&s, data, nonblock) {
                    Err(Errno::EPIPE) => {
                        let _ =
                            self.send_to_thread(tid, wasmshim_linux_abi::consts::signal::SIGPIPE);
                        Err(Errno::EPIPE)
                    }
                    r => r,
                }
            }
            FileKind::Netlink(n) => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                drop(f);
                self.netlink_send(tid, &n, data)
            }
            FileKind::Stdio(Stdio::Out) => {
                host.stdout(data);
                Ok(data.len())
            }
            FileKind::Stdio(Stdio::Err) => {
                host.stderr(data);
                Ok(data.len())
            }
            FileKind::Stdio(Stdio::In) => Err(Errno::EBADF),
            FileKind::Pipe { pipe, end, .. } if end.writes() => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.pipe_write(tid, &pipe, data, nonblock)
            }
            FileKind::Pipe { .. } => Err(Errno::EBADF),
            // Output reports (keyboard LEDs) have nowhere to go: accepted and dropped.
            FileKind::HidRaw(_) => Ok(data.len()),
            #[cfg(feature = "evdev")]
            FileKind::Evdev(o) => {
                drop(f);
                self.evdev_write(&o, data, host)
            }
            FileKind::Inode {
                device: Some(Device::Kmsg),
                ..
            } => {
                drop(f);
                self.kmsg_write(data, host.monotonic_ns())
            }
            FileKind::Inode {
                device: Some(Device::Fb(n)),
                ..
            } => {
                let pos = at_offset.unwrap_or(f.offset);
                let n = self.fb_write(n, pos, data)?;
                if at_offset.is_none() {
                    f.offset = pos + n as u64;
                }
                Ok(n)
            }
            FileKind::Inode {
                device: Some(Device::Loop(n)),
                ..
            } => {
                let pos = at_offset.unwrap_or(f.offset);
                let now = Timespec::from_nanos(host.realtime_ns());
                let n = self.loop_write(n, pos, data, now)?;
                if at_offset.is_none() {
                    f.offset = pos + n as u64;
                }
                Ok(n)
            }
            FileKind::Inode {
                device: Some(Device::Disk(p)),
                ..
            } => {
                let pos = at_offset.unwrap_or(f.offset);
                let n = self.disk_write(p, pos, data)?;
                if at_offset.is_none() {
                    f.offset = pos + n as u64;
                }
                Ok(n)
            }
            FileKind::Inode {
                device: Some(d), ..
            } => match d {
                Device::Full => Err(Errno::ENOSPC),
                Device::Tty | Device::Console => {
                    host.stdout(data);
                    Ok(data.len())
                }
                Device::Ptmx | Device::Pts(_) => Err(Errno::EIO),
                Device::LoopControl => Err(Errno::EINVAL),
                _ => Ok(data.len()),
            },
            FileKind::Tty { tty, master, .. } => {
                if at_offset.is_some() {
                    return Err(Errno::ESPIPE);
                }
                let nonblock = f.flags & open::O_NONBLOCK != 0;
                drop(f);
                self.tty_write(&tty, master, data, nonblock, host.monotonic_ns())
            }
            FileKind::Inode {
                ino, device: None, ..
            } => {
                let now = Timespec::from_nanos(host.realtime_ns());
                let append = rw_flags & rwf::RWF_APPEND != 0
                    || (f.flags & open::O_APPEND != 0 && rw_flags & rwf::RWF_NOAPPEND == 0);
                let pos = match at_offset {
                    _ if append => self.vfs.size(ino),
                    Some(p) => p,
                    None => f.offset,
                };
                if !data.is_empty() {
                    self.remove_privs(tid, ino, now);
                }
                let n = self.vfs.write(ino, pos, data, now)?;
                if at_offset.is_none() {
                    f.offset = pos + n as u64;
                }
                Ok(n)
            }
        }
    }

    /// Cleared room for a read of `file` that asks for `len` bytes at `off`: what was asked
    /// (what [`io_len`] allows), and of a regular file or a pipe no more than it has. A program asks
    /// for megabytes of a file of a few bytes, and room for them is not free.
    fn room(&mut self, file: &FileRef, len: u64, off: Option<u64>) -> Vec<u8> {
        let has = {
            let f = file.borrow();
            match &f.kind {
                FileKind::Inode {
                    ino, device: None, ..
                } => {
                    let size = self.vfs.size(*ino);
                    size.saturating_sub(off.unwrap_or(f.offset))
                }
                FileKind::Inode {
                    device: Some(Device::Null),
                    ..
                } => 0,
                FileKind::Pipe { pipe, .. } => pipe.borrow().buf.len() as u64,
                _ => u64::MAX,
            }
        };
        // One byte of room where there is nothing: a read of no bytes is another call (it
        // never waits).
        let room = io_len(len.min(has.max(1)));
        self.core.work(room);
        vec![0u8; room]
    }

    /// How many bytes a write to `file` can take now, for a pipe: more would be copied for
    /// nothing, at every call, until the pipe has room for them. More than [`PIPE_BUF`] always,
    /// so that a write larger than that is still one (it need not be whole).
    fn takes(&self, file: &FileRef) -> u64 {
        match &file.borrow().kind {
            FileKind::Pipe { pipe, .. } => {
                let p = pipe.borrow();
                p.capacity.saturating_sub(p.buf.len()).max(PIPE_BUF + 1) as u64
            }
            _ => u64::MAX,
        }
    }

    pub(super) fn sys_read(
        &mut self,
        tid: Tid,
        fd: u64,
        buf: u64,
        len: u64,
        off: Option<u64>,
        host: &mut dyn Host,
    ) -> SysResult {
        check_offset(off)?;
        let file = self.file(tid, fd)?;
        let mut data = self.room(&file, len, off);
        let n = self.read_file(&file, &mut data, off, host)?;
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &data[..n])?;
        Ok(n as u64)
    }

    pub(super) fn sys_write(
        &mut self,
        tid: Tid,
        fd: u64,
        buf: u64,
        len: u64,
        off: Option<u64>,
        host: &mut dyn Host,
    ) -> SysResult {
        check_offset(off)?;
        let file = self.file(tid, fd)?;
        let len = io_len(len.min(self.takes(&file)));
        let data = read_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, len)?;
        self.write_file(tid, &file, &data, off, 0, host)
            .map(|n| n as u64)
    }

    pub(super) fn iovecs(&self, tid: Tid, iov: u64, cnt: u64) -> Result<Vec<Iovec>, Errno> {
        if cnt > MAX_IOV {
            return Err(Errno::EINVAL);
        }
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        (0..cnt)
            .map(|i| {
                Ok(Iovec::from_bytes(&read_array::<16>(
                    mm.mem.as_mut(),
                    iov + 16 * i,
                )?))
            })
            .collect()
    }

    pub(super) fn sys_readv(
        &mut self,
        tid: Tid,
        fd: u64,
        iov: u64,
        cnt: u64,
        off: Option<u64>,
        host: &mut dyn Host,
    ) -> SysResult {
        check_offset(off)?;
        let file = self.file(tid, fd)?;
        let mut total = 0u64;
        for v in self.iovecs(tid, iov, cnt)? {
            let len = io_len(v.len);
            let at = off.map(|o| o + total);
            let mut data = self.room(&file, v.len, at);
            let n = match self.read_file(&file, &mut data, at, host) {
                Ok(n) => n,
                // Data already read is returned rather than lost to a blocking restart.
                Err(e) if total > 0 && matches!(e, super::BLOCK | Errno::EAGAIN) => {
                    self.cancel_wait();
                    break;
                }
                Err(e) => return Err(e),
            };
            write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), v.base, &data[..n])?;
            total += n as u64;
            if n < len {
                break;
            }
        }
        Ok(total)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_writev(
        &mut self,
        tid: Tid,
        fd: u64,
        iov: u64,
        cnt: u64,
        off: Option<u64>,
        rw_flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        check_offset(off)?;
        let file = self.file(tid, fd)?;
        // Gather first so one writev is one write (atomic for pipes and the host's streams).
        let most = io_len(self.takes(&file));
        let mut data = Vec::new();
        for v in self.iovecs(tid, iov, cnt)? {
            let len = io_len(v.len).min(most.saturating_sub(data.len()));
            data.extend(read_bytes(
                self.mm(tid).borrow_mut().mem.as_mut(),
                v.base,
                len,
            )?);
        }
        self.write_file(tid, &file, &data, off, rw_flags, host)
            .map(|n| n as u64)
    }

    /// `preadv2`/`pwritev2` (`fd, iov, iovcnt, pos_l, pos_h, flags`; 64-bit, so `pos_l` is the
    /// position): -1 means the file offset. `RWF_HIPRI`, `RWF_DSYNC` and `RWF_SYNC` are no-ops
    /// here; `RWF_NOWAIT` is refused with `EOPNOTSUPP` (callers fall back).
    pub(super) fn sys_rwv2(
        &mut self,
        tid: Tid,
        a: &[u64; 6],
        write: bool,
        host: &mut dyn Host,
    ) -> SysResult {
        let flags = a[5];
        let known = rwf::RWF_HIPRI | rwf::RWF_DSYNC | rwf::RWF_SYNC;
        let known = if write {
            known | rwf::RWF_APPEND | rwf::RWF_NOAPPEND
        } else {
            known
        };
        if flags & !known != 0 {
            return Err(Errno::EOPNOTSUPP);
        }
        let off = match a[3] as i64 {
            -1 => None,
            o if o < 0 => return Err(Errno::EINVAL),
            o => Some(o as u64),
        };
        if write {
            self.sys_writev(tid, a[0], a[1], a[2], off, flags, host)
        } else {
            self.sys_readv(tid, a[0], a[1], a[2], off, host)
        }
    }

    pub(super) fn sys_sendfile(
        &mut self,
        tid: Tid,
        out_fd: u64,
        in_fd: u64,
        off_ptr: u64,
        count: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let input = self.file(tid, in_fd)?;
        let output = self.file(tid, out_fd)?;
        let explicit = if off_ptr == 0 {
            None
        } else {
            Some(crate::uaccess::read_u64(
                self.mm(tid).borrow_mut().mem.as_mut(),
                off_ptr,
            )?)
        };
        // sendfile(2): the input offset moves by the bytes transferred. A file is read at its
        // offset without moving it, so bytes the output did not take (a short write, or a
        // write that blocks) stay for the next call.
        let seekable = matches!(input.borrow().kind, FileKind::Inode { device: None, .. });
        let at = match explicit {
            None if seekable => Some(input.borrow().offset),
            at => at,
        };
        // rw_verify_area (fs/read_write.c): a count or a start position that is negative as a
        // signed value, or a range whose end passes the largest offset, is EINVAL. So
        // `pos + written` below cannot overflow.
        let end = at.unwrap_or(0).checked_add(count);
        if (count as i64) < 0 || end.is_none_or(|end| end > i64::MAX as u64) {
            return Err(Errno::EINVAL);
        }
        let mut data = self.room(&input, count.min(self.takes(&output)), at);
        let n = self.read_file(&input, &mut data, at, host)?;
        let written = self.write_file(tid, &output, &data[..n], None, 0, host)?;
        if explicit.is_none()
            && seekable
            && let Some(pos) = at
        {
            input.borrow_mut().offset = pos + written as u64;
        }
        if let Some(o) = explicit {
            write_u64(
                self.mm(tid).borrow_mut().mem.as_mut(),
                off_ptr,
                o + written as u64,
            )?;
        }
        Ok(written as u64)
    }

    pub(super) fn sys_lseek(&mut self, tid: Tid, fd: u64, offset: u64, whence: u64) -> SysResult {
        let file = self.file(tid, fd)?;
        let mut f = file.borrow_mut();
        let size = match f.kind {
            FileKind::Stdio(_)
            | FileKind::MntNs { .. }
            | FileKind::Pipe { .. }
            | FileKind::Unix(_)
            | FileKind::Inet(_)
            | FileKind::Netlink(_)
            | FileKind::EventFd(_)
            | FileKind::SignalFd(_)
            | FileKind::PidFd { .. }
            | FileKind::Userfaultfd(_)
            | FileKind::MQueue(_)
            | FileKind::TimerFd(_)
            | FileKind::Epoll(_)
            | FileKind::Inotify(_)
            | FileKind::HidRaw(_)
            | FileKind::Tty { .. } => return Err(Errno::ESPIPE),
            // `no_llseek` (gk: Linux 6.12).
            #[cfg(feature = "evdev")]
            FileKind::Evdev(_) => return Err(Errno::ESPIPE),
            #[cfg(feature = "binder")]
            FileKind::Binder { .. } => return Err(Errno::ESPIPE),
            #[cfg(feature = "ashmem")]
            FileKind::Ashmem(ref a) => Kernel::ashmem_seek_size(a)?,
            #[cfg(feature = "drm")]
            FileKind::Drm { .. } | FileKind::SyncFile { .. } => return Err(Errno::ESPIPE),
            #[cfg(feature = "bpf")]
            FileKind::Bpf { .. } => return Err(Errno::ESPIPE),
            #[cfg(feature = "drm")]
            FileKind::DmaBuf(ref mem) => {
                let mem = mem.clone();
                drop(f);
                return Kernel::dmabuf_llseek(&mem, offset, whence);
            }
            FileKind::Proc { ref data, .. } => data.len() as u64,
            #[cfg(feature = "selinux")]
            FileKind::Selinux(ref s) => s.data.len() as u64,
            FileKind::ProcDir { .. } => 0,
            FileKind::Inode {
                device: Some(Device::Fb(n)),
                ..
            } => self.fb_size(n),
            FileKind::Inode {
                device: Some(Device::Kmsg),
                ..
            } => {
                f.offset = self.kmsg_seek(offset, whence)?;
                return Ok(0);
            }
            FileKind::Inode {
                device: Some(Device::Loop(n)),
                ..
            } => self.loop_size(n),
            FileKind::Inode {
                device: Some(Device::Disk(p)),
                ..
            } => self.disk_size(p),
            FileKind::Inode {
                device: Some(_), ..
            } => return Ok(0),
            FileKind::Inode { ino, .. } => self.vfs.size(ino),
        };
        let base = match whence {
            seek::SEEK_SET => 0,
            seek::SEEK_CUR => f.offset,
            seek::SEEK_END => size,
            _ => return Err(Errno::EINVAL),
        };
        let new = (base as i64)
            .checked_add(offset as i64)
            .filter(|&n| n >= 0)
            .ok_or(Errno::EINVAL)?;
        f.offset = new as u64;
        Ok(new as u64)
    }

    // ---- opening and closing ----

    pub(super) fn sys_openat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path_ptr: u64,
        flags: u64,
        perm: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let path = self.read_path_arg(tid, path_ptr)?;
        self.open_path(tid, dirfd, path, flags, perm, host, 0)
    }

    /// `openat` on an already-copied path (`depth` counts /proc symlink hops).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_path(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: Vec<u8>,
        flags: u64,
        perm: u64,
        host: &mut dyn Host,
        depth: u32,
    ) -> SysResult {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let follow = flags & open::O_NOFOLLOW == 0;
        let (dirfd, path) = match Self::dev_alias(&path, follow) {
            Some(alias) => (at::AT_FDCWD as u64, alias),
            None => (dirfd, path),
        };
        let how = OpenWalk {
            start: self.start_place(tid, dirfd, &path)?,
            rules: Rules::default(),
        };
        self.open_walked(tid, how, path, flags, perm, host, depth)
    }

    /// Opens `path` walked from `how.start` under `how.rules` (`openat2(2)`'s, or none).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn open_walked(
        &mut self,
        tid: Tid,
        how: OpenWalk,
        path: Vec<u8>,
        flags: u64,
        perm: u64,
        host: &mut dyn Host,
        depth: u32,
    ) -> SysResult {
        // An open that waited on a FIFO looks its path up again; its place there is held
        // meanwhile, and given up if it is not taken back.
        if depth == 0 {
            self.fifo_open_begins(tid);
            let r = self.open_walked_once(tid, how, path, flags, perm, host, depth);
            self.fifo_open_ends();
            return r;
        }
        self.open_walked_once(tid, how, path, flags, perm, host, depth)
    }

    /// [`Kernel::open_walked`]'s work.
    #[allow(clippy::too_many_arguments)]
    fn open_walked_once(
        &mut self,
        tid: Tid,
        how: OpenWalk,
        path: Vec<u8>,
        flags: u64,
        perm: u64,
        host: &mut dyn Host,
        depth: u32,
    ) -> SysResult {
        let creating = flags & open::O_CREAT != 0;
        // open(2): with O_CREAT|O_EXCL a trailing symlink is never followed, so any name there
        // is EEXIST; with O_CREAT alone a dangling one's target is created.
        let follow = flags & open::O_NOFOLLOW == 0 && !(creating && flags & open::O_EXCL != 0);
        let (found, missing) =
            self.find_restricted(tid, how.start.clone(), &path, follow, how.rules)?;
        if missing.is_none()
            && let Place::Gen(g) = &found
        {
            self.last_magic_link(g, flags, how.rules)?;
            if creating {
                // A generated name is looked up when it is opened; one that is not there is
                // made or refused as its file system's type says.
                if let Err(Errno::ENOENT) = self.proc_lookup(&g.key, 0, 0) {
                    let name = g.key.rsplit(|&b| b == b'/').next().unwrap_or_default();
                    let dir = Place::Gen(GenLoc {
                        mnt: g.mnt,
                        key: crate::walk::parent_key(&g.key),
                    });
                    self.may_change(&dir, name, Change::Create)?;
                    return Err(Errno::ENOENT);
                }
                if flags & open::O_EXCL != 0 {
                    return Err(Errno::EEXIST);
                }
            }
            return self.proc_open(tid, g.clone(), flags, host, depth);
        }
        if flags & open::O_TMPFILE == open::O_TMPFILE {
            return Err(Errno::EOPNOTSUPP);
        }
        let acc = flags & open::O_ACCMODE;
        let now = Timespec::from_nanos(host.realtime_ns());
        let mut created = false;
        let mut canonical = None;
        let at = match (found, missing) {
            (Place::Vfs(at), None) if creating && flags & open::O_EXCL != 0 => {
                let _ = at;
                return Err(Errno::EEXIST);
            }
            (Place::Vfs(at), None) => {
                if creating && path.ends_with(b"/") {
                    return Err(Errno::EISDIR);
                }
                at
            }
            (Place::Gen(_), None) => unreachable!("a generated node is opened above"),
            (dir, Some(name)) if creating => {
                if path.ends_with(b"/") {
                    return Err(Errno::EISDIR);
                }
                let parent = self.may_change(&dir, &name, Change::Create)?;
                let (Loc { mnt, ino: parent }, name) = self.vfs.creation_target(parent, name)?;
                self.report_dir_change(tid, Loc { mnt, ino: parent }, &name, DirChange::Add);
                #[cfg(feature = "binder")]
                self.binderfs_may_create(parent, &name, true)?;
                #[cfg(feature = "bpf")]
                self.bpffs_may_create(parent, &name)?;
                let perm = (perm as u32) & !self.umask_of(tid) & 0o7777;
                created = true;
                #[cfg(feature = "selinux")]
                let label = self.sel_new_label(tid, parent, &name, SelClass::File)?;
                let ino = self.vfs.create(parent, &name, perm, now)?;
                self.own_new(tid, parent, ino);
                #[cfg(feature = "selinux")]
                self.sel_set_label(ino, label, now);
                self.report_made(tid, ino);
                let mut p = self.vfs.path_of(Loc { mnt, ino: parent });
                if p != b"/" {
                    p.push(b'/');
                }
                p.extend_from_slice(&name);
                canonical = Some(p);
                Loc { mnt, ino }
            }
            (_, Some(_)) => return Err(Errno::ENOENT),
        };
        let ino = at.ino;
        let inode = self.vfs.inode(ino);
        let is_dir = inode.is_dir();
        // A node `mknod` or the image made: a device by its number, or a FIFO (opened below).
        let special = match inode.node {
            Node::Special if flags & open::O_PATH == 0 => {
                Some((inode.mode & mode::S_IFMT, inode.rdev))
            }
            _ => None,
        };
        let mut device = match inode.node {
            Node::Device(d) => Some(d),
            Node::Symlink(_) if flags & open::O_PATH == 0 => return Err(Errno::ELOOP),
            Node::Socket if flags & open::O_PATH == 0 => return Err(Errno::ENXIO),
            // gk: a pin opens as no file here (Linux answers `EIO` for a program's, and shows a
            // map with type information as text).
            #[cfg(feature = "bpf")]
            Node::Bpf(_) if flags & open::O_PATH == 0 => return Err(Errno::EIO),
            _ => None,
        };
        let device_node = device.is_some()
            || special.is_some_and(|(ty, _)| ty == mode::S_IFCHR || ty == mode::S_IFBLK);
        if flags & open::O_DIRECTORY != 0 && !is_dir {
            return Err(Errno::ENOTDIR);
        }
        if is_dir
            && (acc != open::O_RDONLY || flags & open::O_CREAT != 0)
            && flags & open::O_PATH == 0
        {
            return Err(Errno::EISDIR);
        }
        if flags & open::O_PATH == 0 {
            // mount(2), MS_NODEV: the devices of such a mount are not opened (`EACCES`).
            if device_node
                && self
                    .vfs
                    .mounts
                    .has_flag(at.mnt, crate::vfs::mounts::flags::NODEV)
            {
                return Err(Errno::EACCES);
            }
            // open(2): EROFS for write access to a file of a read-only file system; a device or
            // a FIFO is opened for writing all the same.
            if device.is_none()
                && special.is_none()
                && (acc != open::O_RDONLY || flags & open::O_TRUNC != 0)
                && self.vfs.mounts.read_only(at.mnt)
            {
                return Err(Errno::EROFS);
            }
        }
        // Report-only (`refusals.rs`): what Linux's checks of the open would refuse; a file
        // this call made is not checked by its bits (gk: Linux skips them for a file the open
        // created), only by the policy.
        if flags & open::O_PATH == 0 {
            let trunc = flags & open::O_TRUNC != 0;
            let append = flags & open::O_APPEND != 0;
            self.report_open(tid, at, acc, (trunc, append), !created);
        }
        // A device is its driver's by number (ENXIO for a number none has).
        let mut fifo = false;
        match special {
            Some((mode::S_IFCHR, rdev)) => {
                device = Some(self.char_device(rdev).ok_or(Errno::ENXIO)?);
            }
            Some((mode::S_IFIFO, _)) => fifo = true,
            Some((mode::S_IFBLK, rdev)) => {
                device = Some(self.block_device(rdev).ok_or(Errno::ENXIO)?);
            }
            Some(_) => return Err(Errno::ENXIO),
            None => {}
        }
        // `/dev/kmsg` opened to read is a read of the whole log, asked as `syslog(2)` asks one;
        // an open to write only is not asked (Linux 6.18 seen). A descriptor keeps what its open
        // was allowed.
        if device == Some(Device::Kmsg) && flags & open::O_PATH == 0 && acc != open::O_WRONLY {
            self.syslog_check(tid, crate::kmsg::action::READ_ALL, false, host)?;
        }
        // A file this call created is empty already (Linux skips the truncate, and its event).
        if flags & open::O_TRUNC != 0
            && !created
            && acc != open::O_RDONLY
            && matches!(self.vfs.inode(ino).node, Node::File(_))
        {
            self.remove_privs(tid, ino, now);
            self.vfs.truncate(ino, 0, now)?;
        }
        let canonical = match canonical {
            Some(p) => p,
            None if is_dir => self.vfs.path_of(at),
            None => {
                let base = self.loc_of(&how.start).unwrap_or(ROOT_LOC);
                self.vfs.realpath(base, &path).unwrap_or(path)
            }
        };
        let kind = match device {
            _ if fifo => Some(self.fifo_open(tid, at, flags)?),
            Some(Device::HidRaw(n)) if flags & open::O_PATH == 0 => Some(self.hidraw_open(n, ino)?),
            #[cfg(feature = "evdev")]
            Some(Device::Input(n)) if flags & open::O_PATH == 0 => {
                Some(self.evdev_open(n, ino, host.monotonic_ns())?)
            }
            #[cfg(feature = "binder")]
            Some(Device::Binder(n)) if flags & open::O_PATH == 0 => {
                Some(self.binder_open(tid, n, ino)?)
            }
            #[cfg(feature = "binder")]
            Some(Device::BinderControl(_)) => None,
            #[cfg(feature = "ashmem")]
            Some(Device::Ashmem) if flags & open::O_PATH == 0 => Some(self.ashmem_open(ino)),
            #[cfg(feature = "drm")]
            Some(Device::DrmCard) if flags & open::O_PATH == 0 => Some(self.drm_open(false, ino)?),
            #[cfg(feature = "drm")]
            Some(Device::DrmRender) if flags & open::O_PATH == 0 => Some(self.drm_open(true, ino)?),
            #[cfg(feature = "drm")]
            Some(Device::DmaHeap) => None,
            Some(d) if flags & open::O_PATH == 0 => self.tty_open(tid, d, ino, flags, now)?,
            _ => None,
        }
        .unwrap_or(FileKind::Inode {
            mnt: at.mnt,
            ino,
            device,
        });
        let file = open_file(
            kind,
            flags & !(open::O_CREAT | open::O_EXCL | open::O_TRUNC | open::O_CLOEXEC),
            &canonical,
        );
        // `/dev/kmsg`: each open reads from the oldest record.
        if device == Some(Device::Kmsg) {
            file.borrow_mut().offset = self.kmsg.first();
        }
        if let Some(Device::Loop(n)) = device
            && flags & open::O_PATH == 0
        {
            self.loop_used(n);
        }
        self.vfs.retain(ino);
        self.hold_mount(&file);
        let fd =
            match self
                .fds(tid)
                .borrow_mut()
                .insert(file.clone(), flags & open::O_CLOEXEC != 0, 0)
            {
                Ok(fd) => fd,
                Err(e) => {
                    self.release_file(&file);
                    return Err(e);
                }
            };
        if flags & open::O_PATH == 0 {
            self.vfs.note(ino, crate::vfs::fsmask::IN_OPEN);
        }
        Ok(fd as u64)
    }

    pub(super) fn sys_close(&mut self, tid: Tid, fd: u64) -> SysResult {
        let slot = self.fds(tid).borrow_mut().remove(fd as i32)?;
        self.locks_fd_closed(self.posix_owner(tid), &slot.file);
        #[cfg(feature = "bpf")]
        self.bpf_closing(tid);
        self.release_file(&slot.file);
        #[cfg(feature = "bpf")]
        self.bpf_closing_done();
        Ok(0)
    }

    pub(super) fn sys_close_range(
        &mut self,
        tid: Tid,
        first: u64,
        last: u64,
        flags: u64,
    ) -> SysResult {
        const CLOSE_RANGE_UNSHARE: u64 = 2;
        const CLOSE_RANGE_CLOEXEC: u64 = 4;
        if first > last || flags & !(CLOSE_RANGE_UNSHARE | CLOSE_RANGE_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        // The caller's own table first, if it shares one (Linux copies it whole; gk).
        if flags & CLOSE_RANGE_UNSHARE != 0 {
            self.unshare_fds(tid);
        }
        let fds = self.fds(tid);
        let targets: Vec<i32> = fds
            .borrow()
            .iter()
            .map(|(fd, _)| fd)
            .filter(|&fd| (fd as u64) >= first && (fd as u64) <= last)
            .collect();
        for fd in targets {
            if flags & CLOSE_RANGE_CLOEXEC != 0 {
                if let Ok(slot) = fds.borrow_mut().slot_mut(fd) {
                    slot.cloexec = true;
                }
            } else {
                let slot = fds.borrow_mut().remove(fd);
                if let Ok(slot) = slot {
                    self.locks_fd_closed(self.posix_owner(tid), &slot.file);
                    #[cfg(feature = "bpf")]
                    self.bpf_closing(tid);
                    self.release_file(&slot.file);
                    #[cfg(feature = "bpf")]
                    self.bpf_closing_done();
                }
            }
        }
        Ok(0)
    }

    pub(super) fn sys_dup(&mut self, tid: Tid, fd: u64) -> SysResult {
        let fds = self.fds(tid);
        let file = fds.borrow().get(fd as i32)?;
        Ok(fds.borrow_mut().insert(file, false, 0)? as u64)
    }

    pub(super) fn sys_dup3(&mut self, tid: Tid, old: u64, new: u64, flags: u64) -> SysResult {
        if old == new || flags & !open::O_CLOEXEC != 0 {
            return Err(Errno::EINVAL);
        }
        let fds = self.fds(tid);
        let file = fds.borrow().get(old as i32)?;
        let replaced =
            fds.borrow_mut()
                .insert_at(new as i32, file, flags & open::O_CLOEXEC != 0)?;
        if let Some(r) = replaced {
            self.locks_fd_closed(self.posix_owner(tid), &r.file);
            #[cfg(feature = "bpf")]
            self.bpf_closing(tid);
            self.release_file(&r.file);
            #[cfg(feature = "bpf")]
            self.bpf_closing_done();
        }
        Ok(new)
    }

    pub(super) fn sys_fcntl(&mut self, tid: Tid, fd: u64, cmd: u64, arg: u64) -> SysResult {
        let fds = self.fds(tid);
        let file = fds.borrow().get(fd as i32)?;
        match cmd {
            fcntl::F_DUPFD | fcntl::F_DUPFD_CLOEXEC => {
                Ok(fds
                    .borrow_mut()
                    .insert(file, cmd == fcntl::F_DUPFD_CLOEXEC, arg as i32)?
                    as u64)
            }
            fcntl::F_GETFD => Ok(u64::from(fds.borrow_mut().slot_mut(fd as i32)?.cloexec)),
            fcntl::F_SETFD => {
                fds.borrow_mut().slot_mut(fd as i32)?.cloexec = arg & fcntl::FD_CLOEXEC != 0;
                Ok(0)
            }
            fcntl::F_GETFL => Ok(file.borrow().flags),
            fcntl::F_SETFL => {
                let changeable = open::O_APPEND
                    | open::O_NONBLOCK
                    | open::O_DIRECT
                    | open::O_NOATIME
                    | open::O_ASYNC;
                let mut f = file.borrow_mut();
                f.flags = (f.flags & !changeable) | (arg & changeable);
                Ok(0)
            }
            fcntl::F_GETLK
            | fcntl::F_SETLK
            | fcntl::F_SETLKW
            | super::flock::F_OFD_GETLK
            | super::flock::F_OFD_SETLK
            | super::flock::F_OFD_SETLKW => self.sys_fcntl_lock(tid, &file, cmd, arg),
            // Recorded, but SIGIO is never sent (signal-driven I/O is not modelled; nginx sets
            // it on its master/worker channels and does not depend on it).
            fcntl::F_SETOWN => {
                file.borrow_mut().owner = arg as i32;
                Ok(0)
            }
            fcntl::F_GETOWN => Ok(file.borrow().owner as i64 as u64),
            // fcntl(2): a pipe's capacity (either end); EBADF for anything else.
            fcntl::F_GETPIPE_SZ => match &file.borrow().kind {
                FileKind::Pipe { pipe, .. } => Ok(pipe.borrow().capacity as u64),
                _ => Err(Errno::EBADF),
            },
            fcntl::F_SETPIPE_SZ => {
                let pipe = match &file.borrow().kind {
                    FileKind::Pipe { pipe, .. } => pipe.clone(),
                    _ => return Err(Errno::EBADF),
                };
                self.pipe_set_size(tid, &pipe, arg)
            }
            fcntl::F_ADD_SEALS => self.add_seals(&file, arg),
            fcntl::F_GET_SEALS => self.get_seals(&file),
            _ => Err(Errno::EINVAL),
        }
    }

    pub(super) fn sys_ioctl(&mut self, tid: Tid, fd: u64, req: u64, arg: u64) -> SysResult {
        // The kernel takes `unsigned int cmd`: musl passes an `int`, sign-extended, so
        // `_IOR` requests (bit 31 set) arrive with the upper half set.
        let req = req & 0xffff_ffff;
        let file = self.file(tid, fd)?;
        // The display and input devices take every request but the generic
        // descriptor ones.
        if !matches!(
            req,
            ioctl::FIOCLEX | ioctl::FIONCLEX | ioctl::FIOASYNC | ioctl::FIONBIO
        ) {
            let kind = file.borrow().kind.clone();
            match kind {
                FileKind::HidRaw(h) => return self.hidraw_ioctl(tid, &h, req, arg),
                #[cfg(feature = "evdev")]
                FileKind::Evdev(o) => return self.evdev_ioctl(tid, &o, req, arg),
                FileKind::Userfaultfd(u) => return self.userfaultfd_ioctl(tid, &u, req, arg),
                #[cfg(feature = "binder")]
                FileKind::Binder { id, .. } => return self.binder_ioctl(tid, &file, id, req, arg),
                #[cfg(feature = "ashmem")]
                FileKind::Ashmem(a) => return self.ashmem_ioctl(tid, &a, req, arg),
                #[cfg(feature = "ashmem")]
                FileKind::Inode { device: None, .. }
                    if let Some(r) = self.memfd_ashmem_ioctl(&file, req) =>
                {
                    return r;
                }
                #[cfg(feature = "binder")]
                FileKind::Inode {
                    device: Some(Device::BinderControl(n)),
                    ..
                } => return self.binder_ctl_ioctl(tid, n, req, arg),
                FileKind::Inode {
                    device: Some(Device::Fb(n)),
                    ..
                } => return self.fb_ioctl(tid, n, req, arg),
                #[cfg(feature = "drm")]
                FileKind::Drm { id, .. } => return self.drm_ioctl(tid, id, req, arg),
                #[cfg(feature = "drm")]
                FileKind::DmaBuf(_) => return self.dmabuf_ioctl(tid, req, arg),
                #[cfg(feature = "drm")]
                FileKind::SyncFile { at, .. } => return self.sync_file_ioctl(tid, at, req, arg),
                #[cfg(feature = "drm")]
                FileKind::Inode {
                    device: Some(Device::DmaHeap),
                    ..
                } => return self.heap_ioctl(tid, req, arg),
                FileKind::Inode {
                    device: Some(Device::Loop(n)),
                    ..
                } => return self.loop_ioctl(tid, &file, n, req, arg),
                FileKind::Inode {
                    device: Some(Device::Disk(p)),
                    ..
                } => return self.disk_ioctl(tid, &file, p, req, arg),
                FileKind::Inode {
                    device: Some(Device::LoopControl),
                    ..
                } => return self.loop_control_ioctl(req, arg),
                _ => {}
            }
        }
        match req {
            ioctl::FIOCLEX | ioctl::FIONCLEX => {
                self.fds(tid).borrow_mut().slot_mut(fd as i32)?.cloexec = req == ioctl::FIOCLEX;
                Ok(0)
            }
            ioctl::FIOASYNC => {
                let on = self
                    .mm(tid)
                    .borrow()
                    .mem
                    .read_u32(arg)
                    .map_err(|_| Errno::EFAULT)?
                    != 0;
                let mut f = file.borrow_mut();
                if on {
                    f.flags |= open::O_ASYNC;
                } else {
                    f.flags &= !open::O_ASYNC;
                }
                Ok(0)
            }
            ioctl::FIONBIO => {
                let on = self
                    .mm(tid)
                    .borrow()
                    .mem
                    .read_u32(arg)
                    .map_err(|_| Errno::EFAULT)?
                    != 0;
                let mut f = file.borrow_mut();
                if on {
                    f.flags |= open::O_NONBLOCK;
                } else {
                    f.flags &= !open::O_NONBLOCK;
                }
                Ok(0)
            }
            _ if matches!(file.borrow().kind, FileKind::Tty { .. }) => {
                self.tty_ioctl(tid, &file, req, arg)
            }
            // Routes and interfaces, on a socket of any family (`sock_ioctl`).
            _ if super::ifioctl::is_interface_request(req)
                && matches!(
                    file.borrow().kind,
                    FileKind::Unix(_) | FileKind::Inet(_) | FileKind::Netlink(_)
                ) =>
            {
                self.interface_ioctl(tid, req, arg)
            }
            // The host's streams are captured, not terminals: every TTY request is ENOTTY.
            ioctl::TCGETS
            | ioctl::TCSETS
            | ioctl::TCSETSW
            | ioctl::TCSETSF
            | ioctl::TIOCGWINSZ
            | ioctl::TIOCSWINSZ
            | ioctl::TIOCGPGRP
            | ioctl::TIOCSPGRP
            | ioctl::TIOCSCTTY => Err(Errno::ENOTTY),
            ioctl::FIONREAD => match file.borrow().kind {
                FileKind::Inode {
                    ino, device: None, ..
                } => {
                    let left = self.vfs.size(ino).saturating_sub(file.borrow().offset);
                    crate::uaccess::write_u32(
                        self.mm(tid).borrow_mut().mem.as_mut(),
                        arg,
                        left.min(i32::MAX as u64) as u32,
                    )?;
                    Ok(0)
                }
                // Bytes (stream) or the next datagram's size waiting to be read.
                ref kind @ (FileKind::Unix(_)
                | FileKind::Inet(_)
                | FileKind::Pipe { .. }
                | FileKind::Inotify(_)) => {
                    let n = match kind {
                        FileKind::Unix(s) => s.borrow().readable_bytes(),
                        FileKind::Inet(s) => s.borrow().rx.len(),
                        FileKind::Pipe { pipe, .. } => pipe.borrow().buf.len(),
                        FileKind::Inotify(i) => i.borrow().pending_bytes(),
                        _ => 0,
                    };
                    crate::uaccess::write_u32(
                        self.mm(tid).borrow_mut().mem.as_mut(),
                        arg,
                        n.min(i32::MAX as usize) as u32,
                    )?;
                    Ok(0)
                }
                _ => Err(Errno::ENOTTY),
            },
            _ => Err(Errno::ENOTTY),
        }
    }

    // ---- directories and metadata ----

    pub(super) fn sys_getdents64(&mut self, tid: Tid, fd: u64, buf: u64, count: u64) -> SysResult {
        let file = self.file(tid, fd)?;
        let mut f = file.borrow_mut();
        // A directory lists `.`, `..`, then its names in byte order, so the last name returned
        // marks the position and the next call resumes after it. Names removed or created
        // meanwhile do not shift the rest: every name present throughout is returned exactly
        // once (readdir(3p); tmpfs keeps stable offsets for this, fs/libfs.c
        // `offset_readdir`), so `rm -rf` of a large directory removes everything. `/proc`
        // listings keep plain indices.
        let mut sorted = false;
        let entries = match &f.kind {
            FileKind::Inode { ino, .. } => {
                sorted = true;
                self.vfs.readdir(*ino)?
            }
            FileKind::ProcDir { path, .. } => {
                let crate::procfs::ProcNode::Dir(list) = self.proc_lookup(path, 0, 0)? else {
                    return Err(Errno::ENOTDIR);
                };
                let mut all = vec![
                    crate::vfs::DirEntry {
                        name: b".".to_vec(),
                        ino: 1,
                        dtype: wasmshim_linux_abi::consts::dtype::DT_DIR,
                    },
                    crate::vfs::DirEntry {
                        name: b"..".to_vec(),
                        ino: 1,
                        dtype: wasmshim_linux_abi::consts::dtype::DT_DIR,
                    },
                ];
                for (i, (name, dtype)) in list.into_iter().enumerate() {
                    all.push(crate::vfs::DirEntry {
                        name,
                        ino: 2 + i as u64,
                        dtype,
                    });
                }
                all
            }
            _ => return Err(Errno::ENOTDIR),
        };
        let mut index = match &f.dir_cursor {
            Some((at, last)) if sorted && *at == f.offset => {
                let last = dirent_key(last);
                entries.partition_point(|e| dirent_key(&e.name) <= last)
            }
            // A position set by `lseek` (`rewinddir`, `seekdir`) is an entry index.
            _ => usize::try_from(f.offset).unwrap_or(usize::MAX),
        };
        let mut out = Vec::new();
        let mut last = None;
        while let Some(e) = entries.get(index) {
            let len = Dirent64::reclen(e.name.len());
            if (out.len() + len) as u64 > count {
                if out.is_empty() {
                    return Err(Errno::EINVAL);
                }
                break;
            }
            let start = out.len();
            out.resize(start + len, 0);
            Dirent64::encode(&mut out[start..], e.ino, index as u64 + 1, e.dtype, &e.name);
            last = Some(&e.name);
            index += 1;
        }
        // At the end nothing moves: names created later still come after the cursor.
        if let Some(name) = last {
            f.offset = index as u64;
            f.dir_cursor = sorted.then(|| (f.offset, name.clone()));
        }
        drop(f);
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &out)?;
        Ok(out.len() as u64)
    }

    fn put_stat(&self, tid: Tid, buf: u64, st: &Stat) -> SysResult {
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &st.to_bytes())?;
        Ok(0)
    }

    /// `fstatat`'s and `statx`'s `struct stat` of `(dirfd, path)`.
    fn stat_at(&mut self, tid: Tid, dirfd: u64, path: u64, flags: u64) -> Result<Stat, Errno> {
        let follow = flags & at::AT_SYMLINK_NOFOLLOW == 0;
        Ok(match self.found_at(tid, dirfd, path, flags)? {
            Found::Gen(g) => self.proc_stat(tid, &g, follow)?,
            Found::Loc(at) => self.vfs.stat(at.ino),
            Found::Desc => self.file_stat(&self.file(tid, dirfd)?),
        })
    }

    pub(super) fn sys_fstat(&mut self, tid: Tid, fd: u64, buf: u64) -> SysResult {
        let file = self.file(tid, fd)?;
        let st = self.file_stat(&file);
        self.put_stat(tid, buf, &st)
    }

    pub(super) fn sys_newfstatat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        buf: u64,
        flags: u64,
    ) -> SysResult {
        let st = self.stat_at(tid, dirfd, path, flags)?;
        self.put_stat(tid, buf, &st)
    }

    pub(super) fn sys_statx(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        flags: u64,
        _mask: u64,
        buf: u64,
    ) -> SysResult {
        let st = self.stat_at(tid, dirfd, path, flags)?;
        let x = Statx {
            mask: Statx::STATX_BASIC_STATS,
            blksize: st.blksize as u32,
            nlink: st.nlink,
            uid: st.uid,
            gid: st.gid,
            mode: st.mode as u16,
            ino: st.ino,
            size: st.size as u64,
            blocks: st.blocks as u64,
            atime: st.atime,
            ctime: st.ctime,
            mtime: st.mtime,
            rdev_major: crate::vfs::decode_dev(st.rdev as u32).0,
            rdev_minor: crate::vfs::decode_dev(st.rdev as u32).1,
            dev_major: crate::vfs::decode_dev(st.dev as u32).0,
            dev_minor: crate::vfs::decode_dev(st.dev as u32).1,
            ..Statx::default()
        };
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &x.to_bytes())?;
        Ok(0)
    }

    /// `struct statfs` of `fs` into `buf`.
    fn put_statfs(&self, tid: Tid, buf: u64, fs: &FsStat) -> SysResult {
        let mut b = [0u8; 120];
        let fields: [u64; 7] = [
            fs.magic, 4096, fs.blocks, fs.bfree, fs.bfree, fs.files, fs.ffree,
        ];
        for (i, v) in fields.iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        b[64..72].copy_from_slice(&255u64.to_le_bytes()); // f_namelen
        b[72..80].copy_from_slice(&4096u64.to_le_bytes()); // f_frsize
        b[80..88].copy_from_slice(&fs.flags.to_le_bytes()); // f_flags
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &b)?;
        Ok(0)
    }

    /// What `statfs` says of the file system mount `mnt` shows: its type's magic number
    /// (statfs(2)), a tmpfs's size and what it holds in blocks of 4096 bytes and inodes, the
    /// image's file system fixed amounts, the others none; and the mount's flags.
    fn fs_stat(&self, mnt: crate::vfs::mounts::MntId) -> FsStat {
        use crate::vfs::mounts::{FsKind, SbOpts, flags};
        let mounts = &self.vfs.mounts;
        let (Some(m), Some(sb)) = (mounts.get(mnt), mounts.sb_of(mnt)) else {
            return FsStat::default();
        };
        let mut f = u64::from(m.flags) | ST_VALID;
        if sb.ro {
            f |= u64::from(flags::RDONLY);
        }
        let none = |magic| FsStat {
            magic,
            flags: f,
            ..FsStat::default()
        };
        match (sb.kind, &sb.opts) {
            (
                FsKind::Tmpfs,
                &SbOpts::Tmpfs {
                    size, nr_inodes, ..
                },
            ) => {
                let id = m.sb;
                let blocks = size / 4096;
                FsStat {
                    magic: TMPFS_MAGIC,
                    blocks,
                    bfree: blocks.saturating_sub(self.vfs.sb_use(id).bytes.div_ceil(4096)),
                    files: nr_inodes,
                    ffree: nr_inodes.saturating_sub(self.vfs.sb_use(id).inodes),
                    flags: f,
                }
            }
            (FsKind::Proc, _) => none(PROC_SUPER_MAGIC),
            (FsKind::Sysfs, _) => none(SYSFS_MAGIC),
            (FsKind::Devpts, _) => none(DEVPTS_SUPER_MAGIC),
            (FsKind::Selinuxfs, _) => none(SELINUX_MAGIC),
            (FsKind::Binderfs, _) => none(BINDERFS_SUPER_MAGIC),
            (FsKind::Cgroup2, _) => none(crate::cgroupfs::CGROUP2_SUPER_MAGIC),
            // `BPF_FS_MAGIC`.
            (FsKind::Bpf, _) => none(0xcafe_4a11),
            // In blocks of 4096 bytes, as `f_bsize` says.
            (
                FsKind::Ext4,
                &SbOpts::Ext4 {
                    block_size,
                    blocks,
                    free_blocks,
                    inodes,
                    free_inodes,
                    ..
                },
            ) => {
                let pages = |b: u64| b.saturating_mul(u64::from(block_size)) / 4096;
                FsStat {
                    magic: EXT4_SUPER_MAGIC,
                    blocks: pages(blocks),
                    bfree: pages(free_blocks),
                    files: u64::from(inodes),
                    ffree: u64::from(free_inodes),
                    flags: f,
                }
            }
            // In blocks of 4096 bytes too; nothing of an EROFS image is free.
            (
                FsKind::Erofs,
                &SbOpts::Erofs {
                    block_size,
                    blocks,
                    inodes,
                    ..
                },
            ) => FsStat {
                magic: EROFS_SUPER_MAGIC,
                blocks: blocks.saturating_mul(u64::from(block_size)) / 4096,
                bfree: 0,
                files: inodes,
                ffree: 0,
                flags: f,
            },
            _ => FsStat {
                magic: TMPFS_MAGIC,
                blocks: 1 << 20,
                bfree: 1 << 19,
                files: 1 << 16,
                ffree: 1 << 15,
                flags: f,
            },
        }
    }

    /// `statfs(path, buf)`: the file system the path is on (statfs(2): ENOENT, ENOTDIR,
    /// ELOOP, EFAULT...).
    pub(super) fn sys_statfs(&mut self, tid: Tid, path: u64, buf: u64) -> SysResult {
        let fs = match self.found_at(tid, at::AT_FDCWD as u64, path, 0)? {
            Found::Gen(g) => {
                self.proc_stat(tid, &g, true)?;
                self.fs_stat(g.mnt)
            }
            Found::Loc(at) => self.fs_stat(at.mnt),
            Found::Desc => self.fs_stat(crate::vfs::mounts::ROOT_MNT),
        };
        self.put_statfs(tid, buf, &fs)
    }

    pub(super) fn sys_fstatfs(&mut self, tid: Tid, fd: u64, buf: u64) -> SysResult {
        let file = self.file(tid, fd)?;
        let fs = match &file.borrow().kind {
            FileKind::ProcDir { mnt, .. }
            | FileKind::Proc { mnt, .. }
            | FileKind::Inode { mnt, .. } => self.fs_stat(*mnt),
            #[cfg(feature = "selinux")]
            FileKind::Selinux(s) if !matches!(s.node, crate::selinux::SelNode::Attr { .. }) => {
                FsStat {
                    magic: SELINUX_MAGIC,
                    ..FsStat::default()
                }
            }
            _ => self.fs_stat(crate::vfs::mounts::ROOT_MNT),
        };
        self.put_statfs(tid, buf, &fs)
    }

    pub(super) fn sys_readlinkat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        buf: u64,
        size: u64,
    ) -> SysResult {
        if (size as i64) <= 0 {
            return Err(Errno::EINVAL);
        }
        let flags = at::AT_SYMLINK_NOFOLLOW | at::AT_EMPTY_PATH;
        let ino = match self.found_at(tid, dirfd, path, flags)? {
            Found::Gen(g) => {
                // A link to a directory, from the caller's root (d_path).
                let rooted = match self.magic_link(&g.key) {
                    Some(Ok(crate::walk::MagicLink::Dir(at))) if self.roots_moved => {
                        Some(self.rooted_path(tid, at).0)
                    }
                    Some(Ok(crate::walk::MagicLink::Root)) if self.roots_moved => {
                        Some(self.rooted_path(tid, crate::vfs::ROOT_LOC).0)
                    }
                    _ => None,
                };
                let target = match rooted {
                    Some(t) => t,
                    None => {
                        let crate::procfs::ProcNode::Link(target) =
                            self.proc_lookup(&g.key, 0, 0)?
                        else {
                            return Err(Errno::EINVAL);
                        };
                        target
                    }
                };
                let n = target.len().min(size as usize);
                write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &target[..n])?;
                return Ok(n as u64);
            }
            Found::Loc(at) => at.ino,
            Found::Desc => return Err(Errno::EINVAL),
        };
        let target = self.vfs.readlink(ino)?;
        let n = target.len().min(size as usize);
        let data = target[..n].to_vec();
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &data)?;
        Ok(n as u64)
    }

    /// `faccessat2(dirfd, path, amode, flags)` (and `faccessat`, `access`: no flags). The file's
    /// permission bits, its access list and the capabilities that override them decide, as the
    /// caller's real ids with the capabilities `access(2)` gives them, or its file system ids and
    /// effective capabilities with `AT_EACCESS`; search permission on each directory of the path;
    /// then, with the `selinux` feature, the policy. `F_OK` asks only that the file is there. A
    /// file of a generated file system (`/proc`, `/sys`) is not checked but for `EROFS`.
    pub(super) fn sys_faccessat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        amode: u64,
        flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        #[cfg(not(feature = "selinux"))]
        let _ = host;
        if amode & !(access::R_OK | access::W_OK | access::X_OK) != 0
            || flags & !(at::AT_EACCESS | at::AT_SYMLINK_NOFOLLOW | at::AT_EMPTY_PATH) != 0
        {
            return Err(Errno::EINVAL);
        }
        let ids = if flags & at::AT_EACCESS != 0 {
            crate::dac::As::Fs
        } else {
            crate::dac::As::Real
        };
        let rules = Rules {
            search: Some(ids),
            ..Rules::default()
        };
        let follow = flags & at::AT_SYMLINK_NOFOLLOW == 0;
        let at = match self.found_at_by(tid, dirfd, path, flags, rules)? {
            // A magic link (`/proc/self/fd/<n>`, `exe`, and `/dev/stdin` through it) is answered
            // for the file it leads to, as Linux follows it.
            Found::Gen(g) if follow && let Some(l) = self.proc_link_loc(tid, &g)? => l,
            Found::Gen(g) => {
                self.proc_stat(tid, &g, follow)?;
                // access(2): EROFS for write access on a read-only file system.
                if amode & access::W_OK != 0 && self.vfs.mounts.read_only(g.mnt) {
                    return Err(Errno::EROFS);
                }
                return Ok(0);
            }
            Found::Loc(at) => at,
            Found::Desc => return Err(Errno::EBADF),
        };
        let i = self.vfs.inode(at.ino);
        // access(2): a regular file on a noexec mount is not executable (EACCES); EROFS for
        // write access to a file (not a device, FIFO or socket) on a read-only file system: before
        // the permission bits where the file system is read-only, after them where only the mount
        // is (a read-only bind mount), as a reference machine (Linux 6.12) answered.
        if amode & access::X_OK != 0
            && matches!(i.node, Node::File(_))
            && self
                .vfs
                .mounts
                .has_flag(at.mnt, crate::vfs::mounts::flags::NOEXEC)
        {
            return Err(Errno::EACCES);
        }
        let rofs = amode & access::W_OK != 0
            && matches!(i.node, Node::File(_) | Node::Dir(_) | Node::Symlink(_));
        if rofs && self.vfs.mounts.fs_read_only(at.mnt) {
            return Err(Errno::EROFS);
        }
        let want = amode as u32;
        if want != 0 && !self.dac_permits(&self.dac_subject(tid, ids), at.ino, want) {
            return Err(Errno::EACCES);
        }
        if rofs && self.vfs.mounts.read_only(at.mnt) {
            return Err(Errno::EROFS);
        }
        if want == 0 {
            return Ok(0);
        }
        #[cfg(feature = "selinux")]
        self.sel_access(tid, at.ino, want, host)?;
        Ok(0)
    }

    pub(super) fn sys_mkdirat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        perm: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        // An existing path (including "/", which has no parent entry) is EEXIST.
        let full = self.read_path_arg(tid, path)?;
        let exists = match self.find_at(tid, dirfd, &full, false) {
            Ok(Place::Vfs(_)) => true,
            Ok(Place::Gen(g)) => self.proc_lookup(&g.key, 0, 0).is_ok(),
            Err(_) => false,
        };
        if exists {
            return Err(Errno::EEXIST);
        }
        let (place, name) = self.find_parent(tid, dirfd, &full, Rules::default())?;
        if let Some((here, g)) = self.cgroup_dir(&place) {
            let perm = (perm as u32) & !self.umask_of(tid) & 0o7777;
            return self.cgroup_mkdir(tid, &here, g, &name, perm).map(|()| 0);
        }
        let parent = self.may_change(&place, &name, Change::Mkdir)?;
        let dir = parent.ino;
        self.report_dir_change(tid, parent, &name, DirChange::Add);
        #[cfg(feature = "binder")]
        self.binderfs_may_create(dir, &name, false)?;
        let perm = (perm as u32) & !self.umask_of(tid) & 0o7777;
        let now = Timespec::from_nanos(host.realtime_ns());
        #[cfg(feature = "selinux")]
        let label = self.sel_new_label(tid, dir, &name, SelClass::Dir)?;
        let _ino = self.vfs.mkdir(dir, &name, perm, now)?;
        self.own_new(tid, dir, _ino);
        #[cfg(feature = "selinux")]
        self.sel_set_label(_ino, label, now);
        self.report_made(tid, _ino);
        Ok(0)
    }

    pub(super) fn sys_mknodat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        kind: u64,
        dev: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        // mknod(2): a regular file (type 0 too) or a FIFO, which needs no privilege, or a
        // character or block device, by root; a socket is not made here (EPERM); any other
        // type is EINVAL.
        let ty = (kind as u32) & mode::S_IFMT;
        match ty {
            0 | mode::S_IFREG | mode::S_IFIFO | mode::S_IFCHR | mode::S_IFBLK => {}
            mode::S_IFSOCK => return Err(Errno::EPERM),
            _ => return Err(Errno::EINVAL),
        }
        let (parent, name) = self.parent_at(tid, dirfd, path, Change::Mknod)?;
        self.report_dir_change(tid, parent, &name, DirChange::Add);
        let device = ty == mode::S_IFCHR || ty == mode::S_IFBLK;
        if device && !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_MKNOD) {
            return Err(Errno::EPERM);
        }
        let rdev = crate::vfs::decode_dev(dev as u32);
        let dir = parent.ino;
        #[cfg(feature = "bpf")]
        self.bpffs_may_create(dir, &name)?;
        #[cfg(feature = "binder")]
        self.binderfs_may_create(dir, &name, false)?;
        let perm = (kind as u32) & !self.umask_of(tid) & 0o7777;
        let now = Timespec::from_nanos(host.realtime_ns());
        #[cfg(feature = "selinux")]
        let class = match ty {
            mode::S_IFIFO => SelClass::FifoFile,
            mode::S_IFCHR => SelClass::ChrFile,
            mode::S_IFBLK => SelClass::BlkFile,
            _ => SelClass::File,
        };
        #[cfg(feature = "selinux")]
        let label = self.sel_new_label(tid, dir, &name, class)?;
        let _ino = if ty == mode::S_IFIFO || device {
            let rdev = if device { rdev } else { (0, 0) };
            self.vfs.mknod(dir, &name, ty, perm, rdev, now)?
        } else {
            self.vfs.create(dir, &name, perm, now)?
        };
        self.own_new(tid, dir, _ino);
        #[cfg(feature = "selinux")]
        self.sel_set_label(_ino, label, now);
        self.report_made(tid, _ino);
        Ok(0)
    }

    pub(super) fn sys_unlinkat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        // unlinkat(2): EINVAL for any flag but AT_REMOVEDIR.
        if flags & !at::AT_REMOVEDIR != 0 {
            return Err(Errno::EINVAL);
        }
        let full = self.read_path_arg(tid, path)?;
        let (place, name) = self.find_parent(tid, dirfd, &full, Rules::default())?;
        if let Some((here, g)) = self.cgroup_dir(&place) {
            let rmdir = flags & at::AT_REMOVEDIR != 0;
            return self.cgroup_remove(&here, g, &name, rmdir).map(|()| 0);
        }
        let parent = self.may_change(&place, &name, Change::Remove)?;
        let dir = parent.ino;
        self.report_dir_change(tid, parent, &name, DirChange::Remove);
        // The name's type is checked before whether a mount is on it.
        if let Ok(ino) = self.vfs.lookup(dir, &name) {
            match (self.vfs.inode(ino).is_dir(), flags & at::AT_REMOVEDIR != 0) {
                (true, false) => return Err(Errno::EISDIR),
                (false, true) => return Err(Errno::ENOTDIR),
                _ => {}
            }
        }
        self.not_a_mountpoint(tid, parent, &name)?;
        let gone = self.vfs.lookup(dir, &name).ok();
        #[cfg(feature = "binder")]
        self.binderfs_may_unlink(dir, &name, flags & at::AT_REMOVEDIR != 0)?;
        let now = Timespec::from_nanos(host.realtime_ns());
        self.vfs
            .remove(dir, &name, flags & at::AT_REMOVEDIR != 0, now)?;
        self.detach_mounts_on(gone);
        self.reap_dirs();
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_renameat2(
        &mut self,
        tid: Tid,
        odirfd: u64,
        opath: u64,
        ndirfd: u64,
        npath: u64,
        flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        if flags & !RENAME_NOREPLACE != 0 {
            return Err(Errno::EINVAL);
        }
        let (opath, npath) = (
            self.read_path_arg(tid, opath)?,
            self.read_path_arg(tid, npath)?,
        );
        let (oparent, oname) = self.find_parent(tid, odirfd, &opath, Rules::default())?;
        let (nparent, nname) = self.find_parent(tid, ndirfd, &npath, Rules::default())?;
        // rename(2): EXDEV "oldpath and newpath are not on the same mounted filesystem".
        if oparent.mnt() != nparent.mnt() {
            return Err(Errno::EXDEV);
        }
        // Both names are looked up before either change is refused: a name a generated
        // directory lacks is ENOENT first.
        let old = self.may_change(&oparent, &oname, Change::Remove);
        let new = self.may_change(&nparent, &nname, Change::RenameTo);
        for r in [&old, &new] {
            if let Err(Errno::ENOENT) = r {
                return Err(Errno::ENOENT);
            }
        }
        let (oparent, nparent) = (old?, new?);
        self.report_dir_change(tid, oparent, &oname, DirChange::RenameFrom);
        self.report_dir_change(tid, nparent, &nname, DirChange::RenameTo);
        self.not_a_mountpoint(tid, oparent, &oname)?;
        self.not_a_mountpoint(tid, nparent, &nname)?;
        let (odir, ndir) = (oparent.ino, nparent.ino);
        #[cfg(feature = "binder")]
        self.binderfs_may_rename(odir, &oname, ndir, &nname)?;
        if flags & RENAME_NOREPLACE != 0 && self.vfs.lookup(ndir, &nname).is_ok() {
            return Err(Errno::EEXIST);
        }
        let now = Timespec::from_nanos(host.realtime_ns());
        let replaced = self.vfs.lookup(ndir, &nname).ok();
        self.vfs.rename(odir, &oname, ndir, &nname, now)?;
        self.detach_mounts_on(replaced);
        self.reap_dirs();
        Ok(0)
    }

    pub(super) fn sys_symlinkat(
        &mut self,
        tid: Tid,
        target: u64,
        dirfd: u64,
        path: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let target = self.read_path_arg(tid, target)?;
        if target.is_empty() {
            return Err(Errno::ENOENT);
        }
        let (parent, name) = self.parent_at(tid, dirfd, path, Change::Symlink)?;
        self.report_dir_change(tid, parent, &name, DirChange::Add);
        let dir = parent.ino;
        #[cfg(feature = "binder")]
        self.binderfs_may_create(dir, &name, false)?;
        let now = Timespec::from_nanos(host.realtime_ns());
        #[cfg(feature = "selinux")]
        let label = self.sel_new_label(tid, dir, &name, SelClass::LnkFile)?;
        let _ino = self.vfs.symlink(dir, &name, &target, now)?;
        self.own_new(tid, dir, _ino);
        #[cfg(feature = "selinux")]
        self.sel_set_label(_ino, label, now);
        self.report_made(tid, _ino);
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_linkat(
        &mut self,
        tid: Tid,
        odirfd: u64,
        opath: u64,
        ndirfd: u64,
        npath: u64,
        flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let follow = if flags & at::AT_SYMLINK_FOLLOW != 0 {
            0
        } else {
            at::AT_SYMLINK_NOFOLLOW
        };
        let old = self
            .lookup_at(tid, odirfd, opath, follow | (flags & at::AT_EMPTY_PATH))?
            .ok_or(Errno::EPERM)?;
        let (parent, name) = self.parent_at(tid, ndirfd, npath, Change::Link)?;
        self.report_dir_change(tid, parent, &name, DirChange::Add);
        // link(2): EXDEV "oldpath and newpath are not on the same mounted filesystem".
        if parent.mnt != old.mnt {
            return Err(Errno::EXDEV);
        }
        let (ino, dir) = (old.ino, parent.ino);
        #[cfg(feature = "binder")]
        self.binderfs_may_link(ino, dir)?;
        let now = Timespec::from_nanos(host.realtime_ns());
        self.vfs.link(ino, dir, &name, now).map(|_| 0)
    }

    /// rmdir(2), unlink(2), rename(2): `EBUSY` for a name in `dir` that a mount of the caller's
    /// namespace is attached at. A mount on it in another namespace does not make it busy: it
    /// is taken away when the name is ([`Self::detach_mounts_on`]), as Linux does.
    fn not_a_mountpoint(&self, tid: Tid, dir: Loc, name: &[u8]) -> Result<(), Errno> {
        let ns = self.procs[&self.pid_of(tid)].mnt_ns;
        match self.vfs.lookup(dir.ino, name) {
            Ok(ino)
                if name != b"."
                    && name != b".."
                    && self.vfs.mounts.is_local_mountpoint_inode(ino, ns) =>
            {
                Err(Errno::EBUSY)
            }
            _ => Ok(()),
        }
    }

    /// After a name was removed or replaced: the mounts still attached on the inode it named,
    /// all in other namespaces ([`Self::not_a_mountpoint`]), taken out of their trees with
    /// what is under them, as `umount2(MNT_DETACH)` takes them, unless the inode still has a name.
    fn detach_mounts_on(&mut self, ino: Option<Ino>) {
        let Some(ino) = ino else { return };
        // Linux attaches a mount to a name (gk), this tree to an inode: an inode that keeps a name
        // (a directory renamed onto itself; a file's other hard link) keeps its mounts.
        if self.vfs.exists(ino) {
            let i = self.vfs.inode(ino);
            let named = if i.is_dir() {
                !self.vfs.is_dead_dir(ino)
            } else {
                i.nlink > 0
            };
            if named {
                return;
            }
        }
        let on: Vec<crate::vfs::mounts::MntId> = self.vfs.mounts.mounts_on_inode(ino).collect();
        if on.is_empty() {
            return;
        }
        for m in on {
            self.vfs.mounts.detach(m);
        }
        self.reap_mounts();
        self.object_changed(crate::objects::MOUNT_TABLE);
    }

    /// The inode descriptor `fd` holds, for a change to it (`EROFS` on a read-only mount).
    fn fd_ino(&self, tid: Tid, fd: u64) -> Result<Option<Ino>, Errno> {
        Ok(match self.file(tid, fd)?.borrow().kind {
            FileKind::Inode { mnt, ino, .. } => Some(self.changeable(Loc { mnt, ino })?),
            _ => None,
        })
    }

    /// `at`'s inode, for a change to its attributes or contents: `EROFS` on a read-only
    /// mount or file system.
    fn changeable(&self, at: Loc) -> Result<Ino, Errno> {
        if self.vfs.mounts.read_only(at.mnt) {
            return Err(Errno::EROFS);
        }
        Ok(at.ino)
    }

    pub(super) fn sys_fchmod(
        &mut self,
        tid: Tid,
        fd: u64,
        perm: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        if let Some(ino) = self.fd_ino(tid, fd)? {
            self.chmod_allowed(ino, perm)?;
            let now = Timespec::from_nanos(host.realtime_ns());
            self.vfs.chmod(ino, perm as u32, now);
        } else if let Some(node) = self.cgroup_fd_node(tid, fd)? {
            self.cgroup_chmod(node, perm as u32)?;
        }
        Ok(0)
    }

    pub(super) fn sys_fchmodat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        perm: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let found = self.found_at(tid, dirfd, path, 0)?;
        if let Some(node) = self.cgroup_found(&found)? {
            return self.cgroup_chmod(node, perm as u32).map(|()| 0);
        }
        let at = self.loc_found(found)?.ok_or(Errno::EBADF)?;
        let ino = self.changeable(at)?;
        self.chmod_allowed(ino, perm)?;
        let now = Timespec::from_nanos(host.realtime_ns());
        self.vfs.chmod(ino, perm as u32, now);
        Ok(0)
    }

    /// `fchmodat2(dirfd, path, mode, flags)`: `fchmodat` with the flags it never had
    /// (`AT_SYMLINK_NOFOLLOW`, `AT_EMPTY_PATH`; anything else `EINVAL`). A link itself has no
    /// mode to change: with `AT_SYMLINK_NOFOLLOW` on one, `EOPNOTSUPP`, as on Linux's file
    /// systems.
    pub(super) fn sys_fchmodat2(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        perm: u64,
        flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        if flags & !(at::AT_SYMLINK_NOFOLLOW | at::AT_EMPTY_PATH) != 0 {
            return Err(Errno::EINVAL);
        }
        let found = self.found_at(tid, dirfd, path, flags)?;
        if let Some(node) = self.cgroup_found(&found)? {
            return self.cgroup_chmod(node, perm as u32).map(|()| 0);
        }
        let at = self.loc_found(found)?.ok_or(Errno::EBADF)?;
        let ino = at.ino;
        if self.vfs.stat(ino).mode & mode::S_IFMT == mode::S_IFLNK {
            return Err(Errno::EOPNOTSUPP);
        }
        self.changeable(at)?;
        self.chmod_allowed(ino, perm)?;
        let now = Timespec::from_nanos(host.realtime_ns());
        self.vfs.chmod(ino, perm as u32, now);
        Ok(0)
    }

    pub(super) fn sys_fchown(
        &mut self,
        tid: Tid,
        fd: u64,
        uid: u64,
        gid: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        if let Some(ino) = self.fd_ino(tid, fd)? {
            let now = Timespec::from_nanos(host.realtime_ns());
            self.vfs.chown(ino, uid as u32, gid as u32, now);
        } else if let Some(node) = self.cgroup_fd_node(tid, fd)? {
            self.cgroup_chown(node, uid as u32, gid as u32)?;
        }
        Ok(0)
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_fchownat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        uid: u64,
        gid: u64,
        flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let found = self.found_at(tid, dirfd, path, flags)?;
        if let Some(node) = self.cgroup_found(&found)? {
            return self.cgroup_chown(node, uid as u32, gid as u32).map(|()| 0);
        }
        let at = self.loc_found(found)?.ok_or(Errno::EBADF)?;
        let ino = self.changeable(at)?;
        let now = Timespec::from_nanos(host.realtime_ns());
        self.vfs.chown(ino, uid as u32, gid as u32, now);
        Ok(0)
    }

    pub(super) fn sys_utimensat(
        &mut self,
        tid: Tid,
        dirfd: u64,
        path: u64,
        times: u64,
        flags: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let ino = if path == 0 {
            self.fd_ino(tid, dirfd)?
        } else {
            match self.lookup_at(tid, dirfd, path, flags)? {
                Some(at) => Some(self.changeable(at)?),
                None => None,
            }
        };
        let Some(ino) = ino else { return Ok(0) };
        let now = Timespec::from_nanos(host.realtime_ns());
        let (atime, mtime) = if times == 0 {
            (Some(now), Some(now))
        } else {
            let raw: [u8; 32] = read_array(self.mm(tid).borrow_mut().mem.as_mut(), times)?;
            let pick = |b: &[u8]| {
                let t = Timespec::from_bytes(b.try_into().unwrap_or(&[0; 16]));
                match t.nsec {
                    UTIME_NOW => Ok(Some(now)),
                    UTIME_OMIT => Ok(None),
                    n if (0..1_000_000_000).contains(&n) => Ok(Some(t)),
                    _ => Err(Errno::EINVAL),
                }
            };
            (pick(&raw[..16])?, pick(&raw[16..])?)
        };
        self.vfs.set_times(ino, atime, mtime, now);
        Ok(0)
    }

    pub(super) fn sys_truncate(
        &mut self,
        tid: Tid,
        path: u64,
        len: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let at = self
            .lookup_at(tid, at::AT_FDCWD as u64, path, 0)?
            .ok_or(Errno::EINVAL)?;
        let ino = self.changeable(at)?;
        if (len as i64) < 0 {
            return Err(Errno::EINVAL);
        }
        let now = Timespec::from_nanos(host.realtime_ns());
        self.remove_privs(tid, ino, now);
        self.vfs.truncate(ino, len, now).map(|_| 0)
    }

    pub(super) fn sys_ftruncate(
        &mut self,
        tid: Tid,
        fd: u64,
        len: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        let file = self.file(tid, fd)?;
        let f = file.borrow();
        let FileKind::Inode {
            ino, device: None, ..
        } = f.kind
        else {
            return Err(Errno::EINVAL);
        };
        if !writable(&f) || (len as i64) < 0 {
            return Err(Errno::EINVAL);
        }
        let now = Timespec::from_nanos(host.realtime_ns());
        self.remove_privs(tid, ino, now);
        self.vfs.truncate(ino, len, now).map(|_| 0)
    }

    pub(super) fn sys_getcwd(&mut self, tid: Tid, buf: u64, size: u64) -> SysResult {
        // getcwd(2): ENOENT "The current working directory has been unlinked."
        if self.vfs.is_dead_dir(self.cwd(tid).ino) {
            return Err(Errno::ENOENT);
        }
        let mut path = self.cwd_path(tid);
        path.push(0);
        if (size as usize) < path.len() {
            return Err(Errno::ERANGE);
        }
        write_bytes(self.mm(tid).borrow_mut().mem.as_mut(), buf, &path)?;
        Ok(path.len() as u64)
    }

    pub(super) fn sys_chdir(&mut self, tid: Tid, path: u64) -> SysResult {
        let to = self
            .lookup_at(tid, at::AT_FDCWD as u64, path, 0)?
            .unwrap_or(ROOT_LOC);
        if !self.vfs.inode(to.ino).is_dir() {
            return Err(Errno::ENOTDIR);
        }
        self.set_cwd(tid, to);
        Ok(0)
    }

    pub(super) fn sys_fchdir(&mut self, tid: Tid, fd: u64) -> SysResult {
        let to = self.dir_loc(tid, fd)?;
        self.set_cwd(tid, to);
        Ok(0)
    }

    /// Moves the caller's process to directory `to`; the old one may have been removed.
    fn set_cwd(&mut self, tid: Tid, to: Loc) {
        let pid = self.pid_of(tid);
        if let Some(p) = self.procs.get_mut(&pid) {
            p.cwd = to;
        }
        self.reap_dirs();
    }

    pub(super) fn sys_umask(&mut self, tid: Tid, mask: u64) -> SysResult {
        let pid = self.pid_of(tid);
        let p = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        let old = p.umask;
        p.umask = (mask as u32) & 0o777;
        Ok(u64::from(old))
    }

    /// Readiness of a description at `now`: (readable, writable, hang-up, error, priority).
    fn readiness(&self, file: &FileRef, now: u64) -> (bool, bool, bool, bool, bool) {
        use crate::objects::{EPOLLERR, EPOLLHUP, EPOLLIN, EPOLLOUT, EPOLLPRI};
        let (ev, _) = self.poll_events(file, now);
        (
            ev & EPOLLIN != 0,
            ev & EPOLLOUT != 0,
            ev & EPOLLHUP != 0,
            ev & EPOLLERR != 0,
            ev & EPOLLPRI != 0,
        )
    }

    /// Reads an optional relative timeout; `Ok(None)` means "wait forever".
    pub(crate) fn read_timeout(
        &mut self,
        tid: Tid,
        ptr: u64,
        host: &mut dyn Host,
    ) -> Result<Option<u64>, Errno> {
        if ptr == 0 {
            return Ok(None);
        }
        let ts = Timespec::from_bytes(&read_array(self.mm(tid).borrow_mut().mem.as_mut(), ptr)?);
        let ns = ts.to_nanos_saturating().ok_or(Errno::EINVAL)?;
        // Fixed at the call's first entry: wake-ups that find nothing never extend it.
        let now = host.monotonic_ns();
        Ok(self.restart_deadline(tid, Some(ns), now))
    }

    /// `ppoll(fds, nfds, timeout, sigmask)`: blocks (restartably) until a description changes or
    /// a watched timer expires ([`Kernel::wait_objects`]).
    pub(super) fn sys_ppoll(
        &mut self,
        tid: Tid,
        fds_ptr: u64,
        nfds: u64,
        tmo: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        if nfds > 1024 {
            return Err(Errno::EINVAL);
        }
        let mm = self.mm(tid);
        let raw = read_bytes(mm.borrow_mut().mem.as_mut(), fds_ptr, 8 * nfds as usize)?;
        let mut out = raw.clone();
        let mut ready = 0;
        let mut wait = ObjectWait::default();
        let now = host.monotonic_ns();
        for i in 0..nfds as usize {
            let fd =
                i32::from_le_bytes([raw[8 * i], raw[8 * i + 1], raw[8 * i + 2], raw[8 * i + 3]]);
            let events = u16::from_le_bytes([raw[8 * i + 4], raw[8 * i + 5]]);
            let revents = if fd < 0 {
                0
            } else {
                match self.fds(tid).borrow().get(fd) {
                    Ok(file) => {
                        // poll(2): what it asked for, and errors and hang-ups always (the poll
                        // bits are epoll's low ones).
                        let (ev, _) = self.poll_events(&file, now);
                        let r = ev & crate::objects::EPOLLIN != 0;
                        wait.watch(self, &file, now, !r && events & POLLIN != 0);
                        (ev as u16) & (events | POLLERR | POLLHUP)
                    }
                    Err(_) => POLLNVAL,
                }
            };
            if revents != 0 {
                ready += 1;
            }
            out[8 * i + 6..8 * i + 8].copy_from_slice(&revents.to_le_bytes());
        }
        let deadline = self.read_timeout(tid, tmo, host)?;
        if ready == 0 && deadline.is_none_or(|d| d > now) {
            return Err(self.wait_objects(wait, deadline));
        }
        write_bytes(mm.borrow_mut().mem.as_mut(), fds_ptr, &out)?;
        Ok(ready)
    }

    /// `pselect6`'s last argument: a pointer to `{ const sigset_t *ss; size_t ss_len; }`
    /// (null: no mask). Returns the mask pointer and its size.
    pub(super) fn pselect6_mask(&self, tid: Tid, arg: u64) -> Result<(u64, u64), Errno> {
        if arg == 0 {
            return Ok((0, 0));
        }
        let raw: [u8; 16] = read_array(self.mm(tid).borrow_mut().mem.as_mut(), arg)?;
        let word = |at: usize| u64::from_le_bytes(raw[at..at + 8].try_into().unwrap_or_default());
        Ok((word(0), word(8)))
    }

    /// `pselect6(nfds, readfds, writefds, exceptfds, timeout, sigmask)`.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn sys_pselect6(
        &mut self,
        tid: Tid,
        nfds: u64,
        rset: u64,
        wset: u64,
        eset: u64,
        tmo: u64,
        host: &mut dyn Host,
    ) -> SysResult {
        if nfds > 1024 {
            return Err(Errno::EINVAL);
        }
        let words = nfds.div_ceil(64) as usize;
        let mm = self.mm(tid);
        let read_set = |mm: &mut crate::mm::AddressSpace, p: u64| -> Result<Vec<u64>, Errno> {
            if p == 0 {
                return Ok(vec![0; words]);
            }
            (0..words)
                .map(|w| crate::uaccess::read_u64(mm.mem.as_mut(), p + 8 * w as u64))
                .collect()
        };
        let (r_in, w_in, e_in) = {
            let mut m = mm.borrow_mut();
            (
                read_set(&mut m, rset)?,
                read_set(&mut m, wset)?,
                read_set(&mut m, eset)?,
            )
        };
        let (mut r_out, mut w_out, mut e_out) =
            (vec![0u64; words], vec![0u64; words], vec![0u64; words]);
        let mut ready = 0;
        let mut wait = ObjectWait::default();
        let now = host.monotonic_ns();
        for fd in 0..nfds as usize {
            let (w, b) = (fd / 64, 1u64 << (fd % 64));
            // select(2): EBADF for a closed descriptor in any set; `exceptfds` reports
            // exceptional conditions (`POLLPRI`).
            if (r_in[w] | w_in[w] | e_in[w]) & b == 0 {
                continue;
            }
            let file = self.fds(tid).borrow().get(fd as i32)?;
            let (readable, writable, hup, _, pri) = self.readiness(&file, now);
            if e_in[w] & b != 0 && pri {
                e_out[w] |= b;
                ready += 1;
            }
            wait.watch(self, &file, now, !readable && r_in[w] & b != 0);
            if r_in[w] & b != 0 && (readable || hup) {
                r_out[w] |= b;
                ready += 1;
            }
            if w_in[w] & b != 0 && writable {
                w_out[w] |= b;
                ready += 1;
            }
        }
        let deadline = self.read_timeout(tid, tmo, host)?;
        if ready == 0 && deadline.is_none_or(|d| d > now) {
            return Err(self.wait_objects(wait, deadline));
        }
        let mut m = mm.borrow_mut();
        for (p, set) in [(rset, &r_out), (wset, &w_out), (eset, &e_out)] {
            if p != 0 {
                for (w, v) in set.iter().enumerate() {
                    write_u64(m.mem.as_mut(), p + 8 * w as u64, *v)?;
                }
            }
        }
        Ok(ready)
    }
}

impl Kernel {
    /// Called whenever a descriptor reference to `file` is dropped. When it was the last
    /// reference (the description closes), inodes lose an open count and pipe ends close.
    pub(crate) fn release_file(&mut self, file: &FileRef) {
        #[cfg(feature = "binder")]
        self.binder_flush(file);
        if std::rc::Rc::strong_count(file) != 1 {
            return;
        }
        // Its OFD and `flock` locks go, on its inode or the anonymous one.
        self.locks_description_closed(file);
        let kind = file.borrow().kind.clone();
        match kind {
            FileKind::Inode { ino, device, .. } => {
                // Its mount is forgotten, if it was the last use, once the inode is released
                // (`reap_dirs`).
                self.unhold_mount(file);
                let wrote = file.borrow().flags & open::O_ACCMODE != open::O_RDONLY;
                let path_only = file.borrow().flags & open::O_PATH != 0;
                if !path_only {
                    if let Some(Device::Loop(n)) = device {
                        self.loop_unused(n);
                    }
                    self.vfs.note(
                        ino,
                        if wrote {
                            crate::vfs::fsmask::IN_CLOSE_WRITE
                        } else {
                            crate::vfs::fsmask::IN_CLOSE_NOWRITE
                        },
                    );
                }
                self.vfs.release(ino);
                self.reap_dirs();
            }
            FileKind::Inotify(i) => self.inotify_closed(&i),
            FileKind::Tty { tty, master, ino } => self.tty_closed(&tty, master, ino),
            FileKind::Pipe { pipe, end, fifo } => {
                self.pipe_end_closed(&pipe, end, fifo);
                if let Some(at) = fifo {
                    self.unhold_mount(file);
                    self.vfs.release(at.ino);
                    self.reap_dirs();
                }
            }
            FileKind::Unix(s) => {
                #[cfg(feature = "bpf")]
                self.bpf_sock_closed(s.borrow().id, || {
                    Some(crate::bpf_hooks::unix_facts(&s.borrow()))
                });
                self.unix_closed(&s)
            }
            FileKind::Inet(s) => {
                #[cfg(feature = "bpf")]
                self.bpf_sock_closed(s.borrow().id, || {
                    Some(crate::bpf_hooks::net_facts(&s.borrow()))
                });
                self.inet_closed(&s)
            }
            FileKind::Netlink(n) => {
                let _id = n.borrow().id;
                #[cfg(feature = "bpf")]
                self.bpf_sock_closed(_id, || None);
                // The log groups it held are free.
                #[cfg(feature = "netfilter")]
                self.nflog.closed(_id);
            }
            FileKind::Userfaultfd(u) => self.userfaultfd_closed(&u),
            FileKind::MntNs { ns } => self.release_ns(ns),
            #[cfg(feature = "binder")]
            FileKind::Binder { id, ino } => self.binder_release(id, ino),
            #[cfg(feature = "ashmem")]
            FileKind::Ashmem(a) => self.ashmem_release(&a),
            #[cfg(feature = "evdev")]
            FileKind::Evdev(o) => self.evdev_release(&o),
            #[cfg(feature = "drm")]
            FileKind::Drm { id, ino } => self.drm_release(id, ino),
            #[cfg(feature = "bpf")]
            FileKind::Bpf { obj } => self.bpf_closed(obj),
            FileKind::Proc { .. } | FileKind::ProcDir { .. } if self.unhold_mount(file) => {
                self.reap_mounts();
            }
            _ => {}
        }
    }
}

// ---- /proc glue ----

impl Kernel {
    /// Opens a `/proc` node; symlinks are followed (into the VFS or back into /proc).
    fn proc_open(
        &mut self,
        tid: Tid,
        g: GenLoc,
        flags: u64,
        host: &mut dyn Host,
        depth: u32,
    ) -> SysResult {
        use crate::procfs::ProcNode;
        if depth > 8 {
            return Err(Errno::ELOOP);
        }
        let path = g.key.clone();
        // selinuxfs's files that take writes or are mapped, and the attributes of a process.
        #[cfg(feature = "selinux")]
        if let Some(node) = self.sel_special(tid, &path) {
            let write = flags & open::O_ACCMODE != open::O_RDONLY;
            let f = self.sel_open(tid, node, write, host)?;
            let file = open_file(
                FileKind::Selinux(f),
                flags & !(open::O_CREAT | open::O_EXCL | open::O_TRUNC | open::O_CLOEXEC),
                &path,
            );
            return Ok(self
                .fds(tid)
                .borrow_mut()
                .insert(file, flags & open::O_CLOEXEC != 0, 0)? as u64);
        }
        let node = match self.proc_random(&path, host) {
            Some(node) => node,
            None => self.proc_lookup(&path, host.monotonic_ns(), host.realtime_ns())?,
        };
        let acc = flags & open::O_ACCMODE;
        let kind = match node {
            // `O_PATH` follows a link as any open does; only `O_NOFOLLOW` stops at it.
            ProcNode::Link(target) if flags & open::O_NOFOLLOW == 0 => {
                // A link in a `nosymfollow` mount is not followed (mount(2)).
                if self
                    .vfs
                    .mounts
                    .has_flag(g.mnt, crate::vfs::mounts::flags::NOSYMFOLLOW)
                {
                    return Err(Errno::ELOOP);
                }
                if let Some(file) = self.proc_fd_description(&path) {
                    // `/proc/<pid>/fd/<n>` reopens that file.
                    // A device with files of its own opens a new one.
                    let old = file.borrow().kind.clone();
                    let kind = match old {
                        #[cfg(feature = "binder")]
                        FileKind::Binder { ino, .. } => self.binder_reopen(tid, ino)?,
                        #[cfg(feature = "ashmem")]
                        FileKind::Ashmem(ref a) => {
                            let ino = a.borrow().ino;
                            self.ashmem_reopen(ino)?
                        }
                        #[cfg(feature = "evdev")]
                        FileKind::Evdev(ref o) => self.evdev_reopen(o, host.monotonic_ns())?,
                        #[cfg(feature = "drm")]
                        FileKind::Drm { ino, .. } => self.drm_reopen(ino)?,
                        ref k => self.reopen_kind(k),
                    };
                    let p = file.borrow().path.clone();
                    let new = open_file(
                        kind,
                        flags & !(open::O_CREAT | open::O_EXCL | open::O_TRUNC | open::O_CLOEXEC),
                        &p,
                    );
                    return self.install(tid, new, flags & open::O_CLOEXEC != 0);
                }
                // A magic link to a directory opens that directory; any other link goes on from
                // its own directory, in the mount it was reached through.
                // A namespace's file opens the namespace (nsfs), and holds it.
                if let Some(Ok(MagicLink::Ns(ns))) = self.magic_link(&g.key) {
                    self.vfs.mounts.hold_ns(ns);
                    let name = format!("mnt:[{}]", crate::vfs::mounts::Mounts::ns_inum(ns));
                    let new = open_file(
                        FileKind::MntNs { ns },
                        flags & !(open::O_CREAT | open::O_EXCL | open::O_TRUNC | open::O_CLOEXEC),
                        name.as_bytes(),
                    );
                    return self.install(tid, new, flags & open::O_CLOEXEC != 0);
                }
                let (start, target) = match self.magic_link(&g.key) {
                    Some(Ok(MagicLink::Dir(at))) => (self.place(at), b".".to_vec()),
                    Some(Ok(MagicLink::Root)) => (self.place(ROOT_LOC), b".".to_vec()),
                    Some(Ok(MagicLink::Gen(t))) => (Place::Gen(t), b".".to_vec()),
                    _ => (
                        Place::Gen(GenLoc {
                            mnt: g.mnt,
                            key: crate::walk::parent_key(&g.key),
                        }),
                        target,
                    ),
                };
                let how = OpenWalk {
                    start,
                    rules: Rules::default(),
                };
                return self.open_walked(tid, how, target, flags, 0, host, depth + 1);
            }
            ProcNode::Link(_) => return Err(Errno::ELOOP),
            ProcNode::File(data) => {
                // A setting (`/proc/sys/...`) takes root's writes, a cgroup interface file the
                // access it has; nothing else is written.
                if acc != open::O_RDONLY && self.vfs.mounts.read_only(g.mnt) {
                    return Err(Errno::EROFS);
                }
                let ctl = self.ctl_of(&g.key);
                // An `O_PATH` descriptor names the file and opens nothing of it: neither its
                // owner's permission nor the log's is asked (open(2); Linux 6.18 seen).
                if flags & open::O_PATH == 0 {
                    self.ctl_may_open(tid, ctl, acc)?;
                    if ctl == Some(crate::procfs::Ctl::Kmsg) {
                        self.syslog_check(tid, crate::kmsg::action::OPEN, false, host)?;
                    }
                }
                if flags & open::O_DIRECTORY != 0 {
                    return Err(Errno::ENOTDIR);
                }
                // A pressure file keeps the window it last reported a trigger's event in.
                let watch = if matches!(ctl, Some(crate::procfs::Ctl::Pressure { .. })) {
                    Some(std::rc::Rc::new(std::cell::Cell::new(0)))
                } else {
                    crate::procfs::Ctl::watches_mounts(&g.key)
                        .then(|| std::rc::Rc::new(std::cell::Cell::new(self.vfs.mounts.event)))
                };
                FileKind::Proc {
                    mnt: g.mnt,
                    key: std::rc::Rc::from(&g.key[..]),
                    data: std::rc::Rc::new(data),
                    ctl,
                    watch,
                }
            }
            ProcNode::Dir(_) => {
                if acc != open::O_RDONLY {
                    return Err(Errno::EISDIR);
                }
                FileKind::ProcDir {
                    mnt: g.mnt,
                    path: path.clone(),
                }
            }
        };
        let file = open_file(
            kind,
            flags & !(open::O_CREAT | open::O_EXCL | open::O_TRUNC | open::O_CLOEXEC),
            &path,
        );
        self.install(tid, file, flags & open::O_CLOEXEC != 0)
    }

    /// Puts a new open file description in `tid`'s table, counted against its mount; on
    /// failure (`EMFILE`) it is released again.
    fn install(&mut self, tid: Tid, file: FileRef, cloexec: bool) -> SysResult {
        self.hold_mount(&file);
        let fd = self.fds(tid).borrow_mut().insert(file.clone(), cloexec, 0);
        match fd {
            Ok(fd) => Ok(fd as u64),
            Err(e) => {
                self.release_file(&file);
                Err(e)
            }
        }
    }

    /// The open file behind `/proc/<pid>/fd/<n>` (or `/proc/<pid>/task/<tid>/fd/<n>`, or
    /// `/proc/<tid>/fd/<n>` of a thread's own id), if `path` is one.
    fn proc_fd_description(&self, path: &[u8]) -> Option<FileRef> {
        use crate::procfs::decimal;
        let parts: Vec<&[u8]> = path
            .split(|&b| b == b'/')
            .filter(|c| !c.is_empty())
            .collect();
        let (pid, thread, n) = match parts.as_slice() {
            [b"proc", pid, b"fd", n] => {
                let id: crate::kernel::Pid = decimal(pid)?;
                match self.thread_dir(id) {
                    Some(pid) => (pid, Some(id), n),
                    None => (id, None, n),
                }
            }
            [b"proc", pid, b"task", t, b"fd", n] => (decimal(pid)?, Some(decimal(t)?), n),
            _ => return None,
        };
        let fd: i32 = decimal(n)?;
        self.proc_table(pid, thread)?.borrow().get(fd).ok()
    }

    /// A fresh description of the same object (Linux "reopen" through /proc/<pid>/fd).
    fn reopen_kind(&mut self, kind: &FileKind) -> FileKind {
        match kind {
            FileKind::MntNs { ns } => self.vfs.mounts.hold_ns(*ns),
            FileKind::Inode { ino, .. } => self.vfs.retain(*ino),
            FileKind::Tty { tty, master, ino } => self.tty_reopened(tty, *master, *ino),
            FileKind::Pipe { pipe, end, fifo } => {
                let mut p = pipe.borrow_mut();
                if end.writes() {
                    p.writers += 1;
                }
                if end.reads() {
                    p.readers += 1;
                }
                if let Some(at) = fifo {
                    self.vfs.retain(at.ino);
                }
            }
            // A new description has seen the table as it is now.
            FileKind::Proc {
                mnt,
                key,
                data,
                ctl,
                watch: Some(_),
            } => {
                return FileKind::Proc {
                    mnt: *mnt,
                    key: key.clone(),
                    data: data.clone(),
                    ctl: *ctl,
                    watch: Some(std::rc::Rc::new(std::cell::Cell::new(
                        self.vfs.mounts.event,
                    ))),
                };
            }
            _ => {}
        }
        kind.clone()
    }

    /// Where the `/proc` magic link at `g` leads in the VFS, followed as [`Kernel::proc_stat`]
    /// follows it: an open file's inode (`fd/<n>`, a named FIFO's), a directory (`cwd`, `root`,
    /// an open directory) or a path (`exe`). `None` where `g` is no link or it leads to no inode
    /// of the VFS (a pipe, a socket, a namespace, a generated file).
    fn proc_link_loc(&mut self, tid: Tid, g: &GenLoc) -> Result<Option<Loc>, Errno> {
        use crate::procfs::ProcNode;
        let mut g = g.clone();
        for _ in 0..8 {
            let ProcNode::Link(target) = self.proc_lookup(&g.key, 0, 0)? else {
                return Ok(None);
            };
            if let Some(file) = self.proc_fd_description(&g.key) {
                return Ok(match &file.borrow().kind {
                    FileKind::Inode { mnt, ino, .. } => Some(Loc {
                        mnt: *mnt,
                        ino: *ino,
                    }),
                    FileKind::Pipe { fifo: Some(at), .. } => Some(*at),
                    _ => None,
                });
            }
            match self.magic_link(&g.key) {
                Some(Ok(MagicLink::Dir(l))) => return Ok(Some(l)),
                Some(Ok(MagicLink::Root)) => {
                    return match self.find_at(tid, at::AT_FDCWD as u64, b"/", true)? {
                        Place::Vfs(l) => Ok(Some(l)),
                        Place::Gen(_) => Ok(None),
                    };
                }
                Some(Ok(_)) => return Ok(None),
                Some(Err(e)) => return Err(e),
                None => {}
            }
            if target.starts_with(b"/") {
                match self.find_at(tid, at::AT_FDCWD as u64, &target, true)? {
                    Place::Gen(next) => g = next,
                    Place::Vfs(l) => return Ok(Some(l)),
                }
            } else {
                let mut t = g.key[..g.key.iter().rposition(|&b| b == b'/').unwrap_or(0)].to_vec();
                t.push(b'/');
                t.extend_from_slice(&target);
                g.key = t;
            }
        }
        Err(Errno::ELOOP)
    }

    /// `stat` of a generated node (following its links if `follow`), its device its mount's.
    fn proc_stat(&mut self, tid: Tid, g: &GenLoc, follow: bool) -> Result<Stat, Errno> {
        use crate::procfs::ProcNode;
        let mut g = g.clone();
        for _ in 0..8 {
            let node = self.proc_lookup(&g.key, 0, 0)?;
            let dev = self.gen_dev(g.mnt);
            let ProcNode::Link(target) = &node else {
                let st = Stat {
                    dev,
                    ..node.stat(&g.key)
                };
                let st = match node {
                    ProcNode::Dir(_) => self.gen_dir_stat(&g.key, st),
                    _ => self.ctl_stat(self.ctl_of(&g.key), st),
                };
                return Ok(self.pid_stat(&g.key, st));
            };
            if !follow {
                return Ok(self.pid_stat(
                    &g.key,
                    Stat {
                        dev,
                        ..node.stat(&g.key)
                    },
                ));
            }
            if self
                .vfs
                .mounts
                .has_flag(g.mnt, crate::vfs::mounts::flags::NOSYMFOLLOW)
            {
                return Err(Errno::ELOOP);
            }
            if let Some(file) = self.proc_fd_description(&g.key) {
                return Ok(self.file_stat(&file));
            }
            if let Some(Ok(crate::walk::MagicLink::Ns(ns))) = self.magic_link(&g.key) {
                return Ok(ns_stat(ns));
            }
            if target.starts_with(b"/") {
                match self.find_at(tid, at::AT_FDCWD as u64, target, true)? {
                    Place::Gen(next) => g = next,
                    Place::Vfs(at) => return Ok(self.vfs.stat(at.ino)),
                }
            } else {
                let mut t = g.key[..g.key.iter().rposition(|&b| b == b'/').unwrap_or(0)].to_vec();
                t.push(b'/');
                t.extend_from_slice(target);
                g.key = t;
            }
        }
        Err(Errno::ELOOP)
    }
}

/// The `struct stat` of a mount namespace's file (nsfs), by a descriptor or through
/// `/proc/<pid>/ns/mnt`.
fn ns_stat(ns: crate::vfs::mounts::NsId) -> Stat {
    Stat {
        dev: crate::mntns::NSFS_DEV,
        ino: u64::from(crate::vfs::mounts::Mounts::ns_inum(ns)),
        mode: mode::S_IFREG | 0o444,
        nlink: 1,
        blksize: 4096,
        ..Stat::default()
    }
}
