//! Linux's binder driver and binderfs (`drivers/android/`), behind the `binder` feature.
//!
//! The driver is `wasmshim-linux-binder`'s state machine; this is the kernel around it, as
//! Linux's `binderfs.c` and the file operations of `binder.c` are:
//!
//! * `mount -t binder binder <dir> [-o max=<n>,stats=global]` makes a binderfs instance in
//!   `<dir>`, which must be an empty directory (there are no mount points here: the
//!   instance's nodes are made in the directory itself). It holds `binder-control`,
//!   the devices `binder`, `hwbinder` and `vndbinder` (Linux's default
//!   `CONFIG_ANDROID_BINDER_DEVICES`), and `features/` with `oneway_spam_detection` and
//!   `extended_error`, each reading `1`. `stats=global` is accepted; `binder_logs/` is not
//!   made. Other file system types stay `ENOSYS`, as `mount` was before.
//! * `BINDER_CTL_ADD` on `binder-control` adds a device to its instance.
//! * The instance keeps the edges Linux's mount and inode operations give it: its root is a
//!   mount point (`EBUSY` to remove or move), its edge another file system (`EXDEV`), and in
//!   it only devices are unlinked and renamed (`binderfs_may_*`).
//! * Each open of a device is a process of the driver; its ioctls, `mmap` (read-only, once,
//!   by the opener, left out of a `fork`'s child as `VM_DONTCOPY` makes it), `poll`, the
//!   flush of every close and the release of the last are the driver's.
//!
//! A call that would wait blocks the thread on the driver process's wait key and runs again
//! when it is woken; what it consumed was written back before it blocked, so the run again
//! only reads (Linux's restarted `BINDER_WRITE_READ`).
//!
//! Linux's security hooks for binder are the driver's [`Env`]'s. With the feature `selinux`
//! the policy answers them (`binder`'s `set_context_mgr`, `impersonate`, `call` and `transfer`,
//! and `fd`'s `use` and the file's permissions for a passed descriptor), and the security
//! context a call carries to a node that asks for one is its sender's. Without it they allow,
//! and that context is [`SECURITY_CONTEXT`], the same for every sender.

use std::collections::{BTreeMap, BTreeSet};

use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{at, mode, open, prot};
use wasmshim_linux_abi::structs::Timespec;
use wasmshim_linux_binder::{Area, Binder, Caller, Env, Fault, Outcome, uapi};

use crate::fd::{FileKind, FileRef};
use crate::kernel::{Kernel, Tid, WaitKey};
use crate::mm::{AddressSpace, VmaKind};
use crate::shm::MemRef;
use crate::uaccess::{read_bytes, read_cstr_max, untagged_addr, write_bytes};
#[cfg(feature = "selinux")]
use crate::vfs::Loc;
use crate::vfs::{Device, FileData, Ino, Node};

/// The major number of binderfs's devices. Linux allocates it at boot; this is a fixed
/// stand-in.
pub(crate) const MAJOR: u32 = 240;

/// Every sender's security context without SELinux, where a security module would label the
/// sender.
pub(crate) const SECURITY_CONTEXT: &[u8] = b"kernel";

/// The devices a new instance holds (`CONFIG_ANDROID_BINDER_DEVICES`'s default).
const DEFAULT_DEVICES: [&[u8]; 3] = [b"binder", b"hwbinder", b"vndbinder"];

/// `BINDERFS_MAX_MINOR`: the most devices, and the largest `max=`.
const MAX_MINOR: u32 = 1 << 20;

/// `mount(2)` flags that change an existing mount rather than make one: not supported.
const MS_CHANGE: u64 = 32 /* MS_REMOUNT */
    | 4096 /* MS_BIND */
    | 8192 /* MS_MOVE */
    | (1 << 17) /* MS_UNBINDABLE */
    | (1 << 18) /* MS_PRIVATE */
    | (1 << 19) /* MS_SLAVE */
    | (1 << 20) /* MS_SHARED */;

/// A process's buffer area: the memory object its mapping of the device shows.
#[derive(Clone)]
pub(crate) struct BinderArea(pub(crate) MemRef);

impl Area for BinderArea {
    fn read(&self, offset: u64, buf: &mut [u8]) -> bool {
        self.0.pages.read(offset, buf).is_ok()
    }
    fn write(&self, offset: u64, data: &[u8]) -> bool {
        self.0.pages.write(offset, data).is_ok()
    }
}

/// The driver's state with its files and areas.
pub(crate) type Driver = Binder<FileRef, BinderArea>;

/// A binderfs instance (`struct binderfs_info`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Instance {
    /// Its root directory.
    pub(crate) root: Ino,
    /// `max=`: the most devices it may hold.
    pub(crate) max: u32,
    /// Every inode it made: its `binder-control`, its devices, `features/` and its files.
    /// `device_count` is the devices among them whose inodes still are (Linux counts one down
    /// when its inode is evicted: no name left and no open description).
    pub(crate) nodes: BTreeSet<Ino>,
    /// `stats=global`.
    pub(crate) stats: bool,
    /// When it was mounted: the time its later nodes are made at.
    pub(crate) born: Timespec,
}

/// The driver and the binderfs instances, by their `binder-control`'s minor number.
pub(crate) struct Binders {
    /// `None` only while a call into the driver runs.
    pub(crate) driver: Option<Driver>,
    pub(crate) instances: BTreeMap<u32, Instance>,
}

impl Default for Binders {
    fn default() -> Self {
        Self {
            driver: Some(Binder::new(SECURITY_CONTEXT)),
            instances: BTreeMap::new(),
        }
    }
}

/// The calling thread's memory and descriptors, as the driver sees them. Descriptions the
/// driver lets go of are released once it is back in its place (a release may call it).
struct KEnv<'k> {
    k: &'k mut Kernel,
    tid: Option<Tid>,
    released: Vec<FileRef>,
}

impl Env for KEnv<'_> {
    type File = FileRef;

    fn read(&mut self, addr: u64, buf: &mut [u8]) -> Result<(), Fault> {
        let tid = self.tid.ok_or(Fault)?;
        let mm = self.k.mm(tid);
        let mut mm = mm.borrow_mut();
        let got = read_bytes(mm.mem.as_mut(), untagged_addr(addr), buf.len()).map_err(|_| Fault)?;
        buf.copy_from_slice(&got);
        Ok(())
    }

    fn write(&mut self, addr: u64, data: &[u8]) -> Result<(), Fault> {
        let tid = self.tid.ok_or(Fault)?;
        let mm = self.k.mm(tid);
        let mut mm = mm.borrow_mut();
        write_bytes(mm.mem.as_mut(), untagged_addr(addr), data).map_err(|_| Fault)
    }

    fn file(&mut self, fd: u32) -> Option<FileRef> {
        let fd = i32::try_from(fd).ok()?;
        self.k.fds(self.tid?).borrow().get(fd).ok()
    }

    fn install(&mut self, file: FileRef) -> Result<u32, Errno> {
        let Some(tid) = self.tid else {
            self.released.push(file);
            return Err(Errno::EBADF);
        };
        match self.k.fds(tid).borrow_mut().insert(file.clone(), true, 0) {
            Ok(fd) => Ok(fd as u32),
            Err(e) => {
                self.released.push(file);
                Err(e)
            }
        }
    }

    fn close(&mut self, fd: u32) {
        let (Some(tid), Ok(fd)) = (self.tid, i32::try_from(fd)) else {
            return;
        };
        if let Ok(slot) = self.k.fds(tid).borrow_mut().remove(fd) {
            self.released.push(slot.file);
        }
    }

    fn release(&mut self, file: FileRef) {
        self.released.push(file);
    }

    // With SELinux the policy decides; without it the driver's defaults allow.
    #[cfg(feature = "selinux")]
    fn may_set_context_mgr(&mut self, mgr: u64) -> Result<(), Errno> {
        self.k.sel_binder_set_context_mgr(self.tid, mgr)
    }
    #[cfg(feature = "selinux")]
    fn may_transact(&mut self, from: u64, to: u64) -> Result<(), Errno> {
        self.k.sel_binder_transaction(self.tid, from, to)
    }
    #[cfg(feature = "selinux")]
    fn may_transfer_binder(&mut self, from: u64, to: u64) -> Result<(), Errno> {
        self.k.sel_binder_transfer_binder(self.tid, from, to)
    }
    #[cfg(feature = "selinux")]
    fn may_transfer_file(&mut self, from: u64, to: u64, file: &FileRef) -> Result<(), Errno> {
        self.k.sel_binder_transfer_file(self.tid, from, to, file)
    }
    #[cfg(feature = "selinux")]
    fn security_context(&mut self, from: u64) -> Option<Vec<u8>> {
        Some(self.k.sel_binder_context(from))
    }
}

/// `max=`'s number as `kstrtouint` with base 0 reads it: `0x` hexadecimal, a leading `0`
/// octal, else decimal.
fn parse_uint(s: &[u8]) -> Option<u32> {
    let s = std::str::from_utf8(s).ok()?;
    let s = s.strip_prefix('+').unwrap_or(s);
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if s.len() > 1 && s.starts_with('0') {
        u32::from_str_radix(&s[1..], 8).ok()
    } else {
        s.parse().ok()
    }
}

/// A device's name as `lookup_one_len` takes it: `EACCES` for an empty name, `.`, `..` or one
/// with a `/`.
fn check_name(name: &[u8]) -> Result<(), Errno> {
    if name.is_empty() || name == b"." || name == b".." || name.contains(&b'/') {
        return Err(Errno::EACCES);
    }
    Ok(())
}

impl Kernel {
    /// Runs `f` with the driver taken out of its place and the caller's environment; puts it
    /// back, releases what it let go of and wakes the processes it gave work.
    fn with_driver<R>(
        &mut self,
        tid: Option<Tid>,
        f: impl FnOnce(&mut Driver, &mut KEnv<'_>) -> R,
    ) -> Option<R> {
        let mut driver = self.binder.driver.take()?;
        let mut env = KEnv {
            k: self,
            tid,
            released: Vec::new(),
        };
        let r = f(&mut driver, &mut env);
        let released = env.released;
        let wakes = driver.take_wakes();
        self.binder.driver = Some(driver);
        for file in released {
            self.release_file(&file);
        }
        for id in wakes {
            self.object_changed(id);
        }
        Some(r)
    }

    /// `mount(2)`: binderfs, the one file system type that can be mounted.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn binderfs_mount(
        &mut self,
        tid: Tid,
        _source: u64,
        target: u64,
        fstype: u64,
        flags: u64,
        data: u64,
        now: Timespec,
    ) -> Result<u64, Errno> {
        let fstype = {
            let mm = self.mm(tid);
            let mm = mm.borrow();
            read_cstr_max(mm.mem.as_ref(), fstype, 4096)?
        };
        if fstype != b"binder" || flags & MS_CHANGE != 0 {
            return Err(Errno::ENOSYS);
        }
        if self.creds(tid).euid != 0 {
            return Err(Errno::EPERM);
        }
        let data = if data == 0 {
            Vec::new()
        } else {
            let mm = self.mm(tid);
            let mm = mm.borrow();
            read_cstr_max(mm.mem.as_ref(), data, 4096)?
        };
        let (mut max, mut stats) = (MAX_MINOR, false);
        for opt in data.split(|&b| b == b',').filter(|o| !o.is_empty()) {
            let (key, value) = match opt.iter().position(|&b| b == b'=') {
                Some(i) => (&opt[..i], Some(&opt[i + 1..])),
                None => (opt, None),
            };
            match (key, value) {
                (b"max", Some(v)) => {
                    max = parse_uint(v)
                        .filter(|&n| n <= MAX_MINOR)
                        .ok_or(Errno::EINVAL)?;
                }
                (b"stats", Some(b"global")) => stats = true,
                _ => return Err(Errno::EINVAL),
            }
        }
        let dir = self
            .lookup_at(tid, at::AT_FDCWD as i64 as u64, target, 0)?
            .ok_or(Errno::ENOENT)?
            .ino;
        match &self.vfs.inode(dir).node {
            Node::Dir(entries) if entries.is_empty() => {}
            Node::Dir(_) => return Err(Errno::EBUSY),
            _ => return Err(Errno::ENOTDIR),
        }
        if (max as usize) < DEFAULT_DEVICES.len() {
            return Err(Errno::ENOSPC);
        }
        self.binderfs_fill(dir, max, stats, now)?;
        Ok(0)
    }

    /// `binderfs_fill_super`: the instance's nodes in `root`.
    pub(crate) fn binderfs_fill(
        &mut self,
        root: Ino,
        max: u32,
        stats: bool,
        now: Timespec,
    ) -> Result<(), Errno> {
        let driver = self.binder.driver.as_mut().ok_or(Errno::EIO)?;
        let control = driver.new_minor();
        self.vfs.chmod(root, 0o755, now);
        let control_ino = self.vfs.add_kernel_node(
            root,
            b"binder-control",
            mode::S_IFCHR | 0o600,
            Node::Device(Device::BinderControl(control)),
            now,
        )?;
        self.binder.instances.insert(
            control,
            Instance {
                root,
                max,
                nodes: BTreeSet::from([control_ino]),
                stats,
                born: now,
            },
        );
        for name in DEFAULT_DEVICES {
            self.binderfs_device(control, name)?;
        }
        let features = self.vfs.add_kernel_node(
            root,
            b"features",
            mode::S_IFDIR | 0o755,
            Node::Dir(BTreeMap::new()),
            now,
        )?;
        let mut made = vec![features];
        for name in [&b"oneway_spam_detection"[..], b"extended_error"] {
            made.push(self.vfs.add_kernel_node(
                features,
                name,
                mode::S_IFREG | 0o444,
                Node::File(FileData::Mem(std::rc::Rc::new(b"1\n".to_vec()))),
                now,
            )?);
        }
        if let Some(inst) = self.binder.instances.get_mut(&control) {
            inst.nodes.extend(made);
        }
        Ok(())
    }

    /// `binderfs_binder_device_create`: device `name` in the instance of `control`; its minor.
    fn binderfs_device(&mut self, control: u32, name: &[u8]) -> Result<u32, Errno> {
        let inst = self.binder.instances.get(&control).ok_or(Errno::ENODEV)?;
        let count = inst
            .nodes
            .iter()
            .filter(|&&i| {
                self.vfs.exists(i)
                    && matches!(self.vfs.inode(i).node, Node::Device(Device::Binder(_)))
            })
            .count();
        if u32::try_from(count).map_or(true, |c| c >= inst.max) {
            return Err(Errno::ENOSPC);
        }
        let (root, born) = (inst.root, inst.born);
        check_name(name)?;
        // The root cannot go (it is a mount point to the rest of the tree, see
        // `binderfs_may_unlink`); were it gone, nothing could be made in it.
        if !self.vfs.exists(root) || self.vfs.inode(root).nlink == 0 {
            return Err(Errno::ENOENT);
        }
        if self.vfs.lookup(root, name).is_ok() {
            return Err(Errno::EEXIST);
        }
        let minor = self
            .binder
            .driver
            .as_mut()
            .ok_or(Errno::EIO)?
            .add_device(name);
        let ino = self.vfs.add_kernel_node(
            root,
            name,
            mode::S_IFCHR | 0o600,
            Node::Device(Device::Binder(minor)),
            born,
        )?;
        if let Some(inst) = self.binder.instances.get_mut(&control) {
            inst.nodes.insert(ino);
        }
        Ok(minor)
    }

    /// The instance whose root is `ino`, or that made it.
    fn binderfs_of(&self, ino: Ino) -> Option<u32> {
        self.binder
            .instances
            .iter()
            .find(|(_, i)| i.root == ino || i.nodes.contains(&ino))
            .map(|(&c, _)| c)
    }

    /// Whether `ino` is an instance's root.
    fn binderfs_root(&self, ino: Ino) -> bool {
        self.binder.instances.values().any(|i| i.root == ino)
    }

    /// Whether `ino` is an instance's `binder-control`.
    fn binderfs_control(&self, ino: Ino) -> bool {
        self.vfs.exists(ino)
            && matches!(
                self.vfs.inode(ino).node,
                Node::Device(Device::BinderControl(_))
            )
    }

    /// `unlink` or `rmdir` of `name` in `dir`, as binderfs's inode operations allow it: its root
    /// unlinks (`binderfs_dir_inode_operations`), but never `binder-control` (`EPERM`, as
    /// `binderfs_unlink`), and has no `rmdir`; `features/` has neither (`EPERM`). An instance's
    /// root is a mount point to the rest of the tree in Linux: `rmdir` of it is `EBUSY`. A name
    /// that is not there, or of the wrong type, is left to the call (`ENOENT`, `EISDIR`,
    /// `ENOTDIR`), as Linux checks those first.
    pub(crate) fn binderfs_may_unlink(
        &self,
        dir: Ino,
        name: &[u8],
        rmdir: bool,
    ) -> Result<(), Errno> {
        let Ok(target) = self.vfs.lookup(dir, name) else {
            return Ok(());
        };
        if rmdir != self.vfs.inode(target).is_dir() {
            return Ok(());
        }
        if rmdir && self.binderfs_root(target) {
            return Err(Errno::EBUSY);
        }
        if self.binderfs_of(dir).is_some()
            && (rmdir || !self.binderfs_root(dir) || self.binderfs_control(target))
        {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// `rename` from `oname` in `odir` to `nname` in `ndir`: across an instance's edge
    /// `EXDEV` (another file system in Linux); an instance's root moved or replaced `EBUSY` (a
    /// mount point); in an instance, only from its root (`features/` has no `rename`) and never
    /// `binder-control` (`EPERM`, as `binderfs_rename`).
    pub(crate) fn binderfs_may_rename(
        &self,
        odir: Ino,
        oname: &[u8],
        ndir: Ino,
        nname: &[u8],
    ) -> Result<(), Errno> {
        let inst = self.binderfs_of(odir);
        if inst != self.binderfs_of(ndir) {
            return Err(Errno::EXDEV);
        }
        let Ok(old) = self.vfs.lookup(odir, oname) else {
            return Ok(());
        };
        let new = self.vfs.lookup(ndir, nname).ok();
        if inst.is_none() {
            if self.binderfs_root(old) || new.is_some_and(|n| self.binderfs_root(n)) {
                return Err(Errno::EBUSY);
            }
            return Ok(());
        }
        if !self.binderfs_root(odir)
            || self.binderfs_control(old)
            || new.is_some_and(|n| self.binderfs_control(n))
        {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// `link` of `ino` into `ndir`: across an instance's edge `EXDEV`; inside one `EPERM`
    /// (binderfs has no `link`).
    pub(crate) fn binderfs_may_link(&self, ino: Ino, ndir: Ino) -> Result<(), Errno> {
        let inst = self.binderfs_of(ndir);
        if self.binderfs_of(ino) != inst {
            return Err(Errno::EXDEV);
        }
        if inst.is_some() {
            return Err(Errno::EPERM);
        }
        Ok(())
    }

    /// Making `name` in `dir` (`mkdir`, `mknod`, `symlink`; `open` with `O_CREAT` when
    /// `open`): binderfs's directories make nothing, `EPERM` (for `open`, `EACCES`, as Linux's
    /// `lookup_open` without a `create`). A name already there is left to the call (`EEXIST`).
    pub(crate) fn binderfs_may_create(
        &self,
        dir: Ino,
        name: &[u8],
        open: bool,
    ) -> Result<(), Errno> {
        if self.binderfs_of(dir).is_none() || self.vfs.lookup(dir, name).is_ok() {
            return Ok(());
        }
        Err(if open { Errno::EACCES } else { Errno::EPERM })
    }

    /// An ioctl on `binder-control` (`binder_ctl_ioctl`): `BINDER_CTL_ADD` only.
    pub(crate) fn binder_ctl_ioctl(
        &mut self,
        tid: Tid,
        control: u32,
        req: u64,
        arg: u64,
    ) -> Result<u64, Errno> {
        if req != u64::from(uapi::ioctl::BINDER_CTL_ADD) {
            return Err(Errno::EINVAL);
        }
        let mut dev = {
            let mm = self.mm(tid);
            let mut mm = mm.borrow_mut();
            read_bytes(
                mm.mem.as_mut(),
                untagged_addr(arg),
                uapi::BINDERFS_DEVICE_SIZE,
            )?
        };
        // `req->name[BINDERFS_MAX_NAME] = '\0'`.
        let name_end = dev[..uapi::BINDERFS_MAX_NAME]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(uapi::BINDERFS_MAX_NAME);
        let name = dev[..name_end].to_vec();
        let minor = self.binderfs_device(control, &name)?;
        dev[uapi::BINDERFS_MAX_NAME] = 0;
        dev[256..260].copy_from_slice(&MAJOR.to_le_bytes());
        dev[260..264].copy_from_slice(&minor.to_le_bytes());
        let mm = self.mm(tid);
        let mut mm = mm.borrow_mut();
        write_bytes(mm.mem.as_mut(), untagged_addr(arg), &dev)?;
        Ok(0)
    }

    /// A device's description opened again through `/proc/<pid>/fd/<n>`: Linux opens the
    /// device again, a new process of the driver, not a second description of the first.
    pub(crate) fn binder_reopen(&mut self, tid: Tid, ino: Ino) -> Result<FileKind, Errno> {
        if !self.vfs.exists(ino) {
            return Err(Errno::ENOENT);
        }
        let Node::Device(Device::Binder(minor)) = self.vfs.inode(ino).node else {
            return Err(Errno::ENXIO);
        };
        let kind = self.binder_open(tid, minor, ino)?;
        self.vfs.retain(ino);
        Ok(kind)
    }

    /// `binder_open`: device `minor`, opened through `ino`, is a new process of the driver.
    pub(crate) fn binder_open(
        &mut self,
        tid: Tid,
        minor: u32,
        ino: Ino,
    ) -> Result<FileKind, Errno> {
        let id = self.new_object_id();
        let (pid, euid) = (self.pid_of(tid), self.creds(tid).euid);
        self.binder
            .driver
            .as_mut()
            .ok_or(Errno::EIO)?
            .open(id, minor, pid, euid)?;
        #[cfg(feature = "selinux")]
        self.sel_binder_open(tid, id);
        Ok(FileKind::Binder { id, ino })
    }

    /// An ioctl on an open device (`binder_ioctl`).
    pub(crate) fn binder_ioctl(
        &mut self,
        tid: Tid,
        file: &FileRef,
        id: u64,
        req: u64,
        arg: u64,
    ) -> Result<u64, Errno> {
        let nonblock = file.borrow().flags & open::O_NONBLOCK != 0;
        let caller = Caller {
            pid: self.pid_of(tid),
            tid,
            euid: self.creds(tid).euid,
        };
        let cmd = u32::try_from(req).map_err(|_| Errno::EINVAL)?;
        let r = self
            .with_driver(Some(tid), |d, env| {
                d.ioctl(id, caller, cmd, arg, nonblock, env)
            })
            .ok_or(Errno::EIO)?;
        match r? {
            Outcome::Done(v) => Ok(v),
            Outcome::Block => Err(self.wait_for(WaitKey::Object(id), None, None)),
            _ => Err(Errno::EINVAL),
        }
    }

    /// `binder_mmap`'s checks for a mapping of process `id`, after mmap's own (`FMODE_READ`).
    pub(crate) fn binder_mmap_check(
        &self,
        tid: Tid,
        file: &FileRef,
        id: u64,
        prot_: u64,
    ) -> Result<(), Errno> {
        if file.borrow().flags & open::O_ACCMODE == open::O_WRONLY {
            return Err(Errno::EACCES);
        }
        self.binder.driver.as_ref().ok_or(Errno::EIO)?.mmap_check(
            id,
            self.pid_of(tid),
            prot_ & prot::PROT_WRITE != 0,
        )
    }

    /// The mapping of process `id`'s area is made: `len` bytes at `start`, showing `obj`.
    pub(crate) fn binder_mapped(&mut self, id: u64, start: u64, len: u64, obj: MemRef) {
        if let Some(d) = self.binder.driver.as_mut() {
            d.mmap(id, start, len, BinderArea(obj));
        }
    }

    /// `VM_DONTCOPY`: a `fork`'s child gets none of the binder areas.
    pub(crate) fn binder_dontcopy(&self, mm: &std::cell::RefCell<AddressSpace>) {
        let Some(d) = self.binder.driver.as_ref() else {
            return;
        };
        let areas: std::collections::BTreeSet<u64> = d.areas().map(|a| a.0.id).collect();
        if areas.is_empty() {
            return;
        }
        let mut mm = mm.borrow_mut();
        let doomed: Vec<(u64, u64)> = mm
            .vmas()
            .filter(|v| matches!(&v.kind, VmaKind::Shared { obj, .. } if areas.contains(&obj.id)))
            .map(|v| (v.start, v.end))
            .collect();
        for (start, end) in doomed {
            let _ = mm.unmap(start, end);
        }
    }

    /// `binder_poll`, for a poll that names no thread: readable when the process has work.
    pub(crate) fn binder_events(&self, id: u64) -> (u32, u64) {
        use crate::objects::{EPOLLIN, EPOLLRDNORM};
        let ready = self
            .binder
            .driver
            .as_ref()
            .and_then(|d| d.readable(id))
            .unwrap_or(false);
        (if ready { EPOLLIN | EPOLLRDNORM } else { 0 }, 0)
    }

    /// A wait of thread `tid` on `key` was ended by a signal or by the thread's end, not by a
    /// wake: if it waited in a device's `BINDER_WRITE_READ`, the driver hears so.
    pub(crate) fn binder_wait_ended(&mut self, key: WaitKey, tid: Tid) {
        if let WaitKey::Object(id) = key
            && let Some(d) = self.binder.driver.as_mut()
        {
            d.wait_ended(id, tid);
        }
    }

    /// A descriptor of `file` is closed: `binder_flush` when it is a device's.
    pub(crate) fn binder_flush(&mut self, file: &FileRef) {
        let FileKind::Binder { id, .. } = file.borrow().kind else {
            return;
        };
        let wakes = match self.binder.driver.as_mut() {
            Some(d) => {
                d.flush(id);
                d.take_wakes()
            }
            None => return,
        };
        for id in wakes {
            self.object_changed(id);
        }
    }

    /// `binder_release`: the last reference to process `id`'s file is gone.
    pub(crate) fn binder_release(&mut self, id: u64, ino: Ino) {
        self.with_driver(None, |d, env| d.release(id, env));
        #[cfg(feature = "selinux")]
        self.sel_binder_release(id);
        self.vfs.release(ino);
        self.reap_dirs();
    }
}

impl Kernel {
    /// The path of `ino` inside its binderfs instance (`/` for the root), if it is in one:
    /// what Linux's `genfscon binder` lines match.
    #[cfg(feature = "selinux")]
    pub(crate) fn binderfs_path(&self, ino: Ino) -> Option<Vec<u8>> {
        if self.binder.instances.is_empty() {
            return None;
        }
        let p = self.vfs.path_of(Loc::root_fs(ino));
        self.binder.instances.values().find_map(|i| {
            let root = self.vfs.path_of(Loc::root_fs(i.root));
            let rest = p.strip_prefix(root.as_slice())?;
            match rest.first() {
                None => Some(b"/".to_vec()),
                Some(b'/') => Some(rest.to_vec()),
                Some(_) => None,
            }
        })
    }
}
