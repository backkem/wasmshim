//! Checkpoints of a Linux machine: the filesystem, the substrate's threads,
//! and Linux's processes and objects, with sharing preserved (one saved object per `Rc`:
//! `dup`ed descriptors, fork-shared tables, epoll interests), in one snapshot container of kind
//! [`SNAPSHOT_KIND`] whose body has version [`SNAPSHOT_VERSION`].
//!
//! **Saved:** host stdio; VFS files and directories (image files as references into the image);
//! pipes; `/proc` files; eventfds, timerfds, epoll sets, signalfds, pidfds and userfaultfds
//! (a range registered with one keeps its missing pages); inotify instances and their watches;
//! netlink sockets (route and uevent); every address space (private file mappings are replayed
//! from the restored filesystem; only pages that differ are stored); memory objects (shared
//! anonymous memory, files mapped shared and memfds, also ones unlinked while mapped); SysV
//! shared memory segments; native AIO contexts; file locks (POSIX, open-file-description and
//! `flock`); HID devices and framebuffers with the frames not taken yet; the DRM display (its
//! device's whole state, its buffers, dma-bufs and sync files); local sockets (AF_UNIX,
//! and AF_INET/AF_INET6 ones on the in-kernel loopback) unconnected, listening or connected, with
//! their queued bytes, datagrams and connections not accepted yet; loop devices and the file systems mounted from them (their files read from the device again),
//! and a disk held in memory; and the network provider's idle or listening sockets with nothing
//! queued, with the provider's own records.
//!
//! **Refused** (the checkpoint fails and changes nothing; [`Kernel::checkpoint_blockers`] lists
//! every obstacle): pseudo-terminals and the console, SysV semaphores and message queues, POSIX
//! message queues, a file system whose loop device's bytes changed since it was mounted, a thread
//! with a descriptor table of its own, provider sockets that are connecting, connected, closing, failed or have data
//! queued, local sockets with descriptors in flight, a shared mapping of a file outside the
//! filesystem, more memory objects than a checkpoint holds, sockets of a provider that cannot
//! checkpoint them, and guest memory held by an engine in the host (`Frontend::checkpoints`).
//!
//! The design note, with the restore protocol and the trust model, is
//! `docs/design/checkpoints.md` in this repository.

use std::any::Any;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use wasmshim_cpu::{CpuContext, GuestCpu, GuestMemory, MapError};
use wasmshim_kernel::checkpoint::{
    Baseline, Ckpt, CkptError, Objects, Reader, Writer, read_header, write_header,
};
use wasmshim_linux_abi::structs::KernelSigaction;

use crate::fd::{FdTable, FileKind, FileRef, OpenFile, Stdio};
use crate::kernel::{ExitStatus, Kernel, LinuxKey, LinuxThread, Park, Pid, Process, Zombie};
use crate::mm::{AddressSpace, Vma, VmaKind};
use crate::objects::epoll::{Epoll, Interest};
use crate::objects::eventfd::EventFd;
use crate::objects::signalfd::SignalFd;
use crate::objects::timerfd::TimerFd;
use crate::pipe::{End, Pipe};
use crate::syscall::{Creds, ITimer};
use crate::vfs::Vfs;

pub use wasmshim_snapshot::Snapshot;

/// The snapshot container's kind for a Linux machine.
pub const SNAPSHOT_KIND: &str = "linux";
/// The body's version: bumped when what the body holds changes meaning. Version 10: after the
/// header, a word saying which of the build's features the body holds (bit 0: the binder
/// driver), then the boot's id; 11: the kernel's log after the boot's id; 12: the mount table
/// after the filesystem's counters, the mount each open file and working directory was reached
/// through, and a reboot asked for after the status process 1 ended with; 13: each thread's
/// capability sets, securebits and `no_new_privs`, and before the network provider's record
/// each thread's seccomp mode and filters; 14: after the seccomp filters the cgroup hierarchy and
/// its files' event counts, and an open cgroup interface file's group, file and events seen; 15:
/// after the mounts the mount namespaces but the first and the propagation state, and after the
/// cgroup hierarchy the processes whose root or mount namespace is not the first's. 16: after the
/// boot's id the settings `vm.mmap_rnd_bits` and `kernel.kptr_restrict`, after each process's
/// `SEM_UNDO` adjustments its `oom_score_adj` and that value's floor, and an open `oom_score_adj`
/// file's process, and after each local socket's reset its label and its peer's. 17: before an
/// open generated file's bytes its key, which a read from its start makes again. 18: after the
/// settings the uevents' sequence number and the loop devices' `nr_requests`, after a uevent
/// socket's queue its `SO_PASSCRED`, receive buffer and unreported drop. 19: the feature bit 3
/// (bpf(2)) and its section after the DRM display's, a description of a bpf(2) object, a pin in
/// a bpf file system, a bpf file system's mount option `mode`, and bpf(2)'s settings under
/// `/proc/sys` as an open file's. 20: `kernel.dmesg_restrict` after the other two settings, after
/// the kernel's log the position its readers by `/proc/kmsg` and `syslog(2)` share and the oldest
/// record whole-log reads give, and `dmesg_restrict` and `/proc/kmsg` as an open file's. 21:
/// after a local socket's labels its `SO_PASSCRED`, after its queued stream bytes the
/// credentials they carry, and after each queued message's sender the credentials it carries.
/// A local socket's peer's credentials replace the process that made it. 22: after bpf(2)'s
/// objects the memory of each ring buffer mapped. 23: after each process's `oom_score_adj` floor
/// whether it is dumpable. 24: after bpf(2)'s ring buffers' memory the group each socket's
/// programs run for (bpf(2)'s objects carry the programs attached to groups). 25: after the
/// settings the memory stall so far, and a pressure file's setting says whether it is
/// `memory`'s and the trigger written to it. 26: the loop devices whole (bound files through
/// the object table) and a disk held in memory before the processes, in place of the loop
/// devices' `nr_requests`; the filesystem opens with the disks its files are read from, and a
/// file of one names its loop device; after the uevents' sequence number the syscalls so far;
/// each address space's pages with bytes of their own with their frames' numbers (one page held
/// by several spaces is stored once) and its page-table leaves; a pressure file's window its
/// trigger last reported. 27: a private mapping of a file that has a page cache replays as the
/// file's bytes, not zeros (its pages that equal them are not stored). 28: a page cache made
/// from a file of a mounted disk keeps only its pages that differ from the file, as one made
/// from the image does; its origin names the disk by its loop device. 29: input typed at virtual
/// times (what is to come, and what is typed and not read). 30: a zombie's session, ids and name
/// (what `/proc/<pid>` shows of it). 31: each memory object's stored pages it did not count; the
/// console's level after the kernel log's reading positions; a zombie's capability sets,
/// no_new_privs, seccomp mode and filter count, exit signal and start time, and a process's start
/// time; later within 31, the network state's section (body bit 64), written only once the
/// network is not a fresh machine's, so what an earlier build of 31 wrote reads the same, and
/// what it cannot read it refuses in words. One version for every build.
pub const SNAPSHOT_VERSION: u64 = 31;

/// The features this build of the personality has, in a fixed order: what a checkpoint's
/// embedder binds it to, beside [`SNAPSHOT_VERSION`] (a body names only the features it holds).
pub fn features() -> Vec<&'static str> {
    [
        ("binder", cfg!(feature = "binder")),
        ("selinux", cfg!(feature = "selinux")),
        ("drm", cfg!(feature = "drm")),
        ("ext4", cfg!(feature = "ext4")),
        ("erofs", cfg!(feature = "erofs")),
        ("bpf", cfg!(feature = "bpf")),
        ("netfilter", cfg!(feature = "netfilter")),
        ("ashmem", cfg!(feature = "ashmem")),
        ("evdev", cfg!(feature = "evdev")),
    ]
    .into_iter()
    .filter_map(|(name, on)| on.then_some(name))
    .collect()
}

/// The body holds the binder driver's section (a build with the feature `binder` writes it).
const BODY_BINDER: u64 = 1;
/// The body holds SELinux's section (a build with the feature `selinux` writes it).
const BODY_SELINUX: u64 = 2;
/// The body holds the DRM display's section (a build with the feature `drm` writes it once a
/// display is attached).
const BODY_DRM: u64 = 4;
/// The body holds bpf(2)'s section (a build with the feature `bpf` writes it once its objects or
/// settings are not those of a fresh machine).
const BODY_BPF: u64 = 8;
/// The body holds nfnetlink_log's section (a build with the feature `netfilter` writes it while
/// a log group is bound).
const BODY_NETFILTER: u64 = 16;
/// The body holds the input devices' section (a build with the feature `evdev` writes it once a
/// device is attached).
const BODY_INPUT: u64 = 32;
/// The body holds the network state's section ([`crate::netstate`]: links, rules and routes),
/// written once it is not a fresh machine's. Every build has it.
const BODY_NETSTATE: u64 = 64;

fn unsupported(what: &str) -> CkptError {
    CkptError(format!("cannot checkpoint {what} yet"))
}

/// A log group's instance: its socket, then its settings.
#[cfg(feature = "netfilter")]
impl Ckpt for crate::nflog::Instance {
    fn save(&self, w: &mut Writer) {
        self.owner.save(w);
        (self.mode, self.nlbufsiz, self.timeout).save(w);
        (self.qthresh, self.flags).save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        let owner = Ckpt::load(r)?;
        let (mode, nlbufsiz, timeout) = Ckpt::load(r)?;
        let (qthresh, flags) = Ckpt::load(r)?;
        let i = Self {
            owner,
            mode,
            nlbufsiz,
            timeout,
            qthresh,
            flags,
        };
        if !i.valid() {
            return Err(CkptError::new("a log group's settings out of their bounds"));
        }
        Ok(i)
    }
}

impl Ckpt for LinuxKey {
    fn save(&self, w: &mut Writer) {
        match self {
            Self::Children(p) => (0u8, *p).save(w),
            Self::Signals(p) => (1u8, *p).save(w),
            Self::Fifo(ino) => (2u8, *ino).save(w),
            #[cfg(feature = "drm")]
            Self::DrmCommit => (3u8, 0u32).save(w),
            #[cfg(feature = "drm")]
            Self::DrmVblank => (4u8, 0u32).save(w),
        }
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        match u8::load(r)? {
            0 => Ok(Self::Children(Pid::load(r)?)),
            1 => Ok(Self::Signals(Pid::load(r)?)),
            2 => Ok(Self::Fifo(Ckpt::load(r)?)),
            #[cfg(feature = "drm")]
            3 => u32::load(r).map(|_| Self::DrmCommit),
            #[cfg(feature = "drm")]
            4 => u32::load(r).map(|_| Self::DrmVblank),
            _ => Err(CkptError::new("bad wait key")),
        }
    }
}

impl Ckpt for Park {
    fn save(&self, w: &mut Writer) {
        match self {
            Self::Vfork { child } => (0u8, *child).save(w),
            Self::SigSuspend => (1u8, 0u32).save(w),
            Self::Frozen => (2u8, 0u32).save(w),
        }
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        match <(u8, Pid)>::load(r)? {
            (0, child) => Ok(Self::Vfork { child }),
            (1, _) => Ok(Self::SigSuspend),
            (2, 0) => Ok(Self::Frozen),
            _ => Err(CkptError::new("bad parking")),
        }
    }
}

impl Ckpt for LinuxThread {
    fn save(&self, w: &mut Writer) {
        self.pid.save(w);
        self.clear_child_tid.save(w);
        self.sigmask.save(w);
        self.pending.save(w);
        self.sigwait.save(w);
        self.saved_mask.save(w);
        self.altstack.save(w);
        self.tagged_addr.save(w);
        self.name.save(w);
        crate::caps::save_caps(&self.caps, w);
        self.no_new_privs.save(w);
        self.own_fs.save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(Self {
            pid: Ckpt::load(r)?,
            clear_child_tid: Ckpt::load(r)?,
            sigmask: Ckpt::load(r)?,
            pending: Ckpt::load(r)?,
            sigwait: Ckpt::load(r)?,
            saved_mask: Ckpt::load(r)?,
            altstack: Ckpt::load(r)?,
            tagged_addr: Ckpt::load(r)?,
            name: Ckpt::load(r)?,
            caps: crate::caps::load_caps(r)?,
            no_new_privs: Ckpt::load(r)?,
            own_fs: Ckpt::load(r)?,
            seccomp: Default::default(),
            // A thread with a table of its own refuses a checkpoint.
            fds: None,
        })
    }
}

impl Ckpt for ExitStatus {
    fn save(&self, w: &mut Writer) {
        match self {
            Self::Code(c) => (0u8, u32::from(*c)).save(w),
            Self::Signal(s) => (1u8, *s).save(w),
        }
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        match <(u8, u32)>::load(r)? {
            (0, c) => Ok(Self::Code(c as u8)),
            (1, s) => Ok(Self::Signal(s)),
            _ => Err(CkptError::new("bad exit status")),
        }
    }
}

impl Ckpt for crate::kernel::Reboot {
    fn save(&self, w: &mut Writer) {
        match self {
            Self::Restart => 0u8,
            Self::Halt => 1,
            Self::PowerOff => 2,
        }
        .save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        match u8::load(r)? {
            0 => Ok(Self::Restart),
            1 => Ok(Self::Halt),
            2 => Ok(Self::PowerOff),
            _ => Err(CkptError::new("bad reboot")),
        }
    }
}

impl Ckpt for Zombie {
    fn save(&self, w: &mut Writer) {
        self.ppid.save(w);
        self.pgid.save(w);
        self.sid.save(w);
        self.creds.save(w);
        self.comm.save(w);
        self.status.save(w);
        crate::caps::save_caps(&self.caps, w);
        self.no_new_privs.save(w);
        self.seccomp.save(w);
        self.exit_signal.save(w);
        self.start_ns.save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(Self {
            ppid: Ckpt::load(r)?,
            pgid: Ckpt::load(r)?,
            sid: Ckpt::load(r)?,
            creds: Ckpt::load(r)?,
            comm: Ckpt::load(r)?,
            status: Ckpt::load(r)?,
            caps: crate::caps::load_caps(r)?,
            no_new_privs: Ckpt::load(r)?,
            seccomp: Ckpt::load(r)?,
            exit_signal: Ckpt::load(r)?,
            start_ns: Ckpt::load(r)?,
        })
    }
}

impl Ckpt for Creds {
    fn save(&self, w: &mut Writer) {
        for id in [
            self.ruid, self.euid, self.suid, self.fsuid, self.rgid, self.egid, self.sgid,
            self.fsgid,
        ] {
            id.save(w);
        }
        self.groups.save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(Self {
            ruid: Ckpt::load(r)?,
            euid: Ckpt::load(r)?,
            suid: Ckpt::load(r)?,
            fsuid: Ckpt::load(r)?,
            rgid: Ckpt::load(r)?,
            egid: Ckpt::load(r)?,
            sgid: Ckpt::load(r)?,
            fsgid: Ckpt::load(r)?,
            groups: Ckpt::load(r)?,
        })
    }
}

impl Ckpt for ITimer {
    fn save(&self, w: &mut Writer) {
        self.expiry.save(w);
        self.interval.save(w);
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(Self {
            expiry: Ckpt::load(r)?,
            interval: Ckpt::load(r)?,
        })
    }
}

thread_local! {
    /// The shared objects of the address space being loaded, by id ([`VmaKind`]'s load names
    /// them; [`Loader::process`] defines them first).
    static LOADING_OBJS: RefCell<BTreeMap<u64, crate::shm::MemRef>> =
        const { RefCell::new(BTreeMap::new()) };
}

/// Mapping kinds. A shared mapping names its object by id; the object itself is saved (once,
/// by identity) just before the address space that maps it.
impl Ckpt for VmaKind {
    fn save(&self, w: &mut Writer) {
        match self {
            Self::Anon => 0u8.save(w),
            Self::Heap => 1u8.save(w),
            Self::Stack => 2u8.save(w),
            Self::File { path, offset } => {
                3u8.save(w);
                path.save(w);
                offset.save(w);
            }
            Self::Vdso => 4u8.save(w),
            Self::AnonNamed { name } => {
                6u8.save(w);
                name.save(w);
            }
            Self::UserFault { ctx, name } => {
                7u8.save(w);
                ctx.save(w);
                name.save(w);
            }
            Self::Shared {
                obj,
                offset,
                name,
                may_write,
            } => {
                5u8.save(w);
                (obj.id, *offset).save(w);
                name.save(w);
                may_write.save(w);
            }
        }
    }
    fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        Ok(match u8::load(r)? {
            0 => Self::Anon,
            1 => Self::Heap,
            2 => Self::Stack,
            3 => Self::File {
                path: Ckpt::load(r)?,
                offset: Ckpt::load(r)?,
            },
            4 => Self::Vdso,
            5 => {
                let (id, offset): (u64, u64) = Ckpt::load(r)?;
                let obj = LOADING_OBJS
                    .with(|m| m.borrow().get(&id).cloned())
                    .ok_or_else(|| CkptError::new("a shared mapping of an object not saved"))?;
                Self::Shared {
                    obj,
                    offset,
                    name: Ckpt::load(r)?,
                    may_write: Ckpt::load(r)?,
                }
            }
            6 => Self::AnonNamed {
                name: Ckpt::load(r)?,
            },
            7 => Self::UserFault {
                ctx: Ckpt::load(r)?,
                name: Ckpt::load(r)?,
            },
            _ => return Err(CkptError::new("bad mapping kind")),
        })
    }
}

fn save_sigaction(a: &KernelSigaction, w: &mut Writer) {
    (a.handler, a.flags, a.restorer).save(w);
    a.mask.save(w);
}

fn load_sigaction(r: &mut Reader<'_>) -> Result<KernelSigaction, CkptError> {
    let (handler, flags, restorer) = Ckpt::load(r)?;
    Ok(KernelSigaction {
        handler,
        flags,
        restorer,
        mask: Ckpt::load(r)?,
    })
}

/// What a private file mapping holds when a restore replays it: the file at its path in the
/// filesystem (which is restored first), from the mapping's offset. A file that is gone, or
/// is no regular file, replays as zeros (the checkpoint then stores every page that is not).
fn file_pages(vfs: &mut Vfs, path: &[u8], offset: u64) -> Option<Rc<dyn wasmshim_cpu::PageSource>> {
    let ino = vfs.resolve(crate::vfs::ROOT_LOC, path, true).ok()?.ino;
    let contents = vfs.file_contents(ino).ok()?;
    Some(contents.pages(offset, contents.len()))
}

fn baseline(vfs: &mut Vfs, v: &Vma) -> Baseline {
    match &v.kind {
        VmaKind::File { path, offset } => match file_pages(vfs, path, *offset) {
            Some(pages) => Baseline::Source(pages, 0),
            None => Baseline::Zero,
        },
        VmaKind::Shared { .. } => Baseline::Shared,
        _ => Baseline::Zero,
    }
}

fn replay(vfs: &mut Vfs, mem: &mut dyn GuestMemory, v: &Vma) -> Result<(), CkptError> {
    let len = v.end - v.start;
    let r: Result<(), MapError> = match &v.kind {
        // As `mmap` made it: anonymous memory, its pages that hold the file's bytes from the
        // file (the rest past the file's end, zeros either way, kept as a range when large).
        VmaKind::File { path, offset } => {
            let contents = vfs
                .resolve(crate::vfs::ROOT_LOC, path, true)
                .and_then(|at| vfs.file_contents(at.ino))
                .ok();
            mem.map(v.start, len, v.perms)
                .and_then(|()| match contents {
                    Some(c) if *offset < c.len() => {
                        let size = c.len();
                        let pages = crate::mm::page_up(size - offset).min(len);
                        mem.map_source(v.start, pages, v.perms, c.pages(*offset, size), 0)
                    }
                    _ => Ok(()),
                })
        }
        VmaKind::Shared { obj, offset, .. } => mem.map_shared(
            v.start,
            len,
            v.perms,
            obj.pages.clone(),
            offset / wasmshim_cpu::PAGE_SIZE,
        ),
        _ => mem.map(v.start, len, v.perms),
    };
    r.map_err(|_| CkptError::new("a mapping does not fit the restored address space"))
}

/// Saving: shared objects by address, defined where first met.
struct Saver<'k> {
    objs: Objects,
    vfs: &'k mut Vfs,
    /// Address spaces saved so far (a space's pages are keyed by its number).
    spaces: u64,
    /// The frames the address spaces saved so far hold, numbered (one page held by several is
    /// saved once).
    frames: wasmshim_kernel::checkpoint::FrameNumbers,
    /// Memory objects saved so far (their pages are keyed by `OBJECT_SPACES` + their number).
    obj_spaces: u64,
    /// The container, its pages put as they are met (keyed `space << 48 | address`), each
    /// distinct one held deflated: what a save holds beside the machine is about the
    /// checkpoint's compressed size.
    snap: Snapshot,
    /// The network provider, for its records of provider sockets.
    net: Option<&'k dyn crate::net::Network>,
    /// A provider socket was saved (the provider's own record is then required).
    inet: bool,
    /// The ids of the filesystem's page-cache objects (saved ahead of it).
    files: std::collections::BTreeSet<u64>,
    /// Page-cache objects of files that are gone (unlinked while mapped: Chromium's `/dev/shm`
    /// files), by id, with the extent their mappings reach: saved with their pages.
    orphans: BTreeMap<u64, u64>,
    /// Connected local sockets and their peers, linked after every object is saved.
    peers: Vec<(
        crate::objects::unix::UnixRef,
        std::rc::Weak<RefCell<crate::objects::unix::UnixSocket>>,
    )>,
}

fn save_addr(a: &Option<std::net::SocketAddr>, w: &mut Writer) {
    match a {
        None => 0u8.save(w),
        Some(std::net::SocketAddr::V4(v)) => {
            4u8.save(w);
            v.ip().octets().save(w);
            v.port().save(w);
        }
        Some(std::net::SocketAddr::V6(v)) => {
            6u8.save(w);
            v.ip().octets().save(w);
            v.port().save(w);
            (v.flowinfo(), v.scope_id()).save(w);
        }
    }
}

/// Memory objects' pages go into the container as address spaces' do (deduplicated and
/// compressed with them), each object under a space of its own from here up.
const OBJECT_SPACES: u64 = 1 << 15;

/// The space a disk held in memory keeps its written pages in, by their first byte on the disk:
/// the last object space, which no memory object takes.
const DISK_SPACE: u64 = 2 * OBJECT_SPACES - 1;

/// A local socket's state tag with this bit: its record ends with what it has queued (bytes,
/// datagrams, connections not accepted yet). Without it, the record is as
/// before, so a socket with nothing queued saves the same bytes as it always did.
const QUEUED: u8 = 0x80;

/// Where a memory object's pages go: the container's pages, under the next object space.
struct ObjectPages<'a> {
    next: &'a mut u64,
    pages: &'a mut Snapshot,
}

/// Saves a memory object's first `len` bytes (writing its object space's number): the pages
/// that differ from `baseline` (the image's bytes, for a page cache made from a file still in
/// the image: a restore reads the rest from the image again), or without one the pages that
/// are not zero.
fn save_object_pages(
    obj: &crate::shm::MemObject,
    len: u64,
    baseline: Option<&Rc<dyn wasmshim_cpu::PageSource>>,
    out: ObjectPages<'_>,
    w: &mut Writer,
) -> Result<(), CkptError> {
    let n = *out.next;
    if n >= OBJECT_SPACES - 1 {
        return Err(unsupported("more memory objects than a checkpoint holds"));
    }
    *out.next += 1;
    n.save(w);
    let space = (OBJECT_SPACES + n) << SPACE_SHIFT;
    let count = crate::mm::page_up(len) / wasmshim_cpu::PAGE_SIZE;
    let mut page = vec![0u8; wasmshim_cpu::PAGE_SIZE as usize];
    // The pages stored that the object did not count (read and not written: bytes its source no
    // longer gives, or zeros past a truncation), restored uncounted.
    let mut uncounted: Vec<u64> = Vec::new();
    for i in 0..count {
        obj.pages
            .read(i * wasmshim_cpu::PAGE_SIZE, &mut page)
            .map_err(|_| CkptError::new("a shared object's pages failed"))?;
        let differs = match baseline {
            Some(b) => {
                let base = b
                    .page(i)
                    .map_err(|_| CkptError::new("the image failed under a page cache"))?;
                page[..] != base[..]
            }
            None => page.iter().any(|&b| b != 0),
        };
        // A page the guest wrote counts in its memory: stored even with its source's bytes, so that
        // the restore, which counts what it writes, counts it as the saved machine did.
        let counted = obj.pages.counted(i);
        if differs || counted {
            out.pages
                .put_page(space | (i * wasmshim_cpu::PAGE_SIZE), &page)
                .map_err(|e| CkptError(format!("snapshot pages: {e:?}")))?;
            if !counted {
                uncounted.push(i);
            }
        }
    }
    uncounted.save(w);
    Ok(())
}

/// Gives each disk a restore made for the files of mounted file systems its reader, made again
/// over its restored loop device, shallowest first (a disk on another's file reads through it).
fn give_disks(loops: &crate::block::Loops, vfs: &mut Vfs) -> Result<(), CkptError> {
    let mut disks: Vec<_> = crate::vfs::ckpt::RESTORED_DISKS.with(|m| {
        m.borrow()
            .values()
            .map(|(d, p)| (d.origin(), p.clone()))
            .collect()
    });
    disks.sort_by_key(|(o, _)| (o.depth, o.device));
    for (o, pending) in disks {
        pending.give(disk_reader(o, loops, vfs)?);
    }
    Ok(())
}

/// The reader of the disk `o` names, over its restored loop device.
#[cfg(any(feature = "ext4", feature = "erofs"))]
fn disk_reader(
    o: crate::vfs::disk::Origin,
    loops: &crate::block::Loops,
    vfs: &mut Vfs,
) -> Result<Rc<dyn crate::vfs::disk::DiskFiles>, CkptError> {
    use crate::vfs::disk::Format;
    let (window, depth) = crate::loopfs::loop_bytes(loops, vfs, o.device)
        .map_err(|e| CkptError(format!("loop{}'s disk: {e:?}", o.device)))?;
    if depth != o.depth {
        return Err(CkptError::new("a disk at another depth than saved"));
    }
    let files = match o.format {
        #[cfg(feature = "erofs")]
        Format::Erofs => crate::erofs::reader(window),
        #[cfg(feature = "ext4")]
        Format::Ext4 => crate::ext4::reader(window),
        #[allow(unreachable_patterns)]
        _ => {
            return Err(CkptError::new(
                "a disk of a format this build does not read",
            ));
        }
    };
    files.map_err(|e| CkptError(format!("loop{}'s disk: {e:?}", o.device)))
}

/// The reader of the disk `o` names: none in a build that reads no disk's format.
#[cfg(not(any(feature = "ext4", feature = "erofs")))]
fn disk_reader(
    o: crate::vfs::disk::Origin,
    _: &crate::block::Loops,
    _: &mut Vfs,
) -> Result<Rc<dyn crate::vfs::disk::DiskFiles>, CkptError> {
    Err(CkptError(format!(
        "a disk of loop{}, of a format this build does not read",
        o.device
    )))
}

/// A space's stored pages, in order of place: each inflated only when it is taken.
struct SpacePages<'s> {
    snap: &'s Snapshot,
    pages: std::vec::IntoIter<(u64, &'s wasmshim_snapshot::Digest)>,
}

impl<'s> Iterator for SpacePages<'s> {
    type Item = Result<(u64, std::borrow::Cow<'s, [u8]>), CkptError>;

    fn next(&mut self) -> Option<Self::Item> {
        let (at, d) = self.pages.next()?;
        Some(
            self.snap
                .chunk(d)
                .map(|bytes| (at, bytes))
                .ok_or_else(|| CkptError::new("the snapshot lacks a page's chunk")),
        )
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.pages.size_hint()
    }
}

impl ExactSizeIterator for SpacePages<'_> {}

/// Pages written to a memory object in one call: a memory reached over a link sends each call's
/// together, and a restore holds no more than these inflated at once besides the frames.
const WRITE_BATCH: usize = 256;

/// Writes `pages` into `mem` a batch at a time, inflating each as it is taken: those at the
/// indices `uncounted` names (ascending) as pages held to be read, which do not count
/// ([`wasmshim_cpu::SharedMemory::write_uncounted`]), the others as written.
fn write_object_pages(
    mem: &dyn wasmshim_cpu::SharedMemory,
    len: u64,
    pages: SpacePages<'_>,
    uncounted: &[u64],
) -> Result<(), CkptError> {
    if uncounted.windows(2).any(|p| p[0] >= p[1]) {
        return Err(CkptError::new("an object's uncounted pages out of order"));
    }
    let flush = |batch: &mut Vec<(u64, std::borrow::Cow<'_, [u8]>)>, counted: bool| {
        if batch.is_empty() {
            return Ok(());
        }
        let at: Vec<(u64, &[u8])> = batch.iter().map(|(o, b)| (*o, &b[..])).collect();
        let written = if counted {
            mem.write_pages(&at)
        } else {
            mem.write_uncounted(&at)
        };
        batch.clear();
        written.map_err(|_| CkptError::new("a shared object's page could not be written"))
    };
    let mut batch = Vec::with_capacity(WRITE_BATCH.min(pages.len()));
    let mut batch_counted = true;
    let mut rest = uncounted.iter().peekable();
    for page in pages {
        let (offset, bytes) = page?;
        if bytes.len() as u64 != wasmshim_cpu::PAGE_SIZE || offset >= crate::mm::page_up(len) {
            return Err(CkptError::new("a bad page of a shared object"));
        }
        let index = offset / wasmshim_cpu::PAGE_SIZE;
        if rest.peek().is_some_and(|&&u| u < index) {
            return Err(CkptError::new(
                "an uncounted page the object does not store",
            ));
        }
        let counted = rest.next_if(|&&u| u == index).is_none();
        if counted != batch_counted || batch.len() == WRITE_BATCH {
            flush(&mut batch, batch_counted)?;
            batch_counted = counted;
        }
        batch.push((offset, bytes));
    }
    if rest.next().is_some() {
        return Err(CkptError::new(
            "an uncounted page the object does not store",
        ));
    }
    flush(&mut batch, batch_counted)
}

/// The container's pages by space (an address space, a memory object, the disk), each a page's
/// place in its space and its chunk: a restore takes a space's pages when it loads the space,
/// and inflates each page as it is taken, so a container that holds its chunks deflated is
/// never inflated whole, nor a space at a time.
struct SavedPages<'s> {
    snap: &'s Snapshot,
    by_space: BTreeMap<u64, Vec<(u64, &'s wasmshim_snapshot::Digest)>>,
}

impl<'s> SavedPages<'s> {
    fn of(snap: &'s Snapshot) -> Self {
        let mut by_space: BTreeMap<u64, Vec<_>> = BTreeMap::new();
        for (key, d) in snap.page_chunks() {
            by_space
                .entry(key >> SPACE_SHIFT)
                .or_default()
                .push((key & ((1 << SPACE_SHIFT) - 1), d));
        }
        Self { snap, by_space }
    }

    /// Space `space`'s pages, (place, bytes), in order of place; none if it has none.
    fn take(&mut self, space: u64) -> SpacePages<'s> {
        SpacePages {
            snap: self.snap,
            pages: self.by_space.remove(&space).unwrap_or_default().into_iter(),
        }
    }

    /// Every space was taken.
    fn is_empty(&self) -> bool {
        self.by_space.is_empty()
    }
}

/// Saved pages of memory objects to write once the disks they came from read ([`Kernel::restore`]):
/// a write may read the rest of its page from the object's baseline first.
type Later<'s> = Vec<(
    Rc<dyn wasmshim_cpu::SharedMemory>,
    u64,
    SpacePages<'s>,
    Vec<u64>,
)>;

/// A new memory object (this frontend's kind) as [`save_object_pages`] saved it: `baseline`'s
/// pages (read as they are touched) with the saved ones over them, written now or, with `later`,
/// put there to write once its baseline reads.
fn load_object_pages<'s>(
    frontend: &dyn wasmshim_kernel::Frontend,
    len: u64,
    baseline: Option<(Rc<dyn wasmshim_cpu::PageSource>, u64)>,
    pages: &mut SavedPages<'s>,
    r: &mut Reader<'_>,
    later: Option<&mut Later<'s>>,
) -> Result<Rc<dyn wasmshim_cpu::SharedMemory>, CkptError> {
    let n = u64::load(r)?;
    if n >= OBJECT_SPACES - 1 {
        return Err(CkptError::new("a bad object space"));
    }
    let mem = frontend
        .new_shared_memory(baseline)
        .map_err(|_| CkptError::new("a shared object could not be made"))?;
    let held = pages.take(OBJECT_SPACES + n);
    let uncounted: Vec<u64> = Ckpt::load(r)?;
    if let Some(later) = later {
        later.push((mem.clone(), len, held, uncounted));
        return Ok(mem);
    }
    write_object_pages(&*mem, len, held, &uncounted)?;
    Ok(mem)
}

/// The baseline of a page cache made from a file of the image or of a disk at `origin`, as the
/// object's source.
#[allow(clippy::type_complexity)]
fn origin_source(
    vfs: &Vfs,
    origin: Option<&crate::vfs::PageOrigin>,
) -> Result<Option<(Rc<dyn wasmshim_cpu::PageSource>, u64)>, CkptError> {
    origin
        .map(|o| {
            let len = match o {
                crate::vfs::PageOrigin::Image { len, .. }
                | crate::vfs::PageOrigin::Disk { len, .. } => *len,
            };
            vfs.origin_pages(o)
                .map(|p| (p, crate::mm::page_up(len) / wasmshim_cpu::PAGE_SIZE))
                .ok_or_else(|| CkptError::new("a page cache from an image, without the image"))
        })
        .transpose()
}

/// Saves where a page-cache object came from, if anywhere: a disk by its loop device.
fn save_origin(origin: Option<&crate::vfs::PageOrigin>, w: &mut Writer) {
    use crate::vfs::PageOrigin;
    match origin {
        None => 0u8.save(w),
        Some(PageOrigin::Image { offset, len }) => {
            1u8.save(w);
            (*offset, *len).save(w);
        }
        Some(PageOrigin::Disk { disk, file, len }) => {
            2u8.save(w);
            disk.origin().save(w);
            (*file, *len).save(w);
        }
    }
}

/// Loads what [`save_origin`] wrote; a disk is the restore's at its loop device, made now as a
/// reader to come if the restore has none there yet.
fn load_origin(r: &mut Reader<'_>) -> Result<Option<crate::vfs::PageOrigin>, CkptError> {
    use crate::vfs::PageOrigin;
    Ok(match u8::load(r)? {
        0 => None,
        1 => {
            let (offset, len) = Ckpt::load(r)?;
            Some(PageOrigin::Image { offset, len })
        }
        2 => {
            let disk = crate::vfs::ckpt::pending_disk(Ckpt::load(r)?)?;
            let (file, len) = Ckpt::load(r)?;
            Some(PageOrigin::Disk { disk, file, len })
        }
        _ => return Err(CkptError::new("a bad page-cache origin")),
    })
}
/// Credentials a local message carries, as saved: (process, user, group).
fn ucred(c: crate::objects::unix::Ucred) -> (u32, u32, u32) {
    (c.pid, c.uid, c.gid)
}

fn load_ucred((pid, uid, gid): (u32, u32, u32)) -> crate::objects::unix::Ucred {
    crate::objects::unix::Ucred { pid, uid, gid }
}

fn save_sock_name(n: &Option<crate::objects::unix::SockName>, w: &mut Writer) {
    use crate::objects::unix::SockName;
    match n {
        None => 0u8.save(w),
        Some(SockName::Unix(p)) => {
            1u8.save(w);
            w.bytes(p);
        }
        Some(SockName::Inet(a)) => {
            2u8.save(w);
            save_addr(&Some(*a), w);
        }
    }
}

fn load_sock_name(r: &mut Reader<'_>) -> Result<Option<crate::objects::unix::SockName>, CkptError> {
    use crate::objects::unix::SockName;
    Ok(match u8::load(r)? {
        0 => None,
        1 => Some(SockName::Unix(r.bytes()?.to_vec())),
        2 => Some(SockName::Inet(
            load_addr(r)?.ok_or_else(|| CkptError::new("bad socket name"))?,
        )),
        _ => return Err(CkptError::new("bad socket name")),
    })
}

fn save_unix_name(n: &Option<crate::objects::unix::UnixName>, w: &mut Writer) {
    use crate::objects::unix::UnixName;
    match n {
        None => 0u8.save(w),
        Some(UnixName::Ino(i)) => (1u8, *i).save(w),
        Some(UnixName::Abstract(b)) => {
            2u8.save(w);
            w.bytes(b);
        }
        Some(UnixName::Port(stream, v6, port)) => {
            3u8.save(w);
            (*stream, *v6, *port).save(w);
        }
    }
}

fn load_unix_name(r: &mut Reader<'_>) -> Result<Option<crate::objects::unix::UnixName>, CkptError> {
    use crate::objects::unix::UnixName;
    Ok(match u8::load(r)? {
        0 => None,
        1 => Some(UnixName::Ino(u64::load(r)?)),
        2 => Some(UnixName::Abstract(r.bytes()?.to_vec())),
        3 => {
            let (stream, v6, port) = Ckpt::load(r)?;
            Some(UnixName::Port(stream, v6, port))
        }
        _ => return Err(CkptError::new("bad socket registration")),
    })
}

fn load_addr(r: &mut Reader<'_>) -> Result<Option<std::net::SocketAddr>, CkptError> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    Ok(match u8::load(r)? {
        0 => None,
        4 => {
            let ip: [u8; 4] = Ckpt::load(r)?;
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(ip),
                u16::load(r)?,
            )))
        }
        6 => {
            let ip: [u8; 16] = Ckpt::load(r)?;
            let port = u16::load(r)?;
            let (flow, scope) = Ckpt::load(r)?;
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(ip),
                port,
                flow,
                scope,
            )))
        }
        _ => return Err(CkptError::new("bad socket address")),
    })
}

/// Page keys: an address space's number above the 48-bit guest address.
const SPACE_SHIFT: u32 = 48;

impl Saver<'_> {
    /// Saves a reference to `rc`; the first time also its contents (`body`).
    fn rc<T: ?Sized>(
        &mut self,
        w: &mut Writer,
        rc: &Rc<T>,
        body: impl FnOnce(&mut Self, &mut Writer) -> Result<(), CkptError>,
    ) -> Result<(), CkptError> {
        let (index, first) = self.objs.index(Rc::as_ptr(rc) as *const () as usize);
        index.save(w);
        first.save(w);
        if first {
            body(self, w)?;
        }
        Ok(())
    }

    fn file(&mut self, w: &mut Writer, f: &FileRef) -> Result<(), CkptError> {
        self.rc(w, f, |s, w| {
            let of = f.borrow();
            s.kind(w, &of.kind)?;
            of.flags.save(w);
            of.offset.save(w);
            of.path.save(w);
            of.owner.save(w);
            of.dir_cursor.save(w);
            Ok(())
        })
    }

    fn kind(&mut self, w: &mut Writer, k: &FileKind) -> Result<(), CkptError> {
        match k {
            FileKind::Stdio(s) => {
                0u8.save(w);
                (*s as u8).save(w);
            }
            FileKind::Inode { mnt, ino, device } => {
                1u8.save(w);
                mnt.save(w);
                ino.save(w);
                device.save(w);
            }
            FileKind::Pipe { pipe, end, fifo } => {
                2u8.save(w);
                // The end as a pipe's always was (0 read, 1 write); a named FIFO's (2 for both)
                // adds 0x10, and its place follows.
                let code: u8 = match end {
                    End::Read => 0,
                    End::Write => 1,
                    End::Both => 2,
                };
                match fifo {
                    Some(at) => {
                        (code | 0x10).save(w);
                        at.save(w);
                    }
                    None => code.save(w),
                }
                self.rc(w, pipe, |_, w| {
                    let p = pipe.borrow();
                    p.id.save(w);
                    p.generation.save(w);
                    p.buf.save(w);
                    p.readers.save(w);
                    p.writers.save(w);
                    (p.capacity as u64).save(w);
                    Ok(())
                })?;
            }
            // A watch of the mount table is not saved: the loader starts it again.
            FileKind::Proc {
                mnt,
                key,
                data,
                ctl,
                watch,
            } => {
                3u8.save(w);
                mnt.save(w);
                w.bytes(key);
                w.bytes(data);
                ctl.is_some().save(w);
                if let Some(c) = ctl {
                    c.save(w);
                    // A pressure file: the window its trigger last reported.
                    if let crate::procfs::Ctl::Pressure { .. } = c {
                        watch.as_ref().map_or(0, |w| w.get()).save(w);
                    }
                }
            }
            FileKind::ProcDir { mnt, path } => {
                4u8.save(w);
                mnt.save(w);
                path.save(w);
            }
            FileKind::EventFd(e) => {
                5u8.save(w);
                self.rc(w, e, |_, w| {
                    let e = e.borrow();
                    ((e.id, e.count), (e.semaphore, e.generation)).save(w);
                    Ok(())
                })?;
            }
            FileKind::TimerFd(t) => {
                6u8.save(w);
                self.rc(w, t, |_, w| {
                    let t = t.borrow();
                    (t.id, t.realtime, t.next).save(w);
                    (t.interval, t.ticks, t.total).save(w);
                    Ok(())
                })?;
            }
            FileKind::Epoll(e) => {
                7u8.save(w);
                self.rc(w, e, |s, w| {
                    let e = e.borrow();
                    e.id.save(w);
                    (e.interests.len() as u64).save(w);
                    for (fd, i) in &e.interests {
                        fd.save(w);
                        match i.file.upgrade() {
                            Some(f) => {
                                true.save(w);
                                s.file(w, &f)?;
                            }
                            None => false.save(w),
                        }
                        (i.events, i.data, i.last_gen).save(w);
                        i.disabled.save(w);
                    }
                    Ok(())
                })?;
            }
            FileKind::SignalFd(sfd) => {
                8u8.save(w);
                self.rc(w, sfd, |_, w| {
                    sfd.borrow().mask.save(w);
                    Ok(())
                })?;
            }
            FileKind::PidFd { pid } => {
                9u8.save(w);
                pid.save(w);
            }
            FileKind::MntNs { ns } => {
                22u8.save(w);
                ns.save(w);
            }
            FileKind::Inotify(i) => {
                13u8.save(w);
                self.rc(w, i, |_, w| {
                    let i = i.borrow();
                    (i.id, i.generation, i.next_wd).save(w);
                    i.watches.save(w);
                    i.queue.save(w);
                    i.overflowed.save(w);
                    Ok(())
                })?;
            }
            FileKind::MQueue(_) => return Err(unsupported("a message queue")),
            FileKind::Unix(u) => {
                11u8.save(w);
                self.unix_socket(w, u)?;
            }
            // Another protocol's socket (a uevent socket) says its protocol, as does a route
            // socket given a receive buffer or credentials, or that dropped an answer; a plain
            // route socket's record is the one it always was.
            FileKind::Netlink(n)
                if n.borrow().protocol != crate::objects::netlink::NETLINK_ROUTE
                    || n.borrow().rcvbuf.is_some()
                    || n.borrow().passcred
                    || n.borrow().overrun =>
            {
                18u8.save(w);
                self.rc(w, n, |_, w| {
                    let n = n.borrow();
                    ((n.id, n.port), (n.groups, n.protocol)).save(w);
                    n.queue.save(w);
                    n.generation.save(w);
                    (n.passcred, n.rcvbuf, n.overrun).save(w);
                    Ok(())
                })?;
            }
            FileKind::Netlink(n) => {
                12u8.save(w);
                self.rc(w, n, |_, w| {
                    let n = n.borrow();
                    (n.id, n.port, n.groups).save(w);
                    n.queue.save(w);
                    n.generation.save(w);
                    Ok(())
                })?;
            }
            // A provider socket that is idle or listening, with nothing queued;
            // the provider adds its own record (which transport sockets stand behind it).
            FileKind::Inet(sock) => {
                10u8.save(w);
                self.net_socket(w, sock)?;
            }
            FileKind::Tty { .. } => return Err(unsupported("a terminal")),
            // The display's files name the device's own (its section has them); a dma-buf is its
            // buffer's object, shared with the device and every mapping of it.
            #[cfg(feature = "drm")]
            FileKind::Drm { id, ino } => {
                19u8.save(w);
                (*id, *ino).save(w);
            }
            #[cfg(feature = "drm")]
            FileKind::DmaBuf(mem) => {
                20u8.save(w);
                self.mem_object(w, mem)?;
            }
            #[cfg(feature = "bpf")]
            FileKind::Bpf { obj } => {
                23u8.save(w);
                obj.0.save(w);
            }
            #[cfg(feature = "drm")]
            FileKind::SyncFile { at } => {
                21u8.save(w);
                at.save(w);
            }
            FileKind::Userfaultfd(u) => {
                15u8.save(w);
                self.rc(w, u, |_, w| {
                    let u = u.borrow();
                    (u.id, u.mm, u.features).save(w);
                    Ok(())
                })?;
            }
            #[cfg(feature = "binder")]
            FileKind::Binder { id, ino } => {
                16u8.save(w);
                (*id, *ino).save(w);
            }
            // A region: its state, its node, and its memory once mapped (the object its shared
            // mappings name).
            #[cfg(feature = "ashmem")]
            FileKind::Ashmem(a) => {
                24u8.save(w);
                self.rc(w, a, |s, w| {
                    let a = a.borrow();
                    w.bytes(&a.region.to_bytes());
                    a.ino.save(w);
                    a.mem.is_some().save(w);
                    if let Some(mem) = &a.mem {
                        s.mem_object(w, mem)?;
                    }
                    Ok(())
                })?;
            }
            #[cfg(feature = "selinux")]
            FileKind::Selinux(s) => {
                17u8.save(w);
                let (tag, pid, attr) = crate::selinux::node_code(&s.node);
                (tag, pid, attr).save(w);
                w.bytes(&s.data);
            }
            FileKind::HidRaw(h) => {
                14u8.save(w);
                self.rc(w, h, |_, w| {
                    let h = h.borrow();
                    (h.id, h.dev, h.ino).save(w);
                    h.queue.save(w);
                    h.generation.save(w);
                    Ok(())
                })?;
            }
            // A reader of an input device: the device keeps what it has to read.
            #[cfg(feature = "evdev")]
            FileKind::Evdev(o) => {
                25u8.save(w);
                self.rc(w, o, |_, w| {
                    let o = o.borrow();
                    (o.id, o.n, o.client).save(w);
                    (o.ino, o.generation).save(w);
                    Ok(())
                })?;
            }
        }
        Ok(())
    }

    /// A provider socket: idle or listening with nothing queued, plus the
    /// provider's record of it.
    fn net_socket(&mut self, w: &mut Writer, sock: &crate::net::NetRef) -> Result<(), CkptError> {
        self.rc(w, sock, |s, w| {
            let n = sock.borrow();
            if let Some(what) = n.not_quiescent() {
                return Err(unsupported(what));
            }
            s.inet = true;
            let net = s
                .net
                .ok_or_else(|| unsupported("a socket without a network"))?;
            let record = net
                .checkpoint(sock)
                .map_err(|e| CkptError(format!("cannot checkpoint a socket: {e}")))?;
            let proto: u8 = match n.proto {
                crate::net::Proto::Tcp => 0,
                crate::net::Proto::Udp => 1,
                crate::net::Proto::Icmp => 2,
            };
            (n.id, proto).save(w);
            (n.v6, n.v6only, n.state == crate::net::NetState::Listening).save(w);
            save_addr(&n.local, w);
            save_addr(&n.remote, w);
            (n.rx_cap as u64, n.tx_cap as u64).save(w);
            (n.shut_wr, n.shut_rd, n.linger_zero).save(w);
            (n.rcvtimeo, n.sndtimeo).save(w);
            (n.backlog as u64, n.dgrams_dropped).save(w);
            (n.nodelay, n.keepalive).save(w);
            n.opts.save(w);
            n.generation.save(w);
            w.bytes(&record);
            Ok(())
        })
    }

    /// A local socket (AF_UNIX, or an AF_INET/AF_INET6 one on the in-kernel loopback with
    /// its network half): unconnected or listening, nothing queued. Its bound
    /// name is registered again on restore.
    fn unix_socket(
        &mut self,
        w: &mut Writer,
        u: &crate::objects::unix::UnixRef,
    ) -> Result<(), CkptError> {
        use crate::objects::unix::UnixState;
        self.rc(w, u, |s, w| {
            let b = u.borrow();
            // (state, backlog): unconnected, listening, connected (its peer is linked after
            // every object is saved: the two ends refer to each other). With `QUEUED` set, the
            // record ends with what is queued: stream bytes and datagrams not
            // read yet, and a listener's connections not accepted yet. A socket with nothing
            // queued has no `QUEUED` flag and no such trailer.
            let queued = !b.rx.is_empty()
                || !b.msgs.is_empty()
                || matches!(&b.state, UnixState::Listening { queue, .. } if !queue.is_empty());
            // An unconnected datagram socket's default destination (`connect` on a datagram
            // socket) is linked as a connected socket's peer is; one whose destination has gone
            // keeps that it had one (`peer_gone`), so its next send is refused as before.
            let dgram = b.ty == crate::objects::unix::SockType::Dgram
                && matches!(b.state, UnixState::Unconnected);
            let had_peer = dgram && !b.peer.ptr_eq(&std::rc::Weak::new());
            let dest_gone = had_peer && b.peer.upgrade().is_none();
            if had_peer && !dest_gone {
                s.peers.push((u.clone(), b.peer.clone()));
            }
            let state: (u8, u64) = match &b.state {
                UnixState::Unconnected => (0, 0),
                UnixState::Listening { backlog, .. } => (1, *backlog as u64),
                UnixState::Connected => {
                    s.peers.push((u.clone(), b.peer.clone()));
                    (2, 0)
                }
            };
            if !b.rx_fds.is_empty() || b.msgs.iter().any(|m| !m.fds.is_empty()) {
                return Err(unsupported("a local socket with descriptions in flight"));
            }
            let state = (state.0 | if queued { QUEUED } else { 0 }, state.1);
            (b.id, b.ty.raw(), b.family).save(w);
            state.save(w);
            save_sock_name(&b.name, w);
            save_unix_name(&b.reg, w);
            save_sock_name(&b.peer_name, w);
            (
                b.rx_read,
                (b.read_shut, b.write_shut, b.peer_gone || dest_gone),
            )
                .save(w);
            (b.peer_cred.map(ucred), b.v6only, b.generation).save(w);
            (b.rcvtimeo, b.sndtimeo, b.nodelay).save(w);
            b.opts.save(w);
            (b.reset, b.reset_pending).save(w);
            (b.sid, b.peer_sid).save(w);
            b.passcred.save(w);
            match &b.net {
                Some(n) => {
                    true.save(w);
                    s.net_socket(w, n)?;
                }
                None => false.save(w),
            }
            if queued {
                let (a, z) = b.rx.as_slices();
                w.bytes(&[a, z].concat());
                (b.rx_creds.len() as u64).save(w);
                for &(start, end, c) in &b.rx_creds {
                    (start, end, ucred(c)).save(w);
                }
                (b.msgs.len() as u64).save(w);
                for m in &b.msgs {
                    w.bytes(&m.data);
                    save_sock_name(&m.from, w);
                    m.creds.map(ucred).save(w);
                }
                let queue: Vec<crate::objects::unix::UnixRef> = match &b.state {
                    UnixState::Listening { queue, .. } => queue.iter().cloned().collect(),
                    _ => Vec::new(),
                };
                drop(b);
                (queue.len() as u64).save(w);
                for q in &queue {
                    s.unix_socket(w, q)?;
                }
            }
            Ok(())
        })
    }

    /// A shared memory object: an anonymous one (`MAP_SHARED | MAP_ANONYMOUS`, a fixed size) or
    /// a device's buffer by identity, with its pages that are not zero. A file's page cache, a
    /// memfd or a `/dev/shm` file (no fixed size) is refused.
    fn mem_object(&mut self, w: &mut Writer, obj: &crate::shm::MemRef) -> Result<(), CkptError> {
        self.rc(w, obj, |s, w| match obj.size {
            // A file's page cache or a memfd: saved with the filesystem, named by id.
            None if s.files.contains(&obj.id) => {
                (1u8, obj.id).save(w);
                Ok(())
            }
            None if s.orphans.contains_key(&obj.id) => {
                let extent = s.orphans[&obj.id];
                (2u8, obj.id).save(w);
                extent.save(w);
                let origin = s.vfs.page_origin(obj.id).cloned();
                let base = origin.as_ref().and_then(|o| s.vfs.origin_pages(o));
                save_origin(origin.as_ref().filter(|_| base.is_some()), w);
                let out = ObjectPages {
                    next: &mut s.obj_spaces,
                    pages: &mut s.snap,
                };
                save_object_pages(obj, extent, base.as_ref(), out, w)
            }
            None => Err(unsupported(
                "a shared mapping of a file outside the filesystem",
            )),
            Some(size) => {
                // A device's buffer (its mappings cannot grow) is told apart by its tag.
                (if obj.dont_expand { 3u8 } else { 0u8 }, obj.id).save(w);
                size.save(w);
                let out = ObjectPages {
                    next: &mut s.obj_spaces,
                    pages: &mut s.snap,
                };
                save_object_pages(obj, size, None, out, w)
            }
        })
    }

    fn process(&mut self, w: &mut Writer, p: &Process) -> Result<(), CkptError> {
        (p.ppid, p.pgid, p.sid).save(w);
        self.rc(w, &p.mm, |s, w| {
            let mm = p.mm.borrow();
            // The shared objects it maps: defined before the mappings that name them.
            let objs: Vec<crate::shm::MemRef> = mm
                .vmas()
                .filter_map(|v| match &v.kind {
                    VmaKind::Shared { obj, .. } => Some(obj.clone()),
                    _ => None,
                })
                .collect();
            (objs.len() as u64).save(w);
            for obj in &objs {
                s.mem_object(w, obj)?;
            }
            let vfs = &mut *s.vfs;
            let space = s.spaces << SPACE_SHIFT;
            s.spaces += 1;
            let snap = &mut s.snap;
            let mut twice = false;
            mm.save(
                w,
                &mut |v| baseline(vfs, v),
                &mut |addr, page| twice |= snap.put_page(space | addr, page).is_err(),
                &mut s.frames,
            )?;
            if twice {
                return Err(CkptError::new("snapshot pages: a page met twice"));
            }
            Ok(())
        })?;
        self.rc(w, &p.fds, |s, w| {
            let fds = p.fds.borrow();
            (fds.iter().count() as u64).save(w);
            for (fd, slot) in fds.iter() {
                fd.save(w);
                slot.cloexec.save(w);
                s.file(w, &slot.file)?;
            }
            Ok(())
        })?;
        p.cwd.save(w);
        p.umask.save(w);
        self.rc(w, &p.sigactions, |_, w| {
            for a in p.sigactions.borrow().iter() {
                save_sigaction(a, w);
            }
            Ok(())
        })?;
        for b in [&p.exe, &p.comm, &p.cmdline, &p.environ, &p.auxv] {
            b.save(w);
        }
        p.threads.save(w);
        p.children.save(w);
        p.exit_signal.save(w);
        p.pending.save(w);
        p.vfork_parent.save(w);
        p.creds.save(w);
        p.itimers.save(w);
        p.timers.save(w);
        p.semundo.save(w);
        p.oom_score_adj.save(w);
        p.oom_score_adj_min.save(w);
        p.dumpable.save(w);
        p.start_ns.save(w);
        Ok(())
    }
}

/// A process's `oom_score_adj` or its floor, which a checkpoint holds within Linux's range.
fn oom_adj(r: &mut Reader<'_>) -> Result<i32, CkptError> {
    let v = i32::load(r)?;
    if crate::procfs::OOM_SCORE_ADJ.contains(&v) {
        Ok(v)
    } else {
        Err(CkptError::new("an oom_score_adj out of range"))
    }
}

/// Loading: the objects in the order they were defined.
struct Loader<'k> {
    objs: Vec<Option<Rc<dyn Any>>>,
    vfs: &'k mut Vfs,
    frontend: &'k dyn wasmshim_kernel::Frontend,
    /// Address spaces loaded so far.
    spaces: u64,
    /// The frames of the address spaces loaded so far, by the numbers the checkpoint gave them.
    frames: wasmshim_kernel::checkpoint::Frames<'k>,
    /// The container's pages by address space number.
    pages: SavedPages<'k>,
    /// Provider sockets loaded so far, with their provider records.
    inet: Vec<(crate::net::NetRef, Vec<u8>)>,
    /// Named FIFOs' pipes, by the descriptions that hold them.
    fifos: Vec<(crate::vfs::Ino, crate::pipe::PipeRef, End)>,
    /// Bound socket names to register again.
    names: Vec<(
        crate::objects::unix::UnixName,
        std::rc::Weak<RefCell<crate::objects::unix::UnixSocket>>,
    )>,
    /// The bpf(2) objects of the descriptions loaded, one for each description: each holds its
    /// object once (none in a build without the feature `bpf`).
    #[cfg_attr(not(feature = "bpf"), allow(dead_code))]
    bpf_files: Vec<u32>,
    /// The ids of the `NETLINK_NETFILTER` sockets loaded: the only owners a log group may have.
    #[cfg_attr(not(feature = "netfilter"), allow(dead_code))]
    netfilter_socks: Vec<u64>,
    /// The ashmem regions loaded, for the kernel's list of them.
    #[cfg(feature = "ashmem")]
    ashmem: Vec<std::rc::Weak<RefCell<crate::ashmem::AshmemOpen>>>,
    /// How many object definitions enclose the one being read.
    depth: u32,
}

/// The deepest nesting of object definitions a restore reads. A machine's own state nests a few
/// levels (a descriptor table, an epoll set's interests at most `EP_MAX_NESTS` deep, a
/// listening socket's queue); a body nested deeper is malformed, and reading it recursively
/// could exhaust the stack.
const MAX_OBJECT_DEPTH: u32 = 32;

impl Loader<'_> {
    fn rc<T: 'static>(
        &mut self,
        r: &mut Reader<'_>,
        body: impl FnOnce(&mut Self, &mut Reader<'_>) -> Result<Rc<T>, CkptError>,
    ) -> Result<Rc<T>, CkptError> {
        let index = u64::load(r)?;
        let first = bool::load(r)?;
        let index = usize::try_from(index).map_err(|_| CkptError::new("bad object index"))?;
        if first {
            if index != self.objs.len() {
                return Err(CkptError::new("objects out of order"));
            }
            if self.depth >= MAX_OBJECT_DEPTH {
                return Err(CkptError::new("objects nested too deep"));
            }
            // Reserve the slot: objects defined inside come after it.
            self.objs.push(None);
            self.depth += 1;
            let v = body(self, r);
            self.depth -= 1;
            let v = v?;
            self.objs[index] = Some(v.clone());
            Ok(v)
        } else {
            self.objs
                .get(index)
                .cloned()
                .flatten()
                .and_then(|o| o.downcast::<T>().ok())
                .ok_or_else(|| CkptError::new("a reference to a missing or different object"))
        }
    }

    fn file(&mut self, r: &mut Reader<'_>) -> Result<FileRef, CkptError> {
        self.rc(r, |s, r| {
            let kind = s.kind(r)?;
            let file = Rc::new(RefCell::new(OpenFile {
                kind,
                flags: Ckpt::load(r)?,
                offset: Ckpt::load(r)?,
                path: Ckpt::load(r)?,
                owner: Ckpt::load(r)?,
                dir_cursor: Ckpt::load(r)?,
            }));
            // A process's mounts or mountinfo watches the table again, from its count now.
            {
                let mut f = file.borrow_mut();
                let watches = crate::procfs::Ctl::watches_mounts(&f.path);
                if let FileKind::Proc { mnt, watch, .. } = &mut f.kind
                    && watches
                    && s.vfs.mounts.generated(*mnt) == Some(&b"/proc"[..])
                {
                    *watch = Some(Rc::new(std::cell::Cell::new(s.vfs.mounts.event)));
                }
            }
            // Each description counts against its mount as it did when it was opened.
            if let Some((mnt, write)) = Kernel::file_mount(&file) {
                s.vfs.mounts.hold(mnt, write);
            }
            Ok(file)
        })
    }

    fn kind(&mut self, r: &mut Reader<'_>) -> Result<FileKind, CkptError> {
        Ok(match u8::load(r)? {
            0 => FileKind::Stdio(match u8::load(r)? {
                0 => Stdio::In,
                1 => Stdio::Out,
                2 => Stdio::Err,
                _ => return Err(CkptError::new("bad stdio stream")),
            }),
            1 => {
                let at: crate::vfs::Loc = Ckpt::load(r)?;
                if !self.vfs.loc_ok(at, false) {
                    return Err(CkptError::new("a file not of its mount's file system"));
                }
                FileKind::Inode {
                    mnt: at.mnt,
                    ino: at.ino,
                    device: Ckpt::load(r)?,
                }
            }
            2 => {
                let code = u8::load(r)?;
                let end = match (code, code & 0x0f) {
                    (0x00 | 0x10, 0) => End::Read,
                    (0x01 | 0x11, 1) => End::Write,
                    (0x12, 2) => End::Both,
                    _ => return Err(CkptError::new("bad pipe end")),
                };
                let fifo = if code & 0x10 != 0 {
                    let at: crate::vfs::Loc = Ckpt::load(r)?;
                    let is_fifo = self.vfs.loc_ok(at, false)
                        && matches!(self.vfs.inode(at.ino).node, crate::vfs::Node::Special)
                        && self.vfs.inode(at.ino).mode & 0o170_000 == 0o010_000;
                    if !is_fifo {
                        return Err(CkptError::new("a FIFO's description not of a FIFO"));
                    }
                    Some(at)
                } else {
                    None
                };
                let pipe = self.rc(r, |_, r| {
                    Ok(Rc::new(RefCell::new(Pipe {
                        id: Ckpt::load(r)?,
                        generation: Ckpt::load(r)?,
                        buf: Ckpt::load(r)?,
                        readers: Ckpt::load(r)?,
                        writers: Ckpt::load(r)?,
                        capacity: usize::try_from(u64::load(r)?)
                            .map_err(|_| CkptError::new("a pipe's capacity"))?,
                    })))
                })?;
                if let Some(at) = fifo {
                    self.fifos.push((at.ino, pipe.clone(), end));
                }
                FileKind::Pipe { pipe, end, fifo }
            }
            3 => {
                let mnt = Ckpt::load(r)?;
                if self.vfs.mounts.generated(mnt).is_none() {
                    return Err(CkptError::new("an open generated file not of its mount"));
                }
                let key: Rc<[u8]> = Rc::from(r.bytes()?);
                if !crate::vfs::mounts::key_is_normal(
                    &key,
                    self.vfs.mounts.generated(mnt).unwrap_or_default(),
                ) {
                    return Err(CkptError::new(
                        "an open generated file's key not of its mount",
                    ));
                }
                let data = Rc::new(r.bytes()?.to_vec());
                let ctl = if bool::load(r)? {
                    Some(crate::procfs::Ctl::load(r)?)
                } else {
                    None
                };
                let watch = match ctl {
                    Some(crate::procfs::Ctl::Pressure { .. }) => {
                        Some(Rc::new(std::cell::Cell::new(u64::load(r)?)))
                    }
                    _ => None,
                };
                FileKind::Proc {
                    mnt,
                    key,
                    data,
                    ctl,
                    watch,
                }
            }
            4 => {
                let mnt = Ckpt::load(r)?;
                let path: Vec<u8> = Ckpt::load(r)?;
                let ok = self
                    .vfs
                    .mounts
                    .generated(mnt)
                    .is_some_and(|top| crate::vfs::mounts::key_is_normal(&path, top));
                if !ok {
                    return Err(CkptError::new(
                        "an open generated directory not of its mount",
                    ));
                }
                FileKind::ProcDir { mnt, path }
            }
            5 => FileKind::EventFd(self.rc(r, |_, r| {
                let ((id, count), (semaphore, generation)) = Ckpt::load(r)?;
                Ok(Rc::new(RefCell::new(EventFd {
                    id,
                    count,
                    semaphore,
                    generation,
                })))
            })?),
            6 => FileKind::TimerFd(self.rc(r, |_, r| {
                let (id, realtime, next) = Ckpt::load(r)?;
                let (interval, ticks, total) = Ckpt::load(r)?;
                Ok(Rc::new(RefCell::new(TimerFd {
                    id,
                    realtime,
                    next,
                    interval,
                    ticks,
                    total,
                })))
            })?),
            7 => FileKind::Epoll(self.rc(r, |s, r| {
                let id = u64::load(r)?;
                let n = u64::load(r)?;
                let mut interests = BTreeMap::new();
                for _ in 0..n {
                    let fd = i32::load(r)?;
                    let file = match bool::load(r)? {
                        true => Rc::downgrade(&s.file(r)?),
                        false => std::rc::Weak::new(),
                    };
                    let (events, data, last_gen) = Ckpt::load(r)?;
                    let disabled = Ckpt::load(r)?;
                    interests.insert(
                        fd,
                        Interest {
                            file,
                            events,
                            data,
                            last_gen,
                            disabled,
                        },
                    );
                }
                Ok(Rc::new(RefCell::new(Epoll { id, interests })))
            })?),
            8 => FileKind::SignalFd(self.rc(r, |_, r| {
                Ok(Rc::new(RefCell::new(SignalFd {
                    mask: Ckpt::load(r)?,
                })))
            })?),
            9 => FileKind::PidFd {
                pid: Ckpt::load(r)?,
            },
            22 => {
                let ns = Ckpt::load(r)?;
                if !self.vfs.mounts.ns_exists(ns) {
                    return Err(CkptError::new("a namespace descriptor of no namespace"));
                }
                FileKind::MntNs { ns }
            }
            10 => FileKind::Inet(self.net_socket(r)?),
            11 => FileKind::Unix(self.unix_socket(r)?),
            12 => FileKind::Netlink(self.rc(r, |_, r| {
                let (id, port, groups) = Ckpt::load(r)?;
                Ok(Rc::new(RefCell::new(crate::objects::netlink::Netlink {
                    id,
                    port,
                    groups,
                    // Only route sockets are saved.
                    protocol: crate::objects::netlink::NETLINK_ROUTE,
                    queue: Ckpt::load(r)?,
                    generation: Ckpt::load(r)?,
                    ..Default::default()
                })))
            })?),
            14 => FileKind::HidRaw(self.rc(r, |_, r| {
                let (id, dev, ino) = Ckpt::load(r)?;
                Ok(Rc::new(RefCell::new(crate::devices::HidOpen {
                    id,
                    dev,
                    ino,
                    queue: Ckpt::load(r)?,
                    generation: Ckpt::load(r)?,
                })))
            })?),
            #[cfg(feature = "evdev")]
            25 => FileKind::Evdev(self.rc(r, |_, r| {
                let (id, n, client) = Ckpt::load(r)?;
                let (ino, generation) = Ckpt::load(r)?;
                Ok(Rc::new(RefCell::new(crate::input::EvdevOpen {
                    id,
                    n,
                    client,
                    ino,
                    generation,
                })))
            })?),
            13 => FileKind::Inotify(self.rc(r, |_, r| {
                let (id, generation, next_wd) = Ckpt::load(r)?;
                Ok(Rc::new(RefCell::new(crate::objects::inotify::Inotify {
                    id,
                    generation,
                    next_wd,
                    watches: Ckpt::load(r)?,
                    queue: Ckpt::load(r)?,
                    overflowed: Ckpt::load(r)?,
                })))
            })?),
            #[cfg(feature = "binder")]
            16 => {
                let (id, ino) = Ckpt::load(r)?;
                FileKind::Binder { id, ino }
            }
            #[cfg(feature = "ashmem")]
            24 => {
                let a = self.rc(r, |s, r| {
                    let region = wasmshim_linux_ashmem::Region::from_bytes(r.bytes()?)
                        .map_err(|_| CkptError::new("an ashmem region"))?;
                    let ino = Ckpt::load(r)?;
                    let mem = if bool::load(r)? {
                        Some(s.mem_object(r)?)
                    } else {
                        None
                    };
                    // Memory exactly when it was mapped, of its size.
                    if region.is_mapped() != mem.is_some()
                        || mem.as_ref().is_some_and(|m| m.size != Some(region.size()))
                    {
                        return Err(CkptError::new("an ashmem region's memory"));
                    }
                    Ok(Rc::new(RefCell::new(crate::ashmem::AshmemOpen {
                        region,
                        ino,
                        mem,
                    })))
                })?;
                self.ashmem.push(Rc::downgrade(&a));
                FileKind::Ashmem(a)
            }
            #[cfg(feature = "selinux")]
            17 => {
                let (tag, pid, attr): (u8, u32, u8) = Ckpt::load(r)?;
                let node = crate::selinux::node_of(tag, pid, attr)
                    .ok_or_else(|| CkptError::new("a selinuxfs file"))?;
                FileKind::Selinux(crate::selinux::SelFile {
                    node,
                    data: r.bytes()?.to_vec(),
                })
            }
            15 => FileKind::Userfaultfd(self.rc(r, |_, r| {
                let (id, mm, features) = Ckpt::load(r)?;
                Ok(Rc::new(RefCell::new(
                    crate::objects::userfaultfd::Userfaultfd { id, mm, features },
                )))
            })?),
            18 => FileKind::Netlink(self.rc(r, |l, r| {
                #[cfg(not(feature = "netfilter"))]
                let _ = l;
                use crate::objects::netlink::{
                    NETLINK_KOBJECT_UEVENT, NETLINK_ROUTE, NETLINK_XFRM, Netlink,
                };
                let ((id, port), (groups, protocol)) = Ckpt::load(r)?;
                let known = match protocol {
                    NETLINK_KOBJECT_UEVENT => groups <= 1,
                    NETLINK_ROUTE | NETLINK_XFRM => true,
                    #[cfg(feature = "netfilter")]
                    crate::nflog::NETLINK_NETFILTER => {
                        l.netfilter_socks.push(id);
                        true
                    }
                    _ => false,
                };
                if !known {
                    return Err(CkptError::new("bad netlink socket"));
                }
                let n = Netlink {
                    id,
                    port,
                    groups,
                    protocol,
                    queue: Ckpt::load(r)?,
                    generation: Ckpt::load(r)?,
                    passcred: Ckpt::load(r)?,
                    rcvbuf: Ckpt::load(r)?,
                    overrun: Ckpt::load(r)?,
                };
                if !n.within_its_buffer() {
                    return Err(CkptError::new("a netlink socket past its receive buffer"));
                }
                Ok(Rc::new(RefCell::new(n)))
            })?),
            #[cfg(feature = "drm")]
            19 => {
                let (id, ino) = Ckpt::load(r)?;
                FileKind::Drm { id, ino }
            }
            #[cfg(feature = "drm")]
            20 => {
                let mem = self.mem_object(r)?;
                if !mem.dont_expand {
                    return Err(CkptError::new("a dma-buf of no device's buffer"));
                }
                FileKind::DmaBuf(mem)
            }
            #[cfg(feature = "drm")]
            21 => FileKind::SyncFile { at: Ckpt::load(r)? },
            #[cfg(feature = "bpf")]
            23 => {
                let raw: u32 = Ckpt::load(r)?;
                self.bpf_files.push(raw);
                FileKind::Bpf {
                    obj: wasmshim_linux_bpf::ObjId(raw),
                }
            }
            _ => return Err(CkptError::new("bad file kind")),
        })
    }

    fn net_socket(&mut self, r: &mut Reader<'_>) -> Result<crate::net::NetRef, CkptError> {
        self.rc(r, |s, r| {
            use crate::net::{NetSocket, NetState, Proto};
            let (id, proto): (u64, u8) = Ckpt::load(r)?;
            let (v6, v6only, listening): (bool, bool, bool) = Ckpt::load(r)?;
            let proto = match proto {
                0 => Proto::Tcp,
                1 => Proto::Udp,
                2 => Proto::Icmp,
                _ => return Err(CkptError::new("bad socket protocol")),
            };
            let mut n = NetSocket::new(id, proto, v6);
            n.v6only = v6only;
            n.state = if listening {
                NetState::Listening
            } else {
                NetState::Idle
            };
            n.local = load_addr(r)?;
            n.remote = load_addr(r)?;
            let (rx_cap, tx_cap): (u64, u64) = Ckpt::load(r)?;
            (n.rx_cap, n.tx_cap) = (rx_cap as usize, tx_cap as usize);
            (n.shut_wr, n.shut_rd, n.linger_zero) = Ckpt::load(r)?;
            (n.rcvtimeo, n.sndtimeo) = Ckpt::load(r)?;
            let (backlog, dropped): (u64, u64) = Ckpt::load(r)?;
            (n.backlog, n.dgrams_dropped) = (backlog as usize, dropped);
            (n.nodelay, n.keepalive) = Ckpt::load(r)?;
            n.opts = Ckpt::load(r)?;
            n.generation = Ckpt::load(r)?;
            let record = r.bytes()?.to_vec();
            let sock = n.shared();
            s.inet.push((sock.clone(), record));
            Ok(sock)
        })
    }

    fn unix_socket(
        &mut self,
        r: &mut Reader<'_>,
    ) -> Result<crate::objects::unix::UnixRef, CkptError> {
        use crate::objects::unix::{SockType, UnixMsg, UnixSocket, UnixState};
        self.rc(r, |s, r| {
            let (id, ty, family): (u64, u32, u16) = Ckpt::load(r)?;
            let ty = match ty {
                1 => SockType::Stream,
                2 => SockType::Dgram,
                5 => SockType::SeqPacket,
                _ => return Err(CkptError::new("bad socket type")),
            };
            let (state, backlog): (u8, u64) = Ckpt::load(r)?;
            let name = load_sock_name(r)?;
            let reg = load_unix_name(r)?;
            let peer_name = load_sock_name(r)?;
            let (rx_read, (read_shut, write_shut, peer_gone)) = Ckpt::load(r)?;
            let (peer_cred, v6only, generation): (Option<(u32, u32, u32)>, bool, u64) =
                Ckpt::load(r)?;
            let (rcvtimeo, sndtimeo, nodelay) = Ckpt::load(r)?;
            let opts = Ckpt::load(r)?;
            let (reset, reset_pending) = Ckpt::load(r)?;
            let (sid, peer_sid) = Ckpt::load(r)?;
            let passcred = bool::load(r)?;
            let net = if bool::load(r)? {
                Some(s.net_socket(r)?)
            } else {
                None
            };
            let mut u = UnixSocket::new(id, family, ty);
            u.peer_cred = peer_cred.map(load_ucred);
            let mut queue = std::collections::VecDeque::new();
            if state & QUEUED != 0 {
                u.rx = r.bytes()?.iter().copied().collect();
                // Runs in order, apart, inside what is queued.
                let mut at: u64 = rx_read;
                let queued_end = rx_read.saturating_add(u.rx.len() as u64);
                for _ in 0..u64::load(r)? {
                    let (start, end, c): (u64, u64, (u32, u32, u32)) = Ckpt::load(r)?;
                    if start < at || end <= start || end > queued_end {
                        return Err(CkptError::new("bad credentials of a local stream"));
                    }
                    at = end;
                    u.rx_creds.push_back((start, end, load_ucred(c)));
                }
                for _ in 0..u64::load(r)? {
                    let data = r.bytes()?.to_vec();
                    let from = load_sock_name(r)?;
                    let creds = Option::<(u32, u32, u32)>::load(r)?.map(load_ucred);
                    u.msgs.push_back(UnixMsg {
                        data,
                        from,
                        fds: Vec::new(),
                        creds,
                    });
                }
                for _ in 0..u64::load(r)? {
                    queue.push_back(s.unix_socket(r)?);
                }
            }
            u.state = match state & !QUEUED {
                0 => UnixState::Unconnected,
                1 => UnixState::Listening {
                    backlog: backlog as usize,
                    queue,
                },
                2 => UnixState::Connected,
                _ => return Err(CkptError::new("bad local socket state")),
            };
            u.name = name;
            u.reg = reg.clone();
            u.peer_name = peer_name;
            (u.rx_read, u.read_shut, u.write_shut, u.peer_gone) =
                (rx_read, read_shut, write_shut, peer_gone);
            (u.v6only, u.generation) = (v6only, generation);
            (u.rcvtimeo, u.sndtimeo, u.nodelay) = (rcvtimeo, sndtimeo, nodelay);
            u.opts = opts;
            (u.reset, u.reset_pending) = (reset, reset_pending);
            (u.sid, u.peer_sid) = (sid, peer_sid);
            u.passcred = passcred;
            u.net = net;
            let u = Rc::new(RefCell::new(u));
            if let Some(key) = reg {
                s.names.push((key, Rc::downgrade(&u)));
            }
            Ok(u)
        })
    }

    fn mem_object(&mut self, r: &mut Reader<'_>) -> Result<crate::shm::MemRef, CkptError> {
        self.rc(r, |s, r| {
            let (tag, id): (u8, u64) = Ckpt::load(r)?;
            if tag == 1 {
                return crate::vfs::ckpt::RESTORED_PAGES
                    .with(|m| m.borrow().get(&id).cloned())
                    .ok_or_else(|| CkptError::new("a shared mapping of a file not saved"));
            }
            if tag == 2 {
                let extent = u64::load(r)?;
                let origin = load_origin(r)?;
                let source = origin_source(s.vfs, origin.as_ref())?;
                let pages = load_object_pages(s.frontend, extent, source, &mut s.pages, r, None)?;
                if let Some(o) = origin {
                    s.vfs.set_page_origin(id, o);
                }
                return Ok(Rc::new(crate::shm::MemObject {
                    id,
                    pages,
                    size: None,
                    dont_expand: false,
                }));
            }
            if tag > 3 {
                return Err(CkptError::new("bad memory object"));
            }
            let size = u64::load(r)?;
            let pages = load_object_pages(s.frontend, size, None, &mut s.pages, r, None)?;
            Ok(Rc::new(crate::shm::MemObject {
                id,
                pages,
                size: Some(size),
                dont_expand: tag == 3,
            }))
        })
    }

    fn process(&mut self, r: &mut Reader<'_>) -> Result<Process, CkptError> {
        let (ppid, pgid, sid) = Ckpt::load(r)?;
        let mm = self.rc(r, |s, r| {
            LOADING_OBJS.with(|m| m.borrow_mut().clear());
            for _ in 0..u64::load(r)? {
                let obj = s.mem_object(r)?;
                LOADING_OBJS.with(|m| m.borrow_mut().insert(obj.id, obj));
            }
            let mut pages = s.pages.take(s.spaces);
            s.spaces += 1;
            let vfs = RefCell::new(&mut *s.vfs);
            let mm = AddressSpace::load(
                r,
                s.frontend.new_memory(),
                &mut |mem, v| replay(&mut vfs.borrow_mut(), mem, v),
                &mut |v| baseline(&mut vfs.borrow_mut(), v),
                &mut pages,
                &mut s.frames,
            )?;
            LOADING_OBJS.with(|m| m.borrow_mut().clear());
            Ok(Rc::new(RefCell::new(mm)))
        })?;
        let fds = self.rc(r, |s, r| {
            let mut fds = FdTable::new();
            let n = u64::load(r)?;
            for _ in 0..n {
                let fd = i32::load(r)?;
                let cloexec = bool::load(r)?;
                let file = s.file(r)?;
                fds.insert_at(fd, file, cloexec)
                    .map_err(|_| CkptError::new("bad descriptor"))?;
            }
            Ok(Rc::new(RefCell::new(fds)))
        })?;
        let cwd: crate::vfs::Loc = Ckpt::load(r)?;
        if !self.vfs.loc_ok(cwd, true) {
            return Err(CkptError::new(
                "a working directory not a directory of its mount's file system",
            ));
        }
        let umask = Ckpt::load(r)?;
        let sigactions = self.rc(r, |_, r| {
            let mut a = [KernelSigaction::default(); 64];
            for s in &mut a {
                *s = load_sigaction(r)?;
            }
            Ok(Rc::new(RefCell::new(a)))
        })?;
        Ok(Process {
            ppid,
            pgid,
            sid,
            mm,
            fds,
            cwd,
            root: crate::vfs::ROOT_LOC,
            mnt_ns: crate::vfs::mounts::INIT_NS,
            umask,
            sigactions,
            exe: Ckpt::load(r)?,
            comm: Ckpt::load(r)?,
            cmdline: Ckpt::load(r)?,
            environ: Ckpt::load(r)?,
            auxv: Ckpt::load(r)?,
            threads: Ckpt::load(r)?,
            children: Ckpt::load(r)?,
            exit_signal: Ckpt::load(r)?,
            pending: Ckpt::load(r)?,
            vfork_parent: Ckpt::load(r)?,
            creds: Ckpt::load(r)?,
            itimers: Ckpt::load(r)?,
            timers: Ckpt::load(r)?,
            semundo: Ckpt::load(r)?,
            oom_score_adj: oom_adj(r)?,
            oom_score_adj_min: oom_adj(r)?,
            dumpable: Ckpt::load(r)?,
            start_ns: Ckpt::load(r)?,
        })
    }
}

impl Kernel {
    /// Saves the whole machine as a snapshot container (kind
    /// [`SNAPSHOT_KIND`]): the filesystem, threads, processes and their objects in the body,
    /// the address spaces' stored pages as content-addressed pages. Fails, and changes
    /// nothing, if the machine holds something not checkpointed yet. The embedder adds its own
    /// `meta` (which image) before encoding.
    pub fn checkpoint(&mut self) -> Result<Snapshot, CkptError> {
        self.refuse_unsupported()?;
        // Ring buffers no mapping holds any more are let go first, as a bpf(2) command would.
        #[cfg(feature = "bpf")]
        self.bpf_rings_sweep();
        let mut w = Writer::new();
        write_header(&mut w);
        // Which of the build's features the body holds, then the boot's id. The binder driver is
        // held once binderfs was mounted: before, a body is the one a build without it writes.
        #[cfg(feature = "binder")]
        let held = if self.binder.instances.is_empty() {
            0
        } else {
            BODY_BINDER
        };
        #[cfg(not(feature = "binder"))]
        let held = 0u64;
        // SELinux is held once selinuxfs was mounted or a process changed its context.
        #[cfg(feature = "selinux")]
        let held = held
            | if self.selinux.mounted
                || !self.selinux.tasks.is_empty()
                || !self.selinux.binder.is_empty()
                || self.selinux.server.initialized()
            {
                BODY_SELINUX
            } else {
                0
            };
        // The DRM display is held once it is attached.
        #[cfg(feature = "drm")]
        let held = held | if self.drm.is_some() { BODY_DRM } else { 0 };
        // bpf(2)'s objects and settings, once they are not a fresh machine's.
        #[cfg(feature = "bpf")]
        let bpf = self.bpf.encode();
        #[cfg(feature = "bpf")]
        let held = held
            | if bpf != crate::bpf::new_bpf(self.cfg.limits.bpf_bytes).encode() {
                BODY_BPF
            } else {
                0
            };
        // nfnetlink_log's groups while one is bound.
        #[cfg(feature = "netfilter")]
        let held = held
            | if self.nflog.groups.is_empty() {
                0
            } else {
                BODY_NETFILTER
            };
        // The input devices once one is attached.
        #[cfg(feature = "evdev")]
        let held = held | if self.input.is_empty() { 0 } else { BODY_INPUT };
        // The network state once it is not a fresh machine's.
        let net = self.netstate.encode();
        let held = held
            | if net == crate::netstate::NetState::new(&self.cfg.interfaces).encode() {
                0
            } else {
                BODY_NETSTATE
            };
        held.save(&mut w);
        self.boot_id.save(&mut w);
        self.sysctl.save(&mut w);
        self.psi.save(&mut w);
        // The uevents' sequence number, and the syscalls so far (the clock the memory tick and
        // the code caches' trim go by).
        self.uevent_seqnum.save(&mut w);
        self.observer.syscalls().save(&mut w);
        // The kernel's log.
        (self.kmsg.id, self.kmsg.next).save(&mut w);
        (self.kmsg.records.len() as u64).save(&mut w);
        for r in &self.kmsg.records {
            (r.seq, r.ts_ns, r.prio).save(&mut w);
            w.bytes(&r.text);
        }
        // Where its readers by `/proc/kmsg` and `syslog(2)` are, and where whole-log reads start.
        (self.kmsg.syslog, self.kmsg.clear).save(&mut w);
        // The console's level, and the one `syslog(2)`'s console-off keeps to put back.
        (self.kmsg.console_level, self.kmsg.console_saved).save(&mut w);
        // Page-cache objects (files mapped shared, memfds) ahead of the filesystem,
        // whose files and the shared mappings of them name them by id.
        let mut files = self.vfs.page_objects();
        files.sort_by_key(|(m, _)| m.id);
        files.dedup_by_key(|(m, _)| m.id);
        // A page cache made from a file still in the image keeps only the pages that differ
        // from the image (a restore reads the rest from it again).
        let mut obj_spaces = 0;
        let mut obj_pages =
            Snapshot::new_in(&self.cfg.snapshot_format, SNAPSHOT_KIND, SNAPSHOT_VERSION).compact();
        (files.len() as u64).save(&mut w);
        for (mem, len) in &files {
            let origin = self.vfs.page_origin(mem.id).cloned();
            let base = origin.as_ref().and_then(|o| self.vfs.origin_pages(o));
            (mem.id, *len).save(&mut w);
            save_origin(origin.as_ref().filter(|_| base.is_some()), &mut w);
            let out = ObjectPages {
                next: &mut obj_spaces,
                pages: &mut obj_pages,
            };
            save_object_pages(mem, *len, base.as_ref(), out, &mut w)?;
        }
        if let Some(why) = self.disks_blocker() {
            return Err(unsupported(&why));
        }
        self.vfs.save(&mut w)?;
        self.core.save(&mut w);
        (self.next_pid, self.next_ephemeral).save(&mut w);
        self.init_exit.save(&mut w);
        self.reboot.save(&mut w);
        self.sig_generation.save(&mut w);
        for (seq, max) in [
            (self.shm.next_seq, self.shm.max),
            (self.sem.next_seq, self.sem.max),
            (self.msg.next_seq, self.msg.max),
        ] {
            (seq, max).save(&mut w);
        }
        self.zombies.save(&mut w);
        // AIO contexts (version 2): by address space and ring address; their rings are
        // ordinary anonymous memory, saved with the pages.
        (self.aio.len() as u64).save(&mut w);
        for ((space, ring), c) in &self.aio {
            (*space, *ring).save(&mut w);
            (c.id, c.nr, c.ring_len).save(&mut w);
            c.done.save(&mut w);
        }
        // Each thread's seccomp mode and filters, written below.
        let seccomp = {
            let mut sw = Writer::new();
            self.save_seccomp(&mut sw);
            sw.into_bytes()
        };
        // The cgroup hierarchy, written after them.
        let cgroups = {
            let mut cw = Writer::new();
            self.save_cgroups(&mut cw);
            cw.into_bytes()
        };
        // The processes' roots and mount namespaces, after the cgroup hierarchy.
        let roots = {
            let mut nw = Writer::new();
            self.save_proc_roots(&mut nw);
            nw.into_bytes()
        };
        let orphans = self.orphan_objects(&files);
        let mut s = Saver {
            objs: Objects::default(),
            vfs: &mut self.vfs,
            spaces: 0,
            frames: Default::default(),
            snap: obj_pages,
            obj_spaces,
            files: files.iter().map(|(m, _)| m.id).collect(),
            orphans,
            net: self.net.as_deref(),
            inet: false,
            peers: Vec::new(),
        };
        // The loop devices whole (their files through the object table), then a disk held in
        // memory: its written pages under the disk's space.
        self.loops.save(&mut w, &mut |w, f| s.file(w, f))?;
        self.disk.is_some().save(&mut w);
        if let Some(d) = &self.disk {
            let (mut far, mut twice) = (false, false);
            d.save(&mut w, &mut |at, bytes| {
                far |= at >> SPACE_SHIFT != 0;
                twice |= s
                    .snap
                    .put_page((DISK_SPACE << SPACE_SHIFT) | at, bytes)
                    .is_err();
            });
            if twice {
                return Err(CkptError::new("snapshot pages: a disk page met twice"));
            }
            if far {
                return Err(unsupported(
                    "a disk held in memory written past the bytes a checkpoint holds",
                ));
            }
        }
        (self.procs.len() as u64).save(&mut w);
        for (pid, p) in &self.procs {
            pid.save(&mut w);
            s.process(&mut w, p)?;
        }
        // Connected local sockets and their peers, and datagram sockets and their default
        // destinations, by object index: a peer nobody holds any more is gone (none), one held
        // only in flight cannot be saved (a destination held only in flight is gone).
        let ptr = |u: &crate::objects::unix::UnixRef| Rc::as_ptr(u) as *const () as usize;
        (s.peers.len() as u64).save(&mut w);
        for (u, peer) in &s.peers {
            let me = s
                .objs
                .get(ptr(u))
                .ok_or_else(|| CkptError::new("a connected socket that was not saved"))?;
            let other = match peer.upgrade() {
                None => None,
                Some(p)
                    if !matches!(u.borrow().state, crate::objects::unix::UnixState::Connected) =>
                {
                    s.objs.get(ptr(&p))
                }
                Some(p) => Some(
                    s.objs
                        .get(ptr(&p))
                        .ok_or_else(|| unsupported("a socket connected to one in flight"))?,
                ),
            };
            (me, other).save(&mut w);
        }
        // SysV shared memory segments by slot (Xvfb's MIT-SHM): their objects by identity, the
        // same as the mappings of them (attachments are counted from the mappings).
        (self.shm.objs.len() as u64).save(&mut w);
        for (slot, seg) in &self.shm.objs {
            let p = &seg.perm;
            (*slot, (p.key, p.uid, p.gid), (p.cuid, p.cgid, p.mode)).save(&mut w);
            (p.seq, seg.size).save(&mut w);
            s.mem_object(&mut w, &seg.obj)?;
            (seg.atime, seg.dtime, seg.ctime).save(&mut w);
            (seg.cpid, seg.lpid).save(&mut w);
        }
        // inotify's watchers by inode, in delivery order, as (instance, watch descriptor).
        (self.inotify_watches.len() as u64).save(&mut w);
        for (ino, list) in &self.inotify_watches {
            let live: Vec<(u64, i32)> = list
                .iter()
                .filter_map(|(i, wd)| i.upgrade().map(|i| (i, *wd)))
                .map(|(i, wd)| {
                    s.objs
                        .get(Rc::as_ptr(&i) as *const () as usize)
                        .map(|idx| (idx, wd))
                        .ok_or_else(|| unsupported("an inotify instance nobody holds"))
                })
                .collect::<Result<_, _>>()?;
            ino.save(&mut w);
            live.save(&mut w);
        }
        // File locks, in table order; a description's lock names the description's object.
        (self.locks.locks.len() as u64).save(&mut w);
        for l in &self.locks.locks {
            use crate::locks::Owner;
            let desc = |id: usize| {
                s.objs
                    .get(id)
                    .ok_or_else(|| unsupported("a lock of a description nobody holds"))
            };
            let (tag, who) = match l.owner {
                Owner::Posix(pid) => (0u8, u64::from(pid)),
                Owner::Ofd(id) => (1, desc(id)?),
                Owner::Flock(id) => (2, desc(id)?),
                // Refused before this: a thread with a table of its own blocks a checkpoint.
                Owner::Table { .. } => {
                    return Err(unsupported("a lock of a thread's own descriptor table"));
                }
            };
            (l.ino, (tag, who), (l.start, l.end, l.write)).save(&mut w);
        }
        // Display and input devices: the HID devices with their
        // open descriptions, the framebuffers with their memory (by identity: the mappings of
        // `/dev/fb<n>` share it) and their vblank clocks, and frames not taken yet.
        (self.hid.len() as u64).save(&mut w);
        for d in &self.hid {
            let i = &d.info;
            (i.name.as_bytes().to_vec(), i.phys.as_bytes().to_vec()).save(&mut w);
            (i.bus, i.vendor, i.product).save(&mut w);
            i.descriptor.save(&mut w);
            let opens: Vec<u64> = d
                .opens
                .iter()
                .filter_map(std::rc::Weak::upgrade)
                .map(|o| {
                    s.objs
                        .get(Rc::as_ptr(&o) as *const () as usize)
                        .ok_or_else(|| unsupported("a hidraw description nobody holds"))
                })
                .collect::<Result<_, _>>()?;
            opens.save(&mut w);
        }
        // The input devices: each one's state (what it says of itself, its readers, what they
        // have not read), its first open and its descriptions; then the frames scheduled.
        #[cfg(feature = "evdev")]
        if held & BODY_INPUT != 0 {
            (self.input.len() as u64).save(&mut w);
            for d in &self.input {
                w.bytes(&d.dev.save());
                d.first_open.save(&mut w);
                let opens: Vec<u64> = d
                    .opens
                    .iter()
                    .filter_map(std::rc::Weak::upgrade)
                    .map(|o| {
                        s.objs
                            .get(Rc::as_ptr(&o) as *const () as usize)
                            .ok_or_else(|| unsupported("an input description nobody holds"))
                    })
                    .collect::<Result<_, _>>()?;
                opens.save(&mut w);
            }
            let tuples = |ev: &[wasmshim_linux_evdev::Event]| -> Vec<(u16, u16, i32)> {
                ev.iter().map(crate::input::event_tuple).collect()
            };
            let sched = &self.input_schedule;
            (sched.due.len() as u64).save(&mut w);
            for (&(at, order), (dev, ev)) in &sched.due {
                ((at, order), *dev, tuples(ev)).save(&mut w);
            }
            (sched.after_open.len() as u64).save(&mut w);
            for (dev, after, order, ev) in &sched.after_open {
                ((*dev, *after, *order), tuples(ev)).save(&mut w);
            }
            sched.next.save(&mut w);
        }
        (self.fbs.len() as u64).save(&mut w);
        for fb in &self.fbs {
            let m = fb.mode;
            (fb.id, (m.width, m.height), (m.refresh_num, m.refresh_den)).save(&mut w);
            (fb.stride, fb.size).save(&mut w);
            s.mem_object(&mut w, &fb.mem)?;
            w.bytes(&fb.shown);
            (fb.blank, fb.full_next).save(&mut w);
            (fb.t0, fb.next).save(&mut w);
        }
        (self.fb_frames.len() as u64).save(&mut w);
        for f in &self.fb_frames {
            (f.index, f.at, f.vblank).save(&mut w);
            (f.y, f.height).save(&mut w);
            w.bytes(&f.pixels);
        }
        // Input typed at virtual times: what is to come, in order, and what is typed and not read.
        let t = &self.typed;
        (t.due.len() as u64).save(&mut w);
        for (&key, bytes) in &t.due {
            key.save(&mut w);
            w.bytes(bytes);
        }
        (t.next, t.id, t.generation).save(&mut w);
        w.bytes(&t.unread.iter().copied().collect::<Vec<u8>>());
        // The binder driver (with the feature, as the word after the header says): its state,
        // the descriptions it holds in flight and the processes' areas (by identity: the
        // mappings of them share them), then the binderfs instances.
        #[cfg(feature = "binder")]
        if held & BODY_BINDER != 0 {
            let b = &self.binder;
            let d = b
                .driver
                .as_ref()
                .ok_or_else(|| CkptError::new("the binder driver in the middle of a call"))?;
            let saved = d.save();
            w.bytes(&saved.bytes);
            (saved.files.len() as u64).save(&mut w);
            for f in saved.files {
                s.file(&mut w, f)?;
            }
            (saved.areas.len() as u64).save(&mut w);
            for a in saved.areas {
                s.mem_object(&mut w, &a.0)?;
            }
            (b.instances.len() as u64).save(&mut w);
            for (control, i) in &b.instances {
                (*control, i.root).save(&mut w);
                i.max.save(&mut w);
                i.nodes.save(&mut w);
                i.stats.save(&mut w);
                crate::vfs::ckpt::save_time(&i.born, &mut w);
            }
        }
        // SELinux (with the feature, as the word says): the security server, selinuxfs's mount,
        // the audit serial, each process's SIDs, and the status page if it was made.
        #[cfg(feature = "selinux")]
        if held & BODY_SELINUX != 0 {
            let sel = &self.selinux;
            w.bytes(&sel.server.save());
            (sel.mounted, sel.serial).save(&mut w);
            (sel.tasks.len() as u64).save(&mut w);
            for (pid, t) in &sel.tasks {
                (*pid, t.sid, t.osid).save(&mut w);
                ((t.exec, t.create), (t.sockcreate, t.keycreate)).save(&mut w);
            }
            sel.status.is_some().save(&mut w);
            if let Some(m) = &sel.status {
                s.mem_object(&mut w, m)?;
            }
            // The SIDs of binder's processes (none in a build without `binder`).
            (sel.binder.len() as u64).save(&mut w);
            for (id, sid) in &sel.binder {
                (*id, *sid).save(&mut w);
            }
        }
        // The DRM display (with the feature, as the word says): its number and mode, the device's
        // state, the memory objects of its buffers (by identity: dma-bufs and mappings share
        // them) and the picture last shown.
        #[cfg(feature = "drm")]
        if held & BODY_DRM != 0
            && let Some(d) = &self.drm
        {
            let m = d.mode;
            (d.index, (m.width, m.height), (m.refresh_num, m.refresh_den)).save(&mut w);
            w.bytes(&d.drm.save());
            (d.bufs.len() as u64).save(&mut w);
            for (id, mem) in &d.bufs {
                id.save(&mut w);
                s.mem_object(&mut w, mem)?;
            }
            w.bytes(&d.shown);
        }
        // bpf(2) (with the feature, as the word says): its objects and settings, then the memory
        // of each ring buffer mapped since it was made, by object, rising: whether a mapping holds
        // its map, and the memory (by identity: its mappings share it); then the group each kept
        // socket's programs run for, by socket, rising.
        // What holds the objects is saved where it is: each description of one (its file kind)
        // and each pin (its inode).
        #[cfg(feature = "bpf")]
        if held & BODY_BPF != 0 {
            w.bytes(&bpf);
            (self.bpf_rings.len() as u64).save(&mut w);
            for (obj, ring) in &self.bpf_rings {
                obj.0.save(&mut w);
                ring.held.save(&mut w);
                s.mem_object(&mut w, &ring.mem)?;
            }
            (self.bpf_socks.len() as u64).save(&mut w);
            for (id, g) in &self.bpf_socks {
                id.save(&mut w);
                g.raw().save(&mut w);
            }
        }
        // nfnetlink_log's groups, by group, rising: each one's instance.
        #[cfg(feature = "netfilter")]
        if held & BODY_NETFILTER != 0 {
            self.nflog.groups.save(&mut w);
        }
        // The network state, when it is not a fresh machine's.
        if held & BODY_NETSTATE != 0 {
            w.bytes(&net);
        }
        w.bytes(&seccomp);
        w.bytes(&cgroups);
        w.bytes(&roots);
        // The provider's own record, required once a provider socket was saved.
        let provider = match s.net.map(|n| n.checkpoint_provider()) {
            Some(Ok(b)) => Some(b),
            Some(Err(e)) if s.inet => {
                return Err(CkptError(format!("cannot checkpoint the network: {e}")));
            }
            _ => None,
        };
        provider.save(&mut w);
        let mut snap = s.snap;
        snap.body = w.into_bytes();
        Ok(snap)
    }

    /// After [`Kernel::restore`] and [`Kernel::set_network`]: hands the restored provider
    /// sockets back to the provider, its own record first, in the order they were saved. Called
    /// after every restore: a machine with provider sockets is refused where no provider was
    /// set; without them, a provider's own record is dropped there.
    pub fn reattach_network(&mut self) -> Result<(), CkptError> {
        let (provider, socks) = std::mem::take(&mut self.net_restored);
        if provider.is_none() && socks.is_empty() {
            return Ok(());
        }
        let Some(net) = self.net.as_mut() else {
            if socks.is_empty() {
                return Ok(());
            }
            return Err(CkptError(format!(
                "the snapshot holds {} socket(s) of a network provider, and this machine has none",
                socks.len()
            )));
        };
        if let Some(p) = provider {
            net.restore_provider(&p)
                .map_err(|e| CkptError(format!("restoring the network: {e}")))?;
        }
        for (sock, record) in socks {
            net.restore(&sock, &record)
                .map_err(|e| CkptError(format!("restoring a socket: {e}")))?;
        }
        Ok(())
    }

    /// The page-cache objects that shared mappings hold but no file does any more (unlinked
    /// while mapped), by id, with the furthest byte a mapping of them reaches.
    fn orphan_objects(&self, files: &[(crate::shm::MemRef, u64)]) -> BTreeMap<u64, u64> {
        let named: std::collections::BTreeSet<u64> = files.iter().map(|(m, _)| m.id).collect();
        let mut out = BTreeMap::new();
        for p in self.procs.values() {
            for v in p.mm.borrow().vmas() {
                if let VmaKind::Shared { obj, offset, .. } = &v.kind
                    && obj.size.is_none()
                    && !named.contains(&obj.id)
                {
                    let reach = offset.saturating_add(v.end - v.start);
                    let e = out.entry(obj.id).or_insert(0);
                    *e = reach.max(*e);
                }
            }
        }
        out
    }

    /// Everything that keeps this machine from a checkpoint now, with how many of each
    /// (what a workload's ready point still needs, in one look; [`Kernel::checkpoint`]
    /// stops at the first). Empty does not promise success (a socket's provider may refuse).
    pub fn checkpoint_blockers(&self) -> Vec<(String, usize)> {
        let mut out: BTreeMap<String, usize> = BTreeMap::new();
        let mut add = |what: &str| *out.entry(what.to_owned()).or_default() += 1;
        for (bad, what) in [
            (!self.ptys.is_empty(), "pseudo-terminals"),
            (self.console.is_some(), "a console terminal"),
            (!self.sem.objs.is_empty(), "SysV semaphores"),
            (!self.msg.objs.is_empty(), "SysV message queues"),
            (!self.mqueues.is_empty(), "POSIX message queues"),
            (
                self.core.tasks.values().any(|t| t.fds.is_some()),
                "a thread with a descriptor table of its own",
            ),
            (
                !self.frontend.checkpoints(),
                "guest memory held by an engine in the host",
            ),
        ] {
            if bad {
                add(what);
            }
        }
        if let Some(why) = self.disks_blocker() {
            add(&why);
        }
        let mut seen = std::collections::BTreeSet::new();
        for p in self.procs.values() {
            if !seen.insert(Rc::as_ptr(&p.fds) as usize) {
                continue;
            }
            for (_, slot) in p.fds.borrow().iter() {
                if !seen.insert(Rc::as_ptr(&slot.file) as usize) {
                    continue;
                }
                match &slot.file.borrow().kind {
                    FileKind::MQueue(_) => add("a message queue"),
                    FileKind::Tty { .. } => add("a terminal"),
                    FileKind::Inet(n) => {
                        if let Some(why) = n.borrow().not_quiescent() {
                            add(why);
                        }
                    }
                    FileKind::Unix(u) => {
                        let u = u.borrow();
                        // Queued bytes, datagrams and connections are saved;
                        // descriptions in flight are not.
                        if !u.rx_fds.is_empty() || u.msgs.iter().any(|m| !m.fds.is_empty()) {
                            add("a local socket with descriptions in flight");
                        }
                        if let Some(why) = u.net.as_ref().and_then(|n| n.borrow().not_quiescent()) {
                            add(why);
                        }
                    }
                    _ => {}
                }
            }
        }
        out.into_iter().collect()
    }

    /// What keeps the disks of mounted file systems from a checkpoint, if anything: a restore
    /// makes each one's reader again over its loop device's file, so the device must still be
    /// the bytes it was at the mount, and one device may hold one disk. The answer names the
    /// device, the file it was bound to (its name as `LOOP_SET_STATUS64` gave it) and why.
    fn disks_blocker(&self) -> Option<String> {
        let Ok(disks) = self.vfs.disks() else {
            return Some("files of two file systems mounted from one loop device".into());
        };
        for (n, disk) in disks {
            let Some((ino, base, size)) = self.loops.window(&self.vfs, n) else {
                return Some(format!(
                    "files of a file system whose loop device was let go (loop{n})"
                ));
            };
            let name = self
                .loops
                .0
                .get(&n)
                .and_then(|l| l.bound.as_ref())
                .map_or_else(String::new, |b| {
                    let end = b.file_name.iter().position(|&c| c == 0).unwrap_or(64);
                    String::from_utf8_lossy(&b.file_name[..end]).into_owned()
                });
            let why = match self.vfs.file_contents(ino) {
                Err(_) => "is not a file of the file system's",
                Ok(now) if !disk.reads(&now, base, size) => "changed since the mount",
                Ok(_) => continue,
            };
            return Some(format!(
                "a file system whose loop device's bytes changed since it was mounted \
                 (loop{n}, inode {ino} {name:?}: its file {why})"
            ));
        }
        None
    }

    fn refuse_unsupported(&self) -> Result<(), CkptError> {
        let checks = [
            (!self.ptys.is_empty(), "pseudo-terminals"),
            (self.console.is_some(), "a console terminal"),
            (!self.sem.objs.is_empty(), "SysV semaphores"),
            (!self.msg.objs.is_empty(), "SysV message queues"),
            (!self.mqueues.is_empty(), "POSIX message queues"),
            (
                self.core.tasks.values().any(|t| t.fds.is_some()),
                "a thread with a descriptor table of its own",
            ),
            (
                !self.frontend.checkpoints(),
                "guest memory held by an engine in the host",
            ),
        ];
        match checks.iter().find(|(bad, _)| *bad) {
            Some((_, what)) => Err(unsupported(what)),
            None => Ok(()),
        }
    }

    /// A machine restored from a [`Kernel::checkpoint`] container (complete: every chunk
    /// present). `vfs` must have mounted the image the checkpoint was taken over (if any);
    /// `cfg` must schedule like the saved machine's. Every thread gets a fresh CPU from
    /// `frontend` with its saved registers.
    pub fn restore(
        cfg: crate::kernel::Config,
        arch: crate::arch::Arch,
        frontend: Box<dyn wasmshim_kernel::Frontend>,
        vfs: Vfs,
        snap: &Snapshot,
    ) -> Result<Self, CkptError> {
        snap.expect(SNAPSHOT_KIND, SNAPSHOT_VERSION)
            .map_err(|e| CkptError(format!("not this kind of snapshot: {e:?}")))?;
        let mut pages = SavedPages::of(snap);
        let mut k = Kernel::new(cfg, arch, frontend, vfs);
        let r = &mut Reader::new(&snap.body);
        read_header(r)?;
        let held = u64::load(r)?;
        if held
            & !(BODY_BINDER
                | BODY_SELINUX
                | BODY_DRM
                | BODY_BPF
                | BODY_NETFILTER
                | BODY_INPUT
                | BODY_NETSTATE)
            != 0
        {
            return Err(CkptError(format!(
                "a checkpoint holding features this build does not know ({held:#x})"
            )));
        }
        if held & BODY_BINDER != 0 && !cfg!(feature = "binder") {
            return Err(CkptError::new(
                "a checkpoint holding the binder driver, which this build does not have \
                 (the feature `binder`)",
            ));
        }
        if held & BODY_SELINUX != 0 && !cfg!(feature = "selinux") {
            return Err(CkptError::new(
                "a checkpoint holding SELinux, which this build does not have (the feature \
                 `selinux`)",
            ));
        }
        if held & BODY_DRM != 0 && !cfg!(feature = "drm") {
            return Err(CkptError::new(
                "a checkpoint holding a DRM display, which this build does not have (the feature \
                 `drm`)",
            ));
        }
        if held & BODY_BPF != 0 && !cfg!(feature = "bpf") {
            return Err(CkptError::new(
                "a checkpoint holding bpf(2)'s objects, which this build does not have (the \
                 feature `bpf`)",
            ));
        }
        if held & BODY_NETFILTER != 0 && !cfg!(feature = "netfilter") {
            return Err(CkptError::new(
                "a checkpoint holding nfnetlink_log's groups, which this build does not have \
                 (the feature `netfilter`)",
            ));
        }
        if held & BODY_INPUT != 0 && !cfg!(feature = "evdev") {
            return Err(CkptError::new(
                "a checkpoint holding input devices, which this build does not have (the \
                 feature `evdev`)",
            ));
        }
        k.boot_id = Ckpt::load(r)?;
        k.sysctl = crate::procfs::Sysctl::load(r)?;
        k.psi = crate::meminfo::Psi::load(r)?;
        k.uevent_seqnum = Ckpt::load(r)?;
        k.observer.resume_syscalls(Ckpt::load(r)?);
        let (id, next) = Ckpt::load(r)?;
        k.kmsg.id = id;
        k.kmsg.next = next;
        for _ in 0..u64::load(r)? {
            let (seq, ts_ns, prio) = Ckpt::load(r)?;
            let text = r.bytes()?.to_vec();
            let last = k
                .kmsg
                .records
                .back()
                .map_or(0, |l: &crate::kmsg::Record| l.seq + 1);
            if seq >= next || (!k.kmsg.records.is_empty() && seq != last) {
                return Err(CkptError::new("the kernel's log out of order"));
            }
            k.kmsg.bytes += text.len();
            k.kmsg.records.push_back(crate::kmsg::Record {
                seq,
                ts_ns,
                prio,
                text,
            });
        }
        if k.kmsg.bytes > crate::kmsg::LOG_BUF_LEN
            || k.kmsg.records.len() > crate::kmsg::LOG_RECORDS
        {
            return Err(CkptError::new("a kernel log larger than its ring"));
        }
        let (syslog, clear): ((u64, u64), u64) = Ckpt::load(r)?;
        if syslog.0 > k.kmsg.next || clear > k.kmsg.next {
            return Err(CkptError::new("a reading position past the kernel's log"));
        }
        k.kmsg.syslog = syslog;
        k.kmsg.clear = clear;
        let (level, kept): (u32, Option<u32>) = Ckpt::load(r)?;
        if level > 8 || kept.is_some_and(|l| l > 8) {
            return Err(CkptError::new("a console log level past 8"));
        }
        k.kmsg.console_level = level;
        k.kmsg.console_saved = kept;
        // Disks a page cache came from are made as the objects are (`load_origin`).
        crate::vfs::ckpt::RESTORED_DISKS.with(|m| m.borrow_mut().clear());
        let mut files = BTreeMap::new();
        let mut later = Later::new();
        for _ in 0..u64::load(r)? {
            let (id, len): (u64, u64) = Ckpt::load(r)?;
            let origin = load_origin(r)?;
            let on_disk = matches!(origin, Some(crate::vfs::PageOrigin::Disk { .. }));
            let source = origin_source(&k.vfs, origin.as_ref())?;
            let pages = load_object_pages(
                &*k.frontend,
                len,
                source,
                &mut pages,
                r,
                on_disk.then_some(&mut later),
            )?;
            if let Some(o) = origin {
                k.vfs.set_page_origin(id, o);
            }
            files.insert(
                id,
                Rc::new(crate::shm::MemObject {
                    id,
                    pages,
                    size: None,
                    dont_expand: false,
                }),
            );
        }
        crate::vfs::ckpt::RESTORED_PAGES.with(|m| *m.borrow_mut() = files);
        let loaded = Self::restore_body(&mut k, r, pages, held, later);
        crate::vfs::ckpt::RESTORED_PAGES.with(|m| m.borrow_mut().clear());
        crate::vfs::ckpt::RESTORED_DISKS.with(|m| m.borrow_mut().clear());
        loaded?;
        Ok(k)
    }

    /// [`Kernel::restore`] after the page-cache objects (the filesystem onwards).
    fn restore_body(
        k: &mut Kernel,
        r: &mut Reader<'_>,
        pages: SavedPages<'_>,
        held: u64,
        later: Later<'_>,
    ) -> Result<(), CkptError> {
        k.vfs.load_saved(r)?;
        let sched = k.core.cfg;
        let frontend = &*k.frontend;
        let mut new_cpu = |ctx: &CpuContext| -> Box<dyn GuestCpu> {
            let mut cpu = frontend.new_cpu();
            cpu.set_context(ctx);
            cpu
        };
        k.core = wasmshim_kernel::Core::load(sched, r, &mut new_cpu)?;
        (k.next_pid, k.next_ephemeral) = Ckpt::load(r)?;
        k.init_exit = Ckpt::load(r)?;
        k.reboot = Ckpt::load(r)?;
        k.sig_generation = Ckpt::load(r)?;
        (k.shm.next_seq, k.shm.max) = Ckpt::load(r)?;
        (k.sem.next_seq, k.sem.max) = Ckpt::load(r)?;
        (k.msg.next_seq, k.msg.max) = Ckpt::load(r)?;
        k.zombies = Ckpt::load(r)?;
        for _ in 0..u64::load(r)? {
            let key: (u64, u64) = Ckpt::load(r)?;
            let (id, nr, ring_len) = Ckpt::load(r)?;
            let done = Ckpt::load(r)?;
            k.aio.insert(
                key,
                crate::syscall::AioCtx {
                    id,
                    nr,
                    done,
                    ring_len,
                },
            );
        }
        let new_frame =
            |page: wasmshim_cpu::PageRef, key: Option<[u64; 3]>| frontend.new_frame(page, key);
        let mut l = Loader {
            objs: Vec::new(),
            vfs: &mut k.vfs,
            frontend: &*k.frontend,
            spaces: 0,
            frames: wasmshim_kernel::checkpoint::Frames::new(&new_frame),
            pages,
            inet: Vec::new(),
            fifos: Vec::new(),
            names: Vec::new(),
            bpf_files: Vec::new(),
            netfilter_socks: Vec::new(),
            #[cfg(feature = "ashmem")]
            ashmem: Vec::new(),
            depth: 0,
        };
        // The loop devices, then each disk's reader over its device, a disk on another's file
        // after it; then a disk held in memory, which this machine's configuration made.
        k.loops = crate::block::Loops::load(r, &mut |r| l.file(r))?;
        give_disks(&k.loops, l.vfs)?;
        // The pages written to page caches of the disks' files, now that the disks read.
        for (mem, len, pages, uncounted) in later {
            write_object_pages(&*mem, len, pages, &uncounted)?;
        }
        if bool::load(r)? != k.disk.is_some() {
            return Err(CkptError::new(
                "a disk held in memory in one of the checkpoint and this machine only (--disk)",
            ));
        }
        if let Some(d) = &mut k.disk {
            d.load(r, l.pages.take(DISK_SPACE))?;
        }
        let n = u64::load(r)?;
        let mut procs = BTreeMap::new();
        for _ in 0..n {
            let pid = Pid::load(r)?;
            let p = l.process(r)?;
            procs.insert(pid, p);
        }
        // Connected local sockets: link each to its peer.
        let unix = |i: u64| -> Result<crate::objects::unix::UnixRef, CkptError> {
            l.objs
                .get(i as usize)
                .cloned()
                .flatten()
                .and_then(|o| {
                    o.downcast::<RefCell<crate::objects::unix::UnixSocket>>()
                        .ok()
                })
                .ok_or_else(|| CkptError::new("a link to a missing or different object"))
        };
        for _ in 0..u64::load(r)? {
            let (me, other): (u64, Option<u64>) = Ckpt::load(r)?;
            let u = unix(me)?;
            let peer = match other {
                Some(p) => Rc::downgrade(&unix(p)?),
                None => std::rc::Weak::new(),
            };
            u.borrow_mut().peer = peer;
        }
        for _ in 0..u64::load(r)? {
            let (slot, (key, uid, gid), (cuid, cgid, mode)): (
                u32,
                (i32, u32, u32),
                (u32, u32, u32),
            ) = Ckpt::load(r)?;
            let (seq, size): (u16, u64) = Ckpt::load(r)?;
            let obj = l.mem_object(r)?;
            let (atime, dtime, ctime) = Ckpt::load(r)?;
            let (cpid, lpid) = Ckpt::load(r)?;
            k.shm.objs.insert(
                slot,
                crate::shm::ShmSegment {
                    perm: crate::shm::IpcPerm {
                        key,
                        uid,
                        gid,
                        cuid,
                        cgid,
                        mode,
                        seq,
                    },
                    size,
                    obj,
                    atime,
                    dtime,
                    ctime,
                    cpid,
                    lpid,
                },
            );
        }
        let obj = |i: u64| l.objs.get(i as usize).cloned().flatten();
        for _ in 0..u64::load(r)? {
            let ino: crate::vfs::Ino = Ckpt::load(r)?;
            let list: Vec<(u64, i32)> = Ckpt::load(r)?;
            let mut watchers = Vec::new();
            for (i, wd) in list {
                let i = obj(i)
                    .and_then(|o| {
                        o.downcast::<RefCell<crate::objects::inotify::Inotify>>()
                            .ok()
                    })
                    .ok_or_else(|| CkptError::new("a watch of a missing inotify instance"))?;
                watchers.push((Rc::downgrade(&i), wd));
            }
            k.inotify_watches.insert(ino, watchers);
        }
        for _ in 0..u64::load(r)? {
            use crate::locks::{Lock, Owner};
            let (ino, (tag, who), (start, end, write)): (u64, (u8, u64), (u64, u64, bool)) =
                Ckpt::load(r)?;
            let desc = |i: u64| -> Result<usize, CkptError> {
                obj(i)
                    .and_then(|o| o.downcast::<RefCell<crate::fd::OpenFile>>().ok())
                    .map(|f| crate::syscall::description_id(&f))
                    .ok_or_else(|| CkptError::new("a lock of a missing description"))
            };
            let owner = match tag {
                0 => Owner::Posix(who as u32),
                1 => Owner::Ofd(desc(who)?),
                2 => Owner::Flock(desc(who)?),
                _ => return Err(CkptError::new("bad lock owner")),
            };
            k.locks.locks.push(Lock {
                ino,
                owner,
                start,
                end,
                write,
            });
        }
        for _ in 0..u64::load(r)? {
            let (name, phys): (Vec<u8>, Vec<u8>) = Ckpt::load(r)?;
            let (bus, vendor, product) = Ckpt::load(r)?;
            let descriptor = Ckpt::load(r)?;
            let opens: Vec<u64> = Ckpt::load(r)?;
            let opens = opens
                .into_iter()
                .map(|i| {
                    l.objs
                        .get(i as usize)
                        .cloned()
                        .flatten()
                        .and_then(|o| o.downcast::<RefCell<crate::devices::HidOpen>>().ok())
                        .map(|o| Rc::downgrade(&o))
                        .ok_or_else(|| CkptError::new("a missing hidraw description"))
                })
                .collect::<Result<_, _>>()?;
            k.hid.push(crate::devices::HidDevice {
                info: crate::devices::HidInfo {
                    name: String::from_utf8(name).map_err(|_| CkptError::new("bad HID name"))?,
                    phys: String::from_utf8(phys).map_err(|_| CkptError::new("bad HID phys"))?,
                    bus,
                    vendor,
                    product,
                    descriptor,
                },
                opens,
            });
        }
        // The input devices: each description is one reader of its device, named once.
        #[cfg(feature = "evdev")]
        if held & BODY_INPUT != 0 {
            for n in 0..u64::load(r)? {
                let n = u32::try_from(n)
                    .ok()
                    .filter(|&n| n < 32)
                    .ok_or_else(|| CkptError::new("too many input devices"))?;
                let dev = wasmshim_linux_evdev::Device::load(r.bytes()?)
                    .map_err(|_| CkptError::new("an input device's state"))?;
                let first_open = Ckpt::load(r)?;
                let opens: Vec<u64> = Ckpt::load(r)?;
                let mut clients = std::collections::BTreeSet::new();
                let opens = opens
                    .into_iter()
                    .map(|i| {
                        l.objs
                            .get(i as usize)
                            .cloned()
                            .flatten()
                            .and_then(|o| o.downcast::<RefCell<crate::input::EvdevOpen>>().ok())
                            .filter(|o| {
                                let o = o.borrow();
                                o.n == n && dev.is_reader(o.client) && clients.insert(o.client)
                            })
                            .map(|o| Rc::downgrade(&o))
                            .ok_or_else(|| CkptError::new("a missing input description"))
                    })
                    .collect::<Result<_, _>>()?;
                k.input.push(crate::input::InputDev {
                    dev,
                    opens,
                    first_open,
                });
            }
            let devs = k.input.len() as u32;
            let events = |ev: Vec<(u16, u16, i32)>| -> Vec<wasmshim_linux_evdev::Event> {
                ev.into_iter().map(crate::input::tuple_event).collect()
            };
            let sched = &mut k.input_schedule;
            for _ in 0..u64::load(r)? {
                let (key, dev, ev): ((u64, u64), u32, _) = Ckpt::load(r)?;
                if dev >= devs {
                    return Err(CkptError::new("input for no device"));
                }
                sched.due.insert(key, (dev, events(ev)));
            }
            for _ in 0..u64::load(r)? {
                let ((dev, after, order), ev): ((u32, u64, u64), _) = Ckpt::load(r)?;
                if dev >= devs || k.input[dev as usize].first_open.is_some() {
                    return Err(CkptError::new("input waiting for no device's first open"));
                }
                sched.after_open.push((dev, after, order, events(ev)));
            }
            sched.next = Ckpt::load(r)?;
        }
        for _ in 0..u64::load(r)? {
            let (id, (width, height), (refresh_num, refresh_den)) = Ckpt::load(r)?;
            let (stride, size) = Ckpt::load(r)?;
            let mem = l.mem_object(r)?;
            let shown = r.bytes()?.to_vec();
            let (blank, full_next) = Ckpt::load(r)?;
            let (t0, next) = Ckpt::load(r)?;
            let scratch = vec![0; shown.len()];
            k.fbs.push(crate::devices::Framebuffer {
                id,
                // A machine with framebuffers only: the display numbers are theirs.
                display: k.fbs.len() as u32,
                mode: crate::devices::FbMode {
                    width,
                    height,
                    refresh_num,
                    refresh_den,
                },
                stride,
                size,
                mem,
                shown,
                scratch,
                blank,
                full_next,
                t0,
                next,
            });
        }
        for _ in 0..u64::load(r)? {
            let (index, at, vblank) = Ckpt::load(r)?;
            let (y, height) = Ckpt::load(r)?;
            k.fb_frames.push(crate::devices::FbFrame {
                index,
                at,
                vblank,
                y,
                height,
                pixels: r.bytes()?.to_vec(),
            });
        }
        for _ in 0..u64::load(r)? {
            let key: (u64, u64) = Ckpt::load(r)?;
            k.typed.due.insert(key, r.bytes()?.to_vec());
        }
        (k.typed.next, k.typed.id, k.typed.generation) = Ckpt::load(r)?;
        k.typed.unread = r.bytes()?.iter().copied().collect();
        if k.typed.id.is_none() && (!k.typed.due.is_empty() || !k.typed.unread.is_empty()) {
            return Err(CkptError::new("typed input with no readers"));
        }
        // The binder driver, when the body holds it; a body without it leaves the driver empty.
        #[cfg(not(feature = "binder"))]
        let _ = held;
        #[cfg(feature = "binder")]
        if held & BODY_BINDER != 0 {
            let bytes = r.bytes()?.to_vec();
            let mut files = Vec::new();
            for _ in 0..u64::load(r)? {
                files.push(l.file(r)?);
            }
            let mut areas = Vec::new();
            for _ in 0..u64::load(r)? {
                areas.push(crate::binder::BinderArea(l.mem_object(r)?));
            }
            let driver = wasmshim_linux_binder::Binder::load(&bytes, files, areas)
                .map_err(|e| CkptError(format!("the binder driver: {e}")))?;
            k.binder.driver = Some(driver);
            for _ in 0..u64::load(r)? {
                let (control, root) = Ckpt::load(r)?;
                let max = Ckpt::load(r)?;
                let nodes = Ckpt::load(r)?;
                let stats = Ckpt::load(r)?;
                let born = crate::vfs::ckpt::load_time(r)?;
                if !l.vfs.exists(root) || !l.vfs.inode(root).is_dir() {
                    return Err(CkptError::new(
                        "a binderfs instance whose root is not a directory",
                    ));
                }
                k.binder.instances.insert(
                    control,
                    crate::binder::Instance {
                        root,
                        max,
                        nodes,
                        stats,
                        born,
                    },
                );
            }
        }
        #[cfg(feature = "selinux")]
        if held & BODY_SELINUX != 0 {
            let server = wasmshim_linux_selinux::Security::load(r.bytes()?)
                .map_err(|e| CkptError(e.to_string()))?;
            let (mounted, serial) = Ckpt::load(r)?;
            let mut tasks = BTreeMap::new();
            for _ in 0..u64::load(r)? {
                let (pid, sid, osid): (u32, u32, u32) = Ckpt::load(r)?;
                let ((exec, create), (sockcreate, keycreate)) = Ckpt::load(r)?;
                let t = crate::selinux::TaskSids {
                    sid,
                    osid,
                    exec,
                    create,
                    sockcreate,
                    keycreate,
                };
                tasks.insert(pid, t);
            }
            let status = if bool::load(r)? {
                Some(l.mem_object(r)?)
            } else {
                None
            };
            let mut binder = BTreeMap::new();
            for _ in 0..u64::load(r)? {
                let (id, sid): (u64, u32) = Ckpt::load(r)?;
                binder.insert(id, sid);
            }
            k.selinux = crate::selinux::Selinux {
                server,
                mounted,
                tasks,
                serial,
                status,
                binder,
                pending: Vec::new(),
                fs_sids: BTreeMap::new(),
            };
        }
        // The DRM display: its device, its buffers' objects (every buffer the device holds has
        // its own), the picture shown; the framebuffers' display numbers make room for its own.
        #[cfg(feature = "drm")]
        if held & BODY_DRM != 0 {
            let (index, (width, height), (refresh_num, refresh_den)): (u32, (u32, u32), _) =
                Ckpt::load(r)?;
            let drm =
                wasmshim_linux_drm::Drm::load(r.bytes()?).map_err(|e| CkptError(e.to_string()))?;
            let m = drm.mode();
            if (m.width, m.height, (m.refresh_num, m.refresh_den))
                != (width, height, (refresh_num, refresh_den))
                || index as usize > k.fbs.len()
            {
                return Err(CkptError::new("a DRM display of another mode or number"));
            }
            let mut bufs = BTreeMap::new();
            for _ in 0..u64::load(r)? {
                let id = u64::load(r)?;
                let mem = l.mem_object(r)?;
                if mem.id != id
                    || !mem.dont_expand
                    || bufs.last_key_value().is_some_and(|(last, _)| *last >= id)
                {
                    return Err(CkptError::new("a DRM buffer's object"));
                }
                bufs.insert(id, mem);
            }
            if !drm.buffers().all(|b| bufs.contains_key(&b)) {
                return Err(CkptError::new("a DRM buffer without its object"));
            }
            let shown = r.bytes()?.to_vec();
            if shown.len() as u64 != u64::from(width) * u64::from(height) * 4 {
                return Err(CkptError::new("a DRM display's picture of another size"));
            }
            for fb in &mut k.fbs {
                if fb.display >= index {
                    fb.display += 1;
                }
            }
            let mode = crate::devices::FbMode {
                width,
                height,
                refresh_num,
                refresh_den,
            };
            k.drm = Some(crate::drm::Display {
                drm,
                index,
                mode,
                bufs,
                shown,
            });
        }
        // bpf(2): its objects as untrusted bytes, then each description and pin loaded holds its
        // object once; one that names an object there is not fails the load. A body without the
        // section leaves a fresh machine's, which no description or pin can name.
        #[cfg(feature = "bpf")]
        {
            if held & BODY_BPF != 0 {
                k.bpf = wasmshim_linux_bpf::Bpf::decode(
                    r.bytes()?,
                    crate::bpf::limits(k.cfg.limits.bpf_bytes),
                )
                .map_err(|e| CkptError(format!("bpf(2)'s objects: {}", e.0)))?;
                // Each ring buffer's memory: a ring buffer's, of its size, rising; held for its
                // mappings, it holds its map once (the next sweep lets go of a hold no mapping
                // shares). What it holds is the guest's to have written, and read as untrusted
                // wherever it is read.
                let mut last = None;
                for _ in 0..u64::load(r)? {
                    let obj = wasmshim_linux_bpf::ObjId(u32::load(r)?);
                    let held = bool::load(r)?;
                    let mem = l.mem_object(r)?;
                    if last.is_some_and(|o| o >= obj) {
                        return Err(CkptError::new("ring buffers' memory out of order"));
                    }
                    last = Some(obj);
                    match (k.bpf.ring_bytes(obj), k.bpf.id_of(obj)) {
                        (Some(bytes), Some(id)) if mem.size == Some(bytes) => {
                            if held {
                                k.bpf.hold(obj);
                            }
                            let ring = crate::bpf::BpfRing { mem, id, held };
                            k.bpf_rings.insert(obj, ring);
                        }
                        _ => {
                            return Err(CkptError::new(
                                "memory of a ring buffer that is not one, or not of its size",
                            ));
                        }
                    }
                }
                // The group each socket's programs run for, by socket, rising: checked against
                // the hierarchy once it is read.
                let mut last = None;
                for _ in 0..u64::load(r)? {
                    let id = u64::load(r)?;
                    let g = wasmshim_linux_cgroup::GroupId::from_raw(u32::load(r)?);
                    if last.is_some_and(|l| l >= id) {
                        return Err(CkptError::new("sockets' groups out of order"));
                    }
                    last = Some(id);
                    k.bpf_socks.insert(id, g);
                }
            }
            for raw in l.bpf_files.iter().copied().chain(l.vfs.pins()) {
                let obj = wasmshim_linux_bpf::ObjId(raw);
                if k.bpf.kind_of(obj).is_none() {
                    return Err(CkptError::new("a bpf(2) descriptor or pin of no object"));
                }
                k.bpf.hold(obj);
            }
            k.bpf.settle();
            // The memory of a map nothing holds goes with it.
            let bpf = &k.bpf;
            k.bpf_rings
                .retain(|obj, ring| bpf.id_of(*obj) == Some(ring.id));
            // An object's label is a SID of the restored security server: one past the SIDs it
            // holds would name whatever context the server interns next, so it is refused.
            #[cfg(feature = "selinux")]
            {
                let held = k.selinux.server.sids_held() as u64;
                let last = u64::from(wasmshim_linux_selinux::isid::MAX) + held;
                if k.bpf.labels().any(|sid| u64::from(sid) > last) {
                    return Err(CkptError::new(
                        "a bpf(2) object's label the security server does not hold",
                    ));
                }
            }
        }
        // nfnetlink_log's groups: each held by a `NETLINK_NETFILTER` socket the snapshot has.
        #[cfg(feature = "netfilter")]
        if held & BODY_NETFILTER != 0 {
            k.nflog.groups = Ckpt::load(r)?;
            let socks = &l.netfilter_socks;
            if k.nflog.groups.is_empty()
                || k.nflog.groups.values().any(|i| !socks.contains(&i.owner))
            {
                return Err(CkptError::new("a log group held by no netfilter socket"));
            }
        }
        // The network state: the configuration's links must be there as the machine has them.
        if held & BODY_NETSTATE != 0 {
            k.netstate = crate::netstate::NetState::decode(r.bytes()?, &k.cfg.interfaces)?;
        }
        if !l.pages.is_empty() {
            return Err(CkptError::new(
                "pages of an address space or object the snapshot does not have",
            ));
        }
        let inet = std::mem::take(&mut l.inet);
        let names = std::mem::take(&mut l.names);
        let fifos = std::mem::take(&mut l.fifos);
        #[cfg(feature = "ashmem")]
        let ashmem = std::mem::take(&mut l.ashmem);
        drop(l);
        // Once each: a region shared by descriptions is loaded once and named again.
        #[cfg(feature = "ashmem")]
        {
            k.ashmem.clear();
            for a in ashmem {
                if !k.ashmem.iter().any(|b| b.ptr_eq(&a)) {
                    k.ashmem.push(a);
                }
            }
        }
        {
            let mut sr = Reader::new(r.bytes()?);
            k.load_seccomp(&mut sr)?;
            if !sr.done() {
                return Err(CkptError::new("trailing bytes after the seccomp filters"));
            }
        }
        {
            let mut cr = Reader::new(r.bytes()?);
            k.load_cgroups(&mut cr)?;
            if !cr.done() {
                return Err(CkptError::new("trailing bytes after the cgroup hierarchy"));
            }
            // Programs are attached to groups there are, and sockets' programs run for them.
            #[cfg(feature = "bpf")]
            {
                let h = &k.cgroups.h;
                let known = |g: u64| {
                    u32::try_from(g)
                        .is_ok_and(|g| h.exists(wasmshim_linux_cgroup::GroupId::from_raw(g)))
                };
                if !k.bpf.attached_groups().into_iter().all(known)
                    || !k.bpf_socks.values().all(|g| h.exists(*g))
                {
                    return Err(CkptError::new(
                        "bpf(2) programs or sockets of a group there is not",
                    ));
                }
            }
        }
        let roots = {
            let mut nr = Reader::new(r.bytes()?);
            let roots = Kernel::load_proc_roots(&mut nr)?;
            if !nr.done() {
                return Err(CkptError::new("trailing bytes after the processes' roots"));
            }
            roots
        };
        let provider = Ckpt::load(r)?;
        if !r.done() {
            return Err(CkptError::new("trailing bytes after the checkpoint"));
        }
        k.procs = procs;
        k.set_proc_roots(roots)?;
        k.net_restored = (provider, inet);
        k.unix_names = names.into_iter().collect();
        // A FIFO's ends are its descriptions': openers that waited are not kept, and count
        // again as their opens run again.
        k.fifos = BTreeMap::new();
        for (_, pipe, _) in &fifos {
            let mut p = pipe.borrow_mut();
            (p.readers, p.writers) = (0, 0);
        }
        for (ino, pipe, end) in fifos {
            {
                let mut p = pipe.borrow_mut();
                p.readers += u32::from(end.reads());
                p.writers += u32::from(end.writes());
            }
            let waiting = BTreeMap::new();
            k.fifos
                .entry(ino)
                .or_insert(crate::pipe::Fifo { pipe, waiting });
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::{BTreeSet, VecDeque};

    use wasmshim_cpu::{A64Context, Event, PagedMemory, Perms};

    use super::*;
    use crate::arch::Arch;
    use crate::fd::open_file;
    use crate::kernel::{Config, Thread};
    use crate::siginfo::SigInfo;
    use crate::vfs::tar::tests::{MemBlob, build_tar};

    /// A CPU that only holds registers.
    #[derive(Clone, Default)]
    struct Regs(A64Context, u64);

    impl GuestCpu for Regs {
        fn run_until_event(&mut self, _mem: &mut dyn GuestMemory, _budget: u64) -> Event {
            Event::Yield
        }
        fn set_syscall_result(&mut self, value: u64) {
            self.0.x[0] = value;
        }
        fn pc(&self) -> u64 {
            self.0.pc
        }
        fn set_pc(&mut self, pc: u64) {
            self.0.pc = pc;
        }
        fn sp(&self) -> u64 {
            self.0.sp
        }
        fn set_sp(&mut self, sp: u64) {
            self.0.sp = sp;
        }
        fn thread_pointer(&self) -> u64 {
            self.0.tp
        }
        fn set_thread_pointer(&mut self, tp: u64) {
            self.0.tp = tp;
        }
        fn retired(&self) -> u64 {
            self.1
        }
        fn set_virtual_time(&mut self, _ns: u64) {}
        fn context(&self) -> CpuContext {
            CpuContext::A64(self.0.clone())
        }
        fn set_context(&mut self, ctx: &CpuContext) {
            let CpuContext::A64(c) = ctx;
            self.0 = c.clone();
        }
        fn duplicate(&self) -> Box<dyn GuestCpu> {
            Box::new(self.clone())
        }
    }

    struct Front;
    impl wasmshim_kernel::Frontend for Front {
        fn new_cpu(&self) -> Box<dyn GuestCpu> {
            Box::new(Regs::default())
        }
        fn new_memory(&self) -> Box<dyn GuestMemory> {
            Box::new(PagedMemory::new())
        }
    }

    fn image() -> Vec<u8> {
        build_tar(&[
            ("lib/", b'5', 0o755, b""),
            ("lib/libx.so", b'0', 0o755, &[7u8; 5000]),
        ])
    }

    fn vfs() -> Vfs {
        let mut v = Vfs::new();
        v.mount_image(Box::new(MemBlob(image()))).unwrap();
        v
    }

    pub(crate) fn process(k: &mut Kernel, ppid: Pid, fds: Rc<RefCell<FdTable>>) -> Process {
        let mm = k.new_address_space(Box::new(PagedMemory::new()));
        Process {
            ppid,
            pgid: 1,
            sid: 1,
            mm: Rc::new(RefCell::new(mm)),
            fds,
            cwd: crate::vfs::ROOT_LOC,
            root: crate::vfs::ROOT_LOC,
            mnt_ns: crate::vfs::mounts::INIT_NS,
            umask: 0o022,
            sigactions: Rc::new(RefCell::new([KernelSigaction::default(); 64])),
            exe: b"/bin/x".to_vec(),
            comm: b"x".to_vec(),
            cmdline: b"x\0".to_vec(),
            environ: Vec::new(),
            auxv: Vec::new(),
            threads: BTreeSet::new(),
            children: BTreeSet::new(),
            exit_signal: 17,
            pending: Default::default(),
            vfork_parent: None,
            creds: Creds::default(),
            itimers: Default::default(),
            timers: Default::default(),
            semundo: Default::default(),
            oom_score_adj: 0,
            oom_score_adj_min: 0,
            dumpable: true,
            start_ns: 0,
        }
    }

    /// Two processes sharing a descriptor table (as after `clone(CLONE_FILES)`), a pipe with
    /// bytes in it, an eventfd and an epoll set over both, pending signals, an address space
    /// with written anonymous pages and a private file mapping.
    pub(crate) fn machine() -> Kernel {
        let mut k = Kernel::new(Config::default(), Arch::Aarch64, Box::new(Front), vfs());
        let fds = Rc::new(RefCell::new(FdTable::new()));
        let pipe = Rc::new(RefCell::new(Pipe {
            id: k.new_object_id(),
            generation: 3,
            buf: VecDeque::from(b"queued".to_vec()),
            readers: 1,
            writers: 2,
            capacity: 8192,
        }));
        let r = open_file(
            FileKind::Pipe {
                pipe: pipe.clone(),
                end: End::Read,
                fifo: None,
            },
            0,
            b"pipe:[1]",
        );
        let wr = open_file(
            FileKind::Pipe {
                pipe,
                end: End::Write,
                fifo: None,
            },
            1,
            b"pipe:[1]",
        );
        let ev = open_file(
            FileKind::EventFd(Rc::new(RefCell::new(EventFd {
                id: k.new_object_id(),
                count: 5,
                semaphore: false,
                generation: 1,
            }))),
            2,
            b"anon_inode:[eventfd]",
        );
        let mut interests = BTreeMap::new();
        for (fd, f) in [(3, &r), (5, &ev)] {
            interests.insert(
                fd,
                Interest {
                    file: Rc::downgrade(f),
                    events: 1,
                    data: fd as u64 * 10,
                    last_gen: Some(1),
                    disabled: false,
                },
            );
        }
        let ep = open_file(
            FileKind::Epoll(Rc::new(RefCell::new(Epoll {
                id: k.new_object_id(),
                interests,
            }))),
            2,
            b"anon_inode:[eventpoll]",
        );
        {
            let mut t = fds.borrow_mut();
            t.insert_at(
                0,
                open_file(FileKind::Stdio(Stdio::In), 0, b"/dev/console"),
                false,
            )
            .unwrap();
            t.insert_at(3, r, false).unwrap();
            t.insert_at(4, wr.clone(), true).unwrap();
            t.insert_at(7, wr, false).unwrap(); // a dup
            t.insert_at(5, ev, false).unwrap();
            t.insert_at(6, ep, true).unwrap();
        }
        let pid1 = k.alloc_pid();
        let mut p1 = process(&mut k, 0, fds.clone());
        p1.pending.push(SigInfo::new(10, 0));
        {
            let mut mm = p1.mm.borrow_mut();
            mm.map(0x10000, 0x14000, Perms::RW, VmaKind::Anon).unwrap();
            mm.set_anon_name(0x12000, 0x13000, Some(b"named")).unwrap();
            mm.mem.write_u64(0x11008, 0xfeed).unwrap();
            let lib = k.vfs.ino_at(b"/lib/libx.so", true).unwrap();
            let contents = k.vfs.file_contents(lib).unwrap();
            mm.map(
                0x40000,
                0x42000,
                Perms::RW,
                VmaKind::File {
                    path: b"/lib/libx.so".to_vec(),
                    offset: 0,
                },
            )
            .unwrap();
            mm.mem
                .map_source(0x40000, 0x2000, Perms::RW, contents.pages(0, 5000), 0)
                .unwrap();
            mm.mem.write_u8(0x41000 + 9, 1).unwrap(); // past the file's end: stored
            mm.mem.read_u8(0x40000).unwrap(); // read only: replayed
        }
        k.procs.insert(pid1, p1);
        let mut cpu = Regs::default();
        cpu.0.x[0] = 42;
        cpu.0.pc = 0x40_1000;
        cpu.1 = 1000;
        let mut t = Thread::new(pid1, Box::new(cpu), 0, LinuxThread::new(pid1, 1 << 9));
        t.pending.push(SigInfo::new(12, 0));
        t.tagged_addr = true;
        k.add_thread(t);
        let pid2 = k.alloc_pid();
        let p2 = process(&mut k, pid1, fds);
        k.procs.insert(pid2, p2);
        k.procs.get_mut(&pid1).unwrap().children.insert(pid2);
        k.add_thread(Thread::new(
            pid2,
            Box::new(Regs::default()),
            0,
            LinuxThread::new(pid2, 0),
        ));
        k
    }

    /// The checkpoint as container bytes.
    pub(crate) fn saved(k: &mut Kernel) -> Vec<u8> {
        k.checkpoint().unwrap().encode()
    }

    pub(crate) fn restored(bytes: &[u8]) -> Result<Kernel, CkptError> {
        let snap = Snapshot::decode(bytes).map_err(|e| CkptError(format!("{e:?}")))?;
        Kernel::restore(
            Config::default(),
            Arch::Aarch64,
            Box::new(Front),
            vfs(),
            &snap,
        )
    }

    /// The word after the body's header and what follows it.
    fn held_and_rest(body: &[u8]) -> (u64, Vec<u8>) {
        let mut w = Writer::new();
        write_header(&mut w);
        0u64.save(&mut w);
        let at = w.into_bytes().len();
        let mut r = Reader::new(body);
        read_header(&mut r).unwrap();
        (u64::load(&mut r).unwrap(), body[at..].to_vec())
    }

    /// `bytes` with the word after the body's header set to `held`.
    fn with_held(bytes: &[u8], held: u64) -> Vec<u8> {
        let mut snap = Snapshot::decode(bytes).unwrap();
        let (_, rest) = held_and_rest(&snap.body);
        let mut w = Writer::new();
        write_header(&mut w);
        held.save(&mut w);
        let mut body = w.into_bytes();
        body.extend(rest);
        snap.body = body;
        snap.encode()
    }

    /// The network state is written once it is not a fresh machine's, and read back.
    #[test]
    fn the_network_state_is_held_once_it_changed() {
        let mut k = machine();
        let fresh = saved(&mut k);
        let held = held_and_rest(&Snapshot::decode(&fresh).unwrap().body).0;
        assert_eq!(
            held & BODY_NETSTATE,
            0,
            "a fresh machine's network is not written"
        );
        // A dummy link made and `lo` brought down.
        let mut b = vec![0u8; 16];
        crate::objects::netlink::attr(&mut b, 3, b"d0\0");
        let mut info = Vec::new();
        crate::objects::netlink::attr(&mut info, 1, b"dummy");
        crate::objects::netlink::attr(&mut b, 18, &info);
        let root = crate::netstate::Asker {
            admin: true,
            uid: 0,
            port: 0,
        };
        let mut fx = crate::netstate::Effects::default();
        assert!(k.netstate.request(16, 0x600, 1, &b, &root, &mut fx).is_ok());
        let mut lo = vec![0u8; 16];
        lo[4] = 1;
        lo[12] = 1;
        assert!(k.netstate.request(16, 0, 2, &lo, &root, &mut fx).is_ok());
        let changed = saved(&mut k);
        let held = held_and_rest(&Snapshot::decode(&changed).unwrap().body).0;
        assert_eq!(held & BODY_NETSTATE, BODY_NETSTATE);
        assert!(restored(&changed).unwrap().netstate == k.netstate);
        assert!(restored(&fresh).unwrap().netstate != k.netstate);
    }

    /// One version for every build; the body says what of the build's features it holds, and a
    /// build refuses, in words, what it does not have. The boot's id is kept.
    #[test]
    fn the_body_says_which_features_it_holds() {
        let mut k = machine();
        let plain = saved(&mut k);
        let snap = Snapshot::decode(&plain).unwrap();
        assert_eq!(snap.version, SNAPSHOT_VERSION);
        assert_eq!(
            held_and_rest(&snap.body).0,
            0,
            "no binderfs or selinuxfs mounted"
        );
        assert_eq!(restored(&plain).unwrap().boot_id, None);
        k.boot_id = Some([7; 16]);
        assert_eq!(restored(&saved(&mut k)).unwrap().boot_id, Some([7; 16]));
        let e = restored(&with_held(&plain, 128)).err().unwrap();
        assert!(
            e.to_string().contains("features this build does not know"),
            "{e}"
        );
        if !cfg!(feature = "binder") {
            let e = restored(&with_held(&plain, BODY_BINDER)).err().unwrap();
            assert!(e.to_string().contains("the binder driver"), "{e}");
        }
        if !cfg!(feature = "selinux") {
            let e = restored(&with_held(&plain, BODY_SELINUX)).err().unwrap();
            assert!(e.to_string().contains("holding SELinux"), "{e}");
        }
        if !cfg!(feature = "drm") {
            let e = restored(&with_held(&plain, BODY_DRM)).err().unwrap();
            assert!(e.to_string().contains("holding a DRM display"), "{e}");
        }
        if !cfg!(feature = "bpf") {
            let e = restored(&with_held(&plain, BODY_BPF)).err().unwrap();
            assert!(e.to_string().contains("holding bpf(2)"), "{e}");
        }
        if !cfg!(feature = "netfilter") {
            let e = restored(&with_held(&plain, BODY_NETFILTER)).err().unwrap();
            assert!(e.to_string().contains("nfnetlink_log's groups"), "{e}");
        }
        if !cfg!(feature = "evdev") {
            let e = restored(&with_held(&plain, BODY_INPUT)).err().unwrap();
            assert!(e.to_string().contains("holding input devices"), "{e}");
        }
    }

    /// The three settings and each process's `oom_score_adj`, its floor and whether it is
    /// dumpable are kept; values out of their bounds are refused.
    #[test]
    fn settings_round_trip() {
        let mut k = machine();
        k.sysctl = crate::procfs::Sysctl {
            mmap_rnd_bits: 30,
            kptr_restrict: 2,
            dmesg_restrict: 1,
        };
        k.procs.get_mut(&1).unwrap().oom_score_adj = -900;
        k.procs.get_mut(&1).unwrap().oom_score_adj_min = -950;
        for dumpable in [false, true] {
            k.procs.get_mut(&1).unwrap().dumpable = dumpable;
            assert_eq!(
                restored(&saved(&mut k)).unwrap().procs[&1].dumpable,
                dumpable
            );
        }
        let r = restored(&saved(&mut k)).unwrap();
        assert_eq!(r.sysctl, k.sysctl);
        assert_eq!(
            (r.procs[&1].oom_score_adj, r.procs[&1].oom_score_adj_min),
            (-900, -950)
        );
        k.procs.get_mut(&1).unwrap().oom_score_adj = 1001;
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("oom_score_adj"), "{e}");
        k.procs.get_mut(&1).unwrap().oom_score_adj = 0;
        k.sysctl.kptr_restrict = 3;
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("bounds"), "{e}");
        k.sysctl.kptr_restrict = 0;
        k.sysctl.dmesg_restrict = 2;
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("bounds"), "{e}");
    }

    /// The kernel's log is kept: its records, where it numbers the next and its object, the
    /// position its readers share and where whole-log reads start; a position past it is refused.
    #[test]
    fn the_kernels_log_round_trips() {
        let mut k = machine();
        k.kmsg_write(b"<3>one\n", 5_000).unwrap();
        k.kmsg_write(b"two", 9_000).unwrap();
        let r = restored(&saved(&mut k)).unwrap();
        assert_eq!(r.kmsg.records, k.kmsg.records);
        assert_eq!(
            (r.kmsg.next, r.kmsg.id, r.kmsg.bytes),
            (k.kmsg.next, k.kmsg.id, k.kmsg.bytes)
        );
        k.kmsg.syslog = (1, 3);
        k.kmsg.clear = 2;
        let r = restored(&saved(&mut k)).unwrap();
        assert_eq!((r.kmsg.syslog, r.kmsg.clear), ((1, 3), 2));
        // The console's level as `syslog(2)` left it: off, the level to put back kept.
        k.kmsg.console_level = 1;
        k.kmsg.console_saved = Some(7);
        let r = restored(&saved(&mut k)).unwrap();
        assert_eq!((r.kmsg.console_level, r.kmsg.console_saved), (1, Some(7)));
        k.kmsg.syslog = (3, 0);
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("past"), "{e}");
    }

    #[test]
    fn a_machine_round_trips_with_sharing_intact() {
        let mut k = machine();
        let bytes = saved(&mut k);
        let mut d = restored(&bytes).unwrap();
        assert_eq!(saved(&mut d), bytes, "restore, then save: the same bytes");
        assert!(
            d.core.tasks[&1].tagged_addr && !d.core.tasks[&2].tagged_addr,
            "each thread keeps its tagged-address ABI"
        );
        assert_eq!(
            d.procs[&1]
                .mm
                .borrow()
                .vma_at(0x12000)
                .map(|v| (v.start, v.end, v.kind.clone())),
            Some((
                0x12000,
                0x13000,
                VmaKind::AnonNamed {
                    name: b"named".to_vec()
                }
            )),
            "a named mapping keeps its name"
        );

        {
            let (p1, p2) = (&d.procs[&1], &d.procs[&2]);
            assert!(
                Rc::ptr_eq(&p1.fds, &p2.fds),
                "a shared descriptor table stays shared"
            );
            let fds = p1.fds.borrow();
            assert_eq!(fds.iter().count(), 6);
            let (r3, w4, w7, e6) = (
                fds.get(3).unwrap(),
                fds.get(4).unwrap(),
                fds.get(7).unwrap(),
                fds.get(6).unwrap(),
            );
            assert!(
                Rc::ptr_eq(&w4, &w7),
                "dup'ed descriptors share one description"
            );
            let pipe_of = |f: &FileRef| match &f.borrow().kind {
                FileKind::Pipe { pipe, .. } => pipe.clone(),
                _ => panic!("not a pipe"),
            };
            let (rp, wp) = (pipe_of(&r3), pipe_of(&w4));
            assert!(Rc::ptr_eq(&rp, &wp), "both ends name one pipe");
            assert_eq!(rp.borrow().buf, VecDeque::from(b"queued".to_vec()));
            assert_eq!(
                rp.borrow().capacity,
                8192,
                "a pipe keeps the size F_SETPIPE_SZ gave it"
            );
            let watched = match &e6.borrow().kind {
                FileKind::Epoll(ep) => ep.borrow().interests[&3].file.upgrade().unwrap(),
                _ => panic!("fd 6 is the epoll set"),
            };
            assert!(Rc::ptr_eq(&watched, &r3), "interests name the fd's file");

            assert_eq!(d.core.tasks[&1].pending.set, 1 << 11);
            assert_eq!(p1.pending.set, 1 << 9);
            assert_eq!(d.core.tasks[&1].cpu.pc(), 0x40_1000);
            assert_eq!(d.core.tasks[&1].own_retired(), 1000);
            let mm = p1.mm.borrow();
            assert_eq!(mm.mem.read_u64(0x11008).unwrap(), 0xfeed);
            assert_eq!(mm.mem.read_u8(0x40000 + 4999).unwrap(), 7);
            assert_eq!(mm.mem.read_u8(0x41000 + 9).unwrap(), 1);
            assert_eq!(mm.mem.read_u8(0x41000 + 10).unwrap(), 7);
            assert_eq!(mm.mem.read_u8(0x41000 + 1000).unwrap(), 0);
        }
        // Ids keep counting where they were.
        assert_eq!(d.alloc_pid(), k.alloc_pid());
        assert_eq!(d.new_object_id(), k.new_object_id());
    }

    /// A zombie with capability sets, `no_new_privs`, a filter count, an exit signal and a start
    /// time, and a live process with its start time: the same bytes saved again, every field back.
    #[test]
    fn a_zombie_and_a_start_time_round_trip() {
        let mut k = machine();
        k.procs.get_mut(&1).unwrap().start_ns = 123_000_000;
        let caps = crate::caps::Caps::from_parts(
            [0x1ff_ffff_ffff, 0x1ff_ffff_ffff, 0, 0x1ff_ffdf_ffff, 0],
            0,
        )
        .unwrap();
        let zombie = Zombie {
            ppid: 1,
            pgid: 1,
            sid: 1,
            creds: Creds::default(),
            comm: b"gone".to_vec(),
            status: ExitStatus::Code(3),
            caps,
            no_new_privs: true,
            seccomp: (2, 1),
            exit_signal: 40,
            start_ns: 456_000_000,
        };
        k.procs.get_mut(&1).unwrap().children.insert(9);
        k.zombies.insert(9, zombie.clone());
        let bytes = saved(&mut k);
        let mut d = restored(&bytes).unwrap();
        assert_eq!(saved(&mut d), bytes, "restore, then save: the same bytes");
        assert_eq!(d.procs[&1].start_ns, 123_000_000);
        let z = &d.zombies[&9];
        assert_eq!(
            (z.ppid, z.pgid, z.sid, &z.comm, z.status),
            (1, 1, 1, &zombie.comm, zombie.status)
        );
        assert_eq!(z.creds, zombie.creds);
        assert_eq!(
            (z.caps, z.no_new_privs, z.seccomp, z.exit_signal, z.start_ns),
            (caps, true, (2, 1), 40, 456_000_000)
        );
    }

    #[test]
    fn unsupported_state_and_damaged_bytes_fail_loudly() {
        let mut k = machine();
        let bytes = saved(&mut k);
        for n in (0..bytes.len()).step_by(97) {
            assert!(restored(&bytes[..n]).is_err(), "prefix of {n} bytes");
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(restored(&longer).is_err(), "trailing bytes");
        // A console terminal is refused (not checkpointed yet); without it the machine saves.
        k.attach_console(24, 80);
        let e = k.checkpoint().unwrap_err();
        assert!(e.0.contains("console"), "{e:?}");
        assert!(
            k.checkpoint_blockers()
                .iter()
                .any(|(what, n)| what.contains("console") && *n == 1)
        );
        k.console = None;
        assert!(k.checkpoint().is_ok());
    }

    #[test]
    fn objects_nested_past_any_machine_are_refused() {
        // A crafted body: an epoll set watching an epoll set watching ... far deeper than
        // `epoll_ctl` allows. Each level is a few bytes; reading it must fail, not recurse
        // until the stack runs out.
        let mut w = Writer::new();
        for level in 0..100_000u64 {
            // The file: a new object, of kind epoll.
            (2 * level, true, 7u8).save(&mut w);
            // Its epoll set: a new object with one interest, whose file follows.
            (2 * level + 1, true).save(&mut w);
            (level, 1u64, (0i32, true)).save(&mut w);
        }
        let bytes = w.into_bytes();
        let mut vfs = vfs();
        let empty = Snapshot::default();
        let mut l = Loader {
            objs: Vec::new(),
            vfs: &mut vfs,
            frontend: &Front,
            spaces: 0,
            frames: wasmshim_kernel::checkpoint::Frames::new(&|p, _| wasmshim_cpu::new_frame(p)),
            pages: SavedPages::of(&empty),
            inet: Vec::new(),
            fifos: Vec::new(),
            names: Vec::new(),
            bpf_files: Vec::new(),
            netfilter_socks: Vec::new(),
            #[cfg(feature = "ashmem")]
            ashmem: Vec::new(),
            depth: 0,
        };
        let e = l.file(&mut Reader::new(&bytes)).expect_err("refused");
        assert!(e.0.contains("nested too deep"), "{e:?}");
        assert_eq!(l.depth, 0);
    }

    /// The key of an open generated directory is untrusted as the rest of a body is: it must
    /// be normal, bounded, and under the prefix of a generated mount's own file system.
    #[test]
    fn an_open_generated_directorys_key_is_checked() {
        let mut k = machine();
        let proc = (0..8)
            .find(|&m| k.vfs.mounts.generated(m) == Some(&b"/proc"[..]))
            .expect("proc is mounted");
        let long = [&b"/proc/"[..], &[b'a'; 5000]].concat();
        let cases: [(u32, &[u8], bool); 8] = [
            (proc, b"/proc/1", true),
            (proc, b"/sys/kernel", false),
            (proc, b"/proc/../etc", false),
            (proc, b"/proc//1", false),
            (proc, b"proc", false),
            (proc, &long, false),
            (0, b"/proc", false),
            (99, b"/proc", false),
        ];
        for (mnt, key, good) in cases {
            let mut w = Writer::new();
            (0u64, true, 4u8).save(&mut w);
            mnt.save(&mut w);
            key.to_vec().save(&mut w);
            let bytes = w.into_bytes();
            let empty = Snapshot::default();
            let mut l = Loader {
                objs: Vec::new(),
                vfs: &mut k.vfs,
                frontend: &Front,
                spaces: 0,
                frames: wasmshim_kernel::checkpoint::Frames::new(&|p, _| {
                    wasmshim_cpu::new_frame(p)
                }),
                pages: SavedPages::of(&empty),
                inet: Vec::new(),
                fifos: Vec::new(),
                names: Vec::new(),
                bpf_files: Vec::new(),
                netfilter_socks: Vec::new(),
                #[cfg(feature = "ashmem")]
                ashmem: Vec::new(),
                depth: 0,
            };
            // The body ends after the key, so even a good one fails, later.
            let e = l.file(&mut Reader::new(&bytes)).expect_err("cut short");
            let refused = e.0.contains("not of its mount");
            assert_eq!(
                refused,
                !good,
                "{mnt} {:?}: {e:?}",
                String::from_utf8_lossy(key)
            );
        }
    }

    /// A file open in a mount taken out of the tree (`umount2(MNT_DETACH)`) survives a
    /// restore with its mount and superblock, which go when the file is closed.
    #[test]
    fn an_open_file_in_a_detached_mount_round_trips() {
        use crate::vfs::mounts::{FsKind, SbOpts};
        let mut k = machine();
        let t = wasmshim_linux_abi::structs::Timespec::default();
        let tmp = k.vfs.resolve(crate::vfs::ROOT_LOC, b"/tmp", true).unwrap();
        let opts = SbOpts::Tmpfs {
            size: 1 << 20,
            nr_inodes: 100,
            mode: 0o1777,
            uid: 0,
            gid: 0,
        };
        let (sb, root) = k
            .vfs
            .new_superblock(FsKind::Tmpfs, None, false, opts, (0o1777, 0, 0), t);
        let mnt = k.vfs.mounts.attach(tmp, sb, root, 0);
        let f = k.vfs.create(root, b"kept", 0o644, t).unwrap();
        k.vfs.write(f, 0, b"held", t).unwrap();
        k.vfs.retain(f);
        let file = open_file(
            FileKind::Inode {
                mnt,
                ino: f,
                device: None,
            },
            wasmshim_linux_abi::consts::open::O_RDWR,
            b"/tmp/kept",
        );
        let pid = *k.procs.keys().next().unwrap();
        let fd = k.procs[&pid]
            .fds
            .borrow_mut()
            .insert(file, false, 0)
            .unwrap();
        k.vfs.mounts.detach(mnt);
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(r.vfs.mounts.detached().collect::<Vec<_>>(), [mnt]);
        assert_eq!(r.vfs.read_all(f).unwrap(), b"held");
        assert_eq!(r.vfs.sb_use(sb).bytes, 4);
        let slot = r.procs[&pid].fds.borrow_mut().remove(fd).unwrap();
        r.release_file(&slot.file);
        assert!(r.vfs.mounts.get(mnt).is_none());
        assert!(!r.vfs.exists(f));
        assert_eq!(r.vfs.written_bytes(), k.vfs.written_bytes() - 4);
    }

    /// A second mount namespace round-trips: its mounts, the process in it with its root and
    /// working directory there, a peer group across the two, what holds it; a namespace that
    /// nothing holds is refused.
    #[test]
    fn mount_namespaces_and_propagation_round_trip() {
        use crate::vfs::mounts::{FsKind, INIT_NS, SbOpts};
        let mut k = machine();
        let t = wasmshim_linux_abi::structs::Timespec::default();
        let tmp = k.vfs.resolve(crate::vfs::ROOT_LOC, b"/tmp", true).unwrap();
        let opts = SbOpts::Tmpfs {
            size: 1 << 20,
            nr_inodes: 100,
            mode: 0o1777,
            uid: 0,
            gid: 0,
        };
        let (sb, root) = k
            .vfs
            .new_superblock(FsKind::Tmpfs, None, false, opts, (0o1777, 0, 0), t);
        let mnt = k.vfs.mounts.attach(tmp, sb, root, 0);
        k.vfs.mounts.prop.make_shared(mnt);
        let pid = *k.procs.keys().next().unwrap();
        k.procs.get_mut(&pid).unwrap().cwd = crate::vfs::Loc { mnt, ino: root };
        k.unshare_mnt_ns(pid).unwrap();
        let tid = *k.procs[&pid].threads.iter().next().unwrap();
        k.core.tasks.get_mut(&tid).unwrap().own_fs = true;
        let p = &k.procs[&pid];
        let (ns, at) = (p.mnt_ns, p.root);
        assert_ne!(ns, INIT_NS);
        assert_ne!(p.cwd.mnt, mnt, "the working directory moved to the copy");
        let text = k.vfs.mounts_text(true, ns, Some(at));
        let first = k.vfs.mounts_text(true, INIT_NS, None);
        assert!(
            text.windows(9).any(|w| w == b"shared:1 "),
            "{}",
            String::from_utf8_lossy(&text)
        );
        assert!(first.windows(9).any(|w| w == b"shared:1 "));
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(r.vfs.mounts.namespaces(), 2);
        assert_eq!(r.vfs.mounts.ns_refs(ns), 1);
        assert!(r.roots_moved);
        assert_eq!(r.vfs.mounts_text(true, ns, Some(at)), text);
        assert_eq!(r.vfs.mounts_text(true, INIT_NS, None), first);
        assert_eq!(r.procs[&pid].cwd, k.procs[&pid].cwd);
        assert!(r.core.tasks[&tid].own_fs, "the thread's own fs");
        // The process back in the first namespace without letting go of the second.
        k.procs.get_mut(&pid).unwrap().mnt_ns = INIT_NS;
        let bytes = saved(&mut k);
        assert!(restored(&bytes).is_err(), "a namespace nothing holds");
        // Held by an open file of it instead: kept, and its descriptor with it.
        let file = open_file(FileKind::MntNs { ns }, 0, b"mnt:[4026531841]");
        let fd = k.procs[&pid]
            .fds
            .borrow_mut()
            .insert(file, false, 0)
            .unwrap();
        let bytes = saved(&mut k);
        let r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut { r }), bytes);
        let r = restored(&bytes).unwrap();
        assert_eq!(r.vfs.mounts.ns_refs(ns), 1);
        let kind = r.procs[&pid]
            .fds
            .borrow()
            .get(fd)
            .unwrap()
            .borrow()
            .kind
            .clone();
        assert!(matches!(kind, FileKind::MntNs { ns: n } if n == ns));
    }

    /// Armed timerfds on the alarm clocks round-trip: their clock's kind, next expiry, interval
    /// and counts.
    #[test]
    fn armed_alarm_timerfds_round_trip() {
        use wasmshim_linux_abi::consts::clock::{CLOCK_BOOTTIME_ALARM, CLOCK_REALTIME_ALARM};
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let mut fds = Vec::new();
        for (clock, next) in [(CLOCK_REALTIME_ALARM, 7_000), (CLOCK_BOOTTIME_ALARM, 9_000)] {
            let fd = k
                .sys_timerfd_create(pid, clock, 0)
                .expect("an alarm timerfd") as i32;
            let f = k.procs[&pid].fds.borrow().get(fd).unwrap();
            let FileKind::TimerFd(t) = &f.borrow().kind else {
                panic!("not a timerfd")
            };
            let mut t = t.borrow_mut();
            (t.next, t.interval, t.ticks, t.total) = (Some(next), 500, 2, 3);
            fds.push((fd, t.realtime, next));
        }
        let bytes = saved(&mut k);
        let r = restored(&bytes).expect("restore");
        for (fd, realtime, next) in fds {
            let f = r.procs[&pid].fds.borrow().get(fd).unwrap();
            let FileKind::TimerFd(t) = &f.borrow().kind else {
                panic!("not a timerfd")
            };
            let t = t.borrow();
            assert_eq!(
                (t.realtime, t.next, t.interval, t.ticks, t.total),
                (realtime, Some(next), 500, 2, 3)
            );
        }
        let mut r = r;
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
    }

    /// A netlink socket, an inotify instance with a watch (and the kernel's
    /// watcher table) and file locks by a process and by a description round-trip.
    #[test]
    fn netlink_inotify_and_locks_round_trip() {
        use crate::locks::{Lock, Owner};
        use crate::objects::inotify::Inotify;
        use crate::objects::netlink::Netlink;
        let mut k = machine();
        let nl = open_file(
            FileKind::Netlink(Rc::new(RefCell::new(Netlink {
                id: k.new_object_id(),
                port: 77,
                groups: 1,
                protocol: 0,
                queue: VecDeque::from(vec![b"answer".to_vec()]),
                generation: 2,
                ..Default::default()
            }))),
            2,
            b"socket:[netlink]",
        );
        let ino = crate::vfs::ROOT;
        let inotify = Rc::new(RefCell::new(Inotify {
            id: k.new_object_id(),
            generation: 1,
            next_wd: 2,
            watches: BTreeMap::from([(1, (ino, 0x2))]),
            queue: VecDeque::new(),
            overflowed: false,
        }));
        k.inotify_watches
            .insert(ino, vec![(Rc::downgrade(&inotify), 1)]);
        let inf = open_file(FileKind::Inotify(inotify), 0, b"anon_inode:inotify");
        let pid = *k.procs.keys().next().unwrap();
        {
            let p = &k.procs[&pid];
            let mut t = p.fds.borrow_mut();
            t.insert_at(20, nl, false).unwrap();
            t.insert_at(21, inf.clone(), false).unwrap();
        }
        k.locks.locks.push(Lock {
            ino,
            owner: Owner::Posix(pid),
            start: 0,
            end: 10,
            write: true,
        });
        k.locks.locks.push(Lock {
            ino,
            owner: Owner::Flock(crate::syscall::description_id(&inf)),
            start: 0,
            end: u64::MAX,
            write: false,
        });
        // A SysV segment nobody maps (its object is defined with the table).
        let seg_obj = k.new_mem_object(None, Some(4096)).unwrap();
        seg_obj.pages.write(0, b"mit-shm").unwrap();
        k.shm.objs.insert(
            3,
            crate::shm::ShmSegment {
                perm: crate::shm::IpcPerm::new(42, 0, 0, 0o600),
                size: 100,
                obj: seg_obj,
                atime: 1,
                dtime: 2,
                ctime: 3,
                cpid: pid,
                lpid: pid,
            },
        );
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let f = r.procs[&pid].fds.borrow().get(21).unwrap();
        let mut buf = [0u8; 7];
        r.shm.objs[&3].obj.pages.read(0, &mut buf).unwrap();
        assert_eq!(&buf, b"mit-shm");
        assert_eq!(
            r.locks.locks[1].owner,
            Owner::Flock(crate::syscall::description_id(&f))
        );
        let FileKind::Inotify(i) = &f.borrow().kind else {
            panic!("not inotify")
        };
        let w = &r.inotify_watches[&ino];
        assert!(Rc::ptr_eq(&w[0].0.upgrade().unwrap(), i));
    }

    /// An XFRM socket keeps its protocol, port, groups and the answers it has not read.
    #[test]
    fn an_xfrm_socket_round_trips() {
        use crate::objects::netlink::{NETLINK_XFRM, Netlink};
        let mut k = machine();
        let nl = open_file(
            FileKind::Netlink(Rc::new(RefCell::new(Netlink {
                id: k.new_object_id(),
                port: 78,
                groups: 0,
                protocol: NETLINK_XFRM,
                queue: VecDeque::from(vec![b"answer".to_vec()]),
                generation: 1,
                ..Default::default()
            }))),
            2,
            b"socket:[netlink]",
        );
        let pid = *k.procs.keys().next().unwrap();
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(20, nl, false)
            .unwrap();
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let f = r.procs[&pid].fds.borrow().get(20).unwrap();
        let FileKind::Netlink(n) = &f.borrow().kind else {
            panic!("not a netlink socket")
        };
        let n = n.borrow();
        assert_eq!((n.protocol, n.port, n.queue.len()), (NETLINK_XFRM, 78, 1));
    }

    /// A route socket given a receive buffer, or that dropped an answer for want of room, keeps
    /// both; a plain one keeps the record it always had.
    #[test]
    fn a_route_socket_keeps_its_buffer_and_its_drop() {
        use crate::objects::netlink::{NETLINK_ROUTE, Netlink};
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        for (fd, rcvbuf, overrun) in [(20, None, false), (21, Some(4608), true)] {
            let nl = open_file(
                FileKind::Netlink(Rc::new(RefCell::new(Netlink {
                    id: k.new_object_id(),
                    port: 78,
                    protocol: NETLINK_ROUTE,
                    queue: VecDeque::from(vec![b"answer".to_vec()]),
                    rcvbuf,
                    overrun,
                    ..Default::default()
                }))),
                2,
                b"socket:[netlink]",
            );
            k.procs[&pid]
                .fds
                .borrow_mut()
                .insert_at(fd, nl, false)
                .unwrap();
        }
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        for (fd, rcvbuf, overrun) in [(20, None, false), (21, Some(4608), true)] {
            let f = r.procs[&pid].fds.borrow().get(fd).unwrap();
            let FileKind::Netlink(n) = &f.borrow().kind else {
                panic!("not a netlink socket")
            };
            let n = n.borrow();
            assert_eq!(
                (n.protocol, n.rcvbuf, n.overrun, n.queue.len()),
                (NETLINK_ROUTE, rcvbuf, overrun, 1)
            );
        }
    }

    /// nfnetlink_log's groups are kept with the socket that holds each and its settings; a group
    /// held by no netfilter socket, or with settings no message could give, is refused.
    #[cfg(feature = "netfilter")]
    #[test]
    fn log_groups_round_trip_with_their_sockets() {
        use crate::nflog::{Instance, NETLINK_NETFILTER};
        use crate::objects::netlink::Netlink;
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let id = k.new_object_id();
        let nl = open_file(
            FileKind::Netlink(Rc::new(RefCell::new(Netlink {
                id,
                port: 79,
                protocol: NETLINK_NETFILTER,
                ..Default::default()
            }))),
            2,
            b"socket:[netlink]",
        );
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(20, nl, false)
            .unwrap();
        let plain = saved(&mut k);
        k.nflog.groups.insert(
            0,
            Instance {
                owner: id,
                mode: Some((2, 0xffff)),
                timeout: Some(100),
                flags: Some(1),
                ..Instance::default()
            },
        );
        k.nflog.groups.insert(
            7,
            Instance {
                owner: id,
                ..Instance::default()
            },
        );
        let bytes = saved(&mut k);
        assert_ne!(bytes, plain);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(r.nflog, k.nflog);
        // A machine with no group writes no section.
        let mut r = restored(&plain).expect("restore");
        assert!(r.nflog.groups.is_empty());
        assert_eq!(saved(&mut r), plain);
        // Held by a socket the snapshot does not have; settings out of bounds.
        k.nflog.groups.get_mut(&7).unwrap().owner = id + 1000;
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("no netfilter socket"), "{e}");
        k.nflog.groups.get_mut(&7).unwrap().owner = id;
        k.nflog.groups.get_mut(&0).unwrap().mode = Some((3, 0));
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(
            e.to_string().contains("settings out of their bounds"),
            "{e}"
        );
    }

    /// Local sockets keep whether they ask for credentials and the credentials their queued
    /// messages and stream bytes carry, a message that carries none among them.
    #[test]
    fn local_sockets_keep_their_credentials() {
        use crate::objects::unix::{SockType, Ucred, UnixMsg, UnixSocket};
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let c = Ucred {
            pid,
            uid: 1000,
            gid: 3000,
        };
        let mut d = UnixSocket::new(k.new_object_id(), 1, SockType::Dgram);
        d.passcred = true;
        d.peer_cred = Some(c);
        for creds in [Some(c), None] {
            d.msgs.push_back(UnixMsg {
                data: b"m".to_vec(),
                from: None,
                fds: Vec::new(),
                creds,
            });
        }
        let mut s = UnixSocket::new(k.new_object_id(), 1, SockType::Stream);
        s.rx_read = 5;
        s.rx.extend(b"abcdef");
        s.rx_creds.push_back((5, 7, c));
        s.rx_creds.push_back((9, 11, Ucred::NONE));
        for (fd, sock) in [(20, d), (21, s)] {
            let f = open_file(
                FileKind::Unix(Rc::new(RefCell::new(sock))),
                2,
                b"socket:[unix]",
            );
            k.procs[&pid]
                .fds
                .borrow_mut()
                .insert_at(fd, f, false)
                .unwrap();
        }
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let fds = r.procs[&pid].fds.borrow();
        let unix = |fd| match &fds.get(fd).unwrap().borrow().kind {
            FileKind::Unix(u) => u.clone(),
            _ => panic!("not a local socket"),
        };
        let (d, s) = (unix(20), unix(21));
        let d = d.borrow();
        assert!(d.passcred);
        assert_eq!(d.peer_cred, Some(c));
        let creds: Vec<_> = d.msgs.iter().map(|m| m.creds).collect();
        assert_eq!(creds, [Some(c), None]);
        let s = s.borrow();
        assert!(!s.passcred);
        assert_eq!(
            s.rx_creds,
            VecDeque::from([(5, 7, c), (9, 11, Ucred::NONE)])
        );
    }

    /// A datagram socket's default destination (`connect` on a datagram socket) survives a
    /// restore, linked to the restored destination; one whose destination has gone still
    /// knows it had one, so its next send is refused `ECONNREFUSED` as before, not `ENOTCONN`.
    #[test]
    fn a_datagram_socket_keeps_its_destination() {
        use crate::objects::unix::{SockName, SockType, UnixSocket};
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let to = Rc::new(RefCell::new(UnixSocket::new(
            k.new_object_id(),
            1,
            SockType::Dgram,
        )));
        let mut d = UnixSocket::new(k.new_object_id(), 1, SockType::Dgram);
        d.peer = Rc::downgrade(&to);
        let gone = Rc::new(RefCell::new(UnixSocket::new(
            k.new_object_id(),
            1,
            SockType::Dgram,
        )));
        let mut e = UnixSocket::new(k.new_object_id(), 1, SockType::Dgram);
        e.peer = Rc::downgrade(&gone);
        drop(gone);
        // A UDP one, connected to a port nothing is bound to and not yet told so.
        let mut u = UnixSocket::new(k.new_object_id(), 2, SockType::Dgram);
        let nobody = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
        u.peer_name = Some(SockName::Inet(nobody));
        u.reset_pending = true;
        for (fd, sock) in [
            (20, Rc::new(RefCell::new(d))),
            (21, Rc::new(RefCell::new(e))),
            (22, to),
            (23, Rc::new(RefCell::new(u))),
        ] {
            let f = open_file(FileKind::Unix(sock), 2, b"socket:[unix]");
            k.procs[&pid]
                .fds
                .borrow_mut()
                .insert_at(fd, f, false)
                .unwrap();
        }
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let fds = r.procs[&pid].fds.borrow();
        let unix = |fd| match &fds.get(fd).unwrap().borrow().kind {
            FileKind::Unix(u) => u.clone(),
            _ => panic!("not a local socket"),
        };
        let (d, e, to) = (unix(20), unix(21), unix(22));
        let dest = d.borrow().peer.upgrade().expect("a destination");
        assert!(Rc::ptr_eq(&dest, &to), "the restored destination");
        let e = e.borrow();
        assert!(
            e.peer.upgrade().is_none() && e.peer_gone,
            "a destination that had gone"
        );
        let u = unix(23);
        assert_eq!(u.borrow().udp_peer(), Some(nobody));
        assert!(u.borrow().reset_pending, "told by its next call");
    }

    /// Display and input devices round-trip: a HID device with an open
    /// description and a queued report (still linked to the device: a report after the restore
    /// reaches it), and a framebuffer mapped shared (one object for the device and the
    /// mapping), its vblank clock and a frame not taken yet.
    #[test]
    fn display_and_input_devices_round_trip() {
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let fb = k
            .attach_fb(
                crate::devices::FbMode {
                    width: 4,
                    height: 2,
                    refresh_num: 60,
                    refresh_den: 1,
                },
                0,
            )
            .unwrap();
        let hid = k.attach_hid(crate::devices::HidInfo::boot_keyboard("kbd", "usb-1"));
        let ino = k.vfs.ino_at(b"/dev/hidraw0", true).unwrap();
        let open = open_file(k.hidraw_open(hid, ino).unwrap(), 2, b"/dev/hidraw0");
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(22, open, false)
            .unwrap();
        k.hid_input(hid, &[0, 0, 4, 0, 0, 0, 0, 0]);
        let (mem, size) = k.fb_object(fb).unwrap();
        k.procs[&pid]
            .mm
            .borrow_mut()
            .map_shared(
                0xd0000,
                0xd0000 + size,
                Perms::RW,
                &mem,
                0,
                b"/dev/fb0".to_vec(),
                true,
            )
            .unwrap();
        k.procs[&pid]
            .mm
            .borrow_mut()
            .mem
            .write(0xd0000, &[9; 32])
            .unwrap();
        k.expire_vblanks(20_000_000);
        assert_eq!(k.fb_frames.len(), 1);
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(r.hid_devices(), k.hid_devices());
        assert_eq!(r.next_vblank(), k.next_vblank());
        assert_eq!(r.take_frames(), k.take_frames());
        // The restored screen, whole, for an embedder whose display starts empty.
        let screens = r.fb_screens(7);
        assert_eq!(screens.len(), 1);
        assert_eq!((screens[0].y, screens[0].height, screens[0].at), (0, 2, 7));
        assert_eq!(&screens[0].pixels[..32], &[9; 32]);
        assert_eq!(screens, k.fb_screens(7));
        let mapped = match &r.procs[&pid].mm.borrow().vmas().last().unwrap().kind {
            VmaKind::Shared { obj, .. } => obj.clone(),
            _ => panic!("not the framebuffer mapping"),
        };
        assert!(Rc::ptr_eq(&mapped, &r.fb_object(fb).unwrap().0));
        r.hid_input(hid, &[0, 0, 5, 0, 0, 0, 0, 0]);
        let f = r.procs[&pid].fds.borrow().get(22).unwrap();
        let FileKind::HidRaw(h) = &f.borrow().kind else {
            panic!("not hidraw")
        };
        let mut buf = [0u8; 8];
        assert_eq!(r.hidraw_read(&h.clone(), &mut buf, true), Ok(8));
        assert_eq!(buf[2], 4);
        assert_eq!(r.hidraw_read(&h.clone(), &mut buf, true), Ok(8));
        assert_eq!(buf[2], 5);
    }

    /// A file mapped shared (its page cache, as Chromium's `/dev/shm` files and
    /// memfds are) round-trips: the restored file and the restored mapping are one object, and
    /// a store through the mapping is what the file reads.
    #[test]
    fn a_shared_file_mapping_round_trips_with_its_file() {
        let mut k = machine();
        let ino = k.vfs.ino_at(b"/lib/libx.so", true).unwrap();
        let obj = k.file_object(ino).unwrap();
        obj.pages.write(100, b"dirty").unwrap();
        let pid = *k.procs.keys().next().unwrap();
        k.procs[&pid]
            .mm
            .borrow_mut()
            .map_shared(
                0xb0000,
                0xb2000,
                Perms::RW,
                &obj,
                0,
                b"/lib/libx.so".to_vec(),
                true,
            )
            .unwrap();
        // Only the page that differs from the image is saved (the file's second page is the
        // image's: a restore reads it from there again).
        let snap = k.checkpoint().unwrap();
        let object_pages: Vec<u64> = snap
            .pages()
            .map(|(key, _)| key)
            .filter(|key| key >> SPACE_SHIFT >= OBJECT_SPACES)
            .collect();
        assert_eq!(object_pages.len(), 1, "{object_pages:x?}");
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let mut page2 = [0u8; 4];
        r.vfs.read(ino, 4096, &mut page2).unwrap();
        assert_eq!(page2, [7; 4], "the image's bytes, read again");
        let file = r.vfs.file_pages(ino).expect("still the file's page cache");
        let mapped = {
            let mm = r.procs[&pid].mm.borrow();
            let v = mm
                .vmas()
                .find(|v| matches!(v.kind, VmaKind::Shared { .. }))
                .unwrap();
            match &v.kind {
                VmaKind::Shared { obj, .. } => obj.clone(),
                _ => unreachable!(),
            }
        };
        assert!(
            Rc::ptr_eq(&file, &mapped),
            "one object for the file and its mapping"
        );
        r.procs[&pid]
            .mm
            .borrow_mut()
            .mem
            .write(0xb0000, b"Z")
            .unwrap();
        let mut buf = [0u8; 5];
        let n = r.vfs.read(ino, 100, &mut buf).unwrap();
        assert_eq!((n, &buf), (5, b"dirty"));
        r.vfs.read(ino, 0, &mut buf[..1]).unwrap();
        assert_eq!(buf[0], b'Z');
    }

    /// The page cache of a file unlinked while mapped (Chromium's `/dev/shm`
    /// files) is saved with its pages as far as its mappings reach.
    #[test]
    fn a_mapping_of_an_unlinked_file_keeps_its_pages() {
        let mut k = machine();
        let obj = k.new_mem_object(None, None).unwrap();
        obj.pages.write(4096 + 1, b"orphan").unwrap();
        let pid = *k.procs.keys().next().unwrap();
        k.procs[&pid]
            .mm
            .borrow_mut()
            .map_shared(
                0xc0000,
                0xc2000,
                Perms::RW,
                &obj,
                0,
                b"/dev/shm/x (deleted)".to_vec(),
                true,
            )
            .unwrap();
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let mut buf = [0u8; 6];
        r.procs[&pid]
            .mm
            .borrow()
            .mem
            .read(0xc1001, &mut buf)
            .unwrap();
        assert_eq!(&buf, b"orphan");
    }

    /// A named FIFO's description comes back as the FIFO's, its pipe the FIFO's again, its
    /// ends counted from its descriptions (an opener that waited is not kept: it counts again
    /// when its open runs again). A FIFO description of a node that is no FIFO is refused.
    #[test]
    fn a_fifo_description_round_trips_with_its_fifo() {
        use crate::pipe::{End, Fifo};
        use crate::vfs::{Loc, ROOT_LOC};
        use wasmshim_linux_abi::consts::mode;
        let mut k = machine();
        let now = wasmshim_linux_abi::structs::Timespec::default();
        let ino = k
            .vfs
            .mknod(ROOT_LOC.ino, b"fifo", mode::S_IFIFO, 0o600, (0, 0), now)
            .unwrap();
        let at = Loc { ino, ..ROOT_LOC };
        k.vfs.retain(ino);
        let pipe = Rc::new(RefCell::new(Pipe {
            id: k.new_object_id(),
            generation: 3,
            buf: VecDeque::from(b"kept".to_vec()),
            // Both ends of the description, and a reader whose open waits.
            readers: 2,
            writers: 1,
            capacity: 65536,
        }));
        k.fifos.insert(
            ino,
            Fifo {
                pipe: pipe.clone(),
                waiting: BTreeMap::from([(9, (End::Read, false))]),
            },
        );
        let f = open_file(
            FileKind::Pipe {
                pipe,
                end: End::Both,
                fifo: Some(at),
            },
            2,
            b"/fifo",
        );
        let pid = *k.procs.keys().next().unwrap();
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(20, f, false)
            .unwrap();
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        // The waiting reader is dropped once; then a save is restored as it was.
        let again = saved(&mut r);
        assert_ne!(again, bytes);
        assert_eq!(saved(&mut restored(&again).unwrap()), again);
        let f = r.procs[&pid].fds.borrow().get(20).unwrap();
        let FileKind::Pipe { pipe, end, fifo } = f.borrow().kind.clone() else {
            panic!("fd 20 is the FIFO's");
        };
        assert_eq!((end, fifo), (End::Both, Some(at)));
        let table = &r.fifos[&ino];
        assert!(
            Rc::ptr_eq(&table.pipe, &pipe),
            "the FIFO's pipe is the description's"
        );
        assert!(table.waiting.is_empty());
        let p = pipe.borrow();
        assert_eq!((p.readers, p.writers), (1, 1));
        assert_eq!(p.buf, VecDeque::from(b"kept".to_vec()));
        drop(p);

        // The same description over a regular file is refused.
        let lib = r.vfs.ino_at(b"/lib/libx.so", true).unwrap();
        if let FileKind::Pipe { fifo, .. } = &mut f.borrow_mut().kind {
            *fifo = Some(Loc {
                ino: lib,
                ..ROOT_LOC
            });
        }
        let bad = saved(&mut r);
        assert!(restored(&bad).is_err(), "a FIFO description of a file");
    }

    /// A shared anonymous object mapped by two processes is saved once, with its
    /// pages, and both restored processes map the same restored object.
    #[test]
    fn a_shared_anonymous_mapping_round_trips_shared() {
        let mut k = machine();
        let obj = k.new_mem_object(None, Some(3 * 4096)).unwrap();
        obj.pages.write(4096 + 8, b"nginx shm").unwrap();
        let pids: Vec<Pid> = k.procs.keys().copied().collect();
        for (i, pid) in pids.iter().enumerate() {
            let at = 0x90000 + i as u64 * 0x10000;
            k.procs[pid]
                .mm
                .borrow_mut()
                .map_shared(
                    at,
                    at + 3 * 4096,
                    Perms::RW,
                    &obj,
                    0,
                    b"/dev/zero (deleted)".to_vec(),
                    true,
                )
                .unwrap();
        }
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let objs: Vec<crate::shm::MemRef> = pids
            .iter()
            .map(|pid| {
                let mm = r.procs[pid].mm.borrow();
                let v = mm
                    .vmas()
                    .find(|v| matches!(v.kind, VmaKind::Shared { .. }))
                    .unwrap();
                match &v.kind {
                    VmaKind::Shared { obj, .. } => obj.clone(),
                    _ => unreachable!(),
                }
            })
            .collect();
        assert!(
            Rc::ptr_eq(&objs[0], &objs[1]),
            "one object for both processes"
        );
        assert_eq!(objs[0].id, obj.id);
        let mut buf = [0u8; 9];
        objs[0].pages.read(4096 + 8, &mut buf).unwrap();
        assert_eq!(&buf, b"nginx shm");
        // A store through one process is seen through the other.
        r.procs[&pids[0]]
            .mm
            .borrow_mut()
            .mem
            .write(0x90000, b"x")
            .unwrap();
        let mut one = [0u8; 1];
        r.procs[&pids[1]]
            .mm
            .borrow()
            .mem
            .read(0xa0000, &mut one)
            .unwrap();
        assert_eq!(&one, b"x");
    }

    #[test]
    fn a_userfaultfd_range_keeps_its_missing_pages() {
        let mut k = machine();
        let id = k.new_object_id();
        let u = Rc::new(RefCell::new(crate::objects::userfaultfd::Userfaultfd {
            id,
            mm: k.procs[&1].mm.borrow().id,
            features: Some(wasmshim_linux_abi::consts::userfaultfd::UFFD_FEATURE_SIGBUS),
        }));
        let file = open_file(FileKind::Userfaultfd(u), 2, b"anon_inode:[userfaultfd]");
        k.procs[&1]
            .fds
            .borrow_mut()
            .insert_at(9, file, true)
            .unwrap();
        {
            let mut mm = k.procs[&1].mm.borrow_mut();
            mm.map(0x200000, 0x204000, Perms::RW, VmaKind::Anon)
                .unwrap();
            mm.mem.write(0x200000, b"there").unwrap();
            let kind = VmaKind::UserFault {
                ctx: id,
                name: None,
            };
            mm.record(0x200000, 0x204000, Perms::RW, kind);
            // Pages 1 and 2 missing; page 3 filled with zeros.
            mm.mem.unmap(0x201000, 0x2000).unwrap();
        }
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let mm = r.procs[&1].mm.borrow();
        assert_eq!(
            mm.vma_at(0x201000).map(|v| v.kind.clone()),
            Some(VmaKind::UserFault {
                ctx: id,
                name: None
            })
        );
        assert!(!mm.missing(0x200000) && !mm.missing(0x203000));
        assert!(mm.missing(0x201000) && mm.missing(0x202fff));
        let mut buf = [0u8; 5];
        mm.mem.read(0x200000, &mut buf).unwrap();
        assert_eq!(&buf, b"there");
        let fds = r.procs[&1].fds.borrow();
        let f = fds.get(9).unwrap();
        match &f.borrow().kind {
            FileKind::Userfaultfd(u) => {
                let u = u.borrow();
                assert_eq!((u.id, u.features), (id, Some(1 << 7)));
            }
            _ => panic!("not a userfaultfd"),
        };
    }

    /// A body without the driver (a machine that never mounted binderfs, as a build without
    /// the feature writes it) loads into a build with it, the driver empty; once an instance is
    /// mounted the body holds the driver.
    #[cfg(feature = "binder")]
    #[test]
    fn a_body_without_the_driver_loads_with_an_empty_one() {
        use wasmshim_linux_abi::structs::Timespec;
        let mut k = machine();
        let plain = saved(&mut k);
        let mut r = restored(&plain).unwrap();
        assert!(r.binder.instances.is_empty());
        assert!(r.binder.driver.is_some());
        let dir = r
            .vfs
            .mkdir(crate::vfs::ROOT, b"binderfs", 0o755, Timespec::default())
            .unwrap();
        r.binderfs_fill(dir, 4, false, Timespec::default()).unwrap();
        let bytes = saved(&mut r);
        let body = Snapshot::decode(&bytes).unwrap().body;
        assert_eq!(held_and_rest(&body).0, BODY_BINDER);
        assert_eq!(restored(&bytes).unwrap().binder.instances.len(), 1);
    }

    /// A body holds SELinux once it is used (selinuxfs mounted, a policy loaded, a context
    /// given), and a restore has the same policy, `enforce`, contexts and status page.
    #[cfg(feature = "selinux")]
    #[test]
    fn a_body_holds_selinux_once_it_is_used() {
        use wasmshim_linux_selinux::testing::{base, write};
        let mut k = machine();
        let plain = saved(&mut k);
        let body = Snapshot::decode(&plain).unwrap().body;
        assert_eq!(held_and_rest(&body).0 & BODY_SELINUX, 0);
        let mut r = restored(&plain).unwrap();
        assert!(!r.selinux.mounted);
        r.selinux.mounted = true;
        r.selinux.server.load_policy(&write(&base())).unwrap();
        r.selinux.server.set_enforcing(true);
        let sid = r.selinux.server.context_to_sid(b"u:r:init:s0").unwrap();
        let pid = *r.procs.keys().next().unwrap();
        let t = crate::selinux::TaskSids {
            sid,
            ..Default::default()
        };
        r.selinux.tasks.insert(pid, t);
        r.sel_status_object().unwrap();
        let bytes = saved(&mut r);
        let body = Snapshot::decode(&bytes).unwrap().body;
        assert_eq!(held_and_rest(&body).0 & BODY_SELINUX, BODY_SELINUX);
        let mut back = restored(&bytes).unwrap();
        assert!(back.selinux.mounted && back.selinux.server.enforcing());
        assert_eq!(back.sel_task(pid), t);
        assert_eq!(back.selinux.server.sid_to_context(sid), b"u:r:init:s0");
        let mut page = [0u8; 20];
        back.selinux
            .status
            .as_ref()
            .unwrap()
            .pages
            .read(0, &mut page)
            .unwrap();
        assert_eq!(&page[4..12], &[4, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(saved(&mut back), bytes);
    }

    /// A binder call queued and not yet read is kept by a checkpoint: the restored machine
    /// reads it as the original does, and saves the same bytes.
    #[cfg(feature = "binder")]
    #[test]
    fn a_binder_call_in_flight_goes_on_after_a_restore() {
        use crate::vfs::{Device, Node};
        use wasmshim_linux_abi::structs::Timespec;
        use wasmshim_linux_binder::uapi::{TransactionData, WriteRead, bc, br, ioctl};

        const AREA: u64 = 0x20_0000;
        const LEN: u64 = 64 << 10;
        const SCRATCH: u64 = 0x10000;

        fn put(k: &Kernel, pid: Pid, at: u64, data: &[u8]) {
            k.procs[&pid].mm.borrow_mut().mem.write(at, data).unwrap();
        }
        fn get(k: &Kernel, pid: Pid, at: u64, len: u64) -> Vec<u8> {
            let mut v = vec![0; len as usize];
            k.procs[&pid].mm.borrow().mem.read(at, &mut v).unwrap();
            v
        }
        /// `BINDER_WRITE_READ` by thread `pid` of process `pid`: what it read.
        fn wr(k: &mut Kernel, pid: Pid, fd: i32, write: &[u8], read: u64) -> Vec<u8> {
            let (wbuf, rbuf, bwr) = (SCRATCH + 0x100, SCRATCH + 0x800, SCRATCH);
            put(k, pid, wbuf, write);
            let b = WriteRead {
                write_size: write.len() as u64,
                write_buffer: wbuf,
                read_size: read,
                read_buffer: rbuf,
                ..WriteRead::default()
            };
            put(k, pid, bwr, &b.bytes());
            let file = k.procs[&pid].fds.borrow().get(fd).unwrap();
            let FileKind::Binder { id, .. } = file.borrow().kind else {
                panic!("not a binder device")
            };
            let req = u64::from(ioctl::BINDER_WRITE_READ);
            assert_eq!(k.binder_ioctl(pid, &file, id, req, bwr), Ok(0));
            let back = WriteRead::parse(get(k, pid, bwr, 48).as_slice().try_into().unwrap());
            get(k, pid, rbuf, back.read_consumed)
        }

        let mut k = machine();
        let (server, client): (Pid, Pid) = (1, 2);
        // Two processes with tables of their own, each with memory to talk from.
        k.procs.get_mut(&client).unwrap().fds = Rc::new(RefCell::new(FdTable::new()));
        k.procs[&client]
            .mm
            .borrow_mut()
            .map(0x10000, 0x14000, Perms::RW, VmaKind::Anon)
            .unwrap();
        let dir = k
            .vfs
            .mkdir(crate::vfs::ROOT, b"binderfs", 0o755, Timespec::default())
            .unwrap();
        k.binderfs_fill(dir, 1 << 20, false, Timespec::default())
            .unwrap();
        let ino = k.vfs.ino_at(b"/binderfs/binder", true).unwrap();
        let Node::Device(Device::Binder(minor)) = k.vfs.inode(ino).node else {
            panic!("not a binder device");
        };
        for pid in [server, client] {
            let kind = k.binder_open(pid, minor, ino).unwrap();
            let FileKind::Binder { id, .. } = kind else {
                unreachable!()
            };
            k.vfs.retain(ino);
            let file = open_file(kind, 2, b"/binderfs/binder");
            k.procs[&pid]
                .fds
                .borrow_mut()
                .insert_at(20, file, true)
                .unwrap();
            let obj = k.new_mem_object(None, Some(LEN)).unwrap();
            k.procs[&pid]
                .mm
                .borrow_mut()
                .map_shared(
                    AREA,
                    AREA + LEN,
                    Perms::R,
                    &obj,
                    0,
                    b"/binderfs/binder".to_vec(),
                    false,
                )
                .unwrap();
            k.binder_mapped(id, AREA, LEN, obj);
        }
        // The server is the context manager, looping; the client calls it.
        put(&k, server, SCRATCH + 0x400, &0i32.to_le_bytes());
        let file = k.procs[&server].fds.borrow().get(20).unwrap();
        let FileKind::Binder { id, .. } = file.borrow().kind else {
            unreachable!()
        };
        let req = u64::from(ioctl::BINDER_SET_CONTEXT_MGR);
        assert_eq!(
            k.binder_ioctl(server, &file, id, req, SCRATCH + 0x400),
            Ok(0)
        );
        wr(&mut k, server, 20, &bc::ENTER_LOOPER.to_le_bytes(), 0);
        put(&k, client, SCRATCH + 0x1000, b"in flight");
        let t = TransactionData {
            code: 3,
            data_size: 9,
            buffer: SCRATCH + 0x1000,
            offsets: SCRATCH + 0x1000,
            ..TransactionData::default()
        };
        let mut call = bc::TRANSACTION.to_le_bytes().to_vec();
        call.extend(t.bytes());
        wr(&mut k, client, 20, &call, 0);

        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let mut outcomes = Vec::new();
        for m in [&mut k, &mut r] {
            let got = wr(m, server, 20, &[], 256);
            assert_eq!(&got[..4], br::NOOP.to_le_bytes());
            assert_eq!(&got[4..8], br::TRANSACTION.to_le_bytes());
            let t = TransactionData::parse(got[8..72].try_into().unwrap());
            assert_eq!((t.code, t.sender_pid), (3, client as i32));
            assert_eq!(get(m, server, t.buffer, t.data_size), b"in flight");
            outcomes.push((got, saved(m)));
        }
        assert_eq!(
            outcomes[0], outcomes[1],
            "the same read and the same machine after"
        );
    }

    /// A display with a commit to show, its out-fence and flip event, a dma-buf descriptor of
    /// its buffer and a uevent socket: a checkpoint keeps them all, and the restored machine
    /// shows the same frame at the vblank, reads the same event and saves the same bytes.
    #[cfg(feature = "drm")]
    #[test]
    fn a_display_with_a_commit_in_flight_goes_on_after_a_restore() {
        use crate::objects::netlink::{NETLINK_KOBJECT_UEVENT, Netlink};
        use wasmshim_linux_drm::uapi::{atomic as fl, drm_iowr, format, nr, size};

        // Process 1's memory (`machine` maps it), and where its buffer is mapped.
        const S: u64 = 0x10000;
        const PIXELS: u64 = 0x30_0000;
        const VBLANK_1: u64 = 16_666_667;
        let (w, h) = (16u32, 8u32);
        fn le32(v: &[u32]) -> Vec<u8> {
            v.iter().flat_map(|x| x.to_le_bytes()).collect()
        }
        fn le64(v: &[u64]) -> Vec<u8> {
            v.iter().flat_map(|x| x.to_le_bytes()).collect()
        }
        fn call(k: &mut Kernel, id: u64, n: u32, sz: usize, arg: &[u8]) -> Vec<u8> {
            let mut a = arg.to_vec();
            a.resize(sz, 0);
            let mm = k.procs[&1].mm.clone();
            mm.borrow_mut().mem.write(S, &a).unwrap();
            let req = u64::from(drm_iowr(n, sz));
            assert_eq!(k.drm_ioctl(1, id, req, S), Ok(0), "request {n:#x}");
            let mut back = vec![0; sz];
            mm.borrow().mem.read(S, &mut back).unwrap();
            back
        }
        let r32 = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());

        let mut k = machine();
        let mode = crate::devices::FbMode {
            width: w,
            height: h,
            refresh_num: 60,
            refresh_den: 1,
        };
        k.attach_drm(mode, 0).unwrap();
        let FileKind::Drm { id, ino } = k.drm_open(false, 0).unwrap() else {
            unreachable!()
        };
        let card = open_file(FileKind::Drm { id, ino }, 2, b"/dev/dri/card0");
        k.procs[&1]
            .fds
            .borrow_mut()
            .insert_at(20, card, true)
            .unwrap();
        call(
            &mut k,
            id,
            nr::SET_CLIENT_CAP,
            size::SET_CLIENT_CAP,
            &le64(&[3, 1]),
        );
        let b = call(
            &mut k,
            id,
            nr::MODE_CREATE_DUMB,
            size::CREATE_DUMB,
            &le32(&[h, w, 32]),
        );
        let (handle, pitch) = (r32(&b, 16), r32(&b, 20));
        // Pixels written through a mapping of the buffer's object.
        let obj = k
            .drm
            .as_ref()
            .unwrap()
            .bufs
            .values()
            .next()
            .unwrap()
            .clone();
        {
            let mut mm = k.procs[&1].mm.borrow_mut();
            mm.map_shared(
                PIXELS,
                PIXELS + 4096,
                Perms::RW,
                &obj,
                0,
                b"/dev/dri/card0".to_vec(),
                true,
            )
            .unwrap();
            mm.mem
                .write(PIXELS + u64::from(pitch) * 3, &[0x40; 8])
                .unwrap();
        }
        let mut a = le32(&[0, w, h, format::XRGB8888, 0, handle, 0, 0, 0, pitch]);
        a.resize(size::FB_CMD2, 0);
        let fb = r32(&call(&mut k, id, nr::MODE_ADDFB2, size::FB_CMD2, &a), 0);
        let mut modeinfo = [0u8; size::MODEINFO];
        modeinfo[4..6].copy_from_slice(&(w as u16).to_le_bytes());
        modeinfo[14..16].copy_from_slice(&(h as u16).to_le_bytes());
        k.procs[&1]
            .mm
            .borrow_mut()
            .mem
            .write(S + 0x800, &modeinfo)
            .unwrap();
        let mut a = le64(&[S + 0x800]);
        a.extend(le32(&[size::MODEINFO as u32]));
        let blob = r32(
            &call(&mut k, id, nr::MODE_CREATEPROPBLOB, size::CREATE_BLOB, &a),
            12,
        );
        // The modeset: the CRTC (32) on with the mode, the connector (34) on it, the plane (31)
        // showing the framebuffer, an out-fence written at S + 0xf00; with its flip event.
        let (plane, crtc, conn) = (31u32, 32u32, 34u32);
        let sets: [(u32, u32, u64); 14] = [
            (crtc, 13, 1),
            (crtc, 14, u64::from(blob)),
            (crtc, 15, S + 0xf00),
            (conn, 3, u64::from(crtc)),
            (plane, 2, u64::from(fb)),
            (plane, 3, u64::from(crtc)),
            (plane, 4, 0),
            (plane, 5, 0),
            (plane, 6, u64::from(w)),
            (plane, 7, u64::from(h)),
            (plane, 8, 0),
            (plane, 9, 0),
            (plane, 10, u64::from(w) << 16),
            (plane, 11, u64::from(h) << 16),
        ];
        let objs = le32(&[crtc, conn, plane]);
        let counts = le32(&[3, 1, 10]);
        let props: Vec<u32> = sets.iter().map(|s| s.1).collect();
        let vals: Vec<u64> = sets.iter().map(|s| s.2).collect();
        {
            let mut mm = k.procs[&1].mm.borrow_mut();
            mm.mem.write(S + 0x400, &objs).unwrap();
            mm.mem.write(S + 0x480, &counts).unwrap();
            mm.mem.write(S + 0x500, &le32(&props)).unwrap();
            mm.mem.write(S + 0x600, &le64(&vals)).unwrap();
        }
        let flags = fl::ALLOW_MODESET | fl::NONBLOCK | fl::PAGE_FLIP_EVENT;
        let mut a = le32(&[flags, 3]);
        a.extend(le64(&[
            S + 0x400,
            S + 0x480,
            S + 0x500,
            S + 0x600,
            0,
            0x5eed,
        ]));
        call(&mut k, id, nr::MODE_ATOMIC, size::ATOMIC, &a);
        // A dma-buf of the buffer, and a uevent socket.
        call(
            &mut k,
            id,
            nr::PRIME_HANDLE_TO_FD,
            size::PRIME_HANDLE,
            &le32(&[handle, 0o2]),
        );
        let sock = Netlink {
            id: 900,
            port: 1,
            groups: 1,
            protocol: NETLINK_KOBJECT_UEVENT,
            queue: Default::default(),
            generation: 0,
            ..Default::default()
        };
        let sock = open_file(
            FileKind::Netlink(Rc::new(RefCell::new(sock))),
            2,
            b"socket:[netlink]",
        );
        k.procs[&1]
            .fds
            .borrow_mut()
            .insert_at(30, sock, true)
            .unwrap();

        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let mut outcomes = Vec::new();
        for m in [&mut k, &mut r] {
            let fence = m.procs[&1].mm.borrow().mem.read_u32(S + 0xf00).unwrap() as i32;
            let f = m.procs[&1].fds.borrow().get(fence).unwrap();
            assert!(matches!(
                f.borrow().kind,
                FileKind::SyncFile { at: VBLANK_1 }
            ));
            m.core.slice_now = VBLANK_1;
            m.expire_drm(VBLANK_1);
            let frames = m.take_frames();
            assert_eq!((frames.len(), frames[0].y, frames[0].height), (1, 3, 1));
            let mut ev = [0u8; 64];
            assert_eq!(m.drm_read(id, &mut ev, true), Ok(32));
            assert_eq!(u64::from_le_bytes(ev[8..16].try_into().unwrap()), 0x5eed);
            outcomes.push((frames, ev, saved(m)));
        }
        assert_eq!(
            outcomes[0], outcomes[1],
            "the same frame, event and machine after"
        );
    }

    /// Input typed at virtual times is kept by a checkpoint: what is to come, in order, and what
    /// is typed and not read; saved again, the same bytes, and the restored machine reads what
    /// the first would.
    #[test]
    fn typed_input_round_trips() {
        let mut k = machine();
        k.type_at(500, b"later\n".to_vec());
        k.type_at(10, b"first ".to_vec());
        k.type_at(10, b"line\n".to_vec());
        k.expire_typed(20);
        let mut b = [0u8; 4];
        assert_eq!(k.typed_read(&mut b, true), Ok(4));
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(r.typed, k.typed);
        assert_eq!(r.next_typed(), Some(500));
        for m in [&mut k, &mut r] {
            let mut b = [0u8; 16];
            assert_eq!(m.typed_read(&mut b, true), Ok(7));
            assert_eq!(&b[..7], b"t line\n");
            assert_eq!(
                m.typed_read(&mut b, true),
                Err(wasmshim_linux_abi::Errno::EAGAIN),
                "more to come"
            );
            m.expire_typed(500);
            assert_eq!(m.typed_read(&mut b, true), Ok(6));
            assert_eq!(
                m.typed_read(&mut b, true),
                Ok(0),
                "end of file after the last"
            );
        }
    }

    /// Lines due at one instant are typed in the order given; a line due while the one before is
    /// still unread follows it; a read takes what fits and leaves the rest.
    #[test]
    fn typed_lines_keep_their_order() {
        let mut k = machine();
        k.type_at(30, b"c\n".to_vec());
        k.type_at(10, b"a\n".to_vec());
        k.type_at(10, b"b\n".to_vec());
        k.expire_typed(10);
        let mut b = [0u8; 3];
        assert_eq!(k.typed_read(&mut b, true), Ok(3));
        assert_eq!(&b, b"a\nb");
        k.expire_typed(30);
        let mut b = [0u8; 8];
        assert_eq!(k.typed_read(&mut b, true), Ok(3));
        assert_eq!(&b[..3], b"\nc\n");
        assert_eq!(k.typed_read(&mut b, true), Ok(0));
        assert_eq!(k.next_typed(), None);
    }

    /// Input devices are kept by a checkpoint: what each says of itself, its readers with what
    /// they have not read, its first open, and the frames scheduled, by time and waiting for an
    /// open. The restored reader reads what the first would; saved again, the same bytes. A
    /// description its device does not know fails the load.
    #[cfg(feature = "evdev")]
    #[test]
    fn input_devices_round_trip_with_their_readers_and_schedule() {
        use wasmshim_linux_evdev::{Capabilities, Event, uapi};
        struct Clock;
        impl crate::host::Host for Clock {
            fn monotonic_ns(&mut self) -> u64 {
                50
            }
            fn realtime_ns(&mut self) -> u64 {
                1_000_050
            }
            fn random(&mut self, buf: &mut [u8]) {
                buf.fill(0);
            }
            fn stdout(&mut self, _: &[u8]) {}
            fn stderr(&mut self, _: &[u8]) {}
            fn stdin(&mut self, _: &mut [u8]) -> usize {
                0
            }
            fn diag(&mut self, _: &str) {}
        }
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let touch = k
            .attach_input(Capabilities::touchscreen("touch", 720, 1280, 10))
            .unwrap();
        let keys = k
            .attach_input(Capabilities::buttons("keys", &[uapi::KEY_POWER]))
            .unwrap();
        let FileKind::Evdev(o) = k.evdev_open(touch, 7, 10).unwrap() else {
            panic!("not a reader");
        };
        let key = |v| {
            vec![
                Event::new(uapi::EV_KEY, uapi::KEY_POWER, v),
                Event::report(),
            ]
        };
        k.input_emit(
            touch,
            &[
                Event::new(uapi::EV_ABS, uapi::ABS_MT_TRACKING_ID, 1),
                Event::new(uapi::EV_ABS, uapi::ABS_MT_POSITION_X, 100),
                Event::new(uapi::EV_KEY, uapi::BTN_TOUCH, 1),
                Event::report(),
            ],
            20,
        );
        k.input_at(500, keys, key(1));
        k.input_after_open(30, keys, key(0));
        let f = open_file(FileKind::Evdev(o), 0, b"/dev/input/event0");
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(20, f, false)
            .unwrap();
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(r.input_devices(), k.input_devices());
        assert_eq!(r.input_schedule, k.input_schedule);
        assert_eq!(r.next_input(), Some(500));
        let mut read = Vec::new();
        for m in [&mut k, &mut r] {
            let f = m.procs[&pid].fds.borrow().get(20).unwrap();
            let FileKind::Evdev(o) = f.borrow().kind.clone() else {
                panic!("not a reader");
            };
            let mut buf = [0u8; 24 * 8];
            let n = m.evdev_read(&o, &mut buf, true, &mut Clock).unwrap();
            read.push(buf[..n].to_vec());
        }
        assert_eq!(read[0], read[1]);
        assert_eq!(read[0].len(), 24 * 4);
        // A reader its device does not have.
        let f = k.procs[&pid].fds.borrow().get(20).unwrap();
        if let FileKind::Evdev(o) = &f.borrow().kind {
            o.borrow_mut().client += 9;
        }
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("input description"), "{e}");
    }

    /// bpf(2)'s objects are kept by a checkpoint: a map with its element, held by a descriptor
    /// and a pin, is there after a restore, read through the descriptor, and saved as the same
    /// bytes. A pin of no object fails the load.
    #[cfg(feature = "bpf")]
    #[test]
    fn bpf_objects_round_trip_with_their_descriptors_and_pins() {
        struct Clock;
        impl crate::host::Host for Clock {
            fn monotonic_ns(&mut self) -> u64 {
                5
            }
            fn realtime_ns(&mut self) -> u64 {
                5
            }
            fn random(&mut self, buf: &mut [u8]) {
                buf.fill(0);
            }
            fn stdout(&mut self, _: &[u8]) {}
            fn stderr(&mut self, _: &[u8]) {}
            fn stdin(&mut self, _: &mut [u8]) -> usize {
                0
            }
            fn diag(&mut self, _: &str) {}
        }
        const ATTR: u64 = 0x10000;
        const KEY: u64 = 0x10100;
        const VALUE: u64 = 0x10200;
        fn put(k: &Kernel, at: u64, data: &[u8]) {
            k.procs[&1].mm.borrow_mut().mem.write(at, data).unwrap();
        }
        fn bpf(k: &mut Kernel, cmd: u64, attr: &[u8]) -> Result<u64, wasmshim_linux_abi::Errno> {
            put(k, ATTR, attr);
            k.sys_bpf(1, cmd, ATTR, attr.len() as u64, &mut Clock)
        }
        fn elem(fd: u64) -> Vec<u8> {
            let mut a = vec![0u8; 32];
            a[0..4].copy_from_slice(&(fd as u32).to_le_bytes());
            a[8..16].copy_from_slice(&KEY.to_le_bytes());
            a[16..24].copy_from_slice(&VALUE.to_le_bytes());
            a
        }

        let mut k = machine();
        let fresh = Snapshot::decode(&saved(&mut k)).unwrap().body;
        assert_eq!(held_and_rest(&fresh).0 & BODY_BPF, 0, "a fresh machine's");
        let mut a = vec![0u8; 72];
        for (at, v) in [(0, 2u32), (4, 4), (8, 8), (12, 4)] {
            a[at..at + 4].copy_from_slice(&v.to_le_bytes());
        }
        let fd = bpf(&mut k, 0, &a).unwrap();
        put(&k, KEY, &1u32.to_le_bytes());
        put(&k, VALUE, &42u64.to_le_bytes());
        assert_eq!(bpf(&mut k, 2, &elem(fd)), Ok(0));
        let FileKind::Bpf { obj } = k.procs[&1]
            .fds
            .borrow()
            .get(fd as i32)
            .unwrap()
            .borrow()
            .kind
        else {
            panic!("not a bpf object")
        };
        let now = wasmshim_linux_abi::structs::Timespec::from_nanos(5);
        k.vfs
            .mkpin(crate::vfs::ROOT, b"pin", 0o600, obj.0, now)
            .unwrap();
        k.bpf.hold(obj);
        let bytes = saved(&mut k);
        let body = Snapshot::decode(&bytes).unwrap().body;
        assert_eq!(held_and_rest(&body).0 & BODY_BPF, BODY_BPF);

        let mut back = restored(&bytes).unwrap();
        assert_eq!(back.bpf.refs_of(obj), Some(2), "the descriptor and the pin");
        put(&back, VALUE, &[0; 8]);
        assert_eq!(bpf(&mut back, 1, &elem(fd)), Ok(0));
        let mut v = [0u8; 8];
        back.procs[&1].mm.borrow().mem.read(VALUE, &mut v).unwrap();
        assert_eq!(u64::from_le_bytes(v), 42);
        put(&back, VALUE, &42u64.to_le_bytes());
        assert_eq!(saved(&mut back), bytes);

        // A pin of an object there is not.
        k.vfs
            .mkpin(crate::vfs::ROOT, b"stray", 0o600, 999, now)
            .unwrap();
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("of no object"), "{e}");

        // An object labelled with a SID the security server does not hold: refused, since the
        // server would give that SID to the next context it interns.
        #[cfg(feature = "selinux")]
        {
            let mut k = machine();
            let sids = crate::selinux::TaskSids {
                sid: 5000,
                ..Default::default()
            };
            k.selinux.tasks.insert(1, sids);
            bpf(&mut k, 0, &a).unwrap();
            let e = restored(&saved(&mut k)).err().unwrap();
            assert!(e.to_string().contains("does not hold"), "{e}");
        }
    }

    /// A ring buffer's memory is kept by a checkpoint, by identity: what its consumer wrote and
    /// what its data holds read back through the same mappings, the data's second copy the same
    /// pages; saved again as the same bytes. Memory of another size than the ring's is refused.
    #[cfg(feature = "bpf")]
    #[test]
    fn a_ring_buffers_memory_round_trips_with_its_mappings() {
        struct Clock;
        impl crate::host::Host for Clock {
            fn monotonic_ns(&mut self) -> u64 {
                5
            }
            fn realtime_ns(&mut self) -> u64 {
                5
            }
            fn random(&mut self, buf: &mut [u8]) {
                buf.fill(0);
            }
            fn stdout(&mut self, _: &[u8]) {}
            fn stderr(&mut self, _: &[u8]) {}
            fn stdin(&mut self, _: &mut [u8]) -> usize {
                0
            }
            fn diag(&mut self, _: &str) {}
        }
        const P: u64 = 4096;
        const S: u64 = 2 * P;
        const ATTR: u64 = 0x10000;
        fn call(k: &mut Kernel, number: u64, args: [u64; 6]) -> u64 {
            let frame = wasmshim_cpu::SyscallFrame {
                number,
                pc: 0,
                args,
            };
            match k.dispatch(1, frame, &mut Clock) {
                wasmshim_kernel::sched::Flow::Ret(v) => v,
                _ => panic!("a call that does not return"),
            }
        }
        fn read(k: &Kernel, at: u64) -> Vec<u8> {
            let mut b = vec![0u8; 8];
            k.procs[&1].mm.borrow_mut().mem.read(at, &mut b).unwrap();
            b
        }

        let mut k = machine();
        let mut a = vec![0u8; 72];
        a[0..4].copy_from_slice(&27u32.to_le_bytes());
        a[12..16].copy_from_slice(&(S as u32).to_le_bytes());
        k.procs[&1].mm.borrow_mut().mem.write(ATTR, &a).unwrap();
        let fd = k.sys_bpf(1, 0, ATTR, 72, &mut Clock).unwrap();
        let c = call(&mut k, 222, [0, P, 3, 1, fd, 0]);
        let p = call(&mut k, 222, [0, P + 2 * S, 1, 1, fd, P]);
        assert!(c < u64::MAX - 4096 && p < u64::MAX - 4096, "{c:#x} {p:#x}");
        k.procs[&1]
            .mm
            .borrow_mut()
            .mem
            .write(c, &u64::MAX.to_le_bytes())
            .unwrap();
        let (&obj, ring) = k.bpf_rings.iter().next().unwrap();
        let mem = &ring.mem;
        // A record that wraps: its end at the data's start, read as one run through the copy.
        mem.pages.write(2 * P + S - 4, b"wrap").unwrap();
        mem.pages.write(2 * P, b"ping").unwrap();
        assert_eq!(read(&k, p + P + S - 4), b"wrapping");
        assert_eq!(
            &read(&k, p + P + 2 * S - 8)[4..],
            b"wrap",
            "the second copy's end"
        );
        let bytes = saved(&mut k);

        let mut back = restored(&bytes).unwrap();
        assert_eq!(back.bpf_ring_positions(obj), (u64::MAX, 0));
        assert_eq!(back.bpf.poll(obj, back.bpf_ring_positions(obj)), 0x41);
        assert_eq!(read(&back, c), u64::MAX.to_le_bytes());
        assert_eq!(read(&back, p + P + S - 4), b"wrapping");
        back.bpf_rings[&obj]
            .mem
            .pages
            .write(2 * P, b"one page")
            .unwrap();
        assert_eq!(read(&back, p + P), b"one page");
        assert_eq!(read(&back, p + P + S), b"one page", "still one memory");
        back.bpf_rings[&obj]
            .mem
            .pages
            .write(2 * P, b"ping\0\0\0\0")
            .unwrap();
        assert_eq!(saved(&mut back), bytes);

        // Unmapped, the memory stays with its map, which the descriptor holds: through a
        // checkpoint, and mapped again. Once the map goes, so does its memory.
        assert_eq!(call(&mut back, 215, [c, P, 0, 0, 0, 0]), 0);
        assert_eq!(call(&mut back, 215, [p, P + 2 * S, 0, 0, 0, 0]), 0);
        let mut again = restored(&saved(&mut back)).unwrap();
        assert!(!again.bpf_rings[&obj].held, "no mapping holds the map");
        assert_eq!(again.bpf_ring_positions(obj), (u64::MAX, 0));
        let c = call(&mut again, 222, [0, P, 3, 1, fd, 0]);
        assert!(c < u64::MAX - 4096, "{c:#x}");
        assert_eq!(read(&again, c), u64::MAX.to_le_bytes());
        assert!(again.bpf_rings[&obj].held);
        assert_eq!(call(&mut again, 57, [fd, 0, 0, 0, 0, 0]), 0);
        assert!(!again.bpf.is_empty(), "held by the mapping");
        assert_eq!(call(&mut again, 215, [c, P, 0, 0, 0, 0]), 0);
        again.bpf_rings_sweep();
        assert!(
            again.bpf.is_empty() && again.bpf_rings.is_empty(),
            "nothing left"
        );

        // Memory of another size under the ring's name.
        let other = k.new_mem_object(None, Some(P)).unwrap();
        let mapped = other.clone();
        k.bpf_rings.get_mut(&obj).unwrap().mem = other;
        let e = restored(&saved(&mut k)).err().unwrap();
        assert!(e.to_string().contains("not of its size"), "{e}");
        drop(mapped);
    }

    /// An ashmem region: its state, its node and its memory, one object with the mapping of it,
    /// and the kernel's list of regions a purge reaches.
    #[cfg(feature = "ashmem")]
    #[test]
    fn an_ashmem_region_round_trips_with_its_mapping() {
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let ino = k.vfs.ino_at(b"/dev/ashmem", true).unwrap();
        let kind = k.ashmem_open(ino);
        let FileKind::Ashmem(a) = &kind else {
            unreachable!()
        };
        let a = a.clone();
        let open = open_file(kind, 2, b"/dev/ashmem");
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(21, open, false)
            .unwrap();
        let mem = {
            // Sized 3 pages and mapped, its middle page unpinned (as a process would through
            // its ioctls, which the region's own tests cover).
            let mut r = wasmshim_linux_ashmem::Region::from_bytes(&{
                let mut b = vec![1u8, 1, b'x'];
                b.extend_from_slice(&(3u64 * 4096).to_le_bytes());
                b.extend_from_slice(&[7, 1]);
                b.extend_from_slice(&1u32.to_le_bytes());
                b.extend_from_slice(&1u64.to_le_bytes());
                b.extend_from_slice(&2u64.to_le_bytes());
                b.push(0);
                b
            })
            .unwrap();
            assert_eq!(r.map(4096, 3), Ok(false));
            let mem = k.new_mem_object(None, Some(3 * 4096)).unwrap();
            mem.pages.write(4096, b"unpinned").unwrap();
            let mut o = a.borrow_mut();
            (o.region, o.mem) = (r, Some(mem.clone()));
            mem
        };
        k.procs[&pid]
            .mm
            .borrow_mut()
            .map_shared(
                0x90000,
                0x90000 + 3 * 4096,
                Perms::RW,
                &mem,
                0,
                b"/dev/ashmem/x (deleted)".to_vec(),
                true,
            )
            .unwrap();
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let file = r.procs[&pid].fds.borrow().get(21).unwrap();
        let FileKind::Ashmem(b) = file.borrow().kind.clone() else {
            panic!("not a region")
        };
        assert_eq!(b.borrow().region, a.borrow().region);
        assert_eq!(b.borrow().ino, ino);
        let obj = b.borrow().mem.clone().unwrap();
        let mm = r.procs[&pid].mm.borrow();
        let v = mm.vmas().find(|v| v.start == 0x90000).unwrap();
        let VmaKind::Shared { obj: mapped, .. } = &v.kind else {
            panic!("not shared")
        };
        assert!(
            Rc::ptr_eq(mapped, &obj),
            "the mapping is of the region's memory"
        );
        drop(mm);
        // The restored kernel's purge reaches it: the unpinned page is zeroed.
        assert_eq!(r.ashmem_purge_all(), Ok(1));
        let mut buf = [1u8; 8];
        obj.pages.read(4096, &mut buf).unwrap();
        assert_eq!(buf, [0; 8]);
    }

    /// A machine over `image` with `cfg`, and one process (pid returned) with an empty table.
    fn machine_on(image: &[u8], cfg: Config) -> (Kernel, Pid) {
        let mut v = Vfs::new();
        v.mount_image(Box::new(MemBlob(image.to_vec()))).unwrap();
        let mut k = Kernel::new(cfg, Arch::Aarch64, Box::new(Front), v);
        let pid = k.alloc_pid();
        let p = process(&mut k, 0, Rc::new(RefCell::new(FdTable::new())));
        k.procs.insert(pid, p);
        k.add_thread(Thread::new(
            pid,
            Box::new(Regs::default()),
            0,
            LinuxThread::new(pid, 0),
        ));
        (k, pid)
    }

    /// `bytes` restored over `image` with `cfg`.
    fn restored_on(bytes: &[u8], image: &[u8], cfg: Config) -> Result<Kernel, CkptError> {
        let mut v = Vfs::new();
        v.mount_image(Box::new(MemBlob(image.to_vec()))).unwrap();
        let snap = Snapshot::decode(bytes).map_err(|e| CkptError(format!("{e:?}")))?;
        Kernel::restore(cfg, Arch::Aarch64, Box::new(Front), v, &snap)
    }

    /// `loop<n>` bound read-only to `ino` (a description of it opened at `path`), as
    /// `LOOP_CONFIGURE` binds it with `flags`: the description.
    #[cfg(any(feature = "ext4", feature = "erofs"))]
    fn bind_loop(
        k: &mut Kernel,
        n: u32,
        (mnt, ino): (crate::vfs::MntId, crate::vfs::Ino),
        path: &[u8],
        flags: u32,
    ) -> FileRef {
        k.vfs.retain(ino);
        let file = open_file(
            FileKind::Inode {
                mnt,
                ino,
                device: None,
            },
            wasmshim_linux_abi::consts::open::O_RDONLY,
            path,
        );
        let mut file_name = [0u8; 64];
        file_name[..path.len()].copy_from_slice(path);
        k.loops.0.get_mut(&n).unwrap().bound = Some(crate::block::Bound {
            file: file.clone(),
            ino,
            file_dev: k.vfs.stat(ino).dev,
            offset: 0,
            sizelimit: 0,
            flags: flags | crate::block::lo::READ_ONLY,
            block_size: 4096,
            file_name,
            crypt_name: [0; 64],
        });
        file
    }

    /// A file of a mounted file system mapped shared (its page cache now): the checkpoint stores
    /// the pages written (one with the bytes it had among them, as it counts in the guest's memory)
    /// and no other, as each is the file's on the disk; the restored page cache counts the same
    /// pages and reads the rest from the disk again.
    #[cfg(feature = "erofs")]
    #[test]
    fn a_page_cache_of_a_disk_s_file_keeps_only_what_differs_from_the_file() {
        let erofs = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../linux-erofs/tests/fixtures/lz4.img"
        ))
        .unwrap();
        let image = build_tar(&[
            ("img/", b'5', 0o755, b""),
            ("img/ro.img", b'0', 0o644, &erofs),
        ]);
        let (mut k, pid) = machine_on(&image, Config::default());
        let t = wasmshim_linux_abi::structs::Timespec::default();
        let ino = k.vfs.ino_at(b"/img/ro.img", true).unwrap();
        let file = bind_loop(
            &mut k,
            3,
            (crate::vfs::ROOT_MNT, ino),
            b"/img/ro.img",
            crate::block::lo::AUTOCLEAR,
        );
        k.loop_used(3);
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(4, file, false)
            .unwrap();
        let (_, root) = k.erofs_mount(3, t).unwrap();
        let d = k.vfs.lookup(root, b"d").unwrap();
        let blob = k.vfs.lookup(d, b"blob").unwrap();
        let want = k.vfs.read_all(blob).unwrap();
        let pages = crate::mm::page_up(want.len() as u64) / wasmshim_cpu::PAGE_SIZE;
        assert!(pages > 4, "{pages}");
        let obj = k.file_object(blob).unwrap();
        // Two pages written: one with new bytes, one with the bytes it had (it counts all the same).
        obj.pages
            .write(wasmshim_cpu::PAGE_SIZE, b"written")
            .unwrap();
        obj.pages
            .write(2 * wasmshim_cpu::PAGE_SIZE, &want[8192..8199])
            .unwrap();
        assert!(obj.pages.counted(2) && !obj.pages.counted(3));
        let snap = k.checkpoint().unwrap();
        assert_eq!(snap.page_count(), 2, "the pages written, and no other");
        let bytes = snap.encode();
        let mut r = restored_on(&bytes, &image, Config::default()).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let mut got = r.vfs.read_all(blob).unwrap();
        let back = r.file_object(blob).unwrap();
        assert!(
            back.pages.counted(1) && back.pages.counted(2) && !back.pages.counted(3),
            "the restored page cache counts the pages written, and no other"
        );
        assert_eq!(&got[4096..4103], b"written");
        got[4096..4103].copy_from_slice(&want[4096..4103]);
        assert_eq!(got, want, "the rest read from the disk again");
    }

    /// A page cache of a disk's file truncated and grown again: its pages past the cut read as
    /// zeros and differ from the file, so they are stored, and were never written, so they do not
    /// count. The restored page cache reads them as zeros and counts them no more than the saved
    /// one did.
    #[cfg(feature = "erofs")]
    #[test]
    fn a_page_cache_s_pages_that_do_not_count_are_restored_uncounted() {
        let erofs = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../linux-erofs/tests/fixtures/lz4.img"
        ))
        .unwrap();
        let image = build_tar(&[
            ("img/", b'5', 0o755, b""),
            ("img/ro.img", b'0', 0o644, &erofs),
        ]);
        let (mut k, pid) = machine_on(&image, Config::default());
        let t = wasmshim_linux_abi::structs::Timespec::default();
        let ino = k.vfs.ino_at(b"/img/ro.img", true).unwrap();
        let file = bind_loop(
            &mut k,
            3,
            (crate::vfs::ROOT_MNT, ino),
            b"/img/ro.img",
            crate::block::lo::AUTOCLEAR,
        );
        k.loop_used(3);
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(4, file, false)
            .unwrap();
        let (_, root) = k.erofs_mount(3, t).unwrap();
        let d = k.vfs.lookup(root, b"d").unwrap();
        let blob = k.vfs.lookup(d, b"blob").unwrap();
        let want = k.vfs.read_all(blob).unwrap();
        let pages = crate::mm::page_up(want.len() as u64) / wasmshim_cpu::PAGE_SIZE;
        assert!(pages > 4, "{pages}");
        let obj = k.file_object(blob).unwrap();
        obj.pages
            .write(wasmshim_cpu::PAGE_SIZE, b"written")
            .unwrap();
        obj.pages.zero_from(3 * wasmshim_cpu::PAGE_SIZE).unwrap();
        let counted = |o: &crate::shm::MemObject| -> Vec<u64> {
            (0..pages).filter(|&i| o.pages.counted(i)).collect()
        };
        assert_eq!(counted(&obj), [1]);
        let snap = k.checkpoint().unwrap();
        assert_eq!(
            snap.page_count() as u64,
            1 + (pages - 3),
            "the page written and those past the cut"
        );
        let bytes = snap.encode();
        let mut r = restored_on(&bytes, &image, Config::default()).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let back = r.file_object(blob).unwrap();
        assert_eq!(
            counted(&back),
            [1],
            "the restored page cache counts what the saved one did"
        );
        let mut got = vec![0u8; want.len()];
        back.pages.read(0, &mut got).unwrap();
        let cut = 3 * wasmshim_cpu::PAGE_SIZE as usize;
        assert!(got[cut..].iter().all(|&b| b == 0), "zeros past the cut");
        assert_eq!(&got[4096..4103], b"written");
        assert_eq!(got[..4096], want[..4096]);
    }

    /// A file system on a loop device, its file's description also open in a process and a
    /// description of the device itself: the devices come back whole (bound, settings, users,
    /// the file the process holds), and the file system's files read from the device again.
    /// A device whose file changed since the mount keeps the machine from a checkpoint.
    #[cfg(feature = "erofs")]
    #[test]
    fn a_loop_device_and_the_file_system_on_it_round_trip() {
        let erofs = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../linux-erofs/tests/fixtures/lz4.img"
        ))
        .unwrap();
        let image = build_tar(&[
            ("img/", b'5', 0o755, b""),
            ("img/ro.img", b'0', 0o644, &erofs),
        ]);
        let (mut k, pid) = machine_on(&image, Config::default());
        let t = wasmshim_linux_abi::structs::Timespec::default();
        let ino = k.vfs.ino_at(b"/img/ro.img", true).unwrap();
        let file = bind_loop(
            &mut k,
            3,
            (crate::vfs::ROOT_MNT, ino),
            b"/img/ro.img",
            crate::block::lo::AUTOCLEAR,
        );
        let dev = open_file(
            FileKind::Inode {
                mnt: crate::vfs::ROOT_MNT,
                ino: k.vfs.ino_at(b"/img", true).unwrap(),
                device: Some(crate::vfs::Device::Loop(3)),
            },
            wasmshim_linux_abi::consts::open::O_RDONLY,
            b"/dev/block/loop3",
        );
        k.loop_used(3);
        {
            let mut fds = k.procs[&pid].fds.borrow_mut();
            fds.insert_at(4, file, false).unwrap();
            fds.insert_at(5, dev, false).unwrap();
        }
        k.loops.0.get_mut(&3).unwrap().read_ahead = 64;
        k.loops.0.get_mut(&3).unwrap().nr_requests = 32;
        let (_, root) = k.erofs_mount(3, t).unwrap();
        let d = k.vfs.lookup(root, b"d").unwrap();
        let blob = k.vfs.lookup(d, b"blob").unwrap();
        let want = k.vfs.read_all(blob).unwrap();
        assert!(want.starts_with(b"line 00000 of a file"));
        // The device's file mapped shared after the mount (its own page cache now, which nothing
        // wrote): the same bytes, and the restored device reads them from the page cache.
        k.file_object(ino).unwrap();
        assert!(k.vfs.file_pages(ino).is_some());
        assert_eq!(k.checkpoint_blockers(), []);
        let bytes = saved(&mut k);
        let mut r = restored_on(&bytes, &image, Config::default()).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(
            r.vfs.read_all(blob).unwrap(),
            want,
            "read through the device again"
        );
        let l = &r.loops.0[&3];
        assert_eq!((l.users, l.read_ahead, l.nr_requests), (2, 64, 32));
        let b = l.bound.as_ref().unwrap();
        assert_eq!(
            (b.ino, b.flags & crate::block::lo::AUTOCLEAR),
            (ino, crate::block::lo::AUTOCLEAR)
        );
        assert_eq!(&b.file_name[..11], b"/img/ro.img");
        let held = r.procs[&pid].fds.borrow().get(4).unwrap();
        assert!(
            Rc::ptr_eq(&held, &b.file),
            "the device's file is the one the process holds"
        );
        assert_eq!(r.loop_size(3), erofs.len() as u64);
        // A file system over a file in memory checkpoints while the file is as it was at the
        // mount, and not once it was written.
        let mut k = r;
        let tmp = k.vfs.ino_at(b"/img", true).unwrap();
        let mem = k.vfs.create(tmp, b"rw.img", 0o644, t).unwrap();
        k.vfs.write(mem, 0, &erofs, t).unwrap();
        bind_loop(&mut k, 4, (crate::vfs::ROOT_MNT, mem), b"/img/rw.img", 0);
        k.erofs_mount(4, t).unwrap();
        let bytes = saved(&mut k);
        let mut r = restored_on(&bytes, &image, Config::default()).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        k.vfs.write(mem, 0, b"x", t).unwrap();
        let why = format!(
            "a file system whose loop device's bytes changed since it was mounted (loop4, inode \
             {mem} \"/img/rw.img\": its file changed since the mount)"
        );
        assert_eq!(k.checkpoint_blockers(), [(why.clone(), 1)]);
        assert!(k.checkpoint().unwrap_err().0.contains(&why));
    }

    /// A file system mounted from a file of another (an image on an image): the inner one's
    /// device reads through the outer one's, and both come back, the outer first.
    #[cfg(feature = "ext4")]
    #[test]
    fn a_file_system_on_a_file_of_another_round_trips() {
        let e4 = ext4_in_itself();
        let image = build_tar(&[("img/", b'5', 0o755, b""), ("img/e4.img", b'0', 0o644, &e4)]);
        let (mut k, _) = machine_on(&image, Config::default());
        let t = wasmshim_linux_abi::structs::Timespec::default();
        let ino = k.vfs.ino_at(b"/img/e4.img", true).unwrap();
        bind_loop(&mut k, 6, (crate::vfs::ROOT_MNT, ino), b"/img/e4.img", 0);
        let (sb, outer) = k.ext4_mount(6, t).unwrap();
        let at = k.vfs.resolve(crate::vfs::ROOT_LOC, b"/img", true).unwrap();
        let mnt = k.vfs.mounts.attach(at, sb, outer, 0);
        let inner_file = k
            .vfs
            .lookup(k.vfs.lookup(outer, b"d").unwrap(), b"blob")
            .unwrap();
        bind_loop(&mut k, 2, (mnt, inner_file), b"/img/d/blob", 0);
        let (_, inner) = k.ext4_mount(2, t).unwrap();
        let deep = k
            .vfs
            .lookup(k.vfs.lookup(inner, b"d").unwrap(), b"blob")
            .unwrap();
        let want = k.vfs.read_all(deep).unwrap();
        assert_eq!(want, e4, "the inner file system's file is the image again");
        let bytes = saved(&mut k);
        let mut r = restored_on(&bytes, &image, Config::default()).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        assert_eq!(r.vfs.read_all(deep).unwrap(), want);
    }

    /// `plain1k` with `/d/blob` (inode 14) made the image itself (as `tests/ext4.rs` makes it).
    #[cfg(feature = "ext4")]
    fn ext4_in_itself() -> Vec<u8> {
        let kept = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../linux-ext4/tests/fixtures/plain1k.blocks"
        ))
        .unwrap();
        let size = u64::from_le_bytes(kept[8..16].try_into().unwrap()) as usize;
        let mut image = vec![0u8; size];
        for rec in kept[16..].as_chunks::<{ 4 + 1024 }>().0 {
            let at = u32::from_le_bytes(rec[..4].try_into().unwrap()) as usize * 1024;
            image[at..at + 1024].copy_from_slice(&rec[4..]);
        }
        let table = u32::from_le_bytes(image[2048 + 8..2048 + 12].try_into().unwrap()) as usize;
        let inode = table * 1024 + 13 * 128;
        let field = |at: usize| inode + at;
        image[field(0x4)..field(0x8)].copy_from_slice(&(2048u32 * 1024).to_le_bytes());
        image[field(0x6c)..field(0x70)].copy_from_slice(&0u32.to_le_bytes());
        image[field(0x20)..field(0x24)].copy_from_slice(&0x8_0000u32.to_le_bytes());
        let mut root = Vec::new();
        for h in [0xf30au16, 1, 4, 0, 0, 0, 0, 0, 2048, 0, 0, 0] {
            root.extend(h.to_le_bytes());
        }
        image[field(0x28)..field(0x28) + root.len()].copy_from_slice(&root);
        image
    }

    /// A disk held in memory comes back with what was written to it and its settings; a
    /// machine with no disk, or another, refuses its checkpoint, naming `--disk`.
    #[test]
    fn a_disk_held_in_memory_round_trips() {
        let image = build_tar(&[("img/", b'5', 0o755, b"")]);
        let cfg = || Config {
            disk: crate::DiskPartition::parse_list("frp=512K,misc=1M").unwrap(),
            ..Config::default()
        };
        let (mut k, _) = machine_on(&image, cfg());
        k.disk_write(1, 4096 + 7, b"written").unwrap();
        k.disk_write(2, (1 << 20) - 1, &[1u8; 1]).unwrap();
        let bytes = saved(&mut k);
        let mut r = restored_on(&bytes, &image, cfg()).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let mut got = [0u8; 9];
        r.disk_read(1, 4096 + 6, &mut got).unwrap();
        assert_eq!(&got, b"\0written\0");
        for other in [
            Config::default(),
            Config {
                disk: crate::DiskPartition::parse_list("frp=512K,misc=2M").unwrap(),
                ..Config::default()
            },
        ] {
            let e = restored_on(&bytes, &image, other).err().expect("refused");
            assert!(e.0.contains("--disk"), "{e:?}");
        }
    }

    /// A partition of a restored machine's disk given bytes the save did not have: the guest
    /// reads them, and zeros after them where the saved machine had written; the other
    /// partitions keep their bytes. Bytes larger than the partition, and a partition the disk
    /// lacks, are refused, naming them.
    #[test]
    fn a_restored_disk_takes_a_partition_s_new_bytes() {
        let image = build_tar(&[("img/", b'5', 0o755, b"")]);
        let cfg = || Config {
            disk: crate::DiskPartition::parse_list("frp=512K,inbox=64K").unwrap(),
            ..Config::default()
        };
        let (mut k, _) = machine_on(&image, cfg());
        k.disk_write(1, 0, b"kept").unwrap();
        k.disk_write(2, 8192, b"old").unwrap();
        let bytes = saved(&mut k);
        let mut r = restored_on(&bytes, &image, cfg()).expect("restore");
        let new: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8 + 1).collect();
        r.load_partition("inbox", &new).unwrap();
        let mut got = vec![0u8; 9000];
        r.disk_read(2, 0, &mut got).unwrap();
        assert_eq!(&got[..5000], &new[..]);
        assert!(
            got[5000..].iter().all(|&b| b == 0),
            "the old bytes are gone"
        );
        let mut kept = [0u8; 4];
        r.disk_read(1, 0, &mut kept).unwrap();
        assert_eq!(&kept, b"kept");
        let e = r.load_partition("inbox", &[1; 65 << 10]).unwrap_err();
        assert!(e.contains("partition inbox"), "{e}");
        let e = r.load_partition("outbox", b"x").unwrap_err();
        assert!(e.contains("no partition outbox"), "{e}");
    }

    /// Each page with bytes of its own in `pid`'s address space, by address, with its frame.
    fn frames_of(k: &Kernel, pid: Pid) -> BTreeMap<u64, u64> {
        let mut out = BTreeMap::new();
        k.procs[&pid]
            .mm
            .borrow()
            .mem
            .for_each_mapped(&mut |addr, _, _, view| {
                if let wasmshim_cpu::PageView::Data(_, f) = view {
                    out.insert(addr, f);
                }
            })
            .unwrap();
        out
    }

    /// A forking server's shape: a file mapped privately (its pages read from the file, never written)
    /// by a process whose file also has a page cache (something mapped it shared), and copies a
    /// `fork` made of that process. The checkpoint stores none of the file's pages, as none
    /// differs from the file: a restore maps them from the file again in every copy, and reads
    /// the same bytes.
    #[test]
    fn a_file_mapped_privately_by_many_copies_is_not_stored_with_each() {
        const PAGES: u64 = 64;
        let file: Vec<u8> = (0..PAGES * 4096).map(|i| (i % 251) as u8 + 1).collect();
        let image = build_tar(&[
            ("lib/", b'5', 0o755, b""),
            ("lib/app.oat", b'0', 0o644, &file),
        ]);
        let (mut k, parent) = machine_on(&image, Config::default());
        let ino = k.vfs.ino_at(b"/lib/app.oat", true).unwrap();
        let start = 0x4000_0000;
        let len = PAGES * 4096;
        {
            let contents = k.vfs.file_contents(ino).unwrap();
            let mut mm = k.procs[&parent].mm.borrow_mut();
            mm.map(
                start,
                start + len,
                Perms::R,
                VmaKind::File {
                    path: b"/lib/app.oat".to_vec(),
                    offset: 0,
                },
            )
            .unwrap();
            mm.mem
                .map_source(start, len, Perms::R, contents.pages(0, len), 0)
                .unwrap();
        }
        k.file_object(ino).unwrap();
        assert!(k.vfs.file_pages(ino).is_some());
        let mut children = Vec::new();
        for _ in 0..8 {
            let pid = k.alloc_pid();
            let mut p = process(&mut k, parent, Rc::new(RefCell::new(FdTable::new())));
            let id = k.alloc_mm_id();
            p.mm = Rc::new(RefCell::new(k.procs[&parent].mm.borrow().duplicate(id)));
            k.procs.insert(pid, p);
            children.push(pid);
        }
        let snap = k.checkpoint().unwrap();
        assert!(
            snap.page_count() < PAGES as usize,
            "{} pages stored for a file of {PAGES} that no copy wrote",
            snap.page_count()
        );
        let mut r = restored_on(&snap.encode(), &image, Config::default()).expect("restore");
        assert_eq!(saved(&mut r), snap.encode(), "save(restore(s)) == s");
        for pid in std::iter::once(parent).chain(children) {
            let mm = r.procs[&pid].mm.borrow();
            let mut got = vec![0; 4096];
            mm.mem.read(start + 5 * 4096, &mut got).unwrap();
            assert_eq!(got[..], file[5 * 4096..6 * 4096], "{pid:?}");
        }
    }
    /// A file mapped privately and read nowhere, then changed through its page cache: the
    /// mapping still reads the bytes the file had, so the checkpoint stores the changed page,
    /// and the restore maps it as those bytes, held by no one until read, as the saved mapping
    /// held it: the same pages hold bytes of their own after the restore as before.
    #[test]
    fn a_page_a_private_mapping_has_not_read_stays_unread_after_a_restore() {
        const PAGES: u64 = 8;
        let file: Vec<u8> = (0..PAGES * 4096).map(|i| (i % 251) as u8 + 1).collect();
        let image = build_tar(&[
            ("lib/", b'5', 0o755, b""),
            ("lib/app.oat", b'0', 0o644, &file),
        ]);
        let (mut k, pid) = machine_on(&image, Config::default());
        let ino = k.vfs.ino_at(b"/lib/app.oat", true).unwrap();
        let start = 0x4000_0000;
        let len = PAGES * 4096;
        {
            let contents = k.vfs.file_contents(ino).unwrap();
            let mut mm = k.procs[&pid].mm.borrow_mut();
            mm.map(
                start,
                start + len,
                Perms::R,
                VmaKind::File {
                    path: b"/lib/app.oat".to_vec(),
                    offset: 0,
                },
            )
            .unwrap();
            mm.mem
                .map_source(start, len, Perms::R, contents.pages(0, len), 0)
                .unwrap();
            let mut one = [0u8; 1];
            mm.mem.read(start, &mut one).unwrap();
        }
        k.file_object(ino)
            .unwrap()
            .pages
            .write(3 * 4096, b"changed")
            .unwrap();
        let own = |k: &Kernel| -> Vec<u64> {
            let mm = k.procs[&pid].mm.borrow();
            let mut out = Vec::new();
            mm.mem
                .for_each_mapped(&mut |addr, _, _, view| {
                    if matches!(view, wasmshim_cpu::PageView::Data(..)) {
                        out.push((addr - start) / 4096);
                    }
                })
                .unwrap();
            out
        };
        assert_eq!(own(&k), [0], "the page read, and no other");
        let snap = k.checkpoint().unwrap();
        assert_eq!(
            snap.page_count(),
            2,
            "the page cache's page written, and the mapping's page whose file changed under it"
        );
        let mut r = restored_on(&snap.encode(), &image, Config::default()).expect("restore");
        assert_eq!(saved(&mut r), snap.encode(), "save(restore(s)) == s");
        assert_eq!(
            own(&r),
            [0],
            "the restored mapping holds what the saved one held"
        );
        let mut got = vec![0; 4096];
        r.procs[&pid]
            .mm
            .borrow()
            .mem
            .read(start + 3 * 4096, &mut got)
            .unwrap();
        assert_eq!(got[..], file[3 * 4096..4 * 4096], "the bytes the file had");
    }

    /// A private file mapping that reaches far past its file's end, as `mmap` makes it (the
    /// file's pages from the file, the rest anonymous): a restore gives it the page-table leaves
    /// it had, none for the part past the end, and the file's bytes and zeros after them.
    #[test]
    fn a_file_mapping_past_its_files_end_comes_back_with_its_leaves() {
        let mut k = machine();
        let pid = *k.procs.keys().next().unwrap();
        let start = 0xffe000u64;
        let end = 0x110_0000u64;
        let size = {
            let lib = k.vfs.ino_at(b"/lib/libx.so", true).unwrap();
            let contents = k.vfs.file_contents(lib).unwrap();
            let size = contents.len();
            let mut mm = k.procs[&pid].mm.borrow_mut();
            mm.map(
                start,
                end,
                Perms::R,
                VmaKind::File {
                    path: b"/lib/libx.so".to_vec(),
                    offset: 0,
                },
            )
            .unwrap();
            let pages = crate::mm::page_up(size).min(end - start);
            mm.mem
                .map_source(start, pages, Perms::R, contents.pages(0, size), 0)
                .unwrap();
            mm.mem.read_u8(start).unwrap();
            size
        };
        assert!(size < 0x2000, "the file ends before the 16 MiB boundary");
        let leaves = |k: &Kernel| k.procs[&pid].mm.borrow().mem.table_leaves();
        assert!(!leaves(&k).contains(&0x100_0000), "no leaf past the end");
        let bytes = saved(&mut k);
        let r = restored(&bytes).expect("restore");
        assert_eq!(leaves(&r), leaves(&k), "the leaves it had");
        let mm = r.procs[&pid].mm.borrow();
        assert_eq!(
            mm.mem.read_u8(start).unwrap(),
            k.procs[&pid].mm.borrow().mem.read_u8(start).unwrap()
        );
        assert_eq!(mm.mem.read_u8(0x100_8000).unwrap(), 0, "zeros past the end");
    }

    /// A process and the copy a `fork` made of its memory, each having written a page since:
    /// the pages they still share come back as one page held by both, each one's own as its
    /// own, and the page-table leaves as they were; the syscall clock goes on from where it
    /// was.
    #[test]
    fn a_forked_address_space_shares_its_pages_after_a_restore() {
        let mut k = machine();
        let pids: Vec<Pid> = k.procs.keys().copied().collect();
        let (parent, child) = (pids[0], pids[1]);
        {
            let mut mm = k.procs[&parent].mm.borrow_mut();
            mm.mem.write_u64(0x10000, 1).unwrap();
            mm.mem.write_u64(0x13000, 3).unwrap();
        }
        let id = k.alloc_mm_id();
        let copy = k.procs[&parent].mm.borrow().duplicate(id);
        k.procs.get_mut(&child).unwrap().mm = Rc::new(RefCell::new(copy));
        k.procs[&child]
            .mm
            .borrow_mut()
            .mem
            .write_u64(0x10000, 2)
            .unwrap();
        k.observer.resume_syscalls(4097);
        let (fp, fc) = (frames_of(&k, parent), frames_of(&k, child));
        let shared = |a: &BTreeMap<u64, u64>, b: &BTreeMap<u64, u64>| -> Vec<u64> {
            a.iter()
                .filter(|(addr, f)| b.get(*addr) == Some(*f))
                .map(|(addr, _)| *addr)
                .collect()
        };
        let before = shared(&fp, &fc);
        assert!(
            before.contains(&0x11000) && before.contains(&0x13000),
            "{before:x?}"
        );
        assert!(!before.contains(&0x10000));
        let leaves = |k: &Kernel, pid: Pid| k.procs[&pid].mm.borrow().mem.table_leaves();
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let (rp, rc) = (frames_of(&r, parent), frames_of(&r, child));
        assert_eq!(rp.keys().collect::<Vec<_>>(), fp.keys().collect::<Vec<_>>());
        assert_eq!(rc.keys().collect::<Vec<_>>(), fc.keys().collect::<Vec<_>>());
        assert_eq!(shared(&rp, &rc), before, "shared as they were");
        assert_eq!(leaves(&r, parent), leaves(&k, parent));
        assert_eq!(leaves(&r, child), leaves(&k, child));
        assert_eq!(r.observer.syscalls(), 4097);
        let read =
            |k: &Kernel, pid: Pid, at: u64| k.procs[&pid].mm.borrow().mem.read_u64(at).unwrap();
        assert_eq!(
            (read(&r, parent, 0x10000), read(&r, child, 0x10000)),
            (1, 2)
        );
        // A write through one copies the page it shares; the other keeps it.
        r.procs[&child]
            .mm
            .borrow_mut()
            .mem
            .write_u64(0x13000, 9)
            .unwrap();
        assert_eq!(
            (read(&r, parent, 0x13000), read(&r, child, 0x13000)),
            (3, 9)
        );
    }

    /// A provider that keeps nothing: its records are fixed bytes.
    struct Recorded;

    impl crate::net::Network for Recorded {
        fn bind(
            &mut self,
            _: &crate::net::NetRef,
            _: std::net::SocketAddr,
        ) -> Result<(), wasmshim_linux_abi::Errno> {
            Ok(())
        }
        fn listen(&mut self, _: &crate::net::NetRef) -> Result<(), wasmshim_linux_abi::Errno> {
            Ok(())
        }
        fn connect(
            &mut self,
            _: &crate::net::NetRef,
            _: std::net::SocketAddr,
        ) -> Result<(), wasmshim_linux_abi::Errno> {
            Ok(())
        }
        fn kick(&mut self, _: &crate::net::NetRef) {}
        fn set_option(
            &mut self,
            _: &crate::net::NetRef,
            _: crate::net::NetOption,
        ) -> Result<(), wasmshim_linux_abi::Errno> {
            Ok(())
        }
        fn take_changed(&mut self) -> Vec<u64> {
            Vec::new()
        }
        fn checkpoint(&self, _: &crate::net::NetRef) -> Result<Vec<u8>, String> {
            Ok(b"socket".to_vec())
        }
        fn restore(&mut self, _: &crate::net::NetRef, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
        fn checkpoint_provider(&self) -> Result<Vec<u8>, String> {
            Ok(b"provider".to_vec())
        }
        fn restore_provider(&mut self, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
    }

    /// A machine saved with a provider: restored where no provider is set, its provider
    /// sockets are refused in words; without them, the provider's own record is dropped.
    #[test]
    fn provider_sockets_need_a_provider_on_restore() {
        use crate::net::{NetSocket, Proto};
        let mut k = machine();
        k.set_network(Box::new(Recorded));
        let bare = saved(&mut k);
        let mut r = restored(&bare).expect("restore");
        assert!(
            r.reattach_network().is_ok(),
            "no sockets: nothing to refuse"
        );
        let sock = Rc::new(RefCell::new(NetSocket::new(9, Proto::Tcp, false)));
        let f = open_file(FileKind::Inet(sock), 2, b"socket:[tcp]");
        let pid = *k.procs.keys().next().unwrap();
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(30, f, false)
            .unwrap();
        let with = saved(&mut k);
        let mut r = restored(&with).expect("restore");
        let e = r.reattach_network().expect_err("a socket with no provider");
        assert!(e.0.contains("1 socket(s) of a network provider"), "{}", e.0);
        let mut r = restored(&with).expect("restore");
        r.set_network(Box::new(Recorded));
        assert!(r.reattach_network().is_ok());
    }

    /// A pressure file with a trigger keeps the window its trigger last reported: a restored
    /// machine does not report that window again.
    #[test]
    fn a_pressure_files_last_reported_window_round_trips() {
        let mut k = machine();
        let proc = (0..8)
            .find(|&m| k.vfs.mounts.generated(m) == Some(&b"/proc"[..]))
            .expect("proc is mounted");
        let trigger = crate::meminfo::Trigger {
            full: false,
            threshold: 150_000,
            window: 1_000_000,
        };
        let file = open_file(
            FileKind::Proc {
                mnt: proc,
                key: Rc::from(&b"/proc/pressure/memory"[..]),
                data: Rc::new(Vec::new()),
                ctl: Some(crate::procfs::Ctl::Pressure {
                    memory: true,
                    trigger: Some(trigger),
                }),
                watch: Some(Rc::new(std::cell::Cell::new(37))),
            },
            wasmshim_linux_abi::consts::open::O_RDWR,
            b"/proc/pressure/memory",
        );
        let pid = *k.procs.keys().next().unwrap();
        k.procs[&pid]
            .fds
            .borrow_mut()
            .insert_at(30, file, false)
            .unwrap();
        let bytes = saved(&mut k);
        let mut r = restored(&bytes).expect("restore");
        assert_eq!(saved(&mut r), bytes, "save(restore(s)) == s");
        let file = r.procs[&pid].fds.borrow().get(30).unwrap();
        let FileKind::Proc { watch, .. } = &file.borrow().kind else {
            panic!("not a generated file")
        };
        assert_eq!(watch.as_ref().map(|w| w.get()), Some(37));
    }
}
