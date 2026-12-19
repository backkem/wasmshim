//! The kernel object: processes and their threads on the syscall substrate.
//!
//! The substrate (`wasmshim-kernel`) owns the threads as tasks, the deterministic
//! scheduler and the one wait primitive; Linux plugs in through [`wasmshim_kernel::Personality`]
//! (signal delivery before a thread runs, its timers, syscall dispatch, the trace's names).
//!
//! * Threads are green threads in one instance. The scheduler runs the first runnable thread
//!   of a FIFO run queue for up to one quantum of retired instructions, then rotates.
//! * A blocking syscall suspends only its own thread with a [`Blocker`]. Blockers that wait
//!   on an object name a [`WaitKey`]; a state change on that object wakes exactly the threads
//!   waiting on its key (per-object wait queues), in a deterministic order.
//! * Most blockers *restart*: the thread's PC is rewound to its `SVC`, so after a wake-up the
//!   syscall simply runs again against the new state. Futex waits, sleeps and `vfork` complete
//!   with a value instead.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use wasmshim_cpu::{Fault, SyscallFrame};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::structs::KernelSigaction;

use crate::arch::Arch;
use crate::fd::{FdTable, FileKind, Stdio, open_file};
use crate::host::{Frontend, Host};
use crate::mm::AddressSpace;
use crate::syscall::Flow;
use crate::vfs::{Loc, ROOT_LOC, Vfs};

/// A process id.
pub type Pid = u32;
/// A thread id (same number space as pids).
pub type Tid = u32;

/// How a process ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExitStatus {
    /// `exit(code)`; only the low 8 bits are kept, like Linux.
    Code(u8),
    /// Killed by a signal.
    Signal(u32),
}

impl ExitStatus {
    /// The conventional shell exit code (`128 + signal` for signals).
    pub fn shell_code(self) -> u8 {
        match self {
            Self::Code(c) => c,
            Self::Signal(s) => 128u32.saturating_add(s).min(255) as u8,
        }
    }

    /// `si_code` and `si_status` of a `SIGCHLD` or `waitid` report (core dumps are never
    /// written, so a signal death is `CLD_KILLED`).
    pub fn child_code(self) -> (i32, i32) {
        match self {
            Self::Code(c) => (wasmshim_linux_abi::consts::signal::CLD_EXITED, i32::from(c)),
            Self::Signal(s) => (wasmshim_linux_abi::consts::signal::CLD_KILLED, s as i32),
        }
    }

    /// The `wait4` status word.
    pub fn wait_status(self) -> u32 {
        match self {
            Self::Code(c) => u32::from(c) << 8,
            Self::Signal(s) => s & 0x7f,
        }
    }
}

/// How the guest ended the machine with `reboot(2)` (the run ends there: there is no firmware
/// to start again, as under a virtual machine monitor told not to reboot).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Reboot {
    /// `LINUX_REBOOT_CMD_RESTART` or `RESTART2` ([`Kernel::reboot_command`] gives the latter's
    /// command).
    Restart,
    /// `LINUX_REBOOT_CMD_HALT`.
    Halt,
    /// `LINUX_REBOOT_CMD_POWER_OFF`.
    PowerOff,
}

/// What [`Kernel::run`] returns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunStatus {
    /// The initial process ended.
    Exited(ExitStatus),
    /// A process with `CAP_SYS_BOOT` called `reboot(2)` to restart, halt or power off.
    Rebooted(Reboot),
    /// Let virtual time pass until `until` (monotonic ns), then call `run` again. `None` means
    /// every thread is blocked with no deadline: nothing can ever happen (a guest deadlock).
    Wait { until: Option<u64> },
}

/// Tunables. All of them affect guest-visible behaviour, so they are part of a run's identity.
#[derive(Clone, Debug)]
pub struct Config {
    /// `uname -n`.
    pub hostname: String,
    /// Instructions a thread may run before the scheduler switches threads (and the kernel
    /// yields to the host). At least 1: a machine made with 0 runs with 1 (a quantum of nothing
    /// would never run an instruction). It sets scheduling granularity only, so 1 is a valid,
    /// if slow, choice; `Kernel::new` cannot fail, so 0 is not an error.
    pub quantum: u64,
    /// Virtual picoseconds charged per retired instruction (`0` disables): guest compute
    /// advances the virtual clock deterministically, like QEMU's `icount`. The default, 1,000
    /// (1 ns), is a round number: a 1 GHz CPU retiring one instruction a cycle. A phone's cores
    /// retire several times that, so a machine that runs a phone's software wants a rate to
    /// match (100 is ten times as fast). Totals stay exact at any rate.
    pub ps_per_insn: u64,
    /// Emit a syscall trace through [`Host::diag`].
    pub trace: bool,
    /// Share the host's loopback (stock wasmtime development): a loopback `connect`/`sendto`
    /// that finds no in-node socket goes to the network provider instead of failing, like a
    /// container on the host network. When off, a node's loopback is its own.
    pub host_loopback: bool,
    /// The network interfaces besides `lo` that netlink reports (`getifaddrs`): the interface
    /// the embedder gives the node. They are descriptive only: traffic goes through the network
    /// provider whatever they say.
    pub interfaces: Vec<crate::objects::netlink::NetInterface>,
    /// `uname -r` and `/proc/sys/kernel/osrelease`.
    pub kernel_release: String,
    /// `uname -v` and `/proc/sys/kernel/version`.
    pub kernel_version: String,
    /// Who built the kernel, as `/proc/version` says (`Linux version R (BUILDER) V`).
    pub kernel_builder: String,
    /// The id a framebuffer reports (`FBIOGET_FSCREENINFO`): this prefix and its index.
    pub fb_id: String,
    /// The snapshot container format checkpoints are written in ([`wasmshim_snapshot::Snapshot::new_in`]).
    pub snapshot_format: String,
    /// The kernel's command line, as the boot loader gave it: `/proc/cmdline` (without its
    /// newline). Empty by default.
    pub cmdline: String,
    /// The boot configuration (`bootconfig`), as the boot loader appended it: each key with its
    /// values, in order, as `/proc/bootconfig` lists them. Empty by default.
    pub bootconfig: Vec<(String, Vec<String>)>,
    /// The disk held in memory and its named partitions: none when empty, as
    /// by default. A list [`DiskPartition::check`](crate::DiskPartition::check) refuses gives
    /// no disk.
    pub disk: Vec<crate::DiskPartition>,
    /// The memory the machine has, in bytes (`MemTotal`): what the guest is told it may use,
    /// and what its free memory and memory pressure are measured against (`/proc/meminfo`,
    /// `/proc/zoneinfo`, `sysinfo`, `/proc/pressure/memory`). The default, 3 GiB, leaves the
    /// rest of a 4 GiB node for the node's own memory. Nothing refuses an allocation past it:
    /// the guest's own memory management acts on what it reads.
    pub memory: u64,
    /// What the guest may make the node hold.
    pub limits: Limits,
}

/// Limits on what a guest can make the node hold. At a limit the guest gets the error Linux
/// gives there, and the node goes on. The defaults are far above what the programs run so far
/// need; an embedder lowers them to bound a node it does not trust.
///
/// They bound counts and file data, not the node's memory as a whole: guest memory (`mmap`,
/// `brk`), page-cache objects (files mapped shared, memfds) and kernel objects are bounded by
/// the address space the embedder's runtime gives the node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Live tasks: the threads of every process, zombies included. `clone` at the limit fails
    /// with `EAGAIN`, and `RLIMIT_NPROC` reports it.
    pub tasks: u64,
    /// The largest regular file. A write or a truncate past it fails with `EFBIG`.
    pub file_bytes: u64,
    /// Bytes of written files held in memory: files created or changed since the image was
    /// mounted ([`crate::vfs::Vfs::written_bytes`]). Growing a file past it fails with
    /// `ENOSPC`. Files only read stay in the image and do not count.
    pub total_file_bytes: u64,
    /// Bytes bpf(2)'s objects may hold in all (with the feature `bpf`): each map charged at
    /// creation for its elements at their most, each program and BTF for its bytes. A map or
    /// load past it fails with `ENOMEM`.
    pub bpf_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tasks: 4096,
            file_bytes: 1 << 30,
            total_file_bytes: 2 << 30,
            bpf_bytes: 256 << 20,
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hostname: "linux".into(),
            quantum: 100_000,
            ps_per_insn: 1000,
            trace: false,
            host_loopback: false,
            interfaces: Vec::new(),
            kernel_release: "6.6.0".into(),
            kernel_version: "#1 SMP PREEMPT".into(),
            kernel_builder: "linux".into(),
            fb_id: "fb".into(),
            snapshot_format: wasmshim_snapshot::DEFAULT_FORMAT.into(),
            cmdline: String::new(),
            bootconfig: Vec::new(),
            disk: Vec::new(),
            memory: 3 << 30,
            limits: Limits::default(),
        }
    }
}

/// The Linux personality's types on the syscall substrate (`wasmshim-kernel`).
pub(crate) struct Linux;

impl wasmshim_kernel::Types for Linux {
    type Task = LinuxThread;
    type Key = LinuxKey;
    type Park = Park;
}

/// Linux's own wait keys (the substrate has objects, `AnyIo` and futex words).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinuxKey {
    /// A child of this process changed state (`wait4`).
    Children(Pid),
    /// A signal became pending (blocked) for this process or one of its threads
    /// (`rt_sigtimedwait`, `signalfd`).
    Signals(Pid),
    /// The other end of a named FIFO came, or an opener of it went (an open waiting for its
    /// partner, fifo(7)).
    Fifo(crate::vfs::Ino),
    /// A blocking commit of the DRM display waits for its vblank (a signal waits too).
    #[cfg(feature = "drm")]
    DrmCommit,
    /// `WAIT_VBLANK` waits for its vblank (a signal ends it `EINTR`; the CRTC turned off ends
    /// it).
    #[cfg(feature = "drm")]
    DrmVblank,
}

/// Linux's own parking reasons: woken only explicitly, never by a deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Park {
    /// A `vfork` parent: resumes with the child's pid when the child execs or exits.
    Vfork { child: Pid },
    /// `rt_sigsuspend`: ends (with `EINTR`) only when a handled signal arrives.
    SigSuspend,
    /// A thread of a frozen cgroup (`cgroup.freeze`), stopped before it ran on: runs again when
    /// its group thaws or its process leaves the group.
    Frozen,
}

/// An object threads can wait on.
pub(crate) type WaitKey = wasmshim_kernel::KeyOf<Linux>;
/// Why a thread is not runnable.
pub(crate) type Blocker = wasmshim_kernel::BlockerOf<Linux>;
pub(crate) type ThreadState = wasmshim_kernel::TaskState<LinuxKey, Park>;
/// A thread: the substrate's task with [`LinuxThread`] as its extension (fields of both are
/// reached directly: `t.cpu`, `t.state`, `t.pid`, `t.sigmask`).
pub(crate) type Thread = wasmshim_kernel::Task<Linux>;

/// What Linux keeps per thread on top of the substrate's task.
pub(crate) struct LinuxThread {
    pub pid: Pid,
    pub clear_child_tid: u64,
    pub sigmask: u64,
    /// Signals pending for this thread specifically.
    pub pending: crate::siginfo::SigQueue,
    /// `rt_sigtimedwait` in progress: the signals waited for and the absolute deadline (kept
    /// across the restarts of one call).
    pub sigwait: Option<(u64, Option<u64>)>,
    /// The mask to restore after a signal handler interrupts `rt_sigsuspend`.
    pub saved_mask: Option<u64>,
    pub altstack: [u64; 3],
    /// The tagged-address ABI is on (`PR_SET_TAGGED_ADDR_CTRL`, arm64's `TIF_TAGGED_ADDR`):
    /// the kernel's own accesses of this thread's memory ignore the top byte of a user
    /// pointer. Kept by `clone` and `fork`, cleared by `execve`.
    pub tagged_addr: bool,
    /// The thread's name (`PR_SET_NAME`), its creator's until it sets one. The first thread's
    /// is the process's `comm`; [`Kernel::thread_name`] reads either.
    pub name: Vec<u8>,
    /// The thread's capability sets and securebits (capabilities(7)): its creator's, the
    /// first thread's every capability.
    pub caps: crate::caps::Caps,
    /// `PR_SET_NO_NEW_PRIVS`: set once, kept by `clone`, `fork` and `execve`.
    pub no_new_privs: bool,
    /// Its root and working directory are its own, not shared with another thread (Linux's
    /// `fs_struct` with one user): set by a `clone` of a thread without `CLONE_FS` and by
    /// `unshare` of `CLONE_FS` or `CLONE_NEWNS`. They are still its process's here; only
    /// `setns` asks.
    pub own_fs: bool,
    /// Its own descriptor table, where it has one apart from its process's (Linux's
    /// `files_struct` of one task): a thread made by `clone` without `CLONE_FILES`, one that
    /// unshared its table while other threads use the process's, and the threads that share
    /// such a table. `None`: the process's.
    pub fds: Option<std::rc::Rc<RefCell<crate::fd::FdTable>>>,
    /// The thread's seccomp mode and filters: its creator's, kept by `execve`.
    pub seccomp: crate::seccomp::Seccomp,
}

impl LinuxThread {
    /// A fresh thread of process `pid` with signal mask `sigmask`.
    pub fn new(pid: Pid, sigmask: u64) -> Self {
        Self {
            pid,
            clear_child_tid: 0,
            sigmask,
            pending: Default::default(),
            sigwait: None,
            saved_mask: None,
            altstack: [0, 0, 2],
            tagged_addr: false,
            name: Vec::new(),
            caps: crate::caps::Caps::INIT,
            no_new_privs: false,
            own_fs: false,
            seccomp: crate::seccomp::Seccomp::Off,
            fds: None,
        }
    }
}

pub(crate) struct Process {
    pub ppid: Pid,
    pub pgid: Pid,
    pub sid: Pid,
    pub mm: Rc<RefCell<AddressSpace>>,
    pub fds: Rc<RefCell<FdTable>>,
    pub cwd: Loc,
    /// Its root (`chroot`, a mount namespace's root): `/` of every walk it makes.
    pub root: Loc,
    /// Its mount namespace.
    pub mnt_ns: crate::vfs::mounts::NsId,
    pub umask: u32,
    pub sigactions: Rc<RefCell<[KernelSigaction; 64]>>,
    pub exe: Vec<u8>,
    pub comm: Vec<u8>,
    /// `argv` joined with NULs (`/proc/<pid>/cmdline`).
    pub cmdline: Vec<u8>,
    /// `envp` joined with NULs (`/proc/<pid>/environ`).
    pub environ: Vec<u8>,
    /// The auxiliary vector (pairs of u64, ended by `AT_NULL`) as `/proc/<pid>/auxv`: the entries
    /// the loader passed except the three that point into the stack (`AT_RANDOM`, `AT_EXECFN`,
    /// `AT_PLATFORM`). Go reads `AT_HWCAP` from here.
    pub auxv: Vec<u8>,
    pub threads: BTreeSet<Tid>,
    /// Live and zombie children.
    pub children: BTreeSet<Pid>,
    /// Signal sent to the parent on exit (`clone`'s low byte, normally `SIGCHLD`).
    pub exit_signal: u32,
    /// Signals pending for the process as a whole.
    pub pending: crate::siginfo::SigQueue,
    /// A thread blocked in `vfork` until this process execs or exits.
    pub vfork_parent: Option<Tid>,
    /// User and group ids (reported, not enforced).
    pub creds: crate::syscall::Creds,
    /// `ITIMER_REAL`, `ITIMER_VIRTUAL`, `ITIMER_PROF` (kept across `execve`, not `fork`).
    pub itimers: [crate::syscall::ITimer; 3],
    /// POSIX timers (`timer_create`; not inherited by `fork`, deleted by `execve`).
    pub timers: crate::syscall::PosixTimers,
    /// `SEM_UNDO` adjustments (applied at exit; not inherited by `fork`).
    pub semundo: crate::syscall::SemUndo,
    /// `/proc/<pid>/oom_score_adj`: how much more or less the process is the one to go when
    /// memory runs out, -1000 to 1000 (kept by `fork` and `execve`).
    pub oom_score_adj: i32,
    /// The least `oom_score_adj` may be set to without `CAP_SYS_RESOURCE`: the last value a
    /// writer holding it set (kept by `fork` and `execve`).
    pub oom_score_adj_min: i32,
    /// Whether the process is dumpable (`PR_GET_DUMPABLE`): its `/proc/<pid>` entries are its
    /// effective user's while it is, root's while not. Cleared when its effective or file system
    /// ids change, set again by an `execve` that leaves the effective ids the real ones and gains
    /// no permitted capability (the clearing otherwise), kept by `fork`.
    pub dumpable: bool,
    /// When it was made (`fork`, `clone` or the first program), in nanoseconds of the monotonic
    /// clock since boot; `execve` keeps it. `stat`'s `starttime`.
    pub start_ns: u64,
}

/// A process that exited and has not been waited for: what `wait` reports, and what `/proc/<pid>`
/// shows of it until then (its name, session and ids, as Linux keeps them).
#[derive(Clone, Debug)]
pub(crate) struct Zombie {
    pub ppid: Pid,
    pub pgid: Pid,
    pub sid: Pid,
    /// Its ids; the real uid is `waitid`'s `si_uid`.
    pub creds: crate::syscall::Creds,
    /// Its name (`comm`).
    pub comm: Vec<u8>,
    pub status: ExitStatus,
    /// Its first live thread's capability sets and `no_new_privs` as it exited.
    pub caps: crate::caps::Caps,
    pub no_new_privs: bool,
    /// That thread's seccomp mode and how many filters it had (`Seccomp:`, `Seccomp_filters:`).
    pub seccomp: (u8, u32),
    /// The signal its parent was sent (`stat`'s `exit_signal`).
    pub exit_signal: u32,
    /// [`Process::start_ns`].
    pub start_ns: u64,
}

/// Arguments for starting a program.
#[derive(Clone, Debug, Default)]
pub struct Spawn {
    /// Path in the VFS.
    pub path: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
}

/// Why the initial program could not be started.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("cannot execute the initial program: {0:?}")]
pub struct SpawnError(pub Errno);

/// The Linux personality: one "machine" with its processes, VFS and objects, over the syscall
/// substrate's tasks, waits and scheduler (`core`).
pub struct Kernel {
    pub(crate) cfg: Config,
    pub(crate) arch: Arch,
    pub(crate) frontend: Box<dyn Frontend>,
    /// The filesystem.
    pub vfs: Vfs,
    /// The substrate: threads (as tasks), the run queue, time accounting, waits, object and
    /// address-space ids, syscall entry state.
    pub(crate) core: wasmshim_kernel::Core<Linux>,
    pub(crate) procs: BTreeMap<Pid, Process>,
    pub(crate) zombies: BTreeMap<Pid, Zombie>,
    /// Report-only permission checks, when on (`refusals.rs`).
    pub(crate) refusals: Option<RefCell<crate::refusals::Refusals>>,
    pub(crate) next_pid: Pid,
    pub(crate) init_exit: Option<ExitStatus>,
    /// How `reboot(2)` ended the machine, and the command `LINUX_REBOOT_CMD_RESTART2` gave.
    pub(crate) reboot: Option<(Reboot, Vec<u8>)>,
    /// Next ephemeral port to try.
    pub(crate) next_ephemeral: u16,
    /// Bound socket names (paths, abstract names, loopback ports).
    pub(crate) unix_names: BTreeMap<
        crate::objects::unix::UnixName,
        std::rc::Weak<RefCell<crate::objects::unix::UnixSocket>>,
    >,
    /// The network provider for non-local AF_INET/AF_INET6 traffic (none: `ENETUNREACH`).
    pub(crate) net: Option<Box<dyn crate::net::Network>>,
    /// Sockets a restore brought back with their provider records, and the provider's own
    /// record: re-attached by [`Kernel::reattach_network`].
    pub(crate) net_restored: crate::net::Restored,
    /// inotify watches by watched inode.
    pub(crate) inotify_watches: BTreeMap<crate::vfs::Ino, crate::objects::inotify::Watchers>,
    /// Held file locks (`fcntl`, OFD, `flock`).
    pub(crate) locks: crate::locks::LockTable,
    /// AIO contexts by (address-space id, ring address).
    pub(crate) aio: BTreeMap<(u64, u64), crate::syscall::AioCtx>,
    /// Named FIFOs' pipes by inode, while an end is open or an opener waits (fifo(7)).
    pub(crate) fifos: BTreeMap<crate::vfs::Ino, crate::pipe::Fifo>,
    /// An open back from its wait on a FIFO, while it runs ([`Kernel::fifo_open_begins`]).
    pub(crate) fifo_resuming: Option<crate::pipe::Resuming>,
    /// Pseudo-terminals by pts number, alive while either side is open.
    pub(crate) ptys: BTreeMap<u32, crate::objects::tty::TtyRef>,
    /// The console terminal, when the embedder attached one ([`Kernel::attach_console`]).
    pub(crate) console: Option<crate::objects::tty::TtyRef>,
    /// HID devices (`/dev/hidraw<n>`) the embedder attached.
    /// The ashmem regions open, for a purge of them all.
    #[cfg(feature = "ashmem")]
    pub(crate) ashmem: Vec<std::rc::Weak<std::cell::RefCell<crate::ashmem::AshmemOpen>>>,
    /// The disk held in memory, if the configuration gives one.
    pub(crate) disk: Option<crate::memdisk::MemDisk>,
    /// Input devices (`/dev/input/event<n>`) the embedder attached.
    #[cfg(feature = "evdev")]
    pub(crate) input: Vec<crate::input::InputDev>,
    /// The frames scheduled for them.
    #[cfg(feature = "evdev")]
    pub(crate) input_schedule: crate::input::Schedule,
    /// Input typed at virtual times ([`Kernel::type_at`]).
    pub(crate) typed: crate::typed::Typed,
    pub(crate) hid: Vec<crate::devices::HidDevice>,
    /// Framebuffers (`/dev/fb<n>`) the embedder attached.
    pub(crate) fbs: Vec<crate::devices::Framebuffer>,
    /// The loop devices.
    pub(crate) loops: crate::block::Loops,
    /// Frames taken at vblanks, for the embedder ([`Kernel::take_frames`]).
    pub(crate) fb_frames: Vec<crate::devices::FbFrame>,
    /// SysV shared memory segments.
    pub(crate) shm: crate::shm::ShmTable,
    /// SysV semaphore sets.
    pub(crate) sem: crate::syscall::SemTable,
    /// SysV message queues.
    pub(crate) msg: crate::syscall::MsgTable,
    /// POSIX message queues by name.
    pub(crate) mqueues: BTreeMap<Vec<u8>, crate::objects::mqueue::MqRef>,
    /// Bumped whenever a signal becomes pending (`signalfd` change generation).
    pub(crate) sig_generation: u64,
    /// Armed syscall probes and the `sys` clock. Host-side only.
    pub(crate) observer: wasmshim_kernel::observe::Observer,
    /// Parsed symbols and line tables of mapped programs. Host-side only.
    pub(crate) programs: crate::symbols::Programs,
    /// `/proc/sys/kernel/random/boot_id`: a version 4 UUID drawn from the host's entropy at
    /// its first read, the same for the life of the machine (and kept by a checkpoint).
    pub(crate) boot_id: Option<[u8; 16]>,
    /// The settings `vm.mmap_rnd_bits` and `kernel.kptr_restrict`.
    pub(crate) sysctl: crate::procfs::Sysctl,
    /// The memory stall so far ([`crate::meminfo`]).
    pub(crate) psi: crate::meminfo::Psi,
    /// The last uevent's sequence number (`SEQNUM`).
    pub(crate) uevent_seqnum: u64,
    /// Some thread has ever been put under seccomp: until then a system call asks no filter.
    pub(crate) seccomp_on: bool,
    /// Some process's root has ever been other than the first namespace's `/`: until then a walk
    /// takes [`crate::vfs::ROOT_LOC`] as `/` without asking its process.
    pub(crate) roots_moved: bool,
    /// `/proc/sys/user/max_mnt_namespaces`: the most mount namespaces at once.
    pub(crate) mnt_ns_max: u64,
    /// The cgroup v2 hierarchy, which every `cgroup2` mount shows.
    pub(crate) cgroups: crate::cgroupfs::Cgroups,
    /// The kernel's log, which `/dev/kmsg` reads and writes.
    pub(crate) kmsg: crate::kmsg::Kmsg,
    /// Linux's binder driver and the binderfs instances mounted.
    #[cfg(feature = "binder")]
    pub(crate) binder: crate::binder::Binders,
    /// SELinux: the security server, selinuxfs and the processes' contexts.
    #[cfg(feature = "selinux")]
    pub(crate) selinux: crate::selinux::Selinux,
    /// The DRM display, once attached.
    #[cfg(feature = "drm")]
    pub(crate) drm: Option<crate::drm::Display>,
    /// bpf(2)'s objects.
    #[cfg(feature = "bpf")]
    pub(crate) bpf: wasmshim_linux_bpf::Bpf,
    /// The memory of each ring buffer mapped since it was made, by object: kernel-owned pages, as
    /// selinuxfs's status page is, that every mapping of the ring shares, kept for as long as the
    /// map lives.
    #[cfg(feature = "bpf")]
    pub(crate) bpf_rings: BTreeMap<wasmshim_linux_bpf::ObjId, crate::bpf::BpfRing>,
    /// The group each socket's programs run for, by the socket's id (its cookie): kept from
    /// its making while a program is attached anywhere, else from the first call a program ran
    /// for; let go at its last close.
    #[cfg(feature = "bpf")]
    pub(crate) bpf_socks: BTreeMap<u64, wasmshim_linux_cgroup::GroupId>,
    /// The network's links, policy rules and routes, as rtnetlink and the interface ioctls see
    /// and change them ([`crate::netstate`]): state only, the socket provider routes.
    pub(crate) netstate: crate::netstate::NetState,
    /// nfnetlink_log's groups bound by `NETLINK_NETFILTER` sockets, with their settings.
    #[cfg(feature = "netfilter")]
    pub(crate) nflog: crate::nflog::Nflog,
    /// The task whose call is letting go of descriptions (`close`, `close_range`, `dup3`, an
    /// exec or an exit) while a socket is kept: the release programs run as it. Only within
    /// that call, so never saved.
    #[cfg(feature = "bpf")]
    pub(crate) bpf_closer: Option<wasmshim_linux_bpf::Task>,
    /// Hooks that entered the programs' machine (a test's count).
    #[cfg(all(test, feature = "bpf"))]
    pub(crate) bpf_hook_runs: u64,
}

impl Kernel {
    /// A machine with an empty process table.
    pub fn new(cfg: Config, arch: Arch, frontend: Box<dyn Frontend>, mut vfs: Vfs) -> Self {
        // proc and sysfs, mounted where Linux's init mounts them, after the image's files.
        {
            use crate::vfs::mounts::{FsKind, SbOpts, flags};
            let base = flags::NOSUID | flags::NODEV | flags::NOEXEC | flags::RELATIME;
            let proc_opts = SbOpts::Proc {
                hidepid: 0,
                gid: None,
            };
            vfs.mount_generated(
                b"proc",
                FsKind::Proc,
                crate::procfs::PROC_DEV,
                proc_opts,
                base,
            );
            let sys_flags = base | flags::RDONLY;
            vfs.mount_generated(
                b"sys",
                FsKind::Sysfs,
                crate::procfs::SYS_DEV,
                SbOpts::None,
                sys_flags,
            );
        }
        vfs.set_limits(crate::vfs::DataLimits {
            file_bytes: cfg.limits.file_bytes,
            total_bytes: cfg.limits.total_file_bytes,
        });
        let sched = wasmshim_kernel::SchedConfig {
            isa: arch.isa(),
            quantum: cfg.quantum,
            ps_per_insn: cfg.ps_per_insn,
            trace: cfg.trace,
        };
        #[cfg(feature = "bpf")]
        let bpf_bytes = cfg.limits.bpf_bytes;
        let disk = cfg.disk.clone();
        let netstate = crate::netstate::NetState::new(&cfg.interfaces);
        let mut k = Self {
            cfg,
            arch,
            frontend,
            vfs,
            core: wasmshim_kernel::Core::new(sched),
            procs: BTreeMap::new(),
            zombies: BTreeMap::new(),
            refusals: None,
            next_pid: 1,
            init_exit: None,
            reboot: None,
            next_ephemeral: 49152,
            unix_names: BTreeMap::new(),
            net: None,
            net_restored: (None, Vec::new()),
            aio: BTreeMap::new(),
            inotify_watches: BTreeMap::new(),
            locks: crate::locks::LockTable::default(),
            fifos: BTreeMap::new(),
            fifo_resuming: None,
            ptys: BTreeMap::new(),
            console: None,
            #[cfg(feature = "ashmem")]
            ashmem: Vec::new(),
            disk: None,
            #[cfg(feature = "evdev")]
            input: Vec::new(),
            #[cfg(feature = "evdev")]
            input_schedule: crate::input::Schedule::default(),
            typed: crate::typed::Typed::default(),
            hid: Vec::new(),
            fbs: Vec::new(),
            loops: crate::block::Loops::default(),
            fb_frames: Vec::new(),
            shm: crate::shm::ShmTable::default(),
            sem: Default::default(),
            msg: Default::default(),
            mqueues: BTreeMap::new(),
            sig_generation: 0,
            observer: wasmshim_kernel::observe::Observer::default(),
            programs: crate::symbols::Programs::default(),
            boot_id: None,
            uevent_seqnum: 0,
            sysctl: crate::procfs::Sysctl::default(),
            psi: crate::meminfo::Psi::default(),
            seccomp_on: false,
            roots_moved: false,
            mnt_ns_max: crate::mntns::MNT_NS_MAX,
            cgroups: Default::default(),
            kmsg: crate::kmsg::Kmsg::default(),
            #[cfg(feature = "binder")]
            binder: crate::binder::Binders::default(),
            #[cfg(feature = "selinux")]
            selinux: crate::selinux::Selinux::default(),
            #[cfg(feature = "drm")]
            drm: None,
            #[cfg(feature = "bpf")]
            bpf: crate::bpf::new_bpf(bpf_bytes),
            #[cfg(feature = "bpf")]
            bpf_rings: Default::default(),
            #[cfg(feature = "bpf")]
            bpf_socks: BTreeMap::new(),
            netstate,
            #[cfg(feature = "netfilter")]
            nflog: Default::default(),
            #[cfg(feature = "bpf")]
            bpf_closer: None,
            #[cfg(all(test, feature = "bpf"))]
            bpf_hook_runs: 0,
        };
        k.attach_disk(&disk);
        k
    }

    /// Attaches a network provider: AF_INET/AF_INET6 traffic to non-local addresses goes to
    /// it from now on (loopback traffic stays in the kernel).
    pub fn set_network(&mut self, net: Box<dyn crate::net::Network>) {
        self.net = Some(net);
    }

    /// Wakes the threads waiting on sockets the provider changed.
    fn collect_network_changes(&mut self) {
        let changed = match self.net.as_mut() {
            Some(net) => net.take_changed(),
            None => return,
        };
        for id in changed {
            self.object_changed(id);
        }
    }

    /// When the next scheduled input frame is due (none without the feature `evdev`).
    fn next_input_deadline(&self) -> Option<u64> {
        #[cfg(feature = "evdev")]
        return self.next_input();
        #[cfg(not(feature = "evdev"))]
        None
    }

    /// Total instructions retired by every thread so far.
    pub fn retired(&self) -> u64 {
        self.core.retired()
    }

    /// Where the guest's memory is, in one line: the processes and address spaces; the
    /// pages the address spaces map with bytes of their own, counted once per address space
    /// (`mapped`) and once per page (`pages`: what copy-on-write leaves shared counts once),
    /// the clean file pages among them that mappings share, and the pages of memory objects
    /// (page caches, shared memory); the page tables; the CPUs' decoded code; the bytes of
    /// written files. Bytes are of the node's own memory. For `--stats` and on demand.
    pub fn memory_report(&self) -> String {
        let page = wasmshim_cpu::PAGE_SIZE;
        let mut spaces = BTreeSet::new();
        let mut distinct = BTreeSet::new();
        let (mut mapped, mut shared_maps) = (0u64, 0u64);
        for p in self.procs.values() {
            if !spaces.insert(Rc::as_ptr(&p.mm) as usize) {
                continue;
            }
            let mm = p.mm.borrow();
            shared_maps += mm
                .mem
                .census(&mut |id| {
                    mapped += 1;
                    distinct.insert(id);
                })
                .unwrap_or(0);
        }
        let pages = distinct.len() as u64;
        let m = self.frontend.memory_counts();
        let clean = m
            .clean_pages
            .unwrap_or_else(|| crate::vfs::clean_pages().0 as u64);
        let (objects, leaves, leaf_bytes) = (m.object_pages, m.page_table_leaves, m.leaf_bytes);
        let (code, code_bytes) = self
            .core
            .tasks
            .values()
            .next()
            .map_or((0, 0), |t| t.cpu.code_cache_pages());
        let mib = |b: u64| b / (1 << 20);
        format!(
            "memory: processes={} spaces={} mapped={mapped} pages={pages} ({} MiB) clean-shared={clean} objects={objects} ({} MiB) shared-maps={shared_maps} page-tables={leaves} ({} MiB) code={code} ({} MiB) files={} MiB",
            self.procs.len(),
            spaces.len(),
            mib(pages * page),
            mib(objects * page),
            mib(leaves * leaf_bytes),
            mib(code as u64 * code_bytes as u64),
            mib(self.vfs.written_bytes()),
        )
    }

    /// One line per live thread: what it waits for (or that it is runnable), the last syscall
    /// it entered and the instructions it retired. For a run that stalls or hits its time
    /// limit: which thread waits on what.
    pub fn thread_report(&self) -> Vec<String> {
        self.core
            .tasks
            .values()
            .map(|t| {
                let state = match t.state {
                    ThreadState::Runnable => "runnable".to_owned(),
                    ThreadState::Blocked(b) => format!("{b:?}"),
                };
                let last = t.last_syscall.map_or_else(
                    || "-".to_owned(),
                    |n| {
                        self.arch
                            .sysno(n)
                            .map_or_else(|| format!("syscall_{n}"), |s| s.name().to_owned())
                    },
                );
                let exe = self.procs.get(&t.pid).map_or(&[][..], |p| p.exe.as_slice());
                let pc = t.cpu.pc();
                let pc = self.mapping_at(t.pid, pc).map_or_else(
                    || format!("{pc:#x}"),
                    |(name, off, _)| format!("{name}+{off:#x}"),
                );
                format!(
                    "thread {} (pid {}, {:?}, {:?}): last={last} retired={} pc={pc} {state}",
                    t.tid,
                    t.pid,
                    String::from_utf8_lossy(&t.name),
                    String::from_utf8_lossy(exe),
                    t.own_retired()
                )
            })
            .collect()
    }

    /// Where `addr` is in process `pid`'s address space, as `/proc/<pid>/maps` names its mapping
    /// (a file's path, `[anon:<name>]`, `[heap]`, `[stack]`, `[vdso]`; `[anon]` for an anonymous
    /// mapping with no name), and its offset: in the file for a file, else from the mapping's
    /// start; and whether it maps a file (a shared mapping, of memfd or ashmem too, does not).
    /// `None` where nothing is mapped.
    pub fn mapping_at(&self, pid: Pid, addr: u64) -> Option<(String, u64, bool)> {
        let mm = self.procs.get(&pid)?.mm.borrow();
        let v = mm.vma_at(addr)?;
        let (offset, name) = crate::procfs::maps_name(&v.kind);
        let name = if name.is_empty() {
            "[anon]".to_owned()
        } else {
            name
        };
        let file = matches!(v.kind, crate::mm::VmaKind::File { .. });
        Some((name, offset + (addr - v.start), file))
    }

    /// Each live process with what `tag` says of its memory (an engine's tag for an address
    /// space), for joining what an engine counts by address space to the processes.
    pub fn memory_tags(
        &self,
        tag: impl Fn(&dyn wasmshim_cpu::GuestMemory) -> Option<u64>,
    ) -> Vec<(u64, Pid)> {
        self.procs
            .iter()
            .filter_map(|(&pid, p)| Some((tag(p.mm.borrow().mem.as_ref())?, pid)))
            .collect()
    }

    /// Syscalls entered so far, by name, with how many of them blocked: the profile counters
    /// (`wasmshim_kernel::stats`), for diagnostics.
    pub fn syscall_report(&self) -> Vec<(String, u64, u64)> {
        self.core
            .stats
            .sys
            .iter()
            .map(|(n, s)| {
                let name = self
                    .arch
                    .sysno(*n)
                    .map_or_else(|| format!("syscall_{n}"), |s| s.name().to_owned());
                (name, s.entries, s.blocks)
            })
            .collect()
    }

    /// Number of live processes.
    pub fn process_count(&self) -> usize {
        self.procs.len()
    }

    pub(crate) fn alloc_pid(&mut self) -> Pid {
        let pid = self.next_pid;
        self.next_pid += 1;
        pid
    }

    /// A unique address-space id (futex keys use it).
    pub(crate) fn alloc_mm_id(&mut self) -> u64 {
        self.core.new_space_id()
    }

    /// A fresh address space with a unique id.
    pub(crate) fn new_address_space(
        &mut self,
        mem: Box<dyn wasmshim_cpu::GuestMemory>,
    ) -> AddressSpace {
        let id = self.alloc_mm_id();
        AddressSpace::new(id, mem)
    }

    /// Starts the initial process (pid 1) with the host's stdio on fds 0–2.
    pub fn spawn(&mut self, spawn: &Spawn, host: &mut dyn Host) -> Result<Pid, SpawnError> {
        let pid = self.alloc_pid();
        let mut fds = FdTable::new();
        if let Some(console) = self.console.clone() {
            // One description of the console on 0, 1 and 2, and the console is the session's
            // controlling terminal with pid 1 in the foreground (like `docker run -t`).
            let ino = console.borrow().ino;
            let file = open_file(
                FileKind::Tty {
                    tty: console.clone(),
                    master: false,
                    ino,
                },
                wasmshim_linux_abi::consts::open::O_RDWR,
                b"/dev/console",
            );
            for fd in 0..3 {
                let _ = fds.insert_at(fd, file.clone(), false);
            }
            self.vfs.retain(ino);
            let mut c = console.borrow_mut();
            c.slaves += 1;
            c.session = Some(pid);
            c.pgrp = Some(pid);
        } else {
            for (fd, s) in [(0, Stdio::In), (1, Stdio::Out), (2, Stdio::Err)] {
                let flags = if fd == 0 { 0 } else { 1 };
                let _ = fds.insert_at(
                    fd,
                    open_file(FileKind::Stdio(s), flags, b"/dev/console"),
                    false,
                );
            }
        }
        let mem = self.frontend.new_memory();
        let mm = self.new_address_space(mem);
        self.procs.insert(
            pid,
            Process {
                ppid: 0,
                pgid: pid,
                sid: pid,
                mm: Rc::new(RefCell::new(mm)),
                fds: Rc::new(RefCell::new(fds)),
                cwd: ROOT_LOC,
                root: ROOT_LOC,
                mnt_ns: crate::vfs::mounts::INIT_NS,
                umask: 0o022,
                sigactions: Rc::new(RefCell::new([KernelSigaction::default(); 64])),
                exe: Vec::new(),
                comm: Vec::new(),
                cmdline: Vec::new(),
                environ: Vec::new(),
                auxv: Vec::new(),
                threads: BTreeSet::new(),
                children: BTreeSet::new(),
                exit_signal: wasmshim_linux_abi::consts::signal::SIGCHLD,
                pending: Default::default(),
                vfork_parent: None,
                creds: crate::syscall::Creds::default(),
                itimers: Default::default(),
                timers: Default::default(),
                semundo: Default::default(),
                oom_score_adj: 0,
                oom_score_adj_min: 0,
                dumpable: true,
                start_ns: host.monotonic_ns(),
            },
        );
        let mut cpu = self.frontend.new_cpu();
        let caps = self
            .exec_image(pid, None, &mut cpu, spawn.clone(), None, host)
            .map_err(SpawnError)?;
        let mut ext = LinuxThread::new(pid, 0);
        ext.caps = caps;
        self.add_thread(Thread::new(pid, cpu, 0, ext));
        self.cgroup_first(pid);
        Ok(pid)
    }

    /// Registers a runnable thread with its process and the run queue.
    pub(crate) fn add_thread(&mut self, t: Thread) {
        let (tid, pid) = (t.tid, t.pid);
        if let Some(p) = self.procs.get_mut(&pid) {
            p.threads.insert(tid);
        }
        self.core.add_task(t);
    }

    /// Makes a blocked thread runnable.
    pub(crate) fn make_runnable(&mut self, tid: Tid) {
        self.core.make_runnable(tid);
    }

    /// Wakes threads waiting on `key` ([`wasmshim_kernel::Core::wake`]). Returns the number of
    /// futex waiters woken.
    pub(crate) fn wake(&mut self, key: WaitKey, limit: usize, bitset: u32) -> usize {
        self.core.wake(key, limit, bitset)
    }

    /// Moves up to `limit` futex waiters from `from` to `to` (for `FUTEX_REQUEUE`).
    pub(crate) fn requeue(&mut self, from: WaitKey, to: WaitKey, limit: usize) -> usize {
        self.core.requeue(from, to, limit)
    }

    /// Runs `f`, the kernel acting for `tid`, with its accesses of the thread's memory as the
    /// thread's tagged-address ABI has them: a user pointer's top byte ignored while it is on
    /// (arm64's `access_ok` and `__uaccess_mask_ptr` under `TIF_TAGGED_ADDR`), part of the
    /// address, out of range and so `EFAULT`, while it is off. The setting is the address
    /// space's, so it is put back after (on the space the thread had, should `f` replace it).
    pub(crate) fn as_thread<R>(&mut self, tid: Tid, f: impl FnOnce(&mut Self) -> R) -> R {
        let mm = match self.core.tasks.get(&tid) {
            Some(t) if t.tagged_addr => self.procs.get(&t.pid).map(|p| p.mm.clone()),
            _ => None,
        };
        let Some(mm) = mm else {
            return f(self);
        };
        let was = mm.borrow_mut().mem.set_top_byte_ignore(true);
        let r = f(self);
        if !was {
            mm.borrow_mut().mem.set_top_byte_ignore(false);
        }
        r
    }

    /// Whether the kernel acting for `tid` may access `addr` at all (arm64's `access_ok`, which
    /// sees the top byte unless the thread's tagged-address ABI is on), and the address it
    /// reaches. Only for what checks a pointer without accessing it (a futex key); accesses
    /// themselves follow [`Kernel::as_thread`].
    pub(crate) fn user_addr(&self, tid: Tid, addr: u64) -> Option<u64> {
        let tagged = self.core.tasks.get(&tid).is_some_and(|t| t.tagged_addr);
        let at = if tagged {
            crate::uaccess::untagged_addr(addr)
        } else {
            addr
        };
        (at < self.mm(tid).borrow().mem.address_limit()).then_some(at)
    }

    /// Queues a diagnostic line for the host.
    pub(crate) fn diag(&mut self, line: String) {
        self.core.diag(line);
    }

    /// Runs guest threads until the initial process exits or every thread waits.
    pub fn run(&mut self, host: &mut dyn Host) -> RunStatus {
        let status = wasmshim_kernel::run(&mut Machine(self), host);
        self.flush_kmsg_console(host);
        match status {
            wasmshim_kernel::Status::Exited if self.reboot.is_some() => {
                RunStatus::Rebooted(self.reboot.as_ref().map_or(Reboot::Halt, |r| r.0))
            }
            wasmshim_kernel::Status::Exited => {
                let status = self
                    .init_exit
                    .expect("the substrate reports an exit only when the personality has one");
                // Linux panics when its init ends (kernel/exit.c); the run ends here instead,
                // with init's status, after the same line.
                let line = format!(
                    "Kernel panic - not syncing: Attempted to kill init! exitcode=0x{:08x}",
                    status.wait_status()
                );
                self.printk(0, line.as_bytes(), host.monotonic_ns());
                self.flush_kmsg_console(host);
                RunStatus::Exited(status)
            }
            wasmshim_kernel::Status::Wait { until } => RunStatus::Wait { until },
        }
    }

    /// The command a `LINUX_REBOOT_CMD_RESTART2` restart gave (`bootloader`, `recovery`), if
    /// the run ended so.
    pub fn reboot_command(&self) -> Option<&[u8]> {
        match &self.reboot {
            Some((Reboot::Restart, cmd)) if !cmd.is_empty() => Some(cmd),
            _ => None,
        }
    }

    /// Records that the initial process ended (the run is over).
    pub(crate) fn set_init_exit(&mut self, status: ExitStatus) {
        self.init_exit = Some(status);
    }

    /// The absolute deadline of the current blocking syscall with relative `timeout` (ns):
    /// computed at its first entry and kept while it restarts after wake-ups, so spurious
    /// wake-ups never extend it. `None` without a timeout.
    pub(crate) fn restart_deadline(
        &mut self,
        tid: Tid,
        timeout: Option<u64>,
        now: u64,
    ) -> Option<u64> {
        self.core.restart_deadline(tid, timeout, now)
    }

    /// Ends every syscall blocked (restartably) on `key` with `errno` instead of re-running it
    /// (an IPC object removed under its waiters: `EIDRM`).
    pub(crate) fn fail_waiters(&mut self, key: WaitKey, errno: Errno) {
        self.core.fail_waiters(key, errno.ret());
    }
}

impl wasmshim_kernel::Space for AddressSpace {
    fn memory(&mut self) -> &mut dyn wasmshim_cpu::GuestMemory {
        self.mem.as_mut()
    }
}

/// The kernel as the substrate's run loop sees it (a private view, so the personality's types
/// stay crate-private).
struct Machine<'a>(&'a mut Kernel);

/// The hooks the substrate's run loop calls, in its order.
impl wasmshim_kernel::Personality for Machine<'_> {
    type T = Linux;
    type Space = AddressSpace;

    fn core(&self) -> &wasmshim_kernel::Core<Linux> {
        &self.0.core
    }

    fn core_mut(&mut self) -> &mut wasmshim_kernel::Core<Linux> {
        &mut self.0.core
    }

    fn finished(&self) -> bool {
        self.0.init_exit.is_some() || self.0.reboot.is_some()
    }

    fn observer(&mut self) -> Option<&mut wasmshim_kernel::observe::Observer> {
        Some(&mut self.0.observer)
    }

    fn process_of(&self, tid: Tid) -> Option<u32> {
        self.0.core.tasks.get(&tid).map(|_| self.0.pid_of(tid))
    }

    fn symbolize(&mut self, tid: Tid, pc: u64) -> Option<String> {
        let pid = self.0.pid_of(tid);
        self.0.symbolize_pc(pid, pc)
    }

    fn source_line(&mut self, tid: Tid, pc: u64) -> Option<(String, u32, bool)> {
        let pid = self.0.pid_of(tid);
        self.0.source_line_at(pid, pc)
    }

    /// The kernel itself, for a debugger at a stop (it downcasts to [`Kernel`] and uses
    /// [`crate::debug`]).
    fn as_any(&mut self) -> Option<&mut dyn core::any::Any> {
        Some(&mut *self.0)
    }

    fn space(&self, tid: Tid) -> Option<Rc<RefCell<AddressSpace>>> {
        let pid = self.0.core.tasks.get(&tid)?.pid;
        Some(self.0.procs.get(&pid)?.mm.clone())
    }

    fn syscall(&mut self, tid: Tid, frame: SyscallFrame, host: &mut dyn Host) -> Flow {
        self.0.as_thread(tid, |k| {
            if k.seccomp_on
                && let Some(flow) = k.seccomp_entry(tid, &frame, host)
            {
                return flow;
            }
            if k.refusals.is_none() {
                return k.dispatch(tid, frame, host);
            }
            k.refusals_enter(k.arch.sysno(frame.number).map_or("syscall", |s| s.name()));
            let flow = k.dispatch(tid, frame, host);
            for line in k.refusals_leave() {
                host.diag(&line);
            }
            flow
        })
    }

    fn fault(&mut self, tid: Tid, fault: Fault, host: &mut dyn Host) {
        self.0.as_thread(tid, |k| k.fault_signal(tid, fault, host));
    }

    fn exit_thread(&mut self, tid: Tid, code: i32) {
        self.0.as_thread(tid, |k| k.exit_thread(tid, code));
    }

    fn exit_group(&mut self, tid: Tid, code: i32) {
        if let Some(pid) = self.0.core.tasks.get(&tid).map(|t| t.pid) {
            self.0.exit_process(pid, ExitStatus::Code(code as u8));
        }
    }

    fn futex_timeout(&self) -> u64 {
        Errno::ETIMEDOUT.ret()
    }

    fn on_run(&mut self) {
        self.0.collect_network_changes();
    }

    fn expire(&mut self, now: u64) {
        self.0.expire_itimers(now);
        self.0.expire_posix_timers(now);
        self.0.expire_vblanks(now);
        #[cfg(feature = "evdev")]
        self.0.expire_input(now);
        self.0.expire_typed(now);
        #[cfg(feature = "drm")]
        self.0.expire_drm(now);
    }

    fn next_deadline(&self) -> Option<u64> {
        self.0
            .next_itimer()
            .into_iter()
            .chain(self.0.next_posix_timer())
            .chain(self.0.next_vblank())
            .chain(self.0.next_display())
            .chain(self.0.next_input_deadline())
            .chain(self.0.next_typed())
            .min()
    }

    fn before_run(&mut self, tid: Tid, host: &mut dyn Host) -> bool {
        if self.0.cgroup_park(tid) {
            return false;
        }
        self.0.as_thread(tid, |k| k.deliver_signals(tid, host))
    }

    fn after_syscall(&mut self, host: &mut dyn Host) {
        self.0.dispatch_fs_events();
        self.0.flush_console(host);
        self.0.flush_kmsg_console(host);
    }

    fn describe(&self, number: u64) -> Option<(&'static str, usize)> {
        self.0
            .arch
            .sysno(number)
            .map(|s| (s.name(), crate::syscall::nargs(s)))
    }

    /// `[pid]`, or `[pid:tid]` for threads other than a process's first.
    fn label(&self, tid: Tid) -> String {
        let pid = self.0.pid_of(tid);
        if tid == pid {
            format!("{pid}")
        } else {
            format!("{pid}:{tid}")
        }
    }

    fn show_error(&self, ret: u64) -> Option<String> {
        Errno::from_ret(ret).map(|e| format!("-1 {e:?}"))
    }
}

#[cfg(test)]
#[path = "kernel_tests.rs"]
mod tests;
