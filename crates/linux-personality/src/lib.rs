//! A Linux userspace personality: the Linux *application* ABI implemented as a library.
//!
//! It knows what Linux means (processes, threads, file descriptors, the VFS, memory maps,
//! signals) but not how guest code executes: it sees [`wasmshim_cpu::SyscallFrame`]s and a
//! [`wasmshim_cpu::GuestMemory`], never ISA registers. Execution engines plug in through
//! [`Frontend`]; clocks, entropy and stdio come from the embedder through [`Host`].
//!
//! ```text
//!   Kernel::spawn(path, argv, envp)      load an ELF from the VFS into a fresh address space
//!   loop { match Kernel::run(&mut host) {
//!       RunStatus::Exited(status) => break,
//!       RunStatus::Wait { until }  => advance virtual time to `until`, then run again,
//!   } }
//! ```
//!
//! Everything is deterministic: the scheduler switches threads after a fixed number of
//! retired instructions, and all time and randomness come from the [`Host`].

#![deny(unsafe_code)]

mod arch;
#[cfg(feature = "ashmem")]
mod ashmem;
#[cfg(feature = "binder")]
mod binder;
mod block;
#[cfg(feature = "bpf")]
mod bpf;
#[cfg(feature = "bpf")]
mod bpf_hooks;
mod caps;
mod cgroupfs;
mod checkpoint;
mod dac;
pub mod debug;
pub mod devices;
#[cfg(feature = "drm")]
mod drm;
#[cfg(feature = "erofs")]
mod erofs;
mod exec;
#[cfg(feature = "ext4")]
mod ext4;
mod fd;
mod host;
#[cfg(feature = "evdev")]
mod input;
mod ipc;
mod kconfig;
mod kernel;
mod kmsg;
mod locks;
#[cfg(any(feature = "ext4", feature = "erofs"))]
mod loopfs;
mod memdisk;
mod meminfo;
mod mm;
mod mntns;
pub mod net;
mod netstate;
#[cfg(feature = "netfilter")]
mod nflog;
mod objects;
mod pipe;
mod procfs;
mod procmem;
mod refusals;
mod seccomp;
#[cfg(feature = "selinux")]
mod selinux;
mod shm;
mod siginfo;
mod signal;
mod symbols;
mod syscall;
mod sysdev;
mod sysfs;
mod sysnet;
mod task;
mod typed;
mod uaccess;
pub mod vfs;
mod walk;

pub use arch::Arch;
pub use checkpoint::{SNAPSHOT_KIND, SNAPSHOT_VERSION, Snapshot, features};
pub use host::{Blob, BlobError, Frontend, Host, MemoryCounts};
pub use kernel::{Config, ExitStatus, Kernel, Limits, Pid, Reboot, RunStatus, Spawn, SpawnError};
pub use memdisk::{DISK_BOOT_DEVICE, DiskPartition};
pub use meminfo::parse_memory;
pub use mm::SIGTRAMP;
pub use objects::netlink::NetInterface;
pub use objects::tty::{ConsoleDecoder, ConsoleEvent, READING_HINT};
/// The input devices' own crate: what a device says of itself ([`evdev::Capabilities`]) and its
/// events ([`evdev::Event`]), for [`Kernel::attach_input`] and the frames it is sent.
#[cfg(feature = "evdev")]
pub use wasmshim_linux_evdev as evdev;
