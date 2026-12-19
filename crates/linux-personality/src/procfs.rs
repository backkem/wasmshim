//! `/proc`, generated from live kernel state.
//!
//! A path that enters a proc mount goes on here (`walk.rs`), as the generator's key
//! (`/proc/<pid>/...`); [`Kernel::proc_lookup`] produces the node a key names, and the magic
//! links `fd/<n>`, `cwd`, `root` and `exe` lead the walk to what they stand for.
//! A file's contents are generated once, when it is opened (a snapshot, as most Linux proc files
//! behave for one `read` loop). `self` and `thread-self` resolve to the caller.

use std::fmt::Write as _;
use std::net::IpAddr;

use wasmshim_cpu::Perms;
use wasmshim_kernel::checkpoint::{Ckpt, CkptError, Reader, Writer};
use wasmshim_linux_abi::Errno;
use wasmshim_linux_abi::consts::{dtype, mode};
use wasmshim_linux_abi::structs::Stat;

use crate::Host;
use crate::fd::FileKind;
use crate::kernel::{Kernel, Pid, ThreadState, Tid};
use crate::mm::VmaKind;
use crate::objects::netlink::{self, NetInterface};
use crate::vfs::Loc;
use crate::walk::{GenLoc, MagicLink};

/// A generated node.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProcNode {
    /// A directory and its entries (name, `d_type`).
    Dir(Vec<(Vec<u8>, u8)>),
    /// A file and its contents.
    File(Vec<u8>),
    /// A symlink and its target.
    Link(Vec<u8>),
}

/// `st_dev` of procfs.
pub(crate) const PROC_DEV: u64 = 0x16;

/// `st_dev` of sysfs.
pub(crate) const SYS_DEV: u64 = 0x15;

/// A generated file whose writes change the kernel: a setting (proc(5), `/proc/sys`) or an
/// interface file of the cgroup hierarchy ([`crate::cgroupfs`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ctl {
    /// `/proc/sys/fs/mount-max`: the most mounts the tree holds.
    MountMax,
    /// `/proc/sys/vm/mmap_rnd_bits`.
    MmapRndBits,
    /// `/proc/sys/kernel/kptr_restrict`.
    KptrRestrict,
    /// `/proc/sys/kernel/dmesg_restrict`.
    DmesgRestrict,
    /// `/proc/kmsg`: the kernel's log, read from the position its readers share
    /// ([`crate::kmsg`]); it takes no writes (`EIO`).
    Kmsg,
    /// A setting of bpf(2) (`kernel.unprivileged_bpf_disabled`, `net.core.bpf_jit_*`).
    #[cfg(feature = "bpf")]
    Bpf(crate::bpf::BpfCtl),
    /// `/proc/<pid>/oom_score_adj` (and the same file under each of its threads).
    OomScoreAdj {
        /// The process.
        pid: Pid,
    },
    /// `/proc/<pid>/comm` (the process's first thread) or `/proc/<pid>/task/<tid>/comm`.
    Comm {
        /// The thread.
        tid: Tid,
    },
    /// An interface file of a cgroup, open: its group and file, and how many of the file's
    /// events it had seen at its last read.
    Cgroup {
        group: wasmshim_linux_cgroup::GroupId,
        file: wasmshim_linux_cgroup::File,
        seen: u64,
    },
    /// A device's `uevent` in `/sys` ([`crate::sysdev`]), by its kind and number.
    Uevent { block: bool, rdev: (u32, u32) },
    /// Input device `n`'s own `uevent` (`input<n>`, which has no number; [`crate::input`]).
    #[cfg(feature = "evdev")]
    InputUevent { n: u32 },
    /// Loop device `n`'s `queue/scheduler`.
    Scheduler { n: u32 },
    /// Loop device `n`'s `queue/nr_requests`.
    NrRequests { n: u32 },
    /// A file of `/proc/pressure`, open: whether it is `memory`'s (the one that stalls), and
    /// the trigger written to this description, if one was.
    Pressure {
        memory: bool,
        trigger: Option<crate::meminfo::Trigger>,
    },
}

impl Ctl {
    /// Whether a /proc file by `key` (or the path it was opened by) is a process's `mounts`
    /// or `mountinfo`, whose `poll` reports the mount table's changes (proc(5)).
    pub(crate) fn watches_mounts(key: &[u8]) -> bool {
        let last = key.rsplit(|&b| b == b'/').next().unwrap_or_default();
        last == b"mounts" || last == b"mountinfo"
    }

    /// The setting generated file `key` is, if it is one.
    pub(crate) fn of(key: &[u8]) -> Option<Self> {
        match key {
            b"/proc/sys/fs/mount-max" => Some(Self::MountMax),
            b"/proc/sys/vm/mmap_rnd_bits" => Some(Self::MmapRndBits),
            b"/proc/sys/kernel/kptr_restrict" => Some(Self::KptrRestrict),
            b"/proc/sys/kernel/dmesg_restrict" => Some(Self::DmesgRestrict),
            b"/proc/kmsg" => Some(Self::Kmsg),
            b"/proc/pressure/cpu" | b"/proc/pressure/io" => Some(Self::Pressure {
                memory: false,
                trigger: None,
            }),
            b"/proc/pressure/memory" => Some(Self::Pressure {
                memory: true,
                trigger: None,
            }),
            #[cfg(feature = "bpf")]
            k if crate::bpf::BpfCtl::of(k).is_some() => crate::bpf::BpfCtl::of(k).map(Self::Bpf),
            _ => {
                let parts: Vec<&[u8]> = components(key.strip_prefix(b"/proc")?).collect();
                match parts.as_slice() {
                    [pid, b"oom_score_adj"] | [pid, b"task", _, b"oom_score_adj"] => {
                        Some(Self::OomScoreAdj { pid: decimal(pid)? })
                    }
                    [pid, b"comm"] => Some(Self::Comm { tid: decimal(pid)? }),
                    [_, b"task", tid, b"comm"] => Some(Self::Comm { tid: decimal(tid)? }),
                    _ => None,
                }
            }
        }
    }

    /// Writes it for a checkpoint.
    pub(crate) fn save(self, w: &mut Writer) {
        match self {
            Self::MountMax => 0u8.save(w),
            Self::Cgroup { group, file, seen } => {
                1u8.save(w);
                (group.raw(), file.code(), seen).save(w);
            }
            Self::MmapRndBits => 2u8.save(w),
            Self::KptrRestrict => 3u8.save(w),
            Self::OomScoreAdj { pid } => {
                4u8.save(w);
                pid.save(w);
            }
            Self::Uevent { block, rdev } => {
                5u8.save(w);
                (block, rdev).save(w);
            }
            #[cfg(feature = "evdev")]
            Self::InputUevent { n } => {
                12u8.save(w);
                n.save(w);
            }
            Self::Scheduler { n } => {
                6u8.save(w);
                n.save(w);
            }
            Self::NrRequests { n } => {
                7u8.save(w);
                n.save(w);
            }
            #[cfg(feature = "bpf")]
            Self::Bpf(c) => {
                8u8.save(w);
                c.code().save(w);
            }
            Self::DmesgRestrict => 9u8.save(w),
            Self::Kmsg => 10u8.save(w),
            Self::Pressure { memory, trigger } => {
                11u8.save(w);
                memory.save(w);
                trigger.map(|t| (t.full, t.threshold, t.window)).save(w);
            }
            Self::Comm { tid } => {
                13u8.save(w);
                tid.save(w);
            }
        }
    }

    /// Reads what [`Ctl::save`] wrote. A group no longer there is taken: its file is one
    /// left open after `rmdir`.
    pub(crate) fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        match u8::load(r)? {
            0 => Ok(Self::MountMax),
            1 => {
                let (group, code, seen): (u32, u8, u64) = Ckpt::load(r)?;
                let file = wasmshim_linux_cgroup::File::from_code(code)
                    .ok_or_else(|| CkptError::new("a bad cgroup file"))?;
                Ok(Self::Cgroup {
                    group: wasmshim_linux_cgroup::GroupId::from_raw(group),
                    file,
                    seen,
                })
            }
            2 => Ok(Self::MmapRndBits),
            3 => Ok(Self::KptrRestrict),
            4 => Ok(Self::OomScoreAdj {
                pid: Ckpt::load(r)?,
            }),
            5 => {
                let (block, rdev) = Ckpt::load(r)?;
                Ok(Self::Uevent { block, rdev })
            }
            6 => Ok(Self::Scheduler { n: Ckpt::load(r)? }),
            #[cfg(feature = "evdev")]
            12 => Ok(Self::InputUevent { n: Ckpt::load(r)? }),
            7 => Ok(Self::NrRequests { n: Ckpt::load(r)? }),
            #[cfg(feature = "bpf")]
            8 => crate::bpf::BpfCtl::from_code(u8::load(r)?)
                .map(Self::Bpf)
                .ok_or_else(|| CkptError::new("a bad setting of bpf")),
            13 => Ok(Self::Comm {
                tid: Ckpt::load(r)?,
            }),
            9 => Ok(Self::DmesgRestrict),
            10 => Ok(Self::Kmsg),
            11 => {
                let memory = Ckpt::load(r)?;
                let t: Option<(bool, u64, u64)> = Ckpt::load(r)?;
                Ok(Self::Pressure {
                    memory,
                    trigger: t.map(|(full, threshold, window)| crate::meminfo::Trigger {
                        full,
                        threshold,
                        window,
                    }),
                })
            }
            _ => Err(CkptError::new("a bad setting")),
        }
    }
}

/// A written decimal integer, as a `/proc/sys` setting takes it: blanks around it, a newline
/// after it; anything else is `EINVAL`.
pub(crate) fn written_int(data: &[u8]) -> Result<i64, Errno> {
    let text = std::str::from_utf8(data).map_err(|_| Errno::EINVAL)?;
    text.trim().parse::<i64>().map_err(|_| Errno::EINVAL)
}

/// What `oom_score_adj` may hold (proc(5)).
pub(crate) const OOM_SCORE_ADJ: std::ops::RangeInclusive<i32> = -1000..=1000;

/// `vm.mmap_rnd_bits`' bounds: the architecture's least and most bits of randomness in a
/// mapping's base. These are arm64's with 4 KiB pages and 48-bit addresses
/// (`ARCH_MMAP_RND_BITS_MIN` and `_MAX`; from knowledge, unchecked).
const MMAP_RND_BITS: std::ops::RangeInclusive<u32> = 18..=33;

/// `kernel.kptr_restrict`'s values: 0, 1 or 2 (Documentation/admin-guide/sysctl/kernel.rst).
const KPTR_RESTRICT: std::ops::RangeInclusive<u32> = 0..=2;

/// `kernel.dmesg_restrict`'s values: 0 or 1 (the same document).
const DMESG_RESTRICT: std::ops::RangeInclusive<u32> = 0..=1;

/// Settings of `/proc/sys` that are kept as written and read back, each within its bounds. The
/// first two change nothing the machine does: it places mappings without a random offset and
/// shows no kernel addresses whatever they say. `dmesg_restrict` decides who reads the whole
/// log, by `syslog(2)` and by an open of `/dev/kmsg` to read ([`crate::kmsg`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Sysctl {
    /// `vm.mmap_rnd_bits`: its least value at boot (Linux's default, `ARCH_MMAP_RND_BITS`,
    /// is the minimum unless a build says otherwise; from knowledge, unchecked).
    pub mmap_rnd_bits: u32,
    /// `kernel.kptr_restrict`: 0 at boot.
    pub kptr_restrict: u32,
    /// `kernel.dmesg_restrict`: 0 at boot (a kernel built without
    /// `CONFIG_SECURITY_DMESG_RESTRICT`).
    pub dmesg_restrict: u32,
}

impl Default for Sysctl {
    fn default() -> Self {
        Self {
            mmap_rnd_bits: *MMAP_RND_BITS.start(),
            kptr_restrict: 0,
            dmesg_restrict: 0,
        }
    }
}

impl Sysctl {
    /// Writes them for a checkpoint.
    pub(crate) fn save(&self, w: &mut Writer) {
        (self.mmap_rnd_bits, self.kptr_restrict, self.dmesg_restrict).save(w);
    }

    /// Reads what [`Sysctl::save`] wrote: values out of their bounds are refused.
    pub(crate) fn load(r: &mut Reader<'_>) -> Result<Self, CkptError> {
        let (mmap_rnd_bits, kptr_restrict, dmesg_restrict) = Ckpt::load(r)?;
        if !MMAP_RND_BITS.contains(&mmap_rnd_bits)
            || !KPTR_RESTRICT.contains(&kptr_restrict)
            || !DMESG_RESTRICT.contains(&dmesg_restrict)
        {
            return Err(CkptError::new("a setting out of its bounds"));
        }
        Ok(Self {
            mmap_rnd_bits,
            kptr_restrict,
            dmesg_restrict,
        })
    }
}

/// A written integer within `range`, as `proc_dointvec_minmax` takes one: `EINVAL` outside.
fn written_in(data: &[u8], range: std::ops::RangeInclusive<u32>) -> Result<u32, Errno> {
    u32::try_from(written_int(data)?)
        .ok()
        .filter(|n| range.contains(n))
        .ok_or(Errno::EINVAL)
}

/// `/proc/cgroups`: the controllers built in, one line each after the header, with the
/// hierarchy each is bound to, the groups of that hierarchy and whether it is enabled. `pids`,
/// the one controller here, is bound to the unified hierarchy, which has no number (0), so
/// its count is that hierarchy's groups, the root among them (Linux 6.18's format; gk).
fn cgroups_text(groups: usize) -> String {
    format!("#subsys_name\thierarchy\tnum_cgroups\tenabled\npids\t0\t{groups}\t1\n")
}

/// The files of `/proc/pressure` (PSI, Documentation/accounting/psi.rst): one a resource.
/// Linux with interrupt time accounting has `irq` too; not here.
const PRESSURE: [&str; 3] = ["cpu", "io", "memory"];

/// What `cpu` and `io` read: no stall, ever. Nothing here measures the time a task waits for a
/// processor or a device, so every average and total is 0, `full` as `some` (the system-wide `full` of
/// `cpu` is 0 on Linux too).
const PRESSURE_TEXT: &str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n\
                             full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n";

/// The least and most window of a pressure trigger, in microseconds (Linux 6.18's
/// `psi_trigger_create`; gk).
const PRESSURE_WINDOW: std::ops::RangeInclusive<u64> = 500_000..=10_000_000;

/// The multiple of a trigger's window a writer without `CAP_SYS_RESOURCE` must give (the same;
/// gk).
const PRESSURE_UNPRIVILEGED_WINDOW: u64 = 2_000_000;

/// Checks a trigger written to a pressure file, as Linux reads one: of the first 32 bytes, the
/// last is dropped (Linux puts its NUL there, so a writer ends its line with a newline or a
/// NUL), and what is left up to a NUL is `some` or `full`, a stall threshold and a window in
/// microseconds: the window from 0.5 to 10 s, a whole number of 2 s for a writer that is not
/// `privileged`, the threshold more than 0 and at most the window. Anything after them is
/// ignored. `EINVAL` else (and for a number past `u64`). A trigger of `cpu` and `io` never fires:
/// nothing here stalls for them; of `memory`, see [`crate::meminfo`].
pub(crate) fn pressure_trigger(
    data: &[u8],
    privileged: bool,
) -> Result<crate::meminfo::Trigger, Errno> {
    let buf = data.get(..data.len().min(32)).unwrap_or_default();
    let buf = buf.get(..buf.len().saturating_sub(1)).unwrap_or_default();
    let buf = buf.split(|&b| b == 0).next().unwrap_or_default();
    let full = buf.starts_with(b"full");
    let mut rest = buf
        .strip_prefix(b"some")
        .or_else(|| buf.strip_prefix(b"full"))
        .ok_or(Errno::EINVAL)?;
    let mut number = || -> Result<u64, Errno> {
        let start = rest
            .iter()
            .position(|b| !b.is_ascii_whitespace())
            .unwrap_or(rest.len());
        let digits = rest
            .get(start..)
            .unwrap_or_default()
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        let text = rest.get(start..start + digits).unwrap_or_default();
        rest = rest.get(start + digits..).unwrap_or_default();
        std::str::from_utf8(text)
            .ok()
            .and_then(|t| t.parse().ok())
            .ok_or(Errno::EINVAL)
    };
    let threshold = number()?;
    let window = number()?;
    if !PRESSURE_WINDOW.contains(&window)
        || (!privileged && window % PRESSURE_UNPRIVILEGED_WINDOW != 0)
        || threshold == 0
        || threshold > window
    {
        return Err(Errno::EINVAL);
    }
    Ok(crate::meminfo::Trigger {
        full,
        threshold,
        window,
    })
}

impl Kernel {
    /// A write of `data` by `tid` to `ctl`.
    pub(crate) fn ctl_write(&mut self, tid: Tid, ctl: Ctl, data: &[u8]) -> Result<(), Errno> {
        match ctl {
            Ctl::Cgroup { group, file, .. } => return self.cgroup_write(tid, group, file, data),
            Ctl::MountMax => {
                let n = written_int(data)?;
                if !(1..=i64::from(i32::MAX)).contains(&n) {
                    return Err(Errno::EINVAL);
                }
                self.vfs.mount_max = n as u64;
            }
            Ctl::MmapRndBits => self.sysctl.mmap_rnd_bits = written_in(data, MMAP_RND_BITS)?,
            // Only a writer with `CAP_SYS_ADMIN` changes it (`proc_dointvec_minmax_sysadmin`;
            // from knowledge, unchecked).
            Ctl::KptrRestrict => {
                if !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN) {
                    return Err(Errno::EPERM);
                }
                self.sysctl.kptr_restrict = written_in(data, KPTR_RESTRICT)?;
            }
            // The same (Linux 6.18 was seen to refuse a writer without it, `EPERM`).
            Ctl::DmesgRestrict => {
                if !self.capable(tid, wasmshim_linux_abi::consts::capability::CAP_SYS_ADMIN) {
                    return Err(Errno::EPERM);
                }
                self.sysctl.dmesg_restrict = written_in(data, DMESG_RESTRICT)?;
            }
            // proc has no write for it (Linux 6.18: `EIO`).
            Ctl::Kmsg => return Err(Errno::EIO),
            Ctl::OomScoreAdj { pid } => self.oom_score_adj_write(tid, pid, data)?,
            Ctl::Comm { tid: of } => self.comm_write(tid, of, data)?,
            Ctl::Uevent { block, rdev } => self.uevent_write(block, rdev, data)?,
            #[cfg(feature = "evdev")]
            Ctl::InputUevent { n } => self.input_uevent_write(n, data)?,
            Ctl::Scheduler { n } => self.scheduler_write(n, data)?,
            Ctl::NrRequests { n } => self.nr_requests_write(n, data)?,
            // One trigger a description (`EBUSY` for a second); the writer's `CAP_SYS_RESOURCE`
            // decides what window it may ask, where Linux asks the opener's.
            Ctl::Pressure { trigger, .. } => {
                if trigger.is_some() {
                    return Err(Errno::EBUSY);
                }
                let privileged = self.capable(
                    tid,
                    wasmshim_linux_abi::consts::capability::CAP_SYS_RESOURCE,
                );
                pressure_trigger(data, privileged)?;
            }
            #[cfg(feature = "bpf")]
            Ctl::Bpf(c) => self.bpf_ctl_write(tid, c, data)?,
        }
        Ok(())
    }

    /// What the generated file at `key` reads now, made again by the generator that made it at
    /// open: a read from a description's start sees the state as it is then, as Linux's handlers
    /// make their text at each read from the start. `None` when the key is no longer a file. A
    /// process that has gone reads as [`gone_reading`] says. A cgroup's file is read by
    /// [`Kernel::cgroup_reading`].
    pub(crate) fn proc_reading(
        &mut self,
        key: &[u8],
        host: &mut dyn Host,
    ) -> Result<Option<Vec<u8>>, Errno> {
        let node = match self.proc_random(key, host) {
            Some(node) => Ok(node),
            None => self.proc_lookup(key, host.monotonic_ns(), host.realtime_ns()),
        };
        match node {
            Ok(ProcNode::File(data)) => Ok(Some(data)),
            Ok(_) => Ok(None),
            Err(Errno::ENOENT) => gone_reading(key),
            Err(e) => Err(e),
        }
    }

    /// A write to `/proc/<pid>/oom_score_adj` (proc(5)): a decimal integer from -1000 to 1000
    /// (`EINVAL` else). Without `CAP_SYS_RESOURCE` it may not go below the last value set by a
    /// writer holding it (`EACCES`); a writer holding it sets that floor too (from knowledge,
    /// unchecked: Linux's floor starts at 0 and `fork` copies it). A process that has gone is
    /// `ESRCH`. Linux sets the same value on every process sharing the address space (a child
    /// of `vfork` before its `execve`); here only the process the file names takes it.
    fn oom_score_adj_write(&mut self, tid: Tid, pid: Pid, data: &[u8]) -> Result<(), Errno> {
        let pid = self.thread_dir(pid).unwrap_or(pid);
        let n = i32::try_from(written_int(data)?).map_err(|_| Errno::EINVAL)?;
        if !OOM_SCORE_ADJ.contains(&n) {
            return Err(Errno::EINVAL);
        }
        let floor = self.procs.get(&pid).ok_or(Errno::ESRCH)?.oom_score_adj_min;
        let privileged = self.capable(
            tid,
            wasmshim_linux_abi::consts::capability::CAP_SYS_RESOURCE,
        );
        if n < floor && !privileged {
            return Err(Errno::EACCES);
        }
        let p = self.procs.get_mut(&pid).ok_or(Errno::ESRCH)?;
        p.oom_score_adj = n;
        if privileged {
            p.oom_score_adj_min = n;
        }
        Ok(())
    }

    /// A write of `data` by `tid` to thread `of`'s `comm`: a thread of the writer's own process
    /// takes the first 15 bytes as its name, a newline included, and an empty write empties it;
    /// another process's thread is `EINVAL` (proc(5): a thread names any thread of its group
    /// this way; the rest Linux 6.12 seen).
    fn comm_write(&mut self, tid: Tid, of: Tid, data: &[u8]) -> Result<(), Errno> {
        if self.pid_of(of) != self.pid_of(tid) {
            return Err(Errno::EINVAL);
        }
        self.set_thread_name(of, &data[..data.len().min(15)]);
        Ok(())
    }

    /// The process whose thread `n` is, when `n` names a live thread that is not its process's
    /// first: `/proc/<n>` is then that thread's view of its process (`/proc/<pid>/task/<n>`,
    /// but its `task` the process's), as Linux resolves any thread's id there though its listing
    /// shows processes only (Linux 6.12 seen).
    pub(crate) fn thread_dir(&self, n: Tid) -> Option<Pid> {
        if self.procs.contains_key(&n) {
            return None;
        }
        let pid = self.core.tasks.get(&n)?.pid;
        self.procs.get(&pid)?.threads.contains(&n).then_some(pid)
    }

    /// `key` with `/proc/<n>/` of a thread that is not its process's first
    /// ([`Kernel::thread_dir`]) written as `/proc/<pid>/task/<n>/`, and its `task` as the
    /// process's.
    fn thread_key(&self, key: &[u8]) -> Option<Vec<u8>> {
        let parts: Vec<&[u8]> = components(key).collect();
        let [proc, n, rest @ ..] = parts.as_slice() else {
            return None;
        };
        if *proc != b"proc" {
            return None;
        }
        let n: Tid = decimal(n)?;
        let pid = self.thread_dir(n)?;
        let mut out = format!("/proc/{pid}").into_bytes();
        if rest.first() != Some(&&b"task"[..]) {
            out.extend_from_slice(format!("/task/{n}").as_bytes());
        }
        for r in rest {
            out.push(b'/');
            out.extend_from_slice(r);
        }
        Some(out)
    }

    /// The owner of process `pid`'s files under `/proc/<pid>` (but its directories of mode
    /// 0555): its effective user while it is dumpable, root while it is not. `pid` may be a
    /// thread's own id ([`Kernel::thread_dir`]).
    pub(crate) fn pid_file_owner(&self, pid: Pid) -> Option<(u32, u32)> {
        let pid = self.thread_dir(pid).unwrap_or(pid);
        let p = self.procs.get(&pid)?;
        Some(if p.dumpable {
            (p.creds.euid, p.creds.egid)
        } else {
            (0, 0)
        })
    }

    /// Whether `tid` may open a file of mode 0644 in process `pid`'s directory to write: its
    /// file system user owns it ([`Kernel::pid_file_owner`]), or it holds `CAP_DAC_OVERRIDE`
    /// (capabilities(7)). `CAP_DAC_READ_SEARCH` and `CAP_FOWNER` do not do (Linux 6.12 seen).
    fn may_write_pid_file(&self, tid: Tid, pid: Pid) -> bool {
        let Some((owner, _)) = self.pid_file_owner(pid) else {
            return false;
        };
        self.creds(tid).fsuid == owner
            || self
                .thread_caps(tid)
                .has(wasmshim_linux_abi::consts::capability::CAP_DAC_OVERRIDE)
    }

    /// What generated file `key` is, if its writes change the kernel.
    pub(crate) fn ctl_of(&self, key: &[u8]) -> Option<Ctl> {
        match self.cgroup_node(key) {
            Some(Ok(crate::cgroupfs::Node::File(g, f))) => Some(self.cgroup_ctl(g, f)),
            Some(_) => None,
            None if key.starts_with(b"/sys/") => self.sysdev_ctl(key),
            None => Ctl::of(key),
        }
    }

    /// Whether `tid` may open generated file `ctl` with access `acc` (`O_ACCMODE`): any file
    /// for reading but `mmap_rnd_bits` (root's only, mode 0600), a setting, a device's `uevent`
    /// or a loop device's queue setting for writing as root (each mode 0644),
    /// a process's `oom_score_adj` or a thread's `comm` for writing as its owner or with
    /// `CAP_DAC_OVERRIDE` ([`Kernel::pid_file_owner`]), a cgroup interface file for either.
    /// `EACCES` else. A setting of `/proc/sys` is root's whatever the writer's capabilities
    /// (Linux 6.12 seen: `CAP_DAC_OVERRIDE` neither reads `mmap_rnd_bits` nor writes
    /// `kptr_restrict`); the `/sys` files keep root's check (not seen with a capability).
    pub(crate) fn ctl_may_open(&self, tid: Tid, ctl: Option<Ctl>, acc: u64) -> Result<(), Errno> {
        use wasmshim_linux_abi::consts::open::O_RDONLY;
        let euid = self.creds(tid).euid;
        match ctl {
            // cgroup gives every interface file a read and a write, which answer EINVAL for a
            // file without that use (Linux 6.12: cgroup.kill opened to read, cgroup.events to
            // write). Modes are not enforced here, as for every file.
            Some(Ctl::Cgroup { .. }) => Ok(()),
            Some(Ctl::MmapRndBits | Ctl::Kmsg) if euid != 0 => Err(Errno::EACCES),
            // Mode 0666: anyone may write a trigger (Linux 6.18; gk).
            Some(Ctl::Pressure { .. }) => Ok(()),
            _ if acc == O_RDONLY => Ok(()),
            Some(
                Ctl::MountMax
                | Ctl::MmapRndBits
                | Ctl::KptrRestrict
                | Ctl::DmesgRestrict
                | Ctl::Kmsg
                | Ctl::Uevent { .. }
                | Ctl::Scheduler { .. }
                | Ctl::NrRequests { .. },
            ) if euid == 0 => Ok(()),
            #[cfg(feature = "bpf")]
            Some(Ctl::Bpf(_)) if euid == 0 => Ok(()),
            #[cfg(feature = "evdev")]
            Some(Ctl::InputUevent { .. }) if euid == 0 => Ok(()),
            Some(Ctl::OomScoreAdj { pid }) if self.may_write_pid_file(tid, pid) => Ok(()),
            Some(Ctl::Comm { tid: of }) if self.may_write_pid_file(tid, self.pid_of(of)) => Ok(()),
            _ => Err(Errno::EACCES),
        }
    }

    /// `stat` of generated file `ctl` from what the generator gave (`st`).
    pub(crate) fn ctl_stat(&self, ctl: Option<Ctl>, st: Stat) -> Stat {
        match ctl {
            Some(
                Ctl::MountMax
                | Ctl::KptrRestrict
                | Ctl::DmesgRestrict
                | Ctl::OomScoreAdj { .. }
                | Ctl::Comm { .. }
                | Ctl::Uevent { .. }
                | Ctl::Scheduler { .. }
                | Ctl::NrRequests { .. },
            ) => Stat {
                mode: mode::S_IFREG | 0o644,
                ..st
            },
            #[cfg(feature = "evdev")]
            Some(Ctl::InputUevent { .. }) => Stat {
                mode: mode::S_IFREG | 0o644,
                ..st
            },
            Some(Ctl::MmapRndBits) => Stat {
                mode: mode::S_IFREG | 0o600,
                ..st
            },
            Some(Ctl::Kmsg) => Stat {
                mode: mode::S_IFREG | 0o400,
                ..st
            },
            Some(Ctl::Pressure { .. }) => Stat {
                mode: mode::S_IFREG | 0o666,
                ..st
            },
            #[cfg(feature = "bpf")]
            Some(Ctl::Bpf(c)) => Stat {
                mode: mode::S_IFREG
                    | if c == crate::bpf::BpfCtl::JitKallsyms {
                        0o600
                    } else {
                        0o644
                    },
                ..st
            },
            Some(Ctl::Cgroup { group, file, .. }) => self.cgroup_stat(group, Some(file), st),
            None => st,
        }
    }

    /// `stat` of `key` from what the generator gave (`st`) when it lies in a process's directory
    /// (`/proc/<pid>/...`, also under `task/<tid>/`): the entry's permission bits, and its owner.
    /// A directory of mode 0555 (the process's own, `task`, `fdinfo`, `attr`) belongs to the
    /// process's effective user and group; every other entry to them while the process is
    /// dumpable, to root while it is not. A descriptor's link has its file's access: 0500 read,
    /// 0300 write, 0700 both, none for `O_PATH`. Measured on Linux 6.18.
    pub(crate) fn pid_stat(&self, key: &[u8], st: Stat) -> Stat {
        if let Some(k) = self.thread_key(key) {
            return self.pid_stat(&k, st);
        }
        let parts: Vec<&[u8]> = components(key).collect();
        let [proc, pid, rest @ ..] = parts.as_slice() else {
            return st;
        };
        if *proc != b"proc" {
            return st;
        }
        let Some((pid, p)) = decimal::<Pid>(pid).and_then(|pid| Some((pid, self.procs.get(&pid)?)))
        else {
            return st;
        };
        let (thread, rest) = match rest {
            [task, t, more @ ..] if *task == b"task" => (decimal::<Tid>(t), more),
            _ => (None, rest),
        };
        let kind = st.mode & mode::S_IFMT;
        let bits = if kind == mode::S_IFDIR {
            match rest {
                [name] if *name == b"fd" => 0o500,
                [name] if *name == b"ns" => 0o511,
                _ => 0o555,
            }
        } else if kind == mode::S_IFLNK {
            match rest {
                [fd, n] if *fd == b"fd" => {
                    use wasmshim_linux_abi::consts::open::{O_ACCMODE, O_PATH, O_RDWR, O_WRONLY};
                    let table = self.proc_table(pid, thread);
                    let flags = decimal::<i32>(n)
                        .and_then(|n| table?.borrow().get(n).ok())
                        .map_or(0, |f| f.borrow().flags);
                    if flags & O_PATH != 0 {
                        0
                    } else {
                        match flags & O_ACCMODE {
                            O_WRONLY => 0o300,
                            O_RDWR => 0o700,
                            _ => 0o500,
                        }
                    }
                }
                _ => 0o777,
            }
        } else {
            match rest {
                [name]
                    if [
                        &b"environ"[..],
                        b"auxv",
                        b"io",
                        b"pagemap",
                        b"syscall",
                        b"stack",
                    ]
                    .contains(name) =>
                {
                    0o400
                }
                [name] if *name == b"mem" => 0o600,
                [name] if *name == b"comm" || *name == b"oom_score_adj" => 0o644,
                [name] if *name == b"timerslack_ns" => 0o666,
                [attr, name] if *attr == b"attr" && *name == b"prev" => 0o444,
                [attr, _] if *attr == b"attr" => 0o666,
                _ => 0o444,
            }
        };
        let (uid, gid) = if kind == mode::S_IFDIR && bits == 0o555 {
            (p.creds.euid, p.creds.egid)
        } else {
            self.pid_file_owner(pid).unwrap_or((0, 0))
        };
        Stat {
            mode: kind | bits,
            uid,
            gid,
            ..st
        }
    }

    /// `stat` of generated directory `key` from what the generator gave (`st`): a group's
    /// directory has its own mode and owner.
    pub(crate) fn gen_dir_stat(&self, key: &[u8], st: Stat) -> Stat {
        match self.cgroup_node(key) {
            Some(Ok(crate::cgroupfs::Node::Dir(g))) => self.cgroup_stat(g, None, st),
            _ => st,
        }
    }
}

/// The magic links of a process directory.
enum LinkName {
    Fd,
    Cwd,
    Root,
    Exe,
    NsMnt,
}

fn components(path: &[u8]) -> impl Iterator<Item = &[u8]> {
    path.split(|&b| b == b'/').filter(|c| !c.is_empty())
}

/// A number as `/proc` spells its pids and descriptors: decimal digits, no sign and no
/// leading zero (`name_to_int`, fs/proc/util.c).
pub(crate) fn decimal<T: std::str::FromStr>(name: &[u8]) -> Option<T> {
    if name.is_empty()
        || !name.iter().all(u8::is_ascii_digit)
        || (name.len() > 1 && name[0] == b'0')
    {
        return None;
    }
    std::str::from_utf8(name).ok()?.parse().ok()
}

fn fnv(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A version 4 UUID of 16 random bytes, as Linux's `generate_random_uuid` makes one: the
/// version in the top nibble of byte 6, the variant (`10`) in the top bits of byte 8.
pub(crate) fn uuid_v4(mut b: [u8; 16]) -> [u8; 16] {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}

/// Whether the generated file at `key` is made again at every read, wherever it starts:
/// `/proc/sys/kernel/random/uuid`, a new UUID at each (seen on Linux 6.12: two reads at offset 5
/// through one description differ). Every other file is made again from its start only.
pub(crate) fn made_at_every_read(key: &[u8]) -> bool {
    key == b"/proc/sys/kernel/random/uuid"
}

/// `status`'s lines from `VmPeak` to `HugetlbPages`, in Linux 6.12's form: each figure in kB
/// padded to 8. `VmPeak` is `VmSize` and `VmHWM` is `VmRSS`: no peak is kept (gk).
fn vm_lines(mm: &crate::mm::AddressSpace, exe: &[u8]) -> String {
    let u = crate::procmem::total(mm);
    let s = crate::procmem::sizes(mm, exe);
    let kb = |pages: u64| pages * 4;
    let mut out = String::new();
    for (name, v) in [
        ("VmPeak", s.size),
        ("VmSize", s.size),
        ("VmLck", 0),
        ("VmPin", 0),
        ("VmHWM", kb(u.rss)),
        ("VmRSS", kb(u.rss)),
        ("RssAnon", kb(u.anon)),
        ("RssFile", kb(u.file)),
        ("RssShmem", kb(u.shmem)),
        ("VmData", s.data),
        ("VmStk", s.stack),
        ("VmExe", s.exe),
        ("VmLib", s.lib),
        ("VmPTE", s.pte),
        ("VmSwap", 0),
        ("HugetlbPages", 0),
    ] {
        let _ = writeln!(out, "{name}:\t{v:>8} kB");
    }
    out
}

/// Where `execve` left a process's argument strings and environment strings in its memory:
/// the start of the arguments, their end (where the environment starts) and the environment's
/// end. `execve` puts the program's name at the top of the stack, ending at `STACK_TOP - 9`,
/// the environment below it and the arguments below that (`build_stack`), and the process keeps
/// how long the two were: so the environment ends after the last NUL below the name. `None`
/// when the memory there reads otherwise (a process that rewrote its program's name).
fn arg_area(mm: &crate::mm::AddressSpace, args: u64, env: u64) -> Option<(u64, u64, u64)> {
    const NAME_MAX: u64 = 4096;
    let name_end = crate::mm::STACK_TOP - 9;
    let mut below = vec![0u8; (NAME_MAX + 1) as usize];
    let from = name_end - NAME_MAX;
    mm.mem.read(from, &mut below).ok()?;
    if below.last() != Some(&0) {
        return None;
    }
    let nul = below[..below.len() - 1].iter().rposition(|&b| b == 0)? as u64;
    let env_end = from + nul + 1;
    let arg_end = env_end.checked_sub(env)?;
    let arg_start = arg_end.checked_sub(args)?;
    (arg_start >= crate::mm::STACK_TOP - crate::mm::STACK_SIZE)
        .then_some((arg_start, arg_end, env_end))
}

/// `/proc/<pid>/cmdline`: the process's argument area as its memory holds it now, as Linux reads
/// it: the whole area while its last byte is a NUL; once a program has written over that NUL
/// (a program that rewrites its argument area with a longer name), the string from the area's
/// start to its first NUL, which may run on into the environment. The arguments `execve` gave
/// where the area cannot be found or read.
fn cmdline_now(p: &crate::kernel::Process) -> Vec<u8> {
    let mm = p.mm.borrow();
    let Some((start, arg_end, env_end)) =
        arg_area(&mm, p.cmdline.len() as u64, p.environ.len() as u64)
    else {
        return p.cmdline.clone();
    };
    let mut area = vec![0u8; (arg_end - start) as usize];
    if mm.mem.read(start, &mut area).is_err() {
        return p.cmdline.clone();
    }
    if area.last().is_none_or(|&b| b == 0) {
        return area;
    }
    if let Some(i) = area.iter().position(|&b| b == 0) {
        area.truncate(i + 1);
        return area;
    }
    let mut env = vec![0u8; (env_end - arg_end) as usize];
    if mm.mem.read(arg_end, &mut env).is_ok() {
        match env.iter().position(|&b| b == 0) {
            Some(i) => area.extend_from_slice(&env[..=i]),
            None => area.extend_from_slice(&env),
        }
    }
    area
}

/// The pages of address space `mm` that hold bytes: those written or filled from their file, and
/// every page of a shared mapping (gk: Linux counts only the pages of one a process touched). A
/// page never touched, read as zeros or not yet read from its file is not counted. `statm`'s
/// resident, `stat`'s rss and `status`'s `VmRSS`.
fn resident_pages(mm: &crate::mm::AddressSpace) -> u64 {
    let mut own = 0u64;
    let shared = mm.mem.census(&mut |_| own += 1).unwrap_or(0);
    own + shared
}

/// What a file of a process that has gone reads from its start, as Linux 6.12 was seen to
/// (a description opened while it lived, read again after it was reaped): `mounts` and
/// `mountinfo` still read the table (Linux holds the namespace from the open; here, what the
/// description read last, as the namespace is not kept), `auxv` the bytes it had, `environ`
/// nothing, and every other file `ESRCH`. `Ok(None)` keeps what the description read last.
fn gone_reading(key: &[u8]) -> Result<Option<Vec<u8>>, Errno> {
    let parts: Vec<&[u8]> = components(key).collect();
    let file = match parts.as_slice() {
        [_, pid, rest @ ..] if decimal::<Pid>(pid).is_some() => match rest {
            [b"task", _, file] | [file] => *file,
            _ => return Err(Errno::ESRCH),
        },
        _ => return Err(Errno::ENOENT),
    };
    match file {
        b"mounts" | b"mountinfo" | b"auxv" => Ok(None),
        b"environ" => Ok(Some(Vec::new())),
        _ => Err(Errno::ESRCH),
    }
}

/// A UUID as `/proc/sys/kernel/random` shows it: `%pU`, lower case, and a newline.
fn uuid_text(b: &[u8; 16]) -> String {
    let mut s = String::with_capacity(37);
    for (i, byte) in b.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            s.push('-');
        }
        let _ = write!(s, "{byte:02x}");
    }
    s.push('\n');
    s
}

impl Kernel {
    /// At the open of `/proc/sys/kernel/random/boot_id` or `uuid`: the boot's id, drawn at its
    /// first read and kept, or a new UUID for each open of `uuid`, as Linux's `proc_do_uuid`.
    /// Other paths draw nothing.
    pub(crate) fn proc_random(&mut self, path: &[u8], host: &mut dyn Host) -> Option<ProcNode> {
        let text = std::str::from_utf8(path).ok()?;
        let parts: Vec<&str> = text.split('/').filter(|c| !c.is_empty()).skip(1).collect();
        match parts.as_slice() {
            ["sys", "kernel", "random", "boot_id"] => {
                let id = *self.boot_id.get_or_insert_with(|| {
                    let mut b = [0; 16];
                    host.random(&mut b);
                    uuid_v4(b)
                });
                Some(ProcNode::File(uuid_text(&id).into_bytes()))
            }
            ["sys", "kernel", "random", "uuid"] => {
                let mut b = [0; 16];
                host.random(&mut b);
                Some(ProcNode::File(uuid_text(&uuid_v4(b)).into_bytes()))
            }
            _ => None,
        }
    }
}

fn dir(names: &[&str]) -> ProcNode {
    ProcNode::Dir(
        names
            .iter()
            .map(|n| (n.as_bytes().to_vec(), dtype::DT_REG))
            .collect(),
    )
}

/// `/proc/net/dev`: every interface, `lo` first, with its counters (not modelled: all zero).
/// The layout is `dev_seq_show`'s (net/core/net-procfs.c).
fn net_dev(ifaces: &[NetInterface]) -> String {
    let mut s = String::from(
        "Inter-|   Receive                                                |  Transmit\n \
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
    );
    for (_, f, _) in netlink::all(ifaces) {
        let _ = writeln!(
            s,
            "{:>6}:{:>8} {:>7} {:>4} {:>4} {:>4} {:>5} {:>10} {:>9} {:>8} {:>7} {:>4} {:>4} {:>4} {:>5} {:>7} {:>10}",
            f.name, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        );
    }
    s
}

/// An IPv4 address as `/proc/net/route` prints it: the network-order word as a host-order
/// (little-endian) number, `%08X`.
fn route_hex(a: std::net::Ipv4Addr) -> String {
    format!("{:08X}", u32::from_le_bytes(a.octets()))
}

/// `/proc/net/route`: the IPv4 routes of the main table ([`netlink::routes`]), each line padded
/// to 127 columns (`fib_route_seq_show`, net/ipv4/fib_trie.c).
fn net_route(ifaces: &[NetInterface]) -> String {
    /// `RTF_UP`.
    const RTF_UP: u32 = 0x1;
    let mut s = format!(
        "{:<127}\n",
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
    );
    for r in netlink::routes(ifaces) {
        let IpAddr::V4(dst) = r.dst else { continue };
        let mask = u32::MAX
            .checked_shl(32 - u32::from(r.dst_len.min(32)))
            .unwrap_or(0);
        let line = format!(
            "{}\t{}\t{}\t{:04X}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            r.name,
            route_hex(dst),
            route_hex(std::net::Ipv4Addr::UNSPECIFIED),
            RTF_UP,
            0,
            0,
            r.metric.unwrap_or(0),
            route_hex(mask.into()),
            0,
            0,
            0
        );
        let _ = writeln!(s, "{line:<127}");
    }
    s
}

/// `/proc/net/if_inet6`: every IPv6 address, `lo`'s first (`if6_seq_show`, net/ipv6/addrconf.c):
/// the address in 32 hex digits, the interface index, the prefix length, the scope
/// (`IPV6_ADDR_LOOPBACK` 0x10, `IPV6_ADDR_LINKLOCAL` 0x20, global 0x00), the flags
/// (`IFA_F_PERMANENT`) and the name.
fn net_if_inet6(ifaces: &[NetInterface]) -> String {
    let mut s = String::new();
    for (index, f, _) in netlink::all(ifaces) {
        for &(addr, len) in &f.addrs {
            let IpAddr::V6(a) = addr else { continue };
            let scope = if a.is_loopback() {
                0x10
            } else if a.segments()[0] & 0xffc0 == 0xfe80 {
                0x20
            } else {
                0x00
            };
            let hex: String = a.octets().iter().map(|b| format!("{b:02x}")).collect();
            let _ = writeln!(
                s,
                "{hex} {index:02x} {len:02x} {scope:02x} 80 {:>8}",
                f.name
            );
        }
    }
    s
}

impl ProcNode {
    /// A `struct stat` for this node at `path`.
    pub(crate) fn stat(&self, path: &[u8]) -> Stat {
        let (mode_bits, size) = match self {
            Self::Dir(_) => (mode::S_IFDIR | 0o555, 0),
            Self::File(_) => (mode::S_IFREG | 0o444, 0),
            Self::Link(t) => (mode::S_IFLNK | 0o777, t.len() as i64),
        };
        Stat {
            dev: PROC_DEV,
            ino: fnv(path) & 0x7fff_ffff,
            mode: mode_bits,
            nlink: 1,
            blksize: 1024,
            size,
            ..Stat::default()
        }
    }
}

impl Kernel {
    /// devtmpfs's stdio links: `/dev/stdin`, `/dev/stdout`, `/dev/stderr` and `/dev/fd` point
    /// into `/proc/self/fd`. The VFS holds them as symlinks (for `ls`/`readlink`); a lookup that
    /// follows them (`follow_last`, or anything below `/dev/fd/`) continues in `/proc` here,
    /// where the VFS cannot.
    pub(crate) fn dev_alias(path: &[u8], follow_last: bool) -> Option<Vec<u8>> {
        let rest = path.strip_prefix(b"/dev/")?;
        let (name, tail) = match rest.iter().position(|&b| b == b'/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, &b""[..]),
        };
        let target: &[u8] = match name {
            b"stdin" => b"/proc/self/fd/0",
            b"stdout" => b"/proc/self/fd/1",
            b"stderr" => b"/proc/self/fd/2",
            b"fd" => b"/proc/self/fd",
            _ => return None,
        };
        if tail.iter().all(|&b| b == b'/') && !follow_last {
            return None;
        }
        let mut out = target.to_vec();
        out.extend_from_slice(tail);
        Some(out)
    }

    /// The magic link `key` (a generator's key, `self` expanded) names, if it is one:
    /// `/proc/<pid>/fd/<n>`, `cwd`, `root` and `exe`, also under `task/<tid>/`. Followed in
    /// the middle of a path as Linux follows it (`nd_jump_link`, fs/namei.c): to the open file
    /// itself, not to a path, so a directory renamed or removed after it was opened is still the
    /// one reached. `Some(Err(ENOENT))` when its process or descriptor does not exist, `ENOTDIR`
    /// when it is not a directory.
    pub(crate) fn magic_link(&self, key: &[u8]) -> Option<Result<MagicLink, Errno>> {
        if let Some(k) = self.thread_key(key) {
            return self.magic_link(&k);
        }
        let parts: Vec<&[u8]> = components(key).collect();
        let [proc, pid, rest @ ..] = parts.as_slice() else {
            return None;
        };
        if *proc != b"proc" {
            return None;
        }
        let pid: Pid = decimal(pid)?;
        let (thread, rest) = match rest {
            [task, t, more @ ..] if *task == b"task" => (Some(t), more),
            _ => (None, rest),
        };
        let link = match rest {
            [fd, _] if *fd == b"fd" => LinkName::Fd,
            [name] if *name == b"cwd" => LinkName::Cwd,
            [name] if *name == b"root" => LinkName::Root,
            [name] if *name == b"exe" => LinkName::Exe,
            [ns, name] if *ns == b"ns" && *name == b"mnt" => LinkName::NsMnt,
            _ => return None,
        };
        let Some(p) = self.procs.get(&pid) else {
            return Some(Err(Errno::ENOENT));
        };
        if let Some(t) = thread
            && !decimal::<Tid>(t).is_some_and(|t| p.threads.contains(&t))
        {
            return Some(Err(Errno::ENOENT));
        }
        Some(match link {
            LinkName::Cwd => Ok(MagicLink::Dir(p.cwd)),
            LinkName::Root if self.roots_moved => Ok(MagicLink::Dir(p.root)),
            LinkName::Root => Ok(MagicLink::Root),
            // The program is a regular file.
            LinkName::Exe => Err(Errno::ENOTDIR),
            LinkName::NsMnt => Ok(MagicLink::Ns(p.mnt_ns)),
            LinkName::Fd => {
                let Some(file) = rest.get(1).and_then(|n| decimal::<i32>(n)).and_then(|fd| {
                    let thread = thread.and_then(|t| decimal::<Tid>(t));
                    self.proc_table(pid, thread)?.borrow().get(fd).ok()
                }) else {
                    return Some(Err(Errno::ENOENT));
                };
                let f = file.borrow();
                match &f.kind {
                    FileKind::Inode { mnt, ino, .. }
                        if self.vfs.exists(*ino) && self.vfs.inode(*ino).is_dir() =>
                    {
                        Ok(MagicLink::Dir(Loc {
                            mnt: *mnt,
                            ino: *ino,
                        }))
                    }
                    FileKind::ProcDir { mnt, path } => Ok(MagicLink::Gen(GenLoc {
                        mnt: *mnt,
                        key: path.clone(),
                    })),
                    _ => Err(Errno::ENOTDIR),
                }
            }
        })
    }

    /// The node at a normalised `/proc/...` path.
    pub(crate) fn proc_lookup(
        &self,
        path: &[u8],
        now_ns: u64,
        wall_ns: u64,
    ) -> Result<ProcNode, Errno> {
        if let Some(node) = self.cgroup_node(path) {
            return self.cgroup_lookup(node?);
        }
        let text = std::str::from_utf8(path).map_err(|_| Errno::ENOENT)?;
        let first = text.split('/').find(|c| !c.is_empty());
        // selinuxfs, under its own key: what a selinuxfs mount shows.
        #[cfg(feature = "selinux")]
        if first == Some("selinuxfs") {
            let rest: Vec<&str> = text.split('/').filter(|c| !c.is_empty()).skip(1).collect();
            return self.sel_lookup(&rest);
        }
        if first == Some("sys") {
            let parts: Vec<&str> = text.split('/').filter(|c| !c.is_empty()).skip(1).collect();
            // `/sys/fs/selinux`, made empty when SELinux is on: where selinuxfs is mounted.
            #[cfg(feature = "selinux")]
            match parts.as_slice() {
                ["fs"] => {
                    let mut node = crate::sysfs::lookup(&parts)?;
                    if let ProcNode::Dir(e) = &mut node {
                        e.push((b"selinux".to_vec(), dtype::DT_DIR));
                    }
                    return Ok(node);
                }
                ["fs", "selinux"] => return Ok(ProcNode::Dir(Vec::new())),
                ["fs", "selinux", ..] => return Err(Errno::ENOENT),
                _ => {}
            }
            // The devices, from their table; the root and `devices` gain their directories.
            if let Some(node) = self.sysdev_lookup(&parts) {
                return node;
            }
            let mut node = crate::sysfs::lookup(&parts)?;
            if let ProcNode::Dir(e) = &mut node {
                for name in self.sysdev_entries(&parts) {
                    e.push((name.as_bytes().to_vec(), dtype::DT_DIR));
                }
                e.sort();
            }
            return Ok(node);
        }
        let parts: Vec<&str> = text.split('/').filter(|c| !c.is_empty()).skip(1).collect();
        let file = |s: String| Ok(ProcNode::File(s.into_bytes()));
        match parts.as_slice() {
            [] => {
                let mut entries: Vec<(Vec<u8>, u8)> = ["self", "thread-self", "mounts"]
                    .iter()
                    .map(|n| (n.as_bytes().to_vec(), dtype::DT_LNK))
                    .collect();
                for n in [
                    "cpuinfo",
                    "meminfo",
                    "zoneinfo",
                    "config.gz",
                    "stat",
                    "uptime",
                    "version",
                    "loadavg",
                    "filesystems",
                    "cmdline",
                    "bootconfig",
                    "kmsg",
                    "cgroups",
                ] {
                    entries.push((n.as_bytes().to_vec(), dtype::DT_REG));
                }
                entries.push((b"sys".to_vec(), dtype::DT_DIR));
                entries.push((b"net".to_vec(), dtype::DT_DIR));
                entries.push((b"pressure".to_vec(), dtype::DT_DIR));
                if cfg!(feature = "evdev") {
                    entries.push((b"bus".to_vec(), dtype::DT_DIR));
                }
                // Processes and zombies (a zombie keeps its directory until it is waited for).
                let pids: std::collections::BTreeSet<Pid> = self
                    .procs
                    .keys()
                    .chain(self.zombies.keys())
                    .copied()
                    .collect();
                for pid in pids {
                    entries.push((pid.to_string().into_bytes(), dtype::DT_DIR));
                }
                Ok(ProcNode::Dir(entries))
            }
            ["self"] | ["thread-self"] => Err(Errno::ENOENT), // expanded by proc_target
            ["mounts"] => Ok(ProcNode::Link(b"self/mounts".to_vec())),
            ["net"] => Ok(dir(&["dev", "route", "if_inet6"])),
            ["net", "dev"] => file(net_dev(&self.cfg.interfaces)),
            ["net", "route"] => file(net_route(&self.cfg.interfaces)),
            ["net", "if_inet6"] => file(net_if_inet6(&self.cfg.interfaces)),
            ["cpuinfo"] => file(format!(
                "processor\t: 0\nBogoMIPS\t: 2000.00\nFeatures\t: {}\nCPU implementer\t: 0x41\nCPU architecture: 8\nCPU variant\t: 0x0\nCPU part\t: 0xd08\nCPU revision\t: 3\n\n",
                self.arch.cpuinfo_features()
            )),
            ["meminfo"] => file(self.meminfo_text()),
            ["zoneinfo"] => file(self.zoneinfo_text()),
            ["config.gz"] => Ok(ProcNode::File(crate::kconfig::gzip_stored(
                crate::kconfig::config_text(&self.cfg.kernel_release).as_bytes(),
            ))),
            ["stat"] => file(format!(
                "cpu  0 0 0 0 0 0 0 0 0 0\ncpu0 0 0 0 0 0 0 0 0 0 0\nintr 0\nctxt 0\nbtime {}\nprocesses {}\nprocs_running 1\nprocs_blocked 0\n",
                (wall_ns - now_ns) / 1_000_000_000,
                self.procs.len()
            )),
            ["uptime"] => file(format!(
                "{}.{:02} 0.00\n",
                now_ns / 1_000_000_000,
                (now_ns / 10_000_000) % 100
            )),
            ["cgroups"] => file(cgroups_text(self.cgroups.h.group_count())),
            // The input core's files (feature `evdev`): its devices; `handlers` names the one
            // handler there is, evdev (gk).
            #[cfg(feature = "evdev")]
            ["bus"] => Ok(dir(&["input"])),
            #[cfg(feature = "evdev")]
            ["bus", "input"] => Ok(dir(&["devices", "handlers"])),
            #[cfg(feature = "evdev")]
            ["bus", "input", "devices"] => file(self.proc_input_devices()),
            #[cfg(feature = "evdev")]
            ["bus", "input", "handlers"] => file("N: Number=0 Name=evdev Minor=64\n".to_owned()),
            ["pressure"] => Ok(dir(&PRESSURE)),
            ["pressure", "memory"] => file(self.memory_pressure_text(now_ns)),
            ["pressure", r] if PRESSURE.contains(r) => file(PRESSURE_TEXT.to_owned()),
            ["cmdline"] => file(format!("{}\n", self.cfg.cmdline)),
            ["bootconfig"] => file(bootconfig_text(&self.cfg.bootconfig)),
            ["version"] => file(format!(
                "Linux version {} ({}) {}\n",
                self.cfg.kernel_release, self.cfg.kernel_builder, self.cfg.kernel_version
            )),
            ["loadavg"] => file(format!(
                "0.00 0.00 0.00 1/{} {}\n",
                self.core.tasks.len(),
                self.procs.keys().max().copied().unwrap_or(1)
            )),
            ["filesystems"] => {
                // The file system types `mount` takes, as a library looks for them.
                let mut s = "nodev\tproc\nnodev\ttmpfs\nnodev\tcgroup2\n".to_owned();
                if cfg!(feature = "binder") {
                    s.push_str("nodev\tbinder\n");
                }
                if cfg!(feature = "selinux") {
                    s.push_str("nodev\tselinuxfs\n");
                }
                if cfg!(feature = "bpf") {
                    s.push_str("nodev\tbpf\n");
                }
                if cfg!(feature = "erofs") {
                    s.push_str("\terofs\n");
                }
                file(s)
            }
            #[cfg(feature = "bpf")]
            ["sys"] => Ok(ProcNode::Dir(vec![
                (b"fs".to_vec(), dtype::DT_DIR),
                (b"kernel".to_vec(), dtype::DT_DIR),
                (b"net".to_vec(), dtype::DT_DIR),
                (b"user".to_vec(), dtype::DT_DIR),
                (b"vm".to_vec(), dtype::DT_DIR),
            ])),
            #[cfg(not(feature = "bpf"))]
            ["sys"] => Ok(ProcNode::Dir(vec![
                (b"fs".to_vec(), dtype::DT_DIR),
                (b"kernel".to_vec(), dtype::DT_DIR),
                (b"user".to_vec(), dtype::DT_DIR),
                (b"vm".to_vec(), dtype::DT_DIR),
            ])),
            #[cfg(feature = "bpf")]
            ["sys", "net"] => Ok(ProcNode::Dir(vec![(b"core".to_vec(), dtype::DT_DIR)])),
            #[cfg(feature = "bpf")]
            ["sys", "net", "core"] => Ok(dir(&["bpf_jit_enable", "bpf_jit_kallsyms"])),
            #[cfg(feature = "bpf")]
            ["sys", "net", "core", "bpf_jit_enable"] => {
                file(self.bpf_ctl_text(crate::bpf::BpfCtl::JitEnable))
            }
            #[cfg(feature = "bpf")]
            ["sys", "net", "core", "bpf_jit_kallsyms"] => {
                file(self.bpf_ctl_text(crate::bpf::BpfCtl::JitKallsyms))
            }
            #[cfg(feature = "bpf")]
            ["sys", "kernel", "unprivileged_bpf_disabled"] => {
                file(self.bpf_ctl_text(crate::bpf::BpfCtl::UnprivilegedDisabled))
            }
            ["sys", "fs"] => Ok(dir(&["mount-max"])),
            ["sys", "fs", "mount-max"] => file(format!("{}\n", self.vfs.mount_max)),
            // Read-only here: the bound is fixed at boot.
            ["sys", "user"] => Ok(dir(&["max_mnt_namespaces"])),
            ["sys", "user", "max_mnt_namespaces"] => file(format!("{}\n", self.mnt_ns_max)),
            ["sys", "kernel"] => Ok(ProcNode::Dir(
                [
                    "hostname",
                    "osrelease",
                    "ostype",
                    "version",
                    "pid_max",
                    "ngroups_max",
                    "cap_last_cap",
                    "kptr_restrict",
                    "dmesg_restrict",
                ]
                .iter()
                .chain(if cfg!(feature = "bpf") {
                    &["unprivileged_bpf_disabled"][..]
                } else {
                    &[]
                })
                .map(|n| (n.as_bytes().to_vec(), dtype::DT_REG))
                .chain([(b"random".to_vec(), dtype::DT_DIR)])
                .collect(),
            )),
            ["sys", "kernel", "random"] => Ok(dir(&["boot_id", "uuid"])),
            // What a read shows is made at the open (`Kernel::proc_random`); a lookup that opens
            // nothing (stat) draws no entropy.
            ["sys", "kernel", "random", "boot_id"] => {
                file(uuid_text(&self.boot_id.unwrap_or_default()))
            }
            ["sys", "kernel", "random", "uuid"] => file(uuid_text(&[0; 16])),
            ["sys", "kernel", "hostname"] => file(format!("{}\n", self.cfg.hostname)),
            ["sys", "kernel", "osrelease"] => file(format!("{}\n", self.cfg.kernel_release)),
            ["sys", "kernel", "ostype"] => file("Linux\n".to_owned()),
            ["sys", "kernel", "version"] => file(format!("{}\n", self.cfg.kernel_version)),
            ["sys", "kernel", "pid_max"] => file("4194304\n".to_owned()),
            ["sys", "kernel", "ngroups_max"] => file("65536\n".to_owned()),
            ["sys", "kernel", "cap_last_cap"] => file("40\n".to_owned()),
            ["sys", "kernel", "kptr_restrict"] => file(format!("{}\n", self.sysctl.kptr_restrict)),
            ["sys", "kernel", "dmesg_restrict"] => {
                file(format!("{}\n", self.sysctl.dmesg_restrict))
            }
            // What it gives is read through the description (`Kernel::proc_kmsg_read`).
            ["kmsg"] => file(String::new()),
            ["sys", "vm"] => Ok(dir(&[
                "overcommit_memory",
                "max_map_count",
                "memfd_noexec",
                "mmap_rnd_bits",
            ])),
            // `memfd_create`'s default: a memfd is executable unless it asks otherwise.
            ["sys", "vm", "memfd_noexec"] => file("0\n".to_owned()),
            ["sys", "vm", "overcommit_memory"] => file("0\n".to_owned()),
            ["sys", "vm", "max_map_count"] => file("65530\n".to_owned()),
            ["sys", "vm", "mmap_rnd_bits"] => file(format!("{}\n", self.sysctl.mmap_rnd_bits)),
            [pid, rest @ ..] => {
                let n: Pid = decimal(pid.as_bytes()).ok_or(Errno::ENOENT)?;
                if !self.procs.contains_key(&n) && self.zombies.contains_key(&n) {
                    return self.proc_zombie(n, rest);
                }
                // A thread's own id: its view of its process ([`Kernel::thread_dir`]).
                let (pid, as_thread) = match self.thread_dir(n) {
                    Some(pid) => (pid, Some(n)),
                    None => (n, None),
                };
                if !self.procs.contains_key(&pid) {
                    return Err(Errno::ENOENT);
                }
                match rest {
                    ["task"] => {
                        let p = &self.procs[&pid];
                        Ok(ProcNode::Dir(
                            p.threads
                                .iter()
                                .map(|t| (t.to_string().into_bytes(), dtype::DT_DIR))
                                .collect(),
                        ))
                    }
                    ["task", tid, more @ ..] => {
                        let tid: Tid = decimal(tid.as_bytes()).ok_or(Errno::ENOENT)?;
                        if !self.procs[&pid].threads.contains(&tid) {
                            return Err(Errno::ENOENT);
                        }
                        self.proc_pid(pid, Some(tid), more)
                    }
                    _ => self.proc_pid(pid, as_thread, rest),
                }
            }
        }
    }

    /// `/proc/<pid>/...` (and `/proc/<pid>/task/<tid>/...`).
    pub(crate) fn proc_pid(
        &self,
        pid: Pid,
        tid: Option<Tid>,
        rest: &[&str],
    ) -> Result<ProcNode, Errno> {
        let p = &self.procs[&pid];
        let file = |s: String| Ok(ProcNode::File(s.into_bytes()));
        match rest {
            [] => {
                let mut e: Vec<(Vec<u8>, u8)> = ["exe", "cwd", "root"]
                    .iter()
                    .map(|n| (n.as_bytes().to_vec(), dtype::DT_LNK))
                    .collect();
                for n in [
                    "cgroup",
                    "cmdline",
                    "comm",
                    "environ",
                    "auxv",
                    "maps",
                    "smaps",
                    "smaps_rollup",
                    "mounts",
                    "mountinfo",
                    "stat",
                    "statm",
                    "status",
                    "limits",
                    "oom_score_adj",
                ] {
                    e.push((n.as_bytes().to_vec(), dtype::DT_REG));
                }
                for n in ["fd", "ns", "task"] {
                    e.push((n.as_bytes().to_vec(), dtype::DT_DIR));
                }
                #[cfg(feature = "selinux")]
                e.push((b"attr".to_vec(), dtype::DT_DIR));
                Ok(ProcNode::Dir(e))
            }
            #[cfg(feature = "selinux")]
            ["attr", more @ ..] => self.sel_attr_lookup(pid, more),
            ["exe"] => Ok(ProcNode::Link(p.exe.clone())),
            ["cwd"] => Ok(ProcNode::Link(self.vfs.path_of(p.cwd))),
            ["root"] => Ok(ProcNode::Link(b"/".to_vec())),
            ["cgroup"] => Ok(ProcNode::File(self.cgroup_of_proc(pid))),
            ["ns"] => Ok(ProcNode::Dir(vec![(b"mnt".to_vec(), dtype::DT_LNK)])),
            ["ns", "mnt"] => Ok(ProcNode::Link(
                format!("mnt:[{}]", crate::vfs::mounts::Mounts::ns_inum(p.mnt_ns)).into_bytes(),
            )),
            ["cmdline"] => Ok(ProcNode::File(cmdline_now(p))),
            ["environ"] => Ok(ProcNode::File(p.environ.clone())),
            ["oom_score_adj"] => file(format!("{}\n", p.oom_score_adj)),
            ["auxv"] => Ok(ProcNode::File(p.auxv.clone())),
            ["comm"] => {
                let mut c = self.thread_name(tid.unwrap_or(pid));
                c.push(b'\n');
                Ok(ProcNode::File(c))
            }
            ["mounts"] => Ok(ProcNode::File(self.vfs.mounts_text(
                false,
                p.mnt_ns,
                self.roots_moved.then_some(p.root),
            ))),
            ["mountinfo"] => Ok(ProcNode::File(self.vfs.mounts_text(
                true,
                p.mnt_ns,
                self.roots_moved.then_some(p.root),
            ))),
            ["limits"] => file(format!(
                "Limit                     Soft Limit           Hard Limit           Units     \nMax stack size            {:<21}unlimited            bytes     \nMax open files            {:<21}{:<21}files     \n",
                crate::mm::STACK_SIZE,
                crate::fd::MAX_FDS,
                crate::fd::MAX_FDS
            )),
            ["fd"] => {
                let table = self.proc_table(pid, tid).ok_or(Errno::ENOENT)?;
                let fds = table.borrow();
                Ok(ProcNode::Dir(
                    fds.iter()
                        .map(|(fd, _)| (fd.to_string().into_bytes(), dtype::DT_LNK))
                        .collect(),
                ))
            }
            ["fd", n] => {
                let fd: i32 = n.parse().map_err(|_| Errno::ENOENT)?;
                let table = self.proc_table(pid, tid).ok_or(Errno::ENOENT)?;
                let file = table.borrow().get(fd).map_err(|_| Errno::ENOENT)?;
                let f = file.borrow();
                Ok(ProcNode::Link(match &f.kind {
                    FileKind::Pipe { fifo: Some(_), .. } => f.path.clone(),
                    FileKind::Pipe { pipe, .. } => {
                        format!("pipe:[{}]", pipe.borrow().id).into_bytes()
                    }
                    FileKind::Stdio(_) => b"/dev/console".to_vec(),
                    FileKind::Inode { mnt, ino, .. }
                        if self.vfs.exists(*ino) && self.vfs.inode(*ino).is_dir() =>
                    {
                        self.vfs.path_of(Loc {
                            mnt: *mnt,
                            ino: *ino,
                        })
                    }
                    FileKind::ProcDir { mnt, path } => self.gen_path(&GenLoc {
                        mnt: *mnt,
                        key: path.clone(),
                    }),
                    // A generated file: its path through the mount it was opened by, as for
                    // a directory (the key alone is the path inside the file system).
                    FileKind::Proc { mnt, key, .. } => self.gen_path(&GenLoc {
                        mnt: *mnt,
                        key: key.to_vec(),
                    }),
                    _ => f.path.clone(),
                }))
            }
            ["maps"] => {
                let mm = p.mm.borrow();
                file(mm.vmas().map(maps_line).collect())
            }
            ["smaps"] => file(self.smaps(&p.mm.borrow(), false)),
            ["smaps_rollup"] => file(self.smaps(&p.mm.borrow(), true)),
            ["statm"] => {
                let pages =
                    p.mm.borrow()
                        .vmas()
                        .map(|v| (v.end - v.start) / 4096)
                        .sum::<u64>();
                let mm = p.mm.borrow();
                let u = crate::procmem::total(&mm);
                let s = crate::procmem::sizes(&mm, &p.exe);
                // Pages: resident, of files and shared memory, the program's, its data and stack.
                file(format!(
                    "{pages} {} {} {} 0 {} 0\n",
                    u.rss,
                    u.file + u.shmem,
                    s.exe / 4,
                    (s.data + s.stack) / 4
                ))
            }
            ["stat"] => {
                let comm =
                    String::from_utf8_lossy(&self.thread_name(tid.unwrap_or(pid))).into_owned();
                let threads = p.threads.len();
                let vsize: u64 = p.mm.borrow().vmas().map(|v| v.end - v.start).sum();
                let id = tid.unwrap_or(pid);
                // In clock ticks (`USER_HZ`, 100) since boot.
                let start = p.start_ns / 10_000_000;
                let state = match self.core.tasks.get(&id).map(|t| t.state) {
                    Some(ThreadState::Blocked(_)) => 'S',
                    _ => 'R',
                };
                // CPU time in clock ticks (100 a second, proc(5)): the guest's work is all
                // counted as the user's.
                let utime = self.cpu_time(pid, tid) / 10_000_000;
                let rss = resident_pages(&p.mm.borrow());
                // The controlling terminal's device number and foreground group (`ps`'s TTY).
                let (tty_nr, tpgid) = match self.ctty_of(pid) {
                    Some(t) => {
                        let t = t.borrow();
                        (t.rdev(), t.pgrp.map_or(-1, i64::from))
                    }
                    None => (0, -1),
                };
                let mut s = format!(
                    "{id} ({comm}) {state} {} {} {} {tty_nr} {tpgid} 4194304 0 0 0 0 {utime} 0 0 0 20 0 {threads} 0 {start} {vsize} {rss} 18446744073709551615",
                    p.ppid, p.pgid, p.sid,
                );
                // Fields 26 to 52: 0, but for `startstack` (28), an address in the `[stack]`
                // mapping (a C library finds its first thread's stack in `maps` by it), and
                // `exit_signal` (38).
                for field in 26..=52 {
                    let value = match field {
                        28 => crate::mm::STACK_TOP - 16,
                        38 => u64::from(p.exit_signal),
                        _ => 0,
                    };
                    let _ = write!(s, " {value}");
                }
                s.push('\n');
                file(s)
            }
            ["status"] => {
                let id = tid.unwrap_or(pid);
                let t = self.core.tasks.get(&id);
                let state = match t.map(|t| t.state) {
                    Some(ThreadState::Blocked(_)) => "S (sleeping)",
                    _ => "R (running)",
                };
                let sigmask = t.map_or(0, |t| t.sigmask);
                let vm = vm_lines(&p.mm.borrow(), &p.exe);
                let c = &p.creds;
                let groups: String = c.groups.iter().map(|g| format!("{g} ")).collect();
                // The thread's sets, or for a process the first live thread's.
                let caps_of = t.or_else(|| p.threads.first().and_then(|f| self.core.tasks.get(f)));
                let (caps, nnp) = caps_of.map_or((crate::caps::Caps::NONE, false), |t| {
                    (t.caps, t.no_new_privs)
                });
                let (sc_mode, sc_filters) =
                    caps_of.map_or((0, 0), |t| (t.seccomp.mode(), t.seccomp.filters()));
                let mut s = String::new();
                let _ = write!(
                    s,
                    "Name:\t{}\nUmask:\t{:04o}\nState:\t{state}\nTgid:\t{pid}\nNgid:\t0\nPid:\t{id}\nPPid:\t{}\nTracerPid:\t0\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t64\nGroups:\t{groups}\n{vm}Threads:\t{}\nSigQ:\t0/15000\nSigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{sigmask:016x}\nSigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}\nSeccomp:\t{sc_mode}\nSeccomp_filters:\t{sc_filters}\nCpus_allowed:\t1\nCpus_allowed_list:\t0\n",
                    String::from_utf8_lossy(&self.thread_name(id)),
                    p.umask,
                    p.ppid,
                    c.ruid,
                    c.euid,
                    c.suid,
                    c.fsuid,
                    c.rgid,
                    c.egid,
                    c.sgid,
                    c.fsgid,
                    p.threads.len(),
                    t.map_or(0, |t| t.pending.set),
                    p.pending.set,
                    caps.inheritable(),
                    caps.permitted(),
                    caps.effective(),
                    caps.bounding(),
                    caps.ambient(),
                    u8::from(nnp),
                );
                file(s)
            }
            _ => Err(Errno::ENOENT),
        }
    }

    /// `/proc/<pid>/...` of a zombie (and `task/<pid>/...`), as Linux 6.12 was seen to show one
    /// until it is waited for: `stat` and `status` in state `Z`, `comm`, an empty `cmdline`,
    /// `environ`, `auxv` and `maps`, an empty `fd`, `task` holding itself; its links (`exe`,
    /// `cwd`, `root`) and the rest of a live process's files are `ENOENT`.
    pub(crate) fn proc_zombie(&self, pid: Pid, rest: &[&str]) -> Result<ProcNode, Errno> {
        match rest {
            ["task", t, more @ ..] if decimal::<Pid>(t.as_bytes()) == Some(pid) => {
                self.zombie_node(pid, more, true)
            }
            _ => self.zombie_node(pid, rest, false),
        }
    }

    /// [`Kernel::proc_zombie`]'s node `rest` of the zombie's directory, or of its `task/<pid>`
    /// (`in_task`), which has no `task` of its own.
    fn zombie_node(&self, pid: Pid, rest: &[&str], in_task: bool) -> Result<ProcNode, Errno> {
        let z = self.zombies.get(&pid).ok_or(Errno::ENOENT)?;
        let file = |s: String| Ok(ProcNode::File(s.into_bytes()));
        let comm = String::from_utf8_lossy(&z.comm).into_owned();
        match rest {
            [] => {
                let mut e: Vec<(Vec<u8>, u8)> = [
                    "auxv", "cmdline", "comm", "environ", "maps", "stat", "status",
                ]
                .iter()
                .map(|n| (n.as_bytes().to_vec(), dtype::DT_REG))
                .collect();
                e.push((b"fd".to_vec(), dtype::DT_DIR));
                if !in_task {
                    e.push((b"task".to_vec(), dtype::DT_DIR));
                }
                Ok(ProcNode::Dir(e))
            }
            ["task"] if !in_task => Ok(ProcNode::Dir(vec![(
                pid.to_string().into_bytes(),
                dtype::DT_DIR,
            )])),
            ["fd"] => Ok(ProcNode::Dir(Vec::new())),
            ["cmdline" | "environ" | "auxv" | "maps"] => Ok(ProcNode::File(Vec::new())),
            ["comm"] => file(format!("{comm}\n")),
            ["stat"] => {
                // Flags: a live process's, and 0xc, which every zombie of the reference machine
                // showed and its live process did not (Linux 6.12).
                let mut s = format!(
                    "{pid} ({comm}) Z {} {} {} 0 -1 4194316 0 0 0 0 0 0 0 0 20 0 1 0 {} 0 0 18446744073709551615",
                    z.ppid,
                    z.pgid,
                    z.sid,
                    z.start_ns / 10_000_000
                );
                // Fields 26 to 52: 0, but `exit_signal` (38) and the exit code (52) as `waitpid`
                // reports it.
                for field in 26..=52 {
                    let value = match field {
                        38 => z.exit_signal,
                        52 => z.status.wait_status(),
                        _ => 0,
                    };
                    let _ = write!(s, " {value}");
                }
                s.push('\n');
                file(s)
            }
            ["status"] => {
                let c = &z.creds;
                let groups: String = c.groups.iter().map(|g| format!("{g} ")).collect();
                file(format!(
                    "Name:\t{comm}\nState:\tZ (zombie)\nTgid:\t{pid}\nNgid:\t0\nPid:\t{pid}\nPPid:\t{}\nTracerPid:\t0\nUid:\t{}\t{}\t{}\t{}\nGid:\t{}\t{}\t{}\t{}\nFDSize:\t0\nGroups:\t{groups}\nThreads:\t1\nSigQ:\t0/15000\nSigPnd:\t0000000000000000\nShdPnd:\t0000000000000000\nSigBlk:\t0000000000000000\nSigIgn:\t0000000000000000\nSigCgt:\t0000000000000000\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\nCpus_allowed:\t1\nCpus_allowed_list:\t0\n",
                    z.ppid,
                    c.ruid,
                    c.euid,
                    c.suid,
                    c.fsuid,
                    c.rgid,
                    c.egid,
                    c.sgid,
                    c.fsgid,
                    z.caps.inheritable(),
                    z.caps.permitted(),
                    z.caps.effective(),
                    z.caps.bounding(),
                    z.caps.ambient(),
                    u8::from(z.no_new_privs),
                    z.seccomp.0,
                    z.seccomp.1,
                ))
            }
            _ => Err(Errno::ENOENT),
        }
    }
}

/// `/proc/bootconfig`: each key and its values, `key = "v1", "v2"` (a value with a double quote
/// in it between single quotes), in the order given.
fn bootconfig_text(keys: &[(String, Vec<String>)]) -> String {
    let mut out = String::new();
    for (key, values) in keys {
        out.push_str(key);
        out.push_str(" = ");
        let quoted: Vec<String> = if values.is_empty() {
            vec!["\"\"".to_owned()]
        } else {
            values
                .iter()
                .map(|v| {
                    let q = if v.contains('"') { '\'' } else { '"' };
                    format!("{q}{v}{q}")
                })
                .collect()
        };
        out.push_str(&quoted.join(", "));
        out.push('\n');
    }
    out
}

/// A mapping's line in `/proc/<pid>/maps`, and its header in `smaps`.
pub(crate) fn maps_line(v: &wasmshim_kernel::space::Vma<VmaKind>) -> String {
    let perms = |on: bool, c: char| if on { c } else { '-' };
    let (offset, name) = maps_name(&v.kind);
    let mut line = format!(
        "{:08x}-{:08x} {}{}{}{} {:08x} 00:00 0",
        v.start,
        v.end,
        perms(v.perms.contains(Perms::R), 'r'),
        perms(v.perms.contains(Perms::W), 'w'),
        perms(v.perms.contains(Perms::X), 'x'),
        if matches!(v.kind, VmaKind::Shared { .. }) {
            's'
        } else {
            'p'
        },
        offset
    );
    if !name.is_empty() {
        while line.len() < 73 {
            line.push(' ');
        }
        line.push_str(&name);
    }
    line.push('\n');
    line
}

/// A mapping's offset and name as `/proc/<pid>/maps` gives them: a file's path and the offset of
/// the mapping in it, `[heap]`, `[stack]`, `[vdso]`, `[anon:<name>]`, or no name.
pub(crate) fn maps_name(kind: &VmaKind) -> (u64, String) {
    match kind {
        VmaKind::File { path, offset } => (*offset, String::from_utf8_lossy(path).into_owned()),
        VmaKind::Heap => (0, "[heap]".to_owned()),
        VmaKind::Stack => (0, "[stack]".to_owned()),
        VmaKind::Anon | VmaKind::UserFault { name: None, .. } => (0, String::new()),
        VmaKind::AnonNamed { name }
        | VmaKind::UserFault {
            name: Some(name), ..
        } => (0, format!("[anon:{}]", String::from_utf8_lossy(name))),
        VmaKind::Vdso => (0, "[vdso]".to_owned()),
        VmaKind::Shared { offset, name, .. } => {
            (*offset, String::from_utf8_lossy(name).into_owned())
        }
    }
}
