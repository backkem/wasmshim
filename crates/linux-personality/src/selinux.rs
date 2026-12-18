//! SELinux (`security/selinux/`), behind the `selinux` feature.
//!
//! The security server is `wasmshim-linux-selinux`'s state machine; this is the kernel around
//! it, as Linux's `hooks.c`, `selinuxfs.c` and the parts of `avc.c` that log are:
//!
//! * **selinuxfs.** A file system type of the mount table (one instance, whatever mounts it),
//!   generated as `/proc` is under a key of its own; `/sys/fs/selinux` exists empty, where
//!   `mount -t selinuxfs selinuxfs /sys/fs/selinux` puts it, and `statfs` there answers
//!   `SELINUX_MAGIC`. It holds `load`, `enforce`, `status` (one page, mapped read-only, as
//!   `selinux_status_open(3)` reads it), the transaction files `access`, `context`, `create`,
//!   `member` and `relabel` (a write, then a read of the answer on the same description),
//!   `policyvers`, `mls`, `deny_unknown`, `reject_unknown`, `checkreqprot`, `policy`, `null`,
//!   `class/<c>/index`, `class/<c>/perms/<p>`, `initial_contexts/<name>` and `booleans/<b>`.
//!   Each is checked as Linux checks it (class `security`).
//! * **Processes.** Each process holds its SIDs (Linux keeps them in a thread's credentials;
//!   here the threads of a process share them): its context, the one before its last `exec`,
//!   and the contexts its next `exec`, files, sockets and keys get. `/proc/<pid>/attr/` reads
//!   them, and a process writes its own (`setexec`, `setfscreate`, `setsockcreate`,
//!   `setkeycreate`, `setcurrent` with `dyntransition`). `fork` keeps them.
//! * **exec.** The new context is `exec`'s attribute or the policy's transition from the
//!   program's label; `file:execute_no_trans` when it stays, otherwise `process:transition`
//!   and `file:entrypoint`. `process:noatsecure` refused sets `AT_SECURE`; `process:siginh`
//!   refused resets the handlers, empties the blocked mask and drops pending signals and the
//!   interval timers.
//! * **Labels.** A file's label is its `security.selinux` attribute (an image carries them),
//!   or the `file` initial SID's context without one. Once a policy is loaded, `getxattr`
//!   answers the label's canonical context and `setxattr` is checked (`relabelfrom`,
//!   `relabelto`) and refuses a context the policy does not know.
//! * **binder** (with the feature `binder` too): the policy answers the driver's hooks.
//! * **The log.** A decision the policy audits is written to the kernel's log as
//!   `audit: type=1400 audit(<time>:<serial>): avc:  denied  { ... } for  pid=...`.

use std::collections::BTreeMap;

use wasmshim_linux_abi::Errno;
use wasmshim_linux_selinux::{Audit, Class, Kind, Security, Sid, isid};

use crate::Host;
use crate::kernel::{Kernel, Pid, Tid};
use crate::shm::MemRef;
use crate::vfs::Ino;
use crate::vfs::mounts::FsKind;

/// The binary policy version this kernel reads at most (`POLICYDB_VERSION_MAX`).
const POLICYVERS: u32 = 33;

/// The status page's version (`SELINUX_KERNEL_STATUS_VERSION`).
const STATUS_VERSION: u32 = 1;

/// The most a transaction file takes in one write: a page, less the room libfs's simple
/// transactions keep (`SIMPLE_TRANSACTION_LIMIT`). Past it, `EFBIG`.
const TRANSACTION_LIMIT: usize = 4096 - 8;

/// The most of a policy `load` takes in one write. Linux takes what memory allows; a write
/// past this is `ENOMEM`, as Linux's when it cannot allocate the buffer.
const LOAD_LIMIT: usize = 64 << 20;

/// What `audit(...)` stamps a line with, and its type (`AUDIT_AVC`).
const AUDIT_AVC: u32 = 1400;

/// A process's SIDs (Linux's `struct task_security_struct`); 0 for an unset attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TaskSids {
    pub sid: Sid,
    pub osid: Sid,
    pub exec: Sid,
    pub create: Sid,
    pub sockcreate: Sid,
    pub keycreate: Sid,
}

impl Default for TaskSids {
    fn default() -> Self {
        Self {
            sid: isid::KERNEL,
            osid: isid::KERNEL,
            exec: 0,
            create: 0,
            sockcreate: 0,
            keycreate: 0,
        }
    }
}

/// The kernel's SELinux state.
#[derive(Default)]
pub(crate) struct Selinux {
    pub server: Security,
    /// Whether selinuxfs was ever mounted (a checkpoint then holds SELinux's state).
    pub mounted: bool,
    /// Each process's SIDs; a process missing here has the defaults (the kernel's context).
    pub tasks: BTreeMap<Pid, TaskSids>,
    /// The serial number of the last audit record.
    pub serial: u64,
    /// The status page, made at the first mapping or read.
    pub status: Option<MemRef>,
    /// The SID of the process that opened each binder device, by the driver's id (the
    /// kernel's when missing): binder's `proc->cred`.
    pub binder: BTreeMap<u64, Sid>,
    /// Audit records of checks made where no clock was at hand, written by
    /// [`Kernel::sel_flush`] before the call returns.
    pub pending: Vec<(Option<Tid>, Audit, String)>,
    /// The SID a file system of each kind gives an inode without a label of its own, found
    /// once per policy load ([`Kernel::sel_inode_sid`]).
    pub fs_sids: BTreeMap<&'static str, Sid>,
}

/// A file of selinuxfs or of `/proc/<pid>/attr` that is more than generated bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SelNode {
    Load,
    Enforce,
    Access,
    Context,
    Create,
    Member,
    Relabel,
    Null,
    Status,
    Policy,
    /// `/proc/<pid>/attr/<name>`.
    Attr {
        pid: Pid,
        name: Attr,
    },
}

/// The attributes of `/proc/<pid>/attr`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Attr {
    Current,
    Prev,
    Exec,
    Fscreate,
    Keycreate,
    Sockcreate,
}

impl Attr {
    const ALL: [(&'static str, Attr); 6] = [
        ("current", Attr::Current),
        ("prev", Attr::Prev),
        ("exec", Attr::Exec),
        ("fscreate", Attr::Fscreate),
        ("keycreate", Attr::Keycreate),
        ("sockcreate", Attr::Sockcreate),
    ];

    fn by_name(name: &str) -> Option<Self> {
        Self::ALL.iter().find(|(n, _)| *n == name).map(|(_, a)| *a)
    }

    pub(crate) fn code(self) -> u8 {
        Self::ALL.iter().position(|(_, a)| *a == self).unwrap_or(0) as u8
    }

    pub(crate) fn from_code(c: u8) -> Option<Self> {
        Self::ALL.get(usize::from(c)).map(|(_, a)| *a)
    }
}

/// An open description of a [`SelNode`]: what a read returns (the answer of the last
/// transaction, or what the file held when opened).
#[derive(Clone, Debug)]
pub(crate) struct SelFile {
    pub node: SelNode,
    pub data: Vec<u8>,
}

/// What an `exec` was decided: the new SID, and the checks whose refusal changes what the new
/// program inherits.
pub(crate) struct ExecSel {
    old: Sid,
    new: Sid,
    pub secure: bool,
    siginh: bool,
}

/// The decimal Linux writes for selinuxfs's numbers (no newline).
fn num(v: impl std::fmt::Display) -> Vec<u8> {
    v.to_string().into_bytes()
}

/// A context string as Linux gives it to a reader: with its NUL.
fn with_nul(mut c: Vec<u8>) -> Vec<u8> {
    c.push(0);
    c
}

/// The policy capability `nnp_nosuid_transition` (its number in a policy's capabilities).
const POLICYCAP_NNP_NOSUID_TRANSITION: u32 = 5;

/// The policy capability `genfs_seclabel_symlinks` (gk: its number).
#[cfg(feature = "bpf")]
const POLICYCAP_GENFS_SECLABEL_SYMLINKS: u32 = 6;

/// The bit of permission `name` of `class` (named by this kernel; never missing).
fn bit(class: Class, name: &str) -> u32 {
    class.bit(name).unwrap_or(0)
}

/// Splits a transaction's text into its fields, separated by spaces, up to its first NUL.
fn fields(data: &[u8]) -> Vec<&[u8]> {
    let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
    data[..end]
        .split(|b| b.is_ascii_whitespace())
        .filter(|f| !f.is_empty())
        .collect()
}

fn parse_u16(f: &[u8]) -> Result<u16, Errno> {
    std::str::from_utf8(f)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(Errno::EINVAL)
}

/// `%XX` decoding of an object's name in `create` (`selinuxfs`'s `sel_write_create`).
fn unescape(name: &[u8]) -> Result<Vec<u8>, Errno> {
    let mut out = Vec::with_capacity(name.len());
    let mut i = 0;
    while i < name.len() {
        match name[i] {
            b'+' => out.push(b' '),
            b'%' => {
                let h = name.get(i + 1..i + 3).ok_or(Errno::EINVAL)?;
                let s = std::str::from_utf8(h).map_err(|_| Errno::EINVAL)?;
                out.push(u8::from_str_radix(s, 16).map_err(|_| Errno::EINVAL)?);
                i += 2;
            }
            c => out.push(c),
        }
        i += 1;
    }
    Ok(out)
}

impl Kernel {
    /// A process's SIDs.
    pub(crate) fn sel_task(&self, pid: Pid) -> TaskSids {
        self.selinux.tasks.get(&pid).copied().unwrap_or_default()
    }

    /// A new process: its parent's SIDs (`fork`, `clone`).
    pub(crate) fn sel_fork(&mut self, parent: Pid, child: Pid) {
        let t = self.sel_task(parent);
        if t != TaskSids::default() {
            self.selinux.tasks.insert(child, t);
        }
    }

    /// A process gone.
    pub(crate) fn sel_exit(&mut self, pid: Pid) {
        self.selinux.tasks.remove(&pid);
    }

    /// Writes an audit record to the kernel's log.
    fn sel_log(&mut self, tid: Option<Tid>, audit: &Audit, extra: &str, host: &mut dyn Host) {
        self.selinux.serial += 1;
        let wall = host.realtime_ns();
        let (pid, comm) = match tid {
            Some(t) => (self.pid_of(t), self.thread_name(t)),
            None => (0, b"swapper".to_vec()),
        };
        let line = format!(
            "audit: type={AUDIT_AVC} audit({}.{:03}:{}): {}",
            wall / 1_000_000_000,
            (wall / 1_000_000) % 1000,
            self.selinux.serial,
            audit.line(pid, &comm, extra)
        );
        // KERN_NOTICE, as Linux's audit prints a record when no daemon takes it.
        self.printk(5, line.as_bytes(), host.monotonic_ns());
    }

    /// A check of the kernel's own (`avc_has_perm`): its line logged when the policy audits
    /// it, `EACCES` when it is refused.
    pub(crate) fn sel_check(
        &mut self,
        tid: Option<Tid>,
        (source, target): (Sid, Sid),
        class: Class,
        perms: u32,
        extra: &str,
        host: &mut dyn Host,
    ) -> Result<(), Errno> {
        if self.sel_ask(tid, (source, target), class, perms, extra, host) {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }

    /// A check whose refusal changes what the kernel does rather than failing the call: its
    /// line logged when the policy audits it, and whether it was allowed. A check of no
    /// permission (a name the kernel's class lacks) is refused.
    fn sel_ask(
        &mut self,
        tid: Option<Tid>,
        (source, target): (Sid, Sid),
        class: Class,
        perms: u32,
        extra: &str,
        host: &mut dyn Host,
    ) -> bool {
        let d = self.selinux.server.has_perm(source, target, class, perms);
        if let Some(a) = &d.audit {
            self.sel_log(tid, a, extra, host);
        }
        d.allowed
    }

    /// A check of the caller against the security server (class `security`).
    fn sel_check_security(
        &mut self,
        tid: Tid,
        perm: &str,
        host: &mut dyn Host,
    ) -> Result<(), Errno> {
        let sid = self.sel_task(self.pid_of(tid)).sid;
        let bits = bit(Class::Security, perm);
        self.sel_check(
            Some(tid),
            (sid, isid::SECURITY),
            Class::Security,
            bits,
            "",
            host,
        )
    }

    /// The SID of an inode's label: its `security.selinux` attribute, else what its file system
    /// gives an inode without one ([`Kernel::sel_fs_sid`]).
    pub(crate) fn sel_inode_sid(&mut self, ino: Ino) -> Sid {
        if let Some(label) = self.vfs.get_xattr(ino, XATTR_NAME).map(<[u8]>::to_vec) {
            return self.selinux.server.label_to_sid(&label, isid::FILE);
        }
        // binderfs is a file system of its own on Linux, labelled by the policy's `genfscon`.
        #[cfg(feature = "binder")]
        if let Some(path) = self.binderfs_path(ino) {
            let class = self.sel_inode_class(ino);
            return self.sel_genfs(b"binder", &path, class);
        }
        self.sel_fs_sid(ino)
    }

    /// The SID a file system gives an inode that has no label of its own, as Linux sets the
    /// file system up when the policy loads (or at its mount after): the `file` initial SID's on
    /// one the policy labels by attributes or by transition (`fs_use_xattr`, `fs_use_trans`,
    /// `fs_use_task`); otherwise the label `genfscon` gives the file system's `/`, for every
    /// inode whatever its path (the root file system's `rootfs`), or `unlabeled` when no line
    /// covers it. The file systems labelled by each file's path (`/proc`, `/sys`, selinuxfs,
    /// cgroup2, bpf, binderfs) are labelled where their files are made or read.
    fn sel_fs_sid(&mut self, ino: Ino) -> Sid {
        use crate::vfs::mounts::FsKind;
        let sb = self.vfs.inode(ino).sb;
        let kind = self
            .vfs
            .mounts
            .sbs
            .get(&sb)
            .map_or(FsKind::Rootfs, |s| s.kind);
        if !matches!(
            kind,
            FsKind::Rootfs | FsKind::Tmpfs | FsKind::Devpts | FsKind::Ext4 | FsKind::Erofs
        ) {
            return isid::FILE;
        }
        let name = kind.name();
        if let Some(&sid) = self.selinux.fs_sids.get(name) {
            return sid;
        }
        let sid = if self.selinux.server.fs_use(name.as_bytes()).is_some() {
            isid::FILE
        } else {
            self.selinux
                .server
                .genfs_sid(name.as_bytes(), b"/", Class::Dir)
                .unwrap_or(isid::UNLABELED)
        };
        self.selinux.fs_sids.insert(name, sid);
        sid
    }

    /// The SID `genfscon` gives `path` of file system `fstype`: `unlabeled` when no line of
    /// the policy's covers it, as Linux's `security_genfs_sid` says.
    fn sel_genfs(&mut self, fstype: &[u8], path: &[u8], class: Class) -> Sid {
        let path = if path.is_empty() {
            b"/".as_slice()
        } else {
            path
        };
        (self.selinux.server.genfs_sid(fstype, path, class)).unwrap_or(isid::UNLABELED)
    }

    /// The class of an inode by its type (`inode_mode_to_security_class`).
    pub(crate) fn sel_inode_class(&self, ino: Ino) -> Class {
        match self.vfs.inode(ino).mode & 0o170_000 {
            0o040_000 => Class::Dir,
            0o120_000 => Class::LnkFile,
            0o020_000 => Class::ChrFile,
            0o060_000 => Class::BlkFile,
            0o010_000 => Class::FifoFile,
            0o140_000 => Class::SockFile,
            _ => Class::File,
        }
    }

    /// The SID of a node of the generated tree at `path` (normalised): selinuxfs's, `/sys`'s
    /// and `/proc`'s by `genfscon`, a process's own `/proc/<pid>` by its context
    /// (`selinux_task_to_inode`).
    pub(crate) fn sel_generated_sid(&mut self, tid: Option<Tid>, path: &[u8], class: Class) -> Sid {
        if let Some(rest) = path.strip_prefix(b"/selinuxfs".as_slice())
            && (rest.is_empty() || rest[0] == b'/')
        {
            return self.sel_genfs(b"selinuxfs", rest, class);
        }
        if let Some(rest) = path.strip_prefix(crate::cgroupfs::ROOT_KEY)
            && (rest.is_empty() || rest[0] == b'/')
        {
            return self.sel_genfs(b"cgroup2", rest, class);
        }
        if let Some(rest) = path.strip_prefix(b"/sys".as_slice())
            && (rest.is_empty() || rest[0] == b'/')
        {
            return self.sel_genfs(b"sysfs", rest, class);
        }
        if let Some(rest) = path.strip_prefix(b"/proc".as_slice())
            && (rest.is_empty() || rest[0] == b'/')
        {
            let first = rest.split(|&b| b == b'/').find(|c| !c.is_empty());
            let pid = match first {
                Some(b"self" | b"thread-self") => tid.map(|t| self.pid_of(t)),
                Some(c) => crate::procfs::decimal::<Pid>(c),
                None => None,
            };
            let pid = pid.map(|p| self.thread_dir(p).unwrap_or(p));
            if let Some(pid) = pid.filter(|p| self.procs.contains_key(p)) {
                return self.sel_task(pid).sid;
            }
            return self.sel_genfs(b"proc", rest, class);
        }
        isid::FILE
    }

    /// The fields an audit line gives a file reached by a path or a description (`exec`, a
    /// descriptor used or passed): `path=`, then its file system's `dev=` and `ino=`, as Linux's
    /// lines for a path give them (gk).
    pub(crate) fn sel_file_fields(&self, ino: Ino) -> String {
        let path = self.vfs.path_of(crate::vfs::Loc::root_fs(ino));
        format!(
            " path={} dev=\"{}\" ino={ino}",
            wasmshim_linux_selinux::untrusted(&path),
            self.sel_audit_dev(ino)
        )
    }

    /// The fields an audit line gives an inode checked by itself (`access(2)`, a relabel): its
    /// last name as `name=`, then `dev=` and `ino=`, as Linux's lines for an inode give them (gk).
    fn sel_inode_fields(&self, ino: Ino) -> String {
        let path = self.vfs.path_of(crate::vfs::Loc::root_fs(ino));
        let name = match path.iter().rposition(|&b| b == b'/') {
            Some(i) if path.len() > 1 => &path[i + 1..],
            _ => &path[..],
        };
        format!(
            " name={} dev=\"{}\" ino={ino}",
            wasmshim_linux_selinux::untrusted(name),
            self.sel_audit_dev(ino)
        )
    }

    /// The name an audit line gives inode `ino`'s file system (`dev=`): a loop device's name for
    /// one on a loop device, else its type's (gk).
    fn sel_audit_dev(&self, ino: Ino) -> String {
        use crate::vfs::mounts::FsKind;
        let sb = self.vfs.inode(ino).sb;
        match self.vfs.mounts.sbs.get(&sb) {
            Some(s) if matches!(s.kind, FsKind::Ext4 | FsKind::Erofs) => {
                match crate::vfs::decode_dev(s.dev as u32) {
                    (7, minor) => format!("loop{minor}"),
                    _ => s.kind.name().to_owned(),
                }
            }
            Some(s) => s.kind.name().to_owned(),
            None => "rootfs".to_owned(),
        }
    }

    /// The check of `access(2)` once the permission bits allowed it: the inode's class
    /// permissions for what is asked (`read`, `write`, and `execute`, or `search` for a
    /// directory; `want` in `MAY_*` bits), refused `EACCES` with its line unless the policy
    /// quiets `audit_access` for the pair ([`Security::has_perm_access`]).
    ///
    /// [`Security::has_perm_access`]: wasmshim_linux_selinux::Security::has_perm_access
    pub(crate) fn sel_access(
        &mut self,
        tid: Tid,
        ino: Ino,
        want: u32,
        host: &mut dyn Host,
    ) -> Result<(), Errno> {
        use crate::dac::{MAY_EXEC, MAY_READ, MAY_WRITE};
        let class = self.sel_inode_class(ino);
        let mut perms = 0;
        if want & MAY_READ != 0 {
            perms |= bit(class, "read");
        }
        if want & MAY_WRITE != 0 {
            perms |= bit(class, "write");
        }
        if want & MAY_EXEC != 0 {
            perms |= bit(
                class,
                if class == Class::Dir {
                    "search"
                } else {
                    "execute"
                },
            );
        }
        if perms == 0 {
            return Ok(());
        }
        let source = self.sel_task(self.pid_of(tid)).sid;
        let target = self.sel_inode_sid(ino);
        let d = self.selinux.server.has_perm_access(
            source,
            target,
            class,
            perms,
            bit(class, "audit_access"),
        );
        if let Some(a) = &d.audit {
            let fields = self.sel_inode_fields(ino);
            self.sel_log(Some(tid), a, &fields, host);
        }
        if d.allowed {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }

    // ---- exec ----

    /// Whether the policy lets a task under `no_new_privs` (`nnp`), or a program of a `nosuid`
    /// mount, move from `old` to `new`: the policy capability `nnp_nosuid_transition` and
    /// `process2:nnp_transition`, `process2:nosuid_transition` or both, as the two apply.
    fn sel_nnp_nosuid_transition(
        &mut self,
        tid: Option<Tid>,
        (old, new): (u32, u32),
        (nnp, nosuid): (bool, bool),
        host: &mut dyn Host,
    ) -> bool {
        let mut perms = 0;
        if nnp {
            perms |= bit(Class::Process2, "nnp_transition");
        }
        if nosuid {
            perms |= bit(Class::Process2, "nosuid_transition");
        }
        self.selinux
            .server
            .policycap(POLICYCAP_NNP_NOSUID_TRANSITION)
            && self
                .sel_check(tid, (old, new), Class::Process2, perms, "", host)
                .is_ok()
    }

    /// The checks of an `exec` of the file `ino` (`selinux_bprm_creds_for_exec`), before
    /// anything of the process changes; `nnp`: the task has `no_new_privs`. A bounded type is no
    /// exception to the rule of `no_new_privs` or of a `nosuid` mount here.
    pub(crate) fn sel_exec_check(
        &mut self,
        tid: Option<Tid>,
        pid: Pid,
        ino: Ino,
        nosuid: bool,
        nnp: bool,
        host: &mut dyn Host,
    ) -> Result<ExecSel, Errno> {
        let t = self.sel_task(pid);
        let old = t.sid;
        let file = self.sel_inode_sid(ino);
        let asked = t.exec != 0;
        let mut new = if asked {
            t.exec
        } else {
            self.selinux
                .server
                .compute_sid(old, file, Class::Process, Kind::Transition, None)?
        };
        // Under `no_new_privs`, or from a `nosuid` mount, a change of domain needs the policy
        // capability `nnp_nosuid_transition` and `process2:nnp_transition` or
        // `process2:nosuid_transition` (both, when both apply). Without them a domain the task
        // asked for is refused, `EPERM` under `no_new_privs` and else `EACCES`; the policy's own
        // transition falls back to the old domain, and the program runs as one without a
        // transition.
        if (nnp || nosuid)
            && new != old
            && !self.sel_nnp_nosuid_transition(tid, (old, new), (nnp, nosuid), host)
        {
            if asked {
                return Err(if nnp { Errno::EPERM } else { Errno::EACCES });
            }
            new = old;
        }
        let fields = self.sel_file_fields(ino);
        if new == old {
            let perm = bit(Class::File, "execute_no_trans");
            self.sel_check(tid, (old, file), Class::File, perm, &fields, host)?;
            return Ok(ExecSel {
                old,
                new,
                secure: false,
                siginh: true,
            });
        }
        let transition = bit(Class::Process, "transition");
        self.sel_check(tid, (old, new), Class::Process, transition, "", host)?;
        let entrypoint = bit(Class::File, "entrypoint");
        self.sel_check(tid, (new, file), Class::File, entrypoint, &fields, host)?;
        // What passes from the old domain to the new: each asked and logged as any check is (a
        // policy's `dontaudit` for `noatsecure` is how it quiets that one), its refusal changing
        // what passes rather than refusing the `exec`. `rlimitinh` has nothing to lower here.
        let pair = (old, new);
        let secure = !self.sel_ask(
            tid,
            pair,
            Class::Process,
            bit(Class::Process, "noatsecure"),
            "",
            host,
        );
        let siginh = self.sel_ask(
            tid,
            pair,
            Class::Process,
            bit(Class::Process, "siginh"),
            "",
            host,
        );
        self.sel_ask(
            tid,
            pair,
            Class::Process,
            bit(Class::Process, "rlimitinh"),
            "",
            host,
        );
        Ok(ExecSel {
            old,
            new,
            secure,
            siginh,
        })
    }

    /// Commits an `exec`'s new SIDs, after the point of no return.
    pub(crate) fn sel_exec_commit(&mut self, pid: Pid, e: &ExecSel) {
        let t = TaskSids {
            sid: e.new,
            osid: e.old,
            ..TaskSids::default()
        };
        if t == TaskSids::default() {
            self.selinux.tasks.remove(&pid);
        } else {
            self.selinux.tasks.insert(pid, t);
        }
        if e.old != e.new && !e.siginh {
            // `selinux_bprm_committed_creds`: what the old domain set up does not pass.
            if let Some(p) = self.procs.get_mut(&pid) {
                p.itimers = Default::default();
                p.timers = Default::default();
                p.pending = Default::default();
                let mut actions = *p.sigactions.borrow();
                for a in actions.iter_mut() {
                    *a = wasmshim_linux_abi::structs::KernelSigaction::default();
                }
                p.sigactions = std::rc::Rc::new(std::cell::RefCell::new(actions));
                let threads: Vec<Tid> = p.threads.iter().copied().collect();
                for t in threads {
                    if let Some(t) = self.core.tasks.get_mut(&t) {
                        t.sigmask = 0;
                        t.pending = Default::default();
                    }
                }
            }
        }
    }

    // ---- generated nodes ----

    /// What a selinuxfs mount shows: `rest` the components after its root.
    pub(crate) fn sel_lookup(&self, rest: &[&str]) -> Result<crate::procfs::ProcNode, Errno> {
        use crate::procfs::ProcNode;
        use wasmshim_linux_abi::consts::dtype::{DT_DIR, DT_REG};
        let s = &self.selinux.server;
        let file = |b: Vec<u8>| Ok(ProcNode::File(b));
        let entries =
            |names: &mut dyn Iterator<Item = (Vec<u8>, u8)>| Ok(ProcNode::Dir(names.collect()));
        match rest {
            [] => {
                let files = [
                    "load",
                    "enforce",
                    "access",
                    "context",
                    "create",
                    "member",
                    "relabel",
                    "policyvers",
                    "mls",
                    "deny_unknown",
                    "reject_unknown",
                    "checkreqprot",
                    "status",
                    "policy",
                    "null",
                ];
                let dirs = [
                    "class",
                    "initial_contexts",
                    "booleans",
                    "policy_capabilities",
                ];
                entries(
                    &mut files
                        .iter()
                        .map(|n| (n.as_bytes().to_vec(), DT_REG))
                        .chain(dirs.iter().map(|n| (n.as_bytes().to_vec(), DT_DIR))),
                )
            }
            ["enforce"] => file(num(u8::from(s.enforcing()))),
            ["policyvers"] => file(num(POLICYVERS)),
            ["mls"] => file(num(u8::from(s.mls()))),
            ["deny_unknown"] => file(num(u8::from(s.deny_unknown()))),
            ["reject_unknown"] => file(num(u8::from(s.reject_unknown()))),
            ["checkreqprot"] => file(num(0)),
            ["status"] => file(self.sel_status_bytes()),
            ["policy"] => file(Vec::new()),
            ["load" | "access" | "context" | "create" | "member" | "relabel" | "null"] => {
                file(Vec::new())
            }
            ["class"] => entries(&mut s.classes().into_iter().map(|(n, _, _)| (n, DT_DIR))),
            ["class", c, more @ ..] => {
                let classes = s.classes();
                let (_, value, perms) = classes
                    .iter()
                    .find(|(n, _, _)| n == c.as_bytes())
                    .ok_or(Errno::ENOENT)?;
                match more {
                    [] => entries(
                        &mut [("index", DT_REG), ("perms", DT_DIR)]
                            .into_iter()
                            .map(|(n, t)| (n.as_bytes().to_vec(), t)),
                    ),
                    ["index"] => file(num(value)),
                    ["perms"] => entries(&mut perms.iter().map(|(n, _)| (n.clone(), DT_REG))),
                    ["perms", p] => {
                        let (_, v) = perms
                            .iter()
                            .find(|(n, _)| n == p.as_bytes())
                            .ok_or(Errno::ENOENT)?;
                        file(num(v))
                    }
                    _ => Err(Errno::ENOENT),
                }
            }
            ["initial_contexts"] => entries(
                &mut s
                    .initial_contexts()
                    .into_iter()
                    .map(|(n, _)| (n.as_bytes().to_vec(), DT_REG)),
            ),
            ["initial_contexts", name] => {
                let all = s.initial_contexts();
                let (_, c) = all
                    .into_iter()
                    .find(|(n, _)| n == name)
                    .ok_or(Errno::ENOENT)?;
                file(with_nul(c))
            }
            ["booleans"] => entries(&mut s.bools().into_iter().map(|(n, _)| (n, DT_REG))),
            ["booleans", name] => {
                let (_, on) = s
                    .bools()
                    .into_iter()
                    .find(|(n, _)| n == name.as_bytes())
                    .ok_or(Errno::ENOENT)?;
                file(format!("{} {}", u8::from(on), u8::from(on)).into_bytes())
            }
            ["policy_capabilities"] => Ok(ProcNode::Dir(Vec::new())),
            _ => Err(Errno::ENOENT),
        }
    }

    /// `/proc/<pid>/attr/...`.
    pub(crate) fn sel_attr_lookup(
        &self,
        pid: Pid,
        rest: &[&str],
    ) -> Result<crate::procfs::ProcNode, Errno> {
        use crate::procfs::ProcNode;
        use wasmshim_linux_abi::consts::dtype::DT_REG;
        match rest {
            [] => Ok(ProcNode::Dir(
                Attr::ALL
                    .iter()
                    .map(|(n, _)| (n.as_bytes().to_vec(), DT_REG))
                    .collect(),
            )),
            [name] => {
                let a = Attr::by_name(name).ok_or(Errno::ENOENT)?;
                Ok(ProcNode::File(self.sel_attr_read(pid, a)))
            }
            _ => Err(Errno::ENOENT),
        }
    }

    /// What `/proc/<pid>/attr/<a>` reads: the context with its NUL, or nothing when unset.
    fn sel_attr_read(&self, pid: Pid, a: Attr) -> Vec<u8> {
        let t = self.sel_task(pid);
        let sid = match a {
            Attr::Current => t.sid,
            Attr::Prev => t.osid,
            Attr::Exec => t.exec,
            Attr::Fscreate => t.create,
            Attr::Keycreate => t.keycreate,
            Attr::Sockcreate => t.sockcreate,
        };
        if sid == 0 {
            Vec::new()
        } else {
            with_nul(self.selinux.server.sid_to_context(sid))
        }
    }

    /// The node a path names, if it is one that takes writes or is mapped: selinuxfs's
    /// `load`, `enforce`, transaction files, `null` and `status`, and `/proc/<pid>/attr/<a>`.
    pub(crate) fn sel_special(&self, tid: Tid, path: &[u8]) -> Option<SelNode> {
        let text = std::str::from_utf8(path).ok()?;
        let parts: Vec<&str> = text.split('/').filter(|c| !c.is_empty()).collect();
        match parts.as_slice() {
            ["selinuxfs", name] => Some(match *name {
                "load" => SelNode::Load,
                "enforce" => SelNode::Enforce,
                "access" => SelNode::Access,
                "context" => SelNode::Context,
                "create" => SelNode::Create,
                "member" => SelNode::Member,
                "relabel" => SelNode::Relabel,
                "null" => SelNode::Null,
                "status" => SelNode::Status,
                "policy" => SelNode::Policy,
                _ => return None,
            }),
            ["proc", pid, "attr", name] | ["proc", pid, "task", _, "attr", name] => {
                let pid = match *pid {
                    "self" | "thread-self" => self.pid_of(tid),
                    p => {
                        // A thread's own id names its process's directory.
                        let n = crate::procfs::decimal(p.as_bytes())?;
                        self.thread_dir(n).unwrap_or(n)
                    }
                };
                Some(SelNode::Attr {
                    pid,
                    name: Attr::by_name(name)?,
                })
            }
            _ => None,
        }
    }

    /// Opens one of [`Kernel::sel_special`]'s nodes.
    pub(crate) fn sel_open(
        &mut self,
        tid: Tid,
        node: SelNode,
        write: bool,
        host: &mut dyn Host,
    ) -> Result<SelFile, Errno> {
        let data = match &node {
            SelNode::Enforce => num(u8::from(self.selinux.server.enforcing())),
            SelNode::Status => self.sel_status_bytes(),
            // `sel_open_policy`: checked at the open.
            SelNode::Policy => self.sel_read_policy(tid, host)?,
            SelNode::Attr { pid, name } => {
                if !self.procs.contains_key(pid) {
                    return Err(Errno::ENOENT);
                }
                if write && *pid != self.pid_of(tid) {
                    return Err(Errno::EACCES);
                }
                self.sel_attr_read(*pid, *name)
            }
            _ => Vec::new(),
        };
        if matches!(node, SelNode::Load) && !write {
            // `policy` is read through its own node; `load` is written only.
            return Err(Errno::EACCES);
        }
        Ok(SelFile { node, data })
    }

    /// Reads `/sys/fs/selinux/policy` (`security:read_policy`).
    fn sel_read_policy(&mut self, tid: Tid, host: &mut dyn Host) -> Result<Vec<u8>, Errno> {
        self.sel_check_security(tid, "read_policy", host)?;
        Ok(self
            .selinux
            .server
            .policy_bytes()
            .map(<[u8]>::to_vec)
            .unwrap_or_default())
    }

    /// A write to one of selinuxfs's files or to an attribute: the bytes it took.
    pub(crate) fn sel_write(
        &mut self,
        tid: Tid,
        f: &mut SelFile,
        offset: u64,
        data: &[u8],
        host: &mut dyn Host,
    ) -> Result<usize, Errno> {
        let txn_limit = |d: &[u8]| {
            if d.len() >= TRANSACTION_LIMIT {
                Err(Errno::EFBIG)
            } else {
                Ok(())
            }
        };
        match f.node.clone() {
            SelNode::Null => Ok(data.len()),
            SelNode::Status | SelNode::Policy => Err(Errno::EINVAL),
            SelNode::Load => {
                if offset != 0 {
                    return Err(Errno::EINVAL);
                }
                if data.len() > LOAD_LIMIT {
                    return Err(Errno::ENOMEM);
                }
                self.sel_check_security(tid, "load_policy", host)?;
                let first = !self.selinux.server.initialized();
                self.selinux.server.load_policy(data)?;
                self.selinux.fs_sids.clear();
                if first {
                    self.sel_label_early_inodes();
                }
                self.sel_status_update();
                Ok(data.len())
            }
            SelNode::Enforce => {
                txn_limit(data)?;
                let text = std::str::from_utf8(data).map_err(|_| Errno::EINVAL)?;
                let v: i64 = text
                    .trim_end_matches(['\n', '\0'])
                    .trim()
                    .parse()
                    .map_err(|_| Errno::EINVAL)?;
                let on = v != 0;
                if on != self.selinux.server.enforcing() {
                    self.sel_check_security(tid, "setenforce", host)?;
                    self.selinux.server.set_enforcing(on);
                    self.sel_status_update();
                }
                f.data = num(u8::from(on));
                Ok(data.len())
            }
            SelNode::Access => {
                txn_limit(data)?;
                self.sel_check_security(tid, "compute_av", host)?;
                let fs = fields(data);
                let [s, t, c, ..] = fs.as_slice() else {
                    return Err(Errno::EINVAL);
                };
                let a = self.selinux.server.compute_av_user(s, t, parse_u16(c)?)?;
                f.data = format!(
                    "{:x} {:x} {:x} {:x} {} {:x}",
                    a.allowed, a.decided, a.auditallow, a.auditdeny, a.seqno, a.flags
                )
                .into_bytes();
                Ok(data.len())
            }
            SelNode::Context => {
                txn_limit(data)?;
                self.sel_check_security(tid, "check_context", host)?;
                f.data = with_nul(self.selinux.server.canonical(data)?);
                Ok(data.len())
            }
            SelNode::Create | SelNode::Member | SelNode::Relabel => {
                txn_limit(data)?;
                let (perm, kind) = match f.node {
                    SelNode::Create => ("compute_create", Kind::Transition),
                    SelNode::Member => ("compute_member", Kind::Member),
                    _ => ("compute_relabel", Kind::Change),
                };
                self.sel_check_security(tid, perm, host)?;
                let fs = fields(data);
                let (s, t, c, name) = match fs.as_slice() {
                    [s, t, c] => (s, t, c, None),
                    [s, t, c, n] if f.node == SelNode::Create => (s, t, c, Some(unescape(n)?)),
                    _ => return Err(Errno::EINVAL),
                };
                let ctx =
                    self.selinux
                        .server
                        .compute_user(s, t, parse_u16(c)?, kind, name.as_deref())?;
                f.data = with_nul(ctx);
                Ok(data.len())
            }
            SelNode::Attr { pid, name } => self.sel_setattr(tid, pid, name, data, host),
        }
    }

    /// `selinux_setprocattr`: a process's write of its own attribute.
    fn sel_setattr(
        &mut self,
        tid: Tid,
        pid: Pid,
        name: Attr,
        data: &[u8],
        host: &mut dyn Host,
    ) -> Result<usize, Errno> {
        if pid != self.pid_of(tid) {
            return Err(Errno::EACCES);
        }
        let mut t = self.sel_task(pid);
        let perm = match name {
            Attr::Current => "setcurrent",
            Attr::Exec => "setexec",
            Attr::Fscreate => "setfscreate",
            Attr::Keycreate => "setkeycreate",
            Attr::Sockcreate => "setsockcreate",
            Attr::Prev => return Err(Errno::EINVAL),
        };
        let bits = bit(Class::Process, perm);
        self.sel_check(Some(tid), (t.sid, t.sid), Class::Process, bits, "", host)?;
        // A value that is empty, or a newline alone, clears the attribute.
        let mut v = data;
        if v.last() == Some(&b'\n') {
            v = &v[..v.len() - 1];
        }
        let sid = if v.is_empty() || v == b"\0" {
            0
        } else {
            self.selinux.server.context_to_sid(v)?
        };
        match name {
            Attr::Exec => t.exec = sid,
            Attr::Fscreate => t.create = sid,
            Attr::Keycreate => t.keycreate = sid,
            Attr::Sockcreate => t.sockcreate = sid,
            Attr::Current => {
                if sid == 0 {
                    return Err(Errno::EINVAL);
                }
                if sid != t.sid {
                    let dyn_ = bit(Class::Process, "dyntransition");
                    self.sel_check(Some(tid), (t.sid, sid), Class::Process, dyn_, "", host)?;
                    if self.procs.get(&pid).is_some_and(|p| p.threads.len() > 1) {
                        // A process of more than one thread: Linux asks that the new domain be
                        // bounded by the old; this one refuses it.
                        return Err(Errno::EPERM);
                    }
                    t.osid = t.sid;
                    t.sid = sid;
                }
            }
            Attr::Prev => {}
        }
        if t == TaskSids::default() {
            self.selinux.tasks.remove(&pid);
        } else {
            self.selinux.tasks.insert(pid, t);
        }
        Ok(data.len())
    }

    // ---- the status page ----

    /// `struct selinux_kernel_status` as `selinux_status_open(3)` reads it.
    fn sel_status_bytes(&self) -> Vec<u8> {
        let s = &self.selinux.server;
        let mut b = Vec::with_capacity(20);
        for v in [
            STATUS_VERSION,
            s.sequence(),
            u32::from(s.enforcing()),
            s.policyload(),
            u32::from(s.deny_unknown()),
        ] {
            b.extend_from_slice(&v.to_le_bytes());
        }
        b
    }

    /// The status page's memory object, made at its first use.
    pub(crate) fn sel_status_object(&mut self) -> Result<MemRef, Errno> {
        if let Some(m) = &self.selinux.status {
            return Ok(m.clone());
        }
        let m = self.new_mem_object(None, Some(wasmshim_cpu::PAGE_SIZE))?;
        let _ = m.pages.write(0, &self.sel_status_bytes());
        self.selinux.status = Some(m.clone());
        Ok(m)
    }

    fn sel_status_update(&mut self) {
        let bytes = self.sel_status_bytes();
        if let Some(m) = &self.selinux.status {
            let _ = m.pages.write(0, &bytes);
        }
    }
}

/// A node's form in a checkpoint: a tag, and for an attribute its process and name.
pub(crate) fn node_code(n: &SelNode) -> (u8, u32, u8) {
    match n {
        SelNode::Load => (0, 0, 0),
        SelNode::Enforce => (1, 0, 0),
        SelNode::Access => (2, 0, 0),
        SelNode::Context => (3, 0, 0),
        SelNode::Create => (4, 0, 0),
        SelNode::Member => (5, 0, 0),
        SelNode::Relabel => (6, 0, 0),
        SelNode::Null => (7, 0, 0),
        SelNode::Status => (8, 0, 0),
        SelNode::Policy => (9, 0, 0),
        SelNode::Attr { pid, name } => (10, *pid, name.code()),
    }
}

/// The node [`node_code`] wrote.
pub(crate) fn node_of(tag: u8, pid: u32, attr: u8) -> Option<SelNode> {
    Some(match tag {
        0 => SelNode::Load,
        1 => SelNode::Enforce,
        2 => SelNode::Access,
        3 => SelNode::Context,
        4 => SelNode::Create,
        5 => SelNode::Member,
        6 => SelNode::Relabel,
        7 => SelNode::Null,
        8 => SelNode::Status,
        9 => SelNode::Policy,
        10 => SelNode::Attr {
            pid,
            name: Attr::from_code(attr)?,
        },
        _ => return None,
    })
}

// ---- labels ----

/// The attribute that holds a file's label.
pub(crate) const XATTR_NAME: &[u8] = b"security.selinux";

impl Kernel {
    /// `getxattr(security.selinux)` once a policy is loaded (`selinux_inode_getsecurity`): the
    /// context of the inode's SID, with its NUL. `None` before a policy: the stored value, as
    /// Linux reads it from the file system then.
    pub(crate) fn sel_getxattr(&mut self, ino: Ino) -> Option<Vec<u8>> {
        if !self.selinux.server.initialized() {
            return None;
        }
        let sid = self.sel_inode_sid(ino);
        let mut c = self.selinux.server.sid_to_context(sid);
        c.push(0);
        Some(c)
    }

    /// `setxattr(security.selinux)` once a policy is loaded (`selinux_inode_setxattr`): the
    /// caller may relabel from the old label and to the new one, which must be a valid
    /// context. Gives the value to store, the context in its canonical form.
    pub(crate) fn sel_setxattr(
        &mut self,
        tid: Tid,
        ino: Ino,
        value: &[u8],
        host: &mut dyn Host,
    ) -> Result<Option<Vec<u8>>, Errno> {
        if !self.selinux.server.initialized() {
            return Ok(None);
        }
        let me = self.sel_task(self.pid_of(tid)).sid;
        let old = self.sel_inode_sid(ino);
        let fields = self.sel_inode_fields(ino);
        let class = self.sel_inode_class(ino);
        let from = bit(class, "relabelfrom");
        self.sel_check(Some(tid), (me, old), class, from, &fields, host)?;
        let new = self.selinux.server.context_to_sid(value)?;
        let to = bit(class, "relabelto");
        self.sel_check(Some(tid), (me, new), class, to, &fields, host)?;
        let mut c = self.selinux.server.sid_to_context(new);
        c.push(0);
        Ok(Some(c))
    }
}

// ---- binder ----

impl Kernel {
    /// A check as [`Kernel::sel_check`] makes it, its audit record kept for
    /// [`Kernel::sel_flush`].
    #[cfg_attr(not(feature = "binder"), allow(dead_code))]
    fn sel_check_later(
        &mut self,
        tid: Option<Tid>,
        (source, target): (Sid, Sid),
        class: Class,
        perms: u32,
        extra: String,
    ) -> Result<(), Errno> {
        let d = self.selinux.server.has_perm(source, target, class, perms);
        if let Some(a) = d.audit {
            self.selinux.pending.push((tid, a, extra));
        }
        if d.allowed {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }

    /// Writes the audit records kept by checks made without a clock.
    pub(crate) fn sel_flush(&mut self, host: &mut dyn Host) {
        for (tid, a, extra) in std::mem::take(&mut self.selinux.pending) {
            self.sel_log(tid, &a, &extra, host);
        }
    }
}

#[cfg(feature = "binder")]
impl Kernel {
    /// A binder device opened: the driver's process `id` has the opener's SID.
    pub(crate) fn sel_binder_open(&mut self, tid: Tid, id: u64) {
        let sid = self.sel_task(self.pid_of(tid)).sid;
        if sid != isid::KERNEL {
            self.selinux.binder.insert(id, sid);
        }
    }

    /// The driver's process `id` gone.
    pub(crate) fn sel_binder_release(&mut self, id: u64) {
        self.selinux.binder.remove(&id);
    }

    fn sel_binder_sid(&self, id: u64) -> Sid {
        self.selinux
            .binder
            .get(&id)
            .copied()
            .unwrap_or(isid::KERNEL)
    }

    fn sel_current(&self, tid: Option<Tid>) -> Sid {
        tid.map_or(isid::KERNEL, |t| self.sel_task(self.pid_of(t)).sid)
    }

    /// `selinux_binder_set_context_mgr`: the caller may make `mgr` (the opener of the device)
    /// the context manager.
    pub(crate) fn sel_binder_set_context_mgr(
        &mut self,
        tid: Option<Tid>,
        mgr: u64,
    ) -> Result<(), Errno> {
        let pair = (self.sel_current(tid), self.sel_binder_sid(mgr));
        let perm = bit(Class::Binder, "set_context_mgr");
        self.sel_check_later(tid, pair, Class::Binder, perm, String::new())
    }

    /// `selinux_binder_transaction`: a caller other than the sender impersonates it, and the
    /// sender calls the receiver.
    pub(crate) fn sel_binder_transaction(
        &mut self,
        tid: Option<Tid>,
        from: u64,
        to: u64,
    ) -> Result<(), Errno> {
        let me = self.sel_current(tid);
        let (from, to) = (self.sel_binder_sid(from), self.sel_binder_sid(to));
        if me != from {
            let perm = bit(Class::Binder, "impersonate");
            self.sel_check_later(tid, (me, from), Class::Binder, perm, String::new())?;
        }
        let perm = bit(Class::Binder, "call");
        self.sel_check_later(tid, (from, to), Class::Binder, perm, String::new())
    }

    /// `selinux_binder_transfer_binder`: the sender passes an object or a handle.
    pub(crate) fn sel_binder_transfer_binder(
        &mut self,
        tid: Option<Tid>,
        from: u64,
        to: u64,
    ) -> Result<(), Errno> {
        let pair = (self.sel_binder_sid(from), self.sel_binder_sid(to));
        let perm = bit(Class::Binder, "transfer");
        self.sel_check_later(tid, pair, Class::Binder, perm, String::new())
    }

    /// `selinux_binder_transfer_file`: the receiver may use the description, and may have of
    /// its file what the description was opened for. The description's own SID (its opener's)
    /// is not kept here: the sender's stands for it.
    pub(crate) fn sel_binder_transfer_file(
        &mut self,
        tid: Option<Tid>,
        from: u64,
        to: u64,
        file: &crate::fd::FileRef,
    ) -> Result<(), Errno> {
        let (fsid, to) = (self.sel_binder_sid(from), self.sel_binder_sid(to));
        let (kind, flags) = {
            let f = file.borrow();
            (f.kind.clone(), f.flags)
        };
        use crate::fd::FileKind;
        let path = file.borrow().path.clone();
        let (target, class, extra) = match kind {
            FileKind::Inode { ino, .. } => {
                let class = self.sel_inode_class(ino);
                (self.sel_inode_sid(ino), class, self.sel_file_fields(ino))
            }
            // pipefs labels a pipe with its maker's context (`fs_use_task`): its sender's here.
            // A named FIFO is its inode.
            FileKind::Pipe { fifo: Some(at), .. } => (
                self.sel_inode_sid(at.ino),
                Class::FifoFile,
                self.sel_file_fields(at.ino),
            ),
            FileKind::Pipe { .. } => (fsid, Class::FifoFile, String::new()),
            // `/proc`, `/sys` and selinuxfs: `genfscon`, or the process a `/proc/<pid>` is.
            FileKind::Proc { .. } | FileKind::Selinux(_) => (
                self.sel_generated_sid(tid, &path, Class::File),
                Class::File,
                String::new(),
            ),
            FileKind::ProcDir { .. } => (
                self.sel_generated_sid(tid, &path, Class::Dir),
                Class::Dir,
                String::new(),
            ),
            // Descriptions of other kinds: their inodes' labels are not modelled.
            _ => (fsid, Class::File, String::new()),
        };
        if to != fsid {
            let perm = bit(Class::Fd, "use");
            self.sel_check_later(tid, (to, fsid), Class::Fd, perm, extra.clone())?;
        }
        // A bpf(2) object's descriptor: its class's check (`bpf_fd_pass`, gk); its inode is
        // the kernel's own, and not checked as a file.
        #[cfg(feature = "bpf")]
        if let FileKind::Bpf { obj } = kind {
            use wasmshim_linux_abi::consts::open;
            let acc = flags & open::O_ACCMODE;
            let access = (acc != open::O_WRONLY, acc != open::O_RDONLY);
            return self.sel_bpf_fd(tid, to, obj, access);
        }
        if !matches!(
            kind,
            crate::fd::FileKind::Inode { .. } | crate::fd::FileKind::Pipe { .. }
        ) {
            return Ok(());
        }
        // `file_to_av`: read and write (append with `O_APPEND`) as opened; ioctl if neither.
        use wasmshim_linux_abi::consts::open;
        let acc = flags & open::O_ACCMODE;
        let path_only = flags & open::O_PATH != 0;
        let mut av = 0;
        if !path_only && (acc == open::O_RDONLY || acc == open::O_RDWR) {
            av |= bit(class, "read");
        }
        if !path_only && (acc == open::O_WRONLY || acc == open::O_RDWR) {
            let append = flags & open::O_APPEND != 0;
            av |= bit(class, if append { "append" } else { "write" });
        }
        if av == 0 {
            av = bit(class, "ioctl");
        }
        self.sel_check_later(tid, (to, target), class, av, extra)
    }

    /// The security context a binder call carries for its sender, with its NUL.
    pub(crate) fn sel_binder_context(&self, from: u64) -> Vec<u8> {
        let mut c = self
            .selinux
            .server
            .sid_to_context(self.sel_binder_sid(from));
        c.push(0);
        c
    }
}

// ---- labels of new files ----

impl Kernel {
    /// The label a new object of `class` named `name` in directory `dir` gets
    /// (`selinux_inode_init_security`): the maker's `fscreate`, or the policy's transition from
    /// the maker's context and the directory's label with the name; on a bpf file system, what
    /// [`Kernel::sel_bpffs_label`] says. `None` before a policy:
    /// Linux labels nothing then. An error refuses the creation.
    pub(crate) fn sel_new_label(
        &mut self,
        tid: Tid,
        dir: Ino,
        name: &[u8],
        class: Class,
    ) -> Result<Option<Vec<u8>>, Errno> {
        #[cfg(feature = "bpf")]
        if self.selinux.server.initialized() && self.on_bpffs(dir) {
            return Ok(Some(self.sel_bpffs_label(dir, Some(name), class)));
        }
        let dir_sid = self.sel_inode_sid(dir);
        self.sel_new_label_in(tid, dir_sid, name, class)
    }

    /// As [`Kernel::sel_new_label`], with the directory's SID given.
    pub(crate) fn sel_new_label_in(
        &mut self,
        tid: Tid,
        dir_sid: Sid,
        name: &[u8],
        class: Class,
    ) -> Result<Option<Vec<u8>>, Errno> {
        if !self.selinux.server.initialized() {
            return Ok(None);
        }
        let t = self.sel_task(self.pid_of(tid));
        let sid = if t.create != 0 {
            t.create
        } else {
            self.selinux
                .server
                .compute_sid(t.sid, dir_sid, class, Kind::Transition, Some(name))?
        };
        Ok(Some(with_nul(self.selinux.server.sid_to_context(sid))))
    }

    /// The label `genfscon bpf` gives the path of `name` in directory `dir` of a bpf file system
    /// (of `dir` itself when `name` is `None`), with its NUL. It is given when the inode is made
    /// and a rename keeps it, which a loader relies on when it pins an object in a directory of
    /// the label it wants and renames it into place; `fscreate` and the policy's transitions
    /// play no part (as Linux 6.12 labels them). A symbolic link takes the file system's own
    /// label, its root's, unless the policy has the capability `genfs_seclabel_symlinks` (a link
    /// under a path of another label read the root's on Linux 6.12; the capability's part is gk).
    #[cfg(feature = "bpf")]
    pub(crate) fn sel_bpffs_label(
        &mut self,
        dir: Ino,
        name: Option<&[u8]>,
        class: Class,
    ) -> Vec<u8> {
        let by_path = class != Class::LnkFile
            || self
                .selinux
                .server
                .policycap(POLICYCAP_GENFS_SECLABEL_SYMLINKS);
        let (path, class) = if by_path {
            let mut path = self.vfs.path_in_superblock(dir);
            if let Some(name) = name {
                if path != b"/" {
                    path.push(b'/');
                }
                path.extend_from_slice(name);
            }
            (path, class)
        } else {
            (b"/".to_vec(), Class::Dir)
        };
        let sid = self.sel_genfs(b"bpf", &path, class);
        with_nul(self.selinux.server.sid_to_context(sid))
    }

    /// Writes the label [`Kernel::sel_new_label`] gave to the new inode.
    pub(crate) fn sel_set_label(
        &mut self,
        ino: Ino,
        label: Option<Vec<u8>>,
        now: wasmshim_linux_abi::structs::Timespec,
    ) {
        if let Some(l) = label {
            self.vfs.set_xattr(ino, XATTR_NAME, Some(l), now);
        }
    }

    /// The label of a new pseudo-terminal: devpts is `fs_use_trans` in Linux's policies, so
    /// the transition is from the file system's context.
    pub(crate) fn sel_pts_label(
        &mut self,
        tid: Tid,
        dir: Ino,
        name: &[u8],
    ) -> Result<Option<Vec<u8>>, Errno> {
        let dir_sid = match self.selinux.server.fs_use(b"devpts") {
            Some(wasmshim_linux_selinux::FsUse::Trans(s)) => s,
            _ => self.sel_inode_sid(dir),
        };
        self.sel_new_label_in(tid, dir_sid, name, Class::ChrFile)
    }

    /// The label of a new memfd, made by `tid`: Linux makes a memfd on shmem's internal mount,
    /// which the policy labels as it labels tmpfs, by transition (`fs_use_trans tmpfs`), so
    /// the file takes the policy's transition from its maker's context to tmpfs's for class
    /// `file`, tmpfs's own context when the policy names none. `None` before a policy, and
    /// when the policy labels tmpfs otherwise. A process is refused a file passed to it whose
    /// label its policy does not let it use, so a memfd without one cannot be handed on.
    /// Not here (gk): Linux 6.18's policy capability `memfd_class`, under which a memfd is of
    /// class `memfd_file`.
    pub(crate) fn sel_memfd_label(&mut self, tid: Tid) -> Option<Vec<u8>> {
        if !self.selinux.server.initialized() {
            return None;
        }
        let Some(wasmshim_linux_selinux::FsUse::Trans(fs)) = self.selinux.server.fs_use(b"tmpfs")
        else {
            return None;
        };
        let maker = self.sel_task(self.pid_of(tid)).sid;
        Some(self.sel_trans_label(maker, fs, Class::File))
    }

    /// The label a file system labelled by transition (`fs_use_trans`, from context `fs`) gives
    /// an inode of `class` that has none of its own and was made by `creator`: the policy's
    /// transition from the creator's context to the file system's (the file system's own
    /// context when the policy names none).
    fn sel_trans_label(&mut self, creator: Sid, fs: Sid, class: Class) -> Vec<u8> {
        let sid = self
            .selinux
            .server
            .compute_sid(creator, fs, class, Kind::Transition, None)
            .unwrap_or(fs);
        with_nul(self.selinux.server.sid_to_context(sid))
    }

    /// At the first load of a policy: every inode without a label of its own on a file system
    /// the policy labels by transition (`fs_use_trans`) takes one, as made by the kernel's
    /// context, which every process had before. Linux sets up a superblock mounted before the
    /// policy, and labels the inodes it already holds, when the policy loads; files kept in
    /// extended attributes (`fs_use_xattr`) keep the `file` initial SID's context.
    fn sel_label_early_inodes(&mut self) {
        let mut uses = BTreeMap::new();
        for (ino, kind) in self.vfs.without_xattr(XATTR_NAME) {
            // A bpf file system mounted before the policy: by each file's path then.
            #[cfg(feature = "bpf")]
            if kind == FsKind::Bpf {
                let class = self.sel_inode_class(ino);
                let label = self.sel_bpffs_label(ino, None, class);
                self.vfs.put_xattr(ino, XATTR_NAME, label);
                continue;
            }
            let fs_use = *uses
                .entry(kind.name())
                .or_insert_with(|| self.selinux.server.fs_use(kind.name().as_bytes()));
            if let Some(wasmshim_linux_selinux::FsUse::Trans(fs)) = fs_use {
                let class = self.sel_inode_class(ino);
                let label = self.sel_trans_label(isid::KERNEL, fs, class);
                self.vfs.put_xattr(ino, XATTR_NAME, label);
            }
        }
    }

    /// A new superblock of `kind` mounted by `tid` once a policy is loaded: on a file system
    /// labelled by transition its root takes the transition from the mounter's context.
    pub(crate) fn sel_new_superblock(&mut self, tid: Tid, kind: FsKind, root: Ino) {
        if !self.selinux.server.initialized() || self.vfs.get_xattr(root, XATTR_NAME).is_some() {
            return;
        }
        #[cfg(feature = "bpf")]
        if kind == FsKind::Bpf {
            let label = self.sel_bpffs_label(root, None, Class::Dir);
            self.vfs.put_xattr(root, XATTR_NAME, label);
            return;
        }
        if let Some(wasmshim_linux_selinux::FsUse::Trans(fs)) =
            self.selinux.server.fs_use(kind.name().as_bytes())
        {
            let creator = self.sel_task(self.pid_of(tid)).sid;
            let label = self.sel_trans_label(creator, fs, Class::Dir);
            self.vfs.put_xattr(root, XATTR_NAME, label);
        }
    }

    /// The label a new socket made by `tid` gets: its `sockcreate` attribute, else its context.
    /// Linux asks the policy for a transition from that context to itself in the socket's
    /// class; here no transition of a socket class is looked up.
    pub(crate) fn sel_socket_sid(&self, tid: Tid) -> Sid {
        let t = self.sel_task(self.pid_of(tid));
        if t.sockcreate != 0 {
            t.sockcreate
        } else {
            t.sid
        }
    }

    /// The context of `sid` as the kernel hands it out: with its NUL.
    pub(crate) fn sel_context(&self, sid: Sid) -> Vec<u8> {
        with_nul(self.selinux.server.sid_to_context(sid))
    }

    /// `removexattr(security.selinux)`: no one may remove a label once a policy is loaded.
    pub(crate) fn sel_removexattr(&self) -> Result<(), Errno> {
        if self.selinux.server.initialized() {
            Err(Errno::EACCES)
        } else {
            Ok(())
        }
    }
}

impl Kernel {
    /// `getxattr(security.selinux)` of a node of the generated tree once a policy is loaded:
    /// its context, with its NUL.
    pub(crate) fn sel_generated_label(
        &mut self,
        tid: Tid,
        path: &[u8],
        dir: bool,
    ) -> Option<Vec<u8>> {
        if !self.selinux.server.initialized() {
            return None;
        }
        let class = if dir { Class::Dir } else { Class::File };
        let sid = self.sel_generated_sid(Some(tid), path, class);
        Some(with_nul(self.selinux.server.sid_to_context(sid)))
    }
}

/// The kernel log's check (class `system`, of the caller against the kernel): reading the whole
/// log or its size is `syslog_read`, the console's three actions `syslog_console`, every other
/// action (`/proc/kmsg`'s open and reads among them) `syslog_mod`, as Linux's `syslog` hook is
/// known to ask (not seen on a machine with SELinux).
impl Kernel {
    pub(crate) fn sel_syslog(
        &mut self,
        tid: Tid,
        act: u64,
        host: &mut dyn Host,
    ) -> Result<(), Errno> {
        use crate::kmsg::action;
        let perms = match act {
            action::READ_ALL | action::SIZE_BUFFER => bit(Class::System, "syslog_read"),
            action::CONSOLE_OFF | action::CONSOLE_ON | action::CONSOLE_LEVEL => {
                bit(Class::System, "syslog_console")
            }
            _ => bit(Class::System, "syslog_mod"),
        };
        let sid = self.sel_task(self.pid_of(tid)).sid;
        self.sel_check(
            Some(tid),
            (sid, isid::KERNEL),
            Class::System,
            perms,
            "",
            host,
        )
    }
}

/// bpf(2)'s checks (class `bpf`): a map made and a program loaded, each checked of the caller
/// against itself; a descriptor of an object made or received, checked of its holder against
/// the object's label, which is its maker's (gk: the hooks `bpf`, `bpf_map`, `bpf_prog` and
/// the passing of a descriptor).
#[cfg(feature = "bpf")]
impl Kernel {
    /// The caller's SID, the label of what it makes.
    pub(crate) fn sel_bpf_label(&self, tid: Tid) -> u32 {
        self.sel_task(self.pid_of(tid)).sid
    }

    /// `BPF_MAP_CREATE` (`map_create`) and `BPF_PROG_LOAD` (`prog_load`) by `tid`; other
    /// commands are not checked here.
    pub(crate) fn sel_bpf_command(
        &mut self,
        tid: Tid,
        cmd: u32,
        host: &mut dyn Host,
    ) -> Result<(), Errno> {
        let perm = match cmd {
            wasmshim_linux_bpf::cmd::MAP_CREATE => "map_create",
            wasmshim_linux_bpf::cmd::PROG_LOAD => "prog_load",
            _ => return Ok(()),
        };
        let sid = self.sel_bpf_label(tid);
        let perms = bit(Class::Bpf, perm);
        self.sel_check(Some(tid), (sid, sid), Class::Bpf, perms, "", host)
    }

    /// What a holder of `sid` may be given a descriptor of `obj` with access `read`, `write`:
    /// a map's `map_read` and `map_write` as asked, a program's `prog_run`, a BTF's nothing.
    /// Checked later, its audit kept until a clock is at hand.
    pub(crate) fn sel_bpf_fd(
        &mut self,
        tid: Option<Tid>,
        sid: u32,
        obj: wasmshim_linux_bpf::ObjId,
        (read, write): (bool, bool),
    ) -> Result<(), Errno> {
        use wasmshim_linux_bpf::Kind;
        let Some(target) = self.bpf.label_of(obj) else {
            return Ok(());
        };
        let perms = match self.bpf.kind_of(obj) {
            Some(Kind::Map) => {
                let r = if read { bit(Class::Bpf, "map_read") } else { 0 };
                r | if write {
                    bit(Class::Bpf, "map_write")
                } else {
                    0
                }
            }
            Some(Kind::Prog) => bit(Class::Bpf, "prog_run"),
            _ => 0,
        };
        if perms == 0 {
            return Ok(());
        }
        self.sel_check_later(tid, (sid, target), Class::Bpf, perms, String::new())
    }
}

#[cfg(test)]
mod tests {
    use wasmshim_linux_selinux::Class;
    use wasmshim_linux_selinux::classes::CLASSES;

    /// Every permission this module asks is one its class has: a name the class lacks would be
    /// a check of nothing (refused by the server, but a mistake all the same). The names are
    /// read from this file's own source; those passed through a variable are listed.
    #[test]
    fn every_permission_asked_is_its_classs() {
        let src: String = include_str!("selinux.rs")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let class_of = |n: &str| CLASSES.iter().copied().find(|c| format!("{c:?}") == n);
        let mut asked: Vec<(Class, String)> = Vec::new();
        let files = [
            Class::File,
            Class::Dir,
            Class::LnkFile,
            Class::ChrFile,
            Class::BlkFile,
            Class::SockFile,
            Class::FifoFile,
        ];
        let mut rest = src.as_str();
        while let Some(i) = rest.find("bit(") {
            rest = &rest[i + 4..];
            // The call alone, up to its `)`: a name in a variable is not a literal of it.
            let call = rest.split(')').next().unwrap_or("");
            let Some((arg, after)) = call.split_once(",\"") else {
                continue;
            };
            let Some((name, _)) = after.split_once('"') else {
                continue;
            };
            if let Some(c) = arg.strip_prefix("Class::") {
                asked.push((
                    class_of(c).unwrap_or_else(|| panic!("{c}")),
                    name.to_owned(),
                ));
            } else if arg == "class" {
                asked.extend(files.iter().map(|&c| (c, name.to_owned())));
            }
        }
        let mut rest = src.as_str();
        while let Some(i) = rest.find("sel_check_security(tid,\"") {
            rest = &rest[i + 24..];
            let name = rest.split('"').next().unwrap();
            asked.push((Class::Security, name.to_owned()));
        }
        // Passed through a variable.
        for n in ["compute_create", "compute_member", "compute_relabel"] {
            asked.push((Class::Security, n.to_owned()));
        }
        for n in [
            "setcurrent",
            "setexec",
            "setfscreate",
            "setkeycreate",
            "setsockcreate",
        ] {
            asked.push((Class::Process, n.to_owned()));
        }
        assert!(asked.len() > 25, "{asked:?}");
        for (c, n) in &asked {
            assert!(c.bit(n).is_some_and(|b| b != 0), "{c:?} has no {n}");
        }
    }
}
