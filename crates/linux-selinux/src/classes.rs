//! The classes and permissions the kernel checks itself, by the names policies give them, and
//! their mapping onto a loaded policy's values (`selinux_set_mapping`'s work for the kernel).
//!
//! The kernel's checks are made in these terms; a policy names them in its own order. A class
//! or permission the policy lacks is decided by the policy's `handle_unknown`: allowed when it
//! says allow, refused otherwise. The list holds the classes this kernel has a check for; a
//! Linux kernel's holds more (sockets, IPC, keys, capabilities and others).

use crate::policy::{Policy, perm_bit};

/// A class of object the kernel checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum Class {
    /// The security server itself (`security`).
    Security,
    /// A process (`process`).
    Process,
    /// More of a process (`process2`).
    Process2,
    /// An open file description (`fd`).
    Fd,
    /// A mounted file system (`filesystem`).
    Filesystem,
    /// A regular file (`file`).
    File,
    /// A directory (`dir`).
    Dir,
    /// A symbolic link (`lnk_file`).
    LnkFile,
    /// A character device (`chr_file`).
    ChrFile,
    /// A block device (`blk_file`).
    BlkFile,
    /// A socket's name in the file system (`sock_file`).
    SockFile,
    /// A named pipe (`fifo_file`).
    FifoFile,
    /// An anonymous file of the kernel's, such as an eventfd (`anon_inode`).
    AnonInode,
    /// A file of `memfd_create` (`memfd_file`).
    MemfdFile,
    /// binder (`binder`).
    Binder,
    /// A bpf(2) map or program (`bpf`).
    Bpf,
    /// The kernel as a whole (`system`): its log, among others.
    System,
}

/// Every class, in this order; a class's index is its place here. New classes go at the end: a saved
/// cache of decisions names classes by index.
pub const CLASSES: [Class; 17] = [
    Class::Security,
    Class::Process,
    Class::Process2,
    Class::Fd,
    Class::Filesystem,
    Class::File,
    Class::Dir,
    Class::LnkFile,
    Class::ChrFile,
    Class::BlkFile,
    Class::SockFile,
    Class::FifoFile,
    Class::AnonInode,
    Class::MemfdFile,
    Class::Binder,
    Class::Bpf,
    Class::System,
];

/// The permissions every file-like class shares (the policy's `common file`), bit `i` the
/// `i`-th name.
const FILE: [&str; 25] = [
    "ioctl",
    "read",
    "write",
    "create",
    "getattr",
    "setattr",
    "lock",
    "relabelfrom",
    "relabelto",
    "append",
    "map",
    "unlink",
    "link",
    "rename",
    "execute",
    "quotaon",
    "mounton",
    "audit_access",
    "open",
    "execmod",
    "watch",
    "watch_mount",
    "watch_sb",
    "watch_with_perm",
    "watch_reads",
];

impl Class {
    /// The name a policy gives the class.
    pub fn name(self) -> &'static str {
        match self {
            Self::Security => "security",
            Self::Process => "process",
            Self::Process2 => "process2",
            Self::Fd => "fd",
            Self::Filesystem => "filesystem",
            Self::File => "file",
            Self::Dir => "dir",
            Self::LnkFile => "lnk_file",
            Self::ChrFile => "chr_file",
            Self::BlkFile => "blk_file",
            Self::SockFile => "sock_file",
            Self::FifoFile => "fifo_file",
            Self::AnonInode => "anon_inode",
            Self::MemfdFile => "memfd_file",
            Self::Binder => "binder",
            Self::Bpf => "bpf",
            Self::System => "system",
        }
    }

    /// The class's place in [`CLASSES`].
    pub fn index(self) -> usize {
        CLASSES.iter().position(|&c| c == self).unwrap_or(0)
    }

    /// Whether this is a class of files, whose permissions start with the shared ones.
    pub fn is_file(self) -> bool {
        matches!(
            self,
            Self::File
                | Self::Dir
                | Self::LnkFile
                | Self::ChrFile
                | Self::BlkFile
                | Self::SockFile
                | Self::FifoFile
                | Self::AnonInode
                | Self::MemfdFile
        )
    }

    /// The permission of bit `i` of a check of this class.
    pub fn perm(self, i: u32) -> Option<&'static str> {
        let i = i as usize;
        let own: &[&str] = match self {
            Self::Security => &[
                "compute_av",
                "compute_create",
                "compute_member",
                "check_context",
                "load_policy",
                "compute_relabel",
                "compute_user",
                "setenforce",
                "setbool",
                "setsecparam",
                "setcheckreqprot",
                "read_policy",
                "validate_trans",
            ],
            Self::Process => &[
                "fork",
                "transition",
                "sigchld",
                "sigkill",
                "sigstop",
                "signull",
                "signal",
                "ptrace",
                "getsched",
                "setsched",
                "getsession",
                "getpgid",
                "setpgid",
                "getcap",
                "setcap",
                "share",
                "getattr",
                "setexec",
                "setfscreate",
                "noatsecure",
                "siginh",
                "setrlimit",
                "rlimitinh",
                "dyntransition",
                "setcurrent",
                "execmem",
                "execstack",
                "execheap",
                "setkeycreate",
                "setsockcreate",
                "getrlimit",
            ],
            Self::Process2 => &["nnp_transition", "nosuid_transition"],
            Self::Fd => &["use"],
            Self::Filesystem => &[
                "mount",
                "remount",
                "unmount",
                "getattr",
                "relabelfrom",
                "relabelto",
                "associate",
                "quotamod",
                "quotaget",
                "watch",
            ],
            Self::Binder => &["impersonate", "call", "set_context_mgr", "transfer"],
            Self::Bpf => &[
                "map_create",
                "map_read",
                "map_write",
                "prog_load",
                "prog_run",
            ],
            Self::System => &[
                "ipc_info",
                "syslog_read",
                "syslog_mod",
                "syslog_console",
                "module_request",
                "module_load",
            ],
            Self::File | Self::ChrFile | Self::MemfdFile => &["execute_no_trans", "entrypoint"],
            Self::Dir => &["add_name", "remove_name", "reparent", "search", "rmdir"],
            Self::LnkFile | Self::BlkFile | Self::SockFile | Self::FifoFile | Self::AnonInode => {
                &[]
            }
        };
        if self.is_file() {
            FILE.get(i)
                .or_else(|| i.checked_sub(FILE.len()).and_then(|j| own.get(j)))
                .copied()
        } else {
            own.get(i).copied()
        }
    }

    /// The bit of a permission of this class, by its name.
    pub fn bit(self, name: &str) -> Option<u32> {
        (0..32)
            .find(|&i| self.perm(i) == Some(name))
            .map(|i| 1 << i)
    }
}

/// One class's mapping onto a policy: its value there, and each of its bits' bit there (0 when
/// the policy lacks the permission).
#[derive(Clone, Debug, Default)]
pub(crate) struct Mapped {
    pub value: u32,
    pub bits: [u32; 32],
}

/// The mapping of every class onto a policy; `value` 0 when the policy lacks the class.
pub(crate) fn map(p: &Policy) -> Vec<Mapped> {
    CLASSES
        .iter()
        .map(|&c| {
            let Some(&value) = p.class_names.get(c.name().as_bytes()) else {
                return Mapped::default();
            };
            let class = &p.classes[value as usize - 1];
            let mut bits = [0; 32];
            for (i, b) in bits.iter_mut().enumerate() {
                if let Some(n) = c.perm(i as u32) {
                    *b = perm_bit(p, class, n.as_bytes()).unwrap_or(0);
                }
            }
            Mapped { value, bits }
        })
        .collect()
}

/// The names of the permissions in `perms` of a check of `class`, in bit order.
pub(crate) fn names(class: Class, perms: u32) -> Vec<&'static str> {
    (0..32)
        .filter(|i| perms & (1 << i) != 0)
        .filter_map(|i| class.perm(i))
        .collect()
}
