//! `/proc/config.gz` (Linux's `CONFIG_IKCONFIG_PROC`): the configuration the machine behaves as,
//! in the form Linux prints it, gzip-compressed.
//!
//! Each line is one the machine makes true, generated from the features it was built with: an
//! option is `=y` only where a program can find what it gives (its calls, devices, files or
//! sockets) and they work as Linux's do. What the machine does in part, or not at all, has no
//! line, as an option whose dependencies are off has none in Linux's own file. The exceptions
//! are a few options a kernel that leaves them off says so of (`# CONFIG_X is not set`), where
//! programs look for that word. Options of the kernel's own insides (its compiler, hardening,
//! stack layout, scheduler) have no line: the machine is not built from them.
//!
//! The gzip stream holds the text in stored (uncompressed) blocks with its CRC-32 (RFC 1951,
//! section 3.2.4; RFC 1952): a reader inflates it as any other, and nothing here compresses.

/// The options the machine behaves as: `(name, value)`. `value` is Linux's own: `y`, or a quoted
/// string.
fn options() -> Vec<(&'static str, &'static str)> {
    let mut o = vec![
        // The processor: AArch64 programs, 64-bit, with virtual memory (`mmap`, `mprotect`).
        ("CONFIG_ARM64", "y"),
        ("CONFIG_64BIT", "y"),
        ("CONFIG_MMU", "y"),
        // Programs: ELF executables and `#!` scripts (`execve`).
        ("CONFIG_BINFMT_ELF", "y"),
        ("CONFIG_BINFMT_SCRIPT", "y"),
        // Users and groups, with their ids, `setuid` and the rest.
        ("CONFIG_MULTIUSER", "y"),
        // The calls these options add, each answered as Linux does.
        ("CONFIG_ADVISE_SYSCALLS", "y"), // madvise, fadvise64
        ("CONFIG_AIO", "y"),             // io_setup, io_submit, io_getevents
        ("CONFIG_EPOLL", "y"),
        ("CONFIG_EVENTFD", "y"),
        ("CONFIG_FILE_LOCKING", "y"), // flock, fcntl's locks
        ("CONFIG_FUTEX", "y"),
        ("CONFIG_INOTIFY_USER", "y"),
        ("CONFIG_MEMFD_CREATE", "y"),
        ("CONFIG_POSIX_MQUEUE", "y"), // mq_open and the rest
        ("CONFIG_POSIX_TIMERS", "y"), // timer_create and the rest
        ("CONFIG_SIGNALFD", "y"),
        ("CONFIG_SYSVIPC", "y"), // shmget, semget, msgget
        ("CONFIG_TIMERFD", "y"),
        ("CONFIG_USERFAULTFD", "y"),
        // Seccomp, strict and with filters (`seccomp`, `prctl`).
        ("CONFIG_SECCOMP", "y"),
        ("CONFIG_SECCOMP_FILTER", "y"),
        // Clocks: `clock_getres` says 1 ns.
        ("CONFIG_HIGH_RES_TIMERS", "y"),
        // The mount namespace (`unshare`, `clone` and `setns` with `CLONE_NEWNS`); no other.
        ("CONFIG_NAMESPACES", "y"),
        // Control groups: cgroup v2 with its core files and the `pids` controller.
        ("CONFIG_CGROUPS", "y"),
        ("CONFIG_CGROUP_PIDS", "y"),
        // Memory pressure (`/proc/pressure`), measured against the machine's memory.
        ("CONFIG_PSI", "y"),
        // Memory files: tmpfs and shared memory.
        ("CONFIG_SHMEM", "y"),
        ("CONFIG_TMPFS", "y"),
        // The file systems and files the kernel shows.
        ("CONFIG_PROC_FS", "y"),
        ("CONFIG_SYSFS", "y"),
        ("CONFIG_IKCONFIG", "y"),
        ("CONFIG_IKCONFIG_PROC", "y"),
        // Terminals: the console, `/dev/tty`, `/dev/ptmx` and `/dev/pts`.
        ("CONFIG_TTY", "y"),
        ("CONFIG_UNIX98_PTYS", "y"),
        // The kernel's log (`/dev/kmsg`, `syslog`).
        ("CONFIG_PRINTK", "y"),
        // Block devices: the machine's disk and its partitions, and loop devices.
        ("CONFIG_BLOCK", "y"),
        ("CONFIG_BLK_DEV_LOOP", "y"),
        // Framebuffers (`/dev/fb<n>`) and raw HID devices (`/dev/hidraw<n>`).
        ("CONFIG_FB", "y"),
        ("CONFIG_HIDRAW", "y"),
        // Networking: sockets of the Internet (IPv4 and IPv6) and of the local machine.
        ("CONFIG_NET", "y"),
        ("CONFIG_INET", "y"),
        ("CONFIG_IPV6", "y"),
        ("CONFIG_UNIX", "y"),
    ];
    if cfg!(feature = "binder") {
        // Binder, its devices as `mount -t binder` makes them, and their ioctls.
        o.extend([
            ("CONFIG_ANDROID_BINDER_IPC", "y"),
            ("CONFIG_ANDROID_BINDERFS", "y"),
            (
                "CONFIG_ANDROID_BINDER_DEVICES",
                "\"binder,hwbinder,vndbinder\"",
            ),
        ]);
    }
    if cfg!(feature = "ashmem") {
        // `/dev/ashmem`, a staging driver in Linux.
        o.extend([("CONFIG_STAGING", "y"), ("CONFIG_ASHMEM", "y")]);
    }
    if cfg!(feature = "evdev") {
        // The input core and its event interface (`/dev/input/event<n>`); the devices are the
        // embedder's, so no driver of one is named.
        o.extend([("CONFIG_INPUT", "y"), ("CONFIG_INPUT_EVDEV", "y")]);
    }
    if cfg!(feature = "selinux") {
        // SELinux, the one security module: selinuxfs, its policy and its checks.
        o.extend([
            ("CONFIG_SECURITY", "y"),
            ("CONFIG_SECURITY_SELINUX", "y"),
            ("CONFIG_DEFAULT_SECURITY_SELINUX", "y"),
        ]);
    }
    if cfg!(feature = "bpf") {
        // bpf(2), its file system, and programs attached to cgroups that run at their hooks.
        o.extend([
            ("CONFIG_BPF", "y"),
            ("CONFIG_BPF_SYSCALL", "y"),
            ("CONFIG_CGROUP_BPF", "y"),
        ]);
    }
    if cfg!(feature = "netfilter") {
        // nfnetlink_log's configuration over `NETLINK_NETFILTER`; no table, so nothing is logged.
        o.extend([
            ("CONFIG_NETFILTER", "y"),
            ("CONFIG_NETFILTER_NETLINK", "y"),
            ("CONFIG_NETFILTER_NETLINK_LOG", "y"),
        ]);
    }
    if cfg!(feature = "drm") {
        // A KMS display as vkms has it, dma-bufs, sync files and the system DMA-BUF heap.
        o.extend([
            ("CONFIG_DRM", "y"),
            ("CONFIG_DRM_VKMS", "y"),
            ("CONFIG_DMA_SHARED_BUFFER", "y"),
            ("CONFIG_SYNC_FILE", "y"),
            ("CONFIG_DMABUF_HEAPS", "y"),
            ("CONFIG_DMABUF_HEAPS_SYSTEM", "y"),
        ]);
    }
    if cfg!(feature = "ext4") {
        o.push(("CONFIG_EXT4_FS", "y"));
    }
    if cfg!(feature = "erofs") {
        // EROFS images, plain, inline and lz4-compressed.
        o.extend([("CONFIG_EROFS_FS", "y"), ("CONFIG_EROFS_FS_ZIP", "y")]);
    }
    o
}

/// Options the machine does not have that a kernel without them says so of.
fn not_set() -> Vec<&'static str> {
    let mut o = vec![
        // No loadable modules: no `init_module`, `finit_module` or `delete_module`.
        "CONFIG_MODULES",
        // No 32-bit programs.
        "CONFIG_COMPAT",
        // No `/dev/mem`, no `name_to_handle_at`, no `uselib`, no firmware loader.
        "CONFIG_DEVMEM",
        "CONFIG_FHANDLE",
        "CONFIG_USELIB",
        "CONFIG_FW_CACHE",
        // Nothing kills processes for memory but the guest's own programs.
        "CONFIG_ANDROID_LOW_MEMORY_KILLER",
        // Sockets are not limited to members of a group.
        "CONFIG_ANDROID_PARANOID_NETWORK",
        // No network file systems, no automatic suspend, no bpfilter.
        "CONFIG_NFS_FS",
        "CONFIG_NFSD",
        "CONFIG_PM_AUTOSLEEP",
        "CONFIG_BPFILTER",
    ];
    if cfg!(feature = "bpf") {
        // Programs are interpreted, never compiled to the processor's code.
        o.push("CONFIG_BPF_JIT");
    }
    o
}

/// The text of `/proc/config.gz` once inflated, for a kernel of release `release`.
pub(crate) fn config_text(release: &str) -> String {
    let mut s = format!(
        "#\n# Automatically generated file; DO NOT EDIT.\n# Linux/arm64 {release} Kernel Configuration\n#\n"
    );
    for (name, value) in options() {
        s.push_str(name);
        s.push('=');
        s.push_str(value);
        s.push('\n');
    }
    for name in not_set() {
        s.push_str("# ");
        s.push_str(name);
        s.push_str(" is not set\n");
    }
    s
}

/// The CRC-32 of `data` (ISO-HDLC, as gzip has it: reflected, polynomial `0xEDB88320`).
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// `data` as a gzip member of stored blocks, each at most 65,535 bytes, the last one marked
/// final: no modification time, no name, the operating system unknown (RFC 1952).
pub(crate) fn gzip_stored(data: &[u8]) -> Vec<u8> {
    const MAX: usize = 0xFFFF;
    let mut out = Vec::with_capacity(data.len() + data.len() / MAX * 5 + 23);
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
    let mut chunks = data.chunks(MAX).peekable();
    if chunks.peek().is_none() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    while let Some(chunk) = chunks.next() {
        out.push(u8::from(chunks.peek().is_none()));
        // At most MAX by `chunks`.
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out.extend_from_slice(&crc32(data).to_le_bytes());
    // ISIZE is the length modulo 2^32.
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inflates a gzip member of stored blocks, checking its header, every block's length and
    /// its complement, the CRC and the length.
    fn gunzip_stored(gz: &[u8]) -> Vec<u8> {
        assert_eq!(gz[..4], [0x1f, 0x8b, 8, 0]);
        let mut at = 10;
        let mut out = Vec::new();
        loop {
            let head = gz[at];
            assert_eq!(head & !1, 0, "a stored block");
            let len = u16::from_le_bytes([gz[at + 1], gz[at + 2]]);
            let nlen = u16::from_le_bytes([gz[at + 3], gz[at + 4]]);
            assert_eq!(nlen, !len);
            at += 5;
            out.extend_from_slice(&gz[at..at + usize::from(len)]);
            at += usize::from(len);
            if head == 1 {
                break;
            }
        }
        let crc = u32::from_le_bytes(gz[at..at + 4].try_into().unwrap());
        let size = u32::from_le_bytes(gz[at + 4..at + 8].try_into().unwrap());
        assert_eq!(at + 8, gz.len());
        assert_eq!(crc, crc32(&out));
        assert_eq!(size as usize, out.len());
        out
    }

    #[test]
    fn the_crc_is_gzips() {
        // The check value of CRC-32/ISO-HDLC.
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32(b""), 0);
    }

    #[test]
    fn stored_blocks_hold_any_length() {
        for n in [0usize, 1, 65_534, 65_535, 65_536, 200_000] {
            let data: Vec<u8> = (0..n).map(|i| (i * 7 + i / 300) as u8).collect();
            let gz = gzip_stored(&data);
            assert_eq!(gunzip_stored(&gz), data, "{n} bytes");
            assert_eq!(gz.len(), 18 + n + 5 * n.div_ceil(65_535).max(1));
        }
    }

    #[test]
    fn every_option_has_one_line() {
        let text = config_text("6.6.0");
        assert!(text.contains("# Linux/arm64 6.6.0 Kernel Configuration\n"));
        let mut names: Vec<&str> = text
            .lines()
            .filter_map(|l| {
                l.split_once('=')
                    .map(|(n, _)| n)
                    .or_else(|| l.strip_prefix("# ")?.strip_suffix(" is not set"))
            })
            .collect();
        assert!(names.iter().all(|n| n.starts_with("CONFIG_")));
        assert!(names.contains(&"CONFIG_IKCONFIG_PROC"));
        assert_eq!(
            names.contains(&"CONFIG_ANDROID_BINDER_IPC"),
            cfg!(feature = "binder")
        );
        let n = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), n, "an option named twice");
    }
}
