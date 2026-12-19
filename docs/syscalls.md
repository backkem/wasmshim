# System calls

The Linux personality implements the AArch64 (asm-generic) system calls listed below. The
list is the dispatch `match` in
[`crates/linux-personality/src/syscall/mod.rs`](../crates/linux-personality/src/syscall/mod.rs);
handlers live in the modules next to it. A blank note means the call is implemented as on
Linux for what programs use; a note says where support is partial, where a call is accepted
and has no effect, or where it always fails.

## Calls that are not listed

Every other number returns `-ENOSYS` at once. Nothing else happens: no signal and no
diagnostic. To see such calls, run the node with `--trace`, which writes one line per syscall
to stderr ([design/node.md](design/node.md)). The lines have this form (the calls shown are
examples):

```text
cargo run --release -p wasmshim-run -- --image target/images/alpine-busybox.tar \
    target/wasm32-wasip2/release/wasmshim_linux_node.wasm --trace /bin/busybox ls
...
[linux] [1] openat(0xffffffffffffff9c, 0x..., 0x..., 0x0) = -1 ENOENT
[linux] [1] rseq(0x..., 0x..., 0x..., 0x..., 0x..., 0x...) = -1 ENOSYS
```

A number that is not in the asm-generic table at all prints as `syscall_<n>`. With threads,
the label is `[pid:tid]`.

These named calls are not implemented (`ENOSYS`): `acct`, `add_key`, `adjtimex`, `bpf` (but
with the `bpf` feature, [design/bpf.md](design/bpf.md)), `cachestat`, `clock_adjtime`, `clone3` (explicitly; C libraries fall back to `clone`),
`delete_module`, `fanotify_init`, `fanotify_mark`, `finit_module`, `fsconfig`,
`fsmount`, `fsopen`, `fspick`, `futex_requeue`, `futex_wait`, `futex_waitv`, `futex_wake`,
`get_mempolicy`, `get_robust_list`, `init_module`, `io_uring_enter`, `io_uring_register`,
`io_uring_setup`, `ioprio_get`, `ioprio_set`, `kcmp`, `kexec_file_load`, `kexec_load`,
`keyctl`, `landlock_add_rule`, `landlock_create_ruleset`, `landlock_restrict_self`,
`listmount`, `lookup_dcookie`, `lsm_get_self_attr`, `lsm_list_modules`, `lsm_set_self_attr`,
`map_shadow_stack`, `mbind`, `memfd_secret`, `migrate_pages`,
`mount_setattr`, `move_mount`, `move_pages`, `mseal`, `name_to_handle_at`, `nfsservctl`,
`open_by_handle_at`, `open_tree`, `perf_event_open`, `personality`, `pivot_root`, `pkey_alloc`,
`pkey_free`, `pkey_mprotect`, `process_madvise`, `process_mrelease`, `process_vm_readv`,
`process_vm_writev`, `ptrace`, `quotactl`, `quotactl_fd`, `remap_file_pages`,
`request_key`, `restart_syscall`, `rseq`, `sched_getattr`, `sched_rr_get_interval`,
`sched_setattr`, `set_mempolicy`, `set_mempolicy_home_node`, `setdomainname`,
`sethostname`, `statmount`, `swapoff`, `swapon`, `vhangup`.

## Files and directories

| Call | Note |
|---|---|
| `openat` | `O_TMPFILE` is `EOPNOTSUPP`. Paths under `/proc` and `/sys` are generated, not read from the VFS; a path through one of `/proc`'s magic links (`/proc/self/fd/<n>/name`) goes on in the file the link stands for, in this call and every other that takes a path ([personality.md](design/personality.md#proc-and-sys)). |
| `openat2` | Its `RESOLVE_*` rules hold for the whole walk, in `/proc` and `/sys` as in the VFS ([personality.md](design/personality.md#proc-and-sys)). |
| `mount`, `umount2` | `tmpfs`, `proc`, `sysfs`, `devpts`, `cgroup2` ([design/cgroup.md](design/cgroup.md)), and with their features binderfs ([design/binder.md](design/binder.md)), selinuxfs ([design/selinux.md](design/selinux.md)), the bpf file system ([design/bpf.md](design/bpf.md)), and `ext4` and `erofs`, read-only from a loop device; `MS_BIND` of a directory, with `MS_REC` the mounts under it (a bind of any other file is `EINVAL`); `MS_MOVE`; `MS_SHARED`, `MS_SLAVE`, `MS_PRIVATE` and `MS_UNBINDABLE`, mounts, binds, moves and unmounts propagated between peers and to slaves, in the caller's mount namespace ([personality.md](design/personality.md#files-and-the-vfs), [design/mount-namespaces.md](design/mount-namespaces.md)). |
| `close` | |
| `close_range` | `CLOSE_RANGE_CLOEXEC` and `CLOSE_RANGE_UNSHARE` (the caller gets a copy of its descriptor table first, if another task uses it, as `unshare(CLONE_FILES)`); other flags `EINVAL`. |
| `read`, `write`, `readv`, `writev` | |
| `pread64`, `pwrite64`, `preadv`, `pwritev` | |
| `preadv2`, `pwritev2` | `RWF_HIPRI`, `RWF_DSYNC`, `RWF_SYNC` (and `RWF_APPEND`/`RWF_NOAPPEND` for writes) accepted; any other flag, including `RWF_NOWAIT`, is `EOPNOTSUPP`. |
| `lseek` | |
| `dup`, `dup3` | |
| `fcntl` | `F_DUPFD`(`_CLOEXEC`), `F_GETFD`/`F_SETFD`, `F_GETFL`/`F_SETFL`, POSIX and OFD locks (on a file's inode, or the one anonymous inode every descriptor without a file of its own shares, [personality.md](design/personality.md)), `F_SETOWN`/`F_GETOWN` (recorded; `SIGIO` is never sent), `F_ADD_SEALS`/`F_GET_SEALS`, `F_GETPIPE_SZ` and `F_SETPIPE_SZ` (a pipe's capacity, 65536 until set: a power of two pages, one page at least, `EBUSY` below what it holds, `EINVAL` above 2 GiB, never `EPERM` since the guest has every capability; `EBADF` on anything but a pipe). Anything else (leases, `F_NOTIFY`) is `EINVAL`. |
| `ioctl` | `FIOCLEX`, `FIONCLEX`, `FIOASYNC`, `FIONBIO`, `FIONREAD`; terminal requests on terminals (`TCSBRK`/`TCSBRKP`, `tcdrain`, wait for a bounded console's queued output, [personality.md](design/personality.md)); hidraw and framebuffer requests on those devices; with the `drm` feature the DRM, dma-buf, sync-file and DMA-BUF heap requests on those files ([personality.md](design/personality.md#the-display-drm)); loop(4)'s requests and the block layer's on loop devices and `loop-control` ([personality.md](design/personality.md#loop-devices)); binder requests on binder devices and `BINDER_CTL_ADD` on `binder-control` (the `binder` feature, [design/binder.md](design/binder.md)); on a socket of any family the interface requests `SIOCGIFCONF`, `SIOCGIFNAME`, `SIOCGIFINDEX`, `SIOCGIFFLAGS`, `SIOCGIFADDR`, `SIOCGIFDSTADDR`, `SIOCGIFBRDADDR`, `SIOCGIFNETMASK`, `SIOCGIFMETRIC`, `SIOCGIFMTU`, `SIOCGIFHWADDR`, `SIOCGIFTXQLEN`, `SIOCGIFMAP` (netdevice(7); the counters are not modelled), and with `CAP_NET_ADMIN` (`EPERM` without) `SIOCSIFFLAGS` (up and down), `SIOCSIFMTU`, `SIOCSIFNAME`, `SIOCSIFHWADDR` and `SIOCSIFTXQLEN`, the change rtnetlink makes, in the same state and announced alike ([personality.md](design/personality.md#sockets)); the requests that change an address, a route or the rest (`SIOCSIFADDR` and the other address setters, `SIOCSIFMETRIC`, `SIOCSIFMAP`, `SIOCADDRT`, `SIOCDELRT`) are `EPERM`: the addresses are the provider's. Anything else is `ENOTTY`, as is every terminal request on host stdio. |
| `flock` | |
| `pipe2` | A blocking write larger than `PIPE_BUF` (4096) returns a short count instead of blocking. |
| `getdents64` | |
| `newfstatat`, `fstat`, `statx` | |
| `statfs`, `fstatfs` | The file system the path is on: its type's magic number, a tmpfs's size and use, the mount's flags; fixed tmpfs-like values for the image's file system ([personality.md](design/personality.md#files-and-the-vfs)). With the `selinux` feature, `SELINUX_MAGIC` under a mounted `/sys/fs/selinux` ([design/selinux.md](design/selinux.md)). With the `bpf` feature, `BPF_FS_MAGIC` in a mount of `bpf`. |
| `readlinkat` | |
| `faccessat`, `faccessat2` | As Linux answers: the permission bits of the caller's class (owner, group and supplementary groups, others), an access list where the file has one, search permission on each directory of the path, the real ids and the capabilities `access(2)` gives them (root's permitted set, nobody else's) or with `AT_EACCESS` the file system ids and effective capabilities; `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH` as capabilities(7) has them; `EROFS`, a `noexec` mount; `EINVAL` for another mode bit or flag; then, with `selinux`, the class's `read`, `write`, `execute` or `search` ([design/personality.md](design/personality.md#permissions)). Each answer compared with a reference arm64 machine, Linux 6.12. A file of `/proc` or `/sys` is answered by `EROFS` alone. |
| `mkdirat` | |
| `mknodat` | Regular files and FIFOs; character and block devices by root (`EPERM` otherwise), opened as their number's driver (`ENXIO` for a number none has; block devices: loop devices); socket nodes are `EPERM`. |
| `unlinkat` | |
| `renameat` | |
| `renameat2` | `RENAME_NOREPLACE` only; `RENAME_EXCHANGE` and `RENAME_WHITEOUT` are `EINVAL`. |
| `symlinkat`, `linkat` | |
| `fchmod`, `fchmodat`, `fchmodat2`, `fchown`, `fchownat` | Recorded and reported, never enforced. `fchmodat2` takes `AT_SYMLINK_NOFOLLOW` (`EOPNOTSUPP` on a link) and `AT_EMPTY_PATH`. |
| `utimensat` | |
| `truncate`, `ftruncate` | Files are at most 1 GiB and are allocated when grown. |
| `fallocate` | Allocation (mode 0, `FALLOC_FL_KEEP_SIZE`) and hole punching; other modes are `EOPNOTSUPP`. |
| `setxattr`, `lsetxattr`, `fsetxattr` | `user.`, `trusted.` and `security.` names, kept per inode. POSIX ACLs (`system.posix_acl_access`, `system.posix_acl_default`) are checked as Linux checks them (`EINVAL` for a list out of order or without its required entries, `EOPNOTSUPP` for another version or on a symbolic link, `EACCES` for a default list on anything but a directory) and kept; `access(2)` decides by an access list, nothing else does yet: an access list sets the permission bits and is kept only if it has a named entry or a mask, and `chmod` rewrites it; a new file does not inherit a default list. The owner is not asked to be the caller, as `chmod` does not ask it. `EOPNOTSUPP` on `/proc` files and non-VFS objects. `trusted.*` and `security.*` need `CAP_SYS_ADMIN`; `security.capability` needs a value of revision 2 or 3 of its size (`EINVAL`), then `CAP_SETFCAP` ([design/capabilities.md](design/capabilities.md#who-asks-for-what)). |
| `getxattr`, `lgetxattr`, `fgetxattr` | As above. With the `selinux` feature and a policy loaded, `security.selinux` is the label's canonical context, and setting it is checked and refuses an unknown context ([design/selinux.md](design/selinux.md#labels)). |
| `listxattr`, `llistxattr`, `flistxattr` | As above; `trusted.*` names only with `CAP_SYS_ADMIN`. |
| `removexattr`, `lremovexattr`, `fremovexattr` | As above. |
| `copy_file_range` | Regular files. |
| `splice`, `tee`, `vmsplice` | |
| `sendfile` | |
| `readahead` | Checks its descriptor; no other effect. |
| `sync`, `syncfs` | Return 0; there is nothing to write back. |
| `fsync`, `fdatasync`, `fadvise64` | Check the descriptor, then return 0. |
| `sync_file_range` | Checks its arguments, then returns 0. |
| `getcwd`, `chdir`, `fchdir`, `umask` | `getcwd` is from the caller's root, with `(unreachable)` before a working directory outside it. |
| `chroot` | Needs `CAP_SYS_CHROOT`; the caller's root, for its walks, `/proc/<pid>/root` and `getcwd` ([design/mount-namespaces.md](design/mount-namespaces.md)). |
| `unshare` | `CLONE_NEWNS` (with `CAP_SYS_ADMIN`) gives the process a copy of its mount namespace; in a process of several threads it moves them all, where Linux moves the caller alone, and says so in the kernel's log. `CLONE_FILES` gives the caller a descriptor table of its own, if another process or thread uses the one it has; `CLONE_FS` marks the caller's root and working directory its own, which `setns` asks, and changes nothing else; `CLONE_THREAD`, `CLONE_SIGHAND` and `CLONE_VM` change nothing in a process of one thread and are `EINVAL` with more; `CLONE_SYSVSEM` changes nothing. Other namespaces are `EINVAL` ([design/mount-namespaces.md](design/mount-namespaces.md)). |
| `setns` | A mount namespace, by a `/proc/<pid>/ns/mnt` file or a pidfd, with `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT`, by a thread whose root and working directory no other thread shares (`EINVAL`), moving its whole process; a pidfd's other namespaces are the machine's one of each, joined as they are; `CLONE_NEWUSER` is `EINVAL` ([design/mount-namespaces.md](design/mount-namespaces.md)). |
| `inotify_init1`, `inotify_add_watch`, `inotify_rm_watch` | Events synthesised from the VFS, delivered before the writing call returns. |
| `io_setup`, `io_destroy`, `io_submit` | Native AIO: every request completes at submission. |
| `io_getevents`, `io_pgetevents` | |
| `io_cancel` | Always `EINVAL` (nothing is ever in flight). |

## Memory

| Call | Note |
|---|---|
| `brk` | |
| `mmap` | Deterministic top-down placement, no randomisation. `MAP_SHARED` mappings share pages with the file's `read`/`write`. A `MAP_PRIVATE` mapping of a file reads its pages as they are first touched, with no copy of the file: of a file whose pages are in memory (mapped shared before, a memfd), as they are then, so a page not yet touched shows a later write to the file; a page touched is the mapping's own from then on, where Linux goes on showing the file's changes until it is written. Of any other file, the clean pages that mappings have read are one copy between them all, every process's mappings included, as in Linux's page cache; a write copies the page first. A DRM device file maps a buffer at the offset `MAP_DUMB` gave, and a dma-buf its buffer, shared only (`EINVAL` for a private mapping, `EACCES` for a writable one of a file opened read-only). |
| `munmap`, `mprotect` | A tagged address is taken without its tag, as `madvise`, `mincore`, `msync`, `mremap`'s old address and `shmdt` take one ([personality.md](design/personality.md#tagged-addresses)); `mmap` and `brk` never are. |
| `mremap` | `MREMAP_FIXED` moves the pages to the new address, unmapping what was there first, as `mremap_to`; `MREMAP_DONTUNMAP` moves the pages of a mapping (`MREMAP_MAYMOVE`, the same size) and leaves the old one in place, empty, as after `MADV_DONTNEED` (missing pages if it is registered with a userfaultfd); the new mapping is not registered. A mapping of a device's buffer (a DRM buffer or a dma-buf) does not grow (`EFAULT`). |
| `madvise` | `MADV_DONTNEED` drops private pages: anonymous ones read back as zeros, those of a private file mapping (ELF segments included) as the file, found again by its path; `MADV_DONTNEED` and `MADV_FREE` make the pages of a userfaultfd range missing again; `MADV_FREE` zeroes private pages; `MADV_REMOVE` punches shared mappings; other valid advice returns 0 without effect, unknown advice is `EINVAL`. |
| `mincore` | Every mapped page is resident (nothing is paged out): 1 for each, whatever the mapping; a missing page of a userfaultfd range is 0; a hole is `ENOMEM` after the pages before it are answered. A tagged address is taken without its tag. |
| `msync` | Checks its arguments; shared mappings are their objects, so there is nothing to write. |
| `mlock`, `mlock2`, `munlock`, `mlockall`, `munlockall` | Return 0 without effect. |
| `membarrier` | Returns 0 without effect (one CPU). |
| `userfaultfd` | Its `SIGBUS` mode (`UFFD_FEATURE_SIGBUS`, the one feature `UFFDIO_API` reports), on private anonymous memory in missing mode: `UFFDIO_API`, `UFFDIO_REGISTER`, `UFFDIO_UNREGISTER`, `UFFDIO_COPY`, `UFFDIO_ZEROPAGE`, `UFFDIO_WAKE`. A page of a registered range that holds nothing is missing: user code that touches it gets `SIGBUS` (`BUS_ADRERR`), the kernel's own access `EFAULT`. Registering pages that were never written makes them missing, also ones that were only read (Linux keeps those as its zero page). The registration ends by `UFFDIO_UNREGISTER`, the last close of the descriptor and, in the child, `fork`. Not here: faults that wait for a reader of the descriptor's events (registering without `UFFD_FEATURE_SIGBUS` is `EOPNOTSUPP`, and a `read` waits for ever), the events, write-protect and minor modes, `UFFDIO_MOVE`, `UFFDIO_CONTINUE`, `UFFDIO_POISON`, shared memory, `/dev/userfaultfd`; and it is `ENOSYS` on a CPU whose memory cannot list its pages (a remote one). Checkpoints keep a registered range with its missing pages. |
| `memfd_create` | Seals supported. |

## Processes and identity

| Call | Note |
|---|---|
| `clone` | Threads, `fork`, `vfork`. A task made without `CLONE_FILES` gets a copy of its maker's descriptor table, a thread too (its own then, closed with it when it ends, and the process's after an `execve` it makes; a checkpoint is refused while one lives); with it, the table its maker uses. Between processes `CLONE_FS` and `CLONE_SYSVSEM` share nothing (each gets its own copy), and a thread without them shares its process's. `CLONE_NEWNS` gives the child a copy of the mount namespace (`CAP_SYS_ADMIN`; `EINVAL` with `CLONE_FS` or `CLONE_THREAD`); other namespace flags and `CLONE_PIDFD` are `EINVAL`. No process or thread limit. |
| `execve`, `execveat` | ELF64 AArch64 (static, PIE, dynamic); `#!` up to four levels. Set-user-ID and set-group-ID bits, file capabilities (`security.capability`) and `no_new_privs` give the new ids and capability sets, and `AT_SECURE`, `AT_UID` to `AT_EGID` ([design/capabilities.md](design/capabilities.md#exec)); filters and the seccomp mode are kept. Called from a thread other than the first, the other threads end and the caller keeps its own thread id, where Linux gives it the first thread's (the process id). With the `selinux` feature, the policy's transition and checks, and `AT_SECURE` when it says so ([design/selinux.md](design/selinux.md#exec)). |
| `exit`, `exit_group` | When process 1 ends, the run ends with its status, after the line Linux panics with (`Kernel panic - not syncing: Attempted to kill init! exitcode=0x...`, level 0, on the console if one is asked for). |
| `reboot` | `CAP_SYS_BOOT` or `EPERM`, then the magic numbers or `EINVAL` (man 2 reboot). `LINUX_REBOOT_CMD_RESTART`, `RESTART2` (its command copied, at most 255 bytes), `HALT` and `POWER_OFF` end the run (`RunStatus::Rebooted`; the node exits 0 and says how) after Linux's line (`reboot: Power down`, ...); the caller never returns. `CAD_ON` and `CAD_OFF` return 0 and change nothing (nothing sends Ctrl-Alt-Del). `SW_SUSPEND` and `KEXEC` are `EINVAL`, as on a kernel built without them. |
| `wait4`, `waitid` | |
| `set_tid_address` | |
| `set_robust_list` | Returns 0; no robust list is walked at thread exit. |
| `getpid`, `gettid`, `getppid` | |
| `getpgid`, `setpgid`, `getsid`, `setsid` | |
| `getuid`, `geteuid`, `getgid`, `getegid` | |
| `getresuid`, `getresgid` | |
| `setuid`, `setgid`, `setreuid`, `setregid`, `setresuid`, `setresgid`, `setfsuid`, `setfsgid` | Linux's rules for who may change what: beyond one's own ids, `CAP_SETUID` or `CAP_SETGID` (`EPERM`). A change of user ids moves the capability sets of every thread of the process as capabilities(7) says ([design/capabilities.md](design/capabilities.md)). Never enforced on files. |
| `getgroups`, `setgroups` | `setgroups` needs `CAP_SETGID`. |
| `capget` | Each thread's effective, permitted and inheritable sets; versions 1 to 3 ([design/capabilities.md](design/capabilities.md)). |
| `capset` | The caller's own sets, by capset(2)'s rules. |
| `seccomp` | `SECCOMP_SET_MODE_STRICT`, `SECCOMP_SET_MODE_FILTER` (flags `TSYNC`, `TSYNC_ESRCH`, `LOG`, `SPEC_ALLOW`; `NEW_LISTENER` is `EINVAL`), `SECCOMP_GET_ACTION_AVAIL`, `SECCOMP_GET_NOTIF_SIZES`. Filters are enforced on every system call; `TRACE` and `USER_NOTIF` answer `ENOSYS` ([design/seccomp.md](design/seccomp.md)). |
| `prctl` | `PR_SET_NAME`, `PR_GET_NAME` (per thread; the first thread's is the process's `comm`), `PR_SET_DUMPABLE` (0 or 1) and `PR_GET_DUMPABLE`, per process, which a change of ids and `execve` also set, and by which a process's `/proc` entries are its own or root's ([personality.md](design/personality.md)); `PR_SET_TAGGED_ADDR_CTRL` and `PR_GET_TAGGED_ADDR_CTRL` with `PR_TAGGED_ADDR_ENABLE` alone (no MTE: its bits are `EINVAL`), per thread ([personality.md](design/personality.md#tagged-addresses)); `PR_SET_VMA` with `PR_SET_VMA_ANON_NAME`, private anonymous memory only; `PR_SET_PDEATHSIG` accepted without effect; the capability options `PR_CAPBSET_READ`, `PR_CAPBSET_DROP`, `PR_GET_KEEPCAPS`, `PR_SET_KEEPCAPS`, `PR_GET_SECUREBITS`, `PR_SET_SECUREBITS`, `PR_CAP_AMBIENT`, and `PR_SET_NO_NEW_PRIVS`, `PR_GET_NO_NEW_PRIVS` ([design/capabilities.md](design/capabilities.md)); `PR_SET_SECCOMP`, `PR_GET_SECCOMP` ([design/seccomp.md](design/seccomp.md)); anything else is `EINVAL`. |
| `prlimit64`, `getrlimit` | Fixed values (`RLIMIT_NOFILE` 1024, `RLIMIT_NPROC` 4096, `RLIMIT_STACK` 8 MiB, `RLIMIT_CORE` 0, others unlimited); a new limit is ignored. |
| `setrlimit` | Returns 0 without effect. |
| `getrusage` | Only `ru_utime`, of the calling thread, whatever `who` says. |
| `sched_yield` | Returns 0; threads switch on instruction quanta. |
| `sched_getaffinity` | One CPU. |
| `sched_setaffinity` | Returns 0 without effect. |
| `sched_getscheduler`, `sched_getparam` | `SCHED_OTHER`, priority 0. |
| `sched_setscheduler`, `sched_setparam` | Return 0 without effect. |
| `sched_get_priority_max`, `sched_get_priority_min` | 0 for `SCHED_OTHER`/`BATCH`/`IDLE`, 99 and 1 for `FIFO`/`RR`. |
| `getcpu` | CPU 0, node 0. |
| `getpriority` | Always 20 (nice 0). |
| `setpriority` | Returns 0 without effect. |
| `pidfd_open`, `pidfd_send_signal`, `pidfd_getfd` | |

## Signals

| Call | Note |
|---|---|
| `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigsuspend`, `rt_sigpending` | `SIGSTOP`, `SIGTSTP`, `SIGTTIN` and `SIGTTOU` are ignored by default (no job control). |
| `rt_sigtimedwait` | |
| `rt_sigqueueinfo`, `rt_tgsigqueueinfo` | |
| `kill`, `tkill`, `tgkill` | Pid 1 gets every signal sent to it, also those it has no handler for (Linux discards those for init). |
| `sigaltstack` | `SS_AUTODISARM` is `EINVAL`. |
| `signalfd4` | |

## Time and timers

| Call | Note |
|---|---|
| `clock_gettime` | `CLOCK_REALTIME`, `_COARSE`, `_ALARM` and `CLOCK_TAI` read the host's wall clock; the `MONOTONIC` and `BOOTTIME` clocks read its monotonic clock; CPU-time clocks are retired instructions times `ns_per_insn`. |
| `clock_getres` | 1 ns for every clock. |
| `clock_settime`, `settimeofday` | `EPERM` (the clocks belong to the host). |
| `gettimeofday` | |
| `nanosleep` | |
| `clock_nanosleep` | Sleeping on a CPU-time clock is `EOPNOTSUPP`. An absolute realtime deadline is converted to the monotonic clock once. |
| `times` | Only `tms_utime`, counted for the whole machine. |
| `getitimer`, `setitimer` | `ITIMER_REAL` fires; `ITIMER_VIRTUAL` and `ITIMER_PROF` are stored but never fire. |
| `timer_create`, `timer_settime`, `timer_gettime`, `timer_getoverrun`, `timer_delete` | CPU-time timers are checked between slices, so they fire within one quantum. The alarm clocks (`CLOCK_REALTIME_ALARM`, `CLOCK_BOOTTIME_ALARM`) need `CAP_WAKE_ALARM` (`EPERM`) and run as their plain clocks: this machine never suspends, so an alarm has nothing to wake. |
| `timerfd_create`, `timerfd_settime`, `timerfd_gettime` | The alarm clocks as for `timer_create`. `TFD_TIMER_CANCEL_ON_SET` is taken and never fires: nothing can set the wall clock (`clock_settime`, `settimeofday`). |

## Sockets

| Call | Note |
|---|---|
| `socket` | `AF_UNIX` (stream, datagram, seqpacket); `AF_INET`/`AF_INET6` (stream, datagram, ICMP echo datagram); `AF_NETLINK` (`NETLINK_ROUTE`: links listed, changed, made (dummy) and deleted, policy rules and routes added, listed, looked up and deleted, state only, the socket provider routes ([personality.md](design/personality.md#sockets)); `NETLINK_KOBJECT_UEVENT`, which hears the uevents of the devices in `/sys` ([personality.md](design/personality.md#devices-in-sys-and-their-uevents)); `NETLINK_XFRM`, an empty database ([personality.md](design/personality.md#sockets)); with the `netfilter` feature `NETLINK_NETFILTER`, nfnetlink_log's configuration); `AF_KEY` (`SOCK_RAW`, `PF_KEY_V2`, with `CAP_NET_ADMIN`), a socket that opens and closes and does nothing else, every other call `EOPNOTSUPP` ([personality.md](design/personality.md#sockets)). `SOCK_RAW` of `AF_INET`/`AF_INET6` is `EPERM`; other families `EAFNOSUPPORT`. Non-loopback traffic needs a network provider, else `ENETUNREACH`. |
| `socketpair` | `AF_UNIX` only (`EOPNOTSUPP` otherwise). |
| `bind`, `connect`, `accept`, `accept4` | A `connect` to a port of this host the provider serves (`Network::serves`; the node's DNS stub) goes to the provider. An `AF_UNIX` `bind` of the family alone, and a `connect` of a socket that asks for credentials and has no name, give it an abstract name of five hex digits ([personality.md](design/personality.md#sockets)). |
| `listen` | `EOPNOTSUPP` on datagram sockets. |
| `getsockname`, `getpeername` | |
| `sendto`, `sendmmsg` | A datagram to a port of this host nobody bound is lost, as on Linux, unless the provider serves it (`Network::serves`): then it goes to the provider. |
| `sendmsg` | Ancillary data: `SCM_RIGHTS` and `SCM_CREDENTIALS` on `AF_UNIX` (a claim checked as Linux checks it: `EPERM`, `ESRCH`, `EINVAL`); anything else is `EOPNOTSUPP`. |
| `recvfrom` | |
| `recvmsg`, `recvmmsg` | Control messages written as Linux's `put_cmsg` writes them: one that does not fit is cut short and `MSG_CTRUNC` said. Credentials before descriptions. |
| `shutdown`, `getsockopt` | |
| `setsockopt` | `SO_RCVTIMEO`/`SO_SNDTIMEO` honoured, integer options remembered for `getsockopt`. A level the socket has no options at is refused (`EOPNOTSUPP` on `AF_UNIX`, `ENOPROTOOPT` otherwise); at the other levels every option is accepted, on local sockets without effect (multicast joins included). On a uevent socket `SO_RCVBUF`, `SO_RCVBUFFORCE` (`CAP_NET_ADMIN`) and `SO_PASSCRED` are kept and acted on ([personality.md](design/personality.md#devices-in-sys-and-their-uevents)); on an `AF_UNIX` socket `SO_PASSCRED` is acted on ([personality.md](design/personality.md#sockets)), on an IP socket it is `EOPNOTSUPP`. With the `bpf` feature, `SO_ATTACH_BPF` and `SO_ATTACH_REUSEPORT_EBPF` on a socket of any family are refused (`EOPNOTSUPP` for a socket filter program, `EINVAL` for another, [design/bpf.md](design/bpf.md#attaching)). |

## Polling and event objects

| Call | Note |
|---|---|
| `ppoll` | `revents` is what was asked for, and `POLLERR` and `POLLHUP` always (`POLLPRI` and the `RDNORM`-style bits included). |
| `pselect6` | `exceptfds` reports `POLLPRI` (a cgroup interface file's event, `/dev/kmsg` with lost messages); `nfds` at most 1024. |
| `epoll_create1` | |
| `epoll_ctl` | Regular files are `EPERM`, and of `/proc`'s files all but a process's `mounts` and `mountinfo`. |
| `epoll_pwait` | |
| `epoll_pwait2` | |
| `eventfd2` | |

## IPC

| Call | Note |
|---|---|
| `futex` | `FUTEX_WAIT`, `FUTEX_WAKE`, their `_BITSET` forms, `FUTEX_REQUEUE`, `FUTEX_CMP_REQUEUE`; private and shared alike. The priority-inheriting locks `FUTEX_LOCK_PI`, `FUTEX_LOCK_PI2`, `FUTEX_TRYLOCK_PI` and `FUTEX_UNLOCK_PI`: the owner's id, `FUTEX_WAITERS` and `FUTEX_OWNER_DIED` in the word, the lock handed to the first waiter, and by an owner that ends with its death said in the word (a robust list or not), `EDEADLK`, `EPERM`, `ESRCH`, timeouts on their clocks, never `EINTR`; a plain `FUTEX_WAKE` of a word such a lock is waited for is `EINVAL`; no priority is inherited (every thread has one priority here). `FUTEX_CLOCK_REALTIME` with another operation is `ENOSYS`. `FUTEX_WAIT_REQUEUE_PI`, `FUTEX_CMP_REQUEUE_PI` and `FUTEX_WAKE_OP` are `ENOSYS`. Every address is checked first (`EFAULT`, a tagged one too unless the thread enabled the tagged-address ABI); a private futex is keyed by the address as given. |
| `shmget`, `shmat`, `shmdt`, `shmctl` | |
| `semget`, `semop`, `semtimedop`, `semctl` | `SEM_UNDO` adjustments applied at exit. |
| `msgget`, `msgsnd`, `msgrcv`, `msgctl` | |
| `mq_open`, `mq_unlink`, `mq_timedsend`, `mq_timedreceive`, `mq_notify`, `mq_getsetattr` | |

## Miscellaneous

| Call | Note |
|---|---|
| `getrandom` | From the host's (seeded) entropy; never blocks; at most 16 MiB per call. |
| `uname` | `sysname` `Linux`; node name, release and version from the configuration; machine `aarch64`. |
| `sysinfo` | Uptime from the monotonic clock; total, free and shared memory as `/proc/meminfo` states them ([personality.md](design/personality.md#memory)). |
| `syslog` | The kernel's log ([design/personality.md](design/personality.md)): a read takes from the position `/proc/kmsg` shares, waiting while nothing is unread; a whole-log read (`READ_ALL`, `READ_CLEAR`) the newest records that fit, taking nothing, from the last `CLEAR` on; `SIZE_UNREAD` in bytes, `SIZE_BUFFER` 131072; the three console actions change the console's level. Every action needs `CAP_SYSLOG` (`EPERM`, asked before the arguments are looked at) but `READ_ALL` and `SIZE_BUFFER`, and those too while `kernel.dmesg_restrict` is 1, as does an open of `/dev/kmsg` to read; with `selinux`, `system:syslog_read`, `syslog_console` or `syslog_mod` of the kernel. An unknown action, a read into no buffer and a level outside 1 to 8 are `EINVAL`. |
| `bpf` | With the `bpf` feature: maps, BTF and programs made, loaded, pinned in a mount of `bpf` and got again; every attach refused, and no program runs ([design/bpf.md](design/bpf.md)). Without it `ENOSYS`. |
