# Capabilities (`crates/linux-capability`)

Linux's capabilities (capabilities(7)): each thread's five capability sets and its securebits,
the calls that read and change them, what a change of user id and an `execve` do to them, and
the calls that ask for one. The guest's first process starts as root with every capability,
as Linux's first process does; a program that drops some, changes user or runs a set-user-ID
program or one with file capabilities gets what Linux would give it.

Capabilities decide who may make a call. Permission bits are checked by `access(2)` alone, which
asks `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH` as Linux does; the other calls do not check them
([the Permissions table](personality.md#permissions)), so a process without `CAP_DAC_OVERRIDE`
opens any file a process with it opens.

## The two halves

[`wasmshim-linux-capability`](../../crates/linux-capability/src/lib.rs) is the rules as pure
functions over one thread's state. It depends on nothing but `wasmshim-linux-abi`, allocates
nothing and is `no_std`. It has:

- `Caps`: the permitted, effective, inheritable, bounding and ambient sets (capabilities 0 to
  `CAP_LAST_CAP`, 40) and the securebits; `from_parts` refuses a state no thread can hold
  (effective beyond permitted, ambient beyond permitted and inheritable, a bit past 40, an
  unknown securebit), for a state read back from a checkpoint;
- `capset`'s checks, the `prctl` options of capabilities, the changes at `setuid`,
  `setreuid`, `setresuid` and `setfsuid`;
- `exec`: the new user and group ids and sets of an `execve`, from the program's mode, owner
  and group, its `security.capability` attribute and `no_new_privs`, and whether the run is
  secure (`AT_SECURE`);
- `file_caps`, which reads the attribute (revisions 1 to 3), and `writable_file_caps`, which
  says what `setxattr` takes (revisions 2 and 3).

It is a crate of its own because the subject stands alone: the rules need nothing of
processes, files or time, and the personality's part is wiring.

[`caps.rs`](../../crates/linux-personality/src/caps.rs) in the personality keeps a `Caps` per
thread (`LinuxThread::caps`) with `no_new_privs`, reads the guest's arguments and stores what the
crate answers. Clone, fork and `execve` carry both as Linux does. User and group ids are kept
per process (a C library applies `setuid` to every thread), so a change of user ids moves the
sets of every thread of the process, each by its own securebits.

## The calls

| Call | What it does |
|---|---|
| `capget` | Versions 1 (one word per set) to 3; another version writes version 3 back and fails `EINVAL`, but returns 0 when no data was asked for. A thread id names another thread (`ESRCH` for none, `EINVAL` for a negative one). |
| `capset` | The caller's own sets only (`EPERM` for another thread). Version 1 clears capabilities 32 to 40. The permitted set only shrinks; the effective set stays within it; the inheritable set within the old inheritable and bounding sets, and without `CAP_SETPCAP` within the old inheritable and permitted sets; the ambient set keeps what stays permitted and inheritable. |
| `prctl` | `PR_CAPBSET_READ` (`EINVAL` past 40), `PR_CAPBSET_DROP` (`CAP_SETPCAP`, then `EINVAL`), `PR_GET_KEEPCAPS`, `PR_SET_KEEPCAPS`, `PR_GET_SECUREBITS`, `PR_SET_SECUREBITS`, `PR_CAP_AMBIENT` (`IS_SET`, `RAISE`, `LOWER`, `CLEAR_ALL`), `PR_SET_NO_NEW_PRIVS` and `PR_GET_NO_NEW_PRIVS`. |
| `setuid`, `setreuid`, `setresuid` | Beyond one's own ids, `CAP_SETUID`. Leaving user id 0 in all three clears the permitted and effective sets (with `SECBIT_KEEP_CAPS`, only the effective one) and the ambient set; an effective id leaving 0 clears the effective set, one coming back fills it from the permitted set. Not with `SECBIT_NO_SETUID_FIXUP`. |
| `setfsuid` | Beyond one's own ids, `CAP_SETUID`. The file system's capabilities (`CAP_CHOWN`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_FOWNER`, `CAP_FSETID`, `CAP_LINUX_IMMUTABLE`, `CAP_MAC_OVERRIDE`, `CAP_MKNOD`) leave the effective set as the id leaves 0 and come back from the permitted set. |
| `setgid`, `setregid`, `setresgid`, `setfsgid`, `setgroups` | `CAP_SETGID`. |
| `execve` | Below. |

`/proc/<pid>/status` and `/proc/<pid>/task/<tid>/status` show `CapInh`, `CapPrm`, `CapEff`,
`CapBnd`, `CapAmb` and `NoNewPrivs` of the thread (of the first live thread for a process).

## Exec

An `execve` computes the program's ids and sets before the point of no return: a malformed
`security.capability` fails the call with `EINVAL`, and a program with the effective bit that
would not get all of its permitted set fails with `EPERM`. Then, as capabilities(7) and
execve(2) say:

- the set-user-ID bit makes the owner the effective user id, the set-group-ID bit (with group
  execute) the group the effective group id; under `no_new_privs`, neither;
- on a `nosuid` mount, the program's set-user-ID and set-group-ID bits and its file
  capabilities count for nothing (mount(2), `MS_NOSUID`): it runs as a plain program;
- the new permitted set is `(inheritable & file inheritable) | (file permitted & bounding) |
  ambient`; a real or effective user id of 0 counts the file's sets as full, unless
  `SECBIT_NOROOT`, or the program is set-user-ID root with file capabilities and the real user
  is not root; an effective user id of 0 sets the effective bit;
- file capabilities or a change of id clear the ambient set;
- under `no_new_privs`, a program that would gain ids or capabilities gets neither: its
  effective ids fall back to the real ones and its permitted set stays within the old one;
- the effective set is the permitted set with the effective bit, else the ambient set; the
  saved and file system ids follow the effective ones; `SECBIT_KEEP_CAPS` is cleared;
- `AT_SECURE` is 1 when the ids changed, or when a user other than root gains capabilities
  beyond the ambient set; `AT_UID`, `AT_EUID`, `AT_GID` and `AT_EGID` are the new ids. With the
  `selinux` feature, the policy's answer is added to `AT_SECURE`.

File capabilities come from the image: a file's `security.capability` is a
`SCHILY.xattr.security.capability` record of the image's tar
([image-format.md](image-format.md)), or set by `setxattr` at run time. A revision 3 attribute
counts only when its root id is 0 (there is one user namespace).

## Who asks for what

Where the personality asked for an effective user id of 0, it now asks for a capability in the
calling thread's effective set:

| Call | Capability |
|---|---|
| `setuid` and friends beyond one's own ids | `CAP_SETUID` |
| `setgid` and friends beyond one's own ids, `setgroups` | `CAP_SETGID` |
| `mount` (binderfs and selinuxfs among them) and `umount2`, after the target is looked up | `CAP_SYS_ADMIN` |
| `mknod` of a character or block device, after the parent is looked up (`EPERM`; a FIFO, a regular file and a socket's refusal ask nothing) | `CAP_MKNOD` |
| `setxattr` and `removexattr` of `trusted.*` (`EPERM`), `getxattr` of it (`ENODATA`) | `CAP_SYS_ADMIN` |
| `listxattr`: whether `trusted.*` names are listed | `CAP_SYS_ADMIN` |
| `setxattr` and `removexattr` of `security.*` but `security.capability` (and SELinux's label with the feature) | `CAP_SYS_ADMIN` |
| `setxattr` and `removexattr` of `security.capability` (a value of the wrong size or revision is `EINVAL` first) | `CAP_SETFCAP` |
| `TIOCSCTTY` taking another session's terminal | `CAP_SYS_ADMIN` |
| `reboot` | `CAP_SYS_BOOT` |
| a POSIX message queue past the limits, `msgctl(IPC_SET)` past `MSGMNB` | `CAP_SYS_RESOURCE` |
| `F_SETPIPE_SZ` past 1 MiB (`/proc/sys/fs/pipe-max-size`) | `CAP_SYS_RESOURCE` |
| a write or a truncate keeping a file's set-user-ID and set-group-ID bits ([below](#writes-and-truncates)) | `CAP_FSETID` |
| `prctl(PR_CAPBSET_DROP)`, `PR_SET_SECUREBITS`, `capset` beyond the permitted set's inheritable | `CAP_SETPCAP` |
| a seccomp filter without `no_new_privs` ([seccomp.md](seccomp.md)) | `CAP_SYS_ADMIN` |
| a loop device's `LOOP_SET_STATUS64`, `LOOP_SET_CAPACITY`, `LOOP_SET_DIRECT_IO` and `LOOP_SET_BLOCK_SIZE` through a description not open for writing (`EPERM`), its `BLKROSET`, `BLKFLSBUF`, `BLKRASET` and `BLKFRASET` (`EACCES`) ([personality.md](personality.md#loop-devices)) | `CAP_SYS_ADMIN` |

## Writes and truncates

As Linux's `file_remove_privs`: a write of at least one byte to a regular file (`write`,
`pwrite64`, `writev` and the rest of the family, `copy_file_range`), `truncate`, `ftruncate` and
an `open` with `O_TRUNC` remove its `security.capability` attribute, whoever writes; and unless
the writer has `CAP_FSETID`, its set-user-ID bit, and its set-group-ID bit when group execute is
set (without group execute the bit marks mandatory locking and stays). A write through a
shared mapping takes nothing away, as on Linux.

## Where it is not Linux's

- **Permission bits and owners are enforced by `access(2)` alone** ([the Permissions
  table](personality.md#permissions)): `CAP_DAC_OVERRIDE` and `CAP_DAC_READ_SEARCH` are asked
  there and nowhere else, and `CAP_FOWNER` and `CAP_CHOWN` are not asked: a process without them
  is not refused an `open`, a `chmod` or a `chown` a process with them may make.
- **`chown` and `fallocate` keep set-user-ID bits and `security.capability`.** Linux clears
  them when a file's owner changes, and when `fallocate` changes a file on most file systems;
  here only writes and truncates do ([below](#writes-and-truncates)).
- **Not asked for:** `CAP_KILL` (`kill` does not compare user ids), `CAP_NET_BIND_SERVICE` and
  `CAP_NET_ADMIN` (the network provider decides; raw sockets are refused to every process, as
  to one without `CAP_NET_RAW`),
  `CAP_SYS_NICE`, `CAP_SYS_PTRACE` (there is no `ptrace`), `CAP_IPC_LOCK`, `CAP_SYS_TIME`,
  `CAP_SYS_CHROOT` (`chroot` is `EPERM`), `CAP_AUDIT_*`, `CAP_SYSLOG`, `CAP_BPF`,
  `CAP_PERFMON`, `CAP_CHECKPOINT_RESTORE`.
- **One user namespace**: user namespaces are not modelled, and a revision 3 attribute for
  another root is ignored.
- **SELinux's `capability` and `capability2` classes are not asked** with the `selinux`
  feature: a capability is decided by the sets alone ([selinux.md](selinux.md)).
- **`LSM_UNSAFE_SHARE` and `ptrace`'s unsafe exec** do not exist here: nothing shares a
  process's file system information across an `execve` in a way that limits it, and nothing
  traces.

## Checkpoints

Each thread's sets, securebits and `no_new_privs` are kept with its state (version 13).
Loading refuses sets no thread can hold ([checkpoints.md](checkpoints.md)).

## Sources

Written from the man pages capabilities(7), capget(2), prctl(2), execve(2), setresuid(2),
setfsuid(2), setxattr(2) and xattr(7), and the headers `<linux/capability.h>`,
`<linux/securebits.h>` and `<linux/prctl.h>`. The order of checks where the man pages say none
(which of `EINVAL` and `EPERM` comes first in `PR_CAPBSET_DROP` and in `setxattr` of
`security.capability`, `capget`'s answer to an unknown version with no data, the rule that
skips root's special case for a set-user-ID-root program with file capabilities) came from
general knowledge of the kernel and was then checked against Linux 6.12 on arm64 (below).
These came from general knowledge and were not checked: that a `nosuid` mount takes the set-ID bits
and the file capabilities away at `exec`,
that `open` with `O_TRUNC`,
`truncate`, `ftruncate` and `copy_file_range` take privileges away as a write does, that
`fallocate` and `chown` do on Linux, `setfsgid` and `setgroups` beyond their capability check,
and the capability each of `TIOCSCTTY`, POSIX message queues, `msgctl` and the binderfs and
selinuxfs mounts asks for.

## Checked against Linux

A probe, a static AArch64 program run as root, printed the answers of every case below on Linux
6.12.111 (arm64) and on wasmshim; they agree but where this page says they differ:

- `capset`'s rules, `CAP_SETPCAP` read from the old effective set, version 1 clearing
  capabilities 32 to 40, `capget`'s and `capset`'s headers (versions 0 to 3, `NULL` data, another
  thread, a negative or unknown id);
- `PR_CAPBSET_READ` and `PR_CAPBSET_DROP` (`EINVAL` past 40, `EPERM` first without
  `CAP_SETPCAP`), `PR_SET_KEEPCAPS`, `PR_SET_SECUREBITS` with its locks, `PR_CAP_AMBIENT` in all
  its operations and argument checks, `PR_SET_NO_NEW_PRIVS`;
- the changes at `setuid`, `setreuid`, `setresuid` and `setfsuid`, with `SECBIT_KEEP_CAPS` and
  `SECBIT_NO_SETUID_FIXUP`;
- `execve` of a plain, set-user-ID root, set-group-ID and file-capability program, as root and
  as another user, with `no_new_privs`, with ambient capabilities, with `SECBIT_NOROOT`, a real or
  only an effective root, a bounding set without the file's capabilities, revision 3 attributes
  for root ids 0 and 1000; the ids, the five sets and `AT_SECURE`, `AT_UID` to `AT_EGID`;
- each capability of the table above refusing its call, `setxattr`'s checks of
  `security.capability`, and a write taking privileges away;
- per-thread sets in `capget` and in `/proc/<pid>/task/<tid>/status`.

