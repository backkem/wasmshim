# cgroup v2 (`crates/linux-cgroup`)

The cgroup v2 hierarchy as Linux has it (cgroups(7), the kernel's
`Documentation/admin-guide/cgroup-v2.rst`): a tree of groups made with `mkdir`, the group of each
process, the interface files that show and change them, one controller, `pids`, and freezing.

The crate keeps the hierarchy; the personality mounts it as `cgroup2`, keeps it as processes and
threads are made and end, and carries out what its files ask ([In the
personality](#in-the-personality)).

## The crate

[`wasmshim-linux-cgroup`](../../crates/linux-cgroup/src/lib.rs) depends on nothing but
`wasmshim-linux-abi`, is `no_std` with `alloc` and has no unsafe code. It knows processes and
threads only as numbers, and files only as the `File` it names. It has one `Hierarchy`:

- `mkdir` and `rmdir`, with Linux's refusals (below);
- `new_process`, `new_thread` and `exit_task`, which a `fork`, a `clone` and an exit call, and
  which keep `pids.max`;
- `attach`, a process moved with all its threads (`cgroup.procs`), and `attach_thread`
  (`cgroup.threads`);
- `read` and `write` of an interface file. A read gives the file's whole contents; a write is one
  `write(2)` call and answers `Done`, or a `Command` for the personality: `Attach(pid)`,
  `AttachThread(tid)` (0 is the writer) or `Kill`, which `subtree_procs` gives the processes for;
- `entries`, `has_file`, `path`, `child`, `parent`, `group_of`: what a directory listing, a
  lookup and `/proc/<pid>/cgroup` need;
- `frozen`, `task_frozen` and `any_frozen`: whether a group or a thread is frozen, and whether
  any group is (one number, for a caller that asks before every run of a thread);
- `meta` and `set_meta`, the owner, mode and security label of each directory and file, kept as
  given and enforced by the personality, not here;
- `take_changes`, the files changed in a way Linux announces since the last call, and
  `encode` and `decode` for checkpoints.

Nothing in it panics, whatever the guest writes and whatever bytes `decode` is given. It holds at
most 4096 groups (the root among them; `mkdir` past it is `EAGAIN`, a bound of this implementation,
not Linux's), names of at most 255 bytes, labels of at most 4096 bytes, and takes writes of at most
4096 bytes. It keeps, for each process, the set of its threads, and for each group a count of its
threads, so that an exit and a move cost the work of one process, not of the whole hierarchy, and
for each group whether it is frozen, so that asking walks nothing and a write to `cgroup.freeze`
visits each group below it at most once.

Its tests are laws over random sequences of operations: after every operation the tree, the members
and the counts agree; a new process or thread is refused exactly when a `pids.max` above it is
reached; `pids.peak` is never below the count and `pids.events` counts each refusal at the refusing
group and above; `take_changes` names exactly the groups whose `populated` changed and the files a
refusal changed; bytes round trip, every byte changed and every cut is refused or read as the one
encoding of what it gives, and random bytes never panic. Twenty-four deliberate faults in the crate
(a limit off by one, a check left out of `decode`, a count not moved, a number read as the wrong
width) each fail a law or an example.

## Groups

- `mkdir` of `.`, `..`, a child's name or the name of an interface file the group has now is
  `EEXIST`. The name of a file the group does not have (`pids.max` where the parent does not enable
  `pids`) makes a group; enabling `pids` there afterwards is then `EEXIST`, as the group's file and
  the child would have one name. An empty name or one with `/`, a newline or a zero byte is
  `EINVAL`; past 255 bytes `ENAMETOOLONG` (Linux takes a longer name: below). A group below one that
  is not there is `ENOENT`, as the walk ends there.
- `rmdir` of the root, of a group with children and of a group holding a task is `EBUSY`. Ids are
  never given again within a hierarchy.
- Every group is a domain group: a thread is in its process's group. `cgroup.type` reads
  `domain`; writing `threaded` is `EOPNOTSUPP`, anything else `EINVAL`. `cgroup.threads` lists the
  group's threads; writing a thread of a process in the group does nothing, of a process
  elsewhere `EOPNOTSUPP`.
- No rule of "no internal processes": it binds the domain controllers (`memory`, `io`), and
  `pids` is a threaded one, so a group that gives `pids` to its children still holds processes,
  and a group that holds one may give it (as Linux 6.12 did).
- The root has no `cgroup.events`, `cgroup.freeze`, `cgroup.type`, `cgroup.kill` or controller
  files.

## The files

| File | Read | Write |
|---|---|---|
| `cgroup.procs` | the group's processes, one per line, ascending | a pid, an `int` (`kstrtoint`'s forms; 0 the writer): `Attach`; anything else, a negative number or one past 2^31-1 `EINVAL` |
| `cgroup.threads` | the group's threads, ascending | a tid: `AttachThread` |
| `cgroup.controllers` | `pids` where the parent enables it (always at the root) | `EINVAL` |
| `cgroup.subtree_control` | the controllers enabled for the children | `+pids`, `-pids`, separated by spaces |
| `cgroup.events` | `populated 0` or `1`; `frozen 1` while the group or one above it is frozen, else `frozen 0` | `EINVAL` |
| `cgroup.freeze` | `0` or `1`, the group's own setting | an `int`, `0` or `1`; another number `ERANGE`, anything else `EINVAL` |
| `cgroup.type` | `domain` | `EINVAL` (above) |
| `cgroup.kill` | `EINVAL` | `1`: `Kill`; another number, one past an `int` among them, `ERANGE`; else `EINVAL` |
| `cgroup.stat` | `nr_descendants`; `nr_subsys_pids`, the groups of the subtree with `pids` (the root always has it); `nr_dying_descendants 0`; `nr_dying_subsys_pids 0` (the form of Linux 6.11 and later) | `EINVAL` |
| `pids.max` | `max` or the limit | `max` or 0 to 4194304; a number past 64 bits `ERANGE` (whatever follows its digits), another out of range `EINVAL` |
| `pids.current` | the subtree's tasks | `EINVAL` |
| `pids.peak` | the most tasks the subtree has held since `pids` was enabled for it, a refused one among them (below) | `EINVAL` |
| `pids.events` | `max <n>`, the refusals in the subtree: made by this group's limit or one below it | `EINVAL` |
| `pids.events.local` | `max <n>`, the refusals this group's own limit made | `EINVAL` |

A write past 4096 bytes is `E2BIG`; a write of no bytes is taken (0) and changes nothing. White
space around a write is dropped. The files a group does not have are `ENOENT`. A number is read
as `kstrtoll` reads it: its digits, then its size (`ERANGE`), then what follows them (`EINVAL`),
so `99999999999999999999x` is `ERANGE` and `1x` `EINVAL`.

`cgroup.subtree_control` takes the whole write or none of it. A word without `+` or `-`, or a
controller other than `pids` (`memory`, `cpu`, `io`, `cpuset` and every other name) is `EINVAL`, as
on a kernel built with none of them. Enabling one the group does not have (`cgroup.controllers`) is
`ENOENT`; disabling one a child still enables is `EBUSY`. When `pids` is turned on or off for a
group's children, their `pids.max`, `pids.peak` and both events files start again; `pids.peak`
starts at the subtree's count.

`pids.max` is kept when a task is made, never when one is moved: as on Linux, `attach` can put a
subtree over its limit, and a limit can be set below the count. A refused `fork` or `clone` is
`EAGAIN`, counted in the `pids.events.local` of the group whose limit refused it and in the
`pids.events` of that group and of every group above it that has `pids` (as Linux 6.11 and later
count them by default; before, `pids.events` counted only the group's own refusals). Linux charges a
new task from its group upwards and takes the charge back at the limit that refuses it, so each
group below that limit counts the refused task in its `pids.peak`, and the groups from the limit up
do not.

## Events

Linux sends a "file modified" event when `cgroup.events` or `pids.events` changes, which wakes
`poll` and `select` waiting for `POLLPRI` on the file. The crate collects each such change
(`populated` or `frozen` changing in either direction, a refusal counted in `pids.events` or
`pids.events.local`) and
`take_changes` gives them to the personality, which wakes the waiters. inotify does not see
these changes.

## In the personality

[`cgroupfs`](../../crates/linux-personality/src/cgroupfs.rs) holds the machine's one hierarchy and
shows it as the file system `cgroup2`:

- `mount -t cgroup2 none <dir>` mounts it; every mount shows the same hierarchy from its root
  (one instance, as sysfs and devpts are here). `statfs` gives `CGROUP2_SUPER_MAGIC`;
  `/proc/filesystems` lists `nodev cgroup2`; `/proc/mounts` lists each mount. Linux's own
  options (`nsdelegate`, `favordynmods`, `memory_localevents`, `memory_recursiveprot`,
  `memory_hugetlb_accounting`, `pids_localevents`) are taken, each a word alone (`EINVAL` with a
  value), and any other refused (`EINVAL`). They are the hierarchy's: each mount and remount sets
  them to the ones it names, and every mount shows them in `/proc/mounts`, as Linux sets its
  unified hierarchy's from a mount in the first cgroup namespace (general knowledge, not
  checked). None changes anything here: what they are about (delegation at a namespace's
  boundary, the memory controller, local events) is not here.
- `/proc/cgroups` lists the one controller, `pids`, as Linux lists one bound to the unified
  hierarchy: hierarchy 0, the number of groups, the root among them, and enabled (`1`; the
  format from general knowledge, not checked).
- The first process starts in the root group, and a process or thread made by `fork` or `clone`
  starts in its maker's group. A `pids.max` reached above it fails the call with `EAGAIN`,
  before anything of the child is made; the pid it would have had is spent, as on Linux. A thread
  leaves the hierarchy when it ends, and a process with its last thread. `execve` keeps the
  calling thread (the personality keeps the caller's id at `execve`, where Linux gives it the
  leader's) and the others end, so an `execve` is never refused by `pids.max`.
- `mkdir` in a group's directory makes a group, owned by the maker's file-system ids with the
  mode asked for less the umask, its files owned by the maker too. `unlinkat` with
  `AT_REMOVEDIR` removes one (`EBUSY` while a mount is on it); `unlink` of a group is `EISDIR`,
  of a file `EPERM`; `rmdir` of a file `ENOTDIR`. On a read-only mount each is `EROFS`. A
  `rename` in the hierarchy is refused (`EPERM`), as for any generated file here.
- Every interface file opens for reading and for writing, as cgroup gives each a read and a
  write: reading `cgroup.kill` is `EINVAL`, and so is writing a file that takes no write. A read
  at offset 0 gives the contents of the moment, as seq_file
  starts again there; a read further on goes on in what the first gave. One `write(2)` is one
  command, whatever its offset. A write's `Command` is carried out: `Attach` takes a thread's id
  for its process (0 is the writer) and is `ESRCH` for an id no thread has; `AttachThread` takes
  0 for the writer; `Kill` sends `SIGKILL` to every process of the subtree.
- An open interface file names its group: once the group is removed, or the file goes with a
  controller turned off, a read or write of it is `ENODEV` and `poll` reports `POLLERR | POLLPRI`,
  as kernfs answers for a removed node. A group made again under the same name is another group.
  A descriptor of a group's directory is held by its path: after an `rmdir` and a `mkdir` of the
  same name it names the new group.
- `poll`, `select` and `epoll` see kernfs's mask: `POLLIN | POLLOUT` always, and `POLLPRI` with
  `POLLERR` once the file has had an event (the crate's `take_changes`) since the open file's last
  read, whatever its offset. A poller blocked on one is woken by the event. `select` reports
  `POLLPRI` in `exceptfds` and `ppoll` reports it when asked, for every file (a `/dev/kmsg` with
  lost messages among them); `epoll_ctl` takes an interface file, as it takes no other generated
  file.
- `/proc/<pid>/cgroup` reads `0::<path>`; a process the hierarchy does not hold (one that has
  ended) reads `0::/`.
- `chown` and `chmod` (by path, `fchownat`, `fchmodat`, `fchmodat2`, and by descriptor) of a
  group's directory or file go to `set_meta`, and `stat` reports them. As for every file here,
  owners and modes are not enforced ([personality.md](personality.md)): any process may write
  any interface file, and Linux's rule for moving a process (the writer can write `cgroup.procs`
  of the common ancestor of the two groups) is not kept.
- Freezing (cgroup-v2.rst, `cgroup.freeze`): a thread of a frozen group stops before it runs
  on (it is parked, and `/proc` shows it sleeping); a thread that freezes its own group stops as
  its `write` returns. A thread waiting in a call (a futex, a read, `epoll_wait`, a sleep) stays
  in it; when the call ends while the group is frozen, its result is kept and the thread stops
  before it runs on. Writing `0`, or moving a process out of the frozen group, runs it again
  from where it stopped. A fatal signal ends a frozen process when it is sent (`SIGKILL`,
  `cgroup.kill`); a signal it handles waits for the thaw. While no group is frozen, the cost is
  one test of a number before a thread runs.
- With the feature `selinux`, each directory and file is labelled from the policy by its path
  (`genfscon cgroup2`), as `/sys` is.

## Where it is not Linux's

- **One controller.** `pids` alone; `memory`, `cpu`, `io`, `cpuset`, `hugetlb`, `rdma`, `misc`
  and the rest are not there, nor their files.
- **A frozen thread waiting in a call stays in it.** Linux takes it out (the freezer's wake is
  a signal's) and runs the call again after the thaw, as for a stop signal (signal(7),
  "Interruption of system calls and library functions by stop signals"). So here a futex wait
  woken while frozen returns 0 after the thaw, where Linux's waiter was out of the queue and
  checks the word again (`EAGAIN` if it changed; a `FUTEX_WAKE` here counts the frozen waiter,
  Linux's does not); and `epoll_wait`, which Linux ends with `EINTR` after a stop, returns when
  its file is ready. Both are answers a program must take from Linux too.
- **`frozen 1` at once.** Linux reports it once every thread has stopped; here no thread runs
  from the write on, so the two are one instant.
- **No threaded groups**, so `cgroup.threads` moves nothing and `cgroup.type` stays `domain`;
  writing `threaded` is `EOPNOTSUPP`, where Linux 6.12 took it.
- **Not there:** `cgroup.max.depth`, `cgroup.max.descendants`, `cgroup.pressure`, `cpu.stat`
  and `cpu.stat.local` (which Linux gives every group), the `*.pressure` files, `rename` of a
  group, what delegation's mount option `nsdelegate` does, cgroup namespaces, and v1 hierarchies.
  `cgroup.stat` counts `pids` alone, where Linux lists every controller it was built with.
- **A group's name is at most 255 bytes.** The walk here refuses a longer name for every file
  system (`ENAMETOOLONG`); Linux 6.12 made a group of a 256-byte name, kernfs setting no bound of
  its own.
- **A directory lists its entries by name.** Linux lists a cgroup directory in its own hash order.
- **No `pids_localevents`**, the mount option that makes `pids.events` count only the group's own
  refusals.
- **No dying groups**: a removed group is gone at once, so `nr_dying_descendants` is 0.
- **inotify** sees no change of `cgroup.events` or `pids.events`.
- **A bound** of 4096 groups.
- **`clone3` is not there** (`ENOSYS`), so neither is `CLONE_INTO_CGROUP`: a child starts in its
  maker's group and is moved after.
- **A process ends at once.** A process leaves `pids.current` when its last thread ends; Linux
  counts it until it is reaped.
- **A file of a controller turned off and on again** is the same file here: an open descriptor
  of it answers again, where Linux's stays `ENODEV`.
- **No mount options**, and no checks of SELinux on `mkdir`, `rmdir` or a write in the
  hierarchy; `setxattr` on its nodes is refused as on the other generated file systems here, so
  a group made by `mkdir` has the label of its path.

## Checkpoints

`encode` gives the hierarchy as bytes, canonical: one encoding for each hierarchy. `decode` reads
them as untrusted and refuses anything no hierarchy has: a group before its parent, two children of
one name, a name `mkdir` refuses, a controller the parent does not enable, a process in a group that
is not there, controller state without the controller, an owner of a file the group does not have, a
process without a thread, a thread with another process's id, a child named as a file its parent
has, more local refusals than refusals, a peak below the count, more than 4096 groups, bytes left
over. Changes not yet taken are not kept.

A checkpoint of the machine (since version 14) holds the hierarchy's bytes (each group's
`cgroup.freeze` among them) and how many events each file has had, each open interface file's
group, file and the events it had seen, and with each thread its park when a freeze stopped it.
On load, the hierarchy must hold exactly the threads of the machine of each process it holds,
every thread of the right process, an event count must be of a file that is there, and a thread
stopped by a freeze must be in a frozen group.

## Sources

Written from cgroups(7), clone(2) (`CLONE_INTO_CGROUP`), signal(7) and the kernel's
`Documentation/admin-guide/cgroup-v2.rst`. The errors of `mkdir` and `rmdir`, of
`cgroup.subtree_control`, `cgroup.type` and `cgroup.threads`, `cgroup.kill`'s `ERANGE`, `kstrtoll`'s
and `kstrtoint`'s forms and errors, which files read a number as an `int`, `E2BIG` past 4096 bytes,
`pids.peak`, the hierarchical `pids.events` and `pids.events.local`, a `mkdir` of a file's name the
group does not have, the default modes (`0644` for files that are written, `0444` for those only
read, `0200` for `cgroup.kill`), the order of a directory's entries, `pids.max`'s upper bound and
that a move is never refused by it came from general knowledge of the kernel. So did the
personality's side: kernfs's `ENODEV` and `POLLERR | POLLPRI` for a removed node, its `poll` mask
and the count of events an open file keeps from its last read, seq_file starting again at offset 0,
`EINVAL` for a read or write a file has no use for, the owner (the maker's file-system ids) and mode
(asked less the umask) of a group made by `mkdir`, the root's `0555`, and the errors of `unlink` and
`rmdir` in the hierarchy.

Checked against Linux 6.12 (Debian's 6.12.111 for arm64, under QEMU), by a probe run as root in
a group of its own and in this personality, its answers compared line by line: the `mkdir`
refusals (`.`, `..`, a file's name, a name with a newline, a controller's file the group does or
does not have, enabling `pids` over a child of a file's name), the `rmdir` refusals (a group with
a child, the root); each file's mode, owner and contents; the writes of `cgroup.procs`,
`cgroup.threads`, `cgroup.type`, `cgroup.kill` and `pids.max` with their errors, `E2BIG` past
4096 bytes, `cgroup.subtree_control`'s forms, whole-or-nothing and `ENOENT`; `pids.max` refusing
`fork` (`EAGAIN`) at a limit above and at the group's own, `pids.current`, `pids.events` and
`pids.events.local`, a move over the limit; `cgroup.kill`; `poll` and `epoll` on
`cgroup.events` (the masks before an event, after it, after a read from offset 0, after the
group's removal, and `ENODEV` for a read and a write then); `chown` and `chmod`; and
`/proc/self/cgroup`. These were found different and are now as Linux answered: a group that
holds a process giving `pids` and taking a process while it does (there was an `EBUSY`); every
file opening for reading and writing (there was `EACCES`); a write of no bytes (there was
`EINVAL`); `ERANGE` before trailing characters; `pids.peak` counting a refused task below the
limit; `cgroup.stat`'s per-controller lines. What still differs is under "Where it is not
Linux's". Not checked: the root's mode, the umask in a new group's mode, the owner of a group
made by a user other than root, a write to a file that takes none after opening it (`EINVAL`
assumed), `select`, a poller woken while it waits, `pids.events` changes waking a poller,
`unlink` in the hierarchy, the read-only mount, the SELinux labels, and freezing: that a
frozen thread is woken out of its call and the call run again after the thaw, which calls end
in `EINTR` instead, how a frozen thread reads in `/proc`, and `cgroup.freeze`'s errors came
from general knowledge of the kernel and signal(7)'s list for stop signals, and were not run
on Linux.
