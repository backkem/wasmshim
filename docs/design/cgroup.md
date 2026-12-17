# cgroup v2 (`crates/linux-cgroup`)

The cgroup v2 hierarchy as Linux has it (cgroups(7), the kernel's
`Documentation/admin-guide/cgroup-v2.rst`): a tree of groups made with `mkdir`, the group of each
process, the interface files that show and change them, and one controller, `pids`.

The crate keeps the hierarchy; the personality mounts it as `cgroup2`, keeps it as processes and
threads are made and end, and carries out what its files ask ([In the personality](#in-the-personality)).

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
- `meta` and `set_meta`, the owner, mode and security label of each directory and file, kept as
  given and enforced by the personality, not here;
- `take_changes`, the files changed in a way Linux announces since the last call, and
  `encode` and `decode` for checkpoints.

Nothing in it panics, whatever the guest writes and whatever bytes `decode` is given. It holds at
most 4096 groups (the root among them; `mkdir` past it is `EAGAIN`, a bound of this
implementation, not Linux's), names of at most 255 bytes, labels of at most 4096 bytes, and
takes writes of at most 4096 bytes. It keeps, for each process, the set of its threads, and for each group a count of its threads, so that an exit and a move cost the work of one process, not of the whole hierarchy.

Its tests are laws over random sequences of operations: after every operation the tree, the
members and the counts agree; a new process or thread is refused exactly when a `pids.max` above
it is reached; `pids.peak` is never below the count and `pids.events` counts each refusal at the refusing group and above; `take_changes` names exactly the groups whose `populated` changed and the files a refusal changed; bytes round
trip, every byte changed and every cut is refused or read as the one encoding of what it gives,
and random bytes never panic. Twenty-four deliberate faults in the crate (a limit off by one, a check left out of `decode`, a
count not moved, a number read as the wrong width) each fail a law or an example.

## Groups

- `mkdir` of `.`, `..`, a child's name or the name of an interface file the group has now is
  `EEXIST`. The name of a file the group does not have (`pids.max` where the parent does not
  enable `pids`) makes a group; enabling `pids` there afterwards is then `EEXIST`, as the group's
  file and the child would have one name. A thread's id is never another process's id; an empty name or one with `/`, a newline or a zero byte is
  `EINVAL`; past 255 bytes `ENAMETOOLONG`.
- `rmdir` of the root, of a group with children and of a group holding a task is `EBUSY`. Ids are
  never given again within a hierarchy.
- Every group is a domain group: a thread is in its process's group. `cgroup.type` reads
  `domain`; writing `threaded` is `EOPNOTSUPP`, anything else `EINVAL`. `cgroup.threads` lists the
  group's threads; writing a thread of a process in the group does nothing, of a process
  elsewhere `EOPNOTSUPP`.
- "No internal processes": a group other than the root that enables a controller for its
  children holds no process. A process put there (`new_process`, `attach`) is `EBUSY`, and so is
  enabling a controller in a group that holds one.
- The root has no `cgroup.events`, `cgroup.type`, `cgroup.kill` or controller files.

## The files

| File | Read | Write |
|---|---|---|
| `cgroup.procs` | the group's processes, one per line, ascending | a pid, an `int` (`kstrtoint`'s forms; 0 the writer): `Attach`; anything else, a negative number or one past 2^31-1 `EINVAL` |
| `cgroup.threads` | the group's threads, ascending | a tid: `AttachThread` |
| `cgroup.controllers` | `pids` where the parent enables it (always at the root) | refused |
| `cgroup.subtree_control` | the controllers enabled for the children | `+pids`, `-pids`, separated by spaces |
| `cgroup.events` | `populated 0` or `1`, `frozen 0` | refused |
| `cgroup.type` | `domain` | refused (above) |
| `cgroup.kill` | not readable | `1`: `Kill`; another number, one past an `int` among them, `ERANGE`; else `EINVAL` |
| `cgroup.stat` | `nr_descendants`, `nr_dying_descendants 0` | refused |
| `pids.max` | `max` or the limit | `max` or 0 to 4194304; a number past 64 bits `ERANGE`, another out of range `EINVAL` |
| `pids.current` | the subtree's tasks | refused |
| `pids.peak` | the most tasks the subtree has held since `pids` was enabled for it | refused |
| `pids.events` | `max <n>`, the refusals in the subtree: made by this group's limit or one below it | refused |
| `pids.events.local` | `max <n>`, the refusals this group's own limit made | refused |

A write past 4096 bytes is `E2BIG`. White space around a write is dropped. The files a group
does not have are `ENOENT`.

`cgroup.subtree_control` takes the whole write or none of it. A word without `+` or `-`, or a
controller other than `pids` (`memory`, `cpu`, `io`, `cpuset` and every other name) is
`EINVAL`, as on a kernel built with none of them. Enabling one the group does not have
(`cgroup.controllers`) is `ENOENT`; disabling one a child still enables is `EBUSY`. When `pids`
is turned on or off for a group's children, their `pids.max`, `pids.peak` and both events files start again; `pids.peak` starts at the subtree's count.

`pids.max` is kept when a task is made, never when one is moved: as on Linux, `attach` can put a
subtree over its limit, and a limit can be set below the count. A refused `fork` or `clone` is
`EAGAIN`, counted in the `pids.events.local` of the group whose limit refused it and in the `pids.events` of that group and of every group above it that has `pids` (as Linux 6.11 and later count them by default; before, `pids.events` counted only the group's own refusals).

## Events

Linux sends a "file modified" event when `cgroup.events` or `pids.events` changes, which wakes
`poll` and `select` waiting for `POLLPRI` on the file. The crate collects each such change
(`populated` changing in either direction, a refusal counted in `pids.events` or `pids.events.local`) and
`take_changes` gives them to the personality, which wakes the waiters. inotify does not see
these changes.

## In the personality

[`cgroupfs`](../../crates/linux-personality/src/cgroupfs.rs) holds the machine's one hierarchy and
shows it as the file system `cgroup2`:

- `mount -t cgroup2 none <dir>` mounts it; every mount shows the same hierarchy from its root
  (one instance, as sysfs and devpts are here). `statfs` gives `CGROUP2_SUPER_MAGIC`;
  `/proc/filesystems` lists `nodev cgroup2`; `/proc/mounts` lists each mount. Every mount option
  is refused (`EINVAL`): none of Linux's (`nsdelegate`, `favordynmods`, `memory_localevents`,
  `memory_recursiveprot`, `memory_hugetlb_accounting`, `pids_localevents`) is modelled.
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
- An interface file opened for writing that takes no write, or for reading that cannot be read
  (`cgroup.kill`), is `EACCES`. A read at offset 0 gives the contents of the moment, as seq_file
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
- With the feature `selinux`, each directory and file is labelled from the policy by its path
  (`genfscon cgroup2`), as `/sys` is.

## Where it is not Linux's

- **One controller.** `pids` alone; `memory`, `cpu`, `io`, `cpuset`, `hugetlb`, `rdma`, `misc`
  and the rest are not there, nor their files.
- **No freezer** yet: `cgroup.freeze` is not there and `frozen` is always 0.
- **No threaded groups**, so `cgroup.threads` moves nothing and `cgroup.type` stays `domain`.
- **Not there:** `cgroup.max.depth`, `cgroup.max.descendants`, `cgroup.pressure`, the
  `*.pressure` files, `rename` of a group, delegation's mount options (`nsdelegate`), cgroup
  namespaces, and v1 hierarchies.
- **A directory lists its entries by name.** Linux lists a cgroup directory in its own hash order.
- **No `pids_localevents`**, the mount option that makes `pids.events` count only the group's own refusals.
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

`encode` gives the hierarchy as bytes, canonical: one encoding for each hierarchy. `decode`
reads them as untrusted and refuses anything no hierarchy has: a group before its parent, two
children of one name, a name `mkdir` refuses, a controller the parent does not enable, a process
where none may be, controller state without the controller, an owner of a file the group does
not have, a process without a thread, a thread with another process's id, a child named as a file
its parent has, more local refusals than refusals, a peak below the count, more than 4096 groups, bytes left over. Changes not yet
taken are not kept.

A checkpoint of the machine (version 14) holds the hierarchy's bytes and how many events each
file has had, and each open interface file's group, file and the events it had seen. On load,
the hierarchy must hold exactly the threads of the machine of each process it holds, every
thread of the right process, and an event count must be of a file that is there.

## Sources

Written from cgroups(7), clone(2) (`CLONE_INTO_CGROUP`) and the kernel's
`Documentation/admin-guide/cgroup-v2.rst`. The errors of `mkdir` and `rmdir`, of
`cgroup.subtree_control`, `cgroup.type` and `cgroup.threads`, `cgroup.kill`'s `ERANGE`,
`kstrtoll`'s and `kstrtoint`'s forms and errors, which files read a number as an `int`, `E2BIG` past 4096 bytes, `pids.peak`, the hierarchical `pids.events` and `pids.events.local`, a `mkdir` of a file's name the group does not have, the default modes (`0644` for files that are
written, `0444` for those only read, `0200` for `cgroup.kill`), the order of a directory's
entries, `pids.max`'s upper bound and that a move is never refused by it came from general
knowledge of the kernel. So did the personality's side: kernfs's `ENODEV` and `POLLERR | POLLPRI` for a removed
node, its `poll` mask and the count of events an open file keeps from its last read, seq_file
starting again at offset 0, `EACCES` for opening a file for an access it has no operation for,
the owner (the maker's file-system ids) and mode (asked less the umask) of a group made by
`mkdir`, the root's `0555`, and the errors of `unlink` and `rmdir` in the hierarchy. None of
this page has been checked against Linux yet.

To check against Linux, with a probe in a group of its own: every
`mkdir` and `rmdir` refusal above; each file's contents, mode and owner; every write in the
table, with its error; `cgroup.subtree_control`'s whole-or-nothing and `EBUSY`s;
`pids.max` refusing `fork` and a thread, `pids.events`, a move over the limit; `cgroup.kill`;
`POLLPRI` on `cgroup.events` when a group empties and fills, and on `pids.events`;
`CLONE_INTO_CGROUP`; `/proc/self/cgroup`; and, under SELinux, the labels of a group made by
`mkdir`.
