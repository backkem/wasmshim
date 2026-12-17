# cgroup v2 (`crates/linux-cgroup`)

The cgroup v2 hierarchy as Linux has it (cgroups(7), the kernel's
`Documentation/admin-guide/cgroup-v2.rst`): a tree of groups made with `mkdir`, the group of each
process, the interface files that show and change them, and one controller, `pids`.

The personality does not use the crate yet: no `cgroup2` file system can be mounted, and
`/proc/<pid>/cgroup` is not there. This page describes the crate, and what the personality will
have to do around it is under "Around the crate".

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
takes writes of at most 4096 bytes.

Its tests are laws over random sequences of operations: after every operation the tree, the
members and the counts agree; a new process or thread is refused exactly when a `pids.max` above
it is reached; `take_changes` names exactly the groups whose `populated` changed; bytes round
trip, every byte changed and every cut is refused or read as the one encoding of what it gives,
and random bytes never panic. Twelve deliberate faults in the crate (a limit off by one, a check
left out of `decode`, a count not moved) each fail a law.

## Groups

- `mkdir` of `.`, `..`, a child's name or an interface file's name (whether the group has that
  file now or not) is `EEXIST`; an empty name or one with `/`, a newline or a zero byte is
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
| `cgroup.procs` | the group's processes, one per line, ascending | a pid (`kstrtoll`'s forms; 0 the writer): `Attach` |
| `cgroup.threads` | the group's threads, ascending | a tid: `AttachThread` |
| `cgroup.controllers` | `pids` where the parent enables it (always at the root) | refused |
| `cgroup.subtree_control` | the controllers enabled for the children | `+pids`, `-pids`, separated by spaces |
| `cgroup.events` | `populated 0` or `1`, `frozen 0` | refused |
| `cgroup.type` | `domain` | refused (above) |
| `cgroup.kill` | not readable | `1`: `Kill`; another number `ERANGE`, else `EINVAL` |
| `cgroup.stat` | `nr_descendants`, `nr_dying_descendants 0` | refused |
| `pids.max` | `max` or the limit | `max` or 0 to 4194304 |
| `pids.current` | the subtree's tasks | refused |
| `pids.events` | `max <n>`, the refusals this group's limit made | refused |

A write past 4096 bytes is `E2BIG`. White space around a write is dropped. The files a group
does not have are `ENOENT`.

`cgroup.subtree_control` takes the whole write or none of it. A word without `+` or `-`, or a
controller other than `pids` (`memory`, `cpu`, `io`, `cpuset` and every other name) is
`EINVAL`, as on a kernel built with none of them. Enabling one the group does not have
(`cgroup.controllers`) is `ENOENT`; disabling one a child still enables is `EBUSY`. When `pids`
is turned on or off for a group's children, their `pids.max` and `pids.events` start again.

`pids.max` is kept when a task is made, never when one is moved: as on Linux, `attach` can put a
subtree over its limit, and a limit can be set below the count. A refused `fork` or `clone` is
`EAGAIN`, counted in the `pids.events` of the group whose limit refused it.

## Events

Linux sends a "file modified" event when `cgroup.events` or `pids.events` changes, which wakes
`poll` and `select` waiting for `POLLPRI` on the file. The crate collects each such change
(`populated` changing in either direction, a refusal counted in `pids.events`) and
`take_changes` gives them to the personality, which wakes the waiters. inotify does not see
these changes.

## Around the crate

What the personality will do, once the `cgroup2` file system can be mounted:

- One hierarchy for the machine; every mount of `cgroup2` shows it. The first process is in the
  root, and a child starts in its parent's group.
- `clone3` with `CLONE_INTO_CGROUP` names a group by a descriptor of its directory and starts the
  child there.
- `/proc/<pid>/cgroup` reads `0::<path>`.
- A write's `Command` is carried out: `Attach` and `AttachThread` look the id up (`ESRCH` for
  none), `Kill` sends `SIGKILL` to every process of the subtree.
- `chown` and `chmod` of a group's directory or file go to `set_meta`. Who may write a file is
  decided by its mode as for any file; Linux's further rule for moving a process (the writer must
  be able to write `cgroup.procs` of the common ancestor of the two groups) is to be modelled
  there.
- With the feature `selinux`, each directory and file is labelled from the policy by its path
  (`genfscon cgroup2`), as `/sys` is, and a label set with `setxattr` is kept by `set_meta`. A
  group made with `mkdir` under a directory whose label was set takes the label the policy's
  type transition gives for the writer, the parent and the name; under a directory labelled
  by path, the label for its own path. This is from general knowledge of the kernel and was not
  checked.

## Where it is not Linux's

- **One controller.** `pids` alone; `memory`, `cpu`, `io`, `cpuset`, `hugetlb`, `rdma`, `misc`
  and the rest are not there, nor their files.
- **No freezer** yet: `cgroup.freeze` is not there and `frozen` is always 0.
- **No threaded groups**, so `cgroup.threads` moves nothing and `cgroup.type` stays `domain`.
- **Not there:** `cgroup.max.depth`, `cgroup.max.descendants`, `cgroup.pressure`, the
  `*.pressure` files, `rename` of a group, delegation's mount options (`nsdelegate`), cgroup
  namespaces, and v1 hierarchies.
- **No dying groups**: a removed group is gone at once, so `nr_dying_descendants` is 0.
- **inotify** sees no change of `cgroup.events` or `pids.events`.
- **A bound** of 4096 groups.

## Checkpoints

`encode` gives the hierarchy as bytes, canonical: one encoding for each hierarchy. `decode`
reads them as untrusted and refuses anything no hierarchy has: a group before its parent, two
children of one name, a name `mkdir` refuses, a controller the parent does not enable, a process
where none may be, controller state without the controller, an owner of a file the group does
not have, a process without a thread, more than 4096 groups, bytes left over. Changes not yet
taken are not kept.

## Sources

Written from cgroups(7), clone(2) (`CLONE_INTO_CGROUP`) and the kernel's
`Documentation/admin-guide/cgroup-v2.rst`. The errors of `mkdir` and `rmdir`, of
`cgroup.subtree_control`, `cgroup.type` and `cgroup.threads`, `cgroup.kill`'s `ERANGE`,
`kstrtoll`'s forms, `E2BIG` past 4096 bytes, the default modes (`0644` for files that are
written, `0444` for those only read, `0200` for `cgroup.kill`), the order of a directory's
entries, `pids.max`'s upper bound and that a move is never refused by it came from general
knowledge of the kernel. None of this page has been checked against Linux yet.

To check against Linux, with a probe in a group of its own (the reference machine): every
`mkdir` and `rmdir` refusal above; each file's contents, mode and owner; every write in the
table, with its error; `cgroup.subtree_control`'s whole-or-nothing and `EBUSY`s;
`pids.max` refusing `fork` and a thread, `pids.events`, a move over the limit; `cgroup.kill`;
`POLLPRI` on `cgroup.events` when a group empties and fills, and on `pids.events`;
`CLONE_INTO_CGROUP`; `/proc/self/cgroup`; and, under SELinux, the labels of a group made by
`mkdir`.
