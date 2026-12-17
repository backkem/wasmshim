# Mount namespaces and propagation

Mount namespaces and shared subtrees as Linux has them (mount_namespaces(7), mount(2),
umount(2), unshare(2), setns(2), and the kernel's `Documentation/filesystems/sharedsubtree.rst`).
Each process is in one namespace and has a root of its own. `unshare(CLONE_NEWNS)` and
`clone(CLONE_NEWNS)` give a process a copy of its namespace. Mounts are shared, slaves, private
or unbindable, and a mount, a bind, a move or an unmount propagates between peers and to slaves.

The bookkeeping of peer groups and masters is a crate of its own,
[`wasmshim-linux-propagation`](../../crates/linux-propagation/src/lib.rs). The namespaces and
the copying of trees are the mount table's
([`vfs/mounts/ns.rs`](../../crates/linux-personality/src/vfs/mounts/ns.rs)). The calls are
the personality's ([`mntns.rs`](../../crates/linux-personality/src/mntns.rs) and
[`syscall/mount/propagate.rs`](../../crates/linux-personality/src/syscall/mount/propagate.rs)).

## The propagation crate

`wasmshim-linux-propagation` is `no_std` with `alloc`, depends on nothing and has no unsafe
code. It knows mounts only as numbers. One `Groups` holds, for each mount that is not private,
its peer group, its master group and whether it is unbindable:

- `make_shared`, `make_slave`, `make_private` and `make_unbindable` follow sharedsubtree.rst's
  table of transitions:
  - A shared mount made a slave becomes a slave of its own group if it has peers. With no peer
    it becomes private, or keeps its group's master if the group had one.
  - A slave made shared becomes shared and a slave at once.
  - An unbindable mount is neither shared nor a slave.
- `join` and `enslave` place a new mount in a group or under a master. `copy_state` gives a copy
  the state of its original, as a namespace's copy and a bind of a slave are given it.
- `remove` takes a mount out. A group that loses its last member hands its slaves to its own
  master, so a chain of masters is never broken.
- `receivers(m)` lists the mounts an event at mount `m` reaches, breadth first: its peers, then
  the slaves of each group reached, each with how it was reached (as a peer, or as a slave of
  which master group, and in which group of its own).
- Group numbers are the lowest free from 1, as Linux's are.
- `encode` and `decode` are for checkpoints. `decode` checks:
  - the order of groups and mounts;
  - that each group has members and an existing master;
  - that no master chain is a cycle;
  - that no unbindable mount is shared or a slave;
  - that no bytes are left over.

Nothing in it panics on any sequence of calls or on any bytes given to `decode`. Its tests
compare it with a naive model over random sequences, and check its invariants and a round trip
of `encode` and `decode` after each step.

## Namespaces

Mount numbers are global: a namespace's copy is new mounts with new numbers, so the walk's
index of what is mounted where needs no namespace. Each namespace has a root mount, which is
its own parent. The mounts of a namespace other than the first are listed in the table with
their namespace; the first's are not, so a machine with one namespace keeps the table it had.

A walk asks only for its process's root. While no process's root has ever been other than the
first namespace's `/` (`Kernel::roots_moved`), it does not even ask: `/`, `..` at the root
and a restart of a walk cost what they cost before namespaces were added.

- `unshare(CLONE_NEWNS)` and `clone` with `CLONE_NEWNS` copy the caller's namespace:
  - every mount in it, in the order of the tree, with new numbers;
  - each copy keeps its original's propagation state: a shared mount's copy is its peer, a
    slave's copy a slave of the same master.
  - The caller's root and working directory move to their copies.
  - Both need `CAP_SYS_ADMIN` (`EPERM`).
  - `clone` with `CLONE_NEWNS` and `CLONE_FS`, or with `CLONE_THREAD`, is `EINVAL`.
  - Other namespaces' flags are `EINVAL` for both calls.
- A namespace is held by each process in it. When nothing holds it any more, its mounts leave
  the tree as by `MNT_DETACH`, and go once nothing uses them.
- `/proc/<pid>/mounts` and `mountinfo` list the reader's namespace, in the order of its tree:
  - Paths are relative to the reader's root. A mount outside that root is not listed.
  - The namespace's root mount names itself as its parent.
  - `mountinfo`'s optional fields are `shared:N`, `master:N`, `propagate_from:N` and
    `unbindable`. `propagate_from` names the nearest group up a slave's chain of masters that
    has a member in the reader's namespace under its root, if that is not its master.
- A mount, a bind, a move or a change of type is refused in a namespace other than the
  caller's (`EINVAL`), and so is an unmount.
- `umount2` of the caller's own root does not unmount it: its file system is remounted
  read-only and the call answers 0 (`EBUSY` while a file is open for writing there). With
  `MNT_DETACH` it is detached, and the caller goes on in it, its root no longer reachable from
  the namespace's; `MNT_EXPIRE` on it is `EINVAL`. The namespace's root is `EBUSY`. A process's
  root keeps its mount busy as a working directory does.

## Roots, joining and namespace files

- `chroot(2)` needs `CAP_SYS_CHROOT` (`EPERM`) and a directory (`ENOTDIR`). The new root holds
  for every path the process walks: `/`, an absolute link, `..` at the root, and `execve`'s
  program and its ELF interpreter, which are found from the root. `getcwd` gives the working
  directory from the caller's root, with `(unreachable)` before it when it is outside.
- `/proc/<pid>/ns/` holds `mnt`, a link that reads `mnt:[<inode>]`. Opened, it gives a
  descriptor of the namespace (an nsfs file: device 0:4, the namespace's inode number, mode
  `0444`, `read` and `write` `EINVAL`, `lseek` `ESPIPE`), which holds the namespace as a process
  in it does. A walk through the link (`ns/mnt/x`) is `ENOTDIR`.
- `setns(2)` joins a mount namespace by such a descriptor (`nstype` 0 or `CLONE_NEWNS`) or by a
  pidfd (`nstype` the namespaces to join, `CLONE_NEWNS` among them or not; `CLONE_NEWUSER` is
  `EINVAL`; the machine's one namespace of each other kind is joined as it is). It needs
  `CAP_SYS_ADMIN` and `CAP_SYS_CHROOT` (`EPERM`), and a caller whose root and working
  directory no other thread shares (`EINVAL`; see below). The caller's root and working
  directory go to the namespace's root. Any other descriptor is `EINVAL`.
- A namespace lasts while a process is in it or a descriptor holds it; the first lasts always.
  Dropping every process and descriptor frees every namespace but the first: a law of the
  personality's tests, over random sequences of unshares, opens, closes and joins, with
  checkpoints between.

## Propagation

- `mount(2)` with one of `MS_SHARED`, `MS_SLAVE`, `MS_PRIVATE` and `MS_UNBINDABLE` changes the
  type of the mount whose root the target names (`EINVAL` if it names none). With `MS_REC` it
  changes every mount under it too, in the order of the tree.
  - Any other flag with the type but `MS_REC` and `MS_SILENT` is `EINVAL`, a second type
    and `MS_NOSUID` among them. `MS_REMOUNT` or `MS_BIND` with a type is a remount or a bind,
    and the type is not looked at.
- A new mount, a bind or a move under a shared mount makes the tree attached shared, and copies
  it to every receiver of the mount it is attached under. A receiver is only taken if the
  mountpoint is seen there: the same superblock, from a directory the point is under.
  - A copy at a peer is a peer of its original.
  - A copy at a slave is a slave of the copies made at its master group. If that group got no
    copy, it is a slave of the nearest group up the chain of masters that did.
  - The copies made at the members of one shared slave group are peers of each other.
  - A copy goes beneath what the receiver already had at that point: the mount that was there
    is moved onto the copy's root, so the receiver still sees its own mount.
- A bind of an unbindable mount is `EINVAL`. A recursive bind leaves out each unbindable mount
  and everything under it.
- An unmount takes with it, at each receiver of the mount's parent, the mount attached at the
  same point, unless that mount has a mount under it that is not taken too.
  - A mount on the root of one it takes (the receiver's own, which a copy went beneath) does
    not keep it: that mount goes back to the place, where it was before the copy came.
  - If any mount it would take is busy (its mounts under it apart), the whole unmount is
    refused (`EBUSY`). `MNT_DETACH` takes them all.
- `MS_MOVE` moves a mount, and every mount under it, to the target:
  - Both must be in the caller's namespace, and the source must be a mount's root
    (`EINVAL`).
  - A mount is not moved onto a place under itself (`ELOOP`); a namespace's root, which
    every place is under, so neither. A mount under a shared mount is not moved (`EINVAL`).
  - Onto a shared mount it is propagated as a bind is, and a tree holding an unbindable mount
    is not moved there (`EINVAL`).
  - The table's order is kept: `mountinfo` lists a moved mount where it was.

## Bounds

Each is counted before anything changes, so a refused call leaves the table as it was:

- `/proc/sys/fs/mount-max` (100000) bounds the mounts of each namespace. A mount, a bind or a
  move whose copies would take any namespace past it is `ENOSPC`.
- `/proc/sys/user/max_mnt_namespaces` (15525, read-only here: root may write it on Linux)
  bounds the namespaces (`ENOSPC`); it is never more than 65536.
- The machine's mounts in all are at most what a checkpoint holds. A copy of a namespace, or a
  propagation, that would go past it is `ENOMEM`; Linux would run out of memory first.

## Checkpoints

The checkpoint's version is 15:

- The mount table saves its namespaces (each with its root and holders) and the propagation
  crate's state.
- The processes whose root or namespace is not the first's are listed with both.

On load, everything is checked as untrusted bytes:

- every namespace's root is a root of the table;
- every namespace holds at most `mount-max` mounts;
- every process's root is a directory that exists, in a namespace that exists;
- every namespace but the first is held by something;
- the propagation state is checked by the crate's `decode`.

## Where it is not Linux's

- A thread has no namespace, root or working directory of its own: they are its process's.
  Each thread keeps one mark only, that Linux would have given it a root and working
  directory of its own (Linux's `fs_struct` with one user): set by a `clone` of a thread
  without `CLONE_FS` and by `unshare` of `CLONE_FS` or `CLONE_NEWNS`, kept by a checkpoint. A
  process's first thread has none: its later threads share with it. A thread made with
  `CLONE_FS` by one with the mark is counted as sharing with the threads without one, where
  Linux has it share with its maker.
  - `unshare(CLONE_NEWNS)` in a process with threads moves the whole process to the copy, its
    other threads with it, and writes a line in the kernel's log (level 4) naming the process
    and how many threads moved. On Linux only the caller moves: it is given its own root and
    working directory, and its other threads stay in the namespace they were in (measured:
    another thread's `/proc/thread-self/ns/mnt` still names the first namespace).
  - `unshare(CLONE_FS)` with threads answers 0, as Linux's does, and sets the mark; nothing
    else changes: a later `chdir` or `chroot` of that thread still moves every thread.
  - `setns` to a mount namespace is refused (`EINVAL`) while the caller shares its root and
    working directory, as on Linux (measured): when the caller has no mark and another thread
    without one is there. A thread with the mark, or the last without one, may join; the whole
    process moves, as for `unshare`. A program that unshares in one thread and joins the first
    namespace again from it (a process manager does, with three threads) ends where it would
    on Linux, every thread in the first namespace; only in between were its other threads in
    the new one with it. The refusal holds for the namespace the caller is in already. A pidfd
    with flags besides `CLONE_NEWNS` is not refused for threads: Linux works on a copy of the
    root and working directory then, which no other thread shares (measured on Linux 6.18).
  - `clone` with `CLONE_NEWNS` and `CLONE_THREAD` is `EINVAL`.
- A bind mount of anything but a directory is `EINVAL`, a namespace's file among them, so no
  bind holds a namespace. Linux binds a namespace's file onto a file (measured), if that
  namespace is newer than the one it is bound in (`EINVAL` otherwise, which keeps a namespace
  from holding itself through a chain of binds), and a copy of a namespace leaves such binds
  out (measured: its own namespace and an older one refused, a newer one bound, and a copy
  without the bind). A bind of files, if it comes, must bring that rule with it.
- `/proc/<pid>/ns/` holds only `mnt`; Linux's holds ten links (`cgroup`, `ipc`, `mnt`, `net`,
  `pid`, `pid_for_children`, `time`, `time_for_children`, `user`, `uts`).
- `pivot_root(2)` is not implemented (`ENOSYS`). A process changes its root by `MS_MOVE` of the
  new root onto `/` and `chroot(".")`.
- A lazy unmount of a namespace's root is `EBUSY`; Linux detaches it.
- Only mount namespaces are made: `unshare` and `clone` with another namespace's flag are
  `EINVAL`.
- Namespace inode numbers are `0xF0000001` plus the namespace's number less one: the first is
  4026531841, as on the Linux 6.12 the probe ran on. Linux numbers later namespaces as its
  inode numbers fall free.
- A change to any namespace's table wakes a `poll` on any process's `mounts` or `mountinfo`.
  Linux wakes only the readers of the namespace that changed.

## Sources

Written from mount_namespaces(7), mount(2), umount(2), unshare(2), setns(2), clone(2) and proc(5)
(`mountinfo`), and from the kernel's `Documentation/filesystems/sharedsubtree.rst`. Read through
paraphrase, not copied:
- its table of transitions between types;
- its table of what a bind makes from each type of source and destination;
- its rules for move and unmount.

No code of Linux was read or copied.

A probe of its own, run on Linux 6.12 (Debian's arm64 kernel 6.12.111) and on the node, compares
the two over 16 cases: the four types and their changes, propagation between peers and to
slaves, tucking and its undoing, unbindable mounts, moves, a namespace made a slave as a
process manager makes it, the order of a copy, unmounting one's root, `propagate_from`, the
namespace files and `setns`, capabilities, `chroot`, `pivot_root`, `mount-max`, a process
of two threads, and one of three joining and leaving a namespace as a process manager does.
The node answers as Linux does but for what the section before lists. The probe compares
group numbers only by which mounts share them.

Some behaviour is from general knowledge of Linux and was not checked against a running kernel:
- that group numbers are the lowest free;
- `MNT_EXPIRE` on the caller's root being `EINVAL`;
- Linux detaching a namespace's root on a lazy unmount.
