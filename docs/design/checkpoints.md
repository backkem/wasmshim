# Checkpoints

A running Linux machine can be saved and restored. `Kernel::checkpoint` writes the whole
machine (filesystem, threads, processes and their objects, memory) into one snapshot
container; `Kernel::restore` builds a new `Kernel` from it that continues exactly where the
saved one stopped. That holds while all of the machine's state is in the machine: a store a
device or an extension keeps beside it (in the host, or in a thread-local) is not saved, and a
restored machine that reads it goes another way. `cargo xtask checkpoint` checks it on small
machines: their output and retired instructions after a restore are the saving run's.
A restored machine runs what the saved one would have run, but its memory census is not yet
exact: the restore counts again the page tables and pages it rebuilds from the file, and those
counts can differ from the saving machine's by a page ([known
issues](../known-issues.md#checkpoints)), which a guest reads in `/proc/meminfo`.

**Guarantees.** A checkpoint is deterministic: the same state always gives the same bytes,
whatever engine ran the guest up to it (only register state is saved, never interpreter caches
or translations, so a checkpoint taken under one engine restores under another; `cargo xtask
checkpoint` compares the files of a shell given typed lines, saved by the interpreter and by the
translated node, about 8 KiB each: a larger machine's two files are not compared yet). A checkpoint
either succeeds or fails without changing the machine. Decoding never panics on truncated or
malformed bytes; see the trust model below for what it does not check.

## Three layers

```text
snapshot::Snapshot            container: kind, version, meta, body, content-addressed pages
  body = wasmshim-kernel bytes   header "WNCK" + version, the substrate's state (Core::save)
         + Linux's objects    filesystem, processes, descriptors, sockets, IPC, devices
  pages                       memory pages that differ from what replaying the mappings gives
```

**The container** ([`wasmshim-snapshot`](../../crates/snapshot/src/lib.rs)) is one deterministic CBOR map
([`wasmshim-cbor`](../../crates/det-cbor/src/lib.rs)): `format`, `kind` (`"linux"`), `version` (the
body's version, `SNAPSHOT_VERSION`: 31 for Linux, with or without a feature), `meta` (text
keys, scalar values: what the state is valid for), `body`, `pages` (`[key, digest]` pairs in
increasing key order) and `chunks` (digest to bytes).
A chunk is named by the SHA-256 of its bytes, so equal pages are stored once.
`Snapshot::id` is the SHA-256 of the manifest (everything but the chunks): the same whether the
chunks travel inline (`encode`), are deflated (`encode_deflated`, same identity) or live in a
content-addressed store (`split`, `join`). Decoding is strict: an unknown field, an
unreferenced, missing or corrupt chunk, out-of-order pages, or another kind or version is an
error.

**The substrate's part** ([`guest-kernel/src/checkpoint.rs`](../../crates/guest-kernel/src/checkpoint.rs)):
`Writer`/`Reader` (little-endian, length-prefixed, maps in key order) and the `Ckpt` trait.
`Core::save` writes the scheduler configuration (which a restore must match: same ISA, quantum
and `ps_per_insn`; a whole number of nanoseconds is written as it always was, another rate as
`u64::MAX`, the picoseconds and the charge carried, so checkpoints of whole rates read as
before), every task's register state, own retired count, blocker, timed deadline and personality
state, the run queue, id counters, time accounting and pending diagnostics.
`AddressSpace::save` writes the mapping list and stores only the pages a restore would not get
back by replaying the mappings: the personality says what each mapping holds after a replay
(`Baseline::Zero`, `Source` for a private file mapping, `Shared` for an object saved with the
object). `Objects` keeps sharing: each shared object (`Rc`) is saved once and referenced by
index, so `dup`ed descriptors, fork-shared tables and epoll interests stay shared.
A private file mapping's baseline is the file's bytes whether or not the file also has a page
cache (a process mapped it shared): a page read from the file and never written is not stored,
however many spaces map it. Replaying such a file as zeros instead stored its pages once per
space that mapped them, and a restore made each one a private copy: a machine whose ~38
processes forked from one server that had mapped large files stored 483,000 of its 760,000
pages so, three times the memory the live machine held, and its restore ran out of the node's
4 GiB.
A page cache (a file mapped shared) keeps only its pages that differ from the bytes it was made
from, in the image or on a mounted disk (version 28 adds the disk; its origin names the disk by
its loop device): a restore makes the object over those bytes again and writes the saved pages
over them: a page the guest only read comes back not yet held, and counts as it did, nothing;
a page it wrote is stored, even with the bytes it already had, and counts (the memory the guest
is told of, `/proc/meminfo`'s `Shmem` and `Cached` and `sysinfo`'s, follows these counts). A
page cache of a disk's file gets its saved pages once the disk's reader is back.

Memory keeps its sharing too. A page that `fork` left held by several address spaces (copy on
write) is one frame: the save numbers frames in the order it meets them, across all spaces, and
each space lists its pages that hold bytes of their own with their frame's number. A frame's
bytes are stored once, with its first holder, and only where they differ from that holder's
baseline; a restore makes one frame per number, from the stored bytes or from the baseline's
page (a zero page, or the source's clean page, which is again the one the page cache holds), and
gives it to every holder, so a write through one copies as it did before the save. Each space
also lists its page-table leaves (16 MiB of addresses each), which a restore makes again, and no
others (what is left of a large mapping kept without a page table stays so): a restored machine's memory is what the saved one's was, not what its first writes would make.

Parked: leaves shared at `fork`. Each address space holds page-table leaves of its own, a fork
copying its parent's; a booted system of some seventy processes, most forked from one parent,
held 273 MiB of leaves beside 844 MiB of private pages. Sharing a leaf until one side changes it
(as the frames are shared) would save most of that in the machine and nothing in the checkpoint,
which stores none of their bytes; a checkpoint keeps the leaves as they are.

**What a save and a restore hold.** The machine can be as large as the memory of the node that
saves it, so neither makes a second copy of its pages. The save puts each page into the
container as the walk meets it, keyed by its space and address in any order (`put_page`), and the
container holds each distinct page deflated (`Snapshot::compact`, the bytes the compact
encoding writes): beside the machine, a save holds the checkpoint's compressed size. The
encoding is handed out in pieces (`write_deflated`, the same bytes as `encode_deflated`), which
the node writes to its file as they come. A restore keeps the chunks deflated
(`decode_compact`) and inflates each page as it is taken while it loads the page's space: an
address space's straight into its frame, a memory object's and the disk's a batch of 256 at a time
(the batch a memory reached over a link is sent in), so it holds no second copy of a space beside
the machine, however well its pages compress. Measured by
`cargo xtask checkpoint` on a machine whose processes hold 960 MiB of private pages (thirty
buffers read from `/dev/urandom`, a 492 MiB checkpoint, which does not compress): a save adds at
most the file's size and 64 MiB to the node's memory (it added the file and 52 MiB), and a
restore reaches at most the saved machine's memory, twice the file's size (the file read, and the
container decoded from it, both held for a moment) and 64 MiB. A machine whose 144 MiB file and buffer of its bytes compress to almost nothing is
held to the same bound on its restore.

**The Linux part** ([`linux-personality/src/checkpoint.rs`](../../crates/linux-personality/src/checkpoint.rs)):
page-cache objects, then the VFS (image files as references into the image, created or
modified files with their bytes), the substrate, processes with their address spaces,
descriptor tables, handlers and timers, then connected socket pairs, SysV shared memory,
inotify watches, file locks, HID devices and framebuffers, and the network provider's record.
Each thread's personality state includes its signal mask, alternate stack and whether its
tagged-address ABI is on (`PR_SET_TAGGED_ADDR_CTRL`, version 5). An address space keeps the
names programs gave its anonymous mappings (`PR_SET_VMA_ANON_NAME`, version 6): a restored
process reads the same `/proc/self/maps`. A pipe keeps the capacity `F_SETPIPE_SZ` gave it
(version 7). A range registered with a userfaultfd keeps its registration and its missing
pages, the pages that hold nothing, and the userfaultfd its features (version 8). Version 10 puts
after the header a word saying which of the build's features the body holds (bit 0: the binder
driver; bit 1, added later with no new version as a body without it is unchanged: SELinux; bit 2,
the same way: the DRM display) and the boot's id (`/proc/sys/kernel/random/boot_id`, if it was
read), and is the one version of every build: a build without a feature refuses a body that holds
it, in words; a build with it loads a body without it, the feature's state empty. Version 11 keeps
the kernel's log (`/dev/kmsg`'s records) after the boot's id. Version 12 keeps the mount table
after the file system's counters, the mount each open file and working directory was reached
through, and a reboot asked for after the status process 1 ended with. Version 13 keeps each thread's
capability sets, securebits and `no_new_privs` with its other state, refusing sets no thread can
hold, and before the network provider's record each thread's seccomp mode and filters: each
filter once however many threads share it, every program checked again as `seccomp(2)` checks
it and the chain held to its length ([capabilities.md](capabilities.md), [seccomp.md](seccomp.md)). Version 14
keeps, after the seccomp filters, the cgroup hierarchy, how many events each of its files has
had, each open interface file's group, file and events seen, and the park of a thread a freeze
stopped ([cgroup.md](cgroup.md#checkpoints)). Version 15 keeps, in the mount table, its
namespaces (each one's root and holders) and the propagation state of its mounts, and after the
cgroup hierarchy the processes whose root or namespace is not the first's; a namespace's
descriptor is a descriptor kind of its own, which names its namespace
([mount-namespaces.md](mount-namespaces.md#checkpoints)). With the
`binder` feature the body holds, after the framebuffers, the binder driver's state, the descriptions it holds in
flight, the processes' areas and the binderfs instances ([binder.md](binder.md)).
With the `selinux` feature it holds SELinux's section after that ([selinux.md](selinux.md#checkpoints)).
With the `drm` feature and a display attached it holds the display's section after that: its
number and mode, the device's state (`wasmshim-linux-drm`'s own versioned encoding, checked whole
as it loads: every name names something, framebuffers fit their buffers, the modesetting state
passes the atomic check), the memory objects of its buffers and the picture last shown. The
display's files, dma-bufs (a buffer's memory object, shared with the device and its mappings),
sync files and uevent sockets are descriptor kinds and a device's buffer a memory object of a
tag of their own, which a body without them never holds, so the version stays. A thread in a
blocking commit waits as any thread waits (it returns 0 at the vblank, the commit made); one in
`WAIT_VBLANK` runs its call again, the device's note of the call kept with its state.
With the `bpf` feature (bit 3; body version 19, 22 since ring buffers are mapped, 24 since
programs are attached) it holds bpf(2)'s section after the display's, once its objects or
settings are not a fresh machine's: the objects as `wasmshim-linux-bpf` encodes them, read back
as untrusted and every program checked and translated again; a description of an object is a
descriptor kind of its own and a pin a node of the file system, and each holds its object once
on restore ([bpf.md](bpf.md#checkpoints)).
From version 22 the section is followed by the memory of each ring buffer mapped since it was made,
by object: whether a mapping holds its map, and the memory as a memory object (by identity: the
mappings, kept with their address spaces, share it); on restore each must be a ring buffer's memory
of its size, and one held holds its map once, as a mapping does.
From version 24 the objects carry the programs attached to each cgroup, and the ring buffers'
memory is followed by the group each socket's programs run for, by socket; on restore each
attachment and each socket must name a group the hierarchy has.
An LRU hash's elements are kept in the order they were used, and an LPM trie's with the bits past
each prefix as written; a body without such elements never holds them, so no version was raised
for them (a build before them refuses such a body's bpf section, in words).
With the `netfilter` feature (bit 4) it holds nfnetlink_log's section after bpf(2)'s, while a
log group is bound: the groups by number, rising, each with the id of the `NETLINK_NETFILTER`
socket that holds it and the settings it was given (copy mode and range, buffer size, timeout,
queue threshold, flags; each absent until given). On restore each must be held by a netfilter
socket the body has, and its copy mode one a message could set. The section is new to bodies
that hold a group, so the version stays.
Bit 6 says the body holds the network state's section, after nfnetlink_log's and before the
cgroups: the links by index (name, kind, address, MTU, queue length, up or down, addresses, how
its address and name were given), the next index to give, and each family's policy rules, the
routes programs added and the tables made. It is written only while the state is not a fresh machine's, so a body without it is unchanged
and the version stays; a build before it refuses a body that holds it, in words. On restore the
configured interfaces must be the machine's, names one each, rules in order, every route in a
table that was made and through a link that is up, and each table within its bound.
Version 20 keeps `kernel.dmesg_restrict` after the other settings and, after the kernel's log,
the reading position `/proc/kmsg` and `syslog(2)` share (refused past the log's end) and the
oldest record whole-log reads give; `dmesg_restrict` and `/proc/kmsg` are settings an open file
may name. The console's level is the embedder's and is not kept.
A netlink socket of a protocol other than route is one descriptor kind that names its protocol
and holds its port, groups and queue: a uevent socket, and, in a body of version 20 or later, an XFRM
socket (a kind a body without one never holds, so it raised no version). The same kind holds a
netfilter socket (with the `netfilter` feature), and a route socket given a receive buffer or
`SO_PASSCRED`, or holding a drop not yet said, which the route socket's own kind cannot; a plain
route socket keeps its kind, so no version was raised. On restore every netlink socket's queue
must be within its receive buffer but for its last answer (two datagrams for a dump).
Version 21 keeps a local socket's peer's credentials (`SO_PEERCRED`) in place of the process
that made it, its `SO_PASSCRED` after its labels, the credentials its queued stream bytes carry
(runs of positions, each of one sender's) after those bytes, and the credentials each queued
message carries after its sender; queued messages are saved whatever
they carry, as long as no description is in flight with one.
Version 23 keeps whether each process is dumpable, after its `oom_score_adj` floor.
Version 26 saves the loop devices whole and a disk held in memory (see below); the syscalls the
machine has entered (the clock the memory tick and the code caches' trim go by) after the
uevents' sequence number; each address space's frames and page-table leaves (above); and after
a pressure file's trigger the window it last reported, so a restored trigger does not report
it again.
Version 30 saves a zombie's session, ids and name, which its `/proc/<pid>` shows.
Version 31 saves, for each memory object, the indices of its stored pages that it did not count
(read and not written: bytes its file no longer gives, or zeros past a truncation), which a
restore writes as pages held to be read, so the restored objects count what the saved ones did;
and, after the kernel log's reading positions, the console's level and the level console-off
keeps to put back. A zombie keeps its capability sets, no_new_privs, seccomp mode and filter
count, exit signal and start time; a process keeps its start time. (A stored page of an address
space that held no bytes of its own, not read from its source yet, is mapped on restore as a
source of its own giving the stored bytes, so it stays unread; that needs no change to the
record.)
Each address space and memory object gets its own key space
(`space << 48 | address`) in `pages`.

## What is saved

Host stdio; VFS files and directories; pipes; `/proc` files (their generated contents); eventfds,
timerfds, epoll sets, signalfds, pidfds, userfaultfds, inotify instances and watches; every address
space; private file mappings (replayed from the restored filesystem); shared anonymous memory, files
mapped shared and memfds (including ones unlinked while mapped); SysV shared memory; native AIO
contexts; file locks; netlink sockets (route, uevent, XFRM and, with the `netfilter` feature,
netfilter with nfnetlink_log's groups); binder devices with everything the driver
holds (with the `binder` feature); SELinux's policy, contexts, selinuxfs and its open files (with
the `selinux` feature); the DRM display with its device's state, buffers, dma-bufs and sync files
(with the `drm` feature); bpf(2)'s maps, programs, BTF, descriptors and pins (with the `bpf`
feature); HID devices and framebuffers with their pending frames; local sockets
(`AF_UNIX`, and loopback `AF_INET`/`AF_INET6`) unconnected, listening or connected, with queued
bytes and datagrams (with the credentials they carry) and unaccepted connections; and provider
sockets that are idle or listening with nothing queued, together with the provider's own record
(`Network::checkpoint`, `checkpoint_provider`).

### Loop devices and the disks on them

Every loop device is saved whole, before the processes: its number, users, read-only policy,
read-ahead and `nr_requests`, and a bound one's file (its open description, through the object
table, so a process holding the same description holds it after a restore too), window, flags,
block size and names. A file of a file system mounted from a loop device (EROFS, ext4) is saved
as the device, its number there and its size: the file system's bytes are not saved. The
filesystem's record opens with the disks its files are read from (device, depth, format); a
restore makes a disk for each whose reader is given once the loop devices are back, made again
over the device's file, shallowest first (a disk on another disk's file reads through it). The
checkpoint holds only a disk whose device is still the bytes it was at the mount: the same
frozen bytes (an image file, a file of another disk, or a file in memory not written since), or
bytes equal to them, compared whole (a file that became a page cache when a process mapped it
shared, as a reader of an archive does). The refusal names the device, its file and why.

A disk held in memory (`--disk`) saves its partitions, read-only settings and read-ahead, and
its written pages in the last object space's keys (by their first byte on the disk; a disk
written past 2^48 bytes is refused). The restored machine must be given the same partitions:
another set, or none, is refused naming `--disk`.

## What blocks a checkpoint

`Kernel::checkpoint` fails with a `CkptError` naming the first obstacle, and
`Kernel::checkpoint_blockers` lists all of them with counts:

- pseudo-terminals or an attached console;
- SysV semaphores or message queues, POSIX message queues;
- a file system mounted from a loop device whose bytes changed since the mount (its file written;
  named),
  whose device was let go while its files are held, or a second one mounted from the same device
  while the first's files are held;
- a thread with a descriptor table of its own (made without `CLONE_FILES`);
- a provider socket that is connecting, connected, closing, failed or has data queued;
- a local socket with descriptors in flight (`SCM_RIGHTS` not yet received);
- a network provider that cannot checkpoint its sockets;
- a shared mapping of a file outside the filesystem, or more than 2^15 - 1 memory objects;
- guest memory held by an engine in the host (a node built with `engine-link`;
  [node.md](node.md#the-engine-in-the-host)): a checkpoint saved elsewhere is restored
  there.

A provider may also refuse one socket. In `wasmshim-linux-node`, a socket whose query to the DNS
stub (`--dns-stub`, [node.md](node.md#the-dns-stub)) waits for the embedder's lookup is refused
until the answer is queued: a restore would bring back a socket whose answer never comes.
`Kernel::checkpoint` then fails with `cannot checkpoint a socket: a query to the DNS stub is
waiting for the embedder's lookup`. `checkpoint_blockers` does not name it, since it lists what
the kernel sees and the lookup is the provider's (its docs say an empty list does not promise
success); the socket itself looks idle to the kernel, as its datagram has left its queue.

## Restoring

```rust
let snap = Snapshot::decode_compact(&bytes)?;  // chunks kept deflated; decode_compact_in for another name
let mut vfs = Vfs::new();
vfs.mount_image(image_blob)?;                  // the image the checkpoint was taken over
let mut k = Kernel::restore(cfg, Arch::Aarch64, frontend, vfs, &snap)?;
k.set_network(provider);                       // if it had provider sockets
k.reattach_network()?;                         // hands them back, the provider's record first
```

Every thread gets a fresh CPU from `frontend` with its saved registers. The restored machine's
times (deadlines, busy-until, slice start) are instants on the saved machine's monotonic
clock: the embedder must make `Host::monotonic_ns` continue from the saved instant (in
`wasmshim-linux-node`, the `SHIFT` offset, see [node.md](node.md)). Entropy is not part of the
checkpoint; an embedder that wants the guest's random stream to continue must restore its own
(`wasmshim-linux-node` keeps the count of bytes drawn and draws as many again,
[node.md](node.md#saved-machines)). Profile counters start
from zero.

### What a checkpoint survives

A checkpoint is bound to the machine, not to the program that saved it
([node.md](node.md#saved-machines) lists what the node binds):

- **Another build of the node.** A node built from other sources restores it when it has the same
  [`SNAPSHOT_VERSION`], the same personality features and the same layout of the node's own
  record (`meta-format`; 2 since the saved randomness is a count of bytes): a fix that changes
  what the kernel does from now on, and not what it saves, is tried on a saved machine at once. A
  change to what is saved, or to what a saved field means, raises `SNAPSHOT_VERSION`; a
  checkpoint of another version, or of other features, is refused in words, and a new one must
  be made.

  A saved machine survives a fix to what the kernel answers, not a fix to what the kernel had
  already written into its state. Before files were owned by the user who made them, every file
  a booting guest made was owned by root, and a booted machine saved then holds those owners.
  Restored on a node with the fix, the machine keeps them: they are its state, not the kernel's
  answer. A file made after the restore is owned by its maker, so a program installed and
  started after the restore of such a save (a userspace whose installer refused to load code
  from a file it could write) runs as it does on a machine booted with the fix. A check that
  reads the owner of a file made before the save still sees root, until the machine is booted
  and saved again.
- **Another engine.** The interpreter's checkpoint restores on the translated node and the
  reverse (`cargo xtask checkpoint` restores the interpreter's file on the translated node):
  decoded and translated code is not saved. An engine whose memory is reached over a link
  restores them (`cargo xtask checkpoint` continues a saved machine on it with `--engine link`,
  to the same instruction count) but does not take them yet.
- **Another run.** The input script (`--input`, timed from the restore) and what is typed into
  the console after the restore are the run's own, not the machine's.
- **Not another machine.** Another image (its hash and size), memory, disk list, display, input
  devices, clock rate, host name, kernel release, command line or boot configuration: each is
  refused, naming it.

## Trust model

Restore checks structure, not meaning. It rejects bad magic, versions, kinds, truncated input,
trailing bytes, duplicate tasks or inodes, overlapping or unaligned mappings, dangling
directory entries, directories whose parents never lead to the root, objects nested more than
32 definitions deep (a machine's own state nests about half that), page counts that do not
match and chunks that do not hash to their names.
It does **not** check:

- that the mounted image is the one the checkpoint was taken over (only that one is mounted
  when the checkpoint had one): put the image's hash into `meta` and compare it yourself;
- referential integrity of process state (pids, a process's cwd or descriptor inodes), so a
  crafted snapshot can make the restored personality panic later.

Maps and sets read through the substrate's `Ckpt` impls, and the substrate's tasks, must
arrive in the order they are saved in (strictly increasing keys): unsorted or repeated entries
are an error. Deflated fields may inflate to 2 GiB each and to 4 GiB in
all.

Treat a snapshot as trusted input: restore only what you produced or verified.
