# The Linux personality (`wasmshim-linux`)

`wasmshim-linux` is the Linux application ABI as a library: processes, threads, file
descriptors, a VFS, memory maps, signals, terminals, sockets and `/proc`. It sees syscall
frames and guest memory, never ISA registers; it runs on the [substrate](substrate.md) and
gets its CPUs from a `Frontend`. Programs are stock AArch64 ELF binaries (static, PIE or
dynamically linked) from a tar image ([image-format.md](image-format.md)).

**Guarantee.** The personality never reads a clock, an entropy source or a host file.
Everything comes through `Host`, `Blob` and `Network`, so the same inputs give the same
syscall results in the same order.

## The kernel object

[`Kernel`](../../crates/linux-personality/src/kernel.rs) is one machine:

```rust
let mut k = Kernel::new(Config::default(), Arch::Aarch64, frontend, vfs);
k.spawn(&Spawn { path, argv, envp }, &mut host)?;     // pid 1, stdio on fds 0-2
loop {
    match k.run(&mut host) {
        RunStatus::Exited(status) => break,           // pid 1 ended
        RunStatus::Wait { until } => { /* let time pass to `until`, feed input */ }
    }
}
```

`Config` holds what changes guest-visible behaviour: `hostname`, `quantum` (0 runs as 1),
`ps_per_insn`, `trace`, `host_loopback`, the netlink `interfaces`, `kernel_release`/
`kernel_version`/`kernel_builder` (`uname`, `/proc/version`), `fb_id`, `snapshot_format`, and
the boot loader's `cmdline` and `bootconfig` (`/proc/cmdline`, `/proc/bootconfig`). The run is
over when pid 1 exits (after the line Linux panics with, in the kernel's log) or when a process
calls `reboot(2)` to restart, halt or power off (`RunStatus::Rebooted`); other processes still
alive then simply stop. `Kernel::thread_report` lists what
every thread waits on, for a run that stalls.

## Files and the VFS

[`vfs`](../../crates/linux-personality/src/vfs/mod.rs) is one in-memory inode tree. Mounting an
image (`Vfs::mount_image`) reads its index and creates every inode; regular files keep their
bytes in the image and are read on demand. The first write copies a file into memory, so the
image is never modified. Everything the guest creates lives in memory and is gone with the
instance. Files are at most 1 GiB each.

Paths are walked through a mount table ([`vfs/mounts.rs`](../../crates/linux-personality/src/vfs/mounts.rs)),
as Linux walks them: a walk stands at a mount and an inode (Linux's `struct path`), enters the
mount on top of a mountpoint, which is keyed by its parent mount and its inode, and leaves a
mount's root through the mountpoint by `..`. Open files and working directories keep the mount
they were reached through, and `getcwd` and `/proc/<pid>/cwd` name a directory through it. The
table holds the image's file system on `/`, proc on `/proc` and sysfs on `/sys`, mounted at boot
where Linux's init mounts them (the directories made, mode 0555, where the image has none).
`/proc/<pid>/mounts` and `mountinfo` (proc(5)) list the mounts of the process's mount namespace
under its root, in the order of the tree ([mount-namespaces.md](mount-namespaces.md)): each one's source, place, type and options (`ro` or `rw`, the flags set, a
tmpfs's options where they are not the defaults, proc's `hidepid` and `gid`, devpts's `gid`,
`mode` and `ptmxmode`), names' blanks and backslashes as octal escapes; `mountinfo` adds the
mount's number (from 1, the root's), its parent's (the root its own), the device as
`major:minor` and the superblock's own `ro` or `rw`; before the `-`, `shared:N`, `master:N`,
`propagate_from:N` and `unbindable` as the mount's propagation has them. `statfs` answers for the file system a path is on: proc, sysfs, devpts and cgroup2
with their magic numbers (statfs(2)) and no blocks, a tmpfs with its size and what it holds in
4096-byte blocks and inodes, the image's file system with `TMPFS_MAGIC` and fixed amounts as
before; `f_flags` holds the mount's flags and `ST_VALID`. `/proc/sys/fs/mount-max` (100000)
bounds the mounts of each mount namespace: a mount past it, or one whose propagated copies
would take a namespace past it, is `ENOSPC`; root writes it as a decimal number
of at least 1 (`EINVAL` otherwise), and a checkpoint keeps it.

`mount(2)` ([`syscall/mount.rs`](../../crates/linux-personality/src/syscall/mount.rs)) mounts
`tmpfs`, `proc`, `sysfs`, `devpts` and `cgroup2` ([cgroup.md](cgroup.md#in-the-personality)) on a
directory, and with their features `selinuxfs` ([selinux.md](selinux.md#selinuxfs)), `binder`
([binder.md](binder.md)), `ext4` ([ext4](#ext4)) and `erofs` ([EROFS](#erofs)), with
`CAP_SYS_ADMIN`. The target is looked up
first (its `ENOENT` and the like come before all else), then `EPERM` without the capability, then
the flags; a new mount with no type is `EINVAL`, one of a type there is none of `ENODEV`; every
inode belongs to one superblock, whose device number `stat` reports. A tmpfs takes tmpfs(5)'s `size`
(with a suffix or a share of `MemTotal`), `nr_inodes`, `mode`, `uid`, `gid` and `inode64` (listed
always: inode numbers are 64 bits wide), its defaults those Linux derives for this machine's 4 GiB
(2 GiB, 524288 inodes, 01777; a `size` or `nr_inodes` of 0 is no bound); proc takes `hidepid` and
`gid`, which it keeps and lists but which hide nothing yet; devpts `mode`, `ptmxmode` and `gid`. An
option a type does not take is `EINVAL`. Every proc mount is a superblock of its own; sysfs, devpts
and cgroup2 have one each, which a second mount shows again. The flags `MS_RDONLY`, `MS_NOSUID`,
`MS_NODEV`, `MS_NOEXEC`, `MS_NOSYMFOLLOW`, `MS_NODIRATIME` and the access time modes are kept per
mount. The access time mode is `relatime` unless `noatime` is named, `strictatime` taking away both
(it wins over `noatime`), `nodiratime` going with either; a remount that names no mode keeps the
mount's whole mode, `nodiratime` with it. `nosymfollow`: a symbolic link met in such a mount, in the
middle of a path or at its end, is not followed (`ELOOP`), nor are proc's `self`, `thread-self` and
magic links in a proc mounted so; what counts is the mount the link is in, and reading a link still
works. `MS_REMOUNT` changes a superblock's options and read-only state (`EBUSY` while one of its
files is open for writing; a tmpfs's `size` or `nr_inodes` below what it holds is `EINVAL`) and the
mount's flags, or with `MS_BIND` the mount's flags alone; its target must be a mount's root
(`EINVAL`). `MS_BIND` alone mounts the directory its source names again at the target: the same
superblock from that directory, with the source mount's flags and source (the call's other flags are
a remount's to change), and with `MS_REC` the mounts under the directory too, each again under its
copy (one on a directory of proc or sysfs at the same place in the copy of that mount; all found
before any is made, so a target under the source copies nothing twice); `mountinfo`'s fourth field
is then the directory's path in its superblock. A source in proc or sysfs, out of the tree, or a
file is `EINVAL` here (Linux binds those). `MS_MOVE` and the propagation flags, and a mount
namespace of each process, are in [mount-namespaces.md](mount-namespaces.md).
`umount2(2)` checks its flags (`EINVAL`), looks the target up, then refuses a caller without
`CAP_SYS_ADMIN` (`EPERM`); it takes a mount's root (`EINVAL` otherwise; the caller's own root it makes read-only,
[mount-namespaces.md](mount-namespaces.md)): busy
(`EBUSY`) while a mount is under it, a working directory or a descriptor is through it (in a
descriptor table or in flight, `SCM_RIGHTS`), or a file of its superblock is open and no other mount
shows it; `MNT_DETACH` takes it, and every mount under it, out of the tree at once and keeps it
while it is used, then frees it and, when no mount shows its superblock, the superblock's files;
`MNT_EXPIRE` marks it the first time (`EAGAIN`) and unmounts it the second if it is not busy, the
mark kept until then (Linux clears it when the mount is used; here nothing clears it, and a restore
does); `MNT_FORCE` is an ordinary unmount (no type here has a forced one). `MNT_EXPIRE` with
`MNT_FORCE` or `MNT_DETACH` is `EINVAL`. A mount out of the tree is no longer unmounted or remounted
(`EINVAL`), and nothing is mounted in it (`ENOENT`).
When a superblock goes, each inotify watch on one of its inodes hears `IN_UNMOUNT`, then
`IN_IGNORED`, and ends (inotify(7)). An open file or directory of proc or sysfs keeps its mount as
one of the VFS does; a file mapped from a mount does not keep it busy. A tmpfs holds at most its
`size` in bytes of file data (counted in bytes, not in pages as Linux counts them) and its
`nr_inodes` inodes, its root among them: a write past the size writes what still fits and returns
that count (`ENOSPC` once nothing fits), a truncation or a new name past either is `ENOSPC`, and
what is removed is free again. Its bytes count against the bound on all written files as well
(Limits); a file whose bytes moved into a page cache object (mapped shared) no longer counts against
its tmpfs.

A mountpoint is busy: `rmdir`, `unlink` and `rename` of it or onto it are `EBUSY` (after the
name's type: `unlink` of a directory is `EISDIR`, `rmdir` of a file `ENOTDIR`). A mountpoint
is an inode a mount of the caller's mount namespace is on, through whichever mount it is
reached, as Linux's `is_local_mountpoint` asks; only directories are mountpoints (a bind mount
of a file is not made here), so a file's other names are no question yet. A mount on it in
another namespace does not make it busy: when the name is removed or replaced, the mounts on
the inode are taken out of their trees with what is under them, as `umount2(MNT_DETACH)` takes
them (Linux's `detach_mounts`). A read-only mount, or one whose
superblock is read-only, refuses every change to its files with `EROFS`: opening one for writing
or with `O_TRUNC` (a device is opened for writing all the same), `truncate`, `chmod`, `chown`,
`utimensat`, `setxattr`, `removexattr`, and making, removing or renaming a name (a name removed
or renamed is refused before it is looked up; one made that exists is `EEXIST`); `access(2)`
asking `W_OK` of such a file (not a device, FIFO or socket) is `EROFS`. A remount that
makes a mount read-only by itself (`MS_BIND`) is `EBUSY` while a file opened through it is open
for writing, as its superblock's is. `noexec`: a program, script or interpreter on such a mount
is not run (execve(2): `EACCES`), `access(2)` asking `X_OK` of a regular file there is `EACCES`,
and its files are not mapped executable (mmap(2): `EPERM`); `mprotect` adding `PROT_EXEC` to
such a mapping is not refused, where Linux refuses it (`EACCES`): a mapping here does not keep
whether it may become executable. `nodev`: a device on such a mount is not opened (`EACCES`).
`nosuid`: a program here gains nothing at `exec` by its set-user-ID and set-group-ID bits or by
its file capabilities ([capabilities.md](capabilities.md#exec)), and with the `selinux` feature
a change of domain there is restricted ([selinux.md](selinux.md#exec)).

A process with `CAP_MKNOD` makes device nodes (`mknod` of a character or block device; `EPERM` for
others, and for a socket, which only `bind` makes). A character device opens its number's driver,
whatever its name and wherever it is: the memory devices (1:3 `null`, 1:5 `zero`, 1:7 `full`, 1:8
and 1:9 `random`, 1:11 `kmsg`), the terminals (5:0, 5:1 the console, 5:2 `ptmx`, 136:n a
pseudoterminal's other side), attached framebuffers (29:n), HID devices (241:n) and the DRM display
([below](#the-display-drm)), and `loop-control` (10:237), and with the `ashmem` feature `ashmem` (10:58, [below](#ashmem)) and with the `evdev` feature input devices (13:64+n, [below](#input-devices)). A block device opens likewise: loop
devices (7:n, [Loop devices](#loop-devices)) and the disk held in memory (254:n, and 259:n past its fifteenth partition, [The disk](#the-disk)). A number no driver has is made and not opened
(`ENXIO`; `O_PATH` takes it), as in Linux with no driver loaded; so is binderfs's number, whatever
the minor: its devices open through its own inodes only, as Linux registers no character device for
them (general knowledge, not checked); on a `nodev` mount any device node is `EACCES` first. `stat`
gives the number as Linux's `dev_t` (minor numbers past 255 included).

### ext4

With the `ext4` feature (off by default; `cargo xtask build --ext4`), `mount -t ext4` mounts the
ext4 (or ext2, ext3) file system on a loop device read-only
([`ext4.rs`](../../crates/linux-personality/src/ext4.rs), read by
[`wasmshim-linux-ext4`](../../crates/linux-ext4/src/lib.rs), which says what it reads and refuses).
The source must name a block device node (`ENOTBLK`; `EACCES` on a `nodev` mount) of a loop device
(`ENXIO`); options that change nothing for a read-only mount are taken (`noload`, `norecovery`,
`errors=`, `data=`, `commit=`, `barrier`, `user_xattr`, `acl` and their negations, `delalloc`,
`discard`, `block_validity`), any other is `EINVAL`; without `MS_RDONLY` it is `EACCES`, whatever
the device, since nothing is written to one here. An unbound device, a file system it does not find
or reads damaged, or a feature it does not read fails the mount with `EINVAL` (an error reading the
device `EIO`). The mount reads the device's bytes as they are then, and makes the whole tree in the
VFS at once: names, hard links, symbolic links, device and FIFO nodes, owners, modes, the three
times and extended attributes (`security.selinux` among them); each directory is read once (one
reached twice fails the mount), and what the VFS keeps of the tree (the directories read, each name,
each attribute's name and value, each link's target) is charged to a budget of the device's size,
past which the mount is `EINVAL`, a bound of ours: many inodes may name one attribute block, or one
block as their target, and each gets its own copy here. So an image costs at most work and memory in
proportion to its size. A regular file's bytes stay on the device and are read at each `read` and
page fault. A file system mounted from a file of another (an image within an image) is one more
level for every read of it: at most eight levels, the ninth mount `ELOOP`, a bound of ours (Linux
stacks loop devices without one). Its files report the loop device's number as `st_dev`, and
`statfs` gives `EXT4_SUPER_MAGIC` (0xEF53) and the superblock's counts in 4096-byte blocks. The
device counts as open while the superblock lives: an autoclear device is cleared once it is
unmounted and closed. Not modelled: writing, the journal (an image that needs recovery is refused),
and a later write to the loop's file showing in the mount. A checkpoint is refused while it is
mounted (its loop device is in use). The errors are from general knowledge of Linux 6.12, not
checked.

### ashmem

With the `ashmem` feature (off by default; `cargo xtask build --ashmem`), `/dev/ashmem` (`misc`,
10:58, a fixed stand-in for the minor Linux allocates at boot) makes an anonymous shared memory
region at each open ([`ashmem.rs`](../../crates/linux-personality/src/ashmem.rs), its rules in
[`wasmshim-linux-ashmem`](../../crates/linux-ashmem/src/lib.rs), which says where its facts come
from and which are unchecked). Its ioctls name and size the region, narrow the protections it may
be mapped with, pin and unpin its pages and purge every region's unpinned pages
(`ASHMEM_PURGE_ALL_CACHES`, for `CAP_SYS_ADMIN`). Its memory is made at the first `mmap`, after
which its name and size are fixed; every shared mapping of it, in any process that holds a
descriptor of it, maps that memory, shown in `/proc/<pid>/maps` as `/dev/ashmem/<name> (deleted)`;
a private mapping is anonymous memory of its own. `read` and `lseek` reach its bytes once it is
mapped; there is no `write` (`EINVAL`) and no `poll` (`epoll_ctl` is `EPERM`). Nothing is taken
back under memory pressure: an unpinned page is lost only to a purge, and `ASHMEM_PIN` says
`ASHMEM_WAS_PURGED` only after one. A descriptor's extended attributes are its node's, so under
SELinux it carries the label the node has. A checkpoint keeps each region, its memory shared with
its mappings. Not modelled: `ASHMEM_GET_FILE_ID` and the 32-bit ioctls (`ENOTTY`), and keeping
`mprotect` from adding read or execute access the mask took away (write access is kept from it).
A memfd answers `ASHMEM_GET_SIZE` with its size (gk: as kernels that offer ashmem do), which a
program asks to learn whether memfds stand in for ashmem regions; its other ashmem ioctls are
`ENOTTY`.

### EROFS

With the `erofs` feature (off by default; `cargo xtask build --erofs`), `mount -t erofs` mounts
the EROFS image on a loop device ([`erofs.rs`](../../crates/linux-personality/src/erofs.rs), read by
[`wasmshim-linux-erofs`](../../crates/linux-erofs/src/lib.rs), which says what it reads and
refuses: plain, inline and LZ4-compressed data among them). It is ext4's mount in all but these:
the options taken are `user_xattr`, `acl` and their negations, `dax`, `dax=`, `directio` and
`cache_strategy=` (`device=` and `fsid=`, which name other devices or a cache, are `EINVAL`);
a mount without `MS_RDONLY` is made read-only, since EROFS has no way to write; an inode keeps one
time, given as all three; a file's compressed bytes are decompressed at each `read` and page fault,
and nothing decompressed is kept between reads; `statfs` gives `EROFS_SUPER_MAGIC_V1`
(0xE0F5E1E2), the image's size in 4096-byte blocks, and nothing free. The device code both share
(the source, the device's bytes, the depth of images in images, the budget of the tree) is
[`loopfs.rs`](../../crates/linux-personality/src/loopfs.rs). The errors are from general knowledge
of Linux 6.12, not checked.

### The disk

With `Config::disk` (the node's `--disk NAME=SIZE,...`) the machine has a disk held in memory with
named partitions ([`memdisk.rs`](../../crates/linux-personality/src/memdisk.rs)): `vda`, a virtio
block device at `/sys/devices/pci0000:00/0000:00:05.0/virtio1/block/vda`, and its partitions `vda1`
on in the order given, each a directory of its disk's with `partition`, `start`, `size` and `ro`. Each
partition's `uevent` (and so a coldboot's `add`) carries `DEVTYPE=partition`, `PARTN` and
`PARTNAME`: a device manager that names the partitions of a boot device by name makes
`/dev/block/by-name/<name>` itself, the boot device being `pci0000:00/0000:00:05.0`. The built-in
`/dev` has `vda` and its partitions' nodes from boot, as devtmpfs would. The partitions are the
kernel's, as `blkdevparts=` makes them: the disk holds no partition table, each partition starts on
a MiB boundary (the first at 1 MiB), and reading the disk reads them where they are. Bytes never
written read as zeros and are held in nothing; a written page is held in memory for the node's life
and no longer. The block layer's ioctls answer as a loop device's do (512-byte sectors), with
`BLKDISCARD` and `BLKZEROOUT` zeroing a range of whole sectors (`EBADF` on a description not open
to write), `BLKSECDISCARD` `EOPNOTSUPP`, and `BLKRRPART` on the disk `EBUSY`. A checkpoint is
refused while the disk is attached. The block major is allocated at boot on Linux; 254 is a
stand-in. The ioctls' errors are from general knowledge of Linux 6.12, not checked.

### Input devices

With the `evdev` feature (off by default; `cargo xtask build --evdev`), the embedder attaches input
devices ([`input.rs`](../../crates/linux-personality/src/input.rs), their rules in
[`wasmshim-linux-evdev`](../../crates/linux-evdev/src/lib.rs), which says where its facts come from
and which are unchecked): `Kernel::attach_input` with what a device says of itself (a multi-touch
screen, protocol B, its coordinates the screen's; or buttons). Device `n` is
`/dev/input/event<n>` (13:64+n, at most 32), each open of it one reader with a queue of its own:
`read` of whole events of whole packets (blocking, or `EAGAIN`), `poll` and `epoll`, `write` of
events into the device, the `EVIOCG*` queries, `EVIOCGRAB`, `EVIOCREVOKE` and `EVIOCSCLOCKID`; a
reader that falls behind reads `SYN_DROPPED`. In `/sys` each is `/sys/devices/virtual/input/input<n>`
(`name`, `phys`, `uniq`, `id/`, `capabilities/`, `properties`, `modalias`, `uevent`) with its event
handler `event<n>` below it (`dev`, `uevent`, `device`), both linked from `/sys/class/input`;
attaching one sends `add` for `input<n>`, then for `event<n>` (`SUBSYSTEM=input`,
`DEVNAME=input/event<n>`), and `add` written to either `uevent` sends it again, as a device manager's
coldplug asks. `/proc/bus/input/devices` describes each device and `handlers` names evdev, in the
input core's format (general knowledge, unchecked).

Events reach a device two ways, both as frames at a virtual time. The schedule
(`Kernel::input_at`, and `Kernel::input_after_open` for a time after the device's first open, which
keeps a script independent of how long the machine takes to boot) is held by the kernel, a deadline
of the run as a timer is, and kept by a checkpoint: it is among the run's inputs. The live feed
(`Kernel::input_now`) takes frames as a host hands them over, at the virtual time of the call; a
host that uses it keeps what it handed over and when with the run's other live inputs, as console
input is, so a replay hands over the same frames at the same times. An event's time on a reader's
clock is the event's monotonic time; on the wall clock it is moved by the wall clock's offset at the
read, where Linux takes it at the event (they differ only if the wall clock is set in between). A
checkpoint keeps each device, its readers with what they have not read, and the schedule. Not
modelled: `uinput` and `uhid`, `fasync` (`SIGIO`), a device going away, the `power` directories and
`inhibited`, and a parent device (a bus).

### Loop devices

Loop devices are loop(4)'s ([`block.rs`](../../crates/linux-personality/src/block.rs)). Eight exist
at boot (Linux's default `CONFIG_BLK_DEV_LOOP_MIN_COUNT`), with `/dev/loop-control` (10:237) and
their nodes (`/dev/loop<n>`, 7:n) in the built-in `/dev`; `LOOP_CTL_ADD`, `LOOP_CTL_REMOVE`
(`EBUSY` bound or open) and `LOOP_CTL_GET_FREE` (the first unbound, else a new one) change them,
and opening a node of a number not there (made by `mknod`, anywhere) makes it, as Linux does
without `max_loop`. A device made or removed sends its uevent ([`/sys` and
uevents](#devices-in-sys-and-their-uevents)); its node is a device manager's to make, as there is
no devtmpfs. `LOOP_SET_FD` and `LOOP_CONFIGURE` bind a device to a regular file
(`EINVAL` for anything else, a block device included; `EBUSY` bound); it is read-only
(`LO_FLAGS_READ_ONLY`, `EPERM` to write, `BLKROGET` 1) when the file or the device was opened
without write access, or `LOOP_CONFIGURE` asks. Its size is the file's from `lo_offset`, at most
`lo_sizelimit`, in whole 512-byte sectors, taken at each use (`LOOP_SET_CAPACITY` has nothing to
do); `read`, `write` (`ENOSPC` at the end) and `lseek` go to those bytes. `LOOP_SET_STATUS64` sets
the window, the names and `LO_FLAGS_AUTOCLEAR`/`LO_FLAGS_PARTSCAN`; `LOOP_GET_STATUS64` gives them
back with the file's device, inode and the device's number. `LOOP_SET_BLOCK_SIZE` takes a power of
two from 512 to 4096 (`BLKSSZGET`, `BLKPBSZGET`, `BLKIOMIN` say it), `LOOP_SET_DIRECT_IO` 0 or 1
(kept, not acted on); `LOOP_CHANGE_FD` swaps a read-only device's file for one of the same size. A
bound device holds its file's description; one marked autoclear (by its flag, or by `LOOP_CLR_FD`,
which Linux also defers to the last close) lets it go at the last close of the device, a file system
mounted from it counting as open. The block layer's `BLKGETSIZE64`, `BLKGETSIZE`, `BLKBSZGET` (the
largest power of two to 4096 that divides the size), `BLKIOOPT`, `BLKALIGNOFF`, `BLKDISCARDZEROES`
(0), `BLKROSET` (a read-only policy, `CAP_SYS_ADMIN`), `BLKFLSBUF` (`CAP_SYS_ADMIN`, nothing to
flush), `BLKRAGET` and `BLKFRAGET` (128 KiB in sectors at first), `BLKRASET` and `BLKFRASET`
(`CAP_SYS_ADMIN`; kept, not acted on) and `BLKRRPART` (`EINVAL`: no partitions) are answered. Not
modelled: partitions, direct I/O, encryption (the old `LOOP_SET_STATUS` and `LOOP_GET_STATUS` are
`ENOTTY`), `O_EXCL` opens, and a checkpoint while a device is bound, open, added or removed
(refused). The numbers, layouts and error numbers are from general knowledge of Linux 6.12, not
checked.

A FIFO (`mknod`, `mkfifo`, or one of the image) is a pipe between the opens of its name
(fifo(7)): an open for reading waits for a writer and one for writing for a reader, `O_RDWR`
holds both ends and never waits, `O_NONBLOCK` makes a reader not wait and a writer with no
reader `ENXIO`. As in Linux an opener counts as its end from the moment it asks, so a reader
that opens while a writer's open waits reads no end of file, and an open returns once its
partner came, even if that one went again. A wait cut short by a signal no longer counts
(`EINTR`, or with `SA_RESTART` the open runs again). The description is the FIFO's (`fstat`,
`/proc/<pid>/fd`, its SELinux label) and keeps its mount busy, never for writing. The pipe goes
with its last end: bytes left in it are gone.

**Checked against Linux.** One program makes the calls of this section and of the next one on
generated directories, and prints each answer; it was run on Linux 6.12 (arm64, as root in a
mount namespace of its own) and here, from the same image, and the answers compared line by
line. They agree on: the errors of `mount` and `umount2` and their order; the flags, the
access time modes and what a remount keeps; `/proc/self/mounts` and `mountinfo` (normalized for
mount numbers and devices); read-only mounts, bind remounts read-only and the errors of each
change on them; busy mountpoints and mounts; `noexec`, `nodev`, `nosuid` and `nosymfollow`
(proc's links among them); tmpfs's `size` and `nr_inodes`, `0` for no bound, and a write past
the size; `statfs`'s types and flags; the bound on mounts; making and removing names in proc
and in a writable sysfs; a mount detached from inside it. They differ, and stay so:

- a tmpfs on a directory of a process (`/proc/self/task`): Linux takes it; here it is `EINVAL`
  (below);
- bind and move mounts, propagation and `unshare(CLONE_NEWNS)`, when that program was run (a
  probe of their own compares them now, [mount-namespaces.md](mount-namespaces.md#sources));
- `mprotect` adding `PROT_EXEC` on a `noexec` mount (above);
- what follows from the machine and its setup, not from the calls: memory and so a tmpfs's
  default size, the flags of the `/proc` and `/sys` mounted at boot (`/sys` read-only here),
  mounts Linux counts that a process in a `chroot` does not see, and `/sys/fs/cgroup`, where
  Linux had cgroup2 mounted in another namespace (`EBUSY`, `ENOENT` inside).

What a man page says was read for mount(2), umount2(2), proc(5), tmpfs(5), statfs(2), access(2),
rename(2), write(2), execve(2), mmap(2) and inotify(7). What neither the program nor a man page
covers is from general knowledge of Linux, not checked: the order of errors past those above,
and what the `selinux` feature does at a `nosuid` mount ([selinux.md](selinux.md#exec)).

The tree always has `/dev` (`null`, `zero`, `full`, `random`, `urandom`, `tty`, `console`,
`ptmx`, `kmsg`, `pts/`, `shm/`, and `stdin`/`stdout`/`stderr`/`fd` links into `/proc/self`) and
`/tmp`. `/dev/hidraw<n>` and `/dev/fb<n>` appear when the embedder attaches input devices or
framebuffers ([`devices.rs`](../../crates/linux-personality/src/devices.rs)), and `/dev/dri/` and
`/dev/dma_heap/` when it attaches the DRM display.

`/dev/kmsg` is the kernel's log as Linux keeps it ([`kmsg.rs`](../../crates/linux-personality/src/kmsg.rs);
Documentation/ABI/testing/dev-kmsg): a write is one record (its `<N>` prefix the level and
facility, `LOG_USER` and `KERN_WARNING` without one; at most 1024 bytes); each open reads the
records from the oldest, one a read, as `prio,seq,usec,-;text`, in a ring of 128 KiB of text
(`CONFIG_LOG_BUF_SHIFT=17`) and 4096 records, with `EPIPE` once for a reader whose records were overwritten,
`lseek` and `poll` as Linux has them. Writes are not rate limited (as with `printk.devkmsg=on`).
The console shows the records below its log level on the node's standard error as
`[seconds.micros] text`; the level is 0 (nothing shown) unless the embedder sets it
(`Kernel::set_console_loglevel`, Linux's `loglevel=`). Programs write it; the kernel does only with the `selinux`
feature, whose denials it records there ([selinux.md](selinux.md#the-log)). A checkpoint keeps it.

`/proc/kmsg` and `syslog(2)` read the same log from one position the kernel keeps, shared by
every reader (proc(5), syslog(2); each seen on Linux 6.18): what one reader is given no other is,
and a new open goes on from there. A read gives whole records while they fit, each line of a
record as `<prio>[seconds.micros] line`; when not even the first fits, as much of it as does,
the next read the rest. `/proc/kmsg` waits or says `EAGAIN` while nothing is unread, is readable
to `poll` (and `epoll`) while something is, and takes no writes (`EIO`). It is root's (mode 0400,
`EACCES` for others) and its open needs `CAP_SYSLOG` (`EPERM`, with `CAP_SYS_ADMIN` or not), as
does every action of `syslog(2)` but reading the whole log and its size; while
`kernel.dmesg_restrict` is 1 those two need it too, and so does an open of `/dev/kmsg` to read (to
write only, it does not). The permission is asked before the arguments are looked at (an unknown
action is `EPERM` to a caller without it), and at an open only: a descriptor keeps what its open
was allowed (seen). An `O_PATH` open asks neither: `/proc/kmsg` and the settings that
are root's alone are opened so by anyone, as open(2) has it and Linux 6.18 was seen to, and a
program handed the log as a descriptor checks it against its path so. With the `selinux` feature
an open of `/proc/kmsg` and its reads are checked as `system:syslog_mod` of the kernel, an open of
`/dev/kmsg` to read as `system:syslog_read` ([selinux.md](selinux.md#the-kernels-log)). A
checkpoint keeps the position; the console's level, which `syslog(2)` can change, is the
embedder's and is not kept.

The guest's first process runs as root with every capability. Calls that need a privilege ask for a
capability as Linux does ([capabilities.md](capabilities.md)), and set-user-ID programs and file
capabilities change ids and capabilities at `execve`. Permission bits and owners are recorded and
reported (`stat`, `getuid`, `/proc/<pid>/status`), a new file owned by its maker's file system
ids (its directory's group in a set-group-ID directory, open(2) and mkdir(2)); `access(2)`
decides by them, by POSIX ACLs (kept as their extended attributes) and by the capabilities that
override them as Linux does, but most other calls do not ([Permissions](#permissions)): a process
without `CAP_DAC_OVERRIDE` opens, reads and writes what any other does.
File locks (POSIX, open-file-description and `flock`), inotify (synthesised from VFS events, exact
and delivered before the writing syscall returns), extended attributes in the `user.`, `trusted.`
and `security.` namespaces, and `MAP_SHARED` file mappings with a page cache shared with
`read`/`write` are implemented. Locks are taken on a file's inode; a descriptor without a file of its
own (eventfd, timerfd, epoll, signalfd, pidfd, userfaultfd, inotify, a sync file, a bpf(2) object)
takes them on the one anonymous inode they all share, as Linux's `anon_inode_getfd` gives them
one, so a lock through one meets a lock through another on the same range. Pipes and sockets,
which have inodes of their own on Linux, take none (`EBADF`; `flock` does nothing).

### Permissions

Discretionary access, the permission bits, owners, access lists and the capabilities that override
them, is decided in one place (`dac.rs`, by path_resolution(7), capabilities(7) and acl(5)), and
so far only `access(2)` asks it. The other calls Linux checks by the same rules check less, or
nothing, here. A program that probes with `access` and then opens the file is told no and then
let in. What each call checks:

| Call | Linux checks | Here |
|---|---|---|
| `access`, `faccessat`, `faccessat2` | the bits, the access list, search on the path, the capabilities, the security module | all of it, as a reference arm64 machine (Linux 6.12) answers; `/proc` and `/sys` files by `EROFS` alone |
| `open`, `openat`, `openat2`, `creat` | read or write by the bits and the list; search on the path; write and search on the directory to create; `O_NOATIME` and `O_TRUNC` by owner | nothing, but `EROFS` and the settings of `/proc` that are root's or their owner's ([`/proc` and `/sys`](#proc-and-sys)) |
| `execve` | execute by the bits and the list (root: an execute bit anywhere); search on the path | an execute bit anywhere, for anyone; `noexec`; the security module's checks ([selinux.md](selinux.md)) |
| `mkdir`, `mknod`, `link`, `symlink`, `unlink`, `rmdir`, `rename` | write and search on the directory; the sticky bit (only the file's or the directory's owner, or `CAP_FOWNER`, removes or renames) | `EROFS`; device nodes need `CAP_MKNOD` |
| `chmod`, `chown`, `utimensat`, `setxattr` of `user.` | the owner or `CAP_FOWNER`; `chown` to another owner `CAP_CHOWN`, to a group the caller is not in too | anyone; `trusted.` names need `CAP_SYS_ADMIN`, `security.capability` `CAP_SETFCAP` |
| `getdents64`, `stat` | read on the directory; search on the path | nothing |
| `kill`, `tgkill`, `rt_sigqueueinfo` | the sender's real or effective id is the target's real or saved id, or `CAP_KILL` | anyone signals anyone |

Report-only checks (`refusals.rs`, `Kernel::report_refusals`, the node's `--report-refusals`)
ask what the rest would be refused without refusing it: search on each directory of a path walked,
`open` by its access (a file the call made is not checked by its bits), write and search on the
directory of a name made, removed or renamed, the sticky bit over a name removed or replaced, and
execute of the program, a script's interpreter and the dynamic linker `execve` opens. With the
`selinux` feature and a policy loaded the policy is asked the file classes' permissions of the same:
`dir:search` on each directory walked, `open` with `read`, `write` or `append`, `add_name` and
`remove_name` on the directory, `create` of what was made, `unlink`, `rmdir` and `rename` of an
entry removed, replaced or moved, and `execute`, `open` and `read` of the files `execve` opens. Each
refusal is a line (the first time its kind, call, reason, user, program and object are met) and a
count (`Kernel::refusal_report`), split by a user id the embedder may give. The policy is asked
without its cache, so a permissive refusal asked does not quiet the check that follows, and nothing
reaches the kernel's log: what a program sees is what it sees without reporting. The ownership
checks of `chmod` and `chown`, `kill`'s and a generated file system's bits are not reported yet.

The search permission `access` checks covers the directories of the VFS; a generated file
system's directories are not checked, and nor are its files' bits. A capability that overrides the
bits is asked of the thread's sets alone, never of the security module's `capability` class. An
access list is evaluated where `access` asks; the default list of a directory is kept and not given
to the files made in it.

## The display (`drm`)

With the `drm` feature an embedder may attach one DRM/KMS display of a fixed mode
(`Kernel::attach_drm`): `/dev/dri/card0` (226:0), `/dev/dri/renderD128` (226:128) and the
DMA-BUF heap `/dev/dma_heap/system` (242:0, a fixed stand-in for the number Linux gives at boot),
each `0600`. The device is [`wasmshim-linux-drm`](../../crates/linux-drm/src/lib.rs), a state
machine with no I/O: Linux's DRM core with one virtual output as the `vkms` driver offers it (a
CRTC, an encoder, a connector `Virtual-1`, a primary plane of four 32-bit formats), atomic
commits with out-fences, in-fences and flip events, the legacy `SETCRTC`, `PAGE_FLIP` and
`DIRTYFB`, dumb buffers, framebuffers, PRIME, the master, and `WAIT_VBLANK`; the personality
([`drm.rs`](../../crates/linux-personality/src/drm.rs)) gives it memory, descriptors, blocking and
the clock. Vblank `k` falls at the attach time plus `ceil(k * 1e9 / Hz)` ns of the machine's
clock, and nothing ticks: the kernel takes a deadline only while a commit or an event waits.

A buffer is a memory object: a dumb buffer, a heap allocation and every dma-buf descriptor and
mapping of one share its bytes, and its mappings do not grow (`mremap` past its size is
`EFAULT`, as Linux's `VM_DONTEXPAND`). A dma-buf descriptor maps, `lseek`s to its end and takes
`DMA_BUF_IOCTL_SYNC` and `DMA_BUF_SET_NAME`; a sync file (an out-fence) is readable from its
vblank and answers `SYNC_IOC_FILE_INFO` and `SYNC_IOC_MERGE`. `SET_MASTER` and `DROP_MASTER` of
a file that never held the master ask `CAP_SYS_ADMIN`. A blocking commit waits for its vblank
uninterruptibly and returns 0 there, never run again; `WAIT_VBLANK` ends `EINTR` at a signal,
whatever `SA_RESTART` says, and gives up after 3 s (`EBUSY`). What is shown leaves as the frames
the embedder takes (`Kernel::take_frames`), the rows that changed at each vblank, as a
framebuffer's do; displays are numbered in the order they were attached, framebuffers and this
one alike. A checkpoint keeps the display ([checkpoints.md](checkpoints.md)).

**Where it is not Linux's.**

- What a program writes into the buffer shown appears at the next commit or `DIRTYFB`, not at
  every vblank (vkms reads the buffer each frame). A small libdrm program that draws into its one
  buffer after `SETCRTC` and never flips or calls `DIRTYFB` shows what the buffer held at the
  commit; modetest calls `DIRTYFB` after drawing, and programs that flip show each frame.
- `DIRTYFB` answers 0 and has the shown framebuffer taken again; vkms has no dirty hook, so Linux
  answers `ENOSYS` there.
- The plane covers the display exactly, unscaled (vkms can position it); one mode, the attached
  one; no cursor or overlay planes, gamma, colour matrix, writeback, modifiers or syncobj.
- The render node takes the dumb-buffer requests too, which the programs run here use there (the
  kernel's DRM uapi documentation names only PRIME among a render node's buffer requests).
- Bounds of its own where Linux has only memory: handles, framebuffers and blobs a file holds,
  the property assignments of one commit, a heap allocation of at most 4 GiB (`ENOMEM`).

Its numbers and layouts are from drm(7), drm-kms(7), drm-memory(7), libdrm's headers (MIT) and what
the programs run on it asked of it. The order of its errors and the cases its crate lists as "from
knowledge of Linux, unchecked against it" were not compared with a kernel.

## Memory

The machine has `Config::memory` bytes (the node's `--memory`, 3 GiB by default), and the guest is
told what holds them, counted by `wasmshim-cpu` for the host process, which runs one machine (two
machines in one process count each other's pages; [`meminfo.rs`](../../crates/linux-personality/src/meminfo.rs)):
the pages its address spaces hold with bytes of their own, each once however many share it (a
fork's copy-on-write pages, a file's clean pages that several private mappings read); the pages
of memory objects (page caches of files mapped shared, shared memory, memfds, SysV segments,
ashmem); the page tables; and the bytes of written files. The rest is free. `/proc/meminfo` gives
`MemTotal`, `MemFree` and `MemAvailable` (the same: nothing is reclaimed or swapped),
`AnonPages`, `Cached` and `Shmem` (memory objects and written files), `PageTables`, no swap;
`sysinfo` the same total, free and shared bytes; `/proc/zoneinfo` one zone, `Normal` of node 0,
with Linux's default watermarks for its size (`min_free_kbytes` the square root of 16 times the
KiB, from 128 KiB to 256 MiB; `low` and `high` a step of a quarter of `min` or 0.1% of the zone
above it). Nothing refuses an allocation past the total; the guest's own memory management
acts on what it reads.

With nothing to reclaim, the guest never stalls by itself; `/proc/pressure/memory` states what
a machine of this size would as its free memory nears the watermarks: some task stalls a share
of the time that grows from nothing at a tenth of the machine free (or `high`, if more) to all of
it at `min`, and every task from a twentieth (or `low`) down. The rate is measured again every 64
syscalls, its averages and totals are exact over those stretches (averages are means over the
last 10, 60 and 300 s, where Linux keeps decaying averages), and a rise wakes the guest's
waiters. The model and the watermarks are from general knowledge, not checked.

## Processes and threads

Every thread is a substrate task; a `Process` has its address space, descriptor table, signal
handlers, credentials, timers and children ([`task.rs`](../../crates/linux-personality/src/task.rs)).
`clone` supports threads, `fork` (copy-on-write) and `vfork`, and `CLONE_NEWNS`
([mount-namespaces.md](mount-namespaces.md)); other namespace flags and `CLONE_PIDFD` are
`EINVAL`. Pids are never reused within one kernel. `execve` loads ELF64
AArch64 images through [`wasmshim-linux-elf`](../../crates/linux-elf/src/lib.rs), follows `#!` up to
four levels, and resolves `/proc/self/exe`. Memory placement is deterministic and top-down
([`mm.rs`](../../crates/linux-personality/src/mm.rs)); there is no address randomisation.
The page at `0xd000_0000`, shown as `[vdso]`, holds only the `rt_sigreturn` trampoline: there
is no vDSO image (`AT_SYSINFO_EHDR` is not passed), so time calls are real syscalls.

## Signals

[`signal.rs`](../../crates/linux-personality/src/signal.rs): standard signals are pending at most
once, real-time signals queue. A handled signal interrupts a blocked syscall (`EINTR`, or a
restart with `SA_RESTART`). Delivery happens before a thread runs guest code, on the arm64
`rt_sigframe` layout with an `fpsimd_context` record. Faults become `SIGSEGV`, `SIGBUS`,
`SIGILL` or `SIGTRAP`. There is no job control: `SIGSTOP`, `SIGTSTP`, `SIGTTIN` and `SIGTTOU`
are ignored by default.

## Tagged addresses

As arm64 Linux has it (`Documentation/arch/arm64/tagged-address-abi.rst`), user code may put
a tag in the top byte of a pointer and the CPU ignores it ([cpu.md](cpu.md#tagged-addresses)),
while the kernel takes such a pointer only where the ABI says so:

- Calls that manage the address space and access nothing (`munmap`, `mprotect`, `madvise`,
  `mincore`'s address, `msync`, `mremap`'s old address, `shmdt`) drop the tag always
  (`untagged_addr`, which leaves an address with bit 55 set as it is). Calls that make a mapping never do: `mmap` with
  `MAP_FIXED` at a tagged address is `ENOMEM` and a tagged hint is ignored, `brk` at a tagged
  break leaves the break where it was, `mremap`'s tagged new address is `EINVAL`.
- A pointer the kernel reads or writes (a buffer, a structure, a futex word) may carry a tag
  only in a thread that turned the ABI on with `prctl(PR_SET_TAGGED_ADDR_CTRL,
  PR_TAGGED_ADDR_ENABLE)`; elsewhere it lies outside the address space and the call fails with
  `EFAULT`. The setting is per thread, kept by `clone` and `fork`, cleared by `execve`, and
  saved by a checkpoint. While such a thread's call runs (and its signals are delivered, and
  its exit clears its child tid), the address space ignores the top byte as the CPU does, so
  every access on its behalf takes the tag the same way. A private futex is keyed by the
  address as given, tag included, as Linux keys it.
- A fault's `si_addr` loses its tag unless the handler was installed with `SA_EXPOSE_TAGBITS`
  (a breakpoint's `SIGTRAP` keeps it); the frame's `fault_address` never has one. A signal
  handler's address and a `sigreturn`'s PC may carry a tag; the thread runs at the address
  without it, as the exception return does.

There is no MTE: the control's other bits (the check-fault modes, the tag mask) are `EINVAL`,
as on a kernel built without it, and `AT_HWCAP2` does not advertise it.

## Terminals

[`objects/tty.rs`](../../crates/linux-personality/src/objects/tty.rs) implements the `n_tty` line
discipline, pseudo-terminals (`/dev/ptmx`, `/dev/pts/N`) and the console, a terminal whose
master is the embedder (`attach_console`, `console_input`, `console_eof`). Sessions, controlling
terminals, the foreground group, `^C`/`^\` and `SIGWINCH` work; background groups are never
stopped, so `^Z` does nothing. Without a console, stdio is the host's streams and terminal
ioctls on it are `ENOTTY`.

The console's output goes to `Host::stdout` after each system call: by default every write is
taken whole, at the instant it is made, so the console is infinitely fast, which no real
terminal is (a guest that writes megabytes in one call moves them in no time). An embedder can
bound it instead (`set_console_output_capacity`): output then waits in a queue of that many
bytes, which the embedder drains when it likes (`drain_console`, `console_output_pending`), as
a pty's master reads its output. A writer blocks while the queue is full (`EAGAIN` when
non-blocking, a short count when part fits) and a signal ends the wait; `poll` reports the
console writable only while there is room; `tcdrain` (`TCSBRK`) waits for the queue to empty;
stdout and stderr, both the console, share the queue in order. The personality has no notion of
the line's speed: draining is the embedder's, on its clock (the node's `--console-rate`,
[node.md](node.md)). An attached console already keeps a machine from being checkpointed
([checkpoints.md](checkpoints.md)), so a queue's bytes are never lost to one.

## Sockets

- **Local:** `AF_UNIX` (stream, datagram, seqpacket, path and abstract names, `SCM_RIGHTS`) and
  `AF_INET`/`AF_INET6` to "this host" (127.0.0.0/8, `::1`, the unspecified addresses) live
  entirely in the kernel, with deterministic ephemeral ports from 49152. What a socket bound to
  the unspecified address sends there is heard from the source Linux's `local` routes prefer
  (Linux 6.18 seen, [`tests/sources.rs`](../../crates/linux-personality/tests/sources.rs)), which
  `connect` gives the socket as its name.
- **Credentials:** an `AF_UNIX` socket that asks (`SO_PASSCRED`) receives each message with its
  sender's credentials (`SCM_CREDENTIALS`): its process and its real user and group, or what the
  sender claimed. Linux 6.18 is the judge of each rule here. What a message carries is decided
  when it is sent: the sender's own if either end asked then, a claim if one was made, else none,
  which a receiver that asks later reads as process 0 and the overflow ids 65534. A sender may
  claim its own process, or any that exists with `CAP_SYS_ADMIN`; one of its real, effective and
  saved user ids, or any with `CAP_SETUID`; the same for groups with `CAP_SETGID`; anything else
  is `EPERM`, a process that does not exist `ESRCH`, an id of -1 `EINVAL`. The credentials come
  first in the control buffer, before descriptions, and are told to a peek too. While a stream's
  receiver asks, a read stops where the credentials change; while it does not, bytes run
  together. A socket that asks and has no name gets an abstract one, a NUL and five hex digits,
  when it connects or sends a datagram, as a `bind` of the family alone gives any socket; Linux
  picks the digits at random, here the first free ones are taken. An accepted socket asks as its
  listener did when the client connected. A sender that nobody asked pays one test of two flags.
  `SO_PASSCRED` on an IP socket is `EOPNOTSUPP`. A stream's end of file is told credentials of
  zeros. `SO_PEERCRED` gives the peer's process and effective user and group as of the pair's
  making or the connection: each end of a pair the maker's, a server's end the client's, a client
  its listener's as of `listen` (and a listener those); a socket never connected so, datagram
  sockets among them, gets process 0 and ids -1. What was kept stays when the peer changes its
  ids or exits.
- **Network:** everything else goes to a [`Network`](../../crates/linux-personality/src/net.rs)
  provider the embedder attaches (`Kernel::set_network`); without one it is `ENETUNREACH`. The
  kernel owns each socket's buffers in a shared `NetSocket` and never blocks on the provider:
  syscalls change that state and `kick` the provider, and the provider moves bytes outside
  syscalls and reports changed sockets through `take_changed`. TCP, UDP and unprivileged ICMP
  echo sockets are supported. `Config::host_loopback` sends loopback traffic that finds no
  local listener to the provider.
- **Served addresses:** a provider may stand in for a service at an address of this host
  (`Network::serves(addr, proto)`): a datagram to such a port that no guest socket is bound
  to goes to the provider, and a `connect` there too, as if to another host; a guest socket
  bound there takes precedence, as a daemon would. Unclaimed ports behave as Linux's: a
  datagram there is lost, a TCP `connect` is `ECONNREFUSED`, and a UDP one succeeds, the socket's
  next call after a datagram telling `ECONNREFUSED` once. The node's DNS stub (`--dns-stub`,
  [node.md](node.md#the-dns-stub)) is one; the personality knows nothing of what is served.
- **Netlink:** `NETLINK_ROUTE` answers from and changes the machine's network state
  ([`netstate.rs`](../../crates/linux-personality/src/netstate.rs)), as `getifaddrs`, `ip link`,
  `ip addr`, `ip rule`, `ip route` and `route` use it. Links (`RTM_GETLINK`, `RTM_NEWLINK`,
  `RTM_DELLINK`): `lo`, the interfaces of `Config::interfaces` (the node's `--iface`, or its
  socket provider's, `SocketExt::interfaces`) and dummy links a program makes; each listed, got
  by index or name, brought down and up, renamed, given an MTU, an address or a queue length, a
  dummy link deleted (indexes are not reused; `lo` and the configured interfaces are not
  deleted, `EOPNOTSUPP`). Addresses (`RTM_GETADDR` dumps) are the configuration's and do not
  change. Policy rules (`RTM_GETRULE`, `RTM_NEWRULE`, `RTM_DELRULE`), Linux's three IPv4 and two
  IPv6 rules at the start, and routing tables (`RTM_GETROUTE`, `RTM_NEWROUTE`, `RTM_DELROUTE`):
  the routes Linux makes for the addresses (`local` and `main`) and those a program adds, each
  table bounded, with Linux's error at the bound. **Rules and routes are state only:** they are
  stored, dumped and announced, and `RTM_GETROUTE` of a destination looks one up through the
  rules into the tables as Linux would, but nothing else consults them; the socket provider
  routes every connection whatever they say, and a link brought down still carries its
  traffic. Every change needs `CAP_NET_ADMIN` (`EPERM`), and is announced to the sockets that
  joined its group (`NETLINK_ADD_MEMBERSHIP`, `nl_groups` at `bind`; groups 30 and 31 need
  `CAP_NET_ADMIN`), a link's made, renamed or deleted also by its uevent. A change is
  acknowledged with the request's header alone (`NLM_F_CAPPED`), a refusal echoes the whole
  request. The interface ioctls (netdevice(7), on a socket of any family) read the same links,
  and `SIOCSIFFLAGS`, `SIOCSIFMTU`, `SIOCSIFNAME`, `SIOCSIFHWADDR` and `SIOCSIFTXQLEN` change one
  as the `RTM_NEWLINK` that says the same would, announced alike; those that set an address, a
  route, a metric or a map are `EPERM`. The requests, answers, notifications and uevents were compared with Linux 6.12's, all
  of them in a test that plays a probe's recorded exchange again
  ([`tests/rtnetlink.rs`](../../crates/linux-personality/tests/rtnetlink.rs)). Not made: the
  IPv6 link-local address a link gets when it comes up and its routes, the per-family link
  messages, address, neighbour and `netconf` notifications, link watch's later messages,
  multipath routes and nexthop objects, the rule action `goto` and the attributes `l3mdev`,
  `tun_id`, `flow`, `suppress_ifgroup` and `dscp` (`EOPNOTSUPP`), `NLM_F_ECHO`,
  `NETLINK_EXT_ACK`'s messages and `NETLINK_CAP_ACK` (taken, and nothing changes); a
  notification's sender address names no group (Linux names the group it came by).
  `NETLINK_KOBJECT_UEVENT` sockets bound to their one group hear the uevents ([`/sys` and
  uevents](#devices-in-sys-and-their-uevents)). What is written to one is dropped.
  `NETLINK_XFRM` sockets see a database of security associations and policies that is empty
  and stays so: `XFRM_MSG_FLUSHSA` and `XFRM_MSG_FLUSHPOLICY` are taken, dumps of either hold
  nothing whatever their body, a get of one by its key is `ESRCH`, `XFRM_MSG_GETSADINFO` and
  `XFRM_MSG_GETSPDINFO` answer counts of zero with the hash settings Linux 6.12 has at boot; a
  message that would add or change an association or a policy, or ask for a key, is
  `EOPNOTSUPP` (this kernel has no IPsec transform, and keeping one would say traffic is
  protected; Linux checks such a message's length first, `EINVAL` for a short one), and a type
  outside the family's, or a body shorter than its structure, is `EINVAL`. Every message needs
  `CAP_NET_ADMIN` (`EPERM`). A message is acknowledged only when it asks (`NLM_F_ACK`) or fails.
  The flushes, the dumps, the counts, the acknowledgements and `EPERM` were compared with Linux
  6.12; `ESRCH` and the structures' sizes are from general knowledge, not checked.
  With the `netfilter` feature, `NETLINK_NETFILTER` sockets configure nfnetlink_log
  ([`nflog.rs`](../../crates/linux-personality/src/nflog.rs); without it the protocol is
  `EPROTONOSUPPORT`, as is `NETLINK_NFLOG` always). `NFULNL_MSG_CONFIG` binds a log group to the
  socket, which holds it until `NFULNL_CFG_CMD_UNBIND` or its close, and keeps the copy mode and
  range, buffer size, timeout, queue threshold and flags given with the bind or after it. As
  Linux 6.12 answered: binding a group the socket holds is `EBUSY`; any command or setting on a
  group another socket holds is `EPERM`; on a group nobody holds, `ENODEV`; the protocol
  family's `PF_BIND` and `PF_UNBIND` are taken and do nothing, however often; an unknown command
  is `ENOTSUPP` (524); a message with no attribute is taken; another ULOG message, another
  subsystem and an unknown one are `EINVAL`. Every message needs `CAP_NET_ADMIN` (`EPERM`) and is
  acknowledged only when it asks or fails. A copy mode past `NFULNL_COPY_PACKET`, and an
  attribute shorter than its value, are `EINVAL` (general knowledge). No packet is ever logged
  to a group: none is built here, and no rule is applied. Connection tracking, queues and the
  other subsystems are not there; their multicast groups can be joined, and nothing arrives.
  Every netlink socket's answers stop at its receive buffer, by one rule: an answer (an
  acknowledgement, an error, a dump with its end, a uevent) is queued while what is queued is
  charged no more than `SO_RCVBUF`, each datagram its bytes and 2 KiB; past it the answer is
  dropped and the next receive, once the queue is read, is `ENOBUFS`, said once (netlink(7)).

A PF_KEY socket (`AF_KEY`, RFC 2367's key management for IPsec) is made as Linux makes one: for a
caller with `CAP_NET_ADMIN` (`EPERM` else), of type `SOCK_RAW` (`ESOCKTNOSUPPORT` else) and
protocol `PF_KEY_V2` (`EPROTONOSUPPORT` else). Nothing here keeps a security association or a
policy, so it is a socket that opens and closes and does nothing else: no message arrives on it,
and every other call on it, a read, a write and `getsockopt` among them, is `EOPNOTSUPP`, which
Linux does not answer. A program that opens one and closes it at once, as one does to wait for
the kernel's RCU grace period after it changes a BPF map, needs no more: a change is seen at
once here.

`SOCK_RAW` of `AF_INET` and `AF_INET6` is `EPERM`; other families are `EAFNOSUPPORT`.

## `/proc` and `/sys`

[`procfs.rs`](../../crates/linux-personality/src/procfs.rs) generates files from live state when
they are opened, and again at each read from a description's start: `cpuinfo`, `meminfo`, `stat`, `uptime`, `version`, `loadavg`, `filesystems`,
`cmdline` and `bootconfig` (the configuration's `cmdline` and `bootconfig`, as a boot loader gives
them; empty unless set), `mounts`, `cgroups` ([cgroup.md](cgroup.md#in-the-personality)),
`pressure/{cpu,io,memory}` (below), `config.gz` (below), `sys/fs/mount-max`, `sys/kernel/*`, `sys/vm/*`, and per process
`cgroup`, `cmdline`, `comm`, `environ`, `auxv`, `maps`, `smaps`, `smaps_rollup`, `mounts`,
`mountinfo`, `stat`, `statm`,
`status`, `limits`, `oom_score_adj`, `exe`, `cwd`, `root`, `fd/`, `task/`; and `net/dev`,
`net/route`, `net/if_inet6` from the links and routes netlink reports (`ifconfig`, `route`; the counters
are zero, and `/proc/net` is a directory, where Linux has a link to `self/net`). A process's
`cmdline` is read from its memory, where `execve` put the arguments, as Linux reads it: the
whole area while its last byte is a NUL, and once a program has written over that NUL (a program
that rewrites its argument area with a longer name), the string from the area's start to the
first NUL, into the environment if it runs on. Its `stat` says `S` for a thread blocked and `R` otherwise, and counts all of its CPU time as
`utime`. Its memory is read as Linux 6.12 gives it (`procmem.rs`): `status` from `VmPeak` to
`HugetlbPages`, `statm`'s seven figures, `smaps` (each mapping's `maps` line and its sizes,
`THPeligible` and `VmFlags`) and `smaps_rollup`. A page is resident when it holds bytes (written,
or filled from its file), and every page of a shared mapping is (gk: Linux counts the pages a
process touched). In `smaps`, a page two address spaces hold (after a `fork`, or a file's page
mapped twice) is shared and each gets half of it as `Pss`. Anonymous and shared memory pages
are dirty, a file's clean (gk: a written one is dirty on Linux); every resident page is
`Referenced`. A description
keeps its key, `self` and `thread-self` resolved at its open, and a read from its start (offset
0, by `read` after a seek or by `pread`) makes the file again by the same generator, as Linux's
handlers make their text at each read from the start: a setting written through another
description, a mount table changed, a process's `stat` or `meminfo` read again show the state as
it is then. A read past the start goes on in what the last read from the start made. The file is
made at the open as well, which finds whether it is one; a description opened and read once makes
it twice. A process that has gone (reaped) reads `ESRCH` from every file of its directory but
`mounts` and `mountinfo` (the table its last read made: Linux holds the namespace from the open
and shows it as it is), `auxv` (its bytes) and `environ` (nothing), as Linux 6.12 was seen to.
A process that exited and was not waited for (a zombie) keeps its directory and its place in the
listing until it is: `stat` and `status` in state `Z` with its parent, session, ids, name, capability sets,
`no_new_privs`, seccomp mode and filter count, start time and exit signal, `comm`,
an empty `cmdline`, `environ`, `auxv`, `maps` and `fd`, and `task` holding itself; its links are
`ENOENT` ([known-issues.md](../known-issues.md) for what is left out). A thread's own id that is
not its process's first is not listed but resolves, as on Linux: `/proc/<tid>` is
`/proc/<pid>/task/<tid>`, its `task` the process's (a crash reporter reads a crashing thread's
process by the thread's id). The fields named here were compared with what a reference arm64 machine (Linux 6.12) answered a
probe; the zombie's other lines and fields are not Linux's (its signal sets, `Mems_allowed` and
context switches are left out).
A process's directory, `task`, `task/<tid>` and its other directories of mode 0555 belong to its
effective user and group; every other entry of it belongs to them while the process is dumpable
(`PR_GET_DUMPABLE`) and to root while it is not, as `stat` shows at once after a change (`ps`
reads a process's user there). A change of the effective or file system ids makes a process not
dumpable, a change of the real or saved ids alone does not, `PR_SET_DUMPABLE` sets it (0 or 1),
`fork` keeps it, and `execve` makes it dumpable when the program runs with its real ids and
gained no permitted capability, not dumpable otherwise (prctl(2); each measured on Linux 6.18). So
a service that a manager forks, gives its own ids and runs keeps its entries as its own. Their
modes are Linux's: `fd` 0500, `ns` 0511, `environ` and `auxv` 0400, `comm` and `oom_score_adj` 0644,
the other files 0444, links 0777 but a descriptor's, which has its file's access (0500 read, 0300
write, 0700 both, none for `O_PATH`). Owners and modes are reported only
([known-issues.md](../known-issues.md)).
A process's
`mounts` and `mountinfo` report a change of the mount table (a mount, an unmount, a remount) to
`poll` and `epoll` as Linux does (proc(5)): readable always, and `POLLPRI | POLLERR` once per
description after each change; a call that waits for it wakes. Of /proc's files only those two,
`kmsg` and the pressure files (below) are taken by `epoll` (the others are `EPERM`, as regular
files are). That a remount counts as a change
is from general knowledge, not checked. `sys/kernel/random/boot_id` is a version 4 UUID made from
the host's entropy at its first read and the same for the life of the machine (a checkpoint keeps
it); `sys/kernel/random/uuid` is a new one at each read, wherever it starts (as Linux 6.12 was seen
to). A machine that opens neither draws no
entropy for them, so its runs are those it had before they existed. Four settings are kept as
written and read back, each refused (`EINVAL`) outside its bounds, and a checkpoint keeps them: a
process's `oom_score_adj` (proc(5): -1000 to 1000; below the last value a writer holding
`CAP_SYS_RESOURCE` set only with it, `EACCES`; `fork` keeps both; opened to write by its owner as reported above, root's while the process
is not dumpable, or by a writer holding `CAP_DAC_OVERRIDE`, as a memory manager running as its
own user sets others'; `CAP_DAC_READ_SEARCH` and `CAP_FOWNER` do not, seen on Linux 6.12), `sys/vm/mmap_rnd_bits` (arm64's bounds with 4 KiB pages and 48-bit addresses, 18 to 33, the
least at boot; root's only), `sys/kernel/kptr_restrict` (0 to 2, a writer without `CAP_SYS_ADMIN`
`EPERM`) and `sys/kernel/dmesg_restrict` (0 or 1, 0 at boot, the same `EPERM`, seen on Linux 6.18).
The settings of `/proc/sys` are root's to open whatever the opener's capabilities (Linux 6.12 was
seen to refuse `CAP_DAC_OVERRIDE` both). A thread's `comm` (`/proc/<pid>/comm` for the first
thread, `task/<tid>/comm` for each) is written by its owner as `oom_score_adj` is, and only by a
thread of the same process (another process's, `EINVAL`): the first 15 bytes become its name, a
newline kept, an empty write empties it (proc(5); the rest seen on Linux 6.12).
The first three change nothing the machine does: no process is chosen when memory runs out,
mappings take no random offset and no kernel address is shown; `dmesg_restrict` decides who reads
the whole log, by `syslog(2)` and `/dev/kmsg` (above). The bounds of `mmap_rnd_bits`, the floor's start and `kptr_restrict`'s `EPERM` are
from general knowledge, not checked.
`pressure/cpu`, `pressure/io` and `pressure/memory` (pressure stall information,
Documentation/accounting/psi.rst): `cpu` and `io` read no stall, every average and total of
their `some` and `full` lines 0, as nothing here measures the time a task waits for a processor
or a device; `memory` reads the stall of [Memory](#memory). Anyone may
write a trigger to a description (mode 0666): of the first 32 bytes the last is dropped (Linux
puts its NUL there, so a writer ends its line with a newline or a NUL), and what is left is
`some` or `full`, a stall threshold and a window in microseconds, the window from 0.5 to 10 s,
a whole number of 2 s for a writer without `CAP_SYS_RESOURCE`, the threshold above 0 and at most
the window (`EINVAL` else); a second trigger on a description is `EBUSY`. A description without
one reports `POLLPRI | POLLERR` to `poll` and `epoll`, as Linux does. A trigger on `cpu` or `io`
never fires; one on `memory` reports `POLLPRI` once in each window (counted from boot) in which
the stall rate in force gives a window its threshold, and while it does an `epoll` waiting on it
wakes at the next window. A restored description reports its next event as a fresh trigger
would. Linux asks the opener's `CAP_SYS_RESOURCE`, here
the writer's; `irq` (with interrupt time accounting) and each cgroup's `*.pressure` are not here.
The formats and bounds are from general knowledge, not checked.
[`sysfs.rs`](../../crates/linux-personality/src/sysfs.rs) is a static skeleton: one CPU, one NUMA
node, transparent huge page settings; the devices are added to it from their table (below). With
the `selinux` feature, selinuxfs (a generated type of its own, mounted at `/sys/fs/selinux`) and
each process's `attr/` are SELinux's ([selinux.md](selinux.md)).

### Devices in `/sys` and their uevents

The machine's devices are one table ([`sysdev.rs`](../../crates/linux-personality/src/sysdev.rs)):
the memory devices (`null`, `zero`, `full`, `random`, `urandom`, `kmsg`), the terminals (`tty`,
`console`, `ptmx`), `loop-control` and the loop devices there are. The built-in `/dev` is made
from it at boot, names, numbers and modes, as devtmpfs makes its nodes. Each is a virtual device,
as Linux has them: `/sys/devices/virtual/<subsystem>/<name>` holds `dev` (`major:minor`),
`uevent` (`MAJOR`, `MINOR`, `DEVNAME`, then `DEVTYPE=disk` for a block device and `DEVMODE` where
the driver names a mode) and the link `subsystem`; `/sys/class/<subsystem>/<name>`,
`/sys/block/<name>` and `/sys/dev/{char,block}/<major>:<minor>` link to it. A walk follows these
links as it does symlinks. A loop device's `queue/scheduler` reads `[none] ` and takes `none`
alone (any other name `EINVAL`, as on a Linux without that scheduler); its `queue/nr_requests`
(128) is kept and read back, raised to 4 and refused above 128, and changes nothing: a loop device
here does its reads and writes as they are asked. A checkpoint keeps it. A bound loop device has
a `loop` directory, made when it is bound and gone when it is cleared, whose files say what it is
bound to: `backing_file` (the file's path as `/proc/<pid>/fd` named it to the process that bound
it), `offset` and `sizelimit` (bytes) and `autoclear`, `partscan` and `dio` (`0` or `1`; Linux's
`loop` attribute group, from general knowledge, not checked).

With the `drm` feature an attached display's devices are in the table, each with its `add` when
it is attached: `card0` and `renderD128` in class `drm`, `uevent` naming their nodes
`dri/card0` and `dri/renderD128` with `DEVTYPE=drm_minor`, and the system heap `system` in
class `dma_heap`, its node `dma_heap/system`. They are virtual devices here, where Linux has them
under their parent device (a platform or PCI device's `drm` directory); a device manager names a
node by `DEVNAME`, not by that path (the names and `DEVTYPE` from general knowledge, not checked).

A write of an action (`add`, `remove`, `change`, `move`, `online`, `offline`, `bind`, `unbind`,
then an optional UUID and `KEY=VALUE` arguments) to a device's `uevent` sends its message, as
Linux's synthetic uevents: `<action>@<devpath>`, `ACTION`, `DEVPATH`, `SUBSYSTEM`, `SYNTH_UUID`
(`0` without one), `SYNTH_ARG_<KEY>`, the `uevent` file's variables and `SEQNUM`, each ended by
a NUL. Another word is `EINVAL`, arguments that make a message of more than 2048 bytes `ENOMEM`,
an empty write sends nothing; the file is root's to write (mode 0644, `EACCES` else). `LOOP_CTL_ADD` (and `LOOP_CTL_GET_FREE` or an open that makes a device) and
`LOOP_CTL_REMOVE` send the device's `add` and `remove`, without `SYNTH_UUID`. Each message has
the next sequence number, which a checkpoint keeps. It goes to every uevent socket bound to group
1, from port 0 and group 1, with `SCM_CREDENTIALS` of pid, uid and gid 0 when the socket set
`SO_PASSCRED`. A socket queues a message while what it holds is within its receive buffer
(`SO_RCVBUF`, twice the value asked, 2304 to 425984; `SO_RCVBUFFORCE` with `CAP_NET_ADMIN`; 212992
by default), each charged its bytes and 2048 (the buffer Linux builds one in), and else drops it;
a receive once the queue is empty is `ENOBUFS`, once, and `poll` says `POLLERR` until then. A
checkpoint keeps the queue, refusing one past its buffer. The messages, the `uevent` and `dev`
files, the links, the words, `ENOBUFS` after two messages at the least buffer and the queue
settings were compared with Linux 6.12 (the actions `move`, `offline`, `bind`, `unbind`, the
UUID's and arguments' forms, `ENOMEM`, the charge, `CAP_NET_ADMIN` and the most `nr_requests` are
from general knowledge, not checked). The machine mounts `/sys` read-only; a device manager's system
mounts its own, or remounts it.

What Linux 6.12 has that the table does not: each device's `power/` and the console's `active`;
a loop device's attributes but `dev`, `uevent`, the two queue settings and the `loop`
directory; the disk sequence
number (`DISKSEQ`, `BLKGETDISKSEQ`); the backing-device directories (`/sys/devices/virtual/bdi`)
and their own `add` and `remove`, which Linux sends beside a loop device's; a loop device's
`change` when it is bound or cleared; the devices of `/dev/pts`; and the framebuffers and HID
devices the embedder attaches, which have nodes in `/dev` and nothing in `/sys`.

The network interfaces ([`sysnet.rs`](../../crates/linux-personality/src/sysnet.rs)) are in
`/sys` from the same state rtnetlink's `RTM_GETLINK` answers from: `lo`, each configured
interface and each dummy link made, each a virtual device, as a tunnel or a bridge is on Linux,
following the link as it is brought down, renamed, made and deleted.
`/sys/class/net/<name>` links to `/sys/devices/virtual/net/<name>`, which holds the attributes
Linux 6.12 gives `lo` whose value is known (names and meanings from
`ABI/testing/sysfs-class-net`): `ifindex`, `iflink`, `type`, `address`, `broadcast`,
`addr_len`, `mtu`, `flags` (the flags set on the interface, without the state rtnetlink adds:
`0x9` for `lo`), `operstate`, `carrier` and `dormant` (`EINVAL` while the link is down, when
opened, where Linux fails the read), `tx_queue_len`, `ifalias`, `addr_assign_type`, the settings
at 0, `name_assign_type` (when its origin is known: `lo`'s 2, a dummy link's, a renamed link's;
how a configured interface was named is the provider's, and Linux answers `EINVAL` for a name of
unknown origin), `uevent` (`INTERFACE`, `IFINDEX`) and the link `subsystem`, each made when it
is read; `lo`'s and a dummy link's were compared with Linux 6.12.
Left out: `statistics/` (the bytes go through the network provider, which does not count them;
a directory of zeros would say nothing passed), `queues/`, `power/`, `carrier_up_count`,
`carrier_down_count`, and the attributes Linux answers with an error for `lo` (`speed`,
`duplex`, `phys_port_id`, `phys_port_name`, `phys_switch_id`). Every attribute is read-only
(mode 0444, `EACCES`), where Linux lets root write `mtu` and the other settings (mode 0644):
links are changed through rtnetlink and the interface ioctls.

### The walk

`/proc` and `/sys` are not in the VFS. One walk ([`walk.rs`](../../crates/linux-personality/src/walk.rs))
goes through both: at a proc or sysfs mount it goes on in the generator, standing at that mount
and a key, the generator's path (`/proc/1/fd` for `fd` of process 1 in any proc mount), and
`..` out of the mount's root leaves through its mountpoint. So a proc mounted elsewhere is a
proc of its own, its own device and walked through its own mount whatever covers `/proc`, and
an open directory of it is named by the path it is mounted on. A directory of a generated file
system can be a mountpoint (a tmpfs on `/proc/sys`, cgroup2's place `/sys/fs/cgroup`, which
sysfs has empty): the walk enters it there and comes back into the generator by `..`. A
directory of a process (`/proc/<pid>/...`) is no mountpoint (`EINVAL`): Linux 6.12 takes such a
mount and drops it with the process's directory; here it is refused, so a reused process number
never finds one.
The two halves share one count of symlinks, 40 in all (proc's `self` and `thread-self` are two
of them, expanded where they stand, as the last component too), and one set of openat2(2)'s
rules: `RESOLVE_NO_XDEV` at every change of mount, `RESOLVE_BENEATH` and `RESOLVE_IN_ROOT` from
a generated directory as from any other, `RESOLVE_NO_SYMLINKS` for `self`.

A change to a generated directory's entries is a question to its file system's type, the
place a type whose directories take changes plugs in. cgroup2's do: `mkdir` and `rmdir` there
make and remove groups ([cgroup.md](cgroup.md#in-the-personality)). For the others these are the
answers (checked against Linux 6.12 for proc and a writable sysfs, above): proc says `ENOENT`
for any name it lacks, so making one in it is `ENOENT` (`EEXIST` for a name it has); sysfs (and selinuxfs)
says `EEXIST` for a name it has, `EROFS` while read-only, and otherwise `EACCES` for
`open(O_CREAT)` and `EPERM` for `mkdir`, `mknod`, `symlink` and `link`. Removing a name, or
renaming onto it, is `ENOENT` where the name is missing, else `EROFS` read-only, else `EPERM`;
a rename is `ENOENT` when either name is missing before it is refused for the other. A file of
proc opened for writing on a read-only proc is `EROFS`.
A working directory in a generated file system can only be a mount's root (`chdir` deeper is
`ENOENT`).

Its magic links, `fd/<n>`, `cwd`,
`root` and `exe` of a process or a thread, are followed in the middle of a path as Linux follows
them: to the open file, not to a path. `/proc/self/fd/<n>/name` (and `/dev/fd/<n>/name`) goes on
in the directory descriptor `<n>` holds, even after it was renamed or removed, for every call
that takes a path (`open`, `stat`, `mkdir`, `rename`, `execve`, `bind` ...). A descriptor that
is not a directory is `ENOTDIR`, one that is not open `ENOENT`, and `..` behind the link is the
directory's parent. As the last component a link is still the link: `lstat` shows it,
`O_NOFOLLOW` refuses it, and opening it reopens the file.

`/proc/config.gz` ([`kconfig.rs`](../../crates/linux-personality/src/kconfig.rs)) is the
configuration the machine behaves as, as Linux prints it with `CONFIG_IKCONFIG_PROC`, made from
the features the personality was built with. An option is `=y` only where a program finds what
it gives (its calls, devices, files, sockets) and they work as Linux's do; what is done in part
or not at all has no line (no `CONFIG_FS_POSIX_ACL`: access lists are kept and decide nothing;
no `CONFIG_MEMBARRIER`: `membarrier` offers no command; no `CONFIG_XFRM_USER` or
`CONFIG_NET_KEY`: their sockets answer with an empty database and change nothing). A few options
the machine lacks are printed `# ... is not set`, as a kernel without them prints them
(`CONFIG_MODULES`, `CONFIG_COMPAT`, `CONFIG_BPF_JIT` among them). Options of a kernel's own
insides (compiler, hardening, stack layout, scheduler) have no line. The text is gzip of stored
blocks with its CRC-32: any reader inflates it, and nothing here compresses.

## Limits

`Config::limits` ([`Limits`](../../crates/linux-personality/src/kernel.rs)) bounds what a guest
can make the node hold. At a limit the guest gets the error Linux gives there and the node goes
on. The defaults are far above what the programs run so far need; an embedder lowers them for a
node it does not trust.

| Limit | Default | At the limit |
|---|---|---|
| `tasks`: live threads of every process, zombies included | 4096 | `clone` fails with `EAGAIN`; `RLIMIT_NPROC` reports the value |
| `file_bytes`: the largest regular file | 1 GiB | a write or truncate past it fails with `EFBIG` |
| `total_file_bytes`: bytes of written files held in memory | 2 GiB | growing a file fails with `ENOSPC` |

Written files are the ones created or changed since the image was mounted; a file that is only
read stays in the image and counts nothing, and its first write counts the whole copy. Removing
a file gives its bytes back once nothing has it open.

Not bounded by these: guest memory (`mmap`, `brk`), page-cache objects (a file mapped shared, a
memfd: they hold the pages that were touched) and kernel objects. The address space the
embedder's runtime gives the node bounds those. `statfs` still reports a fixed amount of free
space, and `setrlimit` succeeds without effect: the limits are the embedder's, not the guest's.

## Deliberately not modelled

Namespaces but the mount namespace, `ptrace`, io_uring, permission checks on files,
guest-set resource limits (`setrlimit` succeeds without effect; see Limits), more than one CPU
([substrate.md](substrate.md), "One CPU"),
real memory pressure (`sysinfo` and `meminfo` report fixed sizes), job control, `SIGIO`,
core dumps, robust futex lists, priority inheritance (the priority-inheriting futexes are locks
handed over in arrival order; every thread has one priority), `ITIMER_VIRTUAL`/`ITIMER_PROF`
expiry, and lock deadlock detection. Unimplemented calls return `ENOSYS`;
[syscalls.md](../syscalls.md) lists what is implemented.

## Known limitations

- A blocking pipe write larger than `PIPE_BUF` returns a short count instead of blocking.
- Host memory use is bounded for tasks and written files (Limits), and per call elsewhere; guest
  memory and page-cache objects are bounded only by the node's address space.
- proc's `self` and `thread-self` are expanded as the last component too: `lstat` of
  `/proc/self` shows the process's directory, and `readlink` of it is `EINVAL`.
- A working directory in proc or sysfs can only be a mount's root; `chdir` deeper is `ENOENT`.
- An open of a FIFO that waits looks its path up again when it wakes, as every waiting call
  here runs again: a FIFO renamed or removed meanwhile is not the one it opens (Linux opens the
  one it found). A checkpoint does not keep such waits: a restored opener counts again when its
  open runs again, and one whose partner came and went before the checkpoint waits for the
  next. Nor does it keep the mount table's changes not yet polled: a restored machine starts
  their count again, and its open `mounts` files with it.
