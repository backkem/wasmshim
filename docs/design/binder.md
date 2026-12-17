# Binder (`crates/linux-binder`, the `binder` feature)

Linux's binder driver (`drivers/android/binder.c` and `binder_alloc.c`) and binderfs
(`drivers/android/binderfs.c`), from Linux 6.6 and its documentation
(`Documentation/admin-guide/binderfs.rst`, `include/uapi/linux/android/binder.h` and
`binderfs.h`). It is off by default: a personality or node built without the feature has none
of it and behaves as before. Its code is compiled out, so what stays in the build is the
personality's own code, unchanged; the bytes of the build are not the same as before the
feature came, because panic locations and debug information carry line numbers, and lines
moved.

## Turning it on

- **An embedder of the personality** depends on `wasmshim-linux` with `features = ["binder"]`.
  Nothing else changes in its code: the kernel makes the driver itself, and a guest mounts
  binderfs when it wants one.
- **The node**: `wasmshim-linux-node`'s feature `binder` passes it on. `cargo xtask build
  --binder` builds it into `target/binder/wasmshim_linux_node.wasm` (and the plain node into
  its usual place). The node's command line, imports and exports are the same. `cargo xtask
  build --profiler --binder` builds the profiling node with it (`target/profiler-binder/`), and
  `cargo xtask aot <recipe> ... --binder` a node with translated code and the driver.
- **A guest** mounts an instance, as Android's `init` does:

  ```sh
  mkdir /dev/binderfs
  mount -t binder binder /dev/binderfs -o stats=global
  ln -s /dev/binderfs/binder /dev/binder
  ```

## The two halves

[`wasmshim-linux-binder`](../../crates/linux-binder/src/lib.rs) is the driver as a state
machine: processes (each open of a device), threads, nodes, references and their counts,
transactions, each process's buffer area, death notices. It depends on nothing but
`wasmshim-linux-abi`, blocks on nothing and owns no memory of a guest. Each ioctl gets the
caller (pid, tid, euid), an `Env` (the caller's memory and descriptor table) and the areas as
`Area`s it reads and writes. A `BINDER_WRITE_READ` that would wait says so (`Outcome::Block`)
after it has written back what it consumed, as Linux does before it sleeps; run again, it
finds the commands consumed and only reads (Linux's restarted call); a wait a signal or the
thread's end finishes, the kernel reports (`Binder::wait_ended`). `Env` also carries Linux's
security hooks for binder (`security_binder_*`), which the driver asks where Linux does; they
allow unless the kernel answers them otherwise. Its whole state saves to
bytes and loads back (`Binder::save`, `Binder::load`), with the descriptions it holds in flight
and the areas handed out and back by the kernel.

[`crates/linux-personality/src/binder.rs`](../../crates/linux-personality/src/binder.rs) is the
kernel around it:

- `mount(2)` of type `binder`, a type of the mount table as the others are
  ([personality.md](personality.md)), makes an instance, a superblock of its own for each mount,
  and shows it at the target, over what the directory held: `binder-control`, the devices `binder`, `hwbinder` and `vndbinder` (Linux's
  default `CONFIG_ANDROID_BINDER_DEVICES`; character devices, mode 0600, one major for all,
  minors from one counter) and `features/` with `oneway_spam_detection` and `extended_error`,
  each `1`. Options: `max=<n>` (at most 2^20; the default devices count against it, so less
  than 3 is `ENOSPC`) and `stats=global`, both listed in `/proc/self/mounts` when given; a
  remount may change `max`, not `stats` (`EINVAL`, from general knowledge of Linux). Unknown
  options are `EINVAL`, as `fs_parse` makes them; mount needs euid 0. `statfs` answers
  `BINDERFS_SUPER_MAGIC` (statfs(2)). An unmount takes the instance away once nothing holds it;
  devices already open stay with their descriptors.
- `BINDER_CTL_ADD` on `binder-control` adds a device to its instance: `ENOSPC` once the instance
  holds `max`, then `EACCES` for a name `lookup_one_len` refuses (empty, `.`, `..`, a `/`), then
  `EEXIST`; on success the structure comes back with the major and minor.
- Each open of a device is a process of the driver, its id the kernel's object id and wait key.
  `ioctl` goes to the driver; a call that would wait blocks the thread on that key, and the
  driver names the processes it gave work so their waiters and pollers wake.
- `mmap` maps the area once, read-only (`PROT_WRITE` is `EPERM`, and `mprotect` cannot add it
  later), by the process that opened the device (`EINVAL` for another, a forked child among
  them), as its own memory object; the driver uses 4 MiB of it at most. A `fork`'s child gets
  none of the areas (`VM_DONTCOPY`).
- `poll` and epoll are readable while the process has work; every close of a descriptor
  flushes (`binder_flush`), and the last release ends the process (`binder_release`): its calls
  in flight fail, death notices go out, its descriptors in flight are released.
- `read`, `write` (`EINVAL`) and `lseek` (`ESPIPE`) are refused, as the driver has none of them.

## Where it is not Linux's

- **The security context without SELinux.** With `binder` alone, a call to a node that asks
  for its sender's security context (`FLAT_BINDER_FLAG_TXN_SECURITY_CTX`, the context manager's
  `BINDER_SET_CONTEXT_MGR_EXT`) carries `kernel` for every sender, and the security hooks
  allow everything. Linux without a security module fails such a call. With the feature
  `selinux` as well, the policy answers the hooks and the context is the sender's
  ([selinux.md](selinux.md#binder)).
- **Which thread takes work for a process.** Linux hands it to one waiting thread and wakes
  that one; here it waits on the process's list, every waiting thread wakes and the first to run
  takes it. The same work is done in the same order; the scheduler picks the thread. A thread
  that goes back to user space with work left for its process wakes its waiters and pollers
  again; one that is about to wait wakes no one, as it could take none of that work. A wait a
  signal or the thread's end finishes takes the thread off the process's waiting threads, as
  Linux's does, so the pool asks for a looper again.
- **A poll names no thread**: readable when the process's list or a thread's own list has work
  for it, where Linux asks of the polling thread.
- **Scatter-gather objects** (`BINDER_TYPE_PTR`, `BINDER_TYPE_FDA`, which HIDL's `hwbinder`
  uses) are refused as objects of no type (`BR_FAILED_REPLY`, `EINVAL`).
- **Freezing** (`BINDER_FREEZE`, `BINDER_GET_FROZEN_INFO`) is `EINVAL`, as an ioctl Linux does
  not know. Priorities are kept and reported, never applied.
- **binderfs's own rules.** Its root is a mount's root, so its mountpoint is busy as any is;
  a rename or link across its edge is `EXDEV`; inside it nothing is made (`EPERM`,
  `EACCES` for `open` with `O_CREAT`), nothing linked (`EPERM`), `binder-control` is neither
  unlinked nor renamed (`EPERM`), and nothing is unlinked or renamed out of `features/`
  (`EPERM`). A device can be
  unlinked and renamed; it leaves the count of `max=` when its inode goes, at once or at the
  close of its last description, as Linux's `binderfs_evict_inode`. A device's descriptor
  opened again through `/proc/<pid>/fd` opens the device again, a new process of the driver.
  `stats=global` makes no `binder_logs/`, and nothing is logged. Minors are not reused. A
  device's major is a fixed stand-in (240) for the one Linux allocates at boot.
- Unmapping the area does not take it from the driver: buffers stay where they were until the
  device is closed.

## Untrusted input

Every count, size, offset, handle and address a process passes is checked; arithmetic on them
cannot overflow; nothing panics. The crate's tests state this as laws over random command
streams: any bytes as commands, and well-formed traffic between three processes that die at
random, after each call the counts consistent (each reference on its node's list, each node's
strong count the count of strong references, the buffers tiling each area), nothing left once
every process is gone, and the same seed giving the same state.

## Checkpoints

With the feature the checkpoint body (the same version as without it) says after its header that it
holds the driver, and holds, after the framebuffers, the driver's state, the descriptions it
holds in flight, the areas (by identity: the mappings of them name the same objects) and the
instances. Everything the driver holds is kept, a call in the middle included: a restored
machine reads it and goes on as the original does. A build without the feature refuses a body
that holds the driver, in words; a build with it loads a body without it, the driver empty and
no instance mounted. A body whose instance root is not a directory is refused. Each instance's
superblock and mount are the mount table's, in its own part of the body.
