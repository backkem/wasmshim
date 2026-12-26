# Known issues

What we know is wrong or missing today, beyond "this system call is not implemented" (for
that, see [syscalls.md](syscalls.md)) and the documented limits of each layer
([design/personality.md](design/personality.md), [design/cpu.md](design/cpu.md)). Version
0.0.0 is experimental; this list is here so that nobody has to find these the hard way.

## Exactness of translated code

The promise is that speed is invisible: a program retires the same instructions and sees the
same results interpreted and translated. One known hole:

- **Some reserved encodings execute** where a real CPU raises an undefined-instruction fault.
  Both tiers agree with each other here; they disagree with hardware.

Also in the CPU: fixed-point `SCVTF` and `UCVTF` round twice, so a few results differ from
hardware in the last bit. And `MIDR_EL1` (and `/proc/cpuinfo`'s `CPU part`) say Cortex-A72 while
`AT_HWCAP` advertises LSE atomics and SHA-512, which that core lacks; only a program that
compares the two can tell ([cpu.md](design/cpu.md)).

The host of a remote engine (`wasmshim-wasmtime`, `wasmshim-run --engine link`) keeps every module
it compiled and every instance it made until the engine is dropped: its memory grows with the
code a run makes hot, and nothing gives it back during a run
([engines-and-translation.md](design/engines-and-translation.md), "Limits").
## Linux semantics

- **Most calls do not check file permissions.** `access(2)` answers by the permission bits,
  ACLs and capabilities as Linux does; `open`, directory changes, `chmod` and `chown` by a
  non-owner, the sticky bit and signals between users are not refused ([the
  table](design/personality.md#permissions)). A program refused on Linux may succeed here.
- **A new file's owner is its maker's file system ids**, the directory's group in a
  set-group-ID directory, but a `/dev/pts` entry is root's rather than its opener's, and a
  file made set-group-ID in such a directory by a process outside the group keeps the bit,
  which Linux clears. A pipe and a socket are root's under `fstat` (Linux: their maker's).
- **No peak of memory is kept**: `status`'s `VmPeak` is `VmSize` and `VmHWM` is `VmRSS`, the
  figures as they are now. A peak must be saved in a checkpoint, so it comes with the next change
  of the checkpoint's format.
- **I/O priorities are not kept**: `ioprio_get` and `ioprio_set` are not implemented
  (`ENOSYS`). A thread's priority must be saved in a checkpoint, so they come with the next
  change of the checkpoint's format.
- **An ext4 image's access lists are not read**: its files are judged by their mode bits
  alone.
- **Standard input without `--console`** is a synchronous host call: a read blocks every guest
  thread, `O_NONBLOCK` is ignored, and `poll` always reports it readable. A program that
  multiplexes stdin with sockets or timers stalls. Use `--console`.
- **The console is infinitely fast by default**: every write to it is taken whole at once, so
  a program that writes megabytes in one call (`yes`, `cat /dev/zero`) moves them in the time it
  takes to copy them. `--console-rate` gives it a line speed ([node.md](design/node.md)).
- **Pid 1 gets every signal.** Linux delivers to pid 1 only the signals it has a handler for;
  here `kill 1` and Ctrl-C end a program that runs as pid 1, which is what most programs here
  do.
- **`madvise(MADV_DONTNEED)` on a private file mapping** reads the pages back from the file at
  the mapping's path, where Linux keeps the mapped file itself. A file replaced at that path
  after it was mapped reads back as the new one, and one that is gone from it (unlinked, renamed)
  as zeros.
- **`io_submit` does the I/O before it checks the ring has room**, and **`epoll_wait` with a
  small buffer** returns low descriptors first every time, so high ones can starve.
- **A directory is listed whole at every `getdents64`**, to be put in order and gone on from the last
  name, so the time to list one grows with the square of its names: 10,000 take 0.3 s in all with
  musl's buffer of 2 KB (157 calls, natively).
- **`sendfile` from a pipe or socket with an offset pointer** reads the pipe; Linux returns
  `ESPIPE`.
- **`setsockopt` with a length above four bytes** for an integer option is accepted and not
  stored; **`getsockopt(SO_ERROR)`** clears the error before it checks the length.
- **Pipes, sockets and message queues take no record lock** (`EBADF`; `flock` does nothing): on
  Linux each has an inode of its own to lock.
- **`SO_ATTACH_FILTER`** (a classic BPF filter on a socket) is accepted and ignored: the socket
  gets every packet the filter would have dropped. With the `bpf` feature, `SO_ATTACH_BPF` is
  refused instead ([design/bpf.md](design/bpf.md#attaching)).
- **BPF programs of packets and of TCP's segments are attached and never run** (the `bpf`
  feature): a cgroup's `INET_INGRESS`, `INET_EGRESS` and `SOCK_OPS` programs are taken and
  listed, and the kernel's log says so at the first of each. What they would count stays
  uncounted, what they would drop passes, and what they would trace is not traced. A cgroup's
  programs of sockets, addresses and options run, and a fault in one refuses the call (at a UDP
  receive, with the datagram already taken from the queue); a UDP send program's source address
  is not taken. Its `getsockname` and `getpeername` programs are refused (`EOPNOTSUPP`)
  ([design/bpf.md](design/bpf.md#hooks)).
- **`kill(-1)` and `kill(-pgid)` do not count zombies**, so they can return `ESRCH` where Linux
  returns success.
- **Netlink:** a malformed message is answered with an error where Linux drops it. Answers
  are queued against the receive buffer by an approximate charge (each datagram its bytes and
  2 KiB), and a dump is made whole when it is asked, where Linux makes it a part at a time as
  it is read: a dump asked of a socket whose queue is already past its buffer is dropped and
  `ENOBUFS` said, where Linux would wait for the reader. `NETLINK_NO_ENOBUFS` is taken and
  changes nothing.
- **Policy rules and routes are state only:** rtnetlink keeps, lists, looks up and announces
  them as Linux would, and nothing else consults them; the socket provider routes every
  connection, and a link brought down still carries its traffic
  ([personality.md](design/personality.md#sockets)).
- **nfnetlink_log's groups log nothing** (the `netfilter` feature): a group is bound to its
  socket and keeps its copy mode and settings, as Linux answers, and no packet is ever logged to
  it, because no packet is built in this kernel and no rule is applied. Other netfilter
  subsystems (connection tracking, queues, accounting) are absent, as in a kernel built without
  them ([personality.md](design/personality.md#sockets)).
- **`/sys/class/net` has no `statistics/`** and its attributes are read-only: root's write of
  `mtu` and the other settings is `EACCES`, where Linux changes the interface
  ([personality.md](design/personality.md#devices-in-sys-and-their-uevents)).
- **XFRM keeps no security association or policy:** a message that would add one is
  `EOPNOTSUPP` ([personality.md](design/personality.md#sockets)), even one too short, which
  Linux refuses `EINVAL`.
- **Another process's `/proc` entries are readable by everyone.** Linux lets a process read
  another's `environ`, `auxv`, `maps`, `mem`, descriptors (`fd/`, `fd/<n>`) and `cwd`, `root` and
  `exe` only when `ptrace` would let it look (the same user and a dumpable process, or
  `CAP_SYS_PTRACE`), and its own non-dumpable `environ`, `auxv` and `mem` only as root, by their
  owner and mode: here every process reads every other's. The owners and modes are Linux's and
  reported ([personality.md](design/personality.md#proc-and-sys)); like every file's they are not
  enforced, but for a write to `oom_score_adj` and `comm`. So is proc's `hidepid`: recorded and shown in `mountinfo`, it hides nothing.
- **A zombie's `/proc/<pid>` is a reduced one:** `stat`, `status`, `comm`, empty `cmdline`,
  `environ`, `auxv`, `maps` and `fd`, and `task`, as Linux shows them; Linux's other entries of a
  zombie's directory are missing, and the directory and its entries are root's rather than its
  effective user's. Its `status` shows no signal sets, and its `stat` no fault counts or signal
  masks. A thread's `stat` gives its process's start time, not its own.
- **Orphans go to init, never to a subreaper:** `PR_SET_CHILD_SUBREAPER` is not kept. A zombie
  given to init is waited for by init, or reaped at once where init ignores `SIGCHLD` or set
  `SA_NOCLDWAIT`, as Linux does for the subreaper or init it goes to. `wait`'s `__WCLONE` and
  `__WALL` are taken and not looked at: every child is waited for whatever its exit signal.
- **Credentials are per process, not per thread:** a thread's `setresuid` through the raw system
  call (C libraries change every thread anyway) changes the whole process here, and
  `/proc/<pid>/task/<tid>` is the process's user's; on Linux it is that thread's alone, its
  `task/<tid>` its own (and the process, which shares its memory, no longer dumpable).
- **`/proc` is found only by a path that names it from the root** (or from an open `/proc`
  directory). A relative path that reaches it from the VFS (`proc/self/status` with the working
  directory at `/`, or `..` back up out of a directory reached through `/proc/self/fd/<n>/`) is
  `ENOENT`. A symlink in the VFS whose target is under `/proc` (`log -> /dev/stdout`,
  `d -> /proc/self/fd/3`) is followed by `open` only; `stat` and the other calls get `ENOENT`.
  Likewise `fchmodat` through `/proc/self/fd/<n>` of a file that has no name (a memfd) is
  `ENOENT`, where `open` of the same path opens it.
- **A PC a debugger writes keeps its tag.** A register write through `Kernel::thread_cpu_mut`
  that puts a tag in the PC leaves it there, and the next fetch faults at the tagged address,
  where Linux's exception return drops it (bits 63:56 become copies of bit 55). A signal
  handler's address and a `sigreturn`'s PC drop it here too
  ([personality.md](design/personality.md#tagged-addresses)).
- **Shared anonymous memory takes no name:** `prctl(PR_SET_VMA, PR_SET_VMA_ANON_NAME)` on a
  `MAP_SHARED | MAP_ANONYMOUS` mapping is `EBADF`. Linux since 6.2 names it, shown as
  `[anon_shmem:<name>]`.
- **`O_PATH` through `/proc/self/fd/<n>` of a pipe** counts as an open end of the pipe, so a
  reader sees no end of file while that descriptor stays open. On Linux it does not count.
- **The link of a directory removed while open** (`readlink /proc/self/fd/<n>`) reads `/`, where
  Linux gives its old path followed by ` (deleted)`. Paths through the link still reach the
  removed directory, as on Linux.
- **One CPU.** The guest sees one CPU and the node runs one of its threads at a time, which
  keeps a run deterministic. A program that sizes its thread pools by the CPUs gets one, and N
  runnable threads share the virtual time one would have. A model of N CPUs would advance
  virtual time by one quantum for every N slices run and say N where the guest asks
  ([substrate.md](design/substrate.md), "One CPU"); for throughput alone, a faster
  `--ns-per-insn` does the same.
- **`clone` with `CLONE_FS` between processes** gives the child a copy of the working directory,
  root and umask, where Linux shares them; and a thread made without `CLONE_FS` still shares its
  process's (it is only marked as having its own, which `setns` asks).
- **`CLONE_SYSVSEM`** is not looked at: a new process always gets an undo list of its own and a
  thread always shares its process's, where Linux shares with the flag and starts a fresh list
  without it.
- **A thread's own descriptor table** (made without `CLONE_FILES`) is seen by `/proc`, pidfds,
  epoll's nesting check and uevent sockets, and owns its POSIX record locks, as Linux's; a
  debugger's view of a process (`wasmshim_linux::debug`) lists the process's table only. Two
  processes that share one table (`CLONE_FILES` without `CLONE_THREAD`) hold their record locks
  each as its own.
- **The machine's memory counts are the process's that holds its memory:** `/proc/meminfo`,
  `sysinfo` and the pressure files count pages kept by `wasmshim-cpu` for the whole process (or,
  with the two-tier engine, by the engine in the host), which runs one machine; two machines in
  one process (an embedder's, or tests side by side) count each other's.
- **A datagram socket that was never bound** is bound by its first datagram to this host to the
  source of that datagram, where Linux binds it to the unspecified address: later ones to another
  address of this host still carry the first source, and after one from the loopback, one to
  another host fails with `EINVAL`. `connect` with `AF_UNSPEC`, which takes a default
  destination and its source away again, is refused (`EAFNOSUPPORT`).
- **A UDP datagram sent to an address by name** (`sendto`) from a socket connected to that same
  address, where nothing is bound, is lost without a word, where Linux tells the socket.
- **tmpfs's default size** is half of 4 GiB whatever the machine's memory (`--memory`).
- **Robust futex lists are taken and not kept:** `set_robust_list` succeeds and the list is never
  walked, so a thread that ends holding a robust mutex leaves its word naming the dead thread,
  without `FUTEX_OWNER_DIED` and with no waiter woken. A priority-inheriting lock is handed to
  its first waiter all the same (that is not the robust list's doing).

## Checkpoints

- **A restored machine's memory census can differ from the saving machine's.** A restored
  machine runs what the saved one would have run, but the page tables, private pages and clean
  shared pages are counted again from what the restore rebuilds, and the counts can differ. Seen
  once, on a machine of some 240,000 pages: one private page more and 76 clean shared pages
  fewer, at the instant of the restore, before any guest instruction ran; `/proc/meminfo` read
  later in the restored run showed `AnonPages` 4 kB higher than in the saving run, at the same
  retired count. A guest that acts on those numbers could go another way. Their cause has not
  been found. What is known: the clean shared count is the clean pages of frozen files some
  holder keeps alive in the pages they share by (`vfs/pages.rs`); a page cache keeps none (it
  copies the pages it reads); and on a small machine, a page of a private file mapping that was
  read and never written, counted at the save, is not counted after the restore, nor after the
  restored machine reads it again, while the bytes read are the same. Whether the restored
  mapping holds it as a page of its own (the one private page more) is not known. (A page-table
  leaf more, from a private file mapping reaching past its file's end, which a restore mapped
  from the file to its end, is gone.)

## Limits that can be got around

`Config::limits` bounds the bytes written to files. Extended attributes (`setxattr`) and
message queue sizes (`msgctl(IPC_SET)`) are not counted against it.

## Images

- **The packer writes members in path order**, so a hard link can come before its target. The
  node mounts such an image correctly; GNU `tar -x` of the same file drops the link.
- **Members under a symlinked directory are dropped** when an image is mounted.
- **`images/alpine-busybox.toml` names packages in a repository that is updated in place**: the
  recipe stops building when a package is replaced. `images/toybox.toml` names a release file
  and keeps working.
- **toybox's shell (0.8.15) leaves a pipeline stage's `2>&1` in place while it forks the next
  stage**, so in `x 2>&1 | y` the reader `y` holds its own pipe's write end and never sees the
  end of its input: `toybox sh -c 'echo hi 2>&1 | tail -1'` ends in a guest deadlock. The
  shell's own system calls show it (it restores standard error only after the `clone`); every
  call returns what Linux would, so this is inferred to be toybox's, not checked on hardware.
  The Debian image runs its scripts with dash.

## Tests

- **No `cargo test` runs a real program end to end.** CI's smoke job does: toybox `echo
  hello` interpreted and translated, and `cargo xtask bench --check`
  ([benchmarks.md](benchmarks.md)), five toybox workloads whose output, exit status, retired
  count and virtual time must agree between the interpreter and translated code, and that
  must each run at least a floor share of their instructions translated. The unit and
  differential tests cover the layers.
- **The engine's translated path** (dispatcher, memory fills, block chaining) runs only in
  WebAssembly builds. Under `cargo test`, the suites in
  [`crates/linux-host-wasmtime/tests/`](../crates/linux-host-wasmtime/tests/) build the engine
  module and check it against the interpreter on small hand-assembled pages: execute
  permission (dispatch, chaining, fall-through) and loads and stores under a debugger's watch
  view (TLB fills, merged checks). Real programs on that path run only in the smoke job and the
  page's test.
- **Nothing tracks wall time.** `cargo xtask bench` measures it on request; no job records it
  or compares it with an earlier run.
- **[syscalls.md](syscalls.md) is kept by hand**: no test compares it with the dispatch table.
