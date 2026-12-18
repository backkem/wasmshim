# The node (`components/linux-node`)

`wasmshim-linux-node` packages the personality, the substrate and the A64 engines as one WASI 0.3
command component (`wasi:cli/run@0.3.0`). It reads its root filesystem through the small
`linux:host` WIT, takes time and entropy from WASI, and writes guest output to WASI stdio.

**Guarantee.** The node has no other way out: no host files, sockets or clocks beyond its
imports. Under a host with a virtual clock and seeded entropy (`wasmshim-run`), a run is
reproducible down to the retired-instruction count.

## Imports

- `wasi:clocks`, `wasi:random`, `wasi:cli` 0.3 (and the 0.2 stdio set Rust's `std` pulls in);
- `linux:host/blob` ([`host.wit`](../../wit/linux-host/host.wit)): `size(name)` and
  `read(name, offset, len)` over immutable blobs; with the `blob-words` feature also
  `linux:host/blob-words.read-words`, the same bytes as little-endian `u64`s, which cross
  between two composed components about eight times faster than a byte list;
- with `net`: `wasi:sockets@0.3` (`types`) for traffic that leaves the node;
- with `jit`: `translate:jit` ([engines-and-translation.md](engines-and-translation.md));
- with `engine-link`: `wasmshim:engine/link` (crates/guest-cpu-remote/wit), through which the node
  runs its engine in the host ([below](#the-engine-in-the-host));
- with `profile-out`, `drm` or `checkpoint`: `wasi:filesystem@0.2.9` (`types`, `preopens`), for
  the files `--profile-out`, `--display-out`, `--checkpoint-out` and `--restore` name. The plain
  node imports no file system.

## Command line

`wasmshim-linux-node [options] [--] PROGRAM [ARGS...]` ([`lib.rs`](../../components/linux-node/src/lib.rs)).
The first argument that is not an option starts the guest's `argv`.

| Option | Default | Meaning |
|---|---|---|
| `--image NAME` | `rootfs` | blob holding the root filesystem |
| `--env K=V` (repeatable) | `PATH=...`, `HOME=/root`, `TERM=dumb`, `LANG=C` | guest environment (any `--env` replaces the defaults) |
| `--trace` | off | one line per syscall on stderr, prefixed `[linux] ` |
| `--stats` | off | retired instructions, elapsed time, MIPS and blob traffic at exit, where the guest's memory is (`memory:`: processes and address spaces; pages the address spaces hold, counted per address space and per page, so pages shared copy-on-write count once in the second; the clean file pages mappings share; the pages of memory objects (page caches, shared memory); page-table leaves, the CPUs' decoded code pages and written files, each with its MiB), and the node's waits by why (`waits:`: yields, between quanta and, under a real clock, for a deadline at most 1 ms ahead ([below](#pacing-under-a-real-clock)); waits for a deadline on a host timer; waits for input only; how many and how long on the host's clock); with the two-tier engine, its split of the instructions (`engine:`) and its dispatcher's counters (`dispatch:`; with `step-stats`, `step-stats:` lines: steps by class and shape and the most interpreted blocks and pages) |
| `--stats-every MS` | off | a `tick:` line on stderr at most every `MS` milliseconds of the host's monotonic clock while the guest runs: the clock (ns), retired instructions, and the engine's translated, interpreted and stepped counts so far; each second also a `threads:` line per live thread (instructions retired, last syscall, its pc as the mapping it is in and the offset there, `/proc/<pid>/maps`' names with `[anon]` for an unnamed one, what it waits for), a `memory:` line as at exit, a `syscalls:` line (entries and blocked entries so far, by name) and, on the two-tier engine, an `interpreted:` line: the instructions interpreted since the last second in code mapped from a file (`file`), in other code (`anon`: anonymous or shared memory, code made at run time), where no process maps the page now (`unmapped`), and the five mappings that interpreted the most (counting them costs one map lookup per interpreted run); nothing while the guest waits. For timelines of a run under a real clock |
| `--trace-fds COMM` | off | the descriptor calls (`openat`, `close`, `dup3`, `fcntl`, `socket`, `accept4`, `pipe2`, `ioctl`, `recvmsg`, `execve` and the others that make or drop one) of the processes whose `comm`, or pid, is `COMM`: one `[fds]` line each on stderr, from report-only probes of the debug hooks ([debug-hooks.md](debug-hooks.md)), with the arguments, the result and what the descriptor table gained and lost since that process's last line; a `SIGABRT` it sends itself and a `close` answered `EBADF` add the thread's stack, walked by its frame records. For finding who closes whose descriptor |
| `--report-refusals` | off | report-only permission checks ([personality.md](personality.md#permissions)): a `dac: would refuse` or `selinux: would refuse` line on stderr for each distinct check Linux would refuse that the node lets through (its call, reason, pid, user, program and file; a `selinux` line ends with the `avc` text Linux would log), and at exit one `refusals:` line per kind, call and reason with its count. Nothing the guest sees changes |
| `--report-refusals-split UID` | none | `--report-refusals`, with the refusals of user ids from `UID` marked `uid>=UID` (the others `uid<UID`) and counted apart |
| `--engine auto\|interp\|dbt\|profile\|link` | `auto` | `auto` is `link` in an `engine-link` build, else `dbt` when translations are linked or the run-time tier is on; `link` runs the two-tier engine in the host ([below](#the-engine-in-the-host)) and takes the `--jit-*` options as a `jit` build does |
| `--profile-out PATH` | none | write a profile file there when the guest exits (`profile-out` builds only): with `--engine profile`, the blocks the run showed hot; with the two-tier engine, the code pages it still ran in the interpreter, whole ([engines-and-translation.md](engines-and-translation.md), "What a translated run still interprets"). Not with `--engine interp` |
| `--jit-threshold N` | none | a block trigger besides the policy's page trigger: interpreted executions of a block before its page is translated; 0 turns the run-time tier off (`jit` builds only) |
| `--jit-max-records N` | 65536 | the run-time tier's live records (page states and cached translations) in the node's memory, about 165 bytes each; past it, idle translations are evicted (at least 2; `jit` builds only) |
| `--jit-max-funcs N` | 1048576 | live translated functions in the host's table (with a host that honours `release`, also its compiled code); past it, idle translations are evicted (at least 2; `jit` builds only) |
| `--jit-policy KEY=N,...` | the default policy | the run-time tier's policy, each key with its default: `page-insns` 16000 (interpreted instructions that make a page hot; 0: no page trigger), `rent` 1000 and `rent-base` 64 (a page is translated once it has interpreted `rent` times the instructions its translation takes plus `rent-base`; `rent` 0: at once), `warm` 64 (executions in the counting window that take a block into the translation), `retranslations` 8, `incremental` 1, `probe` 1, `budget` 0 (see "What the tier costs, counted" in [engines-and-translation.md](engines-and-translation.md); `jit` builds only) |
| `--jit-log` | off | at exit, one `jit-page` line per page the run-time tier compiled (bytes in hex, entries), the input of `translate_speed` in `wasmshim-aarch64-translate` (`jit-model` builds only) |
| `--quantum N` | 100000 | instructions per scheduling slice (positive) |
| `--ns-per-insn N` | 1 | virtual nanoseconds per retired instruction, to three decimals (`0.1` is ten times as fast; `0` charges nothing) |
| `--console`, `--console-size COLSxROWS` | off, 80x24 | stdio is a terminal; stdin is raw keystrokes |
| `--console-hints` | off | an in-band marker on output when a reader waits for input |
| `--console-rate BYTES` | off | the console's line speed, in bytes a second of the node's clock ([below](#the-consoles-line-speed); needs `--console`) |
| `--console-loglevel N` | 0 | the kernel log's console: records of a level below `N` (0 to 8, Linux's `loglevel=`) go to stderr as `[seconds.micros] text`; 0 shows none; a restored machine keeps the level it was saved with (which the guest may have set by `syslog(2)`) unless this is given |
| `--hostname H` | `linux` | `uname -n` |
| `--kernel-release`, `--kernel-version`, `--kernel-builder` | `6.6.0`, `#1 SMP PREEMPT`, `linux` | what `uname` and `/proc/version` report |
| `--cmdline TEXT` | empty | the kernel's command line, as a boot loader gives it: `/proc/cmdline` (one line, at most 2047 bytes) |
| `--bootconfig KEY=VALUE` (repeatable) | none | the boot configuration a boot loader appends: `/proc/bootconfig` (`key = "value"` lines, in order; a key given again gets one more value; at most 32 KiB) |
| `--memory SIZE` | 3G | the machine's memory (bytes or with `K`, `M`, `G`, `T`; whole 4 KiB pages, at least 64 MiB): `MemTotal`, against which `/proc/meminfo`, `/proc/zoneinfo`, `sysinfo` and `/proc/pressure/memory` state what the guest holds ([personality.md](personality.md#memory)). The default leaves a 4 GiB node room for its own memory; nothing refuses an allocation past it |
| `--disk NAME=SIZE[,NAME=SIZE...]` (repeatable) | none | a disk held in memory with these named partitions, in order (sizes in bytes or with `K`, `M`, `G`, `T`; positive multiples of 512; names of 1 to 36 letters, digits, `_`, `-`, `.`; at most 128): `vda` and `vda1` on, each partition's uevents carrying its `PARTNAME` ([personality.md](personality.md#the-disk)); its bytes last as long as the node |
| `--iface NAME,mac=..[,mtu=N][,addr=A/P]...` | the provider's | an interface besides `lo` that netlink, `/proc/net` and the interface ioctls report (descriptive only); without any, the socket provider's own (`SocketExt::interfaces`, `net` builds) |
| `--host-loopback` | off | loopback traffic with no local listener goes to the network |
| `--dns-stub ADDR[:PORT]` | off | the DNS stub answers the guest's UDP queries to that address (port 53 unless given) from the embedder's name lookup ([below](#the-dns-stub); `net` builds only) |
| `--drm WxH[@HZ]` | off | a DRM/KMS display of that mode (1 to 8192 pixels a side, 1 to 240 Hz, 60 unless given) attached at boot: `/dev/dri/card0`, `/dev/dri/renderD128`, `/dev/dma_heap/system` ([personality.md](personality.md#the-display-drm)); the node takes its frames after each run and keeps its latest picture, and with `--stats` prints a line a frame and `display N: frames=M` at exit (`drm` builds only) |
| `--display-out PATH` | off | with `--drm`, the display's latest picture written to `PATH` as a binary PPM whenever it changes, and once when the display first shows something (a WASI path in a directory the host preopened; `drm` builds only) |
| `--touch WxH` | off | a multi-touch screen of that many pixels (1 to 8192 a side, ten contacts) attached at boot as the first `/dev/input/event<n>` ([personality.md](personality.md#input-devices); `evdev` builds only) |
| `--keys` | off | buttons attached at boot, after the touch screen: power, volume up and volume down (`evdev` builds only) |
| `--checkpoint-at MS` | off | once the node's clock reads `MS` milliseconds, `checkpoint:` lines on stderr: what keeps the machine from a checkpoint, then the checkpoint's pages and body; saved with `--checkpoint-out` ([below](#saved-machines)) |
| `--checkpoint-when PATH` | off | the same at the first look (every 100 ms of the node's clock) after the embedder made file `PATH` (a WASI path in a directory the host preopened); needs `--checkpoint-out` |
| `--checkpoint-on TEXT` | off | the same at the end of the run slice in which the guest first wrote `TEXT` to its standard output: an instant of the guest's own, so a run whose input comes at virtual times (`--type`) saves the same machine at any host speed; needs `--checkpoint-out` |
| `--checkpoint-out PATH` | off | the checkpoint saved to `PATH`, deflated, with what it was made for; a checkpoint it cannot save is a node failure (`checkpoint` builds only) |
| `--checkpoint-stop` | off | the run ends, status 0, once the checkpoint is saved; a run that ends first (the guest exits or reboots) fails with the node's status 125 |
| `--restore PATH` | off | the machine saved in `PATH` in place of a boot: no program is started (a program or `--env` given is refused), and the run goes on from the instant of the save; refused, naming each difference, if it was made for another machine (not with `--console`; `checkpoint` builds only) |
| `--image-id TEXT` | none | what the embedder names the image by, and whatever else a saved run is bound to (`wasmshim-run` gives `sha256:<hex>,seed=<n>`); a checkpoint is bound to it, and `--checkpoint-out` and `--restore` need it: without it a checkpoint would be bound to the image's size only |
| `--disk-load NAME=PATH` (repeatable) | none | partition `NAME` of the disk (`--disk`) holds the bytes of file `PATH` (a WASI path in a directory the host preopened), zeros after them, booted or restored: a file handed to a machine without changing its image, read by the guest as a block device (a tar: `tar -xf /dev/block/by-name/NAME`); refused, in words, for a partition the disk lacks, bytes that do not fit it, or a loop device bound to the disk (`checkpoint` builds only) |
| `--input SCRIPT` | none | taps, swipes and key presses for those devices at virtual times, commands between `;` or on lines of their own: `tap MS X Y`, `swipe MS X1 Y1 X2 Y2 DURATION`, `key MS power\|volumeup\|volumedown\|CODE`, and `after-open MS COMMAND ARGS` for a time after the device is first opened, by anyone (a device manager's look counts) (`wasmshim_linux_evdev::script`; times in milliseconds since boot, or after `--restore` since the restore, which keeps what the saved run's script had left; `evdev` builds only) |
| `--type MS=TEXT` (repeatable) | none | `TEXT` and Enter typed at the machine's standard input at `MS` milliseconds of virtual time since boot (after `--restore`, since the restore; the restored machine keeps what the saved run had left to type), so a typed run replays to the instruction at any host speed; `TEXT` takes `\\`, `\n`, `\r`, `\t`, `\e` and `\xHH`, and a `\c` at its end leaves out the Enter. From the first, standard input (`/dev/console` and the first program's descriptor 0) reads only what is typed: a read waits (its thread alone) while more is to come and reads end of file after the last. With `--console` the bytes are the terminal's keystrokes (Enter a carriage return). Without `--type` and without `--console`, a read of standard input is the host's blocking read: the whole machine stands still until the embedder writes, so a line written only after the guest asks for it (a tool that waits for the prompt) lands at the machine instant of the read, at any host speed; it is not exact once two lines wait in the pipe when the guest reads, or when the guest polls standard input instead of reading it |

The exit status is the guest's (128 + signal number for a signal death). When the guest calls
`reboot(2)` to restart, halt or power off, the node exits 0, as a virtual machine told not to
reboot does, after a line saying which (`[linux] reboot: power off`, `[linux] reboot: restart
(bootloader)`). The node itself exits
with 125 for bad options, a missing image or a guest deadlock (every thread blocked, nothing
that could wake one).

## Features

| Feature | Effect |
|---|---|
| `export` (default) | exports `wasi:cli/run` for the plain node; off when an embedder exports its own |
| `net` | the `wasi:sockets` network provider; without it, non-loopback `AF_INET`/`AF_INET6` traffic is `ENETUNREACH` |
| `blob-words` | reads the image through `blob-words`; for a node composed with its image provider |
| `jit` | the run-time translation tier over `translate:jit`; the core module exports its function table and `linux_jit_step`/`linux_jit_fill` |
| `engine-link` | the two-tier engine in the host: imports `wasmshim:engine/link` and carries the engine's core module, built with the same ahead-of-time translations (`cargo xtask build --engine-link` builds both, into `target/engine-link/`) |
| `step-stats` | diagnostics: engine slow-path steps by class and shape in the engine counters (slower) |
| `profile-out` | tooling: `--profile-out PATH` writes the profile of an `--engine profile` run, or of what a translated run interpreted, when the guest exits, through `wasi:filesystem` (`cargo xtask build --profiler` builds it into `target/profiler/`) |
| `binder` | Linux's binder driver and binderfs in the personality (`wasmshim-linux`'s `binder`; [binder.md](binder.md)); `cargo xtask build --binder` builds it into `target/binder/` |
| `selinux` | SELinux in the personality (`wasmshim-linux`'s `selinux`; [selinux.md](selinux.md)), alone or with `binder`; `cargo xtask build --selinux` builds it into `target/selinux/`, `--binder --selinux` into `target/binder-selinux/` |
| `drm` | the DRM display in the personality (`wasmshim-linux`'s `drm`), and `--drm` and `--display-out`, which write through `wasi:filesystem`; with the others or alone, `cargo xtask build --drm` builds it into `target/drm/` (`--binder --selinux --drm` into `target/binder-selinux-drm/`) |
| `bpf` | bpf(2) and the bpf file system in the personality (`wasmshim-linux`'s `bpf`; [bpf.md](bpf.md)): maps, BTF and programs loaded and pinned, cgroup programs run at their socket hooks; with the others or alone, `cargo xtask build --bpf` builds it into `target/bpf/` (`--binder --selinux --bpf` into `target/binder-selinux-bpf/`) |
| `netfilter` | nfnetlink_log's configuration in the personality (`wasmshim-linux`'s `netfilter`; [personality.md](personality.md#sockets)): log groups bound and kept, nothing logged; with the others or alone, `cargo xtask build --netfilter` builds it into `target/netfilter/` (`--bpf --netfilter` into `target/bpf-netfilter/`) |
| `evdev` | input devices in the personality (`wasmshim-linux`'s `evdev`; [personality.md](personality.md#input-devices)), and `--touch`, `--keys` and `--input`; with the others or alone, `cargo xtask build --evdev` builds it into `target/evdev/` |
| `checkpoint` | saved machines: `--checkpoint-out` and `--restore`, which read and write through `wasi:filesystem` ([below](#saved-machines)); with the others or alone, `cargo xtask build --checkpoint` builds it into `target/checkpoint/` |

**The profiling node.** The node's contract is WASI plus `linux:host`, and the plain node
writes nothing but its standard streams. A profile is tooling output, so it leaves through a
build of its own: `profile-out` adds the `wasi:filesystem` imports and the one write, after the
guest has exited and after `--stats` (so it changes no guest-visible time or count). The write
uses positional `write` calls (the `wasip2` bindings), not `std::fs`: std writes through an
output stream, which wasmtime finishes on a pool thread, and a one-thread host with a virtual
clock (`wasmshim-run`) cannot tell that wait from a deadlock. A failed write is a node failure
(exit 125); a node failure before the guest exits (a deadlock, a bad option) writes no profile.
Any `--engine profile` run with `--stats` prints `profile: pages=.. entries=.. heat=..`.
Rejected ways out:
an extra export or a `linux:host` interface (a WIT change, for tooling), the profile framed
into stderr (mixed with the guest's own stderr, which a guest could imitate), and the
filesystem import in the plain node (a way out every node would carry).

`build.rs` links the ahead-of-time translations from `LINUX_AOT_OBJ`, or an empty object when
the variable is unset or the crate is built as an embedder's dependency.

## The run loop

[`component.rs`](../../components/linux-node/src/component.rs), `run(ext: Rc<dyn NodeExt>)`:

```text
parse options; mount the image through the chunk cache; choose the frontend
Kernel::new(config after NodeExt::config), or --restore: Kernel::restore; NodeExt::attach
net: install SocketExt, attach the WASI provider; console: attach, spawn the stdin pump
NodeExt::start_devices
paused? NodeExt::park(Restorer), wait until NodeExt::restored()   restored? nothing   else Kernel::spawn
loop: console input -> NodeExt::before_run -> Kernel::run -> NodeExt::after_run
      -> --console-rate: drain what the line carried (a writer it frees runs at once)
      -> --checkpoint-at, -when, -on: the checkpoint, saved with --checkpoint-out
      Exited(status) -> stop;  Wait { until } -> wait for the deadline (or the line's), a socket, input
--stats; exit with the guest's status (run_program: answer it)
```

Waiting arms a WASI `wait-until` timer and never cancels it (a timer that fires late causes one
spurious wake-up). Socket pumps and the console pump are async tasks inside `run` that wake the
loop through a level-triggered notifier.

### Saved machines

With `checkpoint`, a run saves its machine and a later run starts from it
([checkpoints.md](checkpoints.md) for what the machine's part holds). The trigger is the
embedder's: a time on the node's clock (`--checkpoint-at`), or a file the embedder makes when it
judges the machine ready (`--checkpoint-when`; the instant is then the embedder's, so a run is
replayed up to it and not past it), or a text the guest writes (`--checkpoint-on`: the guest's
instant, so with input at virtual times the save is the same at any host speed). A guest that
waits with no timer of its own (a shell reading its next line, a server in `accept`) is woken for
the save's time and for each look for the file, so either trigger comes at its instant however
long the guest would sleep. A machine that exited or rebooted is not saved: a run told to save
that ends with nothing saved says so on a `checkpoint:` line, and with `--checkpoint-stop` fails. After each
kernel run the node checks the trigger, takes the checkpoint (`Kernel::checkpoint`), puts in its `meta` the machine it was made for and the
run's own state, and writes it deflated to `PATH.partial` as it is encoded, 16 MiB at a time,
then renames it over `PATH`, so an embedder that waits for `PATH` never reads half of it; a
restore keeps the pages deflated until it loads them ([checkpoints.md](checkpoints.md), "What a
save and a restore hold"). Each step has its `checkpoint:` line, with the node's own memory (its
linear memory, the most it has held) before the save, after it and once a restored machine is
back: under a virtual clock the node's own times read 0, and the host's are between the lines.
The run goes on, or with `--checkpoint-stop` ends.

The machine a checkpoint is made for ([`checkpoint.rs`](../../components/linux-node/src/checkpoint.rs))
is the personality's features, the image (`--image-id` and its size) and every option that
shapes the machine: `--memory`, `--disk`, `--ns-per-insn`, `--quantum`, `--drm`, `--touch`,
`--keys`, `--hostname`, the three `--kernel-*`, `--cmdline`, `--bootconfig`, `--iface`,
`--host-loopback`. `--restore` reads the file, refuses a body of another version and a machine
that differs, naming each difference with the snapshot's value and this run's
(`memory (the snapshot's 3221225472, this run's 5368709120)`), and builds the machine with
`Kernel::restore` in place of `Kernel::new`. It then hands the sockets back, takes the display
and the input devices from the restored machine instead of attaching them (an `--input` script
adds its steps, timed from the restore), sets `SHIFT` so the node's clock reads the saved
instant and `WALL_SHIFT` so its wall clock reads the saved wall time (`wall` in the `meta`: under
a real clock a restored machine's wall clock goes on from the save, as a machine resumed without
a time service would, not from the host's; under `wasmshim-run`'s virtual clock the two agree), and puts the host's randomness where the saved run's stood.

**Randomness.** The guest's random bytes are the host's, one `get-random-bytes` call of the size
the guest asked for each, as in a run without checkpoints: the same `--seed` gives the guest the
same bytes whether or not the node was built with `checkpoint`. The node counts the bytes drawn.
Wasmtime makes each byte of `get-random-bytes` by one draw of its generator, whatever the calls'
sizes, so its stream stands where that count says: the checkpoint keeps the count, and a restore
draws as many (1 MiB a call) before the guest runs. Under `wasmshim-run` with the same `--seed`
the restored guest reads what the saved run's would have. Machines restored from one checkpoint
share the rest of the machine's state (its programs' own generators among it).

Not chosen: the node's own seeded generator in place of the host's (the host's randomness is
the guest's under a real wasmtime); blocks of 4096 bytes drawn ahead and handed out in order,
which made the count independent of how a host turns its generator into bytes but gave the guest
other bytes than a run without checkpoints for the same seed (recorded runs no longer replay, and
a boot met other values); and counting the words the guest asked for (wasmtime's stream moves by
bytes).

### Pacing under a real clock

Most deadlines `Kernel::run` returns are the charge of the quantum just run
([substrate.md](substrate.md), "The scheduler"). Under a real clock translated code can finish
a quantum before its charge is paid, and the deadline is then microseconds ahead. A host timer
for it sleeps for the host's timer granularity instead: under wasmtime on Windows such waits
took 9.4 ms on average, half the wall time of translated runs. So the loop decides how to wait
in `pause` ([`lib.rs`](../../components/linux-node/src/lib.rs)):

- a due deadline: a yield (let the host and the pumps run, then `Kernel::run` again);
- under a real clock, a deadline at most `SHORT_WAIT_NS` (1 ms) ahead: a yield too, again and
  again until it is due, so the guest keeps the pace `--ns-per-insn` sets without oversleeping;
- any other deadline: a host timer, as before; no deadline: wait for input, sockets, devices.

The node tells the clocks apart without asking the host (`ClockKind`): a virtual clock
(`wasmshim-run`'s, the page's) moves only while every task of the node waits, so a clock that
moved across one `Kernel::run` is taken as real. Until then, and always under a virtual clock, the
node waits exactly as it did before, so deterministic hosts see the same deadlines, retired
counts and virtual times. The guess is checked at each yield it causes: if the clock has not
moved across a yield for a deadline still ahead, it does not run by itself, and the node takes
it as virtual for the rest of the run and waits on host timers, as before. On a host whose clock
moves while the node computes but stands still while it yields (a clock charged per host call,
or by fuel), the node therefore yields once and then behaves as it always did; it cannot spin on
a clock that stands still. The verdict is not undone by a later run that sees the clock move,
which would let such a clock creep to each deadline one run and one yield at a time. A real
clock too coarse to move across a yield loses the yields the same way, and nothing else. The cost under a real clock is the
host thread yielding instead of sleeping for at most 1 ms at a time; a guest that sleeps in
steps of less than 1 ms (polling) now keeps its host thread busy for them.

Measured under a wasmtime embedder with real clocks (Windows), Claude Code 2.1.336 translated
from a profile. With the default `--ns-per-insn 1`, the share of wall time spent outside Wasm went
from 45 % to 1.1 % for `claude -p` with a made-up key, and from 52 % to 3.3 % for an
interactive session: first screen, seven keys, `/exit`. `-p` went from 48 to 51 s to 17.5 and
17.7 s. In the sitting with the change, `--ns-per-insn 0` (no charge at all) took 17.1 and
17.5 s, with 1.8 to 2.0 % outside. `--help` took 2.21 to 2.35 s against 2.20 to 2.56 s. The
before figures are from an earlier sitting on the same machine.

### The console's line speed

`--console-rate BYTES` is what a serial console's line speed is. Without it the console takes
every write whole at the instant it is made: it is infinitely fast, which is where it departs
from any real terminal, and a guest that writes megabytes in one system call (toybox's `yes`
writes with large `writev`s; `cat /dev/zero`, `dd bs=4M`) moves them while the guest's clock
barely moves, since the CPU's pace (`--ns-per-insn`) bounds instructions, not bytes. With it,
the personality bounds the console's output at `CONSOLE_QUEUE` (4096) bytes
([personality.md](personality.md), "Terminals"), a writer blocks while they wait (a signal
ends the wait: `^C` stops `yes`), and after each `Kernel::run` the loop drains what the line
has carried by then (`ConsoleLine`, a token bucket: the rate, and a burst of 20 ms of it); while
output waits, the loop's deadline is when the line can carry the next of it, so the node's
clock moves on while a writer waits. Over any span of the node's clock the host gets at most a
burst plus the rate times the span. At exit, whatever still waits goes out at once. Off by
default: a node that does not ask behaves as before. On a deterministic host the bytes come out
at the same instants every run.

## Extension points

An embedder that needs more than the plain node depends on `wasmshim-linux-node` with
`default-features = false`, implements `NodeExt`, exports `wasi:cli/run` itself and calls
`wasmshim_linux_node::run`. Every hook defaults to the plain node's behaviour.

| `NodeExt` hook | For |
|---|---|
| `config(&mut Config)` | personality settings beyond the command line (again for a restored kernel) |
| `attach(&kernel, &opts)` | keep a handle to the kernel (a debugger, control calls) before anything runs |
| `socket_ext()` (`net`) | the provider's extras, as a `net::SocketExt` |
| `start_devices(&kernel, &loop) -> bool` | attach HID devices or framebuffers; `true` keeps the node waiting on device input when every thread blocks without a deadline |
| `before_run`, `after_run` | feed device input, take frames, between kernel runs |
| `paused()`, `park(Restorer)`, `restored()` | start without booting and wait for a restore |
| `drew_random(words)` | entropy accounting: called before each draw, 8-byte words rounded up per call, so a restore can position a seeded stream |
| `composed()` | `run` returns `Err(())` on failure instead of calling `exit`, which would end a whole composed component |
| `stop(&Stop, &mut StopTarget)` | the debugger ([debug-hooks.md](debug-hooks.md)) |
| `stdio()` | the program's standard streams as a `Stdio` of the embedder's: what it writes, what it reads (none by default), and with `--console` what is typed (the embedder wakes the loop when it has more); `None` is `wasi:cli`'s |

**Programs of the embedder's own.** `run` takes its command line from `wasi:cli` and ends the
component with the program's status. `run_program(ext, args)` is the same run with the command
line given and nothing exited: it answers the program's status (`128 + n` for a signal), and the
node's own failures (bad options, no image, a guest deadlock) as an `Err`. An embedder that runs
programs in answer to requests of its own (a device that runs one tool with fixed arguments, say)
calls it once per program, in the same instance; each call boots a fresh machine. Files that
outlive a program are the embedder's to seed in `attach` and read back in `after_run`, through the
kernel's `vfs`. Checked by
`crates/linux-run/tests/run_program.rs`: a test embedder (`components/run-program-check`) runs a
program of its own twice in one instance, then on a terminal with a line typed after it waits,
and meets the node's own failures as errors, under `wasmshim-run`.

`net::SocketExt` adds what `wasi:sockets@0.3` lacks: `abort` (RST) and `set_no_delay`,
`icmp_create` (unprivileged ping sockets), `interfaces` (what netlink reports, when no `--iface`
is given), and provider ids plus `reclaim_*` for checkpoints of
idle and listening sockets, and `resolve` (a name's addresses, for the DNS stub, below). Without
it an abort is a FIN, `TCP_NODELAY` is accepted and ignored, a ping socket is `EACCES`, socket
checkpoints are refused and the stub answers `SERVFAIL`.

## The DNS stub

A guest's resolver (musl's, glibc's, busybox's, toybox's) asks the nameserver its
`/etc/resolv.conf` names, over UDP port 53, and nothing in a node answers there: the image has
no resolver daemon, and a WASI host's own name lookup (`wasi:sockets/ip-name-lookup`) is a call,
not a server. With `--dns-stub 127.0.0.53` (and an image whose `/etc/resolv.conf` says
`nameserver 127.0.0.53`) the node plays the daemon that address names on a Linux machine
(systemd-resolved's stub listener):

- **The personality** only lets the provider claim the address: `Network::serves(addr, proto)`
  ([personality.md](personality.md#sockets)). A datagram to a claimed port of this host goes to
  the provider like one to another host; a guest socket bound there takes precedence; TCP to
  it is refused.
- **The stub**, [`dns.rs`](../../components/linux-node/src/dns.rs), is pure: it reads a query
  and builds the answer (`A`, `AAAA`, `NODATA`, `NXDOMAIN`, `SERVFAIL`, `NOTIMP`, `FORMERR`,
  `REFUSED`, `BADVERS`, `TC` past 512 bytes or the client's EDNS size, an OPT record echoed;
  its table of answers is in the module's docs). Any bytes give an answer or nothing.
- **The provider** (`WasiNet`) hands each query the guest sent to the stub's address to it
  instead of a WASI socket, asks the embedder's `SocketExt::resolve(name)` for the addresses,
  and queues the answer on the guest's socket from the stub's address. Nothing leaves the
  node. A wasmnet or wasmtime embedder answers `resolve` from `wasi:sockets/ip-name-lookup`;
  wasmnet's netstack resolves `.local` names by multicast DNS behind it.

The answer arrives as any provider event does, collected at the start of a kernel run, so its
timing and bytes follow the embedder's virtual clock. A socket with a lookup in flight cannot be
checkpointed. Where it departs from Linux: the stub is part of the node, not a guest process (no
`/proc` entry, no socket of its own in `ss`), it answers over UDP only (a truncated answer cannot
be fetched again over TCP; answers fit in 512 bytes unless a name has more than about 30
addresses), and it caches nothing (TTL 0). Not modelled: DNSSEC, other record types, reverse
lookups unless the embedder resolves the `arpa` name, search domains (the guest's resolver
appends them itself).

Not chosen: the stub in the personality (a protocol codec in the layer that models the kernel,
where on Linux a userspace daemon answers), and the node calling `wasi:sockets/ip-name-lookup`
itself (a new import of every `net` node; an embedder that wants it serves `resolve` from it).

**Paused start.** `park` receives a `Restorer`: the `Rc<RefCell<Kernel>>` to replace, the loop
to wake, and `make()`, which mounts a fresh image and builds a frontend and configuration. To
resume, the embedder builds the machine with `Kernel::restore` ([checkpoints.md](checkpoints.md)),
replaces the kernel inside the `Rc`, attaches the network again (`set_network` with
`net::WasiNet::new(shared)`, then `reattach_network`), sets the thread-local `SHIFT` to the
saved instant minus the host's current monotonic time, makes `restored()` return true and
calls `shared.wake.notify()`.

## `wasmshim-run`, the reference embedder

[`wasmshim-run`](../../crates/linux-run/src/main.rs) runs a node under wasmtime: `wasmshim-run
[--image TAR] [--seed N] [--no-cache] [--quiet] [--fuel] [--sample US [--sample-out FILE]]
[--profile-out FILE] [--display-out DIR] [--checkpoint-dir DIR] [--disk-load NAME=FILE]... NODE.wasm [NODE ARGS...]`. Its clocks are virtual
(monotonic from 0, wall clock from 2026-01-01T00:00:00Z) and jump to the next timer whenever the
node waits; every `wasi:random` stream is a splitmix64 generator from `--seed` (default 1);
`--image` serves the tar as blob `rootfs`. It prints a timing line on stderr unless `--quiet`.

`--profile-out FILE` keeps the profile of a profiling node's `--engine profile` run: the node
gets a fresh empty directory next to `FILE`, preopened as `/profile-out` (no other host
directory), and the option `--profile-out /profile-out/profile` ahead of its own; after the
run the file moves to `FILE` and the directory is removed. No file is a failure (exit 125).
The guest sees none of this: its file system is the image.

`--display-out DIR`, for a node built with `drm` and run with `--drm`, makes `DIR` if it is missing,
preopens it as `/display-out` and gives the node `--display-out /display-out/display.ppm`: the
display's latest picture is there as the run goes and after it.

`--checkpoint-dir DIR`, for a node built with `checkpoint`, makes `DIR` if it is missing,
preopens it as `/checkpoint` and gives the node `--image-id sha256:<hex>,seed=<n>`, the SHA-256
of the `--image` file (about a second for 2 GB) and `--seed` (a restore goes on with the saved
run's randomness only under its seed): the node's `--checkpoint-out`, `--checkpoint-when`
and `--restore` name files in `/checkpoint`. `cargo xtask checkpoint` checks the two together
on the toybox image: a restored run prints what the saving run printed after the save and
retires the same instructions, twice the same, and the same on the translated node; another
`--memory` and another image are refused; a machine holding 960 MiB of private pages is saved
and restored within the node's memory bounds ([checkpoints.md](checkpoints.md), "What a save and
a restore hold"); and a restored machine reads the file `--disk-load` hands it.

`--disk-load NAME=FILE` (repeatable) preopens `FILE`'s directory, read only, as
`/disk-load/<n>` and gives the node `--disk-load NAME=/disk-load/<n>/<file>`.

The guest's stdout and stderr are written through to the process's as they are produced. Its
stdin is the process's, for a console (`--console`) and for a plain program alike, delivered one
line at a time (at most 64 KiB) and only when the node can do nothing else: every timer has
fired and every task waits. So piped input replays exactly (the same bytes at the same virtual
times, however fast they arrive), and a guest that waits for input with a timeout always sees
the timeout first ([`stdio.rs`](../../crates/linux-run/src/stdio.rs)).

Compiled components are cached under `wasmshim/compiled` in the user's cache directory (or
`$LINUX_RUN_CACHE`) and loaded back as trusted native code (wasmtime checks only the header and
configuration): keep that directory private. Nothing prunes it; it is safe to delete.

`wasmshim-run` links `translate:jit` and declines every call (`unsupported`,
[`jit.rs`](../../crates/linux-run/src/jit.rs)), so a node built with `jit` runs there with what
was translated ahead of time and the interpreter for the rest. wasmtime gives a host no handle
on a component's memory and table, which serving the import would need, and nothing a guest
observes depends on the tier: `wasmshim-run` is the reference a host that serves it is
compared with.

## The engine in the host

A node built with `engine-link` runs guest code in the two-tier engine as a core module beside
it: the node hands the module to the host once (`open`) and drives it one call of the engine core
ABI at a time (`call`; `wasmshim_cpu_remote::service`), its CPUs, address spaces and memory
objects being `wasmshim_cpu_remote`'s clients. `wasmshim-run` serves the link with
`wasmshim_wasmtime::EngineInstance` ([`link.rs`](../../crates/linux-run/src/link.rs)) in a store of
its own, and compiles what the engine's run-time tier translates, which no host can do against a
component's own memory. The compiled module is cached as the node's artifact is. The runner never
learns the guest ISA.

Nothing a guest observes changes: the engine retires the same instructions, so a run gives the
same output, retired count and virtual time as with `--engine interp` in the same node, twice
alike. `--stats` adds a `link:` line (the engine's split of instructions, its tier's work and
the link's calls, and the dispatcher's counters by cause, `service::CAUSES`: returns from
translated code to continue elsewhere by what the target was (`exit-jumps-*`; an absent target
with no translation is a branch target no translation covers), misses in translated code's
software TLB (`tlb-fills`), translations dropped, most for a moved code version
(`regions-dropped`), and with `step-stats` the steps by class (`steps-*`)); `--stats-every` a
`link:` line per tick (translated, interpreted, calls so far and since the last tick); `wasmshim-run` prints the calls it served, by service, the time inside
them and the module's compile. `--trace-fds` works as in the other engines, its stack walks
included (registers and memory are read through the client).

What each call costs is the link's tax: about 1 µs on a desktop host (the component boundary
with its lists, and the call into the engine's store), and a system call that reads guest memory
takes one call more per buffer, unless the run carried it: a run that stops at a system call
brings back up to 512 bytes at its second argument (a buffer, an `iovec` array, a path), within
its page, and reads that lie in them are answered in the node until a call or a write may have
changed them. Writes are held back where they cannot fail: a write to a page
that a write reached since the address space's mappings or permissions last changed (an engine
refuses a write only for those) waits in the client, up to 64 KiB, and goes with the next call,
as the input of the next run (`service::RUN`) or before any other call (`service::WRITES`); the
engine applies them in order before it does anything else, so every call sees memory as the
guest would: a write after the first to a page costs no call of its own. `dd bs=1` (200,000
system calls) takes 1.5 calls each and runs 2.9 times as long as in the node's own interpreter
with the tier off, 2 times with it on; md5sum of 1 MiB, 15 % longer with it off and 5 times
faster with it on. `--stats` counts the writes held back (`link-held-writes`) and the reads the
runs carried (`link-carried-reads`). Whether accesses ignore an address's top byte, which the
personality turns on and off around each system call of a thread that uses tagged addresses, is
kept by the client and sent only before an access that depends on it: two calls a system call
before, at most one now, and none for a call that touches no memory (an init boot's first
110 ms: 154,858 calls, then 84,708). `--stats` also gives the engine's and the node's memory
(`engine-memory-mib`, `node-memory-mib`: each linear memory's size, the most it has held; the
engine's is at most 4 GiB), and `--stats-every` every counter on each `link:` line, and its
`interpreted:` line from the engine's own count by code page (`INTERPRETED_PAGES`, each address space by its handle).

When it opens its engine the node asks which version of the services it speaks
(`service::VERSION`, `abi::VERSION`) and refuses to run with one that is not its own, saying
both. A service the engine does not know is answered `abi::UNKNOWN` and the service's number,
never an empty reply, and the node stops naming it.

A mapping of a file is filled as in the node: the engine maps a source of its own
(`service::MAP_SOURCE`, a memory object's first pages likewise) and, when an access first wants
one of its pages, stops the call short (`abi::WANTED`, a run `run_kind::WANTED` with what it
retired so far); the client reads the page from its source, gives it (`service::SOURCE_PUT`) and
makes the call again, a run with the rest of its budget, so the guest sees one run: the same
instructions retired at the same virtual time, an exclusive monitor kept. The engine keeps what
it was given (a page, or the source's failure to give one) until the outermost call that wanted
it is done and the client says so (`service::SOURCE_SETTLE`): a call made again may read a page
more than once (a memory object over a file reads its page, then writes it, when the file is
truncated inside a page; every load from a page of a shared mapping the object does not hold
reads the source), and a source may itself read an engine object to give its page. A page
wanted again right after it was given would be a call that makes no progress: the node stops
with a message naming the page, the source and the call, rather than spin. A page of a file
that does not change is named by where its bytes are (`PageSource::key`) and given by its name
first: the engine keeps one copy of it while an address space holds it, as the node shares a
library's pages between processes. Address spaces list their pages in the engine
(`service::LIST`, a MiB of records a call: `userfaultfd`, copies between processes), and the
counts of `/proc/meminfo`, `sysinfo` and memory pressure are the engine's (`service::COUNTS`,
`Frontend::memory_counts`); the kernel's budget for decoded code (past 3,072 pages, every other
process's is given back) counts and trims the engine's (`service::CODE_CACHE`, `service::TRIM`),
whose memory also holds the guest's. `--stats` counts the pages given (`link-pages-given`) and those the
engine held already (`link-pages-shared`).

Not yet over the link: the debugger's instruction, pc and watch stops (`RemoteCpu` has no
`DebugCpu`; a debugging run uses `--engine interp`), and saving a checkpoint (refused in words). A checkpoint another node saved is restored into the engine
(`--restore` with `--engine link`): each page a restore makes one frame of (pages a `fork` left
shared, a file's clean pages) goes over once and every address space given it holds that one page
(`service::SET_FRAMES`, a MiB of records a call; a file's page by its name too, so the engine
shares it with the page it holds under that name, as a restore in the node shares it with the
file's), a memory object's pages go in bulk
(`service::SHARED_WRITE_PAGES`) and the page-table leaves are listed and made there
(`service::TABLE_LEAVES`, `service::MAKE_TABLE_LEAVES`), so the restored guest's memory counts
are the saved ones (`cargo xtask checkpoint`).

## Limits

- `--engine profile` keeps the whole profile in memory until the guest exits; a run that never
  exits (a server) leaves a profile only to an embedder, which reads it with
  `wasmshim_linux_node::profile()` at any time.
