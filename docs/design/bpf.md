# bpf(2) (`crates/linux-bpf`)

bpf(2)'s objects as a loader and its consumers see them, behind the `bpf` feature: maps and their
elements, BTF, programs checked and translated at load, the bpf file system that pins them, and
the settings under `/proc/sys`. No program runs: every attach is refused.

## Turning it on

The personality's feature `bpf` (`wasmshim-linux`), and the node's of the same name; `cargo xtask
build --bpf` builds a node with it, alone or with the others (`--binder --selinux --bpf` into
`target/binder-selinux-bpf/`). Without it `bpf` is `ENOSYS`, `mount -t bpf` is `ENODEV`, and the
settings below are not there.

## The crate

[`wasmshim-linux-bpf`](../../crates/linux-bpf/src/lib.rs) depends on nothing but
`wasmshim-linux-abi`, is `no_std` with `alloc` and has no unsafe code. It has no I/O: it reads and
writes the caller's memory, finds a descriptor's object and asks who is calling through an `Env`
the personality supplies. One `Bpf` holds:

- the objects, each with its id (one id space per kind, given cyclically from 1 to `i32::MAX`),
  its references and its label;
- `command(cmd, attr, size, env)`, the system call's work. It answers with a number, a new
  descriptor's object, or a pin to make or a path to look up, which the personality carries out
  in its file system;
- `hold` and `release`. A release that takes the last reference frees the object and lets go of
  what it held (a program's maps and BTF);
- `attach_socket`, the socket options' way into the one attach place;
- `mmap` and `poll` of a descriptor: for a ring buffer, the pieces of its memory a mapping is made
  of and what its two positions make `poll` report (the memory itself is the personality's);
- the three settings;
- `encode` and `decode` for checkpoints.

Nothing in it panics on a caller's input. What a caller sizes is bounded before anything is
allocated:

- an attribute at most a page;
- a program at most 1,000,000 instructions;
- function and line records at most one for each instruction, with only their known fields kept;
- a BTF at most 16 MiB;
- room under the limit is asked for before a load reads what it will be charged for.

Its tests are laws over random sequences of commands. After every command:

- each object's references are those its descriptors, pins and other objects hold;
- each charge is what its object holds;
- a command that fails leaves the objects as they were.

Bytes round trip canonically, and every changed or random byte is refused or read without a
panic. Random programs never panic, and those taken read back. One test fills maps of the smallest
elements to the limit and counts, through a counting allocator, what they hold against what they
were charged.

## Commands

| Command | Here |
|---|---|
| `MAP_CREATE`, `MAP_LOOKUP_ELEM`, `MAP_UPDATE_ELEM`, `MAP_DELETE_ELEM`, `MAP_GET_NEXT_KEY`, `MAP_FREEZE` | As Linux's for the map types below |
| `PROG_LOAD`, `BTF_LOAD`, `PROG_BIND_MAP` | Checked and kept |
| `OBJ_PIN`, `OBJ_GET` | In a bpf file system; `BPF_F_RDONLY` and `BPF_F_WRONLY` for `OBJ_GET` |
| `OBJ_GET_INFO_BY_FD` | Maps, programs, BTF |
| `{PROG,MAP,BTF}_GET_NEXT_ID`, `{PROG,MAP,BTF}_GET_FD_BY_ID` | With `CAP_SYS_ADMIN` |
| `RAW_TRACEPOINT_OPEN`, `PROG_ATTACH`, `LINK_CREATE` | Taken to the attach place, which refuses: below |
| `PROG_DETACH` | `ENOENT`: nothing is ever attached |
| `PROG_TEST_RUN` | `EOPNOTSUPP`: nothing runs a program |
| every other | `EINVAL`, as a command the kernel does not know |

The attribute follows Linux's size rule: one shorter than this kernel's is read as zeros past its
end. One longer must be zero past it, or the call is `E2BIG`. So is one past a page.

### Maps

- **Array, per-CPU array, hash, per-CPU hash:** made, written, read, walked and frozen as Linux's
  are.
  - Elements are kept as they are written. An array's element never written, or written all
    zeros, reads as zeros.
  - A hash is walked in the order of its keys' bytes. Linux's order is its hash table's.
  - Per-CPU values are one slot of 8 bytes for each possible CPU, and there is one (sysfs says
    `0`).
  - Sizes, as Linux 6.12 answers: a hash's (and an LRU hash's) key and value together at most
    4 MiB less 49 bytes (`E2BIG` past it); a per-CPU hash's key at most 4 MiB less 57, its value
    32 KiB.
- **LRU hash:** a hash that, full, takes a new key by letting go of the element written longest
  ago.
  - A use is a write: making an element and writing it again. A lookup by `bpf(2)` is not a use,
    as in Linux.
  - The order is exact, and the same on every run. Linux keeps an approximate one and promises
    none. It lets go of several elements at once: on the reference, the first new key past a
    full map of 8 took 2 of the oldest, of 64 took 16, of 1024 took 128. Here exactly one goes.
  - `BPF_F_NO_PREALLOC` is `ENOTSUPP` (524), as Linux 6.12 answers.
  - `BPF_F_NO_COMMON_LRU` gives each possible CPU a list of its own: `max_entries` is rounded
    up to a multiple of the CPUs, and a CPU's writes fill its own list. There is one CPU here,
    so one list of `max_entries`.
  - Walked in the order of its keys' bytes, as a hash is.
- **LPM trie:** keys of `prefixlen` (host order) and 1 to 256 bytes of data, needing
  `BPF_F_NO_PREALLOC`.
  - A lookup answers the value of the longest prefix that matches the key's first `prefixlen`
    bits; one past the largest `prefixlen` matches nothing (`ENOENT`).
  - An update or a delete names a prefix exactly; a `prefixlen` past the data's bits is
    `EINVAL`. A key of the same prefix replaces the element, and the bits past the prefix are
    kept as last written: a walk gives them back.
  - A value at most 4 MiB less 296 bytes (`EINVAL` past it, as Linux 6.12 answers).
  - `BPF_NOEXIST` and `BPF_EXIST` are honoured. A full trie refuses a new prefix with `ENOSPC`
    and takes a write of one it holds.
  - Walked as Linux walks it: each subtree before its root, the side of a 0 bit first, so a
    longer prefix before one that covers it. A key not in the trie walks from the first.
- **Socket and task storage, devmap hash:** made and held. Their element calls are `EOPNOTSUPP`.
- **Ring buffer:** made, mapped and polled. Its element calls are `EINVAL`, as Linux's are for a
  ring buffer. No program runs, so nothing produces into it: it stays as empty as its reader's
  consumer position says (below).
- **Kernel log:** the first map of each held type made says so there, once: "bpf: a map of type N
  (name) was created; its elements can't be used here". A ring buffer, which has no elements on
  Linux either, says nothing.
- **`mmap` of a ring buffer**, as Linux 6.12 answers:
  - The file is the ring's memory laid out as Linux lays it out: the consumer position's page at
    offset 0, the producer position's page at one page, the data at two pages, and the data again
    right after it, so a record that wraps reads as one run of bytes. A fresh ring's pages are
    zeros: both positions 0, empty.
  - A writable mapping is the consumer's page alone, offset 0 and one page; any other writable
    mapping is `EPERM`. A mapping made read-only can never be made writable (`mprotect`,
    `EACCES`); one made writable may be made read-only and writable again.
  - A private mapping is `EINVAL`, and so is one past the data's second copy.
  - A descriptor not opened for reading maps nothing (`EACCES`); one not opened for writing
    refuses a writable mapping (`EACCES`) and a read-only one (`EINVAL`).
  - The memory is the kernel's, one object for each ring that every mapping shares, as
    selinuxfs's status page is. It is the map's: it lives as long as the map, so what the consumer
    wrote is there for the next mapping after every mapping is gone, and goes when the map is
    freed. A mapping holds the ring buffer, as Linux's does: with its last descriptor and pin
    gone, the map is still listed and found by its id while a mapping is left, and freed after
    the last one goes. A mapping does not say when it goes, so this is settled when a
    description or pin of an object goes, before each bpf(2) command and before each
    checkpoint, which is where whether a map lives can be seen.
- **`mmap` of anything else:** an array made without `BPF_F_MMAPABLE` `EINVAL`, as Linux; every
  other map (an mmapable array among them) and every program and BTF `ENODEV`.
- **`poll`:** a map other than a ring buffer reports `EPOLLERR`, as Linux. A ring buffer is
  readable (`EPOLLIN | EPOLLRDNORM`) while the producer position in its memory differs from the
  consumer position, and reports nothing else. Both are words its reader may have written to
  anything (the consumer's page is the reader's to write; a checkpoint's bytes hold both), so they
  are read as untrusted: a difference taken with wrapping, nothing derived from them, any value
  taken. `epoll` asks the same.
- **Every other type:** `EINVAL`, as unknown.

### Programs

Program types:

- taken: socket filter, kprobe, sched cls, sched act, tracepoint, cgroup skb, cgroup sock,
  sock ops, raw tracepoint, cgroup sock addr and cgroup sockopt, with the expected attach types
  their loads name;
- `EINVAL`: types that need the kernel's own BTF (tracing, LSM, extension, struct ops) and
  `syscall` programs. There is no `/sys/kernel/btf/vmlinux`, as on a kernel built without it.

A program is not proved safe, as Linux's verifier proves one. It is checked for structure:

- every opcode known and registers in range;
- jumps and calls inside the program, subprograms whole;
- 64-bit loads whole, their map references naming maps (at most 64 a program, `E2BIG`);
- helper numbers known at 6.6;
- the last instruction an exit or a jump back.

A program Linux's verifier would refuse for what it proves (a path, a bound, a helper a type may not
call) may load here. It can never run.

A refusal's log, when one is asked for, is this kernel's own words.

**The translation.** A program is translated at load into the form this machine would execute:
records of 16 bytes with jump targets and map references resolved. Its size is what
`jited_prog_len` reports. **The translation is not machine code, and nothing runs it yet.**

- `net.core.bpf_jit_enable` reads 1 and refuses 0 (`EINVAL`), as a kernel that always
  translates does (Linux 6.12 built otherwise takes 0). Nothing runs a program either way, and
  a 0 would have to make `jited_prog_len` 0.
- `jited_prog_insns` and `xlated_prog_insns` give their lengths and no bytes: Linux's answer to
  a caller that may not see raw kernel addresses. Linux 6.12 gives root the bytes of both at
  `kernel.kptr_restrict` 0 and 1, and the instructions (`xlated`) at 2 as well.
- A caller without `CAP_BPF` (or `CAP_SYS_ADMIN`) gets the lengths as 0 (gk).
- The translation is not saved in a checkpoint. It is made again on restore, which also checks
  what was loaded.

### Attaching

Every way of attaching a program asks one place, `attach::admit`. Its list of attach points that
exist here, `ATTACHABLE`, is empty. **The translation is not machine code, and nothing runs it
yet: no program is attached anywhere.** So:

| Asked | Answer |
|---|---|
| A point that does not exist here (a tracepoint name) | `ENOENT`, as a kernel without that event |
| A hook that exists here and would run the program (cgroup hooks; `SO_ATTACH_BPF` and `SO_ATTACH_REUSEPORT_EBPF` on a socket of any family) | `EOPNOTSUPP` |
| A program of the wrong type for the hook | `EINVAL` |

## The bpf file system

- Each `mount -t bpf` is an instance of its own, under `/sys/fs/bpf` (sysfs has the empty
  directory) or anywhere else. Its root's mode is `mode=` (octal, 0777 by default) with the
  sticky bit. `/proc/mounts` shows the option when it is not 0777. `statfs` gives
  `BPF_FS_MAGIC`.
- It holds directories, symbolic links and pins. Making any other file there is refused:
  `open(O_CREAT)` and `mknod` with `EACCES`.
- A pin is a regular file of mode 0600 less the umask. Opening it is `EIO`; `O_PATH` works.
  Renaming it keeps it.
- `OBJ_PIN`:
  - finds its parent by the caller's walk, in the caller's mount namespace;
  - `EPERM` when the parent is not in a bpf file system, `EEXIST` when the name is taken.
- `OBJ_GET` of a file that is not a pin is `EACCES`. A pin's mode is kept and, as every file's
  here, not enforced.
- An object lives while a descriptor or a pin holds it. A pin lets go when its last name goes
  (unlink, or the unmount of its instance) and no open file keeps its inode.
- It keeps no extended attributes: every name is `EOPNOTSUPP` to set, get and remove, as on
  Linux 6.12. With SELinux the label is read all the same, and listed.

A descriptor of an object:

- is an anonymous inode (`anon_inode:bpf-map`, `bpf-prog`, `btf` in `/proc/<pid>/fd`), close-on-exec
  as Linux makes them;
- is shared by `dup`, `fork`, `SCM_RIGHTS` and binder as any description is;
- answers `read` and `write` with `EINVAL`, `lseek` with `ESPIPE`.
- takes `fcntl` and `flock` locks on the one anonymous inode every descriptor without a file of
  its own shares ([personality.md](personality.md#files-and-the-vfs)): a lock on a range through
  one map's descriptor meets a lock on that range through another's.

## Who may

- `kernel.unprivileged_bpf_disabled` is 2 at boot, takes 0, 1 and 2 from a writer with
  `CAP_SYS_ADMIN`, and once 1 stays 1. While it is not 0, `MAP_CREATE` and `PROG_LOAD` need
  `CAP_BPF` (or `CAP_SYS_ADMIN`). Every other command goes by the descriptor it is given or the
  capability it asks for itself.
- With it 0, a caller without capabilities may make arrays, hashes and ring buffers, and load
  socket filters and cgroup skb programs.
- Network program types also need `CAP_NET_ADMIN`, tracing ones `CAP_PERFMON`. BTF needs
  `CAP_BPF`, and the id commands `CAP_SYS_ADMIN`.
- `net.core.bpf_jit_kallsyms` is 1 at boot and takes 0 and 1. No symbol is listed either way:
  there is no `/proc/kallsyms`. `net.core.bpf_jit_harden` is not there.
- With SELinux (both features), the class `bpf`:
  - `map_create` and `prog_load`: the caller against itself;
  - `map_read` and `map_write` (as asked) for a map, `prog_run` for a program: whenever a
    descriptor of one is made for a process or sent to one through binder, checked of the holder
    against the object's label, its maker's;
  - the bpf file system's directories and pins are labelled by `genfscon bpf` by the path each
    is made at, its links as its root, and keep it through a rename; there is no relabel, and
    no other attribute ([selinux.md](selinux.md#labels));
  - a policy without the class decides as its `handle_unknown` says.

## Bounds

The kernel's `Limits::bpf_bytes` (256 MiB by default) bounds what the objects hold, charged when an
object is made, as Linux charges a map that allocates its elements at creation. Past it, `ENOMEM`.

- **A map** is charged for its elements at their most. Each element costs its key, its value in
  slots of 8 bytes, and 144 bytes for keeping it (`ELEM_COST`, a bound of this implementation).
  An LRU hash's element costs 288 bytes more and its key twice more (its place in the order of
  use), an LPM trie's 144 more and its key twice more (its prefix).
  Elements are stored only as they are written, so a large map costs little until it fills.
- **A program** is charged its instructions, translation, records and list of maps; each map
  `PROG_BIND_MAP` adds costs 8 bytes.
- **A BTF** is charged its bytes.
- **Objects:** at most 65,536 of each kind.

- **A ring buffer** is charged its size and 256 bytes at creation, once. Its memory (its two
  pages and its data) is the personality's, made at its first mapping and kept as long as the
  map; the substrate holds a page of it only once it is touched, so an empty ring costs its two pages at most.

The maps of the loaders seen declare about 16 MiB in all on these terms.

## Checkpoints

A body with the feature's bit (3) holds bpf(2)'s section after the DRM display's: the objects with
their ids, labels, elements, instructions and BTF, and the settings. It is written once they are
not a fresh machine's.

- A description of an object is a file kind of its own; a pin is a node of the file system.
- On restore:
  - the section is read as untrusted under the limit;
  - every program is checked and translated again;
  - each description and pin holds its object once;
  - one that names no object fails the load.
- After the section, the memory of each ring buffer mapped since it was made, by object,
  rising: whether a mapping holds the map, and the memory as a memory object (by identity: its
  mappings, kept with their address spaces, share it). On restore each must be a ring buffer's
  memory of its size; one held holds its map once, as a mapping does, and the first settling
  lets go of a hold no mapping shares. What it holds is the guest's and is read as untrusted.
- A build without the feature refuses a body that holds the section, in words.
- Body version 22.

## Where it is not Linux's

- No program runs, and no attach is taken (above). A program is checked for structure, not
  verified.
- The held map types' elements, and `mmap` of an mmapable array.
- A ring buffer's mapping that takes the data's second copy is two mappings here: the first copy
  with the pages before it, and the second copy, which `/proc/<pid>/maps` shows as a line of its
  own whose offset is the data's (Linux shows one line). Every access, `mprotect` and `munmap`
  behaves as on Linux.
- `mprotect` adding `PROT_EXEC` to a mapping of a ring buffer is taken here; Linux refuses it
  (`EACCES`), though it takes a mapping made executable.
- `epoll` asks a ring buffer whether it is readable at every wait, so it reports what `poll` does.
  Linux's hears of a ring buffer only from a producer's wakeup: a reader that moves its own
  consumer position away from the producer's is told so by `poll` and not by `epoll` there. No
  producer runs here, so no wakeup is ever sent.
- A ring buffer of 256 MiB is past the default limit of `bpf_bytes` here (`ENOMEM`); Linux 6.12
  on a machine of 2 GiB made one, and refused 1 GiB (`ENOMEM`).
- A ring buffer's memory is made at its first mapping and holds a page once it is touched; Linux
  allocates it whole at creation. Nothing a caller sees differs.
- A full LRU hash lets go of exactly the element written longest ago, one at a time; Linux's
  choice is approximate and takes several.
- An array's value past 4 MiB is `E2BIG` here; Linux 6.12 made an array of one value of 1 GiB.
- A map whose size Linux refuses with `E2BIG` before allocating it (an LRU hash of 2^31 entries,
  say) is refused here by the kernel's limit, `ENOMEM`.
- One possible CPU: a per-CPU value has one slot.
- A pin's owner and mode are kept and not enforced: no file's are in this kernel
  ([personality.md](personality.md#files-and-the-vfs)), and a pin is a file. So an ordinary
  user's `OBJ_GET` of a pin of mode 0644 without `BPF_F_RDONLY` is given a descriptor, where
  Linux says `EACCES`; once modes are enforced, pins are with them.
- A hash is walked in the order of its keys' bytes.
- `/proc/<pid>/fdinfo` does not exist.
- `BPF_F_PATH_FD`, `fd_array` and the index forms of a map reference, `syscall` programs, BPF
  tokens and links are not here (`EINVAL`).
- `SO_ATTACH_FILTER` (classic BPF) is accepted and ignored ([known-issues.md](../known-issues.md)).
- There is no `/sys/kernel/btf/vmlinux`. A loader built on libbpf fails to open an object whose
  programs relocate against the kernel's types (CO-RE) or need them (iterators): libbpf finds no
  kernel BTF and gives `ESRCH` ("No such process"), where a kernel built with
  `CONFIG_DEBUG_INFO_BTF` loads it. Such a loader goes on with its other objects.

## What it was written from

Written from these, with no kernel source read:

- bpf(2);
- the kernel's `Documentation/bpf/` (maps, BTF, the instruction set, `bpf_design_QA`);
- the uapi headers `linux/bpf.h` and `linux/btf.h`, for numbers and layouts.

What came from general knowledge and was not checked against a running kernel is marked "(gk)" in
the crate's documentation:

- the creation rules of each map type;
- the expected attach types;
- the capability each command needs;
- the program tag's hash;
- the id ranges;
- the SELinux hooks.

### Checked against Linux

A probe of these calls, run as root and as an ordinary user on Linux 6.12 (Debian, arm64) and
here, answers the same in all but the lines this note names as different:

- the attribute's size rules;
- each map command on arrays, per-CPU arrays and hashes, and the creation of a ring buffer;
- an LPM trie's creation, lookups, updates and their flags, deletes, the bits past a prefix, a
  full trie and the walk's order;
- an LRU hash's creation, its flags and what counts as a use;
- the largest key and value of each hash and of an LPM trie;
- the refusals of malformed programs and a map reference that names no map;
- a program's description;
- BTF;
- the bpf file system: pins, `OBJ_GET`, `statfs`, the mount's mode, a rename and a symbolic link;
- the descriptors' `read`, `write`, `lseek`, close-on-exec, name and `poll`;
- `kernel.unprivileged_bpf_disabled`: which commands an ordinary user is refused at 2, 0 and 1,
  the values it takes, and 1 kept once written;
- record locks on two descriptors of maps and of eventfds, on the same range.
- a ring buffer's sizes, its mappings (writable, read-only, private, of each piece, past the end,
  through descriptors of one access), `mprotect` of them, its fresh pages, the data mapped twice,
  `poll` and `epoll` as its consumer position is written ahead, far ahead, unaligned and to the
  largest word, and a map whose last descriptor is closed while it is mapped.

Where Linux takes a program (a cgroup attach, `SO_ATTACH_BPF`, a raw tracepoint, a test run), this
kernel refuses, as above.
