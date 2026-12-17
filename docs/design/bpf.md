# bpf(2) (`crates/linux-bpf`)

bpf(2)'s objects as a loader and its consumers see them, behind the `bpf` feature: maps and their
elements, BTF, programs checked and translated at load, the bpf file system that pins them, and
the settings under `/proc/sys`. Programs attached to a cgroup run where a socket is made, bound,
connected and released, where a UDP datagram is sent to an address and its source reported, and
where its options are got and set. Programs of packets and of TCP's segments are attached and never
run. Every other attach is refused.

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
- `run_hook`, the run of the programs attached for a group at a hook, with `attached` (the attach
  types a program that runs is attached for anywhere), `hook_rings` (the ring buffers they write)
  and `group_gone`;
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
| `PROG_ATTACH`, `PROG_DETACH`, `PROG_QUERY` | Of a cgroup: below |
| `RAW_TRACEPOINT_OPEN`, `LINK_CREATE` | Taken to the attach place; a tracepoint is `ENOENT`, and no link is made (`EOPNOTSUPP`): below |
| `PROG_TEST_RUN` | `EOPNOTSUPP`: a program runs at its hook only |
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
call) may load here. Run, it is checked at each step instead (below).

A refusal's log, when one is asked for, is this kernel's own words.

**The translation.** A program is translated at load into the form this machine would execute:
records of 16 bytes with jump targets and map references resolved. Its size is what
`jited_prog_len` reports. It is not machine code: `Bpf::run` executes it (below).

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

Every way of attaching a program asks one place, `attach::admit`. Its list of the attach points
that exist here, `ATTACHABLE`, holds a cgroup's hooks:

| Attach type | Program type | Here |
|---|---|---|
| `INET_SOCK_CREATE` (2) | cgroup sock | Runs at `socket()` (below) |
| `INET4_BIND` (8), `INET6_BIND` (9) | cgroup sock addr | Run at `bind()`, before it |
| `INET4_POST_BIND` (12), `INET6_POST_BIND` (13) | cgroup sock | Run at `bind()`, after it |
| `INET4_CONNECT` (10), `INET6_CONNECT` (11) | cgroup sock addr | Run at `connect()` |
| `UDP4_SENDMSG` (14), `UDP6_SENDMSG` (15) | cgroup sock addr | Run at a UDP send to an address |
| `UDP4_RECVMSG` (19), `UDP6_RECVMSG` (20) | cgroup sock addr | Run at a UDP receive that reports its source |
| `INET_SOCK_RELEASE` (34) | cgroup sock | Runs at a socket's last close |
| `GETSOCKOPT` (21), `SETSOCKOPT` (22) | cgroup sockopt | Run at `getsockopt` and `setsockopt` (below) |
| `INET_INGRESS` (0), `INET_EGRESS` (1) | cgroup skb | **Attached and never run**: no packet passes through this kernel |
| `SOCK_OPS` (3) | sock ops | **Attached and never run**: no TCP segment is made in this kernel |

A program of packets or segments is listed by `PROG_QUERY` and held as any attached program is,
and the first attach of each of these types since boot says so in the kernel's log ("... so it is
attached and never run"). Whatever it would count stays uncounted, and whatever it would drop
passes ([known-issues.md](../known-issues.md)).

Everything else is refused:

| Asked | Answer |
|---|---|
| A point that does not exist here (a tracepoint name) | `ENOENT`, as a kernel without that event |
| A hook that exists here and would run the program (a cgroup's `getsockname` and `getpeername` hooks; `SO_ATTACH_BPF` and `SO_ATTACH_REUSEPORT_EBPF` on a socket of any family) | `EOPNOTSUPP` |
| A program of the wrong type for the hook, or (socket, address and option programs) loaded for another attach type (seen for an option program) | `EINVAL` |
| `LINK_CREATE` for a cgroup hook that takes the program | `EOPNOTSUPP`: programs are attached by `PROG_ATTACH` here |

`PROG_ATTACH`, `PROG_DETACH` and `PROG_QUERY` (the module `cgroup`) follow the uapi header's
comment on the attach flags:

- The target is a descriptor of a directory of a cgroup2 file system (`EBADF` else). The
  personality gives the group and its ancestors (`Env::cgroup`).
- `PROG_QUERY` needs `CAP_NET_ADMIN` (`EPERM`). `PROG_ATTACH` and `PROG_DETACH` need no
  capability: whoever holds the program's descriptor and the group's may (Linux 6.12 seen;
  loading the program is what is guarded).
- With no flag, a group keeps one program, and no group below it may be given programs of the
  type afterwards (`EPERM`). With `BPF_F_ALLOW_OVERRIDE`, one program, which a group below may put
  its own in place of. With `BPF_F_ALLOW_MULTI`, up to 64 (`E2BIG` past it), each once
  (`EEXIST`).
- Attaching again with no flag or with `BPF_F_ALLOW_OVERRIDE` puts the new program in the old
  one's place; the same program again is taken. A group's flags must be given again as they are
  (`EPERM`, the same program or another).
- `BPF_F_REPLACE` with `BPF_F_ALLOW_MULTI` puts the program in the place of the one
  `replace_bpf_fd` names (`ENOENT` if it is not there); without `BPF_F_ALLOW_MULTI`, and both
  `ALLOW` flags together, are `EINVAL`, as is any other flag, `relative_fd` or
  `expected_revision` (gk).
- Whether a group may be given programs is said by the nearest group above it that has programs
  of the type. The groups below are not asked: a group above may be given a program with any
  flags while groups below it hold theirs, which they keep and run as before (Linux 6.12 seen).
- `PROG_DETACH` takes away the program `attach_bpf_fd` names. When that is no program of the type,
  it takes away the group's one program if the group allows no others, and is `EINVAL` if it
  does (seen). What is not there is `ENOENT`.
- `PROG_QUERY` gives the group's flags and its programs' ids, or with `BPF_F_QUERY_EFFECTIVE` the
  ids of the programs that run for it, in their order, and flags 0. Each program's flags are given
  where `prog_attach_flags` asks (`EINVAL` with `BPF_F_QUERY_EFFECTIVE`, gk). Fewer places than
  programs: the ids that fit, and `ENOSPC` (gk). `revision` and the link fields are not written.
- What runs for a group, and in what order: its own programs if it has any, then, going up, each
  group's programs if no group below had any or they allow more (`BPF_F_ALLOW_MULTI`). In the
  header's example (groups of programs A and B with `MULTI`, C with `OVERRIDE`, D with `MULTI`,
  E with `OVERRIDE`, F with none, each the child of the one before) an event in the last runs F,
  D, A, B, and E, D, A, B once F is detached.
- An attached program is held by its attachment. A group removed (`rmdir`) lets go of its
  programs.

### Hooks

The personality runs the programs at its hooks (`bpf_hooks.rs`), each by `Bpf::run_hook`:

- **`socket()`** of an `AF_INET` or `AF_INET6` socket: the programs of `INET_SOCK_CREATE`, before
  the descriptor is made. A refusal is the call's error and the socket is gone. The `mark`,
  `priority` and `bound_dev_if` they set are the socket's `SO_MARK`, `SO_PRIORITY` and
  `SO_BINDTOIFINDEX`. A local socket, an accepted one and a pair are no program's here. A socket
  that reaches another host is made here first, and given its half in the host's network later
  under the same cookie and group, so its creation runs the programs as any other's; one
  accepted from the host's network runs none, as an accepted socket.
- **`bind()`** of a TCP or UDP socket of `AF_INET` or `AF_INET6` (the hook of its family): the
  address programs before the bind, on the address asked for. The address and port they leave
  are bound. A bind program's answer of 2 or 3 is 0 or 1 (Linux's second bit skips the
  capability check of a low port; this kernel makes none). Then the post-bind programs, on the
  socket as bound; a refusal takes the bind back (the name, its port and any network half go)
  and is the call's error. A socket bound by `connect`, `listen` or a send runs neither.
- **`connect()`** of a TCP or UDP socket: the address programs, on the address asked for. The
  socket connects to what they leave.
- **A UDP send to an address** (`sendto`, `sendmsg`, `sendmmsg` with a name): the address
  programs, on the destination. The datagram goes to what they leave. A send without an address
  (a connected socket's) runs none. A source they set (`msg_src_ip4`, `msg_src_ip6`) is not
  taken: the datagram leaves from the socket's own address.
- **A UDP receive that reports its source** (`recvfrom` and `recvmsg` given room for a name):
  the address programs, on the source, which the caller is given as they leave it. They may
  only answer 1; any other answer refuses the call, the datagram taken (Linux's verifier refuses
  such a program at load).
- **The last close** of an `AF_INET` or `AF_INET6` socket: the release programs of its group,
  as the task that closed it by `close`, `close_range` or `dup3`, an exec or its exit (at
  an exit, as the process's first thread). Let go of another way (a descriptor in flight dropped
  with its message, a mount namespace's), as the kernel, pid and uid 0. They cannot refuse; a
  fault is said and the socket closed all the same. A socket whose group was never kept (below)
  runs none.
- **`getsockopt`**, of any socket (local, network and netlink sockets), after the kernel's own
  answer, as `Documentation/bpf/prog_cgroup_sockopt.rst` says. The programs see at most a page of
  the caller's buffer as the kernel left it, the length it wrote, and `retval`, the kernel's
  error or 0. They may change all three. A length past the caller's buffer, or past what they
  saw, is `EFAULT`. With a length of 0, or a buffer larger than a page and the length left as it
  was, the kernel's answer stands as it was written (Linux 6.12 seen for 0).
- **`setsockopt`**, of any socket, before the kernel's own. The programs see at most a page of
  the value and its length, and may change the level, the name, the value and the length. A length
  of -1 skips the kernel's own and answers 0. Past what they saw is `EFAULT`. With a length of 0,
  or a value larger than a page and the length left as it was, the kernel reads the caller's value
  and length, at the level and name the programs left (seen for 0).

At each hook:

- Every program runs, each on what the one before left. One that answers 0 makes the call's
  answer `EPERM` unless an error is already set; `bpf_set_retval` and an option context's
  `retval` set it to another.
- **A fault refuses the call.** A run that faults, reaches its bound or answers what its hook
  does not take (other than 0 or 1, but for those above) is a check that could not be completed,
  and is not passed. The call is `EPERM`, the context is put back as it was before the first
  program ran (an option's level, name, value and length; an address; a socket's mark), and the
  kernel's log says, once for each attachment, the program's name and id, the attach type, the
  instruction and what it did. What the programs wrote to maps before the fault stays written. A
  program attached by a service that faults is a finding about the service or this machine, not
  something to let through.
- The ring buffers the programs wrote wake their readers. A ring buffer's memory is made before
  the run if no mapping made it yet.
- **With nothing attached, a call pays one test.** Each hook tests one bit of `Bpf::attached`
  before anything else: no group is looked up, nothing is allocated, and the machine is not
  entered (a test counts the machine's entries and the sockets kept). The close of a socket tests
  whether any socket is kept. Without the feature the hooks are not built.

A socket's programs are its group's. Its group is the one its maker was in at `socket()` if a
program that runs was attached anywhere then. Otherwise it is the group of the first caller a
program ran for, kept from then on; Linux's socket keeps its maker's group in every case, so a
socket made before anything was attached and handed to a process of another group runs that
group's programs here and its maker's on Linux. (Keeping the group at every `socket()` would cost
every socket a lookup and an entry while nothing is attached.) A
group removed leaves its sockets' programs those of its parent, and lets go of its own; Linux
keeps a removed group's programs running for its sockets until they are gone. The group is let go
of at the socket's last close, with its socket storage.

A socket's fields as a program reads them: its cookie (the socket's object id, unique while the
kernel runs and never 0), family, type, protocol, and the local and remote addresses and ports it
has. `state` is 0 and `rx_queue_mapping` -1. A netlink socket's type reads `SOCK_RAW` (gk).

### Running

`Bpf::run` runs a cgroup program of one of three types on its context: a socket program
(`struct bpf_sock`), an address program (`struct bpf_sock_addr`) or an option program
(`struct bpf_sockopt`). The hooks call it through `Bpf::run_hook` (above). The machine is the
module `vm`, its helpers the module `helpers`, the contexts the module `ctx`.

No verifier runs before a program, so the machine checks every step as it is taken:

- A register holds a number, a pointer or a map. A pointer is a region and an offset. The regions
  are the context, the socket it names, a frame's stack (512 bytes), a map's element, a ring
  buffer's record and an option's bytes.
- A load or store goes through a pointer and must lie inside its region. In the context it must
  be a field at a width the field takes; a store also needs a field the attach point lets it
  write.
- A pointer may be moved by adding or subtracting a number. Two pointers of one region may be
  subtracted and compared, and a pointer compared with 0, which it never is. Anything else done
  with a pointer is a fault. So is reading a register before it is written.
- A pointer may be kept only in a whole, aligned stack slot. Reading part of one is a fault.
- Calls of the program's own functions keep `r6` to `r9` and get their own stack, at most eight
  frames deep. A function's address (`BPF_PSEUDO_FUNC`) and the old packet loads are faults.
- A run ends at its exit, at a fault, or after `MAX_STEPS` (1,000,000) steps. The steps bound
  the work, not only the instructions. Each of these is charged:
  - an instruction, one step;
  - each 8 bytes a helper reads, copies or makes (a key, a value, a record, socket storage);
  - a search of a map for a key, at a helper and at each load or store through an element: the
    key's 8-byte words, plus one, at each level of the map's tree;
  - an array element's first write in a run, which makes it and is scanned for zeros at the end:
    its value's words;
  - a call of the program's own function, its stack: 64.

  The worst programs found for each (keys of 512 KiB, values of 4 MiB, 4,096 elements, socket
  storage made and freed, records copied, calls) end at the bound within 10 ms in a release
  build. A run points into at most 4,096 elements, whose keys hold at most 1 MiB.
- A run that ends with a ring buffer record still open is a fault, and the record is discarded.

A fault ends the run with the record of the step and a reason; what a hook does with a fault is
the hook's to say. The arithmetic, jumps, byte swaps, sign extensions and atomic operations are as
the kernel's `Documentation/bpf/standardization/instruction-set.rst` defines them. A division by
zero gives 0, and a remainder by zero leaves the dividend.

**Helpers** (`HELPERS`):

| Helper | Number | Here |
|---|---|---|
| `map_lookup_elem`, `map_update_elem`, `map_delete_elem` | 1, 2, 3 | The map types whose elements are used here. A lookup is a use of an LRU hash's element. A per-CPU map's value is the one CPU's slot. A map its programs may only read (`BPF_F_RDONLY_PROG`) refuses writes, and one they may only write refuses reads, as faults. |
| `ktime_get_ns`, `ktime_get_boot_ns` | 5, 125 | The caller's clock, one clock for both. |
| `get_smp_processor_id` | 8 | 0. |
| `get_current_pid_tgid`, `get_current_uid_gid` | 14, 15 | The task's. |
| `get_socket_cookie` | 46 | The socket's cookie, from a socket's or an address program's context. |
| `sk_storage_get`, `sk_storage_delete` | 107, 108 | Socket storage by the socket's cookie. |
| `get_netns_cookie` | 122 | 1, the one namespace, for the context or NULL. |
| `ringbuf_output`, `ringbuf_reserve`, `ringbuf_submit`, `ringbuf_discard`, `ringbuf_query` | 130 to 134 | Below. |
| `get_retval`, `set_retval` | 186, 187 | The run's return value: an option program's `retval` field, otherwise the run's own. |

A helper not in the table is a fault.

**Socket storage.** An element is made by `sk_storage_get` with `BPF_SK_STORAGE_GET_F_CREATE`,
zeroed or copied from the value given. It is kept under the socket's cookie and charged when it is
made: 144 bytes, 8 for the key and its value in 8-byte slots. Past the limit the helper answers
NULL. `Bpf::sock_gone` frees a socket's storage in every map and its charge. A checkpoint keeps the
elements (the crate's objects' version 2; version 1 held none).

**Ring buffers** follow `Documentation/bpf/ringbuf.rst`:

- A record has an 8-byte header: its length with a busy bit (31) and a discard bit (30), then a
  page offset. Its data is rounded to 8 bytes. A reader sees the busy bit until the record is
  submitted or discarded.
- A reservation is refused (NULL; `-EAGAIN` from `ringbuf_output`) when the length is past the
  data less the header, or when the producer position after it would be as far as the data's size
  or more ahead of the consumer's (gk).
- `BPF_RB_NO_WAKEUP` sends no wakeup and `BPF_RB_FORCE_WAKEUP` always sends one. With neither, a
  wakeup goes when the consumer has caught up with the record. The wakeups come back in
  `Ran::wake`, each ring once.
- Both positions are read from the ring's memory at every use. The consumer writes its own, and a
  checkpoint gives both, so they are untrusted: they are only subtracted and compared. No loop or
  length comes from them.

**The contexts** are the uapi structures' layouts. All fields of `struct bpf_sock` are readable
at every attach point (gk: Linux hides some fields at some points).

| Attach point | Writable |
|---|---|
| socket create | `bound_dev_if`, `mark`, `priority` |
| bind, connect, sendmsg, recvmsg (v4) | `user_ip4`, `user_port` |
| the same (v6) | `user_ip6`, `user_port` |
| sendmsg (v4, v6) | `msg_src_ip4`, `msg_src_ip6` |
| getsockopt | `optlen`, `retval` |
| setsockopt | `level`, `optname`, `optlen` |

The option's bytes are `optval` to `optval_end`, and are read and written through a pointer
checked against them. `sk` in an address or option context points to the socket's fields, which
are read-only.

**Laws, as tests** (`src/tests/run.rs`):

- each arithmetic operation, jump, byte swap, sign extension and atomic operation against its
  definition, on values at the edges;
- every access outside its region refused: the stack, a map's value, the context's fields, an
  option's bytes, a record;
- random programs run on two machines give the same answer, context, objects and ring memory;
- no program, input or ring position panics, and a loop stops at its bound;
- a ring buffer's consumer position ahead, far ahead, unaligned and at `u64::MAX`.

The attachments' tests (`src/tests/run/hooks.rs`): the uapi header's example in its order and
with its detaches, each rule of the flags, `PROG_QUERY`, the checks of the program and the group,
the hooks of packets taken and said once, a hook running every program, a refusal, a fault and an
answer other than 0 or 1, said once for each attachment across a checkpoint, and `retval` carried
from program to program. The personality's (`src/bpf_hooks.rs`): with nothing attached, or only
programs that never run, `socket`, `getsockopt`, `setsockopt` and `close` enter no machine and keep
no socket; option programs that answer an option no kernel knows, skip the kernel's own and change
a value, across a checkpoint; a refusal and a fault at `socket()`, said once, and a mark set; a
removed group's socket running its parent's programs.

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
- **Socket storage** is charged as each element is made (below), not at creation.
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
- In the objects' bytes (their version 3), after the objects: the programs attached to each
  group and type with the group's flags, whether each attachment's fault was said, and the attach
  types whose programs never run already said. On restore each must name a program of the type
  that the attach place takes, once, in a group the hierarchy has.
- After the ring buffers' memory, the group each kept socket's programs run for, by socket,
  rising; each must be a group the hierarchy has.
- A build without the feature refuses a body that holds the section, in words.
- Body version 24.

## Where it is not Linux's

- Programs run at a cgroup's hooks of sockets, addresses and options only (above); those of
  packets and segments are attached and never run, and the others are refused. A UDP send
  program's source address is not taken; a release program runs as pid 0 where the socket is
  let go of by no call of a task (above); a socket's group is the first caller's if it was made
  while nothing was attached (below). A program is checked for structure, not
  verified; run, every step is checked instead, and what Linux's verifier would refuse at load
  (a return value out of range, an access past the context) is a fault when it is reached, and
  refuses the call.
- A pointer to a hash's element that is deleted, or let go of by a full LRU hash, during a run is
  a fault when it is next used; on Linux the memory stays readable until the run ends.
- Helpers past the table in "Running" are faults, among them `trace_printk`, tail calls and
  `get_socket_uid`.
- The held map types' elements, and `mmap` of an mmapable array.
- A ring buffer's mapping that takes the data's second copy is two mappings here: the first copy
  with the pages before it, and the second copy, which `/proc/<pid>/maps` shows as a line of its
  own whose offset is the data's (Linux shows one line). Every access, `mprotect` and `munmap`
  behaves as on Linux.
- `mprotect` adding `PROT_EXEC` to a mapping of a ring buffer is taken here; Linux refuses it
  (`EACCES`), though it takes a mapping made executable.
- `epoll` asks a ring buffer whether it is readable at every wait, so it reports what `poll` does.
  Linux's hears of a ring buffer only from a producer's wakeup: a reader that moves its own
  consumer position away from the producer's is told so by `poll` and not by `epoll` there. A
  program's wakeup here wakes every waiter that polls.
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
- what a socket program reads at each attach point, and the ring buffer's room rule;
- the attach flags' details the header leaves open and Linux was not yet asked:
  `PROG_QUERY`'s `ENOSPC` and per-program flags, `BPF_F_REPLACE`'s refusals;
- the hooks of addresses for a socket of `AF_INET6` given an IPv4-mapped address (here, its
  family's hook).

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

Of the attach flags, Linux 6.12 was seen to answer as here: a program attached with no flag over
one attached with none takes its place (0), the same program again 0, `BPF_F_ALLOW_MULTI` or
`BPF_F_ALLOW_OVERRIDE` over one attached with none `EPERM`, a program of the wrong type `EINVAL`,
a target that is no cgroup `EBADF`, a detach of what is not attached `ENOENT`; and the hooks of
packets and `SOCK_OPS` take a program. And (asked of it on purpose): a group above may be given a
program whatever groups below it hold; flags given otherwise than a group's are `EPERM`, for the
same program too; the 65th program `E2BIG`; `PROG_DETACH` naming no program detaches a group of
one and is `EINVAL` for a group of many; an option program loaded for `setsockopt` attached for
`getsockopt` `EINVAL`; a process with no capability may attach and detach with the descriptors
it holds and not query (`EPERM`); an option program that leaves `optlen` 0 keeps the caller's
value for `setsockopt` and the kernel's answer for `getsockopt`; a receive program answering 0
and a connect program answering 3 refused at load, a bind program answering 3 taken; a refused
post-bind leaves the socket unbound; no post-bind program at a bind made by `connect`, `listen`
or a send; a send program at a send to an address only; release programs run as the task that
closes, at a socket's last close, for network sockets only, and refuse nothing; creation
programs for network sockets only. Not yet compared: the same programs run here and on Linux. Where Linux takes a program
and this kernel does not (a cgroup's other hooks, `SO_ATTACH_BPF`, a raw tracepoint, a link, a test
run), it refuses, as above.
