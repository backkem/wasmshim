# SELinux (`crates/linux-selinux`, the `selinux` feature)

SELinux as Linux has it (`security/selinux/`): a binary policy a program loads through
selinuxfs, the contexts of processes and files, and the decisions the policy makes where the
kernel asks. It is off by default and independent of `binder`. A personality or node built
without it has none of it: its code is compiled out and nothing behaves differently. With
`binder` as well, the policy also answers binder's hooks ([binder.md](binder.md)).

## Turning it on

- **An embedder of the personality** depends on `wasmshim-linux` with
  `features = ["selinux"]`.
- **The node**: `wasmshim-linux-node`'s feature `selinux` passes it on.
  - `cargo xtask build --selinux` builds it into `target/selinux/wasmshim_linux_node.wasm`.
  - `--binder --selinux` builds it with binder into `target/binder-selinux/`.
  - `--profiler` adds the profiling node's feature. The flags come in any order; the
    directory names them in the order `profiler`, `binder`, `selinux`.
  - `cargo xtask aot <recipe> ... --selinux` builds a node with translated code and SELinux.
- **A guest** does what `init` does:

  ```sh
  mount -t selinuxfs selinuxfs /sys/fs/selinux
  cat /path/to/policy > /sys/fs/selinux/load     # one write, as libselinux's load
  echo 1 > /sys/fs/selinux/enforce
  ```

  Files carry their labels in the image, as `SCHILY.xattr.security.selinux` records of the
  image's tar ([image-format.md](image-format.md)).

## The two halves

[`wasmshim-linux-selinux`](../../crates/linux-selinux/src/lib.rs) is the security server as a
state machine. It depends on nothing but `wasmshim-linux-abi`, blocks on nothing and holds no
guest memory. It has:

- the binary policy reader, versions 20 to 33;
- decisions (`compute_av`): type enforcement with attributes, constraints and MLS, role
  changes, type bounds, `handle_unknown`, permissive types and `enforce`, `auditallow` and
  `dontaudit`;
- new contexts (`compute_sid`) for transitions, members and changes, by name too, with role and
  range transitions and the classes' defaults;
- the SID table;
- the cache that has a permissive denial audited once.

The kernel asks it in its own terms, a `Class` and its permission bits. It gets back a decision
and the audit line to write, if any. A process asks in the policy's terms through selinuxfs, and
nothing is kept for those questions.

[`crates/linux-personality/src/selinux.rs`](../../crates/linux-personality/src/selinux.rs) is the
kernel around it.

### selinuxfs

selinuxfs is a type of the mount table ([personality.md](personality.md)), one instance
whatever mounts it, mounted by root where it is asked to be, and listed in `/proc/self/mounts`.
`/sys/fs/selinux` is sysfs's empty directory with the feature, where Android's `init` mounts it;
it stays empty in a sysfs mounted elsewhere. `statfs` on a selinuxfs mount answers
`SELINUX_MAGIC` (statfs(2)), which is how libselinux finds it.

It is generated as `/proc` is. Its files:

| File | What it does |
|---|---|
| `load` | One write of a whole policy (`security:load_policy`), at most 64 MiB (`ENOMEM` past that). Not readable. |
| `enforce` | Reads `0` or `1`. A write that changes it asks `security:setenforce`. |
| `status` | Linux's `selinux_kernel_status` (version 1, sequence, enforcing, policy loads, deny_unknown). Mapped read-only, one page; `PROT_WRITE` is `EPERM`. |
| `access`, `context`, `create`, `member`, `relabel` | Transaction files: a write, then a read of the answer on the same description. Each asks its `security` permission. A write of 4,088 bytes or more is `EFBIG`, libfs's limit. |
| `policy` | The loaded policy's bytes (`security:read_policy`, asked at the open). |
| `null` | Takes any write and keeps nothing. |
| `policyvers` | 33. |
| `mls`, `deny_unknown`, `reject_unknown` | As the policy says. |
| `checkreqprot` | 0. |
| `class/<c>/index`, `class/<c>/perms/<p>` | The policy's class and permission values. |
| `initial_contexts/<name>` | The context of each initial SID, with its NUL. |
| `booleans/<b>` | `<current> <pending>`. |

### Processes

Each process holds its SIDs, as Linux's `task_security_struct` does:

- its context, and the one before its last `exec`;
- the contexts its next `exec`, files, keys and sockets get.

`/proc/<pid>/attr/{current,prev,exec,fscreate,keycreate,sockcreate}` reads them, with the NUL.
A process writes its own (`EACCES` for another's). Each write asks `process:set<name>`; `current`
asks `setcurrent` and, to change, `dyntransition`. A context the policy does not know is
`EINVAL`. An empty write, or a newline alone, clears an attribute. `fork` keeps the SIDs; the
reaping of a process drops them.

### exec

The new context is the `exec` attribute, or else the policy's transition from the program's
label: the first file, so a script's rather than its interpreter's. Then:

- If the context stays, `exec` asks `file:execute_no_trans`.
- Under `no_new_privs`, or from a `nosuid` mount, a change needs the policy capability
  `nnp_nosuid_transition` and `process2:nnp_transition`, `process2:nosuid_transition`, or both
  when both apply. Without them, a domain the task asked for (its `exec` attribute) is `EPERM`
  under `no_new_privs` and `EACCES` from a `nosuid` mount, and the policy's own transition
  falls back to the old domain, the `exec` going on as one without a transition. A new domain
  bounded by the old is no exception here, as it is on Linux.
- Then it asks `process:transition` and `file:entrypoint`, then `process:noatsecure`,
  `process:siginh` and `process:rlimitinh`. These three are logged as any check is (a policy's
  `dontaudit` is what quiets them), and their refusal changes what passes rather than
  refusing the `exec`:
  - `noatsecure` refused sets `AT_SECURE`.
  - `siginh` refused resets the handlers and the blocked masks, and drops pending signals and
    interval timers.
  - `rlimitinh` has nothing to lower, as `setrlimit` sets no limit here.

Every check is made before the point of no return, so a refused `exec` leaves the process as it
was (`EACCES`). The other attributes are cleared.

### access

`access(2)`, `faccessat(2)` and `faccessat2(2)`, once the permission bits allowed what is asked
([personality.md](personality.md#permissions)), ask the file's class for `read`, `write` and
`execute` (`search` for a directory), as the caller's domain. A refusal is `EACCES`, and its line
is logged unless the policy does not audit `audit_access` for the pair, which is how a policy
quiets the probes programs make with `access` (general knowledge, gk). The directories of the path
are not asked `search`, as no walk asks it.

### Labels

A file's label is its `security.selinux` attribute, from the image, given at its making or set
since. A file of the image without one has the `file` initial SID's context. The class a check
asks of a file is its type's: `file`, `dir`, `lnk_file`, `chr_file`, `blk_file`, `fifo_file` or
`sock_file`.

Once a policy is loaded:

- A new file, directory, link, FIFO, socket or pseudo-terminal is labelled as it is made: the
  maker's `fscreate` attribute, or else the policy's transition from the maker's context and its
  directory's label, with its name. A pseudo-terminal's transition is from devpts's `fs_use`
  context. A label the policy cannot give refuses the making.
- A file system the policy labels by transition (an `fs_use_trans` line for its type: tmpfs and
  devpts in the policies in use) labels a file that has no label of its own by the policy's
  transition from its maker's context to the file system's context (that context when the
  policy names no transition). At the policy's first load this gives a label to every such
  file made before it, as made by the kernel's context (every process's until then), the roots
  of those file systems among them; a tmpfs or devpts mounted after it has its root labelled as
  made by its mounter. These labels change no time of the file and no watch hears of them.
- A memfd is labelled as tmpfs labels a file, by the transition from its maker's context to
  tmpfs's `fs_use_trans` context for class `file`: Linux makes a memfd on shmem's internal
  mount, which the policy labels as tmpfs. A process is refused a file passed to it whose label
  its policy does not let it use, so without a label a memfd could not be handed on. One made
  before a policy is not labelled by it as its own file system's are at the load: it is the root
  file system's here, and is labelled as that file system labels its files.
  Linux 6.18's policy capability `memfd_class` (a memfd of class `memfd_file`) is not here
  (general knowledge, not checked).
- The files of `/proc`, `/sys` and selinuxfs, and those of a binderfs instance, have the label
  the policy's `genfscon` gives their path (`proc`, `sysfs`, `selinuxfs`, `binder`), or
  `unlabeled` when no line covers it; a process's `/proc/<pid>` has the process's context.
- The files of a bpf file system (with `bpf`) have the label `genfscon bpf` gives the path each is
  made at, the longest line that covers it winning, or `unlabeled` when none does: the root at
  the mount, every directory and pin when it is made. A symbolic link takes the root's label
  (unless the policy has the capability `genfs_seclabel_symlinks`, gk). The label is fixed then:
  a rename keeps it, and the maker's `fscreate` and the policy's transitions play no part (a
  loader that wants a pin of a given label pins it in a directory of that label and renames it
  into place). There is no relabel: the file system keeps no attributes, so `setxattr` of
  `security.selinux` there is `EOPNOTSUPP`, as every other name is to set, get and remove. A bpf
  file system mounted before the policy is labelled by each file's path when the policy first
  loads; until then its label reads `EOPNOTSUPP`. All as Linux 6.12 answers.
- A file with no label of its own takes its file system's, set up as Linux sets up a file
  system when the policy loads or at a mount after: the `file` initial SID's on one the policy
  labels by attributes or by transition; otherwise the label `genfscon` gives the file system's
  `/`, for every file whatever its path (a line for a path below `/` plays no part), or
  `unlabeled` when no line covers it. The root file system (`rootfs`) is such a one. As Linux
  6.12 was seen to label a ramfs, a hugetlbfs and devtmpfs made before the policy and after it.
  A file made on the root file system once the policy is loaded is labelled as it is made
  (gk: Linux lets `rootfs` keep labels).
- `getxattr` of `security.selinux` answers the label's canonical context with its NUL: the
  `unlabeled` initial SID's for a label the policy does not know, the file system's for none.
- `setxattr` asks the file's class `relabelfrom` and `relabelto`, refuses a context the policy
  does not know (`EINVAL`), and stores the canonical form.
- `removexattr` of `security.selinux` is `EACCES`.

Before a policy, the attribute is stored and read as it is, as Linux reads it from the file
system then.

### Sockets

An AF_UNIX socket is labelled as it is made: its maker's `sockcreate` attribute, or else its
maker's context. A pair's ends know each other's label; at a connection the server's end takes its
listener's label, and each end knows the other's. `getsockopt(SO_PEERSEC)` of a connected stream
or seqpacket socket answers its peer's label with its NUL (socket(7)), `ERANGE` with the length it
needs in `optlen` for a shorter buffer; a datagram socket, one not connected, an AF_INET or
AF_INET6 socket and a machine without the feature answer `ENOPROTOOPT`. A socket made before a
policy has the kernel's initial SID, whose context the policy gives once it is loaded. A checkpoint
keeps both labels.

### binder

With `binder` as well, each process of the driver (each open of a device) has its opener's SID,
binder's `proc->cred`. The policy answers the driver's hooks:

- `binder:set_context_mgr`, from the caller to the manager's opener;
- `binder:impersonate`, when the caller is not the sender;
- `binder:call`;
- `binder:transfer`, for an object or a handle passed;
- for a passed descriptor, `fd:use` and the file's `read`, `write` or `append` as it was
  opened, or `ioctl` if neither.

A refusal in a call is `BR_FAILED_REPLY` with `EPERM`. For the context manager it is `EACCES`.
A node that asks for its sender's context (`FLAT_BINDER_FLAG_TXN_SECURITY_CTX`) gets the
sender's, with its NUL. With `binder` alone the hooks allow and every sender's context is
`kernel`, as before.

### bpf

With `bpf` as well, the class `bpf` ([bpf.md](bpf.md#who-may)):

- `bpf:map_create` and `bpf:prog_load`, of the caller against itself;
- `bpf:map_read` and `bpf:map_write` as asked for a map, `bpf:prog_run` for a program, whenever a
  descriptor of one is made for a process or passed to one through binder (in place of the
  file's checks), against the object's label: the SID of the process that made it.

A refusal is `EACCES`. A policy without the class decides as its `handle_unknown` says.

### The kernel's log

The class `system`, of the caller against the kernel's SID, for the log's readers
([personality.md](personality.md)): `syslog_read` to read the whole log or its size by
`syslog(2)` and to open `/dev/kmsg` to read (not to write only), `syslog_console` for its three
console actions, `syslog_mod` for every other action, `/proc/kmsg`'s open and each of its reads
among them (`poll` is not checked here). The check follows the capability's; a refusal is
`EACCES`. The permissions are Linux's hook as known, not seen on a machine with SELinux.

### The log

A decision the policy audits is written to the kernel's log (`/dev/kmsg`, `dmesg`) as Linux's
`avc` records are:

```text
audit: type=1400 audit(<seconds>.<ms>:<serial>): avc:  denied  { <perms> } for  pid=<pid> comm="<comm>" [path=... | name=...] [dev="<fs>" ino=<n>] scontext=<s> tcontext=<t> tclass=<class> permissive=<0|1>
```

A file reached by a path or a description (`exec`, a descriptor used or passed) is named by its
path; an inode checked by itself (`access(2)`, a relabel) by its last name. `dev=` is its file
system: a loop device's name for one on a loop device, else its type (`rootfs`, `tmpfs`).

The time is the host's real time. A process's own name or a path that is not plain text is
written in hex, as Linux's `audit_log_untrustedstring` writes it. A denial let through while
permissive is logged once until the cache is emptied: by a new policy, a change of `enforce` or
booleans, or the cache filling at 512 decisions. A refusal that `enforce` makes is logged every
time.

### Before a policy

As Linux: every check is allowed and nothing is logged. A process's context reads as the name
of its initial SID (`kernel`). `enforce` reads 0. A context written anywhere is taken as it is.

## Bounds

A policy is untrusted bytes:

- every count is checked against what follows before anything is allocated;
- any malformation refuses the whole policy (`EINVAL`), and the policy loaded before stays;
- no input panics.

Each decision is bounded by the policy's size. It looks up each pair of the source's and target's
attributes, or reads the class's rules once when that is cheaper. Constraint expressions are at
most 5 deep (Linux's `CEXPR_MAXDEPTH`) and at most 1,024 terms long, a bound of ours.

The SID table holds at most 65,536 contexts beyond the initial ones, and at most 64 MiB of them,
counted as each context's name and the words of its categories' bitmaps (a policy may give a
context any number of categories). Past either bound a question that would add one is `ENOMEM`,
Linux's error when it cannot add one. A file whose label would be a new context past the bound
is checked as `unlabeled`. On a new policy, a context of the old one past the bound stays its
name and is checked as `unlabeled`. Questions through `access`, `context`, `create`, `member` and
`relabel` add nothing to it.

A check of no permission is refused: a permission the kernel names wrongly is never a silent yes.
A genfs path or file system named twice is found by sorting, so a policy cannot make loading
quadratic.

The crate states these as laws:

- a policy cut at every length, and thousands of mutations, each refused or loaded;
- counts that cannot reach the cost of a decision;
- a decision over 1,500 attributes equal both ways it can be computed;
- the SID bounds, by count and by bytes;
- a check of no permission refused;
- a save and load giving identical decisions.

## Where it is not Linux's

- **The checks made are the ones above**:
  - `security` for selinuxfs;
  - `process` for the attributes and `exec`;
  - a file's class for `exec`, `access(2)` and relabelling;
  - binder's hooks and the passed descriptor's.

  Linux checks much more: opening, reading, writing, mapping and creating files and
  directories, sockets, IPC, signals, `ptrace`, capabilities, mounts, keys. None of those is
  checked here, and nothing is logged for them as if it were. In particular the classes
  `capability` and `capability2` are not asked: a capability is decided by the thread's sets
  alone ([capabilities.md](capabilities.md)), and a policy that would deny one does not.
- **Labels of new files**:
  - a new file's label is not checked against its directory (`dir:add_name`, `file:create`)
    or its file system (`filesystem:associate`), as no making of a file is checked;
  - the policy's `fs_use` lines are consulted only for labelling by transition (above); a file
    system of another behaviour keeps its labels in its files' attributes (`fs_use_xattr`);
  - the `context=` mount options are not modelled;
  - a socket's label is not looked up as the policy's transition from its maker's context in
    the socket's class, and no check of a socket is made;
  - a binderfs file's label is looked up by its path each time it is asked, not given once
    at its making.
- **Generated files**: every file under `/proc/<pid>` is labelled with the process's context,
  `fd/` and `attr/` included; before a policy their label reads as unsupported (`EOPNOTSUPP`).
- **The threads of a process share its SIDs.** Writing `current` in a process of more than one
  thread is `EPERM`. Linux allows it there when the policy bounds the new domain by the old.
- **exec**:
  - a bounded domain is no exception under `no_new_privs` or for a `nosuid` mount;
  - `process:share` and `process:ptrace` are not asked;
  - descriptors the new domain may not use are not closed (Linux's
    `flush_unauthorized_files`);
- **Another process's attributes** are read without `process:getattr`.
- **A descriptor passed through binder** is checked as if its sender had opened it. The
  description's own SID, its opener's, is not kept. A description that is neither a file of the
  tree nor a pipe is checked for `fd:use` only.
- **selinuxfs**:
  - It has no `user`, `validatetrans`, `avc/`, `ss/`, `commit_pending_bools` or `disable`.
  - `booleans/` is read-only.
  - `policy_capabilities/` is empty.
  - `checkreqprot` reads 0 and takes no writes.
  - It is a part of the generated tree, not a file system of its own: `umount2` is `EINVAL`, and
    `/proc/self/mounts` does not list it.
- **The log**:
  - It has `avc` records only, none for a policy load or a change of `enforce`.
  - A file's `dev` is `rootfs`.
  - Records of binder's checks are written as the `ioctl` that made them returns.
- **The policy reader**:
  - It refuses versions 15 to 19, which Linux still reads.
  - It refuses a name that is empty or holds a NUL.
  - It ignores extended permission rules of kinds it does not know.

## Checkpoints

A body says it holds SELinux with bit 1 of its feature word (the value 2; [checkpoints.md](checkpoints.md)).
That is when selinuxfs was mounted, a policy loaded, or a process or binder device given a
context. The body then holds, after binder's section:

- the security server: the policy's bytes, the booleans, `enforce`, each SID by its context and
  the cache;
- whether selinuxfs was ever mounted (its mounts are the mount table's);
- the audit serial;
- each process's SIDs;
- the status page, if it was made;
- the SIDs of binder's processes.

An open selinuxfs file or attribute keeps its node and what it reads. A body without the bit is
the same as before the feature came, so the version is unchanged. A build without the feature
refuses a body that holds it, in words.

## What it was written from

- The SELinux Notebook.
- The kernel's documentation (`Documentation/admin-guide/LSM/SELinux.rst`) and its uapi headers
  (`SELINUX_MAGIC`).
- The manual pages of libselinux (`selinux_status_open(3)`, `security_compute_av(3)`,
  `security_load_policy(3)`).
- libsepol's public headers, for the policy's constants (magic, versions, flags, rule kinds,
  constraint operators).
- The bytes of real policies: a precompiled one and the same policy compiled by `secilc`, each
  read to its last byte.
- Behaviour that can be observed: what `dmesg` shows of denials, and what selinuxfs answers.

No code of Linux or libsepol was copied or transcribed.

Some behaviour comes from general knowledge of how Linux behaves, and was not checked against a
document or a running kernel:

- the order in which a binary policy's sections are read past the symbol tables (checked only
  by reading the two real policies above to their last byte);
- where binder asks its hooks in a transaction, and that a refusal there is `EPERM` (`EACCES`
  for the context manager);
- the permission a passed descriptor is asked for, by how it was opened;
- `ENOMEM` for a full SID table, and `unlabeled` for a file whose label cannot be added;
- the audit line's fields beyond what `dmesg` was seen to show: their order, the hex form of
  untrusted names, `path=` or `name=` by the kind of check, `dev=` as a file system's type or
  its loop device;
- a permissive denial logged once until the cache is emptied;
- which checks Linux makes without auditing, and that `noatsecure`, `siginh` and `rlimitinh`
  are audited (from a policy's own `dontaudit` lines for them);
- the labels of new files: `fscreate` before the transition, devpts's transition from its
  `fs_use` context, a `/proc/<pid>` labelled by its process;
- the value of `SO_PEERSEC` (31), that its length counts the NUL, that the server's end of a
  connection takes its listener's label (Linux takes the level of the connecting socket's), and
  that before a policy a socket's label reads as `kernel`;
- that a file system set up before the policy is labelled when it loads (the SELinux Notebook
  says what a file system's labelling behaviour is; the order of the work, the kernel's context
  as the maker of what was there before, and a root mounted after taking its mounter's
  transition are from knowledge);
- `EPERM` for writing `current` in a process of more than one thread, and `EACCES` for
  `removexattr` of a label.
- at `exec` under `no_new_privs`: `process2:nnp_transition` asked with `nosuid_transition` as
  one check when both apply, and `EPERM` for a domain asked for (`EACCES` from a `nosuid`
  mount alone).
