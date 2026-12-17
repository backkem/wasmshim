# seccomp (`crates/linux-seccomp`)

seccomp as Linux has it (seccomp(2)): strict mode, and filters (classic BPF programs) checked
before they are taken, run before every system call of the threads that have them, and
carried out. Kept by `clone`, `fork` and `execve`; the filters of a process's threads are
shared as Linux shares them.

## The two halves

[`wasmshim-linux-seccomp`](../../crates/linux-seccomp/src/lib.rs) is the filter machine. It
depends on nothing but `wasmshim-linux-abi`, is `no_std` with `alloc` and has no unsafe code. It
knows nothing of processes: it has

- `Filter::new`, which checks a program as seccomp checks one before taking it (below) and
  makes it ready to run, and `Filter::run` on a `Data` (`struct seccomp_data`);
- `Chain`, a thread's filters, newest first, shared by cloning: `push` adds a filter
  (`ENOMEM` past the total length), `run` combines every filter's answer, `is_ancestor_of`
  says whether a thread can take another's filters (`TSYNC`);
- `Action`, what an answer tells the kernel to do, and `Action::available`
  (`SECCOMP_GET_ACTION_AVAIL`).

Nothing in it panics on any program or `seccomp_data`; a run takes at most as many steps as
the program has instructions, as jumps only go forward. Its tests are laws over generated
programs and data: every program is refused or runs to a return, a chain's answer is its
filters' combined, what the chain remembers changes no answer.

[`seccomp.rs`](../../crates/linux-personality/src/seccomp.rs) in the personality keeps each
thread's mode (`LinuxThread::seccomp`: off, strict, or a `Chain`), reads the guest's program,
and carries out the answer at the entry of every system call
(`Machine::syscall`, before the call's own code). A machine where no thread has entered a
mode (`Kernel::seccomp_on` false) asks nothing at a system call: programs that use no seccomp
run as before, with the same instruction counts.

## The calls

| Call | What it does |
|---|---|
| `seccomp(SECCOMP_SET_MODE_STRICT, 0, NULL)` | Strict mode for the calling thread: `read`, `write`, `exit` and `rt_sigreturn` only; any other call ends the thread, and the process (killed by `SIGKILL`) when it is the last. Other flags or arguments are `EINVAL`; a thread with filters cannot change mode (`EINVAL`). |
| `seccomp(SECCOMP_SET_MODE_FILTER, flags, prog)` | Checks, in Linux's order: the flags (`EINVAL` for an unknown one, `TSYNC` with `NEW_LISTENER` without `TSYNC_ESRCH`, `WAIT_KILLABLE_RECV` without `NEW_LISTENER`), the `sock_fprog` (`EFAULT`), its length (1 to 4096, `EINVAL`), `no_new_privs` or `CAP_SYS_ADMIN` (`EACCES`), the instructions (`EFAULT`), the program (`EINVAL`), the mode (`EINVAL` in strict mode), the total length (`ENOMEM`), and with `TSYNC` every other thread of the process (its filters must be the caller's or older ones of them; else the first such thread's id, or `ESRCH` with `TSYNC_ESRCH`). Then adds the filter to the caller's, with `TSYNC` to every thread's, which also get the caller's `no_new_privs`. `LOG` and `SPEC_ALLOW` are taken and change nothing. |
| `seccomp(SECCOMP_GET_ACTION_AVAIL, 0, &action)` | 0 for the eight actions, `EOPNOTSUPP` for anything else (an action with data included). |
| `seccomp(SECCOMP_GET_NOTIF_SIZES, 0, &sizes)` | 80, 24, 64. |
| `prctl(PR_SET_SECCOMP, mode, prog)` | Mode 1: strict; mode 2: a filter with no flags; anything else `EINVAL`. |
| `prctl(PR_GET_SECCOMP)` | 0, 1 or 2. In strict mode `prctl` is not allowed: the process is killed. |

`/proc/<pid>/status` and `/proc/<pid>/task/<tid>/status` show `Seccomp` (the mode) and
`Seccomp_filters` (how many filters the thread has).

## The programs seccomp takes

A program is 1 to 4096 instructions (`BPF_MAXINSNS`). Each is one of

- `LD|W|ABS k`, a word of `seccomp_data`: `k` below 64 and a multiple of 4;
- `LD|W|LEN` and `LDX|W|LEN` (64), `LD|IMM`, `LDX|IMM`;
- `LD|MEM`, `LDX|MEM`, `ST`, `STX`, with `k` below 16; a word is read only where every path to
  the read wrote it;
- `ALU` with `ADD`, `SUB`, `MUL`, `DIV`, `AND`, `OR`, `XOR`, `LSH`, `RSH` of `K` or `X`, and
  `NEG`; a division by a constant 0 and a shift by a constant of 32 or more are refused;
- `JMP|JA` and `JEQ`, `JGT`, `JGE`, `JSET` of `K` or `X`, every target within the program;
- `RET|K`, `RET|A`, `MISC|TAX`, `MISC|TXA`;

and the last is a return. Anything else is `EINVAL`. A new filter's length and the lengths of the
filters it goes on top of, each of those with 4 more, total at most 32768 (`MAX_INSNS_PER_PATH`):
past it, `ENOMEM` (so at most 6554 filters of one instruction). That bounds the memory and the time
one thread's filters take; a chain is dropped in a loop, never by a recursion as deep as it is.

At run time a division by an `X` of 0 returns 0 (`SECCOMP_RET_KILL_THREAD`), and a shift by `X`
shifts by its low five bits.

`seccomp_data` is the call's number, `AUDIT_ARCH_AARCH64` (`0xc00000b7`), the address after
the `svc` and the six argument registers; the numbers are AArch64's.

## The answer

Every filter runs, newest first. The answer is the one whose action (its high 16 bits) is
lowest as a signed number; of equals, the newest's. Then:

| Action | What happens |
|---|---|
| `KILL_PROCESS`, and any action seccomp does not know | The process ends, killed by `SIGSYS`. |
| `KILL_THREAD` | The thread ends; if it is the last of its process, the process ends, killed by `SIGSYS`. |
| `TRAP` | The call is not made. `SIGSYS` is forced on the thread: `si_code` `SYS_SECCOMP`, `si_errno` the answer's data, `si_call_addr` the address after the `svc`, `si_syscall` and `si_arch`. If the thread blocks it or ignores it, the process is killed by it. `x0` keeps the first argument. |
| `ERRNO` | The call is not made and fails with the data (at most 4095; 0 returns 0). |
| `USER_NOTIF` | The call fails with `ENOSYS`, as on Linux with no listener. |
| `TRACE` | The call fails with `ENOSYS`, as on Linux with no tracer. |
| `LOG` | The call is made. |
| `ALLOW` | The call is made. |

The chain remembers, for each AArch64 number below 512, whether every filter allows it
whatever its arguments and address (a run that reads only the number and the arch), and runs
no filter for those: the same answer, found sooner. Linux keeps the same kind of bitmap.

A call that blocks and is restarted (a signal handler with `SA_RESTART`, a timed wait taken
again) asks the filters again, once per restart.

## Where it is not Linux's

- **No listener.** `SECCOMP_FILTER_FLAG_NEW_LISTENER` is refused with `EINVAL`
  (seccomp_unotify(2) is not implemented); a `USER_NOTIF` answer is `ENOSYS`.
- **No tracer.** There is no `ptrace`, so `TRACE` is always `ENOSYS`.
- **Nothing is logged.** `LOG` and `SECCOMP_FILTER_FLAG_LOG` change nothing; a kill is a line
  of the host's diagnostics, not an audit record.
- **No core dumps**: a process killed by seccomp ends as killed by `SIGSYS`, never with a
  core.
- **SELinux and other security modules are not asked** about a filter.

## Checkpoints

Each thread's mode and filters are kept (version 13): each filter once, however many threads
share it, and threads that shared filters share them again after a restore. Loading checks
every program again as `seccomp(2)` checks it and holds each chain to its total length, so a
checkpoint cannot give a thread a filter Linux would not take ([checkpoints.md](checkpoints.md)).

## Sources

Written from seccomp(2), prctl(2), the kernel's `Documentation/userspace-api/seccomp_filter.rst`
and `Documentation/networking/filter.rst`, and the headers `<linux/seccomp.h>`,
`<linux/filter.h>` and `<linux/bpf_common.h>`. The opcodes seccomp takes, the order of its
checks, the priority among actions, what a division by zero answers and what a `TRAP` leaves
in `x0` came from general knowledge of the kernel and were then checked against Linux 6.12
(below). Not checked: that a restarted call asks the filters again, that strict mode ends only the
thread when others remain, and `KILL_THREAD` of a thread that is not the last while others wait in
a system call.

## Checked against Linux

A probe, a static AArch64 program run as root, printed the answers of every case below on Linux
6.12.111 (arm64) and on wasmshim; they agree but for the listener (where Linux gives
a descriptor this page's `EINVAL`, and so one filter more):

- who may install a filter (`EACCES` without `no_new_privs` or `CAP_SYS_ADMIN`, strict mode
  without either);
- the program checks: 34 programs taken or refused, among them every load width and mode,
  `MOD` (refused), `RET|X` (refused), scratch memory read before it is written, jumps out of the
  program, shifts and divisions by constants;
- the total length (`ENOMEM` at the eighth filter of 4096 instructions);
- the flags, the operations, `SECCOMP_GET_ACTION_AVAIL`, `SECCOMP_GET_NOTIF_SIZES`, `prctl`'s
  forms and their errors;
- the order of actions for pairs of filters, data past 4095, `ERRNO` 0, an unknown action (alone,
  against `ERRNO`, and one above `ERRNO`'s), `TRACE` and `USER_NOTIF` with no tracer or listener;
- `TRAP`'s siginfo and `x0`, a blocked and an ignored `SIGSYS`;
- strict mode's four calls and its kill;
- a shift by more than 31 and a division by zero at run time;
- filters kept by `fork` and `execve`, `TSYNC` with threads behind, a thread that went its own
  way (its id, `ESRCH`), a thread with no filters given `no_new_privs`;
- `KILL_THREAD` and `KILL_PROCESS` in a second thread.

