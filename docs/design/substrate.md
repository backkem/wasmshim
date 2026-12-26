# The syscall substrate (`wasmshim-kernel`)

`wasmshim-kernel` is what every OS personality stands on: guest threads as tasks, a deterministic
scheduler, one wait primitive with virtual-time deadlines, address-space bookkeeping, syscall
entry and the trace. It is `no_std`, depends only on `wasmshim-cpu`, and knows no operating system
and no CPU model.

**Guarantee.** The substrate never reads a clock, an entropy source or a file. Everything
external comes through [`Host`](../../crates/guest-kernel/src/host.rs). Thread switches happen
after a fixed number of retired instructions, and wake-ups follow a fixed order. The same
`Host` answers therefore always produce the same guest behaviour.

A personality is a syscall table plus its own objects. It owns a `wasmshim_kernel::Core` and
implements `wasmshim_kernel::Personality`. It does not copy the scheduler or the waits.

## Tasks

A [`Task<T>`](../../crates/guest-kernel/src/task.rs) is one guest hardware thread: a `tid`, a
`Box<dyn GuestCpu>`, a `TaskState` (`Runnable` or `Blocked(Blocker)`), the deadline of a timed
syscall in progress (`timed`), the last syscall number it entered, and `ext`, the personality's
per-task state (reached through `Deref`). `Task::own_retired` is the task's own retired count;
`Core::retired` adds the counts of tasks that have exited.

The personality picks its types through `wasmshim_kernel::Types`: `Task` (per-task state), `Key`
(its own wait keys) and `Park` (its own parking reasons).

## The scheduler

[`sched.rs`](../../crates/guest-kernel/src/sched.rs), entered through `wasmshim_kernel::run`:

```text
run(p, host)
  on_run()                                  personality hook
  busy_until > now?  -> Wait { until: busy_until }
  loop
    since_yield >= quantum?  -> Wait { until: accrual_start + (since_yield * ps_per_insn + carry) / 1000 }
    now = host.monotonic_ns(); expire(now); expire_deadlines(now)
    tid = first Runnable task of the FIFO run queue, or
          -> Wait { until: earliest task or personality deadline }   (None: nothing can happen)
    run_slice(tid): up to `quantum` instructions; syscalls and faults inside the slice are
                    handled and the slice goes on while the task is runnable; it ends at the
                    quantum, a block or an exit; a runnable task goes to the back of the queue
```

`SchedConfig` holds the tunables: `isa`, `quantum` (instructions per slice, and per yield to
the host), `ps_per_insn` (virtual picoseconds charged per retired instruction, 0 disables) and `trace`.
Every one of them changes guest-visible behaviour.

**The rate.** The default, 1,000 ps (`--ns-per-insn 1`), is a round number: a 1 GHz CPU that
retires one instruction a cycle. A phone's or a desktop's cores retire several times that, so a
node that runs software written for such a machine (which keeps deadlines in its own seconds:
a frame, a response timeout) wants a rate to match: `--ns-per-insn 0.25` is a 4 GHz CPU at one
instruction a cycle. The rate is in picoseconds so that a rate below a nanosecond is one; what
a charge falls short of a whole nanosecond is carried into the next (`Core::charge_carry`), so
the virtual time of any count of instructions is that count times the rate, rounded down once,
however the quanta fell. Not chosen: *a rate in whole nanoseconds with a divisor* (two numbers
for one), and *instructions per second* (a rate that does not divide a second evenly would
carry the same remainder, and the charge is a product, not a quotient).

**One CPU.** The guest sees one CPU: `sched_getaffinity`'s mask, `/proc/cpuinfo`, `/proc/stat`
and `/sys/devices/system/cpu` say so, and the substrate runs one task at a time on one host
thread, which keeps a run deterministic. A model of N CPUs would advance virtual time by one
quantum for every N slices run, so N runnable tasks share the time one does now, and say N
everywhere the guest asks; it is a change to `run` and the charge, not to the CPUs. For
throughput alone a faster rate does the same; what it does not give is a guest that sizes its
thread pools by the CPUs it sees.

**The kernel's work.** A syscall retires one instruction, and what the kernel does for it can be
more than a quantum of the guest's own: a `sendfile` of 16 MiB. So the bytes a call copies or
clears count as instructions (`Core::work`; 8 bytes each, what an AArch64 copy moves with one),
against the task's quantum and in the charge. A loop around such a call then ends its slice, and
time passes, as it does for a loop that copies by itself. Counted are reads, writes and the calls
that move bytes between descriptions, each by the room it makes; the CPU-time clocks do not count
it. Not chosen: *a clock read around each call* (a run would not repeat), and *a fixed price per
call* (a call of one byte and one of 16 MiB are not alike).

Compute is charged as virtual time. After each quantum of retired instructions `run` returns
`Status::Wait { until }` with the instant at which that work is paid for; until then the CPU is
busy (`busy_until`) and a call that arrives early returns at once. Under a virtual clock the
host jumps to `until`. Under a real clock `until` is past when the CPU ran slower than
the rate paces it (the interpreter always does), and the return is a plain yield, so other
work on the host can run. Translated code can retire a quantum faster than its charge, and then
`until` is a few microseconds ahead.

**Pacing under a real clock.** A host timer for so short a wait sleeps for the timer's
granularity, not for the wait: measured under wasmtime on Windows, waits that asked for 16 µs
on average took 9.4 ms, and they were half the wall time of translated runs of a large program.
So the node waits for a deadline at most 1 ms ahead by yielding to the host and running `run`
again, once it knows its clock is real ([node.md](node.md), "Pacing under a real clock"). The
substrate does not change: `run`, the charge and `busy_until` are the same under every clock, so
a virtual-clock host sees the same deadlines, retired counts and virtual times as before, and
the guest's CPU-time clocks still count `retired x ps_per_insn`. Not chosen:
- *Carrying the charge as a debt* and waiting only past a threshold: the substrate would differ
  between clocks, and a virtual clock's times depend on where the charge is paid.
- *A pacing mode that skips the charge's wait*: the guest's CPU would no longer have the pace
  the rate gives it, and translated code would let it run faster than configured. With
  yields the pace holds, at the price of the host thread yielding for the rest of a quantum
  that translated code finished early (at most `quantum x ps_per_insn`, 100 µs with the
  defaults).
- *`--ns-per-insn 0`*: it turns the charge off, and with it the CPU-time clocks.

`Status::Exited` means `Personality::finished` returned true. `Status::Wait { until: None }`
means every task is blocked with no deadline: unless the embedder has a source of wake-ups
(sockets, a console, devices), the guest is deadlocked.

## Syscall entry

When a CPU returns `Event::Syscall(frame)`, `handle_syscall` records `current`, `current_pc`
and the task's `last_syscall`, takes `slice_now = host.monotonic_ns()`, fires observer stops at
entry ([debug hooks](debug-hooks.md)), calls `Personality::syscall`, then `after_syscall`,
writes the trace line, and applies the returned `Flow`:

| `Flow` | Effect |
|---|---|
| `Ret(v)` | `v` goes to the result register (errors already encoded as `-errno`). |
| `Exec` | The task has a new register state; nothing is written. |
| `Block(b)` | Only this task stops; for `Blocker::Restart` its PC is rewound to the `SVC`. |
| `ExitThread(c)`, `ExitGroup(c)` | The personality's `exit_thread` / `exit_group`. |

A fault (`Event::Fault`) goes to `Personality::fault` with the PC still at the faulting
instruction.

## The wait primitive

[`wait.rs`](../../crates/guest-kernel/src/wait.rs). A task waits on a `WaitKey`:
`Object(id)` (one object changed), `AnyIo` (any object changed: `poll`, `select`, epoll),
`Futex(space, addr)`, or `Personal(K)`. Why it is not runnable is a `Blocker`:

- `Restart { key, deadline, resume_pc, timeout_result }`: most waits. A wake makes the task
  runnable with its PC on the `SVC`, so the syscall simply runs again against the new state.
  At `deadline` it instead returns `timeout_result` at `resume_pc`, or, when that is `None`,
  runs again (a timer it waits for is due).
- `Sleep { until, rem }`: completes with 0 at `until`.
- `Futex { key, bitset, deadline, seq }`: completes with 0 when woken, or with the
  personality's `futex_timeout` value at its deadline.
- `Personal(P)`: parked on the personality's terms; woken only explicitly, never by a deadline.

A handler arranges a restartable wait with `Core::wait_for(key, deadline, timeout_result)`
and reports "blocked"; the personality turns it into a blocker with `Core::take_block`.
`Core::restart_deadline` fixes the absolute deadline at the first entry of a call and keeps it
across restarts, so spurious wake-ups never extend a timeout. `Core::wait_objects` is the one
multi-object wait every `poll`/`select`/`epoll_wait` uses: it sleeps on `AnyIo` until any
object changes, the earliest deadline of the watched objects (then the call runs again), or
the caller's deadline (then it returns 0).

`Core::wake` wakes restartable waiters in task-id order and futex waiters in arrival order
(`seq`), at most `limit` of them, filtered by `bitset`. `Core::requeue` moves futex waiters,
`Core::fail_waiters` ends restartable waits on a removed object with an error, and
`Core::expire_deadlines` ends every wait whose deadline passed.

## Address spaces

[`space.rs`](../../crates/guest-kernel/src/space.rs): `AddressSpace<K>` puts a mapping list
(`Vma<K>`) on top of a `GuestMemory`. `K: MapKind` is the personality's description of why a
range is mapped, so ranges can be split, merged and re-protected (`map`, `unmap`, `protect`,
`record`). `find_free_below` places new mappings top-down, with no randomisation.
`duplicate` makes a copy-on-write copy for `fork`.

## Trace and counters

With `SchedConfig::trace`, every syscall writes one line through `Host::diag`:
`[label] name(args) = result`. The personality supplies the name and argument count
(`describe`), the label (`label`) and the error rendering (`show_error`); a number it does not
name prints as `syscall_<n>`. A blocking call prints `? <blocked: ...>`.

[`stats.rs`](../../crates/guest-kernel/src/stats.rs) counts syscall entries, blocks and
blocked virtual time per syscall number and per thread. The counters are host-side only:
nothing a guest sees depends on them, and checkpoints do not save them.

## What a personality supplies

`Personality` must provide `core`/`core_mut`, `finished`, `space(tid)`, `syscall`, `fault`,
`exit_thread`, `exit_group` and `futex_timeout`. Optional hooks, called at fixed points of
`run` (their order is part of determinism): `on_run`, `expire(now)`, `next_deadline`,
`before_run(tid)` (Linux delivers signals here; `false` skips the task), `after_syscall`, the
trace hooks above, and the debugger's `observer`, `process_of`, `symbolize`, `source_line`
and `as_any`.

The embedder supplies a `Host`: `monotonic_ns`, `realtime_ns`, `random`, `stdout`, `stderr`,
`stdin`, `diag`, and optionally `stop` (the debugger; the default resumes at once). It also
supplies a `Frontend`, which makes CPUs and address spaces (`new_cpu`, `new_memory`,
`new_shared_memory`) and may report engine `counters`, and a `Blob` for read-only images.

## Limits

- One instruction set: `Isa::Aarch64` (the syscall instruction is 4 bytes long).
- Single-threaded by design: state is in `Rc`/`RefCell`, nothing is `Send`.
- A syscall completed by a wake (a sleep, a futex, an expired deadline) gets no exit stop.
