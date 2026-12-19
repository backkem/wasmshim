# Engines and translation

Guest code runs behind one contract, `wasmshim_cpu::GuestCpu`, in one of two ways: the
`wasmshim-aarch64` interpreter alone, or the two-tier engine (`wasmshim-aarch64-engine`) that runs
translated WebAssembly where it has some and the interpreter elsewhere.

**Guarantee: speed is invisible.** For the same state, memory and budget, every engine retires
the same instructions, stops at the same points, and leaves the same registers, memory and
retired count. Which tier ran changes only wall-clock time.
Nor does anything a guest can read of its memory depend on the engine: a memory object's page
counts in `wasmshim_cpu::shared_pages` (the guest's `Shmem`, `Cached`, `sharedram`) once it is
written, never because an engine read it (translated code reads a page straight from the host,
which holds it; the interpreter reads through the object). A boot of tens of services, tier
off against tier on, agrees in every tick of retired count and virtual time, every kernel
log line and every memory figure for 15.6 machine seconds (21 G instructions).

## The `wasmshim-cpu` contract

[`wasmshim-cpu`](../../crates/guest-cpu/src/lib.rs) knows no OS:

- `GuestCpu::run_until_event(mem, budget)` runs until an `Event` or until `budget` instructions
  retired: `Syscall(SyscallFrame)` (PC already past the `SVC`), `Fault(Fault)` (PC still on the
  faulting instruction: `Memory`, `Undefined`, `Breakpoint`, `Alignment`) or `Yield` (budget
  used up; calling again resumes seamlessly). An `SVC` counts as retired, a faulting
  instruction does not. The exclusive monitor is cleared on return.
- `set_virtual_time(ns)` sets what the user-readable counter reports for the next run; a
  backend never reads a clock. `context`/`set_context` move the full register state
  (`CpuContext::A64`), `duplicate` copies a CPU for `fork`/`clone`.
- `DebugCpu::run_debug(mem, budget, breaks)` stops before listed PCs and keeps the monitor,
  so a debugger stop does not change the thread's run.
- `GuestMemory` is an address space with per-page R/W/X permissions; violations are
  `MemFault`s, never panics. `code_epoch` moves whenever code may have changed and
  `code_version(addr)` per page, so code caches revalidate one page instead of all.
  `set_top_byte_ignore(on)` makes data accesses ignore bits 63:56 (a fault still names the
  address as given); a CPU turns it on for the length of a run and back off, so the
  personality's own accesses on a thread's behalf see the top byte unless it asks otherwise.
  Mapping, fetching, poking and permission changes never ignore it.
  [`PagedMemory`](../../crates/guest-cpu/src/paged.rs) is the sparse implementation: 4 KiB
  pages, 48-bit addresses, pages allocated on first write, copy-on-write `duplicate`, lazy
  file-backed ranges (`map_source`) and shared ranges (`map_shared` over `SharedPages`).

## The interpreter

[`wasmshim-aarch64`](../../crates/cpu-aarch64/src/lib.rs): `decode` turns a word into an `Inst`;
`Cpu` holds the user register state and executes against a `GuestMemory`. Decoded instructions
are cached per code page and revalidated by page version
([`code_cache.rs`](../../crates/cpu-aarch64/src/code_cache.rs)). Engines use the building
blocks `run_raw` (keeps the monitor), `run_block` (one basic block) and `step_one` (one
instruction, reporting whether it wrote into code). Coverage is in [cpu.md](cpu.md).

**The shadow.** `run_raw` does not look up each instruction. Beside a cached page's decoded
instructions lies its shadow ([`shadow.rs`](../../crates/cpu-aarch64/src/shadow.rs)): one
16-byte operation per instruction, with the operation chosen, its registers and immediates
resolved, and a branch target in the same page stored as a slot number. `ADR`, `ADRP`, `MOVZ`
and `MOVN` become constants. A slot not lowered yet decodes and lowers itself in place and
then runs; an instruction without an operation of its own runs through the decoded path
(`execute`). The loop walks a cursor along the page: straight-line code is the next slot, and
only leaving the page goes back to the page lookup. The pc, the retired count and the budget
are settled at taken branches and exits, not per instruction; the budget's end is a stop
index on the page, so a run stops on exactly the instruction a one-at-a-time loop stops on. A
store that moves the code epoch leaves the page, and the page is revalidated before the next
instruction, as before. `run_block` and the two-tier engine's page loops walk the shadow too, in
modes of the same walk: a block stops after its first branch, taken or not, and a page run
checks its entries, counts and counting stop at each block start. `step_one` (translated code's
`jit_step`) and the `profile` feature stay on the decoded instructions. `tests/shadow.rs` runs
random programs (branches inside and across pages, faults of every kind, system calls, stores
into their own code) with random budgets against `step_one`, and blocks and page runs with
random entries, counts and stops against their contracts stepped with `step_one`;
`tests/shadow_cases.rs` runs one short program per operation and edge (register 31 as SP and
XZR, 32-bit forms, large shifts, write-back, pairs that overlap, wrap or straddle a page, every
store form into code) the same two ways, and a unit test states what each instruction lowers
to. The shadow costs 16 KiB per cached page beside the decoded page's 24 KiB. A process keeps at most 1,024 pages; every 1,024th system call the node looks at what its CPUs hold together, and over 3,072 pages it drops every other process's decoded pages (between two looks the total can pass 3,072) (the children of one process decode the same library code each, as caches are per address space), and a process decodes again what it runs next.

Measured interpreted (`--engine interp`), before and after, on Claude Code 2.1.336 (`--help`:
522 M instructions) and the bench programs, with `wasmshim-run` on a Ryzen 9 5900X under Windows:

| run | before | after | speed-up |
|---|---|---|---|
| `--help`, seconds (median of 5; range) | 10.23 (10.06–12.35) | 7.37 (7.29–7.47) | 1.39x |
| `--help`, instructions a second | 51 M | 71 M | |
| `--version` (15.7 M instructions), seconds | 0.345 | 0.291 | 1.19x |
| `cargo xtask bench`, `run` of later runs: `shell-loop` | 1.364 | 0.931 | 1.47x |
| `sort` | 1.263 | 0.844 | 1.50x |
| `sha256sum` | 2.018 | 1.542 | 1.31x |
| `fork-wait` | 2.171 | 1.660 | 1.31x |

All in one sitting, the order rotated per round, on a machine shared with other work. On
`--help`, the shadow with operations for the branches only (below) took 10.03 s; with fewer
operations (single loads and stores at an offset only, no pairs, no register logic), 7.85 s;
with pairs and write-back too (what is built), 7.37 s.

Before the shadow, a sampled profile (`wasmshim-run --sample`) put 49% of the time in
`run_raw` itself (the loop, the lookup, the match and the arithmetic inlined in it), 17% in
`load_store` (a call per load and store), 29% in `PagedMemory`'s accessors and 5% in
`code_epoch`, the check after every store. A first shadow that gave only the branches
operations of their own and ran everything else through `execute` was no faster than the old
loop: the per-instruction bookkeeping it removes (the budget, the alignment check, the page
compare and decoded bit, the pc and count stores) costs about what its second dispatch adds.
The gain comes from the operations themselves: no `Inst` copied and unpacked, no address-mode
or size match, no call per memory access. After it, the walk (`shadow_raw`) is half the time, the
memory accessors and `code_epoch` together about 44%, and entering a page 2% (one
instruction in 23 leaves its page). In the instruction mix, loads and stores are 38% of
instructions, branches 19% (10% taken: straight runs average 10 instructions), and
flag-setting instructions 10%; a compare followed by `B.cond` is 6% of all pairs.

**The shadow under the two-tier engine.** On a translated node the interpreter runs what the
translations do not hold: code the JavaScript engine writes at run time, pages a profile
missed, and the rest of a block after a memory access translated code left to it. Measured
with Claude Code translated from a profile of a `claude -p` run, before the shadow and with it
on every interpreter path but `step_one`, in one sitting each:

| run | before | after |
|---|---|---|
| `--help` translated (`wasmshim-run`, virtual clock), median of 5 | 1.91 s | 1.92 s |
| typed keys (11 keys into Claude Code's prompt, real clock), 3 runs each: interpreter share of busy time | 62–64% | 56–57% |
| the same: interpreted instructions a second (outside `jit_step`) | 58 M | 67 M |
| the same: all instructions a second while busy | 307 M | 328 M |
| the same: echo of a key, median of 33 (quartiles) | 3.7 s (0.8–4.7) | 1.1 s (0.5–2.0) |
| the same: the node's memory at most (a cache per thread, see below) | 347–349 MiB | 394–403 MiB |
| `cargo xtask bench`, translated, `run` of later runs | within 1% | `fork-wait` +2% |

Typed keys run on a real clock, so a run does as much background work as its wall time lets
it: the slower runs retired more instructions (22–26 G against 16–21 G), and the echo
latencies are less a measure of the interpreter than the instruction rates are. On
`--help` translated nothing moved: the interpreter is about 30% of its time before and after,
but only a third of that is the walk. The rest is work the first run of code does, which the
shadow does not change: the engine filling its tables for translated code (`set_entry`),
file-backed pages read in, pages entered and decoded (and now lowered), and `code_epoch`
after each store, here through the engine's memory. That run interprets 9.4 M instructions in
311,000 calls (30 per call). Under typed keys the page loops carry most of the interpreted
time (45–49 of the 62–64% before, 37–39 of 56–57% after), `jit_step` 7–8% and `run_block`
and `run_raw` the rest; `step_one`
stays on the decoded instructions because translated `--help` spends 0.05% in it. A fresh
process's cache allocates 40 KiB per page instead of 24 KiB, which is the 2% on `fork-wait`.

**What the cache costs per thread.** A cache holds up to 1024 pages of 24 KiB of decoded
instructions and 16 KiB of shadow, about 40 MiB at most, and is emptied when it fills. The
threads of one address space share one: a copy of a CPU (`fork`, `clone`) shares its cache,
and a copy that then runs on another address space (a `fork`, whose memory was duplicated)
leaves it for a fresh one. The address space is told apart by the address of its memory
object, which only decides sharing: entries are still checked against the code epoch and each
page's code version, which belong to the address space. Processes cannot share a cache by page
number, only by content, as the ahead-of-time translations are found. Peak memory of a
translated node running `claude -p` (a request refused for its made-up key): 300–303 MiB
before the shadow, 347–349 MiB with a cache per thread, 292–294 MiB with a cache per address
space.

## `wasmshim-translate`: the ISA-neutral half

[`wasmshim-translate`](../../crates/translate-kit/src/lib.rs) knows no guest ISA, OS or host:

- [`ir`](../../crates/translate-kit/src/ir.rs): pure `i32`/`i64`/`v128` operations, guest-state
  slots the back half may keep in locals, guest memory accesses with a TLB fast path and an
  interpreter slow path (`Op::Mem`), one reference-interpreter step (`Op::Step`), front-half
  helpers (`Op::Helper`), and exits that give back the budget of what did not run (`Op::Exit`).
  [`opt`](../../crates/translate-kit/src/opt.rs) merges TLB checks of accesses off one base.
- [`region`](../../crates/translate-kit/src/region.rs): a region is blocks of one 4 KiB code
  page compiled into one function. [`nest`](../../crates/translate-kit/src/nest.rs) turns
  single-entry loop nests into loop regions laid out as structured Wasm loops.
- [`abi`](../../crates/translate-kit/src/abi.rs): the entry `f(cpu, tlb, ctx) -> exit`, the
  40-byte context block (budget left, entry block, page base, chain table, code epoch), exit
  codes, the two direct-mapped TLBs (2048 entries each, read and write) and the chain table
  (8192 two-way sets) through which regions tail-call each other. A page's TLB entry is
  `tlb_index`: the page number plus the page number divided by 2048, modulo 2048. The plain
  page number would give regions a multiple of 8 MiB apart (the stack top and the `mmap` top)
  the same entries. The engine fills entries and translated code checks them by this one
  function, so changing it changes `TRANSLATOR_VERSION`.
- [`aot`](../../crates/translate-kit/src/aot.rs): a translation is a function of a page's bytes
  and its hot entries, and is position-independent, so it is keyed by content (the first 16
  bytes of the page's SHA-256). The directory is sorted by a fast hash and confirmed by a
  whole-page compare. `object` emits a relocatable Wasm object that the normal linker links.
- [`module`](../../crates/translate-kit/src/module.rs) and
  [`tier`](../../crates/translate-kit/src/tier.rs): the same translations as standalone modules,
  and the run-time tier that produces them.

## `wasmshim-aarch64-translate`: the A64 half

[`wasmshim-aarch64-translate`](../../crates/cpu-aarch64-translate/src/lib.rs) decodes pages into
blocks (a block ends at a branch or an `SVC`) and lowers A64 to the IR (`a64.rs`): registers
as slots, NZCV as lazy flags, addressing modes, exclusives, the LSE atomics (`CAS`, `CASP`,
`LD<op>`, `SWP`, every size and ordering), the system registers it knows.
Scalar FP (`a64/fp.rs`), Advanced SIMD lanes (`a64/neon.rs`), fused multiply-add emulated
exactly (`a64/fma.rs`) and common SIMD integer and move instructions (`a64/simd.rs`) run
inline. A float result that is a NaN, a saturating lane that saturated, or an FMA outside its
exact range hands the instruction to the interpreter. An atomic reads and writes through one
check of the write TLB, which holds only pages that may also be read and are not code; a
misaligned address, a page that may not be read or written (read-only, or watched), or a store
into code is executed by the interpreter. The cryptographic instructions (AES, SHA-1,
SHA-256, SHA-512, 64-bit `PMULL`) call helper functions, one per instruction
([`crypto.rs`](../../crates/cpu-aarch64-translate/src/crypto.rs)): SHA rounds as integer
arithmetic, AES `SubBytes` as `i8x16.swizzle` lookups into the S-box held in constants, the
carry-less product from masked multiplications. `CRC32*` and `CRC32C*` call one helper per
polynomial, bit by bit with no table. An object file holds each helper once; a run-time
module holds the ones its code calls (the others are an `unreachable` stub). Still stepped:
half precision, pair exclusives and the rest of what is not listed. The back
half ([`emit.rs`](../../crates/cpu-aarch64-translate/src/emit.rs)) writes the A64 code shape;
`emit::Options` holds its switches, and the defaults are what ships. `TRANSLATOR_VERSION`
names the format; translations of another version are ignored at run time. The byte census
(`Options::census`, what each byte of a body does) is the crate's `census` feature, which only
xtask turns on: it is in no node, and translations are the same bytes with or without it.

## The engine

[`wasmshim-aarch64-engine`](../../crates/cpu-aarch64-engine/src/lib.rs): `local::DbtCpu` is a
`GuestCpu` over an `EngineMem` address space ([`mem.rs`](../../crates/cpu-aarch64-engine/src/mem.rs):
guest pages, the TLBs, installed translations, execution counters). The
[dispatcher](../../crates/cpu-aarch64-engine/src/dispatch.rs) loops:

```text
pc has a translation?  yes -> call the region; handle its exit code
                       no  -> the run-time tier counts blocks here?
                                yes -> interpreter, one basic block (count its executions)
                                no  -> interpreter, the page's blocks in one call
until the budget is used up or an event happens
```

**Untranslated pages run a page at a time.** Looking every block up and setting the
interpreter up for it cost untranslated code 30 to 60 % over the plain interpreter (`md5sum`
in a node with translations and the tier declined: 0.488 s against 0.352 s under
`wasmshim-run`; toybox's shell loop 2.19 s against 1.37 s). Translated code can only start at
an entry: an installed region's pc or an entry of the directory's record of the page. So where
the tier does not count blocks, the dispatcher hands the interpreter the page and a bitmap of
its entries (`EngineMem::page_run`, kept for 256 pages, direct mapped, per code version, and
forgotten when the page gains or loses a region or its directory lookup moves on: shell code
changes page every 15 instructions, and a node with translations re-enters the interpreter
after most system calls), and `Cpu::run_page` runs until control leaves the page, a branch reaches a marked entry, a store changes code anywhere,
an event or fault, or the budget (`run_page_plain` when the page has no entry). Exactness does
not rest on where it stops: everything it runs is the interpreter, which is exact; stopping at
entries keeps translated code running where it exists, and stopping after a code change lets
the dispatcher read the new entries. A page whose directory lookup has not happened yet runs a
block at a time (its lookups drive that lookup), as does every page under a block trigger.

**Counting stays in the page runs.** With the page trigger, a page's interpreted instructions
come from the retired count of each page run (`EngineMem::page_state`). Its blocks are counted
only in a window before each of its reports, the last quarter of the stretch since the previous
one (56 k to 64 k interpreted instructions, then 120 k to 128 k, ...), and only before a report
that can pay its rent (at least `rent` times `rent_base`, 64,000 by default): earlier reports are
dismissed without reading the page (`Tier::affords`). In a window the page runs count their own
blocks (`Cpu::run_page_counting`) into a per-page array kept apart from the address space
(`crate::window`, 256 pages), stopping at the first block start where the report is due, as a
dispatch per block would. With the default policy and nothing translated (`wasmshim-run`,
medians of 9, against the tier off): `sh -c 'echo hello; ls /'` +11 % before, +2.5 % now; the
5-round shell loop +14.7 %, +4.7 %; `ls /; ls /` +9.7 %, +2.2 %; `toybox` +16 %, +9 %.
[`page_runs.rs`](../../crates/linux-host-wasmtime/tests/page_runs.rs) checks each stop against
the interpreter, and `crates/cpu-aarch64/tests/page_run.rs` that page runs retire what one
interpreter run does, for any budget. Measured (`wasmshim-run`, medians of 7, seconds; the
plain node interpreting is 0.352 / 1.332 / 1.192 / 0.599):

| workload | plain node, two-tier engine | page node, tier declined |
|---|---|---|
| `md5sum` (0.9 MB) | 0.503 to 0.398 | 0.479 to 0.404 |
| shell loop, 1000 rounds | 2.286 to 1.818 | 0.412 to 0.405 |
| sort pipeline | 1.921 to 1.573 | 0.187 to 0.192 |
| fork and exec, 300 times | 0.984 to 0.818 | 0.296 to 0.295 |

Exit codes: `EXIT_JUMP` (continue at the new PC), `EXIT_SYSCALL`, `EXIT_BUDGET` (finish the
budget in the interpreter), `EXIT_MEM` (run that memory instruction and the rest of its block
in the interpreter, filling the TLB for each access, so that a block touching several pages for
the first time leaves once, and go on at the next block), and `jit_step` statuses. Translated
code calls `linux_jit_step` to have the interpreter execute one instruction and
`linux_jit_fill` to fill a TLB entry. The
write TLB never holds an executable page, so a store into code always reaches the interpreter,
which moves the page's code version; translations of the old version are not run again.

**A TLB miss leaves translated code.** A memory access that misses the TLB or fails its check
leaves the region with `EXIT_MEM`, in loops and outside them (`emit::Options::miss_exits`): no
miss arm calls the engine, repeats the access or flushes and reloads registers around a call,
which made translations about a third smaller (bytes of Wasm per guest instruction: 127 to 78
on a Node.js guest's profile of 3,491 pages, 105 to 70 on the OpenSSL bench set, 122 to 80 on
the page's; `cargo xtask census`). Exactness is the loop path's: nothing of the instruction
ran, the budget of it and of the rest of its block is given back, and the interpreter goes on
from there. What would make a miss repeat is kept out: a merged group spans at most 256 bytes
(a group across two pages fails its one check every time), a load in a group checked against
the write table leaves with `EXIT_MEM_WRITE`, for which the engine also fills the write entry
(the interpreter fills only a read entry for a load), and the engine keeps read entries across
stores and forks (below). Natively a miss now costs an exit, the interpreted rest of a block
and a re-entry where it cost a call. Against the translations before (`cargo xtask bench`,
later-run medians of 5 rounds), the workloads that start many processes or threads pay for
their first touches and for TLB conflicts (`fork-wait` +4 %, `xz-threads` +2 %); the others are
level or up to 10 % faster, and compiling the bench's toybox node on a first run takes 1.0 s
instead of 1.6 s. The run-time tier shares the shape: counted with `jit-model` on four
workloads (toybox's shell loop and `sha256sum`, OpenSSL's `sha512` and `tls`), it translated
the same blocks into 27 to 34 % fewer bytes. A host where leaving translated code costs much
more than a call can build with `miss_exits` off (`XTASK_TRANSLATE_OPTS=miss_exits=off`).

**Read and write permission.** A TLB entry exists only for an access the page allows now, as
the interpreter sees it (a debugger's watch view included). A write entry also stands for
"readable", and so does a write fill (`linux_jit_fill` for a write): translated code checks a
merged group of loads and stores, and an atomic's read and write, against the write TLB alone.
So a page whose reads are denied gets no write entry and no write fill: its stores and atomics
take the slow path, and its loads reach the interpreter, which raises the fault. Every change of a
page's permissions (`map`, `unmap`, `protect`, `set_watch`, set and cleared around each of a
thread's runs while a debugger watches) drops both of its entries. The translation format is
not involved: translated code does not know why a check misses.

**Stores outside translated code.** A store by the interpreter or the personality may make
its page resident or private (copy-on-write), so the page's read entry may point at the old
host page. A successful store within one page keeps that entry, derived again as a fill would
derive it (the page's current host address, or no entry if the page may not be read now); so
does a store across a page boundary, for each page it touched, up to 64 pages (the
personality's copies into guest memory, an unaligned store). A failed store, or a larger one,
drops the entries. A fork gives the new address space the read entries of the old one: until
a write moves a page, they point at the same shared page a fill in the copy would find (write
entries are dropped at a fork, as before). Dropping the entry on every store made an in-place
loop miss on every iteration: inside a loop, a miss leaves the region
(`EXIT_MEM`), the interpreter runs the rest of that block, its store into the page the loop
reads dropped the entry, and the next iteration's load missed again. AES-GCM over a TLS
record, whose loop body is one block of about 200 instructions, ran a third of its time in
the interpreter that way.

**Tagged addresses.** Data accesses ignore the top byte of their address (Linux runs user
code with `TCR_EL1.TBI0` set: [cpu.md](cpu.md#tagged-addresses)), so `0x02007ffe1000a740`, a
pointer Bionic's allocator (Scudo) tags, reads the page at `0x7ffe1000a000`. Translated code
does not mask anything: an entry is made under the tag of the access that filled it (its
`tag` field is the access's page with its top byte), and the inline check compares all 64
bits as before, so an access under that tag hits and one under another misses once and fills.
`tlb_index` reads only address bits 12 to 33, so every tag of a page shares the page's one
slot; the engine treats the slot's entry as the page's, whatever its tag: a fill checks and
maps the untagged page, and dropping (`unmap`, `protect`, a watch, a poke, a fork's
write entries) and the refresh after a store compare entries by their untagged page. A refresh
keeps the entry's tag, and a write fill keeps the read entry's tag when it holds the page
already: a loop that loads through one pointer and stores through another of another tag
keeps both entries (taking the store's tag made every load of such a loop miss). Rejected:
masking the top byte in every check (an `i64.and` with a constant in every access of every
translation, which untagged programs would pay for in size and time), and a CPU that hands
the memory untagged addresses (faults and watchpoints must name the address the program
used, and the entry must still be checked against what the code computes). Code that uses one
or two tags per page, as an allocator's callers do, runs translated: a hosted-engine test
(`linux-host-wasmtime/tests/tagged.rs`) runs an in-place loop whose loads and stores carry
tags, the same or two different ones, 200 times in both tiers with at most 6 interpreter
steps. A branch to a tagged register (`BR`, `BLR`, `RET`) drops the tag in both tiers as the
Arm ARM's `BranchAddr` does (bits 63:56 become copies of bit 55); `EXIT_JUMP` applies the same
to the PC translated code hands back. The exclusive monitor compares the low 56 bits, so a
store exclusive through another tag of the reserved address succeeds. `TRANSLATOR_VERSION` 21.

**Execute permission.** Translations are found by content, but a page gets them only while it
is executable (the ahead-of-time lookup, `install_page` and the run-time tier's `hot_page`
check), and they run only while the page's code version is the one they were installed at.
Gaining or losing execute permission (`map`, `unmap`, `protect`) moves the page's code version
and the code epoch (the `GuestMemory::code_epoch` contract), so the dispatcher's next lookup
drops them and the chain table loses its entries into the page before any translated code runs
again. Bytes that match translated code in a page that may not run are entered by the
interpreter, which raises the fault. The dispatcher's fast path checks nothing: the check
happens when a translation is installed (for the directory's, when an entry is resolved, see
below). A lookup miss in such a page is not cached and a block that reaches
the run-time threshold there counts again from zero, so the page is translated once it becomes
executable. A shared page is translated by its code version: its bytes can change through
another mapping or address space, so `PagedMemory::page_bytes` gives no content key for it and
the profiles never record it, but the run-time tier and the directory read it
(`PagedMemory::code_bytes`, a copy of the object's page): the tier keys its translation by the
page's version, and a page the directory holds is recorded at that version (in a copy made by
`fork` too), which a store to that page of the object moves, through any mapping in any address
space (`SharedPages`, per page; a truncation of the object's source moves every page's). Such a
store also makes each address space that runs the page or asked the directory for it forget
what it looked up there, so its new bytes are asked of the directory again.

**What a code-epoch move drops.** The epoch moves for a change listed per page (a store into
code, a `protect`) and with every store to a shared object that some mapping made executable
(`SharedPages::code_epoch`, which every address space's epoch includes). The dispatcher drops
the chain entries and stale regions of the listed pages and, for a shared store, of its own
shared pages that hold regions; every other
page's entries stay. A program that writes its executable shared memory often (a JIT's code
cache) therefore costs other address spaces one check per move, not a walk of their pages. A
change too large to list (more than `CODE_LOG_MAX` pages at once) drops every chain entry;
stale regions then go at their next lookup, and all at once only where the run-time tier may
reuse what they hold.

**Ahead-of-time directory.** The object linked into the module defines
`linux_aot_directory`. After two distinct untranslated entries into a page, the engine hashes
the page and looks it up, whatever address the page is mapped at. A hit records the page (its
directory page and one region record, valid for that code version); each entry is resolved
when it is first dispatched to, through an index of the directory page's entries by offset
that the engine instance builds once. So a new address space (every `fork` and `execve`)
pays per page it enters and per entry it runs, not for every block of every page: toybox's
pages hold about 300 entries each, of which a short-lived process runs a few. Entries looked
up before their page was found are looked up again, and nothing resolved under an older code
version is used. A forked address space (`EngineMem::fork`) inherits the page records that
are still current, at its own code versions: a record holds exactly while the page's version
is unchanged (it was made while the page was executable, and any store into it, change of its
execute permission or remapping moves the version), and copy-on-write gives the copy the same
bytes and permissions. Its entries are resolved again, each still checked for execute
permission and version.

**Run-time tier.** With a host that can instantiate modules, a page that has interpreted
enough to pay for its translation (below) gets its warm blocks translated into the same code an
ahead-of-time build would link, and installed. The capability is the WIT
interface `translate:jit` ([`jit.wit`](../../crates/translate-kit/wit/jit.wit)): "instantiate
this module against my memory and table". A host that answers `unsupported` turns the tier off
and the engine keeps interpreting. Translations are cached by page content.

**Code a guest generates.** A JIT compiler in the guest writes code into a page, makes it
executable, runs it, and rewrites it in place later. Each rewrite (a store, or a permission
change) moves the page's code version; the engine drops the old version's translations and
forgets the execution counts of their blocks, so the new code counts from zero and the tier
translates it when it is hot again. The stale translation is never entered.
[`generated_code.rs`](../../crates/linux-host-wasmtime/tests/generated_code.rs) checks this
against the interpreter, through `EngineInstance`, for a write-xor-execute page, a writable
executable one, and a page unmapped and mapped again at its address for new code (a JIT that
frees and reuses its code memory).

**Reclaiming.** A guest that rewrites code for hours keeps running translated:
- *When a translation is dead.* Each cached translation counts its users: the installed regions
  in live address spaces. A region goes when its page's code version moves (a listed code
  change kills the page's stale regions at once, from the dispatcher, instead of at their next
  lookup; exactly the ones a lookup would kill), when a retranslation takes over every one of
  its entries, or when its address space goes (exec, exit). A translation without users is
  *idle*. Page states go when their page's code changes or their address space goes.
- *Eviction.* Idle translations stay cached by content (a JIT often writes the same code again;
  fork and exec map the same pages) until room is needed; then the least recently installed
  goes first. The order is the tier's own install counter, never time or host state, so two
  runs of one machine evict the same translations and report the same statistics. An evicted
  translation's functions are given back (`release` in
  [`jit.wit`](../../crates/translate-kit/wit/jit.wit); `STATUS_RELEASE` for a host of the
  engine core module, `wasmshim_cpu_remote::abi`).
- *Why a released slot is never called.* Translated code reaches another module's functions
  only by loading a slot from the address space's chain table (with the target pc and the
  epoch checked), never through an index built into a module; calls between the regions of
  one page stay inside their module. Every `map`, `fast` and chain entry naming a slot belongs
  to a pc of a live region of the translation that owns it (`kill` clears all of them), and a
  translation is released only with no live region in any address space. Releases happen only
  from the dispatcher, between blocks: translated code is on the stack only inside `exec`, it
  returns to the dispatcher before any event (a system call, a fault) is reported, so a parked
  thread holds no frame of it and resumes only through a lookup
  (`dispatch::in_translated`, asserted where releases are issued).
- *Caps* count live things: `Policy::max_funcs` live functions in the host's table
  (default 2^20) and `Policy::max_records` live records (page states plus cached translations,
  default 65,536), the node's `--jit-max-funcs` and `--jit-max-records`. Room is made by
  evicting idle translations; the tier refuses new code (it then runs interpreted) only while
  every cached translation is in use.

`generated_code.rs` measures it: one page rewritten 2,000 times under `max_funcs` 48 and
`max_records` 64, each version run hot, every version translated and exact, the table steady
at 825 slots and the engine's memory at 2,359,296 bytes from the 100th rewrite on, with 5,975
modules released and 5,974 of them placed in released slots. Content cycling over 8 versions:
with room for all 8, 0.05 compiles and 2.95 cache hits per rewrite; with room for one (as
evicting idle translations at once would be), 3 compiles per rewrite.

**What the tier costs, counted.** A node built with feature `jit-model`
(`cargo xtask build --jit-model`, `wasmshim_aarch64_engine::model`) runs the tier against a host
that accepts every module and places none: the tier plans, translates and caches exactly as for
a real host, and where the dispatcher finds one of its slots it runs the region in the
interpreter, counting its instructions as translated for as long as translated code would stay
in the page's translation. Every instruction is interpreted, so results are the interpreter's,
and `wasmshim-run --stats` shows the tier's work deterministically: modules, functions, Wasm
bytes, instructions translated and run translated, retranslations. On the page's examples it
reproduces what the page measures (the five-iteration shell loop: 24 modules, 517,329 bytes;
`sleep 10`: 32,398 bytes).

In the page, translating costs about 0.22 µs per byte of Wasm (the translator in the node,
about 0.20; the host's compile and instantiation, the rest; natively the translator takes
0.085 µs per byte, 10.3 µs per instruction translated, `translate_speed`), about 120 bytes per
instruction translated, and an instruction run translated saves about 10 to 12 ns. So a
translated instruction repays itself only after about 2,000 executions; translating every
block of a page that ran twice once one block ran 128 times (the policy before this one) made
short programs two to three times slower than interpreting them.

**The policy** (`wasmshim_translate::tier::Policy`, the node's `--jit-policy KEY=N,...`):
- *Trigger:* a page is reported to the tier after `page_insns` (16,000) interpreted
  instructions, then at twice as many, and so on, until translated. Its blocks are counted only
  in a window before each report (the dispatcher above).
- *Rent:* a page is translated only once it has interpreted `rent` (1,000) times the
  instructions its translation would take plus `rent_base` (64, what any module costs): rent
  until the rent paid equals the price, then buy. Most pages of a short program never pay, so
  they cost nothing; a page that pays has already spent about what its translation costs.
- *What is translated:* the blocks that ran `warm` (64) times in the window; a retranslation
  (`retranslations`, 8 per page version) takes only the new ones (`incremental`).
- *Reuse:* a page's first execution in an address space installs a cached translation of the
  same bytes (`probe`): a program run again, or forked, starts translated where it was before.
- *Off by default:* `budget` (retired instructions per instruction translated, a bound on the
  tier's share of a run: it cost the long hashes 15 to 18 % in the page and bought nothing), and
  `threshold`, the block trigger alone (`Policy::blocks`, the node's `--jit-threshold N`;
  `--jit-threshold 0` turns the tier off).

Counted on the counting node (toybox commands; "run transl." the share of instructions run
translated; Wasm in kB), tier alone, the policy before against this one:

| command | retired | before: run transl. / modules / Wasm | now: run transl. / modules / Wasm |
|---|---|---|---|
| `uname -a` | 30,582 | 12.6 % / 5 / 47 | 0 / 0 / 0 |
| `sh -c 'echo hello; ls /'` | 298,108 | 50.0 % / 17 / 266 | 0 / 0 / 0 |
| `cat /etc/os-release` | 26,009 | 8.8 % / 5 / 52 | 0 / 0 / 0 |
| shell loop, 5 rounds | 699,087 | 75.4 % / 24 / 517 | 0 / 0 / 0 |
| `sleep 10` | 23,491 | 8.2 % / 4 / 32 | 0 / 0 / 0 |
| `toybox` | 177,180 | 74.2 % / 10 / 92 | 0 / 0 / 0 |
| `sh -c 'ls /; ls /'` | 345,228 | 43.6 % / 17 / 265 | 0 / 0 / 0 |
| `sha256sum` (0.9 MB) | 49,310,698 | 99.9 % / 12 / 314 | 98.3 % / 4 / 26 |
| `md5sum` (0.9 MB) | 38,667,194 | 99.9 % / 12 / 102 | 98.2 % / 4 / 19 |
| shell loop, 200 rounds with `echo` | 17,974,720 | 98.0 % / 51 / 1,212 | 67.8 % / 13 / 227 |

With the page's profile linked (its 24 pages), the policy before translated 32 more modules
(485 kB) on the 200-round loop, for code the profile already covers 93.8 %; this one
translates nothing there, nor on any short command, and only `md5sum` (no profile covers it:
1.4 % to 99.0 %, 2 modules, 13 kB) and `sha256sum` (one module of 701 bytes).
`generated_code.rs` (`churn_under_trigger_policies`) runs rewritten code under the policy
before, a page trigger without rent and this one, exact against the interpreter; the hosted
suites run under the block trigger and, in CI, again under the page mechanics
(`WASMSHIM_TIER_MECHANICS=pages`).

*Room for heat kept across processes* (not built): a program run many times, each process too
short to pay its rent, never runs translated. The tier would keep heat by page content
(`PageKey`) next to its translation cache: an address space that goes would report each page
that interpreted at least a quarter of the floor, with its content key and its warm blocks (the
engine hashes only those pages), and the tier would add the heat to the key. A key whose summed
heat pays its rent would be translated at a point a run decides, never a time: the exit that
crosses the line, or the next exec that maps that content (where `probe` already looks the
content up and installs what the cache has).

**Profiling.** `profile::ProfCpu` is the interpreter one block at a time, counting block
entries; hot blocks are recorded as `PageProfile`s keyed by content, the input of
`wasmshim_aarch64_translate::aot::translate_page` and `object`. A `Profile` also keeps each
page's heat (the block entries counted in it), and `Profile::merge` adds profiles together
(entries united, heat summed).

**The profile file** ([`profile/format.rs`](../../crates/cpu-aarch64-engine/src/profile/format.rs)):
one deterministic CBOR map, `{"format": "aarch64-profile", "version": 1, "pages": [...]}`,
each page `{"key", "bytes", "entries", "heat"}` (the content key, the 4 KiB page, its hot
offsets in increasing order, its heat), pages in key order. A profile has one byte form, so
the same run gives the same file and merging in any order gives the same file.
`Profile::decode` accepts exactly what `Profile::encode` writes: another format or version, a
field missing, extra or misshapen, an offset that is not an instruction in the page, or a key
that is not the SHA-256 prefix of its page is an error.

A development-only variant, `wasmshim-aarch64-engine-module`, builds the engine as an import-free
core module driven through the `wasmshim-cpu-remote` ABI; `wasmshim-wasmtime::EngineInstance`
hosts it in its own wasmtime store and compiles what it asks for.

## Exactness

Translated code retires exactly what the interpreter would:

- every block first checks that the budget left covers the whole block; if not it exits with
  `EXIT_BUDGET` before running anything, and the dispatcher finishes the budget in the
  interpreter;
- a block that leaves early (a syscall, `EXIT_MEM`, a `jit_step` that faults) gives back the
  budget of the instructions it did not retire; a stepped instruction counts as not retired
  unless the engine's status says it did (`STATUS_CODE`), and the engine takes it off then;
- loops unrolled for speed check the budget once for all their copies; the checked loop stays
  the exact slow path;
- the dispatcher derives the retired count from the budget consumed, so `retired()` agrees;
- translated code runs only in a page that is executable now, whatever entered it (the
  dispatcher, a chained tail call from another region, a fall-through from the page before):
  elsewhere the interpreter runs and raises the same fault, at the same PC, with the same
  retired count (see "Execute permission" above);
- a load or store the page (or a debugger's watch view) denies reaches the interpreter, which
  raises the fault at that instruction (see "Read and write permission" above);
- with debugger breakpoints armed, `DbtCpu::run_debug` interprets one instruction at a time,
  because a region is never stopped mid-way at an arbitrary address.

[`differential.rs`](../../crates/cpu-aarch64-translate/tests/differential.rs) runs random
encodings per instruction class through the interpreter and as translated regions in wasmtime
and requires identical registers, flags, PC, memory and budget.
The suites in [`linux-host-wasmtime/tests/`](../../crates/linux-host-wasmtime/tests/) build the
engine module (with ahead-of-time translations of their own pages) and run it in wasmtime
through `EngineInstance`, against the interpreter, for both tiers:
[`execute_permission.rs`](../../crates/linux-host-wasmtime/tests/execute_permission.rs) (pages
that never were or stopped being executable, entered by the dispatcher, by chaining and by
falling through, and shared views of one object with different permissions),
[`watchpoints.rs`](../../crates/linux-host-wasmtime/tests/watchpoints.rs) (loads and stores,
merged and chained, under read, write and read-write watch views set on installed regions and
cleared between runs) and [`atomics.rs`](../../crates/linux-host-wasmtime/tests/atomics.rs)
(LSE atomics inline, and under watch views, on a read-only page and on executable memory).

## What this tree can build today

- `cargo xtask build` links an **empty** ahead-of-time object into `wasmshim_linux_node.wasm`
  ([`build.rs`](../../components/linux-node/build.rs)). That node interprets everything;
  `--engine auto` picks the interpreter because no translation is linked.
- `cargo xtask aot <recipe> [PATH...]` builds a node that runs translated code
  ([`xtask/src/aot.rs`](../../xtask/src/aot.rs)). It needs no run: it takes every code page of
  the image's AArch64 ELF files (or of the files named), finds block entries with the kit's
  linear sweep (`static_entries`: the page start, the instruction after each block end, direct
  branch targets inside the page), translates them (`aot::translate_page`, `aot::object`) and
  builds the node with `LINUX_AOT_OBJ` set to the object, into `target/aot/<recipe>/`. A page
  is found at run time by its content, so the node also runs any other image; pages and entries
  the sweep did not cover run in the interpreter. For toybox: 195 pages, 41,834 blocks, about
  18 MiB of Wasm. `cargo xtask bench` runs this node and the interpreter on a fixed set of
  toybox programs (a shell loop, a sort pipeline, `sha256sum`, a fork-and-exec loop). It
  checks that they agree exactly, and that this node runs nearly all of each program's
  instructions translated, each above a floor. The speed-up depends on the program: loops of
  guest instructions gain most, fork and exec little. The numbers, and how to read them, are
  in [benchmarks.md](../benchmarks.md).
- `cargo xtask aot <recipe> --profile FILE... [--max-pages N]` builds the node from
  **profiles** instead, into `target/aot/<recipe>-profile/`: only the pages and blocks profiled
  runs showed hot, which gives a smaller object than a sweep of a large image. It never
  replaces the swept node in `target/aot/<recipe>/` (what `cargo xtask bench` measures as
  `aot`); `--out DIR` puts either build elsewhere. The files are merged (`Profile::merge`);
  `--max-pages N` keeps the `N` pages with the most heat (ties by key). The cap counts pages
  because heat is counted per page: the cut is a prefix of the heat ranking, the same pages
  whatever the translator makes of them, and the summary line prints the share of the heat kept
  and the size, so a size goal is met by choosing `N`. A profile comes from a run of the
  profiling node:

  ```sh
  cargo xtask build --profiler     # target/profiler/wasmshim_linux_node.wasm
  cargo run --release -p wasmshim-run -- --image target/images/toybox.tar \
      --profile-out toybox.profile target/profiler/wasmshim_linux_node.wasm \
      --engine profile /bin/toybox sh -c '...'
  cargo xtask aot toybox --profile toybox.profile --max-pages 16
  ```

  `cargo xtask profile --bench [WORKLOAD...] [--max-pages N]`
  ([`xtask/src/profile.rs`](../../xtask/src/profile.rs)) does all of it for a fixed set of
  runs, the bench's workloads: it profiles each, builds the node into `target/aot/bench/`, and
  checks each run against the interpreter (the profiling run and the translated run give the
  interpreter's output, exit status, retired count and virtual time, and the translated run
  runs translated code). It prints each run's translated share and what the translations add
  to the node, as bytes and gzipped. CI runs it on the shell loop and the sort pipeline.

  The profiling node is the node with the `profile-out` feature: its `--profile-out PATH`
  writes the profile when the guest exits, through `wasi:filesystem`, which the plain node does
  not import ([node.md](node.md)). `wasmshim-run --profile-out FILE` preopens an empty
  directory of its own for it and moves the file to `FILE` after the run. An embedder reads the
  same profile with `wasmshim_linux_node::profile()` and saves it with `Profile::encode`.
  For toybox and a shell loop of 20,000 iterations followed by `seq 10000 | rev | sort |
  sha256sum` (1.42 billion instructions; the same output, retired count and virtual time on
  every node):

  | node | pages | blocks | Wasm | node size | translated | run (one host) |
  |---|---|---|---|---|---|---|
  | interpreter | | | | 19.4 MB | 0% | 21.6 s |
  | sweep | 195 | 41,834 | 18,149 KiB | 39.2 MB | 99.7% | 3.8 s |
  | profile | 45 | 1,836 | 856 KiB | 20.5 MB | 99.98% | 3.0 s |
  | profile, `--max-pages 11` (90.1% of the heat) | 11 | 867 | 406 KiB | 19.9 MB | 87.8% | 8.2 s |

  The profile node runs slightly more of this workload translated than the sweep node: a profile
  names every block entry the run took, indirect branch targets included, which a linear sweep
  can miss.
- `wasmshim-linux-node`'s `jit` feature imports `translate:jit`; `cargo xtask build --jit`
  builds it into `target/jit/`. The translator ships in every node (the engine links the tier's
  code either way), so the feature adds only the import's glue: about 11 KB, 4 KB gzipped.
  **Natively there is no host for the tier, by design.** `wasmshim-run` declines the import
  (a node built with `jit` runs there on its ahead-of-time code and the interpreter), so it is
  the reference that a host serving the tier is compared with; the tier itself is tested
  engine-side, its modules compiled by `EngineInstance` (`crates/linux-host-wasmtime`, which
  holds the engine as a core module in its own store). A host that answers `unsupported` turns
  the tier off in the engine: no more counting and no translations made for nothing.

## What a translated run still interprets

A profile names the blocks its run entered, and a page's translation has entries only for those.
The profile is taken on the profiling node, which interprets everything and is about ten times
slower than translated code, and a program whose paths depend on time (an interactive program
polling its input, a runtime with timers) takes other branches at full speed. The blocks it
reaches then run in the interpreter, though their page is translated. Typed into at full speed,
an interactive JavaScript program (Claude Code 2.1.336, a 200 MB executable of the Bun runtime)
on a node translated from its profiles ran a tenth of its instructions interpreted, and that was
half of its busy time. Most of it started where a conditional branch falls through, at offsets
no profile named; a profile that records every block entered once, not sixteen times, changed
nothing.

The node finds those pages itself. With the `profile-out` feature, `--profile-out PATH` on the
two-tier engine (no `--engine profile`) turns on a record in the dispatcher
(`dispatch::record_interpreted`): each run of the interpreter counts its instructions against
the code page where it started (by address space, page and code version). A page is kept once
`INTERPRETED_FLOOR` (10,000) of its instructions ran interpreted, and its bytes are copied then;
a shared page without stable bytes is not kept. When the guest exits, the node writes them as a
profile (`dispatch::interpreted_profile`): each kept page whole, with every block start the
linear sweep finds in it (`static_entries`), and its interpreted instructions as heat. Merged
with the first profiles, it gives the node again with those pages covered. The record costs
nothing when off (a test of one cell per interpreted run) and one map lookup per interpreted
run when on. `--engine interp` refuses `--profile-out`: it has nothing translated to miss.

```sh
cargo xtask aot <recipe> --profile first.profile --profiler --out rec   # the recording node
wasmshim-run ... rec/wasmshim_linux_node.wasm --profile-out interpreted.profile ...   # at full speed
cargo xtask aot <recipe> --profile first.profile --profile interpreted.profile
```

Measured on that program, typed into twice per node with 24 keys at full speed (its JIT off;
the echo is from a key typed to the key on the screen, with the node's one CPU shared by all
its threads):

| node | pages | blocks | Wasm | node size | first compile (wasmtime) | translated while typing | interpreter's share of busy time | echo (median) |
|---|---|---|---|---|---|---|---|---|
| from three profiles | 6,721 | 291,553 | 109,278 KiB | 163.8 MB | 20 s | 89.4 to 89.5% | 46 to 47% | 0.16 to 0.21 s |
| and the pages a translated run interpreted | 6,771 | 409,000 | 141,084 KiB | 197.6 MB | 34 s | 99.7 to 99.8% | 12 to 14% | 0.10 to 0.16 s |
| every block start of every profiled page | 6,721 | 1,803,506 | 522,406 KiB | 599.9 MB | 567 s | 98.9 to 99.4% | 15 to 18% | 0.10 to 0.12 s |

The second node took one more run on the first (the same keys, 109 s, and a scripted run, 26 s,
on that program: 516 and 337 pages recorded) and 17 s of translation. It covers pages the
profiles never held (50 of them), which the third cannot. The third needs no second run, but
translates every block of every profiled page: a node three times the size, which wasmtime takes
nine and a half minutes to compile. It was built for this measurement only; `cargo xtask aot`
has no option for it.

**Pages whose bytes change, not yet covered.** A run of a large managed runtime's service
process (6.16 billion instructions, translated from a profile of its own run) still interpreted
329 million of them, and 21.5 million exits of its translated code found no translation at
their target. Two kinds of page are left. The hottest interpreted page moved its code version
19 times and so never matched the ahead-of-time directory, whose pages are keyed by bytes that
do not change. A runtime's JIT code cache is executable memory shared between two mappings: the
run-time tier now translates such a page by its code version (above), and a store to the
object moves the version of the page stored to and no other, so code appended to one page
leaves the translations of the cache's other pages in place
(`crates/linux-host-wasmtime/tests/shared_code.rs`). What is left is a hot page whose bytes keep
changing: code appended to the page it runs in. Measured by
`crates/linux-host-wasmtime/tests/appended_code.rs` (24 routines appended one at a time and each
run after every append, so the page runs its new code while it is still being written), with
the default policy at 20 runs per append 7.4 % of the instructions ran translated where the
routines share one page, and none where each has a page of its own (too few runs to be hot);
at 400 runs per append, 81.5 % and 83.6 %. A trigger of one block (`--jit-threshold 0`) ran
59.6 % translated in one page, with 187 compiles and 1,325 translations dropped, against 100 %
with a page each (74 compiles): each append moves its page's version and drops every
translation in it, the unchanged routines' too. Keeping a translation whose bytes did not
change across a version move needs the extents of its blocks; that is not built.

## Limits

- Engine state is global to the engine instance (translated code calls back through symbols that
  carry no state pointer): one cell on `wasm32`, one per thread natively
  ([`state.rs`](../../crates/cpu-aarch64-engine/src/state.rs)). Engines on different native
  threads are independent; engines on one thread share the run-time tier and the counters.
- The run-time tier's memory is bounded by its caps: at most `max_records` records (about 165
  bytes each, measured, so about 11 MB at the default 65,536) and, with a host that honours
  `release`, at most `max_funcs` live functions in the host's table. The host's own memory is
  not bounded: `wasmshim-wasmtime` keeps every module it compiled, its bytes and its code, for a
  later request of the same bytes, and every instance it made stays in its store until the
  engine is dropped. A boot of 411 s of wall time compiled 1,394 modules of 10.1 MB of
  Wasm, none dropped (measured). A host that ignores `release` also grows its table.
- When code changes are not listed page by page (too many pages at once, or a shared object
  stored to from elsewhere), every page with regions is checked: a cost per address space of
  its translated pages, paid only then.
- The remote engine's host-facing services assume a trusted host and panic on bad arguments.
  As a core module, the engine keeps a panic's message for its host (`jit_panic`), which
  `wasmshim-wasmtime` puts in the call's error.
