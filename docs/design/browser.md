# The node in a browser (`web/`)

[`web/`](../../web) runs the node ([node.md](node.md)) in a browser tab, on the
[codelib-web](https://github.com/backkem/codelib/tree/main/web) host kit: the page plays the part
of [`wasmshim-run`](../../crates/linux-run/src/main.rs). Nothing in the node changes for it: it is
the node with ahead-of-time translations of what the page's own examples run linked in, and
its run-time tier (`jit`) for the rest (see [Translated code](#translated-code)), transpiled to JavaScript and core modules with the
kit's pinned jco.

**Guarantee.** A browser run repeats itself: one command and one seed give the same output bytes
and the same virtual time. It is not guaranteed to match a native run byte for byte (the order
of work inside one instant follows jco's runtime, and entropy comes from another generator), but
for the page's examples stdout, stderr, the exit status and the virtual time all equal
`wasmshim-run`'s, and the test checks that.

## What the page serves

| The node imports | `wasmshim-run` | The page ([`src/node.ts`](../../web/src/node.ts)) |
|---|---|---|
| `wasi:clocks` (0.2 and 0.3) | a virtual clock from 0 that jumps to the next timer when every task waits; wall clock 2026-01-01T00:00:00Z plus that | the kit's `virtualWorld`: the same, driven by the kit's event loop, which reports the component idle and lets the clock jump |
| `wasi:random` | splitmix64 per stream from `--seed` | the kit's seeded generator (another algorithm: other bytes for the same seed) |
| `wasi:cli` arguments, stdio, exit | `linux-node` plus the arguments; stdout and stderr written through as they are produced; `I32Exit` | the same arguments; stdout and stderr streamed to the page as they are written; `exit-with-code` recorded and the guest unwound |
| `linux:host/blob` | the tar file, read at offsets | the image in memory: `size` and `read` slice an `Uint8Array` (`blob-words` too, for a node built with it) |
| stdin | the process's stdin, one line at a time when nothing else can move | keystrokes posted by the page (`--console` only) |
| `translate:jit` (the `jit` build) | declined: `unsupported` (the reference) | [`src/jit-host.ts`](../../web/src/jit-host.ts): modules instantiated against the node's own memory and table |

The exit status is the guest's, or 0 when `run` returns, as natively; 125 when the node itself
fails (a missing program, bad options).

## The run

```text
page    fetch assets.json; compile the core modules; fetch the image (gzip) and inflate it
        per run: runInWorker(worker.js, { node, image, args, seed }), deadline 5 min
worker  virtualWorld({ seed, args: ['wasmshim-linux-node', ...args] }); wasiImports(world) + blob imports
        instantiate(wasmshim-linux-node.js, imports, { modules })  ->  call wasi:cli/run  ->  exit status
        world.now() is the virtual time; performance.now() around run is the wall time
```

One run per Worker: jco's runtime and the kit's loop are global to a realm, and terminating the
Worker is the only way to stop a component that computes forever. The image (about 0.9 MB
uncompressed) is copied into each Worker.

The node waits between scheduling quanta and in `nanosleep` through WASI 0.3's
`monotonic-clock.wait-until`: the kit's world arms a timer, the loop finds the component idle and
moves the clock to it. `sleep 10` therefore takes ten virtual seconds and a few milliseconds of
wall time.

**The first run of a command in a tab is slower than the later ones**, because Chromium
compiles the node's WebAssembly functions on their first call (measured with
`cargo xtask web --bench`, [benchmarks.md](../benchmarks.md)). On the page's node, the first
command (`uname -a`) takes 58 ms against 11 in later runs, and the first that reaches the
profile's translated code for the shell (`echo hello; ls /`) 71 against 22; on the plain node
the same two pay 22 and 6.5 ms more than later, and on the run-time tier's node without the
profile 26 and 7. The extra follows the profile's translated code. The page is ready about
70 ms after navigation, too soon to have compiled a 4.6 MB node; later runs in the tab, each in
a new Worker, reuse what was compiled.

With lazy compilation off (an earlier run with `--eager-compile`, before the tier's policy and
the page runs changed; [benchmarks.md](../benchmarks.md)), the page's node ran the first
`uname -a` in 19 ms against 53 lazily and the first `echo hello; ls /` in 57 against 80.5: 58 of
the 98 ms the two commands paid went. What was left (33 ms on the shell command) is likely
Chromium optimizing the translated code's hot functions after their first calls (inferred, not
measured). The cost moved into the load: the page's node was ready 141 ms after navigation
instead of 72 (the plain node 105 instead of 66), whether or not the visitor ran anything;
loading the page again changed by 5 ms or less. So the page leaves compilation lazy: a visitor
pays only for what they run, after the page is up, and over the first two commands no more than
eagerly (98 ms in the commands then, against 69 at load and 40 in the commands). A page has no
standard switch for eager compilation anyway. What a page could do is warm up: run a short
command out of sight once it is ready, so the first click finds the common code compiled. That
would save the first click up to about 45 ms for a Worker and a node instance right after load;
it is not built, and these numbers do not ask for it.

**The shell.** With `--console`, the node reads raw keystrokes from `wasi:cli/stdin@0.3` with a
pump task that always has a read pending. Under a virtual world, a read that waits for the user
would leave the component idle with nothing to wake it, and the loop would report a deadlock. The
kit waits for a pending stdin read `patient`ly (its loop's `patient`, since kit 0.1.1): while
the guest has timers, virtual time runs; when it waits for keystrokes alone, the loop waits for
them in wall time. The binding only hands the page's keystrokes to the world as its `stdin`.

## Translated code

The page ships translated code for what it runs, and nothing else. `cargo xtask web` builds the
node with `cargo xtask profile --web` ([`xtask/src/profile.rs`](../../xtask/src/profile.rs),
[`xtask/src/web.rs`](../../xtask/src/web.rs)):

- **The runs** are the page's own: every example button's `data-command` and the Shell
  button's `data-shell` in [`page/index.html`](../../web/page/index.html), split into arguments
  as the page splits them. The HTML is the one list: the page's test runs every button too. A
  visitor's shell session is not known in advance, so the shell is profiled with a fixed
  stand-in session (`SHELL_SESSION` in `web.rs`: `ls`, `echo`, `cat`, a loop, a pipeline).
- **The node**: each run on the profiling node (`--engine profile`), the profiles merged, the
  hottest pages kept (`--max-pages`, default `web::MAX_PAGES`), translated and linked into
  `target/aot/web/wasmshim_linux_node.wasm`; `scripts/build.mjs` ships that node
  (`WASMSHIM_NODE`).
- **The check**, before anything is shipped: every run through `wasmshim-run` on that node gives
  the plain node's interpreted stdout, stderr, exit status, retired count and virtual time, and
  runs translated code. In the tab, the page's test opens the page with `?stats` (the node then
  prints its `--stats` lines), runs every button and requires the same as `wasmshim-run --stats`
  on the same node, all but the `engine:` and `jit:` lines, which say which code ran translated.

Code the page's runs did not show hot (a command a visitor types that no example runs) is
the run-time tier's ([The run-time tier](#the-run-time-tier)); until it is hot, it is
interpreted, with the same result.

**The cap.** The page's runs touch 42 hot pages. Most of what they execute is `sha256sum` (49
of their 52 million instructions), and heat counts block entries, so a small cap keeps its
pages and leaves the short examples' startup code interpreted. Measured with `cargo xtask profile --web --max-pages N`
(every run exact and translated at each cap; node bytes and `gzip -9` of the node over the plain
node's):

| `--max-pages` | heat kept | Wasm | node bytes added | gzipped | least translated run |
|---|---|---|---|---|---|
| 8 | 92.2% | 128 KiB | +179,784 | +62,622 | 27.6% (`sleep 10`) |
| 16 | 97.6% | 276 KiB | +367,708 | +125,114 | 76.3% (`toybox`) |
| **24** (default) | 99.2% | 343 KiB | +471,227 | +165,549 | 88.2% (`sleep 10`) |
| 42 (all) | 100% | 427 KiB | +635,051 | +235,774 | 90.7% (`sleep 10`) |

24 keeps every example at least 88.2% translated (`sha256sum` 99.5%, the shell session 94.4%)
for about 165 KB more gzipped download; the last 18 pages cost another 70 KB for two or three
points.
In a browser (`cargo xtask web --bench --caps 8,42`, [benchmarks.md](../benchmarks.md);
measured on one machine before the run-time tier's default policy became rent, below, and with
the larger translations from before every TLB miss left translated code), cap 42 ran every
example within 2.5 ms of cap 24 in later runs, for 76 KB more gzipped, and cap 8 was slower on
every short example (the shell loop 110 ms against 27, `echo hello; ls /` 55 against 24),
because the tier's policy then made up the missing pages expensively. Under rent the tier
translates nothing on the short examples, so that cost is mostly gone; the comparison predates
the policy and has not been measured again. On a server on the same host, no cap changed the
load time measurably; the bytes count on a real connection, and the translated code's compile
cost moves into the first runs (see [The run](#the-run)).

## The run-time tier

The page's node is built with `jit`: code that no profile covered (a program a visitor types,
code a guest generates) is translated in the tab once interpreting it has cost about what
translating it will (the policy, below), through the import
`translate:jit` ([`jit.wit`](../../crates/translate-kit/wit/jit.wit)), which the page serves with
[`src/jit-host.ts`](../../web/src/jit-host.ts):

- jco instantiates the node's core modules through a hook the kit passes on
  (`instantiateCore`); the host's `wrap()` keeps the exports of the core instance that exports
  `__indirect_function_table`, the engine's.
- `instantiate(module, funcs)` checks the module (imports only from `engine`, exports exactly
  `f0`…, no start function, no data or element segments), compiles it with
  `new WebAssembly.Module` (synchronously: the node runs in a Worker), instantiates it against
  the engine's memory, table and step and fill functions, and only then grows the table and
  appends the functions. Every failure is returned as `unsupported`, `invalid` or `declined`,
  never thrown (a thrown `Error` would trap the node).
- `release(first, funcs)` takes back exactly one module it placed (anything else is `invalid`
  and changes nothing): its slots become null, so the module's instance can be collected,
  and the run goes to a free list that `instantiate` takes from before the table grows (a
  browser table never shrinks). The engine releases only from its dispatcher, between blocks,
  after removing every way its code could reach those slots.
- The kit transpiles the node with only WASI imports async, so this import is synchronous: the
  virtual clock cannot move while a module compiles, and the guest sees nothing of it.

One host per run (each run is a new node instance with a new table). `?jit=off` makes the host
decline every module, for a run without the tier; with `?stats` the status line shows the host's
counters (modules, functions, modules released, live slots, bytes, compile milliseconds,
refusals by kind).

`?jit-threshold=N` passes the node `--jit-threshold N`: a block trigger besides the
policy's, the interpreted executions of a block before its page is translated (0: the tier is
off). `?jit-policy=KEY=N,...` passes it
`--jit-policy KEY=N,...`, the rest of the tier's policy ([node.md](node.md)). Like `?jit=off`,
both are measurement switches for `cargo xtask web --bench`. The page passes only what the node
accepts (`tierArgs` in [`src/main.ts`](../../web/src/main.ts)): a threshold of digits up to
2^32 - 1, and a policy of the node's keys, each once, with digits in each key's range; anything
else drops that switch whole, so a mistyped policy never runs as half of one.

**What the tier costs** (measured with `cargo xtask web --bench --more-commands` and named
policies, later runs; [benchmarks.md](../benchmarks.md)). The policy and its counts are in
[engines-and-translation.md](engines-and-translation.md); here is what it does in the tab.

- **Under the policy before** (a page translated once one of its blocks ran 128 times, with
  every block that ran twice; `--policy before=threshold=128,page-insns=0,rent=0,rent-base=0,warm=2,incremental=0,probe=0`),
  the tier alone made short programs slower than the interpreter: the 5-round shell loop took
  142.5 ms against 32, `echo hello; ls /` 80.5 against 24, `toybox` 35 against 15.5, and even
  the 200-round loop 429.5 against 330. With the profile it still translated what the profile
  covered: the 200-round loop took 248.5 ms on the page's node against 166.5 with the profile
  alone. The time went into translating in the node, about 0.2 ms per KB of Wasm (inferred
  from those runs; the host's compile is 0.016 ms per KB, measured), for pages whose short
  blocks never ran long enough to repay it.
- **The default now is rent**: a page is translated only once interpreting it has cost about
  what translating it will. The tier alone translates nothing on the short commands and is 0 to
  13% above the interpreter there, at the table's 1 ms resolution (`toybox` 17 ms against 15,
  `echo hello; ls /` 25.5 against 24, the 5-round loop 34 against 32, `uname -a` and `cat` equal).
  Long programs get faster: `md5sum /bin/toybox` 114 ms against 486.5, `sha256sum` 144 against
  745, the 200-round loop 303 against 333. With the profile's pages, the page's node translates
  nothing on any example but one page for `sha256sum`, and runs the 200-round loop at the
  profile's speed (164.5 ms, the same as with the tier declined).
- **What is left is counting.** With every compile put off (`--policy count=budget=4294967295`)
  the tier still counts and decides: the 200-round loop takes 404 ms against 331.5 with the tier
  off (`--policy off=threshold=0`), and on the short commands it takes what the default does,
  so their 0 to 13% is counting. With the tier off, its node is at parity with the plain node
  (331.5 against 333 on the 200-round loop).

## Size

The release node is 19.4 MB, 16.5 MB of it DWARF line tables: the build drops the core modules'
`.debug_*` custom sections (the name section stays, for stack traces). The page downloads about
3.3 MB of node (core module and jco's glue) and the 0.6 MB gzipped image, plus 60 KB of the kit.
The translations make the node 471 KB larger, 166 KB gzipped (measured on the whole node, as
`cargo xtask web` prints it; the download is the transpiled core modules without DWARF, which a
browser build will show). The run-time tier adds almost nothing: the translator is in every
node, and `jit` adds the import's glue, about 5 KB (2.4 KB gzipped).

## Limits

- The run-time tier compiles in the Worker, between two guest instructions: a run that meets
  much new hot code pauses for each compile (wall time only). Nothing it compiled outlives the
  run, so every run of a program compiles its hot pages again.
- Within a run the tier keeps at most its caps (`--jit-max-funcs`, `--jit-max-records`, see
  [engines-and-translation.md](engines-and-translation.md)) and evicts idle translations to
  stay under them; only while every translation is in use does new code run interpreted.
- No memory cap and no instruction budget: a run ends at its exit or its wall-clock deadline.
- No network: the plain node is built without `net`.
- The shell gets a line at a time from an input field; its output has terminal control
  sequences removed.
