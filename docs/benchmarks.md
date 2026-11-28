# Benchmarks (`cargo xtask bench`)

The engines promise that speed is invisible: the interpreter and the two-tier engine with
translated code retire the same instructions and give the same output and virtual time
([design/engines-and-translation.md](design/engines-and-translation.md)). `cargo xtask bench`
measures the one thing that does differ, wall-clock time, on a few real programs. It also
checks the promise on those programs: it **fails if two runs disagree** on anything
deterministic, or if translated code covers less of a workload than that workload's floor.
It **never fails on a timing**.

The code is in [`xtask/src/bench.rs`](../xtask/src/bench.rs) and
[`xtask/src/bench/`](../xtask/src/bench/).

## Running it

```sh
cargo xtask bench                      # build everything, then measure (a few minutes)
cargo xtask bench --check              # exactness only: one run per variant, no timing
cargo xtask bench sort fork-wait       # only these workloads
cargo xtask bench --node mine=path/to/wasmshim_linux_node.wasm   # one more variant
cargo xtask bench --set openssl        # the OpenSSL set, on a Debian image (see below)
```

| Option | Default | Meaning |
|---|---|---|
| `--set NAME` | `toybox` | the workload set: `toybox`, or `openssl` |
| `--check` | off | one run per workload and variant, with the compile cache; prints and writes no timings |
| `--no-build` | off | use the image, nodes and `wasmshim-run` already built (fails if one is missing) |
| `--first N` | 3 | first runs per workload and variant |
| `--later N` | 5 | later runs per workload and variant |
| `--node NAME=PATH` | none | one more variant: the node at `PATH`, run with its default engine (repeatable) |
| `WORKLOAD...` | all | the workloads to run, by name |

Without `--no-build` it first builds the set's image (`cargo xtask image <recipe>`) and its
ahead-of-time node: for the toybox set `cargo xtask aot toybox` (which also rebuilds the plain
node), for the OpenSSL set a node from a profile of the set's own workloads (below). Then it
builds `wasmshim-run`, so every node comes from the current tree. A node built from an older
tree can legitimately retire a different count.

The table goes to stdout. The same data goes to `target/bench/bench.json`
(`target/bench/check.json` with `--check`; `bench-openssl.json` and `check-openssl.json` for
the OpenSSL set). When runs disagree, each variant's stdout and stderr are written to
`target/bench/output/`.

## Workloads: the toybox set

All of them run on the toybox image (`images/toybox.toml`). Each is deterministic by
construction (no randomness, no clock, no input), runs for roughly 1 to 2 seconds
interpreted on a current desktop, and checks its own output. The expected output is fixed
in the source and checked by a unit test, or, for `sha256sum`, computed from the image.

| Name | What runs | What it exercises |
|---|---|---|
| `start` | `toybox true` | the floor: booting the node, mounting the image, loading a program. Every other workload pays it too |
| `shell-loop` | a 1000-round `while` loop of `$(( ))` arithmetic and `[` in `toybox sh` | the shell interpreter, without fork |
| `sort` | `seq 10000 \| rev \| sort \| sha256sum` | a four-process pipeline: fork, exec, pipes, sorting |
| `sha256sum` | `sha256sum` of `/bin/toybox` three times | a compute loop over a file read from the image |
| `fork-wait` | a shell loop that runs `toybox true` 1000 times | fork, exec and wait, with very little guest work per process |

## Workloads: the OpenSSL set

`cargo xtask bench --set openssl` runs stock, dynamically linked Debian programs: glibc 2.41
with its loader, OpenSSL 3.5.1 (`openssl`, libssl, libcrypto) and xz 5.8.1, from
`images/debian-openssl.toml` (Debian 13 packages pinned at snapshot.debian.org). Unlike
static toybox, these programs detect the CPU at run time: OpenSSL reads `AT_HWCAP` and picks
its SHA, AES and GHASH code from it, and glibc runs its threads' atomics.

The guest's random stream is seeded (`wasmshim-run --seed`, default 1), so key generation and
encryption are deterministic too. What depends on it (keys, ciphertext, compressed bytes) is
printed to standard error, which is compared across engines but not pinned; standard output
holds digests the host computes, checked by unit tests.

| Name | What runs | What it exercises |
|---|---|---|
| `start` | `openssl info -cpusettings` | the floor: loading glibc, libssl and libcrypto; prints which code OpenSSL picked |
| `sha512` | `openssl dgst -sha512` of 8 MiB | SHA-512 |
| `sha256` | `openssl dgst -sha256` of 4 MiB | SHA-256 |
| `aes-gcm` | `openssl cms` encrypting 512 KiB with AES-256-GCM to a P-256 key, then decrypting | AES-GCM, ECDH, HKDF |
| `tls` | `openssl s_server -WWW` and `s_client` on loopback: a TLS 1.3 handshake (`TLS_AES_256_GCM_SHA384`) and 512 KiB transferred | sockets, two processes, the TLS stack |
| `xz-threads` | `xz -T4` compressing 48 KiB in 16 KiB blocks, then decompressing | four threads: glibc's mutexes, condition variables and atomics |

The key and certificate in `aes-gcm` and `tls` are made by each run (`openssl req`, subject
`CN=test-only`) and thrown away: test material only.

**Which code OpenSSL picked.** One command shows it, as a check rather than a guess:

```sh
wasmshim-run --image target/images/debian-openssl.tar NODE.wasm /usr/bin/openssl info -cpusettings
```

It prints `OPENSSL_armcap=0x...`, OpenSSL's capability bits (`include/crypto/arm_arch.h`):
`0x1` NEON, `0x4` AES, `0x8` SHA-1, `0x10` SHA-256, `0x20` PMULL, `0x40` SHA-512. Today it is
`0x7d`: the node advertises all of those in `AT_HWCAP` ([cpu.md](design/cpu.md)), so OpenSSL runs
its ARMv8 AES, GHASH and SHA code. The `start` workload pins that line, so a change to
`AT_HWCAP` changes its expected output in the same commit.

**What the advertised features change.** Measured when `AT_HWCAP` went from `FP | ASIMD` to
also `ATOMICS`, `AES`, `PMULL`, `SHA1`, `SHA2`, `SHA512`, `CRC32` and `JSCVT` (off: the commit
before; on: that commit). Retired instructions and virtual time are exact and the same on
both engines; the translated share is the `aot` variant's, with the profile recorded again
with the bits on (off: 415 pages, 10,271 blocks, 5,729 KiB of Wasm; on: 419 pages, 10,240
blocks, 5,680 KiB).

| workload | retired off | retired on | virtual ns off | virtual ns on | translated off / on |
|---|---|---|---|---|---|
| `start` | 7,662,888 | 7,652,184 | 7,600,000 | 7,600,000 | 99.4% / 99.4% |
| `sha512` | 167,658,628 | 43,893,932 | 167,602,146 | 43,802,130 | 99.4% / 99.5% |
| `sha256` | 121,203,641 | 19,122,451 | 121,202,146 | 19,102,130 | 99.6% / 98.3% |
| `aes-gcm` | 174,254,265 | 125,914,267 | 174,211,222 | 125,848,225 | 99.4% / 99.2% |
| `tls` | 156,120,410 | 106,710,972 | 1,136,303,186 | 1,087,084,158 | 99.0% / 99.1% |
| `xz-threads` | 91,751,138 | 91,748,884 | 91,697,033 | 91,694,779 | 99.7% / 99.7% |

Wall time on the machine of the example below, with nothing else running: later runs' `run`
median in seconds, off then on.

| workload | `interp` | `aot` |
|---|---|---|
| `start` | 0.119 / 0.122 | 0.022 / 0.024 |
| `sha512` | 1.692 / 1.444 | 0.109 / 0.082 |
| `sha256` | 2.765 / 0.584 | 0.094 / 0.073 |
| `aes-gcm` | 2.593 / 1.897 | 0.233 / 0.223 |
| `tls` | 2.398 / 1.677 | 0.271 / 0.253 |
| `xz-threads` | 1.473 / 1.478 | 0.106 / 0.111 |

The toybox set (static, it does not read `AT_HWCAP`) retires exactly what it did, with the same
shares and wall times within 2%. Most of the change is OpenSSL's ARMv8 SHA and AES code; glibc's atomics (LSE) take a
few thousand instructions off every workload, and xz's CRC32 code a few hundred (more with
`--check=crc32`: 91,450,197 to 91,081,179). Nothing in either image contains `FJCVTZS`.

**The translated node** of this set comes from a profile, not a sweep. Sweeping the image's
34 files would translate 3200 code pages into 250 MiB of Wasm (a 300 MB node, minutes to
compile). Without `--no-build`, the bench profiles every workload of the set and builds the
node from the profiles into `target/aot/bench-openssl/` (`profile::node`, the code behind
`cargo xtask profile`), checking it against the interpreter on each run. That node is the
`aot` variant here.

**Not in CI.** The image is about 8 MB to download, from snapshot.debian.org, and profiling
the set adds minutes. CI's `bench --check` stays on the toybox set; run this set by hand, or
in a job of its own.

## Variants

A variant is a node file plus the node options it runs with:

| Name | Node | Options |
|---|---|---|
| `interp` | the plain node (`cargo xtask build`) | `--engine interp` |
| `aot` | the node with every code page of the image translated ahead of time (`cargo xtask aot toybox`) | default (`auto`, which is the two-tier engine) |

The list is data (`default_variants` in `bench.rs`). Another kind of node is one more entry
there, or `--node NAME=PATH` on the command line, with no other change. Only `aot` is held
to the floors on the translated share (`floor: true` on its entry); a `--node` variant is
not.

**A node built from a profile** is a `--node` variant, not a default one: it needs a
profiling node, a profiling run per workload and two more node builds. `cargo xtask profile
--bench` profiles the bench's own workloads (all of them, or the ones named), builds the node
into `target/aot/bench/` (a profile build never replaces the swept node in
`target/aot/toybox/`, which is the `aot` variant) and checks it against the interpreter; then
bench it beside the others:

```sh
cargo xtask profile --bench shell-loop sort       # target/aot/bench/wasmshim_linux_node.wasm
cargo xtask bench --node profile=target/aot/bench/wasmshim_linux_node.wasm
```

A profile only covers what its runs executed: a workload that was not profiled runs mostly
interpreted on that node, by design.

## Method

- **Rounds.** First runs come before later runs. In each round, every workload runs once on
  every variant, in an order that rotates by one per round and per workload, so no variant
  always runs first or always runs right after another one.
- **First run.** `wasmshim-run --no-cache`: the node is compiled from its bytes, which is
  what the first run of a new node build costs.
- **Later run.** The node is loaded from a compile cache, a directory of the bench's own
  (`target/bench/run-cache`). The cache is emptied when a full bench starts and primed with
  one unmeasured `start` run per variant before the later runs. A later run that does not
  hit the cache prints a warning.
- **Phases.** `wasmshim-run` reports `load` (reading the node, then compiling or
  deserializing it), `instantiate` and `run` (instantiation to exit) on its timing line. The
  bench adds `process`, the wall time of the whole `wasmshim-run` process. It reports
  medians (and the minimum `run`) for first and later runs separately.
- **Exactness.** Every run uses the node's `--stats`. For each workload, all runs of all
  variants must give the same stdout, guest stderr, exit status, retired instructions and
  virtual time. Each workload must also exit 0 with its expected stdout.
- **Translated share.** The two-tier engine's counters (`engine: translated=…
  interpreted=…`) give the share of instructions that ran inside translated code. The
  interpreter has no such line (`-`). The share is deterministic for a given build, so it is
  checked like the exact results: each workload has a floor (`min_translated` in
  `workloads.rs`, about two points below what it measures), and the `aot` variant fails
  below it, with `--check` too. A failure means a hot loop of that workload no longer runs as
  translated code. Either the translations do not cover it (a change to the sweep or to what
  the translator accepts), or translated code keeps leaving it for the interpreter: a
  memory check that misses every time, an instruction the translator hands to the
  interpreter. The engine's `step-stats` feature
  ([design/node.md](design/node.md)) shows which. Lower a floor only together with the
  change that explains it.
- **Node size.** The bytes of each node's `.wasm`. The *translations* column is the node's
  size minus the plain node's, the bytes the linked translated code adds.

## Reading the output

The table has four parts. The first three are deterministic for a given tree and image:

1. **Exact results**: per workload, the exit status, retired instructions, virtual
   nanoseconds and stdout digest that every run reproduced.
2. **Nodes**: per variant, the node's size, what its translations add, and its options.
3. **Share of instructions that ran translated**, per workload and variant, and the
   workload's floor.
4. **Wall time in seconds, measured on this machine**: first runs, then later runs, then the
   later runs' `run` median as a speed-up over the first variant (`interp`).

Subtract `start` from a workload's `run` to see the workload without the startup floor. A
high translated share with no speed-up means the time goes somewhere other than guest
instructions: system calls, ELF loading, or the engine's own work per address space. Until
ahead-of-time translations were resolved per entry, every `fork` and `execve` installed every
entry of every code page the new process touched, and `fork-wait` ran no faster than the
interpreter for that reason. A low share has two causes. Either the
translations do not cover the hot blocks (the ahead-of-time sweep did not find them), or
translated code keeps leaving them. Inside a loop, a memory access that misses the TLB
leaves translated code, and the interpreter runs the rest of that block. An access that
misses on every round turns most of the loop back into interpreted code. Before the TLB
index folded in the high page bits, `sha256sum` ran a third translated for that reason: its
loop read the top stack page and the top `mmap` page, and the two evicted each other.

The JSON file has the same parts in the same order. `variants` (with `held_to_floor`) and
`workloads` (with `result`, `min_translated_share` and `engine`) are deterministic, and
`measurements` holds the timings with the host (`os`, `arch`, `cpus`) and the time they
were taken (`unix_time`). `measurements` is `null` with `--check`. `exact` is `false` when a
deterministic check failed.

## What it does not show

- **One machine, one image.** The timings describe the machine, the load on it and this
  toybox build. Another CPU, operating system, wasmtime version or image moves them.
- **Wall time varies.** The medians of a few runs smooth the noise but do not remove it. A
  difference of a few percent between two benches is noise unless it holds up over
  repeated runs. Treat every number as a measurement, never as a result.
- **Cold is the compile cache, not the disk.** A first run compiles the node, but the
  operating system's file cache is not dropped, so the node and image files are usually
  already in memory.
- **Not a model of Linux performance.** Virtual time is a function of retired instructions
  (one nanosecond each by default), not of what the same program costs on hardware.
- **Not every engine.** `wasmshim-run` serves no run-time translation (`translate:jit`), so
  that tier is not measured here; the page benchmark below measures it in a browser.

## The page benchmark (`cargo xtask web --bench`)

The browser page ([design/browser.md](design/browser.md)) measured in headless Chromium,
through the page's own Playwright setup. It needs what `cargo xtask web --test` needs: Node 24,
npm and a Chromium.

```sh
cargo xtask web --bench                  # build the nodes and three page builds, then measure
cargo xtask web --bench --caps 8,42      # also the page's node at other caps
cargo xtask web --bench --eager-compile  # also loads and first runs with lazy compilation off
cargo xtask web --bench --more-commands --policy off=threshold=0
                                         # also a named tier policy, on more commands
cargo xtask web --bench --dry-run        # the nodes and the manifest only (no Node.js needed)
```

| Option | Default | Meaning |
|---|---|---|
| `--runs N` | 5 | runs of each command per variant in one page: the first and `N - 1` later ones |
| `--firsts N` | 3 | more first runs of each command per variant, each in a fresh page |
| `--loads N` | 3 | cold loads per variant, and as many warm ones |
| `--caps N,N...` | none | more variants: the page's node built with at most `N` profile pages (one more node and page build each) |
| `--eager-compile` | off | measure the loads and the first runs again with V8's lazy WebAssembly compilation off (`--js-flags=--no-wasm-lazy-compilation`) |
| `--jit-threshold N` | none | `&jit-threshold=N` on every variant whose node has the run-time tier, but a named policy's: the node's `--jit-threshold`, a block trigger besides the policy's page trigger (0: the tier off) |
| `--policy NAME=KEY=N,...` | none | repeatable: two more variants, `tier[NAME]` and `profile+tier[NAME]`, with that run-time tier policy (below); no more page builds |
| `--more-commands` | off | also measure the commands where tier policies differ (below) |
| `--no-build` | off | reuse the nodes in `target/web-bench/nodes/` |
| `--dry-run` | off | stop before npm |

**The variants.** Four, from three page builds (one per node; the page's query selects the
rest):

| Variant | Node | Page |
|---|---|---|
| `interp` | the plain node: no translations, no run-time tier | `?stats` |
| `profile` | the page's node (its profile's 24 hottest pages, `web::MAX_PAGES`), tier declined | `?stats&jit=off` |
| `profile+tier` | the page's node, as the page ships it | `?stats` |
| `tier` | the run-time tier alone (`cargo xtask build --jit`), no profile pages | `?stats` |

**Tier policies.** `--policy NAME=KEY=N,...` adds `tier[NAME]` (the `tier` node) and
`profile+tier[NAME]` (the page's node) with the run-time tier's policy set by the page's query:
the key `threshold` becomes `&jit-threshold=N`, the node's `--jit-threshold`, and the node's
`--jit-policy` keys (`warm`, `retranslations`, `page-insns`, `rent`, `rent-base`, `incremental`, `budget`,
`probe`; see [design/node.md](design/node.md)) become `&jit-policy=KEY=N,...`, its
`--jit-policy`. A key the node does not take, a value out of its range or a key given twice
fails at the command line, so the page never drops what was asked for; the bench also checks that
the page passed each run exactly the switches its query asks for. A policy's variants take only
its own keys, never `--jit-threshold`; a policy with no keys (`--policy today=`) measures the
node's defaults under a name. For example, to compare the default policy with the one before it
(a block trigger of 128 executions, every block that ran twice translated), with counting alone
(every compile put off) and with the tier off:

```sh
cargo xtask web --bench --more-commands \
  --policy before=threshold=128,page-insns=0,rent=0,rent-base=0,warm=2,incremental=0,probe=0 \
  --policy count=budget=4294967295 \
  --policy off=threshold=0
```

**The commands** are the page's example buttons (`data-command` in `web/page/index.html`)
and `md5sum /bin/toybox`, which no example runs, so no profile covers it. `--more-commands`
adds two where tier policies differ: one shell running the same short command twice
(`sh -c 'ls /; ls /'`) and a shell loop of 200 iterations.

**What it measures** (`web/test/bench.mjs`), per variant:

- **Bytes.** The server is the page's own (`scripts/serve.mjs`), on the same host. It does not
  compress: what it sends is the files as they are. The bench reports those bytes and, per
  file, `gzip -9` sizes it computes itself, for a server that does compress. It sends the
  cache headers GitHub Pages sends (`max-age=600`, an ETag), so a browser may keep files.
- **Loads.** A cold load is a fresh browser context: empty HTTP and code caches. A warm load
  is the same page loaded again in that context. Each is timed from navigation start to the
  page's `ready` state, with when the node's core modules and the image finished downloading
  (Resource Timing). The page compiles the modules while they stream in, so download and
    compile overlap: compiling is at most the time from the last module's download to `ready`,
  and with lazy compilation (the default) most functions are compiled on first call instead,
  during the first runs.
  The page instantiates the node per run, not at load.
- **First runs.** Every command once in each of `--firsts` fresh pages per variant (a fresh
  context, the page loaded, the commands in order), plus the first round of the page of the
  later runs: the first time a tab runs each command. Reported as a median with its range.
- **Later runs.** Every command `--runs - 1` more times in one loaded page per variant, in an
  order that rotates per round. Each run is a fresh Worker and node instance, as on the page, so
  the run-time tier starts over every run.
- **Per run:** the run's own wall time (the Worker's, from instantiation to exit), the page's
  time from the click to the result (its overhead: the Worker, instantiation), the
  instructions that ran translated and interpreted (the engine's `[linux] engine:` line), the
  tier host's counters (modules, functions, bytes, compile milliseconds) and the engine's
  `[linux] jit:` line: blocks found hot, pages translated, retranslations, compiles the budget
  put off (`deferred`), pages not yet translated for their rent (`renting`), cache probes at a
  page's first execution and how many found a translation (`probed`), bytes of Wasm made.
- **Eager compilation** (`--eager-compile`). Chromium compiles WebAssembly functions on their
  first call; the loads and first runs are measured again with that off, so the cost moves
  from the first runs into the load.
- **Exactness.** Every run gives `wasmshim-run`'s stdout, stderr (but for the `engine:` and
  `jit:` lines, which say which code ran translated), exit status and virtual time on the
  same node, and every variant gives the same as every other. A difference fails the bench.
  Wall time is never asserted.

The table goes to stdout; the same data, and every sample, goes to `target/bench/web.json`.

**What it does not show.** One machine, one headless Chromium; the server is on the same host,
so there is no network latency and no bandwidth limit: on a real connection the bytes matter
more than these load times say. Wall time varies between runs. The first run of a command in a
tab also pays for compiling the node's functions it reaches first (Chromium's lazy WebAssembly
compilation, as `--eager-compile` showed; see below); later runs in the tab do not.

### An example of the page benchmark

One run on 2026-11-27 in a Linux guest on a quiet 24-core x86-64 desktop, headless Chromium
154, with the run-time tier's default policy (rent; see
[design/engines-and-translation.md](design/engines-and-translation.md)) and untranslated pages
run a page at a time:
`cargo xtask web --bench --more-commands --policy count=budget=4294967295 --policy off=threshold=0`,
default counts. `[count]` puts off every compile (the budget is never met): the tier counts and
decides, and translates nothing. `[off]` turns the tier off (`--jit-threshold 0`): the `tier`
node then interprets as the plain node does. It shows what the output looks like and is not a
reference to compare against (see above).

```text
Sites (one page build per node): bytes as served (no compression) and gzip -9, in kB
site           node      site      gzip  what
plain         20332      4753      1540  the plain node: no translations, no run-time tier
tier          20343      4775      1542  the run-time tier alone (`cargo xtask build --jit`): no profile pages
shipped       20987      5419      1725  the page's node: its profile's 24 hottest pages and the run-time tier

Policies (variants tier[NAME] and profile+tier[NAME]: the same page builds, the page query differs)
  count            budget=4294967295
  off              threshold=0

Loads, ms from navigation start, median of 3 (measured on this machine; warm: the same page loaded again)
variant             | cold ready  modules    image  kB sent  kB gzip | warm ready  kB sent cached
interp              |       63.1     51.9     36.6     3655     1423 |       45.8        0     11
profile             |       69.5     50.5     39.5     4305     1608 |         45        0     11
profile+tier        |       67.6     48.4     37.9     4305     1608 |       46.9        0     11
tier                |       68.1     46.5     39.3     3661     1425 |       42.7        0     11
tier[count]         |       66.1     47.3     38.7     3661     1425 |       43.1        0     11
profile+tier[count] |       66.3     47.1     36.1     4305     1608 |       46.9        0     11
tier[off]           |       65.7     46.4       37     3661     1425 |       43.3        0     11
profile+tier[off]   |       68.9     49.1       38     4305     1608 |       46.4        0     11

Runs, ms (measured on this machine): the run's own wall time (instantiation to exit). First: median [min-max] of 4 first runs, each in a fresh page; later: median of 4
command / variant                  |  first   [min-max]   later overhead | transl.  insns t  insns i |  hot pages retr defer rent  probed    kB compile
/bin/toybox uname -a
  interp                           |     33     [32-35]      11       63 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |   57.5     [54-59]      11     62.5 |   88.7%    27.1k     3441 |    0     0    0     0    0     0/0     0       0
  profile+tier                     |     58     [56-59]      11     62.7 |   88.7%    27.1k     3441 |    0     0    0     0    0     0/0     0       0
  tier                             |     37     [37-38]      11       63 |    0.0%        0    30.6k |    0     0    0     0    0     0/0     0       0
  tier[count]                      |   38.5     [38-39]      12     62.3 |    0.0%        0    30.6k |    0     0    0     0    0     0/0     0       0
  profile+tier[count]              |     56     [52-59]    11.5     62.4 |   88.7%    27.1k     3441 |    0     0    0     0    0     0/0     0       0
  tier[off]                        |   34.5     [34-36]      11     62.7 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |   56.5     [54-58]    11.5     62.5 |   88.7%    27.1k     3441 |    -     -    -     -    -       -     -       0
/bin/toybox sh -c 'echo hello; ls /'
  interp                           |   30.5     [29-31]      24     67.8 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |     72     [71-75]      22     69.3 |   93.1%   277.6k    20.5k |    0     0    0     0    0     0/0     0       0
  profile+tier                     |     71     [69-73]      22     69.6 |   93.1%   277.6k    20.5k |    0     0    0     0    0     0/0     0       0
  tier                             |   32.5     [32-33]    25.5       66 |    0.0%        0   298.1k |    6     0    0     0    6     0/0     0       0
  tier[count]                      |     33     [33-33]    25.5     61.9 |    0.0%        0   298.1k |    6     0    0     0    6     0/0     0       0
  profile+tier[count]              |     71     [69-75]      22       65 |   93.1%   277.6k    20.5k |    0     0    0     0    0     0/0     0       0
  tier[off]                        |   31.5     [31-32]      23     67.8 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |     70     [68-70]      22     69.8 |   93.1%   277.6k    20.5k |    -     -    -     -    -       -     -       0
/bin/toybox cat /etc/os-release
  interp                           |     12     [12-12]      11     63.5 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |     14     [13-14]      11     63.4 |   89.7%    23.3k     2687 |    0     0    0     0    0     0/0     0       0
  profile+tier                     |     14     [14-14]      11     63.5 |   89.7%    23.3k     2687 |    0     0    0     0    0     0/0     0       0
  tier                             |     13     [13-13]      11     63.4 |    0.0%        0    26.0k |    0     0    0     0    0     0/0     0       0
  tier[count]                      |     13     [13-13]      12     62.4 |    0.0%        0    26.0k |    0     0    0     0    0     0/0     0       0
  profile+tier[count]              |     14     [14-14]      11     63.7 |   89.7%    23.3k     2687 |    0     0    0     0    0     0/0     0       0
  tier[off]                        |     12     [11-12]    10.5     64.8 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |     14     [14-14]      11     63.8 |   89.7%    23.3k     2687 |    -     -    -     -    -       -     -       0
/bin/toybox sh -c 'i=0; while [ $i -lt 5 ]; do echo $i; i=$((i+1)); done'
  interp                           |     30     [30-31]      32     68.4 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |   33.5     [32-34]      25     55.9 |   93.9%   656.3k    42.8k |    0     0    0     0    0     0/0     0       0
  profile+tier                     |     33     [32-33]      25     65.5 |   93.9%   656.3k    42.8k |    0     0    0     0    0     0/0     0       0
  tier                             |     41     [40-42]      34       67 |    0.0%        0   699.1k |   21     0    0     0   21     0/0     0       0
  tier[count]                      |   40.5     [40-41]      34     58.1 |    0.0%        0   699.1k |   21     0    0     0   21     0/0     0       0
  profile+tier[count]              |     33     [32-33]      25     56.2 |   93.9%   656.3k    42.8k |    0     0    0     0    0     0/0     0       0
  tier[off]                        |     30     [30-30]      32       69 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |     32     [32-33]    24.5     57.1 |   93.9%   656.3k    42.8k |    -     -    -     -    -       -     -       0
/bin/toybox sleep 10
  interp                           |     14     [14-14]      13     61.4 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |     15     [15-15]      15     59.9 |   88.6%    20.8k     2668 |    0     0    0     0    0     0/0     0       0
  profile+tier                     |     15     [15-15]    14.5     60.3 |   88.6%    20.8k     2668 |    0     0    0     0    0     0/0     0       0
  tier                             |     15     [15-15]      14     60.5 |    0.0%        0    23.5k |    0     0    0     0    0     0/0     0       0
  tier[count]                      |     15     [15-15]      14     60.7 |    0.0%        0    23.5k |    0     0    0     0    0     0/0     0       0
  profile+tier[count]              |     15     [15-15]      14     60.5 |   88.6%    20.8k     2668 |    0     0    0     0    0     0/0     0       0
  tier[off]                        |     14     [14-14]    13.5     59.4 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |     14     [14-14]      14     60.4 |   88.6%    20.8k     2668 |    -     -    -     -    -       -     -       0
/bin/toybox sha256sum /bin/toybox
  interp                           |    747   [744-748]     745     60.3 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |  152.5   [150-155]     132     65.5 |   99.5%   49.05M   256.1k |    4     0    0     0    3     0/0     0       0
  profile+tier                     |  150.5   [149-153]   129.5     61.6 |   99.7%   49.16M   152.1k |    4     1    0     0    3     0/4     1     0.5
  tier                             |  167.5   [166-169]     144     57.1 |   98.6%   48.60M   706.6k |   18     4    1     0   14     0/4    26     1.3
  tier[count]                      |    777   [776-779]   770.5     64.6 |    0.0%        0   49.31M |   21     0    0    18    3     0/0     0       0
  profile+tier[count]              |  148.5   [148-150]   129.5     74.8 |   99.5%   49.05M   256.1k |    4     0    0     1    3     0/0     0       0
  tier[off]                        |  741.5   [739-744]     747     60.2 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |  143.5   [143-146]   128.5     65.6 |   99.5%   49.05M   256.1k |    -     -    -     -    -       -     -       0
/bin/toybox
  interp                           |     15     [15-15]      15     60.1 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |     15     [14-16]    14.5     59.1 |   95.9%   170.0k     7176 |    0     0    0     0    0     0/0     0       0
  profile+tier                     |     15     [14-15]      14       60 |   95.9%   170.0k     7176 |    0     0    0     0    0     0/0     0       0
  tier                             |     17     [17-17]      17     67.7 |    0.0%        0   177.2k |    6     0    0     0    6     0/0     0       0
  tier[count]                      |     17     [17-17]      17     74.4 |    0.0%        0   177.2k |    6     0    0     0    6     0/0     0       0
  profile+tier[count]              |     15     [15-15]      14     66.7 |   95.9%   170.0k     7176 |    0     0    0     0    0     0/0     0       0
  tier[off]                        |     15     [15-15]    15.5     59.8 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |   14.5     [14-15]      15     58.4 |   95.9%   170.0k     7176 |    -     -    -     -    -       -     -       0
/bin/toybox md5sum /bin/toybox
  interp                           |    489   [487-490]   486.5     63.2 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |  520.5   [515-526]     509     69.4 |    1.4%   530.1k   38.14M |    5     0    0     0    4     0/0     0       0
  profile+tier                     |  123.5   [121-124]     107     63.8 |   98.9%   38.26M   410.3k |    9     2    1     0    7     0/4    13     0.7
  tier                             |    116   [116-118]     114     58.3 |   98.2%   37.96M   702.8k |   17     4    1     0   13     0/4    19     1.3
  tier[count]                      |  495.5   [492-501]   487.5     63.6 |    0.0%        0   38.67M |   21     0    0    17    4     0/0     0       0
  profile+tier[count]              |  503.5   [499-506]     494     73.6 |    1.4%   530.1k   38.14M |   12     0    0     8    4     0/0     0       0
  tier[off]                        |    489   [487-491]   489.5     58.4 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |    504   [503-509]     499     68.7 |    1.4%   530.1k   38.14M |    -     -    -     -    -       -     -       0
/bin/toybox sh -c 'ls /; ls /'
  interp                           |   26.5     [26-27]      26       66 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |     25     [24-25]      24       66 |   92.0%   317.6k    27.6k |    0     0    0     0    0     0/0     0       0
  profile+tier                     |     25     [25-25]      24     66.9 |   92.0%   317.6k    27.6k |    0     0    0     0    0     0/0     0       0
  tier                             |   28.5     [28-29]      28     73.4 |    0.0%        0   345.2k |    6     0    0     0    6     0/0     0       0
  tier[count]                      |     29     [29-29]      28     63.5 |    0.0%        0   345.2k |    6     0    0     0    6     0/0     0       0
  profile+tier[count]              |     25     [24-25]      24     56.9 |   92.0%   317.6k    27.6k |    0     0    0     0    0     0/0     0       0
  tier[off]                        |   26.5     [26-27]    25.5     66.4 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |     24     [24-24]      24     66.1 |   92.0%   317.6k    27.6k |    -     -    -     -    -       -     -       0
/bin/toybox sh -c 'i=0; while [ $i -lt 200 ]; do echo $i; i=$((i+1)); done'
  interp                           |    333   [332-334]     333     61.1 |       -        -        - |    -     -    -     -    -       -     -       0
  profile                          |    168   [165-171]   164.5     71.3 |   93.8%   16.86M    1.11M |   39     0    0     0   39     0/0     0       0
  profile+tier                     |  167.5   [167-172]   164.5     59.9 |   93.8%   16.86M    1.11M |   39     0    0     0   39     0/0     0       0
  tier                             |  314.5   [312-318]     303     65.9 |   67.2%   12.07M    5.90M |  125    13    0     0  112     0/0   238       4
  tier[count]                      |    401   [400-411]     404     67.1 |    0.0%        0   17.97M |  127     0    0   106   21     0/0     0       0
  profile+tier[count]              |    168   [167-169]   163.5     62.2 |   93.8%   16.86M    1.11M |   39     0    0     0   39     0/0     0       0
  tier[off]                        |    333   [330-333]   331.5     55.6 |       -        -        - |    -     -    -     -    -       -     -       0
  profile+tier[off]                |    165   [164-166]   162.5     66.7 |   93.8%   16.86M    1.11M |    -     -    -     -    -       -     -       0
(insns t, i: instructions the engine ran translated and interpreted, its `[linux] engine:` line; hot, pages, retr, defer, rent, probed, kB: its `[linux] jit:` line's hot, compiled, retranslated, deferred, renting, probed and wasm (blocks found hot; pages translated; translations of a page version translated before; compiles put off by the budget; pages not translated yet for their rent; a/b: of b cache probes at a page's first execution, a found a translation; bytes of Wasm made); compile: the host's milliseconds compiling them)
```

How to read it, with the caveats above (later-run medians unless said otherwise):

- **Loads** do not tell the variants apart on a server on the same host: cold ready is 63 to
  70 ms and warm ready 43 to 47 ms everywhere. The profile adds 650 kB raw (185 kB gzipped) to a
  cold load, which counts on a real connection.
- **The page's node** (`profile+tier`) translates one page of 1 kB at run time on the page's
  examples (for `sha256sum`) and nothing else; it is within 2 ms of the fastest variant on each of
  them, and the 200-round shell loop runs at the profile's speed (164.5 ms, as without the
  tier). The tier is what makes `md5sum`, which no profile covers, fast: 107 ms against 509
  with the tier declined and 486.5 interpreted.
- **The run-time tier alone** (`tier`) translates nothing on the short commands and is 0 to
  13% above the interpreter there, at the table's 1 ms resolution: `uname -a` and `cat` 11
  against 11, `echo hello; ls /` 25.5 against 24, the 5-round loop 34 against 32, `toybox` 17
  against 15. It is faster on the long ones: the 200-round loop 303 against 333 (67% run
  translated, 13 pages), `md5sum` 114 against 486.5, `sha256sum` 144 against 745.
- **`[off]` and `[count]`** separate what the tier costs. With the tier off, the `tier` node is
  at parity with the plain node (the 200-round loop 331.5 against 333; the short commands within
  1.5 ms, the hashes within 0.6%). `[count]` counts and decides as the default does but compiles nothing: the 200-round
  loop takes 404 against 331.5 off, and on the short commands it matches the default tier
  (nothing is translated there either), so what the tier alone costs on them is its counting.
- **First runs** are slower than later ones on the nodes with the profile's translated code:
  the first `uname -a` takes 58 ms on the page's node and the first `echo hello; ls /` 71,
  against 33 and 30.5 on the plain node and 37 and 32.5 on the `tier` node, which runs the
  same engine without the profile's pages; later runs take 11 and 22 to 25.5 everywhere. This
  run did not measure eager compilation, but the penalty follows the translated code, as the
  earlier run below showed lazy compilation does.
- **`md5sum` with the tier declined** (`profile`, 1.4% translated) takes 509 ms against 486.5
  on the plain node (4.6% more). Before untranslated pages ran a page at a time it was 570
  against 502 (13.5% more): the dispatcher's per-block lookup, which
  [design/engines-and-translation.md](design/engines-and-translation.md) measures natively.

**Lazy compilation, measured earlier.** One run on 2026-11-27, before the tier's policy and the
page runs changed, with `--eager-compile` (V8's `--no-wasm-lazy-compilation`): on the page's
node, the first `uname -a` took 19 ms with lazy compilation off against 53 with it on, and the
first `echo hello; ls /` 57 against 80.5 (11.5 and 24 in later runs). Cold ready went from 72
to 141 ms on the page's node and from 66 to 105 on the plain one; warm loads changed by 5 ms or
less. [design/browser.md](design/browser.md) weighs the two.

## An example

One run on 2026-11-28, on a 24-core x86-64 desktop running Windows 11. It shows what the output
looks like. It is not a reference to compare against (see above). The first three parts are
deterministic for this tree and image; the last one is the machine's.

```text
Exact results (asserted: every variant and every run must give the same)
workload    exit          retired       virtual ns  stdout
start          0           21,897                0  0 bytes, sha256 e3b0c44298fc1c14
shell-loop     0       97,678,978       97,600,000  7 bytes, sha256 8fb48a6a0a5e486d
sort           0       87,993,322       87,905,691  68 bytes, sha256 cd17287750f7cca3
sha256sum      0      147,877,937      147,800,000  234 bytes, sha256 90f8e48ac4c9c225
fork-wait      0      126,217,958      126,089,831  5 bytes, sha256 83c02ac2d48c863d

Nodes
variant    node bytes  translations  options
interp     20,391,868             -  --engine interp
aot        34,814,954   +14,423,086  (default)
(translations: the node's size minus the plain node's, the bytes the translated code adds)

Share of instructions that ran translated (asserted: at least the floor for aot)
workload      interp       aot     floor
start              -     98.7%     97.0%
shell-loop         -     99.5%     97.0%
sort               -     99.8%     97.0%
sha256sum          -     99.9%     97.0%
fork-wait          -     99.3%     97.0%

Wall time in seconds, measured on this machine (it varies between runs and machines)
                     | first run, compiled (median of 3)  | later runs, cached (median of 5)
workload    variant  |    load     run process  |    load     run min run process  | run vs interp
start       interp   |   0.228   0.001   0.240  |   0.014   0.001   0.001   0.022  | 1.00x
start       aot      |   1.009   0.001   1.023  |   0.024   0.002   0.002   0.033  | 0.87x
shell-loop  interp   |   0.230   1.357   1.598  |   0.014   1.338   1.337   1.360  | 1.00x
shell-loop  aot      |   1.011   0.262   1.286  |   0.024   0.257   0.257   0.290  | 5.20x
sort        interp   |   0.227   1.207   1.449  |   0.014   1.203   1.194   1.225  | 1.00x
sort        aot      |   1.003   0.127   1.143  |   0.024   0.126   0.125   0.159  | 9.51x
sha256sum   interp   |   0.228   1.930   2.175  |   0.014   1.900   1.883   1.922  | 1.00x
sha256sum   aot      |   1.022   0.075   1.109  |   0.024   0.075   0.075   0.108  | 25.33x
fork-wait   interp   |   0.227   2.027   2.267  |   0.014   2.026   2.008   2.049  | 1.00x
fork-wait   aot      |   1.003   0.856   1.873  |   0.024   0.866   0.862   0.899  | 2.34x
(load: reading and compiling or deserializing the node; run: instantiation to exit; process: the whole wasmshim-run process)
```

Read with the notes above, this example shows three things. The `start` floor is
milliseconds once the node is cached, but compiling the translated node costs about 1 s on every
first run (1.6 s before translated code left on every TLB miss, which made the node's
translations a quarter smaller; both nodes measured in the same rounds). Translated code pays
off where the guest's instructions are the cost (`shell-loop`, `sort`, `sha256sum`). It pays
off least in `fork-wait` (2.3 times), where every new address space starts again: its
processes touch each page for the first time, and translation entries are resolved when first
dispatched to.
