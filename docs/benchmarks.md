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
cargo xtask web --bench --dry-run        # the nodes and the manifest only (no Node.js needed)
```

| Option | Default | Meaning |
|---|---|---|
| `--runs N` | 5 | runs of each command per variant in one page: the first and `N - 1` later ones |
| `--firsts N` | 3 | more first runs of each command per variant, each in a fresh page |
| `--loads N` | 3 | cold loads per variant, and as many warm ones |
| `--caps N,N...` | none | more variants: the page's node built with at most `N` profile pages (one more node and page build each) |
| `--eager-compile` | off | measure the loads and the first runs again with V8's lazy WebAssembly compilation off (`--js-flags=--no-wasm-lazy-compilation`) |
| `--jit-threshold N` | none | `&jit-threshold=N` on every variant whose node has the run-time tier: the node's `--jit-threshold`, a measurement switch for the tier's policy |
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

**The commands** are the page's example buttons (`data-command` in `web/page/index.html`)
and `md5sum /bin/toybox`, which no example runs, so no profile covers it.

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
  time from the click to the result (its overhead: the Worker, instantiation), the share of
  instructions that ran translated, the tier host's counters (modules, functions, bytes,
  compile milliseconds) and the engine's `[linux] jit:` line (blocks found hot, pages
  translated, bytes of Wasm made).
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
tab also pays for compiling the node's functions it reaches first (likely Chromium's lazy
WebAssembly compilation: `--eager-compile` checks); later runs in the tab do not.

### An example of the page benchmark (provisional)

Provisional: one run on 2026-11-27 in a Linux guest, headless Chromium 154, `cargo xtask web
--bench --caps 8,42`, while two other benchmarks were running on the same host. It shows what the
output looks like and is not a reference (see above). It was taken before `--firsts` and
`--eager-compile` existed, so each first run is a single sample. A run on a quiet machine will
replace it.

```text
Sites (one page build per node): bytes as served (no compression) and gzip -9, in kB
site           node      site      gzip  what
plain         19614      4576      1492  the plain node: no translations, no run-time tier
tier          19618      4587      1494  the run-time tier alone (`cargo xtask build --jit`): no profile pages
cap-8         19841      4811      1558  the page's profile with at most 8 pages, and the run-time tier
cap-42        20459      5428      1753  the page's profile with at most 42 pages, and the run-time tier
shipped       20262      5232      1677  the page's node: its profile's 24 hottest pages and the run-time tier

Loads, ms from navigation start, median of 3 (measured on this machine; warm: the same page loaded again)
variant         | cold ready  modules    image  kB sent  kB gzip | warm ready  kB sent cached
interp          |       72.6     49.1     41.5     3477     1375 |       44.6        0     11
profile         |       77.4     51.1     42.7     4125     1559 |       49.1        0     11
profile+tier    |       73.1     53.1     42.2     4125     1559 |       49.3        0     11
tier            |       70.6     50.7     42.4     3480     1376 |       43.9        0     11
profile-8+tier  |       67.2     46.6     40.1     3704     1440 |       46.1        0     11
profile-42+tier |       72.3     52.7     40.2     4321     1636 |       47.2        0     11

Runs, ms (measured on this machine): the run's own wall time (instantiation to exit), first run and median of the 4 later ones; overhead = click to result minus the run
command / variant                        |    first    later      min overhead | transl. modules  funcs     kB compile
/bin/toybox uname -a
  interp                                 |       63       17       12     73.3 |       -       0      0      0       0
  profile                                |       66     19.5       12     76.5 |   88.7%       0      0      0       0
  profile+tier                           |       60     12.5       12     61.1 |   88.7%       0      0      0       0
  tier                                   |       79       32       21     62.3 |   12.6%       5     12     47       4
  profile-8+tier                         |       70     18.5       18     82.1 |   33.6%       3      4     29     1.7
  profile-42+tier                        |       56     12.5       12     67.1 |   91.1%       0      0      0       0
/bin/toybox sh -c 'echo hello; ls /'
  interp                                 |       33       27       24     73.7 |       -       0      0      0       0
  profile                                |      195       27       24     65.4 |   93.1%       0      0      0       0
  profile+tier                           |      199     27.5       25     71.5 |   93.1%       1      1      2     0.8
  tier                                   |      232       93       85     80.2 |   50.0%      17     47    266    14.4
  profile-8+tier                         |      162     89.5       56     90.7 |   61.6%       9     16    136     6.6
  profile-42+tier                        |      133       35       23     75.5 |   95.2%       0      0      0       0
/bin/toybox cat /etc/os-release
  interp                                 |       13       18       11     86.4 |       -       0      0      0       0
  profile                                |       14     12.5       12     63.7 |   89.6%       0      0      0       0
  profile+tier                           |       16       12       12     60.6 |   89.6%       0      0      0       0
  tier                                   |       56     23.5       22     60.7 |    8.8%       5     13     52     5.8
  profile-8+tier                         |       38       18       18     73.4 |   31.6%       3      4     29     1.5
  profile-42+tier                        |       15       13       12     68.8 |   91.8%       0      0      0       0
/bin/toybox sh -c 'i=0; while [ $i -lt 5 ]; do echo $i; i=$((i+1)); done'
  interp                                 |       32     34.5       33     66.7 |       -       0      0      0       0
  profile                                |       38     27.5       27     67.3 |   93.9%       0      0      0       0
  profile+tier                           |       38       28       28     62.2 |   94.1%       1      1      2       1
  tier                                   |      153    145.5      143     58.4 |   75.4%      24     62    518     8.8
  profile-8+tier                         |      112    112.5      111       65 |   80.3%      16     31    359     6.1
  profile-42+tier                        |       39       27       25     68.5 |   96.6%       0      0      0       0
/bin/toybox sleep 10
  interp                                 |       41       14       14     62.8 |       -       0      0      0       0
  profile                                |       30     15.5       15     66.2 |   88.6%       0      0      0       0
  profile+tier                           |       36       15       15     59.2 |   88.6%       0      0      0       0
  tier                                   |       52     22.5       22       62 |    8.1%       4      6     32     2.4
  profile-8+tier                         |       21     21.5       21     69.7 |   28.9%       3      4     29     0.8
  profile-42+tier                        |       39     15.5       15     70.4 |   91.1%       0      0      0       0
/bin/toybox sha256sum /bin/toybox
  interp                                 |     1213      757      757     63.3 |       -       0      0      0       0
  profile                                |      159    141.5      139     65.2 |   98.6%       0      0      0       0
  profile+tier                           |      153      134      132       62 |   99.9%       4      4      9     1.3
  tier                                   |      182      174      170       63 |   99.9%      12     33    237     4.2
  profile-8+tier                         |      144      139      137     70.6 |   99.9%       7      8     38     1.7
  profile-42+tier                        |      323      132      129     65.5 |   99.9%       2      2      7     5.9
/bin/toybox
  interp                                 |       16       16       16     66.1 |       -       0      0      0       0
  profile                                |       17       16       16     69.5 |   95.9%       0      0      0       0
  profile+tier                           |       17       17       16     72.6 |   97.5%       1      1      3     0.5
  tier                                   |       37     36.5       36       72 |   74.1%      10     23     92     3.3
  profile-8+tier                         |       27       25       25       62 |   83.6%       6      8     40       2
  profile-42+tier                        |       15       15       15     64.9 |   99.3%       0      0      0       0
/bin/toybox md5sum /bin/toybox
  interp                                 |      515      654      505     60.9 |       -       0      0      0       0
  profile                                |      592    587.5      584     70.7 |    1.4%       0      0      0       0
  profile+tier                           |      325      114      112     66.4 |   99.9%       4      9     53     2.6
  tier                                   |      219    129.5      127     65.2 |   99.8%      13     26    140     7.1
  profile-8+tier                         |      266    121.5      117     72.2 |   99.9%       7     13     82     4.5
  profile-42+tier                        |      125      113      111       71 |   99.9%       2      7     51       1
```

How to read it, with the caveats above:

- **Loads** do not tell the variants apart on a server on the same host: cold ready is 67 to
  77 ms and warm ready 44 to 49 ms everywhere. The profile adds 648 kB raw (184 kB gzipped) to a
  cold load, which counts on a real connection.
- **The page's node** (`profile+tier`) is as fast as the fastest variant on every command
  within noise, and the run-time tier is what makes `md5sum` fast (114 ms against 588 with the
  tier declined).
- **The run-time tier alone** is slower than the interpreter on short commands and much faster
  on long ones; [design/browser.md](design/browser.md) explains its start-up cost.
- **First runs** are slower than later ones, most of all the first command that reaches the
  profile's translated shell code; `--eager-compile` measures whether lazy compilation is why.

## An example

One run on 2026-11-27, on a 24-core x86-64 desktop running Windows 11 that was also building
other code at the time. It shows what the output looks like. It is not a reference to compare
against (see above). The first three parts are deterministic for this tree and image; the
last one is the machine's.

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
interp     19,295,932             -  --engine interp
aot        39,048,675   +19,752,743  (default)

Share of instructions that ran translated (asserted: at least the floor for aot)
workload      interp       aot     floor
start              -     99.3%     97.0%
shell-loop         -     99.5%     97.0%
sort               -     99.8%     97.0%
sha256sum          -     99.0%     97.0%
fork-wait          -     99.5%     97.0%

Wall time in seconds, measured on this machine (it varies between runs and machines)
                     | first run, compiled (median of 3)  | later runs, cached (median of 5)
workload    variant  |    load     run process  |    load     run min run process  | run vs interp
start       interp   |   0.222   0.001   0.235  |   0.013   0.001   0.001   0.022  | 1.00x
start       aot      |   1.616   0.002   1.633  |   0.027   0.002   0.002   0.036  | 0.66x
shell-loop  interp   |   0.218   1.372   1.601  |   0.013   1.357   1.356   1.380  | 1.00x
shell-loop  aot      |   1.651   0.271   1.935  |   0.026   0.271   0.268   0.308  | 5.00x
sort        interp   |   0.211   1.241   1.460  |   0.014   1.231   1.225   1.252  | 1.00x
sort        aot      |   1.634   0.141   1.792  |   0.026   0.139   0.139   0.174  | 8.88x
sha256sum   interp   |   0.226   1.944   2.228  |   0.014   1.944   1.938   1.967  | 1.00x
sha256sum   aot      |   1.574   0.106   1.694  |   0.026   0.105   0.105   0.140  | 18.58x
fork-wait   interp   |   0.209   2.073   2.291  |   0.013   2.052   2.033   2.076  | 1.00x
fork-wait   aot      |   1.567   1.976   3.559  |   0.027   1.935   1.934   1.970  | 1.06x
(load: reading and compiling or deserializing the node; run: instantiation to exit; process: the whole wasmshim-run process)
```

Read with the notes above, this example shows three things. The `start` floor is
milliseconds once the node is cached, but compiling the translated node costs about 1.6 s on
every first run. Translated code pays off where the guest's instructions are the cost
(`shell-loop`, `sort`, `sha256sum`). In this run it paid off little in `fork-wait`, where each
new address space installed every translation entry of every page it touched; since entries
are resolved when first dispatched to, the same workload runs about 2.5 times as fast as the
interpreter on this machine.
