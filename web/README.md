# wasmshim in the browser

`wasmshim-linux-node` in a browser tab: the page does what [`wasmshim-run`](../crates/linux-run) does
natively (a virtual clock, seeded entropy, the root filesystem as a blob, stdio, the exit
status) and runs [toybox](https://landley.net/toybox/), an unmodified static AArch64 binary,
from a small image ([`images/toybox.toml`](../images/toybox.toml)). Live at
<https://backkem.github.io/wasmshim/>.

**Chromium-based browsers only** (Chrome or Edge 137 or newer): the component runtime needs
WebAssembly JSPI. The page says so where it is missing.

Each **Run** is one command in a fresh Worker: `/bin/toybox uname -a`, or a shell script with
`/bin/toybox sh -c '...'`. **Shell** starts toybox's shell on a console (`--console`) and sends
what you type, a line at a time. The status line shows the exit status, the virtual time at the
end and the wall time of the run.

## What is here

| Path | What |
|---|---|
| `src/node.ts` | The binding: `runNode({ node, blobs, args, seed, stdout, stderr, stdin })` instantiates the transpiled node with the [codelib-web](https://github.com/backkem/codelib/tree/main/web) kit, gives it the kit's WASI over `virtualWorld({ seed })`, serves `linux:host/blob` (and `blob-words`) from memory, calls `wasi:cli/run` and returns the exit status and the times. |
| `src/jit-host.ts` | A host for `translate:jit` (the run-time tier's "instantiate this module against my memory"): `createJitHost()` returns a core-instantiation hook that composes with another (`wrap`), the import object (`imports`: `instantiate`, and `release`, which nulls a module's slots and hands them out again), counters and a switch that declines every module. No imports and no global state; one host per node instance. See below for taking it into another page. |
| `src/worker.ts`, `src/main.ts`, `page/` | The page: the node and the image are downloaded and compiled once, each run gets its own Worker (the kit's `runInWorker`/`serveRun`) with a wall-clock deadline. |
| `scripts/build.mjs` | Assembles `dist/`: tsc, the kit's browser modules, `wasmshim_linux_node.wasm` transpiled with the kit (its DWARF left out: 16.5 of its 19.4 MB), the image gzipped, the notices. |
| `scripts/notices.mjs`, `licenses/` | `NOTICES.html`: every artifact of the image recipe, checked against its SHA-256, with its licence, version and sources, and upstream's licence texts. |
| `scripts/third-party.mjs` | The rest of `NOTICES.html`: the licence files of the Rust crates linked into the node (from `cargo metadata` and the crates' sources) and of the npm packages whose code runs in the tab. |
| `test/run.mjs` | The page end to end in headless Chromium, every run compared with `wasmshim-run`. |
| `test/bench.mjs` | The page measured per node variant in headless Chromium (`cargo xtask web --bench`): bytes, cold and warm loads, every example's wall time, each run compared with `wasmshim-run`. |
| `test/jit-host.mjs` | The `translate:jit` host's checks, in Node: slots in order, every failure an `err` and never a throw, no slots left behind, its caps and its decline switch, exact-range release with the slots handed out again, and 1000 instantiate/release cycles with the table not growing. |
| `vendor/` | The kit, as a tarball with its source and hash ([vendor/README.md](vendor/README.md)). |

```js
import { runNode } from './node.js';

const { exitCode, virtualNs, wallMs } = await runNode({
  node: { url: 'node/wasmshim-linux-node.js', modules },   // compiled core modules by file name
  blobs: { rootfs: imageBytes },                  // an uncompressed tar
  args: ['/bin/toybox', 'uname', '-a'],
  seed: 1n,
  stdout: (bytes) => term.write(bytes),
});
```

How it works: [docs/design/browser.md](../docs/design/browser.md).

**The run-time tier's host for another page.** `src/jit-host.ts` is one self-contained file
(MIT OR Apache-2.0, as the repository) for any page that runs a node built with `jit` on jco:
copy it, or the `jit-host.js` the build writes to `dist/`. Nothing else under `web/` is meant to
be taken outside this page. With the kit:

```js
import { createJitHost } from './jit-host.js';

const jit = createJitHost();                      // one per node instance
const node = await instantiate(url, { ...imports, ...jit.imports }, { modules, instantiateCore: jit.wrap(next) });
// jit.counters: modules, functions, bytes, compileMs, unsupported, invalid, declined
```

## Build and test

Needs Node 24 and a Chromium, besides the Rust toolchain and `wasm-tools` the workspace needs
anyway. From the workspace root:

```sh
cargo xtask web            # the image, the page's node (below), `npm ci`, `npm run build` -> web/dist
cargo xtask web --test     # also `npm test` (headless Chromium)
cargo xtask profile --web  # the page's node alone, checked natively (no Node.js needed)
cargo xtask web --bench    # the page measured per node variant (docs/benchmarks.md)
```

**The page's node** has translated code for what the page runs: `cargo xtask web` profiles
every example button (`data-command` in `page/index.html`) and a stand-in shell session,
builds the node from the profile with the hottest pages kept (`--max-pages N`, default 24) into
`target/aot/web/`, checks every run against the interpreter through `wasmshim-run`, prints what
the translations add (plain and gzipped; at the default cap 343 KiB of Wasm, +471,219 bytes of
node and +164,841 gzipped), and hands that node to `npm run build` and `npm test` as
`WASMSHIM_NODE`. Without `WASMSHIM_NODE` both use the plain node
(`target/wasm32-wasip2/release/`). A new example is one more button: the profile, the check
and the page's test pick it up.

Or step by step, in `web/`, once the image and the node are built:

```sh
npm ci
WASMSHIM_NODE=../target/aot/web/wasmshim_linux_node.wasm npm run build   # dist/
WASMSHIM_NODE=../target/aot/web/wasmshim_linux_node.wasm npm test         # CHROMIUM=/path/to/chrome to pick the browser
npm run serve              # http://127.0.0.1:8080/wasmshim/
```

`npm test` serves `dist/` under `/wasmshim/` (as GitHub Pages does) and runs `uname -a`, two
shell scripts, `cat`, `sha256sum` and `sleep 10`, each compared with `wasmshim-run` (from
`target/release`, or `LINUX_RUN`) on the same node: the same stdout, stderr, exit status and
virtual time. It then runs every example button with the page at `?stats` (the node prints its
`--stats` lines) and requires the same of those lines as `wasmshim-run --stats` gives, except
the `engine:` and `jit:` lines (the page serves the run-time tier, `wasmshim-run` declines it),
and, with `WASMSHIM_NODE` set, that every example ran translated code. It runs a program whose hot
code is on pages no example runs (`cksum`; the step fails saying so if the profile covers it) and
requires that the tier translated it in the page (the host's
`modules` and the engine's `compiled` above 0) with `wasmshim-run`'s results, and the same
results again with the host declining (`?jit=off`). Before all that, `test/jit-host.mjs`
checks the host alone. It checks that `sleep 10` takes ten
virtual seconds in far less wall time, that one seed repeats the same bytes and virtual time and
another seed does not, the exit status of a missing program (125) and of a failing command, a
session typed into the shell, the notices page, the message a browser without JSPI gets, phone
width, and that the page makes no external requests. `.github/workflows/pages.yml` does all of
this and deploys `dist/`.

**The page's URL switches**, for measurement: `?stats` passes the node `--stats` and shows the
run-time tier host's counters in the status line; `?jit=off` makes the host decline every module
(the run without the tier); `?jit-threshold=N` passes the node `--jit-threshold N` and
`?jit-policy=KEY=N,...` passes it `--jit-policy KEY=N,...` (a value the node would refuse is
ignored). `cargo xtask web --bench` uses them all ([docs/benchmarks.md](../docs/benchmarks.md)).

## Limits

- What the examples and the stand-in shell session run hot is translated ahead of time; the
  run-time tier translates other hot code in the tab (a page, once interpreting it has cost
  about what translating it will), and the rest runs in the interpreter, with the same result.
- The shell's input is a line at a time from an input field, not a full terminal: no cursor
  keys or tab completion. Its output is shown with terminal control sequences removed.
- A run's random bytes differ from `wasmshim-run`'s for the same seed (the two hosts use different
  generators), so programs that print random data differ, and their virtual time may too.
