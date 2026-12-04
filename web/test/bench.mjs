// The page benchmark (`cargo xtask web --bench`, which builds the sites and writes the manifest):
// the page in headless Chromium, per node variant, measured and compared with `wasmshim-run`.
//
//   WEB_BENCH=../target/web-bench/manifest.json node test/bench.mjs
//
// The manifest (xtask/src/web_bench.rs) names the runner, the image, the sites (one page build
// per node, with the node it was built from), the variants (a site and the page's query; a named
// policy's variants carry `&jit-threshold=N` and `&jit-policy=KEY=N,...`), the policies and the
// commands (the page's example buttons, then md5sum, then with `--more-commands` a repeated
// command and a longer loop). For each variant:
//
// - loads: `loads` cold loads (a fresh browser context: empty HTTP and code caches) and as many
//   warm ones (the same page loaded again in that context), each timed from navigation start
//   to the page's "ready" state, with when the node's core modules and the image finished
//   downloading (Resource Timing) and the bytes the server sent;
// - first runs: every command once in each of `firsts` fresh pages (a fresh context, the page
//   loaded, then the commands in the manifest's order), and once more in the page of the later
//   runs: the first time a page runs each command;
// - later runs: every command `runs - 1` more times in that page, in an order rotated per round.
//
// Each run is a fresh Worker and a fresh node instance, as the page always runs. A run records
// its own wall time (the Worker's, from instantiation to exit), the time the page took from the
// click to the result, the run-time tier host's counters, the engine's `[linux] engine:` line
// (instructions run translated and interpreted) and its `[linux] jit:` line (blocks found hot,
// pages compiled, retranslations, deferred translations, pages renting, cache probes, bytes of
// Wasm), and the page must have passed the node the switches its query asks for (a value the
// page drops would measure another policy). With `eager` in the manifest, the loads and
// the first runs are measured again in a browser with V8's lazy WebAssembly compilation off
// (`--js-flags=--no-wasm-lazy-compilation`): the node's functions are then all compiled at load.
//
// Every run must give `wasmshim-run`'s stdout, stderr (but for the lines that say which code ran
// translated), exit status and virtual time on the same node, and every node the same as every
// other: exactness is asserted; wall time is only reported. CHROMIUM=<path>: the browser
// (default: /usr/bin/chromium if present, else Playwright's).

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { gzipSync } from 'node:zlib';
import { chromium } from 'playwright-core';

import { serve } from '../scripts/serve.mjs';

const manifestPath = process.env.WEB_BENCH;
if (!manifestPath) {
  console.error('WEB_BENCH=<manifest.json> is needed (`cargo xtask web --bench` writes it)');
  process.exit(2);
}
const m = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
const BASE = '/wasmshim/';
const SEED = m.seed;
const FIRSTS = m.firsts ?? 0;
const EAGER_ARGS = ['--js-flags=--no-wasm-lazy-compilation'];

const median = (xs) => {
  const v = xs.filter((x) => typeof x === 'number' && Number.isFinite(x)).sort((a, b) => a - b);
  if (v.length === 0) return null;
  const k = v.length >> 1;
  return v.length % 2 === 1 ? v[k] : (v[k - 1] + v[k]) / 2;
};
const numbers = (xs) => xs.filter((x) => typeof x === 'number' && Number.isFinite(x));
const least = (xs) => (numbers(xs).length === 0 ? null : Math.min(...numbers(xs)));
const most = (xs) => (numbers(xs).length === 0 ? null : Math.max(...numbers(xs)));
const ms = (x) => (x === null || x === undefined ? null : Math.round(x * 10) / 10);
const sha256 = (s) => createHash('sha256').update(s).digest('hex');

/** Every file under `dir`, relative, with its size and its size under `gzip -9`. */
function siteFiles(dir) {
  const out = [];
  const walk = (d) => {
    for (const n of fs.readdirSync(d)) {
      const p = path.join(d, n);
      if (fs.statSync(p).isDirectory()) walk(p);
      else {
        const bytes = fs.readFileSync(p);
        out.push({ path: path.relative(dir, p).split(path.sep).join('/'), bytes: bytes.length, gzip: gzipSync(bytes, { level: 9 }).length });
      }
    }
  };
  walk(dir);
  return out;
}

// ---- the sites: one server each, sending GitHub Pages' cache headers, counting what it sends.

const sites = {};
for (const s of m.sites) {
  const files = siteFiles(s.dir);
  const byPath = new Map(files.map((f) => [path.resolve(s.dir, f.path), f]));
  // What the server sent since the last `take()`: bytes, files, 304s, and which files.
  const sent = { bytes: 0, files: 0, notModified: 0, served: new Set() };
  const server = await serve(s.dir, {
    port: 0,
    base: BASE,
    cache: true,
    onServe: (file, bytes, status) => {
      sent.bytes += bytes;
      if (status === 304) sent.notModified += 1;
      else {
        sent.files += 1;
        sent.served.add(path.resolve(file));
      }
    },
  });
  const take = () => {
    const served = [...sent.served].map((f) => byPath.get(f)).filter((f) => f !== undefined);
    const r = { bytes: sent.bytes, files: sent.files, notModified: sent.notModified, gzip: served.reduce((n, f) => n + f.gzip, 0) };
    Object.assign(sent, { bytes: 0, files: 0, notModified: 0, served: new Set() });
    return r;
  };
  sites[s.name] = { ...s, server, url: `http://127.0.0.1:${server.address().port}${BASE}`, files, take, nodeBytes: fs.statSync(s.node).size };
}

// ---- the native side: wasmshim-run with --stats, once per node and command.

/** `wasmshim-run --stats` on `node`: stdout, stderr without its timing line, exit status, virtual ns. */
function native(node, args) {
  const r = spawnSync(m.runner, ['--seed', SEED, '--image', m.image, node, '--stats', ...args], { encoding: 'utf8', maxBuffer: 256 << 20 });
  if (r.error) throw r.error;
  const lines = r.stderr.split('\n');
  const timing = lines.find((l) => l.startsWith('wasmshim-run: load='));
  return { stdout: r.stdout, stderr: lines.filter((l) => l !== timing).join('\n'), exitCode: r.status, virtualNs: /virtual=(\d+)ns/.exec(timing ?? '')?.[1] ?? null };
}

/** The node's `--stats` lines that depend on which code ran translated, and so on the host. */
const TIER_LINES = ['[linux] engine: ', '[linux] jit: ', '[linux] dispatch: '];

/** Stderr without the lines that say which code ran translated (the page serves the tier, wasmshim-run declines it). */
const tierless = (stderr) =>
  stderr
    .split('\n')
    .filter((l) => !TIER_LINES.some((p) => l.startsWith(p)))
    .join('\n');

const retiredOf = (stderr) => /\[linux\] stats: retired=(\d+)/.exec(stderr)?.[1] ?? null;
function shareOf(stderr) {
  const e = /\[linux\] engine: translated=(\d+) interpreted=(\d+)/.exec(stderr);
  if (!e) return null;
  const [t, i] = [Number(e[1]), Number(e[2])];
  return t + i === 0 ? 0 : t / (t + i);
}

/** Instructions the engine ran translated and interpreted (`[linux] engine:`), or null (the plain node prints no such line). */
function engineOf(stderr) {
  const e = /\[linux\] engine: translated=(\d+) interpreted=(\d+)/.exec(stderr);
  return e ? { translated: Number(e[1]), interpreted: Number(e[2]) } : null;
}

/**
 * The engine's `[linux] jit:` line (the run-time tier's own counters) as numbers by field name
 * (`live-funcs` too; `probed=a/b` as `probed` and `probes`), or null.
 */
function engineJitOf(stderr) {
  const line = stderr.split('\n').find((l) => l.startsWith('[linux] jit: '));
  if (line === undefined) return null;
  const out = {};
  for (const [, key, value] of line.matchAll(/([\w-]+)=(\d+)/g)) out[key] = Number(value);
  const probed = /\bprobed=(\d+)\/(\d+)/.exec(line);
  if (probed) {
    out.probed = Number(probed[1]);
    out.probes = Number(probed[2]);
  }
  return out;
}

/** The node switches the page passes for `query` (`tierArgs` in src/main.ts, for the values the bench writes). */
function switchesOf(query) {
  const q = new URLSearchParams(query);
  const out = q.has('stats') ? ['--stats'] : [];
  const threshold = q.get('jit-threshold');
  if (threshold !== null) out.push('--jit-threshold', threshold);
  const policy = q.get('jit-policy');
  if (policy !== null) out.push('--jit-policy', policy);
  return out;
}

const nativeRuns = new Map();
function nativeOf(site, args) {
  const key = `${site}\0${JSON.stringify(args)}`;
  if (!nativeRuns.has(key)) nativeRuns.set(key, native(sites[site].node, args));
  return nativeRuns.get(key);
}

const problems = [];
const pageErrors = [];
const reference = {};

/** Checks one run against wasmshim-run on its node and against every other variant's runs. */
function check(v, command, b) {
  const n = nativeOf(v.site, b.args);
  const pairs = { stdout: [b.stdout, n.stdout], stderr: [tierless(b.stderr), tierless(n.stderr)], exitCode: [b.exitCode, n.exitCode], virtualNs: [b.virtualNs, n.virtualNs] };
  for (const [field, [x, y]] of Object.entries(pairs)) {
    if (String(x) !== String(y)) problems.push(`${v.name}: ${command}: ${field} differs from wasmshim-run: browser ${JSON.stringify(x).slice(0, 300)}, native ${JSON.stringify(y).slice(0, 300)}`);
  }
  const mine = { stdout: sha256(b.stdout), stderr: sha256(tierless(b.stderr)), exitCode: b.exitCode, virtualNs: b.virtualNs };
  const ref = (reference[command] ??= { ...mine, from: v.name });
  for (const field of ['stdout', 'stderr', 'exitCode', 'virtualNs']) {
    if (String(mine[field]) !== String(ref[field])) problems.push(`${command}: ${field}: ${v.name} differs from ${ref.from}`);
  }
}

// ---- the browser.

const executablePath = process.env.CHROMIUM ?? (fs.existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);
const launch = (args) => chromium.launch({ headless: true, args, ...(executablePath ? { executablePath } : {}) });

/** A fresh context (empty caches) and a page in it that notes when the page leaves `loading`. */
async function freshPage(browser) {
  const context = await browser.newContext({ viewport: { width: 1100, height: 900 } });
  await context.addInitScript(() => {
    const note = () => {
      const state = document.body?.dataset.state;
      if (state && state !== 'loading' && window.__readyAt === undefined) {
        window.__readyAt = performance.now();
        window.__readyState = state;
      }
    };
    new MutationObserver(note).observe(document, { attributes: true, subtree: true, attributeFilter: ['data-state'] });
  });
  const page = await context.newPage();
  page.on('pageerror', (e) => pageErrors.push(e.message));
  page.on('console', (msg) => {
    if (msg.type() === 'error') pageErrors.push(msg.text());
  });
  return { context, page };
}

/** Loads `url` in `page`: times from navigation start, download ends, bytes the server sent. */
async function load(page, site, url) {
  site.take();
  const t0 = performance.now();
  await page.goto(url);
  await page.waitForFunction(() => window.__readyAt !== undefined, null, { timeout: 300_000, polling: 20 });
  const outsideMs = performance.now() - t0;
  const r = await page.evaluate(() => ({
    readyAt: window.__readyAt,
    state: window.__readyState,
    entries: performance.getEntriesByType('resource').map((e) => ({ name: e.name, transferSize: e.transferSize, decoded: e.decodedBodySize, end: e.responseEnd })),
  }));
  if (r.state !== 'ready') throw new Error(`${url}: the page reached state ${r.state}, not ready`);
  const ends = (test) => {
    const e = r.entries.filter((x) => test(x.name));
    return e.length === 0 ? null : Math.max(...e.map((x) => x.end));
  };
  const served = site.take();
  return {
    readyMs: ms(r.readyAt),
    coreModulesDownloadedMs: ms(ends((n) => n.endsWith('.wasm'))),
    imageDownloadedMs: ms(ends((n) => n.endsWith('.tar.gz'))),
    outsideMs: ms(outsideMs),
    servedBytes: served.bytes,
    servedGzip: served.gzip,
    servedFiles: served.files,
    notModified: served.notModified,
    // Resources the page took from its HTTP cache (Resource Timing: nothing transferred).
    fromCache: r.entries.filter((x) => x.transferSize === 0 && x.decoded > 0).length,
  };
}

/** Runs `command` in a loaded page (the command field, then Run), checks it, and returns its sample. */
async function runOn(page, v, command, round) {
  const site = sites[v.site];
  await page.fill('#command', command);
  await page.fill('#seed', SEED);
  site.take();
  const t0 = performance.now();
  await page.click('#run');
  await page.waitForFunction(() => window.lastRun !== undefined, null, { timeout: 300_000, polling: 10 });
  const pageMs = performance.now() - t0;
  const b = await page.evaluate(() => window.lastRun);
  const served = site.take();
  if (b.outcome !== 'ok') throw new Error(`${command}: the run ended ${b.outcome}: ${await page.textContent('#status')}`);
  // The page passes only switches the node accepts: one it dropped would measure the wrong policy.
  const want = switchesOf(v.query);
  if (JSON.stringify(b.switches ?? null) !== JSON.stringify(want)) problems.push(`${v.name}: ${command}: the page passed the node ${JSON.stringify(b.switches ?? null)}, not ${JSON.stringify(want)}`);
  check(v, command, b);
  return {
    round,
    pageMs: ms(pageMs),
    wallMs: b.wallMs,
    overheadMs: ms(pageMs - b.wallMs),
    servedBytes: served.bytes,
    retired: retiredOf(b.stderr),
    translatedShare: shareOf(b.stderr),
    engine: engineOf(b.stderr),
    jit: b.jit ?? null,
    engineJit: engineJitOf(b.stderr),
  };
}

/** The variants in an order that rotates by one per round and per item (as `cargo xtask bench`). */
const rotated = (round, item) => m.variants.map((_, i) => m.variants[(i + round + item) % m.variants.length]);

/** `loads` cold and warm loads per variant in `browser`. */
async function measureLoads(browser, label) {
  const loads = Object.fromEntries(m.variants.map((v) => [v.name, { cold: [], warm: [] }]));
  for (let round = 0; round < m.loads; round++) {
    for (const v of rotated(round, 0)) {
      const site = sites[v.site];
      const { context, page } = await freshPage(browser);
      try {
        loads[v.name].cold.push(await load(page, site, site.url + v.query));
        loads[v.name].warm.push(await load(page, site, site.url + v.query));
      } catch (e) {
        problems.push(`${v.name}: ${label} load: ${e.message}`);
      }
      await context.close();
    }
    console.log(`web bench: ${label} loads, round ${round + 1}/${m.loads} done`);
  }
  return loads;
}

/** Every command once in each of `count` fresh pages per variant, in `browser`: first runs. */
async function measureFirsts(browser, label, count) {
  const firsts = Object.fromEntries(m.commands.map((c) => [c, Object.fromEntries(m.variants.map((v) => [v.name, []]))]));
  for (let k = 0; k < count; k++) {
    for (const v of rotated(k, 0)) {
      const site = sites[v.site];
      const { context, page } = await freshPage(browser);
      try {
        await load(page, site, site.url + v.query);
        for (const command of m.commands) firsts[command][v.name].push(await runOn(page, v, command, 0));
      } catch (e) {
        problems.push(`${v.name}: ${label} first runs: ${e.message}`);
      }
      await context.close();
    }
    console.log(`web bench: ${label} first runs, page ${k + 1}/${count} done`);
  }
  return firsts;
}

// ---- 1. the browser as it ships: loads, first runs, later runs.

const browser = await launch([]);
const browserVersion = browser.version();
const loads = await measureLoads(browser, 'lazy');
const firsts = await measureFirsts(browser, 'lazy', FIRSTS);

// The page of the later runs: one per variant; its first round adds a first run of each command.
const pages = {};
for (const v of m.variants) {
  const site = sites[v.site];
  const p = await freshPage(browser);
  try {
    await load(p.page, site, site.url + v.query);
    pages[v.name] = p;
  } catch (e) {
    problems.push(`${v.name}: load for the runs: ${e.message}`);
    await p.context.close();
  }
}
const runs = Object.fromEntries(m.commands.map((c) => [c, Object.fromEntries(m.variants.map((v) => [v.name, []]))]));
for (let round = 0; round < m.runs; round++) {
  for (const [ci, command] of m.commands.entries()) {
    for (const v of rotated(round, ci)) {
      if (!pages[v.name]) continue;
      try {
        const sample = await runOn(pages[v.name].page, v, command, round);
        (round === 0 ? firsts : runs)[command][v.name].push(sample);
      } catch (e) {
        problems.push(`${v.name}: ${e.message}`);
      }
    }
  }
  console.log(`web bench: runs, round ${round + 1}/${m.runs} done`);
}
for (const p of Object.values(pages)) await p.context.close();
await browser.close();

// ---- 2. with lazy WebAssembly compilation off: loads and first runs again.

let eager = null;
if (m.eager) {
  const eagerBrowser = await launch(EAGER_ARGS);
  eager = { browserArgs: EAGER_ARGS, loads: await measureLoads(eagerBrowser, 'eager'), firsts: await measureFirsts(eagerBrowser, 'eager', Math.max(FIRSTS, 1)) };
  await eagerBrowser.close();
}
for (const s of Object.values(sites)) s.server.close();

// ---- the summary, the table, the file.

const summarize = (samples, key) => median(samples.map((s) => s[key]));
const loadSummary = (samples) => ({
  n: samples.length,
  readyMs: ms(summarize(samples, 'readyMs')),
  coreModulesDownloadedMs: ms(summarize(samples, 'coreModulesDownloadedMs')),
  imageDownloadedMs: ms(summarize(samples, 'imageDownloadedMs')),
  servedBytes: summarize(samples, 'servedBytes'),
  servedGzip: summarize(samples, 'servedGzip'),
  fromCache: summarize(samples, 'fromCache'),
});
const spread = (samples) => {
  const wall = samples.map((s) => s.wallMs);
  return { n: samples.length, wallMs: ms(median(wall)), minWallMs: ms(least(wall)), maxWallMs: ms(most(wall)), pageMs: ms(median(samples.map((s) => s.pageMs))), overheadMs: ms(median(samples.map((s) => s.overheadMs))) };
};
const runSummary = (first, later) => {
  const any = later[0] ?? first[0];
  return {
    first: spread(first),
    later: { ...spread(later), jitCompileMs: ms(median(later.map((s) => s.jit?.compileMs))) },
    retired: any?.retired ?? null,
    translatedShare: any?.translatedShare ?? null,
    engine: any?.engine ?? null,
    jit: any?.jit ?? null,
    engineJit: any?.engineJit ?? null,
  };
};

const result = {
  format: 2,
  exact: problems.length === 0,
  problems,
  pageErrors,
  manifest: { runs: m.runs, firsts: FIRSTS, loads: m.loads, eager: Boolean(m.eager), jitThreshold: m.jitThreshold ?? null, policies: m.policies ?? [], seed: SEED, commands: m.commands },
  sites: m.sites.map((s) => {
    const site = sites[s.name];
    return {
      name: s.name,
      about: s.about,
      nodeBytes: site.nodeBytes,
      files: site.files.length,
      bytes: site.files.reduce((n, f) => n + f.bytes, 0),
      gzip: site.files.reduce((n, f) => n + f.gzip, 0),
      coreModules: site.files.filter((f) => f.path.endsWith('.wasm')).map((f) => ({ path: f.path, bytes: f.bytes, gzip: f.gzip })),
    };
  }),
  variants: m.variants.map((v) => ({
    ...v,
    cold: loadSummary(loads[v.name].cold),
    warm: loadSummary(loads[v.name].warm),
    ...(eager ? { eager: { cold: loadSummary(eager.loads[v.name].cold), warm: loadSummary(eager.loads[v.name].warm) } } : {}),
  })),
  commands: m.commands.map((c) => ({
    command: c,
    reference: reference[c] ?? null,
    variants: Object.fromEntries(
      m.variants.map((v) => [v.name, { ...runSummary(firsts[c][v.name], runs[c][v.name]), ...(eager ? { eagerFirst: spread(eager.firsts[c][v.name]) } : {}) }]),
    ),
  })),
  measurements: {
    note: 'wall-clock milliseconds in headless Chromium on this machine at unixTime, from a server on the same host (no network latency); they vary between runs and machines and are not results',
    unixTime: Math.floor(Date.now() / 1000),
    browser: browserVersion,
    host: { os: process.platform, arch: process.arch, cpus: os.cpus().length },
    loads,
    firsts,
    runs,
    eager,
  },
};
fs.mkdirSync(path.dirname(m.out), { recursive: true });
fs.writeFileSync(m.out, `${JSON.stringify(result, null, 2)}\n`);

const pad = (s, n) => String(s ?? '-').padStart(n);
const padEnd = (s, n) => String(s ?? '-').padEnd(n);
const kb = (b) => (b === null || b === undefined ? '-' : (b / 1000).toFixed(0));
/** An instruction count in a few characters: 950, 38.7k, 38.67M. */
const count = (n) => {
  if (n === null || n === undefined) return '-';
  if (n < 10_000) return String(n);
  if (n < 1_000_000) return `${(n / 1e3).toFixed(1)}k`;
  return `${(n / 1e6).toFixed(2)}M`;
};
const width = Math.max(...m.variants.map((v) => v.name.length), 7);
const threshold = m.jitThreshold === null || m.jitThreshold === undefined ? '' : `, ?jit-threshold=${m.jitThreshold} on every node with the tier but the policies'`;
console.log(`\nSites (one page build per node): bytes as served (no compression) and gzip -9, in kB${threshold}`);
console.log(`${padEnd('site', 9)} ${pad('node', 9)} ${pad('site', 9)} ${pad('gzip', 9)}  what`);
for (const s of result.sites) console.log(`${padEnd(s.name, 9)} ${pad(kb(s.nodeBytes), 9)} ${pad(kb(s.bytes), 9)} ${pad(kb(s.gzip), 9)}  ${s.about}`);
const policies = m.policies ?? [];
if (policies.length > 0) {
  console.log('\nPolicies (variants tier[NAME] and profile+tier[NAME]: the same page builds, the page query differs)');
  for (const p of policies) {
    const keys = [p.threshold === null || p.threshold === undefined ? null : `threshold=${p.threshold}`, p.policy || null].filter((x) => x !== null);
    console.log(`  ${padEnd(p.name, 16)} ${keys.length > 0 ? keys.join(',') : "the node's defaults"}`);
  }
}

const loadTable = (title, pick) => {
  console.log(`\n${title}`);
  console.log(`${padEnd('variant', width)} | ${pad('cold ready', 10)} ${pad('modules', 8)} ${pad('image', 8)} ${pad('kB sent', 8)} ${pad('kB gzip', 8)} | ${pad('warm ready', 10)} ${pad('kB sent', 8)} ${pad('cached', 6)}`);
  for (const v of result.variants) {
    const l = pick(v);
    if (!l) continue;
    console.log(
      `${padEnd(v.name, width)} | ${pad(l.cold.readyMs, 10)} ${pad(l.cold.coreModulesDownloadedMs, 8)} ${pad(l.cold.imageDownloadedMs, 8)} ${pad(kb(l.cold.servedBytes), 8)} ${pad(kb(l.cold.servedGzip), 8)} | ${pad(l.warm.readyMs, 10)} ${pad(kb(l.warm.servedBytes), 8)} ${pad(l.warm.fromCache, 6)}`,
    );
  }
};
loadTable(`Loads, ms from navigation start, median of ${m.loads} (measured on this machine; warm: the same page loaded again)`, (v) => v);
if (eager) loadTable(`Loads with lazy WebAssembly compilation off (${EAGER_ARGS.join(' ')}), median of ${m.loads}`, (v) => v.eager);

console.log(
  `\nRuns, ms (measured on this machine): the run's own wall time (instantiation to exit). First: median [min-max] of ${FIRSTS + 1} first runs, each in a fresh page; later: median of ${m.runs - 1}${eager ? '; eager: first runs with lazy compilation off' : ''}`,
);
const nameWidth = Math.max(32, ...m.variants.map((v) => v.name.length));
console.log(
  `${padEnd('command / variant', nameWidth + 2)} | ${pad('first', 6)} ${pad('[min-max]', 11)} ${pad('later', 7)} ${pad('overhead', 8)}${eager ? ` ${pad('eager', 6)}` : ''} | ${pad('transl.', 7)} ${pad('insns t', 8)} ${pad('insns i', 8)} | ${pad('hot', 4)} ${pad('pages', 5)} ${pad('retr', 4)} ${pad('defer', 5)} ${pad('rent', 4)} ${pad('probed', 7)} ${pad('kB', 5)} ${pad('compile', 7)}`,
);
for (const c of result.commands) {
  console.log(c.command.length > 78 ? `${c.command.slice(0, 75)}...` : c.command);
  for (const v of m.variants) {
    const r = c.variants[v.name];
    const share = r.translatedShare === null ? '-' : `${(r.translatedShare * 100).toFixed(1)}%`;
    const e = r.engineJit ?? {};
    const probed = e.probes === undefined ? '-' : `${e.probed}/${e.probes}`;
    const range = r.first.n > 0 ? `[${r.first.minWallMs}-${r.first.maxWallMs}]` : '-';
    console.log(
      `  ${padEnd(v.name, nameWidth)} | ${pad(r.first.wallMs, 6)} ${pad(range, 11)} ${pad(r.later.wallMs, 7)} ${pad(r.later.overheadMs, 8)}${eager ? ` ${pad(r.eagerFirst?.wallMs, 6)}` : ''} | ${pad(share, 7)} ${pad(count(r.engine?.translated), 8)} ${pad(count(r.engine?.interpreted), 8)} | ${pad(e.hot, 4)} ${pad(e.compiled, 5)} ${pad(e.retranslated, 4)} ${pad(e.deferred, 5)} ${pad(e.renting, 4)} ${pad(probed, 7)} ${pad(kb(e.wasm), 5)} ${pad(ms(r.jit?.compileMs), 7)}`,
    );
  }
}
console.log(
  "(insns t, i: instructions the engine ran translated and interpreted, its `[linux] engine:` line; hot, pages, retr, defer, rent, probed, kB: its `[linux] jit:` line's hot, compiled, retranslated, deferred, renting, probed and wasm (blocks found hot; pages translated; translations of a page version translated before; compiles put off by the budget; pages not translated yet for their rent; a/b: of b cache probes at a page's first execution, a found a translation; bytes of Wasm made); compile: the host's milliseconds compiling them)",
);

console.log(`\nweb bench: ${m.out}`);
if (pageErrors.length > 0) console.log(`page errors:\n  ${pageErrors.join('\n  ')}`);
if (problems.length > 0) {
  console.log(`web bench: ${problems.length} problem(s):\n  ${problems.join('\n  ')}`);
  process.exit(1);
}
console.log('web bench: every run gave wasmshim-run\'s result, on every variant');
process.exit(pageErrors.length === 0 ? 0 : 1);
