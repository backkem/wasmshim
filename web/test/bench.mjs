// The page benchmark (`cargo xtask web --bench`, which builds the sites and writes the manifest):
// the page in headless Chromium, per node variant, measured and compared with `wasmshim-run`.
//
//   WEB_BENCH=../target/web-bench/manifest.json node test/bench.mjs
//
// The manifest (xtask/src/web_bench.rs) names the runner, the image, the sites (one page build
// per node, with the node it was built from), the variants (a site and the page's query) and
// the commands (the page's example buttons, then md5sum). For each variant:
//
// - loads: `loads` cold loads (a fresh browser context: empty HTTP and code caches) and as many
//   warm ones (the same page loaded again in that context), each timed from navigation start
//   to the page's "ready" state, with when the node's core modules and the image finished
//   downloading (Resource Timing) and the bytes the server sent;
// - runs: every command `runs` times in one loaded page (each run is a fresh Worker and a fresh
//   node instance, as the page always runs), in an order rotated per round, with the run's own
//   wall time (the Worker's, from instantiation to exit), the time the page took from the
//   click to the result, and the run-time tier host's counters.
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

const median = (xs) => {
  const v = xs.filter((x) => typeof x === 'number' && Number.isFinite(x)).sort((a, b) => a - b);
  if (v.length === 0) return null;
  const k = v.length >> 1;
  return v.length % 2 === 1 ? v[k] : (v[k - 1] + v[k]) / 2;
};
const least = (xs) => (xs.length === 0 ? null : Math.min(...xs));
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

/** Stderr without the lines that say which code ran translated (the page serves the tier, wasmshim-run declines it). */
const tierless = (stderr) =>
  stderr
    .split('\n')
    .filter((l) => !l.startsWith('[linux] engine: ') && !l.startsWith('[linux] jit: '))
    .join('\n');

const retiredOf = (stderr) => /\[linux\] stats: retired=(\d+)/.exec(stderr)?.[1] ?? null;
function shareOf(stderr) {
  const e = /\[linux\] engine: translated=(\d+) interpreted=(\d+)/.exec(stderr);
  if (!e) return null;
  const [t, i] = [Number(e[1]), Number(e[2])];
  return t + i === 0 ? 0 : t / (t + i);
}

const nativeRuns = new Map();
function nativeOf(site, args) {
  const key = `${site}\0${JSON.stringify(args)}`;
  if (!nativeRuns.has(key)) nativeRuns.set(key, native(sites[site].node, args));
  return nativeRuns.get(key);
}

const problems = [];
const pageErrors = [];

// ---- the browser.

const executablePath = process.env.CHROMIUM ?? (fs.existsSync('/usr/bin/chromium') ? '/usr/bin/chromium' : undefined);
const browser = await chromium.launch({ headless: true, ...(executablePath ? { executablePath } : {}) });

/** A fresh context (empty caches) and a page in it that notes when the page leaves `loading`. */
async function freshPage() {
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

/** Runs `command` in a loaded page (the command field, then Run): the page's record and times. */
async function runOn(page, site, command) {
  await page.fill('#command', command);
  await page.fill('#seed', SEED);
  site.take();
  const t0 = performance.now();
  await page.click('#run');
  await page.waitForFunction(() => window.lastRun !== undefined, null, { timeout: 300_000, polling: 10 });
  const pageMs = performance.now() - t0;
  const record = await page.evaluate(() => window.lastRun);
  const served = site.take();
  if (record.outcome !== 'ok') throw new Error(`${command}: the run ended ${record.outcome}: ${await page.textContent('#status')}`);
  return { record, pageMs, servedBytes: served.bytes };
}

/** The variants in an order that rotates by one per round and per item (as `cargo xtask bench`). */
const rotated = (round, item) => m.variants.map((_, i) => m.variants[(i + round + item) % m.variants.length]);

// ---- 1. loads.

const loads = Object.fromEntries(m.variants.map((v) => [v.name, { cold: [], warm: [] }]));
for (let round = 0; round < m.loads; round++) {
  for (const v of rotated(round, 0)) {
    const site = sites[v.site];
    const { context, page } = await freshPage();
    try {
      loads[v.name].cold.push(await load(page, site, site.url + v.query));
      loads[v.name].warm.push(await load(page, site, site.url + v.query));
    } catch (e) {
      problems.push(`${v.name}: load: ${e.message}`);
    }
    await context.close();
  }
  console.log(`web bench: loads, round ${round + 1}/${m.loads} done`);
}

// ---- 2. runs: one loaded page per variant, every command `runs` times.

const pages = {};
for (const v of m.variants) {
  const site = sites[v.site];
  const p = await freshPage();
  try {
    await load(p.page, site, site.url + v.query);
    pages[v.name] = p;
  } catch (e) {
    problems.push(`${v.name}: load for the runs: ${e.message}`);
    await p.context.close();
  }
}

const runs = Object.fromEntries(m.commands.map((c) => [c, Object.fromEntries(m.variants.map((v) => [v.name, []]))]));
const reference = {};
for (let round = 0; round < m.runs; round++) {
  for (const [ci, command] of m.commands.entries()) {
    for (const v of rotated(round, ci)) {
      if (!pages[v.name]) continue;
      const site = sites[v.site];
      let r;
      try {
        r = await runOn(pages[v.name].page, site, command);
      } catch (e) {
        problems.push(`${v.name}: ${e.message}`);
        continue;
      }
      const b = r.record;
      const n = nativeOf(v.site, b.args);
      const pairs = { stdout: [b.stdout, n.stdout], stderr: [tierless(b.stderr), tierless(n.stderr)], exitCode: [b.exitCode, n.exitCode], virtualNs: [b.virtualNs, n.virtualNs] };
      for (const [field, [x, y]] of Object.entries(pairs)) {
        if (String(x) !== String(y)) problems.push(`${v.name}: ${command}: ${field} differs from wasmshim-run: browser ${JSON.stringify(x).slice(0, 300)}, native ${JSON.stringify(y).slice(0, 300)}`);
      }
      // Every variant, every node: one result.
      const mine = { stdout: sha256(b.stdout), stderr: sha256(tierless(b.stderr)), exitCode: b.exitCode, virtualNs: b.virtualNs };
      const ref = (reference[command] ??= { ...mine, from: v.name });
      for (const field of ['stdout', 'stderr', 'exitCode', 'virtualNs']) {
        if (String(mine[field]) !== String(ref[field])) problems.push(`${command}: ${field}: ${v.name} differs from ${ref.from}`);
      }
      runs[command][v.name].push({
        round,
        pageMs: ms(r.pageMs),
        wallMs: b.wallMs,
        overheadMs: ms(r.pageMs - b.wallMs),
        servedBytes: r.servedBytes,
        retired: retiredOf(b.stderr),
        translatedShare: shareOf(b.stderr),
        jit: b.jit ?? null,
      });
    }
  }
  console.log(`web bench: runs, round ${round + 1}/${m.runs} done`);
}
for (const p of Object.values(pages)) await p.context.close();
const browserVersion = browser.version();
await browser.close();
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
const runSummary = (samples) => {
  const first = samples.filter((s) => s.round === 0);
  const later = samples.filter((s) => s.round > 0);
  const jitOf = (s) => s.jit ?? {};
  return {
    first: first[0] ?? null,
    later: {
      n: later.length,
      wallMs: ms(median(later.map((s) => s.wallMs))),
      minWallMs: ms(least(later.map((s) => s.wallMs))),
      pageMs: ms(median(later.map((s) => s.pageMs))),
      overheadMs: ms(median(later.map((s) => s.overheadMs))),
      jitCompileMs: ms(median(later.map((s) => jitOf(s).compileMs))),
    },
    retired: samples[0]?.retired ?? null,
    translatedShare: samples[0]?.translatedShare ?? null,
    jit: samples[0]?.jit ?? null,
  };
};

const result = {
  format: 1,
  exact: problems.length === 0,
  problems,
  pageErrors,
  manifest: { runs: m.runs, loads: m.loads, seed: SEED, commands: m.commands },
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
  variants: m.variants.map((v) => ({ ...v, cold: loadSummary(loads[v.name].cold), warm: loadSummary(loads[v.name].warm) })),
  commands: m.commands.map((c) => ({
    command: c,
    reference: reference[c] ?? null,
    variants: Object.fromEntries(m.variants.map((v) => [v.name, runSummary(runs[c][v.name])])),
  })),
  measurements: {
    note: 'wall-clock milliseconds in headless Chromium on this machine at unixTime, from a server on the same host (no network latency); they vary between runs and machines and are not results',
    unixTime: Math.floor(Date.now() / 1000),
    browser: browserVersion,
    host: { os: process.platform, arch: process.arch, cpus: os.cpus().length },
    loads,
    runs,
  },
};
fs.mkdirSync(path.dirname(m.out), { recursive: true });
fs.writeFileSync(m.out, `${JSON.stringify(result, null, 2)}\n`);

const pad = (s, n) => String(s ?? '-').padStart(n);
const padEnd = (s, n) => String(s ?? '-').padEnd(n);
const kb = (b) => (b === null || b === undefined ? '-' : (b / 1000).toFixed(0));
const width = Math.max(...m.variants.map((v) => v.name.length), 7);
console.log('\nSites (one page build per node): bytes as served (no compression) and gzip -9, in kB');
console.log(`${padEnd('site', 9)} ${pad('node', 9)} ${pad('site', 9)} ${pad('gzip', 9)}  what`);
for (const s of result.sites) console.log(`${padEnd(s.name, 9)} ${pad(kb(s.nodeBytes), 9)} ${pad(kb(s.bytes), 9)} ${pad(kb(s.gzip), 9)}  ${s.about}`);

console.log(`\nLoads, ms from navigation start, median of ${m.loads} (measured on this machine; warm: the same page loaded again)`);
console.log(`${padEnd('variant', width)} | ${pad('cold ready', 10)} ${pad('modules', 8)} ${pad('image', 8)} ${pad('kB sent', 8)} ${pad('kB gzip', 8)} | ${pad('warm ready', 10)} ${pad('kB sent', 8)} ${pad('cached', 6)}`);
for (const v of result.variants) {
  console.log(
    `${padEnd(v.name, width)} | ${pad(v.cold.readyMs, 10)} ${pad(v.cold.coreModulesDownloadedMs, 8)} ${pad(v.cold.imageDownloadedMs, 8)} ${pad(kb(v.cold.servedBytes), 8)} ${pad(kb(v.cold.servedGzip), 8)} | ${pad(v.warm.readyMs, 10)} ${pad(kb(v.warm.servedBytes), 8)} ${pad(v.warm.fromCache, 6)}`,
  );
}

console.log(`\nRuns, ms (measured on this machine): the run's own wall time (instantiation to exit), first run and median of the ${m.runs - 1} later ones; overhead = click to result minus the run`);
console.log(`${padEnd('command / variant', 40)} | ${pad('first', 8)} ${pad('later', 8)} ${pad('min', 8)} ${pad('overhead', 8)} | ${pad('transl.', 7)} ${pad('modules', 7)} ${pad('funcs', 6)} ${pad('kB', 6)} ${pad('compile', 7)}`);
for (const c of result.commands) {
  console.log(c.command.length > 78 ? `${c.command.slice(0, 75)}...` : c.command);
  for (const v of m.variants) {
    const r = c.variants[v.name];
    const j = r.jit ?? {};
    const share = r.translatedShare === null ? '-' : `${(r.translatedShare * 100).toFixed(1)}%`;
    console.log(
      `  ${padEnd(v.name, 38)} | ${pad(r.first?.wallMs, 8)} ${pad(r.later.wallMs, 8)} ${pad(r.later.minWallMs, 8)} ${pad(r.later.overheadMs, 8)} | ${pad(share, 7)} ${pad(j.modules, 7)} ${pad(j.functions, 6)} ${pad(kb(j.bytes), 6)} ${pad(ms(j.compileMs), 7)}`,
    );
  }
}

console.log(`\nweb bench: ${m.out}`);
if (pageErrors.length > 0) console.log(`page errors:\n  ${pageErrors.join('\n  ')}`);
if (problems.length > 0) {
  console.log(`web bench: ${problems.length} problem(s):\n  ${problems.join('\n  ')}`);
  process.exit(1);
}
console.log('web bench: every run gave wasmshim-run\'s result, on every variant');
process.exit(pageErrors.length === 0 ? 0 : 1);
