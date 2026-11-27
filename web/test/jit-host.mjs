// Unit checks of the `translate:jit` host (src/jit-host.ts, compiled to dist/jit-host.js by
// `npm run build`), in Node with no browser: the slots it returns hold the module's functions in
// order, every failure is an `err` (never a throw), a failure leaves no slots behind, and the
// caps and the decline switch stop it.
//
//   node test/jit-host.mjs
//
// The modules are small and written by hand in WAT; their bytes are below (`wasm-tools parse`):
//   engine  memory, a growable table of 2, `linux_jit_step`, `linux_jit_fill`, and
//           `call(slot)`: calls table[slot](7)
//   fixed   the same with a table that cannot grow (2, max 2)
//   good    imports engine.memory, .__indirect_function_table, .linux_jit_step; exports
//           f0(x) = x + 100 and f1(x) = step(x) + 200
//   foreign imports env.x; data: a data segment; names: exports g0; start: a start function

import path from 'node:path';
import { fileURLToPath } from 'node:url';

const web = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const { createJitHost } = await import(path.join(web, 'dist', 'jit-host.js'));

const hex = {
  engine: '0061736d01000000010c0260017f017f60027f7e017f0304030001000404017000020503010001074f05066d656d6f72790200195f5f696e6469726563745f66756e6374696f6e5f7461626c6501000e6c696e75785f6a69745f7374657000000e6c696e75785f6a69745f66696c6c00010463616c6c00020a1503040020000b040041000b0900410720001100000b',
  fixed: '0061736d01000000010c0260017f017f60027f7e017f030403000100040501700102020503010001074f05066d656d6f72790200195f5f696e6469726563745f66756e6374696f6e5f7461626c6501000e6c696e75785f6a69745f7374657000000e6c696e75785f6a69745f66696c6c00010463616c6c00020a1503040020000b040041000b0900410720001100000b',
  good: '0061736d0100000001060160017f017f024f0306656e67696e65066d656d6f727902000106656e67696e65195f5f696e6469726563745f66756e6374696f6e5f7461626c650170000006656e67696e650e6c696e75785f6a69745f7374657000000303020000070b02026630000102663100020a15020800200041e4006a0b0a002000100041c8016a0b000e046e616d65010701000473746570',
  foreign: '0061736d0100000001060160017f017f02090103656e76017800000302010007060102663000010a0601040020000b',
  data: '0061736d0100000001060160017f017f02120106656e67696e65066d656d6f72790200010302010007060102663000000a0601040020000b0b07010041000b01ff',
  names: '0061736d0100000001060160017f017f0302010007060102673000000a0601040020000b',
  start: '0061736d0100000001090260000060017f017f030302000107060102663000010801000a090202000b040020000b000b046e616d65010401000173',
};
const bytes = Object.fromEntries(Object.entries(hex).map(([k, h]) => [k, Uint8Array.from(h.match(/../g), (b) => parseInt(b, 16))]));

let failed = 0;
function check(name, ok, detail = '') {
  console.log(`${ok ? '[pass]' : '[FAIL]'} ${name}${detail ? ` ${detail}` : ''}`);
  if (!ok) failed += 1;
}

/** A host with `engines` instantiated through its hook; returns the host and their exports. */
async function setup(engines = ['engine'], options = {}) {
  const host = createJitHost(options);
  const hook = host.wrap();
  const exports = [];
  for (const e of engines) exports.push((await hook(new WebAssembly.Module(bytes[e]), {})).exports);
  const jit = host.imports['translate:jit/jit@0.2.0'];
  return { host, call: jit.instantiate, release: jit.release, exports };
}

/** Calls the import, catching what it must never throw. */
function attempt(call, module, funcs) {
  try {
    return call(module, funcs);
  } catch (e) {
    return { threw: String(e) };
  }
}

{
  const { host, call, exports } = await setup();
  const [engine] = exports;
  const r = attempt(call, bytes.good, 2);
  check('a module is instantiated and its functions appended in order', r.tag === 'ok' && engine.__indirect_function_table.length === 4, JSON.stringify(r));
  if (r.tag === 'ok') {
    check('slot f0 runs f0', engine.call(r.val) === 107);
    check('slot f1 runs f1 (through the engine step)', engine.call(r.val + 1) === 207);
  }
  check('counters', host.counters.modules === 1 && host.counters.functions === 2 && host.counters.bytes === bytes.good.length, JSON.stringify(host.counters));

  const before = engine.__indirect_function_table.length;
  for (const [name, module, funcs] of [
    ['an import outside the engine', bytes.foreign, 1],
    ['a data segment', bytes.data, 1],
    ['exports not named f0..', bytes.names, 1],
    ['a start function', bytes.start, 1],
    ['bytes that are no module', new Uint8Array([1, 2, 3]), 1],
    ['a function count that does not match', bytes.good, 3],
    ['no functions', bytes.good, 0],
  ]) {
    const r = attempt(call, module, funcs);
    check(`invalid: ${name}`, r.tag === 'err' && r.val.tag === 'invalid', JSON.stringify(r));
  }
  check('failures leave no slots behind', engine.__indirect_function_table.length === before);
  const odd = attempt(call, null, 1);
  check('never throws, even on a wrong argument', odd.threw === undefined && odd.tag === 'err', JSON.stringify(odd));
  check('the host still serves after invalid modules', attempt(call, bytes.good, 2).tag === 'ok');
}

{
  // Release: exactly one live module, its slots null and handed out again; anything else is
  // `invalid` and changes nothing; never a throw.
  const { host, call, release, exports } = await setup();
  const table = exports[0].__indirect_function_table;
  const a = attempt(call, bytes.good, 2);
  const b = attempt(call, bytes.good, 2);
  const length = table.length;
  for (const [name, first, funcs] of [
    ['a partial range', a.val, 1],
    ['an unknown range', 999, 2],
    ['a range across two modules', a.val + 1, 2],
  ]) {
    const r = attempt(release, first, funcs);
    check(`release: ${name} is invalid`, r.threw === undefined && r.tag === 'err' && r.val.tag === 'invalid', JSON.stringify(r));
  }
  check('nothing changed', table.get(a.val) !== null && host.counters.liveSlots === 4, JSON.stringify(host.counters));
  const r = attempt(release, a.val, 2);
  check('a live module is released', r.tag === 'ok' && table.get(a.val) === null && table.get(a.val + 1) === null, JSON.stringify(r));
  check('its slots are no longer live', host.counters.liveSlots === 2 && host.counters.released === 1, JSON.stringify(host.counters));
  check('released twice: invalid', attempt(release, a.val, 2).val?.tag === 'invalid');
  const c = attempt(call, bytes.good, 2);
  check('a released run is handed out again', c.tag === 'ok' && c.val === a.val && table.length === length, JSON.stringify(c));
  check('and holds the new module', exports[0].call(c.val) === 107 && exports[0].call(b.val + 1) === 207);
  check('a wrong argument does not throw', attempt(release, 'x', null).threw === undefined);

  // Churn: modules come and go; the table stays as long as the most ever live at once.
  const live = [b.val, c.val];
  for (let i = 0; i < 1000; i++) {
    const first = live.shift();
    if (attempt(release, first, 2).tag !== 'ok') break;
    const n = attempt(call, bytes.good, 2);
    if (n.tag !== 'ok') break;
    live.push(n.val);
  }
  check('1000 instantiate/release cycles: the table does not grow', table.length === length && host.counters.liveSlots === 4, `${table.length} vs ${length}, ${JSON.stringify(host.counters)}`);
  check('every cycle released and placed a module', host.counters.released === 1001 && host.counters.modules === 1003, JSON.stringify(host.counters));
}

{
  // The function cap counts live slots: a release makes room again.
  const { call, release } = await setup(['engine'], { maxFunctions: 4 });
  const a = attempt(call, bytes.good, 2);
  attempt(call, bytes.good, 2);
  attempt(release, a.val, 2);
  check('released slots make room under the cap', attempt(call, bytes.good, 2).tag === 'ok');
}

{
  const { call } = await setup(['engine'], { maxModuleBytes: 100 });
  const r = attempt(call, bytes.good, 2);
  check('a module over the size cap is declined', r.tag === 'err' && r.val.tag === 'declined', JSON.stringify(r));
}

{
  const { call } = await setup(['engine'], { maxFunctions: 3 });
  check('under the function cap: served', attempt(call, bytes.good, 2).tag === 'ok');
  const r = attempt(call, bytes.good, 2);
  check('past the function cap: unsupported', r.tag === 'err' && r.val.tag === 'unsupported', JSON.stringify(r));
  check('and unsupported from then on', attempt(call, bytes.good, 1).val?.tag === 'unsupported');
}

{
  const { call, exports } = await setup(['fixed']);
  const r = attempt(call, bytes.good, 2);
  check('a table that cannot grow: unsupported', r.tag === 'err' && r.val.tag === 'unsupported', JSON.stringify(r));
  check('and nothing was appended', exports[0].__indirect_function_table.length === 2);
}

{
  const { call } = await setup([]);
  const r = attempt(call, bytes.good, 2);
  check('no engine instance captured: unsupported', r.val?.tag === 'unsupported', JSON.stringify(r));
}

{
  const { call } = await setup(['engine', 'engine']);
  const r = attempt(call, bytes.good, 2);
  check('two instances that satisfy the module: unsupported', r.val?.tag === 'unsupported', JSON.stringify(r));
}

{
  const { host, call } = await setup(['engine'], { declineAll: true });
  const r = attempt(call, bytes.good, 2);
  check('declineAll: unsupported', r.val?.tag === 'unsupported' && host.counters.unsupported === 1 && host.counters.modules === 0, JSON.stringify(host.counters));
}

{
  // Hooks compose: an outer hook sees every instance the inner one made.
  const seen = [];
  const outer = (m, i) => WebAssembly.instantiate(m, i).then((inst) => (seen.push(inst), inst));
  const host = createJitHost();
  const inst = await host.wrap(outer)(new WebAssembly.Module(bytes.engine), {});
  check('wrap composes with another hook', seen.length === 1 && seen[0] === inst);
  check('and the host captured the engine', host.imports['translate:jit/jit@0.2.0'].instantiate(bytes.good, 2).tag === 'ok');
}

console.log(failed === 0 ? 'jit host: all checks passed' : `jit host: ${failed} checks failed`);
process.exit(failed === 0 ? 0 : 1);
