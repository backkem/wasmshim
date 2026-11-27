// A host for `translate:jit@0.2.0` (crates/translate-kit/wit/jit.wit) in a browser, for a
// component transpiled with jco: the import a node built with its `jit` feature calls to have
// the code its run-time tier translated instantiated against its own memory and table.
//
// Self-contained: no imports, so an embedder can copy this one file (MIT OR Apache-2.0, as the
// repository). One host per component instance; all state is the host object's:
//
//   const jit = createJitHost();
//   instantiate(url, { ...imports, ...jit.imports }, { instantiateCore: jit.wrap() });
//
// `wrap(next)` returns a core-instantiation hook (as jco's generated `instantiate` takes it)
// that calls `next` (default: `WebAssembly.instantiate`) and keeps the exports of every core
// instance with a `__indirect_function_table`; `imports` is the `translate:jit/jit` import. A
// restarted or restored node is a new instance with a new table: give it a new host.
//
// The import is synchronous and never throws (a thrown `Error` would trap the component): every
// failure is returned as an `err` the engine understands. Order of effects: check the module,
// compile it, instantiate it, and only then take slots, so a failure leaves none behind.
//
// `release(first, funcs)` takes back exactly one module `instantiate` placed: its slots are set
// to null (its instance can then be collected) and the run goes to a free list that a later
// `instantiate` takes from (first fit, before the table grows: a browser table never shrinks).

/** jco's core-instantiation hook. */
export type InstantiateCore = (
  module: WebAssembly.Module,
  imports?: WebAssembly.Imports,
) => WebAssembly.Instance | Promise<WebAssembly.Instance>;

/** `translate:jit`'s `error`, as jco lowers a variant. */
export type JitError = { tag: 'unsupported' } | { tag: 'invalid'; val: string } | { tag: 'declined'; val: string };

/** `result<u32, error>`, returned as jco takes it from a host function. */
export type JitResult = { tag: 'ok'; val: number } | { tag: 'err'; val: JitError };

/** `result<_, error>`, as jco takes it. */
export type ReleaseResult = { tag: 'ok'; val: undefined } | { tag: 'err'; val: JitError };

/** What the host did (wall-clock times are never guest-visible). */
export interface JitCounters {
  /** Modules instantiated. */
  modules: number;
  /** Functions put in the table, over the whole run. */
  functions: number;
  /** Modules taken back (`release`). */
  released: number;
  /** Slots holding live functions now. */
  liveSlots: number;
  /** Bytes of the modules instantiated. */
  bytes: number;
  /** Wall-clock milliseconds compiling and instantiating them. */
  compileMs: number;
  unsupported: number;
  invalid: number;
  declined: number;
}

export interface JitHostOptions {
  /** Decline every module (`unsupported`): the run without the tier, for comparison. */
  declineAll?: boolean;
  /** The largest module compiled, in bytes; a larger one is `declined`. Default 4 MiB. */
  maxModuleBytes?: number;
  /** The most live functions in the table; past it, `unsupported`. Default 2^20. */
  maxFunctions?: number;
}

export interface JitHost {
  /** The core-instantiation hook: composes with another (`next`). */
  wrap(next?: InstantiateCore): InstantiateCore;
  /** The `translate:jit` import, to merge into the component's imports. */
  imports: {
    'translate:jit/jit@0.2.0': {
      instantiate(module: Uint8Array, funcs: number): JitResult;
      release(first: number, funcs: number): ReleaseResult;
    };
  };
  /** What the host did so far. */
  readonly counters: JitCounters;
  /** Decline every module from now on (settable while the node runs). */
  declineAll: boolean;
}

/** The names a translated module may import from module `engine`. */
function importable(name: string): boolean {
  return name === 'memory' || name === '__indirect_function_table' || name.endsWith('_jit_step') || name.endsWith('_jit_fill');
}

/** What an engine export must be for an import of `kind`. */
function fits(kind: string, value: unknown): boolean {
  switch (kind) {
    case 'memory':
      return value instanceof WebAssembly.Memory;
    case 'table':
      return value instanceof WebAssembly.Table;
    case 'function':
      return typeof value === 'function';
    default:
      return false;
  }
}

/**
 * The first section of `bytes` that instantiating would act on (start 8, element 9, data 11,
 * data count 12), or `null`; `undefined` if `bytes` is not a module's section layout.
 */
function writingSection(bytes: Uint8Array): number | null | undefined {
  if (bytes.length < 8 || bytes[0] !== 0 || bytes[1] !== 0x61 || bytes[2] !== 0x73 || bytes[3] !== 0x6d) return undefined;
  let at = 8;
  while (at < bytes.length) {
    const id = bytes[at++]!;
    let size = 0;
    let shift = 0;
    for (;;) {
      if (at >= bytes.length || shift > 28) return undefined;
      const b = bytes[at++]!;
      size += (b & 0x7f) * 2 ** shift;
      shift += 7;
      if ((b & 0x80) === 0) break;
    }
    if (id === 8 || id === 9 || id === 11 || id === 12) return id;
    at += size;
  }
  return at === bytes.length ? null : undefined;
}

/** A new host: one per component instance. */
export function createJitHost(options: JitHostOptions = {}): JitHost {
  const maxModuleBytes = options.maxModuleBytes ?? 4 << 20;
  const maxFunctions = options.maxFunctions ?? 1 << 20;
  const counters: JitCounters = {
    modules: 0,
    functions: 0,
    released: 0,
    liveSlots: 0,
    bytes: 0,
    compileMs: 0,
    unsupported: 0,
    invalid: 0,
    declined: 0,
  };
  /** The exports of every core instance with a function table, in creation order. */
  const engines: Record<string, unknown>[] = [];
  /** Set once the host can never succeed again (its table did not grow, its cap is reached). */
  let stopped = false;
  /** The table modules were placed in (one engine per host). */
  let placedIn: WebAssembly.Table | null = null;
  /** Live modules: first slot → functions. */
  const live = new Map<number, number>();
  /** Released runs, sorted by first slot: [first, length]. */
  const free: [number, number][] = [];

  /** `funcs` slots of `table`: a released run that fits (first fit), else new ones. */
  function take(table: WebAssembly.Table, funcs: number): number {
    const i = free.findIndex(([, n]) => n >= funcs);
    if (i < 0) return table.grow(funcs);
    const [at, n] = free[i]!;
    if (n === funcs) free.splice(i, 1);
    else free[i] = [at + funcs, n - funcs];
    return at;
  }

  /** Gives the run back to the free list, merged with its neighbours. */
  function giveBack(at: number, n: number): void {
    let i = free.findIndex(([b]) => b > at);
    if (i < 0) i = free.length;
    free.splice(i, 0, [at, n]);
    const next = free[i + 1];
    if (next && at + n === next[0]) {
      free[i] = [at, n + next[1]];
      free.splice(i + 1, 1);
    }
    const prev = free[i - 1];
    if (prev && prev[0] + prev[1] === at) {
      free[i - 1] = [prev[0], prev[1] + free[i]![1]];
      free.splice(i, 1);
    }
  }

  const fail = (error: JitError): JitResult => {
    counters[error.tag] += 1;
    if (error.tag === 'unsupported') stopped = true;
    return { tag: 'err', val: error };
  };
  const message = (e: unknown): string => (e instanceof Error ? `${e.name}: ${e.message}` : String(e));

  function instantiate(bytes: Uint8Array, funcs: number): JitResult {
    try {
      if (host.declineAll || stopped) return fail({ tag: 'unsupported' });
      if (!Number.isInteger(funcs) || funcs < 1) return fail({ tag: 'invalid', val: `funcs ${funcs}` });
      if (counters.liveSlots + funcs > maxFunctions) return fail({ tag: 'unsupported' });
      if (bytes.length > maxModuleBytes) return fail({ tag: 'declined', val: `${bytes.length} bytes` });
      const writes = writingSection(bytes);
      if (writes === undefined) return fail({ tag: 'invalid', val: 'not a module' });
      if (writes !== null) return fail({ tag: 'invalid', val: `section ${writes} would act on instantiation` });

      const t0 = performance.now();
      let module: WebAssembly.Module;
      try {
        // jco hands over a copy on a plain ArrayBuffer; bytes on a shared one would throw here.
        module = new WebAssembly.Module(bytes as Uint8Array<ArrayBuffer>);
      } catch (e) {
        // A compile error is the module's; anything else (a RangeError: the platform will
        // not compile this synchronously here) is this host's limit.
        return e instanceof WebAssembly.CompileError ? fail({ tag: 'invalid', val: message(e) }) : fail({ tag: 'unsupported' });
      }
      const imports = WebAssembly.Module.imports(module);
      const exports = WebAssembly.Module.exports(module);
      for (const i of imports) {
        if (i.module !== 'engine' || !importable(i.name)) return fail({ tag: 'invalid', val: `imports ${i.module}.${i.name}` });
      }
      if (exports.length !== funcs || exports.some((e, n) => e.name !== `f${n}` || e.kind !== 'function')) {
        return fail({ tag: 'invalid', val: `exports ${exports.map((e) => e.name).join(',')}, not f0..f${funcs - 1}` });
      }
      // The core instance whose exports satisfy every import: exactly one.
      const matches = engines.filter((x) => imports.every((i) => fits(i.kind, x[i.name])));
      if (matches.length !== 1) return fail({ tag: 'unsupported' });
      const engine = matches[0]!;
      const table = engine['__indirect_function_table'];
      if (!(table instanceof WebAssembly.Table)) return fail({ tag: 'unsupported' });

      const env: Record<string, WebAssembly.ExportValue> = {};
      for (const i of imports) env[i.name] = engine[i.name] as WebAssembly.ExportValue;
      let instance: WebAssembly.Instance;
      try {
        instance = new WebAssembly.Instance(module, { engine: env });
      } catch (e) {
        return e instanceof WebAssembly.LinkError ? fail({ tag: 'invalid', val: message(e) }) : fail({ tag: 'declined', val: message(e) });
      }
      const fs: unknown[] = [];
      for (let n = 0; n < funcs; n++) fs.push(instance.exports[`f${n}`]);

      // Only now the slots: released ones first; a table that cannot grow stops the host.
      let first: number;
      try {
        first = take(table, funcs);
      } catch {
        return fail({ tag: 'unsupported' });
      }
      try {
        fs.forEach((f, n) => table.set(first + n, f as WebAssembly.ExportValue));
      } catch (e) {
        // The slots stay empty (and free): the engine is told nothing was installed.
        for (let n = 0; n < funcs; n++) table.set(first + n, null);
        giveBack(first, funcs);
        return fail({ tag: 'invalid', val: message(e) });
      }
      placedIn = table;
      live.set(first, funcs);
      counters.modules += 1;
      counters.functions += funcs;
      counters.liveSlots += funcs;
      counters.bytes += bytes.length;
      counters.compileMs += performance.now() - t0;
      return { tag: 'ok', val: first };
    } catch (e) {
      return fail({ tag: 'declined', val: message(e) });
    }
  }

  /** Takes back exactly one live module; anything else is `invalid` and changes nothing. */
  function release(first: number, funcs: number): ReleaseResult {
    try {
      if (live.get(first) !== funcs || placedIn === null) {
        counters.invalid += 1;
        return { tag: 'err', val: { tag: 'invalid', val: `no module of ${funcs} functions at ${first}` } };
      }
      for (let n = 0; n < funcs; n++) placedIn.set(first + n, null);
      live.delete(first);
      giveBack(first, funcs);
      counters.released += 1;
      counters.liveSlots -= funcs;
      return { tag: 'ok', val: undefined };
    } catch (e) {
      counters.invalid += 1;
      return { tag: 'err', val: { tag: 'invalid', val: message(e) } };
    }
  }

  const host: JitHost = {
    wrap(next?: InstantiateCore): InstantiateCore {
      const inner: InstantiateCore = next ?? ((m, i) => WebAssembly.instantiate(m, i));
      return async (module, imports) => {
        const instance = await inner(module, imports);
        try {
          if (WebAssembly.Module.exports(module).some((e) => e.name === '__indirect_function_table' && e.kind === 'table')) {
            engines.push(instance.exports as Record<string, unknown>);
          }
        } catch {
          // Not a module this host can read: it is not an engine.
        }
        return instance;
      };
    },
    imports: { 'translate:jit/jit@0.2.0': { instantiate, release } },
    counters,
    declineAll: options.declineAll ?? false,
  };
  return host;
}

/** The counters as one line (`?stats` on the page). */
export function jitLine(c: JitCounters): string {
  return `jit host: modules=${c.modules} functions=${c.functions} released=${c.released} live-slots=${c.liveSlots} bytes=${c.bytes} compile-ms=${Math.round(c.compileMs)} unsupported=${c.unsupported} invalid=${c.invalid} declined=${c.declined}`;
}
