// A static file server for the built page:
//
//   node scripts/serve.mjs [DIR] [PORT] [BASE]     (defaults: dist 8080 /wasmshim/)
//
// Serves DIR under the path BASE, as GitHub Pages serves the site. Also the test's server.

import { createReadStream, existsSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import { extname, join, resolve, sep } from 'node:path';
import { pathToFileURL } from 'node:url';

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript',
  '.css': 'text/css',
  '.wasm': 'application/wasm',
  '.json': 'application/json',
  // The image, gzipped: served as bytes, never with a Content-Encoding (the page inflates it).
  '.gz': 'application/gzip',
};

/**
 * Starts a server for `dir` under `base`; resolves to it once listening. With `cache`, files carry
 * the validators and freshness GitHub Pages sends (`cache-control: max-age=600`, an ETag,
 * `last-modified`) and a matching `if-none-match` gets a 304, so a browser can keep them (the
 * page benchmark's warm loads); without it, none (a browser fetches every file again).
 * `onServe(file, bytes, status)` is called for every file served.
 */
export function serve(dir, { port = 8080, base = '/wasmshim/', host = '127.0.0.1', cache = false, onServe } = {}) {
  const root = resolve(dir);
  const server = createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://x');
    if (url.pathname === base.replace(/\/$/, '')) {
      res.writeHead(301, { location: base }).end();
      return;
    }
    if (!url.pathname.startsWith(base)) {
      res.writeHead(404).end();
      return;
    }
    let file = join(root, decodeURIComponent(url.pathname.slice(base.length)));
    if (existsSync(file) && statSync(file).isDirectory()) file = join(file, 'index.html');
    if (!(file === root || file.startsWith(root + sep)) || !existsSync(file)) {
      res.writeHead(404).end();
      return;
    }
    const stat = statSync(file);
    const headers = { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream', 'content-length': stat.size };
    if (cache) {
      const etag = `"${stat.size.toString(16)}-${Math.floor(stat.mtimeMs).toString(16)}"`;
      Object.assign(headers, { 'cache-control': 'max-age=600', etag, 'last-modified': stat.mtime.toUTCString() });
      if (req.headers['if-none-match'] === etag) {
        res.writeHead(304, { etag, 'cache-control': 'max-age=600' }).end();
        onServe?.(file, 0, 304);
        return;
      }
    }
    res.writeHead(200, headers);
    onServe?.(file, stat.size, 200);
    createReadStream(file).pipe(res);
  });
  return new Promise((r) => server.listen(port, host, () => r(server)));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [dir = 'dist', port = '8080', base = '/wasmshim/'] = process.argv.slice(2);
  const server = await serve(dir, { port: Number(port), base });
  console.log(`serving ${dir} at http://127.0.0.1:${server.address().port}${base}`);
}
