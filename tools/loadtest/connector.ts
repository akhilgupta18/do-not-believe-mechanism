/**
 * Load-test child #2: a real connector (separate process, outbound-only to the API) plus the
 * private upstreams it serves: HTTP (/small, /bytes?n=, POST /echo) and a TCP echo service.
 */
import { createServer } from 'node:http';
import { createServer as createTcp } from 'node:net';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Connector } from '../../apps/connector/src/connector.ts';

const small = Buffer.alloc(1024, 'x');
const big = Buffer.alloc(64 * 1024 * 1024, 'y');
createServer((req, res) => {
  // eslint-disable-next-line sonarjs/no-clear-text-protocols -- only a base for parsing the request path; no request is made
  const u = new URL(req.url ?? '/', 'http://x');
  if (u.pathname === '/small') {
    res.writeHead(200, { 'content-type': 'text/plain', 'content-length': small.length });
    return res.end(small);
  }
  if (u.pathname === '/bytes') {
    const n = Math.min(Number(u.searchParams.get('n') ?? 0), big.length);
    res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': n });
    return res.end(big.subarray(0, n));
  }
  if (u.pathname === '/echo') {
    let n = 0;
    req.on('data', (d: Buffer) => (n += d.length));
    return req.on('end', () => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ received: n }));
    });
  }
  res.writeHead(404).end();
}).listen(Number(process.env.LT_HTTP_PORT), '127.0.0.1');
createTcp((s) => {
  s.on('error', () => undefined);
  s.pipe(s);
}).listen(Number(process.env.LT_TCP_PORT), '127.0.0.1');

const state = mkdtempSync(join(tmpdir(), 'dnblt-'));
process.on('exit', () => rmSync(state, { recursive: true, force: true })); // its keys
for (const s of ['SIGTERM', 'SIGINT'] as const) process.on(s, () => process.exit(0));

const c = new Connector({
  controlPlaneUrl: `http://127.0.0.1:${process.env.LT_API_PORT}`,
  enrollmentToken: process.env.LT_ENROLL,
  stateDir: state,
  name: 'loadtest',
  log: (level, msg) => {
    if (level === 'error') console.error(msg);
  },
});
await c.start();
console.log(JSON.stringify({ ready: true, connectorId: c.id }));
process.on('SIGTERM', () => {
  c.stop();
  process.exit(0);
});
