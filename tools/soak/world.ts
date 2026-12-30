/** The private side of the long run: two connectors of one group, and the apps behind them. Each a program of its own, so that it can be killed. */
import { mkdtempSync } from 'node:fs';
import { createServer } from 'node:http';
import { createServer as createTcp } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Connector } from '../../apps/connector/src/connector.ts';

if (process.env.SOAK_ROLE === 'apps') {
  const filler = Buffer.alloc(1024 * 1024, 'y');
  // Says whom it sees: so that the person can check that the answer is theirs.
  createServer((req, res) => {
    const who = String(req.headers['x-dnb-user-email'] ?? '');
    if (req.method === 'POST') {
      let n = 0;
      req.on('data', (d: Buffer) => {
        n += d.length;
      });
      req.on('end', () => {
        res.end(JSON.stringify({ who, n }));
      });
      return;
    }
    const size = Number(/size=(\d+)/.exec(req.url ?? '')?.[1] ?? 0);
    res.writeHead(200, { 'content-type': 'text/plain', 'x-who': who });
    res.write(`${JSON.stringify({ who, path: req.url })}\n`);
    for (let left = size; left > 0; left -= filler.length) res.write(filler.subarray(0, Math.min(left, filler.length)));
    res.end();
  }).listen(Number(process.env.SOAK_HTTP), '127.0.0.1');
  createTcp((s) => {
    s.on('error', () => undefined);
    s.pipe(s);
  }).listen(Number(process.env.SOAK_TCP), '127.0.0.1');
  console.log(JSON.stringify({ ready: true }));
} else {
  const stateDir = process.env.SOAK_STATE ?? mkdtempSync(join(tmpdir(), 'dnb-soak-'));
  const c = new Connector({
    controlPlaneUrl: process.env.SOAK_URL!,
    enrollmentToken: process.env.SOAK_ENROLL,
    stateDir,
    name: process.env.SOAK_NAME,
    log: () => undefined,
  });
  await c.start();
  console.log(JSON.stringify({ ready: true }));
}
