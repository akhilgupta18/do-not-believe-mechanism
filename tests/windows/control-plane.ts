/**
 * Control plane for the Windows installer test: the real API on an in-memory database, listening on
 * localhost. Writes <dir>/ready.json ({ url, codes }) once it is up, then appends one line to
 * <dir>/requests.log for every device-agent request: "<path> <status> <last 8 characters of the token>".
 *
 *   node --import tsx tests/windows/control-plane.ts <dir>
 */
import { appendFileSync, renameSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { Client, createHarness } from '../helpers/harness.ts';

const dir = process.argv[2];
if (!dir) throw new Error('usage: control-plane.ts <dir>');
const h = await createHarness();
h.app.server.on('request', (req, res) => {
  if (!req.url?.startsWith('/api/device-agent/')) return;
  res.on('finish', () => appendFileSync(join(dir, 'requests.log'), `${req.url} ${res.statusCode} ${(req.headers.authorization ?? '').slice(-8)}\n`));
});
await h.app.listen({ port: 0, host: '127.0.0.1' });
const codes: string[] = [];
for (const user of ['alice', 'bob']) {
  const c = new Client(h.app); await c.login(user);
  const r = await c.post('/api/portal/devices/enrollments');
  if (r.status !== 201) throw new Error(`enrollment code for ${user}: HTTP ${r.status}`);
  codes.push(r.body.code as string);
}
writeFileSync(join(dir, 'ready.tmp'), JSON.stringify({ url: `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`, codes }));
renameSync(join(dir, 'ready.tmp'), join(dir, 'ready.json'));
