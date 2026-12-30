/**
 * Control plane for the device-agent tests on real Windows and macOS machines: the real API on an in-memory database,
 * listening on localhost. Writes <dir>/ready.json once it is up:
 *   { url, users, control }   users: alice, bob, carol, erin
 * then appends one line to <dir>/requests.log for every device-agent request: "<path> <status> <last 8 characters of the token>".
 *
 * `control` is a second localhost address for what a person or an administrator does in the portal or console:
 *   POST /code  { user, link }    the person opens the link `dnb-agent enroll` printed: the code   → { status, body: { code } }
 *   POST /claim { user, token }   the person opens the claim link `dnb-agent claim` printed      → { status, body }
 *   POST /lost  { deviceId }      an administrator reports the device lost (revokes it)          → { status, body }
 *
 *   node --import tsx tests/agent-os/control-plane.ts <dir>
 */
import { appendFileSync, renameSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { Client, createHarness } from '../helpers/harness.ts';

const dir = process.argv[2];
if (!dir) throw new Error('usage: control-plane.ts <dir>');
const h = await createHarness();
h.app.server.on('request', (req, res) => {
  if (!req.url?.startsWith('/api/device-agent/')) return;
  res.on('finish', () =>
    appendFileSync(
      join(dir, 'requests.log'),
      `${req.url} ${res.statusCode} ${(req.headers.authorization ?? '').slice(-8)}\n`,
    ),
  );
});
await h.app.listen({ port: 0, host: '127.0.0.1' });
const users = ['alice', 'bob', 'carol', 'erin'];

const signedIn = new Map<string, Client>();
const as = async (user: string) => {
  let c = signedIn.get(user);
  if (!c) {
    c = new Client(h.app);
    await c.login(user);
    signedIn.set(user, c);
  }
  return c;
};
const control = createServer((req, res) => {
  let raw = '';
  req.on('data', (d) => {
    raw += d;
  });
  req.on(
    'end',
    () =>
      void (async () => {
        const body = raw ? (JSON.parse(raw) as Record<string, string>) : {};
        let out: { status: number; body: unknown };
        if (req.url === '/code')
          out = await (
            await as(body.user!)
          ).post('/api/portal/devices/enrollments', { challenge: new URL(body.link!).searchParams.get('enroll') });
        else if (req.url === '/claim')
          out = await (await as(body.user!)).post('/api/portal/devices/claim', { token: body.token });
        else if (req.url === '/lost')
          out = await (await as('admin')).post(`/api/devices/${encodeURIComponent(body.deviceId!)}/report-lost`, {});
        else out = { status: 404, body: { error: 'unknown action' } };
        res
          .writeHead(200, { 'content-type': 'application/json' })
          .end(JSON.stringify({ status: out.status, body: out.body }));
      })().catch((e: unknown) => res.writeHead(500).end(String(e))),
  );
});
await new Promise<void>((r) => control.listen(0, '127.0.0.1', () => r()));

writeFileSync(
  join(dir, 'ready.tmp'),
  JSON.stringify({
    url: `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`,
    users,
    control: `http://127.0.0.1:${(control.address() as { port: number }).port}`,
  }),
);
renameSync(join(dir, 'ready.tmp'), join(dir, 'ready.json'));
