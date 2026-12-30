/** Outbound requests (threat model A12): the address is checked again when connecting, and nobody is followed elsewhere. */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, expect, it, vi } from 'vitest';

// A name whose answer changes between the check and the connection (DNS rebinding).
vi.mock('node:dns/promises', async (real) => ({
  ...(await real<object>()),
  lookup: async () => [{ address: '93.184.216.34', family: 4 }],
}));
vi.mock('node:dns', async (real) => ({
  ...(await real<object>()),
  lookup: (_n: string, _o: object, cb: (e: null, a: object[]) => void) =>
    cb(null, [{ address: '127.0.0.1', family: 4 }]),
}));
const { safeFetchJson, safePost } = await import('../../apps/api/src/lib/ssrf.ts');

let server: Server;
let port = 0;
const hits: string[] = [];
beforeAll(async () => {
  server = createServer((q, r) => {
    hits.push(q.url!);
    if (q.url === '/go') {
      r.writeHead(302, { location: '/inside' });
      r.end();
      return;
    }
    r.end('{"secret":1}');
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', () => r()));
  port = (server.address() as AddressInfo).port;
});
afterAll(() => {
  server.close();
});

it('a name that leads inside only when connecting is refused', async () => {
  await expect(safeFetchJson(`https://rebind.example.com:${port}/x`, false)).rejects.toThrow(/non-public address/);
  await expect(safePost(`https://rebind.example.com:${port}/x`, false, '{}', {})).rejects.toMatchObject({
    cause: { code: 'ESSRF' },
  });
  expect(hits).toEqual([]);
});
it('a redirect is an error, not a way to another address', async () => {
  await expect(safeFetchJson(`http://127.0.0.1:${port}/go`, true)).rejects.toThrow(/Could not reach/);
  await expect(safePost(`http://127.0.0.1:${port}/go`, true, '{}', {})).rejects.toThrow();
  expect(hits).toEqual(['/go', '/go']);
});
