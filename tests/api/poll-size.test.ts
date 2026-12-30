/** Requests waiting for a connector: large ones are handed over in portions it can take, and none is lost. */
import { expect, it } from 'vitest';
import { TunnelHub } from '../../apps/api/src/services/tunnel.ts';

it('small ones together, large ones a few at a time, in their order', async () => {
  const hub = new TunnelHub();
  const send = (path: string, kb: number) =>
    void hub
      .dispatch(
        'grp',
        {
          kind: 'http',
          appId: 'a',
          target: { host: 'h', port: 1, protocol: 'http' },
          method: 'POST',
          path,
          headers: {},
          bodyB64: 'x'.repeat(kb * 1024),
        },
        2000,
      )
      .catch(() => undefined);
  for (let i = 0; i < 4; i++) send(`/large${i}`, 1366);
  for (let i = 0; i < 5; i++) send(`/small${i}`, 1);
  await new Promise((r) => setTimeout(r, 20));
  const got: string[][] = [];
  while (got.flat().length < 9) {
    const jobs = await hub.poll('c', 'grp', 10);
    expect(jobs.length).toBeGreaterThan(0);
    expect(JSON.stringify(jobs).length).toBeLessThan(4 * 1024 * 1024);
    got.push(jobs.map((j) => (j as { path: string }).path));
  }
  expect(got.flat()).toEqual([
    '/large0',
    '/large1',
    '/large2',
    '/large3',
    '/small0',
    '/small1',
    '/small2',
    '/small3',
    '/small4',
  ]);
  expect(got.at(-1)!.length).toBeGreaterThan(1);
});
