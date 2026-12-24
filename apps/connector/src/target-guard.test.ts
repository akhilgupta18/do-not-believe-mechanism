import { expect, it, vi } from 'vitest';

vi.mock('node:dns', async (load) => ({ ...await load<typeof import('node:dns')>(), lookup: (host: string, _o: unknown, cb: (e: null, a: { address: string; family: number }[]) => void) => cb(null, [{ address: host === 'fine.corp' ? '10.1.2.3' : host === 'meta.corp' ? '169.254.169.254' : '127.0.0.1', family: 4 }]) }));
const { guardedLookup } = await import('./target-guard.ts');

it('the address is checked again at the moment of dialling: a name may lead elsewhere by then (DNS rebinding)', async () => {
  const dial = (host: string) => new Promise<string>((r) => guardedLookup(host, {}, ((e: Error | null, a: string) => r(e ? e.message : a)) as never));
  expect(await dial('fine.corp')).toBe('10.1.2.3'); expect(await dial('localhost')).toBe('127.0.0.1');
  expect(await dial('app.corp')).toMatch(/refusing to connect.*loopback/); expect(await dial('meta.corp')).toMatch(/refusing to connect.*metadata/);
});
