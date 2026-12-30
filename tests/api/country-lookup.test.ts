/** DNB looks up the country of visitors itself, in a file the operator names (DNB_GEO_DB). */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { utimesSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../../apps/api/src/config.ts';
import { countryOf } from '../../apps/api/src/lib/geo.ts';
import { diagnose } from '../../apps/api/src/services/diagnostics.ts';
import { Countries, countryStatus, OLD_DAYS } from '../../apps/api/src/services/countryFile.ts';
import { country, countryFile } from '../helpers/countryFile.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

const DAY = 86_400_000;
const NETS = {
  '8.8.8.0/24': country('US'),
  '81.2.69.0/24': country('GB'),
  '5.1.0.0/16': country('DE'),
  '9.9.9.0/24': country('ZZ'),
};
let web: Server;
let base = '';
let answer: (path: string) => { status?: number; body?: Buffer } = () => ({ status: 404 });
const asked: string[] = [];
beforeAll(async () => {
  web = createServer((q, r) => {
    asked.push(q.url!);
    const a = answer(q.url!);
    r.statusCode = a.status ?? 200;
    r.end(a.body);
  });
  await new Promise<void>((r) => web.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(web.address() as AddressInfo).port}`;
});
afterAll(() => {
  web.close();
});

describe('reading the file', () => {
  it('countries of IPv4, IPv6 written over IPv4, and nothing for unknown, private and nonsense addresses', () => {
    const c = new Countries();
    expect(c.ready).toBe(false);
    expect(c.countryOf('8.8.8.8')).toBeUndefined();
    c.use(gzipSync(countryFile(NETS)));
    expect(c.ready).toBe(true);
    expect(c.about?.name).toBe('DBIP-Country-Lite');
    expect(
      [
        '8.8.8.8',
        '81.2.69.142',
        '::ffff:5.1.2.3',
        '9.9.9.9',
        '100.1.1.1',
        '10.0.0.1',
        '127.0.0.1',
        '::1',
        'nonsense',
        '',
      ].map((ip) => c.countryOf(ip)),
    ).toEqual(['US', 'GB', 'DE', undefined, undefined, undefined, undefined, undefined, undefined, undefined]);
  });
  it('files of other makers: the code directly', () => {
    const c = new Countries();
    c.use(countryFile({ '8.8.8.0/24': { country_code: 'US' }, '5.1.0.0/16': { country: 'DE' } }));
    expect([c.countryOf('8.8.8.8'), c.countryOf('5.1.1.1')]).toEqual(['US', 'DE']);
  });
  it('what is no such file, or has no countries, is refused, and the one before stays', () => {
    const c = new Countries();
    c.use(countryFile(NETS));
    expect(() => c.use(Buffer.from('<html>please sign in</html>'))).toThrow(/not a file in the MaxMind format/);
    expect(() => c.use(countryFile({ '8.8.8.0/24': { asn: 15169 } }, { type: 'ASN' }))).toThrow(
      /"ASN" has no countries/,
    );
    expect(() => c.use(gzipSync(Buffer.alloc(300 * 1024 * 1024)))).toThrow();
    expect(c.countryOf('8.8.8.8')).toBe('US');
  });
  it("the proxy's word comes first, and its silence isn't filled in from an address that may be the proxy's", () => {
    const c = new Countries();
    c.use(countryFile(NETS));
    const req = (h: object) => ({ headers: h, cookies: {}, clientIp: '8.8.8.8' }) as never;
    expect(countryOf({ demoMode: false }, req({}), c)).toBe('US');
    expect(countryOf({ demoMode: false, geoHeader: 'x-c' }, req({ 'x-c': 'fr' }), c)).toBe('FR');
    expect(countryOf({ demoMode: false, geoHeader: 'x-c' }, req({}), c)).toBeUndefined();
    expect(countryOf({ demoMode: false }, req({ 'x-dnb-geo-country': 'KP' }), c)).toBe('US');
  });
});

describe('from a folder', () => {
  it('is read again when it changes; a broken one leaves the old one in place', async () => {
    const path = join(tempDir('dnb-geo-'), 'c.mmdb');
    const c = new Countries();
    const d = { db: null as never, config: { geoDb: path } };
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    await c.sweep(d);
    expect(c.ready).toBe(false);
    writeFileSync(path, countryFile(NETS));
    await c.sweep(d);
    expect(c.countryOf('8.8.8.8')).toBe('US');
    writeFileSync(path, countryFile({ '8.8.8.0/24': country('CA') }));
    utimesSync(path, 1, 1);
    await c.sweep(d);
    expect(c.countryOf('8.8.8.8')).toBe('CA');
    writeFileSync(path, 'x');
    utimesSync(path, 2, 2);
    await c.sweep(d);
    expect(c.countryOf('8.8.8.8')).toBe('CA');
    expect(log).toHaveBeenCalledTimes(2);
    log.mockRestore();
  });
});

describe('from an address', () => {
  let h: Harness;
  let admin: Client;
  let bob: Client;
  beforeAll(async () => {
    h = await createHarness({ geoDb: `${base}/c-{YYYY-MM}.mmdb.gz` });
    admin = new Client(h.app);
    await admin.login('admin');
    bob = new Client(h.app);
    await bob.login('bob');
    const fc = new FakeConnector(h.app);
    await fc.register(h.enrollmentToken);
    await fc.heartbeat();
    h.config.demoMode = false;
  }); // the demo would simulate the country
  afterAll(async () => {
    await h?.close();
  });
  const now = new Date('2026-12-28T10:00:00Z');
  const later = (hours: number) => new Date(now.getTime() + hours * 3_600_000);
  const quiet = async (f: () => Promise<unknown>) => {
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      await f();
    } finally {
      log.mockRestore();
    }
  };
  it('is off by default, says so, and warns about rules that need it', async () => {
    expect((await admin.get('/api/settings')).body.countries).toMatchObject({
      source: 'file',
      name: null,
      error: expect.any(String),
    });
    const r = await admin.post('/api/policies', {
      name: 'No KP',
      effect: 'deny',
      subjects: { everyone: true },
      targets: { all: true },
      conditions: { blockedCountries: ['KP'] },
    });
    expect(r.status, r.text).toBe(201);
    expect(r.body.warning).toMatch(/DNB_GEO_DB or DNB_GEO_HEADER/);
  });
  it("fetches last month's while this month's isn't there, once for all replicas, and survives a restart without the internet", async () => {
    answer = (p) =>
      p === '/c-2026-11.mmdb.gz'
        ? { body: gzipSync(countryFile(NETS, { builtAt: new Date('2026-11-01T00:00:00Z') })) }
        : { status: 404 };
    const c = h.app.deps.countries;
    await c.sweep(h.app.deps, now);
    expect(asked).toEqual(['/c-2026-12.mmdb.gz', '/c-2026-11.mmdb.gz']);
    expect(c.countryOf('81.2.69.1')).toBe('GB');
    await c.sweep(h.app.deps, later(1));
    expect(asked).toHaveLength(2);
    answer = () => ({ status: 500 });
    const restarted = new Countries();
    await restarted.sweep(h.app.deps, later(2));
    expect(restarted.countryOf('81.2.69.1')).toBe('GB');
    expect(asked).toHaveLength(2);
  });
  it("half a day later: a new one replaces it on every replica; an older or broken one doesn't, and the console says why", async () => {
    const c = h.app.deps.countries;
    const other = new Countries();
    await other.sweep(h.app.deps, later(3));
    answer = () => ({
      body: gzipSync(
        countryFile(
          { '81.2.69.0/24': country('IE'), '8.8.8.0/24': country('US') },
          { builtAt: new Date('2026-12-01T00:00:00Z') },
        ),
      ),
    });
    await c.sweep(h.app.deps, later(13));
    await other.sweep(h.app.deps, later(13.1));
    expect([c.countryOf('81.2.69.1'), other.countryOf('81.2.69.1')]).toEqual(['IE', 'IE']);
    answer = () => ({ body: countryFile(NETS, { builtAt: new Date('2026-10-01T00:00:00Z') }) });
    await c.sweep(h.app.deps, later(26));
    expect(c.countryOf('81.2.69.1')).toBe('IE');
    answer = () => ({ body: Buffer.from('<html>') });
    await quiet(() => c.sweep(h.app.deps, later(39)));
    expect(c.countryOf('81.2.69.1')).toBe('IE');
    expect((await admin.get('/api/settings')).body.countries).toMatchObject({
      source: 'file',
      name: 'DBIP-Country-Lite',
      builtAt: '2026-12-01T00:00:00.000Z',
      error: expect.stringMatching(/not a file/),
    });
    const said = (await diagnose({ db: h.db, config: h.config, askApi: false, checkPublicUrl: false })).sections
      .find((s) => s.title === 'Countries of visitors')!
      .lines.join();
    expect(said).toMatch(/made on 2026-12-01, last check: this is not a file/);
    const n = asked.length;
    answer = () => ({ status: 503 });
    await quiet(() => c.sweep(h.app.deps, later(39.5)));
    expect(asked).toHaveLength(n);
    await quiet(() => c.sweep(h.app.deps, later(40.1)));
    expect(asked.length).toBeGreaterThan(n); // tried again after an hour
  });
  it("rules about countries count: a visitor from a blocked one is refused, another isn't", async () => {
    const c = h.app.deps.countries;
    c.use(countryFile({ '8.8.8.0/24': country('US'), '5.1.0.0/16': country('KP') }));
    const r = await admin.post('/api/policies', {
      name: 'No KP 2',
      effect: 'deny',
      subjects: { everyone: true },
      targets: { all: true },
      conditions: { blockedCountries: ['KP'] },
    });
    expect(r.body.warning).toBeUndefined();
    const spy = vi.spyOn(c, 'countryOf');
    const wiki = async () =>
      JSON.stringify((await bob.get('/api/portal/apps')).body.items.find((x: { id: string }) => x.id === 'app_wiki'));
    spy.mockReturnValue('US');
    const from = await wiki();
    spy.mockReturnValue('KP');
    const blocked = await wiki();
    expect(blocked).toContain('LOCATION_BLOCKED');
    expect(from).not.toContain('LOCATION_BLOCKED');
    spy.mockRestore();
  });
  it('says when the file is old', async () => {
    const c = new Countries();
    c.use(countryFile(NETS, { builtAt: new Date(now.getTime() - (OLD_DAYS + 1) * DAY) }));
    const d = { db: h.db, config: { geoDb: '/x' }, countries: c };
    expect((await countryStatus(d, now)).old).toBe(true);
    expect((await countryStatus({ ...d, config: { geoHeader: 'x' } }, now)).source).toBe('proxy');
    expect((await countryStatus({ ...d, config: {} }, now)).source).toBeNull();
  });
});

it('the setting: spaces around it do no harm', () => {
  const env = { ...process.env };
  try {
    process.env.DNB_GEO_DB = ' https://geo.test/x.mmdb ';
    expect(loadConfig().geoDb).toBe('https://geo.test/x.mmdb');
  } finally {
    process.env = env;
  }
});
