/** Unusual activity: sign-ins compared with the person's own history, and far more than usual taken out of an app. */
import { createServer } from 'node:http';
import { connect, createServer as createTcp, type AddressInfo } from 'node:net';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { countryOf, kmBetween } from '../../apps/api/src/lib/geo.ts';
import { endOldSignals, judge, massDownloadSweep, type SignIn } from '../../apps/api/src/services/unusual.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { tcpBench } from '../helpers/tcpApp.ts';

const T = 'tnt_demo0000000000000000000000000';
const NOW = new Date('2026-03-10T10:00:00Z');
const at = (hours: number, country: string | null = 'DE'): SignIn => ({
  at: new Date(NOW.getTime() - hours * 3_600_000),
  country,
});
/** Every working day at about ten, for a month. */
const usual = (country: string | null = 'DE') => Array.from({ length: 30 }, (_, i) => at((i + 1) * 24, country));

describe('what is unusual', () => {
  const now = (country: string | null = 'DE', when = NOW) => ({ at: when, country });
  it('nothing about an ordinary sign-in, a first one, or one without a country', () => {
    expect(judge(now(), false, usual())).toBeNull();
    expect(judge(now(), true, [])).toBeNull();
    expect(judge(now('BR'), true, [at(24)])).toBeNull();
    expect(judge(now(null), false, usual(null))).toBeNull();
    expect(judge(now('DE'), null, usual())).toBeNull();
  });
  it('a country nobody could have reached: worse in an unknown browser', () => {
    expect(judge(now('BR'), true, [at(1), ...usual()])).toMatchObject({
      kind: 'impossible_travel',
      severity: 'high',
      description: expect.stringMatching(/Brazil, 60 minutes after a sign-in from Germany.*had not used before/),
    });
    expect(judge(now('BR'), false, [at(1), ...usual()])).toMatchObject({
      kind: 'impossible_travel',
      severity: 'medium',
    });
    expect(judge(now('US'), false, [at(1, 'JP')])).toMatchObject({ kind: 'impossible_travel' }); // from the first sign-ins on
  });
  it('a neighbour, or a flight that takes that long, is a new country at most', () => {
    for (const c of ['FR', 'CH', 'PL', 'NL'])
      expect(judge(now(c), false, [at(0.2), ...usual()]), c).toMatchObject({ kind: 'new_country', severity: 'low' });
    expect(judge(now('US'), false, usual())).toMatchObject({ kind: 'new_country', severity: 'low' });
    expect(judge(now('US'), true, usual())).toMatchObject({ severity: 'medium' });
    expect(judge(now('US'), false, [...usual(), at(80 * 24, 'US')])).toBeNull();
  });
  it('a browser never seen, and a time of day never seen', () => {
    expect(judge(now(), true, usual())).toMatchObject({ kind: 'new_device', severity: 'low' });
    const night = new Date('2026-03-10T02:30:00Z');
    expect(judge(now('DE', night), false, usual())).toMatchObject({ kind: 'unusual_hours', severity: 'low' });
    expect(judge(now('DE', night), true, usual())).toMatchObject({ kind: 'new_device', severity: 'medium' });
    expect(judge(now('DE', night), false, usual().slice(0, 15))).toBeNull(); // too little to go by
    const late = Array.from({ length: 30 }, (_, i) => ({
      at: new Date(Date.UTC(2026, 1, 1 + i, 23, 30)),
      country: 'DE',
    }));
    expect(judge(now('DE', new Date('2026-03-10T01:00:00Z')), false, late)).toBeNull(); // midnight is no border
  });
  it("knows where countries are, and doesn't guess about others", () => {
    expect(kmBetween('DE', 'AU')).toBeGreaterThan(10_000);
    expect(kmBetween('DE', 'AT')).toBe(0);
    expect(kmBetween('DE', 'ZZ')).toBe(0);
    expect(kmBetween('NZ', 'FJ')).toBeLessThan(2500);
    const req = (v: unknown) => ({ headers: { 'cf-ipcountry': v }, cookies: {} }) as never;
    expect(countryOf({ geoHeader: 'cf-ipcountry', demoMode: false }, req('de'))).toBe('DE');
    expect(countryOf({ geoHeader: 'cf-ipcountry', demoMode: false }, req('T1'))).toBeUndefined();
    expect(countryOf({ demoMode: false }, req('DE'))).toBeUndefined();
  });
});

let h: Harness;
let fc: FakeConnector;
beforeAll(async () => {
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    geoHeader: 'x-country',
    massDownloadMb: 1,
  });
  fc = new FakeConnector(h.app, () => ({
    ok: true,
    status: 200,
    headers: { 'content-type': 'text/plain' },
    body: 'x'.repeat(100_000),
  }));
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
const signals = (u = 'usr_alice') =>
  h.db.query<{ kind: string; severity: string; status: string }>(
    `SELECT kind, severity, status FROM risk_signals WHERE user_id = $1 ORDER BY created_at`,
    [u],
  );
class From extends Client {
  country = 'DE';
  override req(m: string, u: string, b?: unknown, hd: Record<string, string> = {}) {
    return super.req(m, u, b, { 'x-country': this.country, ...hd });
  }
}
const history = (u: string, n: number, country = 'DE') =>
  h.db.query(
    `INSERT INTO sign_in_history (tenant_id, user_id, at, country, new_browser) SELECT $1, $2, now() - make_interval(days => i), $3, false FROM generate_series(1, $4::int) i`,
    [T, u, country, n],
  );

describe('at sign-in', () => {
  beforeEach(async () => {
    await h.db.query(`DELETE FROM risk_signals`);
    await h.db.query(`DELETE FROM sign_in_history`);
  });

  it("the same browser stays known; a stranger's sign-in raises the score that policies look at, and is alerted", async () => {
    const mine = new From(h.app);
    await mine.login('alice');
    await history('usr_alice', 6);
    await mine.post('/api/auth/logout');
    await mine.login('alice');
    expect(await signals()).toEqual([]);
    const thief = new From(h.app);
    thief.country = 'BR';
    await thief.login('alice');
    expect(await signals()).toEqual([{ kind: 'impossible_travel', severity: 'high', status: 'open' }]);
    const admin = new From(h.app);
    await admin.login('admin');
    const why = await admin.post('/api/policies/simulate', {
      userId: 'usr_alice',
      appId: 'app_gitlab',
      authStrength: 'phishing_resistant',
    });
    expect(why.body.riskScore).toBe(50);
    const ev = await h.db.one<{ reason: string; details: object }>(
      `SELECT reason, details FROM audit_events WHERE action = 'auth.unusual_sign_in' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev).toMatchObject({
      reason: expect.stringContaining('Brazil'),
      details: { severity: 'high', country: 'BR' },
    });
    const again = new From(h.app);
    again.country = 'BR';
    await again.login('alice');
    expect((await signals()).filter((s) => s.kind === 'impossible_travel')).toHaveLength(1); // doesn't add up
  });

  it('ends by itself; a worse one replaces it', async () => {
    await history('usr_alice', 6);
    const a = new From(h.app);
    a.country = 'US';
    await h.db.query(`UPDATE sign_in_history SET at = at - interval '1 day'`);
    await a.login('alice');
    expect(await signals()).toMatchObject([{ kind: 'new_country', severity: 'medium' }]);
    await endOldSignals(h.db);
    expect(await signals()).toMatchObject([{ status: 'open' }]);
    await h.db.query(`UPDATE risk_signals SET expires_at = now() - interval '1 second'`);
    await endOldSignals(h.db);
    expect(await signals()).toMatchObject([{ status: 'resolved' }]);
    await h.db.query(
      `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description) VALUES ('risk_hand', $1, 'usr_alice', 'manual', 'low', 'by hand')`,
      [T],
    );
    await endOldSignals(h.db);
    expect(await h.db.one(`SELECT status FROM risk_signals WHERE id = 'risk_hand'`)).toEqual({ status: 'open' });
  });

  it('off in Settings: remembered, not judged; and trouble here never stops a sign-in', async () => {
    const admin = new From(h.app);
    await admin.login('admin');
    await h.db.query(`DELETE FROM risk_signals`);
    expect((await admin.patch('/api/settings', { unusualActivity: false })).status).toBe(200);
    expect(
      await h.db.one(
        `SELECT 1 AS said FROM audit_events WHERE action = 'settings.protection_loosened' AND reason LIKE '%unusual activity%'`,
      ),
    ).toEqual({ said: 1 });
    await history('usr_alice', 6);
    const t = new From(h.app);
    t.country = 'BR';
    await t.login('alice');
    expect(await signals()).toEqual([]);
    expect(await h.db.one(`SELECT count(*)::int AS n FROM sign_in_history WHERE user_id = 'usr_alice'`)).toEqual({
      n: 7,
    });
    expect((await admin.patch('/api/settings', { unusualActivity: true })).status).toBe(200);
    await h.db.ownerTx(async (x) => {
      await x.exec('ALTER TABLE sign_in_history RENAME TO away');
    });
    await expect(new From(h.app).login('alice')).resolves.toBeTruthy();
    await h.db.ownerTx(async (x) => {
      await x.exec('ALTER TABLE away RENAME TO sign_in_history');
    });
  });
});

describe('taking far more than usual out of an app', () => {
  beforeEach(async () => {
    await h.db.query(`DELETE FROM risk_signals`);
    await h.db.query(`DELETE FROM app_usage`);
  });
  const sweep = () => massDownloadSweep(h.app.deps);
  const used = (hoursAgo: number, mb: number, requests = 10, user = 'usr_alice') =>
    h.db.query(
      `INSERT INTO app_usage (tenant_id, user_id, application_id, hour, requests, bytes) VALUES ($1,$2,'app_gitlab', date_trunc('hour', now()) - make_interval(hours => $3), $4, $5)`,
      [T, user, hoursAgo, requests, mb * 1024 * 1024],
    );
  const month = async (mb: number) => {
    for (let i = 1; i <= 8; i++) await used(i * 24, mb);
  };

  it("is compared with the person's own busiest hour", async () => {
    await month(3);
    await used(0, 10);
    expect(await sweep()).toBe(0); // three times as much: no
    await h.db.query(`UPDATE app_usage SET bytes = $1 WHERE hour = date_trunc('hour', now())`, [16 * 1024 * 1024]);
    expect(await sweep()).toBe(1);
    expect(await signals()).toEqual([{ kind: 'mass_download', severity: 'medium', status: 'open' }]);
    expect(await sweep()).toBe(0); // said once
    expect(await h.db.one(`SELECT reason FROM audit_events WHERE action = 'access.mass_download'`)).toEqual({
      reason: expect.stringMatching(/^Took 16 MB out of GitLab in about two hours, with 10 requests/),
    });
  });
  it('someone new to the app may take more; many small requests count too', async () => {
    await used(0, 4);
    expect(await sweep()).toBe(0);
    await used(0, 6, 10, 'usr_bob');
    expect(await sweep()).toBe(1);
    expect(await signals('usr_bob')).toHaveLength(1);
    await h.db.query(`UPDATE app_usage SET requests = 60000, bytes = 1 WHERE user_id = 'usr_alice'`);
    expect(await sweep()).toBe(1);
  });
  it('counts what really goes through', async () => {
    const alice = new From(h.app);
    await alice.login('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await h.db.query(`DELETE FROM risk_signals`);
    expect((await alice.openApp('app_wiki')).page?.status).toBe(200);
    for (let i = 0; i < 4; i++) expect((await alice.appReq('wiki', 'GET', `/file${i}`)).status).toBe(200);
    await h.app.deps.usage.flush(h.db);
    await h.app.deps.usage.flush(h.db);
    const u = await h.db.one<{ requests: string; bytes: string }>(
      `SELECT requests, bytes FROM app_usage WHERE user_id = 'usr_alice' AND application_id = 'app_wiki'`,
    );
    expect(Number(u!.requests)).toBe(5);
    expect(Number(u!.bytes)).toBeGreaterThanOrEqual(500_000);
    expect(Number(u!.bytes)).toBeLessThan(501_000);
  });
});

describe('through a real connector (streaming)', () => {
  it('counts a web download as it runs, byte for byte, and what a tunnel brings', async () => {
    const big = Buffer.alloc(3 * 1024 * 1024, 7);
    const web = createServer((_q, r) => {
      r.setHeader('content-length', big.length);
      r.end(big);
    });
    const tcp = createTcp((s) => {
      s.on('error', () => undefined);
      s.end(big);
    });
    const port = (s: { address(): unknown }) => (s.address() as AddressInfo).port;
    await Promise.all(
      [web, tcp].map(
        (s) =>
          new Promise<void>((r) => {
            s.listen(0, '127.0.0.1', () => r());
          }),
      ),
    );
    const b = await tcpBench();
    try {
      const site = await b.addApp({ alias: 'files', appType: 'web', port: port(web), protocol: 'http' });
      const raw = await b.addApp({ alias: 'raw', appType: 'tcp', port: port(tcp) });
      const alice = new Client(b.h.app);
      await alice.login('alice');
      await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
      const page = (await alice.openApp(site)).page!;
      expect(page.status).toBe(200);
      expect(Number(page.headers['content-length'])).toBe(big.length);
      const t = await b.open(raw);
      let got = 0;
      await new Promise<void>((done, fail) => {
        const s = connect(t.port, '127.0.0.1');
        s.on('data', (d) => {
          got += d.length;
        });
        s.on('close', () => done());
        s.on('error', fail);
      });
      expect(got).toBe(big.length);
      await b.h.app.deps.usage.flush(b.h.db);
      const rows = await b.h.db.query<{ a: string; bytes: string; requests: string }>(
        `SELECT application_id AS a, bytes, requests FROM app_usage WHERE user_id = 'usr_alice'`,
      );
      expect(rows.map((r) => [r.a, Number(r.bytes), Number(r.requests)]).sort()).toEqual(
        [
          [site, big.length, 1],
          [raw, big.length, 1],
        ].sort(),
      );
    } finally {
      await b.close();
      web.close();
      tcp.close();
    }
  }, 60_000);
});
