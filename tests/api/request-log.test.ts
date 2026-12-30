/** What people request from apps, and who opens pages about people: both off by default, and what they never contain. */
import { createServer, request, type Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { Connector } from '../../apps/connector/src/connector.ts';
import { auditStreamSweep } from '../../apps/api/src/services/auditStream.ts';
import { MAX_WAITING, RequestLog, requestLogSweep, type RequestLine } from '../../apps/api/src/services/requestLog.ts';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

const T = 'tnt_demo0000000000000000000000000';
type Row = Record<string, unknown>;
let h: Harness;
let port = 0;
let web: Server;
let con: Connector;
let ada: Client;
let alice: Client;
const siem: { body: string; type: string }[] = [];
let base = '';
beforeAll(async () => {
  web = createServer((q, r) => {
    if (q.url === '/siem') {
      let b = '';
      q.on('data', (d) => {
        b += d;
      });
      q.on('end', () => {
        siem.push({ body: b, type: String(q.headers['content-type']) });
        r.end();
      });
      return;
    }
    if (q.url === '/broken') {
      r.statusCode = 500;
      r.end('no');
      return;
    }
    if (q.url === '/slow') {
      setTimeout(() => r.end('late'), 3000).unref();
      return;
    }
    r.end('x'.repeat(5000));
  });
  web.on('upgrade', (_q, s) => {
    s.on('error', () => undefined);
    s.write(
      'HTTP/1.1 101 Switching Protocols\r\nconnection: Upgrade\r\nupgrade: websocket\r\nsec-websocket-accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n',
    );
    s.write('hello');
  });
  await new Promise<void>((r) => web.listen(0, '127.0.0.1', r));
  base = `http://127.0.0.1:${(web.address() as AddressInfo).port}`;
  h = await createHarness({ allowPrivateIdpUrls: true });
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as AddressInfo).port;
  await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_grafana'`, [
    (web.address() as AddressInfo).port,
  ]);
  con = new Connector({
    controlPlaneUrl: `http://127.0.0.1:${port}`,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnbrl-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await con.start();
  for (let i = 0; i < 100 && !h.app.deps.streams.connected('cg_hq').length; i++)
    await new Promise((r) => setTimeout(r, 50));
  [ada, alice] = (await Promise.all(
    ['admin', 'alice'].map(async (n) => {
      const c = new Client(h.app);
      await c.login(n);
      return c;
    }),
  )) as [Client, Client];
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  expect(
    (
      await ada.post('/api/policies', {
        name: 'All of it',
        effect: 'allow',
        priority: 5,
        subjects: { users: ['usr_alice'] },
        targets: { applications: ['app_grafana'] },
      })
    ).status,
  ).toBe(201);
  await alice.openApp('app_grafana');
});
afterAll(async () => {
  con?.stop();
  web?.closeAllConnections();
  web?.close();
  await h?.close();
});
const get = (path: string, o: { method?: string; cookie?: string; after?: number; site?: string } = {}) =>
  new Promise<number>((done) => {
    const r = request(
      {
        host: '127.0.0.1',
        port,
        path,
        method: o.method ?? 'GET',
        agent: false,
        headers: {
          host: `grafana.apps.localhost:${port}`,
          cookie: o.cookie ?? alice.cookieHeader(),
          'sec-fetch-site': o.site ?? 'same-origin',
        },
      },
      (res) => {
        res.resume();
        res.on('end', () => done(res.statusCode!));
      },
    );
    r.on('error', () => done(0));
    r.end();
    if (o.after) setTimeout(() => r.destroy(), o.after);
  });
const lines = async (q = '') => {
  await h.app.deps.requests.flush();
  return (await ada.get(`/api/request-log${q}`)).body as {
    on: boolean;
    days: number;
    items: Row[];
    nextCursor: number | null;
  };
};
const set = (body: object) => ada.patch('/api/settings', body);

describe('requests to apps', () => {
  it('nothing is written until a super admin switches it on; nobody else can', async () => {
    expect(await get('/a')).toBe(200);
    expect(await lines()).toEqual({ on: false, days: 30, items: [], nextCursor: null });
    expect((await alice.patch('/api/settings', { requestLog: true })).status).toBe(403);
    expect((await alice.get('/api/request-log')).status).toBe(403);
    expect((await alice.get('/api/request-log/export')).status).toBe(403);
    for (const days of [0, 366, 1.5]) expect((await set({ requestLogDays: days })).status).toBe(400);
    expect((await set({ requestLog: true })).status).toBe(200);
  });
  it('one line each: who, what, how it ended, how much and how long; never what comes after "?"', async () => {
    expect(await get('/files/report.pdf?token=s3cret-value&q=salary')).toBe(200);
    expect(await get('/broken')).toBe(500);
    await expect.poll(async () => (await lines()).items.length).toBe(2);
    const [bad, good] = (await lines()).items as [Row, Row];
    expect(good).toMatchObject({
      user_id: 'usr_alice',
      email: 'alice@demo.dnb.local',
      app_id: 'app_grafana',
      device_id: 'dev_alice_mbp',
      source_ip: '127.0.0.1',
      method: 'GET',
      path: '/files/report.pdf',
      status: 200,
    });
    expect(good.request_id).toBeTruthy();
    expect(Number(good.bytes)).toBeGreaterThan(5000);
    expect(Number(good.bytes)).toBeLessThan(8000);
    expect(good.ms).toBeGreaterThanOrEqual(0);
    expect(bad).toMatchObject({ path: '/broken', status: 500 });
    expect(JSON.stringify(await h.db.query(`SELECT * FROM request_log`))).not.toMatch(/s3cret|salary/);
  });
  it('a visitor who left before the answer is 499; what DNB itself refuses is a line, too; strangers have none', async () => {
    expect(await get('/slow', { after: 150 })).toBe(0);
    await expect.poll(async () => (await lines('?q=/slow')).items.map((x) => x.status)).toEqual([499]);
    expect(await get('/edit', { method: 'POST', site: 'cross-site' })).toBe(403);
    await expect
      .poll(async () => (await lines('?q=/edit')).items.map((x) => [x.method, x.status]))
      .toEqual([['POST', 403]]);
    await get('/stranger', { cookie: '' });
    expect((await lines('?q=/stranger')).items).toEqual([]);
  });
  it('a WebSocket is one line when it closes, with what came through it', async () => {
    const s = connect(port, '127.0.0.1');
    let got = '';
    s.on('data', (d) => {
      got += d;
    });
    s.write(
      `GET /live?x=1 HTTP/1.1\r\nHost: grafana.apps.localhost:${port}\r\nCookie: ${alice.cookieHeader()}\r\nOrigin: http://grafana.apps.localhost:8080\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n`,
    );
    await expect.poll(() => got).toMatch(/^HTTP\/1\.1 101[\s\S]*hello$/);
    expect((await lines('?q=/live')).items).toEqual([]);
    s.destroy();
    await expect
      .poll(async () => (await lines('?q=/live')).items.map((x) => [x.path, x.status]))
      .toEqual([['/live', 101]]);
  });
  it('filters, pages and export mean the same lines; the export is in the audit log', async () => {
    const all = (await lines()).items;
    expect((await lines('?status=5')).items).toHaveLength(1);
    expect((await lines('?userId=usr_bob')).items).toEqual([]);
    expect((await lines('?appId=app_grafana&q=REPORT')).items).toHaveLength(1);
    expect((await lines('?to=2020-01-01T00:00:00Z')).items).toEqual([]);
    const one = await lines('?limit=1');
    const two = await lines(`?limit=1&before=${one.nextCursor}`);
    expect([one.items[0]!.seq, two.items[0]!.seq]).toEqual(all.slice(0, 2).map((x) => x.seq));
    const file = (await ada.get('/api/request-log/export?status=5')).text
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as Row);
    expect(file.map((x) => x.path)).toEqual(['/broken']);
    expect((await ada.get('/api/audit?action=request_log.exported')).body.items[0].details).toEqual({ status: '5' });
  });
  it('goes to a log system on its own, in order, once each, and only what has settled', async () => {
    const r = await ada.post('/api/audit/sinks', {
      name: 'Splunk',
      url: `${base}/siem`,
      format: 'splunk_hec',
      log: 'requests',
    });
    expect(r.status, r.text).toBe(201);
    const n = (await lines()).items.length;
    await asOwner(h.db, (t) =>
      t.query(`UPDATE request_log SET written_at = now() - interval '1 minute' WHERE path <> '/live'`),
    );
    await auditStreamSweep(h.app.deps);
    const sent = () =>
      siem
        .flatMap((x) => x.body.split(/(?<=\})(?=\{"time")/))
        .map((x) => JSON.parse(x) as { sourcetype: string; event: Row });
    expect(sent()).toHaveLength(n - 1);
    expect(sent()[0]).toMatchObject({
      sourcetype: 'dnb:request',
      event: { type: 'request', path: '/files/report.pdf' },
    });
    expect(sent().every((x) => !('hash' in x.event))).toBe(true);
    expect((await ada.get('/api/audit/sinks')).body.items[0]).toMatchObject({ log: 'requests', lag: 1 });
    await asOwner(h.db, (t) => t.query(`UPDATE request_log SET written_at = now() - interval '1 minute'`));
    await h.db.query(`UPDATE audit_sinks SET next_attempt_at = now()`);
    await auditStreamSweep(h.app.deps);
    await auditStreamSweep(h.app.deps);
    expect(sent().map((x) => Number(x.event.seq))).toEqual(
      [...new Set(sent().map((x) => Number(x.event.seq)))].sort((a, b) => a - b),
    );
    expect(sent()).toHaveLength(n);
  });
  it('is kept as long as the organization says, then deleted in pieces', async () => {
    const n = (await lines()).items.length;
    await asOwner(h.db, (t) => t.query(`UPDATE request_log SET at = now() - interval '10 days' WHERE status = 200`));
    const old = (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM request_log WHERE status = 200`))!.n;
    expect(await requestLogSweep(h.db)).toBe(0);
    expect((await set({ requestLogDays: 7 })).status).toBe(200);
    expect((await ada.get('/api/audit?action=settings.protection_loosened')).body.items[0].reason).toMatch(
      /how long requests to apps are kept/,
    );
    expect(await requestLogSweep(h.db, 1)).toBe(old);
    expect((await lines()).items).toHaveLength(n - old);
  });
  it('another organization sees none of it', async () => {
    await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_other', 'Other', 'other')`);
    await h.db.query(
      `INSERT INTO request_log (tenant_id, at, user_id, email, app_id, app_name, session_id, method, path, status, bytes, ms, request_id) VALUES ('tnt_other', now(), 'u', 'eve@other.example', 'a', 'A', 's', 'GET', '/other', 200, 1, 1, 'r')`,
    );
    expect((await lines('?q=/other')).items).toEqual([]);
    expect((await ada.get('/api/request-log/export')).text).not.toContain('/other');
  });
});

describe('when the database is slow or down', () => {
  const line = (path: string): RequestLine => ({
    tenant_id: T,
    at: new Date().toISOString(),
    user_id: 'u',
    email: 'e',
    app_id: 'a',
    app_name: 'A',
    session_id: 's',
    device_id: null,
    source_ip: null,
    method: 'GET',
    path,
    status: 200,
    bytes: 1,
    ms: 1,
    request_id: 'r',
  });
  it('lines wait and are written later, once; beyond the limit they are dropped, and the audit log says how many', async () => {
    let down = true;
    const query = vi.fn(async (sql: string, p: unknown[]) => {
      if (down) throw new Error('down');
      return h.db.query(sql, p as never);
    });
    const log = new RequestLog({ db: { query } as never, audit: h.app.deps.audit });
    for (let i = 0; i < MAX_WAITING + 3; i++) log.add(line(`/burst/${i}`));
    await expect(log.flush()).rejects.toThrow('down');
    down = false;
    await Promise.all([log.flush(), log.flush()]);
    await log.flush();
    expect(
      await h.db.one(
        `SELECT count(*)::int AS n, count(DISTINCT path)::int AS d FROM request_log WHERE path LIKE '/burst/%'`,
      ),
    ).toEqual({ n: MAX_WAITING, d: MAX_WAITING });
    expect((await ada.get('/api/audit?action=request_log.incomplete')).body.items).toEqual([
      expect.objectContaining({ result: 'failure', details: { missing: 3 } }),
    ]);
  }, 30_000);
});

describe('who opens pages about people', () => {
  const views = async () =>
    await h.db.query<{ label: string; details: Row; actor_id: string; target_id: string | null }>(
      `SELECT target_label AS label, details, actor_id, target_id FROM audit_events WHERE action = 'view.opened' ORDER BY seq`,
    );
  it('off: nothing. On: the page, the person and what was searched for, once in five minutes', async () => {
    await ada.get('/api/users/usr_bob');
    expect(await views()).toEqual([]);
    expect((await set({ readAudit: true })).status).toBe(200);
    for (const p of [
      '/api/users/usr_bob',
      '/api/users/usr_bob',
      '/api/users?q=bob',
      '/api/devices',
      '/api/audit?q=salary&limit=5',
      '/api/request-log?q=bob',
      '/api/settings',
      '/api/policies',
    ])
      expect((await ada.get(p)).status, p).toBe(200);
    await ada.get('/api/users/usr_nobody');
    expect((await views()).map((v) => [v.label, v.target_id, v.details.asked])).toEqual([
      ['person', 'usr_bob', undefined],
      ['people', null, { q: 'bob' }],
      ['devices', null, undefined],
      ['audit log', null, { q: 'salary' }],
      ['request log', null, { q: 'bob' }],
    ]);
    expect(new Set((await views()).map((v) => v.actor_id))).toEqual(new Set(['usr_admin']));
  });
  it("a page that can't be logged isn't shown", async () => {
    const real = h.app.deps.audit.record;
    h.app.deps.audit.record = async () => {
      throw new Error('no');
    };
    try {
      expect((await ada.get('/api/users/usr_alice')).status).toBe(500);
    } finally {
      h.app.deps.audit.record = real;
    }
    expect((await ada.get('/api/users/usr_alice')).status).toBe(200);
  });
  it('switching a log off is loosening a protection: recorded, and only with a recent sign-in', async () => {
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_admin' AND revoked_at IS NULL`,
    );
    await set({ supportContact: 'Ext. 4001' }); // the session's start is cached until something changes
    const r = await set({ readAudit: false });
    expect(r.status, r.text).toBe(403);
    const again = new Client(h.app);
    await again.login('admin');
    expect((await again.patch('/api/settings', { readAudit: false, requestLog: false })).status).toBe(200);
    expect((await again.get('/api/audit?action=settings.protection_loosened')).body.items[0].reason).toMatch(
      /requests to apps.*who opens pages/,
    );
  });
});

it('a line the database refuses costs only itself, and is said to be missing', async () => {
  const x = await createHarness();
  try {
    const log = x.app.deps.requests;
    const line = (path: string, ms: number) => ({
      tenant_id: 'tnt_demo0000000000000000000000000',
      user_id: 'usr_alice',
      email: 'a',
      app_id: 'app_wiki',
      app_name: 'Wiki',
      session_id: 'ses_1',
      device_id: null,
      at: new Date().toISOString(),
      source_ip: null,
      method: 'GET',
      path,
      status: 200,
      bytes: 1,
      ms,
      request_id: 'r',
    });
    const { add } = log as unknown as { add: (l: object) => void };
    add.call(log, line('/odd', 2 ** 31));
    add.call(log, line('/fine', 5));
    await log.flush();
    expect(await x.db.query(`SELECT path FROM request_log`)).toEqual([{ path: '/fine' }]);
    expect(
      (await x.db.one<{ reason: string }>(`SELECT reason FROM audit_events WHERE action = 'request_log.incomplete'`))!
        .reason,
    ).toMatch(/^1 request/);
  } finally {
    await x.close();
  }
});
