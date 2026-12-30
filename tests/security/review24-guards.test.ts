/** Protections that no test noticed when they were taken out (second review of 2026-12-24). */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ROUTE_DOCS } from '../../apps/api/src/lib/http.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { sampleBody } from '../helpers/sampleBody.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let admin: Client;
let con: FakeConnector;
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = 'op_'.padEnd(48, 'x');
  h = await createHarness({ rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6 });
  admin = new Client(h.app);
  await admin.login('admin');
  con = new FakeConnector(h.app);
  await con.register(h.enrollmentToken);
  await con.heartbeat();
  con.start();
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  con?.stop();
  await h?.close();
});
const as = async (name: string) => {
  const c = new Client(h.app);
  await c.login(name);
  return c;
};

it('every route that names a permission refuses someone without any (A5)', async () => {
  const bob = await as('bob');
  const IDS: Record<string, string> = {
    users: 'usr_erin',
    groups: 'grp_engineering',
    apps: 'app_grafana',
    policies: 'pol_eng_code',
    devices: 'dev_alice_mbp',
    'connector-groups': 'cg_hq',
  };
  const routes = [...new Map(ROUTE_DOCS.map((r) => [r.method + r.url, r])).values()].filter(
    (r) => r.permission && (r.auth ?? 'session') === 'session',
  );
  expect(routes.length).toBeGreaterThan(80);
  const open: string[] = [];
  const unclear: string[] = [];
  for (const r of routes) {
    const url = r.url.replace(/:\w+/g, IDS[r.url.split('/')[2]!] ?? 'zzz');
    const key = `${r.method} ${r.url}`;
    const body = r.method === 'GET' || r.method === 'DELETE' ? undefined : sampleBody(r);
    const { status, text } = await bob.req(r.method, url, body);
    if (status < 300) open.push(key);
    else if (status !== 403) unclear.push(`${key}: ${status} ${text.slice(0, 160)}`);
  }
  expect(open).toEqual([]);
  expect(unclear).toEqual([]); // a 400 or 404 says nothing about the permission: give helpers/sampleBody.ts a valid one
}, 60_000);

it('nobody puts themselves into a group', async () => {
  const bob = await as('bob');
  expect((await bob.put('/api/groups/grp_engineering/members', { userIds: ['usr_bob'] })).status).toBe(403);
  expect(
    await h.db.one(`SELECT 1 FROM group_memberships WHERE group_id = 'grp_engineering' AND user_id = 'usr_bob'`),
  ).toBeFalsy();
});

it('the audit log check finds an event that was changed, and one that is gone (A18)', async () => {
  const verify = () => h.app.deps.audit.verify(T);
  for (let i = 0; i < 6; i++)
    await h.app.deps.audit.record({
      tenantId: T,
      actor: { type: 'system' },
      action: `test.chain${i}`,
      result: 'info',
      reason: 'as written',
    });
  const rows = await h.db.query<{ id: string; seq: string }>(
    `SELECT id, seq FROM audit_events WHERE tenant_id = $1 AND action LIKE 'test.chain%' ORDER BY seq`,
    [T],
  );
  expect(await verify()).toMatchObject({ ok: true });
  const owner = (sql: string, p: unknown[]) =>
    h.db.ownerTx(async (t) => {
      await t.exec('ALTER TABLE audit_events DISABLE TRIGGER USER');
      await t.query(sql, p);
      await t.exec('ALTER TABLE audit_events ENABLE TRIGGER USER');
    });
  await owner(`UPDATE audit_events SET reason = 'rewritten' WHERE seq = $1`, [rows[2]!.seq]);
  expect(await verify()).toMatchObject({ ok: false, brokenAt: rows[2]!.id });
  await owner(`UPDATE audit_events SET reason = 'as written' WHERE seq = $1`, [rows[2]!.seq]);
  expect(await verify()).toMatchObject({ ok: true });
  await owner(`DELETE FROM audit_events WHERE seq = $1`, [rows[3]!.seq]);
  expect(await verify()).toMatchObject({ ok: false, brokenAt: rows[4]!.id });
});

describe("one app's session or launch is worth nothing at another app of the same organization", () => {
  it('the cookie, and the launch code', async () => {
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect((await alice.openApp('app_wiki')).page?.status).toBe(200);
    const cookie = `dnb_app=${alice.cookies.get('dnb_app')}`;
    const at = (alias: string) => h.app.inject({ url: '/', headers: { host: `${alias}.apps.localhost:8080`, cookie } });
    expect((await at('wiki')).statusCode).toBe(200);
    expect((await at('grafana')).statusCode).toBe(302);
    const u = new URL((await alice.post('/api/portal/apps/app_wiki/access', {})).body.launch.url);
    const start = (alias: string) =>
      h.app.inject({ url: u.pathname + u.search, headers: { host: `${alias}.apps.localhost:8080` } });
    expect(String((await start('grafana')).headers.location ?? '')).not.toContain('/launch/confirm');
    expect(String((await start('wiki')).headers.location)).toContain('/api/portal/launch/confirm');
  });
});

describe('administrators and owners', () => {
  it('nobody deletes, resets or lets back in themselves', async () => {
    expect((await admin.del('/api/users/usr_admin')).status).toBe(400);
    expect((await admin.post('/api/users/usr_admin/mfa-setup-link', { identityCheckId: 'x' })).status).toBe(403);
    expect((await admin.post('/api/users/usr_admin/password-reset-link', { identityCheckId: 'x' })).status).toBe(403);
    await h.db.query(`UPDATE users SET recovery_until = now() + interval '1 hour' WHERE id = 'usr_admin'`);
    expect((await admin.post('/api/users/usr_admin/end-recovery')).status).toBe(403);
    await h.db.query(`UPDATE users SET recovery_until = NULL WHERE id = 'usr_admin'`);
  });
  it("an owner can't hand over an app", async () => {
    const carol = await as('carol');
    const r = await carol.patch('/api/apps/app_wiki', { ownerUserId: 'usr_erin' });
    expect(r.status).toBe(403);
    expect(
      (await h.db.one<{ o: string }>(`SELECT owner_user_id AS o FROM applications WHERE id = 'app_wiki'`))!.o,
    ).toBe('usr_carol');
  });
  it('roles changed by someone else meanwhile are not written over', async () => {
    expect(
      (await admin.put('/api/users/usr_erin/roles', { roles: ['user', 'auditor'], was: ['user', 'app_owner'] })).body
        .error.details.reason,
    ).toBe('ROLES_CHANGED');
  });
  it('a sign-in with single sign-on has no password to reset, and a disabled account gets no setup link', async () => {
    const hash = (await h.db.one<{ p: string }>(`SELECT password_hash AS p FROM users WHERE id = 'usr_erin'`))!.p;
    await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_erin'`);
    expect((await admin.post('/api/users/usr_erin/password-reset-link', { identityCheckId: 'x' })).status).toBe(409);
    await h.db.query(`UPDATE users SET password_hash = $1, status = 'disabled' WHERE id = 'usr_erin'`, [hash]);
    expect((await admin.post('/api/users/usr_erin/mfa-setup-link', { identityCheckId: 'x' })).status).toBe(409);
    await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_erin'`);
  });
});

it('access requests: five open ones at most, decided once, and the access of one ends only there (A142)', async () => {
  const erin = await as('erin');
  const apps = (
    await h.db.query<{ id: string }>(
      `UPDATE applications SET requests_enabled = true WHERE status = 'published' AND tenant_id = $1 RETURNING id`,
      [T],
    )
  ).map((x) => x.id);
  const ids: string[] = [];
  let refused = 0;
  for (const id of apps) {
    const r = await erin.post(`/api/portal/apps/${id}/requests`, { reason: 'Incident 1234', minutes: 60 });
    if (r.status === 201) ids.push(r.body.id);
    else if (r.status === 409 || r.status === 429) refused++;
  }
  expect(ids.length).toBeLessThanOrEqual(5);
  expect(ids.length).toBeGreaterThan(1);
  if (ids.length === 5) expect(refused).toBeGreaterThan(0);
  expect((await admin.post(`/api/access-requests/${ids[0]}/deny`, {})).status).toBe(200);
  expect((await admin.post(`/api/access-requests/${ids[0]}/deny`, {})).status).toBe(409);
  expect((await admin.post(`/api/access-requests/${ids[0]}/approve`, {})).status).toBe(409);
  const a = await admin.post(`/api/access-requests/${ids[1]}/approve`, {});
  expect(a.status, a.text).toBe(200);
  const pol = (await h.db.one<{ id: string }>(`SELECT id FROM policies WHERE access_request_id = $1`, [ids[1]]))!.id;
  expect((await admin.del(`/api/policies/${pol}`)).status).toBe(409);
});
