/** Findings of the second pass of the review of 2026-12-26: each one stays closed. */
import { afterAll, beforeAll, expect, it } from 'vitest';
import { loadConfig } from '../../apps/api/src/config.ts';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { killOf } from '../../apps/api/src/services/signIn/mysqlGateway.ts';
import { Client, createHarness, FakeConnector, inviteToken, type Harness } from '../helpers/harness.ts';
import { FakeWebhook } from '../helpers/webhook.ts';

const T = 'tnt_demo0000000000000000000000000';
const OP = 'op_'.padEnd(48, 'r');
const auth = { authorization: `Bearer ${OP}` };
let h: Harness;
let ada: Client;
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    allowPrivateIdpUrls: true,
  });
  ada = new Client(h.app);
  await ada.login('admin');
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  await h?.close();
});

it("a security admin can't send the installation's log to a server of their own, stop it, or see its whole address", async () => {
  const rx = await new FakeWebhook().start();
  try {
    const made = await ada.post('/api/audit/sinks', {
      name: 'Installation',
      url: `${rx.url()}?key=secret`,
      log: 'installation',
    });
    expect(made.status, made.text).toBe(201);
    const own = await ada.post('/api/audit/sinks', { name: 'Ours', url: rx.url() });
    expect(own.status).toBe(201);
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,'usr_carol','security_admin','test') ON CONFLICT DO NOTHING`,
      [T],
    );
    const carol = new Client(h.app);
    await carol.login('carol');
    const at = `/api/audit/sinks/${made.body.id}`;
    for (const [what, r] of Object.entries({
      redirect: carol.patch(at, { url: `${rx.url()}/mine` }),
      pause: carol.patch(at, { enabled: false }),
      rename: carol.patch(at, { name: 'x' }),
      test: carol.post(`${at}/test`),
      flush: carol.post(`${at}/flush`),
      remove: carol.del(at),
    }))
      expect((await r).status, what).toBe(403);
    const seen = (await carol.get('/api/audit/sinks')).body.items as { id: string; url: string }[];
    expect(seen.find((s) => s.id === made.body.id)!.url).not.toContain('secret');
    expect(seen.find((s) => s.id === own.body.id)!.url).toBe(rx.url());
    expect(await h.db.one(`SELECT enabled, url FROM audit_sinks WHERE id = $1`, [made.body.id])).toEqual({
      enabled: true,
      url: `${rx.url()}?key=secret`,
    });
    // Their organization's own destination stays theirs, and the super admin's is the super admin's.
    expect((await carol.patch(`/api/audit/sinks/${own.body.id}`, { name: 'Ours, too' })).status).toBe(200);
    expect((await ada.patch(at, { name: 'Installation 2' })).status).toBe(200);
    expect((await ada.del(at)).status).toBe(200);
  } finally {
    await rx.stop();
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_carol' AND role_key = 'security_admin'`);
  }
});

it('connectors of a deleted group or a suspended organization are cut off on every replica at once', async () => {
  const heard: string[] = [];
  const stop = await h.db.listen('dnb_connector_gone', (id) => {
    heard.push(id);
  });
  try {
    const g = (await ada.post('/api/connector-groups', { name: 'Going' })).body.id as string;
    const token = (await ada.post(`/api/connector-groups/${g}/enrollment-token`, { replicas: 1 })).body.token as string;
    await new FakeConnector(h.app).register(token);
    const one = (await h.db.one<{ id: string }>(`SELECT id FROM connectors WHERE connector_group_id = $1`, [g]))!.id;
    expect((await ada.del(`/api/connector-groups/${g}`)).status).toBe(200);
    await expect.poll(() => heard).toContain(one);
    const t = (
      await h.app.inject({
        method: 'POST',
        url: '/platform/v1/tenants',
        payload: { name: 'Initech', slug: 'initech', adminEmail: 'root@initech.test' },
        headers: auth,
      })
    ).json() as { id: string };
    await h.db.query(`INSERT INTO connector_groups (id, tenant_id, name) VALUES ('cg_initech',$1,'x')`, [t.id]);
    await h.db.query(
      `INSERT INTO connectors (id, tenant_id, connector_group_id, name, status) VALUES ('con_initech',$1,'cg_initech','x','healthy')`,
      [t.id],
    );
    const r = await h.app.inject({
      method: 'PATCH',
      url: `/platform/v1/tenants/${t.id}`,
      payload: { status: 'suspended' },
      headers: auth,
    });
    expect(r.statusCode, r.body).toBe(200);
    await expect.poll(() => heard).toContain('con_initech');
  } finally {
    await stop();
  }
});

it('the operator can\'t make a guest an administrator by "recovering" their access', async () => {
  const email = 'pat@partner-company.test';
  const g = await ada.post('/api/guests', {
    email,
    displayName: 'Pat',
    company: 'Partner',
    applications: ['app_wiki'],
  });
  expect(g.status, g.text).toBe(201);
  const r = await h.app.inject({
    method: 'POST',
    url: `/platform/v1/tenants/${T}/admin-invite`,
    payload: { email },
    headers: auth,
  });
  expect(r.statusCode).toBe(409);
  expect(r.body).toMatch(/guest/);
  expect(
    await h.db.query(`SELECT role_key FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [g.body.id]),
  ).toEqual([]);
  const other = await h.app.inject({
    method: 'POST',
    url: `/platform/v1/tenants/${T}/admin-invite`,
    payload: { email: 'new-root@demo.test' },
    headers: auth,
  });
  expect(other.statusCode).toBe(201);
  expect(inviteToken(other.json().inviteUrl)).toBeTruthy();
});

it("the console's own address must not be inside the apps domain either", () => {
  const env = { ...process.env };
  try {
    Object.assign(process.env, {
      NODE_ENV: 'production',
      DATABASE_URL: 'postgres://x',
      DNB_ENCRYPTION_KEY: Buffer.alloc(32, 1).toString('base64'),
      PUBLIC_URL: 'https://access.example.com',
      DNB_DEMO_MODE: 'false',
      DNB_APPS_DOMAIN: 'apps.example.com',
    });
    for (const bad of ['https://apps.example.com', 'https://console.apps.example.com']) {
      process.env.WEB_ORIGIN = bad;
      expect(() => loadConfig(), bad).toThrow(/must not be inside/);
    }
    process.env.WEB_ORIGIN = 'https://console.example.com';
    expect(loadConfig().webOrigin).toBe('https://console.example.com');
  } finally {
    process.env = env;
  }
});

it("a long MySQL statement that begins like KILL doesn't stop the server for everybody", () => {
  const from = performance.now();
  for (const sql of [
    `KILL 1${' '.repeat(16_000_000)}x`,
    `KILL${' '.repeat(16_000_000)}x`,
    `${' '.repeat(16_000_000)}x`,
  ])
    expect(killOf(sql)).toBeNull();
  expect(performance.now() - from).toBeLessThan(1000);
  expect(killOf(' KILL QUERY 2147483650 ; ')?.slice(1)).toEqual(['QUERY', '2147483650']);
  expect(killOf('kill 7')?.slice(1)).toEqual([undefined, '7']);
  expect(killOf('KILL 7; DROP TABLE x')).toBeNull();
});

it('deleting a device integration takes its verdicts back: not with an old sign-in', async () => {
  const c = new Client(h.app);
  await c.login('admin');
  const i = await c.post('/api/integrations', { name: 'EDR', kind: 'edr' });
  expect(i.status, i.text).toBe(201);
  const age = async (h1: number) => {
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - make_interval(hours => $1) WHERE user_id = 'usr_admin' AND revoked_at IS NULL`,
      [h1],
    );
    authCache(h.app.deps.db).clear();
  };
  await age(1);
  const r = await c.del(`/api/integrations/${i.body.id}`);
  expect(r.status).toBe(403);
  expect(r.body.error.code).toBe('REAUTH_REQUIRED');
  await age(0);
  expect((await ada.del(`/api/integrations/${i.body.id}`)).status).toBe(200);
});

it('a guest who has not come yet: "invite again" says where, not that they accepted', async () => {
  const g = await ada.post('/api/guests', {
    email: 'sam@partner-company.test',
    displayName: 'Sam',
    company: 'Partner',
    applications: ['app_wiki'],
  });
  const r = await ada.post(`/api/users/${g.body.id}/resend-invite`, {});
  expect(r.status).toBe(409);
  expect(r.body.error.message).toMatch(/under Guests/);
});

it("streaming the installation's log does not count as streaming the organization's", async () => {
  const check = async () =>
    ((await ada.get('/api/security/score')).body.checks as { key: string; status: string }[]).find(
      (x) => x.key === 'audit_stream',
    )!.status;
  await h.db.query(`DELETE FROM audit_sinks`);
  await h.db.query(
    `INSERT INTO audit_sinks (id, tenant_id, name, url, format, signing_secret_enc, log) VALUES ('sink_i',$1,'x','https://siem.test','json','x','installation')`,
    [T],
  );
  expect(await check()).toBe('warn');
  await h.db.query(`UPDATE audit_sinks SET log = 'organization' WHERE id = 'sink_i'`);
  expect(await check()).toBe('pass');
  await h.db.query(`DELETE FROM audit_sinks`);
});

it('SCIM: no control characters in the address someone signs in with', async () => {
  const headers = { authorization: `Bearer ${(await ada.post('/api/scim-tokens', { name: 'Okta' })).body.token}` };
  for (const c of ['\u0000', '\u0001', '\u001b', '\u007f']) {
    const r = await h.app.inject({
      method: 'POST',
      url: '/scim/v2/Users',
      headers,
      payload: { userName: `a${c}b@demo.dnb.local` },
    });
    expect(r.statusCode, r.body).toBe(400);
  }
  expect(
    (
      await h.app.inject({
        method: 'POST',
        url: '/scim/v2/Users',
        headers,
        payload: { userName: 'plain@demo.dnb.local' },
      })
    ).statusCode,
  ).toBe(201);
});
