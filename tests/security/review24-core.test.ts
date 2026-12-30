/** Settings, connectors, addresses of apps, suspension: fixes of the second review of 2026-12-24. */
import { randomBytes } from 'node:crypto';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { loadConfig } from '../../apps/api/src/config.ts';
import { deployInstructions } from '../../apps/api/src/routes/connectors.ts';
import { forbiddenAddress } from '../../apps/connector/src/target-guard.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

const OP = 'op_'.padEnd(48, 'x');
let h: Harness;
let admin: Client;
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  await h?.close();
});

describe('settings', () => {
  const load = (env: Record<string, string>) => {
    for (const [k, v] of Object.entries(env)) vi.stubEnv(k, v);
    try {
      return loadConfig();
    } finally {
      vi.unstubAllEnvs();
    }
  };
  it('a wrong value stops the start and names the setting', () => {
    for (const [k, v] of [
      ['DNB_APPS_DOMAIN', 'https://apps.test'],
      ['DNB_APPS_DOMAIN', '.apps.test'],
      ['DNB_INTERNAL_URL', '10.0.0.5:8080'],
      ['LOG_LEVEL', 'verbose'],
      ['TRUST_PROXY', 'ture'],
      ['TRUST_PROXY', '10.0.0.0/99'],
      ['PUBLIC_URL', 'https://'],
      ['WEB_ORIGIN', 'console.test'],
    ])
      expect(() => load({ [k!]: v! }), `${k}=${v}`).toThrow(new RegExp(k!));
  });
  it('right ones pass, and an address may end with a slash', () => {
    expect(load({ WEB_ORIGIN: 'https://console.example.com/' }).webOrigin).toBe('https://console.example.com');
    expect(load({ TRUST_PROXY: ' true ' }).trustProxy).toBe(1);
    for (const TRUST_PROXY of ['10.0.0.0/8, 192.168.0.10', 'fd00::/8', 'loopback', '2'])
      expect(load({ TRUST_PROXY }).trustProxy).toBeTruthy();
    expect(load({ DNB_APPS_DOMAIN: 'Apps.Example.com', DNB_INTERNAL_URL: 'http://10.0.0.5:8080' }).appsDomain).toBe(
      'apps.example.com',
    );
  });
});

describe('connectors', () => {
  it('two groups never share a name in the deploy commands', () => {
    const name = (g: string) => /--name (\S+)/.exec(deployInstructions('https://a.test', 't', g).docker)![1]!;
    const names = ['eu-west', 'EU West', 'eu west', 'EU-West', 'Ευρώπη', 'Ασία'].map(name);
    expect(new Set(names).size).toBe(names.length);
    expect(name('eu-west')).toBe('dnb-connector-eu-west');
  });
  it('the metadata services of Oracle Cloud and Scaleway are out of reach over IPv6, too', () => {
    for (const a of ['fd00:c1::a9fe:a9fe', 'fd00:42::42', 'fd00:ec2::254']) expect(forbiddenAddress(a), a).toBeTruthy();
  });
  it('a revoked one is cut off on every replica at once', async () => {
    const c = new FakeConnector(h.app);
    await c.register(h.enrollmentToken);
    await c.heartbeat();
    const id = (await h.db.one<{ id: string }>(
      `SELECT id FROM connectors WHERE deleted_at IS NULL ORDER BY created_at DESC LIMIT 1`,
    ))!.id;
    const kick = vi.spyOn(h.app.deps.streams, 'kick');
    await h.db.query(`SELECT pg_notify('dnb_connector_gone', $1)`, [id]);
    await expect.poll(() => kick.mock.calls.map((x) => x[0])).toContain(id); // as the other replica hears it
    kick.mockClear();
    expect((await admin.del(`/api/connectors/${id}`)).status).toBe(200);
    await expect.poll(() => kick.mock.calls.length).toBeGreaterThanOrEqual(2);
    kick.mockRestore();
  });
});

describe('the address of a decommissioned app', () => {
  const alias = async (id: string) =>
    (await h.db.one<{ a: string }>(`SELECT public_alias AS a FROM applications WHERE id = $1`, [id]))!.a;
  it('stays with it when the new app is refused; goes to the new one, and into the audit log, when it is not', async () => {
    expect((await admin.post('/api/apps/app_payroll/decommission', { confirmName: 'Payroll' })).status).toBe(200);
    const was = await alias('app_payroll');
    const app = {
      name: 'New',
      appType: 'web',
      internalHost: 'new.corp.internal',
      publicAlias: was,
      sensitivity: 'low',
    };
    expect((await admin.post('/api/apps', { ...app, connectorGroupId: 'cg_none' })).status).toBe(400);
    expect(await alias('app_payroll')).toBe(was);
    const r = await admin.post('/api/apps', app);
    expect(r.status, r.text).toBe(201);
    expect(await alias(r.body.id)).toBe(was);
    expect(await alias('app_payroll')).toMatch(/-old-/);
    expect(
      (await h.db.one<{ r: string }>(
        `SELECT reason AS r FROM audit_events WHERE action = 'app.updated' AND target_id = 'app_payroll' ORDER BY seq DESC LIMIT 1`,
      ))!.r,
    ).toMatch(/went to another app/);
    expect((await admin.patch('/api/apps/app_wiki', { publicAlias: was })).status).toBe(409); // of a live app: taken
  });
});

it('removing someone who is not in the group is a 404, and nothing in the log', async () => {
  const n = async () =>
    (await h.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE action = 'group.member_removed'`,
    ))!.n;
  const before = await n();
  expect((await admin.del('/api/groups/grp_engineering/members/usr_nobody')).status).toBe(404);
  expect(await n()).toBe(before);
  expect((await admin.del('/api/groups/grp_engineering/members/usr_alice')).status).toBe(200);
  expect(await n()).toBe(before + 1);
});

it('a secret in the details of an audit event is never stored as it is', async () => {
  const T = 'tnt_demo0000000000000000000000000';
  const secret = randomBytes(12).toString('hex');
  await h.app.deps.audit.record({
    tenantId: T,
    actor: { type: 'system' },
    action: 'test.secret',
    result: 'info',
    details: { clientSecret: secret, deep: { password: secret } },
  });
  const row = (await h.db.one<{ d: string }>(
    `SELECT details::text AS d FROM audit_events WHERE action = 'test.secret'`,
  ))!.d;
  expect(row).not.toContain(secret);
  expect(row).toContain('clientSecret');
});

it("a suspension that broke off half-way is completed by repeating it; lost computers don't count", async () => {
  const op = (method: 'GET' | 'PATCH', url: string, payload?: object) =>
    h.app.inject({ method, url, payload, headers: { authorization: `Bearer ${OP}` } });
  const T = 'tnt_demo0000000000000000000000000';
  const devices = async () =>
    (await op('GET', '/platform/v1/tenants')).json().items.find((t: { id: string }) => t.id === T).devices;
  const all = await devices();
  await h.db.query(`UPDATE devices SET lost_at = now() WHERE id = 'dev_alice_mbp'`);
  expect(await devices()).toBe(all - 1);
  await h.db.query(`UPDATE tenants SET status = 'suspended' WHERE id = $1`, [T]); // the first try got this far
  const r = await op('PATCH', `/platform/v1/tenants/${T}`, { status: 'suspended' });
  expect(r.json().sessionsRevoked).toBeGreaterThan(0);
  await op('PATCH', `/platform/v1/tenants/${T}`, { status: 'active' });
  expect((await admin.get('/api/portal/me')).status).toBe(401);
});
