/** The installation's own audit log: the operator's calls, command-line tools, and refusals that belong to no organization. */
import { execFile } from 'node:child_process';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { INSTALLATION } from '../../apps/api/src/lib/audit.ts';
import { createDb } from '../../apps/api/src/db/index.ts';
import { anchorChains, deliverWithLease } from '../../apps/api/src/services/auditStream.ts';
import { retiredKeySweep } from '../../apps/api/src/services/jobs.ts';
import { Client, createHarness, inviteToken, type Harness } from '../helpers/harness.ts';
import { FakeWebhook } from '../helpers/webhook.ts';

const T = 'tnt_demo0000000000000000000000000';
const OP = 'op_'.padEnd(48, 'i');
const auth = { authorization: `Bearer ${OP}` };
let h: Harness;
let ada: Client;
let other: Client;
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    allowPrivateIdpUrls: true,
  });
  ada = new Client(h.app);
  await ada.login('admin');
  const t = await h.app.inject({
    method: 'POST',
    url: '/platform/v1/tenants',
    payload: { name: 'Globex', slug: 'globex', adminEmail: 'root@globex.test' },
    headers: auth,
  });
  other = new Client(h.app);
  await other.get('/api/auth/session');
  expect(
    (
      await other.post('/api/auth/accept-invite', {
        token: inviteToken(t.json().adminInviteUrl),
        password: 'Another-Passw0rd-1',
      })
    ).status,
  ).toBe(200);
  await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa' WHERE tenant_id <> $1`, [T]);
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  await h?.close();
});
interface Ev {
  action: string;
  reason: string | null;
  actor_label: string;
  target_label: string | null;
  target_id: string | null;
  details: Record<string, unknown>;
  source_ip: string | null;
}
const log = async (action?: string) =>
  (await ada.get(`/api/audit?log=installation&limit=500${action ? `&action=${action}` : ''}`)).body.items as Ev[];

describe('what is written', () => {
  it('every call of the operator API, also those that only read', async () => {
    await h.app.inject({ url: '/platform/v1/keys', headers: auth });
    await h.app.inject({ url: '/platform/v1/device-cas.pem', headers: auth });
    await h.app.inject({ method: 'POST', url: `/platform/v1/tenants/${T}/rotate-key`, headers: auth });
    await h.app.inject({ method: 'POST', url: '/platform/v1/keys/rotate-kek', headers: auth });
    await expect.poll(async () => (await log('operator.')).length, { timeout: 5000 }).toBe(5);
    const calls = await log('operator.');
    expect(calls.map((c) => `${c.details.method} ${c.details.route} ${c.details.status}`).reverse()).toEqual([
      'POST /platform/v1/tenants 201',
      'GET /platform/v1/keys 200',
      'GET /platform/v1/device-cas.pem 200',
      'POST /platform/v1/tenants/:id/rotate-key 200',
      'POST /platform/v1/keys/rotate-kek 200',
    ]);
    expect(calls.find((c) => String(c.details.route).endsWith('rotate-key'))!.target_id).toBe(T);
    expect(await log('platform.kek_rotated')).toHaveLength(1);
  });

  it('refusals of callers nobody knows, without what they sent', async () => {
    const call = (method: 'GET' | 'POST', url: string, headers = {}, payload?: object) =>
      h.app.inject({ method, url, headers, payload });
    await call('GET', '/platform/v1/tenants', { authorization: 'Bearer wrong-operator-token-0123456789abcdef' });
    await call('GET', '/connector/v1/poll', { authorization: 'Bearer dnbc_stolen' });
    await call(
      'POST',
      '/connector/v1/register',
      {},
      { token: 'dnbe_not-a-real-token-0000000', name: 'x', hostname: 'x', version: '1' },
    );
    await call('GET', '/scim/v2/Users', { authorization: 'Bearer scim_wrong' });
    await call(
      'POST',
      '/oauth2/token',
      {},
      { grant_type: 'client_credentials', client_id: 'agt_x', client_secret: 'guess-123' },
    );
    await call('POST', '/api/auth/logout', { origin: 'https://evil.example' });
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    await c.post('/api/auth/login', { email: 'x@nowhere.test', password: 'secret-typed-here', organization: 'nobody' });
    // Written right after the answer went out: wait for the last one.
    await expect
      .poll(async () => (await log('request.')).some((e) => e.target_label === 'POST /api/auth/login'), {
        timeout: 5000,
      })
      .toBe(true);
    await expect.poll(async () => (await log('request.')).length, { timeout: 5000 }).toBeGreaterThanOrEqual(7);
    const seen = await log('request.');
    const by = (route: string) => seen.find((e) => e.target_label === route)!;
    expect(by('GET /platform/v1/tenants').details.code).toBe('UNAUTHENTICATED');
    expect(by('GET /connector/v1/poll')).toBeTruthy();
    expect(by('POST /connector/v1/register').details.kind).toBe('connector enrollment token');
    expect(seen.some((e) => e.target_label?.includes('/scim/v2/'))).toBe(true);
    expect(by('POST /oauth2/token')).toBeTruthy();
    expect(by('POST /api/auth/logout').details.code).toBe('CSRF_FAILED');
    expect(by('POST /api/auth/login').details).toMatchObject({
      code: 'ORGANIZATION_REQUIRED',
      organization: 'nobody',
      emailDomain: 'nowhere.test',
    });
    expect(JSON.stringify(seen)).not.toMatch(/wrong-operator|stolen|not-a-real|scim_wrong|guess-123|secret-typed/);
  });

  it("nothing about visitors who simply aren't signed in, and nothing twice that an organization logs itself", async () => {
    const before = (await log('request.')).length;
    await h.app.inject({ url: '/api/apps' });
    await h.app.inject({ url: '/api/auth/session' });
    await h.app.inject({ url: '/no/such/page' });
    await (async () => {
      const c = new Client(h.app);
      await c.get('/api/auth/session');
      expect(
        (await c.post('/api/auth/login', { email: 'alice@demo.dnb.local', password: 'wrong', organization: 'demo' }))
          .status,
      ).toBeGreaterThan(399);
    })();
    expect(
      (await log('request.')).filter((e) => e.details.code !== 'ORGANIZATION_REQUIRED').length,
    ).toBeLessThanOrEqual(before);
  });

  it('a flood is one entry with a number, and many different ones share one', async () => {
    const d = h.app.deps.installation;
    await d.flush();
    const start = (await log('request.')).length;
    for (let i = 0; i < 50; i++)
      await h.app.inject({ url: '/connector/v1/poll', headers: { authorization: `Bearer dnbc_${i}` } });
    await expect.poll(async () => (await log('request.')).length, { timeout: 5000 }).toBe(start + 1);
    await d.flush();
    expect((await log('request.'))[0]).toMatchObject({
      reason: expect.stringMatching(/49 more within a minute/),
      details: { count: 49 },
    });
    for (let i = 0; i < 260; i++)
      await d.refused(
        { method: 'GET', clientIp: `203.0.${Math.floor(i / 250)}.${i % 250}`, id: 'r' } as never,
        '/x',
        'UNAUTHENTICATED',
      );
    await d.flush();
    const all = (await log('request.')).length - start - 2;
    expect(all).toBe(201);
    expect((await log('request.'))[0]!.details).toMatchObject({ code: 'VARIOUS', count: 60 });
  });

  it("old data keys that are destroyed, in the organization's log", async () => {
    await h.app.deps.keys.encrypt(T, 'app.signing_secret', 'x');
    await h.app.deps.keys.rotateTenant(T);
    await retiredKeySweep(h.app.deps, 0);
    expect((await ada.get('/api/audit?action=tenant.old_keys')).body.items[0]).toMatchObject({
      target_id: T,
      details: { dataKeysDestroyed: expect.any(Number) },
    });
  });
});

describe('who can read it', () => {
  it('super admins of the organization that runs the installation, nobody else', async () => {
    expect((await ada.get('/api/audit')).body.installationLog).toBe(true);
    expect((await other.get('/api/audit')).body.installationLog).toBe(false);
    const dave = new Client(h.app);
    await dave.login('dave');
    for (const [who, c] of Object.entries({ other, dave }))
      for (const url of [
        '/api/audit?log=installation',
        '/api/audit/verify?log=installation',
        '/api/audit/export?log=installation',
      ])
        expect((await c.get(url)).status, `${who} ${url}`).toBe(403);
    expect(
      (await other.post('/api/audit/sinks', { name: 'x', url: 'https://siem.example.com/x', log: 'installation' }))
        .status,
    ).toBe(403);
    expect((await ada.get('/api/audit')).body.items.some((e: Ev) => e.action === 'operator.api_call')).toBe(false); // two logs, not mixed
  });
  it('it is a chain like the others: checked, anchored, exported and streamed', async () => {
    expect(await anchorChains(h.app.deps)).toBeGreaterThan(0);
    expect(await log('audit.anchor')).toHaveLength(1);
    expect((await ada.get('/api/audit/verify?log=installation')).body).toMatchObject({ ok: true });
    const lines = (await ada.get('/api/audit/export?log=installation')).text
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { tenant_id: string });
    expect(new Set(lines.map((l) => l.tenant_id))).toEqual(new Set([INSTALLATION]));
    const rx = await new FakeWebhook().start();
    try {
      const s = await ada.post('/api/audit/sinks', {
        name: 'SIEM',
        url: rx.url(),
        format: 'json',
        log: 'installation',
      });
      expect(s.status, JSON.stringify(s.body)).toBe(201);
      expect((await ada.get('/api/audit/sinks')).body.items[0]).toMatchObject({ log: 'installation' });
      expect((await ada.get('/api/audit/sinks')).body.items[0].lag).toBeGreaterThan(5);
      expect(await deliverWithLease(h.app.deps, s.body.id)).toBeGreaterThan(5);
      expect(
        new Set(
          (rx.posts as { body: { events: { tenant_id: string }[] } }[]).flatMap((r) =>
            r.body.events.map((e) => e.tenant_id),
          ),
        ),
      ).toEqual(new Set([INSTALLATION]));
    } finally {
      await rx.stop();
    }
  });
});

it('the command-line tools say who ran them', async () => {
  const dataDir = path.join(mkdtempSync(path.join(tmpdir(), 'dnb-cli-')), 'db');
  const run = (script: string, ...args: string[]) =>
    promisify(execFile)(process.execPath, [`apps/api/src/db/${script}`, ...args], {
      env: { ...process.env, DATABASE_URL: '', DNB_DATA_DIR: dataDir, NODE_ENV: 'development', DNB_PLATFORM_TOKEN: '' },
    });
  await run('keys-cli.ts', 'status');
  await run('keys-cli.ts', 'rotate-kek');
  await run('audit-cli.ts', 'verify', INSTALLATION);
  const db = await createDb({ dataDir });
  try {
    const e = await db.query<{ action: string; actor_label: string }>(
      `SELECT action, actor_label FROM audit_events WHERE tenant_id = $1 ORDER BY seq`,
      [INSTALLATION],
    );
    expect(e.map((x) => x.action)).toEqual(['keys.status_read', 'platform.kek_rotated', 'audit.verified']);
    expect(e[0]!.actor_label).toMatch(/^command line \(.+ on .+\)$/);
  } finally {
    await db.close();
  }
}, 60_000);
