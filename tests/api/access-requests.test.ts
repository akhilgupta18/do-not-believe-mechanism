/**
 * Just-in-time access (roadmap item 9): a person asks for an app for a reason and a time; the app owner or a security
 * admin decides; access ends by itself, to the second, and the sweep then cleans up and ends the sessions.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { entitled, evaluate, standingRules, type AccessContext, type Policy } from '@dnb/policy';
import { accessRequestSweep } from '../../apps/api/src/routes/accessRequests.ts';
import { describe as describeAlert } from '../../apps/api/src/services/alerts.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { FakeSmtp } from '../helpers/smtp.ts';

let h: Harness;
let fc: FakeConnector;
const smtp = new FakeSmtp();
beforeAll(async () => {
  await smtp.start();
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    smtpAllowedHosts: [`localhost:${smtp.port}`],
  });
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  const admin = new Client(h.app);
  await admin.login('admin');
  expect(
    (
      await admin.put('/api/settings/email', {
        host: 'localhost',
        port: smtp.port,
        security: 'none',
        fromAddress: 'it@corp.test',
        fromName: 'Corp IT',
      })
    ).status,
  ).toBe(200);
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
  await smtp.stop();
});

const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
/** Bob with what Grafana's own rule asks for: a second factor and a healthy, managed computer. `ready: false`: a password and an unencrypted disk. */
const bobOnLaptop = async (ready = true) => {
  const c = await as('bob');
  await c.post('/api/portal/devices/dev_bob_win/use-demo');
  await h.db.query(`UPDATE user_sessions SET auth_strength = $1 WHERE user_id = 'usr_bob' AND revoked_at IS NULL`, [
    ready ? 'mfa' : 'password',
  ]);
  await h.db.query(`UPDATE devices SET disk_encrypted = $1, posture_status = $2 WHERE id = 'dev_bob_win'`, [
    ready,
    ready ? 'healthy' : 'blocked',
  ]);
  return c;
};
const grafana = async (c: Client) =>
  (
    (await c.get('/api/portal/apps')).body.items as {
      id: string;
      status: string;
      entitled: boolean;
      requests: unknown;
      request: { id: string; status: string; expiresAt: string | null } | null;
    }[]
  ).find((x) => x.id === 'app_grafana')!;
const ask = (c: Client, body: object = { reason: 'Incident #123: checking the error dashboards', minutes: 60 }) =>
  c.post('/api/portal/apps/app_grafana/requests', body);

describe('asking for an app', () => {
  it('only apps that take requests, for at most their longest time, one open request per app', async () => {
    const bob = await bobOnLaptop();
    expect(await grafana(bob)).toBeUndefined(); // can't open it, can't ask: not even listed
    expect((await ask(bob)).status).toBe(403); // not switched on yet
    const carol = await as('carol'); // owns Grafana
    // Grafana is live: switching requests on, or a longer time, is a security admin's; narrowing stays the owner's.
    expect((await carol.req('PATCH', '/api/apps/app_grafana', { requestsEnabled: true })).status).toBe(403);
    expect(
      (
        await (
          await as('admin')
        ).req('PATCH', '/api/apps/app_grafana', { requestsEnabled: true, requestMaxMinutes: 480 })
      ).status,
    ).toBe(200);
    expect((await carol.req('PATCH', '/api/apps/app_grafana', { requestMaxMinutes: 240 })).status).toBe(200);
    expect((await carol.req('PATCH', '/api/apps/app_grafana', { requestMaxMinutes: 1440 })).status).toBe(403);
    expect((await carol.get('/api/apps/app_grafana')).body).toMatchObject({
      requests_enabled: true,
      request_max_minutes: 240,
    });
    expect((await grafana(bob)).requests).toEqual({ maxMinutes: 240 });
    expect((await ask(bob, { reason: 'Incident #123', minutes: 480 })).status).toBe(400); // longer than the app allows
    expect((await ask(bob, { reason: 'Incident #123', minutes: 45 })).status).toBe(400); // not an offered duration
    expect((await ask(bob, { reason: 'x', minutes: 60 })).status).toBe(400); // a reason is required
    const r = await ask(bob);
    expect(r.status).toBe(201);
    expect((await ask(bob)).status).toBe(409);
    expect((await grafana(bob)).request).toMatchObject({ id: r.body.id, status: 'pending' });
    expect((await bob.get('/api/portal/requests')).body.items[0]).toMatchObject({
      id: r.body.id,
      status: 'pending',
      reason: 'Incident #123: checking the error dashboards',
    });
    const ev = await h.db.one<{ actor_label: string; reason: string }>(
      `SELECT actor_label, reason FROM audit_events WHERE action = 'access_request.created' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev).toMatchObject({
      actor_label: 'bob@demo.dnb.local',
      reason: 'Incident #123: checking the error dashboards',
    });
    expect((await bob.post(`/api/portal/requests/${r.body.id}/withdraw`)).status).toBe(200);
  });

  it('who sees and decides: the app owner and security admins; nobody decides their own request', async () => {
    const bob = await bobOnLaptop();
    const r = await ask(bob);
    expect(r.status).toBe(201);
    for (const who of ['bob', 'alice'])
      expect((await (await as(who)).get('/api/access-requests')).status, who).toBe(403);
    expect((await (await as('dave')).get('/api/access-requests')).status).toBe(200); // auditors see everything
    const carol = await as('carol');
    expect((await carol.get('/api/access-requests')).body.items.map((x: { id: string }) => x.id)).toContain(r.body.id);
    // An owner sees only their own apps' requests.
    await h.db.query(`UPDATE applications SET requests_enabled = true WHERE id = 'app_payroll'`);
    const ada = await as('admin');
    const own = await carol.post('/api/portal/apps/app_payroll/requests', {
      reason: 'Year-end review of my team',
      minutes: 60,
    });
    expect(own.status).toBe(201);
    expect((await carol.get('/api/access-requests')).body.items.map((x: { id: string }) => x.id)).not.toContain(
      own.body.id,
    );
    expect((await carol.post(`/api/access-requests/${own.body.id}/approve`, {})).status).toBe(403); // not her app
    const adaOwn = await ada.post('/api/portal/apps/app_grafana/requests', {
      reason: 'Checking a dashboard myself',
      minutes: 30,
    });
    expect(adaOwn.status).toBe(201);
    expect((await ada.post(`/api/access-requests/${adaOwn.body.id}/approve`, {})).status).toBe(403); // her own request
    expect(
      (await ada.post(`/api/access-requests/${own.body.id}/deny`, { note: 'Use the report instead' })).status,
    ).toBe(200);
    expect(
      (await carol.get('/api/portal/requests')).body.items.find((x: { id: string }) => x.id === own.body.id),
    ).toMatchObject({ status: 'denied', note: 'Use the report instead' });
    expect((await carol.post(`/api/access-requests/${adaOwn.body.id}/deny`, {})).status).toBe(200);
    expect((await bob.post(`/api/portal/requests/${r.body.id}/withdraw`)).status).toBe(200);
    expect((await carol.post(`/api/access-requests/${r.body.id}/approve`, {})).status).toBe(409); // withdrawn
  });
});

describe('temporary access', () => {
  it('approved: the person can open the app, for at most the time approved; device guardrails still apply', async () => {
    const bob = await bobOnLaptop();
    const r = await ask(bob, { reason: 'Incident #124: latency', minutes: 120 });
    const carol = await as('carol');
    const ok = await carol.post(`/api/access-requests/${r.body.id}/approve`, {
      minutes: 30,
      note: 'Half an hour is enough',
    });
    expect(ok.status).toBe(200);
    expect(ok.body.minutes).toBe(30);
    expect(Math.abs(Date.parse(ok.body.expiresAt) - Date.now() - 30 * 60_000)).toBeLessThan(60_000);
    const g = await grafana(bob);
    expect(g.status).toBe('available');
    expect(g.request).toMatchObject({ status: 'approved' });
    expect((await bob.openApp('app_grafana')).page?.status).toBe(200);
    // Not a policy anyone edits: it is listed and ended under access requests.
    const pol = (await h.db.one<{ policy_id: string }>(`SELECT policy_id FROM access_requests WHERE id = $1`, [
      r.body.id,
    ]))!.policy_id;
    const ada = await as('admin');
    expect((await ada.get('/api/policies')).body.items.map((p: { id: string }) => p.id)).not.toContain(pol);
    const {
      id: _i,
      status: _s,
      version: _v,
      summary: _m,
      validUntil: _u,
      ...def
    } = (await ada.get(`/api/policies/${pol}`)).body;
    expect(def.subjects).toEqual({ users: ['usr_bob'] });
    expect((await ada.req('PATCH', `/api/policies/${pol}`, { ...def, subjects: { everyone: true } })).status).toBe(409);
    expect((await ada.req('DELETE', `/api/policies/${pol}`)).status).toBe(409);
    // Without a registered device the grant doesn't help: the medium-sensitivity guardrail still holds.
    const bare = await as('bob');
    expect((await grafana(bare)).status).not.toBe('available');
    const ev = await h.db.one<{ details: { minutes: number; requested: number } }>(
      `SELECT details FROM audit_events WHERE action = 'access_request.approved' ORDER BY seq DESC LIMIT 1`,
    );
    expect(ev!.details).toMatchObject({ minutes: 30, requested: 120 });
  });

  it("an approval is no way around the app's own rule: sign-in, device, and what the rule says by now", async () => {
    const carol = await as('carol');
    const admin = await as('admin');
    await h.db.query(`UPDATE policies SET deleted_at = now() WHERE access_request_id IS NOT NULL`);
    await h.db.query(`UPDATE access_requests SET status = 'ended' WHERE status IN ('approved', 'pending')`);
    const bob = await bobOnLaptop(false);
    const r = await ask(bob, { reason: 'Incident #130: only a password', minutes: 60 });
    expect(r.status).toBe(201);
    const shown = (await carol.get(`/api/access-requests?id=${r.body.id}`)).body.items[0];
    expect(shown.requirements).toEqual([
      expect.stringMatching(/from managed devices, with a healthy device posture, with MFA/),
    ]);
    expect((await carol.post(`/api/access-requests/${r.body.id}/approve`, {})).status).toBe(200);
    expect((await carol.get(`/api/access-requests?id=${r.body.id}`)).body.items[0]).not.toHaveProperty('requirements'); // decided: nothing to weigh any more
    const refused = await bob.post('/api/portal/apps/app_grafana/access');
    expect(refused.status).toBe(403);
    expect(JSON.stringify(refused.body)).toMatch(/multi-factor/);
    expect(JSON.stringify(refused.body)).toMatch(/posture/);
    // One of the two is not enough; with both it opens.
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa' WHERE user_id = 'usr_bob'`);
    expect((await bob.post('/api/portal/apps/app_grafana/access')).status).toBe(403);
    await h.db.query(`UPDATE devices SET disk_encrypted = true, posture_status = 'healthy' WHERE id = 'dev_bob_win'`);
    expect((await bob.openApp('app_grafana')).page?.status).toBe(200);
    // The rule gets stricter after the approval: that counts at once.
    const {
      id: _i,
      status: _s,
      version: _v,
      summary: _m,
      ...rule
    } = (await admin.get('/api/policies/pol_eng_code')).body;
    expect(
      (
        await admin.req('PATCH', '/api/policies/pol_eng_code', {
          ...rule,
          conditions: { ...rule.conditions, minAuthStrength: 'phishing_resistant' },
        })
      ).status,
    ).toBe(200);
    expect((await bob.post('/api/portal/apps/app_grafana/access')).status).toBe(403);
    expect((await admin.req('PATCH', '/api/policies/pol_eng_code', rule)).status).toBe(200);
    expect((await bob.openApp('app_grafana')).page?.status).toBe(200);
  });

  it('ends at its time: refused at once, then the sweep removes the grant and ends its sessions', async () => {
    const bob = await bobOnLaptop();
    const r = (await h.db.one<{ id: string; policy_id: string }>(
      `SELECT id, policy_id FROM access_requests WHERE user_id = 'usr_bob' AND status = 'approved'`,
    ))!;
    const s = await bob.openApp('app_grafana');
    expect(s.page?.status).toBe(200);
    await h.db.query(`UPDATE policies SET expires_at = now() - interval '1 second' WHERE id = $1`, [r.policy_id]);
    await h.db.query(`UPDATE access_requests SET expires_at = now() - interval '1 second' WHERE id = $1`, [r.id]);
    expect((await grafana(bob)).entitled).toBe(false); // before any sweep
    expect(await accessRequestSweep(h.app.deps)).toBe(1);
    expect(await accessRequestSweep(h.app.deps)).toBe(0); // once
    expect(
      (await h.db.one<{ status: string }>(`SELECT status FROM access_requests WHERE id = $1`, [r.id]))!.status,
    ).toBe('expired');
    expect(
      (await h.db.one<{ deleted: boolean }>(`SELECT deleted_at IS NOT NULL AS deleted FROM policies WHERE id = $1`, [
        r.policy_id,
      ]))!.deleted,
    ).toBe(true);
    expect(
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM access_sessions WHERE policy_id = $1 AND terminated_at IS NULL`,
        [r.policy_id],
      ))!.n,
    ).toBe(0);
    expect(
      (await h.db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM audit_events WHERE action = 'access_request.expired'`,
      ))!.n,
    ).toBe(1);
    expect((await grafana(bob)).request).toBeNull(); // may ask again
  });

  it('ends early, by the person or an approver', async () => {
    const bob = await bobOnLaptop();
    const carol = await as('carol');
    for (const by of ['bob', 'carol'] as const) {
      const r = await ask(bob);
      expect((await carol.post(`/api/access-requests/${r.body.id}/approve`, {})).status).toBe(200);
      expect((await grafana(bob)).status).toBe('available');
      const end =
        by === 'bob'
          ? await bob.post(`/api/portal/requests/${r.body.id}/withdraw`)
          : await carol.post(`/api/access-requests/${r.body.id}/end`);
      expect(end.status).toBe(200);
      expect(end.body.status).toBe('ended');
      expect((await grafana(bob)).entitled, by).toBe(false);
    }
    expect((await (await as('alice')).post(`/api/access-requests/nope/end`)).status).toBe(404);
  });
});

describe('owners decide within limits', () => {
  it("high and critical apps need a security admin; owners approve 8 h at most; approvals keep to the app's settings now", async () => {
    const admin = await as('admin');
    const carol = await as('carol');
    const bob = await bobOnLaptop();
    expect((await admin.req('PATCH', '/api/apps/app_grafana', { requestMaxMinutes: 10080 })).status).toBe(200);
    // Owner: capped at 8 h, whatever was asked.
    const long = await ask(bob, { reason: 'Quarter-end close, all week', minutes: 4320 });
    expect(long.status).toBe(201);
    const ok = await carol.post(`/api/access-requests/${long.body.id}/approve`, {});
    expect(ok.status).toBe(200);
    expect(ok.body.minutes).toBe(480);
    expect((await carol.post(`/api/access-requests/${long.body.id}/end`)).status).toBe(200);
    // The app's longest time is lowered after the request: the approval keeps to it.
    const r2 = await ask(bob, { reason: 'Incident #124: dashboards again', minutes: 240 });
    expect(r2.status).toBe(201);
    expect((await carol.req('PATCH', '/api/apps/app_grafana', { requestMaxMinutes: 60 })).status).toBe(200);
    const ok2 = await admin.post(`/api/access-requests/${r2.body.id}/approve`, {});
    expect(ok2.body.minutes).toBe(60);
    expect((await admin.post(`/api/access-requests/${r2.body.id}/end`)).status).toBe(200);
    // Requests switched off since: nothing to approve any more.
    const r3 = await ask(bob, { reason: 'Incident #125: one more look', minutes: 60 });
    expect(r3.status).toBe(201);
    expect((await carol.req('PATCH', '/api/apps/app_grafana', { requestsEnabled: false })).status).toBe(200);
    expect((await admin.post(`/api/access-requests/${r3.body.id}/approve`, {})).status).toBe(409);
    expect((await admin.post(`/api/access-requests/${r3.body.id}/deny`, {})).status).toBe(200);
    // High sensitivity: the owner can't approve; a security admin can.
    expect(
      (await admin.req('PATCH', '/api/apps/app_grafana', { requestsEnabled: true, sensitivity: 'high' })).status,
    ).toBe(200);
    const r4 = await ask(bob, { reason: 'Incident #126: see https://evil.example/login', minutes: 60 });
    expect(r4.status).toBe(201);
    const refused = await carol.post(`/api/access-requests/${r4.body.id}/approve`, {});
    expect(refused.status).toBe(403);
    expect(refused.body.error.message).toContain('only a security admin');
    expect((await admin.post(`/api/access-requests/${r4.body.id}/approve`, {})).status).toBe(200);
    expect((await admin.post(`/api/access-requests/${r4.body.id}/end`)).status).toBe(200);
    expect((await admin.req('PATCH', '/api/apps/app_grafana', { sensitivity: 'medium' })).status).toBe(200);
    await vi.waitFor(() => expect(smtp.mails.some((m) => JSON.stringify(m).includes('Approved: Grafana'))).toBe(true));
    expect(smtp.mails.length).toBeGreaterThan(2);
    for (const m of smtp.mails) expect(JSON.stringify(m)).not.toMatch(/evil\.example|Incident #12/); // reasons and notes aren't mailed
  });
});

describe('the rules underneath', () => {
  const ctx = {
    user: { id: 'u1', email: 'u@x', groups: [], roles: [] },
    authStrength: 'mfa',
    sessionStartedAt: new Date().toISOString(),
    device: { id: 'd', registered: true, managed: true, posture: 'healthy' },
    network: { ip: '10.0.0.1' },
    riskScore: 0,
    application: { id: 'a1', name: 'A', sensitivity: 'low', published: true, connectorHealthy: true },
    action: 'connect',
  } as AccessContext;
  const grant = (until: string): Policy => ({
    id: 'p',
    name: 'Temporary',
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 90,
    subjects: { users: ['u1'] },
    targets: { applications: ['a1'] },
    conditions: {},
    validUntil: until,
    grant: true,
  });
  it('a temporary grant counts until its end, to the second, and never for an agent acting for the person', () => {
    const now = new Date('2026-12-17T10:00:00Z');
    expect(evaluate([grant('2026-12-17T10:00:01Z')], ctx, { now }).outcome).toBe('ALLOW');
    expect(evaluate([grant('2026-12-17T10:00:00Z')], ctx, { now }).code).toBe('NOT_ENTITLED');
    expect(entitled([grant('2099-01-01T00:00:00Z')], ctx.user, ctx.application, 'read')).toBe(false);
  });
  const rule = (id: string, o: Partial<Policy>): Policy => ({
    id,
    name: id,
    enabled: true,
    mode: 'enforce',
    effect: 'allow',
    priority: 100,
    subjects: { groups: ['g'] },
    targets: { applications: ['a1'] },
    conditions: {},
    ...o,
  });
  const by = (rules: Policy[], c: Partial<AccessContext> = {}, g: Partial<Policy> = {}) =>
    evaluate([{ ...grant('2099-01-01T00:00:00Z'), ...g }, ...rules], { ...ctx, ...c } as AccessContext).outcome;
  it("a grant meets one of the app's rules: the person's own if one covers them, never one that is for looking only, tried out, over, or for agents", () => {
    const passkey = rule('passkey', { conditions: { minAuthStrength: 'phishing_resistant' } });
    const mfa = rule('mfa', { conditions: { minAuthStrength: 'mfa' } });
    expect(by([]), 'no rule at all').toBe('ALLOW');
    expect(by([passkey])).toBe('REQUIRE_STEP_UP');
    expect(by([passkey], { authStrength: 'phishing_resistant' })).toBe('ALLOW');
    expect(by([passkey, mfa]), 'one is enough').toBe('ALLOW');
    expect(by([{ ...passkey, subjects: { users: ['u1'] } }, mfa]), 'their own rule counts').toBe('REQUIRE_STEP_UP');
    expect(by([passkey, rule('look', { obligations: { readOnly: true } })])).toBe('REQUIRE_STEP_UP');
    expect(
      by([passkey, rule('look', { obligations: { readOnly: true } })], {}, { obligations: { readOnly: true } }),
    ).toBe('ALLOW_READ_ONLY');
    expect(by([passkey, rule('reads', { actions: ['read'] })])).toBe('REQUIRE_STEP_UP');
    for (const o of [
      { mode: 'monitor' },
      { enabled: false },
      { validUntil: '2099-01-01T00:00:00Z' },
      { subjects: { allAgents: true } },
      { subjects: { agents: ['x'] } },
      { targets: { applications: ['other'] } },
      { effect: 'deny', conditions: { minAuthStrength: 'mfa' } },
    ] as Partial<Policy>[])
      expect(by([passkey, rule('easy', o)]), JSON.stringify(o)).toBe('REQUIRE_STEP_UP');
    expect(by([rule('isolated', { obligations: { browserIsolation: true } })]), 'how the rule gives it').toBe(
      'BROWSER_ISOLATION',
    );
    expect(by([rule('isolated', { obligations: { browserIsolation: true } }), mfa])).toBe('ALLOW');
    expect(standingRules([passkey, mfa, grant('2099-01-01T00:00:00Z')], ctx, false).map((p) => p.id)).toEqual([
      'mfa',
      'passkey',
    ]);
  });
  it('refused by two rules that are equally close: the one a stronger sign-in would meet is named', () => {
    const managed = rule('managed', {
      priority: 10,
      subjects: { everyone: true },
      conditions: { requireManagedDevice: true },
    });
    const key = rule('key', {
      priority: 20,
      subjects: { everyone: true },
      conditions: { minAuthStrength: 'phishing_resistant' },
    });
    const away = { device: { ...ctx.device!, managed: false } } as Partial<AccessContext>;
    expect(evaluate([managed, key], { ...ctx, ...away }).outcome).toBe('REQUIRE_STEP_UP');
    expect(evaluate([managed], { ...ctx, ...away }).outcome).toBe('REQUIRE_MANAGED_DEVICE');
  });
  it('an emergency account gets no more than an isolated browser where a block allows only that', () => {
    const block = rule('block', {
      effect: 'deny',
      subjects: { everyone: true },
      conditions: { device: 'healthy', allowUnmanagedViaIsolation: true },
    });
    const c = {
      breakGlass: true,
      device: null,
      application: { ...ctx.application, emergencyMode: true, type: 'web' },
    } as Partial<AccessContext>;
    expect(evaluate([block], { ...ctx, ...c }).outcome).toBe('BROWSER_ISOLATION');
    expect(evaluate([], { ...ctx, ...c }).outcome).toBe('ALLOW');
    expect(evaluate([block], { ...ctx, ...c, application: { ...c.application!, type: 'ssh' } }).outcome).toBe('DENY');
  });
  it('administrators are told in plain words', () => {
    const e = describeAlert({
      seq: '1',
      occurred_at: new Date(),
      action: 'access_request.created',
      actor_label: 'bob@acme.test',
      target_label: 'Grafana',
      source_ip: null,
      reason: 'Incident #123',
    });
    expect(e.title).toBe('Access request waiting for a decision');
    expect(e.detail).toContain('bob@acme.test asks for Grafana. Read the reason');
    expect(e.detail).not.toContain('Incident #123'); // the requester's text isn't mailed
  });
});
