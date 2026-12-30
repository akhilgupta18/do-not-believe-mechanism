import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness, DEMO_PASSWORD, DEMO_DOMAIN } from '../helpers/harness.ts';

let h: Harness;
let connector: FakeConnector;
beforeAll(async () => {
  h = await createHarness();
  connector = new FakeConnector(h.app);
  await connector.register(h.enrollmentToken);
  await connector.heartbeat();
  connector.start();
});
afterAll(async () => {
  connector?.stop();
  await h?.close();
});

describe('health & docs', () => {
  it('liveness, readiness, metrics, openapi', async () => {
    const c = new Client(h.app);
    expect((await c.get('/healthz')).body.status).toBe('ok');
    const ready = await c.get('/readyz');
    expect(ready.body).toMatchObject({ status: 'ready', database: process.env.DNB_TEST_PG_URL ? 'pg' : 'pglite' });
    const m = await c.get('/metrics');
    expect(m.text).toContain('dnb_http_request_duration_seconds');
    const oa = await c.get('/api/openapi.json');
    expect(oa.body.openapi).toBe('3.0.3');
    expect(Object.keys(oa.body.paths)).toContain('/api/policies/simulate');
  });
  it('reports database reachability in metrics, for the outage alert (the process itself keeps answering)', async () => {
    const c = new Client(h.app);
    expect((await c.get('/metrics')).text).toMatch(/^dnb_database_up 1$/m);
    const spy = vi.spyOn(h.app.deps.db, 'ping').mockRejectedValue(new Error('connection refused'));
    try {
      expect((await c.get('/readyz')).status).toBe(503);
      const m = await c.get('/metrics');
      expect(m.status).toBe(200);
      expect(m.text).toMatch(/^dnb_database_up 0$/m);
      expect((await c.get('/healthz')).status).toBe(200);
    } finally {
      spy.mockRestore();
    }
    expect((await c.get('/metrics')).text).toMatch(/^dnb_database_up 1$/m);
  });
  it('sets security headers and a request id', async () => {
    const r = await new Client(h.app).get('/healthz');
    expect(r.headers['x-request-id']).toBeTruthy();
    expect(r.headers['x-content-type-options']).toBe('nosniff');
    expect(r.headers['content-security-policy']).toContain("frame-ancestors 'none'");
    expect(r.headers.traceparent).toMatch(/^00-[0-9a-f]{32}-[0-9a-f]{16}-01$/);
  });
});

describe('authentication', () => {
  it('rejects bad passwords with a generic message and audits the failure', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    const r = await c.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: 'wrong' });
    expect(r.status).toBe(401);
    expect(r.body.error.code).toBe('INVALID_CREDENTIALS');
    expect(r.body.error.message).toMatch(/^Email or password is incorrect\./);
    expect(r.body.error.requestId).toBeTruthy();
    expect(
      await h.db.one(`SELECT result FROM audit_events WHERE action = 'auth.login' AND request_id = $1`, [
        r.body.error.requestId,
      ]),
    ).toMatchObject({ result: 'failure' });
  });
  it('unknown users get the same response as wrong passwords (no enumeration)', async () => {
    const c = new Client(h.app);
    const r = await c.post('/api/auth/login', { email: `nobody@${DEMO_DOMAIN}`, password: 'x' });
    expect(r.status).toBe(401);
    const known = await c.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: 'x' });
    expect(r.body.error.message).toBe(known.body.error.message);
  });
  it('password → MFA pending → TOTP → active session with mfa strength', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    const r = await c.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    expect(r.body.mfaRequired).toBe(true);
    const pendingSession = c.cookies.get('dnb_session');
    // MFA-pending sessions cannot use the API.
    expect((await c.get('/api/portal/apps')).status).toBe(401);
    expect((await c.post('/api/auth/mfa', { code: '000000' })).status).toBe(401);
    const code = (await c.get(`/api/dev/mfa-code?email=alice@${DEMO_DOMAIN}`)).body.code;
    expect((await c.post('/api/auth/mfa', { code })).status).toBe(200);
    expect(c.cookies.get('dnb_session')).not.toBe(pendingSession); // rotated
    const s = await c.get('/api/auth/session');
    expect(s.body.user).toMatchObject({ email: `alice@${DEMO_DOMAIN}`, authStrength: 'mfa' });
  });
  it('logout revokes the session server-side', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    const token = c.cookies.get('dnb_session')!;
    await c.post('/api/auth/logout');
    const replay = await h.app.inject({
      method: 'GET',
      url: '/api/portal/apps',
      headers: { cookie: `dnb_session=${token}` },
    });
    expect(replay.statusCode).toBe(401);
  });
  it('locks the account after 5 failures and raises a risk signal', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    for (let i = 0; i < 5; i++) await c.post('/api/auth/login', { email: `dave@${DEMO_DOMAIN}`, password: 'nope' });
    const r = await c.post('/api/auth/login', { email: `dave@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    expect(r.status).toBe(401);
    // Same message as a wrong password (a "locked" message would reveal the account exists, review 4 ID-7).
    expect(r.body.error.message).toMatch(/^Email or password is incorrect\./);
    expect(
      (await h.db.one<{ locked: boolean }>(`SELECT locked_until > now() AS locked FROM users WHERE id = 'usr_dave'`))!
        .locked,
    ).toBe(true);
    const risk = await h.db.query(`SELECT * FROM risk_signals WHERE user_id = 'usr_dave' AND kind = 'failed_logins'`);
    expect(risk).toHaveLength(1);
  });
});

describe('RBAC on admin APIs', () => {
  it('regular users cannot call admin endpoints', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    for (const url of [
      '/api/users',
      '/api/audit',
      '/api/policies',
      '/api/devices',
      '/api/connector-groups',
      '/api/settings',
    ]) {
      const r = await c.get(url);
      expect(r.status, url).toBe(403);
      expect(r.body.error.code).toBe('FORBIDDEN');
    }
  });
  it('auditor can read but not write', async () => {
    // dave was locked above; use a fresh auditor
    await h.db.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = 'usr_dave'`);
    const c = new Client(h.app);
    await c.login('dave');
    expect((await c.get('/api/policies')).status).toBe(200);
    expect((await c.get('/api/audit')).status).toBe(200);
    expect((await c.post('/api/groups', { name: 'Nope' })).status).toBe(403);
  });
  it('unauthenticated requests get 401 with the standard envelope', async () => {
    const r = await new Client(h.app).get('/api/users');
    expect(r.status).toBe(401);
    expect(r.body.error.code).toBe('UNAUTHENTICATED');
  });
});

describe('admin workflows: connector → app → policy → access', () => {
  const admin = () => {
    const c = new Client(h.app);
    return c.login('admin').then(() => c);
  };

  it('admin creates a connector group and gets deployment instructions', async () => {
    const c = await admin();
    const g = await c.post('/api/connector-groups', { name: 'Branch Office', location: 'Paris' });
    expect(g.status).toBe(201);
    const t = await c.post(`/api/connector-groups/${g.body.id}/enrollment-token`);
    expect(t.body.token).toMatch(/^dnbenroll_/);
    expect(t.body.docker).toContain('docker run');
    expect(t.body.kubernetes).toContain('kind: StatefulSet');
    expect(t.body.helm).toContain('helm upgrade --install');
    expect(t.body.networkRequirements.join(' ')).toMatch(/No inbound/);
    // One registration by default (a leaked token can't add an unknown connector); more only when asked for.
    expect(t.body.maxRegistrations).toBe(1);
    expect(
      (await h.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token: t.body.token } }))
        .statusCode,
    ).toBe(201);
    expect(
      (await h.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token: t.body.token } }))
        .statusCode,
    ).toBe(401);
    const two = await c.post(`/api/connector-groups/${g.body.id}/enrollment-token`, { replicas: 2 });
    for (let i = 0; i < 2; i++)
      expect(
        (await h.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token: two.body.token } }))
          .statusCode,
      ).toBe(201);
    const again = await h.app.inject({
      method: 'POST',
      url: '/connector/v1/register',
      payload: { token: two.body.token },
    });
    expect(again.statusCode).toBe(401);
  });

  it('connector heartbeat marks it healthy and returns assigned apps', async () => {
    const r = await connector.heartbeat();
    expect(r.statusCode).toBe(200);
    expect(r.json().apps.map((a: any) => a.id)).toContain('app_wiki');
    const row = await h.db.one<{ status: string }>(`SELECT status FROM connectors WHERE id = $1`, [connector.id]);
    expect(row?.status).toBe('healthy');
  });

  it('rejects invalid connector credentials', async () => {
    const r = await h.app.inject({
      method: 'POST',
      url: '/connector/v1/heartbeat',
      payload: {},
      headers: { authorization: 'Bearer dnbcon_forged' },
    });
    expect(r.statusCode).toBe(401);
  });

  let appId = '';
  it('admin registers an app with validation and tests connectivity', async () => {
    const c = await admin();
    const bad = await c.post('/api/apps', {
      name: 'X',
      appType: 'web',
      internalHost: 'http://evil/path',
      publicAlias: 'Bad Alias!',
    });
    expect(bad.status).toBe(400);
    expect(bad.body.error.details.fields.map((f: any) => f.path)).toEqual(
      expect.arrayContaining(['internalHost', 'publicAlias']),
    );
    const r = await c.post('/api/apps', {
      name: 'Jira',
      appType: 'web',
      internalHost: 'jira.corp.internal',
      internalPort: 8080,
      publicAlias: 'jira',
      sensitivity: 'medium',
      connectorGroupId: 'cg_hq',
    });
    expect(r.status).toBe(201);
    appId = r.body.id;
    const dup = await c.post('/api/apps', {
      name: 'Jira 2',
      appType: 'web',
      internalHost: 'jira2.corp.internal',
      publicAlias: 'jira',
    });
    expect(dup.status).toBe(409);
    const t = await c.post(`/api/apps/${appId}/test-connectivity`);
    expect(t.body.ok).toBe(true);
    const p = await c.post(`/api/apps/${appId}/publish`);
    expect(p.body.warning).toMatch(/no allow policy/);
  });

  it('admin creates a policy from plain English and simulates it', async () => {
    const c = await admin();
    const parsed = await c.post('/api/policies/parse', {
      text: 'Allow Engineering to access Jira from registered devices with MFA',
    });
    expect(parsed.body.ok).toBe(true);
    expect(parsed.body.draft.targets.applications).toEqual([appId]);
    const sim = await c.post('/api/policies/simulate', {
      userId: 'usr_alice',
      appId,
      deviceId: 'dev_alice_mbp',
      draft: parsed.body.draft,
    });
    expect(sim.body.decision.outcome).toBe('ALLOW');
    const simNoMfa = await c.post('/api/policies/simulate', {
      userId: 'usr_alice',
      appId,
      deviceId: 'dev_alice_mbp',
      authStrength: 'password',
      draft: parsed.body.draft,
    });
    expect(simNoMfa.body.decision.outcome).toBe('REQUIRE_MFA');
    const impact = await c.post('/api/policies/impact', { draft: parsed.body.draft });
    expect(impact.body.gained).toBeGreaterThan(0);
    const created = await c.post('/api/policies', parsed.body.draft);
    expect(created.status).toBe(201);
  });

  it('policy validation rejects references to unknown objects and empty subjects', async () => {
    const c = await admin();
    const r = await c.post('/api/policies', {
      name: 'x',
      effect: 'allow',
      subjects: { groups: ['grp_nope'] },
      targets: { applications: [appId] },
    });
    expect(r.status).toBe(400);
    const r2 = await c.post('/api/policies', {
      name: 'x',
      effect: 'allow',
      subjects: {},
      targets: { applications: [appId] },
    });
    expect(r2.status).toBe(400);
  });

  it('allowed user accesses the web app through the broker and connector', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const apps = await c.get('/api/portal/apps');
    const jira = apps.body.items.find((a: any) => a.id === appId);
    expect(jira.status).toBe('available');
    // This connector has no streaming channel: it would get the request itself. Never for an https app, where it must not read along.
    const closed = await c.openApp(appId, '/dashboard?secret=1');
    expect(closed.page!.status).toBe(503);
    expect(closed.page!.text).toContain('needs a connector with a streaming channel');
    expect(connector.served.filter((x) => x.path?.includes('secret'))).toEqual([]);
    await h.db.query(`UPDATE applications SET protocol = 'http' WHERE id = $1`, [appId]);
    const { launch, start, page } = await c.openApp(appId, '/dashboard?x=1');
    expect(launch.status).toBe(201);
    // Each app has its own origin; the launch URL carries a one-time code, never a session token.
    expect(launch.body.launch.url).toMatch(/^http:\/\/jira\.apps\.localhost:8080\/__dnb\/start\?code=dnbl_/);
    expect(String(start!.headers['set-cookie'])).toMatch(/dnb_app=.*HttpOnly/);
    expect(String(start!.headers['set-cookie'])).not.toMatch(/Domain=/i);
    expect(page!.status).toBe(200);
    expect(page!.text).toContain('hello from upstream');
    // The launch code is single-use.
    const replay = await c.appReq(
      'jira',
      'GET',
      new URL(launch.body.launch.url).pathname + new URL(launch.body.launch.url).search,
    );
    expect(replay.headers.location).toMatch(/\/portal\?launch=jira/);
    const served = connector.served.find((s) => s.path === '/dashboard?x=1');
    expect(served?.headers?.['x-dnb-user-email']).toBe(`alice@${DEMO_DOMAIN}`);
    expect(served?.headers?.['x-dnb-signature']).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(served?.headers?.cookie ?? '').not.toContain('dnb_session'); // platform cookies never leak upstream
  });

  it('denied user sees a plain-language reason and remediation', async () => {
    const c = new Client(h.app);
    await c.login('bob', { mfa: false });
    await c.post('/api/portal/devices/dev_bob_win/use-demo');
    const r = await c.post('/api/portal/apps/app_gitlab/access');
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe('ACCESS_DENIED');
    expect(r.body.error.details.reasons[0]).toMatch(/not a member/);
    // Payroll: Bob is in Finance, but his device has disk encryption off.
    const p = await c.post('/api/portal/apps/app_payroll/access');
    expect(p.status).toBe(403);
    expect(p.body.error.code).toBe('DEVICE_POSTURE_FAILED');
    expect(p.body.error.details.reasons.join(' ')).toMatch(/disk encryption/);
    expect(p.body.error.details.remediation.join(' ')).toMatch(/Enable disk encryption/);
    expect(p.body.error.details.trace).toBeUndefined(); // internal trace never exposed to end users
  });

  it('app origin re-verifies continuously and ends the session with an HTML explanation', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const { page } = await c.openApp('app_grafana');
    expect(page!.status).toBe(200);
    // A high risk signal appears mid-session: the next request is denied and the session ends.
    const admin = new Client(h.app);
    await admin.login('admin');
    const sig = await admin.post('/api/risk-signals', {
      userId: 'usr_alice',
      kind: 'edr_alert',
      severity: 'critical',
      description: 'EDR detected malware',
    });
    const r = await c.appReq('grafana', 'GET', '/');
    expect(r.status).toBe(403);
    expect(r.headers['content-type']).toContain('text/html');
    expect(r.text).toContain('Unusual activity');
    const again = await c.appReq('grafana', 'GET', '/');
    expect(again.status).toBe(302); // session is gone → relaunch through the portal
    await admin.post(`/api/risk-signals/${sig.body.id}/resolve`, {});
  });

  it('app origin without a session redirects to a portal launch; console never serves apps', async () => {
    const r = await new Client(h.app).appReq('wiki', 'GET', '/docs?a=1');
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe('http://localhost:5173/portal?launch=wiki&next=%2Fdocs%3Fa%3D1');
    // The internal proxy route is unreachable on the console host.
    expect((await new Client(h.app).get('/__dnb_app/wiki/')).status).toBe(404);
  });

  it('platform cookies are never reachable from the app origin', async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    await c.openApp('app_grafana');
    const served = connector.served.filter((s) => s.appId === 'app_grafana').at(-1)!;
    expect(served.headers?.cookie ?? '').not.toMatch(/dnb_/);
  });

  it('contractor on unmanaged device gets browser isolation for the low-risk wiki', async () => {
    const c = new Client(h.app);
    await c.login('erin');
    await c.post('/api/portal/devices/dev_erin_pc/use-demo');
    const { launch, page } = await c.openApp('app_wiki');
    expect(launch.status).toBe(201);
    expect(launch.body.decision.outcome).toBe('BROWSER_ISOLATION');
    expect(page!.status).toBe(200);
    expect(page!.headers['cache-control']).toBe('no-store');
    // Isolated access is read-only, and a refused write does not end the session.
    const w = await c.appReq('wiki', 'POST', '/edit', { x: 1 });
    expect(w.status).toBe(403);
    expect(w.text).toContain('read-only');
    expect((await c.appReq('wiki', 'GET', '/')).status).toBe(200);
  });

  it('connector outage makes apps unavailable with a clear message', async () => {
    connector.stop();
    await h.db.query(`UPDATE connectors SET status = 'offline' WHERE connector_group_id = 'cg_hq'`);
    const c = new Client(h.app);
    await c.login('alice');
    const r = await c.post(`/api/portal/apps/app_wiki/access`);
    expect(r.status).toBe(503);
    expect(r.body.error.code).toBe('CONNECTOR_UNAVAILABLE');
    expect(r.body.error.message).toMatch(/no connector is healthy/);
    await connector.heartbeat();
    connector.start();
  });
});

describe('device trust', () => {
  it('user registers a device and fixes posture', async () => {
    const c = new Client(h.app);
    await c.login('carol');
    const reg = await c.post('/api/portal/devices', {
      name: 'Test laptop',
      osType: 'macos',
      osVersion: '26.0',
      diskEncrypted: false,
      edrRunning: true,
      managed: true,
    });
    expect(reg.status).toBe(201);
    expect(reg.body.posture.status).toBe('blocked');
    expect(c.cookies.get('dnb_device')).toBeTruthy();
    const fixed = await c.post(`/api/portal/devices/${reg.body.id}/checkin`, {
      osType: 'macos',
      osVersion: '26.0',
      diskEncrypted: true,
      edrRunning: true,
    });
    expect(fixed.body.status).toBe('healthy');
    const events = await h.db.query(`SELECT action FROM audit_events WHERE device_id = $1 ORDER BY seq`, [reg.body.id]);
    expect(events.map((e: any) => e.action)).toEqual(
      expect.arrayContaining(['device.registered', 'device.posture_changed']),
    );
  });
  it('device agent bearer check-in works and bad tokens are rejected', async () => {
    const c = new Client(h.app);
    await c.login('carol');
    const reg = await c.post('/api/portal/devices', {
      name: 'Agent laptop',
      osType: 'linux',
      osVersion: '6.5',
      diskEncrypted: true,
      edrRunning: true,
    });
    const ok = await h.app.inject({
      method: 'POST',
      url: '/api/device-agent/checkin',
      headers: { authorization: `Bearer ${reg.body.agentToken}` },
      payload: { osType: 'linux', osVersion: '6.6', diskEncrypted: true, edrRunning: false },
    });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().failed).toContain('edr');
    const bad = await h.app.inject({
      method: 'POST',
      url: '/api/device-agent/checkin',
      headers: { authorization: 'Bearer nope' },
      payload: { osType: 'linux', osVersion: '6.6', diskEncrypted: true, edrRunning: true },
    });
    expect(bad.statusCode).toBe(401);
  });
});

describe('application owners', () => {
  it('owner sees only owned apps and cannot edit others', async () => {
    const c = new Client(h.app);
    await c.login('carol');
    const apps = await c.get('/api/apps');
    expect(apps.body.items.every((a: any) => a.owner_user_id === 'usr_carol')).toBe(true);
    const r = await c.patch('/api/apps/app_payroll', { description: 'pwned' });
    expect(r.status).toBe(403);
    const own = await c.patch('/api/apps/app_grafana', { description: 'Updated by owner' });
    expect(own.status).toBe(200);
  });
  it('owner can request a policy for an owned app but not for others', async () => {
    const c = new Client(h.app);
    await c.login('carol');
    const ok = await c.post('/api/policies/requests', {
      name: 'Finance → Grafana',
      effect: 'allow',
      subjects: { groups: ['grp_finance'] },
      targets: { applications: ['app_grafana'] },
      conditions: { minAuthStrength: 'mfa' },
    });
    expect(ok.status).toBe(201);
    const no = await c.post('/api/policies/requests', {
      name: 'Me → Payroll',
      effect: 'allow',
      subjects: { users: ['usr_carol'] },
      targets: { applications: ['app_payroll'] },
    });
    expect(no.status).toBe(403);
    // Requested policies do not grant anything until approved.
    const admin = new Client(h.app);
    await admin.login('admin');
    expect((await admin.post(`/api/policies/${ok.body.id}/approve`)).status).toBe(200);
  });
  it('owner rotates the signing secret (returned once)', async () => {
    const c = new Client(h.app);
    await c.login('carol');
    const r = await c.post('/api/apps/app_grafana/rotate-secret');
    expect(r.body.signingSecret).toHaveLength(43);
    const detail = await c.get('/api/apps/app_grafana');
    expect(JSON.stringify(detail.body)).not.toContain(r.body.signingSecret);
  });
  it('decommission requires typing the name', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    expect((await c.post('/api/apps/app_k8s/decommission', { confirmName: 'wrong' })).status).toBe(400);
    expect((await c.post('/api/apps/app_k8s/decommission', { confirmName: 'Kubernetes API' })).status).toBe(200);
  });
});

describe('audit log', () => {
  it('records security events with full context and verifies the hash chain', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.get('/api/audit?action=access.');
    expect(r.body.items.length).toBeGreaterThan(0);
    const e = r.body.items[0];
    for (const k of [
      'actor_label',
      'action',
      'target_label',
      'occurred_at',
      'source_ip',
      'request_id',
      'result',
      'reason',
      'risk_context',
      'tenant_id' in e ? 'tenant_id' : 'hash',
    ])
      expect(e).toHaveProperty(k);
    const denied = (await c.get('/api/audit?action=access.denied')).body.items[0];
    // The "Reference" people are shown when they are refused leads an administrator to the event.
    expect((await c.get(`/api/audit?q=${denied.request_id}`)).body.items.map((e: { id: string }) => e.id)).toContain(
      denied.id,
    );
    expect(denied.reason).toMatch(/Decision: DENY/);
    const v = await c.get('/api/audit/verify');
    expect(v.body.ok).toBe(true);
    expect(v.body.checked).toBeGreaterThan(10);
  });
  it('audit events are immutable at the database level', async () => {
    // The app role has no UPDATE/DELETE/TRUNCATE privilege at all (review 4, TO-1); the append-only
    // triggers remain as a second layer for the owner role.
    await expect(h.db.query(`UPDATE audit_events SET action = 'x'`)).rejects.toThrow(/append-only|permission denied/);
    await expect(h.db.query(`DELETE FROM audit_events`)).rejects.toThrow(/append-only|permission denied/);
    await expect(h.db.query(`TRUNCATE audit_events`)).rejects.toThrow(/append-only|permission denied/);
  });
  it('redacts secrets in audit payloads', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    await c.post('/api/identity-providers', {
      name: 'Okta',
      kind: 'oidc',
      issuerUrl: 'https://example.okta.com',
      clientId: 'abc',
      clientSecret: 'super-secret-value',
    });
    const rows = await h.db.query<{ details: unknown }>(
      `SELECT details FROM audit_events WHERE action = 'idp.created'`,
    );
    expect(JSON.stringify(rows)).not.toContain('super-secret-value');
    const list = await c.get('/api/identity-providers');
    expect(JSON.stringify(list.body)).not.toContain('super-secret-value');
    expect(list.body.items[0].has_client_secret).toBe(true);
  });
});

describe('onboarding & overview', () => {
  it('checklist reflects real state', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.get('/api/onboarding');
    expect(r.body.total).toBe(8);
    const byKey = Object.fromEntries(r.body.steps.map((s: any) => [s.key, s.status]));
    expect(byKey).toMatchObject({
      organization: 'complete',
      connector: 'complete',
      application: 'complete',
      policy: 'complete',
      test_access: 'complete',
    });
    expect(byKey.identity).toBe('todo');
    await c.post('/api/onboarding/audit-reviewed');
    expect((await c.get('/api/onboarding')).body.steps.find((s: any) => s.key === 'audit').status).toBe('complete');
  });
  it('overview dashboard returns counts', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.get('/api/overview');
    expect(r.body.counts.users).toBeGreaterThan(3);
    expect(r.body.decisions.length).toBeGreaterThan(0);
  });
});

describe('editing after creation', () => {
  it('editing an app updates only the changed fields and validates them', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await c.patch('/api/apps/app_grafana', {
      internalPort: 9203,
      description: 'Dashboards v2',
      publicAlias: 'dashboards',
    });
    expect(r.status).toBe(200);
    const d = (await c.get('/api/apps/app_grafana')).body;
    expect(d).toMatchObject({
      internal_port: 9203,
      description: 'Dashboards v2',
      public_alias: 'dashboards',
      name: 'Grafana',
      internal_host: '127.0.0.1',
    });
    expect(d.launchUrl).toBe('http://dashboards.apps.localhost:8080/');
    const bad = await c.patch('/api/apps/app_grafana', { internalHost: 'http://x/y' });
    expect(bad.status).toBe(400);
    expect(bad.body.error.details.fields[0].path).toBe('internalHost');
    await c.patch('/api/apps/app_grafana', {
      internalPort: 9103,
      publicAlias: 'grafana',
      description: 'Metrics dashboards',
    });
    const ev = (await c.get('/api/audit?action=app.updated')).body.items[0];
    expect(ev.details.changes.internalPort).toEqual({ from: 9203, to: 9103 });
  });

  it('changing IdP connection settings requires a new test login; renaming does not', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const created = await c.post('/api/identity-providers', {
      name: 'Corp SSO',
      kind: 'oidc',
      issuerUrl: 'https://login.example.com',
      clientId: 'abc',
      clientSecret: 's1',
    });
    const id = created.body.id;
    await h.db.query(
      `UPDATE identity_providers SET enabled = true, last_test_result = '{"ok":true}', last_test_at = now() WHERE id = $1`,
      [id],
    );
    const rename = await c.patch(`/api/identity-providers/${id}`, {
      name: 'Corporate SSO',
      claimMappings: { email: 'upn' },
      groupMappings: [{ claim: 'eng', groupId: 'grp_engineering' }],
    });
    expect(rename.body).toMatchObject({ ok: true, retestRequired: false });
    let row = (await c.get(`/api/identity-providers/${id}`)).body;
    expect(row).toMatchObject({
      name: 'Corporate SSO',
      enabled: true,
      claim_mappings: { email: 'upn', name: 'name' },
      group_mappings: [{ claim: 'eng', groupId: 'grp_engineering' }],
    });
    // Rotating only the secret keeps the provider enabled (an SSO-only tenant must not be locked out).
    const rotate = await c.patch(`/api/identity-providers/${id}`, { clientSecret: 's2' });
    expect(rotate.body).toMatchObject({ retestRequired: false, disabled: false });
    expect(JSON.stringify((await c.get(`/api/identity-providers/${id}`)).body)).not.toContain('s2');
    // Changing WHO the provider is (here: the client id) requires a new test login.
    const repoint = await c.patch(`/api/identity-providers/${id}`, { clientId: 'other-client' });
    expect(repoint.body).toMatchObject({ retestRequired: true, disabled: true });
    row = (await c.get(`/api/identity-providers/${id}`)).body;
    expect(row).toMatchObject({ enabled: false, last_test_result: null, has_client_secret: true });
    const enable = await c.patch(`/api/identity-providers/${id}`, { enabled: true });
    expect(enable.status).toBe(400);
    expect(enable.body.error.message).toMatch(/test login/);
  });

  it('renaming a user is audited and shows everywhere', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    expect((await c.patch('/api/users/usr_dave', { displayName: 'Dave Q. Auditor' })).status).toBe(200);
    expect((await c.get('/api/users/usr_dave')).body.display_name).toBe('Dave Q. Auditor');
    expect((await c.patch('/api/users/usr_dave', { displayName: '' })).status).toBe(400);
    const ev = (await c.get('/api/audit?action=user.updated')).body.items[0];
    expect(ev.details.displayName).toBe('Dave Q. Auditor');
  });
});
