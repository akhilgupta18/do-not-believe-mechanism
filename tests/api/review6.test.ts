/**
 * Regression tests for the sixth full-codebase review (2026-12-02).
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { createServer as createTcp, type AddressInfo } from 'node:net';
import { createServer, type Server } from 'node:http';
import { EventEmitter } from 'node:events';
import { join } from 'node:path';
import WebSocket from 'ws';
import {
  Client,
  createHarness,
  FakeConnector,
  inviteToken,
  launchTcp,
  type Harness,
  DEMO_DOMAIN,
} from '../helpers/harness.ts';
import { createDb } from '../../apps/api/src/db/index.ts';
import { housekeeping } from '../../apps/api/src/services/jobs.ts';
import { auditStreamSweep } from '../../apps/api/src/services/auditStream.ts';
import { keepAlive } from '@dnb/shared/keepalive';
import { TunnelHub } from '../../apps/api/src/services/tunnel.ts';
import { samlEvidence } from '../../apps/api/src/services/saml.ts';
import { strengthOf } from '../../apps/api/src/services/signInEvidence.ts';
import { asciiHeader, rewriteLocation } from '../../apps/api/src/services/proxy/rules.ts';
import { Connector } from '../../apps/connector/src/connector.ts';
import { tempDir } from '../helpers/tmp.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let fc: FakeConnector;
let admin: Client;
let upstreamHeaders: Record<string, string> = {};
beforeAll(async () => {
  h = await createHarness({ allowPrivateIdpUrls: true, geoHeader: 'x-edge-country' });
  fc = new FakeConnector(h.app, () => ({
    ok: true,
    status: 200,
    headers: { 'content-type': 'text/html', ...upstreamHeaders },
    body: 'ok',
  }));
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
const alice = async () => {
  const c = new Client(h.app);
  await c.login('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  return c;
};

describe('database outage', () => {
  it('the LISTEN connection retries once per second, not twice as often after every failure', async () => {
    let attempts = 0;
    const down = createTcp((s) => {
      attempts++;
      s.destroy();
    }); // accepts and hangs up, like a database shutting down
    await new Promise<void>((r) => down.listen(0, '127.0.0.1', () => r()));
    const db = await createDb({ url: `postgres://x:x@127.0.0.1:${(down.address() as AddressInfo).port}/x` });
    const listening = db.listen('c', () => undefined).catch(() => undefined);
    await new Promise((r) => setTimeout(r, 4500));
    await db.close();
    await Promise.race([listening, new Promise((r) => setTimeout(r, 100))]);
    down.close();
    expect(attempts).toBeGreaterThan(1);
    expect(attempts).toBeLessThanOrEqual(6); // was about 2^n: 31 by now
  }, 15_000);
});

describe('audit log', () => {
  it('broken text (lone surrogates, NUL) never makes the chain look tampered with', async () => {
    await h.app.deps.audit.record({
      tenantId: T,
      actor: { type: 'system', label: 'bad\ud800label' },
      action: 'test.surrogate',
      result: 'info',
      reason: 'nul\u0000',
      details: { s: 'x\udfff', n: 'a\u0000b' },
    });
    expect((await h.app.deps.audit.verify(T)).ok).toBe(true);
    const e = await h.db.one<{ actor_label: string; details: { s: string } }>(
      `SELECT actor_label, details FROM audit_events WHERE action = 'test.surrogate'`,
    );
    expect(e).toMatchObject({ actor_label: 'bad�label', details: { s: 'x�' } });
  });

  it('request bodies with lone surrogates are refused', async () => {
    const c = new Client(h.app);
    await c.login('admin');
    const r = await h.app.inject({
      method: 'POST',
      url: '/api/groups',
      payload: '{"name":"x\\ud800"}',
      headers: {
        'content-type': 'application/json',
        cookie: c.cookieHeader(),
        'x-csrf-token': c.cookies.get('dnb_csrf')!,
      },
    });
    expect(r.statusCode).toBe(400);
  });

  it('a SIEM destination whose secret cannot be read does not stop the others', async () => {
    let got = 0;
    const siem: Server = createServer((req, res) => {
      req.resume();
      req.on('end', () => {
        got++;
        res.end('ok');
      });
    });
    await new Promise<void>((r) => siem.listen(0, '127.0.0.1', () => r()));
    const url = `http://127.0.0.1:${(siem.address() as AddressInfo).port}/`;
    const bad = await admin.post('/api/audit/sinks', { name: 'Broken', url, format: 'json' });
    const good = await admin.post('/api/audit/sinks', { name: 'Good', url, format: 'json' });
    await h.db.query(
      `UPDATE audit_sinks SET signing_secret_enc = 'v1.dk_gone.x.y.z', next_attempt_at = now() - interval '1 hour' WHERE id = $1`,
      [bad.body.id],
    );
    const log = vi.spyOn(console, 'error').mockImplementation(() => undefined);
    try {
      await auditStreamSweep(h.app.deps);
    } finally {
      log.mockRestore();
      siem.close();
    }
    expect(got).toBeGreaterThan(0);
    expect(
      Number(
        (await h.db.one<{ cursor_seq: string }>(`SELECT cursor_seq FROM audit_sinks WHERE id = $1`, [good.body.id]))!
          .cursor_seq,
      ),
    ).toBeGreaterThan(0);
    for (const s of [bad, good]) await admin.del(`/api/audit/sinks/${s.body.id}`);
  });
});

describe('housekeeping', () => {
  it('removes old posture history and unused codes, and keeps what is still needed', async () => {
    await h.db.query(
      `INSERT INTO device_posture_checks (id, tenant_id, device_id, status, checks, created_at) VALUES
      ('pc_old', $1, 'dev_bob_win', 'healthy', '[]', now() - interval '91 days'), ('pc_new', $1, 'dev_bob_win', 'healthy', '[]', now() - interval '80 days')`,
      [T],
    );
    await h.db.query(
      `INSERT INTO device_enrollments (id, tenant_id, user_id, code_hash, challenge, expires_at, device_id) VALUES
      ('en_unused', $1, 'usr_bob', 'h_unused', 'c_unused', now() - interval '31 days', NULL), ('en_used', $1, 'usr_bob', 'h_used', 'c_used', now() - interval '31 days', 'dev_bob_win')`,
      [T],
    );
    await housekeeping(h.app.deps);
    expect(
      (await h.db.query<{ id: string }>(`SELECT id FROM device_posture_checks WHERE id IN ('pc_old', 'pc_new')`)).map(
        (r) => r.id,
      ),
    ).toEqual(['pc_new']);
    expect(
      (await h.db.query<{ id: string }>(`SELECT id FROM device_enrollments WHERE id LIKE 'en_%'`)).map((r) => r.id),
    ).toEqual(['en_used']); // `dnb-agent claim` needs it
  });
});

describe('sign-in', () => {
  it('repeated lockouts keep one open risk signal: typing wrong passwords cannot block a victim from every app', async () => {
    for (let round = 0; round < 3; round++) {
      await h.db.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = 'usr_bob'`);
      for (let i = 0; i < 5; i++)
        await new Client(h.app).post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: 'nope' });
    }
    expect(
      await h.db.one(
        `SELECT count(*)::int AS n FROM risk_signals WHERE user_id = 'usr_bob' AND kind = 'failed_logins' AND status = 'open'`,
      ),
    ).toEqual({ n: 1 });
    await h.db.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = 'usr_bob'`);
    await h.db.query(`UPDATE risk_signals SET status = 'resolved' WHERE user_id = 'usr_bob'`);
  });

  it('a one-letter email name does not rule out every password containing that letter', async () => {
    const accept = async (email: string, password: string) => {
      const inv = await admin.post('/api/users/invite', { email, displayName: 'Short' });
      return (
        await new Client(h.app).post('/api/auth/accept-invite', { token: inviteToken(inv.body.inviteUrl), password })
      ).status;
    };
    expect(await accept(`j@${DEMO_DOMAIN}`, 'just a long passphrase')).toBe(200);
    expect(await accept(`jennifer@${DEMO_DOMAIN}`, 'jennifer-passphrase')).toBe(400);
  });

  it('SAML: short method codes match whole words only ("passphrase" is not phishing-resistant)', () => {
    const s = (v: string) => strengthOf(samlEvidence({ methods: v } as never, 'methods'));
    expect(s('passphrase')).toBe('password');
    expect(s('phr mfa')).toBe('phishing_resistant');
    expect(s('pwd urn:example:webauthn')).toBe('phishing_resistant');
    expect(s('pwd otp')).toBe('mfa');
    expect(s('MultifactorUnregistered')).toBe('mfa');
  });

  it('SAML: saving the same connection values again needs no new test login and no super admin', async () => {
    const cert = `-----BEGIN CERTIFICATE-----\n${'QUJD'.repeat(80)}\n-----END CERTIFICATE-----`;
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, saml_sso_url, saml_idp_entity_id, saml_idp_cert, last_test_result)
      VALUES ('idp_same', $1, 'SAML', 'saml', true, 'https://idp.example.test/sso', 'https://idp.example.test', $2, '{"ok":true}')`,
      [T, cert],
    );
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1, 'usr_erin', 'security_admin') ON CONFLICT DO NOTHING`,
      [T],
    );
    const erin = new Client(h.app);
    await erin.login('erin');
    const same = {
      name: 'SAML (renamed)',
      samlSsoUrl: 'https://idp.example.test/sso',
      samlIdpEntityId: 'https://idp.example.test',
    };
    const r = await erin.patch('/api/identity-providers/idp_same', same);
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    expect(r.body).toMatchObject({ retestRequired: false, disabled: false });
    expect(
      (await erin.patch('/api/identity-providers/idp_same', { ...same, samlIdpEntityId: 'https://evil.test' })).status,
    ).toBe(403);
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = 'usr_erin' AND role_key = 'security_admin'`);
    await h.db.query(`DELETE FROM identity_providers WHERE id = 'idp_same'`);
  });
});

describe('SCIM', () => {
  let token = '';
  const scim = async (method: string, url: string, body?: unknown) => {
    const r = await h.app.inject({
      method: method as 'GET',
      url: `/scim/v2${url}`,
      payload: body === undefined ? undefined : JSON.stringify(body),
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' },
    });
    return { status: r.statusCode, body: r.body ? r.json() : undefined };
  };
  beforeAll(async () => {
    token = (await admin.post('/api/scim-tokens', { name: 'Okta' })).body.token;
  });

  it('deactivating an invited user ends the invitation; an update without "active" never re-enables anyone', async () => {
    const inv = await admin.post('/api/users/invite', { email: `invited@${DEMO_DOMAIN}`, displayName: 'Invited' });
    const id = (await h.db.one<{ id: string }>(`SELECT id FROM users WHERE email = $1`, [`invited@${DEMO_DOMAIN}`]))!
      .id;
    expect(
      (await scim('PATCH', `/Users/${id}`, { Operations: [{ op: 'replace', path: 'active', value: false }] })).body
        .active,
    ).toBe(false);
    expect(
      (
        await new Client(h.app).post('/api/auth/accept-invite', {
          token: inviteToken(inv.body.inviteUrl),
          password: 'a long enough passphrase',
        })
      ).status,
    ).not.toBe(200);
    const put = await scim('PUT', `/Users/${id}`, {
      userName: `invited@${DEMO_DOMAIN}`,
      displayName: 'Still disabled',
    });
    expect(put.body).toMatchObject({ displayName: 'Still disabled', active: false });
  });

  it('groups: remove without a value empties the group, duplicates are 409, count=0 returns only the total', async () => {
    const u = (await scim('POST', '/Users', { userName: 'm@corp.test' })).body.id;
    const g = (await scim('POST', '/Groups', { displayName: 'R6 one', members: [{ value: u }] })).body;
    await scim('POST', '/Groups', { displayName: 'R6 two' });
    expect(
      (
        await scim('PATCH', `/Groups/${g.id}`, {
          Operations: [{ op: 'replace', path: 'displayName', value: 'R6 two' }],
        })
      ).status,
    ).toBe(409);
    expect((await scim('PATCH', `/Groups/${g.id}`, { Operations: [{ op: 'remove', path: 'members' }] })).status).toBe(
      200,
    );
    expect(await h.db.query(`SELECT 1 FROM group_memberships WHERE group_id = $1`, [g.id])).toEqual([]);
    const page = await scim('GET', '/Users?count=0');
    expect(page.body.Resources).toEqual([]);
    expect(page.body.totalResults).toBeGreaterThan(0);
  });
});

describe('app proxy', () => {
  it("the console's own browser headers are not added to app responses", async () => {
    const c = await alice();
    upstreamHeaders = {};
    const { page } = await c.openApp('app_grafana');
    expect(page!.status).toBe(200);
    for (const k of [
      'referrer-policy',
      'cross-origin-opener-policy',
      'cross-origin-resource-policy',
      'origin-agent-cluster',
    ])
      expect(page!.headers[k], k).toBeUndefined();
    expect((await c.get('/healthz')).headers['referrer-policy']).toBeTruthy(); // the console keeps them
  });

  it('relative redirects pass unchanged; a rewritten one can never point at another host', () => {
    const ap = { internal_host: 'wiki.internal', internal_port: 80 };
    for (const l of ['login.html', '?page=2', '../up', '/x']) expect(rewriteLocation(l, ap)).toBe(l);
    expect(rewriteLocation('http://wiki.internal//evil.example/x', ap)).toBe('/.//evil.example/x');
  });

  it('internationalised email addresses are percent-encoded in headers instead of failing the request', () => {
    expect(asciiHeader('alice@example.com')).toBe('alice@example.com');
    expect(asciiHeader('jürgen@example.com')).toBe('j%C3%BCrgen%40example.com');
  });

  it('denied users are told whom to contact (Settings → Support contact)', async () => {
    expect((await admin.patch('/api/settings', { supportContact: 'helpdesk <ext. 4000>' })).status).toBe(200);
    const c = await alice();
    expect((await c.get('/api/portal/me')).body.supportContact).toBe('helpdesk <ext. 4000>');
    await c.openApp('app_grafana');
    const sig = await admin.post('/api/risk-signals', {
      userId: 'usr_alice',
      kind: 'test',
      severity: 'critical',
      description: 'x',
    });
    const r = await c.appReq('grafana', 'GET', '/');
    expect(r.status).toBe(403);
    expect(r.text).toContain('Need help? Contact helpdesk &lt;ext. 4000&gt;.');
    await admin.post(`/api/risk-signals/${sig.body.id}/resolve`, {});
  });

  it('location rules also apply to native TCP tunnels', async () => {
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    const base = `ws://127.0.0.1:${(h.app.server.address() as AddressInfo).port}`;
    const c = await alice();
    const acc = await launchTcp(c, 'app_echo');
    expect(acc.status, JSON.stringify(acc.body)).toBe(201);
    const x = await h.app.inject({
      method: 'POST',
      url: '/api/tunnel/exchange',
      payload: { code: acc.code, verifier: acc.verifier },
    });
    // The seeded geo-block denies KP.
    const ws = new WebSocket(`${base}/api/tunnel/connect`, {
      headers: { authorization: `Bearer ${x.json().token}`, 'x-edge-country': 'KP' },
    });
    const [code, reason] = await new Promise<[number, string]>((r) => {
      ws.on('close', (n, why) => r([n, why.toString()]));
      ws.on('error', () => undefined);
    });
    expect(code, reason).toBe(4403);
    const e = await h.db.one<{ details: { code?: string }; reason: string }>(
      `SELECT details, reason FROM audit_events WHERE action LIKE '%denied' AND target_id = 'app_echo' ORDER BY seq DESC LIMIT 1`,
    );
    expect(JSON.stringify(e)).toMatch(/LOCATION_BLOCKED|location/i);
  });
});

describe('connections that died silently', () => {
  it('a WebSocket that stops answering pings is dropped; one that answers, or that we paused, is kept', async () => {
    class FakeWs extends EventEmitter {
      OPEN = 1;
      readyState = 1;
      isPaused = false;
      dead = false;
      pings = 0;
      private answers: boolean;
      constructor(answers: boolean) {
        super();
        this.answers = answers;
      }
      ping() {
        this.pings++;
        if (this.answers) this.emit('pong');
      }
      terminate() {
        this.dead = true;
        this.readyState = 3;
        this.emit('close');
      }
    }
    const fake = (answers: boolean) => new FakeWs(answers);
    const [gone, alive, paused] = [fake(false), fake(true), Object.assign(fake(false), { isPaused: true })];
    const stops = [gone, alive, paused].map((w) => keepAlive(w as never, 10, 3));
    await new Promise((r) => setTimeout(r, 120));
    stops.forEach((s) => s());
    expect([gone.dead, alive.dead, paused.dead]).toEqual([true, false, false]);
    expect(gone.pings).toBe(3);
  });

  it('a job is not handed to a long-poll whose connector has gone', async () => {
    const hub = new TunnelHub();
    const gone = new AbortController();
    const dead = hub.poll('con_a', 'grp', 5000, 16, gone.signal);
    gone.abort();
    expect(await dead).toEqual([]);
    const done = hub.dispatch(
      'grp',
      { kind: 'probe', appId: 'a', target: { host: 'h', port: 1, protocol: 'tcp' } },
      2000,
    );
    const [job] = await hub.poll('con_b', 'grp', 1000);
    expect(job).toMatchObject({ kind: 'probe', appId: 'a' });
    hub.respond('con_b', job!.id, { ok: true });
    expect(await done).toMatchObject({ ok: true });
  });

  it('a connector that cannot save its credential does not spend the enrollment token', async () => {
    const dir = tempDir('dnb-ro-');
    const { writeFileSync } = await import('node:fs');
    writeFileSync(join(dir, 'file'), '');
    const port = (h.app.server.address() as AddressInfo).port;
    const t = await admin.post('/api/connector-groups/cg_aws/enrollment-token', { replicas: 1 });
    const start = (stateDir: string) => {
      const c = new Connector({
        controlPlaneUrl: `http://127.0.0.1:${port}`,
        enrollmentToken: t.body.token,
        stateDir,
        log: () => undefined,
        pollWaitSeconds: 1,
      });
      return c.start().then(() => c);
    };
    await expect(start(join(dir, 'file', 'state'))).rejects.toThrow(); // a path under a file can never be created
    const ok = await start(join(dir, 'state'));
    expect(ok.id).toBeTruthy();
    ok.stop();
  });
});

describe('who sees what', () => {
  it('application owners see only their own apps and events about them', async () => {
    const carol = new Client(h.app);
    await carol.login('carol');
    expect((await carol.get('/api/apps/app_grafana')).status).toBe(200);
    expect((await carol.get('/api/apps/app_payroll')).status).toBe(404);
    expect((await carol.get('/api/apps/app_payroll/access')).status).toBe(404);
    const owned = new Set(
      (await h.db.query<{ name: string }>(`SELECT name FROM applications WHERE owner_user_id = 'usr_carol'`)).map(
        (a) => a.name,
      ),
    );
    const o = await carol.get('/api/overview');
    expect(o.status).toBe(200);
    for (const e of o.body.recent as { target_label: string | null }[])
      expect(owned.has(e.target_label ?? ''), e.target_label ?? '').toBe(true);
    const dave = new Client(h.app);
    await dave.login('dave'); // auditors still see everything
    expect((await dave.get('/api/apps/app_payroll')).status).toBe(200);
  });

  it('policy simulation evaluates time windows at the requested moment', async () => {
    const draft = {
      name: 'Office hours',
      effect: 'allow',
      subjects: { users: ['usr_alice'] },
      targets: { applications: ['app_payroll'] },
      conditions: { timeWindow: { days: [1, 2, 3, 4, 5], startHour: 8, endHour: 18, timezone: 'UTC' } },
    };
    const at = async (when: string) =>
      JSON.stringify(
        (
          await admin.post('/api/policies/simulate', {
            userId: 'usr_alice',
            appId: 'app_payroll',
            deviceId: 'dev_alice_mbp',
            authStrength: 'phishing_resistant',
            draft,
            at: when,
          })
        ).body.decision.trace,
      );
    const failed = (trace: string) => /OUTSIDE_TIME_WINDOW|outside/i.test(trace);
    expect(failed(await at('2026-12-02T10:00:00Z'))).toBe(false); // Wednesday
    expect(failed(await at('2026-12-05T10:00:00Z'))).toBe(true); // Saturday
  });

  it('an emergency session cannot delegate to an agent (the delegation would outlive it)', async () => {
    const acc = (await admin.post('/api/emergency-access', { label: 'r6' })).body;
    const { totp } = await import('../../apps/api/src/lib/crypto.ts');
    const bg = new Client(h.app);
    await bg.get('/api/auth/session');
    const r = await bg.post('/api/auth/emergency', {
      organization: acc.organization,
      account: acc.account,
      password: acc.password,
      code: totp(acc.totpSecret),
    });
    expect(r.status, JSON.stringify(r.body)).toBe(200);
    const agent = (await admin.post('/api/agents', { name: 'R6 bot', requireDpop: false })).body;
    const d = await bg.post('/api/portal/delegations', {
      agentId: agent.id,
      applications: ['app_wiki'],
      actions: ['read'],
    });
    expect(d.status).toBe(403);
    expect(d.body.error.message).toMatch(/emergency/i);
  });
});
