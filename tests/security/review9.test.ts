/**
 * Full review 2026-12-09, step 2: security fixes (each test fails on the code before the fix).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { dbScope } from '../../apps/api/src/db/scope.ts';
import { systemDb } from '../../apps/api/src/db/index.ts';
import { targetProblem } from '../../apps/api/src/routes/apps.ts';
import { forbiddenAddress } from '../../apps/connector/src/target-guard.ts';
import { evaluate, parseNaturalPolicy } from '../../packages/policy/src/index.ts';

let h: Harness;
let admin: Client;
let dave: Client;
let tenant = '';
const ORIGIN = 'http://localhost:5173';
const reason = (r: { body: any }) => r.body?.error?.details?.reason;
beforeAll(async () => {
  h = await createHarness();
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  admin = new Client(h.app);
  await admin.login('admin');
  tenant = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_admin'`))!.tenant_id;
  // Dave is a security admin (not a super admin) for these tests.
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1, 'usr_dave', 'security_admin', 'test')`,
    [tenant],
  );
  dave = new Client(h.app);
  await dave.login('dave');
});
afterAll(async () => {
  await h?.close();
});

describe('#1 identity providers that can sign people in to existing accounts need a super admin', () => {
  it('a security admin cannot add a provider, nor switch on trusting its email addresses; renaming stays open', async () => {
    const r = await dave.post('/api/identity-providers', {
      name: 'Mine',
      kind: 'oidc',
      issuerUrl: 'https://idp.evil.test',
      clientId: 'x',
    });
    expect(r.status).toBe(403);
    expect(reason(r)).toBe('SUPER_ADMIN_REQUIRED');
    // A super admin can add one.
    const made = await admin.post('/api/identity-providers', {
      name: 'Corp OIDC',
      kind: 'oidc',
      issuerUrl: 'https://idp.corp.test',
      clientId: 'dnb',
    });
    expect(made.status, JSON.stringify(made.body)).toBe(201);
    const id = made.body.id as string;
    expect((await dave.patch(`/api/identity-providers/${id}`, { trustEmailForLinking: true })).status).toBe(403);
    expect((await dave.patch(`/api/identity-providers/${id}`, { name: 'Renamed by a security admin' })).status).toBe(
      200,
    );
  });
});

describe('#4 an emergency session cannot leave lasting access behind', () => {
  it('no admin invitations, role changes, SCIM tokens, agents, agent credentials or new identity providers', async () => {
    const creds = (await admin.post('/api/emergency-access', { label: 'Review 9' })).body;
    const bg = new Client(h.app);
    await bg.get('/api/auth/session');
    await h.db.query('UPDATE users SET mfa_last_step = NULL WHERE id = $1', [creds.id]);
    const s = await bg.post('/api/auth/emergency', {
      organization: creds.organization,
      account: creds.account,
      password: creds.password,
      code: totp(creds.totpSecret),
    });
    expect(s.status, JSON.stringify(s.body)).toBe(200);
    for (const [method, url, body] of [
      [
        'post',
        '/api/users/invite',
        { email: 'new-admin@demo.dnb.local', displayName: 'New Admin', roles: ['user', 'super_admin'] },
      ],
      ['put', '/api/users/usr_alice/roles', { roles: ['user', 'security_admin'] }],
      ['post', '/api/scim-tokens', { name: 'backdoor' }],
      ['post', '/api/agents', { name: 'backdoor agent' }],
      [
        'post',
        '/api/identity-providers',
        { name: 'Backdoor IdP', kind: 'oidc', issuerUrl: 'https://idp.evil.test', clientId: 'x' },
      ],
    ] as const) {
      const r = await (bg as any)[method](url, body);
      expect(r.status, `${method} ${url}: ${JSON.stringify(r.body)}`).toBe(403);
    }
    const agent = (await admin.post('/api/agents', { name: 'Existing agent' })).body;
    expect((await bg.post(`/api/agents/${agent.id}/credentials`, {})).status).toBe(403);
    // Also: a fresh invitation link for an administrator, lifting the agent kill switch, a connector token, and playing
    // the second administrator in someone's identity check (the emergency account is another user).
    const invited = (
      await admin.post('/api/users/invite', {
        email: 'pending-admin@demo.dnb.local',
        displayName: 'Pending',
        roles: ['user', 'auditor'],
      })
    ).body;
    const invitedId = invited.id ?? invited.user?.id;
    expect((await admin.post('/api/agents/kill-switch', { suspended: true, reason: 'test' })).status).toBe(200);
    const check = (
      await admin.post('/api/users/usr_bob/identity-checks', {
        purpose: 'mfa_reset',
        method: 'second_admin',
        justification: 'ID card checked in person',
      })
    ).body;
    for (const [url, body] of [
      [`/api/users/${invitedId}/resend-invite`, {}],
      ['/api/agents/kill-switch', { suspended: false }],
      ['/api/connector-groups/cg_hq/enrollment-token', {}],
      [`/api/identity-checks/${check.id}/approve`, {}],
    ] as const) {
      const r = await bg.post(url, body);
      expect(r.status, `post ${url}: ${JSON.stringify(r.body)}`).toBe(403);
    }
    expect((await admin.post('/api/agents/kill-switch', { suspended: false })).status).toBe(200);
    // Inviting an ordinary person stays possible (getting people working during an outage).
    expect(
      (await bg.post('/api/users/invite', { email: 'temp@demo.dnb.local', displayName: 'Temp', roles: ['user'] }))
        .status,
    ).toBe(201);
  });
});

describe('#5 cloud metadata addresses are refused at both layers', () => {
  it('the connector refuses Alibaba, Azure WireServer and metadata reached through IPv6 forms', () => {
    for (const ip of [
      '100.100.100.200',
      '168.63.129.16',
      '::ffff:a9fe:a9fe',
      '64:ff9b::a9fe:a9fe',
      '64:ff9b::6464:64c8',
      'fd00:ec2::254',
    ])
      expect(forbiddenAddress(ip), ip).toBe(true);
    for (const ip of ['10.0.0.5', '::ffff:10.0.0.5', '192.168.1.10']) expect(forbiddenAddress(ip), ip).toBe(false);
  });
  it('the API refuses to publish them', () => {
    for (const host of ['100.100.100.200', '168.63.129.16', '64:ff9b::a9fe:a9fe', 'fd00:ec2::254'])
      expect(targetProblem(host, true), host).toBeTruthy();
  });
});

describe('#6, #12, #13 policy semantics', () => {
  const base = (conditions: object, effect: 'allow' | 'deny' = 'allow') => ({
    id: 'p1',
    name: 'P',
    enabled: true,
    mode: 'enforce',
    effect,
    priority: 100,
    subjects: { everyone: true },
    targets: { applications: ['a1'] },
    conditions,
    obligations: {},
  });
  const ctx = (country?: string) => ({
    user: { id: 'u', email: 'u@x', groups: [], roles: ['user'] },
    application: { id: 'a1', name: 'App', sensitivity: 'low', published: true, connectorHealthy: true },
    action: 'connect',
    device: null,
    network: { ip: '1.1.1.1', country },
    riskScore: 0,
    authStrength: 'mfa',
    sessionStartedAt: new Date().toISOString(),
  });
  it('#6 without location information a blocked-countries rule says it could not be checked (not "permitted")', () => {
    const d = evaluate([base({ blockedCountries: ['KP'] }) as never], ctx(undefined) as never);
    const cond = d.trace[0]!.conditions.find((c) => c.condition === 'location_not_blocked')!;
    expect(cond.message).toMatch(/Location unknown/);
  });
  it('#6 saving a country rule without a location source returns a warning', async () => {
    const demo = h.config.demoMode;
    (h.config as { demoMode: boolean }).demoMode = false;
    try {
      const r = await admin.post('/api/policies', {
        name: 'Geo',
        effect: 'deny',
        subjects: { everyone: true },
        targets: { sensitivities: ['low'] },
        conditions: { blockedCountries: ['KP'] },
      });
      expect(r.status).toBe(201);
      expect(r.body.warning).toMatch(/DNB_GEO_HEADER/);
      await admin.del(`/api/policies/${r.body.id}`);
    } finally {
      (h.config as { demoMode: boolean }).demoMode = demo;
    }
  });
  it('#12 "Block … except from DE" means blocked unless from DE', () => {
    const refs = { groups: [{ id: 'g_con', name: 'Contractors' }], apps: [{ id: 'app_payroll', name: 'Payroll' }] };
    const p = parseNaturalPolicy('Block contractors to access Payroll except from DE', refs);
    expect(p.ok).toBe(true);
    expect(p.draft?.conditions?.allowedCountries).toEqual(['DE']);
    expect(p.draft?.conditions?.blockedCountries).toBeUndefined();
    const q = parseNaturalPolicy('Block contractors to access Payroll from KP', refs);
    expect(q.draft?.conditions?.blockedCountries).toEqual(['KP']);
    // Allow rules unchanged.
    expect(
      parseNaturalPolicy('Allow contractors to access Payroll from DE', refs).draft?.conditions?.allowedCountries,
    ).toEqual(['DE']);
    expect(
      parseNaturalPolicy('Allow contractors to access Payroll except from KP', refs).draft?.conditions
        ?.blockedCountries,
    ).toEqual(['KP']);
  });
  it('#13 an unknown time zone matches no hours (fails closed), never silently UTC', () => {
    const d = evaluate(
      [
        base({
          timeWindow: { days: [0, 1, 2, 3, 4, 5, 6], startHour: 0, endHour: 24, timezone: 'Mars/Olympus' },
        }) as never,
      ],
      ctx('DE') as never,
    );
    expect(d.outcome).not.toBe('ALLOW');
    expect(d.reasons.join(' ')).toMatch(/time zone "Mars\/Olympus" is unknown/);
  });
});

describe('#7, #8 passkeys', () => {
  it("#7 revoking someone's passkey signs them out; removing your own ends your other passkey sign-ins", async () => {
    const carol = new Client(h.app);
    await carol.login('carol');
    const other = new Client(h.app);
    await other.login('carol');
    await h.db.query(
      `UPDATE user_sessions SET auth_strength = 'phishing_resistant' WHERE user_id = 'usr_carol' AND revoked_at IS NULL`,
    );
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, name) VALUES ('wac_r9a', $1, 'usr_carol', 'cred-r9a', 'AA', 0, 'Lost key'), ('wac_r9b', $1, 'usr_carol', 'cred-r9b', 'AA', 0, 'Old key')`,
      [tenant],
    );
    const self = await carol.del('/api/auth/passkeys/wac_r9b');
    expect(self.status, JSON.stringify(self.body)).toBe(200);
    expect((await carol.get('/api/portal/me')).status).toBe(200); // the browser that removed it stays signed in
    expect((await other.get('/api/portal/me')).status).toBe(401);
    const r = await admin.del('/api/users/usr_carol/passkeys/wac_r9a');
    expect(r.status).toBe(200);
    expect(r.body.sessionsRevoked).toBeGreaterThan(0);
    expect((await carol.get('/api/portal/me')).status).toBe(401);
  });

  it("#8 a passkey step-up never switches to the account of whoever's passkey was picked", async () => {
    const auth = new SoftAuthenticator(ORIGIN);
    const erin = new Client(h.app);
    await erin.login('erin');
    const opts = await erin.post('/api/auth/passkeys/register/options');
    expect(
      (await erin.post('/api/auth/passkeys/register/verify', { response: auth.create(opts.body), name: 'Erin key' }))
        .status,
    ).toBe(201);
    // Alice is signed in on a shared computer that also holds Erin's passkey.
    const alice = new Client(h.app);
    await alice.login('alice');
    const lo = await alice.post('/api/auth/passkeys/login/options');
    const r = await alice.post('/api/auth/passkeys/login/verify', { response: auth.get(lo.body) });
    expect(r.status).toBe(409);
    expect(reason(r)).toBe('OTHER_ACCOUNT');
    expect((await alice.get('/api/auth/session')).body.user.id).toBe('usr_alice');
  });
});

describe('#9, #10 admin boundaries', () => {
  it('#9 an app owner cannot bring back an app a security admin decommissioned', async () => {
    await h.db.query(`UPDATE applications SET status = 'decommissioned' WHERE id = 'app_wiki'`);
    const carol = new Client(h.app);
    await carol.login('carol'); // owns app_wiki
    const r = await carol.post('/api/apps/app_wiki/publish');
    expect(r.status).toBe(403);
    expect((await h.db.one<{ status: string }>(`SELECT status FROM applications WHERE id = 'app_wiki'`))!.status).toBe(
      'decommissioned',
    );
    expect((await dave.post('/api/apps/app_wiki/publish')).status).toBe(200);
  });

  it("#10 a security admin cannot change a super admin's roles", async () => {
    const r = await dave.put('/api/users/usr_admin/roles', { roles: ['user', 'super_admin'] });
    expect(r.status).toBe(403);
  });
});

describe('#11 installation-wide tables are system-only', () => {
  it('a tenant-scoped query sees and writes none of them; system scope does', async () => {
    if (!h.db.rls) return;
    const sys = systemDb(h.db);
    await sys.query(
      `INSERT INTO instance_state (name, state) VALUES ('review9', 'x') ON CONFLICT (name) DO UPDATE SET state = 'x'`,
    );
    const asTenant = <T>(fn: () => Promise<T>) => dbScope.run({ system: false, tenantId: tenant }, fn);
    expect(await asTenant(() => h.db.query(`SELECT * FROM instance_state WHERE name = 'review9'`))).toEqual([]);
    await expect(
      asTenant(() => h.db.query(`INSERT INTO replicas (id, internal_url) VALUES ('evil', 'http://attacker')`)),
    ).rejects.toThrow();
    expect(
      await asTenant(() => h.db.query(`UPDATE instance_state SET state = 'y' WHERE name = 'review9' RETURNING name`)),
    ).toEqual([]);
    expect((await sys.one<{ state: string }>(`SELECT state FROM instance_state WHERE name = 'review9'`))!.state).toBe(
      'x',
    );
  });
});

describe('review 9: more branches', () => {
  it('#5 IPv4 inside IPv6, in every spelling (and nothing that is not)', async () => {
    const { embeddedIPv4 } = await import('../../apps/connector/src/target-guard.ts');
    expect(embeddedIPv4('::ffff:169.254.169.254')).toBe('169.254.169.254');
    expect(embeddedIPv4('[::ffff:a9fe:a9fe]')).toBe('169.254.169.254');
    expect(embeddedIPv4('::169.254.169.254')).toBe('169.254.169.254'); // IPv4-compatible
    expect(embeddedIPv4('0:0:0:0:0:ffff:a9fe:a9fe')).toBe('169.254.169.254'); // no "::"
    expect(embeddedIPv4('64:ff9b::a9fe:a9fe%eth0')).toBe('169.254.169.254'); // zone id
    for (const x of ['::1', '::', '2001:db8::1', 'fe80::1', '::ffff:1.2.3', '::ffff:1.2.3.400', '1:2:3:4:5:6:7:8:9'])
      expect(embeddedIPv4(x), x).toBeNull();
  });

  it('#11 systemDb is the same database (driver, flags, ping) in system scope', async () => {
    const sys = systemDb(h.db);
    expect(sys.driver).toBe(h.db.driver);
    expect(sys.rls).toBe(h.db.rls);
    expect(sys.url).toBe(h.db.url);
    expect(await sys.ping()).toBe(true);
    expect(await sys.one<{ n: number }>('SELECT 1 AS n')).toEqual({ n: 1 });
    expect(await sys.tx(async (t) => (await t.one<{ n: number }>('SELECT 2 AS n'))!.n)).toBe(2);
  });

  it('#4 an emergency session may switch a provider off, and nothing else about it', async () => {
    const idp = (
      await admin.post('/api/identity-providers', {
        name: 'Emergency test IdP',
        kind: 'oidc',
        issuerUrl: 'https://idp2.corp.test',
        clientId: 'dnb2',
      })
    ).body.id;
    // At most two emergency accounts: make room, so this test always runs (it used to return early, asserting nothing).
    await h.db.query(`UPDATE users SET deleted_at = now() WHERE kind = 'break_glass' AND deleted_at IS NULL`);
    const creds = (await admin.post('/api/emergency-access', { label: 'Review 9 b' })).body;
    expect(creds?.id, JSON.stringify(creds)).toBeTruthy();
    const bg = new Client(h.app);
    await bg.get('/api/auth/session');
    await h.db.query('UPDATE users SET mfa_last_step = NULL WHERE id = $1', [creds.id]);
    expect(
      (
        await bg.post('/api/auth/emergency', {
          organization: creds.organization,
          account: creds.account,
          password: creds.password,
          code: totp(creds.totpSecret),
        })
      ).status,
    ).toBe(200);
    expect((await bg.patch(`/api/identity-providers/${idp}`, { name: 'Renamed in an emergency' })).status).toBe(403);
    expect((await bg.patch(`/api/identity-providers/${idp}`, { enabled: false })).status).toBe(200);
  });
});
