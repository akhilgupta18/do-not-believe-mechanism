/**
 * Fresh full review 2026-12-18: every finding has a test here (the database-role ones are in rls.test.ts).
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { resolveFederatedUser } from '../../apps/api/src/services/federation.ts';
import { createTenant } from '../../apps/api/src/services/tenant.ts';
import { domainRecheckSweep, DOMAIN_GRACE_DAYS, txtLookup } from '../../apps/api/src/routes/domains.ts';
import { loadConfig } from '../../apps/api/src/config.ts';
import { REFUSALS_PER_MINUTE } from '../../apps/api/src/app.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let admin: Client;
const audits = (action: string) =>
  h.db.query<{ actor_label: string | null; result: string; reason: string | null; details: Record<string, unknown> }>(
    `SELECT actor_label, result, reason, details FROM audit_events WHERE tenant_id = $1 AND action = $2 ORDER BY seq`,
    [T, action],
  );
const grant = (userId: string, role: string) =>
  asOwner(h.db, (t) =>
    t.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, [
      T,
      userId,
      role,
    ]),
  );

beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  await h?.close();
});

describe('lasting access needs a fresh strong sign-in, and never an emergency session', () => {
  let emergency: Client;
  beforeAll(async () => {
    const c = (await admin.post('/api/emergency-access', { label: 'Review 18' })).body as {
      id: string;
      organization: string;
      account: string;
      password: string;
      totpSecret: string;
    };
    emergency = new Client(h.app);
    await emergency.get('/api/auth/session');
    const r = await emergency.post('/api/auth/emergency', {
      organization: c.organization,
      account: c.account,
      password: c.password,
      code: totp(c.totpSecret),
    });
    expect(r.status).toBe(200);
  });
  it("an emergency session can't add a SIEM destination, a device integration or a new app signing secret", async () => {
    const tries = [
      await emergency.post('/api/audit/sinks', { name: 'Exfil', url: 'https://siem.example.com/in' }),
      await emergency.post('/api/integrations', { name: 'Fake MDM', kind: 'mdm' }),
      await emergency.post('/api/apps/app_wiki/rotate-secret', {}),
    ];
    for (const r of tries) expect(r.status, JSON.stringify(r.body)).toBe(403);
  });
  it("a password-only session of a security admin can't add them either", async () => {
    await grant('usr_bob', 'security_admin'); // bob has no authenticator: his sessions are password-only
    const bob = new Client(h.app);
    await bob.login('bob');
    expect(
      (await bob.post('/api/audit/sinks', { name: 'Exfil', url: 'https://siem.example.com/in' })).body.error.code,
    ).toBe('REAUTH_REQUIRED');
    expect((await bob.post('/api/integrations', { name: 'Fake MDM', kind: 'mdm' })).body.error.code).toBe(
      'REAUTH_REQUIRED',
    );
    // ...and the refusals are in the audit log, with the route and the reason.
    const refused = (await audits('access.refused')).filter((e) => e.actor_label === `bob@${DEMO_DOMAIN}`);
    expect(refused.map((e) => e.details.route)).toEqual(
      expect.arrayContaining(['/api/audit/sinks', '/api/integrations']),
    );
    expect(refused.every((e) => e.details.code === 'REAUTH_REQUIRED' && e.result === 'denied')).toBe(true);
  });
  it('with a recent MFA sign-in it works', async () => {
    expect((await admin.post('/api/integrations', { name: 'Real MDM', kind: 'mdm' })).status).toBe(201);
  });
});

describe('the audit log records refused actions (at most a few per minute and session)', () => {
  it('a person without the permission: one event per refusal, capped', async () => {
    const alice = new Client(h.app);
    await alice.login('alice');
    // The limit counts by clock minute: all of it must fall into one.
    const left = 60_000 - (Date.now() % 60_000);
    if (left < 10_000) await new Promise((r) => setTimeout(r, left + 50));
    for (let i = 0; i < REFUSALS_PER_MINUTE + 5; i++) expect((await alice.get('/api/users')).status).toBe(403);
    const mine = (await audits('access.refused')).filter((e) => e.actor_label === `alice@${DEMO_DOMAIN}`);
    expect(mine).toHaveLength(REFUSALS_PER_MINUTE);
    expect(mine[0]!.details).toMatchObject({
      code: 'FORBIDDEN',
      method: 'GET',
      route: '/api/users',
      required: ['users:read'],
    });
  }, 30_000);
  it('a refused CSRF token of a signed-in person is recorded too', async () => {
    const dave = new Client(h.app);
    await dave.login('dave');
    const r = await dave.req('POST', '/api/onboarding/audit-reviewed', {}, { 'x-csrf-token': 'not-the-token' });
    expect(r.status).toBe(403);
    expect(
      (await audits('access.refused')).some(
        (e) => e.actor_label === `dave@${DEMO_DOMAIN}` && e.details.code === 'CSRF_FAILED',
      ),
    ).toBe(true);
  });
});

describe('agents revoking their own tokens are audited', () => {
  it('POST /oauth2/revoke', async () => {
    const ag = (await admin.post('/api/agents', { name: 'Revoker', requireDpop: false })).body as {
      credential: { clientId: string; clientSecret: string };
    };
    const basic = `Basic ${Buffer.from(`${ag.credential.clientId}:${ag.credential.clientSecret}`).toString('base64')}`;
    const tok = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded' },
      payload: 'grant_type=client_credentials',
    });
    const token = tok.json().access_token as string;
    const rv = await h.app.inject({
      method: 'POST',
      url: '/oauth2/revoke',
      headers: { authorization: basic, 'content-type': 'application/x-www-form-urlencoded' },
      payload: `token=${encodeURIComponent(token)}`,
    });
    expect(rv.statusCode).toBe(200);
    expect((await audits('agent.token_revoked')).at(-1)).toMatchObject({ actor_label: 'Revoker', result: 'success' });
  });
});

describe('Google sign-in: linking by email follows the domain rules', () => {
  beforeAll(async () => {
    await asOwner(h.db, async (t) => {
      await t.query(
        `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_g18', $1, 'Google', 'oidc', true, 'https://accounts.google.com', 'x')`,
        [T],
      );
      await t.query(
        `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at) VALUES ($1, 'corp18.example', 't', now())`,
        [T],
      );
      await t.query(
        `INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ('usr_inv18', $1, 'new.hire@corp18.example', 'New Hire', 'invited', 'h18', now() + interval '1 day')`,
        [T],
      );
      await t.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1, 'usr_inv18', 'user')`, [
        T,
      ]);
    });
  });
  const link = (hd?: string) =>
    resolveFederatedUser(h.app.deps, {
      idp: { id: 'idp_g18', tenant_id: T, name: 'Google' },
      subject: `g-${hd ?? 'none'}`,
      email: 'new.hire@corp18.example',
      name: 'x',
      emailVerified: true,
      mappedGroups: [],
      ...(hd ? { hostedDomain: hd } : {}),
    });
  it("a consumer Google account (no Workspace hd) can't take over the invitation", async () => {
    await expect(link()).rejects.toThrow(/Google Workspace/);
    expect((await h.db.one<{ status: string }>(`SELECT status FROM users WHERE id = 'usr_inv18'`))!.status).toBe(
      'invited',
    );
  });
  it('the Workspace account of that domain links', async () => {
    expect((await link('corp18.example')).id).toBe('usr_inv18');
  });
});

describe('identity providers: the sign-in-strength claim is a trust setting', () => {
  it('a security admin may not change which claim decides MFA', async () => {
    await asOwner(h.db, (t) =>
      t.query(
        `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id) VALUES ('idp_m18', $1, 'Okta', 'oidc', false, 'https://okta18.example', 'x')`,
        [T],
      ),
    );
    await grant('usr_carol', 'security_admin');
    const carol = new Client(h.app);
    await carol.login('carol');
    const r = await carol.patch('/api/identity-providers/idp_m18', { claimMappings: { mfa: 'name' } });
    expect(r.status).toBe(403);
    expect(r.body.error.message).toMatch(/sign-in-strength claim/);
    // Renaming the organization through onboarding: a super admin's change too.
    expect((await carol.put('/api/onboarding/organization', { name: 'Renamed by a security admin' })).status).toBe(403);
    expect((await admin.put('/api/onboarding/organization', { name: 'Acme Corp (demo)' })).status).toBe(200);
  });
});

describe('settings: the support contact goes into emails, so no web addresses', () => {
  it('refuses a link, accepts an address', async () => {
    expect((await admin.patch('/api/settings', { supportContact: 'https://evil.example/reset' })).status).toBe(400);
    expect((await admin.patch('/api/settings', { supportContact: 'www.evil.example' })).status).toBe(400);
    // Any domain: mail programs link bare names too, whatever the ending.
    expect((await admin.patch('/api/settings', { supportContact: 'IT desk: evil.ru/login' })).status).toBe(400);
    expect((await admin.patch('/api/settings', { supportContact: 'reset at acme-help.example' })).status).toBe(400);
    expect((await admin.patch('/api/settings', { supportContact: 'reset at помощь.рф' })).status).toBe(400);
    expect((await admin.patch('/api/settings', { supportContact: 'J. Smith, room 4.12, ext. 100' })).status).toBe(200);
    expect((await admin.patch('/api/settings', { supportContact: 'it-help@acme.example or +1 555 0100' })).status).toBe(
      200,
    );
  });
});

describe('the portal lists only apps a person can open or ask for', () => {
  it('erin (contractor) sees no app she can neither open nor request', async () => {
    const erin = new Client(h.app);
    await erin.login('erin');
    const items = (await erin.get('/api/portal/apps')).body.items as {
      id: string;
      entitled: boolean;
      requests: unknown;
    }[];
    expect(items.every((a) => a.entitled || a.requests)).toBe(true);
    expect(items.some((a) => a.id === 'app_payroll')).toBe(false);
  });
});

describe('version information belongs to the organization that runs the installation', () => {
  it("another organization's super admin gets nothing", async () => {
    const t = await createTenant(h.db, {
      name: 'Other18',
      slug: 'other18',
      adminEmail: 'root@other18.example',
      actor: 'test',
    });
    await asOwner(h.db, (x) =>
      x.query(
        `UPDATE users SET status = 'active', password_hash = (SELECT password_hash FROM users WHERE id = 'usr_admin'), invite_token_hash = NULL WHERE id = $1`,
        [t.userId],
      ),
    );
    const other = new Client(h.app);
    await other.get('/api/auth/session');
    expect(
      (
        await other.post('/api/auth/login', {
          email: 'root@other18.example',
          password: 'demo-only-Passw0rd!',
          organization: 'other18',
        })
      ).status,
    ).toBe(200);
    expect((await other.get('/api/updates')).status).toBe(404);
    expect((await other.get('/api/overview')).body).toMatchObject({ backup: null, updates: null }); // the overview, too (it looked in the caller's own scope)
    expect((await other.post('/api/updates/import', { file: '{}' })).status).toBe(404);
    expect((await admin.get('/api/updates')).status).toBe(200);
  });
});

describe('verified email domains are checked again', () => {
  it('a missing record is reported, and after the grace period the domain stops counting', async () => {
    const real = txtLookup.resolve;
    txtLookup.resolve = async () => [];
    try {
      await asOwner(h.db, async (t) => {
        await t.query(
          `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at, verified_by) VALUES ($1, 'lapsed18.example', 'tok', now(), 'usr_admin'), ($1, 'operator18.example', 'tok2', now(), 'platform operator')`,
          [T],
        );
      });
      await domainRecheckSweep(h.app.deps);
      expect(
        (await audits('tenant.domain_record_missing')).filter((e) => e.reason?.includes('lapsed18.example')),
      ).toHaveLength(1);
      await asOwner(h.db, (t) =>
        t.query(
          `UPDATE tenant_domains SET last_checked_at = now() - interval '2 days', missing_since = now() - make_interval(days => $1) WHERE domain = 'lapsed18.example'`,
          [DOMAIN_GRACE_DAYS + 1],
        ),
      );
      await domainRecheckSweep(h.app.deps);
      const rows = await asOwner(h.db, (t) =>
        t.query<{ domain: string; verified: boolean }>(
          `SELECT domain, verified_at IS NOT NULL AS verified FROM tenant_domains WHERE domain LIKE '%18.example' ORDER BY domain`,
        ),
      );
      expect(rows).toEqual([
        { domain: 'corp18.example', verified: true },
        { domain: 'lapsed18.example', verified: false },
        { domain: 'operator18.example', verified: true },
      ]);
      expect(await audits('tenant.domain_unverified')).toHaveLength(1);
      // Back: the next check clears the marker.
      txtLookup.resolve = async () => ['dnb-domain-verification=t'];
      await asOwner(h.db, (t) =>
        t.query(
          `UPDATE tenant_domains SET last_checked_at = NULL, missing_since = now() WHERE domain = 'corp18.example'`,
        ),
      );
      await domainRecheckSweep(h.app.deps);
      expect(
        (await asOwner(h.db, (t) =>
          t.one<{ m: Date | null }>(`SELECT missing_since AS m FROM tenant_domains WHERE domain = 'corp18.example'`),
        ))!.m,
      ).toBeNull();
    } finally {
      txtLookup.resolve = real;
    }
  });

  it('DNS that does not answer counts for nothing (no alert, not counted toward the grace period)', async () => {
    const real = txtLookup.resolve;
    txtLookup.resolve = async (_n, o) => (o?.strict ? null : []);
    try {
      await asOwner(h.db, (t) =>
        t.query(
          `INSERT INTO tenant_domains (tenant_id, domain, verification_token, verified_at, verified_by) VALUES ($1, 'outage18.example', 'tok3', now(), 'usr_admin')`,
          [T],
        ),
      );
      const before = (await audits('tenant.domain_record_missing')).length;
      await domainRecheckSweep(h.app.deps);
      expect(await audits('tenant.domain_record_missing')).toHaveLength(before);
      const row = await asOwner(h.db, (t) =>
        t.one<{ checked: Date | null; missing: Date | null }>(
          `SELECT last_checked_at AS checked, missing_since AS missing FROM tenant_domains WHERE domain = 'outage18.example'`,
        ),
      );
      expect(row).toEqual({ checked: null, missing: null }); // asked again on the next run
      // Kept failing for the whole grace period (whoever holds the domain controls its DNS): now it counts as missing.
      await asOwner(h.db, (t) =>
        t.query(
          `UPDATE tenant_domains SET verified_at = now() - make_interval(days => $1) WHERE domain = 'outage18.example'`,
          [DOMAIN_GRACE_DAYS + 1],
        ),
      );
      await domainRecheckSweep(h.app.deps);
      expect(
        (await audits('tenant.domain_record_missing')).filter((e) => e.reason?.includes('outage18.example')),
      ).toHaveLength(1);
    } finally {
      txtLookup.resolve = real;
    }
  });
});

describe('the TXT lookup tells "no such record" from "DNS did not answer"', () => {
  it('against a real DNS server: a record, no such name, a failing server', async () => {
    const { createSocket } = await import('node:dgram');
    // Answers by the first label: "has" → a TXT record, "none" → NXDOMAIN, anything else → SERVFAIL.
    const dns = createSocket('udp4');
    dns.on('message', (q, from) => {
      let i = 12;
      const labels: string[] = [];
      while (q[i]) {
        labels.push(q.subarray(i + 1, i + 1 + q[i]!).toString());
        i += q[i]! + 1;
      }
      const question = q.subarray(12, i + 5);
      const rcode = labels[0] === 'has' ? 0 : labels[0] === 'none' ? 3 : 2;
      const head = Buffer.from([q[0]!, q[1]!, 0x81, 0x80 | rcode, 0, 1, 0, rcode === 0 ? 1 : 0, 0, 0, 0, 0]);
      const txt = Buffer.from('dnb-domain-verification=tok');
      const answer =
        rcode === 0
          ? Buffer.concat([Buffer.from([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 60, 0, txt.length + 1, txt.length]), txt])
          : Buffer.alloc(0);
      dns.send(Buffer.concat([head, question, answer]), from.port, from.address);
    });
    await new Promise<void>((r) => dns.bind(0, '127.0.0.1', () => r()));
    txtLookup.servers = [`127.0.0.1:${dns.address().port}`];
    try {
      expect(await txtLookup.resolve('has.example', { strict: true })).toEqual(['dnb-domain-verification=tok']);
      expect(await txtLookup.resolve('none.example', { strict: true })).toEqual([]); // an answer: there is none
      expect(await txtLookup.resolve('broken.example', { strict: true })).toBeNull(); // no answer: counts for nothing
      expect(await txtLookup.resolve('broken.example')).toEqual([]); // verifying by hand: just "not found"
    } finally {
      txtLookup.servers = undefined;
      dns.close();
    }
  });
});

describe('demo mode does not switch itself on behind a real address', () => {
  it('only for a local PUBLIC_URL, unless asked for', () => {
    const was = { ...process.env };
    try {
      process.env.NODE_ENV = 'development';
      delete process.env.DNB_DEMO_MODE;
      process.env.PUBLIC_URL = 'https://access.example.com';
      expect(loadConfig().demoMode).toBe(false);
      process.env.PUBLIC_URL = 'http://localhost:8080';
      expect(loadConfig().demoMode).toBe(true);
      process.env.PUBLIC_URL = 'https://access.example.com';
      process.env.DNB_DEMO_MODE = 'true';
      expect(loadConfig().demoMode).toBe(true);
    } finally {
      process.env = was;
    }
  });
});
