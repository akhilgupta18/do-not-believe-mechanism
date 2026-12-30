/** Guests: someone here vouches, access ends by itself, "everyone" doesn't include them, and they only ever look. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { evaluate, type AccessContext, type Policy } from '@dnb/policy';
import { resolveFederatedUser } from '../../apps/api/src/services/federation.ts';
import { guestSweep } from '../../apps/api/src/services/guests.ts';
import { Client, createHarness, DEMO_DOMAIN, FakeConnector, type Harness } from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';

const T = 'tnt_demo0000000000000000000000000';
const ORIGIN = 'http://localhost:5173';
let h: Harness;
let fc: FakeConnector;
let ada: Client;
let n = 0;
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  ada = await as('admin');
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const invite = (over: object = {}, c = ada) =>
  c.post('/api/guests', {
    email: `guest${++n}@partner.test`,
    displayName: `Guest ${n}`,
    company: 'Partner Ltd',
    applications: ['app_wiki'],
    ...over,
  });
const tokenOf = (url: string) => new URLSearchParams(new URL(url).hash.slice(1)).get('token')!;
const signIn = async (auth: SoftAuthenticator) => {
  const c = new Client(h.app);
  await c.get('/api/auth/session');
  const o = await c.post('/api/auth/passkeys/login/options');
  const r = await c.post('/api/auth/passkeys/login/verify', { response: auth.get(o.body) });
  return { c, r };
};
/** From the link to a signed-in guest with a passkey. */
const arrive = async (url: string) => {
  const auth = new SoftAuthenticator(ORIGIN);
  const c = new Client(h.app);
  await c.get('/api/auth/session');
  expect((await c.post('/api/auth/guest/accept', { token: tokenOf(url) })).status).toBe(200);
  const o = await c.post('/api/auth/passkeys/register/options');
  expect(o.status, JSON.stringify(o.body)).toBe(200);
  expect((await c.post('/api/auth/passkeys/register/verify', { response: auth.create(o.body) })).status).toBe(201);
  const s = await signIn(auth);
  expect(s.r.status).toBe(200);
  return { auth, c: s.c, first: c };
};
const guest = async (over: object = {}) => {
  const r = await invite(over);
  expect(r.status, JSON.stringify(r.body)).toBe(201);
  return { id: r.body.id as string, url: r.body.inviteUrl as string, ...(await arrive(r.body.inviteUrl)) };
};
const apps = async (c: Client) =>
  (await c.get('/api/portal/apps')).body.items as {
    id: string;
    status: string;
    requests: unknown;
    decision: { outcome: string };
  }[];

describe('the rule', () => {
  const p = (o: Partial<Policy>): Policy =>
    ({
      id: 'p',
      name: 'P',
      enabled: true,
      mode: 'enforce',
      effect: 'allow',
      priority: 100,
      subjects: { users: ['g'] },
      targets: { all: true },
      conditions: {},
      obligations: {},
      ...o,
    }) as Policy;
  const soon = new Date(Date.now() + 60_000).toISOString();
  const ctx = (
    o: { until?: string; restricted?: boolean; confirmed?: boolean } = {},
    app: object = {},
    action = 'connect',
  ) =>
    ({
      user: {
        id: 'g',
        email: 'g',
        groups: ['grp'],
        roles: ['user'],
        guest: { until: soon, restricted: true, confirmed: true, ...o },
      },
      authStrength: 'phishing_resistant',
      sessionStartedAt: new Date().toISOString(),
      device: null,
      network: { ip: '1.1.1.1' },
      riskScore: 0,
      application: {
        id: 'a',
        name: 'App',
        sensitivity: 'medium',
        published: true,
        connectorHealthy: true,
        type: 'web',
        ...app,
      },
      action,
    }) as AccessContext;
  it('"everyone" and roles give guests nothing, but still block them', () => {
    expect(evaluate([p({ subjects: { everyone: true } })], ctx()).code).toBe('NOT_ENTITLED');
    expect(evaluate([p({ subjects: { roles: ['user'] } })], ctx()).code).toBe('NOT_ENTITLED');
    expect(evaluate([p({}), p({ id: 'd', effect: 'deny', subjects: { everyone: true } })], ctx()).code).toBe(
      'EXPLICIT_DENY',
    );
    expect(evaluate([p({ subjects: { groups: ['grp'] } })], ctx()).outcome).toBe('BROWSER_ISOLATION');
  });
  it('restricted: isolated without a device, on web apps of low and medium sensitivity only', () => {
    expect(evaluate([p({})], ctx()).outcome).toBe('BROWSER_ISOLATION');
    expect(evaluate([p({})], ctx({}, { type: 'ssh' })).outcome).toBe('DENY');
    for (const sensitivity of ['high', 'critical'])
      expect(evaluate([p({})], ctx({}, { sensitivity })).outcome, sensitivity).not.toMatch(/ALLOW|ISOLATION/);
    expect(evaluate([p({ conditions: { device: 'healthy' } })], ctx()).outcome).toBe('DENY'); // what the policy itself asks for counts
    expect(evaluate([p({})], ctx({ restricted: false })).code).toBe('DEVICE_NOT_REGISTERED'); // unrestricted: like everybody else
  });
  it("ends to the second, and doesn't begin before the sponsor confirms", () => {
    expect(evaluate([p({})], ctx({ until: new Date(Date.now() - 1).toISOString() })).reasons[0]).toMatch(
      /guest access has ended/,
    );
    expect(evaluate([p({})], ctx({ until: 'nonsense' })).outcome).toBe('DENY');
    expect(evaluate([p({})], ctx({ confirmed: false })).outcome).toBe('DENY');
  });
});

describe('from the invitation to the app', () => {
  it('with a passkey: sees and opens only what was shared, read-only, and nothing else of the organization', async () => {
    const g = await guest();
    const list = await apps(g.c);
    expect(list.map((a) => a.id)).toEqual(['app_wiki']);
    expect(list[0]!.decision.outcome).toBe('BROWSER_ISOLATION');
    expect((await g.c.openApp('app_wiki')).page?.status).toBe(200);
    expect((await g.c.appReq('wiki', 'GET', '/')).status).toBe(200);
    expect((await g.c.appReq('wiki', 'POST', '/edit', { x: 1 })).status).toBe(403);
    expect((await g.c.post('/api/portal/apps/app_gitlab/access')).status).toBe(403);
    await h.db.query(`UPDATE applications SET requests_enabled = true WHERE id = 'app_grafana'`);
    expect((await apps(g.c)).map((a) => a.id)).toEqual(['app_wiki']); // not even that others exist
    expect(
      (await g.c.post('/api/portal/apps/app_grafana/requests', { reason: 'I would like to', minutes: 60 })).status,
    ).toBe(403);
    expect((await g.c.get('/api/portal/agents')).body).toEqual({ agents: [], delegations: [] });
    expect((await g.c.get('/api/users')).status).toBe(403);
    expect(
      (
        await g.c.post('/api/portal/devices', {
          name: 'Mine',
          osType: 'macos',
          osVersion: '26',
          diskEncrypted: true,
          edrRunning: true,
          firewallEnabled: true,
        })
      ).status,
    ).toBe(403);
    expect((await g.c.get('/api/portal/me')).body.guest).toMatchObject({ restricted: true });
  });

  it('the link alone opens nothing; it works again until there is a passkey, then never', async () => {
    const r = await invite();
    const token = tokenOf(r.body.inviteUrl);
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect((await c.post('/api/auth/guest/invitation', { token })).body).toMatchObject({
      organization: expect.any(String),
      providers: [],
    });
    expect((await c.post('/api/auth/accept-invite', { token, password: 'A-long-Passw0rd-1' })).status).toBe(404); // never a password
    expect((await c.post('/api/auth/guest/accept', { token })).status).toBe(200);
    expect((await c.post('/api/portal/apps/app_wiki/access')).status).toBe(403);
    await arrive(r.body.inviteUrl);
    const again = new Client(h.app);
    await again.get('/api/auth/session');
    expect((await again.post('/api/auth/guest/accept', { token })).status).toBe(404);
    expect((await c.post('/api/auth/passkeys/register/options')).status).toBe(403);
  });

  it("the link alone opens nothing either where a group's rule doesn't ask how someone signed in", async () => {
    await h.db.query(`INSERT INTO groups (id, tenant_id, name) VALUES ('grp_easy', $1, 'Easy')`, [T]);
    await h.db.query(
      `INSERT INTO policies (id, tenant_id, name, effect, priority, subjects, conditions) VALUES ('pol_easy', $1, 'Easy', 'allow', 5, '{"groups":["grp_easy"]}', '{}')`,
      [T],
    );
    await h.db.query(
      `INSERT INTO policy_bindings (tenant_id, policy_id, target_kind, target_value) VALUES ($1, 'pol_easy', 'application', 'app_wiki')`,
      [T],
    );
    try {
      const r = await invite({ applications: [], groupIds: ['grp_easy'] });
      expect(r.status, JSON.stringify(r.body)).toBe(201);
      const c = new Client(h.app);
      await c.get('/api/auth/session');
      expect((await c.post('/api/auth/guest/accept', { token: tokenOf(r.body.inviteUrl) })).status).toBe(200);
      const no = await c.post('/api/portal/apps/app_wiki/access');
      expect(no.status).toBe(403);
      expect(JSON.stringify(no.body)).toMatch(/MFA_REQUIRED/);
      const g = await arrive(r.body.inviteUrl);
      expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(201);
    } finally {
      await h.db.query(`UPDATE policies SET deleted_at = now() WHERE id = 'pol_easy'`);
      await h.db.query(`DELETE FROM policy_bindings WHERE policy_id = 'pol_easy'`);
    }
  });

  it('an access review asks about them too, and "remove" holds although they were invited by name', async () => {
    const g = await guest();
    expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(201);
    const review = (await ada.post('/api/access-reviews', { name: 'Guests', scope: { applications: ['app_wiki'] } }))
      .body.id as string;
    const item = (
      (await ada.get(`/api/access-reviews/${review}`)).body.items as { id: string; user_id: string }[]
    ).find((i) => i.user_id === g.id);
    expect(item).toBeTruthy();
    expect(
      (await ada.post(`/api/access-reviews/${review}/decisions`, { decision: 'remove', items: [item!.id] })).status,
    ).toBe(200);
    expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(403);
    expect(
      (await ada.post(`/api/access-reviews/${review}/decisions`, { decision: 'keep', items: [item!.id] })).status,
    ).toBe(200);
    expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(201);
    expect((await ada.post(`/api/access-reviews/${review}/close`, { unanswered: 'keep' })).status).toBe(200);
  });

  it("works where passwords are off (guests aren't in the organization's provider)", async () => {
    const g = await guest();
    await h.db.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled":false}'`);
    try {
      expect((await signIn(g.auth)).r.status).toBe(200);
    } finally {
      await h.db.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled":true}'`);
    }
  });

  it("provisioning doesn't see or change them, and they own no AI agent", async () => {
    const g = await guest();
    const { token } = (await ada.post('/api/scim-tokens', { name: 'Okta' })).body;
    const scim = (method: 'GET' | 'DELETE', path: string) =>
      h.app.inject({ method, url: `/scim/v2/Users${path}`, headers: { authorization: `Bearer ${token}` } });
    const all = await scim('GET', '?count=200');
    expect(all.statusCode, all.body).toBe(200);
    expect(all.body).not.toContain(g.id);
    expect((await scim('GET', `/${g.id}`)).statusCode).toBe(404);
    expect((await scim('DELETE', `/${g.id}`)).statusCode).toBe(404);
    const ag = (await ada.post('/api/agents', { name: 'Owned' })).body.id;
    expect((await ada.patch(`/api/agents/${ag}`, { ownerUserId: g.id })).status).toBe(400);
  });

  it('who may invite, whom, and to what', async () => {
    for (const who of ['carol', 'dave', 'alice']) expect((await invite({}, await as(who))).status, who).toBe(403);
    expect((await invite({ email: `alice@${DEMO_DOMAIN}` })).status).toBe(400);
    expect((await invite({ sponsorId: 'usr_nobody' })).status).toBe(400);
    for (const app of ['app_gitlab', 'app_payroll', 'app_echo', 'app_unknown'])
      expect((await invite({ applications: [app] })).status, app).toBe(400);
    const g = await guest();
    expect((await invite({ sponsorId: g.id })).status).toBe(400); // a guest vouches for nobody
    expect((await ada.put(`/api/users/${g.id}/roles`, { roles: ['auditor'] })).status).toBe(400);
    expect((await ada.patch('/api/apps/app_wiki', { ownerUserId: g.id })).status).toBe(400);
    expect(
      (await ada.get('/api/apps/app_wiki/access')).body.items.find((x: { userId: string }) => x.userId === g.id)
        .viaPolicies,
    ).toHaveLength(1);
  });
});

describe('the person who vouches', () => {
  it('confirms first: no link and no sign-in before', async () => {
    const r = await invite({ sponsorId: 'usr_alice' });
    expect(r.body).toMatchObject({ waitingFor: `alice@${DEMO_DOMAIN}`, inviteUrl: null });
    expect((await ada.post(`/api/guests/${r.body.id}/reinvite`)).status).toBe(409);
    const bob = await as('bob');
    expect((await bob.post(`/api/portal/guests/${r.body.id}/confirm`)).status).toBe(403); // password only
    const erin = await as('erin');
    expect((await erin.post(`/api/portal/guests/${r.body.id}/confirm`)).status).toBe(404);
    const alice = await as('alice');
    expect((await alice.get('/api/portal/guests')).body.items).toMatchObject([{ id: r.body.id, confirmed_at: null }]);
    const ok = await alice.post(`/api/portal/guests/${r.body.id}/confirm`);
    expect(ok.status).toBe(200);
    await arrive(ok.body.inviteUrl);
    expect((await alice.post(`/api/portal/guests/${r.body.id}/extend`, { days: 91 })).status).toBe(400);
    expect((await alice.post(`/api/portal/guests/${r.body.id}/extend`, { days: 60 })).status).toBe(200);
    // Extending never takes away: an administrator gave a year, the sponsor clicks "30 days".
    expect((await ada.patch(`/api/guests/${r.body.id}`, { days: 365 })).status).toBe(200);
    const kept = await alice.post(`/api/portal/guests/${r.body.id}/extend`, { days: 30 });
    expect(kept.status).toBe(200);
    expect(Date.parse(kept.body.expiresAt) - Date.now()).toBeGreaterThan(364 * 864e5);
    expect((await ada.patch(`/api/guests/${r.body.id}`, { days: 60 })).status).toBe(200); // an administrator can shorten it
    const left = (await h.db.one<{ g: Date; p: Date }>(
      `SELECT u.guest_expires_at AS g, p.expires_at AS p FROM users u JOIN policies p ON p.created_by = 'guest:' || u.id WHERE u.id = $1`,
      [r.body.id],
    ))!;
    expect(new Date(left.p).getTime()).toBe(new Date(left.g).getTime());
    expect(new Date(left.g).getTime() - Date.now()).toBeGreaterThan(59 * 864e5);
  });

  it("when they leave, their guests' access ends; another one has to confirm", async () => {
    const r = await invite({ sponsorId: 'usr_erin' });
    const erin = await as('erin');
    const g = await arrive((await erin.post(`/api/portal/guests/${r.body.id}/confirm`)).body.inviteUrl);
    expect(await apps(g.c)).toHaveLength(1);
    expect((await ada.patch(`/api/guests/${r.body.id}`, { sponsorId: 'usr_alice' })).status).toBe(200);
    expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(403);
    expect((await (await as('alice')).post(`/api/portal/guests/${r.body.id}/confirm`)).body).toEqual({
      ok: true,
      inviteUrl: null,
      emailed: false,
    });
    expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(201);
    expect((await ada.patch(`/api/guests/${r.body.id}`, { sponsorId: 'usr_admin' })).status).toBe(200);
    expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(201); // naming yourself is vouching
    await h.db.query(`UPDATE users SET guest_sponsor_id = 'usr_erin' WHERE id = $1`, [r.body.id]);
    await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_erin'`);
    await guestSweep(h.app.deps);
    await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_erin'`);
    expect((await g.c.get('/api/portal/apps')).status).toBe(401);
    expect(
      await h.db.one(`SELECT reason FROM audit_events WHERE action = 'guest.ended' AND target_id = $1`, [r.body.id]),
    ).toEqual({ reason: expect.stringMatching(/no longer has an active account/) });
  });
});

describe('the end', () => {
  it('comes by itself, also for an open app; extended, the same passkey works again', async () => {
    const g = await guest();
    expect((await g.c.openApp('app_wiki')).page?.status).toBe(200);
    await h.db.query(`UPDATE users SET guest_expires_at = now() - interval '1 second' WHERE id = $1`, [g.id]);
    expect((await g.c.appReq('wiki', 'GET', '/')).status).not.toBe(200);
    expect((await g.c.post('/api/portal/apps/app_wiki/access')).status).toBe(403); // before any sweep
    await guestSweep(h.app.deps);
    expect((await signIn(g.auth)).r.status).toBe(401);
    expect((await ada.patch(`/api/users/${g.id}`, { status: 'active' })).status).toBe(409);
    expect((await ada.patch(`/api/guests/${g.id}`, { days: 10 })).status).toBe(200);
    const back = await signIn(g.auth);
    expect(back.r.status).toBe(200);
    expect((await back.c.post('/api/portal/apps/app_wiki/access')).status).toBe(201);
    expect((await ada.post(`/api/guests/${g.id}/end`)).status).toBe(200);
    expect((await back.c.get('/api/portal/apps')).status).toBe(401);
  });
  it("an account an administrator disabled for another reason doesn't come back by extending it", async () => {
    const g = await guest();
    expect((await ada.patch(`/api/users/${g.id}`, { status: 'disabled' })).status).toBe(200);
    expect((await ada.patch(`/api/guests/${g.id}`, { days: 10 })).body.error.details.reason).toBe('DISABLED_BY_ADMIN');
    expect((await signIn(g.auth)).r.status).toBe(401);
  });
  it('invited again after losing the phone: the old passkey is gone', async () => {
    const g = await guest();
    const r = await ada.post(`/api/guests/${g.id}/reinvite`);
    expect(r.status).toBe(200);
    expect((await signIn(g.auth)).r.status).toBe(401);
    expect((await g.c.get('/api/portal/apps')).status).toBe(401);
    await arrive(r.body.inviteUrl);
  });
});

describe("a partner's identity provider", () => {
  const idp = (id: string, forGuests: boolean) =>
    h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, claim_mappings, group_mappings, allowed_domains, for_guests) VALUES ($1,$2,$1,'oidc',true,$3,'x','{}','[]',$4,$5)`,
      [id, T, `https://${id}.test`, forGuests ? ['partner.test'] : [], forGuests],
    );
  const sso = (id: string, email: string, subject = email) =>
    resolveFederatedUser(h.app.deps, {
      idp: { id, tenant_id: T, name: id },
      subject,
      email,
      name: 'X',
      emailVerified: true,
      mappedGroups: [],
    });
  it("signs in invited guests, creates nobody, and can't speak for the organization's people (nor the other way round)", async () => {
    await idp('idp_partner', true);
    await idp('idp_ours', false);
    const r = await invite();
    const email = (await h.db.one<{ email: string }>(`SELECT email FROM users WHERE id = $1`, [r.body.id]))!.email;
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    expect((await c.post('/api/auth/guest/invitation', { token: tokenOf(r.body.inviteUrl) })).body.providers).toEqual([
      { name: 'idp_partner', startUrl: '/api/auth/oidc/idp_partner/start' },
    ]);
    await expect(sso('idp_ours', email)).rejects.toThrow(/Guests sign in/);
    await expect(sso('idp_partner', 'stranger@partner.test')).rejects.toThrow(/invited guests only/);
    await expect(sso('idp_partner', `alice@${DEMO_DOMAIN}`)).rejects.toThrow(/invited guests only/);
    expect(await sso('idp_partner', email)).toEqual({ id: r.body.id, status: 'active' });
    await h.db.query(`UPDATE users SET idp_id = 'idp_partner', external_id = 'alice-there' WHERE id = 'usr_alice'`);
    await expect(sso('idp_partner', 'x@partner.test', 'alice-there')).rejects.toThrow(/invited guests only/);
    await h.db.query(`UPDATE users SET idp_id = NULL, external_id = NULL WHERE id = 'usr_alice'`);
    const waiting = await invite({ sponsorId: 'usr_alice' });
    const w = (await h.db.one<{ email: string }>(`SELECT email FROM users WHERE id = $1`, [waiting.body.id]))!.email;
    await expect(sso('idp_partner', w)).rejects.toThrow(/not active/);
    await h.db.query(`UPDATE users SET guest_expires_at = now() WHERE id = $1`, [r.body.id]);
    await expect(sso('idp_partner', email)).rejects.toThrow(/not active/);
  });
  it("is no way in for the organization's own people: the last provider of ours can't become one, and it doesn't replace passwords", async () => {
    await h.db.query(`UPDATE identity_providers SET enabled = false WHERE tenant_id = $1`, [T]);
    await idp('idp_only', false);
    await idp('idp_theirs', true);
    await h.db.query(`UPDATE users SET idp_id = 'idp_only', external_id = 'ada-there' WHERE id = 'usr_admin'`);
    const local = (on: boolean) =>
      h.db.query(`UPDATE tenants SET settings = settings || jsonb_build_object('localLoginEnabled', $1::boolean)`, [
        on,
      ]);
    expect((await ada.get('/api/auth/sso-link')).body.providers.map((x: { id: string }) => x.id)).toEqual(['idp_only']);
    await local(false);
    try {
      const r = await ada.patch('/api/identity-providers/idp_only', { forGuests: true });
      expect(r.status, JSON.stringify(r.body)).toBe(409);
      expect(await h.db.one(`SELECT for_guests FROM identity_providers WHERE id = 'idp_only'`)).toEqual({
        for_guests: false,
      });
    } finally {
      await local(true);
    }
    const ok = await ada.patch('/api/identity-providers/idp_only', { forGuests: true });
    expect(ok.status, JSON.stringify(ok.body)).toBe(200); // passwords are a way in
    const off = await ada.patch('/api/settings', { localLoginEnabled: false });
    expect(off.status).toBe(400);
    expect(off.body.error.message).toMatch(/Enable and test an identity provider/);
    await h.db.query(`UPDATE users SET idp_id = NULL, external_id = NULL WHERE id = 'usr_admin'`);
  });
});
