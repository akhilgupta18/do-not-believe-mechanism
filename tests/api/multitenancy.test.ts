/**
 * Multi-tenant SaaS (enterprise plan, step 3a): provisioning by the platform operator, sign-in
 * routing (organization slug / verified email domain), tenant isolation, plan quotas, per-tenant
 * request budgets and suspension.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { clearOfMinuteEnd, Client, createHarness, FakeConnector, type Harness, DEMO_DOMAIN, DEMO_PASSWORD, inviteToken } from '../helpers/harness.ts';
import { txtLookup } from '../../apps/api/src/routes/domains.ts';

const OP = 'op_'.padEnd(48, 'x');
let h: Harness;
const op = (method: string, url: string, payload?: object, token = OP) =>
  h.app.inject({ method: method as 'GET', url, payload, headers: token ? { authorization: `Bearer ${token}` } : {} });

beforeAll(async () => { process.env.DNB_PLATFORM_TOKEN = OP; h = await createHarness(); });
afterAll(async () => { delete process.env.DNB_PLATFORM_TOKEN; await h?.close(); });

/** Accept an invite URL and return a signed-in console client. */
async function acceptInvite(url: string, password = 'Correct-Horse-Battery-9') {
  const c = new Client(h.app); await c.get('/api/auth/session');
  const r = await c.post('/api/auth/accept-invite', { token: inviteToken(url), password });
  expect(r.status).toBe(200);
  return c;
}
async function login(email: string, password: string, organization?: string) {
  const c = new Client(h.app); await c.get('/api/auth/session');
  const r = await c.post('/api/auth/login', { email, password, ...(organization ? { organization } : {}) });
  return { c, r };
}

let globex: { id: string; adminInviteUrl: string; loginUrl: string };
let globexAdmin: Client;

describe('platform operator API', () => {
  it('requires the operator token', async () => {
    expect((await op('GET', '/platform/v1/tenants', undefined, '')).statusCode).toBe(401);
    expect((await op('GET', '/platform/v1/tenants', undefined, 'Bearer nope'.padEnd(48, 'y'))).statusCode).toBe(401);
  });

  it('creates a tenant with a verified domain and a one-time admin invitation (no default password)', async () => {
    const r = await op('POST', '/platform/v1/tenants', { name: 'Globex', slug: 'globex', adminEmail: 'root@globex.test', domains: ['globex.test'], domainsVerified: true, quotas: { maxUsers: 3 } });
    expect(r.statusCode).toBe(201);
    globex = r.json();
    expect(globex.loginUrl).toMatch(/\/login\?org=globex$/);
    globexAdmin = await acceptInvite(globex.adminInviteUrl);
    const s = await globexAdmin.get('/api/auth/session');
    expect(s.body.tenant).toMatchObject({ slug: 'globex', name: 'Globex' });
    expect(s.body.user.roles).toContain('super_admin');
    // Audit: the tenant can see what its provider did.
    const audit = await globexAdmin.get('/api/audit?action=tenant.created');
    expect(audit.body.items[0]).toMatchObject({ actor_label: 'platform operator' });
  });

  it('validates slugs and refuses duplicates and domains verified elsewhere', async () => {
    expect((await op('POST', '/platform/v1/tenants', { name: 'X', slug: 'globex', adminEmail: 'a@x.test' })).statusCode).toBe(409);
    expect((await op('POST', '/platform/v1/tenants', { name: 'X', slug: 'admin', adminEmail: 'a@x.test' })).statusCode).toBe(400);
    expect((await op('POST', '/platform/v1/tenants', { name: 'X', slug: 'Bad_Slug!', adminEmail: 'a@x.test' })).statusCode).toBe(400);
    expect((await op('POST', '/platform/v1/tenants', { name: 'X', slug: 'thief', adminEmail: 'a@x.test', domains: ['globex.test'], domainsVerified: true })).statusCode).toBe(409);
  });

  it('lists tenants with usage', async () => {
    const items = (await op('GET', '/platform/v1/tenants')).json().items;
    expect(items.find((t: { slug: string }) => t.slug === 'globex')).toMatchObject({ users: 1, status: 'active', domains: [{ domain: 'globex.test', verified: true }] });
  });
});

describe('sign-in routing', () => {
  it('routes by verified email domain, or by organization slug; otherwise asks for the organization', async () => {
    expect((await h.app.inject({ method: 'GET', url: '/api/auth/providers?email=root@globex.test' })).json().organization).toMatchObject({ slug: 'globex' });
    expect((await h.app.inject({ method: 'GET', url: `/api/auth/providers?email=alice@${DEMO_DOMAIN}` })).json().organization).toMatchObject({ slug: 'demo' });
    expect((await h.app.inject({ method: 'GET', url: '/api/auth/providers?email=someone@unclaimed.test' })).json()).toMatchObject({ organizationRequired: true });
    expect((await h.app.inject({ method: 'GET', url: '/api/auth/providers?org=nope' })).json()).toMatchObject({ organizationRequired: true, organizationNotFound: true });

    expect((await login('root@globex.test', 'Correct-Horse-Battery-9')).r.status).toBe(200);
    // A user whose email domain is not claimed must name the organization.
    const inv = await globexAdmin.post('/api/users/invite', { email: 'contractor@gmail.test', displayName: 'Contractor' });
    await acceptInvite(inv.body.inviteUrl, 'Vendor-Passw0rd-1x');
    const noOrg = await login('contractor@gmail.test', 'Vendor-Passw0rd-1x');
    expect(noOrg.r.status).toBe(400);
    expect(noOrg.r.body.error.code).toBe('ORGANIZATION_REQUIRED');
    expect((await login('contractor@gmail.test', 'Vendor-Passw0rd-1x', 'globex')).r.status).toBe(200);
    // The slug never lets you into another tenant's accounts.
    expect((await login(`alice@${DEMO_DOMAIN}`, DEMO_PASSWORD, 'globex')).r.status).toBe(401);
  });
});

describe('tenant isolation (API level)', () => {
  it("one tenant's admin cannot see or touch another tenant's objects", async () => {
    const users = await globexAdmin.get('/api/users');
    expect(users.body.items.every((u: { email: string }) => !u.email.endsWith(DEMO_DOMAIN))).toBe(true);
    expect((await globexAdmin.get('/api/users/usr_alice')).status).toBe(404);
    expect((await globexAdmin.patch('/api/users/usr_alice', { status: 'disabled' })).status).toBe(404);
    expect((await globexAdmin.get('/api/apps/app_gitlab')).status).toBe(404);
    expect((await globexAdmin.post('/api/portal/apps/app_gitlab/access')).status).toBe(404);
  });
});

describe('plan quotas and per-tenant request budget', () => {
  it('enforces maxUsers on invites, SCIM and SSO JIT; maxApps on apps', async () => {
    // maxUsers = 3: root + contractor exist → one more fits.
    expect((await globexAdmin.post('/api/users/invite', { email: 'third@globex.test', displayName: 'Third' })).status).toBe(201);
    const over = await globexAdmin.post('/api/users/invite', { email: 'fourth@globex.test', displayName: 'Fourth' });
    expect(over.status).toBe(403);
    expect(over.body.error).toMatchObject({ code: 'QUOTA_EXCEEDED', details: { quota: 'maxUsers', limit: 3 } });
    const tok = (await globexAdmin.post('/api/scim-tokens', { name: 'idp' })).body.token;
    const scim = await h.app.inject({ method: 'POST', url: '/scim/v2/Users', payload: JSON.stringify({ userName: 'scim@globex.test' }), headers: { authorization: `Bearer ${tok}`, 'content-type': 'application/scim+json' } });
    expect(scim.statusCode).toBe(403);
    await op('PATCH', `/platform/v1/tenants/${globex.id}`, { quotas: { maxUsers: 100, maxApps: 1 } });
    expect((await globexAdmin.post('/api/apps', { name: 'One', appType: 'web', internalHost: 'one.globex.internal', publicAlias: 'globex-one' })).status).toBe(201);
    const two = await globexAdmin.post('/api/apps', { name: 'Two', appType: 'web', internalHost: 'two.globex.internal', publicAlias: 'globex-two' });
    expect(two.body.error).toMatchObject({ code: 'QUOTA_EXCEEDED', details: { quota: 'maxApps' } });
  });

  it('a noisy tenant hits its own request budget without affecting others', async () => {
    await op('PATCH', `/platform/v1/tenants/${globex.id}`, { quotas: { requestsPerMinute: 60 } });
    let limited = 0; await clearOfMinuteEnd();
    for (let i = 0; i < 70; i++) if ((await globexAdmin.get('/api/users')).status === 429) limited++;
    expect(limited).toBeGreaterThan(0);
    const demo = new Client(h.app); await demo.login('admin');
    expect((await demo.get('/api/users')).status).toBe(200);
    await op('PATCH', `/platform/v1/tenants/${globex.id}`, { quotas: {} });
  });
});

describe('tenant-managed email domains', () => {
  it('claims, verifies via DNS TXT, and refuses a domain verified by another tenant', async () => {
    const claim = await globexAdmin.post('/api/settings/domains', { domain: 'eu.globex.test' });
    expect(claim.status).toBe(201);
    const real = txtLookup.resolve;
    try {
      txtLookup.resolve = async () => ['unrelated'];
      expect((await globexAdmin.post('/api/settings/domains/eu.globex.test/verify')).status).toBe(400);
      txtLookup.resolve = async (name) => (name === '_dnb-verify.eu.globex.test' ? [claim.body.dnsRecord.value] : []);
      expect((await globexAdmin.post('/api/settings/domains/eu.globex.test/verify')).body).toMatchObject({ verified: true });
      // The demo tenant claims a domain already verified by Globex: it may claim, never verify.
      const demo = new Client(h.app); await demo.login('admin');
      const c2 = await demo.post('/api/settings/domains', { domain: 'globex.test' });
      txtLookup.resolve = async () => [c2.body.dnsRecord.value];
      expect((await demo.post('/api/settings/domains/globex.test/verify')).status).toBe(409);
    } finally { txtLookup.resolve = real; }
    // Subdomain routing picks the most specific verified domain.
    expect((await h.app.inject({ method: 'GET', url: '/api/auth/providers?email=x@eu.globex.test' })).json().organization.slug).toBe('globex');
  });
});

describe('suspension', () => {
  it('ends every session immediately, blocks sign-in, connectors, SCIM and agents; reactivation restores access', async () => {
    const grp = await globexAdmin.post('/api/connector-groups', { name: 'Globex DC' });
    const enroll = await globexAdmin.post(`/api/connector-groups/${grp.body.id}/enrollment-token`, { replicas: 1 });
    const fc = new FakeConnector(h.app); await fc.register(enroll.body.token);
    expect((await fc.heartbeat()).statusCode).toBe(200);
    const scimTok = (await globexAdmin.post('/api/scim-tokens', { name: 'idp2' })).body.token;

    const r = await op('PATCH', `/platform/v1/tenants/${globex.id}`, { status: 'suspended', reason: 'Unpaid invoice' });
    expect(r.json()).toMatchObject({ status: 'suspended', suspended_reason: 'Unpaid invoice' });
    expect(r.json().sessionsRevoked).toBeGreaterThan(0);

    expect((await globexAdmin.get('/api/auth/session')).body.user).toBeNull();
    const l = await login('root@globex.test', 'Correct-Horse-Battery-9');
    expect(l.r.body.error.code).toBe('TENANT_SUSPENDED');
    expect((await h.app.inject({ method: 'GET', url: '/api/auth/providers?org=globex' })).json()).toMatchObject({ suspended: true });
    expect((await fc.heartbeat()).statusCode).toBe(401);
    expect((await h.app.inject({ method: 'GET', url: '/scim/v2/Users', headers: { authorization: `Bearer ${scimTok}` } })).statusCode).toBe(401);
    // Other tenants are unaffected.
    const demo = new Client(h.app); await demo.login('alice');
    expect((await demo.get('/api/portal/apps')).status).toBe(200);

    await op('PATCH', `/platform/v1/tenants/${globex.id}`, { status: 'active' });
    expect((await login('root@globex.test', 'Correct-Horse-Battery-9')).r.status).toBe(200);
    expect((await fc.heartbeat()).statusCode).toBe(200);
  });

  it('the operator can recover admin access with a fresh invitation', async () => {
    const r = await op('POST', `/platform/v1/tenants/${globex.id}/admin-invite`, { email: 'newroot@globex.test' });
    expect(r.statusCode).toBe(201);
    const c = await acceptInvite(r.json().inviteUrl);
    expect((await c.get('/api/auth/session')).body.user.roles).toContain('super_admin');
  });
});
