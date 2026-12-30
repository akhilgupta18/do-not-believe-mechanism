/**
 * Every route with every role. Someone who isn't signed in gets nothing; an auditor changes nothing; an app owner and a
 * security admin stop where the next role begins. A new route is covered by itself: what it lets a role do shows up here.
 */
import { expect, it } from 'vitest';
import { ROUTE_DOCS, type RouteDoc } from '../../apps/api/src/lib/http.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { sampleBody } from '../helpers/sampleBody.ts';

const T = 'tnt_demo0000000000000000000000000';
const key = (r: RouteDoc) => `${r.method} ${r.url}`;
let routes: RouteDoc[] = [];
/** Ids nobody has, so that nothing changes; a real access request, because only that one can be refused to someone else. */
const IDS: Record<string, string> = {
  users: 'usr_nobody',
  groups: 'grp_none',
  apps: 'app_none',
  policies: 'pol_none',
  devices: 'dev_none',
  'connector-groups': 'cg_none',
  'access-requests': 'areq_real',
};
const ask = (c: Client, r: RouteDoc) =>
  c.req(
    r.method,
    r.url.replace(/:\w+/g, IDS[r.url.split('/')[2]!] ?? 'none'),
    r.method === 'GET' || r.method === 'DELETE' ? undefined : sampleBody(r),
  );
/** A server of its own for each role: the limits of single routes would answer for the next one. */
const server = async () => {
  const h: Harness = await createHarness({ rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6 });
  routes = [...new Map(ROUTE_DOCS.map((r) => [key(r), r])).values()].filter((r) => (r.auth ?? 'session') === 'session');
  expect(routes.length).toBeGreaterThan(200);
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1, 'usr_alice', 'security_admin', 'test')`,
    [T],
  );
  await h.db.query(
    `INSERT INTO access_requests (id, tenant_id, user_id, application_id, reason, minutes) VALUES ('areq_real', $1, 'usr_erin', 'app_payroll', 'Incident 1', 60)`,
    [T],
  );
  return h;
};
/** Where this role is refused. Any other answer (also "not found") came after the permission. */
const stopped = async (who: string) => {
  const h = await server();
  const c = new Client(h.app);
  await c.login(who);
  const out = new Set<string>();
  const unclear: string[] = [];
  for (const r of routes) {
    const a = await ask(c, r);
    const code = a.body?.error?.code as string | undefined;
    if ((a.status === 403 && code === 'FORBIDDEN') || (a.status === 404 && r.url.startsWith('/api/access-requests/')))
      out.add(key(r));
    else if (
      a.status === 429 ||
      (a.status >= 500 && !['CONNECTOR_UNAVAILABLE', 'UPSTREAM_ERROR', 'NOT_SUPPORTED'].includes(code ?? ''))
    )
      unclear.push(`${key(r)}: ${a.status} ${code}`);
    if (['/api/auth/logout', '/api/auth/password'].includes(r.url)) await c.login(who);
  }
  await h.close();
  expect(unclear).toEqual([]);
  return out;
};
const changing = (r: RouteDoc) => r.method !== 'GET';
/** Routes about the person themselves, open to everyone who is signed in. */
const own = (r: RouteDoc) => /^\/api\/(auth|portal|tunnel)\//.test(r.url);

it('nobody without a sign-in', async () => {
  const h = await server();
  const c = new Client(h.app);
  await c.get('/api/auth/session');
  const open: string[] = [];
  for (const r of routes) {
    const a = await ask(c, r);
    if (a.status !== 401) open.push(`${key(r)}: ${a.status}`);
  }
  await h.close();
  expect(open).toEqual(['POST /api/auth/logout: 200']); // signing out twice is no mistake
}, 60_000);

it('an auditor sees, and changes nothing', async () => {
  const no = await stopped('dave');
  expect(
    routes
      .filter((r) => changing(r) && !own(r) && !no.has(key(r)))
      .map(key)
      .sort(),
  ).toEqual([
    // Questions with an answer, and a tick in the setup list ("audit log looked at").
    'POST /api/audit/verify-anchor',
    'POST /api/onboarding/audit-reviewed',
    'POST /api/policies/impact',
    'POST /api/policies/simulate',
  ]);
  // "See everything": all but the help desk's work in progress (what came of it is in the audit log) and the setup list.
  expect(
    routes
      .filter((r) => !changing(r) && !own(r) && no.has(key(r)))
      .map(key)
      .sort(),
  ).toEqual([
    'GET /api/identity-checks',
    'GET /api/identity-checks/:id',
    'GET /api/onboarding',
    'GET /api/users/:id/identity-check-methods',
  ]);
}, 60_000);

it('an app owner: their apps, requests and questions; nothing about people, computers or the organization', async () => {
  const no = await stopped('carol');
  expect(
    routes
      .filter((r) => changing(r) && !own(r) && !no.has(key(r)))
      .map(key)
      .filter((k) => !/^\w+ \/api\/(apps|policies|access-reviews)(\/|$)/.test(k)),
  ).toEqual([]);
  for (const k of [
    'POST /api/access-reviews',
    'PUT /api/access-reviews/schedule',
    'POST /api/access-reviews/:id/close',
    'POST /api/access-requests/:id/approve',
    'POST /api/policies',
    'POST /api/policies/:id/approve',
    'PUT /api/apps/:id/emergency/eligible',
    'POST /api/apps/:id/emergency',
  ])
    expect(no.has(k), k).toBe(true); // the request is for an app of someone else
  for (const k of [
    'GET /api/audit/export',
    'GET /api/devices',
    'GET /api/recordings',
    'GET /api/sessions',
    'GET /api/agents',
    'GET /api/guests',
    'GET /api/approvals',
    'GET /api/settings/email',
  ])
    expect(no.has(k), k).toBe(true);
}, 60_000);

it('a security admin: everything day to day, but no settings of the organization and no way to more power', async () => {
  const no = await stopped('alice');
  expect(routes.filter((r) => r.permission === 'settings:write' && !no.has(key(r))).map(key)).toEqual([]);
  expect(
    routes
      .filter((r) => !own(r) && no.has(key(r)) && r.permission !== 'settings:write')
      .map(key)
      .sort(),
  ).toEqual([
    'DELETE /api/emergency-access/:id',
    'POST /api/access-requests/:id/end',
    'POST /api/emergency-access',
    'POST /api/emergency-access/:id/reseal',
    'POST /api/emergency-access/sessions/:id/end',
    'POST /api/identity-providers',
    'PUT /api/onboarding/organization',
  ]); // (the request isn't approved yet: nothing to end)
}, 60_000);

it('a super admin is stopped nowhere; someone without a role is stopped everywhere but at their own', async () => {
  expect([...(await stopped('admin'))]).toEqual(['POST /api/access-requests/:id/end']);
  const no = await stopped('bob');
  expect(routes.filter((r) => !own(r) && !no.has(key(r))).map(key)).toEqual([]);
}, 90_000);
