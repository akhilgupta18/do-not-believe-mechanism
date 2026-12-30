/**
 * Cross-tenant IDOR sweep (enterprise plan, step 3c).
 *
 * A super admin of tenant B calls EVERY parameterised API route with REAL identifiers of tenant A's
 * objects, with an empty body and with a schema-valid body generated from the route's own zod schema.
 * It passes only if (1) a digest of all of tenant A's rows is unchanged and (2) no response contains
 * tenant A data (emails, internal hostnames). New routes are covered automatically: one whose parameters have no
 * tenant A object here fails the test, instead of passing on the 404 of a made-up id.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  Client,
  createHarness,
  enrollmentCode,
  FakeConnector,
  type Harness,
  DEMO_DOMAIN,
  inviteToken,
} from '../helpers/harness.ts';
import { sampleBody } from '../helpers/sampleBody.ts';
import { ROUTE_DOCS } from '../../apps/api/src/lib/http.ts';

const OP = 'op_'.padEnd(48, 's');
const A = 'tnt_demo0000000000000000000000000';
let h: Harness;
let b: Client;
let emergencyA = '';
let checksA = { second: '', email: '', device: '' };

/** Minimal value satisfying a JSON schema (best effort: enough to pass most validators). */
function sample(s: any, depth = 0): unknown {
  if (!s || depth > 6) return undefined;
  if (s.enum) return s.enum[0];
  if (s.const !== undefined) return s.const;
  const opt = s.anyOf ?? s.oneOf;
  if (opt) return sample(opt.find((o: any) => o.type !== 'null') ?? opt[0], depth + 1);
  if (s.allOf) return sample(s.allOf[0], depth + 1);
  const type = Array.isArray(s.type) ? s.type.find((t: string) => t !== 'null') : s.type;
  switch (type) {
    case 'string':
      if (s.format === 'email') return 'sweep@globex.test';
      if (s.format === 'uri' || s.format === 'url') return 'https://sweep.example.com';
      return 'sweep'.padEnd(Math.max(s.minLength ?? 1, 5), 'x').slice(0, s.maxLength ?? 64);
    case 'number':
    case 'integer':
      return s.minimum ?? (s.exclusiveMinimum !== undefined ? s.exclusiveMinimum + 1 : 1);
    case 'boolean':
      return true;
    case 'array':
      return Array.from({ length: s.minItems ?? 0 }, () => sample(s.items, depth + 1));
    case 'object': {
      const o: Record<string, unknown> = {};
      for (const k of s.required ?? []) o[k] = sample(s.properties?.[k], depth + 1);
      return o;
    }
    default:
      return undefined;
  }
}

const HASH = 'a'.repeat(64);
const ENTRY = { kind: 'scheduled job', path: '/etc/cron.d/new', sha256: HASH };
async function digestA() {
  const tables = await h.db.query<{ table_name: string }>(
    `SELECT DISTINCT c.table_name FROM information_schema.columns c JOIN pg_class k ON k.relname = c.table_name AND k.relkind IN ('r', 'p') AND NOT k.relispartition WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id' ORDER BY 1`,
  );
  const out: Record<string, string> = {};
  for (const { table_name: t } of tables) {
    const r = await h.db.one<{ d: string | null; n: number }>(
      `SELECT md5(string_agg(x::text, '|' ORDER BY x::text)) AS d, count(*)::int AS n FROM ${t} x WHERE tenant_id = $1`,
      [A],
    );
    out[t] = `${r?.n}:${r?.d}`;
  }
  return out;
}

beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness();
  // Tenant A fixtures for every resource type.
  const fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  const admin = new Client(h.app);
  await admin.login('admin');
  await admin.post('/api/scim-tokens', { name: 'A scim' });
  await admin.post('/api/integrations', { name: 'A edr', kind: 'edr' });
  await h.db.query(
    `INSERT INTO signal_integrations (id, tenant_id, name, kind, provider, region, client_id, secret_enc, next_sync_at) VALUES ('intg_a', $1, 'A Falcon', 'edr', 'crowdstrike', 'eu-1', 'x', 'x', now() + interval '1 year')`,
    [A],
  );
  await admin.post('/api/settings/domains', { domain: 'a-only.test' });
  const agent = await admin.post('/api/agents', { name: 'A agent' });
  expect(agent.status).toBe(201);
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, claim_mappings, group_mappings) VALUES ('idp_a000000000000000000000000000000', $1, 'A IdP', 'oidc', false, '{}', '[]')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO audit_sinks (id, tenant_id, name, format, url, signing_secret_enc, enabled) VALUES ('snk_a', $1, 'A SIEM', 'json', 'https://siem.a.test', 'x', false)`,
    [A],
  );
  await h.db.query(
    `INSERT INTO alert_channels (id, tenant_id, kind, name, webhook_host, webhook_url_enc, categories) VALUES ('alc_a', $1, 'slack', 'A channel', 'a.test', 'x', '{emergency}')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ('risk_a', $1, 'usr_alice', 'test', 'low', 'A risk', 'platform')`,
    [A],
  );
  await h.db.query(`INSERT INTO bad_files (tenant_id, sha256, label) VALUES ($1, $2, 'A bad file')`, [A, HASH]);
  await h.db.query(
    `INSERT INTO approved_startup_entries (tenant_id, id, path, sha256, kind) VALUES ($1, 'sua_a', '/etc/cron.d/a', $2, 'scheduled job')`,
    [A, HASH],
  );
  await h.db.query(`UPDATE devices SET health = $2 WHERE tenant_id = $1 AND id = 'dev_alice_mbp'`, [
    A,
    JSON.stringify({ startupEntries: { added: [ENTRY] } }),
  ]);
  const alice = new Client(h.app);
  await alice.login('alice');
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  await alice.post('/api/portal/apps/app_gitlab/access');
  expect(
    (
      await alice.post('/api/portal/delegations', {
        agentId: agent.body.id,
        applications: ['app_gitlab'],
        actions: ['read'],
      })
    ).status,
  ).toBe(201);
  expect((await enrollmentCode(alice)).status).toBe(201);
  await h.db.query(
    `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, transports, name) VALUES ('pk_a', $1, 'usr_alice', 'cred-a', 'x', 0, '{}', 'A key')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO agent_approvals (id, tenant_id, agent_id, delegation_id, user_id, application_id, what, hash, expires_at) SELECT 'aap_a', tenant_id, agent_id, id, user_id, 'app_gitlab', 'POST /', 'x', now() + interval '1 hour' FROM agent_delegations WHERE tenant_id = $1 LIMIT 1`,
    [A],
  );
  // Tenant B: a super admin with every permission (so authorization never short-circuits the test).
  const t = await h.app.inject({
    method: 'POST',
    url: '/platform/v1/tenants',
    payload: { name: 'Globex', slug: 'globex', adminEmail: 'root@globex.test' },
    headers: { authorization: `Bearer ${OP}` },
  });
  b = new Client(h.app);
  await b.get('/api/auth/session');
  expect(
    (
      await b.post('/api/auth/accept-invite', {
        token: inviteToken(t.json().adminInviteUrl),
        password: 'Sweep-Passw0rd-123',
      })
    ).status,
  ).toBe(200);
  // Signed in with a passkey: routes that ask for a recent strong sign-in must not refuse before they look anything up.
  await h.db.query(`UPDATE user_sessions SET auth_strength = 'phishing_resistant' WHERE tenant_id <> $1`, [A]);
  // Newer resources of tenant A: an emergency account with a live session, and identity checks of each kind.
  const bg = await admin.post('/api/emergency-access', { label: 'A safe' });
  expect(bg.status, JSON.stringify(bg.body)).toBe(200);
  emergencyA = bg.body.id;
  await h.db.query(
    `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, break_glass, expires_at) VALUES ('ses_bg_a', $1, $2, 'x', 'mfa', true, now() + interval '1 hour')`,
    [A, emergencyA],
  );
  await h.db.query(
    `INSERT INTO access_requests (id, tenant_id, user_id, application_id, reason, minutes) VALUES ('areq_a', $1, 'usr_bob', 'app_gitlab', 'Tenant A request', 60)`,
    [A],
  );
  await h.db.query(
    `INSERT INTO security_reports (id, tenant_id, period_start, period_end, report) VALUES ('srep_a', $1, now() - interval '7 days', now(), '{"organization":"A"}')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO session_recordings (id, tenant_id, application_id, actor_type, actor_id, actor_label, kind, key_enc) VALUES ('rec_a', $1, 'app_gitlab', 'user', 'usr_alice', 'alice', 'ssh', 'x')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO admin_approvals (id, tenant_id, requested_by, kind, summary, super_only, route, state, expires_at) VALUES ('apr_a', $1, 'usr_alice', 'policy.delete', 'A change', false, 'DELETE /api/policies/:id', '{}', now() + interval '1 day')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO access_reviews (id, tenant_id, name, unanswered, due_at) VALUES ('arev_a', $1, 'A review', 'remove', now() + interval '7 days')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO access_review_items (id, tenant_id, review_id, application_id, app_name, user_id, user_email, user_name, via) VALUES ('ari_a', $1, 'arev_a', 'app_gitlab', 'GitLab', 'usr_alice', 'alice', 'Alice', '{}')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO access_removals (id, tenant_id, user_id, application_id) VALUES ('arm_a', $1, 'usr_erin', 'app_gitlab')`,
    [A],
  );
  await h.db.query(
    `INSERT INTO users (id, tenant_id, email, display_name, status, guest, guest_sponsor_id, guest_expires_at) VALUES ('usr_guest_a', $1, 'guest@partner-of-a.test', 'Guest', 'invited', true, 'usr_alice', now() + interval '30 days')`,
    [A],
  );
  const check = async (userId: string, method: string) => {
    const r = await admin.post(`/api/users/${userId}/identity-checks`, {
      purpose: 'mfa_reset',
      method,
      ...(method === 'second_admin' ? { justification: 'ID card checked in person' } : {}),
    });
    expect(r.body.id, JSON.stringify(r.body)).toBeTruthy();
    return r.body.id as string;
  };
  checksA = {
    second: await check('usr_bob', 'second_admin'),
    email: await check('usr_erin', 'email'),
    device: await check('usr_alice', 'device'),
  };
  // Last: with this (unreachable) mail server in place, the emailed code above could not be sent.
  await h.db.query(
    `INSERT INTO email_settings (tenant_id, host, port, security, from_address, from_name) VALUES ($1, 'mail.a.test', 587, 'starttls', 'it@a.test', 'A')`,
    [A],
  );
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  await h?.close();
});

describe('cross-tenant IDOR sweep over every parameterised route', () => {
  it("tenant B cannot read, change or delete any of tenant A's objects through any route", async () => {
    const id = async (sql: string) => (await h.db.one<{ id: string }>(sql, [A]))?.id ?? 'missing';
    const ids: Record<string, string> = {
      '/api/users': 'usr_alice',
      '/api/groups': await id(`SELECT id FROM groups WHERE tenant_id = $1 LIMIT 1`),
      '/api/apps': 'app_gitlab',
      '/api/portal/apps': 'app_gitlab',
      '/api/policies': 'pol_eng_code',
      '/api/devices': 'dev_alice_mbp',
      '/api/portal/devices': 'dev_alice_mbp',
      '/api/connector-groups': 'cg_hq',
      '/api/connectors': await id(`SELECT id FROM connectors WHERE tenant_id = $1 LIMIT 1`),
      '/api/identity-providers': 'idp_a000000000000000000000000000000',
      '/api/risk-signals': 'risk_a',
      '/api/sessions': await id(`SELECT id FROM access_sessions WHERE tenant_id = $1 LIMIT 1`),
      '/api/portal/sessions': await id(`SELECT id FROM access_sessions WHERE tenant_id = $1 LIMIT 1`),
      '/api/scim-tokens': await id(`SELECT id FROM scim_tokens WHERE tenant_id = $1 LIMIT 1`),
      '/api/audit/sinks': await id(`SELECT id FROM audit_sinks WHERE tenant_id = $1 LIMIT 1`),
      '/api/integrations': 'intg_a',
      '/api/settings/alert-channels': 'alc_a',
      '/api/settings/domains': 'a-only.test',
      '/api/onboarding': 'connect_identity',
      '/api/agents': await id(`SELECT id FROM agents WHERE tenant_id = $1 LIMIT 1`),
      '/api/portal/delegations': await id(`SELECT id FROM agent_delegations WHERE tenant_id = $1 LIMIT 1`),
      '/api/bad-files': HASH,
      '/api/startup-approvals': 'sua_a',
      '/api/auth/passkeys': 'pk_a',
      '/api/emergency-access': emergencyA,
      '/api/emergency-access/sessions': 'ses_bg_a',
      '/api/identity-checks': checksA.second,
      '/api/portal/identity-checks': checksA.device,
      '/api/portal/devices/enrollments': await id(`SELECT id FROM device_enrollments WHERE tenant_id = $1 LIMIT 1`),
      '/api/access-requests': 'areq_a',
      '/api/portal/requests': 'areq_a',
      '/api/security/reports': 'srep_a',
      '/api/recordings': 'rec_a',
      '/api/approvals': 'apr_a',
      '/api/guests': 'usr_guest_a',
      '/api/portal/agent-approvals': 'aap_a',
      '/api/portal/guests': 'usr_guest_a',
      '/api/access-reviews': 'arev_a',
      '/api/access-removals': 'arm_a',
      // Packs are the same for everyone (not a tenant's object): applying one changes only the caller's own organization.
      '/api/security/packs': 'not-a-pack',
    };
    const exact: Record<string, string> = { '/api/identity-checks/:id/code': checksA.email };
    const second: Record<string, string> = {
      verdict: 'skip',
      userId: 'usr_alice',
      pid: 'pk_a',
      cid: await id(`SELECT id FROM agent_credentials WHERE tenant_id = $1 LIMIT 1`),
      did: await id(`SELECT id FROM agent_delegations WHERE tenant_id = $1 LIMIT 1`),
    };
    const unresolved = Object.entries(ids)
      .filter(([, v]) => v === 'missing')
      .map(([k]) => k);
    expect(unresolved, 'every resource type needs a real tenant-A fixture').toEqual([]);
    expect(await h.db.one(`SELECT 1 FROM webauthn_credentials WHERE id = 'pk_a'`)).toBeTruthy();
    const markers = (
      await h.db.query<{ m: string }>(
        `SELECT email AS m FROM users WHERE tenant_id = $1 UNION SELECT internal_host FROM applications WHERE tenant_id = $1`,
        [A],
      )
    )
      .map((r) => r.m)
      .filter((m) => m.length > 6);
    expect(markers).toContain(`alice@${DEMO_DOMAIN}`);

    const before = await digestA();
    const seen = new Set<string>();
    const routes = ROUTE_DOCS.filter(
      (r) => r.url.startsWith('/api/') && r.url.includes('/:') && (r.auth ?? 'session') === 'session',
    ).filter((r) => {
      const k = `${r.method} ${r.url}`;
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
    expect(routes.length).toBeGreaterThan(40);
    const successes: string[] = [];
    const leaks: string[] = [];
    const uncovered: string[] = [];
    const shut: string[] = [];
    for (const r of routes) {
      const prefix = Object.keys(ids)
        .sort((x, y) => y.length - x.length)
        .find((p) => r.url.startsWith(`${p}/:`));
      let first = true;
      const url = r.url.replace(/:([a-zA-Z]+)/g, (_m, name: string) => {
        const v = first ? (exact[r.url] ?? ids[prefix ?? '']) : second[name];
        first = false;
        if (!v || v === 'missing') uncovered.push(`${r.method} ${r.url} (:${name})`);
        return encodeURIComponent(v ?? 'missing');
      });
      const bodies =
        r.method === 'GET' || r.method === 'DELETE'
          ? [undefined]
          : [
              {},
              r.body
                ? (sample(z.toJSONSchema(r.body, { target: 'openapi-3.0', io: 'input', unrepresentable: 'any' })) ?? {})
                : {},
              sampleBody(r),
            ];
      let looked = bodies.length < 2;
      for (const body of bodies) {
        const res = await b.req(r.method, url, body);
        const text = JSON.stringify(res.body ?? res.text ?? '');
        for (const m of markers) if (text.includes(m)) leaks.push(`${r.method} ${url} leaked ${m}`);
        if (res.status !== 400) looked = true;
        if (res.status >= 200 && res.status < 300)
          successes.push(`${r.method} ${url} → ${res.status} ${text.slice(0, 120)}`);
      }
      if (!looked) shut.push(`${r.method} ${r.url}`);
    }
    // With a body that really matches tenant A's device (the sample bodies above have no valid checksum).
    expect(
      (await b.post('/api/devices/dev_alice_mbp/startup-entries/approve', { path: ENTRY.path, sha256: HASH })).status,
    ).toBe(404);
    expect(uncovered, 'add a tenant A object for these routes').toEqual([]);
    expect(
      shut,
      'refused for its body before anything was looked up: give it a real one in tests/helpers/sampleBody.ts',
    ).toEqual([]);
    expect(leaks).toEqual([]);
    expect(await digestA()).toEqual(before); // nothing of tenant A changed
    // Any success on a foreign id is a finding: a route that lost its tenant filter may return data without an email or
    // host in it (a policy, a risk signal, a SIEM sink, an agent), which the marker check above would not notice.
    expect(successes, `swept ${routes.length} routes`).toEqual([]);
  }, 120_000);

  it('no list shows tenant B anything of tenant A', async () => {
    // Not about an organization's data: the demo's own accounts, and what is the same for everybody.
    const open = /^\/api\/(dev|docs)\b/;
    const lists = [
      ...new Set(
        ROUTE_DOCS.filter(
          (r) =>
            r.method === 'GET' &&
            r.url.startsWith('/api/') &&
            !r.url.includes(':') &&
            (r.auth ?? 'session') === 'session' &&
            !open.test(r.url),
        ).map((r) => r.url),
      ),
    ];
    expect(lists.length).toBeGreaterThan(50);
    const marks = (
      await h.db.query<{ m: string }>(
        `SELECT email AS m FROM users WHERE tenant_id = $1 UNION SELECT internal_host FROM applications WHERE tenant_id = $1 UNION SELECT id FROM users WHERE tenant_id = $1
         UNION SELECT id FROM applications WHERE tenant_id = $1 UNION SELECT id FROM policies WHERE tenant_id = $1 UNION SELECT id FROM devices WHERE tenant_id = $1 UNION SELECT id FROM groups WHERE tenant_id = $1
         UNION SELECT sha256 FROM bad_files WHERE tenant_id = $1`,
        [A],
      )
    )
      .map((r) => r.m)
      .filter((m) => m.length > 6 && m !== '127.0.0.1'); // the demo's apps are at the address everybody here comes from
    marks.push('snk_a', 'alc_a', 'risk_a', 'intg_a', 'areq_a', 'srep_a', 'rec_a', 'apr_a', 'arev_a', 'a-only.test');
    const leaks: string[] = [];
    let answered = 0;
    for (const url of lists) {
      const res = await b.get(url);
      if (res.status === 200) answered++;
      const text = JSON.stringify(res.body ?? res.text ?? '');
      for (const m of marks) if (text.includes(m)) leaks.push(`${url} shows ${m}`);
    }
    expect(leaks).toEqual([]);
    expect(answered).toBeGreaterThan(40);
  });

  it("the same calls work on tenant B's own objects (so the refusals above are about the tenant, not about the caller)", async () => {
    const B = (await h.db.one<{ t: string; u: string }>(
      `SELECT tenant_id AS t, id AS u FROM users WHERE email = 'root@globex.test'`,
    ))!;
    const ok = async (method: string, url: string, body?: unknown) => {
      const r = await b.req(method, url, body);
      expect(r.status, `${method} ${url} ${r.text.slice(0, 200)}`).toBeLessThan(300);
      return r.body;
    };
    const group = (await ok('POST', '/api/groups', { name: 'B group' })).id;
    await ok('GET', `/api/groups/${group}`);
    await ok('DELETE', `/api/groups/${group}`);
    const bg = (await ok('POST', '/api/emergency-access', { label: 'B safe' })).id;
    await ok('POST', `/api/emergency-access/${bg}/reseal`);
    await h.db.query(
      `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, break_glass, expires_at) VALUES ('ses_bg_b', $1, $2, 'y', 'mfa', true, now() + interval '1 hour')`,
      [B.t, bg],
    );
    await ok('POST', '/api/emergency-access/sessions/ses_bg_b/end');
    await ok('DELETE', `/api/emergency-access/${bg}`);
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, transports, name) VALUES ('pk_b', $1, $2, 'cred-b', 'x', 0, '{}', 'B key')`,
      [B.t, B.u],
    );
    await ok('DELETE', '/api/auth/passkeys/pk_b');
    await h.db.query(
      `INSERT INTO users (id, tenant_id, email, display_name, status, mfa_enrolled, password_hash) VALUES ('usr_b2', $1, 'two@globex.test', 'Two', 'active', true, 'x')`,
      [B.t],
    );
    const check = (
      await ok('POST', '/api/users/usr_b2/identity-checks', {
        purpose: 'mfa_reset',
        method: 'second_admin',
        justification: 'ID card checked in person',
      })
    ).id;
    await ok('GET', `/api/identity-checks/${check}`);
    await ok('POST', `/api/identity-checks/${check}/cancel`);
  });
});
