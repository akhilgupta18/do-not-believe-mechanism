/**
 * Cross-tenant IDOR sweep (enterprise plan, step 3c).
 *
 * A super admin of tenant B calls EVERY parameterised API route with REAL identifiers of tenant A's
 * objects, with an empty body and with a schema-valid body generated from the route's own zod schema.
 * It passes only if (1) a digest of all of tenant A's rows is unchanged and (2) no response contains
 * tenant A data (emails, internal hostnames). New routes are covered automatically.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import { Client, createHarness, FakeConnector, type Harness, DEMO_DOMAIN, inviteToken } from '../helpers/harness.ts';
import { ROUTE_DOCS } from '../../apps/api/src/lib/http.ts';

const OP = 'op_'.padEnd(48, 's');
const A = 'tnt_demo0000000000000000000000000';
let h: Harness; let b: Client;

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
    case 'number': case 'integer': return s.minimum ?? (s.exclusiveMinimum !== undefined ? s.exclusiveMinimum + 1 : 1);
    case 'boolean': return true;
    case 'array': return Array.from({ length: s.minItems ?? 0 }, () => sample(s.items, depth + 1));
    case 'object': {
      const o: Record<string, unknown> = {};
      for (const k of s.required ?? []) o[k] = sample(s.properties?.[k], depth + 1);
      return o;
    }
    default: return undefined;
  }
}

async function digestA() {
  const tables = await h.db.query<{ table_name: string }>(`SELECT DISTINCT c.table_name FROM information_schema.columns c JOIN pg_class k ON k.relname = c.table_name AND k.relkind = 'r' WHERE c.table_schema = 'public' AND c.column_name = 'tenant_id' ORDER BY 1`);
  const out: Record<string, string> = {};
  for (const { table_name: t } of tables) {
    const r = await h.db.one<{ d: string | null; n: number }>(`SELECT md5(string_agg(x::text, '|' ORDER BY x::text)) AS d, count(*)::int AS n FROM ${t} x WHERE tenant_id = $1`, [A]);
    out[t] = `${r?.n}:${r?.d}`;
  }
  return out;
}

beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness();
  // Tenant A fixtures for every resource type.
  const fc = new FakeConnector(h.app); await fc.register(h.enrollmentToken); await fc.heartbeat();
  const admin = new Client(h.app); await admin.login('admin');
  await admin.post('/api/scim-tokens', { name: 'A scim' });
  await admin.post('/api/integrations', { name: 'A edr', kind: 'edr' });
  await admin.post('/api/settings/domains', { domain: 'a-only.test' });
  const agent = await admin.post('/api/agents', { name: 'A agent' });
  expect(agent.status).toBe(201);
  await h.db.query(`INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, claim_mappings, group_mappings) VALUES ('idp_a000000000000000000000000000000', $1, 'A IdP', 'oidc', false, '{}', '[]')`, [A]);
  await h.db.query(`INSERT INTO audit_sinks (id, tenant_id, name, format, url, signing_secret_enc, enabled) VALUES ('snk_a', $1, 'A SIEM', 'json', 'https://siem.a.test', 'x', false)`, [A]);
  await h.db.query(`INSERT INTO alert_channels (id, tenant_id, kind, name, webhook_host, webhook_url_enc, categories) VALUES ('alc_a', $1, 'slack', 'A channel', 'a.test', 'x', '{emergency}')`, [A]);
  await h.db.query(`INSERT INTO email_settings (tenant_id, host, port, security, from_address, from_name) VALUES ($1, 'mail.a.test', 587, 'starttls', 'it@a.test', 'A')`, [A]);
  await h.db.query(`INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source) VALUES ('risk_a', $1, 'usr_alice', 'test', 'low', 'A risk', 'platform')`, [A]);
  const alice = new Client(h.app); await alice.login('alice'); await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  await alice.post('/api/portal/apps/app_gitlab/access');
  expect((await alice.post('/api/portal/delegations', { agentId: agent.body.id, applications: ['app_gitlab'], actions: ['read'] })).status).toBe(201);
  expect((await alice.post('/api/portal/devices/enrollments')).status).toBe(201);
  await h.db.query(`INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, transports, name) VALUES ('pk_a', $1, 'usr_alice', 'cred-a', 'x', 0, '{}', 'A key')`, [A]);
  // Tenant B: a super admin with every permission (so authorization never short-circuits the test).
  const t = await h.app.inject({ method: 'POST', url: '/platform/v1/tenants', payload: { name: 'Globex', slug: 'globex', adminEmail: 'root@globex.test' }, headers: { authorization: `Bearer ${OP}` } });
  b = new Client(h.app); await b.get('/api/auth/session');
  expect((await b.post('/api/auth/accept-invite', { token: inviteToken(t.json().adminInviteUrl), password: 'Sweep-Passw0rd-123' })).status).toBe(200);
});
afterAll(async () => { delete process.env.DNB_PLATFORM_TOKEN; await h?.close(); });

describe('cross-tenant IDOR sweep over every parameterised route', () => {
  it('tenant B cannot read, change or delete any of tenant A\'s objects through any route', async () => {
    const id = async (sql: string) => (await h.db.one<{ id: string }>(sql, [A]))?.id ?? 'missing';
    const ids: Record<string, string> = {
      '/api/users': 'usr_alice', '/api/groups': await id(`SELECT id FROM groups WHERE tenant_id = $1 LIMIT 1`),
      '/api/apps': 'app_gitlab', '/api/portal/apps': 'app_gitlab', '/api/policies': 'pol_eng_code',
      '/api/devices': 'dev_alice_mbp', '/api/portal/devices': 'dev_alice_mbp', '/api/connector-groups': 'cg_hq',
      '/api/connectors': await id(`SELECT id FROM connectors WHERE tenant_id = $1 LIMIT 1`),
      '/api/identity-providers': 'idp_a000000000000000000000000000000', '/api/risk-signals': 'risk_a',
      '/api/sessions': await id(`SELECT id FROM access_sessions WHERE tenant_id = $1 LIMIT 1`),
      '/api/portal/sessions': await id(`SELECT id FROM access_sessions WHERE tenant_id = $1 LIMIT 1`),
      '/api/scim-tokens': await id(`SELECT id FROM scim_tokens WHERE tenant_id = $1 LIMIT 1`),
      '/api/audit/sinks': await id(`SELECT id FROM audit_sinks WHERE tenant_id = $1 LIMIT 1`),
      '/api/integrations': await id(`SELECT id FROM signal_integrations WHERE tenant_id = $1 LIMIT 1`),
      '/api/settings/alert-channels': 'alc_a', '/api/settings/domains': 'a-only.test', '/api/onboarding': 'connect_identity',
      '/api/agents': await id(`SELECT id FROM agents WHERE tenant_id = $1 LIMIT 1`),
      '/api/portal/delegations': await id(`SELECT id FROM agent_delegations WHERE tenant_id = $1 LIMIT 1`),
      '/api/portal/devices/enrollments': await id(`SELECT id FROM device_enrollments WHERE tenant_id = $1 LIMIT 1`),
    };
    const second: Record<string, string> = { userId: 'usr_alice', pid: 'pk_a', cid: await id(`SELECT id FROM agent_credentials WHERE tenant_id = $1 LIMIT 1`), did: await id(`SELECT id FROM agent_delegations WHERE tenant_id = $1 LIMIT 1`) };
    const unresolved = Object.entries(ids).filter(([, v]) => v === 'missing').map(([k]) => k);
    expect(unresolved, 'every resource type needs a real tenant-A fixture').toEqual([]);
    expect(await h.db.one(`SELECT 1 FROM webauthn_credentials WHERE id = 'pk_a'`)).toBeTruthy();
    const markers = (await h.db.query<{ m: string }>(`SELECT email AS m FROM users WHERE tenant_id = $1 UNION SELECT internal_host FROM applications WHERE tenant_id = $1`, [A])).map((r) => r.m).filter((m) => m.length > 6);
    expect(markers).toContain(`alice@${DEMO_DOMAIN}`);

    const before = await digestA();
    const seen = new Set<string>();
    const routes = ROUTE_DOCS.filter((r) => r.url.startsWith('/api/') && r.url.includes('/:') && (r.auth ?? 'session') === 'session')
      .filter((r) => { const k = `${r.method} ${r.url}`; if (seen.has(k)) return false; seen.add(k); return true; });
    expect(routes.length).toBeGreaterThan(40);
    const successes: string[] = []; const leaks: string[] = [];
    for (const r of routes) {
      const prefix = Object.keys(ids).sort((x, y) => y.length - x.length).find((p) => r.url.startsWith(`${p}/:`));
      let first = true;
      const url = r.url.replace(/:([a-zA-Z]+)/g, (_m, name: string) => { const v = first ? ids[prefix ?? ''] ?? 'missing' : second[name] ?? 'missing'; first = false; return encodeURIComponent(v); });
      const bodies = r.method === 'GET' || r.method === 'DELETE' ? [undefined] : [{}, r.body ? sample(z.toJSONSchema(r.body, { target: 'openapi-3.0', io: 'input', unrepresentable: 'any' })) ?? {} : {}];
      for (const body of bodies) {
        const res = await b.req(r.method, url, body);
        const text = JSON.stringify(res.body ?? res.text ?? '');
        for (const m of markers) if (text.includes(m)) leaks.push(`${r.method} ${url} leaked ${m}`);
        if (res.status >= 200 && res.status < 300) successes.push(`${r.method} ${url} → ${res.status} ${text.slice(0, 120)}`);
      }
    }
    expect(leaks).toEqual([]);
    expect(await digestA()).toEqual(before); // nothing of tenant A changed
    // 2xx answers are allowed only when they touch nothing of tenant A (the digest proves it); list
    // them so a reviewer sees what responds successfully to foreign ids.
    console.log(`swept ${routes.length} routes; 2xx with foreign ids:\n  ${successes.join('\n  ') || '(none)'}`);
  }, 120_000);
});
