/** Full review 2026-12-09, step 4: the server side of the console and portal fixes (screens: apps/web/src/review11-regressions.test.tsx). */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
let tenant = '';
beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
  tenant = (await h.db.one<{ tenant_id: string }>(`SELECT tenant_id FROM users WHERE id = 'usr_admin'`))!.tenant_id;
});
afterAll(async () => {
  await h?.close();
});

describe("policies: nobody overwrites someone else's change", () => {
  const body = (name: string) => ({
    name,
    effect: 'allow',
    subjects: { users: ['usr_bob'] },
    targets: { applications: ['app_wiki'] },
  });
  it('refuses an old version, and of two people saving at once exactly one wins', async () => {
    const id = (await admin.post('/api/policies', body('Wiki for Bob'))).body.id as string;
    const v = (await admin.get(`/api/policies/${id}`)).body.version as number;
    const saved = await admin.patch(`/api/policies/${id}`, { ...body('Edited'), version: v });
    expect(saved.status).toBe(200);
    expect(saved.body.version).toBe(v + 1);
    const stale = await admin.patch(`/api/policies/${id}`, { ...body('Old copy'), enabled: false, version: v });
    expect(stale.status).toBe(409);
    expect(stale.body.error.details.reason).toBe('POLICY_CHANGED');
    const now = (await admin.get(`/api/policies/${id}`)).body;
    expect(now).toMatchObject({ name: 'Edited', enabled: true, version: v + 1 });
    const both = await Promise.all(
      ['A', 'B'].map((n) => admin.patch(`/api/policies/${id}`, { ...body(n), version: v + 1 })),
    );
    expect(both.map((r) => r.status).sort()).toEqual([200, 409]);
    // Scripts that send no version keep working.
    expect((await admin.patch(`/api/policies/${id}`, body('No version'))).body.version).toBe(v + 3);
  });
});

describe('lists that are not cut off silently', () => {
  it('people can be looked up by id, whatever their place in the list, and only in this organization', async () => {
    const r = (await admin.get('/api/users?ids=usr_bob,usr_carol,usr_nobody&limit=200')).body;
    expect(r.items.map((u: { id: string }) => u.id).sort()).toEqual(['usr_bob', 'usr_carol']);
    expect(r.total).toBe(2);
    await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_other11', 'Other', 'other11')`);
    await h.db.query(
      `INSERT INTO users (id, tenant_id, email, display_name, status) VALUES ('usr_other11', 'tnt_other11', 'x@other11.test', 'X', 'active')`,
    );
    expect((await admin.get('/api/users?ids=usr_other11')).body.items).toEqual([]);
  });

  it('session search covers every session, and the answer says when there are more than 200', async () => {
    await h.db.query(
      `INSERT INTO access_sessions (id, tenant_id, user_id, application_id, outcome, source_ip, created_at, expires_at)
      SELECT 'as_r11_' || n, $1, 'usr_bob', 'app_wiki', 'ALLOW', CASE WHEN n = 0 THEN '203.0.113.77' ELSE '10.0.0.1' END, now() - make_interval(days => 2) + make_interval(secs => n), now() + interval '1 hour' FROM generate_series(0, 210) n`,
      [tenant],
    );
    const all = (await admin.get('/api/sessions')).body;
    expect(all.items).toHaveLength(200);
    expect(all.truncated).toBe(true);
    expect(all.items.some((s: { id: string }) => s.id === 'as_r11_0')).toBe(false); // the oldest is beyond the first 200
    const found = (await admin.get('/api/sessions?q=203.0.113.77')).body;
    expect(found.items.map((s: { id: string }) => s.id)).toEqual(['as_r11_0']);
    expect(found.truncated).toBe(false);
    expect((await admin.get('/api/sessions?q=%25')).body.items).toEqual([]); // a wildcard is plain text
  });
});

describe('audit export', () => {
  it('exports exactly what the same filters show on screen, and records which', async () => {
    const qs = 'action=policy.&result=success&q=wiki';
    const shown = (await admin.get(`/api/audit?${qs}&limit=500`)).body.items as { id: string }[];
    const r = await admin.get(`/api/audit/export?${qs}`);
    const rows = r.text
      .trim()
      .split('\n')
      .map((l) => JSON.parse(l) as { id: string; action: string });
    expect(rows.length).toBeGreaterThan(0);
    expect(rows.map((x) => x.id).sort()).toEqual(shown.map((x) => x.id).sort());
    const to = new Date(Date.now() - 365 * 86_400_000).toISOString();
    expect((await admin.get(`/api/audit/export?to=${to}`)).text.trim()).toBe('');
    const last = shown[0] as unknown as { id: string };
    const at = (await h.db.one<{ t: string }>(
      `SELECT to_char(occurred_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS t FROM audit_events WHERE id = $1`,
      [last.id],
    ))!.t;
    expect((await admin.get(`/api/audit/export?${qs}&to=${at}`)).text).toContain(last.id); // microseconds are accepted, and the end is included
    const e = await h.db.one<{ details: Record<string, unknown> }>(
      `SELECT details FROM audit_events WHERE action = 'audit.exported' AND details->>'q' = 'wiki'`,
    );
    expect(e!.details).toMatchObject({ action: 'policy.', result: 'success' });
  });
});

describe('identity provider test', () => {
  it('says when it started by the database clock, so an older result is never taken for this one', async () => {
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, saml_sso_url, last_test_at, last_test_result) VALUES ('idp_r11', $1, 'S', 'saml', 'https://idp.example/sso', now(), '{"ok":true}')`,
      [tenant],
    );
    const r = await admin.post('/api/identity-providers/idp_r11/test');
    const old = (await admin.get('/api/identity-providers/idp_r11')).body.last_test_at as string;
    expect(Date.parse(r.body.startedAt)).toBeGreaterThanOrEqual(Date.parse(old));
    await h.db.query(`UPDATE identity_providers SET last_test_at = now() WHERE id = 'idp_r11'`);
    expect(Date.parse((await admin.get('/api/identity-providers/idp_r11')).body.last_test_at)).toBeGreaterThanOrEqual(
      Date.parse(r.body.startedAt),
    );
  });
});

describe('portal: how someone can actually pass an MFA requirement', () => {
  it('setup without an authenticator, passkey with one, sso without a password; nothing after an MFA sign-in', async () => {
    const strong = new Client(h.app);
    await strong.login('alice');
    expect((await strong.get('/api/portal/me')).body.verifyWith).toBeUndefined();
    await h.db.query(`UPDATE users SET mfa_enrolled = false WHERE id = 'usr_erin'`);
    const c = new Client(h.app);
    await c.login('erin', { mfa: false });
    const me = async () =>
      (await c.get('/api/portal/me')).body as {
        verifyWith?: string;
        requiredActions: { kind: string; title: string }[];
      };
    const first = await me();
    expect(first.verifyWith).toBe('setup');
    expect(first.requiredActions.find((x) => x.kind === 'mfa')!.title).toBe('Set up MFA');
    await h.db.query(`UPDATE users SET mfa_enrolled = true WHERE id = 'usr_erin'`);
    expect((await me()).verifyWith).toBe('sign_in');
    await h.db.query(`UPDATE users SET mfa_enrolled = false WHERE id = 'usr_erin'`);
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, name) VALUES ('wc_r11', $1, 'usr_erin', 'cred_r11', '\\x00', 'Key')`,
      [tenant],
    );
    expect((await me()).verifyWith).toBe('passkey');
    await h.db.query(`DELETE FROM webauthn_credentials WHERE id = 'wc_r11'`);
    await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_erin'`);
    expect((await me()).verifyWith).toBe('sso');
  });
});
