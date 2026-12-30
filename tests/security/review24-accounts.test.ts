/** Accounts: the runbook for a stolen account (docs/outage.md), as it is written. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import {
  Client,
  createHarness,
  DEMO_PASSWORD,
  FakeConnector,
  verifiedCheck,
  type Harness,
} from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
let dave: Client;
beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
  await h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT tenant_id, id, 'security_admin', 'test' FROM users WHERE id = 'usr_dave'`,
  );
  dave = new Client(h.app);
  await dave.login('dave');
});
afterAll(async () => {
  await h?.close();
});
const NEW = 'Seven-calm-Rivers-41';
const tokenIn = (url: string) => new URLSearchParams(new URL(url).hash.slice(1)).get('token')!;
const signIn = (password: string) =>
  new Client(h.app).post('/api/auth/login', { email: 'alice@demo.dnb.local', password });

describe('a stolen account', () => {
  const check = async (purpose: string) => {
    const c = await admin.post('/api/users/usr_alice/identity-checks', {
      purpose,
      method: 'second_admin',
      justification: 'Came to the office, ID checked',
    });
    if (c.status === 201) expect((await dave.post(`/api/identity-checks/${c.body.id}/approve`)).status).toBe(200);
    return c;
  };
  it('gets a new password and a new second factor while it is disabled; the old password never works again', async () => {
    expect((await signIn(DEMO_PASSWORD)).status).toBe(200);
    expect((await admin.patch('/api/users/usr_alice', { status: 'disabled' })).status).toBe(200);
    const mfa = await check('mfa_reset');
    expect(mfa.status, mfa.text).toBe(201);
    expect((await admin.post('/api/users/usr_alice/reset-mfa', { identityCheckId: mfa.body.id })).status).toBe(200);
    const pw = await check('password_reset');
    expect(pw.status, pw.text).toBe(201); // within the waiting period of the first
    const link = await admin.post('/api/users/usr_alice/password-reset-link', { identityCheckId: pw.body.id });
    expect(link.status, link.text).toBe(200);
    const token = tokenIn(link.body.resetUrl);
    expect((await new Client(h.app).post('/api/auth/password-reset', { token, password: NEW })).status).toBe(404); // not before the account is let in again
    expect((await admin.patch('/api/users/usr_alice', { status: 'active' })).status).toBe(200);
    expect((await signIn(DEMO_PASSWORD)).status).toBe(401);
    expect((await new Client(h.app).post('/api/auth/password-reset', { token, password: NEW })).status).toBe(200);
    expect((await signIn(DEMO_PASSWORD)).status).toBe(401);
    expect((await signIn(NEW)).status).toBe(200);
    // One of each: a third reset waits.
    for (const purpose of ['mfa_reset', 'password_reset'])
      expect((await check(purpose)).body.error.details.reason).toBe('RECOVERY_COOLOFF');
  });
  it('the other order works, too', async () => {
    const link = await admin.post('/api/users/usr_bob/password-reset-link', {
      identityCheckId: await verifiedCheck(h.db, 'usr_bob', 'usr_admin', 'password_reset'),
    });
    expect(
      (await new Client(h.app).post('/api/auth/password-reset', { token: tokenIn(link.body.resetUrl), password: NEW }))
        .status,
    ).toBe(200);
    expect(
      (
        await admin.post('/api/users/usr_bob/reset-mfa', {
          identityCheckId: await verifiedCheck(h.db, 'usr_bob', 'usr_admin', 'mfa_reset'),
        })
      ).status,
    ).toBe(200);
    expect(
      (
        await admin.post('/api/users/usr_bob/reset-mfa', {
          identityCheckId: await verifiedCheck(h.db, 'usr_bob', 'usr_admin', 'mfa_reset'),
        })
      ).status,
    ).toBe(409);
  });
  it("someone who was only invited can't be reset", async () => {
    const { id } = (
      await admin.post('/api/users/invite', {
        email: 'new.person@example.com',
        displayName: 'New Person',
        sendEmail: false,
      })
    ).body;
    expect(
      (
        await admin.post(`/api/users/${id}/identity-checks`, {
          purpose: 'mfa_reset',
          method: 'second_admin',
          justification: 'Came to the office, ID checked',
        })
      ).status,
    ).toBe(409);
  });
});

describe('lasting access needs a recent sign-in', () => {
  const age = async (hours: number) => {
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - make_interval(hours => $1) WHERE user_id = 'usr_dave' AND revoked_at IS NULL`,
      [hours],
    );
    authCache(h.db).clear();
  };
  const policy = {
    name: 'Helper opens Payroll',
    effect: 'allow',
    subjects: { users: ['usr_erin'] },
    targets: { applications: ['app_payroll'] },
    conditions: {},
  };
  const block = {
    name: 'Not from there',
    effect: 'deny',
    subjects: { everyone: true },
    targets: { applications: ['app_payroll'] },
    conditions: { blockedCountries: ['KP'] },
  };
  const code = (r: { body: { error?: { code: string } } }) => r.body.error?.code;
  it('inviting, a lower sensitivity, giving access, taking off a block', async () => {
    await age(0);
    const mine = (await dave.post('/api/policies', policy)).body.id;
    const deny = (await dave.post('/api/policies', block)).body.id;
    const carol = new Client(h.app);
    await carol.login('carol');
    const owned = (await h.db.one<{ id: string }>(
      `SELECT id FROM applications WHERE owner_user_id = 'usr_carol' AND deleted_at IS NULL LIMIT 1`,
    ))!.id;
    const asked = (await carol.post('/api/policies/requests', { ...policy, targets: { applications: [owned] } })).body
      .id;
    const risky = [
      () => dave.post('/api/users/invite', { email: 'helper@example.com', displayName: 'Helper', sendEmail: false }),
      () => dave.patch('/api/apps/app_payroll', { sensitivity: 'low' }),
      () => dave.post('/api/policies', { ...policy, name: 'Another' }),
      () => dave.patch(`/api/policies/${mine}`, { ...policy, subjects: { everyone: true } }),
      () => dave.patch(`/api/policies/${deny}`, { ...block, enabled: false }),
      () => dave.del(`/api/policies/${deny}`),
      () => dave.post(`/api/policies/${asked}/approve`),
    ];
    await age(2);
    for (const f of risky) expect(code(await f()), f.toString()).toBe('REAUTH_REQUIRED');
    // What takes away, or changes nothing, goes on without.
    expect((await dave.patch(`/api/policies/${mine}`, { ...policy, name: 'Renamed', description: 'x' })).status).toBe(
      200,
    );
    expect((await dave.post('/api/policies', { ...block, name: 'More blocked' })).status).toBe(201);
    expect((await dave.patch(`/api/policies/${mine}`, { ...policy, enabled: false })).status).toBe(200);
    expect((await dave.del(`/api/policies/${mine}`)).status).toBe(200);
    expect((await dave.patch('/api/apps/app_wiki', { sensitivity: 'critical' })).status).toBe(200);
    await age(0);
    for (const f of risky.filter((_x, i) => i !== 3)) expect((await f()).status, f.toString()).toBeLessThan(300);
  });
  it('putting a read-only or isolated rule out of action, or changing the order: the next rule may give more', async () => {
    for (const obligations of [{ readOnly: true }, { browserIsolation: true }]) {
      await age(0);
      const limited = { ...policy, name: 'Limited', priority: 10, obligations };
      const id = (await dave.post('/api/policies', limited)).body.id;
      const full = (await dave.post('/api/policies', { ...policy, name: 'Full', priority: 20 })).body.id;
      const ways = [
        () => dave.patch(`/api/policies/${id}`, { ...limited, priority: 30 }),
        () => dave.patch(`/api/policies/${full}`, { ...policy, name: 'Full', priority: 5 }),
        () => dave.patch(`/api/policies/${id}`, { ...limited, mode: 'monitor' }),
        () => dave.patch(`/api/policies/${id}`, { ...limited, enabled: false }),
        () => dave.del(`/api/policies/${id}`),
      ];
      await age(2);
      for (const f of ways) expect(code(await f()), f.toString()).toBe('REAUTH_REQUIRED');
      expect((await dave.patch(`/api/policies/${id}`, { ...limited, name: 'Limited still' })).status).toBe(200);
      await age(0);
      for (const f of [ways[0]!, ways[4]!]) expect((await f()).status).toBe(200);
      expect((await dave.del(`/api/policies/${full}`)).status).toBe(200);
    }
  });
  it('approving an access request; saying no does not', async () => {
    await h.db.query(`UPDATE applications SET requests_enabled = true, status = 'published' WHERE id = 'app_payroll'`);
    const { t } = (await h.db.one<{ t: string }>(`SELECT tenant_id AS t FROM users WHERE id = 'usr_erin'`))!;
    const ask = async (id: string) => {
      await h.db.query(
        `INSERT INTO access_requests (id, tenant_id, user_id, application_id, reason, minutes) VALUES ($1,$2,'usr_erin','app_payroll','Month-end closing',60)`,
        [id, t],
      );
      return id;
    };
    const id = await ask('acr_r25a');
    await age(2);
    expect(code(await dave.post(`/api/access-requests/${id}/approve`, {}))).toBe('REAUTH_REQUIRED');
    expect(await h.db.one(`SELECT status, policy_id FROM access_requests WHERE id = $1`, [id])).toEqual({
      status: 'pending',
      policy_id: null,
    });
    expect((await dave.post(`/api/access-requests/${id}/deny`, { note: 'Not now, please ask again' })).status).toBe(
      200,
    );
    const again = await ask('acr_r25b');
    await age(0);
    expect((await dave.post(`/api/access-requests/${again}/approve`, {})).status).toBe(200);
  });
});

describe('the impact preview', () => {
  it('counts people who open a critical app with their passkey', async () => {
    const id = (
      await admin.post('/api/policies', {
        name: 'Vault',
        effect: 'allow',
        subjects: { users: ['usr_carol', 'usr_erin'] },
        targets: { applications: ['app_bastion'] },
        conditions: { minAuthStrength: 'mfa' },
      })
    ).body.id;
    await h.db.query(`UPDATE policies SET deleted_at = now() WHERE id <> $1 AND deleted_at IS NULL`, [id]);
    await h.db.query(`UPDATE applications SET sensitivity = 'critical' WHERE id = 'app_bastion'`);
    await h.db.query(
      `UPDATE tenants SET settings = settings || '{"enforceGuardrails": true, "guardrails": {"critical": {"minAuthStrength": "phishing_resistant"}}}'::jsonb`,
    );
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, name) SELECT 'wac_c', tenant_id, id, 'cred-c', '', 'key' FROM users WHERE id = 'usr_carol'`,
    );
    const con = new FakeConnector(h.app);
    await con.register(h.enrollmentToken);
    await con.heartbeat(); // an app that can't be reached is open to nobody
    authCache(h.db).clear();
    const gone = (await admin.post('/api/policies/impact', { deletePolicyId: id })).body;
    expect(gone).toMatchObject({ gained: 0, lost: 1 });
    expect(gone.assumptions).toMatch(/passkey/);
    // A rule that begins to ask for a passkey takes the app from those who have none.
    await h.db.query(`UPDATE applications SET sensitivity = 'low' WHERE id = 'app_bastion'`);
    authCache(h.db).clear();
    const draft = {
      name: 'Vault',
      effect: 'allow',
      subjects: { users: ['usr_carol', 'usr_erin'] },
      targets: { applications: ['app_bastion'] },
      conditions: { minAuthStrength: 'phishing_resistant' },
    };
    expect((await admin.post('/api/policies/impact', { draft, replacePolicyId: id })).body).toMatchObject({
      gained: 0,
      lost: 1,
    });
  });
});

describe('provisioning, scores and providers', () => {
  it("takes someone who became an app owner out of a group it manages, and leaves the others and the console's members", async () => {
    const token = (await admin.post('/api/scim-tokens', { name: 'Entra' })).body.token;
    const scim = async (method: 'POST' | 'PATCH' | 'PUT', url: string, body: object) => {
      const r = await h.app.inject({
        method,
        url: `/scim/v2${url}`,
        payload: JSON.stringify(body),
        headers: { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' },
      });
      return { status: r.statusCode, body: r.json() };
    };
    const [a, b] = (
      await Promise.all(
        ['one', 'two'].map((n) => scim('POST', '/Users', { userName: `${n}@corp.test`, displayName: n, active: true })),
      )
    ).map((r) => r.body.id as string);
    const { id } = (
      await scim('POST', '/Groups', { displayName: 'Finance (SCIM)', members: [{ value: a }, { value: b }] })
    ).body;
    await h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) SELECT tenant_id, id, 'app_owner', 'test' FROM users WHERE id = $1`,
      [a],
    );
    await h.db.query(
      `INSERT INTO group_memberships (tenant_id, group_id, user_id, source) SELECT tenant_id, $1, 'usr_erin', 'local' FROM groups WHERE id = $1`,
      [id],
    );
    const members = async () =>
      (await h.db.query<{ user_id: string }>(`SELECT user_id FROM group_memberships WHERE group_id = $1`, [id]))
        .map((r) => r.user_id)
        .sort((x, y) => x.localeCompare(y));
    const sorted = (...x: string[]) => x.sort((p, q) => p.localeCompare(q));
    expect(
      (await scim('PUT', `/Groups/${id}`, { displayName: 'Finance (SCIM)', members: [{ value: a }, { value: b }] }))
        .status,
    ).toBe(200);
    expect(await members()).toEqual(sorted(a!, b!, 'usr_erin')); // still named: stays
    expect(
      (await scim('PATCH', `/Groups/${id}`, { Operations: [{ op: 'Remove', path: 'members', value: [{ value: a }] }] }))
        .status,
    ).toBe(200);
    expect(await members()).toEqual(sorted(b!, 'usr_erin'));
    expect(
      (await scim('PATCH', `/Groups/${id}`, { Operations: [{ op: 'Add', path: 'members', value: [{ value: a }] }] }))
        .status,
    ).toBe(200);
    expect(await members()).toEqual(sorted(b!, 'usr_erin')); // never added
    expect((await scim('PUT', `/Groups/${id}`, { displayName: 'Finance (SCIM)', members: [] })).status).toBe(200);
    expect(await members()).toEqual(['usr_erin']);
  });
  it("a new client ID at Entra ID ends the links, elsewhere it doesn't", async () => {
    const at = async (issuer: string) => {
      const t = (await h.db.one<{ t: string }>(`SELECT tenant_id AS t FROM users WHERE id = 'usr_bob'`))!.t;
      const id = `idp_${issuer.length}`;
      await h.db.query(
        `INSERT INTO identity_providers (id, tenant_id, name, kind, issuer_url, client_id, enabled) VALUES ($1,$2,$1,'oidc',$3,'old',true)`,
        [id, t, issuer],
      );
      await h.db.query(`UPDATE users SET idp_id = $1, external_id = 'sub-1' WHERE id = 'usr_bob'`, [id]);
      const r = await admin.patch(`/api/identity-providers/${id}`, { clientId: 'new' });
      expect(r.status, r.text).toBe(200);
      return r.body.unlinked;
    };
    expect(await at('https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0')).toBe(1);
    expect(await at('https://acme.okta.com')).toBe(0);
  });
  it('security packs say who has no second factor yet, and the score what to do about it', async () => {
    await h.db.query(`UPDATE tenants SET settings = settings || '{"enforceGuardrails": false}'::jsonb`);
    await h.db.query(`UPDATE users SET mfa_enrolled = false, idp_id = NULL WHERE id = 'usr_bob'`);
    await h.db.query(`DELETE FROM webauthn_credentials WHERE user_id = 'usr_bob'`);
    authCache(h.db).clear();
    const warnings = (await admin.get('/api/security/packs')).body.items
      .flatMap((p: { warnings: string[] }) => p.warnings)
      .join(' ');
    expect(warnings).toMatch(/second factor, and \d+ (person has|people have) none yet.*setup link/);
    const check = (await admin.get('/api/security/score')).body.checks.find((c: { key: string }) => c.key === 'mfa');
    expect(check.nextStep).toMatch(/setup link/);
    expect(check.nextStep).not.toMatch(/make them set one up/);
  });
});

describe('smaller ones', () => {
  it('the last way in for the only super admin stays', async () => {
    await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_admin'`);
    await h.db.query(`DELETE FROM webauthn_credentials WHERE user_id = 'usr_admin'`);
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, name) SELECT 'wac_last', tenant_id, id, 'cred-last', '', 'key' FROM users WHERE id = 'usr_admin'`,
    );
    expect((await admin.del('/api/auth/passkeys/wac_last')).body.error.details.reason).toBe('LAST_SUPER_ADMIN');
    expect(await h.db.one(`SELECT 1 FROM webauthn_credentials WHERE id = 'wac_last'`)).toBeTruthy();
  });
  it('a SCIM change with an empty address is refused, and changes nothing', async () => {
    const token = (await admin.post('/api/scim-tokens', { name: 'Empty' })).body.token;
    const headers = { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' };
    const id = (
      await h.app.inject({
        method: 'POST',
        url: '/scim/v2/Users',
        payload: JSON.stringify({ userName: 'keeps@corp.test', active: true }),
        headers,
      })
    ).json().id;
    for (const value of ['', null])
      expect(
        (
          await h.app.inject({
            method: 'PATCH',
            url: `/scim/v2/Users/${id}`,
            payload: JSON.stringify({ Operations: [{ op: 'replace', path: 'userName', value }] }),
            headers,
          })
        ).statusCode,
      ).toBe(400);
    expect((await h.db.one<{ e: string }>(`SELECT email AS e FROM users WHERE id = $1`, [id]))!.e).toBe(
      'keeps@corp.test',
    );
  });
  it("letting all agents back in needs a recent sign-in; stopping them doesn't", async () => {
    const old = (hours: number) =>
      h.db
        .query(
          `UPDATE user_sessions SET created_at = now() - make_interval(hours => $1) WHERE user_id = 'usr_dave' AND revoked_at IS NULL`,
          [hours],
        )
        .then(() => authCache(h.db).clear());
    await old(2);
    expect((await dave.post('/api/agents/kill-switch', { suspended: true })).status).toBe(200);
    expect((await dave.post('/api/agents/kill-switch', { suspended: false })).body.error.code).toBe('REAUTH_REQUIRED');
    await old(0);
    expect((await dave.post('/api/agents/kill-switch', { suspended: false })).status).toBe(200);
  });
  it('an app list shows app sessions as ended when their sign-in was', async () => {
    const other = new Client(h.app);
    await other.login('carol');
    const mine = (await h.db.one<{ id: string }>(
      `SELECT id FROM user_sessions WHERE user_id = 'usr_carol' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`,
    ))!.id;
    await h.db.query(
      `INSERT INTO access_sessions (id, tenant_id, user_id, application_id, user_session_id, outcome, expires_at) SELECT 'acs_r24', tenant_id, 'usr_carol', 'app_wiki', $1, 'ALLOW', now() + interval '1 hour' FROM users WHERE id = 'usr_carol'`,
      [mine],
    );
    const c = new Client(h.app);
    await c.login('carol');
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, name) SELECT 'wac_r24', tenant_id, id, 'cred-r24', '', 'key' FROM users WHERE id = 'usr_carol'`,
    );
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'phishing_resistant' WHERE id = $1`, [mine]);
    expect((await c.del('/api/auth/passkeys/wac_r24')).status).toBe(200);
    expect(
      (await h.db.one<{ t: Date | null }>(`SELECT terminated_at AS t FROM access_sessions WHERE id = 'acs_r24'`))!.t,
    ).toBeTruthy();
  });
  it('"who has access" knows a block that asks for nothing', async () => {
    await h.db.query(`UPDATE policies SET deleted_at = now() WHERE deleted_at IS NULL`);
    await admin.post('/api/policies', {
      name: 'All',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { applications: ['app_wiki'] },
    });
    const who = async () =>
      (await admin.get('/api/apps/app_wiki/access')).body.items.map((x: { userId: string }) => x.userId);
    expect(await who()).toContain('usr_bob');
    await admin.post('/api/policies', {
      name: 'None',
      effect: 'deny',
      subjects: { users: ['usr_bob'] },
      targets: { applications: ['app_wiki'] },
      conditions: { device: 'any', blockedCountries: [], requireManagedDevice: false },
    });
    expect(await who()).not.toContain('usr_bob');
  });
});
