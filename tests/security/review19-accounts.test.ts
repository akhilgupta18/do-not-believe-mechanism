/** Fixes of the review of 2026-12-22: accounts, sign-in links, stolen sessions and the last super admin. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, DEMO_PASSWORD, inviteToken, verifiedCheck, type Harness } from '../helpers/harness.ts';
import { sha256 } from '../../apps/api/src/lib/crypto.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h.close();
});

const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
/** The session as a thief has it hours later. */
const age = (userId: string) =>
  h.db.query(`UPDATE user_sessions SET created_at = now() - interval '5 hours' WHERE user_id = $1`, [userId]);
const idOf = async (who: string) =>
  (await h.db.one<{ id: string }>(`SELECT id FROM users WHERE email = $1`, [`${who}@demo.dnb.local`]))!.id;
const roleOf = async (who: string) =>
  (
    await h.db.query<{ r: string }>(`SELECT role_key r FROM role_assignments WHERE user_id = $1`, [await idOf(who)])
  ).map((x) => x.r);
const setting = (k: string, v: unknown) =>
  h.db.query(`UPDATE tenants SET settings = jsonb_set(COALESCE(settings, '{}'::jsonb), ARRAY[$1], $2::jsonb)`, [
    k,
    JSON.stringify(v),
  ]);
const tenant = async () => (await h.db.one<{ id: string }>(`SELECT id FROM tenants WHERE slug = 'demo'`))!.id;
let n = 0;
/** Someone who signs in with single sign-on only: linked, no password, their invitation used up long ago. */
async function ssoPerson(role?: string) {
  const id = `usr_sso${++n}`;
  const t = await tenant();
  await h.db.query(
    `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, last_test_result) VALUES ('idp_r19',$1,'Okta','oidc',true,'{"ok":true}') ON CONFLICT DO NOTHING`,
    [t],
  );
  await h.db.query(
    `INSERT INTO users (id, tenant_id, email, display_name, status, idp_id, external_id) VALUES ($1,$2,$3,'Sso Person','active','idp_r19',$1)`,
    [id, t, `${id}@corp.test`],
  );
  await h.db.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1,$2,'user')`, [t, id]);
  if (role)
    await h.db.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1,$2,$3)`, [t, id, role]);
  return id;
}

describe('someone who has signed in before never becomes "invited" again', () => {
  it('unlink, enable and a new invitation do not hand the account to an administrator', async () => {
    const admin = await as('admin');
    const id = await ssoPerson();
    await h.db.query(
      `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, state, expires_at) VALUES ('ses_r19',$1,$2,'x','mfa','active', now() + interval '1 hour')`,
      [await tenant(), id],
    );
    const un = await admin.del(`/api/users/${id}/sso-link`);
    expect(un.status).toBe(200);
    expect(un.body.sessionsRevoked).toBe(1); // a wrong link must not stay signed in
    expect((await admin.patch(`/api/users/${id}`, { status: 'active' })).status).toBe(200);
    expect((await admin.patch(`/api/users/${id}`, { status: 'disabled' })).status).toBe(200);
    expect((await admin.patch(`/api/users/${id}`, { status: 'active' })).status).toBe(200);
    expect((await h.db.one<{ status: string }>(`SELECT status FROM users WHERE id = $1`, [id]))?.status).toBe('active');
    const again = await admin.post(`/api/users/${id}/resend-invite`, { sendEmail: false });
    expect(again.status).toBe(409);
    expect(again.body.inviteUrl).toBeUndefined();
  });
  it('an invitation nobody used comes back when the person is enabled again', async () => {
    const admin = await as('admin');
    const inv = await admin.post('/api/users/invite', {
      email: 'later@corp.test',
      displayName: 'Later',
      sendEmail: false,
    });
    await admin.patch(`/api/users/${inv.body.id}`, { status: 'disabled' });
    await admin.patch(`/api/users/${inv.body.id}`, { status: 'active' });
    const again = await admin.post(`/api/users/${inv.body.id}/resend-invite`, { sendEmail: false });
    expect(again.status).toBe(200);
    expect(
      (
        await new Client(h.app).post('/api/auth/accept-invite', {
          token: inviteToken(again.body.inviteUrl),
          password: 'Four-quiet-Lamps-27',
        })
      ).status,
    ).toBe(200);
  });
  it('a reset link from before an account was disabled stays dead when it is enabled again', async () => {
    const admin = await as('admin');
    const bob = await idOf('bob');
    const link = await admin.post(`/api/users/${bob}/password-reset-link`, {
      identityCheckId: await verifiedCheck(h.db, bob, await idOf('admin'), 'password_reset'),
    });
    expect(link.status).toBe(200);
    await admin.patch(`/api/users/${bob}`, { status: 'disabled' });
    await admin.patch(`/api/users/${bob}`, { status: 'active' });
    const token = new URLSearchParams(new URL(link.body.resetUrl).hash.slice(1)).get('token');
    expect(
      (await new Client(h.app).post('/api/auth/password-reset', { token, password: 'Four-quiet-Lamps-27' })).status,
    ).toBe(404);
  });
});

describe('a stolen, hours-old administrator session', () => {
  it('cannot get lasting access: it is asked to sign in again', async () => {
    const thief = await as('admin');
    const bob = await idOf('bob');
    const me = await idOf('admin');
    const sso = await ssoPerson();
    const mail = {
      host: 'mail.corp.test',
      port: 587,
      security: 'starttls',
      username: '',
      fromAddress: 'it@corp.test',
      fromName: 'IT',
    };
    await age(me);
    const tries: [string, Promise<{ status: number; body: any }>][] = [
      ['mail server', thief.put('/api/settings/email', mail)],
      ['remove mail server', thief.del('/api/settings/email')],
      [
        'alerts',
        thief.put('/api/settings/alerts', {
          enabled: false,
          toAdmins: true,
          extraRecipients: [],
          categories: ['lockouts'],
        }),
      ],
      [
        'chat channel',
        thief.post('/api/settings/alert-channels', {
          kind: 'slack',
          name: 'x',
          url: 'https://hooks.slack.com/services/T/B/x',
        }),
      ],
      ['connector', thief.post('/api/connector-groups/cg_hq/enrollment-token', {})],
      [
        'identity check',
        thief.post(`/api/users/${bob}/identity-checks`, {
          purpose: 'mfa_reset',
          method: 'second_admin',
          justification: 'I saw their passport today',
        }),
      ],
      [
        'reset MFA',
        thief.post(`/api/users/${bob}/reset-mfa`, { identityCheckId: await verifiedCheck(h.db, bob, me, 'mfa_reset') }),
      ],
      [
        'setup link',
        thief.post(`/api/users/${bob}/mfa-setup-link`, {
          identityCheckId: await verifiedCheck(h.db, bob, me, 'mfa_setup'),
        }),
      ],
      [
        'reset link',
        thief.post(`/api/users/${bob}/password-reset-link`, {
          identityCheckId: await verifiedCheck(h.db, bob, me, 'password_reset'),
        }),
      ],
      ['unlink', thief.del(`/api/users/${sso}/sso-link`)],
      ['end waiting', thief.post(`/api/users/${bob}/end-recovery`)],
    ];
    for (const [what, p] of tries) {
      const r = await p;
      expect([what, r.status, r.body.error?.code]).toEqual([what, 403, 'REAUTH_REQUIRED']);
    }
    const check = `idc_r19${Date.now()}`;
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, requested_by, purpose, method, status, justification, expires_at) VALUES ($1,$2,$3,$4,'mfa_reset','second_admin','pending','seen in person today', now() + interval '1 hour')`,
      [check, await tenant(), bob, await idOf('dave')],
    );
    expect((await thief.post(`/api/identity-checks/${check}/approve`)).body.error?.code).toBe('REAUTH_REQUIRED');
    expect((await thief.post(`/api/identity-checks/${check}/reject`)).status).toBe(200); // refusing is always possible
  });
});

describe('the organization always keeps a super admin who can sign in', () => {
  const two = async () => {
    const t = await tenant();
    for (const w of ['admin', 'dave']) {
      await h.db.query(`UPDATE users SET status = 'active', deleted_at = NULL WHERE email = $1`, [
        `${w}@demo.dnb.local`,
      ]);
      await h.db.query(
        `INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1,$2,'super_admin') ON CONFLICT DO NOTHING`,
        [t, await idOf(w)],
      );
    }
    await h.db.query(`DELETE FROM role_assignments WHERE role_key = 'super_admin' AND user_id NOT IN ($1,$2)`, [
      await idOf('admin'),
      await idOf('dave'),
    ]);
  };
  const left = async () =>
    (await h.db.one<{ n: number }>(
      `SELECT count(*)::int n FROM users u JOIN role_assignments r ON r.user_id = u.id AND r.role_key = 'super_admin' WHERE u.status = 'active' AND u.deleted_at IS NULL AND u.kind = 'person'`,
    ))!.n;
  it('two who remove each other at the same moment: one is refused', async () => {
    const f = {
      demote: (c: Client, id: string) => c.put(`/api/users/${id}/roles`, { roles: ['user'] }),
      disable: (c: Client, id: string) => c.patch(`/api/users/${id}`, { status: 'disabled' }),
      delete: (c: Client, id: string) => c.del(`/api/users/${id}`),
    };
    for (const [how, act] of Object.entries(f)) {
      await two();
      const a = await as('admin');
      const d = await as('dave');
      await Promise.all([act(a, await idOf('dave')), act(d, await idOf('admin'))]);
      expect([how, await left()]).toEqual([how, 1]);
    }
    await two();
  });
  it('an emergency session cannot remove the last one either', async () => {
    await two();
    const bg = await as('dave');
    await h.db.query(`UPDATE user_sessions SET break_glass = true WHERE user_id = $1`, [await idOf('dave')]);
    await h.db.query(`DELETE FROM role_assignments WHERE role_key = 'super_admin' AND user_id = $1`, [
      await idOf('admin'),
    ]);
    const id = await ssoPerson('super_admin');
    await h.db.query(
      `DELETE FROM role_assignments WHERE role_key = 'super_admin' AND user_id <> $1 AND user_id <> $2`,
      [id, await idOf('dave')],
    );
    await h.db.query(`UPDATE users SET kind = 'break_glass', email = 'eg@break-glass.invalid' WHERE id = $1`, [
      await idOf('dave'),
    ]);
    expect(await left()).toBe(1); // the set-up is what the title says
    const r = await bg.del(`/api/users/${id}`);
    expect(r.status).toBe(409);
    expect(r.body.error.details.reason).toBe('LAST_SUPER_ADMIN');
    await h.db.query(
      `UPDATE users SET kind = 'person', email = 'dave@demo.dnb.local' WHERE email = 'eg@break-glass.invalid'`,
    );
    await h.db.query(`UPDATE users SET deleted_at = now(), status = 'disabled' WHERE id = $1`, [id]);
    await two();
  });
  it('with password sign-in off: the only provider, and the only linked super admin, stay', async () => {
    await two();
    const admin = await as('admin');
    const me = await idOf('admin');
    await ssoPerson();
    await h.db.query(`UPDATE users SET idp_id = 'idp_r19', external_id = 'ada' WHERE id = $1`, [me]);
    await h.db.query(`UPDATE identity_providers SET enabled = (id = 'idp_r19')`);
    await setting('localLoginEnabled', false);
    try {
      const change = await admin.patch('/api/identity-providers/idp_r19', { clientId: 'corrected' });
      expect(change.status).toBe(409);
      expect(
        (await h.db.one<{ enabled: boolean }>(`SELECT enabled FROM identity_providers WHERE id = 'idp_r19'`))?.enabled,
      ).toBe(true);
      expect((await admin.del(`/api/users/${me}/sso-link`)).status).toBe(409);
      const d = new Client(h.app);
      await setting('localLoginEnabled', true);
      await d.login('dave');
      await setting('localLoginEnabled', false);
      expect((await d.patch(`/api/users/${me}`, { status: 'disabled' })).status).toBe(409);
    } finally {
      await setting('localLoginEnabled', true);
      await h.db.query(`UPDATE users SET idp_id = NULL, external_id = NULL WHERE id = $1`, [me]);
    }
  });
});

describe('identity provider and provisioning', () => {
  it('claims left out of a change keep their value, and a security admin cannot reset them that way', async () => {
    await ssoPerson();
    await h.db.query(
      `UPDATE identity_providers SET claim_mappings = '{"email":"upn","name":"name","groups":"groups","mfa":"acr"}' WHERE id = 'idp_r19'`,
    );
    const t = await tenant();
    const dave = await idOf('dave');
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = $1`, [dave]);
    await h.db.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key) VALUES ($1,$2,'security_admin')`, [
      t,
      dave,
    ]);
    expect(await roleOf('dave')).toEqual(['security_admin']);
    const sec = await as('dave');
    expect((await sec.patch('/api/identity-providers/idp_r19', { claimMappings: { name: 'full_name' } })).status).toBe(
      200,
    );
    expect(
      (await h.db.one<{ m: unknown }>(`SELECT claim_mappings m FROM identity_providers WHERE id = 'idp_r19'`))?.m,
    ).toEqual({ email: 'upn', name: 'full_name', groups: 'groups', mfa: 'acr' });
    expect((await sec.patch('/api/identity-providers/idp_r19', { claimMappings: { email: 'email' } })).status).toBe(
      403,
    );
  });
  it('a renamed person cannot be verified by a code to the new address, and active: null changes nothing', async () => {
    const admin = await as('admin');
    const t = await admin.post('/api/scim-tokens', { name: 'r19' });
    const carol = await idOf('carol');
    const scim = (body: unknown) =>
      h.app.inject({
        method: 'PATCH',
        url: `/scim/v2/Users/${carol}`,
        headers: { authorization: `Bearer ${t.body.token}`, 'content-type': 'application/scim+json' },
        payload: JSON.stringify({ schemas: ['urn:ietf:params:scim:api:messages:2.0:PatchOp'], Operations: body }),
      });
    await h.db.query(`DELETE FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [carol]);
    const nul = await scim([{ op: 'replace', path: 'active', value: null }]);
    expect(nul.statusCode).toBe(200);
    expect(nul.json().active).toBe(true);
    expect((await admin.get(`/api/users/${carol}/identity-check-methods`)).body.email.available).toBe(true);
    expect((await scim([{ op: 'replace', path: 'userName', value: 'mallory2@demo.dnb.local' }])).statusCode).toBe(200);
    expect((await admin.get(`/api/users/${carol}/identity-check-methods`)).body.email.available).toBe(false);
    const start = await admin.post(`/api/users/${carol}/identity-checks`, {
      purpose: 'password_reset',
      method: 'email',
    });
    expect(start.status).toBe(409);
    expect(start.body.error.details.reason).toBe('EMAIL_CHANGED_RECENTLY');
  });
});

describe('sign-in', () => {
  it('a sign-in that waited while the password was reset is refused', async () => {
    const bob = await idOf('bob');
    // A reset link issued by a test above has ended Bob's password: here he has the usual one again.
    await h.db.query(
      `UPDATE users SET mfa_enrolled = false, failed_logins = 0, locked_until = NULL, password_hash = (SELECT password_hash FROM users WHERE email = 'admin@demo.dnb.local') WHERE id = $1`,
      [bob],
    );
    const { passwordGate } = await import('../../apps/api/src/lib/passwordGate.ts');
    const real = passwordGate.run.bind(passwordGate);
    const other = (await h.db.one<{ p: string }>(
      `SELECT password_hash p FROM users WHERE email = 'admin@demo.dnb.local'`,
    ))!.p;
    passwordGate.run = (async (first: boolean, fn: () => Promise<unknown>) => {
      const ok = await real(first, fn);
      await h.db.query(`UPDATE users SET password_hash = $2 WHERE id = $1`, [bob, `${other} `]);
      return ok;
    }) as typeof passwordGate.run;
    try {
      const c = new Client(h.app);
      await c.get('/api/auth/session');
      expect((await c.post('/api/auth/login', { email: 'bob@demo.dnb.local', password: DEMO_PASSWORD })).status).toBe(
        401,
      );
    } finally {
      passwordGate.run = real as typeof passwordGate.run;
    }
    // Refused because the password changed, not for some other reason.
    expect(
      (
        await h.db.one<{ reason: string }>(
          `SELECT reason FROM audit_events WHERE action = 'auth.login' AND result = 'failure' AND target_id = $1 ORDER BY seq DESC LIMIT 1`,
          [bob],
        )
      )?.reason,
    ).toBe('password_changed_meanwhile');
  });
  it('accepting an invitation ends the session the browser had', async () => {
    const admin = await as('admin');
    const inv = await admin.post('/api/users/invite', {
      email: 'newbie@corp.test',
      displayName: 'New',
      sendEmail: false,
    });
    const old = sha256(admin.cookies.get('dnb_session')!);
    expect(
      (
        await admin.post('/api/auth/accept-invite', {
          token: inviteToken(inv.body.inviteUrl),
          password: 'Four-quiet-Lamps-27',
        })
      ).status,
    ).toBe(200);
    expect(
      (await h.db.one<{ r: Date | null }>(`SELECT revoked_at r FROM user_sessions WHERE token_hash = $1`, [old]))?.r,
    ).not.toBeNull();
  });
});
