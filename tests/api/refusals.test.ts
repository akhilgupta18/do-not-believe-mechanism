/** What the control plane says no to, each with its reason: every refusal that no other test asks for. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { Client, createHarness, DEMO_DOMAIN, FakeConnector, inviteToken, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
const OP = 'op_'.padEnd(48, 'n');
let h: Harness;
let ada: Client;
let alice: Client;
let carol: Client;
let erin: Client;
let con: FakeConnector;
interface Answer {
  status: number;
  body: any;
  text?: string;
}
/** Refused, with this reason, and not for another one. */
const no = (r: Answer, status: number, why: RegExp) => {
  expect({ status: r.status, why: r.body?.error?.message ?? r.body?.detail ?? r.text }).toEqual({
    status,
    why: expect.stringMatching(why),
  });
};
const yes = (r: Answer) => {
  expect(r.status, JSON.stringify(r.body)).toBeLessThan(300);
  return r.body;
};
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const op = async (method: 'GET' | 'POST' | 'PATCH', path: string, payload?: object) => {
  const r = await h.app.inject({
    method,
    url: `/platform/v1${path}`,
    headers: { authorization: `Bearer ${OP}` },
    payload,
  });
  return { status: r.statusCode, body: r.json() };
};
const strength = async (user: string, s: string) => {
  await h.db.query(`UPDATE user_sessions SET auth_strength = $2 WHERE user_id = $1`, [user, s]);
};
/** Many rows at once, to stand before a limit. */
const many = (n: number, sql: string, p: unknown[] = []) => h.db.query(sql.replace('$N', String(n)), p);
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness({ rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6 });
  con = new FakeConnector(h.app);
  await con.register(h.enrollmentToken);
  await con.heartbeat();
  con.start();
  [ada, alice, carol, erin] = (await Promise.all(['admin', 'alice', 'carol', 'erin'].map(as))) as [
    Client,
    Client,
    Client,
    Client,
  ];
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  con?.stop();
  await h?.close();
});

describe('what had no test of the good way', () => {
  it("a person ends their own app session, once, and nobody else's", async () => {
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect((await alice.openApp('app_wiki')).page?.status).toBe(200);
    const { id } = (await h.db.one<{ id: string }>(
      `SELECT id FROM access_sessions WHERE user_id = 'usr_alice' AND terminated_at IS NULL`,
    ))!;
    no(await erin.post(`/api/portal/sessions/${id}/terminate`), 404, /Session not found/);
    expect((await alice.appReq('wiki', 'GET', '/')).status).toBe(200);
    yes(await alice.post(`/api/portal/sessions/${id}/terminate`));
    expect((await alice.appReq('wiki', 'GET', '/')).status).not.toBe(200);
  });
  it("the person who vouches ends their guest's access, or says that they don't know them", async () => {
    for (const confirm of [true, false]) {
      const { id } = yes(
        await ada.post('/api/guests', {
          email: `end${confirm}@partner.test`,
          displayName: 'G',
          company: 'P',
          sponsorId: 'usr_alice',
          applications: ['app_wiki'],
        }),
      );
      if (confirm) yes(await alice.post(`/api/portal/guests/${id}/confirm`));
      no(await erin.post(`/api/portal/guests/${id}/end`), 404, /Guest not found/);
      yes(await alice.post(`/api/portal/guests/${id}/end`));
      expect(
        await h.db.one(
          `SELECT u.status, e.reason FROM users u JOIN audit_events e ON e.target_id = u.id AND e.action = 'guest.ended' WHERE u.id = $1`,
          [id],
        ),
      ).toEqual({ status: 'disabled', reason: expect.stringMatching(confirm ? /vouched for them/ : /did not vouch/) });
      no(await alice.post(`/api/portal/guests/${id}/extend`, { days: 10 }), 409, /ended already/);
      no(await alice.post(`/api/portal/guests/${id}/confirm`), 409, /already confirmed|has ended/);
      if (confirm) no(await ada.post(`/api/guests/${id}/reinvite`), 409, /Extend it first/);
    }
  });
});

describe('people and groups', () => {
  it('invitations: a used address, an unknown group, one who was invited and is not active yet', async () => {
    no(await ada.post('/api/users/invite', { email: `alice@${DEMO_DOMAIN}`, displayName: 'A' }), 409, /already exists/);
    no(
      await ada.post('/api/users/invite', { email: 'g1@corp.test', displayName: 'G', groupIds: ['grp_none'] }),
      400,
      /groups does not exist/,
    );
    expect(await h.db.one(`SELECT 1 FROM users WHERE email = 'g1@corp.test'`)).toBeFalsy(); // nothing is left of it
    const { id } = yes(await ada.post('/api/users/invite', { email: 'g2@corp.test', displayName: 'G' }));
    no(await ada.patch(`/api/users/${id}`, { status: 'active' }), 400, /accept their invitation/);
  });
  it("group names, and people who aren't there", async () => {
    yes(await ada.post('/api/groups', { name: 'Night shift' }));
    no(await ada.post('/api/groups', { name: 'NIGHT shift' }), 409, /already exists/);
    no(await ada.post('/api/users/usr_none/revoke-sessions'), 404, /User not found/);
  });
  it('resets: one after the other only after the waiting period, and not for people of single sign-on', async () => {
    await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_erin'`);
    no(
      await ada.post('/api/users/usr_erin/identity-checks', {
        purpose: 'password_reset',
        method: 'second_admin',
        justification: 'Seen in person today',
      }),
      409,
      /single sign-on/,
    );
    await h.db.query(
      `UPDATE users SET password_hash = (SELECT password_hash FROM users WHERE id = 'usr_alice') WHERE id = 'usr_erin'`,
    );
    no(
      await ada.post('/api/users/usr_dave/identity-checks', { purpose: 'password_reset', method: 'device' }),
      409,
      /not signed in anywhere/,
    );
    no(
      await ada.post('/api/users/usr_dave/identity-checks', {
        purpose: 'password_reset',
        method: 'second_admin',
        justification: 'short',
      }),
      400,
      /at least 15/,
    );
    await h.db.query(`UPDATE users SET recovery_until = now() + interval '5 hours' WHERE id = 'usr_dave'`);
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, requested_by, purpose, method, status, used_at, expires_at) VALUES ('idc_old', $1, 'usr_dave', 'usr_admin', 'password_reset', 'email', 'used', now(), now())`,
      [T],
    );
    no(
      await ada.post('/api/users/usr_dave/identity-checks', {
        purpose: 'password_reset',
        method: 'second_admin',
        justification: 'Seen in person today',
      }),
      409,
      /reset recently/,
    );
    await h.db.query(`UPDATE users SET recovery_until = NULL WHERE id = 'usr_dave'`);
    await h.db.query(`DELETE FROM identity_checks WHERE id = 'idc_old'`);
  });
  it("a self-service check is not one of the help desk's", async () => {
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, purpose, method, expires_at) VALUES ('idc_self', $1, 'usr_erin', 'self_recovery', 'email', now() + interval '10 minutes')`,
      [T],
    );
    no(await ada.get('/api/identity-checks/idc_self'), 404, /Identity check not found/);
    await h.db.query(`DELETE FROM identity_checks WHERE id = 'idc_self'`);
  });
  it("risk signals about people and computers that aren't there", async () => {
    const s = { kind: 'manual', severity: 'low', description: 'x' };
    no(await ada.post('/api/risk-signals', { ...s, userId: 'usr_none' }), 404, /User not found/);
    no(await ada.post('/api/risk-signals', { ...s, deviceId: 'dev_none' }), 404, /Device not found/);
  });
});

describe("a person's own sign-in", () => {
  it('passwords: the same again, a wrong one, and none to change with single sign-on', async () => {
    const me = await as('alice');
    no(
      await me.post('/api/auth/password', {
        currentPassword: 'demo-only-Passw0rd!',
        newPassword: 'demo-only-Passw0rd!',
      }),
      400,
      /not used here before/,
    );
    const hash = (await h.db.one<{ p: string }>(`SELECT password_hash AS p FROM users WHERE id = 'usr_alice'`))!.p;
    await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_alice'`);
    no(
      await me.post('/api/auth/password', {
        currentPassword: 'demo-only-Passw0rd!',
        newPassword: 'another long password',
      }),
      409,
      /manages your password/,
    );
    await h.db.query(`UPDATE users SET password_hash = $1 WHERE id = 'usr_alice'`, [hash]);
  });
  it('setup links are for accounts without a password; passkeys end at ten, and nonsense is none', async () => {
    no(
      await alice.post('/api/auth/mfa/setup-link', { setupToken: 'dnbms_whatever' }),
      409,
      /authenticator app with this link/,
    );
    no(
      await alice.post('/api/auth/passkeys/register/verify', { response: { id: 'x' } }),
      400,
      /malformed|not valid|Invalid|required/i,
    );
    await many(
      10,
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, counter, transports, name) SELECT 'pk_n' || i, $1, 'usr_alice', 'c' || i, 'x', 0, '{}', 'K' FROM generate_series(1, $N) i`,
      [T],
    );
    no(await alice.post('/api/auth/passkeys/register/options'), 409, /already have 10 passkeys/);
    await h.db.query(`DELETE FROM webauthn_credentials WHERE id LIKE 'pk_n%'`);
  });
  it('recovery: no code without a check under way, and a wrong one says so', async () => {
    const c = new Client(h.app);
    await c.login('erin', { mfa: false });
    no(await c.post('/api/auth/recovery/code', { code: '000000' }), 409, /No recovery is in progress/);
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, purpose, method, code_hash, expires_at, session_id) SELECT 'idc_r', $1, 'usr_erin', 'self_recovery', 'email', 'x', now() + interval '10 minutes', id FROM user_sessions WHERE user_id = 'usr_erin' ORDER BY created_at DESC LIMIT 1`,
      [T],
    );
    no(await c.post('/api/auth/recovery/code', { code: '000000' }), 400, /code is not right/);
    for (let i = 0; i < 3; i++) await c.post('/api/auth/recovery/code', { code: '000000' });
    no(await c.post('/api/auth/recovery/code', { code: '000000' }), 400, /Too many wrong codes/);
    await h.db.query(`DELETE FROM identity_checks WHERE id = 'idc_r'`);
  });
  it("demo codes: only for the demo's own people", async () => {
    no(await alice.get('/api/dev/mfa-code?email=stranger@corp.test'), 404, /Only seeded/);
  });
});

describe('guests', () => {
  const guest = (over: object) =>
    ada.post('/api/guests', { email: 'n@partner.test', displayName: 'N', company: 'P', ...over });
  it('whom nobody can invite, and into what', async () => {
    no(await guest({ email: 'x@break-glass.invalid' }), 400, /reserved for emergency/);
    no(await guest({ email: `alice@${DEMO_DOMAIN}` }), 400, /own organization/);
    no(await guest({ groupIds: ['grp_none'] }), 400, /group/i);
    expect(await h.db.one(`SELECT 1 FROM users WHERE email = 'n@partner.test'`)).toBeFalsy();
    yes(await guest({ sponsorId: 'usr_alice' }));
    no(await guest({}), 409, /already has an account/);
  });
  it('a link nobody made', async () => {
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    for (const p of ['invitation', 'accept'])
      no(await c.post(`/api/auth/guest/${p}`, { token: 'g'.repeat(43) }), 404, /already used or has expired/);
  });
});

describe('identity providers', () => {
  const oidc = { name: 'P', kind: 'oidc', issuerUrl: 'https://idp.corp.test', clientId: 'x' };
  it('half a provider is none', async () => {
    no(
      await ada.post('/api/identity-providers', { name: 'P', kind: 'oidc', clientId: 'x' }),
      400,
      /Issuer URL and client ID/,
    );
    no(await ada.post('/api/identity-providers', { name: 'P', kind: 'saml' }), 400, /SSO URL and signing certificate/);
    no(
      await ada.post('/api/identity-providers', {
        name: 'P',
        kind: 'saml',
        samlSsoUrl: 'http://idp.corp.test/sso',
        samlCert: 'x',
      }),
      400,
      /must use https/,
    );
  });
  it("changed connections are tested before they are switched on; what can't be tested says why", async () => {
    const add = (id: string, kind: string) =>
      h.db.query(
        `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, claim_mappings, group_mappings) VALUES ($1, $2, $1, $3, false, '{}', '[]')`,
        [id, T, kind],
      );
    await add('idp_s', 'saml');
    await add('idp_o', 'oidc');
    no(await ada.post('/api/identity-providers/idp_s/test'), 400, /Add the IdP SSO URL/);
    no(await ada.post('/api/identity-providers/idp_o/test'), 400, /available for OIDC and SAML/);
    no(
      await ada.patch('/api/identity-providers/idp_s', { samlSsoUrl: 'http://idp.corp.test/sso' }),
      400,
      /must use https/,
    );
    no(
      await ada.patch('/api/identity-providers/idp_o', { issuerUrl: oidc.issuerUrl, clientId: 'x', enabled: true }),
      400,
      /test login before enabling/,
    );
  });
  it("the last way in can't be switched off while passwords are", async () => {
    await h.db.query(`UPDATE identity_providers SET enabled = (id = 'idp_o') WHERE tenant_id = $1`, [T]);
    await h.db.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled":false}' WHERE id = $1`, [T]);
    try {
      no(await ada.patch('/api/identity-providers/idp_o', { enabled: false }), 409, /nobody could sign in/);
      no(await ada.del('/api/identity-providers/idp_o'), 409, /nobody could sign in/);
    } finally {
      await h.db.query(`UPDATE tenants SET settings = settings || '{"localLoginEnabled":true}' WHERE id = $1`, [T]);
      await h.db.query(`DELETE FROM identity_providers WHERE id IN ('idp_s', 'idp_o')`);
    }
  });
});

describe('SCIM', () => {
  let headers: Record<string, string>;
  const S = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
  const scim = async (method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', path: string, payload?: object) => {
    const r = await h.app.inject({ method, url: `/scim/v2${path}`, headers, payload });
    return { status: r.statusCode, body: r.body ? r.json() : {} };
  };
  beforeAll(async () => {
    headers = { authorization: `Bearer ${yes(await ada.post('/api/scim-tokens', { name: 'n' })).token}` };
  });
  it("people and groups that aren't there, or are there already", async () => {
    no(await ada.post('/api/scim-tokens', { name: 'n', idpId: 'idp_none' }), 404, /Identity provider not found/);
    no(await scim('GET', '/Users/usr_none'), 404, /User not found/);
    const { id } = yes(await scim('POST', '/Users', { userName: 's1@corp.test' }));
    no(await scim('PUT', `/Users/${id}`, { userName: `alice@${DEMO_DOMAIN}` }), 409, /already in use/);
    no(
      await scim('PATCH', `/Users/${id}`, {
        schemas: [S],
        Operations: [{ op: 'replace', path: 'userName', value: `alice@${DEMO_DOMAIN}` }],
      }),
      409,
      /already in use/,
    );
    no(await scim('POST', '/Groups', {}), 400, /displayName is required/);
    no(await scim('POST', '/Groups', { displayName: 'x'.repeat(81) }), 400, /displayName is required/);
    yes(await scim('POST', '/Groups', { displayName: 'From IdP' }));
    no(await scim('POST', '/Groups', { displayName: 'from idp' }), 409, /already exists/);
  });
  it("changes it can't read", async () => {
    const { id } = yes(await scim('POST', '/Groups', { displayName: 'Changing' }));
    no(
      await scim('PATCH', `/Groups/${id}`, {
        schemas: [S],
        Operations: [{ op: 'replace', path: 'colour', value: 'x' }],
      }),
      400,
      /Unsupported path/,
    );
    no(await scim('PATCH', `/Groups/${id}`, { schemas: [S] }), 400, /Operations array/);
    no(
      await scim('PATCH', `/Groups/${id}`, {
        schemas: [S],
        Operations: Array.from({ length: 101 }, () => ({ op: 'add', path: 'members', value: [] })),
      }),
      400,
      /Operations array/,
    );
  });
  it('more people than the organization may have', async () => {
    yes(await op('PATCH', `/tenants/${T}`, { quotas: { maxUsers: 1 } }));
    no(await scim('POST', '/Users', { userName: 's2@corp.test' }), 403, /limit|quota/i);
    yes(await op('PATCH', `/tenants/${T}`, { quotas: { maxUsers: null } }));
  });
});

describe('apps, connectors and destinations', () => {
  it('names that are taken, and limits', async () => {
    yes(await ada.post('/api/connector-groups', { name: 'Berlin' }));
    no(await ada.post('/api/connector-groups', { name: 'berlin' }), 409, /already exists/);
    await many(
      50,
      `INSERT INTO tenant_domains (tenant_id, domain) SELECT $1, 'd' || i || '.test' FROM generate_series(1, $N) i`,
      [T],
    ).catch(async () =>
      many(
        50,
        `INSERT INTO tenant_domains (tenant_id, domain, verification_token) SELECT $1, 'd' || i || '.test', 'x' FROM generate_series(1, $N) i`,
        [T],
      ),
    );
    no(await ada.post('/api/settings/domains', { domain: 'one-more.test' }), 409, /at most 50/);
    await h.db.query(`DELETE FROM tenant_domains WHERE domain LIKE 'd%.test'`);
    await many(
      10,
      `INSERT INTO alert_channels (id, tenant_id, kind, name, webhook_host, webhook_url_enc, categories) SELECT 'alc_n' || i, $1, 'slack', 'C' || i, 'x.test', 'x', '{emergency}' FROM generate_series(1, $N) i`,
      [T],
    );
    no(
      await ada.post('/api/settings/alert-channels', {
        kind: 'slack',
        name: 'One more',
        url: 'https://93.184.216.34/services/x',
      }),
      409,
      /up to 10 channels/,
    );
    await h.db.query(`DELETE FROM alert_channels`);
    await many(
      30,
      `INSERT INTO audit_sinks (id, tenant_id, name, url, format, signing_secret_enc, enabled) SELECT 'sink_n' || i, $1, 'S' || i, 'https://siem.test', 'json', 'x', false FROM generate_series(1, $N) i`,
      [T],
    );
    no(
      await ada.post('/api/audit/sinks', { name: 'One more', url: 'https://93.184.216.34/x' }),
      409,
      /up to \d+ destinations/,
    );
    await h.db.query(`DELETE FROM audit_sinks`);
  });
  it("MCP is for websites, an app without connectors isn't published, and one can't be tested", async () => {
    const app = (over: object) =>
      ada.post('/api/apps', {
        name: 'N',
        appType: 'web',
        internalHost: 'n.corp',
        internalPort: 443,
        publicAlias: 'n-app',
        ...over,
      });
    no(await app({ appType: 'tcp', mcpServer: true }), 400, /Only web apps/);
    const { id } = yes(await app({}));
    no(await ada.post(`/api/apps/${id}/publish`), 400, /connector group/);
    expect((await ada.post(`/api/apps/${id}/test-connectivity`)).body).toMatchObject({ ok: false });
  });
  it('mail: a password without a name; known-bad files: only so many', async () => {
    no(
      await ada.put('/api/settings/email', {
        host: 'smtp.corp.test',
        port: 587,
        security: 'starttls',
        fromAddress: 'it@corp.test',
        fromName: 'IT',
        password: 'x',
      }),
      400,
      /username for this password/,
    );
    await many(
      5000,
      `INSERT INTO bad_files (tenant_id, sha256, label) SELECT $1, md5(i::text) || md5(i::text), 'x' FROM generate_series(1, $N) i`,
      [T],
    );
    no(await ada.post('/api/bad-files', { files: [{ sha256: 'e'.repeat(64) }] }), 409, /can hold 5000 files/);
    await h.db.query(`DELETE FROM bad_files`);
  });
});

describe('how DNB signs in to an app', () => {
  const key = `SHA256:${'A'.repeat(43)}`;
  const ssh = { kind: 'ssh', logins: ['deploy'], hostKey: key };
  const pg = { kind: 'postgres', user: 'manager', role: 'readers', database: 'x', password: 'p' };
  let id = '';
  let db = '';
  beforeAll(async () => {
    const add = async (alias: string, appType: string, over: object = {}) =>
      yes(
        await ada.post('/api/apps', {
          name: alias,
          appType,
          internalHost: 'x.corp',
          internalPort: 22,
          publicAlias: alias,
          connectorGroupId: 'cg_hq',
          ownerUserId: 'usr_carol',
          ...over,
        }),
      ).id as string;
    id = await add('n-ssh', 'ssh');
    db = await add('n-db', 'database', { protocol: 'postgres' });
    for (const x of [id, db]) yes(await ada.post(`/api/apps/${x}/publish`));
    yes(
      await ada.post('/api/policies', {
        name: 'n',
        effect: 'allow',
        subjects: { users: ['usr_alice'] },
        targets: { applications: [id, db] },
      }),
    );
  });
  it("the owner's part: everything but leaving sessions unrecorded or unwatched", async () => {
    yes(await carol.put(`/api/apps/${id}/sign-in`, ssh));
    no(await carol.put(`/api/apps/${id}/sign-in`, { ...ssh, record: false }), 403, /leave sessions unrecorded/);
    no(await carol.del(`/api/apps/${id}/sign-in`), 403, /leave sessions unrecorded/);
    yes(await ada.put(`/api/apps/${id}/sign-in`, { ...ssh, watch: true }));
    no(await carol.put(`/api/apps/${id}/sign-in`, { ...ssh, watch: false }), 403, /without somebody who watches/);
    no(await carol.put('/api/apps/app_payroll/sign-in', ssh), 403, /application owner or a security admin|permission/);
    no(await erin.get(`/api/apps/${id}/sign-in`), 403, /permission/);
    const other = yes(
      await ada.post('/api/apps', {
        name: 'O',
        appType: 'ssh',
        internalHost: 'o.corp',
        internalPort: 22,
        publicAlias: 'n-other',
      }),
    ).id;
    no(await carol.get(`/api/apps/${other}/sign-in`), 404, /Application not found/);
    yes(await ada.put(`/api/apps/${other}/sign-in`, ssh));
    no(await ada.post(`/api/apps/${other}/sign-in/test`), 409, /connector group/);
  });
  it("what doesn't fit the app, or isn't set up", async () => {
    no(await ada.put(`/api/apps/${db}/sign-in`, { ...pg, role: 'manager' }), 400, /must not be the management account/);
    no(await ada.post(`/api/apps/${db}/sign-in/host-key`), 400, /not an SSH server/);
    no(await ada.post(`/api/apps/${db}/sign-in/test`), 404, /Sign-in settings not found/);
    no(await ada.del(`/api/apps/${db}/sign-in`), 404, /Sign-in settings not found/);
    no(await ada.put(`/api/apps/${db}/sign-in`, ssh), 400, /DNB can sign in to/);
    no(await ada.post(`/api/apps/${id}/sign-in/host-key`), 409, /host key could not be read/); // the connector here has no stream: said as it is
  });
});

describe('policies, requests and reviews', () => {
  it("things that aren't there", async () => {
    const p = { name: 'x', effect: 'allow', subjects: { everyone: true }, targets: { applications: ['app_wiki'] } };
    no(await ada.patch('/api/policies/pol_none', p), 404, /Policy not found/);
    no(
      await ada.post('/api/policies/simulate', { userId: 'usr_alice', appId: 'app_none', authStrength: 'mfa' }),
      404,
      /Application not found/,
    );
    no(
      await alice.post('/api/portal/apps/app_none/requests', { reason: 'I need it now', minutes: 60 }),
      404,
      /Application not found/,
    );
  });
  it("an access request is decided once, whoever is second; an app that is gone can't be opened", async () => {
    await h.db.query(`UPDATE applications SET requests_enabled = true WHERE id = 'app_grafana'`);
    const { id } = yes(
      await erin.post('/api/portal/apps/app_grafana/requests', { reason: 'Incident 77', minutes: 60 }),
    );
    const both = await Promise.all([
      ada.post(`/api/access-requests/${id}/approve`, {}),
      ada.post(`/api/access-requests/${id}/deny`, {}),
    ]);
    expect(both.map((r) => r.status).sort()).toEqual([200, 409]);
    no(
      both.find((r) => r.status === 409)!,
      409,
      /already/,
    );
    await h.db.query(
      `INSERT INTO access_requests (id, tenant_id, user_id, application_id, reason, minutes) VALUES ('areq_gone', $1, 'usr_erin', 'app_echo', 'Incident 78', 60)`,
      [T],
    );
    await h.db.query(`UPDATE applications SET deleted_at = now() WHERE id = 'app_echo'`);
    no(await ada.post('/api/access-requests/areq_gone/approve', {}), 404, /Application not found/);
    await h.db.query(`UPDATE applications SET deleted_at = NULL WHERE id = 'app_echo'`);
    await h.db.query(`DELETE FROM access_requests WHERE id = 'areq_gone'`);
  });
  it('asking twenty times a minute is enough', async () => {
    let last: Answer | undefined;
    for (let i = 0; i < 22; i++)
      last = await erin.post('/api/portal/apps/app_grafana/requests', { reason: 'Incident 79', minutes: 60 });
    no(last!, 429, /Too many requests/);
  });
  it('a review: nobody about themselves, also as an administrator', async () => {
    yes(
      await ada.post('/api/policies', {
        name: 'Ada too',
        effect: 'allow',
        subjects: { users: ['usr_admin'] },
        targets: { applications: ['app_wiki'] },
      }),
    );
    const { id } = yes(await ada.post('/api/access-reviews', { name: 'Own', scope: { applications: ['app_wiki'] } }));
    const mine = (await ada.get(`/api/access-reviews/${id}`)).body.items.find(
      (x: { user_id: string }) => x.user_id === 'usr_admin',
    );
    no(
      await ada.post(`/api/access-reviews/${id}/decisions`, { decision: 'keep', items: [mine.id] }),
      403,
      /Someone else has to answer/,
    );
  });
});

describe('a second administrator', () => {
  const role = (r: string) =>
    h.db.query(
      `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,'usr_alice',$2,'test') ON CONFLICT DO NOTHING`,
      [T, r],
    );
  const waits = (r: Answer) => {
    expect(r.body.error?.code).toBe('APPROVAL_REQUIRED');
    return r.body.error.details.approvalId as string;
  };
  it("nobody refuses their own request, or one above them; a request from another version isn't carried out; and only so many wait", async () => {
    await role('super_admin');
    yes(await ada.patch('/api/settings', { fourEyes: true }));
    try {
      const own = waits(await ada.patch('/api/settings', { enforceGuardrails: false }));
      no(await ada.post(`/api/approvals/${own}/reject`), 403, /withdraw it instead/);
      await h.db.query(
        `UPDATE role_assignments SET role_key = 'security_admin' WHERE user_id = 'usr_alice' AND role_key = 'super_admin'`,
      );
      no(await alice.post(`/api/approvals/${own}/reject`), 403, /another super admin/);
      await role('super_admin');
      yes(await alice.post(`/api/approvals/${own}/reject`));
      no(await alice.post(`/api/approvals/${own}/reject`), 409, /already decided/);
      const old = waits(await ada.patch('/api/settings', { enforceGuardrails: false }));
      await h.db.query(`UPDATE admin_approvals SET route = 'PATCH /api/before' WHERE id = $1`, [old]);
      no(await alice.post(`/api/approvals/${old}/approve`), 409, /can no longer be carried out/);
      await many(
        20,
        `INSERT INTO admin_approvals (id, tenant_id, requested_by, kind, summary, super_only, route, state, expires_at) SELECT 'apr_n' || i, $1, 'usr_admin', 'policy.delete', 'x' || i, false, 'x', '{}', now() + interval '1 day' FROM generate_series(1, $N) i`,
        [T],
      );
      no(
        await ada.patch('/api/settings', { enforceGuardrails: false }),
        409,
        /waiting for a second administrator already/,
      );
    } finally {
      await h.db.query(`DELETE FROM admin_approvals`);
      await h.db.query(`UPDATE tenants SET settings = settings - 'fourEyes', updated_at = now() WHERE id = $1`, [T]);
      await h.db.query(
        `DELETE FROM role_assignments WHERE user_id = 'usr_alice' AND role_key IN ('super_admin', 'security_admin')`,
      );
    }
  });
});

describe('AI agents and services', () => {
  it("names, credentials, and what a person can't lend", async () => {
    const a = yes(await ada.post('/api/agents', { name: 'Helper N' }));
    no(await ada.post('/api/agents', { name: 'helper n' }), 409, /already exists/);
    yes(await ada.post(`/api/agents/${a.id}/credentials`, {}));
    no(await ada.post(`/api/agents/${a.id}/credentials`, {}), 409, /at most two active/);
    no(
      await ada.post('/api/agents/agt_none/trusts', { issuer: 'https://ci.example.com', subject: 'x' }),
      404,
      /Agent not found/,
    );
    no(
      await alice.post('/api/portal/delegations', {
        agentId: 'agt_none',
        applications: ['app_wiki'],
        actions: ['read'],
      }),
      404,
      /Agent not found/,
    );
    no(
      await alice.post('/api/portal/delegations', { agentId: a.id, applications: ['app_none'], actions: ['read'] }),
      404,
      /Application not found/,
    );
  });
});

describe('computers', () => {
  it('ten each, also by enrolling; one that is lost needs the second factor', async () => {
    await many(
      10,
      `INSERT INTO devices (id, tenant_id, user_id, name, os_type, os_version) SELECT 'dev_n' || i, $1, 'usr_erin', 'D' || i, 'linux', '1' FROM generate_series(1, $N) i`,
      [T],
    );
    no(
      await erin.post('/api/portal/devices', {
        name: 'Eleven',
        osType: 'linux',
        osVersion: '1',
        diskEncrypted: true,
        edrRunning: true,
        firewallEnabled: true,
      }),
      409,
      /limit of 10 devices/,
    );
    no(await erin.post('/api/portal/devices/enrollments', { challenge: 'c'.repeat(43) }), 409, /limit of 10 devices/);
    no(await erin.get('/api/portal/devices/enrollments/enr_none'), 404, /Enrollment not found/);
    await strength('usr_erin', 'password');
    no(await erin.post('/api/portal/devices/dev_n1/report-lost'), 403, /authenticator app or passkey/);
    await strength('usr_erin', 'mfa');
    await h.db.query(`DELETE FROM devices WHERE id LIKE 'dev_n%'`);
  });
});

describe('recordings', () => {
  it('letting a session start needs a second factor', async () => {
    await h.db.query(
      `INSERT INTO session_recordings (id, tenant_id, application_id, actor_type, actor_id, actor_label, kind, key_enc, watch_needed) VALUES ('rec_w', $1, 'app_wiki', 'user', 'usr_alice', 'alice', 'ssh', 'x', true)`,
      [T],
    );
    await strength('usr_admin', 'password');
    await h.db.query(`UPDATE tenants SET updated_at = now()`);
    no(await ada.post('/api/recordings/rec_w/watch'), 403, /needs a sign-in with MFA/);
    await strength('usr_admin', 'mfa');
    await h.db.query(`UPDATE tenants SET updated_at = now()`);
    await h.db.query(`DELETE FROM session_recordings`);
  });
});

describe('the operator', () => {
  it("organizations that aren't there, and administrators who can't be invited", async () => {
    for (const [m, p, b] of [
      ['PATCH', '', { status: 'active' }],
      ['POST', '/rotate-key', {}],
      ['POST', '/admin-invite', { email: 'x@corp.test' }],
      ['POST', '/crypto-shred', { confirmSlug: 'x' }],
      ['POST', '/domains', { domain: 'x.test' }],
    ] as const)
      no(await op(m, `/tenants/tnt_none${p}`, b), 404, /Tenant not found/);
    no(await op('POST', `/tenants/${T}/admin-invite`, { email: 'x@break-glass.invalid' }), 400, /reserved/);
    no(
      await op('POST', `/tenants/${T}/admin-invite`, { email: `alice@${DEMO_DOMAIN}` }),
      409,
      /already has an active account/,
    );
    no(
      await op('POST', '/tenants', { name: 'R', slug: 'reserved', adminEmail: 'x@break-glass.invalid' }),
      400,
      /reserved/,
    );
  });
  it('a suspended organization: its people stay out', async () => {
    const t = yes(await op('POST', '/tenants', { name: 'S', slug: 'susp', adminEmail: 'root@susp.test' }));
    const root = new Client(h.app);
    await root.get('/api/auth/session');
    yes(
      await root.post('/api/auth/accept-invite', {
        token: inviteToken(t.adminInviteUrl),
        password: 'four words make sense',
      }),
    );
    yes(await op('PATCH', `/tenants/${t.id}`, { status: 'suspended' }));
    expect((await root.get('/api/portal/apps')).status).toBeGreaterThanOrEqual(401);
  });
});
