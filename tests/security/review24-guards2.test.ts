/** The rest of the protections that could be taken out without a failing test (second review of 2026-12-24, 16-8). */
import { newCsr } from '../helpers/deviceKey.ts';
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import * as x509 from '@peculiar/x509';
import { webcrypto } from 'node:crypto';
import { sha256, totp } from '../../apps/api/src/lib/crypto.ts';
import { passwordGate } from '../../apps/api/src/lib/passwordGate.ts';
import { tooPowerful } from '../../apps/api/src/db/index.ts';
import { MAX_ALL_AGENTS_REQUESTS, MAX_PERSON_REQUESTS } from '../../apps/api/src/routes/appProxy.ts';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { resolveFederatedUser } from '../../apps/api/src/services/federation.ts';
import { InFlight } from '../../apps/api/src/services/rateLimit.ts';
import { exchange } from '../../apps/cli/src/client.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';
import {
  Client,
  createHarness,
  DEMO_DOMAIN,
  DEMO_PASSWORD,
  enrollmentCode,
  FakeConnector,
  inviteToken,
  launchTcp,
  verifiedCheck,
  type Harness,
} from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
const OP = 'op_'.padEnd(48, 'x');
let h: Harness;
let admin: Client;
let con: FakeConnector;
let base = '';
beforeAll(async () => {
  process.env.DNB_PLATFORM_TOKEN = OP;
  h = await createHarness({ signInDiscoveryMissesPerMinute: 5, appSessionRatePerMinute: 15 });
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  base = `http://127.0.0.1:${(h.app.server.address() as { port: number }).port}`;
  admin = new Client(h.app);
  await admin.login('admin');
  con = new FakeConnector(h.app);
  await con.register(h.enrollmentToken);
  await con.heartbeat();
  con.start();
});
afterAll(async () => {
  delete process.env.DNB_PLATFORM_TOKEN;
  con?.stop();
  await h?.close();
});
const as = async (name: string) => {
  const c = new Client(h.app);
  await c.login(name);
  return c;
};
const reason = (r: { body: { error?: { details?: { reason?: string } } } }) => r.body.error?.details?.reason;
const role = (id: string, key: string) =>
  h.db.query(
    `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'test') ON CONFLICT DO NOTHING`,
    [T, id, key],
  );
const noRole = (id: string) =>
  h.db.query(`DELETE FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [id]);
const tenant = async (status: string) => {
  await h.db.query(`UPDATE tenants SET status = $2 WHERE id = $1`, [T, status]);
  authCache(h.db).clear();
};
/** The next call finishes its work and then waits: whatever happens until `release` overtakes the request. */
const pauseOnce = (obj: object, name: string) => {
  const o = obj as Record<string, (...a: unknown[]) => Promise<unknown>>;
  const own = Object.hasOwn(o, name);
  const orig = o[name]!;
  let release!: () => void;
  let hit!: () => void;
  const gate = new Promise<void>((r) => {
    release = r;
  });
  const reached = new Promise<void>((r) => {
    hit = r;
  });
  o[name] = async function (...a: unknown[]) {
    if (own) o[name] = orig;
    else delete o[name];
    const v = await orig.apply(this, a);
    hit();
    await gate;
    return v;
  };
  return { reached, release };
};

it('a superuser, or a user exempt from row-level security, is known as such (production refuses to start with one)', async () => {
  expect(await h.db.ownerTx(tooPowerful)).toBe(true); // the tests' own database user is one
  expect(
    await h.db.ownerTx(async (t) => {
      await t.exec('SET LOCAL ROLE dnb_app');
      return tooPowerful(t);
    }),
  ).toBe(false);
  expect(readFileSync('apps/api/src/server.ts', 'utf8')).toMatch(
    /config\.env === 'production' && \(await db\.ownerTx\(tooPowerful\)\)\) \{[^}]*\}[^}]*process\.exit\(1\)/s,
  );
});

describe('signing in', () => {
  it('looking for organizations is limited at the sign-in, too', async () => {
    const seen = [];
    for (let i = 0; i < 8; i++)
      seen.push(
        (
          await new Client(h.app).post('/api/auth/login', {
            email: 'x@none.test',
            password: 'x',
            organization: `none${i}`,
          })
        ).status,
      );
    expect(seen.slice(0, 4)).not.toContain(429);
    expect(seen.at(-1)).toBe(429);
  });
  it('links of a suspended organization open nothing', async () => {
    const inv = await admin.post('/api/users/invite', { email: 'sus@corp.test', displayName: 'S', sendEmail: false });
    const link = await admin.post('/api/users/usr_erin/password-reset-link', {
      identityCheckId: await verifiedCheck(h.db, 'usr_erin', 'usr_admin', 'password_reset'),
    });
    const token = new URLSearchParams(new URL(link.body.resetUrl).hash.slice(1)).get('token');
    const password = 'Seven-calm-Rivers-41';
    const use = async () => [
      (await new Client(h.app).post('/api/auth/accept-invite', { token: inviteToken(inv.body.inviteUrl), password }))
        .status,
      (await new Client(h.app).post('/api/auth/password-reset', { token, password })).status,
    ];
    await tenant('suspended');
    expect(await use()).toEqual([404, 404]);
    await tenant('active');
    expect(await use()).toEqual([200, 200]);
  });
  it('a lock set by other guesses while the right password waited its turn stays', async () => {
    await h.db.query(
      `UPDATE users SET failed_logins = 0, locked_until = NULL, mfa_enrolled = false WHERE id = 'usr_bob'`,
    );
    const c = new Client(h.app);
    await c.get('/api/auth/session');
    const p = pauseOnce(passwordGate, 'run');
    const answer = c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
    await p.reached;
    await h.db.query(
      `UPDATE users SET failed_logins = 5, locked_until = now() + interval '15 minutes' WHERE id = 'usr_bob'`,
    );
    p.release();
    expect((await answer).status).toBe(401);
    expect(await h.db.one(`SELECT locked_until > now() AS locked FROM users WHERE id = 'usr_bob'`)).toEqual({
      locked: true,
    });
    await h.db.query(`UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = 'usr_bob'`);
  });
});

describe('opening apps', () => {
  it('limits: requests at once for a person and for all agents, and requests per app session', async () => {
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    expect((await alice.openApp('app_wiki')).page?.status).toBe(200);
    const open = () => alice.appReq('wiki', 'GET', '/');
    const ag = (await admin.post('/api/agents', { name: 'limits', requireDpop: false })).body;
    await admin.post('/api/policies', {
      name: 'limits',
      effect: 'allow',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_wiki'] },
    });
    const token = (
      await h.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        payload: {
          grant_type: 'client_credentials',
          client_id: ag.credential.clientId,
          client_secret: ag.credential.clientSecret,
        },
      })
    ).json().access_token;
    const agent = () =>
      h.app.inject({
        url: '/',
        headers: { host: 'wiki.apps.localhost:8080', 'proxy-authorization': `Bearer ${token}` },
      });
    expect((await agent()).statusCode).toBe(200);
    const real = InFlight.prototype.take;
    const asked = new Map<string, number>();
    let full = '';
    const spy = vi.spyOn(InFlight.prototype, 'take').mockImplementation(function (this: InFlight, key, limit) {
      asked.set(key.split(':')[0]!, limit);
      return full && key.startsWith(full) ? null : real.call(this, key, limit);
    });
    try {
      full = 'u:';
      expect((await open()).status).toBe(429);
      full = 'ta:';
      expect((await agent()).statusCode).toBe(429);
      expect((await open()).status).toBe(200);
    } finally {
      spy.mockRestore();
    }
    expect([asked.get('u'), asked.get('ta')]).toEqual([MAX_PERSON_REQUESTS, MAX_ALL_AGENTS_REQUESTS]);
    const seen = [];
    for (let i = 0; i < 20; i++) seen.push((await open()).status);
    expect(seen.at(-1)).toBe(429);
  });
  it("a computer's cookie counts only for its own person", async () => {
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const cookie = alice.cookies.get('dnb_device')!;
    expect(cookie).toBeTruthy();
    const carol = await as('carol');
    carol.cookies.set('dnb_device', cookie);
    const r = await carol.post('/api/portal/apps/app_gitlab/access', {});
    expect(r.status, r.text).toBe(403);
    expect(r.body.error.details.code).toBe('DEVICE_NOT_REGISTERED');
  });
  it('a connect code or a tunnel of a suspended organization, or of an ended sign-in, is worth nothing', async () => {
    const alice = await as('alice');
    await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const code = () => launchTcp(alice, 'app_echo');
    const l = await code();
    await tenant('suspended');
    await expect(exchange(base, l.code, l.verifier)).rejects.toThrow(/invalid|expired/);
    await tenant('active');
    const again = await as('alice');
    await again.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const m = await launchTcp(again, 'app_echo');
    const { token } = await exchange(base, m.code, m.verifier);
    const { default: WebSocket } = await import('ws');
    const closed = () =>
      new Promise<number>((done) => {
        const ws = new WebSocket(`${base.replace('http', 'ws')}/api/tunnel/connect`, {
          headers: { authorization: `Bearer ${token}` },
        });
        ws.on('close', (c) => done(c));
        ws.on('error', () => undefined);
      });
    await tenant('suspended');
    expect(await closed()).toBe(4401);
    await tenant('active');
    expect(await closed()).not.toBe(4401);
    await h.db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = 'usr_alice'`);
    authCache(h.db).clear();
    expect(await closed()).toBe(4401);
  });
});

describe('administrators', () => {
  it("an old session can't hand out a new invitation link", async () => {
    const { id } = (
      await admin.post('/api/users/invite', { email: 'again@corp.test', displayName: 'A', sendEmail: false })
    ).body;
    await role('usr_dave', 'security_admin');
    const dave = await as('dave');
    expect((await dave.post(`/api/users/${id}/resend-invite`, { sendEmail: false })).status).toBe(200);
    await h.db.query(
      `UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_dave' AND revoked_at IS NULL`,
    );
    authCache(h.db).clear();
    expect((await dave.post(`/api/users/${id}/resend-invite`, { sendEmail: false })).body.error.code).toBe(
      'REAUTH_REQUIRED',
    );
  });
  describe('an emergency session', () => {
    let sealed: { id: string; organization: string; account: string; password: string; totpSecret: string };
    let em: Client;
    beforeAll(async () => {
      sealed = (await admin.post('/api/emergency-access', { label: 'x' })).body;
      em = new Client(h.app);
      await em.get('/api/auth/session');
      expect(
        (
          await em.post('/api/auth/emergency', {
            organization: sealed.organization,
            account: sealed.account,
            password: sealed.password,
            code: totp(sealed.totpSecret),
          })
        ).status,
      ).toBe(200);
    });
    it("doesn't mark devices as managed, and doesn't recover its factors by email", async () => {
      expect((await em.patch('/api/devices/dev_bob_win', { managed: true })).status).toBe(403);
      const half = new Client(h.app);
      await half.get('/api/auth/session');
      const id = (await h.db.one<{ id: string }>(
        `SELECT id FROM users WHERE kind = 'break_glass' AND deleted_at IS NULL`,
      ))!.id;
      await half.post('/api/auth/login', { email: `alice@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
      await h.db.query(`UPDATE user_sessions SET user_id = $1, break_glass = true WHERE token_hash = $2`, [
        id,
        sha256(half.cookies.get('dnb_session')!),
      ]);
      authCache(h.db).clear();
      expect([401, 403]).toContain((await half.post('/api/auth/recovery/start')).status);
    });
    it('is ended by super admins only', async () => {
      const id = (await h.db.one<{ id: string }>(
        `SELECT id FROM user_sessions WHERE break_glass AND revoked_at IS NULL ORDER BY created_at LIMIT 1`,
      ))!.id;
      const dave = await as('dave');
      expect((await dave.post(`/api/emergency-access/sessions/${id}/end`)).status).toBe(403);
      expect((await admin.post(`/api/emergency-access/sessions/${id}/end`)).status).toBe(200);
    });
  });
});

describe('checks before a reset', () => {
  it("a second administrator can't confirm a check that isn't theirs to confirm", async () => {
    await h.db.query(
      `INSERT INTO identity_checks (id, tenant_id, user_id, requested_by, purpose, method, code_hash, expires_at) VALUES ('idc_mail', $1, 'usr_bob', 'usr_admin', 'mfa_reset', 'email', 'x', now() + interval '10 minutes')`,
      [T],
    );
    const dave = await as('dave');
    expect((await dave.post('/api/identity-checks/idc_mail/approve')).status).toBe(409);
    expect((await h.db.one<{ s: string }>(`SELECT status AS s FROM identity_checks WHERE id = 'idc_mail'`))!.s).toBe(
      'pending',
    );
  });
  describe('recovering by oneself', () => {
    const half = async () => {
      await h.db.query(
        `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = (SELECT mfa_secret_enc FROM users WHERE id = 'usr_admin'), recovery_until = NULL, email_changed_at = NULL WHERE id = 'usr_carol'`,
      );
      await noRole('usr_carol');
      authCache(h.db).clear();
      const c = new Client(h.app);
      const r = await c.post('/api/auth/login', { email: `carol@${DEMO_DOMAIN}`, password: DEMO_PASSWORD });
      expect(r.body.mfaRequired, r.text).toBe(true);
      return c;
    };
    beforeEach(async () => {
      await h.db.query(`DELETE FROM identity_checks WHERE user_id = 'usr_carol'`);
    });
    it('not without a password here, and not to an address that changed in the last days', async () => {
      const a = await half();
      const hash = (await h.db.one<{ p: string }>(`SELECT password_hash AS p FROM users WHERE id = 'usr_carol'`))!.p;
      await h.db.query(`UPDATE users SET password_hash = NULL WHERE id = 'usr_carol'`);
      const r = await a.post('/api/auth/recovery/start');
      expect(r.status).toBe(409);
      expect(r.body.error.message).toMatch(/Your organization manages/);
      await h.db.query(`UPDATE users SET password_hash = $1 WHERE id = 'usr_carol'`, [hash]);
      const b = await half();
      await h.db.query(`UPDATE users SET email_changed_at = now() - interval '6 days' WHERE id = 'usr_carol'`);
      const n = await b.post('/api/auth/recovery/start');
      expect(n.status).toBe(409);
      expect(reason(n)).toBe('NO_MAIL');
      await h.db.query(`UPDATE users SET email_changed_at = now() - interval '8 days' WHERE id = 'usr_carol'`);
      expect((await b.post('/api/auth/recovery/start')).status).toBe(201);
    });
    it('not for someone who became an administrator on the way', async () => {
      const c = await half();
      expect((await c.post('/api/auth/recovery/start')).status).toBe(201);
      await h.db.query(`UPDATE identity_checks SET email_ok = true, needs_device = false WHERE user_id = 'usr_carol'`);
      await role('usr_carol', 'auditor');
      expect(reason(await c.post('/api/auth/recovery/complete'))).toBe('ADMIN_RECOVERY_BY_HELPDESK');
      expect((await h.db.one<{ m: boolean }>(`SELECT mfa_enrolled AS m FROM users WHERE id = 'usr_carol'`))!.m).toBe(
        true,
      );
      await noRole('usr_carol');
      await role('usr_carol', 'app_owner');
    });
  });
});

describe('people who come from a provider', () => {
  type P = Parameters<typeof resolveFederatedUser>[1];
  const idp = { id: 'idp_g2', tenant_id: T, name: 'G2' } as unknown as P['idp'];
  const come = (o: Partial<P>) =>
    resolveFederatedUser(h.app.deps, {
      idp,
      subject: 's1',
      email: 'one@allowed.test',
      name: 'One',
      emailVerified: true,
      mappedGroups: [],
      ...o,
    } as P);
  beforeAll(async () => {
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, allowed_domains) VALUES ('idp_g2', $1, 'G2', 'oidc', true, 'https://g2.example.test', 'c', ARRAY['allowed.test'])`,
      [T],
    );
  });
  const email = async (id: string) =>
    (await h.db.one<{ e: string }>(`SELECT email AS e FROM users WHERE id = $1`, [id]))!.e;
  it('a new address outside the allowed domains is not taken over; one inside is', async () => {
    const u = await come({});
    await come({ email: 'one@elsewhere.test' });
    expect(await email(u.id)).toBe('one@allowed.test');
    await come({ email: 'uno@allowed.test' });
    expect(await email(u.id)).toBe('uno@allowed.test');
  });
  it('nobody gets an address kept for emergency accounts', async () => {
    const reserved = (await h.db.one<{ e: string }>(
      `SELECT email AS e FROM users WHERE kind = 'break_glass' LIMIT 1`,
    ))!.e.replace(/^[^@]+/, 'someone');
    await h.db.query(`UPDATE identity_providers SET allowed_domains = '{}' WHERE id = 'idp_g2'`);
    await expect(come({ subject: 's2', email: reserved })).rejects.toThrow(/reserved/);
    await h.db.query(`UPDATE identity_providers SET allowed_domains = ARRAY['allowed.test'] WHERE id = 'idp_g2'`);
  });
  it('a group that provisioning manages is filled by provisioning only', async () => {
    await h.db.query(
      `INSERT INTO groups (id, tenant_id, name, scim_managed) VALUES ('grp_prov', $1, 'Provisioned', true), ('grp_free', $1, 'Free', false)`,
      [T],
    );
    const u = await come({ email: 'uno@allowed.test', mappedGroups: ['grp_prov', 'grp_free'] });
    expect(
      (await h.db.query<{ g: string }>(`SELECT group_id AS g FROM group_memberships WHERE user_id = $1`, [u.id])).map(
        (x) => x.g,
      ),
    ).toEqual(['grp_free']);
  });
});

describe('an app that changes while someone decides', () => {
  const draft = async (c: Client, name: string) => {
    const r = await c.post('/api/apps', {
      name,
      appType: 'web',
      internalHost: `${name}.corp.internal`,
      publicAlias: name,
      sensitivity: 'low',
      connectorGroupId: 'cg_hq',
    });
    expect(r.status, r.text).toBe(201);
    return r.body.id as string;
  };
  const host = async (id: string) =>
    (await h.db.one<{ h: string }>(`SELECT internal_host AS h FROM applications WHERE id = $1`, [id]))!.h;
  /** The owner's change has passed every check and is about to be written: what happens now came first. */
  const overtaken = async (carol: Client, id: string, first: () => Promise<unknown>) => {
    const tx = h.db.tx.bind(h.db);
    let done = false;
    const spy = vi.spyOn(h.db, 'tx').mockImplementation((async (fn: Parameters<typeof tx>[0]) => {
      if (!done) {
        done = true;
        await first();
      }
      return tx(fn);
    }) as typeof h.db.tx);
    try {
      return await carol.patch(`/api/apps/${id}`, { internalHost: 'hr-database.corp.internal' });
    } finally {
      spy.mockRestore();
    }
  };
  it("a policy approved, or the app published, meanwhile: the owner's new address is refused", async () => {
    const carol = await as('carol');
    const a = await draft(carol, 'race-a');
    const p = await carol.post('/api/policies/requests', {
      name: 'race',
      effect: 'allow',
      subjects: { groups: ['grp_engineering'] },
      targets: { applications: [a] },
    });
    expect(p.status, p.text).toBe(201);
    const r = await overtaken(carol, a, () =>
      h.db.query(`UPDATE policies SET status = 'active' WHERE id = $1`, [p.body.id]),
    );
    expect(r.status, r.text).toBe(403);
    expect(await host(a)).toBe('race-a.corp.internal');
    const b = await draft(carol, 'race-b');
    expect(
      (await overtaken(carol, b, () => h.db.query(`UPDATE applications SET status = 'published' WHERE id = $1`, [b])))
        .status,
    ).toBe(409);
    expect(await host(b)).toBe('race-b.corp.internal');
  });
});

it('a request of someone who left is not approved', async () => {
  await admin.patch('/api/apps/app_grafana', { requestsEnabled: true });
  await h.db.query(
    `UPDATE users SET mfa_enrolled = false, password_hash = (SELECT password_hash FROM users WHERE id = 'usr_admin') WHERE id = 'usr_bob'`,
  );
  const bob = await as('bob');
  const { id } = (await bob.post('/api/portal/apps/app_grafana/requests', { reason: 'Incident 1234', minutes: 60 }))
    .body;
  expect(id).toBeTruthy();
  await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_bob'`);
  const r = await admin.post(`/api/access-requests/${id}/approve`, {});
  expect(r.status).toBe(409);
  expect(r.body.error.message).toMatch(/no longer active/);
  await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_bob'`);
});

describe('computers, passkeys and connectors', () => {
  const agentEnroll = async (code: string, verifier: string) =>
    h.app.inject({
      method: 'POST',
      url: '/api/device-agent/enroll',
      payload: {
        csr: await newCsr(),
        code,
        verifier,
        name: 'pc',
        osType: 'linux',
        osVersion: '6.1',
        diskEncrypted: true,
        edrRunning: true,
        firewallEnabled: true,
        hostname: 'pc',
        agentVersion: '0.1.0',
      },
    });
  it('ten computers at most, and none for someone who was disabled after the code', async () => {
    const c = await as('alice');
    const e = await enrollmentCode(c);
    expect(e.status, JSON.stringify(e.body)).toBe(201);
    await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_alice'`);
    expect((await agentEnroll(e.code, e.verifier)).statusCode).toBe(401);
    await h.db.query(`UPDATE users SET status = 'active' WHERE id = 'usr_alice'`);
    authCache(h.db).clear();
    const d = await as('alice');
    await h.db.query(
      `INSERT INTO devices (id, tenant_id, user_id, name, os_type, os_version) SELECT 'dev_x' || n, $1, 'usr_alice', 'x', 'linux', '6.1' FROM generate_series(1, 10) n`,
      [T],
    );
    expect((await enrollmentCode(d)).status).toBe(409);
    await h.db.query(`DELETE FROM devices WHERE id LIKE 'dev_x%'`);
  });
  it('an eleventh passkey added at the same moment is refused', async () => {
    const c = await as('alice');
    const add = async () => {
      const au = new SoftAuthenticator('http://localhost:5173');
      const o = await c.post('/api/auth/passkeys/register/options');
      expect(o.status, o.text).toBe(200);
      return { response: au.create(o.body), name: 'k' };
    };
    const last = await add();
    await h.db.query(`DELETE FROM webauthn_credentials WHERE user_id = 'usr_alice'`);
    await h.db.query(
      `INSERT INTO webauthn_credentials (id, tenant_id, user_id, credential_id, public_key, name) SELECT 'wac_n' || n, $1, 'usr_alice', 'cred-n' || n, '', 'x' FROM generate_series(1, 10) n`,
      [T],
    );
    expect((await c.post('/api/auth/passkeys/register/verify', last)).status).toBe(409);
    await h.db.query(`DELETE FROM webauthn_credentials WHERE id LIKE 'wac_n%'`);
  });
  it('a connector removed during its renewal gets no new secret', async () => {
    x509.cryptoProvider.set(webcrypto as unknown as Crypto);
    const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' } as const;
    const keys = (await webcrypto.subtle.generateKey(alg, true, ['sign', 'verify'])) as CryptoKeyPair;
    const csr = (
      await x509.Pkcs10CertificateRequestGenerator.create({ name: 'CN=connector', keys, signingAlgorithm: alg })
    ).toString('pem');
    const token = (await admin.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 })).body.token;
    const r = (
      await h.app.inject({ method: 'POST', url: '/connector/v1/register', payload: { token, name: 'gone', csr } })
    ).json();
    // Removed after the new certificate was made, just before the new secret is stored.
    const one = h.db.one.bind(h.db);
    let removed = 0;
    const spy = vi.spyOn(h.db, 'one').mockImplementation((async (sql: string, params?: unknown[]) => {
      if (sql.startsWith('UPDATE connectors SET prev_secret_hash') && !removed) {
        removed = 1;
        removed = (await admin.del(`/api/connectors/${r.connectorId}`)).status;
      }
      return one(sql, params);
    }) as typeof h.db.one);
    let a: Awaited<ReturnType<typeof h.app.inject>>;
    try {
      a = await h.app.inject({
        method: 'POST',
        url: '/connector/v1/certificate',
        payload: { csr },
        headers: { authorization: `Bearer ${r.secret}` },
      });
    } finally {
      spy.mockRestore();
    }
    expect(removed).toBe(200);
    expect(a.statusCode).toBe(401);
    expect(a.body).not.toContain('dnbcon');
    expect(
      (await h.db.one<{ s: string | null }>(`SELECT secret_hash AS s FROM connectors WHERE id = $1`, [r.connectorId]))!
        .s,
    ).toBeNull();
  });
});
