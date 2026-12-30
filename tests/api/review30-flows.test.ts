/** Flows that went wrong in the review of 2026-12-30: each one the good way and the way it must be refused. */
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { accessReviewSweep } from '../../apps/api/src/services/accessReviews.ts';
import { guestSweep } from '../../apps/api/src/services/guests.ts';
import { massDownloadSweep, UsageMeter } from '../../apps/api/src/services/unusual.ts';
import { newCsr, signed } from '../helpers/deviceKey.ts';
import { Client, createHarness, DEMO_DOMAIN, DEMO_PASSWORD, enrollmentCode, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let ada: Client;
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const one = <R = Record<string, any>>(sql: string, p: unknown[] = []) => h.db.one<R & object>(sql, p as never);
beforeAll(async () => {
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    allowPrivateIdpUrls: true,
  });
  ada = await as('admin');
});
afterAll(async () => {
  await h?.close();
});
/** Runs `first` in the moment before the statement that matches is sent: what somebody else does in between. */
const justBefore = async <R>(re: RegExp, first: () => Promise<unknown>, during: () => Promise<R>): Promise<R> => {
  const db = h.db as unknown as Record<'one' | 'query', (sql: string, p?: unknown[]) => Promise<unknown>>;
  const real = { one: db.one, query: db.query };
  let done = false;
  for (const k of ['one', 'query'] as const)
    db[k] = async (sql, p) => {
      if (!done && re.test(sql)) {
        done = true;
        await first();
      }
      return real[k].call(h.db, sql, p);
    };
  try {
    return await during();
  } finally {
    Object.assign(db, real);
    expect(done).toBe(true);
  }
};
/** Runs `extra` in the transaction itself, right before its statement that matches: what another request did in this moment. */
const inTx = async <R>(re: RegExp, extra: string, during: () => Promise<R>): Promise<R> => {
  type Tx = { query: (sql: string, p?: unknown[]) => Promise<unknown> };
  const db = h.db as unknown as { tx: (fn: (t: Tx) => Promise<unknown>) => Promise<unknown> };
  const real = db.tx;
  let done = false;
  db.tx = (fn) =>
    real.call(h.db, (t) =>
      fn(
        new Proxy(t, {
          get: (o, k: keyof Tx) =>
            k !== 'query'
              ? o[k]
              : async (sql: string, p?: unknown[]) => {
                  if (!done && re.test(sql)) {
                    done = true;
                    await o.query(extra);
                  }
                  return o.query(sql, p);
                },
        }),
      ),
    );
  try {
    return await during();
  } finally {
    db.tx = real;
    expect(done).toBe(true);
  }
};

describe('someone leaves, says the provider (SCIM)', () => {
  let token = '';
  const scim = (method: string, url: string, body?: unknown) =>
    h.app.inject({
      method: method as 'GET',
      url: `/scim/v2${url}`,
      payload: body as object,
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' },
    });
  const off = { Operations: [{ op: 'replace', path: 'active', value: false }] };
  const refusals = async (id: string) =>
    (await one<{ n: number }>(
      `SELECT count(*)::int AS n FROM audit_events WHERE action = 'scim.user_deactivation_refused' AND target_id = $1`,
      [id],
    ))!.n;
  it('an ordinary person is out at once; with a role it is refused, and somebody hears of it, once a day', async () => {
    token = (await ada.post('/api/scim-tokens', { name: 'Okta' })).body.token;
    const erin = await as('erin');
    expect((await scim('PATCH', '/Users/usr_erin', off)).statusCode).toBe(200);
    expect((await erin.get('/api/portal/apps')).status).toBe(401);
    expect(await refusals('usr_erin')).toBe(0);
    // Carol owns apps.
    expect(
      (await scim('PATCH', '/Users/usr_carol', { Operations: [{ op: 'replace', path: 'displayName', value: 'C' }] }))
        .statusCode,
    ).toBe(403);
    expect(await refusals('usr_carol')).toBe(0); // no leaving
    for (const [method, body] of [
      ['PATCH', off],
      ['PATCH', { Operations: [{ op: 'Replace', value: { active: 'False' } }] }],
      ['PUT', { userName: `carol@${DEMO_DOMAIN}`, active: false }],
      ['DELETE', undefined],
    ] as const)
      expect((await scim(method, '/Users/usr_carol', body)).statusCode, method).toBe(403);
    expect(await refusals('usr_carol')).toBe(1);
  });
  it('the token of a provider ends with the provider', async () => {
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, client_id, issuer_url) VALUES ('idp_gone', $1, 'Gone', 'oidc', true, 'c', 'https://gone.test')`,
      [T],
    );
    token = (await ada.post('/api/scim-tokens', { name: 'Gone', idpId: 'idp_gone' })).body.token;
    expect((await scim('GET', '/Users')).statusCode).toBe(200);
    const r = await ada.del('/api/identity-providers/idp_gone?signOut=true');
    expect(r.body).toMatchObject({ ok: true, scimTokensRevoked: 1 });
    expect((await scim('GET', '/Users')).statusCode).toBe(401);
  });
});

describe('guests', () => {
  const guest = async (id: string, over: object = {}) => {
    await h.db.query(
      `INSERT INTO users (id, tenant_id, email, display_name, status, guest, guest_company, guest_sponsor_id, guest_expires_at, guest_confirmed_at, disabled_by) VALUES ($1,$2,$3,'G',$4,true,'P',$5, now() + interval '5 days', now(), $6)`,
      [
        id,
        T,
        `${id}@partner.test`,
        (over as any).status ?? 'active',
        (over as any).sponsor ?? 'usr_admin',
        (over as any).by ?? null,
      ],
    );
    return () => one(`SELECT status, disabled_by FROM users WHERE id = $1`, [id]);
  };
  it("renewed only with somebody who vouches; an administrator's own stop is lifted under Users", async () => {
    await h.db.query(`UPDATE users SET status = 'disabled' WHERE id = 'usr_dave'`);
    const g1 = await guest('usr_g1', { sponsor: 'usr_dave' });
    await guestSweep(h.app.deps);
    expect(await g1()).toMatchObject({ status: 'disabled', disabled_by: 'guest' });
    const no = await ada.patch('/api/guests/usr_g1', { days: 30 });
    expect(no.status).toBe(409);
    expect(no.body.error.details.reason).toBe('SPONSOR_LEFT');
    expect(await g1()).toMatchObject({ status: 'disabled' });
    expect((await ada.patch('/api/guests/usr_g1', { days: 30, sponsorId: 'usr_admin' })).status).toBe(200);
    await guestSweep(h.app.deps);
    expect((await g1())!.status).not.toBe('disabled');
    const g2 = await guest('usr_g2', { status: 'disabled', by: 'admin' });
    expect((await ada.patch('/api/guests/usr_g2', { days: 30 })).body.error.details.reason).toBe('DISABLED_BY_ADMIN');
    expect(await g2()).toMatchObject({ status: 'disabled' });
    expect((await ada.patch('/api/guests/usr_g2', { restricted: true })).status).toBe(200); // other changes are fine
  });
});

describe('a mass download', () => {
  it('that an administrator resolved stays resolved; new use later is a new signal', async () => {
    const sweep = () => massDownloadSweep(h.app.deps);
    await h.db.query(
      `INSERT INTO app_usage (tenant_id, user_id, application_id, hour, requests, bytes) VALUES ($1,'usr_alice','app_gitlab', date_trunc('hour', now()), 10, 1000000000000)`,
      [T],
    );
    expect(await sweep()).toBe(1);
    const s = await one<{ id: string }>(`SELECT id FROM risk_signals WHERE kind = 'mass_download'`);
    expect((await ada.post(`/api/risk-signals/${s!.id}/resolve`, {})).status).toBe(200);
    expect(await sweep()).toBe(0);
    await h.db.query(`UPDATE risk_signals SET resolved_at = now() - interval '4 hours' WHERE id = $1`, [s!.id]);
    expect(await sweep()).toBe(1);
    await h.db.query(`DELETE FROM risk_signals`);
  });
  it('use that could not be saved is counted the next time; for an app that is gone it is dropped', async () => {
    const meter = new UsageMeter();
    meter.of(T, 'usr_alice', 'app_wiki').bytes(7);
    const away = { query: () => Promise.reject(new Error('connection lost')) };
    await meter.flush(away as never);
    meter.of(T, 'usr_alice', 'app_wiki').bytes(5);
    meter.of(T, 'usr_alice', 'app_none').bytes(5);
    await meter.flush(h.db);
    await meter.flush(h.db);
    const rows = await h.db.query(
      `SELECT application_id, bytes::int FROM app_usage WHERE application_id <> 'app_gitlab'`,
    );
    expect(rows).toEqual([{ application_id: 'app_wiki', bytes: 12 }]);
  });
});

describe('access reviews', () => {
  it('what was removed and given back closes as kept, not as removed', async () => {
    const r = await ada.post('/api/access-reviews', { name: 'Q', scope: { applications: ['app_wiki'] } });
    expect(r.status).toBe(201);
    const items = async () => (await ada.get(`/api/access-reviews/${r.body.id}`)).body.items as any[];
    const [first, second] = (await items()).filter((i) => i.user_id !== 'usr_admin');
    for (const i of [first, second])
      expect(
        (await ada.post(`/api/access-reviews/${r.body.id}/decisions`, { decision: 'remove', items: [i.id] })).status,
      ).toBe(200);
    const m = (await one<{ id: string }>(`SELECT id FROM access_removals WHERE user_id = $1`, [first.user_id]))!;
    expect((await ada.del(`/api/access-removals/${m.id}`)).status).toBe(200);
    expect((await ada.post(`/api/access-reviews/${r.body.id}/close`, { unanswered: 'keep' })).status).toBe(200);
    const after = await items();
    expect(after.find((i) => i.id === first.id)).toMatchObject({ outcome: 'kept', decision: 'keep' });
    expect(after.find((i) => i.id === second.id)).toMatchObject({ outcome: 'removed' });
    await h.db.query(`DELETE FROM access_removals`);
  });
  it('a scheduled one that cannot start is said in the log', async () => {
    await h.db.query(
      `UPDATE tenants SET settings = jsonb_set(settings, '{accessReviews}', '{"everyMonths":3,"days":14,"unanswered":"remove","sensitivities":["critical"],"since":"2020-01-01T00:00:00.000Z"}') WHERE id = $1`,
      [T],
    );
    await h.db.query(`UPDATE applications SET sensitivity = 'low' WHERE sensitivity = 'critical'`);
    await accessReviewSweep(h.app.deps);
    expect(await one(`SELECT reason FROM audit_events WHERE action = 'access_review.not_started'`)).toMatchObject({
      reason: expect.stringMatching(/^The scheduled access review could not start: /),
    });
    await h.db.query(`UPDATE tenants SET settings = settings - 'accessReviews' WHERE id = $1`, [T]);
  });
});

describe('a computer', () => {
  const FACTS = { osType: 'linux', osVersion: '6.1', diskEncrypted: true, edrRunning: true, firewallEnabled: true };
  const enroll = async (c: Client) => {
    const e = await enrollmentCode(c);
    expect(e.status, JSON.stringify(e.body)).toBe(201);
    return async () =>
      h.app.inject({
        method: 'POST',
        url: '/api/device-agent/enroll',
        payload: { code: e.code, verifier: e.verifier, name: 'Box', csr: await newCsr(), ...FACTS },
      });
  };
  it('a code ends with the sign-in it was asked for in', async () => {
    const alice = await as('alice');
    const good = await (await enroll(alice))();
    expect(good.statusCode, good.body).toBe(201);
    const later = await enroll(alice);
    expect((await ada.post('/api/users/usr_alice/revoke-sessions')).status).toBe(200);
    const no = await later();
    expect(no.statusCode).toBe(401);
    expect(no.json().error.message).toMatch(/enrollment code is invalid/);
  });
  it('also when nobody signed out: the time of the sign-in is up, or it is not the sign-in of this person', async () => {
    const devices = async () =>
      (await h.db.query(`SELECT id FROM devices WHERE user_id = 'usr_alice' AND deleted_at IS NULL`)).length;
    const session = (code: string) =>
      `(SELECT user_session_id FROM device_enrollments WHERE id = (SELECT id FROM device_enrollments WHERE user_id = 'usr_alice' ORDER BY created_at DESC LIMIT 1)) /* ${code} */`;
    for (const [name, spoil, repair] of [
      ['expired', `expires_at = now() - interval '1 second'`, `expires_at = now() + interval '1 hour'`],
      ['only half signed in', `state = 'mfa_pending'`, `state = 'active'`],
      ['of somebody else', `user_id = 'usr_bob'`, `user_id = 'usr_alice'`],
    ] as const) {
      const redeem = await enroll(await as('alice'));
      const before = await devices();
      await h.db.query(`UPDATE user_sessions SET ${spoil} WHERE id = ${session(name)}`);
      const no = await redeem();
      expect(no.statusCode, name).toBe(401);
      expect(no.json().error.message).toMatch(/enrollment code is invalid/);
      expect(await devices(), name).toBe(before);
      // Refused, not used up: with the sign-in as it was, the same code works.
      await h.db.query(`UPDATE user_sessions SET ${repair} WHERE id = ${session(name)}`);
      const yes = await redeem();
      expect(yes.statusCode, `${name}: ${yes.body}`).toBe(201);
    }
  });
  /** Ten computers at most: those of a test go again. */
  const tidy = () => h.db.query(`UPDATE devices SET deleted_at = now() WHERE user_id = 'usr_alice' AND name = 'Box'`);
  it('the sign-in ends after the code was accepted, but before the device is there: no device, and the code is not used up', async () => {
    const LOCK = /^SELECT 1 FROM user_sessions WHERE id = \$1 FOR SHARE/;
    const its = `id = (SELECT user_session_id FROM device_enrollments WHERE user_id = 'usr_alice' ORDER BY created_at DESC LIMIT 1)`;
    for (const [name, end, back] of [
      ['signed out', `revoked_at = now()`, `revoked_at = NULL`],
      // Over by the clock, although not yet when this transaction began.
      ['time is up', `expires_at = clock_timestamp()`, `expires_at = now() + interval '1 hour'`],
    ] as const) {
      const redeem = await enroll(await as('alice'));
      const count = async () => (await one(`SELECT count(*)::int AS n FROM devices WHERE user_id = 'usr_alice'`))!.n;
      const before = await count();
      const no = await inTx(LOCK, `UPDATE user_sessions SET ${end} WHERE ${its}`, redeem);
      expect(no.statusCode, `${name}: ${no.body}`).toBe(401);
      expect(no.json().error.message).toMatch(/enrollment code is invalid/);
      expect(await count(), name).toBe(before);
      await h.db.query(`UPDATE user_sessions SET ${back} WHERE ${its}`);
      expect((await redeem()).statusCode, name).toBe(201);
    }
    await tidy();
  });
  // Two connections that wait for each other: only a PostgreSQL server has them.
  it.runIf(!!process.env.DNB_TEST_PG_URL)(
    'two at the same moment: whoever comes second sees what the first did',
    async () => {
      const { default: pg } = await import('pg');
      const other = new pg.Client({ connectionString: h.db.url });
      const watcher = new pg.Client({ connectionString: h.db.url }); // inside a transaction, pg_stat_activity stands still
      await Promise.all([other.connect(), watcher.connect()]);
      /** Until a statement of the API that starts like this waits for a lock. */
      const waits = async (sql: string) => {
        let waiting: string[] = [];
        for (let i = 0; i < 200 && !waiting.some((q) => q.startsWith(sql)); i++) {
          await new Promise((ok) => setTimeout(ok, 50));
          waiting = (
            await watcher.query<{ query: string }>(
              `SELECT query FROM pg_stat_activity WHERE datname = current_database() AND wait_event_type = 'Lock'`,
            )
          ).rows.map((x) => x.query.trim());
        }
        expect(waiting.map((q) => q.slice(0, sql.length))).toContain(sql);
      };
      const count = async () => (await one(`SELECT count(*)::int AS n FROM devices WHERE user_id = 'usr_alice'`))!.n;
      const session = async () =>
        (await one(
          `SELECT user_session_id AS id FROM device_enrollments WHERE user_id = 'usr_alice' ORDER BY created_at DESC LIMIT 1`,
        ))!.id as string;
      try {
        // 1. Signing out comes first, and is not finished yet: the device waits, and then is refused.
        let redeem = await enroll(await as('alice'));
        let before = await count();
        await other.query('BEGIN');
        await other.query(`UPDATE user_sessions SET revoked_at = now() WHERE id = $1`, [await session()]);
        let r = redeem();
        await waits('SELECT 1 FROM user_sessions');
        await other.query('COMMIT');
        expect((await r).statusCode).toBe(401);
        expect(await count()).toBe(before);

        // 2. Nobody changes the sign-in, but its time runs out while the device waits.
        redeem = await enroll(await as('alice'));
        before = await count();
        const id = await session();
        await other.query('BEGIN');
        await other.query(`SELECT 1 FROM user_sessions WHERE id = $1 FOR UPDATE`, [id]);
        await other.query(
          `UPDATE user_sessions SET expires_at = clock_timestamp() + interval '1500 milliseconds' WHERE id = $1`,
          [id],
        );
        await other.query('COMMIT');
        await other.query('BEGIN');
        await other.query(`SELECT 1 FROM user_sessions WHERE id = $1 FOR UPDATE`, [id]);
        r = redeem();
        await waits('SELECT 1 FROM user_sessions');
        await other.query(`SELECT pg_sleep(1.6)`);
        await other.query('COMMIT');
        expect((await r).statusCode).toBe(401);
        expect(await count()).toBe(before);

        // 3. The device comes first: signing out waits until it is there, and nothing is left half done.
        redeem = await enroll(await as('alice'));
        before = await count();
        const mine = await session();
        await other.query('BEGIN');
        await other.query('LOCK TABLE devices IN SHARE MODE'); // holds it at the last step, with the sign-in in its hand
        r = redeem();
        await waits('INSERT INTO devices');
        const out = ada.post('/api/users/usr_alice/revoke-sessions');
        await waits('UPDATE user_sessions SET revoked_at');
        expect((await one(`SELECT revoked_at FROM user_sessions WHERE id = $1`, [mine]))!.revoked_at).toBeNull();
        await other.query('COMMIT');
        expect((await r).statusCode).toBe(201);
        expect((await out).status).toBe(200);
        expect(await count()).toBe(before + 1);
        expect((await one(`SELECT revoked_at FROM user_sessions WHERE id = $1`, [mine]))!.revoked_at).not.toBeNull();
      } finally {
        await other.query('ROLLBACK').catch(() => undefined);
        await Promise.all([other.end(), watcher.end()]);
        await tidy();
      }
    },
  );
  it('a request that was on its way when the certificate was revoked no longer counts', async () => {
    const alice = await as('alice');
    const make = async () => {
      const d = (await (await enroll(alice))()).json();
      const call = (path: string, payload: object) =>
        h.app.inject({
          method: 'POST',
          url: path,
          payload,
          headers: signed({ token: d.agentToken, certPem: d.certificate, path, payload }),
        });
      return { d, call, revoke: () => ada.post(`/api/devices/${d.deviceId}/revoke-certificate`) };
    };
    const { d, call } = await make();
    expect((await call('/api/device-agent/claim-link', {})).statusCode, JSON.stringify(Object.keys(d))).toBe(200);
    expect((await call('/api/device-agent/checkin', FACTS)).statusCode).toBe(200);
    for (const [path, payload, sql] of [
      ['/api/device-agent/claim-link', {}, /^UPDATE device_enrollments SET claim_token_hash/],
      ['/api/device-agent/checkin', FACTS, /^UPDATE devices SET os_type/],
      ['/api/device-agent/certificate', { csr: await newCsr() }, /^UPDATE devices SET prev_cert_fingerprint/],
    ] as const) {
      const x = await make();
      const r = await justBefore(sql, x.revoke, () => x.call(path, payload));
      expect(r.statusCode, `${path} ${r.body}`).toBe(401);
      expect(await one(`SELECT token_hash, cert_fingerprint FROM devices WHERE id = $1`, [x.d.deviceId])).toEqual({
        token_hash: null,
        cert_fingerprint: null,
      });
    }
  });
});

describe('a lost second factor', () => {
  it("is recovered from a sign-in with the DNB password, not from the company's", async () => {
    await h.db.query(
      `UPDATE users SET mfa_enrolled = true, mfa_secret_enc = (SELECT mfa_secret_enc FROM users WHERE id = 'usr_admin') WHERE id = 'usr_bob'`,
    );
    const c = new Client(h.app);
    expect(
      (await c.post('/api/auth/login', { email: `bob@${DEMO_DOMAIN}`, password: DEMO_PASSWORD })).body.mfaRequired,
    ).toBe(true);
    const start = () => c.post('/api/auth/recovery/start');
    const yes = await start();
    expect(yes.body.error?.details?.reason ?? 'started', JSON.stringify(yes.body)).toMatch(/^(NO_MAIL|started)$/); // got as far as the email
    // The same session as a provider without a second factor would have made it.
    await h.db.query(`UPDATE user_sessions SET by_password = false, state = 'active' WHERE user_id = 'usr_bob'`);
    const no = await start();
    expect(no.status).toBe(409);
    expect(no.body.error.details.reason).toBe('PASSWORD_SIGN_IN_NEEDED');
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa', mfa_vouched = true WHERE user_id = 'usr_bob'`);
    expect((await start()).body.error.message).toMatch(/sign out, sign in with your email address and password/);
  });
});

describe('an identity provider', () => {
  let slow: Server;
  let wait: Promise<unknown> = Promise.resolve();
  let issuer = '';
  beforeAll(async () => {
    slow = createServer((_q, r) => {
      void wait.then(() => {
        r.setHeader('content-type', 'application/json');
        r.end(
          JSON.stringify({
            issuer,
            authorization_endpoint: `${issuer}/a`,
            token_endpoint: `${issuer}/t`,
            jwks_uri: `${issuer}/k`,
            response_types_supported: ['code'],
          }),
        );
      });
    });
    await new Promise<void>((r) => slow.listen(0, '127.0.0.1', () => r()));
    issuer = `http://127.0.0.1:${(slow.address() as AddressInfo).port}`;
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, client_id, issuer_url, allowed_domains) VALUES ('idp_two', $1, 'Two', 'oidc', false, 'c', 'https://old.test', '{old-partner.test,corp.test}')`,
      [T],
    );
  });
  afterAll(() => void slow.close());
  const domains = async () =>
    (await one(`SELECT allowed_domains AS d, issuer_url AS i FROM identity_providers WHERE id = 'idp_two'`))!;
  it('saved by a colleague while DNB waits for the new address: the later save is refused, and undoes nothing', async () => {
    const seen = (await ada.get('/api/identity-providers')).body.items.find((x: any) => x.id === 'idp_two').seen;
    let go = () => undefined as void;
    wait = new Promise<void>((r) => (go = r));
    const mine = ada.patch('/api/identity-providers/idp_two', { issuerUrl: issuer, seen });
    await new Promise((r) => setTimeout(r, 200));
    const theirs = await (
      await as('admin')
    ).patch('/api/identity-providers/idp_two', { allowedDomains: ['corp.test'], seen });
    expect(theirs.status, theirs.text).toBe(200);
    go();
    const r = await mine;
    expect(r.status).toBe(409);
    expect(r.body.error.details.reason).toBe('CHANGED_MEANWHILE');
    expect(await domains()).toEqual({ d: ['corp.test'], i: 'https://old.test' });
    expect((await ada.patch('/api/identity-providers/idp_two', { issuerUrl: issuer })).status).toBe(200);
    expect((await domains()).i).toBe(issuer);
  });
  it('taken over: an emergency session switches it off and signs everyone out, and may change nothing else', async () => {
    await h.db.query(`UPDATE identity_providers SET enabled = true WHERE id = 'idp_two'`);
    const erin = await as('dave').catch(() => undefined);
    expect(erin).toBeUndefined(); // disabled above; Bob is here
    const bob = await as('alice');
    await h.db.query(`UPDATE users SET idp_id = 'idp_two' WHERE id = 'usr_alice'`);
    const em = await as('admin');
    await h.db.query(
      `UPDATE user_sessions SET break_glass = true WHERE id = (SELECT id FROM user_sessions WHERE user_id = 'usr_admin' ORDER BY created_at DESC LIMIT 1)`,
    );
    await h.db.query(`UPDATE users SET kind = 'break_glass' WHERE id = 'usr_admin'`).catch(() => undefined);
    try {
      const change = await em.patch('/api/identity-providers/idp_two', { enabled: false, name: 'x' });
      const off = await em.patch('/api/identity-providers/idp_two', { enabled: false, signOut: true });
      expect(change.status).toBe(403);
      expect(off.status, off.text).toBe(200);
      expect(off.body.signedOut).toBeGreaterThan(0);
      expect((await bob.get('/api/portal/apps')).status).toBe(401);
    } finally {
      await h.db.query(`UPDATE users SET kind = 'person' WHERE id = 'usr_admin'`);
      await h.db.query(`UPDATE users SET idp_id = NULL WHERE id = 'usr_alice'`);
    }
  });
});
