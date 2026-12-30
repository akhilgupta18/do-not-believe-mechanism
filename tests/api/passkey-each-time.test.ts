/** An app that wants a passkey each time it is opened: a browser session alone opens nothing. */
import { afterAll, beforeAll, beforeEach, expect, it } from 'vitest';
import { Client, createHarness, FakeConnector, launchTcp, type Harness } from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';

const ORIGIN = 'http://localhost:5173';
let h: Harness;
let fc: FakeConnector;
let ada: Client;
let alice: Client;
const key = new SoftAuthenticator(ORIGIN);
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const addKey = async (c: Client, auth: SoftAuthenticator) => {
  const o = await c.post('/api/auth/passkeys/register/options');
  expect((await c.post('/api/auth/passkeys/register/verify', { response: auth.create(o.body) })).status).toBe(201);
};
const open = (c: Client, passkey?: unknown, app = 'app_wiki') =>
  c.post(`/api/portal/apps/${app}/access`, passkey ? { passkey } : {});
const question = async (c: Client, app = 'app_wiki') => {
  const r = await open(c, undefined, app);
  expect(r.status, JSON.stringify(r.body)).toBe(403);
  expect(r.body.error.code).toBe('PASSKEY_REQUIRED');
  return r.body.error.details.options as Parameters<SoftAuthenticator['get']>[0];
};
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  ada = await as('admin');
  for (const app of ['app_wiki', 'app_echo'])
    expect((await ada.patch(`/api/apps/${app}`, { confirmSessions: true })).status).toBe(200);
  alice = await as('alice');
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
beforeEach(async () => {
  await h.db.query(`DELETE FROM access_sessions`);
});
const sessions = async () => (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM access_sessions`))!.n;

it('without a passkey: told to add one; with one: opens, once per answer', async () => {
  const none = await open(alice);
  expect(none.body.error).toMatchObject({ code: 'PASSKEY_REQUIRED', details: { setup: true } });
  expect(await sessions()).toBe(0);
  await addKey(alice, key);
  const answer = key.get(await question(alice));
  const ok = await open(alice, answer);
  expect(ok.status).toBe(201);
  expect(ok.body.launch.kind).toBe('web');
  expect((await open(alice, answer)).body.error.code).toBe('PASSKEY_REQUIRED');
  expect(await sessions()).toBe(1); // the same answer again
  expect(
    await h.db.one(
      `SELECT details->>'confirmedWithPasskey' AS k FROM audit_events WHERE action = 'session.started' ORDER BY seq DESC LIMIT 1`,
    ),
  ).toEqual({ k: expect.stringMatching(/^pk_/) });
});

it('an answer counts only for its app, its sign-in, its person and its time', async () => {
  const a = key.get(await question(alice));
  expect(
    (await alice.post('/api/portal/apps/app_echo/access', { passkey: a, connect: 'c'.repeat(43) })).body.error.code,
  ).toBe('PASSKEY_REQUIRED');
  const b = key.get(await question(alice));
  const elsewhere = await as('alice');
  expect((await open(elsewhere, b)).status).toBe(403); // another browser of hers
  const c = key.get(await question(alice));
  await h.db.query(`UPDATE webauthn_challenges SET expires_at = now() - interval '1 second'`);
  expect((await open(alice, c)).status).toBe(403);
  const carol = await as('carol');
  const hers = new SoftAuthenticator(ORIGIN);
  await addKey(carol, hers);
  expect((await open(alice, hers.get(await question(alice)))).body.error.code).toBe('ACCESS_DENIED');
  const login = await alice.post('/api/auth/passkeys/login/options');
  expect((await open(alice, key.get(login.body))).status).toBe(403); // a sign-in challenge is no confirmation
  const q = await question(alice);
  const fresh = new Client(h.app);
  await fresh.get('/api/auth/session');
  expect((await fresh.post('/api/auth/passkeys/login/verify', { response: key.get(q) })).status).toBe(401); // nor the other way round
  expect(await sessions()).toBe(0);
});

it('needs the person, not only the key; a copied passkey is noticed', async () => {
  // Signed by the right key, but it says itself that it didn't check who touched it.
  const noOne = Object.assign(Object.create(Object.getPrototypeOf(key)), key, {
    opts: { userVerified: false },
  }) as SoftAuthenticator;
  expect((await open(alice, noOne.get(await question(alice)))).status).toBe(403);
  const again = key.get(await question(alice));
  await h.db.query(`UPDATE webauthn_credentials SET counter = 1000 WHERE user_id = 'usr_alice'`);
  expect((await open(alice, again)).body.error.code).toBe('ACCESS_DENIED');
  expect(
    await h.db.one(`SELECT 1 AS x FROM risk_signals WHERE user_id = 'usr_alice' AND kind = 'passkey_clone'`),
  ).toEqual({ x: 1 });
  await h.db.query(`UPDATE webauthn_credentials SET counter = 0 WHERE user_id = 'usr_alice'`);
  await h.db.query(`DELETE FROM risk_signals`);
});

it('of two answers with the same count at the same moment, from a passkey and its copy, one gets through', async () => {
  const other = await as('alice');
  await other.post('/api/portal/devices/dev_alice_mbp/use-demo');
  for (let round = 0; round < 5; round++) {
    const first = key.get(await question(alice));
    for (const c of (key as unknown as { creds: Map<string, { counter: number }> }).creds.values()) c.counter -= 1;
    const copy = key.get(await question(other));
    const both = await Promise.all([open(alice, first), open(other, copy)]);
    expect(both.map((r) => r.status).sort()).toEqual([201, 403]);
  }
  await h.db.query(`DELETE FROM risk_signals`);
});

it('people without access learn nothing new, and dnb connect gets its code only after the passkey', async () => {
  const bob = await as('bob');
  const no = await open(bob, undefined, 'app_echo');
  expect(no.status === 403 && no.body.error.code !== 'PASSKEY_REQUIRED').toBe(true);
  expect((await launchTcp(alice, 'app_echo')).body.error.code).toBe('PASSKEY_REQUIRED');
  const start = await open(alice, undefined, 'app_echo');
  expect(start.status).toBe(200);
  expect(start.body.launch.step).toBe('start'); // only the command to run: nothing opened yet
});

it("an owner may switch it on; off on a live app is a security admin's", async () => {
  const carol = await as('carol');
  expect((await carol.patch('/api/apps/app_wiki', { confirmSessions: false })).status).toBe(403);
  expect((await carol.patch('/api/apps/app_wiki', { confirmSessions: true })).status).toBe(200);
  await h.db.query(`UPDATE user_sessions SET created_at = now() - interval '2 hours' WHERE user_id = 'usr_admin'`);
  expect((await ada.patch('/api/apps/app_wiki', { confirmSessions: false })).body.error.code).toBe('REAUTH_REQUIRED');
  ada = await as('admin');
  expect((await ada.patch('/api/apps/app_wiki', { confirmSessions: false })).status).toBe(200);
  expect((await open(alice)).status).toBe(201);
});
