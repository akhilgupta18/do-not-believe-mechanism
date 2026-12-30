/** Signing in: what a person at an open browser, a thief with the password, or a changed provider must not gain. */
import { afterAll, beforeAll, expect, it } from 'vitest';
import { isSharedIssuer } from '../../apps/api/src/services/federation.ts';
import { Client, createHarness, DEMO_PASSWORD, type Harness } from '../helpers/harness.ts';
import { SoftAuthenticator } from '../helpers/authenticator.ts';

let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h?.close();
});
const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const NEW = 'A-quite-new-Passw0rd-27';

it("a provider anybody can sign in to is known as one, whatever its address looks like; a company's own is not", () => {
  for (const x of [
    'https://gitlab.com',
    'https://gitlab.com/',
    'https://appleid.apple.com',
    'https://www.linkedin.com/oauth',
    'https://slack.com',
    'https://accounts.google.com',
  ])
    expect(isSharedIssuer(x), x).toBe(true);
  for (const x of [
    'https://gitlab.com.evil.example',
    'https://gitlab.acme.example',
    'https://acme.okta.com',
    'https://sso.acme.example/realms/gitlab.com',
  ])
    expect(isSharedIssuer(x), x).toBe(false);
});

it("guessing the current password in somebody's open session: five wrong ones end it, and one signal is raised", async () => {
  const c = await as('bob');
  const other = await as('bob');
  const guess = (x: Client, currentPassword: string) =>
    x.post('/api/auth/password', { currentPassword, newPassword: NEW });
  for (let i = 0; i < 4; i++) expect((await guess(c, `wrong-${i}`)).status).toBe(400);
  expect((await guess(c, 'wrong-5')).status).toBe(401);
  expect((await guess(c, DEMO_PASSWORD)).status, 'the right one comes too late').toBe(401);
  expect(
    await h.db.one(
      `SELECT count(*)::int AS n FROM risk_signals WHERE user_id = 'usr_bob' AND kind = 'failed_logins' AND status = 'open'`,
    ),
  ).toEqual({ n: 1 });
  expect((await other.get('/api/portal/apps')).status, 'their own sign-in goes on').toBe(200);
});

it('the browser where the password was changed stays known; all others are strangers', async () => {
  const c = await as('erin');
  await as('erin');
  const browsers = () =>
    h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM sign_in_browsers WHERE user_id = 'usr_erin'`);
  expect((await browsers())!.n).toBeGreaterThan(1);
  const factors = await h.db.one<{ mfa_enrolled: boolean }>(`SELECT mfa_enrolled FROM users WHERE id = 'usr_erin'`);
  if (factors!.mfa_enrolled)
    await h.db.query(`UPDATE user_sessions SET auth_strength = 'mfa', created_at = now() WHERE user_id = 'usr_erin'`);
  const r = await c.post('/api/auth/password', { currentPassword: DEMO_PASSWORD, newPassword: NEW });
  expect(r.status, JSON.stringify(r.body)).toBe(200);
  expect((await browsers())!.n).toBe(1);
});

it('an older use of a passkey that finishes after a newer one is no sign-in, and the counter never goes back', async () => {
  const c = await as('alice');
  const auth = new SoftAuthenticator('http://localhost:5173');
  expect(
    (
      await c.post('/api/auth/passkeys/register/verify', {
        response: auth.create((await c.post('/api/auth/passkeys/register/options')).body),
      })
    ).status,
  ).toBe(201);
  await h.db.query(`UPDATE webauthn_credentials SET counter = 1000 WHERE user_id = 'usr_alice'`);
  const one = new Client(h.app);
  await one.get('/api/auth/session');
  const o = await one.post('/api/auth/passkeys/login/options');
  expect((await one.post('/api/auth/passkeys/login/verify', { response: auth.get(o.body) })).status).toBe(401);
  expect(await h.db.one(`SELECT counter::int AS n FROM webauthn_credentials WHERE user_id = 'usr_alice'`)).toEqual({
    n: 1000,
  });
});
