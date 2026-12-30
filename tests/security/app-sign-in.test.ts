/**
 * Apps that sign people in themselves, behind DNB: SAML and OIDC answers that a provider's site posts, and the
 * Authorization header (Basic, a page's own token). Both ways: what has to work, and what an attacker would try.
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import {
  MAX_SIGN_IN_PATHS,
  offersThatWork,
  passesToApp,
  postAgainPage,
  signInAnswer,
  signInPathOk,
} from '../../apps/api/src/services/proxy/signIn.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

const HOST = 'grafana.apps.localhost:8080';
const ACS = '/saml/acs?idp=1';
const FORM = 'application/x-www-form-urlencoded';
let h: Harness;
let fc: FakeConnector;
let admin: Client;
let alice: Client;
let answer: Record<string, string | string[]> = {};
let status = 200;

beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  fc = new FakeConnector(h.app, () => ({
    ok: true,
    status,
    headers: { 'content-type': 'text/html', ...answer } as Record<string, string>,
    body: 'ok',
  }));
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = new Client(h.app);
  await admin.login('admin');
  alice = new Client(h.app);
  await alice.login('alice');
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  expect((await admin.patch('/api/apps/app_grafana', { signInPaths: [ACS] })).status).toBe(200);
  expect((await alice.openApp('app_grafana')).page?.status).toBe(200);
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});
beforeEach(() => {
  answer = {};
  status = 200;
});

const post = (c: Client, path: string, body: string, headers: Record<string, string>) =>
  c.req('POST', path, body, { host: HOST, 'x-csrf-token': '', 'content-type': FORM, ...headers });
/** As a browser posts the provider's form: from another site, so without SameSite cookies. */
const fromProvider = (path: string, body: string, headers: Record<string, string> = {}) =>
  post(new Client(h.app), path, body, {
    origin: 'https://login.example.com',
    'sec-fetch-site': 'cross-site',
    'sec-fetch-mode': 'navigate',
    ...headers,
  });

describe("a sign-in answer from the provider's site", () => {
  it('is posted again from the app itself, and then reaches the app as this person', async () => {
    const before = fc.served.length;
    const first = await fromProvider(ACS, 'SAMLResponse=PHNhbWw%2B&RelayState=%2Fd%2F1&evil=1');
    expect(first.status).toBe(200);
    expect(fc.served.length).toBe(before); // nothing went to the app without cookies
    expect(first.text).toContain('action="/saml/acs?idp=1"');
    expect(first.text).toContain('name="SAMLResponse" value="PHNhbWw+"');
    expect(first.text).toContain('name="RelayState" value="/d/1"');
    expect(first.text).not.toContain('evil');
    const csp = String(first.headers['content-security-policy']);
    const nonce = /nonce="([^"]+)"/.exec(first.text)![1]!;
    expect(csp).toBe(`default-src 'none'; script-src 'nonce-${nonce}'; base-uri 'none'; frame-ancestors 'self'`);
    expect(first.headers['cache-control']).toBe('no-store');
    expect(first.headers['referrer-policy']).toBe('same-origin');

    const body = 'SAMLResponse=PHNhbWw%2B&RelayState=%2Fd%2F1';
    const again = await post(alice, ACS, body, { origin: `http://${HOST}`, 'sec-fetch-site': 'same-origin' });
    expect(again.status).toBe(200);
    const got = fc.served.at(-1)!;
    expect(got.path).toBe(ACS);
    expect(Buffer.from(got.bodyB64!, 'base64').toString()).toBe(body);
    expect(got.headers!['x-dnb-user-email']).toContain('alice');
  });

  it('works for OpenID Connect and from another app of the same site', async () => {
    for (const b of ['code=a&state=b', 'id_token=a&state=b', 'error=access_denied&state=b'])
      expect((await fromProvider(ACS, b)).status, b).toBe(200);
    expect((await fromProvider(ACS, 'code=a&state=b', { 'sec-fetch-site': 'same-site' })).status).toBe(200);
  });

  it('without an open app session, the app is started from its beginning', async () => {
    const r = await post(new Client(h.app), ACS, 'SAMLResponse=a', { 'sec-fetch-site': 'same-origin' });
    expect(r.status).toBe(302);
    expect(new URL(String(r.headers.location)).searchParams.get('next')).toBe('/');
  });

  it('nothing else from another site gets in: other addresses, other content, other forms', async () => {
    const before = fc.served.length;
    const signedIn = (path: string, body: string, headers: Record<string, string> = {}) =>
      post(alice, path, body, { 'sec-fetch-site': 'cross-site', origin: 'https://evil.example', ...headers });
    for (const path of ['/saml/acs', '/saml/acs?idp=1&x=1', '/saml/acs?idp=2', '/SAML/acs?idp=1', '/api/users'])
      expect((await signedIn(path, 'SAMLResponse=a')).status, path).toBe(403);
    for (const body of ['', 'name=x', 'code=a', 'state=b', 'SAMLResponse=a&SAMLResponse=b'])
      expect((await signedIn(ACS, body)).status, body).toBe(400);
    expect((await signedIn(ACS, 'SAMLResponse=a', { 'content-encoding': 'gzip' })).status).toBe(400);
    expect((await signedIn(ACS, `SAMLResponse=${'a'.repeat(1024 * 1024 + 1)}`)).status).toBe(400);
    expect((await signedIn(ACS, '{"SAMLResponse":"a"}', { 'content-type': 'application/json' })).status).toBe(403);
    expect((await signedIn(ACS, 'SAMLResponse=a', { 'content-type': 'text/plain' })).status).toBe(403);
    expect(fc.served.length).toBe(before);
  });

  it('what a provider sends cannot become part of the page', async () => {
    const r = await fromProvider(ACS, `SAMLResponse=${encodeURIComponent('"><script>alert(1)</script>')}`);
    expect(r.text).not.toContain('<script>alert');
    expect(r.text).toContain('&quot;&gt;&lt;script&gt;');
    expect(postAgainPage('/a?b="><x>', [], 'n')).not.toContain('<x>');
  });
});

describe('the setting', () => {
  it('takes only what a browser would send unchanged', () => {
    for (const ok of ['/saml/acs', '/signin-oidc', '/?option=saml_acs', '/a%20b', '/users/saml/callback?x=1&y=2'])
      expect(signInPathOk(ok), ok).toBe(true);
    for (const bad of [
      ...['', 'saml', '//evil.example', 'https://x/saml', '/a b', '/a#b', '/a\\b', '/a/../b', '/a/%2e%2E/b', '/./a'],
      ...['/__dnb/start', '/__DNB/x', '/acs?_method=DELETE', '/a"b', '/ä', `/${'a'.repeat(300)}`],
    ])
      expect(signInPathOk(bad), bad).toBe(false);
  });

  it('is for web apps, a few addresses, and once live for security admins', async () => {
    const set = (c: Client, id: string, signInPaths: string[]) => c.patch(`/api/apps/${id}`, { signInPaths });
    expect((await set(admin, 'app_grafana', ['/a/../b'])).status).toBe(400);
    const many = Array.from({ length: MAX_SIGN_IN_PATHS + 1 }, (_, i) => `/a${i}`);
    expect((await set(admin, 'app_grafana', many)).status).toBe(400);
    expect((await set(admin, 'app_echo', ['/acs'])).status).toBe(400);
    await h.app.deps.db.query(
      `UPDATE applications SET owner_user_id = (SELECT id FROM users WHERE email LIKE 'carol@%') WHERE id = 'app_grafana'`,
    );
    const carol = new Client(h.app);
    await carol.login('carol');
    const no = await set(carol, 'app_grafana', [ACS, '/more']);
    expect(no.status).toBe(403);
    expect(no.body.error.message).toContain('sign-in addresses');
    expect((await admin.get('/api/apps/app_grafana')).body.sign_in_paths).toEqual([ACS]);
    expect((await set(carol, 'app_grafana', [])).status).toBe(200); // fewer is always fine
    // It counts at once: the same post is now a write from another site.
    expect((await post(alice, ACS, 'SAMLResponse=a', { 'sec-fetch-site': 'cross-site' })).status).toBe(403);
    expect((await set(admin, 'app_grafana', [ACS, ACS])).status).toBe(200);
    expect((await admin.get('/api/apps/app_grafana')).body.sign_in_paths).toEqual([ACS]);
  });
});

describe("the app's own Authorization header", () => {
  const get = (headers: Record<string, string>) =>
    alice.req('GET', '/api/me', undefined, { host: HOST, 'x-csrf-token': '', ...headers });

  it("a person's password window and a page's own token reach the app, next to who DNB says it is", async () => {
    for (const authorization of ['Basic YWxpY2U6cHc=', 'Bearer eyJhbGciOi.x.y', 'Token abc']) {
      expect((await get({ authorization })).status).toBe(200);
      const got = fc.served.at(-1)!.headers!;
      expect(got.authorization).toBe(authorization);
      expect(got['x-dnb-user-email']).toContain('alice');
      expect(got['proxy-authorization']).toBeUndefined();
    }
  });

  it("DNB's own tokens and Windows sign-in don't", async () => {
    for (const authorization of ['Bearer dnbapp_abc', 'bearer  dnbscim_abc', 'Negotiate YII=', 'NTLM TlRM']) {
      expect((await get({ authorization })).status, authorization).toBe(200);
      expect(fc.served.at(-1)!.headers!.authorization, authorization).toBeUndefined();
    }
    expect(passesToApp(undefined)).toBe(false);
  });

  it('it opens nothing by itself: without an app session the app is not asked', async () => {
    const before = fc.served.length;
    const r = await new Client(h.app).req('GET', '/api/me', undefined, { host: HOST, authorization: 'Basic YTpi' });
    expect(r.status).toBe(302);
    expect(fc.served.length).toBe(before);
  });

  it('the browser is asked for a password, and not for a Windows sign-in that cannot work', async () => {
    status = 401;
    answer = { 'www-authenticate': 'Negotiate, NTLM, Basic realm="Files, old"' };
    const r = await get({});
    expect(r.status).toBe(401);
    expect(r.headers['www-authenticate']).toBe('Basic realm="Files, old"');
    answer = { 'www-authenticate': 'Negotiate' };
    expect((await get({})).headers['www-authenticate']).toBeUndefined();
    const digest = 'Digest realm="a", nonce="b", qop="auth,auth-int", stale=false';
    expect(offersThatWork(digest)).toBe(digest);
  });
});

it('fields: only those of the standards, each once', () => {
  const read = (b: string, headers = {}) => signInAnswer(headers, Buffer.from(b));
  expect(read('wa=wsignin1.0&wresult=x&_method=DELETE')).toEqual([
    ['wa', 'wsignin1.0'],
    ['wresult', 'x'],
  ]);
  expect(read('SAMLRequest=x')).toEqual([['SAMLRequest', 'x']]); // signing out
  expect(read('RelayState=x')).toBeNull();
  expect(read('SAMLResponse=x', { 'content-type': `${FORM}; charset=utf-16` })).toBeNull();
});
