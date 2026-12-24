/**
 * Step 2 of the 2026-12-15 review: the app proxy and policies. Each test is an attack or a breakage that worked before.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { cookiesForApp, holdCookie, learnCookies, MAX_HELD_NAMES, releaseHeld, sameOriginWrite, bodyOverridePattern } from '../../apps/api/src/routes/portal.ts';
import { loopbackByName, targetDenied } from '../../apps/connector/src/target-guard.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

let h: Harness; let fc: FakeConnector;
let upstream: (job: any) => any = () => ({ ok: true, status: 200, headers: { 'content-type': 'text/html' }, body: 'ok' });
beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000 });
  fc = new FakeConnector(h.app, (job) => upstream(job)); await fc.register(h.enrollmentToken); await fc.heartbeat(); fc.start();
});
afterAll(async () => { fc?.stop(); await h?.close(); });

const as = async (who: string) => { const c = new Client(h.app); await c.login(who); return c; };
const alice = async () => { const c = await as('alice'); await c.post('/api/portal/devices/dev_alice_mbp/use-demo'); return c; };
const app = (alias: string, headers: Record<string, string> = {}) => ({ host: `${alias}.apps.localhost:8080`, 'x-csrf-token': '', ...headers });

describe('cross-site request forgery between apps', () => {
  it('a write from another app\'s page (same site) is refused; the app\'s own pages and other clients go on', async () => {
    const c = await alice(); expect((await c.openApp('app_grafana')).page?.status).toBe(200);
    const before = fc.served.length;
    for (const headers of [{ 'sec-fetch-site': 'same-site' }, { 'sec-fetch-site': 'cross-site' }, { origin: 'http://wiki.apps.localhost:8080' }, { origin: 'http://localhost:5173' }] as Record<string, string>[]) {
      expect((await c.req('POST', '/api/dashboards', { x: 1 }, app('grafana', headers))).status, JSON.stringify(headers)).toBe(403);
    }
    expect(fc.served.length).toBe(before);   // nothing reached the app
    for (const headers of [{ 'sec-fetch-site': 'same-origin' }, { origin: 'http://grafana.apps.localhost:8080' }, {}] as Record<string, string>[]) {
      expect((await c.req('POST', '/api/dashboards', { x: 1 }, app('grafana', headers))).status, JSON.stringify(headers)).toBe(200);
    }
    expect((await c.req('GET', '/', undefined, app('grafana', { 'sec-fetch-site': 'same-site' }))).status).toBe(200);   // links from elsewhere still open pages
  });
  it('the rule itself', () => {
    const self = 'https://crm.apps.example.com';
    expect(sameOriginWrite({ 'sec-fetch-site': 'none' }, self)).toBe(true);           // typed in, or a bookmark
    expect(sameOriginWrite({ origin: 'null' }, self)).toBe(true);                     // the app's own no-referrer pages
    expect(sameOriginWrite({ origin: 'https://CRM.apps.example.com' }, self)).toBe(true);
    expect(sameOriginWrite({ origin: 'https://wiki.apps.example.com' }, self)).toBe(false);
  });
});

describe('cookies planted for the whole apps domain', () => {
  it('HttpOnly cookies an app sets become __Host- cookies on HTTPS, so a sibling app cannot plant one of that name', () => {
    expect(holdCookie('sid=abc; Path=/app; HttpOnly; SameSite=Lax; Max-Age=60', true)).toBe(`__Host-h~${Buffer.from('/app').toString('base64url')}.sid=abc; HttpOnly; SameSite=Lax; Max-Age=60; Path=/; Secure`);
    expect(holdCookie('sid=abc; Path=/; HttpOnly', true)).toBe('__Host-h.sid=abc; HttpOnly; Path=/; Secure');
    expect(holdCookie('__Secure-sid=abc; Path=/; Secure; HttpOnly', true)).toBe('__Host-h.__Secure-sid=abc; HttpOnly; Path=/; Secure');     // can be set for the whole domain, too
    expect(holdCookie('theme=dark; Path=/', true)).toBe('theme=dark; Path=/');            // readable by the page: kept as it is
    expect(holdCookie('__Host-x=1; Path=/; Secure; HttpOnly', true)).toBe('__Host-x=1; Path=/; Secure; HttpOnly');
    expect(holdCookie('sid=abc; HttpOnly', false)).toBe('sid=abc; HttpOnly');              // plain http (development): no __Host-
  });
  it('the app gets its own name back, and a planted copy of a held cookie is dropped', () => {
    expect(cookiesForApp('sid=planted; __Host-h.sid=real; theme=dark; dnb_app=x; __Host-dnb_session=y')).toBe('sid=real; theme=dark');
    expect(cookiesForApp('sid=only-plain')).toBe('sid=only-plain');                        // a name the app never set itself
    expect(cookiesForApp('sid=planted; theme=dark', '/', ['sid'])).toBe('theme=dark');       // first visit in this browser: DNB knows the name
    expect(cookiesForApp('laravel.session=planted; __Host-h.laravel_session=real')).toBe('laravel_session=real');     // PHP reads both as one
    expect(cookiesForApp('laravel.session=planted', '/', ['laravel_session'])).toBe('');
  });
  it('cookies of one name for different paths stay apart, as in a browser', () => {
    const [a, b, root] = ['A; Path=/jenkins', 'B; Path=/sonar/', 'R; Path=/'].map((v) => holdCookie(`JSESSIONID=${v}; HttpOnly`, true).split(';')[0]!);
    expect(new Set([a, b, root].map((c) => c!.split('=')[0])).size).toBe(3); const all = `${root}; ${a}; ${b}`;
    expect(cookiesForApp(all, '/jenkins/job?x=/sonar/')).toBe('JSESSIONID=A; JSESSIONID=R'); expect(cookiesForApp(all, '/sonar/x')).toBe('JSESSIONID=B; JSESSIONID=R');
    expect(cookiesForApp(all, '/jenkins2')).toBe('JSESSIONID=R'); expect(cookiesForApp(`${a}; JSESSIONID=planted`, '/other')).toBe('');
    // Without a path: the folder of the address that set it.
    expect(cookiesForApp(holdCookie('t=1; HttpOnly', true, '/auth/login?a=/b/').split(';')[0]!, '/auth/x')).toBe('t=1'); expect(cookiesForApp(holdCookie('t=1; HttpOnly', true, '/auth/login').split(';')[0]!, '/')).toBe('');
    expect(cookiesForApp(holdCookie('t=1; HttpOnly', true, '/login').split(';')[0]!, '/')).toBe('t=1');
    // Clearing an old one leaves the new one alone.
    expect(releaseHeld(['sid=; Path=/old; Max-Age=0'], '__Host-h.sid=new')).toEqual([]);
    expect(releaseHeld(['JSESSIONID=; Path=/jenkins; Max-Age=0'], all)).toEqual([`${a!.split('=')[0]}=; Path=/; Secure; HttpOnly; Max-Age=0`]);
  });
  it('names an app sets with HttpOnly are remembered; one it also sets openly is not judged, and there is a limit', () => {
    expect(learnCookies([], ['sid=1; HttpOnly', 'theme=dark', '__Host-x=1; HttpOnly'])).toEqual(['sid']); expect(learnCookies(['sid'], ['sid=2; HttpOnly'])).toBeUndefined();
    expect(learnCookies(['sid'], ['sid=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT'])).toBeUndefined();                // signing out, not a second kind
    expect(learnCookies(['csrf'], ['csrf=x; Path=/'])).toEqual(['-csrf']); expect(learnCookies(['-csrf'], ['csrf=x; HttpOnly'])).toBeUndefined();
    const full = Array.from({ length: MAX_HELD_NAMES }, (_x, i) => `n${i}`); expect(learnCookies(full, ['more=1; HttpOnly'])).toBeUndefined();
  });
  it('through the broker: cookies to the app, and a compressed answer on the long-poll path', async () => {
    const c = await alice(); await c.openApp('app_grafana');
    upstream = () => ({ ok: true, status: 200, headers: { 'content-type': 'text/html', 'content-encoding': 'gzip' }, body: 'x' });
    c.cookies.set('sid', 'planted'); c.cookies.set('__Host-h.sid', 'real');   // as the browser would send them
    const r = await c.req('GET', '/', undefined, app('grafana'));
    expect(r.headers['content-encoding']).toBe('gzip');                                   // the connector relays the bytes as they are
    expect(fc.served.at(-1)!.headers!.cookie).toBe('sid=real');
    upstream = () => ({ ok: true, status: 200, headers: { 'content-type': 'text/html' }, body: 'ok' });
  });
});

describe('agents', () => {
  let token = '';
  beforeAll(async () => {
    const admin = await as('admin');
    const ag = await admin.post('/api/agents', { name: 'Form bot', requireDpop: false });
    expect((await admin.post('/api/policies', { name: 'Form bot', effect: 'allow', subjects: { agents: [ag.body.id] }, targets: { applications: ['app_grafana'] }, conditions: { apiRules: { methods: ['GET', 'POST'] } } })).status).toBe(201);
    token = (await h.app.inject({ method: 'POST', url: '/oauth2/token', payload: { grant_type: 'client_credentials', client_id: ag.body.credential.clientId, client_secret: ag.body.credential.clientSecret } })).json().access_token;
  });
  const post = (payload: string, contentType: string) => h.app.inject({ method: 'POST', url: '/api/x', payload, headers: { ...app('grafana'), authorization: `Bearer ${token}`, 'content-type': contentType } });

  it('a method named in a form, multipart or JSON body is refused like the header form', async () => {
    expect((await post('a=1&b=2', 'application/x-www-form-urlencoded')).statusCode).toBe(200);
    const before = fc.served.length;
    expect((await post('a=1&_method=DELETE', 'application/x-www-form-urlencoded')).statusCode).toBe(400);
    expect((await post('%5Fmethod=delete', 'application/x-www-form-urlencoded; charset=utf-8')).statusCode).toBe(400);
    expect((await post('--b\r\nContent-Disposition: form-data; name="_method"\r\n\r\nDELETE\r\n--b--\r\n', 'multipart/form-data; boundary=b')).statusCode).toBe(400);
    expect((await post('{"title":"x","_method":"DELETE"}', 'application/json')).statusCode).toBe(400);
    expect(fc.served.length).toBe(before);
    expect((await post('{"title":"_method is a word"}', 'application/json')).statusCode).toBe(200);
  });
  it('which bodies are looked at', () => {
    expect(bodyOverridePattern('text/plain')).toBeNull();
    expect(bodyOverridePattern('application/vnd.api+json')).not.toBeNull();
  });
});

describe('the request signature', () => {
  it('one signature, version 1, that also binds the request id and the names', async () => {
    const admin = await as('admin');
    expect((await admin.post('/api/apps/app_grafana/rotate-secret')).status).toBe(200);
    const c = await alice(); await c.openApp('app_grafana');
    expect((await c.req('GET', '/', undefined, app('grafana'))).status).toBe(200);
    const seen = fc.served.at(-1)!.headers!;
    expect(seen['x-dnb-signature']).toMatch(/^v1=[0-9a-f]{64}$/);
    expect(seen['x-dnb-signature-v3']).toBeUndefined();
    expect(seen['x-dnb-header-version']).toBe('1');
  });
});

describe('app owners and connector targets', () => {
  it('an owner cannot test a draft address nobody approved (no mapping of the internal network)', async () => {
    const carol = await as('carol');
    const draft = await carol.post('/api/apps', { name: 'Scan', appType: 'web', internalHost: '10.9.8.7', internalPort: 22, publicAlias: 'scan-me', connectorGroupId: 'cg_hq' });
    expect(draft.status, JSON.stringify(draft.body)).toBe(201);
    const r = await carol.post(`/api/apps/${draft.body.id}/test-connectivity`);
    expect(r.status).toBe(403);
    expect(r.body.error.details.reason).toBe('ADDRESS_NOT_APPROVED');
    const admin = await as('admin');
    expect((await admin.post(`/api/apps/${draft.body.id}/test-connectivity`)).status).toBe(200);   // a security admin may
  });
  it('the connector reaches loopback only when the target is written as loopback', async () => {
    expect(loopbackByName('127.0.0.1.nip.io', ['127.0.0.1'])).toBe(true);
    expect(loopbackByName('intranet', ['127.0.1.1'])).toBe(true);
    expect(loopbackByName('intranet', ['::ffff:127.0.0.1'])).toBe(true);
    expect(loopbackByName('localhost', ['127.0.0.1'])).toBe(false);
    expect(loopbackByName('api.localhost', ['::1'])).toBe(false);
    expect(loopbackByName('127.0.0.1', ['127.0.0.1'])).toBe(false);
    expect(loopbackByName('db.internal', ['10.0.0.5'])).toBe(false);
    expect(await targetDenied('localhost')).toBeNull();
  });
});

describe('a connector outage', () => {
  it('does not end the access sessions of the group: once it is back, the app works without a relaunch', async () => {
    const c = await alice(); await c.openApp('app_grafana');
    expect((await c.req('GET', '/', undefined, app('grafana'))).status).toBe(200);
    await h.db.query(`UPDATE connectors SET last_heartbeat_at = now() - interval '1 hour', status = 'offline'`);
    await h.db.query(`SELECT pg_notify('dnb_invalidate', 'all')`).catch(() => undefined);
    const down = await c.req('GET', '/', undefined, app('grafana'));
    expect(down.status).toBe(503);
    expect(await h.db.one(`SELECT count(*)::int AS n FROM access_sessions WHERE application_id = 'app_grafana' AND terminated_at IS NOT NULL AND termination_reason LIKE '%CONNECTOR_UNAVAILABLE%'`)).toEqual({ n: 0 });
    await fc.heartbeat();
    expect((await c.req('GET', '/', undefined, app('grafana'))).status).toBe(200);
  });
});
