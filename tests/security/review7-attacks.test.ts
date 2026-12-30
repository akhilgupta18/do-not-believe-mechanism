/**
 * Regression tests for the security drill of December 2026 (threat model A82 to A89).
 * Every test is an attack that worked before the first release and must keep failing.
 */
import { EventEmitter } from 'node:events';
import { createServer as createHttp } from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import { createServer, type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import WebSocket from 'ws';
import { Connector } from '../../apps/connector/src/connector.ts';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { ROUTE_DOCS } from '../../apps/api/src/lib/http.ts';
import { rateKey } from '../../apps/api/src/lib/ssrf.ts';
import { overridesMethod } from '../../apps/api/src/services/proxy/body.ts';
import { closeReason, controlMessage, StreamHub } from '../../apps/api/src/services/streams.ts';
import { MAX_TUNNELS } from '../../apps/api/src/routes/tunnel.ts';
import { clearOfMinuteEnd, Client, createHarness, FakeConnector, launchTcp, type Harness } from '../helpers/harness.ts';

let h: Harness;
let fc: FakeConnector;
beforeAll(async () => {
  h = await createHarness({
    rateLimitPerMinute: 1_000_000,
    sessionRatePerMinute: 1_000_000,
    signInDiscoveryMissesPerMinute: 30,
    reverifySeconds: 30,
  });
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

const as = async (who: string) => {
  const c = new Client(h.app);
  await c.login(who);
  return c;
};
const alice = async () => {
  const c = await as('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  return c;
};
const app = (alias: string, headers: Record<string, string> = {}) => ({
  host: `${alias}.apps.localhost:8080`,
  'x-csrf-token': '',
  ...headers,
});

describe('proxied apps', () => {
  it('a client cannot add identity or address headers in a spelling that CGI-style servers read as ours', async () => {
    const c = await alice();
    expect((await c.openApp('app_grafana')).page?.status).toBe(200);
    const r = await c.req(
      'GET',
      '/salaries',
      undefined,
      app('grafana', {
        x_dnb_groups: 'Finance',
        'x-dnb_user-email': 'ceo@corp.test',
        'x.dnb.access': 'ALLOW',
        x_forwarded_for: '10.0.0.1',
        x_real_ip: '10.0.0.1',
        x_original_url: '/admin',
        transfer_encoding: 'chunked',
        api_key: 'kept',
      }),
    );
    expect(r.status).toBe(200);
    const seen = fc.served.at(-1)!.headers!;
    expect(seen['x-dnb-groups']).toBe('Engineering,All%20Staff');
    expect(Object.keys(seen).filter((k) => /[_.]/.test(k))).toEqual(['api_key']); // the app's own headers still arrive
  });

  it('read-only access cannot be turned into a write with a method override', async () => {
    const c = await as('erin');
    const o = await c.openApp('app_wiki');
    expect(o.launch.body.decision.outcome).toBe('BROWSER_ISOLATION');
    const before = fc.served.length;
    for (const name of ['x-http-method-override', 'X-HTTP-Method', 'x_method_override'])
      expect((await c.req('GET', '/page/1', undefined, app('wiki', { [name]: 'DELETE' }))).status, name).toBe(403);
    expect((await c.req('GET', '/page/1?a=1&_method=delete', undefined, app('wiki'))).status).toBe(403);
    expect(fc.served.length).toBe(before);
    expect((await c.req('GET', '/page/1', undefined, app('wiki'))).status).toBe(200); // reading goes on
    expect(overridesMethod({ accept: '*/*' }, '/x?method=1&q=_method')).toBe(false);
  });

  it('an agent that may only GET and POST cannot DELETE through an override', async () => {
    const admin = await as('admin');
    const ag = await admin.post('/api/agents', { name: 'Override bot', requireDpop: false });
    expect(
      (
        await admin.post('/api/policies', {
          name: 'Override bot',
          effect: 'allow',
          subjects: { agents: [ag.body.id] },
          targets: { applications: ['app_grafana'] },
          conditions: { apiRules: { methods: ['GET', 'POST'] } },
        })
      ).status,
    ).toBe(201);
    const t = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: ag.body.credential.clientId,
        client_secret: ag.body.credential.clientSecret,
      },
    });
    const call = (headers: Record<string, string>, url = '/api/x') =>
      h.app.inject({
        method: 'POST',
        url,
        payload: {},
        headers: { ...app('grafana'), authorization: `Bearer ${t.json().access_token}`, ...headers },
      });
    expect((await call({})).statusCode).toBe(200);
    const before = fc.served.length;
    expect((await call({ 'x-http-method-override': 'DELETE' })).statusCode).toBe(400);
    expect((await call({}, '/api/x?_method=DELETE')).statusCode).toBe(400);
    expect(fc.served.length).toBe(before);
  });

  it('a session used from a blocked country does not live on the decision made for its owner', async () => {
    const c = await alice();
    await c.post('/api/portal/demo-location', { country: 'DE' });
    await c.openApp('app_grafana');
    expect((await c.req('GET', '/', undefined, app('grafana'))).status).toBe(200);
    const stolen = new Client(h.app);
    for (const [k, v] of c.cookies) stolen.cookies.set(k, v);
    stolen.cookies.set('dnb_demo_country', 'KP');
    expect((await stolen.req('GET', '/', undefined, app('grafana'))).status).toBe(403);
  });
});

describe('application owners', () => {
  it("cannot walk around an app's policy by publishing its server under a harmless name", async () => {
    const admin = await as('admin');
    await h.db.query(`UPDATE applications SET internal_host = 'payroll.corp.internal' WHERE id = 'app_payroll'`);
    const broad = await admin.post('/api/policies', {
      name: 'Staff: low apps',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { sensitivities: ['low'] },
      conditions: { minAuthStrength: 'mfa' },
    });
    const carol = await as('carol');
    expect((await carol.post('/api/portal/apps/app_payroll/access')).status).toBe(403);
    const mk = await carol.post('/api/apps', {
      name: 'Lunch menu',
      appType: 'web',
      protocol: 'http',
      internalHost: 'payroll.corp.internal',
      internalPort: 9104,
      publicAlias: 'lunch',
      sensitivity: 'low',
      connectorGroupId: 'cg_hq',
    });
    const pub = await carol.post(`/api/apps/${mk.body.id}/publish`);
    expect(pub.status).toBe(403);
    expect(pub.body.error.details.reason).toBe('ADMIN_REVIEW_REQUIRED');
    expect((await carol.post(`/api/portal/apps/${mk.body.id}/access`)).status).toBe(403);
    // A security admin can publish it, and a policy that names the app (which an admin approved) is enough for the owner.
    const named = await admin.post('/api/policies', {
      name: 'Lunch',
      effect: 'allow',
      subjects: { everyone: true },
      targets: { applications: [mk.body.id] },
      conditions: {},
    });
    expect((await carol.post(`/api/apps/${mk.body.id}/publish`)).status).toBe(200);
    for (const p of [broad, named]) await admin.del(`/api/policies/${p.body.id}`);
    // Without a general policy owners publish by themselves, as before: nobody can open the app until a policy is approved.
    const own = await carol.post('/api/apps', {
      name: 'Own app',
      appType: 'web',
      internalHost: 'own.corp.internal',
      publicAlias: 'own-app',
      sensitivity: 'low',
      connectorGroupId: 'cg_hq',
    });
    expect((await carol.post(`/api/apps/${own.body.id}/publish`)).body.warning).toMatch(/nobody can access/);
  });

  it('do not see the names of emergency accounts', async () => {
    expect((await (await as('carol')).get('/api/emergency-access')).status).toBe(403);
    expect((await (await as('dave')).get('/api/emergency-access')).status).toBe(200); // auditors do
  });
});

describe('sign-in', () => {
  it('wrong passwords cannot lock an emergency account during an outage; wrong codes after the right password can', async () => {
    const admin = await as('admin');
    const a = (await admin.post('/api/emergency-access', { label: 'Safe' })).body;
    const tryIt = async (password: string, code: string) => {
      const c = new Client(h.app);
      await c.get('/api/auth/session');
      return (await c.post('/api/auth/emergency', { organization: a.organization, account: a.account, password, code }))
        .status;
    };
    for (let i = 0; i < 12; i++) expect(await tryIt('WRONG', '000000')).toBe(401);
    expect(await tryIt(a.password, totp(a.totpSecret))).toBe(200);
    const bad = totp(a.totpSecret) === '000000' ? '111111' : '000000';
    for (let i = 0; i < 5; i++) await tryIt(a.password, bad);
    expect(
      (await h.db.one<{ locked: boolean }>(`SELECT locked_until > now() AS locked FROM users WHERE id = $1`, [a.id]))!
        .locked,
    ).toBe(true);
  });

  it('limits per address count an IPv6 network as one client', async () => {
    expect(rateKey('2001:db8:1:1::1')).toBe(rateKey('2001:DB8:1:1:ffff:abcd:0:9'));
    expect(rateKey('2001:db8:1:2::1')).not.toBe(rateKey('2001:db8:1:1::1'));
    expect(rateKey('2001:db8::1')).toBe('2001:db8:0:0::/64');
    expect(rateKey('::1')).toBe('0:0:0:0::/64');
    expect(rateKey('fe80::1%eth0')).toBe('fe80:0:0:0::/64');
    expect(rateKey('::ffff:203.0.113.9')).toBe('203.0.113.9');
    expect(rateKey('203.0.113.9')).toBe('203.0.113.9');
    await clearOfMinuteEnd();
    let refused = 0;
    for (let i = 1; i <= 60; i++)
      if (
        (
          await h.app.inject({
            method: 'GET',
            url: `/api/auth/providers?org=nobody${i}`,
            remoteAddress: `2001:db8:7:7::${i.toString(16)}`,
          })
        ).statusCode === 429
      )
        refused++;
    expect(refused).toBe(30);
  });
});

describe('availability', () => {
  it('a hijacked connector cannot crash the gateway with a malformed message', async () => {
    for (const bad of ['null', '5', '"x"', '[]', '{', '', '{"t":"close","sid":"1"}', '{"t":"opened","sid":null}'])
      expect(controlMessage(bad), bad).toBeNull();
    expect(controlMessage('{"t":["x"],"sid":1,"msg":{"a":1},"win":"9","n":null}')).toEqual({
      t: undefined,
      sid: 1,
      msg: undefined,
      win: undefined,
      n: undefined,
    });
    const ws = Object.assign(new EventEmitter(), {
      OPEN: 1,
      readyState: 1,
      isPaused: false,
      bufferedAmount: 0,
      send() {},
      close() {},
      terminate() {},
      ping() {},
    });
    const hub = new StreamHub();
    hub.attach('con_evil', 'cg_x', ws as never);
    try {
      for (const m of ['null', '0', '[null]', '{"t":"ack","sid":1,"n":1e308}'])
        expect(() => ws.emit('message', Buffer.from(m), false), m).not.toThrow();
    } finally {
      ws.emit('close');
      hub.close();
    }
  });

  it('close reasons fit into the 123 bytes of the protocol, whatever the language', () => {
    for (const t of ['short', 'ü'.repeat(120), '€'.repeat(120), 'a' + '😀'.repeat(60)]) {
      const r = closeReason(t);
      expect(Buffer.byteLength(r)).toBeLessThanOrEqual(123);
      expect(t.startsWith(r)).toBe(true);
      expect(r.length).toBeGreaterThan(4);
    }
  });

  it("malformed provisioning operations are the client's error, not ours", async () => {
    const t = await (await as('admin')).post('/api/scim-tokens', { name: 'fuzz' });
    const headers = { authorization: `Bearer ${t.body.token}`, 'content-type': 'application/scim+json' };
    const u = await h.app.inject({
      method: 'POST',
      url: '/scim/v2/Users',
      headers,
      payload: JSON.stringify({ userName: 'fuzz@corp.test' }),
    });
    for (const op of [
      null,
      5,
      { op: 'add', path: 5, value: 'x' },
      { op: 'add', path: {}, value: 'x' },
      { op: 'add', path: [null], value: 'x' },
    ]) {
      expect(
        (
          await h.app.inject({
            method: 'PATCH',
            url: `/scim/v2/Users/${u.json().id}`,
            headers,
            payload: JSON.stringify({ Operations: [op] }),
          })
        ).statusCode,
        JSON.stringify(op),
      ).toBe(400);
    }
    expect((await h.app.inject({ method: 'GET', url: '/scim/v2/Users/%00', headers })).statusCode).toBe(400);
  });

  it('one person cannot open an unlimited number of tunnels', async () => {
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    const port = (h.app.server.address() as AddressInfo).port;
    const srv = createServer((s) => {
      s.on('error', () => undefined);
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_echo'`, [
      (srv.address() as AddressInfo).port,
    ]);
    const admin = await as('admin');
    const tok = await admin.post('/api/connector-groups/cg_hq/enrollment-token', { replicas: 1 });
    const dir = mkdtempSync(join(tmpdir(), 'dnbc-'));
    const con = new Connector({
      controlPlaneUrl: `http://127.0.0.1:${port}`,
      enrollmentToken: tok.body.token,
      stateDir: dir,
      log: () => undefined,
    });
    const all: WebSocket[] = [];
    try {
      await con.start();
      await expect.poll(() => h.app.deps.streams.local().length).toBeGreaterThan(0);
      const c = await alice();
      const acc = await launchTcp(c, 'app_echo');
      expect(acc.status).toBe(201);
      const ex = await h.app.inject({
        method: 'POST',
        url: '/api/tunnel/exchange',
        payload: { code: acc.code, verifier: acc.verifier },
      });
      const refused: string[] = [];
      const open = () =>
        new Promise<void>((r) => {
          const w = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect`, {
            headers: { authorization: `Bearer ${ex.json().token}` },
          });
          all.push(w);
          w.on('open', () => r());
          w.on('error', () => r());
          w.on('close', (_code, why) => refused.push(String(why)));
        });
      for (let i = 0; i < (MAX_TUNNELS + 20) / 20; i++) await Promise.all(Array.from({ length: 20 }, open));
      await expect.poll(() => refused.length, { timeout: 15_000 }).toBe(20);
      expect(refused[0]).toMatch(/too many open connections/);
      // An app that answers "101 Switching Protocols" without being asked: an error page, not a request that hangs.
      const odd = createServer((x) => {
        x.on('error', () => undefined);
        x.on('data', () => x.write('HTTP/1.1 101 Switching Protocols\r\nupgrade: x\r\nconnection: upgrade\r\n\r\n'));
      });
      await new Promise<void>((r) => odd.listen(0, '127.0.0.1', () => r()));
      await h.db.query(
        `UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_grafana'`,
        [(odd.address() as AddressInfo).port],
      );
      expect((await c.openApp('app_grafana')).page?.status).toBe(502);
      odd.close();
      // Closed ones free their place.
      all
        .filter((w) => w.readyState === WebSocket.OPEN)
        .slice(0, 20)
        .forEach((w) => w.close());
      await expect.poll(() => refused.length, { timeout: 15_000 }).toBe(40);
      const before = refused.length;
      await open();
      await new Promise((r) => setTimeout(r, 500));
      expect(refused.length).toBe(before);
    } finally {
      all.forEach((w) => w.terminate());
      con.stop();
      srv.close();
      rmSync(dir, { recursive: true, force: true });
    }
  }, 60_000);

  it('no route answers garbage in the address or the body with a server error', async () => {
    const c = await as('admin');
    const crashed = new Set<string>();
    const docs = [...new Map(ROUTE_DOCS.map((d) => [d.method + d.url, d])).values()].filter(
      (d) => !/logout|crypto-shred|kill-switch/.test(d.url),
    );
    const ids = ["x'%20OR%201=1--", '%00', '..%2f..', '%F0%9F%98%80', '__proto__', '%ff'];
    const queries = [
      '?limit=1e9&offset=-1&before=99999999999999999999',
      '?before=9223372036854775807&offset=9007199254740991&limit=100',
      '?q=%25%5c_&status=x&from=0000&to=x',
      '?limit=1&limit=2&q=a&q=b&org=a&org=b&email=a&email=b&code=a&code=b&next=a&next=b&state=a&state=b',
      '?org=%00&email=%00&q=%00&action=%00&code=%00&domain=%00&next=%00',
      '?code=x&state=x&next=%2F%2Fevil.example&error=x',
    ];
    const bodies: unknown[] = [
      [],
      { name: { $ne: null }, email: [], id: 1e308 },
      { a: 'x'.repeat(50_000) },
      { name: '\ud800', token: '\u0000' },
    ];
    for (const d of docs) {
      const url = (id: string) => d.url.replace(/:\w+/g, id).replaceAll('*', id);
      const body = d.method === 'GET' ? undefined : {};
      const tries: [string, unknown][] = [
        ...(/[:*]/.test(d.url) ? ids.map((id): [string, unknown] => [url(id), body]) : []),
        ...queries.map((q): [string, unknown] => [url('x1') + q, body]),
        ...(d.method === 'GET' ? [] : bodies.map((b): [string, unknown] => [url('x1'), b])),
      ];
      for (const [u, b] of tries) {
        const r = await c.req(d.method, u, b);
        if (r.status >= 500)
          crashed.add(`${r.status} ${d.method} ${u.slice(0, 110)} ${JSON.stringify(b)?.slice(0, 40)}`);
      }
    }
    expect([...crashed]).toEqual([]);
  }, 240_000);
});

// Last: an https installation switches the cookie names for this whole process.
describe('https installations', () => {
  it('the state cookie of single sign-on cannot be planted by a sibling origin (https)', async () => {
    const s = await createHarness({
      publicUrl: 'https://access.example.com',
      webOrigin: 'https://access.example.com',
      allowPrivateIdpUrls: true,
    });
    let base = '';
    const idp = createHttp((_q, r) => {
      r.setHeader('content-type', 'application/json');
      r.end(
        JSON.stringify({
          issuer: base,
          authorization_endpoint: `${base}/a`,
          token_endpoint: `${base}/t`,
          jwks_uri: `${base}/j`,
        }),
      );
    });
    await new Promise<void>((r) => idp.listen(0, '127.0.0.1', () => r()));
    base = `http://127.0.0.1:${(idp.address() as AddressInfo).port}`;
    try {
      const t = await s.db.one<{ id: string }>('SELECT id FROM tenants LIMIT 1');
      await s.db.query(
        `INSERT INTO identity_providers (id, tenant_id, name, kind, issuer_url, client_id, enabled) VALUES ('idp_x', $1, 'X', 'oidc', $2, 'c', true)`,
        [t!.id, base],
      );
      const r = await s.app.inject({ method: 'GET', url: '/api/auth/oidc/idp_x/start' });
      const cookie = String(r.headers['set-cookie']);
      const loc = new URL(String(r.headers.location));
      const state = loc.searchParams.get('state');
      expect(cookie).toMatch(/^__Host-dnb_oidc=/);
      expect(cookie).toMatch(/; Path=\/;/);
      expect(cookie).toContain('Secure');
      expect(cookie).not.toMatch(/domain/i);
      // The same value under the name a sibling could set is not accepted.
      const planted = await s.app.inject({
        method: 'GET',
        url: `${new URL(loc.searchParams.get('redirect_uri')!).pathname}?code=x&state=${state}`,
        headers: { cookie: cookie.split(';')[0]!.replace('__Host-', '') },
      });
      expect(String(planted.headers.location)).toContain('error=sso_expired');
    } finally {
      idp.close();
      await s.close();
    }
  });
});
