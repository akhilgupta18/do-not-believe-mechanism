/** Refusals in the middle of something: an upload that grows too large, a provider's answer that lacks a part, a stopped organization. */
import { execFile } from 'node:child_process';
import { generateKeyPairSync, sign } from 'node:crypto';
import { createServer, request, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import WebSocket from 'ws';
import { Connector } from '../../apps/connector/src/connector.ts';
import { startReview } from '../../apps/api/src/services/accessReviews.ts';
import { Client, createHarness, DEMO_DOMAIN, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

const crowd = vi.hoisted(() => {
  process.env.DNB_MAX_UPLOAD_MB = '2';
  return { people: null as Map<string, object[]> | null };
}); // read when the server is loaded
/** Everybody as it is, or a crowd that would take minutes to make. */
vi.mock('../../apps/api/src/services/entitlements.ts', async (real) => {
  const m = await real<typeof import('../../apps/api/src/services/entitlements.ts')>();
  return {
    ...m,
    whoHasAccess: (...a: Parameters<typeof m.whoHasAccess>) =>
      crowd.people ? Promise.resolve(crowd.people as never) : m.whoHasAccess(...a),
  };
});
const T = 'tnt_demo0000000000000000000000000';
const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString('base64url');
let h: Harness;
let port = 0;
let web: Server;
let got = 0;
let issuer = '';
let claims: Record<string, unknown> = {};
let con: Connector;
let ada: Client;
let alice: Client;
beforeAll(async () => {
  web = createServer((q, r) => {
    if (q.url === '/.well-known/openid-configuration') {
      r.end(
        JSON.stringify({
          issuer,
          authorization_endpoint: `${issuer}/authorize`,
          token_endpoint: `${issuer}/token`,
          jwks_uri: `${issuer}/jwks`,
        }),
      );
      return;
    }
    if (q.url === '/jwks') {
      r.end(JSON.stringify({ keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'k1' }] }));
      return;
    }
    if (q.url === '/token') {
      const body = `${b64({ alg: 'RS256', kid: 'k1' })}.${b64({ iss: issuer, aud: 'c', iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300, ...claims })}`;
      r.end(
        JSON.stringify({ id_token: `${body}.${sign('sha256', Buffer.from(body), privateKey).toString('base64url')}` }),
      );
      return;
    }
    got = 0;
    q.on('data', (d: Buffer) => {
      got += d.length;
    });
    q.on('end', () => r.end(String(got)));
    q.on('error', () => undefined);
  });
  await new Promise<void>((r) => web.listen(0, '127.0.0.1', r));
  issuer = `http://127.0.0.1:${(web.address() as AddressInfo).port}`;
  h = await createHarness({ allowPrivateIdpUrls: true, rateLimitPerMinute: 1e6, sessionRatePerMinute: 1e6 });
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as AddressInfo).port;
  await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_grafana'`, [
    (web.address() as AddressInfo).port,
  ]);
  con = new Connector({
    controlPlaneUrl: `http://127.0.0.1:${port}`,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnbu-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await con.start();
  for (let i = 0; i < 100 && !h.app.deps.streams.connected('cg_hq').length; i++)
    await new Promise((r) => setTimeout(r, 50));
  [ada, alice] = (await Promise.all(
    ['admin', 'alice'].map(async (n) => {
      const c = new Client(h.app);
      await c.login(n);
      return c;
    }),
  )) as [Client, Client];
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  await ada.post('/api/policies', {
    name: 'All of it',
    effect: 'allow',
    priority: 1,
    subjects: { users: ['usr_alice'] },
    targets: { applications: ['app_grafana'] },
  });
  expect((await alice.openApp('app_grafana')).page?.status).toBe(200);
});
afterAll(async () => {
  delete process.env.DNB_MAX_UPLOAD_MB;
  con?.stop();
  web?.closeAllConnections();
  web?.close();
  await h?.close();
});

/** Sends `mb` in pieces, without saying before how much it will be. */
const upload = (mb: number, headers: Record<string, string>, first = '') =>
  new Promise<{ status: number; text: string }>((done, fail) => {
    const r = request(
      {
        host: '127.0.0.1',
        port,
        path: '/upload',
        method: 'POST',
        agent: false,
        headers: { host: `grafana.apps.localhost:${port}`, 'transfer-encoding': 'chunked', ...headers },
      },
      (res) => {
        let text = '';
        res.on('data', (d) => {
          text += d;
        });
        res.on('end', () => done({ status: res.statusCode!, text }));
      },
    );
    r.on('error', (e: NodeJS.ErrnoException) => {
      if (!['ECONNRESET', 'EPIPE'].includes(e.code ?? '')) fail(e);
    });
    const piece = Buffer.alloc(256 * 1024, 0x61);
    let left = mb * 4;
    if (first) r.write(first);
    const next = () => {
      if (left-- <= 0) {
        r.end();
        return;
      }
      if (r.write(piece)) setImmediate(next);
      else r.once('drain', next);
    };
    next();
  });

describe('uploads', () => {
  const person = () => ({
    cookie: alice.cookieHeader(),
    'sec-fetch-site': 'same-origin',
    'content-type': 'application/octet-stream',
  });
  it('arrive whole up to the limit; one that grows beyond it is stopped, and the app never gets all of it', async () => {
    expect(await upload(1.5, person())).toEqual({ status: 200, text: String(1.5 * 1024 * 1024) });
    const r = await upload(4, person());
    expect(r.status).toBe(413);
    expect(r.text).toMatch(/limited to 2 MB/);
    expect(got).toBeLessThan(4 * 1024 * 1024);
  }, 20_000);
  it("an agent's hidden method is found late in a long body, too", async () => {
    const ag = (await ada.post('/api/agents', { name: 'Uploader', requireDpop: false })).body;
    await ada.post('/api/policies', {
      name: 'Uploader',
      effect: 'allow',
      subjects: { agents: [ag.id] },
      targets: { applications: ['app_grafana'] },
    });
    const token = (
      await h.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        payload: { grant_type: 'client_credentials' },
        headers: {
          authorization: `Basic ${Buffer.from(`${ag.credential.clientId}:${ag.credential.clientSecret}`).toString('base64')}`,
        },
      })
    ).json().access_token as string;
    const headers = { 'proxy-authorization': `Bearer ${token}`, 'content-type': 'application/json' };
    expect((await upload(1.5, headers, '{"a":"')).status).toBe(200);
    const late = await new Promise<number>((done, fail) => {
      const r = request(
        {
          host: '127.0.0.1',
          port,
          path: '/upload',
          method: 'POST',
          agent: false,
          headers: { host: `grafana.apps.localhost:${port}`, 'transfer-encoding': 'chunked', ...headers },
        },
        (res) => {
          res.resume();
          done(res.statusCode!);
        },
      );
      r.on('error', (e: NodeJS.ErrnoException) => {
        if (!['ECONNRESET', 'EPIPE'].includes(e.code ?? '')) fail(e);
      });
      r.write(`{"a":"${'a'.repeat(1_400_000)}"`);
      setTimeout(() => r.end(',"_method":"DELETE"}'), 50);
    });
    expect(late).toBe(400);
  }, 20_000);
});

describe('what a provider leaves out', () => {
  it('no email, or no subject: nobody is signed in, and the log says what was missing', async () => {
    await h.db.query(
      `INSERT INTO identity_providers (id, tenant_id, name, kind, enabled, issuer_url, client_id, allowed_domains) VALUES ('idp_l', $1, 'L', 'oidc', true, $2, 'c', '{}')`,
      [T, issuer],
    );
    for (const [over, why] of [
      [{ email: undefined }, /"email" claim is missing/],
      [{ sub: undefined }, /no subject/],
    ] as [object, RegExp][]) {
      const c = new Client(h.app);
      const u = new URL(String((await c.get('/api/auth/oidc/idp_l/start')).headers.location));
      claims = {
        sub: 's',
        email: `new@${DEMO_DOMAIN}`,
        email_verified: true,
        nonce: u.searchParams.get('nonce'),
        ...over,
      };
      const back = await c.get(
        `${new URL(u.searchParams.get('redirect_uri')!).pathname}?code=x&state=${u.searchParams.get('state')}`,
      );
      expect(String(back.headers.location)).toMatch(/\/login\?error=/);
      expect((await c.get('/api/auth/session')).body.user).toBeFalsy();
      expect(
        (await h.db.one<{ reason: string }>(
          `SELECT reason FROM audit_events WHERE action = 'auth.login' AND result <> 'success' ORDER BY seq DESC LIMIT 1`,
        ))!.reason,
      ).toMatch(why);
    }
  });
});

describe('stopped, too many, and not understood', () => {
  it("a suspended organization's computers: told so, and they keep their credential for later", async () => {
    const { sha256 } = await import('../../apps/api/src/lib/crypto.ts');
    await h.db.query(`UPDATE devices SET token_hash = $1 WHERE id = 'dev_alice_mbp'`, [sha256('dnbd_test')]);
    await h.db.query(`UPDATE tenants SET status = 'suspended' WHERE id = $1`, [T]);
    try {
      const r = await h.app.inject({
        method: 'POST',
        url: '/api/device-agent/claim-link',
        headers: { authorization: 'Bearer dnbd_test' },
        payload: {},
      });
      expect([r.statusCode, r.json().error.code]).toEqual([403, 'TENANT_SUSPENDED']);
    } finally {
      await h.db.query(`UPDATE tenants SET status = 'active' WHERE id = $1`, [T]);
    }
    expect(await h.db.one(`SELECT token_hash IS NOT NULL AS has FROM devices WHERE id = 'dev_alice_mbp'`)).toEqual({
      has: true,
    });
  });
  it("a review of more than fifty thousand questions isn't started", async () => {
    crowd.people = new Map([
      [
        'app_wiki',
        Array.from({ length: 50_001 }, (_, i) => ({ userId: `u${i}`, email: 'x', displayName: 'x', viaPolicies: [] })),
      ],
    ]);
    try {
      await expect(
        startReview(
          h.app.deps,
          { tenantId: T, actor: { type: 'system', label: 't' } },
          { name: 'x', days: 1, unanswered: 'keep', scope: { applications: ['app_wiki'] }, createdBy: null },
        ),
      ).rejects.toThrow(/50001 questions. Review fewer apps/);
    } finally {
      crowd.people = null;
    }
    expect(await h.db.one(`SELECT 1 FROM access_reviews`)).toBeFalsy();
  });
  it('the console page of the browser has to begin with text', async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/api/portal/console`, {
      headers: { cookie: alice.cookieHeader(), origin: h.app.deps.config.webOrigin },
    });
    ws.on('open', () => ws.send(Buffer.from([1, 2, 3])));
    expect(
      await new Promise<number>((r) => {
        ws.on('close', (code) => r(code));
        ws.on('error', () => undefined);
      }),
    ).toBe(4403);
  });
  it('demo accounts never go into a real database', async () => {
    const out = await new Promise<string>((done) => {
      execFile(
        process.execPath,
        ['apps/api/src/db/cli.ts', 'seed'],
        {
          env: {
            ...process.env,
            NODE_ENV: 'development',
            DATABASE_URL: process.env.DNB_TEST_PG_URL ?? 'postgres://nobody@127.0.0.1:1/x',
            DNB_DEMO_MODE: 'false',
            PUBLIC_URL: 'https://access.example.com',
          },
          timeout: 30_000,
        },
        (_e, o, err) => done(o + err),
      );
    });
    expect(out).toMatch(process.env.DNB_TEST_PG_URL ? /Refusing to add demo accounts/ : /ECONNREFUSED|Refusing/);
    expect(out).not.toMatch(/demo data seeded/);
  }, 40_000);
});
