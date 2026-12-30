import { spawn } from 'node:child_process';
import { generateKeyPairSync, sign, type JsonWebKey } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { createServer as createHttp, type Server } from 'node:http';
import { createServer, connect as dial, type AddressInfo } from 'node:net';
import { join } from 'node:path';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { serve } from '../../apps/cli/src/client.ts';
import { platformToken, Service } from '../../apps/cli/src/service.ts';
import { forgetKeys } from '../../apps/api/src/services/workloadIdentity.ts';
import { Client } from '../helpers/harness.ts';
import { tcpBench, type TcpBench } from '../helpers/tcpApp.ts';
import { tempDir } from '../helpers/tmp.ts';

/** Services that sign in with what their platform signs for them: here a platform of our own, with the same answers as GitHub. */
const b64 = (o: object | Buffer) => Buffer.from(Buffer.isBuffer(o) ? o : JSON.stringify(o)).toString('base64url');
const newKey = (kid: string) => {
  const k = generateKeyPairSync('rsa', { modulusLength: 2048 });
  return {
    kid,
    private: k.privateKey,
    jwk: { ...k.publicKey.export({ format: 'jwk' }), kid, use: 'sig', alg: 'RS256' } as JsonWebKey,
  };
};
let b: TcpBench;
let platform: Server;
let issuer = '';
let audience = '';
let shown = [] as JsonWebKey[];
let fetched = 0;
const one = newKey('one');
const two = newKey('two');
const jwt = (claims: object = {}, key = one, head: object = {}) => {
  const now = Math.floor(Date.now() / 1000);
  const h = b64({ alg: 'RS256', kid: key.kid, typ: 'JWT', ...head });
  const p = b64({
    iss: issuer,
    aud: audience,
    sub: 'repo:acme/shop:ref:refs/heads/main',
    repository: 'acme/shop',
    ref: 'refs/heads/main',
    run_id: '77',
    iat: now,
    exp: now + 300,
    ...claims,
  });
  return `${h}.${p}.${b64(sign('sha256', Buffer.from(`${h}.${p}`), key.private))}`;
};
const ask = async (clientId: string, token: string, extra: Record<string, string> = {}) => {
  const r = await b.h.app.inject({
    method: 'POST',
    url: '/oauth2/token',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    payload: new URLSearchParams({
      grant_type: 'client_credentials',
      client_id: clientId,
      client_assertion_type: 'urn:ietf:params:oauth:client-assertion-type:jwt-bearer',
      client_assertion: token,
      ...extra,
    }).toString(),
  });
  return { status: r.statusCode, body: r.json() as Record<string, string> };
};
const newService = async (name: string, requireDpop = false) =>
  (await b.admin.post('/api/agents', { name, kind: 'service', requireDpop })).body as {
    id: string;
    credential: { id: string; clientId: string; clientSecret: string };
  };
const trust = (id: string, body: object) => b.admin.post(`/api/agents/${id}/trusts`, { issuer, ...body });

beforeAll(async () => {
  shown = [one.jwk];
  platform = createHttp((req, res) => {
    res.setHeader('content-type', 'application/json');
    if (req.url === '/.well-known/openid-configuration')
      res.end(JSON.stringify({ issuer, jwks_uri: `${issuer}/keys` }));
    else if (req.url === '/keys') {
      fetched++;
      res.end(JSON.stringify({ keys: shown }));
    } else if (req.url?.startsWith('/ask') && req.headers.authorization === 'Bearer job')
      res.end(JSON.stringify({ value: jwt({ aud: new URL(req.url, issuer).searchParams.get('audience') }) }));
    else {
      res.statusCode = 404;
      res.end('{}');
    }
  });
  await new Promise<void>((r) => platform.listen(0, '127.0.0.1', r));
  issuer = `http://127.0.0.1:${(platform.address() as AddressInfo).port}`;
  b = await tcpBench({ allowPrivateIdpUrls: true });
  audience = new URL(b.h.app.deps.config.webOrigin).origin;
}, 60_000);
afterAll(async () => {
  await b?.close();
  platform.close();
});

describe('services without a stored secret', () => {
  it('a job gets a token for exactly what an administrator trusts, and the log says which job it was', async () => {
    const s = await newService('Deploy');
    const t = await trust(s.id, { subject: 'repo:acme/shop:ref:refs/heads/main', claims: { ref: 'refs/heads/main' } });
    expect(t.status, t.text).toBe(201);
    expect(t.body).toMatchObject({ clientId: expect.stringMatching(/^zag_/), audience });
    const ok = await ask(t.body.clientId, jwt());
    expect(ok.status, JSON.stringify(ok.body)).toBe(200);
    expect(ok.body.access_token).toMatch(/^dnba_/);
    expect(
      (await b.h.db.one<{ details: { platform: object } }>(
        `SELECT details FROM audit_events WHERE action = 'agent.token_issued' ORDER BY seq DESC LIMIT 1`,
      ))!.details.platform,
    ).toEqual({ issuer, subject: 'repo:acme/shop:ref:refs/heads/main', runId: '77' });
    const now = Math.floor(Date.now() / 1000);
    const id = t.body.clientId as string;
    const wrong: [string, string, RegExp][] = [
      ['another repository', jwt({ sub: 'repo:evil/shop:ref:refs/heads/main' }), /another job.*\(sub\)/],
      ['a part of the name', jwt({ sub: 'repo:acme/shop:ref:refs/heads/main2' }), /another job/],
      ['another branch', jwt({ ref: 'refs/heads/x' }), /\(ref\)/],
      ['a list', jwt({ ref: ['refs/heads/main'] }), /\(ref\)/],
      ['another audience', jwt({ aud: 'https://other.example' }), /someone else/],
      ['ours and another', jwt({ aud: [audience, 'https://other.example'] }), /someone else/],
      ['no audience', jwt({ aud: undefined }), /someone else/],
      ['another issuer', jwt({ iss: 'https://evil.example' }), /another issuer/],
      ['too old', jwt({ iat: now - 900, exp: now - 300 }), /expired/],
      ['too long', jwt({ exp: now + 90_000 }), /longer than a day/],
      ['no end', jwt({ exp: undefined }), /no time/],
      ['from the future', jwt({ iat: now + 600, exp: now + 900 }), /not valid yet/],
      ['another key', jwt({}, { ...two, kid: 'one' }), /signature/],
      ['no signature', `${b64({ alg: 'none' })}.${jwt().split('.')[1]}.`, /signature/],
      ['a shared secret', jwt({}, one, { alg: 'HS256' }), /signature/],
      ['no token', 'abc', /signature|read/],
      ['nonsense', 'a.b.c', /read/],
    ];
    for (const [what, token, why] of wrong) {
      const r = await ask(id, token);
      expect(r.status, what).toBe(401);
      expect(r.body.error_description, what).toMatch(why);
    }
    expect(
      (await b.h.db.query(`SELECT 1 FROM audit_events WHERE action = 'agent.token_denied' AND target_id = $1`, [s.id]))
        .length,
    ).toBeGreaterThan(5);
    // Its client id is no secret and can't be used as one; the secret of the service doesn't fit the platform's credential.
    expect((await ask('zag_unknown', jwt())).body.error_description).toBe('Unknown client or wrong secret.');
    expect((await ask(s.credential.clientId, jwt())).status).toBe(401);
    expect((await ask(id, jwt(), { client_secret: 'x' })).status).toBe(400);
    expect((await ask(id, jwt(), { client_assertion_type: 'other' })).status).toBe(400);
    for (const secret of ['', 'x', s.credential.clientSecret]) {
      const r = await b.h.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        headers: { authorization: `Basic ${Buffer.from(`${id}:${secret}`).toString('base64')}` },
        payload: { grant_type: 'client_credentials' },
      });
      expect(r.statusCode).toBe(401);
    }
  });

  it('new keys of the issuer are fetched once, however many wrong tokens come', async () => {
    const s = await newService('Rotation');
    const { clientId } = (await trust(s.id, { claims: { repository: 'acme/shop' } })).body;
    forgetKeys();
    expect((await ask(clientId, jwt())).status).toBe(200);
    const before = fetched;
    for (let i = 0; i < 5; i++) expect((await ask(clientId, jwt({}, two))).status).toBe(401);
    expect(fetched).toBe(before); // within a minute: no second look
    shown = [one.jwk, two.jwk];
    // More than a minute later (the kept keys are still fresh enough for the old one): DNB looks once more, by itself.
    const later = Date.now() + 90_000;
    const clock = vi.spyOn(Date, 'now').mockReturnValue(later);
    try {
      const sec = Math.floor(later / 1000);
      expect((await ask(clientId, jwt({ iat: sec, nbf: sec, exp: sec + 300 }, two))).status).toBe(200);
      expect(fetched).toBe(before + 1);
    } finally {
      clock.mockRestore();
    }
    shown = [one.jwk];
    forgetKeys();
  });

  it("a cluster DNB can't reach: its public keys are pasted; revoking ends its tokens", async () => {
    const s = await newService('In the cluster');
    const keys = [two.jwk];
    const far = 'https://kubernetes.default.svc.cluster.local';
    const subject = 'system:serviceaccount:web:shop';
    const t = await trust(s.id, { issuer: far, subject, keys });
    expect(t.status, t.text).toBe(201);
    const mine = jwt({ iss: far, sub: subject }, two);
    const r = await ask(t.body.clientId, mine);
    expect(r.status).toBe(200);
    expect((await ask(t.body.clientId, jwt({ iss: far, sub: 'system:serviceaccount:web:default' }, two))).status).toBe(
      401,
    );
    expect((await ask(t.body.clientId, jwt({ iss: far, sub: subject }, one))).status).toBe(401);
    const seen = (await b.admin.get(`/api/agents/${s.id}`)).body.credentials;
    expect(seen.find((c: { id: string }) => c.id === t.body.id).trust).toEqual({ issuer: far, subject, claims: {} });
    await b.admin.req('DELETE', `/api/agents/${s.id}/credentials/${t.body.id}`);
    expect((await ask(t.body.clientId, mine)).status).toBe(401);
    expect(
      await b.h.db.one(`SELECT 1 FROM agent_tokens WHERE credential_id = $1 AND revoked_at IS NULL`, [t.body.id]),
    ).toBeUndefined();
  });

  it("what an administrator can't save: everyone at an issuer, private keys, too many; and who can't", async () => {
    const s = await newService('Settings');
    for (const body of [
      {},
      { claims: { ref: 'refs/heads/main' } },
      { subject: 'x', issuer: 'ftp://x' },
      { subject: 'x', keys: [{ ...two.private.export({ format: 'jwk' }) }] },
      { subject: 'x', keys: [] },
    ])
      expect((await trust(s.id, body)).status, JSON.stringify(body).slice(0, 80)).toBe(400);
    for (let i = 0; i < 10; i++) expect((await trust(s.id, { subject: `s${i}` })).status).toBe(201);
    expect((await trust(s.id, { subject: 'more' })).status).toBe(409);
    const alice = new Client(b.h.app);
    await alice.login('alice');
    expect((await alice.post(`/api/agents/${s.id}/trusts`, { issuer, subject: 'x' })).status).toBe(403);
  });

  it("dnb in a job: from GitHub's answer to a private service, with a key of its own; also as a program", async () => {
    const echo = createServer((c) => {
      c.on('error', () => undefined);
      c.on('data', (d) => c.write(`echo:${d}`));
    });
    await new Promise<void>((r) => echo.listen(0, '127.0.0.1', r));
    const port = (echo.address() as AddressInfo).port;
    const appId = await b.addApp({ alias: 'ledger', appType: 'tcp', port });
    const s = await newService('Nightly', true);
    const t = await trust(s.id, { claims: { repository: 'acme/shop' } });
    const env = { ACTIONS_ID_TOKEN_REQUEST_URL: `${issuer}/ask?x=1`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'job' };
    const seen: string[] = [];
    const talk = (p: number) =>
      new Promise<string>((r) => {
        const c = dial(p, '127.0.0.1', () => c.write('hi'));
        c.on('data', (d) => {
          c.destroy();
          r(String(d));
        });
        c.on('error', () => r('refused'));
        c.on('close', () => r('closed'));
      });
    // The control plane is asked under the address it calls its own.
    const own = b.h.app.deps.config;
    const me = new Service({ url: b.base, clientId: t.body.clientId, env });
    const was = own.publicUrl;
    try {
      await expect(me.access()).rejects.toThrow(/someone else/); // this test listens at another address than the console's
      own.publicUrl = b.base;
      const again = await tcpAudience(b);
      const ready = new Service({ url: b.base, clientId: t.body.clientId, env: { DNB_ID_TOKEN: jwt({ aud: again }) } });
      await ready.access();
      const srv = await serve({
        url: b.base,
        token: '',
        localPort: 0,
        service: { alias: 'ledger', headers: () => ready.headers() },
        log: (m) => seen.push(m),
      });
      const local = (srv.address() as AddressInfo).port;
      expect(await talk(local)).not.toContain('echo');
      expect(seen.join(' ')).toMatch(/denied|access/i);
      await b.admin.post('/api/policies', {
        name: 'Nightly to ledger',
        effect: 'allow',
        subjects: { agents: [s.id] },
        targets: { applications: [appId] },
      });
      await expect.poll(() => talk(local), { timeout: 8000 }).toBe('echo:hi');
      srv.close();
      const file = join(tempDir('dnb-wi-'), 'token');
      writeFileSync(file, `${jwt({ aud: again })}\n`);
      const run = await new Promise<{ code: number | null; out: string; err: string }>((done) => {
        const c = spawn(process.execPath, [
          'apps/cli/src/cli.ts',
          'connect',
          'ledger',
          '--url',
          b.base,
          '--service',
          t.body.clientId,
          '--id-token-file',
          file,
          '--local-port',
          '28473',
          '--',
          process.execPath,
          '-e',
          `const c=require('net').connect(28473,'127.0.0.1',()=>c.write('job'));c.on('data',d=>{console.log(String(d));process.exit(5)})`,
        ]);
        let out = '';
        let err = '';
        c.stdout.on('data', (d) => {
          out += d;
        });
        c.stderr.on('data', (d) => {
          err += d;
        });
        c.on('close', (code) => done({ code, out: out.trim(), err }));
      });
      expect(run).toMatchObject({ code: 5, out: 'echo:job' });
      expect(run.err).toContain('ledger is available');
    } finally {
      own.publicUrl = was;
      echo.close();
    }
  }, 40_000);

  it('where the token comes from, and what is said when there is none', async () => {
    expect(await platformToken('https://dnb.example', { env: { DNB_ID_TOKEN: ' abc ' } })).toBe('abc');
    const got = await platformToken('https://dnb.example', {
      env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${issuer}/ask?x=1`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'job' },
    });
    expect(JSON.parse(Buffer.from(got.split('.')[1]!, 'base64url').toString())).toMatchObject({
      aud: 'https://dnb.example',
    });
    await expect(platformToken('x', { env: { GITHUB_ACTIONS: 'true' } })).rejects.toThrow('id-token: write');
    await expect(platformToken('x', { env: {} })).rejects.toThrow('--id-token-file');
    await expect(
      platformToken('x', {
        env: { ACTIONS_ID_TOKEN_REQUEST_URL: `${issuer}/ask`, ACTIONS_ID_TOKEN_REQUEST_TOKEN: 'no' },
      }),
    ).rejects.toThrow('HTTP 404');
  });
});
/** The names a token may be made for were worked out when the server started: the console's. */
const tcpAudience = async (x: TcpBench) => new URL(x.h.app.deps.config.webOrigin).origin;
