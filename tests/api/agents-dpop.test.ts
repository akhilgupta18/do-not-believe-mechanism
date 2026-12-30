/** Roadmap item 7: agent tokens bound to the agent's own key, with the example clients from docs/examples. */
import { SharedRateLimiter } from '../../apps/api/src/services/rateLimit.ts';
import { TenantLimiter } from '../../apps/api/src/services/tenant.ts';
import { execFile, execFileSync } from 'node:child_process';
import { resolve } from 'node:path';
import { promisify } from 'node:util';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { WebSocket } from 'ws';
import { createServer } from 'node:http';
import { totp } from '../../apps/api/src/lib/crypto.ts';
import { AppError } from '../../apps/api/src/lib/errors.ts';
import { clearOfMinuteEnd, Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

interface Example {
  url: string;
  proof(method: string, url: string, token?: string): string;
  token(): Promise<string>;
  headers(method: string, url: string): Promise<Record<string, string>>;
  fetch(url: string, init?: RequestInit): Promise<Response>;
}
const file = resolve('docs/examples/dnb-agent.mjs');
const { DnbAgent } = (await import(file)) as { DnbAgent: new (o: object) => Example };
interface Agent {
  id: string;
  credential: { clientId: string; clientSecret: string };
}
let h: Harness;
let fc: FakeConnector;
let admin: Client;
let ag: Agent;
let port = 0;
let base = '';
const HOST = 'grafana.apps.localhost:8080';
const PUBLIC = 'http://localhost:8080';
const client = (a: Agent, url = PUBLIC) =>
  new DnbAgent({ url, clientId: a.credential.clientId, clientSecret: a.credential.clientSecret });
const basic = (a: Agent) =>
  `Basic ${Buffer.from(`${a.credential.clientId}:${a.credential.clientSecret}`).toString('base64')}`;
const ask = (a: Agent, dpop?: string, extra = '') =>
  h.app.inject({
    method: 'POST',
    url: '/oauth2/token',
    payload: `grant_type=client_credentials${extra}`,
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      authorization: basic(a),
      ...(dpop === undefined ? {} : { dpop }),
    },
  });
/** A bound token, with the client whose key it belongs to. */
const bound = async (a = ag) => {
  const c = client(a);
  const r = await ask(a, c.proof('POST', `${PUBLIC}/oauth2/token`));
  expect(r.statusCode, r.body).toBe(200);
  return { c, tok: r.json().access_token as string, body: r.json() };
};
const call = (headers: Record<string, string>, o: { method?: 'GET' | 'POST'; path?: string; host?: string } = {}) =>
  h.app.inject({
    method: o.method ?? 'GET',
    url: o.path ?? '/api/dashboards/1',
    headers: { host: o.host ?? HOST, ...headers },
    payload: o.method === 'POST' ? '{}' : undefined,
  });
const at = (path = '/api/dashboards/1', host = HOST) => `http://${host}${path}`;
const refused = async () =>
  h.db.query<{ reason: string; details: { code?: string } }>(
    `SELECT reason, details FROM audit_events WHERE action = 'agent.request' AND result = 'denied' AND actor_id = $1 ORDER BY seq`,
    [ag.id],
  );

beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(h.app);
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
  admin = new Client(h.app);
  await admin.login('admin');
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as { port: number }).port;
  base = `http://127.0.0.1:${port}`;
  const r = await admin.post('/api/agents', { name: 'Bound bot' });
  expect(r.status).toBe(201);
  ag = r.body;
  expect(
    (
      await admin.post('/api/policies', {
        name: 'Bound → Grafana',
        effect: 'allow',
        subjects: { agents: [ag.id] },
        targets: { applications: ['app_grafana'] },
        conditions: { apiRules: { methods: ['GET', 'POST'] } },
        obligations: { requestsPerMinute: 1000 },
      })
    ).status,
  ).toBe(201);
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

describe('getting a token', () => {
  it('a new agent has to prove its key; the token is bound to it', async () => {
    const none = await ask(ag);
    expect(none.statusCode).toBe(400);
    expect(none.json()).toMatchObject({
      error: 'invalid_dpop_proof',
      error_description: expect.stringMatching(/DPoP header/),
    });
    const t = await bound();
    expect(t.body).toMatchObject({ token_type: 'DPoP', expires_in: 900 });
    expect((await admin.get(`/api/agents/${ag.id}`)).body.require_dpop).toBe(true);
  });
  it('a proof for another address or used before is refused, and said in the audit log', async () => {
    const c = client(ag);
    const p = c.proof('POST', `${PUBLIC}/oauth2/token`);
    expect((await ask(ag, p)).statusCode).toBe(200);
    expect((await ask(ag, p)).json().error_description).toMatch(/used before/);
    expect((await ask(ag, c.proof('POST', 'http://evil.example/oauth2/token'))).json().error).toBe(
      'invalid_dpop_proof',
    );
    expect((await ask(ag, 'rubbish')).statusCode).toBe(400);
    expect(
      await h.db.query(
        `SELECT 1 FROM audit_events WHERE action = 'agent.token_denied' AND actor_id = $1 AND reason LIKE '%used before%'`,
        [ag.id],
      ),
    ).toHaveLength(1);
  });
});

describe('using it', () => {
  it('works with its key, in either header; the proof never reaches the app', async () => {
    const { c, tok } = await bound();
    const n = fc.served.length;
    expect((await call({ authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), tok) })).statusCode).toBe(200);
    expect(
      (
        await call(
          {
            'proxy-authorization': `DPoP ${tok}`,
            authorization: 'Bearer app-key',
            dpop: c.proof('GET', `${at()}?x=1`, tok),
          },
          { path: '/api/dashboards/1?x=2' },
        )
      ).statusCode,
    ).toBe(200);
    expect(fc.served).toHaveLength(n + 2);
    const seen = fc.served.at(-1)!.headers!;
    expect(seen.dpop).toBeUndefined();
    expect(seen.authorization).toBe('Bearer app-key');
    expect(JSON.stringify(fc.served.slice(n))).not.toContain(tok);
  });
  it("a stolen token is useless: without a proof, as a bearer token, with the thief's key, with a recorded proof", async () => {
    await clearOfMinuteEnd(20);
    const { c, tok } = await bound();
    const thief = client(ag);
    const used = c.proof('GET', at(), tok);
    const n = fc.served.length;
    expect((await call({ authorization: `DPoP ${tok}`, dpop: used })).statusCode).toBe(200);
    const tries: [Record<string, string>, object, RegExp][] = [
      [{ authorization: `Bearer ${tok}` }, {}, /bound to a key/],
      [{ 'proxy-authorization': `Bearer ${tok}` }, {}, /bound to a key/],
      [{ authorization: `DPoP ${tok}` }, {}, /bound to a key/],
      [{ authorization: `Bearer ${tok}`, dpop: c.proof('GET', at(), tok) }, {}, /bound to a key/],
      [{ authorization: `DPoP ${tok}`, dpop: thief.proof('GET', at(), tok) }, {}, /another key/],
      [{ authorization: `DPoP ${tok}`, dpop: used }, {}, /used before/],
      [{ authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), tok) }, { method: 'POST' }, /another method/],
      [{ authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), tok) }, { path: '/api/admin' }, /another address/],
      [
        { authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), tok) },
        { host: 'wiki.apps.localhost:8080' },
        /another address/,
      ],
      [{ authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), 'dnba_other') }, {}, /ath/],
    ];
    for (const [headers, o, why] of tries) {
      const r = await call(headers, o);
      expect(r.statusCode).toBe(401);
      expect(r.json().error).toMatchObject({
        code: 'UNAUTHENTICATED',
        message: expect.stringMatching(why),
        details: { reason: 'DPOP_PROOF' },
      });
      expect(r.headers['www-authenticate']).toMatch(/^DPoP error="invalid_dpop_proof", algs="ES256/);
    }
    expect(fc.served).toHaveLength(n + 1);
    const log = await refused();
    expect(log.filter((x) => x.details.code === 'DPOP_PROOF').length).toBeGreaterThanOrEqual(tries.length);
  });
  it("a thief can't get the real agent suspended, not even by asking for apps that don't exist", async () => {
    await clearOfMinuteEnd(20);
    const { c, tok } = await bound();
    for (let i = 0; i < 25; i++) {
      expect((await call({ authorization: `Bearer ${tok}` })).statusCode).toBe(401);
      await call({ authorization: `Bearer ${tok}` }, { host: `nope${i}.apps.localhost:8080` });
    }
    expect((await admin.get(`/api/agents/${ag.id}`)).body.status).toBe('active');
    expect((await call({ authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), tok) })).statusCode).toBe(200);
  });
  it("a flood with a copied token does not push the agent's own refusals out of the audit log", async () => {
    await clearOfMinuteEnd(20);
    const { c, tok } = await bound();
    for (let i = 0; i < 70; i++) await call({ authorization: `Bearer ${tok}` });
    const host = 'wiki.apps.localhost:8080';
    expect(
      (
        await call(
          { authorization: `DPoP ${tok}`, dpop: c.proof('GET', at('/secret-page', host), tok) },
          { host, path: '/secret-page' },
        )
      ).json().error.details.reason,
    ).toBe('NOT_ENTITLED');
    expect((await refused()).at(-1)!.details).toMatchObject({ code: 'NOT_ENTITLED', path: '/secret-page' });
  });
  it("beyond the organization's limit nothing more is written; a proof that is sent again costs neither a query nor budget", async () => {
    const { c, tok } = await bound();
    const rows = async () => (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM dpop_proofs`))!.n;
    const l = h.app.deps.tenantLimiter;
    const real = l.check.bind(l);
    let asked = 0;
    const p = c.proof('GET', at(), tok);
    l.check = async (t, w, charge = true) => {
      if (charge) asked++;
      return real(t, w, charge);
    };
    try {
      expect((await call({ authorization: `DPoP ${tok}`, dpop: p })).statusCode).toBe(200);
      expect(asked).toBe(1);
      const n = await rows();
      for (let i = 0; i < 5; i++) expect((await call({ authorization: `DPoP ${tok}`, dpop: p })).statusCode).toBe(401);
      expect(asked).toBe(1);
      l.check = async () => {
        throw new AppError('RATE_LIMITED', 'Limit reached.');
      };
      const over = await call({ authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), tok) });
      expect(over.statusCode).toBe(429);
      expect(over.json().error.message).toBe('Limit reached.');
      expect(await rows()).toBe(n);
    } finally {
      l.check = real;
    }
  });
  it('looking whether something is left takes nothing: the real counter, a small budget', async () => {
    const l = new SharedRateLimiter(h.db);
    for (let i = 0; i < 10; i++) expect(l.left('budget', 3)).toBe(true);
    expect([1, 2, 3, 4].map(() => l.take('budget', 3))).toEqual([true, true, true, false]);
    expect(l.left('budget', 3)).toBe(false);
    // As every signed request does: look first, then pay once. Three requests are three.
    const { id } = (await h.db.one<{ id: string }>(`SELECT id FROM tenants WHERE slug = 'demo'`))!;
    const org = new TenantLimiter(h.db, new SharedRateLimiter(h.db), 3);
    const one = async () => {
      await org.check(id, 'agent', false);
      await org.check(id, 'agent');
    };
    for (let i = 0; i < 3; i++) await one();
    await expect(one()).rejects.toThrow(/shared request limit/);
  });
  it('works behind a proxy that leaves the port out of the Host header', async () => {
    const { c, tok } = await bound();
    expect(
      (
        await call(
          { authorization: `DPoP ${tok}`, dpop: c.proof('GET', at(), tok) },
          { host: 'grafana.apps.localhost' },
        )
      ).statusCode,
    ).toBe(200);
    expect(
      (
        await call(
          {
            authorization: `DPoP ${tok}`,
            dpop: c.proof('GET', at('/api/dashboards/1', 'wiki.apps.localhost:8080'), tok),
          },
          { host: 'grafana.apps.localhost' },
        )
      ).statusCode,
    ).toBe(401);
  });
  it('the same proof sent many times at once works once', async () => {
    const { c, tok } = await bound();
    const p = c.proof('GET', at(), tok);
    const r = await Promise.all(Array.from({ length: 8 }, () => call({ authorization: `DPoP ${tok}`, dpop: p })));
    expect(r.filter((x) => x.statusCode === 200)).toHaveLength(1);
  });
  it('and is paid for once: copies cannot use up the budget of the organization, on one replica or on several', async () => {
    const { c, tok } = await bound();
    const { forgetUsedProofs, proofProblem, resolveAgentToken } = await import('../../apps/api/src/services/agents.ts');
    const l = h.app.deps.tenantLimiter;
    const real = l.check.bind(l);
    let paid = 0;
    l.check = async (t, w, charge = true) => {
      if (charge) paid++;
      return real(t, w, charge);
    };
    try {
      const p = c.proof('GET', at(), tok);
      const r = await Promise.all(Array.from({ length: 8 }, () => call({ authorization: `DPoP ${tok}`, dpop: p })));
      expect(r.map((x) => x.statusCode).sort()).toEqual([200, ...Array(7).fill(401)]);
      expect(paid).toBe(1);
    } finally {
      l.check = real;
    }
    // Several replicas: none knows what the others have just seen, only the database does.
    const who = (await resolveAgentToken(h.db, tok))!;
    const proof = c.proof('GET', at(), tok);
    let charged = 0;
    const each = Array.from({ length: 8 }, () => {
      const asked = proofProblem(h.db, who, {
        scheme: 'dpop',
        token: tok,
        proof,
        method: 'GET',
        urls: [at()],
        budget: async (charge) => {
          if (charge) charged++;
        },
      });
      forgetUsedProofs();
      return asked;
    });
    expect((await Promise.all(each)).filter((x) => x === null)).toHaveLength(1);
    expect(charged).toBe(1);
  });
  it('a proof that was not claimed (no budget left, database away) can be tried again', async () => {
    const { c, tok } = await bound();
    const { proofProblem, resolveAgentToken } = await import('../../apps/api/src/services/agents.ts');
    const who = (await resolveAgentToken(h.db, tok))!;
    const proof = c.proof('GET', at(), tok);
    const ask = (budget: (charge: boolean) => Promise<void>) =>
      proofProblem(h.db, who, { scheme: 'dpop', token: tok, proof, method: 'GET', urls: [at()], budget });
    const none = async () => {
      throw new AppError('RATE_LIMITED', 'Limit reached.');
    };
    await expect(ask(none)).rejects.toThrow('Limit reached.');
    expect(await ask(async () => undefined)).toBeNull();
    expect(await ask(async () => undefined)).toMatch(/used before/);
  });
  it('proofs are forgotten once they could not be accepted any more', async () => {
    const { housekeeping } = await import('../../apps/api/src/services/jobs.ts');
    const n = async () => (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM dpop_proofs`))!.n;
    expect(await n()).toBeGreaterThan(0);
    await h.db.query(`UPDATE dpop_proofs SET expires_at = now() - interval '1 second'`);
    await h.db.query(`DELETE FROM job_leases`);
    await housekeeping(h.app.deps);
    expect(await n()).toBe(0);
  });
});

describe('agents that worked without a key', () => {
  it('carry on with bearer tokens, may bind one, and have to from the moment it is required', async () => {
    const old = (await admin.post('/api/agents', { name: 'Old bot', requireDpop: false })).body as Agent;
    const b = (await ask(old)).json();
    expect(b.token_type).toBe('Bearer');
    expect((await call({ authorization: `Bearer ${b.access_token}` })).json().error.details.reason).toBe(
      'NOT_ENTITLED',
    );
    expect((await call({ authorization: `DPoP ${b.access_token}`, dpop: 'x' })).json().error.message).toMatch(
      /not bound to a key/,
    );
    const t = await bound(old);
    expect(t.body.token_type).toBe('DPoP');
    expect((await call({ authorization: `Bearer ${t.tok}` })).statusCode).toBe(401);
    expect((await admin.patch(`/api/agents/${old.id}`, { requireDpop: true })).status).toBe(200);
    expect((await call({ authorization: `Bearer ${b.access_token}` })).json().error.message).toMatch(
      /Invalid, expired or revoked/,
    );
    expect((await ask(old)).json().error).toBe('invalid_dpop_proof');
    expect(
      (await call({ authorization: `DPoP ${t.tok}`, dpop: t.c.proof('GET', at(), t.tok) })).json().error.details.reason,
    ).toBe('NOT_ENTITLED'); // the bound one lives on
    expect(
      (await h.db.one<{ details: object }>(
        `SELECT details FROM audit_events WHERE action = 'agent.updated' AND target_id = $1`,
        [old.id],
      ))!.details,
    ).toEqual({ requireDpop: { from: false, to: true } });
    // A bearer token that an older server still hands out during an upgrade doesn't count either.
    await h.db.query(`UPDATE agent_tokens SET jkt = NULL WHERE agent_id = $1 AND jkt IS NOT NULL`, [old.id]);
    expect((await call({ authorization: `Bearer ${t.tok}` })).statusCode).toBe(401);
  });
  it("an emergency session can't take the requirement away", async () => {
    const c = (await admin.post('/api/emergency-access', { label: 'Safe' })).body;
    const bg = new Client(h.app);
    await bg.get('/api/auth/session');
    expect(
      (
        await bg.post('/api/auth/emergency', {
          organization: c.organization,
          account: c.account,
          password: c.password,
          code: totp(c.totpSecret),
        })
      ).status,
    ).toBe(200);
    expect((await bg.patch(`/api/agents/${ag.id}`, { requireDpop: false })).status).toBe(403);
    expect((await admin.get(`/api/agents/${ag.id}`)).body.require_dpop).toBe(true);
  });
});

describe('tunnels', () => {
  const open = (headers: Record<string, string>) =>
    new Promise<{ code: number; why: string }>((r) => {
      const ws = new WebSocket(`ws://127.0.0.1:${port}/api/tunnel/connect?app=nope`, { headers });
      ws.once('close', (code, why) => r({ code, why: why.toString() }));
      ws.once('error', () => undefined);
    });
  it('need the proof once, when they open', async () => {
    const { c, tok } = await bound();
    const url = `${PUBLIC.replace('http', 'ws')}/api/tunnel/connect`;
    const proof = c.proof('GET', url.replace('ws', 'http'), tok);
    expect(await open({ authorization: `Bearer ${tok}` })).toMatchObject({
      code: 4401,
      why: expect.stringMatching(/bound to a key/),
    });
    expect(await open({ authorization: `DPoP ${tok}`, dpop: proof })).toMatchObject({
      code: 4403,
      why: expect.stringMatching(/application unavailable/),
    }); // past the proof: only the app is missing
    expect(await open({ authorization: `DPoP ${tok}`, dpop: proof })).toMatchObject({
      code: 4401,
      why: expect.stringMatching(/used before/),
    });
    const l = h.app.deps.tenantLimiter;
    const real = l.check;
    l.check = async () => {
      throw new AppError('RATE_LIMITED', 'x');
    };
    try {
      expect(
        await open({ authorization: `DPoP ${tok}`, dpop: c.proof('GET', url.replace('ws', 'http'), tok) }),
      ).toMatchObject({ code: 4403, why: expect.stringMatching(/budget exceeded/) });
    } finally {
      l.check = real;
    }
  });
});

describe('the example clients in docs/examples', () => {
  /** In front of the server like an ingress: an app's public address, and what really goes over the wire. */
  const ingress = async () => {
    const seen: Record<string, string | string[] | undefined>[] = [];
    let tokens = 0;
    const s = createServer((req, res) => {
      const body: Buffer[] = [];
      req.on('data', (b) => body.push(b));
      req.on('end', () => {
        const token = req.url === '/oauth2/token';
        if (token) tokens++;
        else seen.push(req.headers);
        void h.app
          .inject({
            method: req.method as 'GET',
            url: req.url!,
            headers: { ...req.headers, host: token ? req.headers.host : HOST },
            payload: Buffer.concat(body),
          })
          .then((r) => {
            res.writeHead(r.statusCode, {
              'content-type': 'application/json',
              ...(r.headers['www-authenticate'] ? { 'www-authenticate': String(r.headers['www-authenticate']) } : {}),
            });
            res.end(r.rawPayload);
          });
      });
    });
    await new Promise<void>((r) => s.listen(0, '127.0.0.1', r));
    const url = `http://127.0.0.1:${(s.address() as { port: number }).port}`;
    const c = h.app.deps.config;
    const was = c.publicUrl;
    return {
      url,
      seen,
      tokens: () => tokens,
      set: (u: string) => {
        c.publicUrl = u;
      },
      done: () => {
        c.publicUrl = was;
        s.close();
      },
    };
  };
  /** The proofs name the ingress; the app's own address is what the server compares with. */
  const asApp = (c: Example) => {
    const real = c.proof.bind(c);
    c.proof = (m, u, t) => real(m, t ? u.replace(/^http:\/\/127[^/]*/, `http://${HOST}`) : u, t);
    return c;
  };
  it("Node: many calls at once share one token, the app's own key gets through, and a token that was ended is replaced", async () => {
    const i = await ingress();
    i.set(i.url);
    try {
      const c = asApp(client(ag, i.url));
      const all = await Promise.all(Array.from({ length: 12 }, () => c.fetch(`${i.url}/api/dashboards/1`)));
      expect(all.map((r) => r.status)).toEqual(Array(12).fill(200));
      expect(i.tokens()).toBe(1);
      await c.fetch(`${i.url}/api/dashboards/1`, { headers: { Authorization: 'Bearer app-key' } });
      expect(fc.served.at(-1)!.headers!.authorization).toBe('Bearer app-key');
      expect(i.seen.at(-1)!['proxy-authorization']).toMatch(/^DPoP dnba_/);
      await h.db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1`, [ag.id]);
      expect((await c.fetch(`${i.url}/api/dashboards/1`, { method: 'POST', body: '{}' })).status).toBe(200);
      expect(i.tokens()).toBe(2);
      await h.db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1`, [ag.id]);
      const stream = new ReadableStream({
        start(x) {
          x.enqueue(new TextEncoder().encode('{}'));
          x.close();
        },
      });
      expect(
        (await c.fetch(`${i.url}/api/dashboards/1`, { method: 'POST', body: stream, duplex: 'half' } as RequestInit))
          .status,
      ).toBe(401);
      expect((await c.fetch(`${i.url}/api/dashboards/1`)).status).toBe(200); // not sent twice, but the next one works
      expect((await c.fetch(`${i.url}/nope`, { method: 'DELETE' })).status).toBe(403);
      expect(i.tokens()).toBe(3); // an ordinary refusal is no reason for a new token
    } finally {
      i.done();
    }
  });
  // They reach the server at its public address, as agents do; here that address is the test server's.
  const at = async <T>(work: () => Promise<T>) => {
    const c = h.app.deps.config;
    const was = c.publicUrl;
    c.publicUrl = base;
    try {
      return await work();
    } finally {
      c.publicUrl = was;
    }
  };
  it('Node: gets a token once and calls an app with it', async () => {
    await at(async () => {
      const c = client(ag, base);
      const t = await c.token();
      expect(t).toMatch(/^dnba_/);
      expect(await c.token()).toBe(t);
      const r = await c.fetch(`${base}/api/dashboards/1`, {
        method: 'post',
        headers: new Headers({ 'x-own': '1' }),
        body: '{}',
      });
      expect(r.status).toBe(404); // the console's own address: no app there, and no crash
      const own = await c.headers('GET', `http://${HOST}/api/dashboards/1?x`);
      expect((await call({ authorization: own.authorization!, dpop: own.DPoP! })).statusCode).toBe(200);
      await expect(
        client({ ...ag, credential: { ...ag.credential, clientSecret: 'wrong' } }, base).token(),
      ).rejects.toThrow(/No token: Unknown client/);
    });
  });
  const python = (() => {
    try {
      execFileSync('python3', ['-c', 'import cryptography']);
      return true;
    } catch {
      return false;
    }
  })();
  it.skipIf(!python)(
    "Python: threads share one token, the app's own key gets through, and a token that was ended is replaced",
    async () => {
      const i = await ingress();
      i.set(i.url);
      try {
        const code = `import sys, json\nfrom concurrent.futures import ThreadPoolExecutor\nsys.path.insert(0, "docs/examples"); sys.dont_write_bytecode = True\nimport dnb_agent\nurl, host = sys.argv[1], sys.argv[4]\nd = dnb_agent.DnbAgent(*sys.argv[1:4])\nreal = d.proof\nd.proof = lambda m, u, t=None: real(m, u.replace(url, "http://" + host) if t else u, t)\nget = lambda h=None: d.open(url + "/api/dashboards/1", headers=h).status\nwith ThreadPoolExecutor(8) as p:\n    print(list(p.map(lambda _: get(), range(12))))\nprint(get({"authorization": "Bearer app-key"}), flush=True)\nsys.stdin.readline()\nprint(get())`;
        const run = execFile('python3', ['-c', code, i.url, ag.credential.clientId, ag.credential.clientSecret, HOST]);
        let out = '';
        let err = '';
        run.stdout!.on('data', (x) => {
          out += x;
        });
        run.stderr!.on('data', (x) => {
          err += x;
        });
        const ended = new Promise<void>((r) => run.once('close', () => r()));
        await expect.poll(() => out.split('\n').length + (err ? 99 : 0), { timeout: 20_000 }).toBeGreaterThanOrEqual(3);
        expect(err).toBe('');
        expect(JSON.parse(out.split('\n')[0]!)).toEqual(Array(12).fill(200));
        expect(i.tokens()).toBe(1);
        expect(fc.served.at(-1)!.headers!.authorization).toBe('Bearer app-key');
        await h.db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1`, [ag.id]);
        run.stdin!.write('\n');
        await ended;
        expect(err).toBe('');
        expect(out.trim().split('\n').at(-1)).toBe('200');
        expect(i.tokens()).toBe(2);
      } finally {
        i.done();
      }
    },
    40_000,
  );
  it.skipIf(!python)('Python: the same', async () => {
    await at(async () => {
      const code = `import sys, json\nsys.path.insert(0, "docs/examples"); sys.dont_write_bytecode = True\nfrom dnb_agent import DnbAgent\nd = DnbAgent(*sys.argv[1:4])\nt = d.token()\nprint(json.dumps({"t": t, "same": d.token() == t, "proof": d.proof("GET", sys.argv[4], t)}))\ntry:\n    DnbAgent(sys.argv[1], sys.argv[2], "wrong").token()\nexcept RuntimeError as e:\n    print(e)`;
      const { stdout } = await promisify(execFile)('python3', [
        '-c',
        code,
        base,
        ag.credential.clientId,
        ag.credential.clientSecret,
        `http://${HOST}/api/dashboards/1?x`,
      ]);
      const [first, second] = stdout.trim().split('\n');
      const r = JSON.parse(first!);
      expect(r.same).toBe(true);
      expect((await call({ authorization: `DPoP ${r.t}`, dpop: r.proof })).statusCode).toBe(200);
      expect(second).toMatch(/^No token: Unknown client/);
    });
  });
});
