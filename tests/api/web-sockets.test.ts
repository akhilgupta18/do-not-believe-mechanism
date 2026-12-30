/** WebSockets of published web apps, end to end with a REAL connector: browser → broker → connector → private app. */
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { createServer, type IncomingMessage, type Server } from 'node:http';
import { EventEmitter } from 'node:events';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer as createHttps, globalAgent } from 'node:https';
import { connect } from 'node:net';
import { getCACertificates, setDefaultCACertificates } from 'node:tls';
import { randomBytes } from 'node:crypto';
import WebSocket, { WebSocketServer } from 'ws';
import { Connector } from '../../apps/connector/src/connector.ts';
import {
  handshakeProblem,
  MAX_PERSON_WEBSOCKETS,
  sameOriginSocket,
} from '../../apps/api/src/services/webSocketRelay.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';

let h: Harness;
let c: Connector;
let port = 0;
let web: Server;
let wss: WebSocketServer;
let alice: Client;
let origin = '';
const seen: IncomingMessage[] = [];
const HOST = () => `wiki.apps.localhost:${port}`;
interface Opened {
  ws?: WebSocket;
  status: number;
  body: string;
  headers: IncomingMessage['headers'];
}
function open(
  path = '/live',
  headers: Record<string, string> = {},
  protocols: string[] = [],
  cookie = alice.cookieHeader(),
): Promise<Opened> {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}${path}`, protocols, {
      headers: { host: HOST(), cookie, origin, ...headers },
    });
    let up: IncomingMessage['headers'] = {};
    ws.on('upgrade', (r) => {
      up = r.headers;
    });
    ws.on('open', () => resolve({ ws, status: 101, body: '', headers: up }));
    ws.on('unexpected-response', (_q, r) => {
      let b = '';
      r.on('data', (d: Buffer) => {
        b += d.toString();
      });
      r.on('end', () => resolve({ status: r.statusCode!, body: b, headers: r.headers }));
      r.on('error', reject);
    });
    ws.on('error', (e) => {
      if (!/Unexpected server response/.test(e.message)) reject(e);
    });
  });
}
const next = (ws: WebSocket) =>
  new Promise<Buffer>((r) => {
    ws.once('message', (d: Buffer) => r(d));
  });
const closed = (ws: WebSocket) =>
  new Promise<number>((r) => {
    ws.once('close', (code) => r(code));
  });
/** Everything written by hand: what a browser would not send. */
const raw = (text: string, wait = 1500) =>
  new Promise<string>((resolve) => {
    const s = connect(port, '127.0.0.1', () => s.write(text));
    let got = '';
    const end = () => {
      s.destroy();
      resolve(got);
    };
    s.on('data', (d) => {
      got += d.toString('latin1');
    });
    s.on('close', end);
    s.on('error', end);
    setTimeout(end, wait);
  });

beforeAll(async () => {
  h = await createHarness({ reverifySeconds: 1 } as never);
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as { port: number }).port;
  web = createServer((req, res) => {
    seen.push(req);
    res.writeHead(req.url === '/no' ? 418 : 200, { 'content-type': 'text/plain' });
    res.end('plain');
  });
  wss = new WebSocketServer({
    noServer: true,
    handleProtocols: (p) => (p.has('terminal') ? 'terminal' : false),
    perMessageDeflate: true,
  });
  wss.on('headers', (hs) => {
    hs.push(
      'Set-Cookie: seen=1; Path=/; Domain=.apps.localhost',
      'Set-Cookie: dnb_app=stolen; Path=/',
      'X-Internal-Host: db7',
    );
  });
  web.on('upgrade', (req, socket, head) => {
    seen.push(req);
    if (req.url === '/no') {
      socket.end('HTTP/1.1 418 No\r\ncontent-length: 4\r\ncontent-type: text/plain\r\n\r\nnope');
      return;
    }
    if (req.url === '/odd') {
      socket.write('HTTP/1.1 101 Switching Protocols\r\nupgrade: something-else\r\nconnection: upgrade\r\n\r\n');
      return;
    }
    wss.handleUpgrade(req, socket, head, (ws) => {
      if (req.url === '/greets') ws.send('hello first');
      ws.on('message', (d: Buffer, bin) => {
        if (String(d) === 'bye') ws.close(4000, 'done');
        else ws.send(d, { binary: bin });
      });
    });
  });
  await new Promise<void>((r) => {
    web.listen(0, () => r());
  });
  await h.db.query(`UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id = 'app_wiki'`, [
    (web.address() as { port: number }).port,
  ]);
  c = new Connector({
    controlPlaneUrl: `http://127.0.0.1:${port}`,
    enrollmentToken: h.enrollmentToken,
    stateDir: tempDir('dnbws-'),
    log: () => undefined,
    pollWaitSeconds: 1,
  });
  await c.start();
  await vi.waitFor(() => {
    if (!h.app.deps.streams.connected('cg_hq').length) throw new Error('no stream yet');
  }, 5000);
});
afterAll(async () => {
  c?.stop();
  wss?.close();
  for (const s of wss?.clients ?? []) s.terminate();
  web?.close();
  await h?.close();
});
beforeEach(async () => {
  alice = new Client(h.app);
  await alice.login('alice');
  await alice.post('/api/portal/devices/dev_alice_mbp/use-demo');
  await alice.openApp('app_wiki');
  seen.length = 0; // opening it asked the app for its page
  const { appOrigin } = await import('../../apps/api/src/config.ts');
  origin = appOrigin(h.app.deps.config, 'wiki');
});

describe('a WebSocket to a published web app', () => {
  it('carries text, binary and large messages both ways, with the subprotocol the app chose', async () => {
    const o = await open('/live?room=1', {}, ['other', 'terminal']);
    expect(o.status, o.body).toBe(101);
    const ws = o.ws!;
    expect(ws.protocol).toBe('terminal');
    expect(seen[0]!.url).toBe('/live?room=1');
    ws.send('grüezi');
    expect((await next(ws)).toString()).toBe('grüezi');
    const big = randomBytes(5 * 1024 * 1024);
    ws.send(big);
    expect(Buffer.compare(await next(ws), big)).toBe(0);
    ws.close();
  });
  it('the first words of the app are not lost, and its closing code arrives', async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/greets`, {
      headers: { host: HOST(), cookie: alice.cookieHeader(), origin },
    });
    expect((await next(ws)).toString()).toBe('hello first');
    const end = closed(ws);
    ws.send('bye');
    expect(await end).toBe(4000);
  });
  it('tells the app who it is, and gives it neither our cookies nor claims of the visitor', async () => {
    const o = await open(
      '/live',
      { 'x-dnb-user-email': 'boss@demo.dnb.local', 'x-forwarded-for': '6.6.6.6' },
      [],
      `${alice.cookieHeader()}; own=1`,
    );
    o.ws!.close();
    const got = seen[0]!.headers;
    expect(got['x-dnb-user-email']).toBe('alice@demo.dnb.local');
    expect(got['x-forwarded-for']).not.toContain('6.6.6.6');
    expect(got.cookie).toBe('own=1');
  });
  it("the app's cookies stay on its address, and nothing else of its answer is passed on", async () => {
    const o = await open();
    o.ws!.close();
    const cookies = String(o.headers['set-cookie']);
    expect(cookies).toContain('seen=1');
    expect(cookies).not.toMatch(/domain/i);
    expect(cookies).not.toContain('stolen');
    expect(o.headers['x-internal-host']).toBeUndefined();
  });
  it('an app that says no is quoted; one that switches to something else is a failure', async () => {
    expect(await open('/no')).toMatchObject({ status: 418, body: 'nope' });
    expect((await open('/odd')).status).toBe(502);
  });
  it('what a program sends together with the handshake is not lost', async () => {
    const frame = Buffer.from([0x81, 0x82, 0, 0, 0, 0, 0x68, 0x69]).toString('latin1');
    const got = await new Promise<string>((resolve) => {
      const s = connect(port, '127.0.0.1', () =>
        s.write(
          Buffer.from(
            `GET /live HTTP/1.1\r\nHost: ${HOST()}\r\nCookie: ${alice.cookieHeader()}\r\nOrigin: ${origin}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\n${frame}`,
            'latin1',
          ),
        ),
      );
      let t = '';
      const end = () => {
        s.destroy();
        resolve(t);
      };
      s.on('data', (d) => {
        t += d.toString('latin1');
        if (t.endsWith('\x81\x02hi')) end();
      });
      setTimeout(end, 3000);
    });
    expect(got).toMatch(/^HTTP\/1\.1 101/);
    expect(got.endsWith('\x81\x02hi')).toBe(true);
  });
  it('works for an app that speaks HTTPS, and checks its certificate', async () => {
    const dir = tempDir('dnbws-tls-');
    execFileSync(
      'openssl',
      [
        'req',
        '-x509',
        '-newkey',
        'rsa:2048',
        '-nodes',
        '-days',
        '1',
        '-subj',
        '/CN=localhost',
        '-addext',
        'subjectAltName=DNS:localhost',
        '-keyout',
        `${dir}/k`,
        '-out',
        `${dir}/c`,
      ],
      { stdio: 'ignore' },
    );
    const cert = readFileSync(`${dir}/c`);
    const tls = createHttps({ key: readFileSync(`${dir}/k`), cert });
    const own = new WebSocketServer({ server: tls });
    own.on('connection', (ws) => ws.on('message', (d: Buffer) => ws.send(`tls ${String(d)}`)));
    await new Promise<void>((r) => {
      tls.listen(0, () => r());
    });
    const was = await h.db.one<{ p: number }>(`SELECT internal_port AS p FROM applications WHERE id = 'app_wiki'`);
    const trusted = globalAgent.options.ca;
    try {
      await h.db.query(
        `UPDATE applications SET internal_host = 'localhost', protocol = 'https', internal_port = $1 WHERE id = 'app_wiki'`,
        [(tls.address() as { port: number }).port],
      );
      expect((await open()).status).toBe(502); // nobody vouches for this certificate
      setDefaultCACertificates([...getCACertificates('default'), cert.toString()]);
      const o = await open();
      expect(o.status, o.body).toBe(101);
      o.ws!.send('x');
      expect((await next(o.ws!)).toString()).toBe('tls x');
      o.ws!.close();
    } finally {
      globalAgent.options.ca = trusted;
      await h.db.query(
        `UPDATE applications SET internal_host = '127.0.0.1', protocol = 'http', internal_port = $1 WHERE id = 'app_wiki'`,
        [was!.p],
      );
      own.close();
      tls.close();
    }
  });
  it('the app going away ends it', async () => {
    const o = await open();
    const end = closed(o.ws!);
    for (const s of wss.clients) s.terminate();
    expect(await end).toBe(1006);
  });
  it('the visitor going away ends the connection to the app', async () => {
    const o = await open();
    await expect.poll(() => wss.clients.size).toBe(1);
    o.ws!.terminate();
    await expect.poll(() => wss.clients.size).toBe(0);
  });
});

describe('who may open one', () => {
  it('nobody without a session of this app', async () => {
    expect((await open('/live', {}, [], '')).status).toBe(401);
    expect(seen).toHaveLength(0);
  });
  it('no page of another site, of another app, or without an address of its own', async () => {
    for (const o of ['https://evil.example', origin.replace('wiki', 'grafana'), 'null', `${origin}.evil.example`])
      expect((await open('/live', { origin: o })).status, o).toBe(403);
    expect(seen).toHaveLength(0);
    expect(sameOriginSocket({}, origin)).toBe(true);
    expect(sameOriginSocket({ 'sec-fetch-site': 'same-site' }, origin)).toBe(false);
  });
  it('not with read-only access, which goes on for reading', async () => {
    await h.db.query(`UPDATE policies SET obligations = obligations || '{"readOnly":true}'::jsonb`);
    try {
      expect((await open()).status).toBe(403);
      expect(seen).toHaveLength(0);
      expect(
        await raw(`GET / HTTP/1.1\r\nHost: ${HOST()}\r\nCookie: ${alice.cookieHeader()}\r\nConnection: close\r\n\r\n`),
      ).toContain('200 OK');
    } finally {
      await h.db.query(`UPDATE policies SET obligations = obligations - 'readOnly'`);
    }
  });
  it('no AI agent: its rules could not be checked inside', async () => {
    const admin = new Client(h.app);
    await admin.login('admin');
    const ag = await admin.post('/api/agents', { name: 'WS agent', requireDpop: false });
    expect(
      (
        await admin.post('/api/policies', {
          name: 'WS agent',
          effect: 'allow',
          subjects: { agents: [ag.body.id] },
          targets: { applications: ['app_wiki'] },
          actions: ['read', 'write'],
        })
      ).status,
    ).toBe(201);
    const tk = await h.app.inject({
      method: 'POST',
      url: '/oauth2/token',
      payload: {
        grant_type: 'client_credentials',
        client_id: ag.body.credential.clientId,
        client_secret: ag.body.credential.clientSecret,
      },
    });
    const o = await open('/live', { authorization: `Bearer ${tk.json().access_token}` }, [], '');
    expect(o.status, o.body).toBe(501);
    expect(seen).toHaveLength(0);
  });
  it('not more than the limit at once, and places are given back', async () => {
    const all = await Promise.all(Array.from({ length: MAX_PERSON_WEBSOCKETS }, () => open()));
    expect(all.every((o) => o.status === 101)).toBe(true);
    expect((await open()).status).toBe(429);
    all.forEach((o) => o.ws!.terminate());
    await expect
      .poll(async () => {
        const o = await open();
        o.ws?.terminate();
        return o.status;
      })
      .toBe(101);
  }, 30_000);
  it('a broken handshake never reaches the app', async () => {
    const start = `Host: ${HOST()}\r\nCookie: ${alice.cookieHeader()}\r\nOrigin: ${origin}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n`;
    const key = `Sec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\n`;
    expect(await raw(`GET /live HTTP/1.1\r\n${start}${key}Sec-WebSocket-Version: 8\r\n\r\n`)).toContain(' 400 ');
    expect(
      await raw(`GET /live HTTP/1.1\r\n${start}Sec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n\r\n`),
    ).toContain(' 400 ');
    expect(await raw(`POST /live HTTP/1.1\r\n${start}${key}Sec-WebSocket-Version: 13\r\n\r\n`)).toContain(' 400 ');
    expect(seen).toHaveLength(0);
    expect(handshakeProblem('GET', { 'content-length': '5' })).toMatch(/without a body/);
  });
  it('a request hidden behind a refused handshake is not sent to the app', async () => {
    const got = await raw(
      `GET /no HTTP/1.1\r\nHost: ${HOST()}\r\nCookie: ${alice.cookieHeader()}\r\nOrigin: ${origin}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: ${randomBytes(16).toString('base64')}\r\nSec-WebSocket-Version: 13\r\n\r\nGET /admin HTTP/1.1\r\nHost: x\r\n\r\n`,
    );
    expect(got).toContain(' 418 ');
    expect(seen.map((r) => r.url)).toEqual(['/no']);
  });
});

describe('while it is open', () => {
  it('ends when the person signs out', async () => {
    const o = await open();
    const end = closed(o.ws!);
    await alice.post('/api/auth/logout');
    expect(await end).toBe(1006);
  }, 15_000);
  it('ends when the app points somewhere else', async () => {
    const o = await open();
    const end = closed(o.ws!);
    await h.db.query(`UPDATE applications SET internal_port = internal_port + 1 WHERE id = 'app_wiki'`);
    try {
      expect(await end).toBe(1006);
    } finally {
      await h.db.query(`UPDATE applications SET internal_port = internal_port - 1 WHERE id = 'app_wiki'`);
    }
  }, 15_000);
  it('typing in it keeps the console session from going idle; an answer to a ping does not', async () => {
    const o = await open();
    const ws = o.ws!;
    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockImplementation(() => now + 31_000);
    const idle = async () =>
      Number(
        (await h.db.one<{ s: string }>(
          `SELECT extract(epoch FROM now() - max(last_seen_at)) AS s FROM user_sessions WHERE user_id = 'usr_alice' AND revoked_at IS NULL`,
        ))!.s,
      );
    try {
      await h.db.query(
        `UPDATE user_sessions SET last_seen_at = now() - interval '20 minutes' WHERE user_id = 'usr_alice'`,
      );
      ws.pong();
      await new Promise((r) => {
        setTimeout(r, 300);
      });
      expect(await idle()).toBeGreaterThan(1000);
      ws.send('ls');
      await next(ws);
      await expect.poll(idle).toBeLessThan(60);
    } finally {
      clock.mockRestore();
      ws.close();
    }
  });
  it('ends when DNB shuts down, also when another replica holds the connector', async () => {
    // A stream that nothing of this replica's own shutdown would end.
    const far = async (_g: string, _a: string, host: string, to: number) => {
      const s = connect(to, host);
      const t = Object.assign(new EventEmitter(), {
        sid: 1,
        connectorId: 'far',
        bytesIn: 0,
        bytesOut: 0,
        write: (d: Buffer) => {
          s.write(d);
          return true;
        },
        end: () => {
          s.destroy();
        },
        pause: () => {
          s.pause();
        },
        resume: () => {
          s.resume();
        },
      });
      s.on('data', (d) => t.emit('data', d));
      s.on('close', () => t.emit('close'));
      s.on('error', () => undefined);
      return Object.assign(t, { whenOver: (f: () => void) => void s.once('close', f) });
    };
    vi.spyOn(h.app.deps.streams, 'open').mockImplementation(far as never);
    await h.db.query(`UPDATE applications SET internal_host = 'localhost' WHERE id = 'app_wiki'`); // a new target: no pooled connection of before
    const o = await open();
    expect(o.status, o.body).toBe(101);
    const end = closed(o.ws!);
    const stopped = h.app.close();
    expect(await end).toBe(1006);
    await stopped;
  }, 8_000);
});
