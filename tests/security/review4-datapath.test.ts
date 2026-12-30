/**
 * Regression tests for the fourth security review: access path and data plane (DP-1 … DP-15).
 * Every test is an attack that worked against the previous code and must keep failing.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { EventEmitter } from 'node:events';
import { createServer, type AddressInfo, type Server } from 'node:net';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';
import { safeRelativePath } from '../../apps/api/src/services/proxy/rules.ts';
import { targetProblem } from '../../apps/api/src/routes/apps.ts';
import { StreamHub, STREAM_WINDOW } from '../../apps/api/src/services/streams.ts';
import { signInternal } from '../../apps/api/src/services/cluster.ts';
import { safeFetchJson } from '../../apps/api/src/lib/ssrf.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let fc: FakeConnector;
let upstreamSetCookies: string[] = [];
beforeAll(async () => {
  h = await createHarness();
  fc = new FakeConnector(
    h.app,
    () =>
      ({
        ok: true,
        status: 200,
        headers: { 'content-type': 'text/html' },
        body: 'ok',
        setCookies: upstreamSetCookies,
      }) as never,
  );
  await fc.register(h.enrollmentToken);
  await fc.heartbeat();
  fc.start();
});
afterAll(async () => {
  fc?.stop();
  await h?.close();
});

const alice = async () => {
  const c = new Client(h.app);
  await c.login('alice');
  await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
  return c;
};

/** Fake connector stream WebSocket (ws closes asynchronously, after the closing handshake). */
const fakeWs = () =>
  Object.assign(new EventEmitter(), {
    OPEN: 1,
    readyState: 1,
    bufferedAmount: 0,
    paused: false,
    sent: [] as unknown[],
    send(d: unknown) {
      this.sent.push(d);
    },
    close() {
      this.readyState = 2;
      setImmediate(() => {
        this.readyState = 3;
        (this as unknown as EventEmitter).emit('close');
      });
    },
    terminate() {
      this.readyState = 3;
    },
    pause() {
      this.paused = true;
    },
    resume() {
      this.paused = false;
    },
  });

describe('review 4: data path', () => {
  it('DP-1 a launch link started in the victim browser cannot be confirmed by the attacker (no fixation)', async () => {
    const attacker = await alice();
    const acc = await attacker.post('/api/portal/apps/app_grafana/access');
    expect(acc.status).toBe(201);
    const link = new URL(acc.body.launch.url);
    const code1 = link.searchParams.get('code')!;
    // Victim's browser opens the attacker's /__dnb/start link: C1 is swapped for C1', which only
    // the victim's redirect carries.
    const victim = new Client(h.app);
    const start = await victim.appReq('grafana', 'GET', link.pathname + link.search);
    expect(start.status).toBe(302);
    expect(new URL(String(start.headers.location)).searchParams.get('code')).not.toBe(code1);
    // The attacker's console session can no longer confirm C1.
    const confirm = await attacker.get(`/api/portal/launch/confirm?code=${encodeURIComponent(code1)}&next=/`);
    expect(confirm.status).toBe(400);
    expect(victim.cookies.has('dnb_app')).toBe(false);
    // A second /__dnb/start with the same C1 (e.g. the attacker's own browser) is refused.
    const again = await new Client(h.app).appReq('grafana', 'GET', link.pathname + link.search);
    expect(String(again.headers.location)).toContain('/portal?launch=grafana');
    // The victim's own (signed-in) confirm is a mismatch and ends the attacker's whole access session.
    const bob = new Client(h.app);
    await bob.login('bob');
    for (const [k, v] of victim.cookies) bob.cookies.set(k, v);
    const cu = new URL(String(start.headers.location));
    expect((await bob.get(cu.pathname + cu.search)).status).toBe(403);
    const s = await h.db.one<{ terminated_at: Date | null }>(
      `SELECT terminated_at FROM access_sessions WHERE id = $1`,
      [acc.body.sessionId],
    );
    expect(s!.terminated_at).not.toBeNull();
  });

  it('DP-2 dot segments can no longer turn next= into a protocol-relative (off-site) redirect', async () => {
    for (const p of ['/.//evil.example', '/%2e//evil.example', '/a/..//evil.example', '/..//evil.example'])
      expect(safeRelativePath(p), p).toBeNull();
    expect(safeRelativePath('/a/./b?x=1#y')).toBe('/a/b?x=1#y');
    const c = await alice();
    const acc = await c.post('/api/portal/apps/app_grafana/access');
    const u = new URL(acc.body.launch.url);
    const start = await c.appReq('grafana', 'GET', u.pathname + u.search);
    const cu = new URL(String(start.headers.location));
    const confirm = await c.get(cu.pathname + cu.search);
    const fin = new URL(String(confirm.headers.location));
    fin.searchParams.set('next', '/.//evil.example/phish');
    const finish = await c.appReq('grafana', 'GET', fin.pathname + fin.search);
    expect(finish.status).toBe(302);
    expect(finish.headers.location).toBe('/');
  });

  it('DP-3 upstream Set-Cookie Domain attributes are removed in every spelling (cookies stay host-only)', async () => {
    const c = await alice();
    upstreamSetCookies = [
      'track=1; Domain =apps.localhost; Path=/',
      'b=2; Domain=apps.localhost',
      'c=3;  DOMAIN  = .localhost ; HttpOnly',
    ];
    const { page } = await c.openApp('app_grafana', '/x');
    upstreamSetCookies = [];
    const sc = ([] as string[]).concat((page!.headers['set-cookie'] as string[]) ?? []);
    expect(sc.some((x) => x.startsWith('track=1'))).toBe(true);
    expect(sc.some((x) => x.startsWith('c=3') && /HttpOnly/.test(x))).toBe(true);
    expect(sc.some((x) => /domain/i.test(x))).toBe(false);
  });

  it('DP-4 client-supplied IP and URL-override headers are not forwarded; the broker states the client address', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    const before = fc.served.length;
    const page = await c.req('GET', '/admin', undefined, {
      host: 'grafana.apps.localhost:8080',
      'x-real-ip': '10.0.0.1',
      'true-client-ip': '10.0.0.1',
      'x-forwarded-port': '1',
      'x-forwarded-prefix': '/evil',
      'x-original-url': '/admin/delete',
      'x-rewrite-url': '/admin/delete',
      'x-csrf-token': '',
    });
    // This very request reached the app: not an earlier one, whose headers would prove nothing.
    expect(page.status).toBe(200);
    expect(fc.served).toHaveLength(before + 1);
    expect(fc.served.at(-1)!.path).toBe('/admin');
    const hdr = fc.served.at(-1)!.headers!;
    expect(hdr['x-real-ip']).not.toBe('10.0.0.1');
    expect(hdr['true-client-ip']).toBeUndefined();
    expect(hdr['x-forwarded-port']).toBeUndefined();
    expect(hdr['x-forwarded-prefix']).toBeUndefined();
    expect(hdr['x-original-url']).toBeUndefined();
    expect(hdr['x-rewrite-url']).toBeUndefined();
    expect(hdr['x-forwarded-for']).toBe(hdr['x-real-ip']);
  });

  it('DP-5 non-canonical loopback spellings are refused for application owners', async () => {
    for (const host of [
      '127.1',
      '2130706433',
      '0x7f000001',
      '0177.0.0.1',
      '127.0.1',
      '127.000.000.001',
      'localhost.localdomain',
      'app.localhost',
      'ip6-localhost',
    ]) {
      expect(targetProblem(host, false), host).not.toBeNull();
    }
    expect(targetProblem('10.0.4.12', false)).toBeNull();
    expect(targetProblem('wiki.corp.internal', false)).toBeNull();
    const carol = new Client(h.app);
    await carol.login('carol');
    const r = await carol.post('/api/apps', {
      name: 'Loop',
      appType: 'web',
      internalHost: '127.1',
      internalPort: 2375,
      publicAlias: 'loop-r4',
      connectorGroupId: 'cg_hq',
    });
    expect(r.status).toBe(400);
  });

  it('DP-6 read-only and isolation grants never open a raw TCP tunnel', async () => {
    await h.db.query(
      `INSERT INTO applications (id, tenant_id, name, description, app_type, owner_user_id, environment, protocol, internal_host, internal_port, public_alias, sensitivity, connector_group_id, status, icon)
      VALUES ('app_rodb', $1, 'RO DB', '', 'database', 'usr_carol', 'production', 'postgres', 'ro.db.internal', 5432, 'ro-db', 'low', 'cg_hq', 'published', '')`,
      [T],
    );
    await h.db.query(
      `INSERT INTO policies (id, tenant_id, name, description, enabled, mode, effect, priority, subjects, conditions, obligations, created_by)
      VALUES ('pol_ro_r4', $1, 'RO contractors', '', true, 'enforce', 'allow', -100, '{"everyone":true}', '{}', '{"readOnly":true}', 'usr_admin')`,
      [T],
    );
    await h.db.query(
      `INSERT INTO policy_bindings (tenant_id, policy_id, target_kind, target_value) VALUES ($1,'pol_ro_r4','application','app_rodb')`,
      [T],
    );
    const c = new Client(h.app);
    await c.login('dave');
    const r = await c.post('/api/portal/apps/app_rodb/access', { action: 'connect' });
    expect(r.status).toBe(403);
    expect(r.body.error.details.outcome).toBe('DENY');
    expect(JSON.stringify(r.body)).not.toMatch(/dnbc_/);
    // Isolation (unmanaged device on a low-sensitivity app) fails closed on raw TCP as well.
    await h.db.query(
      `UPDATE policies SET obligations = '{}', conditions = '{"device":"healthy","allowUnmanagedViaIsolation":true}' WHERE id = 'pol_ro_r4'`,
    );
    const r2 = await c.post('/api/portal/apps/app_rodb/access', { action: 'connect' });
    expect(r2.status).toBe(403);
    await h.db.query(`UPDATE policies SET enabled = false WHERE id = 'pol_ro_r4'`);
  });

  it('DP-7 a reconnecting connector ends the streams and pending opens of its superseded channel', async () => {
    const hub = new StreamHub();
    const ws1 = fakeWs();
    hub.attach('con1', 'g1', ws1 as never);
    const p = hub.open('g1', 'app', 'h', 1);
    ws1.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid: 1, win: STREAM_WINDOW })), false);
    const s = await p;
    const pending = hub.open('g1', 'app', 'h', 1).catch((e: Error) => e.message);
    let closed = false;
    s.on('close', () => {
      closed = true;
    });
    hub.attach('con1', 'g1', fakeWs() as never);
    await new Promise((r) => setTimeout(r, 20));
    expect(closed).toBe(true);
    expect(await pending).toMatch(/reconnected/);
  });

  it('DP-8 the broker bounds what a connector can queue on a paused stream', async () => {
    const hub = new StreamHub();
    const ws = fakeWs();
    hub.attach('con2', 'g2', ws as never);
    const chunk = (sid: number) => {
      const b = Buffer.alloc(256 * 1024 + 4);
      b.writeUInt32BE(sid);
      return b;
    };
    // Flow-controlled peer that ignores the window: the stream is ended, nothing more is queued.
    const p1 = hub.open('g2', 'app', 'h', 1);
    ws.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid: 1, win: STREAM_WINDOW })), false);
    const s1 = await p1;
    let closed = false;
    s1.on('close', () => {
      closed = true;
    });
    s1.on('data', () => undefined);
    s1.pause();
    for (let i = 0; i < 64; i++) ws.emit('message', chunk(1), true);
    await new Promise((r) => setTimeout(r, 10));
    expect(closed).toBe(true);
    expect((s1 as unknown as { queue: Buffer[] }).queue.length).toBe(0);
    // A peer that offers no window gets no stream at all.
    const p2 = hub.open('g2', 'app', 'h', 1);
    ws.emit('message', Buffer.from(JSON.stringify({ t: 'opened', sid: 2 })), false);
    await expect(p2).rejects.toThrow(/no receive window/);
  });

  // DP-9 (decommission, retarget, unpublish close live tunnels): apps/cli/src/tunnel.test.ts for people,
  // apps/connector/src/streaming.test.ts for agents. DP-11 / DP-12 (guarded lookup, streaming cap on the
  // long-poll path): apps/connector/src/connector.test.ts. All of them with real connections.

  it('DP-14 outbound IdP/SIEM responses are capped while streaming, not after a full read', async () => {
    const srv: Server = createServer((sock) => {
      sock.write('HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n');
      const piece = Buffer.alloc(64 * 1024, 0x20);
      let sent = 0;
      const t = setInterval(() => {
        if (sock.destroyed || sent > 64) {
          clearInterval(t);
          sock.destroy();
          return;
        }
        sock.write(`${piece.length.toString(16)}\r\n`);
        sock.write(piece);
        sock.write('\r\n');
        sent++;
      }, 1);
      sock.on('error', () => undefined);
    });
    await new Promise<void>((r) => srv.listen(0, '127.0.0.1', () => r()));
    try {
      const port = (srv.address() as AddressInfo).port;
      await expect(safeFetchJson(`http://127.0.0.1:${port}/`, true)).rejects.toThrow(/too large/);
    } finally {
      srv.close();
    }
  });

  it('DP-15 replica-to-replica calls are single-use and never accepted through the ingress', async () => {
    const path = '/internal/v1/dispatch';
    const body = JSON.stringify({
      groupId: 'cg_none',
      job: { kind: 'probe', appId: 'x', target: { host: 'h', port: 1, protocol: 'tcp' } },
      timeoutMs: 50,
    });
    const headers = {
      'content-type': 'application/json',
      ...signInternal(h.app.deps.cluster.key, 'POST', path, body, undefined, undefined, h.app.deps.cluster.internalUrl),
    };
    const first = await h.app.inject({ method: 'POST', url: path, payload: body, headers });
    expect(first.statusCode).not.toBe(401);
    expect((await h.app.inject({ method: 'POST', url: path, payload: body, headers })).statusCode).toBe(401); // replay
    const fresh = {
      'content-type': 'application/json',
      ...signInternal(
        h.app.deps.cluster.key,
        'POST',
        path,
        body,
        Math.floor(Date.now() / 1000) - 1,
        undefined,
        h.app.deps.cluster.internalUrl,
      ),
      'x-forwarded-for': '1.2.3.4',
    };
    expect((await h.app.inject({ method: 'POST', url: path, payload: body, headers: fresh })).statusCode).toBe(404); // via ingress
  });

  it('minor: the app-unavailable page does not reveal internal addresses', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    fc.stop();
    await new Promise((r) => setTimeout(r, 1500)); // let the in-flight long-poll end
    const down = new FakeConnector(h.app, () => ({ ok: false, error: 'connect ECONNREFUSED 10.9.8.7:9103' }));
    down.secret = fc.secret;
    down.start();
    try {
      const r = await c.appReq('grafana', 'GET', '/');
      expect(r.status).toBe(502);
      expect(r.text).not.toContain('10.9.8.7');
      expect(r.text).toContain('Quote request ID');
    } finally {
      down.stop();
      fc.start();
    }
  });

  it('minor: a raw "#" in the request target is refused', async () => {
    const c = await alice();
    await c.openApp('app_grafana');
    await h.app.listen({ port: 0, host: '127.0.0.1' });
    const port = (h.app.server.address() as AddressInfo).port;
    const { connect } = await import('node:net');
    const reply = await new Promise<string>((resolve) => {
      const s = connect(port, '127.0.0.1', () =>
        s.write(
          `GET /a#b HTTP/1.1\r\nHost: grafana.apps.localhost:8080\r\nCookie: ${c.cookieHeader()}\r\nConnection: close\r\n\r\n`,
        ),
      );
      let buf = '';
      s.on('data', (d) => {
        buf += d;
      });
      s.on('close', () => resolve(buf));
      s.on('error', () => resolve(buf));
    });
    expect(reply).toMatch(/^HTTP\/1\.1 400/);
  });
});
