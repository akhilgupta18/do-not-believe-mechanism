/**
 * Regression tests for the swarm drill (threat model A90 to A95): many AI agents, or many bots without credentials, at the
 * same time. Every test is an attack that worked before and must keep failing.
 */
import http from 'node:http';
import { mkdtempSync, rmSync } from 'node:fs';
import net, { type AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Connector } from '../../apps/connector/src/connector.ts';
import { sha256 } from '../../apps/api/src/lib/crypto.ts';
import { PasswordGate, passwordGate } from '../../apps/api/src/lib/passwordGate.ts';
import { TOKENS_PER_MINUTE, WRONG_CLIENTS_PER_MINUTE } from '../../apps/api/src/routes/oauth.ts';
import { MAX_AGENT_REQUESTS } from '../../apps/api/src/routes/appProxy.ts';
import { LOGGED_REFUSALS_PER_MINUTE, SWARM_DENY_THRESHOLD } from '../../apps/api/src/services/agents.ts';
import { describe as describeAlert } from '../../apps/api/src/services/alerts.ts';
import { InFlight } from '../../apps/api/src/services/rateLimit.ts';
import {
  clearOfMinuteEnd,
  Client,
  createHarness,
  DEMO_DOMAIN,
  DEMO_PASSWORD,
  type Harness,
} from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
const N = 60;
let h: Harness;
let port = 0;
let con: Connector;
let app: http.Server;
let admin: Client;
const dir = mkdtempSync(join(tmpdir(), 'dnbs-'));
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

beforeAll(async () => {
  h = await createHarness({ rateLimitPerMinute: 1_000_000, sessionRatePerMinute: 1_000_000, reverifySeconds: 1 });
  await h.app.listen({ port: 0, host: '127.0.0.1' });
  port = (h.app.server.address() as AddressInfo).port;
  app = http.createServer((q, r) => {
    if (q.url === '/export') {
      r.writeHead(200);
      const t = setInterval(() => r.write('x'.repeat(1000)), 50);
      r.on('close', () => clearInterval(t));
      return;
    }
    q.resume();
    q.on('end', () => r.end('ok'));
    q.on('error', () => undefined);
  });
  await new Promise<void>((r) => app.listen(0, '127.0.0.1', () => r()));
  await h.db.query(
    `UPDATE applications SET internal_host = '127.0.0.1', internal_port = $1 WHERE id IN ('app_grafana', 'app_wiki')`,
    [(app.address() as AddressInfo).port],
  );
  con = new Connector({
    controlPlaneUrl: `http://127.0.0.1:${port}`,
    enrollmentToken: h.enrollmentToken,
    stateDir: dir,
    log: () => undefined,
  });
  await con.start();
  for (let i = 0; i < 100 && !h.app.deps.streams.local().length; i++) await wait(50);
  admin = new Client(h.app);
  await admin.login('admin');
  for (let i = 0; i < N; i++) {
    await h.db.query(
      `INSERT INTO agents (id, tenant_id, name, description, kind, token_ttl_seconds, created_by) VALUES ($1,$2,$3,'','ai_agent',900,'usr_admin')`,
      [`agt_s${i}`, T, `swarm ${i}`],
    );
    await h.db.query(
      `INSERT INTO agent_credentials (id, tenant_id, agent_id, client_id, secret_hash, created_by) VALUES ($1,$2,$3,$4,$5,'usr_admin')`,
      [`acr_s${i}`, T, `agt_s${i}`, `zag_s${i}`, sha256('s')],
    );
    await h.db.query(
      `INSERT INTO agent_tokens (id, tenant_id, agent_id, credential_id, token_hash, source_ip, expires_at) VALUES ($1,$2,$3,$4,$5,'1.1.1.1', now() + interval '1 hour')`,
      [`atk_s${i}`, T, `agt_s${i}`, `acr_s${i}`, sha256(`dnba_s${i}`)],
    );
  }
  expect(
    (
      await admin.post('/api/policies', {
        name: 'Agents: Grafana',
        effect: 'allow',
        subjects: { allAgents: true },
        targets: { applications: ['app_grafana'] },
        conditions: {},
      })
    ).status,
  ).toBe(201);
});
afterAll(async () => {
  con?.stop();
  app?.closeAllConnections();
  app?.close();
  await h?.close();
  rmSync(dir, { recursive: true, force: true });
});
beforeEach(async () => {
  await h.db.query('DELETE FROM agent_refusals');
  await h.db.query('DELETE FROM agent_swarms');
  await h.db.query(`UPDATE agents SET status = 'active', disabled_reason = NULL`);
  await h.db.query(`UPDATE agent_tokens SET revoked_at = NULL WHERE id LIKE 'atk_s%'`);
});

const headers = (i: number, alias = 'grafana') => ({
  host: `${alias}.apps.localhost:${port}`,
  authorization: `Bearer dnba_s${i}`,
});
const hit = async (i: number, alias = 'grafana', url = '/x') =>
  (await h.app.inject({ method: 'GET', url, headers: headers(i, alias) })).statusCode;
const status = async (i: number) =>
  (await h.db.one<{ status: string }>(`SELECT status FROM agents WHERE id = $1`, [`agt_s${i}`]))!.status;
const count = async (sql: string) => (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM ${sql}`))!.n;
const download = (headersOf: Record<string, string>) => {
  const st = { bytes: 0, closed: false };
  const q = http.get({ host: '127.0.0.1', port, path: '/export', agent: false, headers: headersOf }, (r) => {
    r.on('data', (d: Buffer) => {
      st.bytes += d.length;
    });
    r.on('close', () => {
      st.closed = true;
    });
    r.on('error', () => undefined);
  });
  q.on('error', () => {
    st.closed = true;
  });
  return st;
};

describe('a swarm of registered agents', () => {
  it('is noticed although each agent stays below its own limit; agents that go on are suspended, honest ones are not', async () => {
    const signals = await count(`risk_signals WHERE kind = 'agent_swarm'`);
    for (let k = 0; k < 3; k++) for (let i = 0; i < 40; i++) expect(await hit(i, 'wiki', `/probe${k}`)).toBe(403);
    expect(await count(`risk_signals WHERE kind = 'agent_swarm' AND severity = 'critical'`)).toBe(signals + 1); // one, not one per refusal
    expect(await count(`audit_events WHERE action = 'agent.swarm_detected'`)).toBe(1);
    expect(await status(0)).toBe('active'); // 3 refusals so far
    for (let k = 3; k < SWARM_DENY_THRESHOLD; k++) await hit(0, 'wiki');
    expect(await status(0)).toBe('disabled');
    expect(await hit(0)).toBe(401);
    for (let k = 0; k < 30; k++) expect(await hit(50)).toBe(200);
    expect(await status(50)).toBe('active');
  });

  it('one agent alone does not count as a swarm', async () => {
    const before = await count(`audit_events WHERE action = 'agent.swarm_detected'`);
    for (let k = 0; k < 250; k++) {
      await h.app.deps.agentGuard.denied({ agentId: 'agt_s1', agentName: 'x', tenantId: T }, 'NOT_ENTITLED');
      await h.db.query('UPDATE agent_refusals SET settled = true');
    }
    expect(await count(`audit_events WHERE action = 'agent.swarm_detected'`)).toBe(before);
  });

  it('guessing app names, odd paths and delegations counts as misbehaviour', async () => {
    for (let k = 0; k < 20; k++) await hit(2, `no-such-app-${k}`);
    expect(await status(2)).toBe('disabled');
    for (let k = 0; k < 20; k++) await hit(3, 'grafana', '/a//b');
    expect(await status(3)).toBe('disabled');
    for (let k = 0; k < 20; k++)
      await h.app.inject({
        method: 'POST',
        url: '/oauth2/token',
        payload: {
          grant_type: 'client_credentials',
          client_id: 'zag_s4',
          client_secret: 's',
          delegation_id: `dlg_guess${k}`,
        },
      });
    expect(await status(4)).toBe('disabled');
  });

  it('a hijacked agent cannot get the person it acts for locked out', async () => {
    for (let k = 0; k < 20; k++)
      await h.app.deps.agentGuard.denied(
        { agentId: 'agt_s5', agentName: 'swarm 5', tenantId: T, delegation: { userEmail: `alice@${DEMO_DOMAIN}` } },
        'DELEGATION_SCOPE',
      );
    const r = await h.db.one<{ user_id: string | null; description: string }>(
      `SELECT user_id, description FROM risk_signals WHERE kind = 'agent_anomaly' AND description LIKE 'Agent "swarm 5"%'`,
    );
    expect(r!.user_id).toBeNull();
    expect(r!.description).toContain(`alice@${DEMO_DOMAIN}`);
  });

  it('cannot use up the budget of the organization: people keep working, and the kill switch always works', async () => {
    await clearOfMinuteEnd(20);
    const limits = h.app.deps.tenantLimiter;
    (h.app.deps.limiter as unknown as { local: Map<string, number>; global: Map<string, number> }).local.clear();
    await h.db.query(`UPDATE tenants SET quotas = '{"requestsPerMinute":200}' WHERE id = $1`, [T]);
    limits.forget(T);
    try {
      const got: number[] = [];
      for (let k = 0; k < 3; k++) for (let i = 0; i < 50; i++) got.push(await hit(i));
      expect(got.filter((s) => s === 200)).toHaveLength(100);
      expect(got.slice(100).every((s) => s === 429)).toBe(true);
      expect((await admin.get('/api/portal/apps')).status).toBe(200);
      for (let k = 0; k < 120; k++) await admin.get('/api/portal/me'); // now people use up the rest
      expect((await admin.get('/api/portal/me')).status).toBe(429);
      expect((await admin.post('/api/agents/kill-switch', { suspended: true, reason: 'drill' })).status).toBe(200);
    } finally {
      await h.db.query(`UPDATE tenants SET quotas = '{}' WHERE id = $1`, [T]);
      limits.forget(T);
    }
    expect(await hit(6)).toBe(401);
    // A token that slipped in around the stop does not come back to life when it is lifted.
    await h.db.query(`UPDATE agent_tokens SET revoked_at = NULL WHERE id = 'atk_s6'`);
    expect((await admin.post('/api/agents/kill-switch', { suspended: false })).status).toBe(200);
    expect(await hit(6)).toBe(401);
  });

  it('an agent has only so many requests at the same time, and gets its places back', async () => {
    const socks: net.Socket[] = [];
    let refused = 0;
    try {
      for (let i = 0; i < MAX_AGENT_REQUESTS + 15; i++) {
        const s = net.connect(port, '127.0.0.1');
        socks.push(s);
        s.on('error', () => undefined);
        s.on('data', (d) => {
          if (String(d).startsWith('HTTP/1.1 429')) refused++;
        });
        s.write(
          `POST /up HTTP/1.1\r\nhost: grafana.apps.localhost:${port}\r\nauthorization: Bearer dnba_s7\r\ncontent-length: 1000\r\n\r\nnever finished`,
        );
      }
      await expect.poll(() => refused, { timeout: 10_000 }).toBe(15);
      expect(await hit(8)).toBe(200); // others are not affected
    } finally {
      socks.forEach((s) => s.destroy());
    }
    await expect.poll(() => hit(7), { timeout: 10_000 }).toBe(200);
    for (let k = 0; k < MAX_AGENT_REQUESTS * 2; k++) expect(await hit(9)).toBe(200); // finished requests leave nothing behind
  });

  it('a flood of refusals does not fill the audit log', async () => {
    await clearOfMinuteEnd(20);
    const before = await count('audit_events');
    // A network without connectors. (Marking the connector offline instead is undone by its own heartbeat, halfway through.)
    const group = (await h.db.one<{ g: string }>(
      `SELECT connector_group_id AS g FROM applications WHERE id = 'app_grafana'`,
    ))!.g;
    await h.db.query(`UPDATE applications SET connector_group_id = 'cg_aws' WHERE id = 'app_grafana'`);
    try {
      for (let k = 0; k < 300; k++) expect(await hit(10)).toBe(503);
    } finally {
      await h.db.query(`UPDATE applications SET connector_group_id = $1 WHERE id = 'app_grafana'`, [group]);
    }
    expect((await count('audit_events')) - before).toBeLessThanOrEqual(LOGGED_REFUSALS_PER_MINUTE + 5);
  });

  it('one agent cannot keep others behind the same address from getting tokens', async () => {
    await clearOfMinuteEnd(15);
    const token = async (id: string, secret = 's') =>
      (
        await h.app.inject({
          method: 'POST',
          url: '/oauth2/token',
          payload: { grant_type: 'client_credentials', client_id: id, client_secret: secret },
        })
      ).statusCode;
    const wrong: number[] = [];
    for (let k = 0; k < WRONG_CLIENTS_PER_MINUTE + 10; k++) wrong.push(await token('zag_s11', 'wrong'));
    expect(wrong.filter((s) => s === 429)).toHaveLength(10);
    expect(await token('zag_s12')).toBe(200);
    const many: number[] = [];
    for (let k = 0; k < TOKENS_PER_MINUTE + 5; k++) many.push(await token('zag_s13'));
    expect(many.filter((s) => s === 429)).toHaveLength(5);
    expect(await token('zag_s14')).toBe(200);
  });
});

describe('what is already running', () => {
  it("the kill switch ends an agent's download at once", async () => {
    // Without the re-check every second, which would end it too: only the switch itself can.
    const real = setInterval;
    let without = 0;
    const slow = vi.spyOn(globalThis, 'setInterval').mockImplementation(((f: () => void, ms?: number) => {
      if (ms !== 1000) return real(f, ms);
      without++;
      return real(f, 3_600_000);
    }) as typeof setInterval);
    let d: ReturnType<typeof download>;
    try {
      d = download(headers(20));
      await expect.poll(() => d.bytes).toBeGreaterThan(2000);
    } finally {
      slow.mockRestore();
    }
    expect(without).toBeGreaterThan(0);
    await admin.post('/api/agents/kill-switch', { suspended: true });
    await expect.poll(() => d.closed, { timeout: 10_000 }).toBe(true);
    await admin.post('/api/agents/kill-switch', { suspended: false });
  });

  it("a person's download ends soon after the session was ended, and goes on while access is fine", async () => {
    const c = new Client(h.app);
    await c.login('alice');
    await c.post('/api/portal/devices/dev_alice_mbp/use-demo');
    const o = await c.openApp('app_grafana');
    expect(o.page?.status).toBe(200);
    const d = download({ host: `grafana.apps.localhost:${port}`, cookie: c.cookieHeader() });
    await wait(3500);
    expect(d.closed).toBe(false); // several re-checks later
    await admin.post(`/api/sessions/${o.launch.body.sessionId}/terminate`, {});
    await expect.poll(() => d.closed, { timeout: 4000 }).toBe(true);
  });
});

describe('a swarm without credentials', () => {
  const login = (c: Client, user: string, password = DEMO_PASSWORD) =>
    c.post('/api/auth/login', { email: `${user}@${DEMO_DOMAIN}`, password });
  const guess = async (user: string, n: number) => {
    for (let i = 0; i < n; i++) await login(new Client(h.app), user, 'wrong-password-1');
  };
  const clean = () =>
    h.db.query(
      `UPDATE users SET failed_logins = 0, locked_until = NULL, mfa_locked_until = NULL, mfa_failures = 0, mfa_last_step = NULL`,
    );

  it('locks an account for strangers, not for the browser its owner uses', async () => {
    await clean();
    const bob = new Client(h.app);
    expect((await login(bob, 'bob')).status).toBe(200);
    await guess('bob', 8);
    expect((await login(new Client(h.app), 'bob')).status).toBe(401);
    expect((await login(bob, 'bob')).status).toBe(200);
    expect((await login(new Client(h.app), 'bob')).status).toBe(401); // his sign-in gives strangers no new guesses
    // The cookie is worth nothing for another account, and its own guesses lock it.
    await guess('erin', 8);
    expect((await login(bob, 'erin')).status).toBe(401);
    for (let i = 0; i < 5; i++) await login(bob, 'bob', 'wrong-password-1');
    expect((await login(bob, 'bob')).status).toBe(401);
    await clean();
  });

  it('an account with an authenticator: the same browser gets through both steps, and wrong codes lock every browser', async () => {
    await clean();
    const alice = new Client(h.app);
    await alice.login('alice');
    await guess('alice', 8);
    await alice.login('alice'); // throws if either step is refused
    await h.db.query(`UPDATE users SET mfa_locked_until = now() + interval '15 minutes' WHERE id = 'usr_alice'`);
    expect((await login(alice, 'alice')).status).toBe(401);
    await clean();
  });

  it('"sign out everywhere" makes a lost laptop a stranger again', async () => {
    await clean();
    const bob = new Client(h.app);
    await login(bob, 'bob');
    await guess('bob', 8);
    await admin.post('/api/users/usr_bob/revoke-sessions');
    expect((await login(bob, 'bob')).status).toBe(401);
    await clean();
  });

  it('password checks: few at a time, known browsers first, an answer at once when the queue is full', async () => {
    const g = new PasswordGate(1, 2);
    const order: string[] = [];
    const open: (() => void)[] = [];
    const job = (name: string, known: boolean) =>
      g.run(
        known,
        () =>
          new Promise<void>((r) => {
            order.push(name);
            open.push(r);
          }),
      );
    const all = [job('a', false), job('b', false), job('c', false)];
    expect(() => g.refuseIfFull()).toThrow(/Very many sign-ins/);
    await expect(job('d', false)).rejects.toThrow(/Very many sign-ins/);
    all.push(job('known', true));
    for (let i = 0; i < 4; i++) {
      await wait(5);
      open[i]!();
    }
    await Promise.all(all);
    expect(order).toEqual(['a', 'known', 'b', 'c']);
    await expect(g.run(false, () => Promise.reject(new Error('boom')))).rejects.toThrow('boom');
    expect(await g.run(false, async () => 1)).toBe(1); // a failed check gives its place back
  });

  it('the sign-in route: strangers get an answer at once when the queue is full, a known browser waits its turn', async () => {
    await clean();
    const bob = new Client(h.app);
    expect((await login(bob, 'bob')).status).toBe(200); // bob's browser is now known
    // Fill the server's own gate: every place taken and the strangers' queue full.
    const release: (() => void)[] = [];
    const held: Promise<unknown>[] = [];
    const hold = () => held.push(passwordGate.run(false, () => new Promise<void>((r) => release.push(r))));
    for (
      let i = 0;
      i < 200 &&
      (() => {
        try {
          passwordGate.refuseIfFull();
          return true;
        } catch {
          return false;
        }
      })();
      i++
    )
      hold();
    expect(() => passwordGate.refuseIfFull()).toThrow(/Very many sign-ins/);
    try {
      const take = vi.spyOn(h.app.deps.limiter, 'take');
      const t0 = Date.now();
      const stranger = await login(new Client(h.app), 'bob');
      expect(take.mock.calls.filter(([k]) => String(k).startsWith('login:'))).toEqual([]); // refused before the account's budget or the database
      take.mockRestore();
      expect(stranger.status).toBe(429);
      expect(stranger.text).toMatch(/Very many sign-ins/);
      expect(Date.now() - t0).toBeLessThan(1000); // refused before any slow work
      expect(
        (await h.db.one<{ failed_logins: number }>(`SELECT failed_logins FROM users WHERE id = 'usr_bob'`))!
          .failed_logins,
      ).toBe(0);
      let known: { status: number } | undefined;
      const pending = login(bob, 'bob').then((r) => {
        known = r;
      });
      await wait(200);
      expect(known).toBeUndefined(); // queued, not refused
      release.shift()!(); // one place frees up: the known browser goes first
      await pending;
      expect(known!.status).toBe(200);
      expect(release.length).toBeGreaterThan(0); // the strangers' queue is still waiting
    } finally {
      while (release.length) {
        release.shift()!();
        await wait(0);
      }
      await Promise.all(held);
      await clean();
    }
  });
});

it('places: all or none, given back once', () => {
  const f = new InFlight();
  const a = f.takeAll([
    ['x', 1],
    ['org', 2],
  ])!;
  expect(
    f.takeAll([
      ['y', 1],
      ['x', 1],
    ]),
  ).toBeNull();
  expect(f.take('y', 1)).not.toBeNull(); // y was not kept
  a();
  a();
  expect(f.take('x', 1)).not.toBeNull();
  expect(f.take('x', 1)).toBeNull();
});

it('administrators are told in plain words', () => {
  const e = (action: string) =>
    describeAlert({
      seq: '1',
      occurred_at: new Date(),
      action,
      actor_label: 'ada@corp.test',
      target_label: '12 agents',
      source_ip: null,
      reason: 'Because.',
    });
  for (const a of ['agent.swarm_detected', 'agent.auto_suspended', 'agent.kill_switch_on', 'agent.kill_switch_off']) {
    expect(e(a).title).not.toBe(a);
    expect(e(a).detail).toContain('Because.');
  }
});
