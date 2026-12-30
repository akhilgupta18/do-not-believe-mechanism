/** Small protections and answers that had no test, or were wrong: leftovers of the reviews of December 2026. */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { connect, createServer, type Socket } from 'node:net';
import { privateOnWindows } from '../../apps/agent/src/agent.ts';
import { RELEVANT_FOR_TESTS, describe as words } from '../../apps/api/src/services/alerts.ts';
import { createDb, migrate } from '../../apps/api/src/db/index.ts';
import { Client, createHarness, DEMO_PASSWORD, testDb, verifiedCheck, type Harness } from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
});
afterAll(async () => {
  await h?.close();
});
const NEW = 'Seven-calm-Rivers-41';

describe('passwords and sign-ins', () => {
  const resetToken = async (user: string) =>
    new URLSearchParams(
      new URL(
        (
          await admin.post(`/api/users/${user}/password-reset-link`, {
            identityCheckId: await verifiedCheck(h.db, user, 'usr_admin', 'password_reset'),
          })
        ).body.resetUrl,
      ).hash.slice(1),
    ).get('token')!;
  it('a reset link that is submitted twice at the same moment sets one password', async () => {
    const token = await resetToken('usr_bob');
    const r = await Promise.all(
      [NEW, `${NEW}-b`].map((password) => new Client(h.app).post('/api/auth/password-reset', { token, password })),
    );
    expect(r.map((x) => x.status).sort((a, b) => a - b)).toEqual([200, 404]);
  });
  it('a reset link keeps to the password rules', async () => {
    const r = await new Client(h.app).post('/api/auth/password-reset', {
      token: await resetToken('usr_erin'),
      password: 'erin-erin-erin',
    });
    expect(r.status).toBe(400);
  });
  it('changing the password ends the other sign-ins and their apps, and keeps this one', async () => {
    const here = new Client(h.app);
    await here.login('alice');
    const there = new Client(h.app);
    await there.login('alice');
    await h.db
      .query(`INSERT INTO access_sessions (id, tenant_id, user_id, application_id, user_session_id, outcome, expires_at)
      SELECT 'acs_pw', tenant_id, user_id, 'app_wiki', id, 'ALLOW', now() + interval '1 hour' FROM user_sessions WHERE user_id = 'usr_alice' AND revoked_at IS NULL ORDER BY created_at DESC LIMIT 1`); // of the second sign-in
    expect((await here.post('/api/auth/password', { currentPassword: DEMO_PASSWORD, newPassword: NEW })).status).toBe(
      200,
    );
    expect((await there.get('/api/portal/me')).status).toBe(401);
    expect((await here.get('/api/portal/me')).status).toBe(200);
    expect(
      (await h.db.one<{ ended: boolean }>(
        `SELECT terminated_at IS NOT NULL AS ended FROM access_sessions WHERE id = 'acs_pw'`,
      ))!.ended,
    ).toBe(true);
  });
  it('the half-finished sign-in is worthless once the code was accepted', async () => {
    const c = new Client(h.app);
    await c.login('carol', { mfa: false });
    const half = c.cookies.get('dnb_session')!;
    await h.db.query(`UPDATE users SET mfa_last_step = NULL WHERE id = 'usr_carol'`);
    const code = (await c.get('/api/dev/mfa-code?email=carol@demo.dnb.local')).body.code;
    expect((await c.post('/api/auth/mfa', { code })).status).toBe(200);
    expect(c.cookies.get('dnb_session')).not.toBe(half);
    expect(
      (await h.app.inject({ method: 'GET', url: '/api/auth/session', cookies: { dnb_session: half } })).json().user,
    ).toBeNull();
  });
  it("passwords can't be switched off while no provider is there to sign in with", async () => {
    await h.db.query(`UPDATE identity_providers SET enabled = false`);
    const r = await admin.patch('/api/settings', { localLoginEnabled: false });
    expect(r.status).toBe(400);
    expect(r.body.error.message).toMatch(/identity provider/);
  });
  it('the operator token must be long', async () => {
    process.env.DNB_PLATFORM_TOKEN = 'short';
    try {
      await expect(createHarness()).rejects.toThrow(/at least 32/);
    } finally {
      delete process.env.DNB_PLATFORM_TOKEN;
    }
  });
});

it('a connector that comes back with problems ends the "offline" alert; one that only got worse doesn\'t', async () => {
  const t = (await h.db.one<{ t: string }>(`SELECT tenant_id AS t FROM users WHERE id = 'usr_admin'`))!.t;
  for (const from of ['offline', 'healthy'])
    await h.app.deps.audit.record({
      tenantId: t,
      actor: { type: 'connector', id: 'c', label: 'c' },
      action: 'connector.degraded',
      result: 'failure',
      target: { type: 'connector', id: 'c', label: 'hq' },
      details: { from },
    });
  const told = await h.db.query<{ from: string }>(
    `SELECT details->>'from' AS from FROM audit_events WHERE action = 'connector.degraded' AND ${RELEVANT_FOR_TESTS}`,
  );
  expect(told.map((x) => x.from)).toEqual(['offline']);
  expect(
    words({
      seq: '1',
      occurred_at: new Date(),
      action: 'connector.degraded',
      actor_label: null,
      target_label: 'hq',
      source_ip: null,
      reason: null,
    }).title,
  ).toMatch(/back online/);
});

describe("the agent's folder on Windows", () => {
  const windows = (owner: string) => {
    const ran: string[] = [];
    return {
      ran,
      run: (cmd: string, args: string[]) => {
        ran.push(cmd);
        return /whoami/.test(cmd)
          ? '"pc\\ann","S-1-5-21-7-7-7-1001"'
          : /powershell/.test(cmd)
            ? `${owner}\r\n`
            : args.join(' ');
      },
    };
  };
  it("our own, the system's or the administrators' folder is made private", () => {
    for (const o of ['S-1-5-21-7-7-7-1001', 'S-1-5-18', 'S-1-5-32-544']) {
      const w = windows(o);
      privateOnWindows('C:\\x', w.run);
      expect(w.ran.at(-1), o).toMatch(/icacls/);
    }
  });
  it("somebody else's folder is refused: its owner could always read the key", () => {
    for (const o of ['S-1-5-21-7-7-7-1002', '']) {
      const w = windows(o);
      expect(() => privateOnWindows('C:\\x', w.run), o).toThrow(/another account/);
      expect(w.ran.some((x) => /icacls/.test(x))).toBe(false);
    }
  });
});

it.skipIf(!process.env.DNB_TEST_PG_URL)(
  'the diagnostics look at tenant isolation without setting anything up',
  async () => {
    const { db, drop } = await testDb();
    try {
      await migrate(db);
      const logins = async () =>
        (await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM dnb_internal WHERE name = 'app_login'`))!.n;
      expect(await db.enableRls(true)).toBe(false);
      expect(await logins()).toBe(0);
      expect(await db.enableRls()).toBe(true);
      const other = await createDb({ url: db.url });
      try {
        expect(await other.enableRls(true)).toBe(true);
      } finally {
        await other.close();
      }
    } finally {
      await drop();
    }
  },
);

it.skipIf(!process.env.DNB_TEST_PG_URL)(
  'a database that vanishes without a word is noticed by the connection that listens for changes',
  async () => {
    const { db, drop } = await testDb();
    const real = new URL(db.url!);
    const pipes = new Set<Socket>();
    let frozen = false;
    // A network in between that can swallow everything without closing anything, as after a failover.
    const between = createServer((a) => {
      const b = connect(Number(real.port || 5432), real.hostname);
      for (const [x, y] of [
        [a, b],
        [b, a],
      ] as const) {
        pipes.add(x);
        x.on('data', (d) => {
          if (!frozen) y.write(d);
        });
        x.on('error', () => undefined);
        x.on('close', () => y.destroy());
      }
    });
    await new Promise<void>((r) => {
      between.listen(0, '127.0.0.1', () => r());
    });
    const url = new URL(real);
    url.hostname = '127.0.0.1';
    url.port = String((between.address() as { port: number }).port);
    const far = await createDb({ url: url.toString() });
    try {
      const got: string[] = [];
      let gaps = 0;
      const stop = await far.listen(
        'dnb_probe_test',
        (p) => got.push(p),
        () => {
          gaps++;
        },
        500,
      );
      await db.query(`SELECT pg_notify('dnb_probe_test', 'one')`);
      await expect.poll(() => got, { timeout: 5000 }).toEqual(['one']);
      const before = gaps;
      frozen = true;
      await expect.poll(() => gaps, { timeout: 15_000 }).toBeGreaterThan(before); // "something may have been missed"
      frozen = false;
      await expect
        .poll(
          async () => {
            await db.query(`SELECT pg_notify('dnb_probe_test', 'two')`);
            return got.includes('two');
          },
          { timeout: 25_000, interval: 500 },
        )
        .toBe(true);
      await stop();
    } finally {
      for (const p of pipes) p.destroy();
      between.close();
      await far.close();
      await drop();
    }
  },
  60_000,
);
