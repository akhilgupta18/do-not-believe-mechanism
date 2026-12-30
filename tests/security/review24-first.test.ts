/** Regression tests for the second fresh review of December 2026: agents, loosened protections and the demo stack. */
import { readFileSync } from 'node:fs';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { authCache } from '../../apps/api/src/services/authCache.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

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

it("the demo stack is another Compose project than an installation: removing it can't remove the installation's database", () => {
  const name = (p: string) => /^name: *(\S+)/m.exec(readFileSync(new URL(`../../${p}`, import.meta.url), 'utf8'))?.[1];
  expect(name('infra/single-server/docker-compose.yml')).toBe('dnb');
  expect(name('docker-compose.yml')).toBe('dnb-demo');
});

describe('AI agents', () => {
  const status = async (id: string) =>
    (await h.db.one<{ status: string; disabled_reason: string | null }>(
      `SELECT status, disabled_reason FROM agents WHERE id = $1`,
      [id],
    ))!;

  it('a reason of several lines stops an agent, and all of them', async () => {
    const { id } = (await admin.post('/api/agents', { name: 'two lines' })).body;
    expect(
      (await admin.patch(`/api/agents/${id}`, { status: 'disabled', reason: 'incident 42\nleaked token\r\n' })).status,
    ).toBe(200);
    expect(await status(id)).toEqual({ status: 'disabled', disabled_reason: 'incident 42\nleaked token' });
    const r = await admin.post('/api/agents/kill-switch', { suspended: true, reason: 'incident 42\nleaked token' });
    expect(r.status).toBe(200);
    expect(r.body.suspended).toBe(true);
    expect((await admin.post('/api/agents/kill-switch', { suspended: false })).status).toBe(200);
  });

  it("one person who loses access, or takes the delegation back, doesn't get the agent suspended for the others; guessing still does", async () => {
    const con = new FakeConnector(h.app);
    await con.register(h.enrollmentToken);
    await con.heartbeat();
    con.start();
    try {
      const ag = (await admin.post('/api/agents', { name: 'assistant', requireDpop: false })).body;
      // The demo's own rule lets some in isolated only, and that can't be delegated: these two have ordinary access, Alice as staff.
      const staff = await admin.post('/api/policies', {
        name: 'staff',
        effect: 'allow',
        subjects: { groups: ['grp_all_staff'], users: ['usr_erin'] },
        targets: { applications: ['app_wiki'] },
      });
      expect(staff.status, staff.text).toBe(201);
      expect(
        (
          await admin.post('/api/policies', {
            name: 'assistant',
            effect: 'allow',
            subjects: { agents: [ag.id] },
            targets: { applications: ['app_wiki'] },
            conditions: { delegatedOnly: true },
          })
        ).status,
      ).toBe(201);
      const authorization = `Basic ${Buffer.from(`${ag.credential.clientId}:${ag.credential.clientSecret}`).toString('base64')}`;
      const token = async (d: string) =>
        (
          await h.app.inject({
            method: 'POST',
            url: '/oauth2/token',
            payload: `grant_type=client_credentials&delegation_id=${d}`,
            headers: { 'content-type': 'application/x-www-form-urlencoded', authorization },
          })
        ).json();
      const use = async (t: string) =>
        await h.app.inject({
          url: '/x',
          headers: { host: 'wiki.apps.localhost:8080', 'proxy-authorization': `Bearer ${t}` },
        });
      const person = async (name: string) => {
        const c = new Client(h.app);
        await c.login(name);
        return {
          c,
          id: (
            await c.post('/api/portal/delegations', { agentId: ag.id, applications: ['app_wiki'], actions: ['read'] })
          ).body.id as string,
        };
      };
      const alice = await person('alice');
      const erin = await person('erin');
      const forAlice = (await token(alice.id)).access_token;
      const forErin = (await token(erin.id)).access_token;
      expect([(await use(forAlice)).statusCode, (await use(forErin)).statusCode]).toEqual([200, 200]);
      const tries = h.app.deps.agentGuard.threshold + 5;

      expect((await admin.del('/api/groups/grp_all_staff/members/usr_alice')).status).toBe(200);
      for (let i = 0; i < tries; i++)
        expect((await use(forAlice)).json().error.details.reason).toBe('DELEGATOR_NOT_ENTITLED');
      expect((await use(forErin)).statusCode).toBe(200);

      expect((await alice.c.del(`/api/portal/delegations/${alice.id}`)).status).toBe(200);
      for (let i = 0; i < 25; i++) expect((await token(alice.id)).error).toBe('invalid_grant');
      expect((await use(forErin)).statusCode).toBe(200);
      expect((await status(ag.id)).status).toBe('active');

      for (let i = 0; i < h.app.deps.agentGuard.threshold; i++) await token(`dlg_guess${i}`);
      expect((await status(ag.id)).status).toBe('disabled');
    } finally {
      con.stop();
    }
  });
});

describe('loosening a device check', () => {
  const T = 'tnt_demo0000000000000000000000000';
  const told = async () =>
    (
      await h.db.query<{ reason: string }>(
        `SELECT reason FROM audit_events WHERE action = 'settings.protection_loosened' ORDER BY seq DESC LIMIT 1`,
      )
    )[0]?.reason ?? '';
  const age = (hours: number) =>
    h.db
      .query(
        `UPDATE user_sessions SET created_at = now() - make_interval(hours => $1) WHERE user_id = 'usr_admin' AND revoked_at IS NULL`,
        [hours],
      )
      .then(() => authCache(h.db).clear());

  it('needs a recent sign-in and is alerted, as every other protection; tightening needs neither', async () => {
    const strict = {
      minOsVersions: { macos: '27.0' },
      deeper: {
        os: ['linux', 'macos'],
        knownBadFiles: { level: 'block' },
        securityUpdates: { level: 'block', graceDays: 7 },
        screenLock: { level: 'warn', maxMinutes: 10 },
        localAdmins: { level: 'warn', allowed: ['it'] },
        forbiddenSoftware: { level: 'block', names: ['xmrig', 'miner'] },
        requiredSoftware: { level: 'warn', names: ['clamav'] },
      },
    };
    const before = await told();
    expect((await admin.patch('/api/settings', { posture: strict })).status).toBe(200);
    expect(await told()).toBe(before);
    const looser: [Record<string, unknown>, RegExp][] = [
      [{ minOsVersions: { macos: '1' } }, /minimum system versions/],
      [{ deeper: { knownBadFiles: { level: 'off' } } }, /known-bad files/],
      [{ deeper: { knownBadFiles: { level: 'warn' } } }, /known-bad files/],
      [{ deeper: { securityUpdates: { level: 'block', graceDays: 60 } } }, /security updates/],
      [{ deeper: { screenLock: { level: 'warn', maxMinutes: 200 } } }, /screen lock/],
      [{ deeper: { localAdmins: { level: 'warn', allowed: ['it', 'mallory'] } } }, /administrator accounts/],
      [{ deeper: { forbiddenSoftware: { level: 'block', names: ['xmrig'] } } }, /forbidden software/],
      [{ deeper: { requiredSoftware: { level: 'warn', names: [] } } }, /required software/],
      [{ deeper: { os: ['linux'] } }, /which computers/],
    ];
    const stored = async () => JSON.stringify((await admin.get('/api/settings')).body.settings.posture);
    const as = await stored();
    for (const [posture, words] of looser) {
      await age(5);
      const r = await admin.patch('/api/settings', { posture });
      expect(r.body.error?.code, JSON.stringify(posture)).toBe('REAUTH_REQUIRED');
      expect(await stored()).toBe(as);
      await age(0);
      expect((await admin.patch('/api/settings', { posture })).status).toBe(200);
      expect(await told()).toMatch(words);
      expect((await admin.patch('/api/settings', { posture: strict })).status).toBe(200);
      await h.db.query(`UPDATE tenants SET settings = jsonb_set(settings, '{posture}', $2::jsonb) WHERE id = $1`, [
        T,
        as,
      ]);
    }
    await age(5);
    expect((await admin.patch('/api/settings', { posture: strict })).status).toBe(200);
    await age(0);
  });
});
