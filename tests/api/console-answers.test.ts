/** What the console's lists and simulators answer: fixes of the review of 2026-12-24. */
import { afterAll, beforeAll, expect, it } from 'vitest';
import { silentDeviceSweep } from '../../apps/api/src/services/posture.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

let h: Harness;
let admin: Client;
let dave: Client;
let T = '';
beforeAll(async () => {
  h = await createHarness();
  T = (await h.db.one<{ t: string }>(`SELECT tenant_id AS t FROM users WHERE id = 'usr_admin'`))!.t;
  await h.db.query(
    `INSERT INTO connectors (id, tenant_id, connector_group_id, name, status, last_heartbeat_at) VALUES ('con_ca', $1, 'cg_hq', 'c', 'healthy', now())`,
    [T],
  );
  admin = new Client(h.app);
  await admin.login('admin');
  dave = new Client(h.app);
  await dave.login('dave');
});
afterAll(async () => {
  await h?.close();
});
const sim = (c: Client, userId: string, appId: string, deviceId: string | null = null) =>
  c.post('/api/policies/simulate', { userId, appId, deviceId, authStrength: 'phishing_resistant' });
const access = async () =>
  (await admin.get('/api/apps/app_wiki/access')).body.items as {
    userId: string;
    sometimesDeniedBy: { name: string }[];
  }[];

it('who has access: without the people a deny policy always refuses, and marking those it sometimes refuses', async () => {
  const deny = (name: string, conditions: object) =>
    admin.post('/api/policies', {
      name,
      effect: 'deny',
      subjects: { users: ['usr_alice'] },
      targets: { applications: ['app_wiki'] },
      conditions,
    });
  expect((await access()).map((x) => x.userId)).toContain('usr_alice');
  const some = await deny('Not from Iceland', { blockedCountries: ['IS'] });
  expect(some.status).toBe(201);
  expect((await access()).find((x) => x.userId === 'usr_alice')?.sometimesDeniedBy.map((p) => p.name)).toContain(
    'Not from Iceland',
  );
  await admin.del(`/api/policies/${some.body.id}`);
  const p = await deny('No wiki for Alice', {});
  expect(p.status).toBe(201);
  expect((await sim(admin, 'usr_alice', 'app_wiki', 'dev_alice_mbp')).body.decision.outcome).toBe('DENY');
  expect((await access()).map((x) => x.userId)).not.toContain('usr_alice');
  await admin.del(`/api/policies/${p.body.id}`);
});
it('a computer that stopped reporting is not healthy in the inventory', async () => {
  const was = (await h.db.one<{ at: Date }>(`SELECT last_checkin_at AS at FROM devices WHERE id = 'dev_alice_mbp'`))!
    .at;
  await h.db.query(`UPDATE devices SET last_checkin_at = now() - interval '60 days' WHERE id = 'dev_alice_mbp'`);
  expect(await silentDeviceSweep(h.app.deps)).toBe(1);
  expect(await silentDeviceSweep(h.app.deps)).toBe(0); // once
  expect((await admin.get('/api/devices/dev_alice_mbp')).body.posture_status).toBe('blocked');
  await h.db.query(`UPDATE devices SET last_checkin_at = $1 WHERE id = 'dev_alice_mbp'`, [was]);
  await admin.post('/api/devices/dev_alice_mbp/recheck');
});
it('auditors can simulate and see the impact and the access requests; owners only for their apps, without the trace', async () => {
  expect((await sim(dave, 'usr_alice', 'app_wiki')).status).toBe(200);
  expect((await dave.post('/api/policies/impact', { deletePolicyId: 'pol_wiki' })).body.evaluated).toBeGreaterThan(0);
  expect((await dave.get('/api/access-requests')).status).toBe(200);
  const carol = new Client(h.app);
  await carol.login('carol');
  const owned = (await h.db.one<{ id: string }>(
    `SELECT id FROM applications WHERE owner_user_id = 'usr_carol' AND deleted_at IS NULL LIMIT 1`,
  ))!.id;
  const r = await sim(carol, 'usr_alice', owned);
  expect(r.status).toBe(200);
  expect(r.body.decision.trace).toBeUndefined();
  expect(r.body.riskScore).toBeUndefined();
});
it("devices are found by the owner's name on screen", async () => {
  expect((await admin.get('/api/devices?q=' + encodeURIComponent('Bob Finance'))).body.items).toHaveLength(1);
});
it('publishing an app that only a monitor-mode policy covers warns', async () => {
  const a = await admin.post('/api/apps', {
    name: 'Mon',
    appType: 'web',
    internalHost: 'm.corp.internal',
    publicAlias: 'mon-ca',
    sensitivity: 'critical',
    connectorGroupId: 'cg_hq',
  });
  await admin.post('/api/policies', {
    name: 'pilot',
    mode: 'monitor',
    effect: 'allow',
    subjects: { groups: ['grp_all_staff'] },
    targets: { applications: [a.body.id] },
  });
  expect((await admin.post(`/api/apps/${a.body.id}/publish`)).body.warning).toMatch(/nobody can access/);
});
it("two people in Settings keep each other's device checks and versions", async () => {
  const posture = async () => (await admin.get('/api/settings')).body.settings.posture;
  const { screenLock } = (await posture()).deeper;
  await admin.patch('/api/settings', {
    posture: { deeper: { secureBoot: { level: 'block' } }, minOsVersions: { macos: '14.0' } },
  });
  await admin.patch('/api/settings', {
    posture: { deeper: { screenLock: { ...screenLock, level: 'warn' } }, minOsVersions: { windows: '10.0' } },
  });
  const now = await posture();
  expect(now.deeper).toMatchObject({ secureBoot: { level: 'block' }, screenLock: { level: 'warn' } });
  expect(now.minOsVersions).toMatchObject({ macos: '14.0', windows: '10.0' });
});
it('an agent gets a new owner; one who left is refused', async () => {
  const ag = (await admin.post('/api/agents', { name: 'Owned' })).body.id;
  expect((await admin.patch(`/api/agents/${ag}`, { ownerUserId: 'usr_carol' })).status).toBe(200);
  expect((await h.db.one<{ o: string }>(`SELECT owner_user_id AS o FROM agents WHERE id = $1`, [ag]))!.o).toBe(
    'usr_carol',
  );
  expect((await admin.patch(`/api/agents/${ag}`, { ownerUserId: 'usr_nobody' })).status).toBe(400);
});
it('what an open page asks by itself does not keep the sign-in alive', async () => {
  const c = new Client(h.app);
  await c.login('alice');
  const seen = async () =>
    (await h.db.one<{ at: Date }>(
      `SELECT max(last_seen_at) AS at FROM user_sessions WHERE user_id = 'usr_alice'`,
    ))!.at.getTime();
  await h.db.query(`UPDATE user_sessions SET last_seen_at = now() - interval '5 minutes' WHERE user_id = 'usr_alice'`);
  await h.app.deps.db.query('SELECT 1');
  const old = await seen();
  await h.app.inject({
    method: 'GET',
    url: '/api/portal/me',
    headers: { cookie: c.cookieHeader(), 'x-dnb-background': '1' },
  });
  expect(await seen()).toBe(old);
});
