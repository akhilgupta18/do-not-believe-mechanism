/** Provisioning, publishing and the log at their edges: fixes of the review of 2026-12-24. */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { AuditLog } from '../../apps/api/src/lib/audit.ts';
import { accessRequestSweep } from '../../apps/api/src/routes/accessRequests.ts';
import { deployInstructions } from '../../apps/api/src/routes/connectors.ts';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
let admin: Client;
let bearer = '';
const scim = (method: 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE', url: string, payload?: object, token = bearer) =>
  h.app.inject({
    method,
    url: `/scim/v2${url}`,
    headers: { authorization: `Bearer ${token}`, 'content-type': 'application/scim+json' },
    ...(payload ? { payload: JSON.stringify(payload) } : {}),
  });
const events = async (action: string) =>
  (await h.db.one<{ n: number }>(`SELECT count(*)::int AS n FROM audit_events WHERE action = $1`, [action]))!.n;
/** One statement fails from now on, as if the database broke off there. */
const failing = async (on: string, f: () => Promise<void>) => {
  await h.db.ownerTx(async (t) => {
    await t.query(
      `CREATE OR REPLACE FUNCTION test_fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'broken off'; END $$`,
    );
    await t.query(`CREATE TRIGGER test_fail BEFORE ${on} FOR EACH ROW EXECUTE FUNCTION test_fail()`);
  });
  try {
    await f();
  } finally {
    await h.db.ownerTx((t) => t.query(`DROP TRIGGER test_fail ON ${on.split(' ON ')[1]}`));
  }
};
beforeAll(async () => {
  h = await createHarness();
  admin = new Client(h.app);
  await admin.login('admin');
  bearer = (await admin.post('/api/scim-tokens', { name: 'edges' })).body.token;
});
afterAll(async () => {
  await h?.close();
});

describe('SCIM', () => {
  it('a deactivation or deletion that breaks off is finished by the retry', async () => {
    const id = (await scim('POST', '/Users', { userName: 'broken@corp.example', active: true })).json().id;
    const off = { Operations: [{ op: 'replace', path: 'active', value: false }] };
    await h.db.query(
      `INSERT INTO user_sessions (id, tenant_id, user_id, token_hash, auth_strength, expires_at) VALUES ('ses_broken', $1, $2, 'x', 'mfa', now() + interval '1 hour')`,
      [T, id],
    );
    const before = await events('scim.user_deactivated');
    await failing('UPDATE ON user_sessions', async () => {
      expect((await scim('PATCH', `/Users/${id}`, off)).statusCode).toBe(500);
    });
    expect((await h.db.one<{ status: string }>(`SELECT status FROM users WHERE id = $1`, [id]))!.status).toBe('active');
    expect((await scim('PATCH', `/Users/${id}`, off)).statusCode).toBe(200);
    expect(await events('scim.user_deactivated')).toBe(before + 1);
    expect(
      await h.db.one(`SELECT 1 FROM user_sessions WHERE id = 'ses_broken' AND revoked_at IS NULL`),
    ).toBeUndefined();
    await h.db.query(
      `INSERT INTO group_memberships (tenant_id, group_id, user_id, source) VALUES ($1, 'grp_engineering', $2, 'scim')`,
      [T, id],
    );
    await failing('DELETE ON group_memberships', async () => {
      expect((await scim('DELETE', `/Users/${id}`)).statusCode).toBe(500);
    });
    expect((await scim('DELETE', `/Users/${id}`)).statusCode).toBe(204);
  });
  it('a group with thousands of members fits in one request; without a token nobody may send as much', async () => {
    const some = (await scim('POST', '/Users', { userName: 'member@corp.example' })).json().id;
    const g = (await scim('POST', '/Groups', { displayName: 'Everybody here' })).json().id;
    const members = [
      { value: some, display: 'member@corp.example' },
      ...Array.from({ length: 9000 }, (_, i) => ({
        value: `usr_${String(i).padStart(32, '0')}`,
        display: `someone.${i}@corp.example`,
      })),
    ];
    const r = await scim('PUT', `/Groups/${g}`, { displayName: 'Everybody here', externalId: 'ext-2', members });
    expect(r.statusCode).toBe(200);
    expect(r.json()).toMatchObject({ externalId: 'ext-2', members: [{ value: some }] });
    expect((await scim('PUT', `/Groups/${g}`, { displayName: 'x', members }, 'wrong')).statusCode).toBe(401);
    // Refused before anything of it is read: read first, this would be a 400.
    expect(
      (
        await h.app.inject({
          method: 'PUT',
          url: `/scim/v2/Groups/${g}`,
          headers: { authorization: 'Bearer wrong', 'content-type': 'application/scim+json' },
          payload: '{ this is no JSON',
        })
      ).statusCode,
    ).toBe(401);
  });
  it('a group is never called "null"; its externalId can change; members can be left out', async () => {
    const g = (await scim('POST', '/Groups', { displayName: 'Real name' })).json().id;
    for (const op of [
      { op: 'replace', path: 'displayName', value: null },
      { op: 'remove', path: 'displayName' },
      { op: 'replace', value: { displayName: '' } },
    ])
      expect((await scim('PATCH', `/Groups/${g}`, { Operations: [op] })).json().displayName).toBe('Real name');
    expect(
      (await scim('PATCH', `/Groups/${g}`, { Operations: [{ op: 'replace', path: 'externalId', value: 'e9' }] })).json()
        .externalId,
    ).toBe('e9');
    expect((await scim('GET', `/Groups/${g}?excludedAttributes=members`)).json().members).toBeUndefined();
  });
});

describe('apps', () => {
  const make = async (alias: string, more: object = {}) =>
    (
      await admin.post('/api/apps', {
        name: `App ${alias}`,
        appType: 'web',
        protocol: 'http',
        internalHost: 'wiki.corp',
        internalPort: 80,
        publicAlias: alias,
        sensitivity: 'low',
        connectorGroupId: 'cg_hq',
        ...more,
      })
    ).body.id as string;
  it('what the administrator saw is what goes live', async () => {
    const id = await make('seen');
    const seen = (await admin.get(`/api/apps/${id}`)).body.updated_at;
    await h.db.query(
      `UPDATE applications SET internal_host = 'payroll.corp', updated_at = now() + interval '1 second' WHERE id = $1`,
      [id],
    );
    const r = await admin.post(`/api/apps/${id}/publish`, { seen });
    expect([r.status, r.body.error.details.reason]).toEqual([409, 'APP_CHANGED']);
    expect(
      (await admin.post(`/api/apps/${id}/publish`, { seen: (await admin.get(`/api/apps/${id}`)).body.updated_at }))
        .status,
    ).toBe(200);
  });
  it('a decommissioned app gives its address to a new one', async () => {
    const id = await make('reused');
    expect(
      (
        await admin.post('/api/apps', {
          name: 'Second',
          appType: 'web',
          protocol: 'http',
          internalHost: 'b.corp',
          internalPort: 80,
          publicAlias: 'reused',
          sensitivity: 'low',
        })
      ).status,
    ).toBe(409);
    await admin.post(`/api/apps/${id}/decommission`, { confirmName: 'App reused' });
    expect(await make('reused')).toMatch(/^app_/);
  });
  it('an MCP server that becomes an SSH app is no MCP server any more', async () => {
    const id = await make('tools', { mcpServer: true });
    expect((await admin.patch(`/api/apps/${id}`, { appType: 'ssh' })).status).toBe(200);
    expect((await admin.get(`/api/apps/${id}`)).body.mcp).toBe(false);
  });
});

it("the log never goes back in time, so archiving a month can't break its chain", async () => {
  const log = new AuditLog(h.db);
  const e = (action: string) => ({
    tenantId: T,
    actor: { type: 'system' as const, label: 'x' },
    action,
    result: 'info' as const,
  });
  const now = Date.now();
  const clock = vi.spyOn(Date, 'now').mockReturnValue(now + 40);
  await log.record(e('clock.ahead'));
  clock.mockReturnValue(now);
  await log.record(e('clock.behind'));
  clock.mockRestore();
  const at = async (a: string) =>
    new Date(
      (await h.db.one<{ at: Date }>(`SELECT occurred_at AS at FROM audit_events WHERE action = $1`, [a]))!.at,
    ).getTime();
  expect(await at('clock.behind')).toBeGreaterThanOrEqual(await at('clock.ahead'));
  expect((await log.verify(T)).ok).toBe(true);
});
it("requests nobody answered end, and one grant that can't be ended doesn't hold up the others", async () => {
  const add = (id: string, status: string, more = '') =>
    h.db.query(
      `INSERT INTO access_requests (id, tenant_id, user_id, application_id, status, minutes, reason, created_at, expires_at) VALUES ($1, $2, 'usr_alice', 'app_wiki', $3, 60, 'x', now() - interval '20 days', ${more || 'NULL'})`,
      [id, T, status],
    );
  await add('arq_old', 'pending');
  await add('arq_a', 'approved', `now() - interval '3 hours'`);
  await add('arq_b', 'approved', `now() - interval '1 hour'`);
  const tx = h.db.tx.bind(h.db);
  let first = true;
  const spy = vi.spyOn(h.db, 'tx').mockImplementation((f) => {
    if (first) {
      first = false;
      return Promise.reject(new Error('stuck'));
    }
    return tx(f);
  });
  await expect(accessRequestSweep(h.app.deps)).rejects.toThrow('stuck');
  spy.mockRestore();
  expect(await h.db.query(`SELECT id, status FROM access_requests WHERE id LIKE 'arq_%' ORDER BY id`)).toEqual([
    { id: 'arq_a', status: 'approved' },
    { id: 'arq_b', status: 'expired' },
    { id: 'arq_old', status: 'expired' },
  ]);
});
it('connector commands differ for groups whose names look the same once simplified', () => {
  const names = ['EU West', 'EU-West', 'eu-west', 'Berlin office', 'berlin-office', 'Αθήνα', 'Πάτρα', 'default'];
  const slug = (n: string) => /--name (\S+)/.exec(deployInstructions('https://x', 't', n).docker)![1];
  expect(new Set(names.map(slug)).size).toBe(names.length);
  expect(slug('berlin-office')).toBe('dnb-connector-berlin-office');
  expect(slug('Berlin office')).toMatch(/^dnb-connector-berlin-office-[0-9a-f]{6}$/);
});
