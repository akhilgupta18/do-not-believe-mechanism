import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { appHealth, appHealthSweep, HEALTH_MAX_AGE_MS } from '../../apps/api/src/services/appHealth.ts';
import { NoConnectorError } from '../../apps/api/src/services/tunnel.ts';
import { Client, createHarness, FakeConnector, type Harness } from '../helpers/harness.ts';

/** "Is it down, or am I blocked?": the portal says how the app is, next to what the person may do. */
let h: Harness;
let con: FakeConnector;
let bob: Client;
beforeAll(async () => {
  h = await createHarness();
  con = new FakeConnector(h.app);
  await con.register(h.enrollmentToken);
  await con.heartbeat();
  bob = new Client(h.app);
  await bob.login('alice');
});
afterAll(async () => {
  await h?.close();
});
const wiki = async () =>
  (await bob.get('/api/portal/apps')).body.items.find((x: { id: string }) => x.id === 'app_wiki') as { health: string };

describe('app health in the portal', () => {
  it('up; unreachable only after two failures in a row; up again at once', async () => {
    let ok = true;
    const asked: string[] = [];
    h.app.deps.hub.dispatch = (async (_g: string, j: { appId: string }) => {
      asked.push(j.appId);
      return { ok };
    }) as unknown as typeof h.app.deps.hub.dispatch;
    const sweep = appHealthSweep(h.app.deps);
    expect(await sweep()).toBeGreaterThan(1);
    expect(asked).toContain('app_wiki');
    expect((await wiki()).health).toBe('up');
    ok = false;
    await sweep();
    expect((await wiki()).health).toBe('up');
    await sweep();
    expect((await wiki()).health).toBe('unreachable');
    ok = true;
    await sweep();
    expect((await wiki()).health).toBe('up');
  });
  it("no connector says nothing about the app; one that fails doesn't stop the others; two sweeps don't overlap", async () => {
    h.app.deps.hub.dispatch = (() => Promise.reject(new NoConnectorError('none'))) as typeof h.app.deps.hub.dispatch;
    const sweep = appHealthSweep(h.app.deps);
    await sweep();
    await sweep();
    expect((await wiki()).health).toBe('up');
    const [a, b] = await Promise.all([sweep(), sweep()]);
    expect(Math.min(a, b)).toBe(0);
    // One check that really breaks: the others are written all the same.
    h.app.deps.hub.dispatch = (() => Promise.resolve({ ok: true })) as unknown as typeof h.app.deps.hub.dispatch;
    await h.db.query(`UPDATE applications SET last_health_check_at = now() - interval '1 day'`);
    const { query } = h.app.deps.db;
    h.app.deps.db.query = ((q: string, p?: unknown[]) =>
      /UPDATE applications SET health/.test(q) && JSON.stringify(p).includes('app_gitlab')
        ? Promise.reject(new Error('odd'))
        : query.call(h.app.deps.db, q, p as never)) as typeof query;
    try {
      await expect(sweep()).rejects.toThrow('odd');
    } finally {
      h.app.deps.db.query = query;
    }
    expect(
      (await h.db.one<{ fresh: boolean }>(
        `SELECT last_health_check_at > now() - interval '1 minute' AS fresh FROM applications WHERE id = 'app_wiki'`,
      ))!.fresh,
    ).toBe(true);
  });
  it('an old answer is not shown as the truth, and a silent connector is named', async () => {
    const app = { connector_group_id: 'cg_hq', health_status: 'healthy', last_health_check_at: new Date() };
    expect(await appHealth(h.app.deps, app)).toBe('up');
    expect(await appHealth(h.app.deps, app, Date.now() + HEALTH_MAX_AGE_MS + 1000)).toBe('unknown');
    expect(await appHealth(h.app.deps, { ...app, health_status: 'unknown' })).toBe('unknown');
    await h.db.query(`UPDATE connectors SET status = 'offline'`);
    expect((await wiki()).health).toBe('connector_offline');
  });
});
