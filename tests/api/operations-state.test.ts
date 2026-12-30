/** Emergency mode, destinations, the score and connectors after an outage: fixes of the review of 2026-12-24. */
import { connectorWatch } from '../../apps/api/src/services/jobs.ts';
import { afterAll, beforeAll, expect, it } from 'vitest';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { connectorHealthSweep, emergencyModeSweep } from '../../apps/api/src/services/jobs.ts';
import { securityScore } from '../../apps/api/src/services/securityScore.ts';
const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
beforeAll(async () => {
  h = await createHarness({ allowPrivateIdpUrls: true });
});
afterAll(async () => {
  await h?.close();
});
it('emergency mode end says when it started', async () => {
  const a = await h.db.one<any>(
    `UPDATE applications SET emergency_eligible = true, emergency_until = now() - interval '1 minute', emergency_started_at = now() - interval '1 hour', emergency_started_by = 'x@y.z', emergency_reason = 'edr' WHERE id = (SELECT id FROM applications WHERE tenant_id = $1 LIMIT 1) RETURNING id`,
    [T],
  );
  await emergencyModeSweep(h.app.deps);
  const r = await h.db.one<any>(
    `SELECT details FROM audit_events WHERE target_id = $1 AND action = 'app.emergency_mode_expired'`,
    [a.id],
  );
  expect(typeof r.details.startedAt).toBe('string');
});
it('PATCH of the address delivers soon', async () => {
  const a = new Client(h.app);
  await a.login('admin');
  const s = await a.post('/api/audit/sinks', { name: 'S', url: 'http://127.0.0.1:1/a', format: 'json' });
  await h.db.query(
    `UPDATE audit_sinks SET failures = 9, last_error = 'x', next_attempt_at = now() + interval '15 minutes', lease_until = now() + interval '1 minute' WHERE id = $1`,
    [s.body.id],
  );
  const p = await a.req('PATCH', `/api/audit/sinks/${s.body.id}`, { url: 'http://127.0.0.1:2/b' });
  const r = await h.db.one<any>(
    `SELECT next_attempt_at > now() + interval '5 minutes' AS waits FROM audit_sinks WHERE id = $1`,
    [s.body.id],
  );
  expect(r.waits).toBe(false);
});
it('score: a channel that only gets update alerts is not "emergency use ... sent"', async () => {
  await h.db.query(
    `INSERT INTO alert_channels (id, tenant_id, kind, name, webhook_host, webhook_url_enc, categories, to_admins, cursor_seq) VALUES ('alc_x', $1, 'slack', 'n', 'h', 'x', ARRAY['updates'], false, 0)`,
    [T],
  );
  const c = (await securityScore(h.app.deps, T)).checks.find((x) => x.key === 'alerts')!;
  expect(c.status).not.toBe('pass');
});
it('after an outage of the database, connectors get time to report before they count as offline', async () => {
  await h.db.query(
    `INSERT INTO connectors (id, tenant_id, connector_group_id, name, status, last_heartbeat_at) SELECT 'con_out', tenant_id, id, 'out', 'healthy', now() - interval '10 minutes' FROM connector_groups LIMIT 1`,
  );
  const status = async () =>
    (await h.db.one<{ s: string }>(`SELECT status AS s FROM connectors WHERE id = 'con_out'`))!.s;
  let clock = 0;
  const d = h.app.deps;
  const wait = d.config.connectorOfflineSeconds * 1000;
  let away = false;
  const watch = connectorWatch(
    {
      ...d,
      db: new Proxy(d.db, {
        get: (t, k) =>
          k === 'ping' && away
            ? async () => {
                throw new Error('gone');
              }
            : (Reflect.get(t, k) as unknown),
      }),
    },
    () => clock,
  );
  expect(await watch()).toBe(0); // just started
  clock = wait + 1;
  away = true;
  await expect(watch()).rejects.toThrow('gone');
  away = false;
  expect(await watch()).toBe(0);
  expect(await status()).toBe('healthy'); // the database is back, but nobody could report yet
  clock += wait + 1;
  expect(await watch()).toBeGreaterThan(0);
  expect(await status()).toBe('offline');
});
