import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { asOwner } from '../../apps/api/src/db/auditRetention.ts';
import { backupStatus } from '../../apps/api/src/services/backups.ts';

// backup_runs is written by the dnb-backup tool (as a database superuser); the application can only read it.
const run = (h: Harness, hoursAgo: number, ok: boolean, error: string | null = null) =>
  asOwner(h.db, (t) =>
    t.query(
      `INSERT INTO backup_runs (started_at, finished_at, ok, size_bytes, file_name, destinations, error)
   VALUES (now() - make_interval(hours => $1::int) - interval '1 minute', now() - make_interval(hours => $1::int), $2, $3, 'dnb-x.dump.age', 'local,s3', $4)`,
      [hoursAgo, ok, ok ? 1234 : null, error],
    ),
  );
const clear = (h: Harness) => asOwner(h.db, (t) => t.query('DELETE FROM backup_runs'));

describe('backup monitoring', () => {
  let h: Harness;
  beforeAll(async () => {
    h = await createHarness({ backupMaxAgeHours: 26 });
  });
  afterAll(async () => {
    await h?.close();
  });
  beforeEach(async () => {
    await clear(h);
  });

  it('is off without DNB_BACKUP_MAX_AGE_HOURS (development, tests, external backups)', async () => {
    expect(await backupStatus(h.db, 0)).toBeNull();
  });

  it('never backed up: stale, so the console warns from day one', async () => {
    const s = await backupStatus(h.db, 26);
    expect(s).toMatchObject({ maxAgeHours: 26, lastSuccessAt: null, lastRun: null, stale: true });
  });

  it('a recent successful backup is healthy; an old one is stale', async () => {
    await run(h, 2, true);
    expect(await backupStatus(h.db, 26)).toMatchObject({ stale: false, lastRun: { ok: true, error: null } });
    await clear(h);
    await run(h, 30, true);
    expect((await backupStatus(h.db, 26))!.stale).toBe(true);
  });

  it('a failed latest run is reported with its error, but a recent success keeps it from being stale', async () => {
    await run(h, 20, true);
    await run(h, 1, false, 'pg_dump: error: connection to server failed');
    const s = (await backupStatus(h.db, 26))!;
    expect(s.stale).toBe(false);
    expect(s.lastRun).toMatchObject({ ok: false, error: 'pg_dump: error: connection to server failed' });
    expect(Date.parse(s.lastSuccessAt!)).toBeLessThan(Date.parse(s.lastRun!.finishedAt));
  });

  it('the overview shows backup health to super admins only', async () => {
    await run(h, 1, false, 'upload to bucket dnb failed');
    const admin = new Client(h.app);
    await admin.login('admin');
    const o = await admin.get('/api/overview');
    expect(o.status).toBe(200);
    expect(o.body.backup).toMatchObject({ stale: true, lastRun: { ok: false, error: 'upload to bucket dnb failed' } });
    const owner = new Client(h.app);
    await owner.login('carol');
    const o2 = await owner.get('/api/overview');
    expect(o2.status).toBe(200);
    expect(o2.body.backup).toBeNull();
  });

  it('the application role cannot write backup results', async () => {
    await expect(h.db.query(`INSERT INTO backup_runs (started_at, ok) VALUES (now(), true)`)).rejects.toThrow(
      /permission denied/,
    );
  });

  it('does not export backup gauges when monitoring is off (no false "never backed up" alert)', async () => {
    const off = await createHarness();
    try {
      const m = await off.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.7' });
      expect(m.statusCode).toBe(200);
      expect(m.body).not.toContain('dnb_backup_');
    } finally {
      await off.close();
    }
  });

  it('exports backup gauges on /metrics', async () => {
    await run(h, 3, true);
    await run(h, 1, false, 'boom');
    const m = await h.app.inject({ method: 'GET', url: '/metrics', remoteAddress: '10.0.0.7' });
    expect(m.statusCode).toBe(200);
    const ts = Number(/^dnb_backup_last_success_timestamp_seconds (\S+)$/m.exec(m.body)?.[1]);
    expect(Math.abs(ts - (Date.now() / 1000 - 3 * 3600))).toBeLessThan(120);
    expect(m.body).toMatch(/^dnb_backup_last_run_ok 0$/m);
  });
});
