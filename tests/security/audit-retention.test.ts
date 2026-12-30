/**
 * Audit log at scale (enterprise plan, step 7): monthly partitions, operator-only retention with
 * archive + checkpoint, and a hash chain that keeps verifying across archived months.
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { appendFileSync, statSync } from 'node:fs';
import { Client, createHarness, type Harness } from '../helpers/harness.ts';
import { asOwner, ensureAuditPartitions, retainAudit, verifyArchive } from '../../apps/api/src/db/auditRetention.ts';
import { tempDir } from '../helpers/tmp.ts';

const T = 'tnt_demo0000000000000000000000000';
let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  await h?.close();
});
const firstOfNextMonth = () => {
  const d = new Date();
  d.setUTCDate(1);
  d.setUTCHours(0, 0, 0, 0);
  d.setUTCMonth(d.getUTCMonth() + 1);
  return d;
};
const month = (d = new Date()) => `audit_events_${d.getUTCFullYear()}_${String(d.getUTCMonth() + 1).padStart(2, '0')}`;

describe('audit partitions', () => {
  it("events land in their month's partition; upcoming months exist; the app role cannot drop them", async () => {
    const r = await h.db.one<{ part: string }>(
      `SELECT tableoid::regclass::text AS part FROM audit_events WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`,
      [T],
    );
    expect(r!.part).toBe(month());
    const parts = await ensureAuditPartitions(h.db, 2); // callable by the app role (SECURITY DEFINER)
    expect(parts).toHaveLength(3);
    await expect(h.db.exec(`DROP TABLE ${month()}`)).rejects.toThrow(/owner|permission/i);
    await expect(h.db.query(`DELETE FROM audit_events WHERE tenant_id = $1`, [T])).rejects.toThrow(
      /append-only|permission denied/,
    );
  });
});

it('a month whose events already wait in the default partition gets its own; a month that fails is reported', async () => {
  await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_late', 'Late', 'late')`);
  await asOwner(h.db, (t) =>
    t.query(
      `INSERT INTO audit_events (id, tenant_id, occurred_at, actor_type, action, result, prev_hash, hash) VALUES ('evt_late', 'tnt_late', '2031-03-05', 'system', 'x.y', 'info', $1, $1)`,
      ['0'.repeat(64)],
    ),
  );
  expect((await h.db.one<{ p: string }>(`SELECT dnb_audit_partition('2031-03-01'::date) AS p`))!.p).toBe(
    'audit_events_2031_03',
  );
  expect(
    (await h.db.one<{ part: string }>(
      `SELECT tableoid::regclass::text AS part FROM audit_events WHERE id = 'evt_late'`,
    ))!.part,
  ).toBe('audit_events_2031_03');
  const failing = {
    one: async (_q: string, p: unknown[]) => {
      if (p[0] === 1) throw new Error('no space');
      return { p: 'ok' };
    },
  };
  await expect(ensureAuditPartitions(failing as never, 2)).rejects.toThrow('no space');
});

describe('retention: archive, checkpoint, drop', () => {
  const dir = tempDir('dnb-audit-');
  let file = '';

  it('refuses while a SIEM destination has not received the events', async () => {
    await h.db.query(
      `INSERT INTO audit_sinks (id, tenant_id, name, format, url, signing_secret_enc, enabled, cursor_seq) VALUES ('snk_ret', $1, 'Splunk', 'json', 'https://siem.example.com', 'x', true, 0)`,
      [T],
    );
    await expect(retainAudit(h.db, { before: firstOfNextMonth(), archiveDir: dir })).rejects.toThrow(
      /SIEM destination.*Splunk/,
    );
    await h.db.query(`UPDATE audit_sinks SET cursor_seq = (SELECT max(seq) FROM audit_events) WHERE id = 'snk_ret'`);
  });

  it('archives the month (gzip NDJSON, 0600), writes per-tenant checkpoints and drops the partition', async () => {
    const before = await h.app.deps.audit.verify(T);
    expect(before.ok).toBe(true);
    const out = await retainAudit(h.db, { before: firstOfNextMonth(), archiveDir: dir });
    const mine = out.find((p) => p.partition === month())!;
    expect(mine.events).toBeGreaterThanOrEqual(before.checked);
    file = mine.file;
    expect(statSync(file).mode & 0o777).toBe(0o600);
    expect(await h.db.one(`SELECT 1 FROM pg_class WHERE relname = $1`, [month()])).toBeUndefined();
    const cp = await asOwner(h.db, (t) =>
      t.one<{ events: number; archive_sha256: string }>(
        `SELECT events, archive_sha256 FROM audit_checkpoints WHERE tenant_id = $1`,
        [T],
      ),
    );
    expect(cp!.events).toBe(before.checked);
    expect(cp!.archive_sha256).toBe(mine.sha256);
  });

  it('the chain continues from the checkpoint: new events and verification keep working', async () => {
    const admin = new Client(h.app);
    await admin.login('admin'); // writes new audit events
    const v = await h.app.deps.audit.verify(T);
    expect(v).toMatchObject({ ok: true, from: 'checkpoint' });
    expect(v.checked).toBeGreaterThan(0);
    const api = await admin.get('/api/audit/verify');
    expect(api.body.ok).toBe(true);
  });

  it('archives can be re-proven later; any change to the file is detected', async () => {
    expect(await verifyArchive(h.db, file)).toMatchObject({ ok: true });
    appendFileSync(file, Buffer.from([0]));
    expect(await verifyArchive(h.db, file)).toMatchObject({ ok: false, reason: /SHA-256/ });
  });

  it('refuses to archive a month whose chain is broken', async () => {
    await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_broken', 'Broken', 'broken')`);
    const old = new Date(Date.UTC(2020, 0, 15));
    await asOwner(h.db, async (t) => {
      await t.query(`SELECT dnb_audit_partition($1::date)`, ['2020-01-01']);
      await t.query(
        `INSERT INTO audit_events (id, tenant_id, occurred_at, actor_type, action, result, prev_hash, hash) VALUES ('evt_bad', 'tnt_broken', $1, 'system', 'x', 'info', 'not-the-genesis', 'whatever')`,
        [old],
      );
    });
    await expect(retainAudit(h.db, { before: new Date(Date.UTC(2020, 1, 1)), archiveDir: dir })).rejects.toThrow(
      /chain broken/,
    );
  });
});
