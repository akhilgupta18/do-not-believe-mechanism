/** Archiving the audit log, and two writers at once. */
import { afterAll, beforeAll, expect, it, vi } from 'vitest';
import { createHarness, type Harness } from '../helpers/harness.ts';
import { tempDir } from '../helpers/tmp.ts';
import { connectorHealthSweep } from '../../apps/api/src/services/jobs.ts';
import { AuditLog } from '../../apps/api/src/lib/audit.ts';
import { retainAudit, verifyArchive } from '../../apps/api/src/db/auditRetention.ts';
import { createScrubber } from '../../apps/api/src/lib/scrub.ts';
const T = 'tnt_demo0000000000000000000000000';
const sys = { type: 'system' as const, label: 't' };
let h: Harness;
beforeAll(async () => {
  h = await createHarness();
});
afterAll(async () => {
  vi.useRealTimers();
  await h?.close();
});
it('next month archive after a clock-skew boundary', async () => {
  await h.db.query(`INSERT INTO tenants (id, name, slug) VALUES ('tnt_skew', 'Skew', 'skew')`);
  for (const m of ['2025-03-01', '2025-04-01']) await h.db.query(`SELECT dnb_audit_partition($1::date)`, [m]);
  const a = new AuditLog(h.db);
  vi.useFakeTimers({ toFake: ['Date'] });
  for (const t of [
    '2025-03-31T23:59:50.000Z',
    '2025-04-01T00:00:00.010Z',
    '2025-03-31T23:59:59.990Z',
    '2025-04-01T00:00:01.000Z',
  ]) {
    vi.setSystemTime(new Date(t));
    await a.record({ tenantId: 'tnt_skew', actor: sys, action: 'x.y', result: 'info' });
  }
  vi.useRealTimers();
  const dir = tempDir('r06c-');
  const out = await retainAudit(h.db, { before: new Date('2025-05-01T00:00:00Z'), archiveDir: dir });
  const v = [];
  for (const o of out) v.push(await verifyArchive(h.db, o.file));
  expect(v.map((x) => x.ok)).toEqual([true, true]);
});
it('two logs writing at once keep one chain, nothing lost', async () => {
  const a = new AuditLog(h.db, { groupCommit: true }),
    b = new AuditLog(h.db, { groupCommit: true });
  await Promise.all(
    Array.from({ length: 400 }, (_, i) =>
      (i % 2 ? a : b).record({ tenantId: 'tnt_skew', actor: sys, action: 'x.par', result: 'info', details: { i } }),
    ),
  );
  expect(
    await h.db.one<any>(
      `SELECT count(DISTINCT details->>'i')::int AS n, count(*)::int AS m FROM audit_events WHERE action = 'x.par'`,
    ),
  ).toEqual({ n: 400, m: 400 });
  expect(await a.verify('tnt_skew')).toMatchObject({ ok: true }); // means most on a real PostgreSQL, where both really write at once
});
it('scrub', () => {
  const s = createScrubber({ salt: 'x', secrets: { K: 'supersecretvalue' } });
  const out = s(
    'login ann@acme.com from 8.8.8.8 and 2001:4860:4860::8888 k=supersecretvalue url https://u:p4ss@h/x?code=abc inv_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg "password":"hunter2" Bearer abcdefghijkl',
  );
  for (const x of ['ann@', '8.8.8.8', '4860', 'supersecret', 'p4ss', 'code=abc', 'inv_Ab', 'hunter2', 'abcdefghijkl'])
    expect(out).not.toContain(x);
});
