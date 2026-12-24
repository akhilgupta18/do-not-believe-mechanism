import { createHash } from 'node:crypto';
import { createReadStream, createWriteStream, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createGunzip, createGzip } from 'node:zlib';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import { open } from 'node:fs/promises';
import type { Db } from './index.ts';
import { GENESIS, hashOf } from '../lib/audit.ts';

/**
 * Audit-log retention (operator action; needs the table OWNER, never the app role).
 *
 * For each monthly partition that ends before the cutoff:
 *   1. refuse if an enabled SIEM destination hasn't received its events yet (unless forced),
 *   2. verify each tenant's chain through the partition,
 *   3. archive the rows (NDJSON, gzip) and record its SHA-256,
 *   4. write a checkpoint per tenant (last archived seq + hash) so the chain keeps verifying,
 *   5. detach and drop the partition.
 * `verifyArchive` re-proves an archive file against its checkpoint later.
 */

/** Run `fn` in one transaction as the owner of the tables (the DATABASE_URL user: maintenance, never requests). */
export function asOwner<T>(db: Db, fn: (t: Db) => Promise<T>): Promise<T> {
  return db.ownerTx(fn);
}

/** Create partitions for the current and next `ahead` months (callable by the app role via SECURITY DEFINER). */
export async function ensureAuditPartitions(db: Db, ahead = 3): Promise<string[]> {
  // One statement per month: a problem with one month must not stop the others from being created.
  const out: string[] = []; let firstError: unknown;
  for (let i = 0; i <= ahead; i++) {
    try {
      const r = await db.one<{ p: string }>(`SELECT dnb_audit_partition((date_trunc('month', now()) + make_interval(months => $1::int))::date) AS p`, [i]);
      if (r) out.push(r.p);
    } catch (e) { firstError ??= e; }
  }
  if (firstError) throw firstError;            // after the other months were made: a month without its partition must not go unnoticed
  return out;
}

interface Row { seq: string; tenant_id: string; hash: string; prev_hash: string; occurred_at: Date | string; [k: string]: unknown }

export async function retainAudit(db: Db, o: { before: Date; archiveDir: string; force?: boolean }) {
  mkdirSync(o.archiveDir, { recursive: true });
  const parts = await asOwner(db, (t) => t.query<{ name: string; upper: string }>(`
      SELECT c.relname AS name, (regexp_match(pg_get_expr(c.relpartbound, c.oid), 'TO \\(''([^'']+)''\\)'))[1] AS upper
        FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent
       WHERE p.relname = 'audit_events' AND c.relname <> 'audit_events_default' ORDER BY c.relname`));
  const due = parts.filter((x) => x.upper && new Date(x.upper) <= o.before);
  const out: { partition: string; events: number; tenants: number; file: string; sha256: string }[] = [];
  // One transaction per month: taking a month out locks the whole log until the end of its transaction, so sign-ins and app
  // access would wait while the next months are checked and written.
  for (const part of due) {
    out.push(await asOwner(db, async (t) => {
      const tenants = await t.query<{ tenant_id: string; max_seq: string; n: number }>(`SELECT tenant_id, max(seq)::text AS max_seq, count(*)::int AS n FROM ${part.name} GROUP BY tenant_id`);
      if (!o.force) {
        const behind = await t.query<{ name: string }>(`SELECT s.name FROM audit_sinks s JOIN (SELECT tenant_id, max(seq) AS m FROM ${part.name} GROUP BY tenant_id) x ON x.tenant_id = s.tenant_id
                                                         WHERE s.enabled AND s.cursor_seq < x.m`);
        if (behind.length) throw new Error(`${part.name}: SIEM destination(s) not yet caught up (${behind.map((b) => b.name).join(', ')}). Wait, fix delivery, or pass --force.`);
      }
      // Verify each tenant's chain up to the end of this partition before anything is removed.
      for (const tn of tenants) {
        const cp = await t.one<{ seq: string; hash: string }>(`SELECT seq::text, hash FROM audit_checkpoints WHERE tenant_id = $1 ORDER BY seq DESC LIMIT 1`, [tn.tenant_id]);
        let prev = cp?.hash ?? GENESIS; let after = cp?.seq ?? '0';
        for (;;) {
          const rows = await t.query<Row>(`SELECT * FROM audit_events WHERE tenant_id = $1 AND seq > $2 AND seq <= $3 ORDER BY seq LIMIT 1000`, [tn.tenant_id, after, tn.max_seq]);
          for (const r of rows) {
            const { seq: _s, hash, prev_hash, ...rest } = r;
            if (prev_hash !== prev || hashOf(prev, rest as never) !== hash) throw new Error(`${part.name}: chain broken for tenant ${tn.tenant_id} at ${String(r.id)}; refusing to archive.`);
            prev = hash;
          }
          if (rows.length < 1000) break;
          after = rows.at(-1)!.seq;
        }
      }
      // Archive (NDJSON + gzip), hashing the compressed bytes.
      const file = join(o.archiveDir, `${part.name}.ndjson.gz`);
      const gz = createGzip(); const ws = createWriteStream(file, { mode: 0o600 }); const h = createHash('sha256');
      gz.on('data', (c: Buffer) => h.update(c));
      gz.pipe(ws);
      let n = 0; let after = '0';
      for (;;) {
        const rows = await t.query<Row>(`SELECT * FROM ${part.name} WHERE seq > $1 ORDER BY seq LIMIT 1000`, [after]);
        for (const r of rows) { if (!gz.write(JSON.stringify(r) + '\n')) await once(gz, 'drain'); n++; }
        if (rows.length < 1000) break;
        after = rows.at(-1)!.seq;
      }
      gz.end(); await once(ws, 'finish');
      // On the disk before the events leave the database: a power cut must not lose both.
      const fd = await open(file, 'r'); try { await fd.sync(); } finally { await fd.close(); }
      const sha = h.digest('hex');
      for (const tn of tenants) {
        const last = (await t.one<Row>(`SELECT seq::text, hash, occurred_at FROM audit_events WHERE tenant_id = $1 AND seq = $2`, [tn.tenant_id, tn.max_seq]))!;
        await t.query(`INSERT INTO audit_checkpoints (tenant_id, seq, hash, occurred_at, archive_file, archive_sha256, events) VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`,
          [tn.tenant_id, last.seq, last.hash, last.occurred_at, file, sha, tn.n]);
      }
      await t.exec(`ALTER TABLE audit_events DETACH PARTITION ${part.name}`);
      await t.exec(`DROP TABLE ${part.name}`);
      return { partition: part.name, events: n, tenants: tenants.length, file, sha256: sha };
    }));
  }
  return out;
}

/** Re-prove an archive: its SHA-256 matches the checkpoint and every tenant chain in it links up to the checkpoint hash. */
export async function verifyArchive(db: Db, file: string): Promise<{ ok: boolean; events: number; reason?: string }> {
  const h = createHash('sha256');
  await new Promise<void>((res, rej) => createReadStream(file).on('data', (c) => h.update(c)).on('end', () => res()).on('error', rej));
  // By its content: archives are copied elsewhere, and then have another path.
  const cps = await asOwner(db, (t) => t.query<{ tenant_id: string; seq: string; hash: string }>(`SELECT tenant_id, seq::text, hash FROM audit_checkpoints WHERE archive_sha256 = $1`, [h.digest('hex')]));
  if (!cps.length) return { ok: false, events: 0, reason: 'no checkpoint has the SHA-256 of this file: it was changed, or is not an archive of this installation' };
  // Each tenant's first row must continue from the PREVIOUS checkpoint (or genesis), so a series of
  // archives is proven end to end, not just each file on its own.
  const startOf = new Map<string, string>();
  for (const cp of cps) {
    const prior = await asOwner(db, (t) => t.one<{ hash: string }>(`SELECT hash FROM audit_checkpoints WHERE tenant_id = $1 AND seq < $2::bigint ORDER BY seq DESC LIMIT 1`, [cp.tenant_id, cp.seq]));
    startOf.set(cp.tenant_id, prior?.hash ?? GENESIS);
  }
  const prevByTenant = new Map<string, string>(); let events = 0;
  const rl = createInterface({ input: createReadStream(file).pipe(createGunzip()) });
  for await (const line of rl) {
    if (!line) continue;
    const r = JSON.parse(line) as Row; events++;
    const prev = prevByTenant.get(r.tenant_id) ?? startOf.get(r.tenant_id) ?? r.prev_hash; // first row: continues from the previous checkpoint/genesis
    const { seq: _s, hash, prev_hash, ...rest } = r;
    if (prev_hash !== prev || hashOf(prev, { ...rest, occurred_at: new Date(String(r.occurred_at)) } as never) !== hash) return { ok: false, events, reason: `chain broken at ${String(r.id)}` };
    prevByTenant.set(r.tenant_id, hash);
  }
  for (const cp of cps) if (prevByTenant.get(cp.tenant_id) !== cp.hash) return { ok: false, events, reason: `tenant ${cp.tenant_id} does not end at its checkpoint` };
  return { ok: true, events };
}
