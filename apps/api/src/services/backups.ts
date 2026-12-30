import type { Db } from '../db/index.ts';
import type { Metrics } from '../lib/metrics.ts';

/** Health of the scheduled database backups (rows written by the dnb-backup tool into backup_runs). */
export interface BackupStatus {
  maxAgeHours: number;
  lastSuccessAt: string | null;
  lastRun: { finishedAt: string; ok: boolean; error: string | null } | null;
  /** No successful backup within maxAgeHours (or never). */
  stale: boolean;
}

/** null when monitoring is off (DNB_BACKUP_MAX_AGE_HOURS unset or 0: development, tests, external backups). */
export async function backupStatus(db: Db, maxAgeHours: number, now = new Date()): Promise<BackupStatus | null> {
  if (!(maxAgeHours > 0)) return null;
  const r = await db.one<{ last_ok: Date | null; finished_at: Date | null; ok: boolean | null; error: string | null }>(
    `SELECT (SELECT max(finished_at) FROM backup_runs WHERE ok) AS last_ok, l.finished_at, l.ok, l.error
       FROM (SELECT 1) one LEFT JOIN LATERAL (SELECT finished_at, ok, error FROM backup_runs ORDER BY finished_at DESC, id DESC LIMIT 1) l ON true`,
  );
  const lastOk = r?.last_ok ? new Date(r.last_ok) : null;
  return {
    maxAgeHours,
    lastSuccessAt: lastOk?.toISOString() ?? null,
    lastRun: r?.finished_at
      ? {
          finishedAt: new Date(r.finished_at).toISOString(),
          ok: !!r.ok,
          error: r.ok ? null : (r.error ?? 'unknown error').slice(0, 500),
        }
      : null,
    stale: !lastOk || now.getTime() - lastOk.getTime() > maxAgeHours * 3_600_000,
  };
}

/** Refresh the backup gauges (called on each /metrics scrape). */
export async function updateBackupMetrics(db: Db, metrics: Metrics, maxAgeHours: number): Promise<void> {
  const s = await backupStatus(db, maxAgeHours);
  if (!s) return; // monitoring off: the gauges stay unregistered, so nothing is exported and no alert fires
  for (const g of [metrics.backupLastSuccess, metrics.backupLastRunOk, metrics.backupMaxAge]) {
    if (!metrics.registry.getSingleMetric((g as unknown as { name: string }).name)) metrics.registry.registerMetric(g);
  }
  metrics.backupLastSuccess.set(s.lastSuccessAt ? Date.parse(s.lastSuccessAt) / 1000 : 0);
  metrics.backupMaxAge.set(maxAgeHours * 3600);
  metrics.backupLastRunOk.set(s.lastRun ? (s.lastRun.ok ? 1 : 0) : 0);
}
