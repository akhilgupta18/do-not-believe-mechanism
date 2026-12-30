import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';

/** Apps in emergency mode, for the console banner. */
/** Apps in emergency mode; with `ownerId`, only that person's apps (app owners don't see other teams' apps). */
/** For people who may not see the emergency accounts: somebody who knows an account's name is one guess closer to it. */
export const starterFor = (who: string | null) =>
  who && /^bg-[^@]*@break-glass\.invalid$/i.test(who) ? 'an emergency account' : who;

export async function activeEmergencyApps(db: Db, tenantId: string, ownerId?: string) {
  return (
    await db.query<{
      id: string;
      name: string;
      emergency_until: Date;
      emergency_reason: string | null;
      emergency_started_by: string | null;
    }>(
      `SELECT id, name, emergency_until, emergency_reason, emergency_started_by FROM applications
      WHERE tenant_id = $1 AND emergency_eligible AND emergency_until > now() AND deleted_at IS NULL AND ($2::text IS NULL OR owner_user_id = $2) ORDER BY emergency_until`,
      [tenantId, ownerId ?? null],
    )
  ).map((r) => ({
    id: r.id,
    name: r.name,
    until: r.emergency_until,
    reason: r.emergency_reason,
    startedBy: ownerId === undefined ? r.emergency_started_by : starterFor(r.emergency_started_by),
  }));
}

export async function refreshEmergencyGauge(d: AppDeps): Promise<void> {
  // Across tenants (the gauge is installation-wide), also when called from a tenant-scoped request.
  const n = await asSystem(() =>
    d.db.one<{ n: number }>(
      `SELECT count(*)::int AS n FROM applications WHERE emergency_eligible AND emergency_until > now() AND deleted_at IS NULL`,
    ),
  );
  d.metrics.emergencyModeApps.set(n?.n ?? 0);
}

/** Audit the end of an emergency mode that reached its end time (the sweep, or a route that finds it lapsed). */
export async function recordEmergencyExpired(
  d: Pick<AppDeps, 'audit'>,
  tenantId: string,
  app: { id: string; name: string },
  started: { by: string | null; at: Date | string | null },
  t?: Db,
) {
  await d.audit.record(
    {
      tenantId,
      actor: { type: 'system', label: 'emergency-mode' },
      action: 'app.emergency_mode_expired',
      target: { type: 'application', id: app.id, label: app.name },
      result: 'info',
      reason: 'Emergency mode reached its end time; normal device checks apply again.',
      details: { startedBy: started.by, startedAt: started.at },
    },
    t,
  );
}

/**
 * Expired but not yet swept: clear it and record the end now, so turning it on again or ending it never loses
 * that event. Claimed atomically, like the sweep, so the two never both record it.
 */
export async function endLapsedEmergency(
  d: Pick<AppDeps, 'audit' | 'db'>,
  tenantId: string,
  appId: string,
): Promise<void> {
  await d.db.tx(async (t) => {
    const r = await t.one<{ id: string; name: string; started_by: string | null; started_at: Date | null }>(
      `UPDATE applications a SET emergency_until = NULL, emergency_reason = NULL, emergency_started_at = NULL, emergency_started_by = NULL, updated_at = now()
       FROM (SELECT id, emergency_started_by, emergency_started_at FROM applications WHERE tenant_id = $1 AND id = $2 AND emergency_until <= now() FOR UPDATE) old
      WHERE a.id = old.id
      RETURNING a.id, a.name, old.emergency_started_by AS started_by, old.emergency_started_at AS started_at`,
      [tenantId, appId],
    );
    if (r) await recordEmergencyExpired(d, tenantId, r, { by: r.started_by, at: r.started_at }, t); // together: the end is never lost to the log
  });
}
