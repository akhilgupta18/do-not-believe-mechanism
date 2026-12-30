import { ALWAYS, type Held } from './cluster.ts';
import type { AppDeps } from '../app.ts';
import { connectorGroupHealthy, type AppFacts } from './context.ts';
import { NoConnectorError } from './tunnel.ts';

/** What the portal says about an app, whatever the person may do with it: down is not the same as blocked. */
export type AppHealth = 'up' | 'unreachable' | 'connector_offline' | 'unknown';
/** An older answer says nothing about now. */
export const HEALTH_MAX_AGE_MS = 5 * 60_000;
const PROBE_MS = 10_000;
const AT_ONCE = 8;

export async function appHealth(
  d: Pick<AppDeps, 'db'>,
  a: Pick<AppFacts, 'connector_group_id' | 'health_status'> & { last_health_check_at?: Date | string | null },
  now = Date.now(),
): Promise<AppHealth> {
  if (!(await connectorGroupHealthy(d.db, a.connector_group_id))) return 'connector_offline';
  if (!a.last_health_check_at || now - new Date(a.last_health_check_at).getTime() > HEALTH_MAX_AGE_MS) return 'unknown';
  return a.health_status === 'healthy' ? 'up' : a.health_status === 'unreachable' ? 'unreachable' : 'unknown';
}

type Row = Pick<AppFacts, 'id' | 'connector_group_id' | 'internal_host' | 'internal_port' | 'protocol'>;
/**
 * Asks a connector whether each published app answers (a TCP connection, nothing more). One failure may be chance: an app
 * is called unreachable after the second in a row. A missing connector says nothing about the app.
 */
export function appHealthSweep(d: AppDeps): (held?: Held) => Promise<number> {
  const failedBefore = new Set<string>();
  let running = false;
  const check = async (a: Row) => {
    if (!(await connectorGroupHealthy(d.db, a.connector_group_id))) return;
    let ok = false;
    try {
      ok = (
        await d.hub.dispatch(
          a.connector_group_id!,
          {
            kind: 'probe',
            appId: a.id,
            target: { host: a.internal_host, port: a.internal_port, protocol: a.protocol },
          },
          PROBE_MS,
        )
      ).ok;
    } catch (e) {
      if (e instanceof NoConnectorError) return;
    }
    if (ok) failedBefore.delete(a.id);
    else if (!failedBefore.has(a.id)) {
      failedBefore.add(a.id);
      return;
    }
    // Pointed somewhere else meanwhile: the answer is about the old address.
    await d.db.query(
      `UPDATE applications SET health_status = $2, last_health_check_at = now() WHERE id = $1 AND internal_host = $3 AND internal_port = $4`,
      [a.id, ok ? 'healthy' : 'unreachable', a.internal_host, a.internal_port],
    );
  };
  return async (held = ALWAYS) => {
    if (running) return 0;
    running = true;
    try {
      const apps = await d.db.query<Row>(
        `SELECT a.id, a.connector_group_id, a.internal_host, a.internal_port, a.protocol FROM applications a JOIN tenants t ON t.id = a.tenant_id AND t.status = 'active' WHERE a.status = 'published' AND a.deleted_at IS NULL AND a.connector_group_id IS NOT NULL ORDER BY a.id`,
      );
      const todo = [...apps];
      let failed: unknown;
      const worker = async () => {
        for (let a = todo.shift(); a && held(); a = todo.shift())
          await check(a).catch((e: unknown) => {
            failed ??= e;
          });
      };
      await Promise.all(Array.from({ length: AT_ONCE }, worker));
      if (failed) throw failed;
      return apps.length;
    } finally {
      running = false;
    }
  };
}
