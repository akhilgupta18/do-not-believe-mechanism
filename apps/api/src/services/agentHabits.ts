import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';
import { newId } from '../lib/crypto.ts';
import type { AgentPrincipal } from './agents.ts';

/**
 * Does an agent do what it usually does? A hijacked agent, or one that follows instructions hidden in a page it read, still sends
 * requests that its rules allow. What gives it away is that they are others than before: an app it never used, changes it never
 * made, far more than ever, in the middle of the night.
 *
 * Only what was allowed is learned and compared; refusals have their own limit (AgentGuard). Nothing is judged before the agent
 * was active on five days. One odd thing is an alert. Several together, or a flood, are strong enough to suspend it, if its
 * administrators chose that. Whoever teaches an agent new ways slowly, over days, isn't noticed.
 */
export const HABIT_DAYS = 60;
export const AGENT_USAGE_DAYS = 31;
const LEARNING_DAYS = 5;
const MOST_NEW = 500; // addresses remembered per agent and minute
const MOST_KNOWN = 5000; // and in all: an app with names in its addresses must not fill the table

export interface Doing {
  newApps: string[];
  newChanges: number;
  newReads: number;
  requests: number;
  busiest: number;
  oddHour: boolean;
}
export interface AgentFinding {
  strong: boolean;
  description: string;
}

export function judgeAgent(x: Doing): AgentFinding | null {
  const flood = x.requests >= Math.max(1500, 20 * x.busiest);
  const more = x.requests >= Math.max(300, 5 * x.busiest);
  const said: [number, string][] = [
    ...(x.newApps.length
      ? [
          [Math.min(2, x.newApps.length), `Used ${x.newApps.slice(0, 5).join(', ')} for the first time.`] as [
            number,
            string,
          ],
        ]
      : []),
    ...(x.newChanges >= 3
      ? [
          [x.newChanges >= 10 ? 2 : 1, `Made ${x.newChanges} kinds of changes it had never made before.`] as [
            number,
            string,
          ],
        ]
      : []),
    ...(x.newReads >= 15
      ? [[1, `Read from ${x.newReads} addresses it had never read from before.`] as [number, string]]
      : []),
    ...(more
      ? [
          [
            flood ? 2 : 1,
            `Sent ${x.requests.toLocaleString('en')} requests in this hour; its busiest hour in the last 30 days had ${x.busiest.toLocaleString('en')}.`,
          ] as [number, string],
        ]
      : []),
  ];
  if (!said.length) return null; // the time of day alone says little about a program
  if (x.oddHour) said.push([1, 'At a time of day when it is never active.']);
  return { strong: said.reduce((n, [w]) => n + w, 0) >= 2, description: said.map(([, s]) => s).join(' ') };
}

/** An address without what changes from call to call: `/orders/4711/lines/2` is `/orders/:n/lines/:n`, with a star for each number. */
export function shapeOf(path: string): string {
  const parts = path.split('?', 1)[0]!.split('/').filter(Boolean).slice(0, 4);
  return `/${parts.map((p) => (/^\d+$/.test(p) || /^[0-9a-f-]{8,}$/i.test(p) || (p.match(/\d/g)?.length ?? 0) >= 4 || p.length > 32 ? '*' : p.toLowerCase())).join('/')}`;
}

interface Open {
  tenantId: string;
  agentId: string;
  agentName: string;
  requests: number;
  apps: Map<string, string>;
  what: Map<string, { app: string; what: string; changes: boolean }>;
}

export class AgentHabits {
  private open = new Map<string, Open>();
  private readonly d: Pick<AppDeps, 'db' | 'audit' | 'agentGuard'>;
  constructor(d: Pick<AppDeps, 'db' | 'audit' | 'agentGuard'>) {
    this.d = d;
  }

  /** An allowed request. Costs a few map look-ups; the database hears of it once a minute. */
  note(
    p: Pick<AgentPrincipal, 'tenantId' | 'agentId' | 'agentName'>,
    app: { id: string; name: string },
    what: string,
    changes: boolean,
    counts = true,
  ) {
    // Names of tools come from the agent: what the database can't hold must not cost everything else it did.
    const doing = what.toWellFormed().replace(/\p{Cc}/gu, '\ufffd');
    let o = this.open.get(p.agentId);
    if (!o)
      this.open.set(
        p.agentId,
        (o = {
          tenantId: p.tenantId,
          agentId: p.agentId,
          agentName: p.agentName,
          requests: 0,
          apps: new Map(),
          what: new Map(),
        }),
      );
    if (counts) o.requests++;
    o.apps.set(app.id, app.name);
    if (o.what.size < MOST_NEW)
      o.what.set(`${app.id} ${doing}`, { app: app.id, what: doing.slice(0, 200).toWellFormed(), changes });
  }

  async flush(): Promise<number> {
    const now = [...this.open.values()];
    this.open.clear();
    let n = 0;
    // One agent's trouble (it was just deleted) must not cost the others.
    await asSystem(async () => {
      for (const o of now) {
        try {
          if (await this.compare(o)) n++;
        } catch (e) {
          console.error('agent habits not compared', o.agentId, e);
        }
      }
    });
    return n;
  }

  private async compare(o: Open): Promise<boolean> {
    const { db } = this.d;
    const agent = await db.one<{ unusual: 'off' | 'alert' | 'suspend'; status: string }>(
      `SELECT unusual, status FROM agents WHERE id = $1 AND deleted_at IS NULL`,
      [o.agentId],
    );
    if (!agent || agent.unusual === 'off') return false;
    const known = (await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM agent_habits WHERE agent_id = $1`, [
      o.agentId,
    ]))!.n;
    const rows = [...[...o.apps.keys()].map((app) => ({ app, what: '', changes: false })), ...o.what.values()].slice(
      0,
      Math.max(o.apps.size, MOST_KNOWN - known),
    );
    // Written first, then judged by when each was first seen: right with several replicas, too. Known ones are touched once a day.
    await db.query(
      `INSERT INTO agent_habits (tenant_id, agent_id, app_id, what, changes) SELECT $1, $2, x.app, x.what, x.changes FROM jsonb_to_recordset($3::jsonb) AS x(app text, what text, changes boolean)
      ON CONFLICT (agent_id, app_id, what) DO UPDATE SET last_at = now() WHERE agent_habits.last_at < now() - interval '1 day'`,
      [o.tenantId, o.agentId, JSON.stringify(rows)],
    );
    const { requests, told } = (await db.one<{ requests: string; told: string }>(
      `INSERT INTO agent_usage (tenant_id, agent_id, hour, requests) VALUES ($1, $2, date_trunc('hour', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', $3)
      ON CONFLICT (agent_id, hour) DO UPDATE SET requests = agent_usage.requests + EXCLUDED.requests RETURNING requests, told`,
      [o.tenantId, o.agentId, o.requests],
    ))!;
    const past = (await db.one<{ days: number; busiest: string | null; near: number }>(
      `SELECT count(DISTINCT (hour AT TIME ZONE 'UTC')::date) FILTER (WHERE hour < date_trunc('day', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')::int AS days, max(requests) FILTER (WHERE hour < now() - interval '2 hours') AS busiest,
              count(*) FILTER (WHERE hour < now() - interval '12 hours' AND least(abs(x.gap), 24 - abs(x.gap)) <= 2)::int AS near
         FROM agent_usage, LATERAL (SELECT extract(hour FROM hour AT TIME ZONE 'UTC') - extract(hour FROM now() AT TIME ZONE 'UTC') AS gap) x WHERE agent_id = $1 AND hour > now() - interval '30 days'`,
      [o.agentId],
    ))!;
    if (past.days < LEARNING_DAYS) return false;
    // In the last hour, and since it was last reported: what an administrator has been told of (and let pass) is not told again, but
    // something else is. What it does in an app that is new to it is no news of its own.
    const fresh = await db.query<{ app_id: string; what: string; changes: boolean }>(
      `SELECT h.app_id, h.what, h.changes FROM agent_habits h WHERE h.agent_id = $1 AND h.first_at > GREATEST(now() - interval '1 hour', (SELECT unusual_at FROM agents WHERE id = $1), (SELECT max(resolved_at) FROM risk_signals WHERE tenant_id = $2 AND kind = 'agent_unusual' AND source = $3))
          AND (h.what = '' OR EXISTS (SELECT 1 FROM agent_habits a WHERE a.agent_id = h.agent_id AND a.app_id = h.app_id AND a.what = '' AND a.first_at <= now() - interval '1 day'))`,
      [o.agentId, o.tenantId, `habits of ${o.agentId}`],
    );
    const names = new Map(o.apps);
    const addresses = fresh.filter((x) => x.what);
    const found = judgeAgent({
      newApps: fresh.filter((x) => !x.what).map((x) => names.get(x.app_id) ?? x.app_id),
      newChanges: addresses.filter((x) => x.changes).length,
      newReads: addresses.filter((x) => !x.changes).length,
      requests: Number(requests) - Number(told),
      busiest: Number(past.busiest ?? 0),
      oddHour: past.days >= 10 && past.near === 0,
    });
    return !!found && this.raise(o, agent.unusual === 'suspend', found);
  }

  /** One signal for each agent. While it is open a weak finding is no news; a strong one always is, because it is about what came since. */
  private async raise(o: Open, suspend: boolean, f: AgentFinding): Promise<boolean> {
    const severity = f.strong ? 'high' : 'medium';
    const source = `habits of ${o.agentId}`;
    const text = `Agent "${o.agentName}" does something unusual. ${f.description}`;
    const isNew = await this.d.db.tx(async (t) => {
      await t.query(`SELECT 1 FROM agents WHERE id = $1 FOR NO KEY UPDATE`, [o.agentId]);
      const open = await t.one<{ id: string; severity: string }>(
        `SELECT id, severity FROM risk_signals WHERE tenant_id = $1 AND kind = 'agent_unusual' AND source = $2 AND status = 'open' LIMIT 1`,
        [o.tenantId, source],
      );
      if (open && !f.strong) return false;
      // After a weak one more of the same can still add up to a strong one.
      if (f.strong) await t.query(`UPDATE agents SET unusual_at = now() WHERE id = $1`, [o.agentId]);
      if (f.strong)
        await t.query(
          `UPDATE agent_usage SET told = requests WHERE agent_id = $1 AND hour = date_trunc('hour', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'`,
          [o.agentId],
        );
      if (open)
        await t.query(
          `UPDATE risk_signals SET severity = $2, description = $3, expires_at = now() + interval '72 hours' WHERE id = $1`,
          [open.id, severity, text],
        );
      else
        await t.query(
          `INSERT INTO risk_signals (id, tenant_id, kind, severity, description, source, expires_at) VALUES ($1,$2,'agent_unusual',$3,$4,$5, now() + interval '72 hours')`,
          [newId('risk'), o.tenantId, severity, text, source],
        );
      return true;
    });
    if (!isNew) return false;
    await this.d.audit.record({
      tenantId: o.tenantId,
      actor: { type: 'system', label: 'agent safeguard' },
      action: 'agent.unusual',
      result: 'info',
      target: { type: 'agent', id: o.agentId, label: o.agentName },
      reason: f.description,
      details: { severity },
    });
    if (f.strong && suspend)
      await this.d.agentGuard.suspend(
        o,
        `Automatically suspended, because it does something unusual. ${f.description}`,
      );
    return true;
  }
}

export async function forgetHabits(db: Pick<Db, 'query'>): Promise<void> {
  await db.query(`DELETE FROM agent_habits WHERE last_at < now() - make_interval(days => $1)`, [HABIT_DAYS]);
  await db.query(`DELETE FROM agent_usage WHERE hour < now() - make_interval(days => $1)`, [AGENT_USAGE_DAYS]);
}
