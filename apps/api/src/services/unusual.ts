import { ALWAYS, type Held } from './cluster.ts';
import type { FastifyReply, FastifyRequest } from 'fastify';
import { browserCookie, sessionCookieOpts, type AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { newId, sha256 } from '../lib/crypto.ts';
import { countryOf, kmBetween } from '../lib/geo.ts';
import { BROWSER_DAYS, rememberBrowser } from './signInBrowsers.ts';
import { getSettings } from './tenant.ts';

/**
 * Unusual activity: a sign-in that doesn't fit the person's own history, or far more taken out of an app than they ever do.
 * Each raises a risk signal, which policies and guardrails already react to (`maxRiskScore`). One odd thing alone is a low
 * signal: people do travel, and buy laptops. Several together count more. The signals end by themselves, so that a holiday
 * doesn't follow someone around until an administrator finds the time.
 *
 * It never decides about a sign-in itself, and a failure here never stops one.
 */
export const HISTORY_DAYS = 90;
export const USAGE_DAYS = 31;
const MAX_KMH = 1000; // faster than any airliner, door to door
const MIN_KM = 500;
const KEEPS: Record<Severity, number> = { low: 24, medium: 72, high: 168 }; // hours
type Severity = 'low' | 'medium' | 'high';
const RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2 };

export interface SignIn {
  at: Date;
  country: string | null;
}
export interface Finding {
  kind: 'impossible_travel' | 'new_country' | 'new_device' | 'unusual_hours';
  severity: Severity;
  description: string;
}

const countryName = (c: string) => {
  try {
    return new Intl.DisplayNames('en', { type: 'region' }).of(c) ?? c;
  } catch {
    return c;
  }
};
const ago = (ms: number) =>
  ms < 90 * 60_000 ? `${Math.max(1, Math.round(ms / 60_000))} minutes` : `${Math.round(ms / 3_600_000)} hours`;

/** Nothing within three hours of this time of day, in a history long enough to say so. */
function oddHour(now: Date, before: SignIn[]): boolean {
  if (before.length < 20 || new Set(before.map((x) => x.at.toISOString().slice(0, 10))).size < 10) return false;
  const minutes = (d: Date) => d.getUTCHours() * 60 + d.getUTCMinutes();
  const at = minutes(now);
  return before.every((x) => {
    const gap = Math.abs(minutes(x.at) - at);
    return Math.min(gap, 1440 - gap) > 180;
  });
}

/** `before`: newest first. `newBrowser`: null if that can't be told. */
export function judge(now: SignIn, newBrowser: boolean | null, before: SignIn[]): Finding | null {
  const known = before.filter((x) => x.country);
  const last = known[0];
  const here = now.country;
  const gap = last ? now.at.getTime() - last.at.getTime() : 0;
  const km = last && here ? kmBetween(last.country!, here) : 0;
  const travel = km > MIN_KM && km / Math.max(gap / 3_600_000, 1 / 60) > MAX_KMH;
  const newCountry = !!here && known.length >= 5 && !known.some((x) => x.country === here);
  const newDevice = newBrowser === true && before.length >= 3;
  const hours = oddHour(now.at, before);
  const said = [
    ...(travel
      ? [
          `Signed in from ${countryName(here!)}, ${ago(gap)} after a sign-in from ${countryName(last!.country!)}: nobody travels that fast.`,
        ]
      : newCountry
        ? [`Signed in from ${countryName(here!)} for the first time in ${HISTORY_DAYS} days.`]
        : []),
    ...(newDevice ? ['In a browser this person had not used before.'] : []),
    ...(hours ? [`At ${now.at.toISOString().slice(11, 16)} UTC, hours away from any time they usually sign in.`] : []),
  ].join(' ');
  if (travel)
    return { kind: 'impossible_travel', severity: newBrowser === true ? 'high' : 'medium', description: said };
  if (newCountry) return { kind: 'new_country', severity: newDevice || hours ? 'medium' : 'low', description: said };
  if (newDevice) return { kind: 'new_device', severity: hours ? 'medium' : 'low', description: said };
  return hours ? { kind: 'unusual_hours', severity: 'low', description: said } : null;
}

/** One open signal of a kind per person (and app): a worse one takes its place, the same again doesn't add up. */
async function raise(
  d: Pick<AppDeps, 'db' | 'audit'>,
  u: { tenantId: string; userId: string; email: string },
  s: { kind: string; severity: Severity; description: string; source: string },
  about: { action: string; sourceIp?: string; requestId?: string; details?: Record<string, unknown> },
): Promise<boolean> {
  return d.db.tx(async (t) => {
    await t.query(`SELECT 1 FROM users WHERE id = $1 FOR NO KEY UPDATE`, [u.userId]);
    const open = await t.one<{ id: string; severity: string }>(
      `SELECT id, severity FROM risk_signals WHERE tenant_id = $1 AND user_id = $2 AND kind = $3 AND source = $4 AND status = 'open' LIMIT 1`,
      [u.tenantId, u.userId, s.kind, s.source],
    );
    if (open && (RANK[open.severity as Severity] ?? 9) >= RANK[s.severity]) return false;
    if (open)
      await t.query(
        `UPDATE risk_signals SET severity = $2, description = $3, expires_at = now() + make_interval(hours => $4) WHERE id = $1`,
        [open.id, s.severity, s.description, KEEPS[s.severity]],
      );
    else
      await t.query(
        `INSERT INTO risk_signals (id, tenant_id, user_id, kind, severity, description, source, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7, now() + make_interval(hours => $8))`,
        [newId('risk'), u.tenantId, u.userId, s.kind, s.severity, s.description, s.source, KEEPS[s.severity]],
      );
    await d.audit.record(
      {
        tenantId: u.tenantId,
        actor: { type: 'system', label: 'unusual activity' },
        action: about.action,
        result: 'info',
        target: { type: 'user', id: u.userId, label: u.email },
        sourceIp: about.sourceIp,
        requestId: about.requestId,
        reason: s.description,
        riskContext: { severity: s.severity, kind: s.kind },
        details: { severity: s.severity, kind: s.kind, ...about.details },
      },
      t,
    );
    return true;
  });
}

/**
 * After every completed sign-in: this browser is remembered as the person's, and the sign-in compared with their earlier ones.
 * `browser`: hash of the browser's cookie noted earlier in the same sign-in (SAML answers come without cookies); null: it had none.
 */
export async function noteSignIn(
  d: AppDeps,
  req: FastifyRequest,
  reply: FastifyReply,
  u: { tenantId: string; userId: string; email: string },
  browser?: string | null,
): Promise<void> {
  const name = browserCookie(d.config);
  const token = req.cookies[name];
  const hash = token ? sha256(token) : browser;
  const known =
    !!hash &&
    !!(await d.db.one(
      `UPDATE sign_in_browsers SET last_used_at = now(), expires_at = now() + make_interval(days => $3) WHERE token_hash = $1 AND user_id = $2 AND expires_at > now() RETURNING user_id`,
      [hash, u.userId, BROWSER_DAYS],
    ));
  // Known, but its cookie isn't here: it keeps the one it has.
  if (token || !known)
    reply.setCookie(name, await rememberBrowser(d.db, token, u), sessionCookieOpts(d.config, BROWSER_DAYS * 86_400));
  try {
    const now = { at: new Date(), country: countryOf(d.config, req, d.countries) ?? null };
    const before = await d.db.query<SignIn>(
      `SELECT at, country FROM sign_in_history WHERE user_id = $1 AND at > now() - make_interval(days => ${HISTORY_DAYS}) ORDER BY at DESC LIMIT 500`,
      [u.userId],
    );
    await d.db.query(`INSERT INTO sign_in_history (tenant_id, user_id, country, new_browser) VALUES ($1,$2,$3,$4)`, [
      u.tenantId,
      u.userId,
      now.country,
      !known,
    ]);
    if (!(await getSettings(d.db, u.tenantId)).unusualActivity) return;
    const f = judge(
      now,
      !known,
      before.map((x) => ({ ...x, at: new Date(x.at) })),
    );
    if (f)
      await raise(
        d,
        u,
        { ...f, source: 'sign-in history' },
        {
          action: 'auth.unusual_sign_in',
          sourceIp: req.clientIp,
          requestId: req.id,
          details: { country: now.country },
        },
      );
  } catch (e) {
    req.log.warn({ err: e }, 'sign-in could not be compared with earlier ones');
  }
}

// ---- How much people take out of each app ----------------------------------------------------------

export interface Meter {
  request(): void;
  bytes(n: number): void;
}

/** Counts in memory; written to the database once a minute, so a request costs an addition. */
export class UsageMeter {
  private open = new Map<
    string,
    { tenantId: string; userId: string; appId: string; requests: number; bytes: number }
  >();
  of(tenantId: string, userId: string, appId: string): Meter {
    const key = `${userId}|${appId}`;
    const entry = () => {
      let e = this.open.get(key);
      if (!e) {
        e = { tenantId, userId, appId, requests: 0, bytes: 0 };
        this.open.set(key, e);
      }
      return e;
    };
    return {
      request: () => {
        entry().requests++;
      },
      bytes: (n) => {
        entry().bytes += n;
      },
    };
  }
  async flush(db: Pick<Db, 'query'>): Promise<void> {
    const now = [...this.open.values()];
    this.open.clear();
    for (const e of now) {
      try {
        await db.query(
          `INSERT INTO app_usage (tenant_id, user_id, application_id, hour, requests, bytes) VALUES ($1,$2,$3, date_trunc('hour', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC', $4, $5)
          ON CONFLICT (user_id, application_id, hour) DO UPDATE SET requests = app_usage.requests + EXCLUDED.requests, bytes = app_usage.bytes + EXCLUDED.bytes`,
          [e.tenantId, e.userId, e.appId, e.requests, e.bytes],
        );
      } catch (err) {
        // The app or the person is gone: nothing to count for. Anything else (the database is away): next time.
        if ((err as { code?: string }).code === '23503') continue;
        console.error('app usage not saved', err);
        const key = `${e.userId}|${e.appId}`;
        const since = this.open.get(key);
        if (since) {
          since.requests += e.requests;
          since.bytes += e.bytes;
        } else if (this.open.size < MAX_WAITING_USAGE) this.open.set(key, e);
      }
    }
  }
}

/** Kept while the database is away. */
const MAX_WAITING_USAGE = 50_000;
const MANY_REQUESTS = 10_000;
/**
 * In this hour and the last: more than the floor, and five times as much as in the person's busiest hour in that app in the last
 * 30 days. Someone new to the app has no such hour, and may be copying a large repository: five times the floor.
 */
export async function massDownloadSweep(
  d: Pick<AppDeps, 'db' | 'audit' | 'config'>,
  held: Held = ALWAYS,
): Promise<number> {
  const floor = d.config.massDownloadMb * 1024 * 1024;
  if (!floor) return 0;
  const found = await d.db.query<{
    tenant_id: string;
    user_id: string;
    application_id: string;
    email: string;
    app: string;
    bytes: string;
    requests: string;
  }>(
    `WITH recent AS (SELECT tenant_id, user_id, application_id, sum(bytes) AS bytes, sum(requests) AS requests FROM app_usage WHERE hour > now() - interval '2 hours' GROUP BY 1, 2, 3 HAVING sum(bytes) >= $1 OR sum(requests) >= $2),
          usual AS (SELECT r.user_id, r.application_id, max(o.bytes) AS bytes, max(o.requests) AS requests, count(DISTINCT (o.hour AT TIME ZONE 'UTC')::date) AS days
                      FROM recent r JOIN app_usage o ON o.user_id = r.user_id AND o.application_id = r.application_id AND o.hour <= now() - interval '2 hours' AND o.hour > now() - interval '30 days' GROUP BY 1, 2)
     SELECT r.*, u.email, a.name AS app FROM recent r LEFT JOIN usual x ON x.user_id = r.user_id AND x.application_id = r.application_id
       JOIN users u ON u.id = r.user_id JOIN applications a ON a.id = r.application_id JOIN tenants t ON t.id = r.tenant_id
      WHERE COALESCE((t.settings->>'unusualActivity')::boolean, true)
        AND ((r.bytes >= $1 * CASE WHEN COALESCE(x.days, 0) >= 5 THEN 1 ELSE 5 END AND r.bytes >= 5 * COALESCE(x.bytes, 0))
          OR (r.requests >= $2 * CASE WHEN COALESCE(x.days, 0) >= 5 THEN 1 ELSE 5 END AND r.requests >= 5 * COALESCE(x.requests, 0)))`,
    [floor, MANY_REQUESTS],
  );
  let n = 0;
  for (const f of found) {
    if (!held()) break;
    // Somebody looked at it and resolved it: the same two hours are no news.
    if (
      await d.db.one(
        `SELECT 1 FROM risk_signals WHERE tenant_id = $1 AND user_id = $2 AND kind = 'mass_download' AND source = $3 AND status = 'resolved' AND resolved_at > now() - interval '3 hours'`,
        [f.tenant_id, f.user_id, `usage of ${f.application_id}`],
      )
    )
      continue;
    const mb = Math.round(Number(f.bytes) / 1024 / 1024);
    if (
      await raise(
        d,
        { tenantId: f.tenant_id, userId: f.user_id, email: f.email },
        {
          kind: 'mass_download',
          severity: 'medium',
          source: `usage of ${f.application_id}`,
          description: `Took ${mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${mb} MB`} out of ${f.app} in about two hours, with ${Number(f.requests)} requests. That is far more than this person usually does.`,
        },
        {
          action: 'access.mass_download',
          details: { applicationId: f.application_id, bytes: Number(f.bytes), requests: Number(f.requests) },
        },
      )
    )
      n++;
  }
  return n;
}

/** Signals whose time is over. (Changing the row also tells every replica's cache.) */
export const endOldSignals = (db: Pick<Db, 'query'>) =>
  db.query(
    `UPDATE risk_signals SET status = 'resolved', resolved_at = now(), resolved_by = 'ended by itself' WHERE status = 'open' AND expires_at <= now()`,
  );
