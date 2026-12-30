import { ALWAYS, type Held } from './cluster.ts';
import { hasPermission, ROLE_PERMISSIONS } from '@dnb/shared';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import type { AuditInput } from '../lib/audit.ts';
import { newId } from '../lib/crypto.ts';
import { AppError } from '../lib/errors.ts';
import { whoHasAccess } from './entitlements.ts';
import { layout, sendEmail } from './email.ts';
import type { AppFacts } from './context.ts';
import { getSettings } from './tenant.ts';

/**
 * Access reviews. Each person with standing access to an app in the review is one question: do they still need it? The app's
 * owner answers; for apps without an active owner, and for the owner's own access, any security admin does. "No" takes the
 * access away at once; a security admin's "no" is final for the owner. At the deadline, what nobody answered is taken away too, unless the review was started to only report.
 */
export const MAX_ITEMS = 50_000;
const REMIND_DAYS = 3;
export interface Scope {
  all?: boolean;
  applications?: string[];
  sensitivities?: string[];
}
export interface ReviewSchedule {
  everyMonths: number;
  days: number;
  unanswered: 'remove' | 'keep';
  sensitivities: string[];
  /** When it was last changed or ran (ISO). */ since?: string;
}
export const DEFAULT_REVIEW_SCHEDULE: ReviewSchedule = {
  everyMonths: 0,
  days: 14,
  unanswered: 'remove',
  sensitivities: ['high', 'critical'],
};
export const reviewSchedule = async (db: Db, tenantId: string): Promise<ReviewSchedule> => ({
  ...DEFAULT_REVIEW_SCHEDULE,
  ...((await getSettings(db, tenantId)) as unknown as { accessReviews?: Partial<ReviewSchedule> }).accessReviews,
});

/** The same day some months later; the last day of a month that is shorter (31 January → 28 February, not 3 March). */
export function afterMonths(from: Date, months: number): Date {
  const d = new Date(from);
  const day = d.getUTCDate();
  d.setUTCDate(1);
  d.setUTCMonth(d.getUTCMonth() + months);
  d.setUTCDate(Math.min(day, new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate()));
  return d;
}

type Who = Pick<AuditInput, 'tenantId' | 'actor' | 'sourceIp' | 'requestId'>;
const SYSTEM = { type: 'system' as const, label: 'access-reviews' };

/** SQL: this person's roles let them decide about apps they own. An owner without such a role isn't asked: the security admins are. */
const DECIDING = Object.keys(ROLE_PERMISSIONS).filter(
  (r) => hasPermission([r], 'apps:write:owned') || hasPermission([r], 'policies:write'),
);
export const mayDecide = (u: string) =>
  `EXISTS (SELECT 1 FROM role_assignments ra WHERE ra.user_id = ${u}.id AND ra.role_key IN (${DECIDING.map((r) => `'${r}'`).join(', ')}))`;

export async function startReview(
  d: Pick<AppDeps, 'db' | 'audit' | 'config' | 'keys' | 'metrics'>,
  who: Who,
  o: { name: string; days: number; unanswered: 'remove' | 'keep'; scope: Scope; createdBy: string | null },
): Promise<{ id: string; items: number }> {
  const { db } = d;
  const T = who.tenantId;
  const apps = await db.query<AppFacts & { owner: string | null }>(
    `SELECT a.*, (SELECT u.id FROM users u WHERE u.id = a.owner_user_id AND u.status = 'active' AND u.deleted_at IS NULL AND ${mayDecide('u')}) AS owner FROM applications a
    WHERE a.tenant_id = $1 AND a.deleted_at IS NULL AND a.status = 'published' AND ($2::boolean OR a.id = ANY($3::text[]) OR a.sensitivity = ANY($4::text[])) ORDER BY a.name`,
    [T, !!o.scope.all, o.scope.applications ?? [], o.scope.sensitivities ?? []],
  );
  const people = await whoHasAccess(db, T, apps, { standing: true });
  const total = [...people.values()].reduce((n, p) => n + p.length, 0);
  if (!total)
    throw new AppError('VALIDATION_FAILED', 'Nobody has standing access to these apps, so there is nothing to review.');
  if (total > MAX_ITEMS)
    throw new AppError(
      'VALIDATION_FAILED',
      `That would be ${total} questions. Review fewer apps at a time (at most ${MAX_ITEMS}).`,
    );
  const used = new Map(
    (
      await db.query<{ a: string; u: string; at: Date }>(
        `SELECT application_id AS a, user_id AS u, max(COALESCE(last_activity_at, created_at)) AS at FROM access_sessions WHERE tenant_id = $1 AND application_id = ANY($2::text[]) GROUP BY 1, 2`,
        [T, apps.map((a) => a.id)],
      )
    ).map((r) => [`${r.a}|${r.u}`, r.at]),
  );
  const id = newId('arev');
  const rows = apps.flatMap((a) =>
    people.get(a.id)!.map((p) => ({
      id: newId('ari'),
      app: a.id,
      app_name: a.name,
      usr: p.userId,
      email: p.email,
      name: p.displayName,
      via: p.viaPolicies.map((x) => x.name).slice(0, 20),
      used: used.get(`${a.id}|${p.userId}`) ?? null,
      reviewer: a.owner && a.owner !== p.userId ? a.owner : null,
    })),
  );
  await db.tx(async (t) => {
    await t.query(
      `INSERT INTO access_reviews (id, tenant_id, name, unanswered, created_by, due_at) VALUES ($1,$2,$3,$4,$5, now() + make_interval(days => $6))`,
      [id, T, o.name, o.unanswered, o.createdBy, o.days],
    );
    for (let i = 0; i < rows.length; i += 1000)
      await t.query(
        `INSERT INTO access_review_items (id, tenant_id, review_id, application_id, app_name, user_id, user_email, user_name, via, last_used_at, reviewer_id)
      SELECT x.id, $1, $2, x.app, x.app_name, x.usr, x.email, x.name, ARRAY(SELECT jsonb_array_elements_text(x.via)), x.used, x.reviewer FROM jsonb_to_recordset($3::jsonb) AS x(id text, app text, app_name text, usr text, email text, name text, via jsonb, used timestamptz, reviewer text)`,
        [T, id, JSON.stringify(rows.slice(i, i + 1000))],
      );
    await d.audit.record(
      {
        ...who,
        action: 'access_review.started',
        result: 'success',
        target: { type: 'access_review', id, label: o.name },
        details: {
          questions: rows.length,
          applications: apps.length,
          days: o.days,
          unanswered: o.unanswered,
          scope: o.scope,
        },
      },
      t,
    );
  });
  await tellReviewers(d, T, id, false);
  return { id, items: rows.length };
}

/** App owners by email; security admins hear through Settings → Alerts, and see it in the console. Best effort: the console has everything. */
async function tellReviewers(
  d: Pick<AppDeps, 'db' | 'config' | 'keys' | 'metrics'>,
  tenantId: string,
  id: string,
  reminder: boolean,
): Promise<void> {
  const to = await d.db.query<{
    email: string;
    n: number;
    apps: number;
    name: string;
    due_at: Date;
    unanswered: string;
  }>(
    `SELECT u.email, count(*)::int AS n, count(DISTINCT i.application_id)::int AS apps, r.name, r.due_at, r.unanswered
    FROM access_review_items i JOIN access_reviews r ON r.id = i.review_id JOIN users u ON u.id = i.reviewer_id AND u.status = 'active' AND u.deleted_at IS NULL WHERE i.tenant_id = $1 AND i.review_id = $2 AND i.decision IS NULL GROUP BY u.email, r.name, r.due_at, r.unanswered`,
    [tenantId, id],
  );
  for (const x of to)
    try {
      const day = new Date(x.due_at).toISOString().slice(0, 10);
      await sendEmail(d, tenantId, 'account', {
        to: [x.email],
        subject: `${reminder ? 'Reminder: ' : ''}Who still needs your apps? Answer by ${day}`,
        ...layout({
          title: reminder ? 'Your answers are still missing' : 'Please check who still needs your apps',
          intro: [
            `${x.n} ${x.n === 1 ? 'person has' : 'people have'} access to ${x.apps === 1 ? 'an app' : `${x.apps} apps`} of yours. Say who still needs it by ${day} (UTC).`,
            ...(x.unanswered === 'remove' ? ['Access that nobody confirms by then is removed.'] : []),
          ],
          button: { label: 'Answer now', url: `${d.config.webOrigin}/admin/access-reviews/${id}` },
          footer: ['You get this because you own these applications in Do Not Believe.'],
        }),
      });
    } catch {
      /* the console shows it */
    }
}

/** An app has a new owner: the questions of open reviews are theirs now, and no longer the former owner's. */
export async function passToOwner(
  t: Pick<Db, 'query'>,
  tenantId: string,
  appId: string,
  ownerId: string | null,
): Promise<void> {
  await t.query(
    `WITH mine AS (SELECT i.id FROM access_review_items i JOIN access_reviews r ON r.id = i.review_id AND r.status = 'open' WHERE i.tenant_id = $1 AND i.application_id = $2 ORDER BY i.id FOR UPDATE OF i)
    UPDATE access_review_items i SET reviewer_id = (SELECT u.id FROM users u WHERE u.tenant_id = $1 AND u.id = $3 AND u.id <> i.user_id AND u.status = 'active' AND u.deleted_at IS NULL AND ${mayDecide('u')}) FROM mine WHERE i.id = mine.id`,
    [tenantId, appId, ownerId],
  );
}

/** Standing access ends now, and with it the person's open sessions of the app (not those of a temporary grant). */
export async function removeAccess(
  t: Pick<Db, 'query' | 'one'>,
  o: {
    tenantId: string;
    userId: string;
    appId: string;
    reviewId: string | null;
    by: string | null;
    /** A security admin's: it replaces an owner's, so that the owner can't take it back in another review. */ final?: boolean;
  },
): Promise<boolean> {
  const r = await t.one(
    `INSERT INTO access_removals (id, tenant_id, user_id, application_id, review_id, removed_by) VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (user_id, application_id) ${o.final ? 'DO UPDATE SET review_id = excluded.review_id, removed_by = excluded.removed_by' : 'DO NOTHING'} RETURNING id`,
    [newId('arm'), o.tenantId, o.userId, o.appId, o.reviewId, o.by],
  );
  await t.query(
    `UPDATE access_sessions s SET terminated_at = now(), terminated_by = $4, termination_reason = 'access removed in an access review' WHERE tenant_id = $1 AND user_id = $2 AND application_id = $3 AND terminated_at IS NULL
    AND NOT EXISTS (SELECT 1 FROM policies p WHERE p.id = s.policy_id AND p.access_request_id IS NOT NULL)`,
    [o.tenantId, o.userId, o.appId, o.by ?? 'access-reviews'],
  );
  return !!r;
}

/** The same for many at once, by nobody in particular (the deadline). */
async function removeMany(
  t: Pick<Db, 'query'>,
  tenantId: string,
  reviewId: string,
  items: { user_id: string; application_id: string }[],
): Promise<void> {
  for (let i = 0; i < items.length; i += 1000) {
    const part = JSON.stringify(
      items.slice(i, i + 1000).map((x) => ({ id: newId('arm'), u: x.user_id, a: x.application_id })),
    );
    await t.query(
      `INSERT INTO access_removals (id, tenant_id, user_id, application_id, review_id) SELECT x.id, $1, x.u, x.a, $2 FROM jsonb_to_recordset($3::jsonb) AS x(id text, u text, a text) ON CONFLICT (user_id, application_id) DO NOTHING`,
      [tenantId, reviewId, part],
    );
    await t.query(
      `UPDATE access_sessions s SET terminated_at = now(), terminated_by = 'access-reviews', termination_reason = 'access removed in an access review' FROM jsonb_to_recordset($2::jsonb) AS x(u text, a text) WHERE s.tenant_id = $1 AND s.user_id = x.u AND s.application_id = x.a AND s.terminated_at IS NULL
      AND NOT EXISTS (SELECT 1 FROM policies p WHERE p.id = s.policy_id AND p.access_request_id IS NOT NULL)`,
      [tenantId, part],
    );
  }
}

/** Ends a review: answers count as they are, and what nobody answered as `unanswered` says. Exactly once, whoever asks. */
export async function closeReview(
  d: Pick<AppDeps, 'db' | 'audit'>,
  who: Who,
  id: string,
  unanswered: 'remove' | 'keep' | null,
  by: string | null,
): Promise<Record<string, number> | null> {
  const T = who.tenantId;
  // Who still has it? Someone may have left, or lost it another way, since the question was asked.
  const apps = await d.db.query<AppFacts>(
    `SELECT * FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND id IN (SELECT application_id FROM access_review_items WHERE review_id = $2)`,
    [T, id],
  );
  const now = await whoHasAccess(d.db, T, apps, { standing: true });
  const has = new Set([...now].flatMap(([app, p]) => p.map((x) => `${app}|${x.userId}`)));
  return d.db.tx(async (t) => {
    const r = await t.one<{ name: string; unanswered: 'remove' | 'keep' }>(
      `UPDATE access_reviews SET status = 'closed', closed_at = now(), closed_by = $3 WHERE tenant_id = $1 AND id = $2 AND status = 'open' RETURNING name, unanswered`,
      [T, id, by],
    );
    if (!r) return null;
    const what = unanswered ?? r.unanswered;
    const count: Record<string, number> = { kept: 0, removed: 0, removed_unanswered: 0, kept_unanswered: 0, gone: 0 };
    const items = await t.query<{
      id: string;
      decision: string | null;
      user_id: string;
      application_id: string;
      user_email: string;
      app_name: string;
    }>(
      `SELECT id, decision, user_id, application_id, user_email, app_name FROM access_review_items WHERE tenant_id = $1 AND review_id = $2 ORDER BY app_name, user_email`,
      [T, id],
    );
    const ids: Record<string, string[]> = {};
    const gone: typeof items = [];
    for (const i of items) {
      const outcome =
        i.decision === 'remove'
          ? 'removed'
          : !has.has(`${i.application_id}|${i.user_id}`)
            ? 'gone'
            : i.decision === 'keep'
              ? 'kept'
              : what === 'remove'
                ? 'removed_unanswered'
                : 'kept_unanswered';
      if (outcome === 'removed_unanswered') gone.push(i);
      (ids[outcome] ??= []).push(i.id);
      count[outcome]!++;
    }
    for (const [outcome, list] of Object.entries(ids))
      await t.query(`UPDATE access_review_items SET outcome = $2 WHERE id = ANY($1::text[])`, [list, outcome]);
    await removeMany(t, T, id, gone);
    // The log last: from its first event on, everybody else's sign-ins wait for this transaction.
    await d.audit.recordMany(
      [
        ...gone.map((i): AuditInput => ({
          ...who,
          action: 'access.removed',
          result: 'success',
          target: { type: 'user', id: i.user_id, label: i.user_email },
          reason: `Nobody confirmed that they still need ${i.app_name}.`,
          details: { reviewId: id, applicationId: i.application_id, application: i.app_name },
        })),
        {
          ...who,
          action: 'access_review.closed',
          result: 'success',
          target: { type: 'access_review', id, label: r.name },
          details: count,
        },
      ],
      t,
    );
    return count;
  });
}

/** Deadlines, reminders and the schedule. */
export async function accessReviewSweep(
  d: Pick<AppDeps, 'db' | 'audit' | 'config' | 'keys' | 'metrics'>,
  now = new Date(),
  held: Held = ALWAYS,
): Promise<number> {
  let n = 0;
  const each = async <T extends { id: string }>(rows: T[], what: string, fn: (r: T) => Promise<unknown>) => {
    for (const r of rows)
      try {
        if (!held()) break;
        await fn(r);
        n++;
      } catch (e) {
        console.error(`access review: ${what} failed`, r.id, e);
      }
  }; // one must not hold up the others
  await each(
    await d.db.query<{ id: string; tenant_id: string }>(
      `SELECT r.id, r.tenant_id FROM access_reviews r JOIN tenants t ON t.id = r.tenant_id AND t.status = 'active' WHERE r.status = 'open' AND r.due_at <= $1`,
      [now],
    ),
    'closing',
    (r) => closeReview(d, { tenantId: r.tenant_id, actor: SYSTEM }, r.id, null, null),
  );
  await each(
    await d.db.query<{ id: string; tenant_id: string }>(
      `UPDATE access_reviews SET reminded_at = now() WHERE status = 'open' AND reminded_at IS NULL AND due_at <= $1::timestamptz + interval '${REMIND_DAYS} days' AND created_at < $1::timestamptz - interval '1 day' RETURNING id, tenant_id`,
      [now],
    ),
    'reminding',
    (r) => tellReviewers(d, r.tenant_id, r.id, true),
  );
  await each(
    await d.db.query<{ id: string }>(
      `SELECT id FROM tenants WHERE status = 'active' AND COALESCE((settings->'accessReviews'->>'everyMonths')::int, 0) > 0`,
    ),
    'scheduling',
    async (t) => {
      const s = await reviewSchedule(d.db, t.id);
      const next = afterMonths(new Date(s.since ?? now), s.everyMonths);
      if (next > now) return;
      // Claimed first: of several replicas one starts it, and one that can't be started (nobody to review) waits for its next turn.
      if (
        !(await d.db.one(
          `UPDATE tenants SET settings = jsonb_set(settings, '{accessReviews,since}', to_jsonb($2::text)) WHERE id = $1 AND settings->'accessReviews'->>'since' = $3 RETURNING id`,
          [t.id, now.toISOString(), s.since],
        ))
      )
        return;
      await startReview(
        d,
        { tenantId: t.id, actor: SYSTEM },
        {
          name: `Scheduled review ${now.toISOString().slice(0, 10)}`,
          days: s.days,
          unanswered: s.unanswered,
          scope: { sensitivities: s.sensitivities },
          createdBy: null,
        },
      ).catch(async (e: unknown) => {
        // Not tried again before the next turn, months away: that must not happen unnoticed. An error of ours: tried again soon.
        const ours = !(e instanceof AppError);
        if (ours)
          await d.db.query(
            `UPDATE tenants SET settings = jsonb_set(settings, '{accessReviews,since}', to_jsonb($2::text)) WHERE id = $1 AND settings->'accessReviews'->>'since' = $3`,
            [t.id, s.since, now.toISOString()],
          );
        else
          await d.audit.record({
            tenantId: t.id,
            actor: SYSTEM,
            action: 'access_review.not_started',
            result: 'failure',
            reason: `The scheduled access review could not start: ${e.message}`,
          });
        if (ours) throw e;
      });
    },
  );
  return n;
}
