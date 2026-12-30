import { asksAnything, inForce, type Policy } from '@dnb/policy';
import type { Db } from '../db/index.ts';
import { loadPolicies, type AppFacts } from './context.ts';

export interface Entitled {
  userId: string;
  email: string;
  displayName: string;
  viaPolicies: { id: string; name: string }[];
  sometimesDeniedBy: { id: string; name: string }[];
  conditional: boolean;
}
type App = Pick<AppFacts, 'id' | 'sensitivity' | 'app_type'>;

/** Who has access to which of these apps, by policy? A few queries for the whole organization, however many people and apps. `standing`: without temporary grants. */
export async function whoHasAccess(
  db: Db,
  tenantId: string,
  apps: App[],
  opts: { standing?: boolean } = {},
): Promise<Map<string, Entitled[]>> {
  const all = (await loadPolicies(db, tenantId)).filter(
    (p) => p.enabled && p.mode === 'enforce' && inForce(p, new Date()) && !(opts.standing && p.grant),
  );
  const [users, memberships, roleRows, removals] = await Promise.all([
    db.query<{ id: string; email: string; display_name: string; guest: boolean }>(
      `SELECT id, email, display_name, guest FROM users WHERE tenant_id = $1 AND kind = 'person' AND deleted_at IS NULL AND status = 'active' ORDER BY display_name, id`,
      [tenantId],
    ),
    db.query<{ user_id: string; group_id: string }>(
      `SELECT m.user_id, m.group_id FROM group_memberships m JOIN groups g ON g.id = m.group_id AND g.deleted_at IS NULL WHERE m.tenant_id = $1`,
      [tenantId],
    ),
    db.query<{ user_id: string; role_key: string }>(
      `SELECT user_id, role_key FROM role_assignments WHERE tenant_id = $1`,
      [tenantId],
    ),
    db.query<{ user_id: string; application_id: string }>(
      `SELECT user_id, application_id FROM access_removals WHERE tenant_id = $1`,
      [tenantId],
    ),
  ]);
  const collect = <R>(rows: R[], key: (r: R) => string, value: (r: R) => string) => {
    const m = new Map<string, Set<string>>();
    for (const r of rows) (m.get(key(r)) ?? m.set(key(r), new Set()).get(key(r))!).add(value(r));
    return m;
  };
  const groupsOf = collect(
    memberships,
    (m) => m.user_id,
    (m) => m.group_id,
  );
  const rolesOf = collect(
    roleRows,
    (r) => r.user_id,
    (r) => r.role_key,
  );
  const removedFrom = collect(
    removals,
    (r) => r.application_id,
    (r) => r.user_id,
  );
  const none = new Set<string>();
  const name = (p: Policy) => ({ id: p.id, name: p.name });
  const out = new Map<string, Entitled[]>();
  for (const app of apps) {
    const covering = all.filter(
      (p) =>
        p.targets.all || p.targets.applications?.includes(app.id) || p.targets.sensitivities?.includes(app.sensitivity),
    );
    // A raw connection can't tell reading from writing: a block on either stops it.
    const always = (p: Policy) =>
      !asksAnything(p.conditions) && (!p.actions?.length || p.actions.includes('connect') || app.app_type !== 'web');
    const people: Entitled[] = [];
    const removed = removedFrom.get(app.id) ?? none;
    // On a raw connection only a rule for writing opens anything, and none that limits to reading (as the policy engine decides).
    const grants = (p: Policy) =>
      p.effect === 'allow' &&
      (app.app_type === 'web' ||
        ((!p.actions?.length || p.actions.includes('write')) &&
          !p.obligations?.readOnly &&
          !p.obligations?.browserIsolation));
    if (covering.some(grants))
      for (const u of users) {
        const groups = groupsOf.get(u.id) ?? none;
        const roles = rolesOf.get(u.id) ?? none;
        const mine = covering.filter(
          (p) =>
            (u.guest && p.effect === 'allow'
              ? false
              : p.subjects.everyone || p.subjects.roles?.some((r) => roles.has(r))) ||
            p.subjects.users?.includes(u.id) ||
            p.subjects.groups?.some((g) => groups.has(g)),
        );
        const via = mine.filter((p) => grants(p) && (p.grant || !removed.has(u.id)));
        const against = mine.filter((p) => p.effect === 'deny');
        // A deny without conditions always wins; one with conditions may.
        if (via.length && !against.some(always))
          people.push({
            sometimesDeniedBy: against.map(name),
            userId: u.id,
            email: u.email,
            displayName: u.display_name,
            viaPolicies: via.map(name),
            conditional: via.every((p) =>
              p.grant
                ? covering.some((s) => s.effect === 'allow' && !s.validUntil && asksAnything(s.conditions))
                : asksAnything(p.conditions),
            ),
          });
      }
    out.set(app.id, people);
  }
  return out;
}
