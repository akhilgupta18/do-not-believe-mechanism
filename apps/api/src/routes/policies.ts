import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { describePolicy, explain, isValidCidr, parseNaturalPolicy, POLICY_TEMPLATES, type Policy } from '@dnb/policy';
import { envNumber } from '../config.ts';
import type { Db } from '../db/index.ts';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, can, requirePerm, route, safeName, safeText } from '../lib/http.ts';
import { isGranted } from '../services/access.ts';
import { loadPolicies, loadTargets, loadUserFacts, rowToPolicy, type AppFacts, type DeviceRow, type PolicyRow } from '../services/context.ts';

const idList = z.array(z.string().max(64)).max(200).optional();
export const policySchema = z.object({
  name: safeName(120),
  description: safeText(1000).default(''),
  enabled: z.boolean().default(true),
  mode: z.enum(['enforce', 'monitor']).default('enforce'),
  effect: z.enum(['allow', 'deny']),
  priority: z.number().int().min(0).max(10000).default(100),
  subjects: z.object({ everyone: z.boolean().optional(), users: idList, groups: idList, roles: z.array(z.string().max(40)).max(10).optional(), agents: idList, allAgents: z.boolean().optional() })
    .refine((s) => s.everyone || s.users?.length || s.groups?.length || s.roles?.length || s.agents?.length || s.allAgents, 'Choose at least one group, user, role, agent, or everyone')
    .refine((s) => !((s.agents?.length || s.allAgents) && (s.everyone || s.users?.length || s.groups?.length || s.roles?.length)), 'A policy applies either to people or to agents, not both'),
  targets: z.object({ all: z.boolean().optional(), applications: idList, sensitivities: z.array(z.enum(['low', 'medium', 'high', 'critical'])).optional() })
    .refine((t) => t.all || t.applications?.length || t.sensitivities?.length, 'Choose at least one application'),
  actions: z.array(z.enum(['connect', 'read', 'write', 'admin'])).max(4).optional(),
  conditions: z.object({
    minAuthStrength: z.enum(['none', 'password', 'mfa', 'phishing_resistant']).optional(),
    device: z.enum(['any', 'registered', 'healthy_or_warning', 'healthy']).optional(),
    requireManagedDevice: z.boolean().optional(),
    allowedCountries: z.array(z.string().regex(/^[A-Za-z]{2}$/)).max(250).optional(),
    blockedCountries: z.array(z.string().regex(/^[A-Za-z]{2}$/)).max(250).optional(),
    timeWindow: z.object({ days: z.array(z.number().int().min(0).max(6)).min(1).max(7), startHour: z.number().int().min(0).max(23), endHour: z.number().int().min(1).max(24), timezone: z.string().max(64) })
      .refine((w) => w.endHour > w.startHour, 'End hour must be after start hour')
      .refine((w) => { try { new Intl.DateTimeFormat('en-US', { timeZone: w.timezone }); return true; } catch { return false; } }, 'Unknown timezone').optional(),
    maxRiskScore: z.number().int().min(0).max(100).optional(),
    maxSessionAgeMinutes: z.number().int().min(1).max(60 * 24 * 30).optional(),
    allowUnmanagedViaIsolation: z.boolean().optional(),
    // Agent-only conditions
    apiRules: z.object({
      methods: z.array(z.enum(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])).max(7).optional(),
      pathPrefixes: z.array(z.string().max(300).regex(/^\/[^\s?#\u0000-\u001f]*$/, 'Paths start with / and contain no spaces, ? or #')).max(50).optional(),
    }).strict().optional(),
    sourceIpRanges: z.array(z.string().max(64).refine(isValidCidr, 'Use CIDR notation, e.g. 10.0.0.0/8')).max(50).optional(),
    delegatedOnly: z.boolean().optional(),
  }).strict().prefault({}),
  obligations: z.object({ readOnly: z.boolean().optional(), browserIsolation: z.boolean().optional(), requestsPerMinute: z.number().int().min(1).max(1_000_000).optional(), logRequests: z.enum(['all', 'writes']).optional() }).strict().prefault({}),
});
type PolicyInput = z.infer<typeof policySchema>;

async function refs(db: Db, tenantId: string) {
  const [groups, apps, users] = await Promise.all([
    db.query<{ id: string; name: string }>(`SELECT id, name FROM groups WHERE tenant_id = $1 AND deleted_at IS NULL`, [tenantId]),
    db.query<{ id: string; name: string }>(`SELECT id, name FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`, [tenantId]),
    db.query<{ id: string; name: string }>(`SELECT id, display_name AS name FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person'`, [tenantId]),
  ]);
  const agents = await db.query<{ id: string; name: string }>(`SELECT id, name FROM agents WHERE tenant_id = $1 AND deleted_at IS NULL`, [tenantId]);
  return { groups, apps, users, agents };
}

/**
 * Conditions must fit the principal type: people and agents are evaluated by different engines, and a
 * condition the engine doesn't evaluate would be shown in the summary but silently ignored.
 */
export function conditionsFitPrincipal(p: PolicyInput): { path: string; message: string }[] {
  const c = p.conditions ?? {}; const o = p.obligations ?? {};
  const forAgents = !!(p.subjects.agents?.length || p.subjects.allAgents);
  const out: { path: string; message: string }[] = [];
  const bad = (path: string, cond: boolean) => { if (cond) out.push({ path, message: forAgents ? 'This condition applies to people, not agents.' : 'This condition applies to agents, not people.' }); };
  if (forAgents) {
    bad('conditions.minAuthStrength', !!c.minAuthStrength && c.minAuthStrength !== 'none');
    bad('conditions.device', !!c.device && c.device !== 'any');
    bad('conditions.requireManagedDevice', !!c.requireManagedDevice);
    bad('conditions.allowedCountries', !!c.allowedCountries?.length);
    bad('conditions.blockedCountries', !!c.blockedCountries?.length);
    bad('conditions.maxRiskScore', c.maxRiskScore !== undefined);
    bad('conditions.maxSessionAgeMinutes', c.maxSessionAgeMinutes !== undefined);
    bad('conditions.allowUnmanagedViaIsolation', !!c.allowUnmanagedViaIsolation);
    bad('obligations.browserIsolation', !!o.browserIsolation);
  } else {
    bad('conditions.apiRules', !!c.apiRules);
    bad('conditions.sourceIpRanges', !!c.sourceIpRanges?.length);
    bad('conditions.delegatedOnly', !!c.delegatedOnly);
    bad('obligations.requestsPerMinute', o.requestsPerMinute !== undefined);
    bad('obligations.logRequests', o.logRequests !== undefined);
  }
  // An empty method list would mean "any method" — never what someone unticking every box intends.
  if (c.apiRules?.methods && c.apiRules.methods.length === 0) out.push({ path: 'conditions.apiRules.methods', message: 'Choose at least one HTTP method.' });
  return out;
}

async function validateRefs(db: Db, tenantId: string, p: PolicyInput) {
  const misfit = conditionsFitPrincipal(p);
  if (misfit.length) throw new AppError('VALIDATION_FAILED', misfit[0]!.message, { fields: misfit });
  const r = await refs(db, tenantId);
  const bad = (ids: string[] | undefined, list: { id: string }[]) => (ids ?? []).filter((id) => !list.some((x) => x.id === id));
  const missing = [...bad(p.subjects.groups, r.groups), ...bad(p.subjects.users, r.users), ...bad(p.subjects.agents, r.agents), ...bad(p.targets.applications, r.apps)];
  if (missing.length) throw new AppError('VALIDATION_FAILED', 'The policy references groups, users, agents or applications that do not exist.', { missing });
}

async function writeBindings(t: Db, tenantId: string, policyId: string, targets: PolicyInput['targets']) {
  await t.query(`DELETE FROM policy_bindings WHERE policy_id = $1`, [policyId]);
  const rows: [string, string][] = [];
  if (targets.all) rows.push(['all', '*']);
  for (const a of targets.applications ?? []) rows.push(['application', a]);
  for (const s of targets.sensitivities ?? []) rows.push(['sensitivity', s]);
  for (const [k, v] of rows) await t.query(`INSERT INTO policy_bindings (tenant_id, policy_id, target_kind, target_value) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`, [tenantId, policyId, k, v]);
}

/** Evaluate every (user × targeted app) pair under the current and proposed policy sets. */
async function impact(d: FastifyInstance['deps'], tenantId: string, proposed: Policy[], current: Policy[], appFilter?: (a: AppFacts) => boolean) {
  const users = await d.db.query<{ id: string }>(`SELECT id FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person' AND status = 'active'`, [tenantId]);
  const apps = (await d.db.query<AppFacts>(`SELECT * FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL AND status = 'published'`, [tenantId])).filter(appFilter ?? (() => true));
  const changes: { userId: string; email: string; appId: string; app: string; before: string; after: string; reason: string }[] = [];
  let evaluated = 0;
  // Bounded: every user × app pair is evaluated twice in this request. Large tenants get a partial result
  // that says so, instead of minutes of CPU and database load per click.
  const maxPairs = envNumber('DNB_IMPACT_MAX_EVALUATIONS', 20_000, { min: 1 });
  let truncated = false;
  for (const u of users) {
    if (evaluated + apps.length > maxPairs && evaluated > 0) { truncated = true; break; }
    const f = await loadUserFacts(d.db, tenantId, u.id);
    if (!f) continue;
    const dev = await d.db.one<DeviceRow>(`SELECT * FROM devices WHERE user_id = $1 AND deleted_at IS NULL ORDER BY last_checkin_at DESC NULLS LAST LIMIT 1`, [u.id]);
    for (const app of apps) {
      const base = { tenantId, user: f, app, device: dev, authStrength: 'mfa' as const, sessionStartedAt: new Date().toISOString(), ip: '0.0.0.0' };
      const [b, a] = await Promise.all([d.access.evaluateOnly({ ...base, policies: current }), d.access.evaluateOnly({ ...base, policies: proposed })]);
      evaluated++;
      if (b.decision.outcome !== a.decision.outcome) changes.push({ userId: u.id, email: f.email, appId: app.id, app: app.name, before: b.decision.outcome, after: a.decision.outcome, reason: a.decision.reasons.at(-1) ?? '' });
    }
  }
  const gained = changes.filter((c) => !['ALLOW', 'ALLOW_READ_ONLY', 'BROWSER_ISOLATION'].includes(c.before) && ['ALLOW', 'ALLOW_READ_ONLY', 'BROWSER_ISOLATION'].includes(c.after)).length;
  const lost = changes.filter((c) => ['ALLOW', 'ALLOW_READ_ONLY', 'BROWSER_ISOLATION'].includes(c.before) && !['ALLOW', 'ALLOW_READ_ONLY', 'BROWSER_ISOLATION'].includes(c.after)).length;
  const assumptions = 'Assumes each user signs in with MFA from their most recently seen device.'
    + (truncated ? ` Partial result: the first ${evaluated} of ${users.length * apps.length} user-app pairs were evaluated (limit ${maxPairs}); numbers for the rest are not included.` : '');
  return { evaluated, gained, lost, changed: changes.length, changes: changes.slice(0, 200), truncated, assumptions };
}

export default async function policyRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;

  const loadOne = async (tenantId: string, id: string) => {
    const r = await db.one<PolicyRow>(`SELECT * FROM policies WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [tenantId, id]);
    if (!r) return undefined;
    const t = (await loadTargets(db, tenantId)).get(id) ?? {};
    return { row: r, policy: rowToPolicy(r, t) };
  };

  route(app, { method: 'GET', url: '/api/policies', summary: 'List policies with plain-language summaries', tag: 'Policies', permission: 'policies:read', query: z.object({ status: z.enum(['active', 'requested', 'rejected']).optional() }) }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'policies:read');
    const rows = await db.query<PolicyRow>(`SELECT * FROM policies WHERE tenant_id = $1 AND deleted_at IS NULL AND ($2::text IS NULL OR status = $2) ORDER BY status, priority, name`, [a.tenantId, query.status ?? null]);
    const targets = await loadTargets(db, a.tenantId);
    const r = await refs(db, a.tenantId);
    return {
      items: rows.map((row) => {
        const p = rowToPolicy(row, targets.get(row.id) ?? {});
        return { ...p, status: row.status, version: row.version, createdBy: row.created_by, createdAt: row.created_at, updatedAt: row.updated_at, summary: describePolicy(p, r) };
      }),
    };
  });

  route(app, { method: 'GET', url: '/api/policies/templates', summary: 'Policy templates', tag: 'Policies', permission: 'policies:read' }, async (req) => {
    requirePerm(req, 'policies:read');
    return { items: POLICY_TEMPLATES };
  });

  route(app, { method: 'GET', url: '/api/policies/:id', summary: 'Policy detail', tag: 'Policies', permission: 'policies:read' }, async (req) => {
    const a = requirePerm(req, 'policies:read');
    const p = await loadOne(a.tenantId, req.params.id!);
    if (!p) throw notFound('Policy');
    return { ...p.policy, status: p.row.status, version: p.row.version, summary: describePolicy(p.policy, await refs(db, a.tenantId)) };
  });

  route(app, { method: 'POST', url: '/api/policies/parse', summary: 'Translate a plain-English sentence into a structured policy draft', tag: 'Policies', permission: 'policies:request', body: z.object({ text: z.string().min(3).max(500) }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'policies:write', 'policies:request');
    const r = await refs(db, a.tenantId);
    const out = parseNaturalPolicy(body.text, r);
    return { ...out, summary: out.draft ? describePolicy(out.draft, r) : null };
  });

  route(app, { method: 'POST', url: '/api/policies', summary: 'Create a policy', tag: 'Policies', permission: 'policies:write', body: policySchema }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'policies:write');
    await validateRefs(db, a.tenantId, body);
    const id = newId('pol');
    await db.tx(async (t) => {
      await t.query(`INSERT INTO policies (id, tenant_id, name, description, enabled, mode, effect, priority, subjects, actions, conditions, obligations, created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`,
        [id, a.tenantId, body.name, body.description, body.enabled, body.mode, body.effect, body.priority, JSON.stringify(body.subjects), body.actions ? JSON.stringify(body.actions) : null, JSON.stringify(body.conditions), JSON.stringify(body.obligations), a.userId]);
      await writeBindings(t, a.tenantId, id, body.targets);
      await audit.record({ ...auditBase(req), action: 'policy.created', result: 'success', target: { type: 'policy', id, label: body.name }, details: { policy: body } }, t);
    });
    reply.status(201);
    return { id };
  });

  route(app, { method: 'PATCH', url: '/api/policies/:id', summary: 'Update a policy (full replacement of the definition, versioned)', tag: 'Policies', permission: 'policies:write', body: policySchema }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'policies:write');
    const before = await loadOne(a.tenantId, req.params.id!);
    if (!before) throw notFound('Policy');
    await validateRefs(db, a.tenantId, body);
    await db.tx(async (t) => {
      await t.query(`UPDATE policies SET name=$3, description=$4, enabled=$5, mode=$6, effect=$7, priority=$8, subjects=$9, actions=$10, conditions=$11, obligations=$12, version = version + 1, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
        [a.tenantId, req.params.id, body.name, body.description, body.enabled, body.mode, body.effect, body.priority, JSON.stringify(body.subjects), body.actions ? JSON.stringify(body.actions) : null, JSON.stringify(body.conditions), JSON.stringify(body.obligations)]);
      await writeBindings(t, a.tenantId, req.params.id!, body.targets);
      await audit.record({ ...auditBase(req), action: 'policy.updated', result: 'success', target: { type: 'policy', id: req.params.id, label: body.name }, details: { before: before.policy, after: body, version: before.row.version + 1 } }, t);
    });
    return { ok: true, version: before.row.version + 1 };
  });

  route(app, { method: 'DELETE', url: '/api/policies/:id', summary: 'Delete a policy', tag: 'Policies', permission: 'policies:write' }, async (req) => {
    const a = requirePerm(req, 'policies:write');
    const before = await loadOne(a.tenantId, req.params.id!);
    if (!before) throw notFound('Policy');
    await db.tx(async (t) => {
      await t.query(`UPDATE policies SET deleted_at = now() WHERE id = $1`, [req.params.id]);
      await t.query(`DELETE FROM policy_bindings WHERE policy_id = $1`, [req.params.id]);
      await audit.record({ ...auditBase(req), action: 'policy.deleted', result: 'success', target: { type: 'policy', id: req.params.id, label: before.row.name }, details: { policy: before.policy } }, t);
    });
    return { ok: true };
  });

  // ---- Simulation & impact ----------------------------------------------------------------------
  route(app, {
    method: 'POST', url: '/api/policies/simulate', summary: 'What-if: evaluate access for a user/app/device under hypothetical conditions', tag: 'Policies', permission: 'policies:read',
    body: z.object({
      userId: z.string().max(64), appId: z.string().max(64), deviceId: z.string().max(64).nullable().optional(),
      authStrength: z.enum(['none', 'password', 'mfa', 'phishing_resistant']).default('mfa'),
      country: z.string().regex(/^[A-Za-z]{2}$/).optional(), riskScore: z.number().int().min(0).max(100).optional(),
      action: z.enum(['connect', 'read', 'write', 'admin']).default('connect'),
      at: z.string().datetime().optional(),
      draft: policySchema.optional(), replacePolicyId: z.string().max(64).optional(),
    }),
  }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'policies:read');
    const user = await loadUserFacts(db, a.tenantId, body.userId);
    if (!user) throw notFound('User');
    const appRow = await db.one<AppFacts>(`SELECT * FROM applications WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, body.appId]);
    if (!appRow) throw notFound('Application');
    // Application owners may simulate only their own apps (as in their audit view), and don't see
    // other people's risk scores.
    const ownerOnly = !can(a, 'policies:write');
    if (ownerOnly && appRow.owner_user_id !== a.userId) throw new AppError('FORBIDDEN', 'You can simulate access only for applications you own.');
    const device = body.deviceId ? await db.one<DeviceRow>(`SELECT * FROM devices WHERE tenant_id = $1 AND id = $2 AND user_id = $3 AND deleted_at IS NULL`, [a.tenantId, body.deviceId, body.userId]) : null;
    let policies = await loadPolicies(db, a.tenantId);
    if (body.draft) {
      if (body.replacePolicyId) policies = policies.filter((p) => p.id !== body.replacePolicyId);
      policies = [...policies, { ...body.draft, id: body.replacePolicyId ?? 'draft' } as Policy];
    }
    const { decision, riskScore } = await app.deps.access.evaluateOnly({
      tenantId: a.tenantId, user, app: appRow, device, authStrength: body.authStrength, sessionStartedAt: (body.at ? new Date(body.at) : new Date()).toISOString(), now: body.at ? new Date(body.at) : undefined,
      ip: '0.0.0.0', country: body.country, action: body.action, policies, riskOverride: body.riskScore,
    });
    await audit.record({ ...auditBase(req), action: 'policy.simulated', result: 'info', target: { type: 'application', id: appRow.id, label: appRow.name }, details: { userId: user.id, outcome: decision.outcome, withDraft: !!body.draft } });
    return { decision: ownerOnly ? { ...decision, trace: [] } : decision, explanation: explain(decision), riskScore: ownerOnly ? undefined : riskScore, granted: isGranted(decision) };
  });

  route(app, {
    method: 'POST', url: '/api/policies/impact', summary: 'Dry-run impact analysis of a new or changed policy across all users and published apps', tag: 'Policies', permission: 'policies:read',
    // Evaluates every user × app twice: bounded so it can't be used to load the database.
    rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
    body: z.object({ draft: policySchema.optional(), replacePolicyId: z.string().max(64).optional(), deletePolicyId: z.string().max(64).optional() }),
  }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'policies:read');
    const current = await loadPolicies(db, a.tenantId);
    let proposed = current.filter((p) => p.id !== body.replacePolicyId && p.id !== body.deletePolicyId);
    if (body.draft) proposed = [...proposed, { ...body.draft, id: body.replacePolicyId ?? 'draft' } as Policy];
    // Application owners see the impact on their own apps only (not the tenant-wide access map).
    return impact(app.deps, a.tenantId, proposed, current, can(a, 'policies:write') ? undefined : (ap) => ap.owner_user_id === a.userId);
  });

  // ---- Application-owner policy requests --------------------------------------------------------
  route(app, { method: 'POST', url: '/api/policies/requests', summary: 'Request a policy for an owned app (requires security admin approval)', tag: 'Policies', permission: 'policies:request', body: policySchema }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'policies:request', 'policies:write');
    await validateRefs(db, a.tenantId, body);
    if (!can(a, 'policies:write')) {
      const apps = body.targets.applications ?? [];
      if (body.targets.all || body.targets.sensitivities?.length || apps.length === 0) throw new AppError('FORBIDDEN', 'Application owners can only request policies for specific apps they own.');
      const owned = await db.query(`SELECT id FROM applications WHERE tenant_id = $1 AND owner_user_id = $2 AND id = ANY($3::text[])`, [a.tenantId, a.userId, apps]);
      if (owned.length !== apps.length) throw new AppError('FORBIDDEN', 'You can only request policies for applications you own.');
    }
    const id = newId('pol');
    await db.tx(async (t) => {
      await t.query(`INSERT INTO policies (id, tenant_id, name, description, enabled, mode, effect, priority, subjects, actions, conditions, obligations, created_by, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,'requested')`,
        [id, a.tenantId, body.name, body.description, body.enabled, body.mode, body.effect, body.priority, JSON.stringify(body.subjects), body.actions ? JSON.stringify(body.actions) : null, JSON.stringify(body.conditions), JSON.stringify(body.obligations), a.userId]);
      await writeBindings(t, a.tenantId, id, body.targets);
      await audit.record({ ...auditBase(req), action: 'policy.requested', result: 'info', target: { type: 'policy', id, label: body.name }, details: { policy: body } }, t);
    });
    reply.status(201);
    return { id, status: 'requested' };
  });

  for (const verdict of ['approve', 'reject'] as const) {
    route(app, { method: 'POST', url: `/api/policies/:id/${verdict}`, summary: `${verdict === 'approve' ? 'Approve' : 'Reject'} a requested policy`, tag: 'Policies', permission: 'policies:write' }, async (req) => {
      const a = requirePerm(req, 'policies:write');
      if (verdict === 'approve') {
        // Re-check at approval time: the requester must still own every app the request targets
        // (ownership may have moved since the request was made).
        const r = await db.one<{ created_by: string | null; total: number; owned: number; admin: boolean }>(
          `SELECT p.created_by,
                  (SELECT count(*)::int FROM policy_bindings b WHERE b.policy_id = p.id) AS total,
                  (SELECT count(*)::int FROM policy_bindings b JOIN applications ap ON ap.id = b.target_value AND b.target_kind = 'application' AND ap.deleted_at IS NULL WHERE b.policy_id = p.id AND ap.owner_user_id = p.created_by) AS owned,
                  EXISTS (SELECT 1 FROM role_assignments ra WHERE ra.user_id = p.created_by AND ra.role_key IN ('super_admin', 'security_admin')) AS admin
             FROM policies p WHERE p.tenant_id = $1 AND p.id = $2 AND p.status = 'requested' AND p.deleted_at IS NULL`, [a.tenantId, req.params.id]);
        if (r && !r.admin && r.owned !== r.total) throw new AppError('CONFLICT', 'The person who requested this policy no longer owns all of its applications. Reject it, or create the policy yourself.');
      }
      const p = await db.one<{ name: string; created_by: string }>(`UPDATE policies SET status = $3, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND status = 'requested' AND deleted_at IS NULL RETURNING name, created_by`, [a.tenantId, req.params.id, verdict === 'approve' ? 'active' : 'rejected']);
      if (!p) throw notFound('Policy request');
      await audit.record({ ...auditBase(req), action: verdict === 'approve' ? 'policy.approved' : 'policy.rejected', result: 'success', target: { type: 'policy', id: req.params.id, label: p.name }, details: { requestedBy: p.created_by } });
      return { ok: true };
    });
  }
}
