import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import type { Db } from '../db/index.ts';
import { AppError } from '../lib/errors.ts';
import { auditBase, can, requirePerm, route, safeName } from '../lib/http.ts';

/**
 * First-run checklist. Step completion is derived from real platform state wherever possible
 * (so the checklist can never lie), with explicit "mark complete / skip" for the rest.
 */
export const STEPS = [
  {
    key: 'organization',
    title: 'Create your organization',
    description: 'Name your organization and set its primary email domain.',
    href: '/admin/onboarding/organization',
    help: 'The domain is for display only. To let people sign in with just their email, verify it in Settings → Email domains.',
  },
  {
    key: 'identity',
    title: 'Connect your identity provider',
    description:
      'Let people sign in with Okta, Entra ID, Google or any other OIDC or SAML provider. You can keep using local accounts while testing.',
    href: '/admin/identity-providers/new',
    help: 'If the test login fails, check that the redirect URI shown in the wizard is registered in your IdP exactly, including the path.',
  },
  {
    key: 'users',
    title: 'Invite users',
    description: 'Invite at least one other person and put them in a group.',
    href: '/admin/users',
    help: 'Groups drive policies. Create groups that match teams (e.g. Engineering, Finance) rather than individuals.',
  },
  {
    key: 'connector',
    title: 'Deploy your first connector',
    description: 'Run a lightweight connector inside your private network. It only makes outbound connections.',
    href: '/admin/connectors',
    help: 'If the connector stays "pending", make sure it can reach the control plane over HTTPS (port 443) and that the enrollment token has not expired.',
  },
  {
    key: 'application',
    title: 'Register a private application',
    description: 'Publish an internal app through the connector.',
    href: '/admin/apps/new',
    help: 'Use "Test connectivity" in the wizard. If it fails, the connector cannot reach the internal hostname/port — check DNS and firewall rules from the connector host.',
  },
  {
    key: 'policy',
    title: 'Create an access policy',
    description:
      'Decide who can reach the app and under which conditions. Nothing is accessible until you do (default deny).',
    href: '/admin/policies/new',
    help: 'Start from a template. Use "Simulate" to check the result for a specific user before saving.',
  },
  {
    key: 'test_access',
    title: 'Test access as a user',
    description: 'Open the user portal and launch the app — or simulate access for a user.',
    href: '/portal',
    help: 'If access is denied, the portal tells you exactly why and how to fix it.',
  },
  {
    key: 'audit',
    title: 'Review the audit log',
    description: 'See every sign-in, access decision and admin change in one place.',
    href: '/admin/audit',
    help: 'Audit events are append-only and hash-chained. Use "Verify integrity" to check the chain.',
  },
] as const;
type StepKey = (typeof STEPS)[number]['key'];

async function derived(db: Db, tenantId: string): Promise<Record<StepKey, boolean>> {
  const n = async (sql: string) => ((await db.one<{ n: number }>(sql, [tenantId]))?.n ?? 0) > 0;
  return {
    organization: await n(`SELECT count(*)::int AS n FROM organizations WHERE tenant_id = $1 AND deleted_at IS NULL`),
    identity: await n(
      `SELECT count(*)::int AS n FROM identity_providers WHERE tenant_id = $1 AND enabled AND NOT for_guests AND kind <> 'local' AND deleted_at IS NULL`,
    ),
    users: await n(
      `SELECT (count(*) > 1)::int AS n FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person'`,
    ),
    connector: await n(
      `SELECT count(*)::int AS n FROM connectors WHERE tenant_id = $1 AND status = 'healthy' AND deleted_at IS NULL`,
    ),
    application: await n(
      `SELECT count(*)::int AS n FROM applications WHERE tenant_id = $1 AND status = 'published' AND deleted_at IS NULL`,
    ),
    policy: await n(
      `SELECT count(*)::int AS n FROM policies WHERE tenant_id = $1 AND effect = 'allow' AND status = 'active' AND enabled AND mode = 'enforce' AND access_request_id IS NULL AND deleted_at IS NULL`,
    ),
    test_access: await n(
      `SELECT (EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = $1 AND action IN ('access.allowed', 'policy.simulated')))::int AS n`,
    ),
    audit: await n(
      `SELECT (EXISTS (SELECT 1 FROM audit_events WHERE tenant_id = $1 AND action = 'audit.reviewed'))::int AS n`,
    ),
  };
}

export default async function onboardingRoutes(app: FastifyInstance) {
  const { db, audit } = app.deps;

  route(
    app,
    {
      method: 'GET',
      url: '/api/onboarding',
      summary: 'Onboarding checklist with progress',
      tag: 'Onboarding',
      permission: 'onboarding:read',
    },
    async (req) => {
      const a = requirePerm(req, 'onboarding:read');
      const auto = await derived(db, a.tenantId);
      const manual = new Map(
        (
          await db.query<{ step_key: string; status: string }>(
            `SELECT step_key, status FROM onboarding_steps WHERE tenant_id = $1`,
            [a.tenantId],
          )
        ).map((r) => [r.step_key, r.status]),
      );
      const steps = STEPS.map((s) => ({
        ...s,
        status: auto[s.key] ? 'complete' : (manual.get(s.key) ?? 'todo'),
        automatic: auto[s.key],
      }));
      const done = steps.filter((s) => s.status !== 'todo').length;
      const org = await db.one(
        `SELECT name, domain FROM organizations WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY created_at LIMIT 1`,
        [a.tenantId],
      );
      return {
        steps,
        completed: done,
        total: steps.length,
        percent: Math.round((done / steps.length) * 100),
        nextStep: steps.find((s) => s.status === 'todo')?.key ?? null,
        organization: org ?? null,
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/onboarding/:key/:verdict',
      summary: 'Mark a step complete or skipped',
      tag: 'Onboarding',
      permission: 'onboarding:write',
    },
    async (req) => {
      const a = requirePerm(req, 'onboarding:write');
      const key = req.params.key as StepKey;
      const verdict = req.params.verdict;
      if (!STEPS.some((s) => s.key === key) || !['complete', 'skip', 'reset'].includes(verdict!))
        throw new AppError('NOT_FOUND', 'Unknown onboarding step.');
      if (verdict === 'reset')
        await db.query(`DELETE FROM onboarding_steps WHERE tenant_id = $1 AND step_key = $2`, [a.tenantId, key]);
      else
        await db.query(
          `INSERT INTO onboarding_steps (tenant_id, step_key, status, completed_by) VALUES ($1,$2,$3,$4) ON CONFLICT (tenant_id, step_key) DO UPDATE SET status = EXCLUDED.status, completed_by = EXCLUDED.completed_by, completed_at = now()`,
          [a.tenantId, key, verdict === 'skip' ? 'skipped' : 'complete', a.userId],
        );
      await audit.record({
        ...auditBase(req),
        action: 'onboarding.step_updated',
        result: 'info',
        target: { type: 'onboarding_step', id: key },
        details: { verdict },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/onboarding/audit-reviewed',
      summary: 'Record that an admin reviewed the audit log',
      tag: 'Onboarding',
      permission: 'audit:read',
    },
    async (req) => {
      requirePerm(req, 'audit:read');
      const a = req.auth!;
      const seen = await db.one(
        `SELECT 1 FROM audit_events WHERE tenant_id = $1 AND action = 'audit.reviewed' AND actor_id = $2 AND occurred_at > now() - interval '1 day'`,
        [a.tenantId, a.userId],
      );
      if (!seen) await audit.record({ ...auditBase(req), action: 'audit.reviewed', result: 'info' });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'PUT',
      url: '/api/onboarding/organization',
      summary: 'Create or update the organization profile',
      tag: 'Onboarding',
      permission: 'onboarding:write',
      body: z.object({
        name: safeName(120).refine((v) => v.length >= 2, 'Too short'),
        domain: z
          .string()
          .trim()
          .toLowerCase()
          .regex(/^([a-z0-9-]+\.)+[a-z]{2,}$/, 'Enter a domain like example.com')
          .nullable()
          .optional(),
      }), // null clears it, left out keeps it
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'onboarding:write');
      // The organization's name is in every email it sends and on its sign-in page: a setting, for those who may change settings.
      const current = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [a.tenantId]);
      if (current?.name !== body.name && !can(a, 'settings:write'))
        throw new AppError('FORBIDDEN', 'Only a super admin can rename the organization.', {
          fields: [{ path: 'name', message: 'Requires a super admin' }],
        });
      const org = await db.one<{ id: string }>(
        `SELECT id FROM organizations WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY created_at LIMIT 1`,
        [a.tenantId],
      );
      if (org)
        await db.query(
          `UPDATE organizations SET name = $2, domain = CASE WHEN $4::boolean THEN domain ELSE $3 END, updated_at = now() WHERE id = $1`,
          [org.id, body.name, body.domain ?? null, body.domain === undefined],
        );
      else
        await db.query(`INSERT INTO organizations (id, tenant_id, name, domain) VALUES ($1,$2,$3,$4)`, [
          `org_${a.tenantId.slice(4)}`,
          a.tenantId,
          body.name,
          body.domain ?? null,
        ]);
      await db.query(`UPDATE tenants SET name = $2, updated_at = now() WHERE id = $1`, [a.tenantId, body.name]);
      await audit.record({
        ...auditBase(req),
        action: 'admin.setting_changed',
        result: 'success',
        target: { type: 'organization', label: body.name },
        details: body,
      });
      return { ok: true };
    },
  );
}
