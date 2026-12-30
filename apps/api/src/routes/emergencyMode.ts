import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, can, requirePerm, route, safeName, type AuthContext } from '../lib/http.ts';
import { emergencyActive } from '../services/context.ts';
import { endLapsedEmergency, refreshEmergencyGauge, starterFor } from '../services/emergencyMode.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { secondAdmin } from '../services/secondAdmin.ts';

/**
 * Per-app emergency mode, for when a dependency of access decisions fails:
 *  - EDR or MDM is down, so device posture can't be trusted: device requirements relax to "registered device";
 *  - the identity provider is down, so admins sign in with break-glass accounts: those may open the app.
 * Apps are marked eligible in advance (calm times, super admin, fresh MFA). During an outage a security admin,
 * or a break-glass session, turns it on for at most 4 hours with a reason. Everything is audited, the console
 * shows a banner, a metric drives an alert, and it ends by itself (jobs.ts emergencyModeSweep tidies up).
 */
export const MAX_EMERGENCY_MINUTES = 240;
export const MIN_EMERGENCY_MINUTES = 15;

interface Row {
  id: string;
  name: string;
  emergency_eligible: boolean;
  emergency_until: Date | null;
  emergency_reason: string | null;
  emergency_started_at: Date | null;
  emergency_started_by: string | null;
}

export const emergencyView = (r: Row) => {
  const active = emergencyActive(r);
  return {
    eligible: r.emergency_eligible,
    active,
    until: active ? r.emergency_until : null,
    reason: active ? r.emergency_reason : null,
    startedAt: active ? r.emergency_started_at : null,
    startedBy: active ? r.emergency_started_by : null,
  };
};

export default async function emergencyModeRoutes(app: FastifyInstance) {
  const { db, audit } = app.deps;
  const COLS =
    'id, name, emergency_eligible, emergency_until, emergency_reason, emergency_started_at, emergency_started_by';
  const load = async (tenantId: string, id: string) => {
    const r = await db.one<Row>(
      `SELECT ${COLS} FROM applications WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
      [tenantId, id],
    );
    if (!r) throw notFound('Application');
    return r;
  };
  const refreshGauge = () => refreshEmergencyGauge(app.deps);
  /** Turning it on weakens checks: a fresh strong sign-in, unless this IS the emergency (break-glass) session,
   *  which is itself MFA-authenticated and at most an hour old. */
  const requireActivator = (a: AuthContext) => {
    if (!a.breakGlass) requireRecentStrongAuth(a, 'turning on emergency mode');
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/apps/:id/emergency',
      summary: 'Emergency mode of an application',
      tag: 'Emergency access',
      permission: 'apps:read',
    },
    async (req) => {
      const a = requirePerm(req, 'apps:read');
      // App owners see their own apps only (as everywhere else): not another team's app name or outage reason.
      if (!can(a, 'apps:write') && !a.roles.includes('auditor')) {
        const own = await db.one(
          `SELECT 1 FROM applications WHERE tenant_id = $1 AND id = $2 AND owner_user_id = $3 AND deleted_at IS NULL`,
          [a.tenantId, req.params.id, a.userId],
        );
        if (!own) throw notFound('Application');
      }
      const v = emergencyView(await load(a.tenantId, req.params.id!));
      return can(a, 'settings:read') ? v : { ...v, startedBy: starterFor(v.startedBy) };
    },
  );

  route(
    app,
    {
      method: 'PUT',
      url: '/api/apps/:id/emergency/eligible',
      summary: 'Mark an application eligible (or not) for emergency mode',
      tag: 'Emergency access',
      permission: 'settings:write',
      body: z.object({ eligible: z.boolean() }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'settings:write');
      if (a.breakGlass)
        throw new AppError(
          'FORBIDDEN',
          'Choose which apps can use emergency mode from a normal sign-in, ahead of time; an emergency session can only turn it on.',
        );
      requireRecentStrongAuth(a, 'changing which apps can use emergency mode');
      await endLapsedEmergency(app.deps, a.tenantId, req.params.id!);
      const before = await load(a.tenantId, req.params.id!);
      if (body.eligible && !before.emergency_eligible)
        await secondAdmin(app.deps, req, {
          kind: 'app.emergency_eligible',
          summary: `Allow emergency mode (relaxed device checks) for ${before.name}`,
          target: { type: 'application', id: before.id, label: before.name },
          superOnly: true,
          state: { eligible: false },
        });
      // Not eligible any more: an active emergency mode ends with it (the CHECK constraint requires that too).
      const r = await db.one<Row>(
        `UPDATE applications SET emergency_eligible = $3,
              emergency_until = CASE WHEN $3 THEN emergency_until END, emergency_reason = CASE WHEN $3 THEN emergency_reason END,
              emergency_started_at = CASE WHEN $3 THEN emergency_started_at END, emergency_started_by = CASE WHEN $3 THEN emergency_started_by END,
              updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING ${COLS}`,
        [a.tenantId, before.id, body.eligible],
      );
      if (!body.eligible && emergencyActive(before)) {
        // That ended an active emergency mode: the same event (and alert) as ending it by hand, so nobody keeps
        // believing device checks are still relaxed.
        await audit.record({
          ...auditBase(req),
          action: 'app.emergency_mode_ended',
          result: 'success',
          target: { type: 'application', id: before.id, label: before.name },
          reason: 'Ended because the app is no longer eligible for emergency mode',
          details: { startedAt: before.emergency_started_at, startedBy: before.emergency_started_by },
        });
        await refreshGauge();
      }
      if (before.emergency_eligible !== body.eligible) {
        await audit.record({
          ...auditBase(req),
          action: 'app.emergency_eligibility_changed',
          result: 'success',
          target: { type: 'application', id: before.id, label: before.name },
          reason: body.eligible ? 'Marked eligible for emergency mode' : 'No longer eligible for emergency mode',
          details: { eligible: body.eligible, endedActiveMode: !body.eligible && emergencyActive(before) },
        });
      }
      return emergencyView(r!);
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps/:id/emergency',
      summary:
        'Turn on (or extend) emergency mode: relaxed device checks, break-glass sessions allowed; ends by itself',
      tag: 'Emergency access',
      permission: 'policies:write',
      body: z.object({
        reason: safeName(300).refine((s) => s.length >= 10, 'Describe the outage in at least 10 characters.'),
        minutes: z.number().int().min(MIN_EMERGENCY_MINUTES).max(MAX_EMERGENCY_MINUTES).default(MAX_EMERGENCY_MINUTES),
      }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'policies:write');
      requireActivator(a);
      await endLapsedEmergency(app.deps, a.tenantId, req.params.id!);
      const before = await load(a.tenantId, req.params.id!);
      if (!before.emergency_eligible)
        throw new AppError(
          'CONFLICT',
          `${before.name} is not eligible for emergency mode. A super admin marks critical apps as eligible ahead of time.`,
        );
      const r = await db.one<Row>(
        `UPDATE applications SET emergency_until = GREATEST(CASE WHEN emergency_until > now() THEN emergency_until END, now() + make_interval(mins => $3)), emergency_started_at = now(), emergency_reason = $4, emergency_started_by = $5, updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND emergency_eligible AND deleted_at IS NULL RETURNING ${COLS}`,
        [a.tenantId, before.id, body.minutes, body.reason, a.email],
      );
      if (!r) throw new AppError('CONFLICT', `${before.name} is no longer eligible for emergency mode.`);
      const extended = emergencyActive(before);
      await audit.record({
        ...auditBase(req),
        action: extended ? 'app.emergency_mode_extended' : 'app.emergency_mode_started',
        result: 'success',
        target: { type: 'application', id: r.id, label: r.name },
        reason: body.reason,
        details: { minutes: body.minutes, until: r.emergency_until, breakGlassSession: !!a.breakGlass },
      });
      await refreshGauge();
      return emergencyView(r);
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/apps/:id/emergency',
      summary: 'End emergency mode now',
      tag: 'Emergency access',
      permission: 'policies:write',
    },
    async (req) => {
      const a = requirePerm(req, 'policies:write');
      await endLapsedEmergency(app.deps, a.tenantId, req.params.id!);
      const before = await load(a.tenantId, req.params.id!);
      if (!emergencyActive(before)) return emergencyView(before); // nothing to end
      const r = await db.one<Row>(
        `UPDATE applications SET emergency_until = NULL, emergency_reason = NULL, emergency_started_at = NULL, emergency_started_by = NULL, updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING ${COLS}`,
        [a.tenantId, before.id],
      );
      await audit.record({
        ...auditBase(req),
        action: 'app.emergency_mode_ended',
        result: 'success',
        target: { type: 'application', id: before.id, label: before.name },
        reason: 'Ended by an administrator',
        details: { startedAt: before.emergency_started_at, startedBy: before.emergency_started_by },
      });
      await refreshGauge();
      return emergencyView(r!);
    },
  );
}
