import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { applyPack, SECURITY_PACKS, type PackSettings } from '@dnb/policy';
import type { Sensitivity } from '@dnb/shared';
import type { Db } from '../db/index.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, denyInEmergencySession, requirePerm, route } from '../lib/http.ts';
import { securityScore } from '../services/securityScore.ts';
import { buildReport, DEFAULT_REPORT_SCHEDULE, reportSchedule, sendReport } from '../services/securityReport.ts';
import { getSettings, seesInstallation } from '../services/tenant.ts';

/** Who would feel a pack at once: sign-in and device requirements that people of this organization don't meet yet. */
async function packWarnings(db: Db, tenantId: string, next: PackSettings, current: PackSettings): Promise<string[]> {
  const out: string[] = [];
  const tiers = await db.query<{ sensitivity: Sensitivity; n: number }>(`SELECT sensitivity, count(*)::int AS n FROM applications WHERE tenant_id = $1 AND status = 'published' AND deleted_at IS NULL GROUP BY sensitivity`, [tenantId]);
  const people = `FROM users u WHERE u.tenant_id = $1 AND u.deleted_at IS NULL AND u.kind = 'person' AND u.status = 'active'`;
  for (const { sensitivity: tier, n } of tiers) {
    const g = next.guardrails[tier]; const was = current.enforceGuardrails ? current.guardrails[tier] : undefined;
    if (g?.minAuthStrength === 'phishing_resistant' && was?.minAuthStrength !== 'phishing_resistant') {
      const k = (await db.one<{ n: number }>(`SELECT count(*)::int AS n ${people} AND NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)`, [tenantId]))!.n;
      if (k) out.push(`${n} ${tier} app${n === 1 ? '' : 's'} will need a passkey or security key, and ${k} ${k === 1 ? 'person has' : 'people have'} none yet.`);
    }
    if (g?.minAuthStrength === 'mfa' && !['mfa', 'phishing_resistant'].includes(was?.minAuthStrength ?? 'none')) {
      const k = (await db.one<{ n: number }>(`SELECT count(*)::int AS n ${people} AND NOT u.mfa_enrolled AND u.idp_id IS NULL AND NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)`, [tenantId]))!.n;
      if (k) out.push(`${n} ${tier} app${n === 1 ? '' : 's'} will need a second factor, and ${k} ${k === 1 ? 'person has' : 'people have'} none yet. They can't add one alone: send them a setup link first (Users → the person → MFA setup link).`);
    }
    if (g?.requireManagedDevice && !was?.requireManagedDevice) {
      const k = (await db.one<{ n: number }>(`SELECT count(*)::int AS n ${people} AND NOT EXISTS (SELECT 1 FROM devices dv WHERE dv.user_id = u.id AND dv.managed AND dv.deleted_at IS NULL AND dv.lost_at IS NULL)`, [tenantId]))!.n;
      if (k) out.push(`${n} ${tier} app${n === 1 ? '' : 's'} will need a company-managed device, and ${k} ${k === 1 ? 'person has' : 'people have'} none registered.`);
    }
  }
  return out;
}

const packSettings = async (db: Db, tenantId: string): Promise<PackSettings> => {
  const s = await getSettings(db, tenantId);
  return { enforceGuardrails: s.enforceGuardrails, guardrails: s.guardrails, recoveryCooloffHours: s.recoveryCooloffHours, deeper: s.posture.deeper! };
};

export default async function securityRoutes(app: FastifyInstance) {
  const d = app.deps; const { db, audit } = d;

  route(app, { method: 'GET', url: '/api/security/score', summary: 'The organization\'s security score, with each check and the next step', tag: 'Security score', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    return securityScore(d, a.tenantId, { installation: await seesInstallation(db, d.config.operatorTenant, a) });
  });

  route(app, { method: 'GET', url: '/api/security/packs', summary: 'Security packs, each with what it would change here', tag: 'Security score', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const current = await packSettings(db, a.tenantId);
    const items = [];
    for (const p of SECURITY_PACKS) {
      const { next, changes } = applyPack(current, p);
      items.push({ id: p.id, name: p.name, description: p.description, recommendedFor: p.recommendedFor, changes, applied: changes.length === 0, warnings: changes.length ? await packWarnings(db, a.tenantId, next, current) : [] });
    }
    return { items };
  });

  route(app, { method: 'POST', url: '/api/security/packs/:id/apply', summary: 'Apply a security pack (only ever makes settings stricter)', tag: 'Security score', permission: 'settings:write' }, async (req) => {
    const a = requirePerm(req, 'settings:write'); denyInEmergencySession(a, 'applying a security pack');
    const pack = SECURITY_PACKS.find((p) => p.id === req.params.id);
    if (!pack) throw notFound('Security pack');
    const current = await packSettings(db, a.tenantId);
    const { next, changes } = applyPack(current, pack);
    if (!changes.length) return { ok: true, changes };
    const deeperChanged = changes.some((c) => c.setting.startsWith('Device check:'));
    // Agents need a check-in or two before they can answer a check that was just raised (same as Settings).
    const posture = { ...(await getSettings(db, a.tenantId)).posture, deeper: deeperChanged ? { ...next.deeper, since: new Date().toISOString() } : current.deeper };
    await db.query(`UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || $2::jsonb, updated_at = now() WHERE id = $1`,
      [a.tenantId, JSON.stringify({ enforceGuardrails: true, guardrails: next.guardrails, recoveryCooloffHours: next.recoveryCooloffHours, posture })]);
    await audit.record({ ...auditBase(req), action: 'security.pack_applied', result: 'success', target: { type: 'tenant', id: a.tenantId, label: pack.name }, details: { pack: pack.id, changes } });
    return { ok: true, changes };
  });

  // ---- The weekly report -------------------------------------------------------------------------
  const schedule = z.object({ enabled: z.boolean(), weekday: z.number().int().min(0).max(6), hourUtc: z.number().int().min(0).max(23) }).strict();
  route(app, { method: 'GET', url: '/api/security/reports', summary: 'The weekly report\'s schedule (UTC) and past reports', tag: 'Security score', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const rows = await db.query<{ id: string; period_start: Date; period_end: Date; created_at: Date; recipients: number; error: string | null; score: number | null }>(
      `SELECT id, period_start, period_end, created_at, recipients, error, (report->'score'->>'score')::int AS score FROM security_reports WHERE tenant_id = $1 ORDER BY period_end DESC LIMIT 12`, [a.tenantId]);
    const email = !!await db.one(`SELECT 1 FROM email_settings WHERE tenant_id = $1`, [a.tenantId]);
    return { schedule: await reportSchedule(db, a.tenantId), emailConfigured: email,
      items: rows.map((r) => ({ id: r.id, periodStart: new Date(r.period_start).toISOString(), periodEnd: new Date(r.period_end).toISOString(), sentAt: new Date(r.created_at).toISOString(), recipients: r.recipients, error: r.error, score: r.score })) };
  });
  route(app, { method: 'PUT', url: '/api/security/reports/schedule', summary: 'Set when the weekly report goes out (weekday 0 = Sunday, hour in UTC)', tag: 'Security score', permission: 'settings:write', body: schedule }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'settings:write');
    const before = await reportSchedule(db, a.tenantId);
    await db.query(`UPDATE tenants SET settings = COALESCE(settings, '{}'::jsonb) || jsonb_build_object('securityReport', $2::jsonb), updated_at = now() WHERE id = $1`, [a.tenantId, JSON.stringify({ ...body, changedAt: new Date().toISOString() })]);
    await audit.record({ ...auditBase(req), action: 'admin.setting_changed', result: 'success', target: { type: 'tenant', id: a.tenantId, label: 'Weekly security report' }, details: { changes: { securityReport: body }, before: { securityReport: before } } });
    return { ok: true, schedule: { ...DEFAULT_REPORT_SCHEDULE, ...body } };
  });
  route(app, { method: 'GET', url: '/api/security/reports/preview', summary: 'This week\'s report so far (not kept, not sent)', tag: 'Security score', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    return buildReport(d, a.tenantId, new Date(), { installation: await seesInstallation(db, d.config.operatorTenant, a) });
  });
  route(app, { method: 'GET', url: '/api/security/reports/:id', summary: 'One past report', tag: 'Security score', permission: 'settings:read' }, async (req) => {
    const a = requirePerm(req, 'settings:read');
    const r = await db.one<{ report: unknown }>(`SELECT report FROM security_reports WHERE tenant_id = $1 AND id = $2`, [a.tenantId, req.params.id]);
    if (!r) throw notFound('Report');
    return r.report;
  });
  route(app, { method: 'POST', url: '/api/security/reports/send-now', summary: 'Send the report for the last 7 days now, to the administrators', tag: 'Security score', permission: 'settings:write' }, async (req) => {
    const a = requirePerm(req, 'settings:write');
    if (!d.limiter.take(`report-now:${a.tenantId}`, 3)) throw new AppError('RATE_LIMITED', 'The report was just sent. Wait a minute.');
    const end = new Date(Math.floor(Date.now() / 60_000) * 60_000);
    const r = await sendReport(d, a.tenantId, end, { force: true });
    await d.audit.record({ ...auditBase(req), action: 'security.report_requested', result: r?.error ? 'failure' : 'success', target: { type: 'tenant', id: a.tenantId }, reason: r?.error ?? undefined });
    return { ok: !r?.error, ...r };
  });
}
