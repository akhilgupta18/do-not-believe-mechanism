import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { DEVICE_COOKIE } from '../app.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requireAuth, requirePerm, route } from '../lib/http.ts';
import { recomputePosture } from '../services/posture.ts';
import type { DeviceRow } from '../services/context.ts';

const OS = ['macos', 'windows', 'linux', 'ios', 'android', 'chromeos', 'unknown'] as const;
const facts = z.object({
  osType: z.enum(OS),
  osVersion: z.string().trim().regex(/^[0-9][0-9A-Za-z.\-]{0,30}$/, 'Use a version like 14.5 or 10.0.22631'),
  diskEncrypted: z.boolean(),
  edrRunning: z.boolean(),
  firewallEnabled: z.boolean().default(false),
});

export default async function deviceRoutes(app: FastifyInstance) {
  const { db, audit, metrics, config } = app.deps;

  // ---- Admin ------------------------------------------------------------------------------------
  route(app, {
    method: 'GET', url: '/api/devices', summary: 'Device inventory with posture', tag: 'Devices', permission: 'devices:read',
    query: z.object({ posture: z.enum(['healthy', 'warning', 'blocked', 'unknown']).optional(), q: z.string().max(100).optional(), managed: z.enum(['true', 'false']).optional() }),
  }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'devices:read');
    const rows = await db.query(
      `SELECT d.id, d.name, d.ownership, d.managed, d.os_type, d.os_version, d.disk_encrypted, d.edr_running, d.firewall_enabled, d.posture_status, d.failed_checks,
              d.last_checkin_at, d.created_at, d.cert_fingerprint, u.id AS user_id, u.email AS user_email, u.display_name AS user_name
         FROM devices d JOIN users u ON u.id = d.user_id
        WHERE d.tenant_id = $1 AND d.deleted_at IS NULL AND ($2::text IS NULL OR d.posture_status = $2)
          AND ($3::text IS NULL OR lower(d.name) LIKE $3 OR lower(u.email) LIKE $3) AND ($4::boolean IS NULL OR d.managed = $4)
        ORDER BY d.last_checkin_at DESC NULLS LAST`,
      [a.tenantId, query.posture ?? null, query.q ? `%${query.q.toLowerCase()}%` : null, query.managed ? query.managed === 'true' : null]);
    const summary = await db.query<{ posture_status: string; n: number }>(`SELECT posture_status, count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY posture_status`, [a.tenantId]);
    return { items: rows, summary: Object.fromEntries(summary.map((s) => [s.posture_status, s.n])) };
  });

  route(app, { method: 'GET', url: '/api/devices/:id', summary: 'Device detail with posture history', tag: 'Devices', permission: 'devices:read' }, async (req) => {
    const a = requirePerm(req, 'devices:read');
    const dv = await db.one(`SELECT d.*, u.email AS user_email, u.display_name AS user_name FROM devices d JOIN users u ON u.id = d.user_id WHERE d.tenant_id = $1 AND d.id = $2 AND d.deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!dv) throw notFound('Device');
    delete (dv as Record<string, unknown>).token_hash;
    const history = await db.query(`SELECT id, status, checks, created_at FROM device_posture_checks WHERE device_id = $1 ORDER BY created_at DESC LIMIT 20`, [req.params.id]);
    return { ...dv, history };
  });

  route(app, { method: 'PATCH', url: '/api/devices/:id', summary: 'Mark a device managed/unmanaged or change ownership (MDM attestation)', tag: 'Devices', permission: 'devices:write', body: z.object({ managed: z.boolean().optional(), ownership: z.enum(['corporate', 'personal']).optional() }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'devices:write');
    const dv = await db.one<{ name: string; managed: boolean }>(`UPDATE devices SET managed = COALESCE($3, managed), ownership = COALESCE($4, ownership), updated_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name, managed`, [a.tenantId, req.params.id, body.managed ?? null, body.ownership ?? null]);
    if (!dv) throw notFound('Device');
    await audit.record({ ...auditBase(req), action: 'device.updated', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id, details: body });
    const posture = await recomputePosture(db, audit, metrics, a.tenantId, req.params.id!, req.id);
    return { ok: true, posture };
  });

  route(app, { method: 'POST', url: '/api/devices/:id/recheck', summary: 'Re-evaluate posture against the current profile', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    const r = await recomputePosture(db, audit, metrics, a.tenantId, req.params.id!, req.id);
    if (!r) throw notFound('Device');
    return r;
  });

  route(app, { method: 'DELETE', url: '/api/devices/:id', summary: 'Revoke a device (its credential stops working immediately)', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    const dv = await db.one<{ name: string }>(`UPDATE devices SET deleted_at = now(), token_hash = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!dv) throw notFound('Device');
    await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'device revoked' WHERE device_id = $1 AND terminated_at IS NULL`, [req.params.id, a.userId]);
    await audit.record({ ...auditBase(req), action: 'device.revoked', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id });
    return { ok: true };
  });

  // ---- End user: register this device ------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/portal/devices', summary: 'My registered devices', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const current = req.cookies[DEVICE_COOKIE] ? sha256(req.cookies[DEVICE_COOKIE]!) : '';
    const rows = await db.query<DeviceRow & { token_hash: string | null }>(`SELECT * FROM devices WHERE user_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC`, [a.userId]);
    return { items: rows.map(({ token_hash, ...r }) => ({ ...r, current: !!token_hash && token_hash === current })) };
  });

  route(app, {
    method: 'POST', url: '/api/portal/devices', summary: 'Register the current device', tag: 'Portal',
    body: facts.extend({ name: z.string().trim().min(1).max(80), ownership: z.enum(['corporate', 'personal']).default('corporate'), managed: z.boolean().optional() }),
  }, async (req, reply, { body }) => {
    const a = requireAuth(req);
    const count = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND deleted_at IS NULL`, [a.userId]);
    if ((count?.n ?? 0) >= 10) throw new AppError('CONFLICT', 'You have reached the limit of 10 devices. Remove an old device first.');
    const id = newId('dev');
    const token = newToken('ztdev');
    // Managed status is an MDM/admin attestation. Users cannot self-attest outside the demo simulator.
    const managed = config.demoMode ? !!body.managed : false;
    await db.query(`INSERT INTO devices (id, tenant_id, user_id, name, ownership, managed, os_type, os_version, disk_encrypted, edr_running, firewall_enabled, token_hash, cert_fingerprint, last_checkin_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13, now())`,
      [id, a.tenantId, a.userId, body.name, body.ownership, managed, body.osType, body.osVersion, body.diskEncrypted, body.edrRunning, body.firewallEnabled, sha256(token), `placeholder:${sha256(id).slice(0, 40)}`]);
    await audit.record({ ...auditBase(req), action: 'device.registered', result: 'success', target: { type: 'device', id, label: body.name }, deviceId: id, details: { osType: body.osType, osVersion: body.osVersion, managedClaim: body.managed, managed } });
    const posture = await recomputePosture(db, audit, metrics, a.tenantId, id, req.id);
    reply.setCookie(DEVICE_COOKIE, token, { path: '/', httpOnly: true, sameSite: 'lax', secure: config.publicUrl.startsWith('https://'), maxAge: 365 * 24 * 3600 });
    reply.status(201);
    return { id, posture, agentToken: token, note: 'Store agentToken in the device agent; it is shown once.' };
  });

  route(app, { method: 'POST', url: '/api/portal/devices/:id/checkin', summary: 'Report fresh device facts (device agent simulator)', tag: 'Portal', body: facts.extend({ managed: z.boolean().optional() }) }, async (req, _r, { body }) => {
    const a = requireAuth(req);
    const dv = await db.one<{ id: string }>(`SELECT id FROM devices WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, [req.params.id, a.userId]);
    if (!dv) throw notFound('Device');
    await checkin(dv.id, body, config.demoMode ? body.managed : undefined);
    return recomputePosture(db, audit, metrics, a.tenantId, dv.id, req.id);
  });

  route(app, { method: 'DELETE', url: '/api/portal/devices/:id', summary: 'Remove one of my devices', tag: 'Portal' }, async (req, reply) => {
    const a = requireAuth(req);
    const dv = await db.one<{ name: string }>(`UPDATE devices SET deleted_at = now(), token_hash = NULL WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL RETURNING name`, [req.params.id, a.userId]);
    if (!dv) throw notFound('Device');
    reply.clearCookie(DEVICE_COOKIE, { path: '/' });
    await audit.record({ ...auditBase(req), action: 'device.removed', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id });
    return { ok: true };
  });

  // ---- Device agent API (bearer token issued at registration) -----------------------------------
  const deviceAuth = async (req: FastifyRequest) => {
    const h = req.headers.authorization;
    const tok = h?.startsWith('Bearer ') ? h.slice(7) : '';
    const dv = tok ? await db.one<{ id: string; tenant_id: string }>(`SELECT id, tenant_id FROM devices WHERE token_hash = $1 AND deleted_at IS NULL`, [sha256(tok)]) : undefined;
    if (!dv) throw new AppError('UNAUTHENTICATED', 'Device credential is invalid or revoked.');
    return dv;
  };
  const checkin = async (id: string, f: z.infer<typeof facts>, managed?: boolean) => {
    await db.query(`UPDATE devices SET os_type = $2, os_version = $3, disk_encrypted = $4, edr_running = $5, firewall_enabled = $6, managed = COALESCE($7, managed), last_checkin_at = now(), updated_at = now() WHERE id = $1`,
      [id, f.osType, f.osVersion, f.diskEncrypted, f.edrRunning, f.firewallEnabled, managed ?? null]);
  };
  route(app, { method: 'POST', url: '/api/device-agent/checkin', summary: 'Device agent posture check-in', tag: 'Device agent', auth: 'device', body: facts }, async (req, _r, { body }) => {
    const dv = await deviceAuth(req);
    await checkin(dv.id, body);
    return recomputePosture(db, audit, metrics, dv.tenant_id, dv.id, req.id);
  });
}
