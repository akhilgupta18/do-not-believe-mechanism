import type { FastifyInstance, FastifyRequest } from 'fastify';
import { scopeToTenant } from '../db/scope.ts';
import { assertQuota, getSettings } from '../services/tenant.ts';
import { onlyAskedSoftware, SHA256, SOFTWARE_NAME, softwareRules, STARTUP_KINDS, wantedChecks, withSince, type DeviceHealth } from '@dnb/policy';
import { z } from 'zod';
import { DEVICE_COOKIE, clearOpts } from '../app.ts';
import { CONNECT_CHALLENGE, CONNECT_VERIFIER, connectChallenge, connectCode, newId, newToken, normalizeConnectCode, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, denyInEmergencySession, once, requireAuth, requirePerm, route, likeParam, safeName, safeText, provedFactor } from '../lib/http.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { approvalKeys, approvalsVersion, badFileHashes, badFilesVersion, onlyListed, recordDetections, type DetectionMemory } from '../services/detections.ts';
import { recomputePosture } from '../services/posture.ts';
import { forgetBrowsers } from '../services/signInBrowsers.ts';
import { assertCanManage } from './recovery.ts';
import { getCa, issueDeviceCert, parseForwardedCert, provenRenewal, validateCsr, verifyPresented } from '../services/deviceCa.ts';
import type { DeviceRow } from '../services/context.ts';

const OS = ['macos', 'windows', 'linux', 'ios', 'android', 'chromeos', 'unknown'] as const;
const facts = z.object({
  osType: z.enum(OS),
  osVersion: z.string().trim().regex(/^[0-9][0-9A-Za-z.\-]{0,30}$/, 'Use a version like 14.5 or 10.0.22631'),
  diskEncrypted: z.boolean(),
  edrRunning: z.boolean(),
  firewallEnabled: z.boolean().default(false),
});

const note = safeText(200).optional();
const softwareNames = z.array(z.string().regex(SOFTWARE_NAME)).max(50);
/** Answers of the agent to the deeper checks. Waiting times (`since`) are the server's own: an agent can't send them. */
const healthSchema = z.object({
  securityUpdates: z.object({ pending: z.number().int().min(0).max(100_000).nullable(), note }).optional(),
  restart: z.object({ needed: z.boolean().nullable(), note }).optional(),
  screenLock: z.object({ locks: z.boolean().nullable(), afterMinutes: z.number().int().min(0).max(1_000_000).optional(), note }).optional(),
  localAdmins: z.object({ accounts: z.array(z.object({ name: safeName(64), via: safeName(64) })).max(500).nullable(), note }).optional(),
  appProtection: z.object({ on: z.boolean().nullable(), note }).optional(),
  secureBoot: z.object({ on: z.boolean().nullable(), note }).optional(),
  requiredSoftware: z.object({ checked: softwareNames, missing: softwareNames.nullable(), note }).optional(),
  forbiddenSoftware: z.object({ checked: softwareNames, found: z.array(z.object({ name: z.string().regex(SOFTWARE_NAME), via: z.enum(['package', 'snap', 'Flatpak app', 'running program']) })).max(50).nullable(), note }).optional(),
  knownBadFiles: z.object({ found: z.array(z.object({ sha256: z.string().regex(SHA256), path: safeName(200) })).max(50).nullable(), unfinished: z.literal(true).optional(), note }).optional(),
  startupEntries: z.object({ added: z.array(z.object({ kind: z.enum(STARTUP_KINDS), path: safeName(200), sha256: z.string().regex(SHA256), changed: z.boolean().optional(), runs: safeName(200).optional() })).max(100).nullable(), more: z.number().int().min(0).max(1_000_000).optional(), baselineAt: z.iso.datetime().optional(), note }).optional(),
});

export default async function deviceRoutes(app: FastifyInstance) {
  const { db, audit, metrics, config } = app.deps;

  // ---- Admin ------------------------------------------------------------------------------------
  route(app, {
    method: 'GET', url: '/api/devices', summary: 'Device inventory with posture', tag: 'Devices', permission: 'devices:read',
    query: z.object({ posture: z.enum(['healthy', 'warning', 'blocked', 'unknown']).optional(), q: z.string().max(100).optional(), managed: z.enum(['true', 'false']).optional(), limit: z.coerce.number().int().min(1).max(500).default(500), offset: z.coerce.number().int().min(0).default(0) }),
  }, async (req, _r, { query }) => {
    const a = requirePerm(req, 'devices:read');
    const rows = await db.query<Record<string, unknown> & { total: number }>(
      `SELECT d.id, d.name, d.ownership, d.managed, d.os_type, d.os_version, d.disk_encrypted, d.edr_running, d.firewall_enabled, d.posture_status, d.failed_checks, d.lost_at,
              d.last_checkin_at, d.created_at, d.cert_fingerprint, count(*) OVER ()::int AS total, u.id AS user_id, u.email AS user_email, u.display_name AS user_name
         FROM devices d JOIN users u ON u.id = d.user_id
        WHERE d.tenant_id = $1 AND d.deleted_at IS NULL AND ($2::text IS NULL OR d.posture_status = $2)
          AND ($3::text IS NULL OR lower(d.name) LIKE $3 OR lower(u.email) LIKE $3 OR lower(u.display_name) LIKE $3) AND ($4::boolean IS NULL OR d.managed = $4)
        ORDER BY d.last_checkin_at DESC NULLS LAST, d.id LIMIT $5 OFFSET $6`,
      [a.tenantId, query.posture ?? null, likeParam(query.q), query.managed ? query.managed === 'true' : null, query.limit, query.offset]);
    const summary = await db.query<{ posture_status: string; n: number }>(`SELECT posture_status, count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY posture_status`, [a.tenantId]);
    // Past the end there is no row to read the total from; one is enough for the page to step back.
    return { items: rows.map(({ total: _t, ...r }) => r), total: rows[0]?.total ?? (query.offset ? 1 : 0), summary: Object.fromEntries(summary.map((s) => [s.posture_status, s.n])) };
  });

  route(app, { method: 'GET', url: '/api/devices/:id', summary: 'Device detail with posture history', tag: 'Devices', permission: 'devices:read' }, async (req) => {
    const a = requirePerm(req, 'devices:read');
    const dv = await db.one(`SELECT d.*, u.email AS user_email, u.display_name AS user_name FROM devices d JOIN users u ON u.id = d.user_id WHERE d.tenant_id = $1 AND d.id = $2 AND d.deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!dv) throw notFound('Device');
    // Credential hashes never leave the server (agent token, browser binding).
    delete (dv as Record<string, unknown>).token_hash; delete (dv as Record<string, unknown>).browser_token_hashes;
    delete (dv as Record<string, unknown>).detection_memory;      // the server's own bookkeeping
    const history = await db.query(`SELECT id, status, checks, created_at FROM device_posture_checks WHERE device_id = $1 ORDER BY created_at DESC LIMIT 20`, [req.params.id]);
    return { ...dv, history };
  });

  route(app, { method: 'PATCH', url: '/api/devices/:id', summary: 'Mark a device managed/unmanaged, change ownership, or bind its MDM serial number (admin attestation)', tag: 'Devices', permission: 'devices:write', body: z.object({ managed: z.boolean().optional(), ownership: z.enum(['corporate', 'personal']).optional(), mdmSerial: safeName(100).nullable().optional() }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'devices:write');
    // "Managed" opens apps, and an MDM's word about that serial number does later: both outlast the session that said so.
    if (body.managed || body.mdmSerial) { denyInEmergencySession(a, 'mark devices as managed'); requireRecentStrongAuth(a, 'marking a device as managed'); }
    if (body.mdmSerial && await db.one(`SELECT 1 FROM devices WHERE tenant_id = $1 AND lower(mdm_serial) = lower($2) AND id <> $3 AND deleted_at IS NULL`, [a.tenantId, body.mdmSerial, req.params.id])) {
      throw new AppError('CONFLICT', 'Another device is already bound to this MDM serial number.');
    }
    const dv = await db.one<{ name: string; managed: boolean }>(`UPDATE devices SET managed = COALESCE($3, managed), ownership = COALESCE($4, ownership),
        mdm_serial = CASE WHEN $5::boolean THEN $6 ELSE mdm_serial END, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name, managed`,
      [a.tenantId, req.params.id, body.managed ?? null, body.ownership ?? null, body.mdmSerial !== undefined, body.mdmSerial ?? null]);
    if (!dv) throw notFound('Device');
    await audit.record({ ...auditBase(req), action: 'device.updated', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id, details: body });
    const posture = await recomputePosture(db, audit, metrics, a.tenantId, req.params.id!, req.id);
    return { ok: true, posture };
  });

  route(app, { method: 'POST', url: '/api/devices/:id/recheck', summary: 'Re-evaluate posture against the current profile', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    const r = await recomputePosture(db, audit, metrics, a.tenantId, req.params.id!, req.id);
    if (!r) throw notFound('Device');
    await audit.record({ ...auditBase(req), action: 'device.rechecked', result: 'info', target: { type: 'device', id: req.params.id }, deviceId: req.params.id, details: { status: (r as { status?: string }).status } });
    return r;
  });

  route(app, { method: 'DELETE', url: '/api/devices/:id', summary: 'Revoke a device (its credential stops working immediately)', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    const dv = await db.one<{ name: string }>(`UPDATE devices SET deleted_at = now(), token_hash = NULL, browser_token_hashes = '{}' WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!dv) throw notFound('Device');
    await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'device revoked' WHERE device_id = $1 AND terminated_at IS NULL`, [req.params.id, a.userId]);
    await audit.record({ ...auditBase(req), action: 'device.revoked', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id });
    return { ok: true };
  });

  /**
   * Lost or stolen: in one step the device can never be used again (certificate, agent credential, browser
   * binding, claim links), its access sessions end, and so do its owner's sign-ins (we can't tell which of
   * them ran on that laptop), except the one reporting it. It stays listed, marked lost, for the record.
   */
  const reportLost = async (req: FastifyRequest, o: { tenantId: string; deviceId: string; ownerOnly?: string; actorId: string; keepSessionId?: string }) => {
    const dv = await db.one<{ name: string; user_id: string; cert_serial: string | null }>(
      `UPDATE devices SET lost_at = now(), cert_fingerprint = NULL, prev_cert_fingerprint = NULL, prev_cert_valid_until = NULL, cert_not_after = NULL, cert_last_seen_at = NULL, cert_proved_at = NULL,
                          token_hash = NULL, browser_token_hashes = '{}', updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND lost_at IS NULL${o.ownerOnly ? ' AND user_id = $3' : ''} RETURNING name, user_id, cert_serial`,
      o.ownerOnly ? [o.tenantId, o.deviceId, o.ownerOnly] : [o.tenantId, o.deviceId]);
    if (!dv) throw notFound('Device');
    await db.query(`UPDATE device_enrollments SET claim_token_hash = NULL WHERE device_id = $1`, [o.deviceId]);
    const ended = await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'device reported lost' WHERE device_id = $1 AND terminated_at IS NULL RETURNING id`, [o.deviceId, o.actorId]);
    const signedOut = await db.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL AND id IS DISTINCT FROM $2 RETURNING id`, [dv.user_id, o.keepSessionId ?? null]);
    // Its browsers are strangers again (password-guessing counts, sign-in queue), as after "Revoke sessions".
    await forgetBrowsers(db, dv.user_id);
    const owner = await db.one<{ email: string }>(`SELECT email FROM users WHERE id = $1`, [dv.user_id]);
    await audit.record({ ...auditBase(req), action: 'device.reported_lost', result: 'success', target: { type: 'device', id: o.deviceId, label: `${dv.name} (${owner?.email ?? dv.user_id})` }, deviceId: o.deviceId,
      details: { owner: dv.user_id, certificateSerial: dv.cert_serial, accessSessionsEnded: ended.length, signInsEnded: signedOut.length, byOwner: !!o.ownerOnly } });
    await recomputePosture(db, audit, metrics, o.tenantId, o.deviceId, req.id);
    return { ok: true, accessSessionsEnded: ended.length, signInsEnded: signedOut.length };
  };
  route(app, { method: 'POST', url: '/api/devices/:id/report-lost', summary: 'Report a device lost or stolen: it can never be used again, and its owner is signed out everywhere', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    // It signs the owner out everywhere: the same rule as revoking their sessions (only super admins act on super admins).
    const owner = await db.one<{ user_id: string }>(`SELECT user_id FROM devices WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!owner) throw notFound('Device');
    await assertCanManage(db, a, owner.user_id);
    return reportLost(req, { tenantId: a.tenantId, deviceId: req.params.id!, actorId: a.userId, keepSessionId: owner.user_id === a.userId ? a.sessionId : undefined });
  });
  route(app, { method: 'POST', url: '/api/portal/devices/:id/report-lost', summary: 'My device was lost or stolen: block it, and sign me out everywhere else', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    // It signs the person out everywhere else, including their MFA sign-ins: a password alone must not be enough
    // (that would also remove the approval step of a recovery). People who have no factor sign in with a password.
    if (!provedFactor(a)) {
      const f = await db.one<{ mfa_enrolled: boolean; passkeys: number }>(`SELECT mfa_enrolled, (SELECT count(*)::int FROM webauthn_credentials w WHERE w.user_id = users.id) AS passkeys FROM users WHERE id = $1`, [a.userId]);
      if (f?.mfa_enrolled || (f?.passkeys ?? 0) > 0) throw new AppError('FORBIDDEN', 'Sign in with your authenticator app or passkey to report a device lost, or ask your IT team.', { reason: 'MFA_SESSION_REQUIRED' });
    }
    return reportLost(req, { tenantId: a.tenantId, deviceId: req.params.id!, ownerOnly: a.userId, actorId: a.userId, keepSessionId: a.sessionId });
  });

  // ---- End user: register this device ------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/portal/devices', summary: 'My registered devices', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const current = req.cookies[DEVICE_COOKIE] ? sha256(req.cookies[DEVICE_COOKIE]!) : '';
    const rows = await db.query<DeviceRow & { token_hash: string | null; browser_token_hashes: string[]; detection_memory: unknown }>(`SELECT * FROM devices WHERE user_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC`, [a.userId]);
    return { items: rows.map(({ token_hash: _t, detection_memory: _m, browser_token_hashes, ...r }) => ({ ...r, current: browser_token_hashes.includes(current) })) };
  });

  route(app, {
    method: 'POST', url: '/api/portal/devices', summary: 'Register the current device', tag: 'Portal',
    body: facts.extend({ name: safeName(80), ownership: z.enum(['corporate', 'personal']).default('corporate'), managed: z.boolean().optional() }),
  }, async (req, reply, { body }) => {
    const a = requireAuth(req);
    // Real devices are enrolled by the device agent (enrollment code + claim link). Registering from
    // the browser would let anyone report healthy facts with curl, so it exists only in the demo.
    if (!config.demoMode) throw new AppError('FORBIDDEN', 'Install the device agent to register this computer (My device → Install the device agent).');
    const count = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND deleted_at IS NULL AND lost_at IS NULL`, [a.userId]);
    if ((count?.n ?? 0) >= 10) throw new AppError('CONFLICT', 'You have reached the limit of 10 devices. Remove an old device first.');
    await assertQuota(db, a.tenantId, 'devices');
    const id = newId('dev');
    const token = newToken('dnbdev'); const browser = newToken('dnbdev');
    // Managed status is an MDM/admin attestation, and security facts come from the device agent.
    // Outside the demo simulator, browser-submitted facts are not trusted: the device starts with
    // no attested controls (posture "blocked") until the agent checks in with its token.
    const managed = config.demoMode ? !!body.managed : false;
    if (!config.demoMode) { body.diskEncrypted = false; body.edrRunning = false; body.firewallEnabled = false; }
    await db.query(`INSERT INTO devices (id, tenant_id, user_id, name, ownership, managed, os_type, os_version, agent_os_version, disk_encrypted, edr_running, agent_disk_encrypted, agent_edr_running, firewall_enabled, token_hash, browser_token_hashes, cert_fingerprint, last_checkin_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$8,$9,$10,$9,$10,$11,$12,ARRAY[$13::text],$14, now())`,
      [id, a.tenantId, a.userId, body.name, body.ownership, managed, body.osType, body.osVersion, body.diskEncrypted, body.edrRunning, body.firewallEnabled, sha256(token), sha256(browser), null]);
    await audit.record({ ...auditBase(req), action: 'device.registered', result: 'success', target: { type: 'device', id, label: body.name }, deviceId: id, details: { osType: body.osType, osVersion: body.osVersion, managedClaim: body.managed, managed } });
    const posture = await recomputePosture(db, audit, metrics, a.tenantId, id, req.id);
    reply.setCookie(DEVICE_COOKIE, browser, { path: '/', httpOnly: true, sameSite: 'lax', secure: config.publicUrl.startsWith('https://'), maxAge: 365 * 24 * 3600 });
    reply.status(201);
    return { id, posture, agentToken: token, note: 'Store agentToken in the device agent; it is shown once.' };
  });

  route(app, { method: 'POST', url: '/api/portal/devices/:id/checkin', summary: 'DEMO ONLY: report device facts from the browser (device agent simulator)', tag: 'Portal', body: facts.extend({ managed: z.boolean().optional() }) }, async (req, _r, { body }) => {
    const a = requireAuth(req);
    if (!config.demoMode) throw new AppError('FORBIDDEN', 'Device posture is reported by the device agent, not the browser. Re-run the check from the agent.');
    const dv = await db.one<{ id: string }>(`SELECT id FROM devices WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, [req.params.id, a.userId]);
    if (!dv) throw notFound('Device');
    await checkin(dv.id, body, config.demoMode ? body.managed : undefined);
    return recomputePosture(db, audit, metrics, a.tenantId, dv.id, req.id);
  });

  route(app, { method: 'DELETE', url: '/api/portal/devices/:id', summary: 'Remove one of my devices', tag: 'Portal' }, async (req, reply) => {
    const a = requireAuth(req);
    if (await db.one(`SELECT 1 FROM devices WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL AND lost_at IS NOT NULL`, [req.params.id, a.userId])) {
      throw new AppError('CONFLICT', 'A device reported lost or stolen stays on record. Ask your IT team if it should be deleted.');
    }
    const before = await db.one<{ browser_token_hashes: string[] }>(`SELECT browser_token_hashes FROM devices WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, [req.params.id, a.userId]);
    const dv = await db.one<{ name: string }>(`UPDATE devices SET deleted_at = now(), token_hash = NULL, browser_token_hashes = '{}' WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL RETURNING name`, [req.params.id, a.userId]);
    if (!dv) throw notFound('Device');
    // Only forget this browser's device credential if *this* browser's device was removed.
    const mine = req.cookies[DEVICE_COOKIE];
    if (mine && before?.browser_token_hashes.includes(sha256(mine))) reply.clearCookie(DEVICE_COOKIE, clearOpts(config));
    // Apps opened from it close too (as when an admin revokes it).
    await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'device removed' WHERE device_id = $1 AND terminated_at IS NULL`, [req.params.id, a.userId]);
    await audit.record({ ...auditBase(req), action: 'device.removed', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id });
    return { ok: true };
  });

  // ---- Device agent API (bearer token issued at registration) -----------------------------------
  /**
   * Device agent authentication: the bearer token, plus — when mTLS is enforced at the ingress
   * (DNB_CLIENT_CERT_HEADER) and the device has a certificate — the forwarded client certificate must
   * be the one bound to this device and chain to the tenant's device CA.
   */
  /** A replaced certificate asks for a new one although its successor is in use: two computers have this device's state. */
  const oldCopy = (req: FastifyRequest, dv: { id: string; tenant_id: string; name: string }) => audit.record({ tenantId: dv.tenant_id, actor: { type: 'device', id: dv.id, label: dv.name }, action: 'device.old_certificate_used', result: 'denied', target: { type: 'device', id: dv.id, label: dv.name }, deviceId: dv.id, sourceIp: req.clientIp, requestId: req.id,
    reason: 'a replaced certificate asked for a new one although the new certificate is in use: probably a copy of this device\'s files' });
  const deviceAuth = (req: FastifyRequest, opts: { renewal?: boolean } = {}) => once(req, `dnbDevice${opts.renewal ? ':renewal' : ''}`, () => deviceAuthOnce(req, opts));
  const deviceAuthOnce = async (req: FastifyRequest, opts: { renewal?: boolean } = {}) => {
    const h = req.headers.authorization;
    const tok = h?.startsWith('Bearer ') ? h.slice(7) : '';
    const dv = tok ? await db.one<{ id: string; tenant_id: string; name: string; cert_fingerprint: string | null; prev_cert_fingerprint: string | null; prev_ok: boolean; copied: boolean; tenant_active: boolean; owner_status: string; owner_gone: boolean }>(
      `SELECT d.id, d.tenant_id, d.name, d.cert_fingerprint, d.prev_cert_fingerprint, COALESCE(d.prev_cert_valid_until > now() AND d.cert_last_seen_at IS NULL, false) AS prev_ok, d.cert_last_seen_at IS NOT NULL AS copied, t.status = 'active' AS tenant_active, u.status AS owner_status, u.deleted_at IS NOT NULL AS owner_gone
         FROM devices d JOIN tenants t ON t.id = d.tenant_id JOIN users u ON u.id = d.user_id WHERE d.token_hash = $1 AND d.deleted_at IS NULL`, [sha256(tok)]) : undefined;
    // Reasons let the agent tell a real revocation (stop, re-enroll) from a temporary problem (retry).
    if (!dv || dv.owner_gone) throw new AppError('UNAUTHENTICATED', 'Device credential is invalid or revoked.', { reason: 'DEVICE_CREDENTIAL_REVOKED' });
    if (!dv.tenant_active) throw new AppError('TENANT_SUSPENDED', 'This organization is suspended.');
    // The computer of someone whose account is switched off: it may come back with them, so the agent keeps trying.
    if (dv.owner_status !== 'active') throw new AppError('FORBIDDEN', 'The account this device belongs to is disabled.', { reason: 'OWNER_DISABLED' });
    scopeToTenant(dv.tenant_id);
    let certPresented = false; let byPrevious = false; let csrHash: string | undefined;
    if (config.clientCertHeader) {
      const raw = req.headers[config.clientCertHeader];
      if (typeof raw === 'string' && raw) {
        const cert = parseForwardedCert(raw);
        // Renewal is forgiving so a device never locks itself out: the certificate may have expired
        // while the laptop was offline (90 days), and the PREVIOUS certificate is accepted during its
        // grace period in case the response with the new one was lost: so only while the new one was never
        // used. After that, whoever still has the previous one has a copy. Never for check-ins.
        const fp = cert ? await verifyPresented(db, app.deps.keys, dv.tenant_id, cert, opts.renewal ? { allowExpiredDays: 90 } : {}) : null;
        const matches = !!fp && (fp === dv.cert_fingerprint || (!!opts.renewal && dv.prev_ok && fp === dv.prev_cert_fingerprint));
        if (!matches) {
          if (fp && fp === dv.prev_cert_fingerprint && dv.copied && opts.renewal) await oldCopy(req, dv);
          else await audit.record({ tenantId: dv.tenant_id, actor: { type: 'device', id: dv.id, label: dv.name }, action: 'device.certificate_rejected', result: 'denied', target: { type: 'device', id: dv.id, label: dv.name }, deviceId: dv.id, sourceIp: req.clientIp, requestId: req.id, reason: !fp ? 'certificate not issued by this tenant CA, expired or malformed' : 'certificate belongs to another device or was revoked' });
          throw new AppError('UNAUTHENTICATED', 'The client certificate does not match this device.', { reason: 'DEVICE_CERTIFICATE_REJECTED' });
        }
        certPresented = true; byPrevious = fp !== dv.cert_fingerprint;
      } else if (opts.renewal && dv.cert_fingerprint && typeof req.headers['x-dnb-renewal-proof'] === 'string') {
        // Expired: an ingress refuses such a certificate before we see it, so the agent sends it here, with its key's signature.
        const p = await provenRenewal(db, app.deps.keys, req, dv.tenant_id, 90);
        if (!p || (p.fp !== dv.cert_fingerprint && !(dv.prev_ok && p.fp === dv.prev_cert_fingerprint))) {
          if (p && p.fp === dv.prev_cert_fingerprint && dv.copied) await oldCopy(req, dv);
          else await audit.record({ tenantId: dv.tenant_id, actor: { type: 'device', id: dv.id, label: dv.name }, action: 'device.certificate_rejected', result: 'denied', target: { type: 'device', id: dv.id, label: dv.name }, deviceId: dv.id, sourceIp: req.clientIp, requestId: req.id, reason: 'renewal proof not valid for this device' });
          throw new AppError('UNAUTHENTICATED', 'The client certificate does not match this device.', { reason: 'DEVICE_CERTIFICATE_REJECTED' });
        }
        byPrevious = p.fp !== dv.cert_fingerprint; csrHash = p.csrHash;
      } else if (dv.cert_fingerprint) {
        // A device that has a certificate must keep using it (prevents token-only replay from another machine).
        throw new AppError('UNAUTHENTICATED', 'This device must authenticate with its device certificate.', { reason: 'DEVICE_CERTIFICATE_REQUIRED' });
      }
    }
    return { ...dv, certPresented, byPrevious, csrHash };
  };
  const ident = z.object({ serialNumber: safeName(100).optional(), hostname: safeName(253).optional(), agentVersion: z.string().regex(/^[0-9][0-9A-Za-z.+-]{0,30}$/).optional() });
  const checkin = async (id: string, f: z.infer<typeof facts> & z.infer<typeof ident>, managed?: boolean, certPresented = false) => {
    // Effective = agent AND vendor attestation (MDM/EDR webhooks): a vendor "off" is never undone here.
    // The version is the vendor's, until the agent sees another one than before (an update): then the vendor's is out of date.
    await db.query(`UPDATE devices SET os_type = $2, os_version = CASE WHEN agent_os_version IS DISTINCT FROM $3 THEN $3 ELSE COALESCE(vendor_os_version, $3) END,
                      vendor_os_version = CASE WHEN agent_os_version IS DISTINCT FROM $3 THEN NULL ELSE vendor_os_version END, agent_os_version = $3, agent_disk_encrypted = $4, agent_edr_running = $5,
                      disk_encrypted = $4 AND COALESCE(vendor_disk_encrypted, true), edr_running = $5 AND COALESCE(vendor_edr_running, true),
                      firewall_enabled = $6, managed = COALESCE($7, managed),
                      serial_number = COALESCE($8, serial_number), hostname = COALESCE($9, hostname), agent_version = COALESCE($11, agent_version),
                      cert_last_seen_at = CASE WHEN $10 THEN now() ELSE cert_last_seen_at END, cert_proved_at = CASE WHEN $10 THEN now() ELSE cert_proved_at END, last_checkin_at = now(), updated_at = now() WHERE id = $1`,
      [id, f.osType, f.osVersion, f.diskEncrypted, f.edrRunning, f.firewallEnabled, managed ?? null, f.serialNumber ?? null, f.hostname ?? null, certPresented, f.agentVersion ?? null]);
  };
  /**
   * One answer we can't use must not cost the device its whole check-in (disk, firewall and EDR facts too): it counts
   * as not reported.
   */
  const readableAnswers = (sent: Record<string, unknown> | undefined): DeviceHealth | undefined => sent && Object.fromEntries(Object.entries(healthSchema.shape)
    .filter(([k]) => Object.hasOwn(sent, k)).map(([k, one]) => [k, one.safeParse(sent[k])] as const).filter(([, r]) => r.success && r.data !== undefined).map(([k, r]) => [k, r.data]));
  /** Keep only answers to checks that are switched on (whatever the agent sends), with the waiting times. */
  const saveHealth = async (dv: { tenant_id: string; id: string; name: string }, osType: string, sent: DeviceHealth | undefined, has: { badFiles?: string; approvals?: string }, requestId: string) => {
    const { tenant_id: tenantId, id } = dv;
    const profile = (await getSettings(db, tenantId)).posture.deeper; const want = wantedChecks(profile, osType);
    const kept = await onlyListed(db, tenantId, onlyAskedSoftware(Object.fromEntries(want.filter((k) => sent?.[k] !== undefined).map((k) => [k, sent![k]])) as DeviceHealth, profile));
    const was = await db.one<{ health: DeviceHealth | null; user_id: string; detection_memory: DetectionMemory | null }>(`SELECT health, user_id, detection_memory FROM devices WHERE id = $1`, [id]); const prev = was?.health;
    const next = Object.keys(kept).length ? withSince(kept, prev, new Date()) : null;
    if (next || prev) await db.query(`UPDATE devices SET health = $2 WHERE id = $1`, [id, next ? JSON.stringify(next) : null]);
    if (was) await recordDetections(db, audit, { tenantId, id, name: dv.name, userId: was.user_id }, next, prev, was.detection_memory, requestId);
    // These lists can be long: only for an agent that has another one.
    const version = want.includes('knownBadFiles') ? await badFilesVersion(db, tenantId) : undefined;
    const approvals = want.includes('startupEntries') ? await approvalsVersion(db, tenantId) : undefined;
    return { collect: want, software: softwareRules(profile, osType), ...(approvals ? { approvals: { version: approvals, ...(approvals === has.approvals ? {} : { keys: await approvalKeys(db, tenantId) }) } } : {}), ...(version ? { badFiles: { version, ...(version === has.badFiles ? {} : { sha256: await badFileHashes(db, tenantId) }) } } : {}) };
  };
  route(app, { method: 'POST', url: '/api/device-agent/checkin', summary: 'Device agent posture check-in (mTLS-bound when enabled)', tag: 'Device agent', auth: 'device', preAuth: (req) => deviceAuth(req), body: facts.extend(ident.shape).extend({ health: z.record(z.string(), z.unknown()).optional(), badFilesVersion: z.string().max(64).optional(), approvalsVersion: z.string().max(64).optional() }) }, async (req, _r, { body }) => {
    const dv = await deviceAuth(req);
    const health = readableAnswers(body.health);
    const asks = await saveHealth(dv, body.osType, health, { badFiles: body.badFilesVersion, approvals: body.approvalsVersion }, req.id);
    await checkin(dv.id, body, undefined, dv.certPresented);
    // The deeper checks (and names of software) the organization wants answered; the agent collects nothing else.
    return { ...(await recomputePosture(db, audit, metrics, dv.tenant_id, dv.id, req.id)), ...asks };
  });

  // ---- Agent enrollment (portal code → agent) ------------------------------------------------------
  // The agent starts: it makes a secret and prints a portal link with its hash. The person opens the link, signed in,
  // and gets a code that only that agent can redeem (with its secret), so a code someone else sees is useless.
  route(app, {
    method: 'GET', url: '/api/device-agent/start', summary: 'Device agent: the portal link it prints (with the hash of its secret)', tag: 'Device agent', auth: 'none',
    query: z.object({ challenge: z.string().regex(CONNECT_CHALLENGE) }),
  }, async (_req, _r, { query }) => ({ url: `${config.webOrigin.replace(/\/$/, '')}/portal/device?enroll=${query.challenge}` }));

  route(app, { method: 'GET', url: '/api/portal/devices/enroll-command', summary: 'The command that starts enrolling a computer', tag: 'Portal' }, async (req) => {
    requireAuth(req);
    // sudo looks only in a few folders, and not in the one where macOS keeps programs that run as root: full paths.
    const enroll = `enroll --url ${config.publicUrl}`;
    return { linux: `sudo /usr/local/bin/dnb-agent ${enroll}`, macos: `sudo /Library/PrivilegedHelperTools/dnb-agent ${enroll}` };
  });

  route(app, { method: 'POST', url: '/api/portal/devices/enrollments', summary: 'Get a one-time code for the device agent that printed this link', tag: 'Portal',
    body: z.object({ challenge: z.string().regex(CONNECT_CHALLENGE, 'Not a device agent link: run dnb-agent enroll again and open the link it prints.') }),
    rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' } }, async (req, reply, { body }) => {
    const a = requireAuth(req);
    const n = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND deleted_at IS NULL AND lost_at IS NULL`, [a.userId]);
    if ((n?.n ?? 0) >= 10) throw new AppError('CONFLICT', 'You have reached the limit of 10 devices. Remove an old device first.');
    await assertQuota(db, a.tenantId, 'devices');
    const id = newId('den'); const code = connectCode();
    await db.query(`INSERT INTO device_enrollments (id, tenant_id, user_id, code_hash, challenge, expires_at) VALUES ($1,$2,$3,$4,$5, now() + interval '10 minutes')`, [id, a.tenantId, a.userId, sha256(normalizeConnectCode(code)), body.challenge]);
    await audit.record({ ...auditBase(req), action: 'device.enrollment_code_issued', result: 'success', target: { type: 'user', id: a.userId, label: a.email }, details: { enrollmentId: id } });
    reply.status(201);
    return { id, code, expiresInSeconds: 600 };
  });

  // The requesting browser polls for completion only. Binding a browser to the device happens through
  // the claim link the AGENT opens on its own machine (below), so running the agent on a different
  // computer never makes this browser look like that computer.
  route(app, { method: 'GET', url: '/api/portal/devices/enrollments/:id', summary: 'Enrollment status', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const e = await db.one<{ device_id: string | null; claimed_at: string | null; expired: boolean; name: string | null; posture_status: string | null }>(
      `SELECT e.device_id, e.claimed_at, (e.expires_at < now() AND e.used_at IS NULL) AS expired, d.name, d.posture_status
         FROM device_enrollments e LEFT JOIN devices d ON d.id = e.device_id AND d.deleted_at IS NULL WHERE e.id = $1 AND e.user_id = $2`, [req.params.id, a.userId]);
    if (!e) throw notFound('Enrollment');
    if (!e.device_id) return { status: e.expired ? 'expired' : 'pending' };
    return { status: 'completed', claimed: !!e.claimed_at, device: { id: e.device_id, name: e.name, posture: e.posture_status } };
  });

  route(app, {
    method: 'POST', url: '/api/portal/devices/claim', summary: 'Bind this browser to the device whose agent opened this claim link', tag: 'Portal',
    rateLimit: { max: config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' }, body: z.object({ token: z.string().min(10).max(200) }),
  }, async (req, reply, { body }) => {
    const a = requireAuth(req);
    const e = await db.one<{ device_id: string; name: string }>(
      `UPDATE device_enrollments en SET claimed_at = now(), claim_token_hash = NULL FROM devices d
        WHERE en.claim_token_hash = $1 AND en.user_id = $2 AND en.claimed_at IS NULL AND en.used_at > now() - interval '30 minutes'
          AND d.id = en.device_id AND d.deleted_at IS NULL AND d.lost_at IS NULL RETURNING en.device_id, d.name`, [sha256(body.token), a.userId]);
    if (!e) throw new AppError('NOT_FOUND', 'This device link is invalid, already used, expired, or belongs to another account. Run `dnb-agent claim` on the device to get a new one.');
    const browser = newToken('dnbdev');
    // Added to the browsers linked before; this browser's own earlier link goes, and so does the oldest of more than ten.
    const old = req.cookies[DEVICE_COOKIE];
    await db.query(`UPDATE devices SET browser_token_hashes = (array_prepend($2::text, array_remove(browser_token_hashes, $3::text)))[1:10] WHERE id = $1`, [e.device_id, sha256(browser), old ? sha256(old) : '']);
    reply.setCookie(DEVICE_COOKIE, browser, { path: '/', httpOnly: true, sameSite: 'lax', secure: config.publicUrl.startsWith('https://'), maxAge: 365 * 24 * 3600 });
    await audit.record({ ...auditBase(req), action: 'device.browser_bound', result: 'success', target: { type: 'device', id: e.device_id, label: e.name }, deviceId: e.device_id });
    return { device: { id: e.device_id, name: e.name } };
  });

  route(app, { method: 'POST', url: '/api/device-agent/claim-link', summary: 'Device agent: a fresh single-use link to bind a browser on this machine', tag: 'Device agent', auth: 'device', preAuth: (req) => deviceAuth(req) }, async (req) => {
    const dv = await deviceAuth(req);
    const claim = newToken('dnbcl');
    const r = await db.one(`UPDATE device_enrollments SET claim_token_hash = $2, claimed_at = NULL, used_at = now() WHERE id = (SELECT id FROM device_enrollments WHERE device_id = $1 ORDER BY used_at DESC LIMIT 1) RETURNING id`, [dv.id, sha256(claim)]);
    if (!r) throw notFound('Enrollment');
    // A new link binds a browser to this device: who asked for one, and when, belongs in the log.
    await audit.record({ tenantId: dv.tenant_id, actor: { type: 'device', id: dv.id, label: dv.name }, action: 'device.claim_link_issued', result: 'info', target: { type: 'device', id: dv.id, label: dv.name }, deviceId: dv.id, sourceIp: req.clientIp, requestId: req.id });
    return { claimUrl: `${config.webOrigin}/portal/device/claim#${claim}`, webOrigin: config.webOrigin };
  });

  route(app, {
    method: 'POST', url: '/api/device-agent/enroll', summary: 'Device agent: redeem an enrollment code (with facts and a CSR) to create the device', tag: 'Device agent', auth: 'none',
    rateLimit: { max: config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' },
    body: facts.extend(ident.shape).extend({ code: z.string().min(10).max(40), verifier: z.string().regex(CONNECT_VERIFIER, 'Update the device agent: it must send its own secret with the code.'), name: safeName(80), csr: z.string().min(100).max(20_000).optional() }),
  }, async (req, reply, { body }) => {
    // Validate the CSR BEFORE spending the code: a rejected CSR must not burn it or leave an orphan device.
    if (body.csr) await validateCsr(body.csr);
    const unusable = () => new AppError('UNAUTHENTICATED', 'This enrollment code is invalid, already used or expired. Open the link that dnb-agent shows again: the portal then gives you a new code.');
    // Look the code up (system scope: the code identifies the tenant); it is only SPENT below, atomically
    // with creating the device, so a refusal (quota, inactive user) never burns it or leaves an orphan.
    // Only with the secret of the agent that printed the link: a code seen by someone else is useless to them.
    const codeHash = sha256(normalizeConnectCode(body.code)); const challenge = connectChallenge(body.verifier);
    const pending = await db.one<{ tenant_id: string }>(`SELECT tenant_id FROM device_enrollments WHERE code_hash = $1 AND challenge = $2 AND used_at IS NULL AND expires_at > now()
      AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [codeHash, challenge]);
    if (!pending) throw unusable();
    scopeToTenant(pending.tenant_id);
    const id = newId('dev'); const token = newToken('dnbdev'); const claim = newToken('dnbcl');
    // The certificate is issued first (this may create the tenant CA): an issued-but-unused certificate is
    // harmless (nothing pins its fingerprint), a device without the certificate it asked for is not.
    const issued = body.csr ? await issueDeviceCert(db, app.deps.keys, pending.tenant_id, id, body.csr) : undefined;
    const e = await db.tx(async (t) => {
      const e = await t.one<{ id: string; tenant_id: string; user_id: string }>(
        `UPDATE device_enrollments SET used_at = now(), agent_ip = $2 WHERE code_hash = $1 AND challenge = $3 AND used_at IS NULL AND expires_at > now() RETURNING id, tenant_id, user_id`, [codeHash, req.clientIp, challenge]);
      if (!e) throw unusable(); // redeemed concurrently
      // Locked: two codes redeemed at the same moment must not make an eleventh device.
      if (!await t.one(`SELECT 1 FROM users WHERE id = $1 AND status = 'active' AND deleted_at IS NULL FOR UPDATE`, [e.user_id])) throw new AppError('UNAUTHENTICATED', 'The user who requested this code is no longer active.');
      await assertQuota(t, e.tenant_id, 'devices');
      // Re-check the per-user limit here too: codes requested while under the limit can't all be redeemed.
      const owned = await t.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND deleted_at IS NULL AND lost_at IS NULL`, [e.user_id]);
      if ((owned?.n ?? 0) >= 10) throw new AppError('CONFLICT', 'This account already has 10 devices. Remove an old device in the portal, then get a new code.');
      // Facts come from the agent (same trust as a check-in). "Managed" is never self-asserted: only an
      // admin or a signed MDM webhook can attest it.
      await t.query(`INSERT INTO devices (id, tenant_id, user_id, name, ownership, managed, os_type, os_version, agent_os_version, disk_encrypted, edr_running, agent_disk_encrypted, agent_edr_running, firewall_enabled, token_hash, serial_number, hostname, agent_version, last_checkin_at,
                                          cert_fingerprint, cert_serial, cert_not_after, cert_last_seen_at, cert_proved_at)
                      VALUES ($1,$2,$3,$4,'corporate',false,$5,$6,$6,$7,$8,$7,$8,$9,$10,$11,$12,$13, now(), $14,$15,$16, CASE WHEN $17 THEN now() END, CASE WHEN $17 THEN now() END)`,
        [id, e.tenant_id, e.user_id, body.name, body.osType, body.osVersion, body.diskEncrypted, body.edrRunning, body.firewallEnabled, sha256(token), body.serialNumber ?? null, body.hostname ?? null, body.agentVersion ?? null,
         issued?.fingerprint ?? null, issued?.serial ?? null, issued?.notAfter.toISOString() ?? null, !!issued && !config.clientCertHeader]);
      await t.query(`UPDATE device_enrollments SET device_id = $2, claim_token_hash = $3 WHERE id = $1`, [e.id, id, sha256(claim)]);
      return e;
    });
    const cert = issued ? { certificate: issued.pem, caCertificate: issued.caPem, notAfter: issued.notAfter.toISOString() } : undefined;
    await audit.record({ tenantId: e.tenant_id, actor: { type: 'device', id, label: body.name }, action: 'device.enrolled', result: 'success', target: { type: 'device', id, label: body.name }, deviceId: id, sourceIp: req.clientIp, requestId: req.id,
      details: { enrollmentId: e.id, userId: e.user_id, osType: body.osType, osVersion: body.osVersion, agentVersion: body.agentVersion, certificate: !!cert } });
    const posture = await recomputePosture(db, audit, metrics, e.tenant_id, id, req.id);
    reply.status(201);
    // The claim link travels in the URL fragment (never sent to servers, logs or Referer headers).
    return { deviceId: id, agentToken: token, ...(cert ?? {}), posture, collect: wantedChecks((await getSettings(db, e.tenant_id)).posture.deeper, body.osType), claimUrl: `${config.webOrigin}/portal/device/claim#${claim}`, webOrigin: config.webOrigin };
  });

  route(app, {
    method: 'POST', url: '/api/device-agent/certificate', summary: 'Enroll or renew the device certificate (PKCS#10 CSR; key stays on the device)', tag: 'Device agent', auth: 'device', preAuth: (req) => deviceAuth(req, { renewal: true }),
    rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
    body: z.object({ csr: z.string().min(100).max(20_000) }),
  }, async (req, _r, { body }) => {
    const dv = await deviceAuth(req, { renewal: true });
    if (dv.csrHash && sha256(body.csr) !== dv.csrHash) throw new AppError('UNAUTHENTICATED', 'The proof is for another certificate request.', { reason: 'DEVICE_CERTIFICATE_REJECTED' });
    const c = await issueDeviceCert(db, app.deps.keys, dv.tenant_id, dv.id, body.csr);
    // A renewal has just proved the previous certificate (deviceAuth), so the computer stays healthy.
    // Renewal: the previous certificate stays valid FOR BROWSERS for 7 days (their key store follows).
    // Asked with the previous one: the answer with the current one never arrived, so nobody has it. The previous stays, or a
    // second lost answer would leave the device with neither.
    await db.query(`UPDATE devices SET prev_cert_fingerprint = CASE WHEN $6 THEN prev_cert_fingerprint ELSE cert_fingerprint END, prev_cert_valid_until = CASE WHEN cert_fingerprint IS NULL THEN NULL ELSE now() + interval '7 days' END,
                      cert_fingerprint = $2, cert_serial = $3, cert_not_after = $4, cert_last_seen_at = CASE WHEN $5 THEN now() ELSE NULL END, cert_proved_at = CASE WHEN $5 OR cert_fingerprint IS NOT NULL THEN now() END, updated_at = now() WHERE id = $1`,
      [dv.id, c.fingerprint, c.serial, c.notAfter.toISOString(), !config.clientCertHeader, dv.byPrevious]);
    await audit.record({ tenantId: dv.tenant_id, actor: { type: 'device', id: dv.id, label: dv.name }, action: dv.cert_fingerprint ? 'device.certificate_renewed' : 'device.certificate_issued', result: 'success', target: { type: 'device', id: dv.id, label: dv.name }, deviceId: dv.id, sourceIp: req.clientIp, requestId: req.id, details: { serial: c.serial, notAfter: c.notAfter.toISOString(), fingerprint: c.fingerprint } });
    const posture = await recomputePosture(db, audit, metrics, dv.tenant_id, dv.id, req.id);
    return { certificate: c.pem, caCertificate: c.caPem, fingerprint: c.fingerprint, notAfter: c.notAfter.toISOString(), posture };
  });

  route(app, { method: 'POST', url: '/api/devices/:id/revoke-certificate', summary: 'Revoke a device certificate immediately', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    // Revoke the agent credential too: otherwise whoever holds the device token could simply enroll a
    // fresh certificate. The device must be re-registered by its user.
    const d = await db.one<{ name: string; cert_serial: string | null }>(`UPDATE devices SET cert_fingerprint = NULL, prev_cert_fingerprint = NULL, prev_cert_valid_until = NULL, cert_not_after = NULL, cert_last_seen_at = NULL, cert_proved_at = NULL, token_hash = NULL, browser_token_hashes = '{}', updated_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND cert_fingerprint IS NOT NULL RETURNING name, cert_serial`, [a.tenantId, req.params.id]);
    if (!d) throw notFound('Device certificate');
    // Browsers bound to it lose the binding, and pending claim links die: the user must re-enroll.
    await db.query(`UPDATE device_enrollments SET claim_token_hash = NULL WHERE device_id = $1`, [req.params.id]);
    await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'device certificate revoked' WHERE device_id = $1 AND terminated_at IS NULL`, [req.params.id, a.userId]);
    await audit.record({ ...auditBase(req), action: 'device.certificate_revoked', result: 'success', target: { type: 'device', id: req.params.id, label: d.name }, deviceId: req.params.id, details: { serial: d.cert_serial, agentCredentialRevoked: true } });
    return { ok: true, posture: await recomputePosture(db, audit, metrics, a.tenantId, req.params.id!, req.id) };
  });

  route(app, { method: 'GET', url: '/api/devices/ca.pem', summary: 'Device CA certificate (configure it as the trusted client CA at your ingress)', tag: 'Devices', permission: 'devices:read' }, async (req, reply) => {
    const a = requirePerm(req, 'devices:read');
    const ca = await getCa(db, app.deps.keys, a.tenantId);
    reply.type('application/x-pem-file').header('content-disposition', 'attachment; filename="dnb-device-ca.pem"');
    return ca.cert.toString('pem');
  });
}
