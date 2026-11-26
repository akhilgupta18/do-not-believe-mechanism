import type { FastifyInstance, FastifyRequest } from 'fastify';
import { scopeToTenant } from '../db/scope.ts';
import { assertQuota } from '../services/tenant.ts';
import { z } from 'zod';
import { DEVICE_COOKIE, clearOpts } from '../app.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requireAuth, requirePerm, route, likeParam, safeName } from '../lib/http.ts';
import { recomputePosture } from '../services/posture.ts';
import { getCa, issueDeviceCert, parseForwardedCert, validateCsr, verifyPresented } from '../services/deviceCa.ts';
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
      [a.tenantId, query.posture ?? null, likeParam(query.q), query.managed ? query.managed === 'true' : null]);
    const summary = await db.query<{ posture_status: string; n: number }>(`SELECT posture_status, count(*)::int AS n FROM devices WHERE tenant_id = $1 AND deleted_at IS NULL GROUP BY posture_status`, [a.tenantId]);
    return { items: rows, summary: Object.fromEntries(summary.map((s) => [s.posture_status, s.n])) };
  });

  route(app, { method: 'GET', url: '/api/devices/:id', summary: 'Device detail with posture history', tag: 'Devices', permission: 'devices:read' }, async (req) => {
    const a = requirePerm(req, 'devices:read');
    const dv = await db.one(`SELECT d.*, u.email AS user_email, u.display_name AS user_name FROM devices d JOIN users u ON u.id = d.user_id WHERE d.tenant_id = $1 AND d.id = $2 AND d.deleted_at IS NULL`, [a.tenantId, req.params.id]);
    if (!dv) throw notFound('Device');
    // Credential hashes never leave the server (agent token, browser binding).
    delete (dv as Record<string, unknown>).token_hash; delete (dv as Record<string, unknown>).browser_token_hash;
    const history = await db.query(`SELECT id, status, checks, created_at FROM device_posture_checks WHERE device_id = $1 ORDER BY created_at DESC LIMIT 20`, [req.params.id]);
    return { ...dv, history };
  });

  route(app, { method: 'PATCH', url: '/api/devices/:id', summary: 'Mark a device managed/unmanaged, change ownership, or bind its MDM serial number (admin attestation)', tag: 'Devices', permission: 'devices:write', body: z.object({ managed: z.boolean().optional(), ownership: z.enum(['corporate', 'personal']).optional(), mdmSerial: safeName(100).nullable().optional() }) }, async (req, _r, { body }) => {
    const a = requirePerm(req, 'devices:write');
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
    return r;
  });

  route(app, { method: 'DELETE', url: '/api/devices/:id', summary: 'Revoke a device (its credential stops working immediately)', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    const dv = await db.one<{ name: string }>(`UPDATE devices SET deleted_at = now(), token_hash = NULL, browser_token_hash = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!dv) throw notFound('Device');
    await db.query(`UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'device revoked' WHERE device_id = $1 AND terminated_at IS NULL`, [req.params.id, a.userId]);
    await audit.record({ ...auditBase(req), action: 'device.revoked', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id });
    return { ok: true };
  });

  // ---- End user: register this device ------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/portal/devices', summary: 'My registered devices', tag: 'Portal' }, async (req) => {
    const a = requireAuth(req);
    const current = req.cookies[DEVICE_COOKIE] ? sha256(req.cookies[DEVICE_COOKIE]!) : '';
    const rows = await db.query<DeviceRow & { token_hash: string | null; browser_token_hash: string | null }>(`SELECT * FROM devices WHERE user_id = $1 AND deleted_at IS NULL ORDER BY created_at DESC`, [a.userId]);
    return { items: rows.map(({ token_hash: _t, browser_token_hash, ...r }) => ({ ...r, current: !!browser_token_hash && browser_token_hash === current })) };
  });

  route(app, {
    method: 'POST', url: '/api/portal/devices', summary: 'Register the current device', tag: 'Portal',
    body: facts.extend({ name: safeName(80), ownership: z.enum(['corporate', 'personal']).default('corporate'), managed: z.boolean().optional() }),
  }, async (req, reply, { body }) => {
    const a = requireAuth(req);
    // Real devices are enrolled by the device agent (enrollment code + claim link). Registering from
    // the browser would let anyone report healthy facts with curl, so it exists only in the demo.
    if (!config.demoMode) throw new AppError('FORBIDDEN', 'Install the device agent to register this computer (My device → Install the device agent).');
    const count = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND deleted_at IS NULL`, [a.userId]);
    if ((count?.n ?? 0) >= 10) throw new AppError('CONFLICT', 'You have reached the limit of 10 devices. Remove an old device first.');
    await assertQuota(db, a.tenantId, 'devices');
    const id = newId('dev');
    const token = newToken('dnbdev'); const browser = newToken('dnbdev');
    // Managed status is an MDM/admin attestation, and security facts come from the device agent.
    // Outside the demo simulator, browser-submitted facts are not trusted: the device starts with
    // no attested controls (posture "blocked") until the agent checks in with its token.
    const managed = config.demoMode ? !!body.managed : false;
    if (!config.demoMode) { body.diskEncrypted = false; body.edrRunning = false; body.firewallEnabled = false; }
    await db.query(`INSERT INTO devices (id, tenant_id, user_id, name, ownership, managed, os_type, os_version, disk_encrypted, edr_running, agent_disk_encrypted, agent_edr_running, firewall_enabled, token_hash, browser_token_hash, cert_fingerprint, last_checkin_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$9,$10,$11,$12,$13,$14, now())`,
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
    const before = await db.one<{ browser_token_hash: string | null }>(`SELECT browser_token_hash FROM devices WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL`, [req.params.id, a.userId]);
    const dv = await db.one<{ name: string }>(`UPDATE devices SET deleted_at = now(), token_hash = NULL, browser_token_hash = NULL WHERE id = $1 AND user_id = $2 AND deleted_at IS NULL RETURNING name`, [req.params.id, a.userId]);
    if (!dv) throw notFound('Device');
    // Only forget this browser's device credential if *this* browser's device was removed.
    const mine = req.cookies[DEVICE_COOKIE];
    if (mine && before?.browser_token_hash && sha256(mine) === before.browser_token_hash) reply.clearCookie(DEVICE_COOKIE, clearOpts(config));
    await audit.record({ ...auditBase(req), action: 'device.removed', result: 'success', target: { type: 'device', id: req.params.id, label: dv.name }, deviceId: req.params.id });
    return { ok: true };
  });

  // ---- Device agent API (bearer token issued at registration) -----------------------------------
  /**
   * Device agent authentication: the bearer token, plus — when mTLS is enforced at the ingress
   * (DNB_CLIENT_CERT_HEADER) and the device has a certificate — the forwarded client certificate must
   * be the one bound to this device and chain to the tenant's device CA.
   */
  const deviceAuth = async (req: FastifyRequest, opts: { renewal?: boolean } = {}) => {
    const h = req.headers.authorization;
    const tok = h?.startsWith('Bearer ') ? h.slice(7) : '';
    const dv = tok ? await db.one<{ id: string; tenant_id: string; name: string; cert_fingerprint: string | null; prev_cert_fingerprint: string | null; prev_ok: boolean; tenant_active: boolean }>(
      `SELECT d.id, d.tenant_id, d.name, d.cert_fingerprint, d.prev_cert_fingerprint, COALESCE(d.prev_cert_valid_until > now(), false) AS prev_ok, t.status = 'active' AS tenant_active
         FROM devices d JOIN tenants t ON t.id = d.tenant_id WHERE d.token_hash = $1 AND d.deleted_at IS NULL`, [sha256(tok)]) : undefined;
    // Reasons let the agent tell a real revocation (stop, re-enroll) from a temporary problem (retry).
    if (!dv) throw new AppError('UNAUTHENTICATED', 'Device credential is invalid or revoked.', { reason: 'DEVICE_CREDENTIAL_REVOKED' });
    if (!dv.tenant_active) throw new AppError('TENANT_SUSPENDED', 'This organization is suspended.');
    scopeToTenant(dv.tenant_id);
    let certPresented = false;
    if (config.clientCertHeader) {
      const raw = req.headers[config.clientCertHeader];
      if (typeof raw === 'string' && raw) {
        const cert = parseForwardedCert(raw);
        // Renewal is forgiving so a device never locks itself out: the certificate may have expired
        // while the laptop was offline (90 days), and the PREVIOUS certificate is accepted during its
        // grace period in case the response with the new one was lost. Never for check-ins.
        const fp = cert ? await verifyPresented(db, app.deps.keys, dv.tenant_id, cert, opts.renewal ? { allowExpiredDays: 90 } : {}) : null;
        const matches = !!fp && (fp === dv.cert_fingerprint || (!!opts.renewal && dv.prev_ok && fp === dv.prev_cert_fingerprint));
        if (!matches) {
          await audit.record({ tenantId: dv.tenant_id, actor: { type: 'device', id: dv.id, label: dv.name }, action: 'device.certificate_rejected', result: 'denied', target: { type: 'device', id: dv.id, label: dv.name }, deviceId: dv.id, sourceIp: req.clientIp, requestId: req.id, reason: !fp ? 'certificate not issued by this tenant CA, expired or malformed' : 'certificate belongs to another device or was revoked' });
          throw new AppError('UNAUTHENTICATED', 'The client certificate does not match this device.', { reason: 'DEVICE_CERTIFICATE_REJECTED' });
        }
        certPresented = true;
      } else if (dv.cert_fingerprint) {
        // A device that has a certificate must keep using it (prevents token-only replay from another machine).
        throw new AppError('UNAUTHENTICATED', 'This device must authenticate with its device certificate.', { reason: 'DEVICE_CERTIFICATE_REQUIRED' });
      }
    }
    return { ...dv, certPresented };
  };
  const ident = z.object({ serialNumber: safeName(100).optional(), hostname: safeName(253).optional(), agentVersion: z.string().regex(/^[0-9][0-9A-Za-z.+-]{0,30}$/).optional() });
  const checkin = async (id: string, f: z.infer<typeof facts> & z.infer<typeof ident>, managed?: boolean, certPresented = false) => {
    // Effective = agent AND vendor attestation (MDM/EDR webhooks): a vendor "off" is never undone here.
    await db.query(`UPDATE devices SET os_type = $2, os_version = $3, agent_disk_encrypted = $4, agent_edr_running = $5,
                      disk_encrypted = $4 AND COALESCE(vendor_disk_encrypted, true), edr_running = $5 AND COALESCE(vendor_edr_running, true),
                      firewall_enabled = $6, managed = COALESCE($7, managed),
                      serial_number = COALESCE($8, serial_number), hostname = COALESCE($9, hostname), agent_version = COALESCE($11, agent_version),
                      cert_last_seen_at = CASE WHEN $10 THEN now() ELSE cert_last_seen_at END, last_checkin_at = now(), updated_at = now() WHERE id = $1`,
      [id, f.osType, f.osVersion, f.diskEncrypted, f.edrRunning, f.firewallEnabled, managed ?? null, f.serialNumber ?? null, f.hostname ?? null, certPresented, f.agentVersion ?? null]);
  };
  route(app, { method: 'POST', url: '/api/device-agent/checkin', summary: 'Device agent posture check-in (mTLS-bound when enabled)', tag: 'Device agent', auth: 'device', body: facts.extend(ident.shape) }, async (req, _r, { body }) => {
    const dv = await deviceAuth(req);
    await checkin(dv.id, body, undefined, dv.certPresented);
    return recomputePosture(db, audit, metrics, dv.tenant_id, dv.id, req.id);
  });

  // ---- Agent enrollment (portal code → agent) ------------------------------------------------------
  route(app, { method: 'POST', url: '/api/portal/devices/enrollments', summary: 'Get a one-time code to enroll this computer with the device agent', tag: 'Portal',
    rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' } }, async (req, reply) => {
    const a = requireAuth(req);
    const n = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND deleted_at IS NULL`, [a.userId]);
    if ((n?.n ?? 0) >= 10) throw new AppError('CONFLICT', 'You have reached the limit of 10 devices. Remove an old device first.');
    await assertQuota(db, a.tenantId, 'devices');
    const id = newId('den'); const code = newToken('dnbe');
    await db.query(`INSERT INTO device_enrollments (id, tenant_id, user_id, code_hash, expires_at) VALUES ($1,$2,$3,$4, now() + interval '10 minutes')`, [id, a.tenantId, a.userId, sha256(code)]);
    await audit.record({ ...auditBase(req), action: 'device.enrollment_code_issued', result: 'success', target: { type: 'user', id: a.userId, label: a.email }, details: { enrollmentId: id } });
    reply.status(201);
    return { id, code, expiresInSeconds: 600, command: `dnb-agent enroll --url ${config.publicUrl} --code ${code}` };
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
          AND d.id = en.device_id AND d.deleted_at IS NULL RETURNING en.device_id, d.name`, [sha256(body.token), a.userId]);
    if (!e) throw new AppError('NOT_FOUND', 'This device link is invalid, already used, expired, or belongs to another account. Run `dnb-agent claim` on the device to get a new one.');
    const browser = newToken('dnbdev');
    await db.query(`UPDATE devices SET browser_token_hash = $2 WHERE id = $1`, [e.device_id, sha256(browser)]);
    reply.setCookie(DEVICE_COOKIE, browser, { path: '/', httpOnly: true, sameSite: 'lax', secure: config.publicUrl.startsWith('https://'), maxAge: 365 * 24 * 3600 });
    await audit.record({ ...auditBase(req), action: 'device.browser_bound', result: 'success', target: { type: 'device', id: e.device_id, label: e.name }, deviceId: e.device_id });
    return { device: { id: e.device_id, name: e.name } };
  });

  route(app, { method: 'POST', url: '/api/device-agent/claim-link', summary: 'Device agent: a fresh single-use link to bind a browser on this machine', tag: 'Device agent', auth: 'device' }, async (req) => {
    const dv = await deviceAuth(req);
    const claim = newToken('dnbcl');
    const r = await db.one(`UPDATE device_enrollments SET claim_token_hash = $2, claimed_at = NULL, used_at = now() WHERE id = (SELECT id FROM device_enrollments WHERE device_id = $1 ORDER BY used_at DESC LIMIT 1) RETURNING id`, [dv.id, sha256(claim)]);
    if (!r) throw notFound('Enrollment');
    return { claimUrl: `${config.webOrigin}/portal/device/claim#${claim}` };
  });

  route(app, {
    method: 'POST', url: '/api/device-agent/enroll', summary: 'Device agent: redeem an enrollment code (with facts and a CSR) to create the device', tag: 'Device agent', auth: 'none',
    rateLimit: { max: config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' },
    body: facts.extend(ident.shape).extend({ code: z.string().min(10).max(200), name: safeName(80), csr: z.string().min(100).max(20_000).optional() }),
  }, async (req, reply, { body }) => {
    // Validate the CSR BEFORE spending the code: a rejected CSR must not burn it or leave an orphan device.
    if (body.csr) await validateCsr(body.csr);
    const unusable = () => new AppError('UNAUTHENTICATED', 'This enrollment code is invalid, already used or expired. Get a new one from your portal (My device).');
    // Look the code up (system scope: the code identifies the tenant); it is only SPENT below, atomically
    // with creating the device, so a refusal (quota, inactive user) never burns it or leaves an orphan.
    const pending = await db.one<{ tenant_id: string }>(`SELECT tenant_id FROM device_enrollments WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
      AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [sha256(body.code)]);
    if (!pending) throw unusable();
    scopeToTenant(pending.tenant_id);
    const id = newId('dev'); const token = newToken('dnbdev'); const claim = newToken('dnbcl');
    // The certificate is issued first (this may create the tenant CA): an issued-but-unused certificate is
    // harmless (nothing pins its fingerprint), a device without the certificate it asked for is not.
    const issued = body.csr ? await issueDeviceCert(db, app.deps.keys, pending.tenant_id, id, body.csr) : undefined;
    const e = await db.tx(async (t) => {
      const e = await t.one<{ id: string; tenant_id: string; user_id: string }>(
        `UPDATE device_enrollments SET used_at = now(), agent_ip = $2 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING id, tenant_id, user_id`, [sha256(body.code), req.clientIp]);
      if (!e) throw unusable(); // redeemed concurrently
      if (!await t.one(`SELECT 1 FROM users WHERE id = $1 AND status = 'active' AND deleted_at IS NULL`, [e.user_id])) throw new AppError('UNAUTHENTICATED', 'The user who requested this code is no longer active.');
      await assertQuota(t, e.tenant_id, 'devices');
      // Re-check the per-user limit here too: codes requested while under the limit can't all be redeemed.
      const owned = await t.one<{ n: number }>(`SELECT count(*)::int AS n FROM devices WHERE user_id = $1 AND deleted_at IS NULL`, [e.user_id]);
      if ((owned?.n ?? 0) >= 10) throw new AppError('CONFLICT', 'This account already has 10 devices. Remove an old device in the portal, then get a new code.');
      // Facts come from the agent (same trust as a check-in). "Managed" is never self-asserted: only an
      // admin or a signed MDM webhook can attest it.
      await t.query(`INSERT INTO devices (id, tenant_id, user_id, name, ownership, managed, os_type, os_version, disk_encrypted, edr_running, agent_disk_encrypted, agent_edr_running, firewall_enabled, token_hash, serial_number, hostname, agent_version, last_checkin_at,
                                          cert_fingerprint, cert_serial, cert_not_after, cert_last_seen_at)
                      VALUES ($1,$2,$3,$4,'corporate',false,$5,$6,$7,$8,$7,$8,$9,$10,$11,$12,$13, now(), $14,$15,$16, CASE WHEN $17 THEN now() ELSE NULL END)`,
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
    return { deviceId: id, agentToken: token, ...(cert ?? {}), posture, claimUrl: `${config.webOrigin}/portal/device/claim#${claim}` };
  });

  route(app, {
    method: 'POST', url: '/api/device-agent/certificate', summary: 'Enroll or renew the device certificate (PKCS#10 CSR; key stays on the device)', tag: 'Device agent', auth: 'device',
    rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
    body: z.object({ csr: z.string().min(100).max(20_000) }),
  }, async (req, _r, { body }) => {
    const dv = await deviceAuth(req, { renewal: true });
    const c = await issueDeviceCert(db, app.deps.keys, dv.tenant_id, dv.id, body.csr);
    // Renewal: the previous certificate stays valid FOR BROWSERS for 7 days (their key store follows).
    await db.query(`UPDATE devices SET prev_cert_fingerprint = cert_fingerprint, prev_cert_valid_until = CASE WHEN cert_fingerprint IS NULL THEN NULL ELSE now() + interval '7 days' END,
                      cert_fingerprint = $2, cert_serial = $3, cert_not_after = $4, cert_last_seen_at = CASE WHEN $5 THEN now() ELSE NULL END, updated_at = now() WHERE id = $1`,
      [dv.id, c.fingerprint, c.serial, c.notAfter.toISOString(), !config.clientCertHeader]);
    await audit.record({ tenantId: dv.tenant_id, actor: { type: 'device', id: dv.id, label: dv.name }, action: dv.cert_fingerprint ? 'device.certificate_renewed' : 'device.certificate_issued', result: 'success', target: { type: 'device', id: dv.id, label: dv.name }, deviceId: dv.id, sourceIp: req.clientIp, requestId: req.id, details: { serial: c.serial, notAfter: c.notAfter.toISOString(), fingerprint: c.fingerprint } });
    const posture = await recomputePosture(db, audit, metrics, dv.tenant_id, dv.id, req.id);
    return { certificate: c.pem, caCertificate: c.caPem, fingerprint: c.fingerprint, notAfter: c.notAfter.toISOString(), posture };
  });

  route(app, { method: 'POST', url: '/api/devices/:id/revoke-certificate', summary: 'Revoke a device certificate immediately', tag: 'Devices', permission: 'devices:write' }, async (req) => {
    const a = requirePerm(req, 'devices:write');
    // Revoke the agent credential too: otherwise whoever holds the device token could simply enroll a
    // fresh certificate. The device must be re-registered by its user.
    const d = await db.one<{ name: string; cert_serial: string | null }>(`UPDATE devices SET cert_fingerprint = NULL, prev_cert_fingerprint = NULL, prev_cert_valid_until = NULL, cert_not_after = NULL, cert_last_seen_at = NULL, token_hash = NULL, browser_token_hash = NULL, updated_at = now() WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND cert_fingerprint IS NOT NULL RETURNING name, cert_serial`, [a.tenantId, req.params.id]);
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
