/** What the portal and the way to the apps share: whose device this is, the decision, and the access session. */
import { type AppDeps, DEVICE_COOKIE } from '../../app.ts';
import type { FastifyRequest } from 'fastify';
import { type DeviceRow, type AppFacts, loadUserFacts } from '../context.ts';
import { sha256, newId } from '../../lib/crypto.ts';
import { countryOf } from '../../lib/geo.ts';
import { parseForwardedCert, verifyPresented, type BrowserCert } from '../deviceCa.ts';
import { type AuthContext, auditBase } from '../../lib/http.ts';
import { AppError } from '../../lib/errors.ts';
import type { Decision } from '@dnb/policy';

/** Resolve the caller's current device from the HttpOnly device cookie (must belong to the user). */
export async function currentDevice(d: AppDeps, req: FastifyRequest, userId: string): Promise<DeviceRow | null> {
  const t = req.cookies[DEVICE_COOKIE];
  if (!t) return null;
  return (
    (await d.db.one<DeviceRow>(
      `SELECT * FROM devices WHERE $1 = ANY(browser_token_hashes) AND user_id = $2 AND deleted_at IS NULL`,
      [sha256(t), userId],
    )) ?? null
  );
}

export const country = (d: AppDeps, req: FastifyRequest) => countryOf(d.config, req, d.countries);

export function portalAccess(d: AppDeps) {
  const { db, audit, config, metrics } = d;

  /** Verified fingerprint of the client certificate forwarded by the ingress (cached 5 min per value). */
  const certCache = new Map<string, { fp: string | null; at: number }>();

  const presentedFingerprint = async (req: FastifyRequest, tenantId: string): Promise<string | null> => {
    const raw = config.clientCertHeader ? req.headers[config.clientCertHeader] : undefined;
    if (typeof raw !== 'string' || !raw) return null;
    const key = `${tenantId}|${sha256(raw)}`;
    const hit = certCache.get(key);
    if (hit && Date.now() - hit.at < 300_000) return hit.fp;
    const cert = parseForwardedCert(raw);
    const fp = cert ? await verifyPresented(db, d.keys, tenantId, cert) : null;
    if (certCache.size > 50_000) certCache.clear();
    certCache.set(key, { fp, at: Date.now() });
    return fp;
  };

  /** Posture "require browser certificate": why this browser has not proved that it runs on the device it is bound to; null = it has. */
  const browserCertificateProblem = async (
    req: FastifyRequest,
    tenantId: string,
    device: DeviceRow | null,
  ): Promise<string | null> => {
    const fp = await presentedFingerprint(req, tenantId);
    if (!fp) return 'No valid device certificate presented by the browser';
    if (!device) return 'No device bound to this browser';
    // Only one that was made for browsers: the agent's own never leaves it, so whoever shows that one here has a copy.
    const known = (device as DeviceRow & { browser_certs?: BrowserCert[] }).browser_certs ?? [];
    return known.some((c) => c.fp === fp && Date.parse(c.until) > Date.now())
      ? null
      : 'Browser presented a certificate of a different device';
  };

  const decideFor = async (
    req: FastifyRequest,
    a: AuthContext,
    appRow: AppFacts,
    action: 'connect' | 'read' | 'write' = 'connect',
    audited = true,
    deviceOverride?: DeviceRow | null,
  ) => {
    const user = await loadUserFacts(db, a.tenantId, a.userId);
    if (!user) throw new AppError('UNAUTHENTICATED', 'Please sign in again.');
    const device = deviceOverride !== undefined ? deviceOverride : await currentDevice(d, req, a.userId);
    const input = {
      tenantId: a.tenantId,
      user,
      app: appRow,
      device,
      authStrength: a.authStrength,
      sessionStartedAt: a.sessionCreatedAt,
      ip: req.clientIp,
      country: country(d, req),
      action,
      requestId: req.id,
      breakGlass: !!a.breakGlass,
    };
    return { ...(audited ? await d.access.decide(input) : await d.access.evaluateOnly(input)), device };
  };

  const createAccessSession = async (
    req: FastifyRequest,
    a: AuthContext,
    appRow: AppFacts,
    decision: Decision,
    deviceId: string | null,
    passkeyId?: string,
  ) => {
    const id = newId('as');
    await db.query(
      `INSERT INTO access_sessions (id, tenant_id, user_id, application_id, device_id, user_session_id, outcome, policy_id, obligations, source_ip, expires_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10, now() + make_interval(mins => $11))`,
      [
        id,
        a.tenantId,
        a.userId,
        appRow.id,
        deviceId,
        a.sessionId,
        decision.outcome,
        decision.matchedPolicyId,
        JSON.stringify(decision.obligations),
        req.clientIp,
        config.accessSessionMinutes,
      ],
    );
    metrics.activeSessions.inc();
    await audit.record({
      ...auditBase(req),
      action: 'session.started',
      result: 'success',
      target: { type: 'application', id: appRow.id, label: appRow.name },
      deviceId,
      details: {
        accessSessionId: id,
        outcome: decision.outcome,
        ...(passkeyId ? { confirmedWithPasskey: passkeyId } : {}),
      },
    });
    return id;
  };

  return { browserCertificateProblem, decideFor, createAccessSession };
}
