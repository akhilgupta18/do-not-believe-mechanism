import type { FastifyRequest } from 'fastify';
import type { Db } from '../db/index.ts';
import type { Keyring } from './keys.ts';
import type { AuditLog } from '../lib/audit.ts';
import { scopeToTenant } from '../db/scope.ts';
import { sha256 } from '../lib/crypto.ts';
import { AppError } from '../lib/errors.ts';
import { parseForwardedCert, verifyPresented } from './deviceCa.ts';

/**
 * Connector authentication: the bearer secret, plus (when the ingress forwards client certificates,
 * DNB_CLIENT_CERT_HEADER) the certificate issued to this connector.
 *
 * Renewal rotates BOTH. The previous pair stays valid for a grace period, so a connector that lost the
 * renewal response keeps working and renews again; a secret and a certificate are only accepted as a pair
 * of the same generation. Once the new secret is used, the previous pair expires a few minutes later (not at
 * once: requests already sent with it, such as a poll, a stream reconnect or a large response upload, must
 * still get through).
 *
 * Reasons let the connector tell a real revocation (stop) from a certificate problem (keep retrying).
 */
export interface AuthedConnector {
  id: string; tenant_id: string; name: string; connector_group_id: string; status: string;
  cert_fingerprint: string | null; viaPrevious: boolean;
}

export const CONNECTOR_GRACE = "interval '1 day'";
/** How long the previous pair stays valid after the new secret was first used. */
const AFTER_FIRST_USE = "interval '5 minutes'";
/** At most one certificate-rejection audit event per connector per minute (a broken connector retries forever). */
const REJECT_AUDIT_MS = 60_000;
const lastRejectAudit = new Map<string, number>();
function shouldAuditReject(connectorId: string, now = Date.now()) {
  const last = lastRejectAudit.get(connectorId);
  if (last !== undefined && now - last < REJECT_AUDIT_MS) return false;
  if (lastRejectAudit.size > 10_000) for (const [k, t] of lastRejectAudit) if (now - t >= REJECT_AUDIT_MS) lastRejectAudit.delete(k);
  lastRejectAudit.set(connectorId, now);
  return true;
}
/** A connector that was down longer than its certificate's life can still renew (with its secret). */
const RENEWAL_EXPIRED_DAYS = 30;

export async function authenticateConnector(
  deps: { db: Db; keys: Keyring; audit: AuditLog; clientCertHeader?: string; certRequired?: boolean },
  req: FastifyRequest, opts: { renewal?: boolean } = {},
): Promise<AuthedConnector> {
  const { db } = deps;
  const h = req.headers.authorization;
  const tok = h?.startsWith('Bearer ') ? h.slice(7) : '';
  const hash = tok ? sha256(tok) : '';
  const c = hash ? await db.one<AuthedConnector & { prev_cert_fingerprint: string | null; has_prev: boolean }>(
    `SELECT id, tenant_id, name, connector_group_id, status, cert_fingerprint, prev_cert_fingerprint,
            secret_hash IS DISTINCT FROM $1 AS "viaPrevious", COALESCE(prev_valid_until > now() + ${AFTER_FIRST_USE}, false) AS has_prev
       FROM connectors
      WHERE (secret_hash = $1 OR (prev_secret_hash = $1 AND prev_valid_until > now()))
        AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`, [hash]) : undefined;
  if (!c) throw new AppError('UNAUTHENTICATED', 'Connector credential is invalid or revoked.', { reason: 'CONNECTOR_CREDENTIAL_REVOKED' });
  scopeToTenant(c.tenant_id);
  const expected = c.viaPrevious ? c.prev_cert_fingerprint : c.cert_fingerprint;
  if (deps.clientCertHeader) {
    const raw = req.headers[deps.clientCertHeader];
    if (typeof raw === 'string' && raw) {
      const cert = parseForwardedCert(raw);
      const fp = cert ? await verifyPresented(db, deps.keys, c.tenant_id, cert, opts.renewal ? { allowExpiredDays: RENEWAL_EXPIRED_DAYS } : {}) : null;
      if (!fp || fp !== expected) {
        if (shouldAuditReject(c.id)) await deps.audit.record({ tenantId: c.tenant_id, actor: { type: 'connector', id: c.id, label: c.name }, action: 'connector.certificate_rejected', result: 'denied', target: { type: 'connector', id: c.id, label: c.name }, sourceIp: req.clientIp, requestId: req.id,
          reason: !fp ? 'certificate not issued by this tenant CA, expired or malformed' : 'certificate belongs to another connector, an older credential, or was revoked' });
        throw new AppError('UNAUTHENTICATED', 'The client certificate does not match this connector.', { reason: 'CONNECTOR_CERTIFICATE_REJECTED' });
      }
    } else if (expected && deps.certRequired) {
      // Required (DNB_CONNECTOR_CERT_REQUIRED): a connector that has a certificate must keep using it, the
      // secret alone is not enough. Not by default: a connector that reaches the API without passing the
      // ingress (same cluster, private Docker network) can't present one.
      throw new AppError('UNAUTHENTICATED', 'This connector must authenticate with its client certificate.', { reason: 'CONNECTOR_CERTIFICATE_REQUIRED' });
    }
  }
  // The new credential is in use, so the connector saved it: the previous one now expires soon.
  if (!c.viaPrevious && c.has_prev) {
    await db.query(`UPDATE connectors SET prev_valid_until = now() + ${AFTER_FIRST_USE} WHERE id = $1 AND secret_hash = $2 AND prev_valid_until > now() + ${AFTER_FIRST_USE}`, [c.id, hash]);
  }
  const { prev_cert_fingerprint: _p, has_prev: _h, ...out } = c;
  return out;
}
