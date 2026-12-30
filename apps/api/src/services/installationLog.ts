import os from 'node:os';
import type { FastifyRequest } from 'fastify';
import { AuditLog, INSTALLATION, type AuditInput } from '../lib/audit.ts';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';
import { rateKey } from '../lib/ssrf.ts';

/**
 * The installation's own audit log: every call of the operator API, what command-line tools did to keys and the audit log, and
 * refused requests that belong to no organization (unknown ones, invalid credentials, missing CSRF tokens, limits).
 *
 * Anyone on the internet can cause a refusal. So the first of a kind from an address is written at once, further ones are
 * counted and written once a minute with their number, and beyond MAX_KINDS different ones in a minute they share one entry.
 */
const MAX_KINDS = 200;
export const REFUSALS: Record<string, string> = {
  CSRF_FAILED: 'The security token was missing or wrong, or the request came from another website.',
  RATE_LIMITED: 'Too many requests.',
  ORGANIZATION_REQUIRED: "A sign-in for an organization or email domain that doesn't exist here.",
  TENANT_SUSPENDED: 'A sign-in for an organization that is suspended.',
  UNAUTHENTICATED: 'An unknown, expired or revoked credential.',
};
interface Kind {
  n: number;
  event: Omit<AuditInput, 'tenantId'>;
}

export class InstallationLog {
  private seen = new Map<string, Kind>();
  private audit: AuditLog;
  constructor(audit: AuditLog) {
    this.audit = audit;
  }
  record(e: Omit<AuditInput, 'tenantId'>): Promise<string> {
    return asSystem(() => this.audit.record({ ...e, tenantId: INSTALLATION }));
  }

  /** An operator's call, whatever came of it. A wrong token is a refusal like others. */
  async operatorCall(req: FastifyRequest, route: string, status: number): Promise<void> {
    if (status === 401 || status === 429)
      return this.refused(req, route, status === 401 ? 'UNAUTHENTICATED' : 'RATE_LIMITED');
    const tenant = (req.params as { id?: string } | undefined)?.id;
    await this.record({
      actor: { type: 'system', label: 'platform operator' },
      action: 'operator.api_call',
      result: status < 400 ? 'success' : 'failure',
      sourceIp: req.clientIp,
      requestId: req.id,
      target: tenant ? { type: 'tenant', id: tenant.slice(0, 64) } : { type: 'installation' },
      details: { method: req.method, route, status },
    });
  }

  async refused(req: FastifyRequest, route: string, code: string, about: Record<string, unknown> = {}): Promise<void> {
    const event = {
      actor: { type: 'system' as const, label: 'unknown caller' },
      action: 'request.refused',
      result: 'denied' as const,
      target: { type: 'route', label: `${req.method} ${route}` },
      sourceIp: req.clientIp,
      requestId: req.id,
      reason: REFUSALS[code] ?? code,
      details: { code, ...about },
    };
    let key = `${code}|${req.method} ${route}|${rateKey(req.clientIp)}`;
    if (!this.seen.has(key) && this.seen.size >= MAX_KINDS) {
      key = 'others';
      if (!this.seen.has(key))
        this.seen.set(key, {
          n: 0,
          event: {
            ...event,
            target: { type: 'route', label: 'various' },
            sourceIp: null,
            requestId: null,
            reason: 'Many different refused requests in one minute: only their number is kept.',
            details: { code: 'VARIOUS' },
          },
        });
    }
    const k = this.seen.get(key);
    if (k) {
      k.n++;
      return;
    }
    this.seen.set(key, { n: 0, event });
    await this.record(event);
  }

  /** Once a minute: how many more there were. */
  async flush(): Promise<void> {
    const now = [...this.seen.values()];
    this.seen.clear();
    for (const k of now)
      if (k.n)
        await this.record({
          ...k.event,
          requestId: null,
          reason: `${k.event.reason} ${k.n} more within a minute.`,
          details: { ...k.event.details, count: k.n },
        });
  }
}

/** Command-line tools: who ran what. The work itself never fails because of this, but says so. */
export async function recordCommand(
  db: Db,
  action: string,
  o: { result?: 'success' | 'failure'; reason?: string; details?: Record<string, unknown>; tenants?: string[] },
): Promise<void> {
  let who = 'unknown';
  try {
    who = os.userInfo().username;
  } catch {
    /* a container without a user entry */
  }
  const actor = { type: 'system' as const, label: `command line (${who} on ${os.hostname()})` };
  try {
    await asSystem(async () => {
      for (const tenantId of [INSTALLATION, ...(o.tenants ?? [])])
        await new AuditLog(db).record({
          tenantId,
          actor,
          action,
          result: o.result ?? 'success',
          reason: o.reason,
          target: {
            type: tenantId === INSTALLATION ? 'installation' : 'tenant',
            id: tenantId === INSTALLATION ? undefined : tenantId,
          },
          details: o.details,
        });
    });
  } catch (e) {
    console.error(`warning: this could not be written to the audit log: ${(e as Error).message}`);
  }
}
