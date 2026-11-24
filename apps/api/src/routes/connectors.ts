import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requirePerm, route } from '../lib/http.ts';

const CONNECTOR_IMAGE = 'ghcr.io/your-org/zt-connector:0.1.0';
const HEARTBEAT_SECONDS = 10;

export function deployInstructions(publicUrl: string, token: string, groupName: string) {
  const slug = groupName.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'default';
  return {
    docker: `docker run -d --name zt-connector-${slug} --restart unless-stopped \\\n  -e ZT_CONTROL_PLANE_URL=${publicUrl} \\\n  -e ZT_ENROLLMENT_TOKEN=${token} \\\n  -v zt-connector-${slug}:/var/lib/zt-connector \\\n  ${CONNECTOR_IMAGE}`,
    kubernetes: `apiVersion: v1
kind: Secret
metadata:
  name: zt-connector-enrollment
  namespace: zt-connector
stringData:
  ZT_ENROLLMENT_TOKEN: "${token}"
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: zt-connector-${slug}
  namespace: zt-connector
spec:
  replicas: 2
  selector: { matchLabels: { app: zt-connector } }
  template:
    metadata: { labels: { app: zt-connector } }
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 10001, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: connector
          image: ${CONNECTOR_IMAGE}
          env:
            - { name: ZT_CONTROL_PLANE_URL, value: "${publicUrl}" }
          envFrom: [{ secretRef: { name: zt-connector-enrollment } }]
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
          resources: { requests: { cpu: 100m, memory: 128Mi }, limits: { memory: 256Mi } }
          volumeMounts: [{ name: state, mountPath: /var/lib/zt-connector }]
      volumes: [{ name: state, emptyDir: {} }]`,
    helm: `helm upgrade --install zt-connector-${slug} ./infra/helm/zt-connector \\\n  --namespace zt-connector --create-namespace \\\n  --set controlPlaneUrl=${publicUrl} \\\n  --set enrollmentToken=${token}`,
    local: `npm run dev:connector -- --url ${publicUrl} --token ${token}`,
    networkRequirements: [
      `Outbound HTTPS (TCP 443) from the connector to ${new URL(publicUrl).host}`,
      'Network access from the connector to each private application\'s host and port',
      'DNS resolution for private application hostnames',
      'No inbound firewall rules are required — the connector only makes outbound connections',
    ],
  };
}

export default async function connectorRoutes(app: FastifyInstance) {
  const { db, audit, hub, config } = app.deps;

  // ---- Admin: connector groups ------------------------------------------------------------------
  route(app, { method: 'GET', url: '/api/connector-groups', summary: 'List connector groups with health', tag: 'Connectors', permission: 'connectors:read' }, async (req) => {
    const a = requirePerm(req, 'connectors:read');
    const rows = await db.query(
      `SELECT g.id, g.name, g.description, g.location, g.created_at, g.enroll_token_expires_at,
              COALESCE((SELECT json_agg(json_build_object('id', c.id, 'name', c.name, 'status', c.status, 'version', c.version, 'hostname', c.hostname, 'last_heartbeat_at', c.last_heartbeat_at, 'metrics', c.metrics) ORDER BY c.name)
                          FROM connectors c WHERE c.connector_group_id = g.id AND c.deleted_at IS NULL), '[]') AS connectors,
              (SELECT count(*)::int FROM applications ap WHERE ap.connector_group_id = g.id AND ap.deleted_at IS NULL AND ap.status <> 'decommissioned') AS app_count
         FROM connector_groups g WHERE g.tenant_id = $1 AND g.deleted_at IS NULL ORDER BY g.name`, [a.tenantId]);
    return { items: rows.map((r: any) => ({ ...r, health: groupHealth(r.connectors) })) };
  });

  route(app, {
    method: 'POST', url: '/api/connector-groups', summary: 'Create a connector group', tag: 'Connectors', permission: 'connectors:write',
    body: z.object({ name: z.string().trim().min(1).max(80), description: z.string().max(300).default(''), location: z.string().max(80).default('') }),
  }, async (req, reply, { body }) => {
    const a = requirePerm(req, 'connectors:write');
    if (await db.one(`SELECT 1 FROM connector_groups WHERE tenant_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL`, [a.tenantId, body.name])) throw new AppError('CONFLICT', 'A connector group with this name already exists.');
    const id = newId('cg');
    await db.query(`INSERT INTO connector_groups (id, tenant_id, name, description, location) VALUES ($1,$2,$3,$4,$5)`, [id, a.tenantId, body.name, body.description, body.location]);
    await audit.record({ ...auditBase(req), action: 'connector_group.created', result: 'success', target: { type: 'connector_group', id, label: body.name } });
    reply.status(201);
    return { id };
  });

  route(app, { method: 'DELETE', url: '/api/connector-groups/:id', summary: 'Delete an empty connector group', tag: 'Connectors', permission: 'connectors:write' }, async (req) => {
    const a = requirePerm(req, 'connectors:write');
    const inUse = await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM applications WHERE connector_group_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`, [req.params.id]);
    if (inUse && inUse.n > 0) throw new AppError('CONFLICT', `${inUse.n} application(s) still use this group. Move them to another group first.`);
    const g = await db.one<{ name: string }>(`UPDATE connector_groups SET deleted_at = now(), enroll_token_hash = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!g) throw notFound('Connector group');
    await db.query(`UPDATE connectors SET deleted_at = now(), secret_hash = NULL WHERE connector_group_id = $1`, [req.params.id]);
    await audit.record({ ...auditBase(req), action: 'connector_group.deleted', result: 'success', target: { type: 'connector_group', id: req.params.id, label: g.name } });
    return { ok: true };
  });

  route(app, { method: 'POST', url: '/api/connector-groups/:id/enrollment-token', summary: 'Issue a one-time enrollment token (1 hour) with deployment commands', tag: 'Connectors', permission: 'connectors:write' }, async (req) => {
    const a = requirePerm(req, 'connectors:write');
    const token = newToken('ztenroll');
    const g = await db.one<{ name: string }>(
      `UPDATE connector_groups SET enroll_token_hash = $3, enroll_token_expires_at = now() + interval '1 hour', updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id, sha256(token)]);
    if (!g) throw notFound('Connector group');
    await audit.record({ ...auditBase(req), action: 'connector.enrollment_token_issued', result: 'success', target: { type: 'connector_group', id: req.params.id, label: g.name } });
    return { token, expiresInMinutes: 60, ...deployInstructions(config.publicUrl, token, g.name) };
  });

  route(app, { method: 'GET', url: '/api/connectors', summary: 'List connectors', tag: 'Connectors', permission: 'connectors:read' }, async (req) => {
    const a = requirePerm(req, 'connectors:read');
    return { items: await db.query(`SELECT c.id, c.name, c.status, c.version, c.hostname, c.public_ip, c.last_heartbeat_at, c.metrics, c.created_at, c.connector_group_id, g.name AS group_name FROM connectors c JOIN connector_groups g ON g.id = c.connector_group_id WHERE c.tenant_id = $1 AND c.deleted_at IS NULL ORDER BY g.name, c.name`, [a.tenantId]) };
  });

  route(app, { method: 'DELETE', url: '/api/connectors/:id', summary: 'Revoke a connector (credential invalidated immediately)', tag: 'Connectors', permission: 'connectors:write' }, async (req) => {
    const a = requirePerm(req, 'connectors:write');
    const c = await db.one<{ name: string }>(`UPDATE connectors SET deleted_at = now(), secret_hash = NULL, status = 'offline' WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`, [a.tenantId, req.params.id]);
    if (!c) throw notFound('Connector');
    hub.detach(req.params.id!);
    await audit.record({ ...auditBase(req), action: 'connector.revoked', result: 'success', target: { type: 'connector', id: req.params.id, label: c.name } });
    return { ok: true };
  });

  // ---- Connector-facing API (bearer auth, outbound from the private network) -------------------
  const connectorAuth = async (req: FastifyRequest) => {
    const h = req.headers.authorization;
    const tok = h?.startsWith('Bearer ') ? h.slice(7) : '';
    if (!tok) throw new AppError('UNAUTHENTICATED', 'Missing connector credential.');
    const c = await db.one<{ id: string; tenant_id: string; name: string; connector_group_id: string; status: string }>(
      `SELECT id, tenant_id, name, connector_group_id, status FROM connectors WHERE secret_hash = $1 AND deleted_at IS NULL`, [sha256(tok)]);
    if (!c) throw new AppError('UNAUTHENTICATED', 'Connector credential is invalid or revoked.');
    return c;
  };

  route(app, {
    method: 'POST', url: '/connector/v1/register', summary: 'Exchange a one-time enrollment token for a connector credential', tag: 'Connector protocol', auth: 'none',
    rateLimit: { max: config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' },
    body: z.object({ token: z.string().min(20).max(200), name: z.string().trim().min(1).max(80).optional(), hostname: z.string().max(253).optional(), version: z.string().max(40).optional() }),
  }, async (req, reply, { body }) => {
    // Single-use: the token hash is cleared atomically as it is consumed.
    const g = await db.one<{ id: string; tenant_id: string; name: string }>(
      `UPDATE connector_groups SET enroll_token_hash = NULL WHERE enroll_token_hash = $1 AND enroll_token_expires_at > now() AND deleted_at IS NULL RETURNING id, tenant_id, name`, [sha256(body.token)]);
    if (!g) {
      throw new AppError('UNAUTHENTICATED', 'Enrollment token is invalid, expired or already used. Generate a new one in the admin console.');
    }
    const id = newId('con');
    const secret = newToken('ztcon');
    const name = body.name ?? body.hostname ?? `connector-${id.slice(-6)}`;
    await db.query(`INSERT INTO connectors (id, tenant_id, connector_group_id, name, status, secret_hash, version, hostname, public_ip) VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,$8)`,
      [id, g.tenant_id, g.id, name, sha256(secret), body.version ?? null, body.hostname ?? null, req.clientIp]);
    await audit.record({ tenantId: g.tenant_id, actor: { type: 'connector', id, label: name }, action: 'connector.registered', result: 'success', target: { type: 'connector_group', id: g.id, label: g.name }, sourceIp: req.clientIp, requestId: req.id, details: { hostname: body.hostname, version: body.version } });
    reply.status(201);
    return { connectorId: id, secret, connectorGroupId: g.id, heartbeatIntervalSeconds: HEARTBEAT_SECONDS };
  });

  route(app, {
    method: 'POST', url: '/connector/v1/heartbeat', summary: 'Connector heartbeat; returns the apps this connector may serve', tag: 'Connector protocol', auth: 'connector',
    body: z.object({ version: z.string().max(40).optional(), hostname: z.string().max(253).optional(), metrics: z.record(z.union([z.number(), z.string()])).optional(), degraded: z.boolean().optional() }),
  }, async (req, _r, { body }) => {
    const c = await connectorAuth(req);
    const status = body.degraded ? 'degraded' : 'healthy';
    await db.query(`UPDATE connectors SET status = $2, last_heartbeat_at = now(), version = COALESCE($3, version), hostname = COALESCE($4, hostname), metrics = $5, public_ip = $6, updated_at = now() WHERE id = $1`,
      [c.id, status, body.version ?? null, body.hostname ?? null, JSON.stringify(body.metrics ?? {}), req.clientIp]);
    if (c.status !== status) {
      await audit.record({ tenantId: c.tenant_id, actor: { type: 'connector', id: c.id, label: c.name }, action: status === 'healthy' ? 'connector.healthy' : 'connector.degraded', result: status === 'healthy' ? 'success' : 'failure', target: { type: 'connector', id: c.id, label: c.name }, sourceIp: req.clientIp, requestId: req.id, reason: `Status ${c.status} → ${status}` });
    }
    const apps = await db.query(`SELECT id, internal_host AS host, internal_port AS port, protocol FROM applications WHERE connector_group_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`, [c.connector_group_id]);
    return { ok: true, heartbeatIntervalSeconds: HEARTBEAT_SECONDS, apps };
  });

  route(app, { method: 'GET', url: '/connector/v1/poll', summary: 'Long-poll for tunnel jobs (outbound-only transport)', tag: 'Connector protocol', auth: 'connector', query: z.object({ wait: z.coerce.number().int().min(0).max(30).default(25) }) }, async (req, _r, { query }) => {
    const c = await connectorAuth(req);
    const jobs = await hub.poll(c.id, c.connector_group_id, query.wait * 1000);
    return { jobs };
  });

  route(app, {
    method: 'POST', url: '/connector/v1/respond/:jobId', summary: 'Return the result of a tunnel job', tag: 'Connector protocol', auth: 'connector',
    body: z.object({ ok: z.boolean(), status: z.number().int().min(100).max(599).optional(), headers: z.record(z.string()).optional(), bodyB64: z.string().max(14_000_000).optional(), latencyMs: z.number().optional(), error: z.string().max(500).optional() }),
  }, async (req, _r, { body }) => {
    const c = await connectorAuth(req);
    if (!hub.respond(c.id, req.params.jobId!, body)) throw new AppError('NOT_FOUND', 'Unknown or expired job.');
    return { ok: true };
  });
}

function groupHealth(connectors: { status: string }[]): 'healthy' | 'degraded' | 'offline' | 'no_connectors' {
  if (!connectors.length) return 'no_connectors';
  const healthy = connectors.filter((c) => c.status === 'healthy').length;
  if (healthy === connectors.length) return 'healthy';
  if (healthy > 0) return 'degraded';
  return 'offline';
}
