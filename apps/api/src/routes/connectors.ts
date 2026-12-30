import { systemDb } from '../db/index.ts';
import { tellConnectorsGone } from '../services/streams.ts';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import { assertQuota } from '../services/tenant.ts';
import { z } from 'zod';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { InFlight } from '../services/rateLimit.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, denyInEmergencySession, once, requirePerm, route, safeName, safeText } from '../lib/http.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { authenticateConnector, CONNECTOR_GRACE } from '../services/connectorAuth.ts';
import { issueConnectorCert, validateCsr } from '../services/deviceCa.ts';

/** The connector image shown in the deploy commands (published by the release workflow); override for a private registry. */
const CONNECTOR_IMAGE = process.env.DNB_CONNECTOR_IMAGE || 'ghcr.io/akhilgupta18/dnb-connector:0.1.0';
const HEARTBEAT_SECONDS = 10;

export function deployInstructions(publicUrl: string, token: string, groupName: string, replicas = 2) {
  const whole =
    groupName
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '') || 'default';
  // Kubernetes allows 63 characters for a label, and adds a part of its own to the name of a StatefulSet.
  // With a part of its own whenever the name had to be changed: "EU West" and "eu-west" (or two names in Greek) are two groups.
  const slug =
    whole.length <= 36 && whole === groupName
      ? whole
      : `${whole.slice(0, 29).replace(/-$/, '')}-${sha256(groupName).slice(0, 6)}`;
  return {
    docker: `docker run -d --name dnb-connector-${slug} --restart unless-stopped \\\n  -e DNB_CONTROL_PLANE_URL=${publicUrl} \\\n  -e DNB_ENROLLMENT_TOKEN=${token} \\\n  -v dnb-connector-${slug}:/var/lib/dnb-connector \\\n  ${CONNECTOR_IMAGE}`,
    // Names and labels carry the group: two groups can run in the same namespace.
    kubernetes: `apiVersion: v1
kind: Namespace
metadata:
  name: dnb-connector
---
apiVersion: v1
kind: Secret
metadata:
  name: dnb-connector-${slug}-enrollment
  namespace: dnb-connector
stringData:
  DNB_ENROLLMENT_TOKEN: "${token}"
---
apiVersion: apps/v1
kind: StatefulSet   # each replica keeps its own connector credential on a persistent volume
metadata:
  name: dnb-connector-${slug}
  namespace: dnb-connector
spec:
  serviceName: dnb-connector-${slug}
  replicas: ${replicas}   # the enrollment token allows ${replicas} registration(s) within 1 hour
  selector: { matchLabels: { app: dnb-connector, group: "${slug}" } }
  template:
    metadata: { labels: { app: dnb-connector, group: "${slug}" } }
    spec:
      securityContext: { runAsNonRoot: true, runAsUser: 10001, fsGroup: 10001, seccompProfile: { type: RuntimeDefault } }
      containers:
        - name: connector
          image: ${CONNECTOR_IMAGE}
          env:
            - { name: DNB_CONTROL_PLANE_URL, value: "${publicUrl}" }
          envFrom: [{ secretRef: { name: dnb-connector-${slug}-enrollment } }]
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: [ALL] } }
          resources: { requests: { cpu: 100m, memory: 128Mi }, limits: { memory: 256Mi } }
          volumeMounts: [{ name: state, mountPath: /var/lib/dnb-connector }]
  volumeClaimTemplates:
    - metadata: { name: state }
      spec: { accessModes: [ReadWriteOnce], resources: { requests: { storage: 64Mi } } }`,
    helm: `helm upgrade --install dnb-connector-${slug} ./infra/helm/dnb-connector \\\n  --namespace dnb-connector --create-namespace \\\n  --set controlPlaneUrl=${publicUrl} \\\n  --set enrollmentToken=${token} --set replicas=${replicas}`,
    local: `npm run dev:connector -- --url ${publicUrl} --token ${token}`,
    networkRequirements: [
      `Outbound HTTPS (TCP 443) from the connector to ${new URL(publicUrl).host}`,
      "Network access from the connector to each private application's host and port",
      'DNS resolution for private application hostnames',
      'No inbound firewall rules are required — the connector only makes outbound connections',
    ],
  };
}

export default async function connectorRoutes(app: FastifyInstance) {
  const { db, audit, hub, config } = app.deps;

  // ---- Admin: connector groups ------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/connector-groups',
      summary: 'List connector groups with health',
      tag: 'Connectors',
      permission: 'connectors:read',
    },
    async (req) => {
      const a = requirePerm(req, 'connectors:read');
      const rows = await db.query(
        `SELECT g.id, g.name, g.description, g.location, g.created_at, g.enroll_token_expires_at,
              COALESCE((SELECT json_agg(json_build_object('id', c.id, 'name', c.name, 'status', c.status, 'version', c.version, 'hostname', c.hostname, 'last_heartbeat_at', c.last_heartbeat_at, 'metrics', c.metrics) ORDER BY c.name)
                          FROM connectors c WHERE c.connector_group_id = g.id AND c.deleted_at IS NULL), '[]') AS connectors,
              (SELECT count(*)::int FROM applications ap WHERE ap.connector_group_id = g.id AND ap.deleted_at IS NULL AND ap.status <> 'decommissioned') AS app_count
         FROM connector_groups g WHERE g.tenant_id = $1 AND g.deleted_at IS NULL ORDER BY g.name`,
        [a.tenantId],
      );
      return { items: rows.map((r: any) => ({ ...r, health: groupHealth(r.connectors) })) };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/connector-groups',
      summary: 'Create a connector group',
      tag: 'Connectors',
      permission: 'connectors:write',
      body: z.object({
        name: safeName(80),
        description: safeText(300).default(''),
        location: safeName(80).or(z.literal('')).default(''),
      }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'connectors:write');
      if (
        await db.one(
          `SELECT 1 FROM connector_groups WHERE tenant_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL`,
          [a.tenantId, body.name],
        )
      )
        throw new AppError('CONFLICT', 'A connector group with this name already exists.');
      const id = newId('cg');
      await db.query(
        `INSERT INTO connector_groups (id, tenant_id, name, description, location) VALUES ($1,$2,$3,$4,$5)`,
        [id, a.tenantId, body.name, body.description, body.location],
      );
      await audit.record({
        ...auditBase(req),
        action: 'connector_group.created',
        result: 'success',
        target: { type: 'connector_group', id, label: body.name },
      });
      reply.status(201);
      return { id };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/connector-groups/:id',
      summary: 'Delete an empty connector group',
      tag: 'Connectors',
      permission: 'connectors:write',
    },
    async (req) => {
      const a = requirePerm(req, 'connectors:write');
      const inUse = await db.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM applications WHERE connector_group_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`,
        [req.params.id],
      );
      if (inUse && inUse.n > 0)
        throw new AppError(
          'CONFLICT',
          `${inUse.n} application(s) still use this group. Move them to another group first.`,
        );
      const g = await db.one<{ name: string }>(
        `UPDATE connector_groups SET deleted_at = now(), enroll_token_hash = NULL WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id],
      );
      if (!g) throw notFound('Connector group');
      const gone = await db.query<{ id: string }>(
        `UPDATE connectors SET deleted_at = now(), secret_hash = NULL, prev_secret_hash = NULL, cert_fingerprint = NULL, prev_cert_fingerprint = NULL WHERE connector_group_id = $1 RETURNING id`,
        [req.params.id],
      );
      for (const c of gone) {
        hub.detach(c.id);
        app.deps.streams.kick(c.id);
      }
      await tellConnectorsGone(
        db,
        gone.map((c) => c.id),
      );
      await systemDb(db).query(`DELETE FROM connector_presence WHERE group_id = $1`, [req.params.id]);
      await audit.record({
        ...auditBase(req),
        action: 'connector_group.deleted',
        result: 'success',
        target: { type: 'connector_group', id: req.params.id, label: g.name },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/connector-groups/:id/enrollment-token',
      summary: 'Issue an enrollment token (1 hour, limited number of registrations) with deployment commands',
      tag: 'Connectors',
      permission: 'connectors:write',
      // One registration unless more are asked for: a leaked token must not let a second, unknown connector join.
      body: z.object({ replicas: z.number().int().min(1).max(10).default(1) }).prefault({}),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'connectors:write');
      denyInEmergencySession(a, 'enroll connectors'); // a connector it registers would stay
      requireRecentStrongAuth(a, 'enrolling a connector');
      const token = newToken('dnbenroll');
      const g = await db.one<{ name: string }>(
        `UPDATE connector_groups SET enroll_token_hash = $3, enroll_token_expires_at = now() + interval '1 hour', enroll_token_uses_left = $4, updated_at = now()
        WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id, sha256(token), body.replicas],
      );
      if (!g) throw notFound('Connector group');
      await audit.record({
        ...auditBase(req),
        action: 'connector.enrollment_token_issued',
        result: 'success',
        target: { type: 'connector_group', id: req.params.id, label: g.name },
        details: { maxRegistrations: body.replicas },
      });
      return {
        token,
        expiresInMinutes: 60,
        maxRegistrations: body.replicas,
        ...deployInstructions(config.publicUrl, token, g.name, body.replicas),
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/connectors',
      summary: 'List connectors',
      tag: 'Connectors',
      permission: 'connectors:read',
    },
    async (req) => {
      const a = requirePerm(req, 'connectors:read');
      return {
        items: await db.query(
          `SELECT c.id, c.name, c.status, c.version, c.hostname, c.public_ip, c.last_heartbeat_at, c.metrics, c.created_at, c.connector_group_id, g.name AS group_name FROM connectors c JOIN connector_groups g ON g.id = c.connector_group_id WHERE c.tenant_id = $1 AND c.deleted_at IS NULL ORDER BY g.name, c.name`,
          [a.tenantId],
        ),
      };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/connectors/:id',
      summary: 'Revoke a connector (credential invalidated immediately)',
      tag: 'Connectors',
      permission: 'connectors:write',
    },
    async (req) => {
      const a = requirePerm(req, 'connectors:write');
      const c = await db.one<{ name: string }>(
        `UPDATE connectors SET deleted_at = now(), secret_hash = NULL, prev_secret_hash = NULL, cert_fingerprint = NULL, prev_cert_fingerprint = NULL, status = 'offline' WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id],
      );
      if (!c) throw notFound('Connector');
      hub.detach(req.params.id!);
      app.deps.streams.kick(req.params.id!); // native TCP channel too, not just the long-poll channel
      await tellConnectorsGone(db, [req.params.id!]); // and on the other replicas
      await systemDb(db).query(`DELETE FROM connector_presence WHERE connector_id = $1`, [req.params.id]);
      await audit.record({
        ...auditBase(req),
        action: 'connector.revoked',
        result: 'success',
        target: { type: 'connector', id: req.params.id, label: c.name },
      });
      return { ok: true };
    },
  );

  // ---- Connector-facing API (bearer secret + client certificate, outbound from the private network) ----
  /** Answers under way whose question another replica may have asked. */
  const answers = new InFlight();
  const underWay = new WeakMap<object, () => void>();
  app.addHook('onResponse', async (req) => underWay.get(req)?.());
  const connectorAuth = (req: FastifyRequest, opts: { renewal?: boolean } = {}) =>
    once(req, `dnbConnector${opts.renewal ? ':renewal' : ''}`, () =>
      authenticateConnector(
        {
          db,
          keys: app.deps.keys,
          audit,
          clientCertHeader: config.clientCertHeader,
          certRequired: config.connectorCertRequired,
        },
        req,
        opts,
      ),
    );

  route(
    app,
    {
      method: 'POST',
      url: '/connector/v1/register',
      summary: 'Exchange a one-time enrollment token for a connector credential',
      tag: 'Connector protocol',
      auth: 'none',
      rateLimit: { max: config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' },
      body: z.object({
        token: z.string().min(20).max(200),
        name: safeName(80).optional(),
        hostname: safeName(253).optional(),
        version: safeName(40).optional(),
        csr: z.string().min(100).max(20_000).optional(),
      }),
    },
    async (req, reply, { body }) => {
      // A rejected CSR must not spend a use of the token.
      if (body.csr) await validateCsr(body.csr);
      const pending = await db.one<{ tenant_id: string }>(
        `SELECT tenant_id FROM connector_groups WHERE enroll_token_hash = $1 AND deleted_at IS NULL`,
        [sha256(body.token)],
      );
      if (pending) await assertQuota(db, pending.tenant_id, 'connectors'); // a clear answer before a use of the token is spent; decided below
      // Bounded use: each registration atomically consumes one use; the hash is cleared on the last one.
      const g = await db.one<{ id: string; tenant_id: string; name: string }>(
        `UPDATE connector_groups SET enroll_token_uses_left = enroll_token_uses_left - 1,
              enroll_token_hash = CASE WHEN enroll_token_uses_left <= 1 THEN NULL ELSE enroll_token_hash END
        WHERE enroll_token_hash = $1 AND enroll_token_expires_at > now() AND enroll_token_uses_left > 0 AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')
        RETURNING id, tenant_id, name`,
        [sha256(body.token)],
      );
      if (!g) {
        req.refusal = { code: 'UNAUTHENTICATED', about: { kind: 'connector enrollment token' } };
        throw new AppError(
          'UNAUTHENTICATED',
          'Enrollment token is invalid, expired or already used. Generate a new one in the admin console.',
        );
      }
      const id = newId('con');
      const secret = newToken('dnbcon');
      const name = body.name ?? body.hostname ?? `connector-${id.slice(-6)}`;
      const issued = body.csr ? await issueConnectorCert(db, app.deps.keys, g.tenant_id, id, body.csr) : undefined;
      await db.tx(async (t) => {
        await assertQuota(t, g.tenant_id, 'connectors');
        await t.query(
          `INSERT INTO connectors (id, tenant_id, connector_group_id, name, status, secret_hash, version, hostname, public_ip, cert_fingerprint, cert_serial, cert_not_after, credential_rotated_at) VALUES ($1,$2,$3,$4,'pending',$5,$6,$7,$8,$9,$10,$11, now())`,
          [
            id,
            g.tenant_id,
            g.id,
            name,
            sha256(secret),
            body.version ?? null,
            body.hostname ?? null,
            req.clientIp,
            issued?.fingerprint ?? null,
            issued?.serial ?? null,
            issued?.notAfter.toISOString() ?? null,
          ],
        );
      });
      await audit.record({
        tenantId: g.tenant_id,
        actor: { type: 'connector', id, label: name },
        action: 'connector.registered',
        result: 'success',
        target: { type: 'connector_group', id: g.id, label: g.name },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: { hostname: body.hostname, version: body.version, certificate: !!issued },
      });
      reply.status(201);
      const cert = issued
        ? { certificate: issued.pem, caCertificate: issued.caPem, notAfter: issued.notAfter.toISOString() }
        : {};
      return { connectorId: id, secret, connectorGroupId: g.id, heartbeatIntervalSeconds: HEARTBEAT_SECONDS, ...cert };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/connector/v1/certificate',
      summary:
        'Get or renew the connector certificate (PKCS#10 CSR; key stays on the connector). Also rotates the secret.',
      tag: 'Connector protocol',
      auth: 'connector',
      preAuth: (req) => connectorAuth(req, { renewal: true }),
      rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
      body: z.object({ csr: z.string().min(100).max(20_000) }),
    },
    async (req, _r, { body }) => {
      const c = await connectorAuth(req, { renewal: true });
      if (c.csrHash && sha256(body.csr) !== c.csrHash)
        throw new AppError('UNAUTHENTICATED', 'The proof is for another certificate request.', {
          reason: 'CONNECTOR_CERTIFICATE_REJECTED',
        });
      const issued = await issueConnectorCert(db, app.deps.keys, c.tenant_id, c.id, body.csr);
      const secret = newToken('dnbcon');
      // From the current credential: it becomes the previous one (grace period). From the previous one (the
      // last response was lost): keep it as the previous one, so the connector can never lock itself out.
      const r = await db.one<{ id: string }>(
        c.viaPrevious
          ? `UPDATE connectors SET secret_hash = $2, cert_fingerprint = $3, cert_serial = $4, cert_not_after = $5, credential_rotated_at = now(), updated_at = now() WHERE id = $1 AND deleted_at IS NULL RETURNING id`
          : `UPDATE connectors SET prev_secret_hash = secret_hash, prev_cert_fingerprint = cert_fingerprint, prev_valid_until = now() + ${CONNECTOR_GRACE},
                               secret_hash = $2, cert_fingerprint = $3, cert_serial = $4, cert_not_after = $5, credential_rotated_at = now(), updated_at = now() WHERE id = $1 AND deleted_at IS NULL AND secret_hash = $6 RETURNING id`,
        [
          c.id,
          sha256(secret),
          issued.fingerprint,
          issued.serial,
          issued.notAfter.toISOString(),
          ...(c.viaPrevious ? [] : [c.presented]),
        ],
      );
      // Another renewal with the same secret was faster: this one must not push that secret out of its day of grace. Tried again, it comes "from the previous one".
      if (
        !r &&
        !c.viaPrevious &&
        (await db.one(`SELECT 1 FROM connectors WHERE id = $1 AND deleted_at IS NULL`, [c.id]))
      )
        throw new AppError('CONFLICT', 'Another renewal of this connector was under way. Try again.');
      if (!r)
        throw new AppError('UNAUTHENTICATED', 'Connector credential is invalid or revoked.', {
          reason: 'CONNECTOR_CREDENTIAL_REVOKED',
        });
      await audit.record({
        tenantId: c.tenant_id,
        actor: { type: 'connector', id: c.id, label: c.name },
        action: c.cert_fingerprint ? 'connector.certificate_renewed' : 'connector.certificate_issued',
        result: 'success',
        target: { type: 'connector', id: c.id, label: c.name },
        sourceIp: req.clientIp,
        requestId: req.id,
        details: {
          serial: issued.serial,
          notAfter: issued.notAfter.toISOString(),
          fingerprint: issued.fingerprint,
          secretRotated: true,
        },
      });
      return { certificate: issued.pem, caCertificate: issued.caPem, notAfter: issued.notAfter.toISOString(), secret };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/connector/v1/heartbeat',
      summary: 'Connector heartbeat; returns the apps this connector may serve',
      tag: 'Connector protocol',
      auth: 'connector',
      preAuth: (req) => connectorAuth(req),
      body: z.object({
        version: safeName(40).optional(),
        hostname: safeName(253).optional(),
        metrics: z.record(z.string(), z.union([z.number(), z.string()])).optional(),
        degraded: z.boolean().optional(),
      }),
    },
    async (req, _r, { body }) => {
      const c = await connectorAuth(req);
      const status = body.degraded ? 'degraded' : 'healthy';
      await db.query(
        `UPDATE connectors SET status = $2, last_heartbeat_at = now(), version = COALESCE($3, version), hostname = COALESCE($4, hostname), metrics = $5, public_ip = $6, updated_at = now() WHERE id = $1`,
        [c.id, status, body.version ?? null, body.hostname ?? null, JSON.stringify(body.metrics ?? {}), req.clientIp],
      );
      if (c.status !== status) {
        await audit.record({
          tenantId: c.tenant_id,
          actor: { type: 'connector', id: c.id, label: c.name },
          action: status === 'healthy' ? 'connector.healthy' : 'connector.degraded',
          result: status === 'healthy' ? 'success' : 'failure',
          target: { type: 'connector', id: c.id, label: c.name },
          sourceIp: req.clientIp,
          requestId: req.id,
          reason: `Status ${c.status} → ${status}`,
          details: { from: c.status },
        });
      }
      const apps = await db.query(
        `SELECT id, internal_host AS host, internal_port AS port, protocol FROM applications WHERE connector_group_id = $1 AND deleted_at IS NULL AND status <> 'decommissioned'`,
        [c.connector_group_id],
      );
      // Still on the previous credential (a renewal response was lost or never saved): renew now, before its grace period ends.
      return {
        ok: true,
        heartbeatIntervalSeconds: HEARTBEAT_SECONDS,
        apps,
        ...(c.mayRenewPrevious ? { renewCredential: true } : {}),
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/connector/v1/poll',
      summary: 'Long-poll for tunnel jobs (outbound-only transport)',
      tag: 'Connector protocol',
      auth: 'connector',
      preAuth: (req) => connectorAuth(req),
      query: z.object({
        wait: z.coerce.number().int().min(0).max(30).default(25),
        max: z.coerce.number().int().min(1).max(16).default(16),
      }),
    },
    async (req, reply, { query }) => {
      const gone = new AbortController();
      reply.raw.once('close', () => {
        if (!reply.raw.writableFinished) gone.abort();
      });
      const c = await connectorAuth(req);
      await app.deps.cluster.announce(c.id, c.connector_group_id, 'poll');
      const jobs = await hub.poll(c.id, c.connector_group_id, query.wait * 1000, query.max, gone.signal);
      return { jobs };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/connector/v1/respond/:jobId',
      summary: 'Return the result of a tunnel job',
      tag: 'Connector protocol',
      auth: 'connector',
      preAuth: async (req) => {
        const c = await connectorAuth(req);
        // Before up to 15 MB are read: an answer to a question we asked this connector, or (few at a time) perhaps one of another
        // replica. A hijacked connector could otherwise fill the memory with answers nobody waits for.
        const { jobId } = req.params as { jobId: string };
        if (hub.handedTo(c.id, jobId)) return;
        const done = app.deps.cluster.elsewhere(jobId) ? answers.take(c.id, 16) : null;
        if (!done) throw new AppError('NOT_FOUND', 'Unknown or expired job.');
        underWay.set(req, done);
      },
      bodyLimit: 15 * 1024 * 1024, // 10 MiB tunnel payload, base64-encoded (+33%), plus headers
      body: z.object({
        ok: z.boolean(),
        status: z.number().int().min(100).max(599).optional(),
        headers: z.record(z.string(), z.string()).optional(),
        setCookies: z.array(z.string().max(4096)).max(50).optional(),
        bodyB64: z.string().max(14_000_000).optional(),
        latencyMs: z.number().optional(),
        error: z.string().max(500).optional(),
      }),
    },
    async (req, _r, { body }) => {
      const c = await connectorAuth(req);
      if (
        !hub.respond(c.id, req.params.jobId!, body) &&
        !(await app.deps.cluster.forwardRespond(c.id, req.params.jobId!, body).catch(() => false))
      )
        throw new AppError('NOT_FOUND', 'Unknown or expired job.');
      return { ok: true };
    },
  );
}

function groupHealth(connectors: { status: string }[]): 'healthy' | 'degraded' | 'offline' | 'no_connectors' {
  if (!connectors.length) return 'no_connectors';
  const healthy = connectors.filter((c) => c.status === 'healthy').length;
  if (healthy === connectors.length) return 'healthy';
  if (healthy > 0) return 'degraded';
  return 'offline';
}
