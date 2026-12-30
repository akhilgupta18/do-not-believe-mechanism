import type { FastifyInstance, FastifyRequest } from 'fastify';
import { scopeToTenant } from '../db/scope.ts';
import { z } from 'zod';
import { createHmac, randomBytes } from 'node:crypto';
import { systemDb, type Db } from '../db/index.ts';
import { newId, safeEqual, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import {
  auditBase,
  denyInEmergencySession,
  hasForbiddenControlChars,
  requirePerm,
  route,
  safeName,
} from '../lib/http.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { recomputePostures } from '../services/posture.ts';
import { applyHosts, applyManaged, loadConnection, suggest, syncConnection } from '../services/edr.ts';
import { CROWDSTRIKE_CLOUDS, edrClient } from '../services/edrClients.ts';
import { isMdm, jamfServer } from '../services/mdmClients.ts';

/**
 * MDM / EDR signal integrations.
 *
 * Each integration gets a webhook URL and an HMAC secret. Senders POST JSON to
 *   /hooks/v1/signals/<integrationId>
 * with  X-DNB-Timestamp: <unix seconds>  and  X-DNB-Signature: v1=HMAC_SHA256(secret, "<ts>.<raw body>").
 * Requests older than 5 minutes are rejected (replay window).
 *
 * Event types (allowed per integration kind):
 *   device.compliance  (mdm, generic)  { device, managed?, compliant?, diskEncrypted?, osVersion? }
 *   edr.status         (edr, generic)  { device, edrRunning }
 *   edr.alert          (edr, generic)  { device?, user?, severity, title, description? }
 *   user.risk          (generic)       { user, severity, title, description? }
 * `device` matches on { id } or { serialNumber } — the latter only against an admin-bound MDM serial.
 *
 * MDM compliance is the authoritative "managed" attestation (users can never self-assert it), and
 * EDR alerts become risk signals that immediately influence access decisions.
 */

const REPLAY_WINDOW_S = 300;
const KIND_TYPES: Record<string, string[]> = {
  mdm: ['device.compliance'],
  edr: ['edr.status', 'edr.alert'],
  generic: ['device.compliance', 'edr.status', 'edr.alert', 'user.risk'],
};

const deviceRef = z.object({ id: z.string().max(64).optional(), serialNumber: z.string().max(100).optional() });
const severity = z.enum(['low', 'medium', 'high', 'critical']);
const event = z.discriminatedUnion('type', [
  z.object({
    type: z.literal('device.compliance'),
    device: deviceRef,
    managed: z.boolean().optional(),
    compliant: z.boolean().optional(),
    diskEncrypted: z.boolean().optional(),
    // Same format as agent check-ins: "macOS 14.5 (23F79)" would parse as 0 and block the device.
    // An unreadable one is left out: "not compliant" in the same event must still count.
    osVersion: z.string().max(200).optional(),
  }),
  z.object({ type: z.literal('edr.status'), device: deviceRef, edrRunning: z.boolean() }),
  z.object({
    type: z.literal('edr.alert'),
    device: deviceRef.optional(),
    user: z.object({ email: z.string().email() }).optional(),
    severity,
    title: z.string().min(1).max(200),
    description: z.string().max(1000).optional(),
  }),
  z.object({
    type: z.literal('user.risk'),
    user: z.object({ email: z.string().email() }),
    severity,
    title: z.string().min(1).max(200),
    description: z.string().max(1000).optional(),
  }),
]);
const payload = z.object({ events: z.array(z.unknown()).min(1).max(100) });

/**
 * Match MDM/EDR events to devices ONLY on identifiers the agent cannot forge: our device id (an MDM can
 * be given it through the agent's managed configuration) or an admin-bound `mdm_serial`. Serial numbers
 * and hostnames reported by the device agent itself are never trusted for this (a personal laptop could
 * claim a corporate laptop's serial and inherit its "managed + compliant" verdict).
 */
async function findDevice(db: Db, tenantId: string, ref: z.infer<typeof deviceRef>) {
  const cols = 'd.id, d.user_id, d.name';
  if (ref.id)
    return db.one<{ id: string; user_id: string; name: string }>(
      `SELECT ${cols} FROM devices d WHERE d.tenant_id = $1 AND d.id = $2 AND d.deleted_at IS NULL`,
      [tenantId, ref.id],
    );
  if (ref.serialNumber)
    return db.one<{ id: string; user_id: string; name: string }>(
      `SELECT ${cols} FROM devices d WHERE d.tenant_id = $1 AND lower(d.mdm_serial) = lower($2) AND d.deleted_at IS NULL`,
      [tenantId, ref.serialNumber],
    );
  return undefined;
}

export default async function integrationRoutes(app: FastifyInstance) {
  const { db, audit, config, metrics } = app.deps;
  const hookUrl = (id: string) => `${config.publicUrl.replace(/\/$/, '')}/hooks/v1/signals/${id}`;

  // ---- Admin ----------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/integrations',
      summary: 'MDM / EDR signal integrations',
      tag: 'Devices',
      permission: 'devices:read',
    },
    async (req) => {
      const a = requirePerm(req, 'devices:read');
      const rows = await db.query<{ id: string; provider: string }>(
        `SELECT id, name, kind, provider, region, client_id, enabled, last_event_at, events_total, created_at, hosts_at, failures, last_error,
        (SELECT count(*)::int FROM edr_hosts h WHERE h.integration_id = signal_integrations.id) AS hosts, (SELECT count(*)::int FROM devices v WHERE ((v.edr_integration_id = signal_integrations.id AND v.edr_host_id IS NOT NULL) OR (v.mdm_integration_id = signal_integrations.id AND v.mdm_host_id IS NOT NULL)) AND v.deleted_at IS NULL) AS linked FROM signal_integrations WHERE tenant_id = $1 AND deleted_at IS NULL ORDER BY created_at`,
        [a.tenantId],
      );
      return { items: rows.map((r) => ({ ...r, webhookUrl: r.provider === 'webhook' ? hookUrl(r.id) : null })) };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/integrations',
      summary: 'Create an MDM/EDR integration (secret shown once)',
      tag: 'Devices',
      permission: 'devices:write',
      body: z.object({ name: safeName(80), kind: z.enum(['mdm', 'edr', 'generic']) }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'devices:write');
      // Its secret can later mark any device managed and compliant: lasting power, like an agent credential or a SCIM token.
      denyInEmergencySession(a, 'create device integrations');
      requireRecentStrongAuth(a, 'creating a device integration');
      const id = newId('intg');
      const secret = randomBytes(32).toString('base64url');
      await db.query(
        `INSERT INTO signal_integrations (id, tenant_id, name, kind, secret_enc) VALUES ($1,$2,$3,$4,$5)`,
        [id, a.tenantId, body.name, body.kind, await app.deps.keys.encrypt(a.tenantId, 'integration.secret', secret)],
      );
      await audit.record({
        ...auditBase(req),
        action: 'integration.created',
        result: 'success',
        target: { type: 'integration', id, label: body.name },
        details: { kind: body.kind },
      });
      reply.status(201);
      return { id, webhookUrl: hookUrl(id), secret, allowedEvents: KIND_TYPES[body.kind] };
    },
  );
  route(
    app,
    {
      method: 'DELETE',
      url: '/api/integrations/:id',
      summary: 'Delete an integration (its webhook stops working)',
      tag: 'Devices',
      permission: 'devices:write',
    },
    async (req) => {
      const a = requirePerm(req, 'devices:write');
      denyInEmergencySession(a, 'delete device integrations'); // as for unlinking one computer: it takes away what the service says
      requireRecentStrongAuth(a, 'deleting a device integration'); // what it said against computers ends with it
      const r = await db.one<{ name: string }>(
        `UPDATE signal_integrations SET deleted_at = now(), enabled = false, secret_enc = '' WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id],
      );
      if (!r) throw notFound('Integration');
      // Nobody is left to take its verdicts back: a computer it called bad would stay blocked for good. What the agent reports
      // counts again. "Managed" stays (an administrator may have confirmed it too), and the answer says how many there are.
      const mdm = await db.query<{ id: string; managed: boolean }>(
        `UPDATE devices SET mdm_compliant = NULL, vendor_disk_encrypted = NULL, vendor_os_version = NULL, disk_encrypted = COALESCE(agent_disk_encrypted, disk_encrypted),
        mdm_source = NULL, mdm_integration_id = NULL, mdm_host_id = NULL, updated_at = now() WHERE tenant_id = $1 AND mdm_integration_id = $2 AND deleted_at IS NULL RETURNING id, managed`,
        [a.tenantId, req.params.id],
      );
      const edr = await db.query<{ id: string }>(
        `UPDATE devices SET vendor_edr_running = NULL, edr_running = COALESCE(agent_edr_running, edr_running), edr_integration_id = NULL, edr_host_id = NULL, updated_at = now()
        WHERE tenant_id = $1 AND edr_integration_id = $2 AND deleted_at IS NULL RETURNING id`,
        [a.tenantId, req.params.id],
      );
      await db.query(
        `UPDATE risk_signals SET status = 'resolved', resolved_at = now(), resolved_by = $3 WHERE tenant_id = $1 AND integration_id = $2 AND status = 'open'`,
        [a.tenantId, req.params.id, a.userId],
      );
      await db.query(`DELETE FROM edr_hosts WHERE integration_id = $1`, [req.params.id]); // its list of computers has no use any more
      const ids = new Set([...mdm, ...edr].map((x) => x.id));
      const stillManaged = mdm.filter((x) => x.managed).length;
      await audit.record({
        ...auditBase(req),
        action: 'integration.deleted',
        result: 'success',
        target: { type: 'integration', id: req.params.id, label: r.name },
        details: { devices: ids.size, stillManaged },
      });
      await recomputePostures(db, audit, metrics, a.tenantId, ids, req.id);
      return { ok: true, devices: ids.size, stillManaged };
    },
  );

  // ---- Endpoint protection that DNB asks itself ------------------------------------------------------
  const key = z.discriminatedUnion('provider', [
    z.object({
      provider: z.literal('crowdstrike'),
      region: z.enum(Object.keys(CROWDSTRIKE_CLOUDS) as [string, ...string[]]),
      clientId: z.string().regex(/^[0-9a-f]{32}$/i, 'The client ID has 32 letters and digits'),
      secret: z.string().min(20).max(200),
    }),
    z.object({
      provider: z.literal('intune'),
      region: z.uuid('The Entra tenant is its ID, like 1a2b3c4d-…'),
      clientId: z.uuid('The application (client) ID, like 1a2b3c4d-…'),
      secret: z.string().min(20).max(200),
    }),
    z.object({
      provider: z.literal('jamf'),
      region: z
        .string()
        .max(253)
        .transform(
          (v, ctx) =>
            jamfServer(v) ??
            (ctx.addIssue({ code: 'custom', message: 'The name of your Jamf server, like acme.jamfcloud.com' }),
            z.NEVER),
        ),
      clientId: z.string().regex(/^[A-Za-z0-9-]{8,100}$/, 'The client ID of the API client'),
      secret: z.string().min(20).max(300),
    }),
    z.object({
      provider: z.literal('defender'),
      region: z.uuid('The Entra tenant is its ID, like 1a2b3c4d-…'),
      clientId: z.uuid('The application (client) ID, like 1a2b3c4d-…'),
      secret: z.string().min(20).max(200),
    }),
  ]);
  /** Tried before it is saved: both lists have to be readable. */
  const tryKey = async (k: z.infer<typeof key>) => {
    try {
      const c = edrClient(
        k.provider,
        { region: k.region, clientId: k.clientId, secret: k.secret },
        config.allowPrivateIdpUrls,
      );
      await c.alerts(new Date());
      return (await c.hosts()).length;
    } catch (e) {
      throw new AppError(
        'VALIDATION_FAILED',
        `The connection doesn't work, and was not saved. ${(e as Error).message}`,
        { fields: [{ path: 'secret', message: (e as Error).message }] },
      );
    }
  };
  /** A device can be linked to a computer of each: columns edr_… and mdm_…. */
  const linkOf = (c: { provider: string }) => (isMdm(c.provider) ? 'mdm' : 'edr');
  const connection = async (tenantId: string, id: string) => {
    const c = await loadConnection(db, tenantId, id);
    if (!c) throw notFound('Connection');
    return c;
  };
  route(
    app,
    {
      method: 'POST',
      url: '/api/integrations/connect',
      summary:
        'Connect CrowdStrike Falcon, Microsoft Defender, Intune or Jamf Pro: DNB reads alerts and computers with a key of yours',
      tag: 'Devices',
      permission: 'devices:write',
      rateLimit: { max: config.env === 'test' ? 1000 : 10, timeWindow: '1 minute' },
      body: z.object({ name: safeName(80), key }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'devices:write');
      denyInEmergencySession(a, 'connect endpoint protection');
      requireRecentStrongAuth(a, 'connecting endpoint protection');
      const computers = await tryKey(body.key);
      const id = newId('intg');
      await db.query(
        `INSERT INTO signal_integrations (id, tenant_id, name, kind, provider, region, client_id, secret_enc) VALUES ($1,$2,$3,$8,$4,$5,$6,$7)`,
        [
          id,
          a.tenantId,
          body.name,
          body.key.provider,
          body.key.region,
          body.key.clientId,
          await app.deps.keys.encrypt(a.tenantId, 'integration.secret', body.key.secret),
          isMdm(body.key.provider) ? 'mdm' : 'edr',
        ],
      );
      await audit.record({
        ...auditBase(req),
        action: 'integration.connected',
        result: 'success',
        target: { type: 'integration', id, label: body.name },
        details: { provider: body.key.provider, region: body.key.region, computers },
      });
      // The first round at once: the page then shows the computers.
      await syncConnection(app.deps, await connection(a.tenantId, id)).catch(() => undefined);
      reply.status(201);
      return { id, computers };
    },
  );
  route(
    app,
    {
      method: 'PUT',
      url: '/api/integrations/:id/key',
      summary: 'A new key for a connection to endpoint protection (tried first)',
      tag: 'Devices',
      permission: 'devices:write',
      body: key,
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'devices:write');
      denyInEmergencySession(a, 'change the key of endpoint protection');
      requireRecentStrongAuth(a, 'changing the key of endpoint protection');
      const c = await connection(a.tenantId, req.params.id!);
      // Another service or customer would list other computers under the links that exist.
      if (body.provider !== c.provider || body.region !== c.region)
        throw new AppError(
          'VALIDATION_FAILED',
          'The new key has to be of the same service and region. For another one, add a new connection.',
        );
      await tryKey(body);
      await db.query(
        `UPDATE signal_integrations SET client_id = $2, secret_enc = $3, next_sync_at = now() WHERE id = $1`,
        [c.id, body.clientId, await app.deps.keys.encrypt(a.tenantId, 'integration.secret', body.secret)],
      );
      await audit.record({
        ...auditBase(req),
        action: 'integration.connected',
        result: 'success',
        target: { type: 'integration', id: c.id, label: c.name },
        details: { provider: c.provider, region: c.region, newKey: true },
      });
      return { ok: true };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/integrations/:id/sync',
      summary: 'Read alerts and computers from endpoint protection now',
      tag: 'Devices',
      permission: 'devices:write',
      rateLimit: { max: config.env === 'test' ? 1000 : 6, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = requirePerm(req, 'devices:write');
      const c = await connection(a.tenantId, req.params.id!);
      try {
        return { ok: true, ...(await syncConnection(app.deps, { ...c, hosts_at: null })) };
      } catch (e) {
        throw new AppError('UPSTREAM_ERROR', (e as Error).message);
      }
    },
  );
  route(
    app,
    {
      method: 'GET',
      url: '/api/integrations/:id/hosts',
      summary: 'Computers endpoint protection knows, which device each is, and what DNB suggests',
      tag: 'Devices',
      permission: 'devices:read',
    },
    async (req) => {
      const a = requirePerm(req, 'devices:read');
      const c = await connection(a.tenantId, req.params.id!);
      const of = linkOf(c);
      const hosts = await db.query<{
        host_id: string;
        hostname: string | null;
        serial_number: string | null;
        device_id: string | null;
      }>(
        `SELECT h.host_id, h.hostname, h.serial_number, h.platform, h.last_seen_at, h.state, h.managed, h.compliant, h.encrypted, v.id AS device_id,
             (SELECT v.name || ' (' || u.email || ')' || CASE WHEN v.lost_at IS NOT NULL THEN ', reported lost' ELSE '' END FROM users u WHERE u.id = v.user_id) AS device_name FROM edr_hosts h
      LEFT JOIN devices v ON v.${of}_integration_id = h.integration_id AND v.${of}_host_id = h.host_id AND v.deleted_at IS NULL WHERE h.integration_id = $1 ORDER BY v.id IS NOT NULL, lower(h.hostname), h.host_id LIMIT 20000`,
        [c.id],
      );
      const devices = await db.query<{
        id: string;
        hostname: string | null;
        serial_number: string | null;
        mdm_serial: string | null;
        edr_host_id: string | null;
        edr_integration_id: string | null;
      }>(
        `SELECT v.id, v.name, v.hostname, v.serial_number, v.mdm_serial, v.${of}_host_id AS edr_host_id, v.${of}_integration_id AS edr_integration_id, u.email AS user_email FROM devices v JOIN users u ON u.id = v.user_id
      WHERE v.tenant_id = $1 AND v.deleted_at IS NULL AND v.lost_at IS NULL ORDER BY lower(v.name)`,
        [a.tenantId],
      );
      return {
        hosts,
        devices: devices.map(({ edr_integration_id, ...v }) => ({
          ...v,
          linkedElsewhere: !!v.edr_host_id && edr_integration_id !== c.id,
        })),
        suggestions: suggest(
          hosts.filter((h) => !h.device_id),
          devices.filter((v) => !v.edr_host_id),
        ),
      };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/integrations/:id/links',
      summary: 'Say which computer of endpoint protection is which device (hostId null: none)',
      tag: 'Devices',
      permission: 'devices:write',
      body: z.object({
        links: z
          .array(z.object({ deviceId: z.string().max(64), hostId: z.string().max(200).nullable() }))
          .min(1)
          .max(1000),
      }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'devices:write');
      const c = await connection(a.tenantId, req.params.id!);
      const of = linkOf(c);
      const mdm = isMdm(c.provider);
      // "Managed" opens apps: the same as marking the device by hand (PATCH /api/devices/:id).
      if (mdm) {
        denyInEmergencySession(a, 'mark devices as managed');
        requireRecentStrongAuth(a, 'marking devices as managed');
      }
      // Taking a link away also takes away what the service says against that computer.
      if (body.links.some((l) => l.hostId === null)) {
        denyInEmergencySession(a, 'unlink computers from endpoint protection');
        requireRecentStrongAuth(a, 'unlinking a computer from endpoint protection');
      }
      if (
        new Set(body.links.map((l) => l.deviceId)).size < body.links.length ||
        new Set(body.links.filter((l) => l.hostId).map((l) => l.hostId)).size <
          body.links.filter((l) => l.hostId).length
      )
        throw new AppError('VALIDATION_FAILED', 'Name each device and each computer once.');
      let changed: string[] = [];
      await db.tx(async (t) => {
        // Linked the wrong way round: a computer that goes to another device of this list is free first.
        const held = await t.query<{ id: string; host: string }>(
          `SELECT id, ${of}_host_id AS host FROM devices WHERE tenant_id = $1 AND ${of}_integration_id = $2 AND id = ANY($3) AND deleted_at IS NULL`,
          [a.tenantId, c.id, body.links.map((l) => l.deviceId)],
        );
        const moved = held
          .filter((x) => body.links.some((l) => l.hostId === x.host && l.deviceId !== x.id))
          .map((x) => ({ deviceId: x.id, hostId: null as string | null }));
        for (const l of [...moved, ...body.links]) {
          const v = await t.one<{ id: string; edr_host_id: string | null; edr_integration_id: string | null }>(
            `SELECT id, ${of}_host_id AS edr_host_id, ${of}_integration_id AS edr_integration_id FROM devices WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL FOR UPDATE`,
            [a.tenantId, l.deviceId],
          );
          if (!v) throw notFound('Device');
          if (v.edr_host_id && v.edr_integration_id !== c.id)
            throw new AppError('CONFLICT', 'This device is linked to another connection. Remove that link first.');
          if (
            l.hostId &&
            !(await t.one(`SELECT 1 FROM edr_hosts WHERE integration_id = $1 AND host_id = $2`, [c.id, l.hostId]))
          )
            throw notFound('Computer');
          if (
            l.hostId &&
            (await t.one(
              `SELECT 1 FROM devices WHERE ${of}_integration_id = $1 AND ${of}_host_id = $2 AND id <> $3 AND deleted_at IS NULL`,
              [c.id, l.hostId, v.id],
            ))
          )
            throw new AppError('CONFLICT', 'This computer is linked to another device already.');
          if (l.hostId === v.edr_host_id) continue;
          if (mdm) {
            // Without a link nobody vouches for it any more: not managed, until somebody says so again.
            await t.query(
              `UPDATE devices SET mdm_integration_id = $2, mdm_host_id = $3, managed = false, mdm_compliant = NULL, vendor_disk_encrypted = NULL, disk_encrypted = COALESCE(agent_disk_encrypted, disk_encrypted), mdm_source = $4, updated_at = now() WHERE id = $1`,
              [v.id, l.hostId ? c.id : null, l.hostId, l.hostId ? c.name : null],
            );
            changed.push(v.id);
            continue;
          }
          if (v.edr_host_id) {
            // Another computer than before is the same as taking the link away: what was said against the old one no longer counts for this person.
            denyInEmergencySession(a, 'unlink computers from endpoint protection');
            requireRecentStrongAuth(a, 'unlinking a computer from endpoint protection');
            await t.query(
              `UPDATE risk_signals SET status = 'resolved', resolved_at = now(), resolved_by = $3 WHERE integration_id = $1 AND external_id = 'contained:' || $2 AND status = 'open'`,
              [c.id, v.id, a.userId],
            );
            await t.query(
              `UPDATE risk_signals SET device_id = NULL, user_id = NULL WHERE integration_id = $1 AND device_id = $2 AND status = 'open' AND edr_host = $3`,
              [c.id, v.id, v.edr_host_id],
            );
          }
          await t.query(
            l.hostId
              ? `UPDATE devices SET edr_integration_id = $2, edr_host_id = $3, vendor_edr_running = NULL, updated_at = now() WHERE id = $1`
              : `UPDATE devices SET edr_integration_id = CASE WHEN $3::text IS NULL THEN NULL ELSE $2 END, edr_host_id = NULL, vendor_edr_running = NULL, edr_running = COALESCE(agent_edr_running, edr_running), updated_at = now() WHERE id = $1`,
            [v.id, c.id, l.hostId],
          );
          changed.push(v.id);
        }
        changed = [...new Set(changed)];
        if (changed.length)
          await audit.record(
            {
              ...auditBase(req),
              action: mdm ? 'device.mdm_linked' : 'device.edr_linked',
              result: 'success',
              target: { type: 'integration', id: c.id, label: c.name },
              details: {
                linked: body.links.filter((l) => l.hostId).length,
                unlinked: body.links.filter((l) => !l.hostId).length,
                devices: changed.slice(0, 50),
              },
            },
            t,
          );
      });
      // Open alerts that waited for a device count for its owner now.
      if (changed.length && mdm) {
        await applyManaged(app.deps, c);
        await recomputePostures(db, audit, metrics, a.tenantId, changed, req.id);
      }
      if (changed.length && !mdm) {
        await db.query(
          `UPDATE risk_signals r SET device_id = v.id, user_id = v.user_id FROM devices v WHERE r.integration_id = $1 AND r.status = 'open' AND r.device_id IS NULL AND v.edr_integration_id = $1 AND v.id = ANY($2) AND r.edr_host = v.edr_host_id`,
          [c.id, changed],
        );
        await applyHosts(app.deps, c);
        await recomputePostures(db, audit, metrics, a.tenantId, changed, req.id);
      }
      return { ok: true, changed: changed.length };
    },
  );

  // ---- Webhook (server-to-server; outside /api so cookie/CSRF logic never applies) ----------------
  await app.register(async (hooks) => {
    hooks.addContentTypeParser('application/json', { parseAs: 'string', bodyLimit: 512 * 1024 }, (_req, body, done) =>
      done(null, body),
    );
    hooks.post(
      '/hooks/v1/signals/:id',
      { config: { rateLimit: { max: config.env === 'test' ? 10_000 : 600, timeWindow: '1 minute' } } },
      async (req: FastifyRequest<{ Params: { id: string } }>, reply) => {
        const integ = await db.one<{
          id: string;
          tenant_id: string;
          name: string;
          kind: string;
          secret_enc: string;
          enabled: boolean;
        }>(
          `SELECT id, tenant_id, name, kind, secret_enc, enabled FROM signal_integrations WHERE id = $1 AND provider = 'webhook' AND deleted_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
          [req.params.id],
        );
        if (integ) scopeToTenant(integ.tenant_id);
        const raw = typeof req.body === 'string' ? req.body : '';
        const ts = String(req.headers['x-dnb-timestamp'] ?? '');
        const sig = String(req.headers['x-dnb-signature'] ?? '');
        const fresh = /^\d{9,11}$/.test(ts) && Math.abs(Date.now() / 1000 - Number(ts)) <= REPLAY_WINDOW_S;
        const valid =
          !!integ &&
          integ.enabled &&
          fresh &&
          safeEqual(
            sig,
            'v1=' +
              createHmac(
                'sha256',
                integ ? await app.deps.keys.decrypt(integ.tenant_id, 'integration.secret', integ.secret_enc) : 'x',
              )
                .update(`${ts}.${raw}`)
                .digest('hex'),
          );
        // Replay protection: each signature is accepted once within the replay window.
        const nonce = sha256(`dnb-nonce:${integ?.id}.${sig}`);
        if (valid) {
          await systemDb(db).query(`DELETE FROM webhook_nonces WHERE seen_at < now() - interval '10 minutes'`);
          const first = await systemDb(db).query(
            `INSERT INTO webhook_nonces (signature_hash) VALUES ($1) ON CONFLICT DO NOTHING RETURNING signature_hash`,
            [nonce],
          );
          if (!first.length) {
            await audit.record({
              tenantId: integ!.tenant_id,
              actor: { type: 'system', id: integ!.id, label: `Integration: ${integ!.name}` },
              action: 'integration.rejected',
              result: 'denied',
              sourceIp: req.clientIp,
              requestId: req.id,
              reason: 'replayed request',
            });
            return reply.status(409).send({
              error: {
                code: 'CONFLICT',
                message: 'This signed request was already processed (replay).',
                requestId: req.id,
              },
            });
          }
        }
        if (!valid) {
          if (integ)
            await audit.record({
              tenantId: integ.tenant_id,
              actor: { type: 'system', id: integ.id, label: `Integration: ${integ.name}` },
              action: 'integration.rejected',
              result: 'denied',
              sourceIp: req.clientIp,
              requestId: req.id,
              reason: !integ.enabled
                ? 'integration disabled'
                : !fresh
                  ? 'timestamp outside the 5-minute window'
                  : 'bad signature',
            });
          return reply
            .status(401)
            .send({ error: { code: 'UNAUTHENTICATED', message: 'Invalid or expired signature.', requestId: req.id } });
        }
        let body: z.infer<typeof payload>;
        try {
          body = payload.parse(JSON.parse(raw));
        } catch {
          return reply.status(400).send({
            error: {
              code: 'VALIDATION_FAILED',
              message: 'Body must be {"events":[...]} with 1–100 events.',
              requestId: req.id,
            },
          });
        }
        const actor = { type: 'system' as const, id: integ!.id, label: `Integration: ${integ!.name}` };
        const results: {
          index: number;
          status: 'applied' | 'unmatched' | 'ignored' | 'invalid' | 'not_allowed';
          deviceId?: string;
          message?: string;
        }[] = [];
        const touched = new Set<string>();
        // All or nothing: after an error in the middle the sender repeats the request, and it is taken as new.
        try {
          await db.tx(async (t) => {
            for (const [index, rawEv] of body.events.entries()) {
              // This body is parsed here (the signature covers the raw bytes), so the global input hygiene didn't see it.
              if (hasForbiddenControlChars(rawEv)) {
                results.push({ index, status: 'invalid', message: 'Control characters are not allowed.' });
                continue;
              }
              const parsed = event.safeParse(rawEv);
              if (!parsed.success) {
                results.push({ index, status: 'invalid', message: parsed.error.issues[0]?.message });
                continue;
              }
              const ev = parsed.data;
              let note: string | undefined;
              if (ev.type === 'device.compliance' && ev.osVersion !== undefined) {
                ev.osVersion = ev.osVersion.trim();
                if (!/^[0-9][0-9A-Za-z.\-]{0,30}$/.test(ev.osVersion)) {
                  note = 'osVersion was ignored: use a version like 14.5 or 10.0.22631';
                  delete ev.osVersion;
                }
              }
              if (!KIND_TYPES[integ!.kind]!.includes(ev.type)) {
                results.push({
                  index,
                  status: 'not_allowed',
                  message: `A ${integ!.kind} integration cannot send ${ev.type}`,
                });
                continue;
              }
              const tenantId = integ!.tenant_id;
              if (ev.type === 'device.compliance' || ev.type === 'edr.status') {
                const d = await findDevice(t, tenantId, ev.device);
                if (!d) {
                  results.push({ index, status: 'unmatched' });
                  continue;
                }
                if (
                  ev.type === 'device.compliance' &&
                  (
                    await t.one<{ l: boolean }>(`SELECT mdm_host_id IS NOT NULL AS l FROM devices WHERE id = $1`, [
                      d.id,
                    ])
                  )?.l
                ) {
                  results.push({
                    index,
                    status: 'ignored',
                    deviceId: d.id,
                    message: 'This device is linked to device management that DNB asks itself; only that counts.',
                  });
                  continue;
                }
                if (ev.type === 'device.compliance') {
                  // Vendor attestation is stored apart from what the agent reports; effective = agent AND vendor.
                  await t.query(
                    `UPDATE devices SET managed = COALESCE($2, managed), mdm_compliant = COALESCE($3, mdm_compliant), os_version = COALESCE($5, os_version), vendor_os_version = COALESCE($5, vendor_os_version),
                              vendor_disk_encrypted = COALESCE($4, vendor_disk_encrypted),
                              disk_encrypted = CASE WHEN $4::boolean IS NULL THEN disk_encrypted ELSE $4::boolean AND COALESCE(agent_disk_encrypted, true) END,
                              mdm_source = $6, mdm_integration_id = $7, mdm_updated_at = now(), updated_at = now() WHERE id = $1`,
                    [
                      d.id,
                      ev.managed ?? null,
                      ev.compliant ?? null,
                      ev.diskEncrypted ?? null,
                      ev.osVersion ?? null,
                      integ!.name,
                      integ!.id,
                    ],
                  );
                  await audit.record(
                    {
                      tenantId,
                      actor,
                      action: 'device.mdm_attested',
                      result: ev.compliant === false ? 'failure' : 'info',
                      target: { type: 'device', id: d.id, label: d.name },
                      deviceId: d.id,
                      requestId: req.id,
                      details: {
                        managed: ev.managed,
                        compliant: ev.compliant,
                        diskEncrypted: ev.diskEncrypted,
                        osVersion: ev.osVersion,
                      },
                    },
                    t,
                  );
                } else if (
                  (
                    await t.one<{ l: boolean }>(`SELECT edr_host_id IS NOT NULL AS l FROM devices WHERE id = $1`, [
                      d.id,
                    ])
                  )?.l
                ) {
                  // DNB asks the vendor itself about this one: a script must neither overrule that nor break the link.
                  results.push({
                    index,
                    status: 'ignored',
                    deviceId: d.id,
                    message: 'This device is linked to endpoint protection that DNB asks itself; only that counts.',
                  });
                  continue;
                } else {
                  await t.query(
                    `UPDATE devices SET vendor_edr_running = $2, edr_running = $2 AND COALESCE(agent_edr_running, true), edr_integration_id = $3, updated_at = now() WHERE id = $1`,
                    [d.id, ev.edrRunning, integ!.id],
                  );
                  await audit.record(
                    {
                      tenantId,
                      actor,
                      action: 'device.edr_status',
                      result: ev.edrRunning ? 'info' : 'failure',
                      target: { type: 'device', id: d.id, label: d.name },
                      deviceId: d.id,
                      requestId: req.id,
                      details: { edrRunning: ev.edrRunning },
                    },
                    t,
                  );
                }
                touched.add(d.id);
                results.push({ index, status: 'applied', deviceId: d.id, ...(note ? { message: note } : {}) });
              } else {
                const d = ev.type === 'edr.alert' && ev.device ? await findDevice(t, tenantId, ev.device) : undefined;
                const user = ev.user
                  ? await t.one<{ id: string }>(
                      `SELECT id FROM users WHERE tenant_id = $1 AND lower(email) = lower($2) AND deleted_at IS NULL`,
                      [tenantId, ev.user.email],
                    )
                  : undefined;
                const userId = user?.id ?? d?.user_id;
                if (!userId && !d) {
                  results.push({ index, status: 'unmatched' });
                  continue;
                }
                const riskId = newId('risk');
                await t.query(
                  `INSERT INTO risk_signals (id, tenant_id, user_id, device_id, kind, severity, description, source) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)`,
                  [
                    riskId,
                    tenantId,
                    userId ?? null,
                    d?.id ?? null,
                    ev.type === 'edr.alert' ? 'edr_alert' : 'idp_risk',
                    ev.severity,
                    `${ev.title}${ev.description ? ` — ${ev.description}` : ''}`.slice(0, 500),
                    integ!.name,
                  ],
                );
                await audit.record(
                  {
                    tenantId,
                    actor,
                    action: 'risk.raised',
                    result: 'info',
                    target: { type: userId ? 'user' : 'device', id: userId ?? d?.id },
                    deviceId: d?.id,
                    requestId: req.id,
                    reason: ev.title,
                    riskContext: { severity: ev.severity, kind: ev.type },
                  },
                  t,
                );
                results.push({ index, status: 'applied', deviceId: d?.id });
              }
            }
          });
        } catch (e) {
          await systemDb(db).query(`DELETE FROM webhook_nonces WHERE signature_hash = $1`, [nonce]);
          throw e;
        }
        const refused = results.filter((r) => r.status === 'invalid' || r.status === 'not_allowed');
        if (refused.length)
          await audit.record({
            tenantId: integ!.tenant_id,
            actor,
            action: 'integration.rejected',
            result: 'failure',
            sourceIp: req.clientIp,
            requestId: req.id,
            reason: `${refused.length} event(s) could not be used: ${refused[0]!.message ?? refused[0]!.status}`.slice(
              0,
              300,
            ),
          });
        const strangers = results.filter((r) => r.status === 'unmatched').length;
        if (strangers)
          await audit.record({
            tenantId: integ!.tenant_id,
            actor,
            action: 'integration.unmatched',
            result: 'info',
            sourceIp: req.clientIp,
            requestId: req.id,
            reason: `${strangers} event(s) were about a computer or person DNB doesn't know: nothing was done with them.`,
          });
        await recomputePostures(db, audit, metrics, integ!.tenant_id, touched, req.id);
        await db.query(
          `UPDATE signal_integrations SET last_event_at = now(), events_total = events_total + $2 WHERE id = $1`,
          [integ!.id, results.filter((r) => r.status === 'applied').length],
        );
        return { accepted: results.filter((r) => r.status === 'applied').length, results };
      },
    );
  });
}
