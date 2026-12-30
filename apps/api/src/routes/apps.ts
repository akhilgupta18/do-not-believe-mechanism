import { MAX_SIGN_IN_PATHS, signInPathOk } from '../services/proxy/signIn.ts';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { Db } from '../db/index.ts';
import { asSystem } from '../db/scope.ts';
import { mayDecide, passToOwner } from '../services/accessReviews.ts';
import { getSettings, assertQuota } from '../services/tenant.ts';
import { z } from 'zod';
import { REQUEST_DURATIONS } from './accessRequests.ts';
import { randomBytes } from 'node:crypto';
import { APP_TYPES, SENSITIVITIES, type AppType } from '@dnb/shared';
import { describePolicy } from '@dnb/policy';
import { newId } from '../lib/crypto.ts';
import { appOrigin } from '../config.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { whoHasAccess } from '../services/entitlements.ts';
import { changeLines, secondAdmin } from '../services/secondAdmin.ts';
import { AppError, notFound } from '../lib/errors.ts';
import {
  auditBase,
  can,
  denyInEmergencySession,
  patchSchema,
  requirePerm,
  route,
  type AuthContext,
  likeParam,
  safeName,
  safeText,
} from '../lib/http.ts';
import {
  loadPolicies,
  loadTargets,
  connectorGroupHealthy,
  rowToPolicy,
  type AppFacts,
  type PolicyRow,
} from '../services/context.ts';
import { NoConnectorError, TunnelTimeoutError } from '../services/tunnel.ts';

const DEFAULT_PORT: Record<AppType, number> = {
  web: 443,
  ssh: 22,
  tcp: 443,
  database: 5432,
  kubernetes: 443,
  generic: 443,
};
const DEFAULT_PROTOCOL: Record<AppType, string> = {
  web: 'https',
  ssh: 'ssh',
  tcp: 'tcp',
  database: 'postgres',
  kubernetes: 'https',
  generic: 'tcp',
};

// Hostnames/IPs only: no scheme, path, credentials or whitespace.
const hostRe =
  /^(?=.{1,253}$)([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$|^\d{1,3}(\.\d{1,3}){3}$/;
const aliasRe = /^[a-z0-9]([a-z0-9-]{0,40}[a-z0-9])?$/;

const appBody = z.object({
  name: safeName(80),
  description: safeText(500).default(''),
  appType: z.enum(APP_TYPES as [AppType, ...AppType[]]),
  environment: z.enum(['production', 'staging', 'development']).default('production'),
  /** How the app speaks: https or http for web apps; for other types a name shown to people. */
  protocol: z
    .string()
    .trim()
    .toLowerCase()
    .regex(/^[a-z][a-z0-9+.-]{0,19}$/, 'Letters and digits only, e.g. https')
    .optional(),
  internalHost: z
    .string()
    .trim()
    .regex(hostRe, 'Enter a hostname or IP address only (no http:// or path), e.g. wiki.corp.internal'),
  internalPort: z.coerce.number().int().min(1).max(65535).optional(),
  publicAlias: z
    .string()
    .trim()
    .toLowerCase()
    .regex(aliasRe, 'Use lowercase letters, numbers and dashes, e.g. team-wiki'),
  sensitivity: z.enum(SENSITIVITIES as ['low', 'medium', 'high', 'critical']).default('medium'),
  ownerUserId: z.string().max(64).nullable().optional(),
  connectorGroupId: z.string().max(64).nullable().optional(),
  icon: z.string().max(8).default(''),
  /** Just-in-time access: people may ask for this app for a while; its owner or a security admin decides. */
  requestsEnabled: z.boolean().optional(),
  requestMaxMinutes: z
    .number()
    .int()
    .refine((m) => REQUEST_DURATIONS.includes(m), 'Choose one of the offered durations.')
    .optional(),
  /** People confirm with a passkey each time they open it. */
  confirmSessions: z.boolean().optional(),
  /** An MCP server (web apps only): agents only, each tool call checked against the agent policy's tool rules. */
  mcpServer: z.boolean().optional(),
  /** The MCP server's one endpoint (Streamable HTTP): agents reach no other path of it. */
  mcpPath: z
    .string()
    .max(200)
    .refine(mcpPathOk, 'A path such as /mcp: letters, digits and . _ ~ - between slashes.')
    .optional(),
  /** Where the app's own single sign-on answer arrives as a form post from the provider's site (web apps only). */
  signInPaths: z
    .array(
      z.string().trim().refine(signInPathOk, 'A path such as /saml/acs, as your provider has it, without https://…'),
    )
    .max(MAX_SIGN_IN_PATHS)
    .transform((p) => [...new Set(p)])
    .optional(),
});

/** `/`, or segments of plain characters (no dot segments, no encoding): compared as written with the request's path. */
function mcpPathOk(p: string): boolean {
  if (!p.startsWith('/')) return false;
  const segs = p.slice(1).split('/');
  return segs.every((seg, i) =>
    seg === '' ? i === segs.length - 1 : seg !== '.' && seg !== '..' && /^[\w.~-]+$/.test(seg),
  );
}

const APP_COLS = `a.id, a.name, a.description, a.app_type, a.environment, a.protocol, a.internal_host, a.internal_port, a.public_alias, a.sensitivity,
  a.connector_group_id, a.status, a.health_status, a.last_health_check_at, a.icon, a.owner_user_id, a.secret_version, a.created_at, a.updated_at, a.mcp, a.mcp_path, a.sign_in_paths, a.requests_enabled, a.request_max_minutes, a.confirm_sessions,
  o.display_name AS owner_name, o.email AS owner_email, cg.name AS connector_group_name`;

/**
 * App targets are reached by connectors inside private networks. Never allow link-local / cloud
 * metadata / unspecified targets (credential theft via the connector), and allow loopback (the
 * connector host's own services) only for security admins — not for application owners.
 */
const METADATA_HOSTS = new Set([
  'metadata',
  'metadata.google.internal',
  'instance-data',
  'instance-data.ec2.internal',
  'metadata.azure.com',
  'metadata.packet.net',
]);
export function targetProblem(host: string, isAdmin: boolean): string | null {
  const h = host.toLowerCase().replace(/\.$/, '');
  if (METADATA_HOSTS.has(h)) return 'Cloud metadata endpoints cannot be published as applications.';
  // Only canonical IPv4 is accepted: resolvers also read "127.1", "2130706433", "0x7f000001" or
  // "0177.0.0.1" as addresses, which would slip past the checks below.
  const labels = h.split('.');
  if (labels.every((l) => /^(0x[0-9a-f]*|\d+)$/.test(l)) && !/^(0|[1-9]\d{0,2})(\.(0|[1-9]\d{0,2})){3}$/.test(h))
    return 'Enter the IPv4 address in its usual form (four numbers, e.g. 10.0.4.12), or a hostname.';
  // IPv6 literals (bracketed or not): loopback, unspecified, link-local and IPv4-mapped forms.
  const v6 = h.replace(/^\[|\]$/g, '');
  if (v6.includes(':')) {
    if (/^(::1|0*:0*:0*:0*:0*:0*:0*:0*1|::)$/.test(v6) || /^::ffff:/.test(v6)) {
      if (!isAdmin || /^::ffff:/.test(v6) || v6 === '::')
        return 'This IPv6 address cannot be published (loopback, unspecified or IPv4-mapped). Use the IPv4 address or a hostname.';
    }
    if (/^fe[89ab]/.test(v6)) return 'Link-local addresses cannot be published.';
    if (/^(64:ff9b:|2002:)/.test(v6))
      return 'NAT64 and 6to4 addresses cannot be published. Use the IPv4 address or a hostname.';
    if (/^(fd00:ec2|fd20:ce)::254$/.test(v6)) return 'Cloud metadata endpoints cannot be published as applications.';
    if (/^ff/.test(v6)) return 'Multicast addresses cannot be published.';
  }
  if (
    !isAdmin &&
    (h === 'localhost' ||
      h.endsWith('.localhost') ||
      h === 'localhost.localdomain' ||
      h === 'ip6-localhost' ||
      h === 'ip6-loopback')
  ) {
    return 'Only security admins can publish services on the connector host itself (loopback).';
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  if (m) {
    const [a, b] = [Number(m[1]), Number(m[2])];
    if ([m[1], m[2], m[3], m[4]].some((x) => Number(x) > 255)) return 'Enter a valid IPv4 address.';
    if (a === 169 && b === 254)
      return 'Link-local addresses (including cloud metadata 169.254.169.254) cannot be published.';
    // eslint-disable-next-line sonarjs/no-hardcoded-ip -- the cloud metadata addresses (Alibaba Cloud, Azure WireServer) this check exists to block
    if (h === '100.100.100.200' || h === '168.63.129.16')
      return 'Cloud metadata endpoints cannot be published as applications.';
    if (a === 0 || a >= 224) return 'This address range cannot be published.';
    if (a === 127 && !isAdmin)
      return 'Only security admins can publish services on the connector host itself (loopback).';
  }
  if (h === 'localhost' && !isAdmin)
    return 'Only security admins can publish services on the connector host itself (loopback).';
  return null;
}

/** A web app is reached by HTTPS or plain HTTP: anything else would silently be sent as plain HTTP. */
function assertProtocol(type: AppType, protocol: string | undefined) {
  if (type === 'web' && protocol !== undefined && protocol !== 'https' && protocol !== 'http')
    throw new AppError('VALIDATION_FAILED', 'A web app speaks https or http.', {
      fields: [{ path: 'protocol', message: 'https or http' }],
    });
}

export function canWriteApp(a: AuthContext, app: { owner_user_id: string | null }): boolean {
  return can(a, 'apps:write') || (can(a, 'apps:write:owned') && app.owner_user_id === a.userId);
}

/** Application owners see the apps they own, in the list and by id; security admins and auditors see all. */
export const seesAllApps = (a: AuthContext) => can(a, 'apps:write') || a.roles.includes('auditor');

/**
 * An owner's draft can point anywhere; testing it would let the owner map the internal network (which hosts and ports answer,
 * and how fast). Owners test an address once a security admin has approved it: named by a policy, or live and taking access
 * requests (only a security admin publishes that). Published alone means nothing: owners do it themselves.
 */
export async function assertAddressApproved(
  db: Db,
  a: AuthContext,
  row: Pick<AppFacts, 'id' | 'status' | 'requests_enabled'>,
): Promise<void> {
  if (
    can(a, 'apps:write') ||
    (row.status === 'published' && row.requests_enabled) ||
    (await loadPolicies(db, a.tenantId)).some((p) => p.targets.applications?.includes(row.id))
  )
    return;
  throw new AppError(
    'FORBIDDEN',
    "A security admin has to approve this app's address before it can be tested: ask for a policy for it, or ask a security admin to test it.",
    { reason: 'ADDRESS_NOT_APPROVED' },
  );
}

/** Where each field of a request is stored. */
const columns: Record<string, string> = {
  name: 'name',
  description: 'description',
  appType: 'app_type',
  environment: 'environment',
  protocol: 'protocol',
  internalHost: 'internal_host',
  internalPort: 'internal_port',
  publicAlias: 'public_alias',
  sensitivity: 'sensitivity',
  ownerUserId: 'owner_user_id',
  connectorGroupId: 'connector_group_id',
  icon: 'icon',
  requestsEnabled: 'requests_enabled',
  confirmSessions: 'confirm_sessions',
  requestMaxMinutes: 'request_max_minutes',
  mcpServer: 'mcp',
  mcpPath: 'mcp_path',
  signInPaths: 'sign_in_paths',
};

export default async function appRoutes(app: FastifyInstance) {
  const { db, audit, hub, config } = app.deps;

  /**
   * With a second administrator for risky changes: another, less sensitive app for the same address would open what the first one
   * protects, without anybody lowering its sensitivity. (By the address as written: another name for the same server isn't recognised.)
   */
  const assertNoSideDoor = async (
    req: FastifyRequest,
    tenantId: string,
    x: { id?: string; name: string; host: string; port: number; sensitivity: string },
  ) => {
    const rank = SENSITIVITIES.indexOf(x.sensitivity as (typeof SENSITIVITIES)[number]);
    const other = await db.one<{ id: string; name: string; sensitivity: string }>(
      `SELECT id, name, sensitivity FROM applications WHERE tenant_id = $1 AND id IS DISTINCT FROM $2 AND deleted_at IS NULL AND status <> 'decommissioned'
        AND lower(rtrim(internal_host, '.')) = lower(rtrim($3::text, '.')) AND internal_port = $4 AND sensitivity = ANY($5) ORDER BY array_position($5::text[], sensitivity::text) DESC LIMIT 1`,
      [tenantId, x.id ?? null, x.host, x.port, SENSITIVITIES.slice(rank + 1)],
    );
    if (!other) return;
    await secondAdmin(app.deps, req, {
      kind: 'app.same_address',
      summary: `Open the address of ${other.name} (${other.sensitivity}) as another app that is only ${x.sensitivity}: ${x.name}`,
      changes: [`Address: ${x.host}:${x.port}`],
      target: { type: 'application', id: x.id ?? other.id, label: x.name },
      superOnly: false,
      state: { other: other.id, sensitivity: other.sensitivity },
    });
  };

  const load = async (tenantId: string, id: string) =>
    db.one<AppFacts & Record<string, unknown>>(
      `SELECT ${APP_COLS} FROM applications a LEFT JOIN users o ON o.id = a.owner_user_id LEFT JOIN connector_groups cg ON cg.id = a.connector_group_id
      WHERE a.tenant_id = $1 AND a.id = $2 AND a.deleted_at IS NULL`,
      [tenantId, id],
    );

  /** A decommissioned app gives its address away when a new one wants it. */
  const freeAlias = (t: Pick<typeof db, 'query'>, tenantId: string, alias: string, but = '') =>
    t.query<{ id: string; name: string; public_alias: string }>(
      `UPDATE applications SET public_alias = rtrim(left(public_alias, 29), '-') || '-old-' || substr(encode(sha256(convert_to(id, 'UTF8')), 'hex'), 1, 8), updated_at = now()
    WHERE tenant_id = $1 AND lower(public_alias) = $2 AND status = 'decommissioned' AND deleted_at IS NULL AND id <> $3 RETURNING id, name, public_alias`,
      [tenantId, alias.toLowerCase(), but],
    );
  /** Taken by a live app (an alias is a hostname: also another organization's). A decommissioned one of our own gives it away. */
  const aliasTaken = (tenantId: string, alias: string, but = '') =>
    asSystem(() =>
      db.one(
        `SELECT 1 FROM applications WHERE lower(public_alias) = $1 AND id <> $2 AND deleted_at IS NULL AND NOT (tenant_id = $3 AND status = 'decommissioned')`,
        [alias.toLowerCase(), but, tenantId],
      ),
    );
  /** Last, together with the change that needs the address: a refused request must not take it from the other app. */
  const takeAlias = async (req: Parameters<typeof auditBase>[0], t: Db, tenantId: string, alias: string, but = '') => {
    for (const old of await freeAlias(t, tenantId, alias, but))
      await audit.record(
        {
          ...auditBase(req),
          action: 'app.updated',
          result: 'success',
          target: { type: 'application', id: old.id, label: old.name },
          reason: `Its address "${alias}" went to another app.`,
          details: { changes: { publicAlias: { from: alias, to: old.public_alias } } },
        },
        t,
      );
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/apps',
      summary: 'Application catalog',
      tag: 'Applications',
      permission: 'apps:read',
      query: z.object({
        q: z.string().max(100).optional(),
        type: z.string().max(20).optional(),
        sensitivity: z.string().max(20).optional(),
        status: z.string().max(20).optional(),
        mine: z.enum(['true', 'false']).optional(),
      }),
    },
    async (req, _r, { query }) => {
      const a = requirePerm(req, 'apps:read');
      const ownedOnly = query.mine === 'true' || !seesAllApps(a);
      const rows = await db.query(
        `SELECT ${APP_COLS},
              (SELECT count(*)::int FROM connectors c WHERE c.connector_group_id = a.connector_group_id AND c.status = 'healthy' AND c.deleted_at IS NULL) AS healthy_connectors
         FROM applications a LEFT JOIN users o ON o.id = a.owner_user_id LEFT JOIN connector_groups cg ON cg.id = a.connector_group_id
        WHERE a.tenant_id = $1 AND a.deleted_at IS NULL
          AND ($2::text IS NULL OR lower(a.name) LIKE $2 OR lower(a.public_alias) LIKE $2 OR lower(a.internal_host) LIKE $2)
          AND ($3::text IS NULL OR a.app_type = $3) AND ($4::text IS NULL OR a.sensitivity = $4) AND ($5::text IS NULL OR a.status = $5)
          AND ($6::text IS NULL OR a.owner_user_id = $6)
        ORDER BY a.name`,
        [
          a.tenantId,
          likeParam(query.q),
          query.type ?? null,
          query.sensitivity ?? null,
          query.status ?? null,
          ownedOnly ? a.userId : null,
        ],
      );
      // What each sensitivity requires here, for the people who choose one.
      const { guardrails, enforceGuardrails } = await getSettings(db, a.tenantId);
      return { items: rows, guardrails: enforceGuardrails ? guardrails : null };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/apps/:id',
      summary: 'Application detail: health, policies, who has access',
      tag: 'Applications',
      permission: 'apps:read',
    },
    async (req) => {
      const a = requirePerm(req, 'apps:read');
      const row = await load(a.tenantId, req.params.id!);
      if (!row || (!seesAllApps(a) && row.owner_user_id !== a.userId)) throw notFound('Application');
      const policies = (await loadPolicies(db, a.tenantId)).filter(
        (p) =>
          p.targets.all ||
          p.targets.applications?.includes(row.id) ||
          p.targets.sensitivities?.includes(row.sensitivity),
      );
      const groups = await db.query<{ id: string; name: string }>(
        `SELECT id, name FROM groups WHERE tenant_id = $1 AND deleted_at IS NULL`,
        [a.tenantId],
      );
      const apps = await db.query<{ id: string; name: string }>(
        `SELECT id, name FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL`,
        [a.tenantId],
      );
      const users = await db.query<{ id: string; name: string }>(
        `SELECT id, display_name AS name FROM users WHERE tenant_id = $1 AND deleted_at IS NULL AND kind = 'person'`,
        [a.tenantId],
      );
      const connectors = row.connector_group_id
        ? await db.query(
            `SELECT id, name, status, last_heartbeat_at, version FROM connectors WHERE connector_group_id = $1 AND deleted_at IS NULL`,
            [row.connector_group_id],
          )
        : [];
      const targets = await loadTargets(db, a.tenantId);
      const { guardrails, enforceGuardrails } = await getSettings(db, a.tenantId);
      const pending = await db.query<PolicyRow>(
        `SELECT * FROM policies WHERE tenant_id = $1 AND status = 'requested' AND deleted_at IS NULL AND id IN (SELECT policy_id FROM policy_bindings WHERE target_kind = 'application' AND target_value = $2)`,
        [a.tenantId, row.id],
      );
      return {
        ...row,
        connectors,
        connectorHealthy: await connectorGroupHealthy(db, row.connector_group_id),
        policies: policies.map((p) => ({
          id: p.id,
          name: p.name,
          effect: p.effect,
          mode: p.mode,
          enabled: p.enabled,
          summary: describePolicy(p, { groups, apps, users }),
        })),
        // What was asked for in DNB's words, not only in the requester's: a friendly name can hide "everyone".
        pendingPolicyRequests: pending.map((p) => ({
          id: p.id,
          version: p.version,
          name: p.name,
          description: p.description,
          created_by: p.created_by,
          requestedBy: users.find((u) => u.id === p.created_by)?.name ?? null,
          created_at: p.created_at,
          summary: describePolicy(rowToPolicy(p, targets.get(p.id) ?? {}), { groups, apps, users }),
        })),
        guardrail: enforceGuardrails ? guardrails[row.sensitivity as keyof typeof guardrails] : null,
        canEdit: canWriteApp(a, row),
        launchUrl: row.app_type === 'web' ? `${appOrigin(config, row.public_alias)}/` : null,
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/apps/:id/access',
      summary: 'Who has access (entitlement review)',
      tag: 'Applications',
      permission: 'apps:read',
    },
    async (req) => {
      const a = requirePerm(req, 'apps:read');
      const row = await load(a.tenantId, req.params.id!);
      if (!row || (!seesAllApps(a) && row.owner_user_id !== a.userId)) throw notFound('Application');
      const out = (await whoHasAccess(db, a.tenantId, [row])).get(row.id)!;
      return {
        items: out,
        note: "Entitled users still need to satisfy each policy's conditions (MFA, device posture, ...) at access time.",
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps',
      summary: 'Register an application (created as draft)',
      tag: 'Applications',
      permission: 'apps:write',
      body: appBody,
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'apps:write', 'apps:write:owned');
      const owner = body.ownerUserId ?? a.userId;
      if (!can(a, 'apps:write') && owner !== a.userId)
        throw new AppError('FORBIDDEN', 'Application owners can only register apps they own.');
      // Aliases are hostnames: globally unique across tenants (deliberate cross-tenant check).
      if (await aliasTaken(a.tenantId, body.publicAlias)) {
        throw new AppError('CONFLICT', `The alias "${body.publicAlias}" is already used by another application.`, {
          fields: [{ path: 'publicAlias', message: 'Already in use' }],
        });
      }
      if (
        body.connectorGroupId &&
        !(await db.one(`SELECT 1 FROM connector_groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [
          a.tenantId,
          body.connectorGroupId,
        ]))
      ) {
        throw new AppError('VALIDATION_FAILED', 'Selected connector group does not exist.');
      }
      if (
        !(await db.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND kind = 'person' AND NOT guest AND status = 'active' AND deleted_at IS NULL`,
          [a.tenantId, owner],
        ))
      )
        throw new AppError('VALIDATION_FAILED', 'Selected owner does not exist.');
      const tp = targetProblem(body.internalHost, can(a, 'apps:write'));
      if (tp) throw new AppError('VALIDATION_FAILED', tp, { fields: [{ path: 'internalHost', message: tp }] });
      if (body.mcpServer && body.appType !== 'web')
        throw new AppError('VALIDATION_FAILED', 'Only web apps can be MCP servers (MCP speaks HTTP).', {
          fields: [{ path: 'mcpServer', message: 'Web apps only' }],
        });
      if (body.signInPaths?.length && body.appType !== 'web')
        throw new AppError('VALIDATION_FAILED', 'Only web apps have sign-in addresses.', {
          fields: [{ path: 'signInPaths', message: 'Web apps only' }],
        });
      assertProtocol(body.appType, body.protocol);
      const id = newId('app');
      await assertNoSideDoor(req, a.tenantId, {
        name: body.name,
        host: body.internalHost,
        port: body.internalPort ?? DEFAULT_PORT[body.appType],
        sensitivity: body.sensitivity,
      });
      const signing = randomBytes(32).toString('base64url');
      const signingEnc = await app.deps.keys.encrypt(a.tenantId, 'app.signing_secret', signing);
      await db.tx(async (t) => {
        await assertQuota(t, a.tenantId, 'apps');
        await takeAlias(req, t as Db, a.tenantId, body.publicAlias);
        await t.query(
          `INSERT INTO applications (id, tenant_id, name, description, app_type, owner_user_id, environment, protocol, internal_host, internal_port, public_alias, sensitivity, connector_group_id, icon, signing_secret_enc, mcp, mcp_path, requests_enabled, request_max_minutes, confirm_sessions, sign_in_paths)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)`,
          [
            id,
            a.tenantId,
            body.name,
            body.description,
            body.appType,
            owner,
            body.environment,
            body.protocol ?? DEFAULT_PROTOCOL[body.appType],
            body.internalHost,
            body.internalPort ?? DEFAULT_PORT[body.appType],
            body.publicAlias,
            body.sensitivity,
            body.connectorGroupId ?? null,
            body.icon,
            signingEnc,
            !!body.mcpServer,
            body.mcpPath ?? '/mcp',
            body.requestsEnabled ?? false,
            body.requestMaxMinutes ?? 480,
            body.confirmSessions ?? false,
            body.signInPaths ?? [],
          ],
        );
      });
      await audit.record({
        ...auditBase(req),
        action: 'app.created',
        result: 'success',
        target: { type: 'application', id, label: body.name },
        details: { ...body },
      });
      reply.status(201);
      // The identity-header signing secret is shown ONCE, here, so the app can verify X-DNB-Signature.
      return {
        id,
        signingSecret: signing,
        note: 'Configure your app to verify the X-DNB-Signature header with this secret. It will not be shown again (you can rotate it).',
      };
    },
  );

  route(
    app,
    {
      method: 'PATCH',
      url: '/api/apps/:id',
      summary: 'Update an application',
      tag: 'Applications',
      permission: 'apps:write',
      body: patchSchema(appBody),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'apps:write', 'apps:write:owned');
      const row = await load(a.tenantId, req.params.id!);
      if (!row) throw notFound('Application');
      if (!canWriteApp(a, row))
        throw new AppError('FORBIDDEN', 'Only the application owner or a security admin can change this app.');
      if (body.ownerUserId !== undefined && !can(a, 'apps:write'))
        throw new AppError('FORBIDDEN', 'Only security admins can transfer ownership.');
      // Security-relevant fields of a live app (published, or already covered by an approved policy) are
      // admin-only: otherwise an owner could retarget an approved app (e.g. to an HR database) or drop the
      // sensitivity guardrails after the fact.
      // The MCP settings too: switching it off, or another path, would let agents past the tool rules. And access requests:
      // an owner who switches them on approves alone (no security admin's four eyes); switching them off, or a shorter
      // longest time, only narrows access and stays the owner's.
      const SENSITIVE = [
        'internalHost',
        'internalPort',
        'connectorGroupId',
        'appType',
        'sensitivity',
        'protocol',
        'mcpServer',
        'mcpPath',
        'signInPaths',
        'requestsEnabled',
        'requestMaxMinutes',
        'confirmSessions',
      ] as const;
      const COL = {
        internalHost: 'internal_host',
        internalPort: 'internal_port',
        connectorGroupId: 'connector_group_id',
        appType: 'app_type',
        sensitivity: 'sensitivity',
        protocol: 'protocol',
        mcpServer: 'mcp',
        mcpPath: 'mcp_path',
        signInPaths: 'sign_in_paths',
        requestsEnabled: 'requests_enabled',
        requestMaxMinutes: 'request_max_minutes',
        confirmSessions: 'confirm_sessions',
      } as const;
      const narrows = (k: (typeof SENSITIVE)[number]) =>
        (k === 'confirmSessions' && body.confirmSessions === true) ||
        (k === 'signInPaths' && body.signInPaths!.every((p) => (row.sign_in_paths ?? []).includes(p))) ||
        (k === 'requestsEnabled' && body.requestsEnabled === false) ||
        (k === 'requestMaxMinutes' &&
          body.requestMaxMinutes !== undefined &&
          body.requestMaxMinutes <= Number(row.request_max_minutes ?? 0));
      const touched = SENSITIVE.filter(
        (k) => body[k] !== undefined && body[k] !== (row as Record<string, unknown>)[COL[k]] && !narrows(k),
      );
      if (touched.length && !can(a, 'apps:write')) {
        // Drafts aren't reachable; a draft only becomes locked once a policy names it explicitly (approved for access).
        const covered = (await loadPolicies(db, a.tenantId)).some((p) => p.targets.applications?.includes(row.id));
        if (row.status === 'published' || covered) {
          throw new AppError(
            'FORBIDDEN',
            'This app is live. Changing its address, connector group, type, sensitivity, MCP settings, sign-in addresses or access requests requires a security admin.',
            { fields: touched.map((k) => ({ path: k, message: 'Requires a security admin' })) },
          );
        }
      }
      // A lower sensitivity takes off this app's minimum requirements: as switching the guardrails off for everything.
      if (
        row.status !== 'draft' &&
        body.sensitivity &&
        SENSITIVITIES.indexOf(body.sensitivity) < SENSITIVITIES.indexOf(row.sensitivity)
      )
        requireRecentStrongAuth(a, 'lowering the sensitivity of an app');
      const unconfirmed = row.status !== 'draft' && !!row.confirm_sessions && body.confirmSessions === false;
      if (unconfirmed) requireRecentStrongAuth(a, 'no longer asking for a passkey');
      const lowered =
        row.status !== 'draft' &&
        !!body.sensitivity &&
        SENSITIVITIES.indexOf(body.sensitivity) < SENSITIVITIES.indexOf(row.sensitivity);
      // Another type without a protocol of its own: the usual one of the new type.
      if (body.appType && body.appType !== row.app_type) body.protocol ??= DEFAULT_PROTOCOL[body.appType];
      if (body.protocol !== undefined) assertProtocol(body.appType ?? (row.app_type as AppType), body.protocol);
      if (body.appType && body.appType !== 'web' && row.mcp) body.mcpServer ??= false; // it speaks HTTP: another type is no MCP server
      if (body.mcpServer && (body.appType ?? row.app_type) !== 'web')
        throw new AppError('VALIDATION_FAILED', 'Only web apps can be MCP servers (MCP speaks HTTP).', {
          fields: [{ path: 'mcpServer', message: 'Web apps only' }],
        });
      if (body.signInPaths?.length && (body.appType ?? row.app_type) !== 'web')
        throw new AppError('VALIDATION_FAILED', 'Only web apps have sign-in addresses.', {
          fields: [{ path: 'signInPaths', message: 'Web apps only' }],
        });
      if (body.publicAlias && (await aliasTaken(a.tenantId, body.publicAlias, row.id))) {
        throw new AppError('CONFLICT', `The alias "${body.publicAlias}" is already in use.`);
      }
      if (body.internalHost !== undefined) {
        const tp = targetProblem(body.internalHost, can(a, 'apps:write'));
        if (tp) throw new AppError('VALIDATION_FAILED', tp, { fields: [{ path: 'internalHost', message: tp }] });
      }
      if (
        body.connectorGroupId &&
        !(await db.one(`SELECT 1 FROM connector_groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [
          a.tenantId,
          body.connectorGroupId,
        ]))
      ) {
        throw new AppError('VALIDATION_FAILED', 'Selected connector group does not exist.');
      }
      if (
        body.ownerUserId &&
        !(await db.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND kind = 'person' AND NOT guest AND status <> 'disabled' AND deleted_at IS NULL`,
          [a.tenantId, body.ownerUserId],
        ))
      ) {
        throw new AppError(
          'VALIDATION_FAILED',
          "This person can't own an app: guests and people who were disabled or removed can't.",
          { fields: [{ path: 'ownerUserId', message: 'Choose someone of your organization' }] },
        );
      }
      if (lowered || unconfirmed)
        await secondAdmin(app.deps, req, {
          kind: 'app.loosen',
          summary: [
            lowered ? `Lower the sensitivity of ${row.name}: ${row.sensitivity} → ${body.sensitivity}` : '',
            unconfirmed ? `No longer ask for a passkey each time ${row.name} is opened` : '',
          ]
            .filter(Boolean)
            .join('. '),
          changes: Object.entries(body).flatMap(([k, v]) =>
            columns[k] ? changeLines(k, (row as unknown as Record<string, unknown>)[columns[k]], v) : [],
          ),
          target: { type: 'application', id: row.id, label: row.name },
          superOnly: false,
          state: { sensitivity: row.sensitivity, updated: new Date(row.updated_at as string).toISOString() },
        });
      else if (body.internalHost !== undefined || body.internalPort !== undefined)
        await assertNoSideDoor(req, a.tenantId, {
          id: row.id,
          name: row.name,
          host: body.internalHost ?? row.internal_host,
          port: body.internalPort ?? row.internal_port,
          sensitivity: body.sensitivity ?? row.sensitivity,
        });
      const sets: string[] = [];
      const vals: unknown[] = [a.tenantId, row.id];
      for (const [k, col] of Object.entries(columns)) {
        if ((body as Record<string, unknown>)[k] !== undefined) {
          vals.push((body as Record<string, unknown>)[k]);
          sets.push(`${col} = $${vals.length}`);
        }
      }
      // What was known about the old address says nothing about another one.
      if (
        ['internalHost', 'internalPort', 'protocol', 'connectorGroupId'].some(
          (k) =>
            (body as Record<string, unknown>)[k] !== undefined &&
            (body as Record<string, unknown>)[k] !== (row as Record<string, unknown>)[columns[k]!],
        )
      )
        sets.push(`health_status = 'unknown'`, 'last_health_check_at = NULL');
      // A security admin is looking at a request for this app as it is: changed under their eyes, they would approve another one.
      const withdrawn = await db.tx(async (t) => {
        if (body.ownerUserId !== undefined && body.ownerUserId !== row.owner_user_id)
          await passToOwner(t, a.tenantId, row.id, body.ownerUserId); // before the app's lock: answers take the same order
        await t.query(`SELECT 1 FROM applications WHERE id = $1 FOR UPDATE`, [row.id]); // approvals take the same lock
        if (
          touched.length &&
          !can(a, 'apps:write') &&
          (await t.one(
            `SELECT 1 FROM policies p JOIN policy_bindings b ON b.policy_id = p.id AND b.target_kind = 'application' AND b.target_value = $2 WHERE p.tenant_id = $1 AND p.status = 'active' AND p.deleted_at IS NULL`,
            [a.tenantId, row.id],
          ))
        ) {
          throw new AppError(
            'FORBIDDEN',
            'A policy for this app was approved meanwhile. Changing its address, connector group, type, sensitivity, MCP settings, sign-in addresses or access requests now requires a security admin.',
          );
        }
        if (
          touched.length &&
          !can(a, 'apps:write') &&
          (await t.one<{ status: string }>(`SELECT status FROM applications WHERE id = $1`, [row.id]))?.status ===
            'published' &&
          row.status !== 'published'
        )
          throw new AppError('CONFLICT', 'This app was published meanwhile. Reload the page.');
        if (body.publicAlias) await takeAlias(req, t as Db, a.tenantId, body.publicAlias, row.id);
        if (sets.length)
          await t.query(
            `UPDATE applications SET ${sets.join(', ')}, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
            vals,
          );
        if (!touched.length) return [];
        const gone = await t.query<{ id: string; name: string }>(
          `UPDATE policies SET status = 'rejected', updated_at = now() WHERE tenant_id = $1 AND status = 'requested' AND deleted_at IS NULL
          AND id IN (SELECT policy_id FROM policy_bindings WHERE target_kind = 'application' AND target_value = $2) RETURNING id, name`,
          [a.tenantId, row.id],
        );
        for (const p of gone)
          await audit.record(
            {
              ...auditBase(req),
              action: 'policy.request_withdrawn',
              result: 'info',
              target: { type: 'policy', id: p.id, label: p.name },
              reason: `The application was changed after the request (${touched.join(', ')}).`,
              details: { applicationId: row.id },
            },
            t,
          );
        return gone;
      });
      const changes = Object.fromEntries(
        Object.keys(body).map((k) => [
          k,
          { from: (row as Record<string, unknown>)[columns[k]!], to: (body as Record<string, unknown>)[k] },
        ]),
      );
      await audit.record({
        ...auditBase(req),
        action: 'app.updated',
        result: 'success',
        target: { type: 'application', id: row.id, label: row.name },
        details: { changes },
      });
      const powerless =
        body.ownerUserId &&
        body.ownerUserId !== row.owner_user_id &&
        !(await db.one(`SELECT 1 FROM users u WHERE u.id = $1 AND ${mayDecide('u')}`, [body.ownerUserId]));
      const notes = [
        ...(withdrawn.length
          ? [
              'The policy request for this app was withdrawn, because the app is no longer what was asked for. Request it again.',
            ]
          : []),
        ...(powerless
          ? [
              "The new owner doesn't have the app owner role, so they can't change this app or answer for it. Until they have it, security admins answer access requests and reviews.",
            ]
          : []),
      ];
      return {
        ok: true,
        ...(withdrawn.length ? { requestsWithdrawn: withdrawn.length } : {}),
        ...(notes.length ? { note: notes.join(' ') } : {}),
      };
    },
  );

  const testConnectivity = async (tenantId: string, row: AppFacts) => {
    // Only for the address that was tried: it may have been changed meanwhile.
    const seen = (health: string) =>
      db.query(
        `UPDATE applications SET health_status = $2, last_health_check_at = now() WHERE id = $1 AND internal_host = $3 AND internal_port = $4`,
        [row.id, health, row.internal_host, row.internal_port],
      );
    if (!row.connector_group_id)
      return {
        ok: false,
        message: 'No connector group is assigned. Choose one so the app can be reached from your private network.',
      };
    if (!(await connectorGroupHealthy(db, row.connector_group_id)))
      return {
        ok: false,
        message: 'No healthy connector in the assigned group. Deploy a connector or check that it is running.',
      };
    try {
      const r = await hub.dispatch(
        row.connector_group_id,
        {
          kind: 'probe',
          appId: row.id,
          target: { host: row.internal_host, port: row.internal_port, protocol: row.protocol },
        },
        10_000,
      );
      await seen(r.ok ? 'healthy' : 'unreachable');
      return r.ok
        ? {
            ok: true,
            message: `Connector reached ${row.internal_host}:${row.internal_port} in ${r.latencyMs ?? '?'} ms.${row.app_type === 'web' ? ` This checks the network only: if pages then fail to open, check that the app really speaks ${row.protocol === 'http' ? 'plain HTTP' : 'HTTPS'} there.` : ''}`,
            latencyMs: r.latencyMs,
          }
        : {
            ok: false,
            message: r.error?.includes('DNB_ALLOWED_TARGETS')
              ? `The connector may not reach ${row.internal_host}:${row.internal_port}: its own list doesn't have it. Whoever runs the connector can add it to DNB_ALLOWED_TARGETS there.`
              : `The connector could not reach ${row.internal_host}:${row.internal_port}: ${r.error ?? 'unknown error'}. Check the hostname, port and firewall rules between the connector and the app.`,
          };
    } catch (e) {
      if (e instanceof TunnelTimeoutError) await seen('unreachable'); // without a connector nothing is known about the app
      return {
        ok: false,
        message:
          e instanceof NoConnectorError
            ? 'No connector of the group is connected right now. Check that it is running.'
            : e instanceof TunnelTimeoutError
              ? 'The connector did not answer in time. It may be overloaded or disconnected.'
              : 'Connectivity test failed.',
      };
    }
  };

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps/:id/test-connectivity',
      summary: 'Ask a connector to probe the internal address',
      tag: 'Applications',
      permission: 'apps:write',
      rateLimit: { max: app.deps.config.env === 'test' ? 1000 : 20, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = requirePerm(req, 'apps:write', 'apps:write:owned');
      const row = await load(a.tenantId, req.params.id!);
      if (!row) throw notFound('Application');
      if (!canWriteApp(a, row))
        throw new AppError('FORBIDDEN', 'Only the application owner or a security admin can test this app.');
      await assertAddressApproved(db, a, row);
      const r = await testConnectivity(a.tenantId, row);
      await audit.record({
        ...auditBase(req),
        action: 'app.connectivity_tested',
        result: r.ok ? 'success' : 'failure',
        target: { type: 'application', id: row.id, label: row.name },
        reason: r.message,
      });
      return r;
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps/:id/publish',
      summary: 'Publish an application to the user portal',
      tag: 'Applications',
      permission: 'apps:write',
      body: z
        .object({
          seen: z
            .string()
            .max(40)
            .optional()
            .describe('updated_at of the app as the page showed it: changed since, it is not published'),
        })
        .optional(),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'apps:write', 'apps:write:owned');
      const row = await load(a.tenantId, req.params.id!);
      if (!row) throw notFound('Application');
      if (!canWriteApp(a, row))
        throw new AppError('FORBIDDEN', 'Only the application owner or a security admin can publish this app.');
      // A security admin decommissioned it (e.g. compromised): only a security admin brings it back.
      if (row.status === 'decommissioned' && !can(a, 'apps:write'))
        throw new AppError('FORBIDDEN', 'This app was decommissioned. Ask a security admin to bring it back.', {
          reason: 'ADMIN_REVIEW_REQUIRED',
        });
      if (
        !row.connector_group_id ||
        !(await db.one(`SELECT 1 FROM connector_groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [
          a.tenantId,
          row.connector_group_id,
        ]))
      )
        throw new AppError('VALIDATION_FAILED', 'Assign a connector group before publishing.');
      const allows = (await loadPolicies(db, a.tenantId)).filter((p) => p.enabled && p.effect === 'allow');
      const enforced = allows.filter((p) => p.mode === 'enforce'); // monitor mode opens nothing
      const named = allows.some((p) => p.targets.applications?.includes(row.id));
      const general = allows.some((p) => p.targets.all || p.targets.sensitivities?.includes(row.sensitivity));
      // The owner chose the address and the sensitivity. If a general policy ("staff → all low-sensitivity apps") opens the
      // app at once, nobody else has looked at it: another name for the payroll server would be a way around its policy.
      if (general && !named && !can(a, 'apps:write')) {
        throw new AppError(
          'FORBIDDEN',
          'A general policy would open this app to people right away, so a security admin has to check and publish it. Or request a policy for this app: once it is approved, you can publish.',
          { reason: 'ADMIN_REVIEW_REQUIRED' },
        );
      }
      // The same if it takes access requests: the owner approves those alone, so with an address nobody else has seen they
      // could open any internal server to a colleague.
      if (row.requests_enabled && !named && !can(a, 'apps:write')) {
        throw new AppError(
          'FORBIDDEN',
          'People can ask for this app, and you would approve them alone, so a security admin has to check and publish it. Or switch access requests off, or request a policy for this app: once it is approved, you can publish.',
          { reason: 'ADMIN_REVIEW_REQUIRED' },
        );
      }
      const hasPolicy = enforced.some(
        (p) =>
          p.targets.all ||
          p.targets.applications?.includes(row.id) ||
          p.targets.sensitivities?.includes(row.sensitivity),
      );
      // What was checked is what goes live: the owner may have changed the draft's address while the page was open.
      const shown = body?.seen ? new Date(body.seen).getTime() : new Date(row.updated_at as string).getTime();
      await db.tx(async (t) => {
        const now = await t.one<{ at: Date }>(`SELECT updated_at AS at FROM applications WHERE id = $1 FOR UPDATE`, [
          row.id,
        ]);
        // Neither what the page showed nor what was judged above may have changed.
        if (
          !now ||
          new Date(now.at).getTime() !== shown ||
          new Date(now.at).getTime() !== new Date(row.updated_at as string).getTime()
        )
          throw new AppError(
            'CONFLICT',
            'This application was changed since you opened the page. Reload it, check the address, and publish again.',
            { reason: 'APP_CHANGED' },
          );
        await t.query(`UPDATE applications SET status = 'published', updated_at = now() WHERE id = $1`, [row.id]);
      });
      await audit.record({
        ...auditBase(req),
        action: 'app.published',
        result: 'success',
        target: { type: 'application', id: row.id, label: row.name },
      });
      return {
        ok: true,
        warning: hasPolicy
          ? undefined
          : 'Published, but no allow policy covers this app yet, so nobody can access it (default deny). Create a policy next.',
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps/:id/rotate-secret',
      summary: 'Rotate the identity-header signing secret (shown once)',
      tag: 'Applications',
      permission: 'apps:write',
    },
    async (req) => {
      const a = requirePerm(req, 'apps:write', 'apps:write:owned');
      const row = await load(a.tenantId, req.params.id!);
      if (!row) throw notFound('Application');
      if (!canWriteApp(a, row))
        throw new AppError('FORBIDDEN', 'Only the application owner or a security admin can rotate secrets.');
      // Whoever has the signing secret can sign identity headers for this app: it would outlive the emergency session.
      denyInEmergencySession(a, 'rotate app signing secrets');
      const secret = randomBytes(32).toString('base64url');
      const v = await db.one<{ secret_version: number }>(
        `UPDATE applications SET signing_secret_enc = $2, secret_version = secret_version + 1, updated_at = now() WHERE id = $1 RETURNING secret_version`,
        [row.id, await app.deps.keys.encrypt(a.tenantId, 'app.signing_secret', secret)],
      );
      await audit.record({
        ...auditBase(req),
        action: 'app.secret_rotated',
        result: 'success',
        target: { type: 'application', id: row.id, label: row.name },
        details: { version: v?.secret_version },
      });
      return {
        version: v?.secret_version,
        signingSecret: secret,
        note: 'Configure your app to verify the X-DNB-Signature header with this secret. It will not be shown again.',
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps/:id/decommission',
      summary: 'Decommission an app (ends sessions, unpublishes)',
      tag: 'Applications',
      permission: 'apps:write',
      body: z.object({ confirmName: z.string().max(80) }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'apps:write', 'apps:write:owned');
      const row = await load(a.tenantId, req.params.id!);
      if (!row) throw notFound('Application');
      if (!canWriteApp(a, row))
        throw new AppError('FORBIDDEN', 'Only the application owner or a security admin can decommission this app.');
      if (body.confirmName !== row.name)
        throw new AppError('VALIDATION_FAILED', `Type the app name "${row.name}" exactly to confirm.`);
      await db.query(`UPDATE applications SET status = 'decommissioned', updated_at = now() WHERE id = $1`, [row.id]);
      const ended = await db.query(
        `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'app decommissioned' WHERE application_id = $1 AND terminated_at IS NULL RETURNING id`,
        [row.id, a.userId],
      );
      await audit.record({
        ...auditBase(req),
        action: 'app.decommissioned',
        result: 'success',
        target: { type: 'application', id: row.id, label: row.name },
        details: { sessionsEnded: ended.length },
      });
      return { ok: true, sessionsEnded: ended.length };
    },
  );
}
