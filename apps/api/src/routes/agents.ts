import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { AUTH_STRENGTH_RANK } from '@dnb/shared';
import { describePolicy, entitled, type AccessAction } from '@dnb/policy';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import {
  auditBase,
  denyInEmergencySession,
  requireAuth,
  requirePerm,
  route,
  safeName,
  safeText,
  provedFactor,
} from '../lib/http.ts';
import { assertSafeOutboundUrl } from '../lib/ssrf.ts';
import { OWN_CLAIMS } from '../services/workloadIdentity.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import { loadPolicies, loadUserFacts } from '../services/context.ts';
import { broadcastAgentKill } from '../services/agents.ts';

/** Why an agent is stopped, typed in a hurry into a box with several lines: a line break must never keep it running. */
const REASON = safeText(300).trim().min(1);

const KEY = z
  .looseObject({ kty: z.enum(['RSA', 'EC']), kid: z.string().max(200).optional() })
  .refine(
    (k) => !['d', 'p', 'q', 'dp', 'dq', 'qi', 'k'].some((m) => m in k),
    'This contains a private key: paste only the public ones',
  );
const TRUST = z
  .object({
    issuer: z
      .string()
      .max(500)
      .regex(/^https?:\/\/[^\s?#]+$/, 'The address of the issuer, as in the tokens (iss)'),
    subject: z.string().min(1).max(500).optional(),
    claims: z.record(z.string().min(1).max(100), z.string().min(1).max(500)).default({}),
    keys: z.array(KEY).min(1).max(20).optional(),
  })
  .strict();
const MAX_TRUSTS = 10;

/** Machine / AI-agent administration (security admins) and user delegations (portal). */
export default async function agentRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  const guard = app.deps.agentGuard;

  const newCredential = async (tenantId: string, agentId: string, by: string, t: Pick<typeof db, 'query'> = db) => {
    const clientId = `zag_${newToken('x').slice(2, 26)}`;
    const secret = newToken('zas');
    const id = newId('acr');
    await t.query(
      `INSERT INTO agent_credentials (id, tenant_id, agent_id, client_id, secret_hash, created_by) VALUES ($1,$2,$3,$4,$5,$6)`,
      [id, tenantId, agentId, clientId, sha256(secret), by],
    );
    return { id, clientId, clientSecret: secret };
  };
  const revokeTokens = (agentId: string) =>
    db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1 AND revoked_at IS NULL`, [agentId]);
  const load = (tenantId: string, id: string) =>
    db.one<{
      id: string;
      name: string;
      status: string;
      description: string;
      kind: string;
      owner_user_id: string | null;
      token_ttl_seconds: number;
      require_dpop: boolean;
      unusual: string;
      disabled_reason: string | null;
      last_used_at: string | null;
      created_at: string;
    }>(
      `SELECT id, name, status, description, kind, owner_user_id, token_ttl_seconds, require_dpop, unusual, disabled_reason, last_used_at, created_at FROM agents WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
      [tenantId, id],
    );

  // ---- Admin ------------------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/agents',
      summary: 'Agents (service accounts and AI agents) and the kill-switch state',
      tag: 'Agents',
      permission: 'agents:read',
    },
    async (req) => {
      const a = requirePerm(req, 'agents:read');
      const t = await db.one<{ suspended: boolean; reason: string | null }>(
        `SELECT COALESCE((settings->>'agentsSuspended')::boolean, false) AS suspended, settings->>'agentsSuspendedReason' AS reason FROM tenants WHERE id = $1`,
        [a.tenantId],
      );
      const items = await db.query(
        `
      SELECT a.id, a.name, a.description, a.kind, a.status, a.disabled_reason, a.token_ttl_seconds, a.require_dpop, a.last_used_at, a.created_at, u.email AS owner_email,
             (SELECT count(*)::int FROM agent_tokens t WHERE t.agent_id = a.id AND t.revoked_at IS NULL AND t.expires_at > now()) AS active_tokens,
             (SELECT count(*)::int FROM agent_delegations d WHERE d.agent_id = a.id AND d.revoked_at IS NULL AND d.expires_at > now()) AS active_delegations
        FROM agents a LEFT JOIN users u ON u.id = a.owner_user_id WHERE a.tenant_id = $1 AND a.deleted_at IS NULL ORDER BY a.name`,
        [a.tenantId],
      );
      return { killSwitch: { suspended: !!t?.suspended, reason: t?.reason ?? null }, items };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/agents',
      summary: 'Create an agent (returns its first client credential once)',
      tag: 'Agents',
      permission: 'agents:write',
      body: z.object({
        name: safeName(80),
        description: safeText(500).default(''),
        kind: z.enum(['ai_agent', 'service']).default('ai_agent'),
        ownerUserId: z.string().max(64).optional(),
        tokenTtlSeconds: z.number().int().min(60).max(86400).default(900),
        requireDpop: z.boolean().default(true),
      }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'agents:write');
      denyInEmergencySession(a, 'create AI agents'); // its credentials would outlive the emergency
      requireRecentStrongAuth(a, 'creating an AI agent'); // and a stolen session
      if (
        body.ownerUserId &&
        !(await db.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND kind = 'person' AND NOT guest AND status = 'active' AND deleted_at IS NULL`,
          [a.tenantId, body.ownerUserId],
        ))
      )
        throw notFound('Owner');
      if (
        await db.one(`SELECT 1 FROM agents WHERE tenant_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL`, [
          a.tenantId,
          body.name,
        ])
      )
        throw new AppError('CONFLICT', 'An agent with this name already exists.', {
          fields: [{ path: 'name', message: 'Already in use' }],
        });
      const id = newId('agt');
      await db.query(
        `INSERT INTO agents (id, tenant_id, name, description, kind, owner_user_id, token_ttl_seconds, created_by, require_dpop) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          id,
          a.tenantId,
          body.name,
          body.description,
          body.kind,
          body.ownerUserId ?? a.userId,
          body.tokenTtlSeconds,
          a.userId,
          body.requireDpop,
        ],
      );
      const cred = await newCredential(a.tenantId, id, a.userId);
      await audit.record({
        ...auditBase(req),
        action: 'agent.created',
        result: 'success',
        target: { type: 'agent', id, label: body.name },
        details: { kind: body.kind, clientId: cred.clientId, requireDpop: body.requireDpop },
      });
      reply.status(201);
      return {
        id,
        name: body.name,
        credential: cred,
        tokenEndpoint: '/oauth2/token',
        note: 'The client secret is shown once. Store it in your secret manager.',
      };
    },
  );

  route(
    app,
    {
      method: 'GET',
      url: '/api/agents/:id',
      summary: 'Agent detail: credentials, delegations, policies, recent activity',
      tag: 'Agents',
      permission: 'agents:read',
    },
    async (req) => {
      const a = requirePerm(req, 'agents:read');
      const ag = await load(a.tenantId, req.params.id!);
      if (!ag) throw notFound('Agent');
      const [credentials, delegations, activity, groups, apps, agents] = await Promise.all([
        db.query(
          `SELECT id, client_id, trust - 'keys' AS trust, created_at, last_used_at, expires_at, revoked_at FROM agent_credentials WHERE agent_id = $1 ORDER BY created_at DESC`,
          [ag.id],
        ),
        db.query(
          `SELECT d.id, d.applications, d.actions, d.note, d.created_at, d.expires_at, d.revoked_at, u.email AS user_email FROM agent_delegations d JOIN users u ON u.id = d.user_id WHERE d.agent_id = $1 ORDER BY d.created_at DESC LIMIT 100`,
          [ag.id],
        ),
        db.query(
          `SELECT occurred_at, action, result, reason, target_label, details FROM audit_events WHERE tenant_id = $1 AND (actor_id = $2 OR target_id = $2) ORDER BY seq DESC LIMIT 50`,
          [a.tenantId, ag.id],
        ),
        db.query<{ id: string; name: string }>(
          `SELECT id, name FROM groups WHERE tenant_id = $1 AND deleted_at IS NULL`,
          [a.tenantId],
        ),
        db.query<{ id: string; name: string }>(
          `SELECT id, name FROM applications WHERE tenant_id = $1 AND deleted_at IS NULL`,
          [a.tenantId],
        ),
        db.query<{ id: string; name: string }>(
          `SELECT id, name FROM agents WHERE tenant_id = $1 AND deleted_at IS NULL`,
          [a.tenantId],
        ),
      ]);
      const policies = (await loadPolicies(db, a.tenantId))
        .filter((p) => p.subjects.allAgents || p.subjects.agents?.includes(ag.id))
        .map((p) => ({
          id: p.id,
          name: p.name,
          effect: p.effect,
          enabled: p.enabled,
          allAgents: !!p.subjects.allAgents,
          otherAgents: Math.max(0, (p.subjects.agents?.length ?? 0) - 1),
          description: describePolicy(p, { groups, apps, agents }),
        }));
      const allSuspended =
        (
          await db.one<{ s: boolean }>(
            `SELECT COALESCE((settings->>'agentsSuspended')::boolean, false) AS s FROM tenants WHERE id = $1`,
            [a.tenantId],
          )
        )?.s ?? false;
      return { ...ag, credentials, delegations, policies, activity, allSuspended };
    },
  );

  route(
    app,
    {
      method: 'PATCH',
      url: '/api/agents/:id',
      summary: 'Update an agent; disabling it revokes every token and closes its connections immediately',
      tag: 'Agents',
      permission: 'agents:write',
      body: z.object({
        name: safeName(80).optional(),
        description: safeText(500).optional(),
        status: z.enum(['active', 'disabled']).optional(),
        reason: REASON.optional(),
        ownerUserId: z.string().max(64).optional(),
        tokenTtlSeconds: z.number().int().min(60).max(86400).optional(),
        requireDpop: z.boolean().optional(),
        unusual: z
          .enum(['off', 'alert', 'suspend'])
          .optional()
          .describe(
            'When it does something it never did before: nothing, an alert, or an alert and (if it is clear enough) suspending it',
          ),
      }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'agents:write');
      const ag = await load(a.tenantId, req.params.id!);
      if (!ag) throw notFound('Agent');
      if (body.requireDpop === false && ag.require_dpop) denyInEmergencySession(a, 'let agents work without their key');
      if (body.status === 'active' && ag.status === 'disabled') denyInEmergencySession(a, 'enable agents again');
      const watched = ['off', 'alert', 'suspend'];
      const lessWatched = !!body.unusual && watched.indexOf(body.unusual) < watched.indexOf(ag.unusual);
      if (lessWatched) denyInEmergencySession(a, 'watch agents less');
      if (
        lessWatched ||
        (body.requireDpop === false && ag.require_dpop) ||
        (body.status === 'active' && ag.status === 'disabled')
      )
        requireRecentStrongAuth(a, 'giving an AI agent more freedom');
      if (
        body.ownerUserId &&
        !(await db.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND id = $2 AND kind = 'person' AND NOT guest AND status = 'active' AND deleted_at IS NULL`,
          [a.tenantId, body.ownerUserId],
        ))
      )
        throw new AppError('VALIDATION_FAILED', 'Choose an active person as the owner.', {
          fields: [{ path: 'ownerUserId', message: 'Not an active person' }],
        });
      if (
        body.name &&
        (await db.one(
          `SELECT 1 FROM agents WHERE tenant_id = $1 AND lower(name) = lower($2) AND id <> $3 AND deleted_at IS NULL`,
          [a.tenantId, body.name, ag.id],
        ))
      )
        throw new AppError('CONFLICT', 'An agent with this name already exists.', {
          fields: [{ path: 'name', message: 'Already in use' }],
        });
      await db.query(
        `UPDATE agents SET name = COALESCE($3, name), description = COALESCE($4, description), status = COALESCE($5, status), token_ttl_seconds = COALESCE($6, token_ttl_seconds), require_dpop = COALESCE($8, require_dpop), owner_user_id = COALESCE($9, owner_user_id), unusual = COALESCE($10, unusual),
                      disabled_reason = CASE WHEN $5 = 'disabled' THEN $7 WHEN $5 = 'active' THEN NULL ELSE disabled_reason END, updated_at = now() WHERE tenant_id = $1 AND id = $2`,
        [
          a.tenantId,
          ag.id,
          body.name ?? null,
          body.description ?? null,
          body.status ?? null,
          body.tokenTtlSeconds ?? null,
          body.reason ?? `Disabled by ${a.email}`,
          body.requireDpop ?? null,
          body.ownerUserId ?? null,
          body.unusual ?? null,
        ],
      );
      // A token requested at the very moment of the stop must not come back to life with the agent.
      if (body.status === 'active' && ag.status === 'disabled') await revokeTokens(ag.id);
      // Tokens without a key end now, and so do connections opened with them.
      if (
        body.requireDpop &&
        !ag.require_dpop &&
        (
          await db.query(
            `UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1 AND jkt IS NULL AND revoked_at IS NULL RETURNING id`,
            [ag.id],
          )
        ).length
      ) {
        guard.closeAll([ag.id]);
        await broadcastAgentKill(db, [ag.id]);
      }
      if (body.status === 'disabled') {
        await revokeTokens(ag.id);
        guard.closeAll([ag.id]);
        await broadcastAgentKill(db, [ag.id]);
      }
      await audit.record({
        ...auditBase(req),
        action:
          body.status === 'disabled'
            ? 'agent.disabled'
            : body.status === 'active' && ag.status === 'disabled'
              ? 'agent.enabled'
              : 'agent.updated',
        result: 'success',
        target: { type: 'agent', id: ag.id, label: ag.name },
        reason: body.reason,
        details: Object.fromEntries(
          (
            [
              ['name', ag.name, body.name],
              ['description', ag.description, body.description],
              ['owner', ag.owner_user_id, body.ownerUserId],
              ['tokenTtlSeconds', ag.token_ttl_seconds, body.tokenTtlSeconds],
              ['requireDpop', ag.require_dpop, body.requireDpop],
              ['unusual', ag.unusual, body.unusual],
            ] as const
          )
            .filter(([, was, now]) => now !== undefined && now !== was)
            .map(([k, from, to]) => [k, { from, to }]),
        ),
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/agents/:id',
      summary: 'Delete an agent (credentials, tokens and delegations die with it)',
      tag: 'Agents',
      permission: 'agents:write',
    },
    async (req) => {
      const a = requirePerm(req, 'agents:write');
      const ag = await load(a.tenantId, req.params.id!);
      if (!ag) throw notFound('Agent');
      await db.tx(async (t) => {
        await t.query(`UPDATE agents SET deleted_at = now(), status = 'disabled' WHERE id = $1`, [ag.id]);
        await t.query(`UPDATE agent_credentials SET revoked_at = now() WHERE agent_id = $1 AND revoked_at IS NULL`, [
          ag.id,
        ]);
        await t.query(`UPDATE agent_tokens SET revoked_at = now() WHERE agent_id = $1 AND revoked_at IS NULL`, [ag.id]);
        await t.query(
          `UPDATE agent_delegations SET revoked_at = now(), revoked_by = $2 WHERE agent_id = $1 AND revoked_at IS NULL`,
          [ag.id, a.userId],
        );
      });
      guard.closeAll([ag.id]);
      await broadcastAgentKill(db, [ag.id]);
      await audit.record({
        ...auditBase(req),
        action: 'agent.deleted',
        result: 'success',
        target: { type: 'agent', id: ag.id, label: ag.name },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/agents/:id/credentials',
      summary: 'Add a client credential (rotation: add, deploy, then revoke the old one)',
      tag: 'Agents',
      permission: 'agents:write',
    },
    async (req, reply) => {
      const a = requirePerm(req, 'agents:write');
      denyInEmergencySession(a, 'create agent credentials');
      requireRecentStrongAuth(a, 'creating agent credentials');
      const ag = await load(a.tenantId, req.params.id!);
      if (!ag) throw notFound('Agent');
      // Lock the agent row: concurrent requests can't both pass the "at most two" check.
      const cred = await db.tx(async (t) => {
        await t.query(`SELECT id FROM agents WHERE id = $1 FOR UPDATE`, [ag.id]);
        const live = await t.one<{ n: number }>(
          `SELECT count(*)::int AS n FROM agent_credentials WHERE agent_id = $1 AND secret_hash IS NOT NULL AND revoked_at IS NULL`,
          [ag.id],
        );
        if ((live?.n ?? 0) >= 2)
          throw new AppError('CONFLICT', 'An agent can have at most two active credentials. Revoke the old one first.');
        return newCredential(a.tenantId, ag.id, a.userId, t);
      });
      await audit.record({
        ...auditBase(req),
        action: 'agent.credential_created',
        result: 'success',
        target: { type: 'agent', id: ag.id, label: ag.name },
        details: { clientId: cred.clientId },
      });
      reply.status(201);
      return cred;
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/agents/:id/trusts',
      summary:
        'Let a service sign in with what its platform signs for it (GitHub Actions, GitLab, Kubernetes), without a stored secret',
      tag: 'Agents',
      permission: 'agents:write',
      body: TRUST,
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'agents:write');
      denyInEmergencySession(a, 'create agent credentials');
      requireRecentStrongAuth(a, 'trusting a platform for a service');
      const ag = await load(a.tenantId, req.params.id!);
      if (!ag) throw notFound('Agent');
      const wrong = (path: string, message: string) => {
        throw new AppError('VALIDATION_FAILED', message, { fields: [{ path, message }] });
      };
      if (!body.subject && !OWN_CLAIMS.some((k) => body.claims[k]))
        wrong(
          'subject',
          'Say which job or program: a subject, or a repository or project. Otherwise everyone who can get a token there would get in.',
        );
      if (!body.keys) {
        try {
          await assertSafeOutboundUrl(body.issuer, config.allowPrivateIdpUrls);
        } catch (e) {
          wrong('issuer', `${(e as Error).message} If DNB can't reach the issuer, paste its public keys.`);
        }
      }
      const id = newId('acr');
      const clientId = `zag_${newToken('x').slice(2, 26)}`;
      await db.tx(async (t) => {
        await t.query(`SELECT id FROM agents WHERE id = $1 FOR UPDATE`, [ag.id]);
        const live = await t.one<{ n: number }>(
          `SELECT count(*)::int AS n FROM agent_credentials WHERE agent_id = $1 AND trust IS NOT NULL AND revoked_at IS NULL`,
          [ag.id],
        );
        if ((live?.n ?? 0) >= MAX_TRUSTS)
          throw new AppError('CONFLICT', `At most ${MAX_TRUSTS} for one service: revoke one first.`);
        await t.query(
          `INSERT INTO agent_credentials (id, tenant_id, agent_id, client_id, trust, created_by) VALUES ($1,$2,$3,$4,$5,$6)`,
          [id, a.tenantId, ag.id, clientId, JSON.stringify(body), a.userId],
        );
      });
      await audit.record({
        ...auditBase(req),
        action: 'agent.trust_created',
        result: 'success',
        target: { type: 'agent', id: ag.id, label: ag.name },
        details: { clientId, issuer: body.issuer, subject: body.subject, claims: body.claims, ownKeys: !!body.keys },
      });
      reply.status(201);
      return { id, clientId, audience: new URL(config.webOrigin).origin };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/agents/:id/credentials/:cid',
      summary: 'Revoke a client credential and every token issued with it',
      tag: 'Agents',
      permission: 'agents:write',
    },
    async (req) => {
      const a = requirePerm(req, 'agents:write');
      const c = await db.one<{ client_id: string; name: string }>(
        `UPDATE agent_credentials c SET revoked_at = now() FROM agents ag WHERE c.id = $2 AND c.agent_id = $3 AND ag.id = c.agent_id AND ag.tenant_id = $1 AND c.revoked_at IS NULL RETURNING c.client_id, ag.name`,
        [a.tenantId, req.params.cid, req.params.id],
      );
      if (!c) throw notFound('Credential');
      await db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE credential_id = $1 AND revoked_at IS NULL`, [
        req.params.cid,
      ]);
      await audit.record({
        ...auditBase(req),
        action: 'agent.credential_revoked',
        result: 'success',
        target: { type: 'agent', id: req.params.id, label: c.name },
        details: { clientId: c.client_id },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/agents/kill-switch',
      summary: 'Organization-wide kill switch: suspend (or resume) ALL agent access immediately',
      tag: 'Agents',
      permission: 'agents:write',
      body: z.object({ suspended: z.boolean(), reason: REASON.optional() }),
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'agents:write');
      if (!body.suspended) {
        denyInEmergencySession(a, 'let agents back in');
        requireRecentStrongAuth(a, 'letting agents back in');
      } // stopping them stays possible
      await db.query(
        `UPDATE tenants SET settings = settings || jsonb_build_object('agentsSuspended', $2::boolean, 'agentsSuspendedReason', $3::text), updated_at = now() WHERE id = $1`,
        [a.tenantId, body.suspended, body.suspended ? (body.reason ?? `Suspended by ${a.email}`) : null],
      );
      // Also when it is lifted: no token issued around the moment of the stop survives it.
      const revoked = (
        await db.query(
          `UPDATE agent_tokens SET revoked_at = now() WHERE tenant_id = $1 AND revoked_at IS NULL RETURNING id`,
          [a.tenantId],
        )
      ).length;
      if (body.suspended) {
        const ids = (await db.query<{ id: string }>(`SELECT id FROM agents WHERE tenant_id = $1`, [a.tenantId])).map(
          (x) => x.id,
        );
        guard.closeAll(ids);
        await broadcastAgentKill(db, ids);
      }
      await audit.record({
        ...auditBase(req),
        action: body.suspended ? 'agent.kill_switch_on' : 'agent.kill_switch_off',
        result: 'success',
        target: { type: 'tenant', id: a.tenantId },
        reason: body.reason,
        details: { tokensRevoked: revoked },
      });
      return { suspended: body.suspended, tokensRevoked: revoked };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/agents/:id/delegations/:did',
      summary: 'Revoke a user delegation (admin)',
      tag: 'Agents',
      permission: 'agents:write',
    },
    async (req) => {
      const a = requirePerm(req, 'agents:write');
      const d = await db.one(
        `UPDATE agent_delegations SET revoked_at = now(), revoked_by = $4 WHERE tenant_id = $1 AND id = $2 AND agent_id = $3 AND revoked_at IS NULL RETURNING id`,
        [a.tenantId, req.params.did, req.params.id, a.userId],
      );
      if (!d) throw notFound('Delegation');
      await db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE delegation_id = $1 AND revoked_at IS NULL`, [
        req.params.did,
      ]);
      await audit.record({
        ...auditBase(req),
        action: 'agent.delegation_revoked',
        result: 'success',
        target: { type: 'agent', id: req.params.id },
        details: { delegationId: req.params.did, by: 'admin' },
      });
      return { ok: true };
    },
  );

  // ---- Portal: users delegate (bounded) access to agents ------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/portal/agents',
      summary: 'Agents I can delegate to, and my delegations',
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      if ((await loadUserFacts(db, a.tenantId, a.userId))?.guest) return { agents: [], delegations: [] };
      const [agents, mine] = await Promise.all([
        db.query(
          `SELECT id, name, description, kind FROM agents WHERE tenant_id = $1 AND status = 'active' AND deleted_at IS NULL ORDER BY name`,
          [a.tenantId],
        ),
        db.query(
          `SELECT d.id, d.agent_id, ag.name AS agent_name, d.applications, d.actions, d.ask, d.note, d.created_at, d.expires_at, d.revoked_at
                  FROM agent_delegations d JOIN agents ag ON ag.id = d.agent_id WHERE d.user_id = $1 ORDER BY d.created_at DESC LIMIT 50`,
          [a.userId],
        ),
      ]);
      return { agents, delegations: mine };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/delegations',
      summary: 'Let an agent act on my behalf for specific apps and actions until an expiry (requires MFA)',
      tag: 'Portal',
      body: z.object({
        agentId: z.string().max(64),
        applications: z.array(z.string().max(64)).min(1).max(50),
        actions: z
          .array(z.enum(['read', 'write', 'connect']))
          .min(1)
          .max(3),
        expiresInHours: z.number().int().min(1).max(720).default(8),
        ask: z.boolean().default(false).describe('Ask me before each change'),
        note: safeText(300).default(''),
      }),
    },
    async (req, reply, { body }) => {
      const a = requireAuth(req);
      denyInEmergencySession(a, 'delegate access to agents'); // it would outlive the emergency session by up to 30 days
      // Granting an agent your access is sensitive: a password-only session cannot do it.
      if (!provedFactor(a))
        throw new AppError(
          'REAUTH_REQUIRED',
          'Delegating access to an agent requires signing in with MFA or a passkey.',
        );
      const ag = await db.one<{ id: string; name: string }>(
        `SELECT id, name FROM agents WHERE tenant_id = $1 AND id = $2 AND status = 'active' AND deleted_at IS NULL`,
        [a.tenantId, body.agentId],
      );
      if (!ag) throw notFound('Agent');
      const apps = await db.query<{
        id: string;
        name: string;
        sensitivity: 'low' | 'medium' | 'high' | 'critical';
        status: string;
        app_type: string;
      }>(
        `SELECT id, name, sensitivity, status, app_type FROM applications WHERE tenant_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL`,
        [a.tenantId, body.applications],
      );
      if (apps.length !== new Set(body.applications).size) throw notFound('Application');
      const policies = await loadPolicies(db, a.tenantId);
      const u = await loadUserFacts(db, a.tenantId, a.userId);
      const userCtx = {
        id: a.userId,
        email: a.email,
        groups: u?.groups ?? [],
        roles: u?.roles ?? [],
        removedApps: u?.removedApps ?? [],
        ...(u?.guest ? { guest: u.guest } : {}),
      };
      const missing = apps.flatMap((ap) =>
        (body.actions as AccessAction[])
          .filter(
            (act) =>
              !entitled(
                policies,
                userCtx,
                {
                  id: ap.id,
                  name: ap.name,
                  sensitivity: ap.sensitivity,
                  published: ap.status === 'published',
                  connectorHealthy: true,
                  type: ap.app_type,
                },
                act,
              ),
          )
          .map((act) => `${ap.name} (${act})`),
      );
      if (missing.length)
        throw new AppError(
          'FORBIDDEN',
          `You can only delegate access you have yourself. Not entitled: ${missing.join(', ')}.`,
          { notEntitled: missing },
        );
      const id = newId('dlg');
      await db.query(
        `INSERT INTO agent_delegations (id, tenant_id, agent_id, user_id, applications, actions, note, expires_at, ask) VALUES ($1,$2,$3,$4,$5,$6,$7, now() + make_interval(hours => $8), $9)`,
        [
          id,
          a.tenantId,
          ag.id,
          a.userId,
          JSON.stringify([...new Set(body.applications)]),
          JSON.stringify([...new Set(body.actions)]),
          body.note,
          body.expiresInHours,
          body.ask,
        ],
      );
      await audit.record({
        ...auditBase(req),
        action: 'agent.delegation_granted',
        result: 'success',
        target: { type: 'agent', id: ag.id, label: ag.name },
        details: {
          delegationId: id,
          applications: apps.map((x) => x.name),
          actions: body.actions,
          expiresInHours: body.expiresInHours,
          ask: body.ask,
        },
      });
      reply.status(201);
      return {
        id,
        agent: ag.name,
        expiresInHours: body.expiresInHours,
        howToUse: `The agent requests tokens with grant_type=client_credentials&delegation_id=${id}`,
      };
    },
  );

  // ---- What agents want to change in my name (services/agentApprovals.ts) ----------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/portal/agent-approvals',
      summary: 'Changes AI agents want to make in my name, waiting for my answer',
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      const rows = await db.query<{ request_enc: string | null }>(
        `SELECT p.id, ag.name AS agent, ap.name AS app, p.what, p.created_at, p.expires_at, p.request_enc FROM agent_approvals p JOIN agents ag ON ag.id = p.agent_id JOIN applications ap ON ap.id = p.application_id JOIN agent_delegations g ON g.id = p.delegation_id AND g.revoked_at IS NULL AND g.expires_at > now()
      WHERE p.tenant_id = $1 AND p.user_id = $2 AND p.status = 'pending' AND p.expires_at > now() ORDER BY p.created_at LIMIT 50`,
        [a.tenantId, a.userId],
      );
      return {
        items: await Promise.all(
          rows.map(async ({ request_enc, ...r }) => ({
            ...r,
            request: request_enc
              ? (JSON.parse(await app.deps.keys.decrypt(a.tenantId, 'agent_approval.request', request_enc)) as unknown)
              : null,
          })),
        ),
      };
    },
  );
  for (const verdict of ['approve', 'deny'] as const)
    route(
      app,
      {
        method: 'POST',
        url: `/api/portal/agent-approvals/:id/${verdict}`,
        summary:
          verdict === 'approve' ? 'Let the agent send exactly this request, once' : 'Refuse this request of an agent',
        tag: 'Portal',
      },
      async (req) => {
        const a = requireAuth(req);
        denyInEmergencySession(a, 'answer AI agents');
        // As for the delegation itself: not with a password alone. Refusing needs nothing.
        if (verdict === 'approve' && !provedFactor(a))
          throw new AppError(
            'REAUTH_REQUIRED',
            'Approving a change of an AI agent requires signing in with MFA or a passkey.',
          );
        const r = await db.one<{ agent_id: string; name: string; what: string; app: string }>(
          `UPDATE agent_approvals p SET status = $3, decided_at = now(), expires_at = now() + interval '10 minutes', request_enc = NULL FROM agents ag, applications ap, agent_delegations g
      WHERE p.id = $1 AND p.user_id = $2 AND p.status = 'pending' AND p.expires_at > now() AND ag.id = p.agent_id AND ap.id = p.application_id AND g.id = p.delegation_id AND g.revoked_at IS NULL AND g.expires_at > now() RETURNING p.agent_id, ag.name, p.what, ap.name AS app`,
          [req.params.id, a.userId, verdict === 'approve' ? 'approved' : 'denied'],
        );
        if (!r) throw notFound('Open request of an agent');
        await audit.record({
          ...auditBase(req),
          action: verdict === 'approve' ? 'agent.approval_given' : 'agent.approval_refused',
          result: 'success',
          target: { type: 'agent', id: r.agent_id, label: r.name },
          details: { approvalId: req.params.id, what: r.what, application: r.app },
        });
        return { ok: true };
      },
    );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/portal/delegations/:id',
      summary: 'Revoke one of my delegations (its tokens stop working immediately)',
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      const d = await db.one<{ agent_id: string }>(
        `UPDATE agent_delegations SET revoked_at = now(), revoked_by = $3 WHERE id = $1 AND user_id = $2 AND revoked_at IS NULL RETURNING agent_id`,
        [req.params.id, a.userId, a.userId],
      );
      if (!d) throw notFound('Delegation');
      await db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE delegation_id = $1 AND revoked_at IS NULL`, [
        req.params.id,
      ]);
      await audit.record({
        ...auditBase(req),
        action: 'agent.delegation_revoked',
        result: 'success',
        target: { type: 'agent', id: d.agent_id },
        details: { delegationId: req.params.id, by: 'user' },
      });
      return { ok: true };
    },
  );
}
