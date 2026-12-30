import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import { forgetBrowsers } from '../services/signInBrowsers.ts';
import { sendResetNotice } from '../services/identityChecks.ts';
import { scopeToTenant } from '../db/scope.ts';
import { assertQuota } from '../services/tenant.ts';
import { z } from 'zod';
import { requireRecentStrongAuth } from './passkeys.ts';
import { denyPoliciesNaming, takeAwayBelongings } from './directory.ts';
import type { Db } from '../db/index.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, requirePerm, route, safeName, isReservedEmail, denyInEmergencySession } from '../lib/http.ts';

/**
 * SCIM 2.0 provisioning (RFC 7643 / RFC 7644) for Okta, Microsoft Entra ID and other IdPs.
 *
 * Base URL: <PUBLIC_URL>/scim/v2 · Auth: per-tenant bearer token (Identity providers → Provisioning).
 * Implemented: Users and Groups (list with `eq` filters + pagination, get, create, replace, patch,
 * delete), ServiceProviderConfig, ResourceTypes, Schemas. Deactivation (`active: false`) disables the
 * user and ends every session immediately. SCIM memberships are tagged `source = 'scim'` so OIDC
 * sign-in group sync never removes them.
 */

const U = 'urn:ietf:params:scim:schemas:core:2.0:User';
const G = 'urn:ietf:params:scim:schemas:core:2.0:Group';
const LIST = 'urn:ietf:params:scim:api:messages:2.0:ListResponse';
const PATCHOP = 'urn:ietf:params:scim:api:messages:2.0:PatchOp';
const ERR = 'urn:ietf:params:scim:api:messages:2.0:Error';

class ScimError extends Error {
  status: number;
  scimType?: string;
  constructor(status: number, message: string, scimType?: string) {
    super(message);
    this.status = status;
    this.scimType = scimType;
  }
}

interface ScimCtx {
  tenantId: string;
  tokenId: string;
  tokenName: string;
  base: string;
}

interface UserRow {
  id: string;
  email: string;
  display_name: string;
  status: string;
  disabled_by?: string | null;
  scim_external_id: string | null;
  created_at: Date;
  updated_at: Date;
}
interface GroupRow {
  id: string;
  name: string;
  external_id: string | null;
  created_at: Date;
  updated_at: Date;
}

/** Names travel into HTTP headers and logs: refuse control characters / line breaks. */
const noCtl = (s: string): string => {
  if (/[\u0000-\u001f\u007f\u2028\u2029]/.test(s))
    throw new ScimError(400, 'Names must not contain control characters or line breaks.', 'invalidValue');
  return s;
};
/** Anything else is refused: taken for "true", someone who should be deactivated would stay, and the provider would think it worked. */
const bool = (v: unknown): boolean => {
  const t = typeof v === 'string' ? v.trim().toLowerCase() : v;
  if (t === true || t === 'true') return true;
  if (t === false || t === 'false') return false;
  throw new ScimError(400, 'active must be true or false.', 'invalidValue');
};

export default async function scimRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  const base = `${config.publicUrl.replace(/\/$/, '')}/scim/v2`;

  // ---- Admin: tokens ----------------------------------------------------------------------------
  route(
    app,
    {
      method: 'GET',
      url: '/api/scim-tokens',
      summary: 'SCIM provisioning tokens',
      tag: 'Identity',
      permission: 'idp:read',
    },
    async (req) => {
      const a = requirePerm(req, 'idp:read');
      return {
        baseUrl: base,
        items: await db.query(
          `SELECT t.id, t.name, t.created_at, t.last_used_at, t.revoked_at, t.idp_id, i.name AS idp_name FROM scim_tokens t LEFT JOIN identity_providers i ON i.id = t.idp_id WHERE t.tenant_id = $1 ORDER BY t.created_at DESC`,
          [a.tenantId],
        ),
      };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/scim-tokens',
      summary: 'Create a SCIM token (shown once)',
      tag: 'Identity',
      permission: 'idp:write',
      body: z.object({ name: safeName(80), idpId: z.string().max(64).optional() }),
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'idp:write');
      denyInEmergencySession(a, 'create SCIM tokens');
      requireRecentStrongAuth(a, 'creating a SCIM token'); // it can create and change people for as long as it lives
      if (
        body.idpId &&
        !(await db.one(`SELECT 1 FROM identity_providers WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`, [
          a.tenantId,
          body.idpId,
        ]))
      )
        throw notFound('Identity provider');
      const token = newToken('dnbscim');
      const id = newId('scim');
      await db.query(
        `INSERT INTO scim_tokens (id, tenant_id, name, token_hash, created_by, idp_id) VALUES ($1,$2,$3,$4,$5,$6)`,
        [id, a.tenantId, body.name, sha256(token), a.userId, body.idpId ?? null],
      );
      await audit.record({
        ...auditBase(req),
        action: 'scim.token_created',
        result: 'success',
        target: { type: 'scim_token', id, label: body.name },
      });
      reply.status(201);
      return {
        id,
        token,
        baseUrl: base,
        note: 'Paste the base URL and this token into your identity provider. The token is shown only once.',
      };
    },
  );
  route(
    app,
    {
      method: 'DELETE',
      url: '/api/scim-tokens/:id',
      summary: 'Revoke a SCIM token',
      tag: 'Identity',
      permission: 'idp:write',
    },
    async (req) => {
      const a = requirePerm(req, 'idp:write');
      const r = await db.one<{ name: string }>(
        `UPDATE scim_tokens SET revoked_at = now() WHERE tenant_id = $1 AND id = $2 AND revoked_at IS NULL RETURNING name`,
        [a.tenantId, req.params.id],
      );
      if (!r) throw notFound('SCIM token');
      await audit.record({
        ...auditBase(req),
        action: 'scim.token_revoked',
        result: 'success',
        target: { type: 'scim_token', id: req.params.id, label: r.name },
      });
      return { ok: true };
    },
  );

  // ---- SCIM protocol ----------------------------------------------------------------------------
  await app.register(async (scim) => {
    scim.removeContentTypeParser('application/json'); // some clients send it with every request, a DELETE without a body too
    scim.addContentTypeParser(
      ['application/scim+json', 'application/json'],
      { parseAs: 'string', bodyLimit: 16 * 1024 * 1024 },
      (_req, body, done) => {
        try {
          done(null, body ? JSON.parse(String(body)) : {});
        } catch {
          done(new ScimError(400, 'Request body is not valid JSON.', 'invalidSyntax'));
        }
      },
    );
    scim.setErrorHandler((err: Error & { statusCode?: number }, req, reply) => {
      if ((err as { code?: string }).code === '23505')
        err = new ScimError(409, 'That name is already in use.', 'uniqueness'); // e.g. renaming a group to an existing name
      const status =
        err instanceof ScimError ? err.status : err.statusCode && err.statusCode < 500 ? err.statusCode : 500;
      if (status >= 500) req.log.error({ err: { message: err.message } }, 'scim error');
      return reply
        .status(status)
        .type('application/scim+json')
        .send({
          schemas: [ERR],
          status: String(status),
          ...(err instanceof ScimError && err.scimType ? { scimType: err.scimType } : {}),
          detail: status >= 500 ? 'Internal error.' : err.message,
        });
    });

    // Before the body is read: only a provider with a token may send megabytes ("All staff" of a large company in one request).
    scim.addHook('onRequest', async (req) => {
      await auth(req);
    });
    const auth = async (req: FastifyRequest): Promise<ScimCtx> => {
      const h = req.headers.authorization;
      const tok = h?.startsWith('Bearer ') ? h.slice(7) : '';
      const t = tok
        ? await db.one<{ id: string; tenant_id: string; name: string; last_used_at: Date | null }>(
            `SELECT id, tenant_id, name, last_used_at FROM scim_tokens WHERE token_hash = $1 AND revoked_at IS NULL AND tenant_id IN (SELECT id FROM tenants WHERE status = 'active')`,
            [sha256(tok)],
          )
        : undefined;
      if (!t) throw new ScimError(401, 'Invalid or revoked SCIM token.');
      scopeToTenant(t.tenant_id);
      if (!t.last_used_at || Date.now() - new Date(t.last_used_at).getTime() > 60_000)
        await db.query(`UPDATE scim_tokens SET last_used_at = now() WHERE id = $1`, [t.id]);
      return { tenantId: t.tenant_id, tokenId: t.id, tokenName: t.name, base };
    };
    const send = (reply: FastifyReply, status: number, body: unknown) =>
      reply.status(status).type('application/scim+json').send(body);
    const record = (
      c: ScimCtx,
      req: FastifyRequest,
      action: string,
      target: { type: string; id: string; label: string },
      details?: Record<string, unknown>,
      t?: Db,
    ) =>
      audit.record(
        {
          tenantId: c.tenantId,
          actor: { type: 'system', id: c.tokenId, label: `SCIM: ${c.tokenName}` },
          action,
          result: 'success',
          target,
          sourceIp: req.clientIp,
          requestId: req.id,
          details,
        },
        t,
      );

    // -- discovery
    scim.get('/scim/v2/ServiceProviderConfig', async (req, reply) => {
      await auth(req);
      return send(reply, 200, {
        schemas: ['urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig'],
        patch: { supported: true },
        bulk: { supported: false, maxOperations: 0, maxPayloadSize: 0 },
        filter: { supported: true, maxResults: 200 },
        changePassword: { supported: false },
        sort: { supported: false },
        etag: { supported: false },
        authenticationSchemes: [
          { type: 'oauthbearertoken', name: 'Bearer token', description: 'Per-tenant SCIM token', primary: true },
        ],
      });
    });
    scim.get('/scim/v2/ResourceTypes', async (req, reply) => {
      await auth(req);
      return send(reply, 200, {
        schemas: [LIST],
        totalResults: 2,
        Resources: [
          {
            schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
            id: 'User',
            name: 'User',
            endpoint: '/Users',
            schema: U,
          },
          {
            schemas: ['urn:ietf:params:scim:schemas:core:2.0:ResourceType'],
            id: 'Group',
            name: 'Group',
            endpoint: '/Groups',
            schema: G,
          },
        ],
      });
    });
    scim.get('/scim/v2/Schemas', async (req, reply) => {
      await auth(req);
      return send(reply, 200, {
        schemas: [LIST],
        totalResults: 2,
        Resources: [
          { id: U, name: 'User' },
          { id: G, name: 'Group' },
        ],
      });
    });

    // -- users
    const userOut = async (c: ScimCtx, u: UserRow) => {
      const groups = await db.query<{ id: string; name: string }>(
        `SELECT g.id, g.name FROM group_memberships m JOIN groups g ON g.id = m.group_id AND g.deleted_at IS NULL WHERE m.user_id = $1`,
        [u.id],
      );
      return {
        schemas: [U],
        id: u.id,
        externalId: u.scim_external_id ?? undefined,
        userName: u.email,
        displayName: u.display_name,
        name: { formatted: u.display_name },
        emails: [{ value: u.email, type: 'work', primary: true }],
        active: u.status === 'active',
        groups: groups.map((g) => ({ value: g.id, display: g.name, $ref: `${c.base}/Groups/${g.id}` })),
        meta: {
          resourceType: 'User',
          created: new Date(u.created_at).toISOString(),
          lastModified: new Date(u.updated_at).toISOString(),
          location: `${c.base}/Users/${u.id}`,
        },
      };
    };
    /** Does this request take the person's account away? */
    const leaves = (req: FastifyRequest) =>
      req.method === 'DELETE' ||
      (req.method === 'PUT'
        ? /^false$/i.test(String((req.body as { active?: unknown } | undefined)?.active))
        : /"active":"?false\b/i.test(JSON.stringify(req.body ?? {})) ||
          ((req.body as { Operations?: { path?: unknown; value?: unknown }[] } | undefined)?.Operations ?? []).some(
            (o) => /^active$/i.test(String(o?.path)) && /^\W*false\W*$/i.test(JSON.stringify(o?.value ?? '')),
          ));
    /** Break-glass: SCIM may never modify, deactivate or delete administrators. */
    const assertNotPrivileged = async (
      c: ScimCtx,
      req: FastifyRequest,
      u: { id: string; email: string; status: string },
    ) => {
      if (await db.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [u.id])) {
        // The provider says they left, and here they stay: somebody has to know. Providers ask again and again: once a day is enough.
        if (
          u.status !== 'disabled' &&
          leaves(req) &&
          !(await db.one(
            `SELECT 1 FROM audit_events WHERE tenant_id = $1 AND action = 'scim.user_deactivation_refused' AND target_id = $2 AND occurred_at > now() - interval '1 day'`,
            [c.tenantId, u.id],
          ))
        )
          await record(
            c,
            req,
            'scim.user_deactivation_refused',
            { type: 'user', id: u.id, label: u.email },
            { reason: 'has an administrator role: disable the account in the console' },
          );
        throw new ScimError(
          403,
          'Administrator accounts are managed in the console and cannot be changed through provisioning.',
          'mutability',
        );
      }
    };
    const getUser = (c: ScimCtx, id: string) =>
      db.one<UserRow>(
        `SELECT id, email, display_name, status, disabled_by, scim_external_id, created_at, updated_at FROM users WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL AND kind = 'person' AND NOT guest`,
        [c.tenantId, id],
      );

    const userFields = (body: Record<string, any>) => {
      const email = String(
        body.userName ?? body.emails?.find?.((e: any) => e.primary)?.value ?? body.emails?.[0]?.value ?? '',
      )
        .trim()
        .toLowerCase();
      const given = body.name?.givenName,
        family = body.name?.familyName;
      const display =
        noCtl(
          String(body.displayName ?? body.name?.formatted ?? [given, family].filter(Boolean).join(' ') ?? '').trim(),
        ) || email;
      return {
        email,
        display,
        active: body.active === undefined || body.active === null ? true : bool(body.active),
        externalId: body.externalId ? String(body.externalId).slice(0, 200) : null,
      };
    };
    const assertEmail = (email: string) => {
      if (isReservedEmail(email))
        throw new ScimError(400, 'userName uses a domain reserved for emergency accounts.', 'invalidValue');
      noCtl(email);
      // eslint-disable-next-line sonarjs/super-linear-regex -- the address is capped at 254 characters before this runs (timing test in review fixes)
      if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
        throw new ScimError(400, 'userName must be an email address.', 'invalidValue');
    };

    const renamed = (u: UserRow, email: string | undefined) =>
      email && email !== u.email ? { emailFrom: u.email, emailTo: email } : undefined;
    /** The address is where identity codes and notices go: the old one hears about it, as for any change to someone's sign-in. */
    const tellOldAddress = async (c: ScimCtx, u: UserRow, email: string | undefined) => {
      if (email && email !== u.email && u.status === 'active')
        await sendResetNotice(app.deps, c.tenantId, u.email, {
          what: `The email address of your account was changed to ${email}`,
          by: "by your organization's provisioning",
          until: null,
        });
    };
    /** In one transaction: a provider's retry finds either nothing done or everything, the log entry too. */
    const setActive = (c: ScimCtx, req: FastifyRequest, u: UserRow, active: boolean) =>
      db.tx((t) => setActiveIn(t as Db, c, req, u, active));
    const setActiveIn = async (t: Db, c: ScimCtx, req: FastifyRequest, u: UserRow, active: boolean) => {
      // An invited user is neither: deactivating one must end the invitation too, not leave its link usable.
      if (u.status === (active ? 'active' : 'disabled')) return;
      // Re-enable only what provisioning switched off: an administrator's decision (or one made before this was recorded) stands.
      if (active && u.status === 'disabled' && u.disabled_by !== 'scim') {
        await record(
          c,
          req,
          'scim.user_activation_refused',
          { type: 'user', id: u.id, label: u.email },
          { reason: 'disabled by an administrator' },
          t,
        );
        return;
      }
      // Someone who never accepted their invitation stays invited (an active account without a password is a dead end).
      if (active && u.status === 'invited') return;
      await t.query(
        `UPDATE users SET status = CASE WHEN $2 = 'active' AND password_hash IS NULL AND external_id IS NULL AND invite_token_hash IS NOT NULL THEN 'invited' ELSE $2 END,
                        disabled_by = CASE WHEN $2 = 'disabled' THEN 'scim' ELSE NULL END, updated_at = now() WHERE id = $1`,
        [u.id, active ? 'active' : 'disabled'],
      );
      if (!active) {
        await t.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [u.id]);
        await t.query(
          `UPDATE access_sessions SET terminated_at = now(), terminated_by = 'scim', termination_reason = 'deprovisioned' WHERE user_id = $1 AND terminated_at IS NULL`,
          [u.id],
        );
        await t.query(
          `UPDATE users SET password_reset_token_hash = NULL, password_reset_expires_at = NULL, mfa_setup_token_hash = NULL, mfa_setup_expires_at = NULL WHERE id = $1`,
          [u.id],
        ); // links still out there
        await forgetBrowsers(t, u.id);
      }
      await record(
        c,
        req,
        active ? 'scim.user_activated' : 'scim.user_deactivated',
        { type: 'user', id: u.id, label: u.email },
        undefined,
        t,
      );
    };

    const parseFilter = (filter: string | undefined, allowed: Record<string, string>) => {
      if (!filter) return null;
      const m = /^\s*([\w.]+)\s+eq\s+"((?:[^"\\]|\\.)*)"\s*$/i.exec(filter);
      if (!m || !Object.hasOwn(allowed, m[1]!.toLowerCase()))
        throw new ScimError(
          400,
          `Unsupported filter. Use: ${Object.keys(allowed).join(' | ')} eq "value".`,
          'invalidFilter',
        );
      return { col: allowed[m[1]!.toLowerCase()]!, value: m[2]!.replace(/\\(.)/g, '$1') };
    };
    const paging = (q: Record<string, string>) => {
      const int = (v: string | undefined, dflt: number) => {
        const n = Number.parseInt(v ?? '', 10);
        return Number.isNaN(n) ? dflt : n;
      };
      const startIndex = Math.min(10_000_000, Math.max(1, int(q.startIndex, 1)));
      const count = Math.min(200, Math.max(0, int(q.count, 100))); // 0 = only the total (RFC 7644 3.4.2.4)
      return { startIndex, count };
    };

    scim.get('/scim/v2/Users', async (req, reply) => {
      const c = await auth(req);
      const q = req.query as Record<string, string>;
      const f = parseFilter(q.filter, {
        username: 'lower(email)',
        externalid: 'scim_external_id',
        'emails.value': 'lower(email)',
      });
      const { startIndex, count } = paging(q);
      const where = `tenant_id = $1 AND deleted_at IS NULL AND kind = 'person' AND NOT guest${f ? ` AND ${f.col} = $2` : ''}`;
      const params: unknown[] = [
        c.tenantId,
        ...(f ? [f.col.startsWith('lower') ? f.value.toLowerCase() : f.value] : []),
      ];
      const total = (await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM users WHERE ${where}`, params))!.n;
      const rows = await db.query<UserRow>(
        `SELECT id, email, display_name, status, scim_external_id, created_at, updated_at FROM users WHERE ${where} ORDER BY created_at, id LIMIT ${count} OFFSET ${startIndex - 1}`,
        params,
      );
      return send(reply, 200, {
        schemas: [LIST],
        totalResults: total,
        startIndex,
        itemsPerPage: rows.length,
        Resources: await Promise.all(rows.map((u) => userOut(c, u))),
      });
    });

    scim.get('/scim/v2/Users/:id', async (req, reply) => {
      const c = await auth(req);
      const u = await getUser(c, (req.params as { id: string }).id);
      if (!u) throw new ScimError(404, 'User not found.');
      return send(reply, 200, await userOut(c, u));
    });

    scim.post('/scim/v2/Users', async (req, reply) => {
      const c = await auth(req);
      const f = userFields((req.body ?? {}) as Record<string, any>);
      assertEmail(f.email);
      if (
        await db.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = $2 AND deleted_at IS NULL`, [
          c.tenantId,
          f.email,
        ])
      )
        throw new ScimError(409, 'A user with this userName already exists.', 'uniqueness');
      const id = newId('usr');
      await db.tx(async (t) => {
        try {
          await assertQuota(t, c.tenantId, 'users');
        } catch (e) {
          throw e instanceof AppError ? new ScimError(403, e.message) : e;
        }
        await t.query(
          `INSERT INTO users (id, tenant_id, email, display_name, status, scim_external_id, provisioned_by, scim_token_id, disabled_by) VALUES ($1,$2,$3,$4,$5,$6,'scim',$7,$8)`,
          [
            id,
            c.tenantId,
            f.email,
            f.display.slice(0, 120),
            f.active ? 'active' : 'disabled',
            f.externalId,
            c.tokenId,
            f.active ? null : 'scim',
          ],
        );
        await t.query(
          `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,'user','scim')`,
          [c.tenantId, id],
        );
      });
      await record(
        c,
        req,
        'scim.user_created',
        { type: 'user', id, label: f.email },
        { externalId: f.externalId, active: f.active },
      );
      return send(reply, 201, await userOut(c, (await getUser(c, id))!));
    });

    scim.put('/scim/v2/Users/:id', async (req, reply) => {
      const c = await auth(req);
      const u = await getUser(c, (req.params as { id: string }).id);
      if (!u) throw new ScimError(404, 'User not found.');
      await assertNotPrivileged(c, req, u);
      const f = userFields((req.body ?? {}) as Record<string, any>);
      assertEmail(f.email);
      if (
        f.email !== u.email &&
        (await db.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = $2 AND id <> $3 AND deleted_at IS NULL`,
          [c.tenantId, f.email, u.id],
        ))
      )
        throw new ScimError(409, 'userName already in use.', 'uniqueness');
      await db.query(
        `UPDATE users SET email_changed_at = CASE WHEN lower(email) <> $2 THEN now() ELSE email_changed_at END, email = $2, display_name = $3, scim_external_id = COALESCE($4, scim_external_id), updated_at = now() WHERE id = $1`,
        [u.id, f.email, f.display.slice(0, 120), f.externalId],
      );
      // Left out = unchanged: an update without `active` must not re-enable someone an administrator disabled.
      if (((req.body as Record<string, unknown> | undefined)?.active ?? undefined) !== undefined)
        await setActive(c, req, u, f.active);
      await record(c, req, 'scim.user_updated', { type: 'user', id: u.id, label: f.email }, renamed(u, f.email));
      await tellOldAddress(c, u, f.email);
      return send(reply, 200, await userOut(c, (await getUser(c, u.id))!));
    });

    scim.patch('/scim/v2/Users/:id', async (req, reply) => {
      const c = await auth(req);
      let u = await getUser(c, (req.params as { id: string }).id);
      if (!u) throw new ScimError(404, 'User not found.');
      await assertNotPrivileged(c, req, u);
      const ops = patchOps(req.body);
      const changes: {
        email?: string;
        display?: string;
        given?: string;
        family?: string;
        externalId?: string | null;
        active?: boolean;
      } = {};
      // null or an empty value: not sent (a name), or removed (externalId). Never the text "null".
      const text = (v: unknown) => (v === null || v === undefined ? undefined : String(v).trim() || undefined);
      for (const op of ops) {
        if (op.op === 'remove') {
          if (op.path && attrPath(op.path) === 'externalid') changes.externalId = null;
          continue;
        } // other optional attributes: nothing to remove in our model
        /** `strict`: a path the client named must be one we understand (or know and don't keep), else 400. */
        const apply = (path: string, value: unknown, strict = false) => {
          const p = attrPath(path);
          if (p === 'active')
            changes.active = value === null ? undefined : bool(value); // null: not set (RFC 7643 2.5)
          else if (p === 'username')
            changes.email = String(value ?? '')
              .trim()
              .toLowerCase();
          // The sign-in address follows userName (as when creating and replacing); `emails` is a contact address we don't keep.
          else if (p === 'displayname' || p === 'name.formatted') changes.display = text(value);
          else if (p === 'name.givenname') changes.given = text(value);
          else if (p === 'name.familyname') changes.family = text(value);
          else if (p === 'externalid') changes.externalId = text(value)?.slice(0, 200) ?? null;
          else if (strict && !IGNORED_USER_ATTRS.test(p))
            throw new ScimError(400, `Unsupported path "${path.slice(0, 120)}".`, 'invalidPath');
        };
        // `path: "name"` with both parts in the value, or no path at all: each part on its own.
        if (op.path && attrPath(op.path) === 'name' && op.value && typeof op.value === 'object')
          for (const [nk, nv] of Object.entries(op.value)) apply(`name.${nk}`, nv);
        else if (op.path) apply(op.path, op.value, true);
        else if (op.value && typeof op.value === 'object') {
          for (const [k, v] of Object.entries(op.value as Record<string, unknown>)) {
            if (attrPath(k) === 'name' && v && typeof v === 'object')
              for (const [nk, nv] of Object.entries(v)) apply(`name.${nk}`, nv);
            else apply(k, v);
          }
        }
      }
      if (changes.email !== undefined && changes.email !== u.email) {
        assertEmail(changes.email);
        if (
          await db.one(
            `SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = $2 AND id <> $3 AND deleted_at IS NULL`,
            [c.tenantId, changes.email, u.id],
          )
        )
          throw new ScimError(409, 'userName already in use.', 'uniqueness');
      }
      // DNB keeps one name: a full name, or both parts together. One part alone ("familyName: Smith" after a wedding)
      // would replace the whole name with it, so it is left as it is.
      const displayRaw =
        changes.display ?? (changes.given && changes.family ? `${changes.given} ${changes.family}` : undefined);
      const display = displayRaw === undefined ? undefined : noCtl(displayRaw) || undefined;
      await db.query(
        `UPDATE users SET email_changed_at = CASE WHEN lower(email) <> $2 THEN now() ELSE email_changed_at END, email = COALESCE($2, email), display_name = COALESCE($3, display_name),
          scim_external_id = CASE WHEN $5::boolean THEN NULL ELSE COALESCE($4, scim_external_id) END, updated_at = now() WHERE id = $1`,
        [
          u.id,
          changes.email ?? null,
          display?.slice(0, 120) ?? null,
          changes.externalId ?? null,
          changes.externalId === null,
        ],
      );
      if (changes.active !== undefined) await setActive(c, req, u, changes.active);
      if (changes.email || display || changes.externalId !== undefined) {
        await record(
          c,
          req,
          'scim.user_updated',
          { type: 'user', id: u.id, label: changes.email ?? u.email },
          renamed(u, changes.email),
        );
        await tellOldAddress(c, u, changes.email);
      }
      u = (await getUser(c, u.id))!;
      return send(reply, 200, await userOut(c, u));
    });

    scim.delete('/scim/v2/Users/:id', async (req, reply) => {
      const c = await auth(req);
      const u = await getUser(c, (req.params as { id: string }).id);
      if (!u) throw new ScimError(404, 'User not found.');
      await assertNotPrivileged(c, req, u);
      await db.tx(async (tx) => {
        const t = tx as Db;
        await setActiveIn(t, c, req, u, false);
        await t.query(`UPDATE users SET deleted_at = now() WHERE id = $1`, [u.id]);
        await t.query(`DELETE FROM group_memberships WHERE user_id = $1`, [u.id]);
        await record(
          c,
          req,
          'scim.user_deleted',
          { type: 'user', id: u.id, label: u.email },
          { ...(await takeAwayBelongings(t, u.id)) },
          t,
        );
      });
      return reply.status(204).send();
    });

    // -- groups
    const getGroup = (c: ScimCtx, id: string) =>
      db.one<GroupRow>(
        `SELECT id, name, external_id, created_at, updated_at FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [c.tenantId, id],
      );
    const groupOut = async (c: ScimCtx, g: GroupRow, withMembers = true) => ({
      schemas: [G],
      id: g.id,
      displayName: g.name,
      externalId: g.external_id ?? undefined,
      members: withMembers
        ? (
            await db.query<{ id: string; email: string }>(
              `SELECT u.id, u.email FROM group_memberships m JOIN users u ON u.id = m.user_id AND u.deleted_at IS NULL WHERE m.group_id = $1`,
              [g.id],
            )
          ).map((m) => ({ value: m.id, display: m.email, $ref: `${c.base}/Users/${m.id}` }))
        : undefined,
      meta: {
        resourceType: 'Group',
        created: new Date(g.created_at).toISOString(),
        lastModified: new Date(g.updated_at).toISOString(),
        location: `${c.base}/Groups/${g.id}`,
      },
    });
    /** SCIM may change only groups it created itself; console-managed groups are read-only to it. */
    const getWritableGroup = async (c: ScimCtx, id: string) => {
      const g = await db.one<GroupRow & { scim_managed: boolean }>(
        `SELECT id, name, external_id, created_at, updated_at, scim_managed FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
        [c.tenantId, id],
      );
      if (!g) throw new ScimError(404, 'Group not found.');
      if (!g.scim_managed) throw new ScimError(403, 'This group is managed in the console, not by provisioning.');
      return g;
    };
    const setMembers = async (
      c: ScimCtx,
      t: Db,
      groupId: string,
      ids: string[],
      mode: 'add' | 'remove' | 'replace',
    ) => {
      // Provisioning never adds an administrator to a group (like it never changes their accounts), and memberships made in
      // the console are never taken over or removed. What it once added it also takes away, from everybody: the directory
      // was told that it worked, and someone who became an app owner meanwhile would keep the old team's apps.
      const valid = ids.length
        ? (
            await t.query<{ id: string }>(
              `SELECT id FROM users u WHERE tenant_id = $1 AND id = ANY($2::text[]) AND deleted_at IS NULL AND kind = 'person' AND NOT guest
          AND NOT EXISTS (SELECT 1 FROM role_assignments r WHERE r.user_id = u.id AND r.role_key <> 'user')`,
              [c.tenantId, ids],
            )
          ).map((r) => r.id)
        : [];
      // In a group provisioning manages, a membership a sign-in made first (source 'idp') is provisioning's too.
      if (mode === 'replace')
        await t.query(
          `DELETE FROM group_memberships WHERE group_id = $1 AND source IN ('scim', 'idp') AND NOT user_id = ANY($2::text[])`,
          [groupId, ids],
        );
      if (mode === 'remove') {
        await t.query(
          `DELETE FROM group_memberships WHERE group_id = $1 AND user_id = ANY($2::text[]) AND source IN ('scim', 'idp')`,
          [groupId, ids],
        );
        return;
      }
      if (valid.length)
        await t.query(
          `INSERT INTO group_memberships (tenant_id, group_id, user_id, source) SELECT $1, $2, x, 'scim' FROM unnest($3::text[]) AS x
                                         ON CONFLICT (group_id, user_id) DO UPDATE SET source = 'scim' WHERE group_memberships.source = 'idp'`,
          [c.tenantId, groupId, [...new Set(valid)]],
        );
    };
    /** Who really joined and left (not what was asked): compared inside the same transaction. At most 200 of each in the audit log. */
    const membersOf = async (t: Db, groupId: string) =>
      new Set(
        (
          await t.query<{ user_id: string }>(`SELECT user_id FROM group_memberships WHERE group_id = $1`, [groupId])
        ).map((r) => r.user_id),
      );
    const diff = (before: Set<string>, after: Set<string>) => {
      const added = [...after].filter((x) => !before.has(x));
      const removed = [...before].filter((x) => !after.has(x));
      return {
        added: added.length,
        removed: removed.length,
        addedUserIds: added.slice(0, 200),
        removedUserIds: removed.slice(0, 200),
      };
    };
    /** Nothing, null or an empty text: not sent. Never a group called "null". */
    const groupText = (v: unknown) =>
      v === null || v === undefined ? undefined : noCtl(String(v).trim()) || undefined;
    const memberIds = (v: unknown): string[] =>
      (Array.isArray(v) ? v : v ? [v] : []).map((m: any) => String(m?.value ?? m)).filter(Boolean);

    scim.get('/scim/v2/Groups', async (req, reply) => {
      const c = await auth(req);
      const q = req.query as Record<string, string>;
      const f = parseFilter(q.filter, { displayname: 'lower(name)', externalid: 'external_id' });
      const { startIndex, count } = paging(q);
      const where = `tenant_id = $1 AND deleted_at IS NULL${f ? ` AND ${f.col} = $2` : ''}`;
      const params: unknown[] = [
        c.tenantId,
        ...(f ? [f.col.startsWith('lower') ? f.value.toLowerCase() : f.value] : []),
      ];
      const total = (await db.one<{ n: number }>(`SELECT count(*)::int AS n FROM groups WHERE ${where}`, params))!.n;
      const rows = await db.query<GroupRow>(
        `SELECT id, name, external_id, created_at, updated_at FROM groups WHERE ${where} ORDER BY created_at, id LIMIT ${count} OFFSET ${startIndex - 1}`,
        params,
      );
      const excludeMembers = String(q.excludedAttributes ?? '').includes('members');
      return send(reply, 200, {
        schemas: [LIST],
        totalResults: total,
        startIndex,
        itemsPerPage: rows.length,
        Resources: await Promise.all(rows.map((g) => groupOut(c, g, !excludeMembers))),
      });
    });

    scim.get('/scim/v2/Groups/:id', async (req, reply) => {
      const c = await auth(req);
      const g = await getGroup(c, (req.params as { id: string }).id);
      if (!g) throw new ScimError(404, 'Group not found.');
      return send(
        reply,
        200,
        await groupOut(
          c,
          g,
          !String((req.query as Record<string, string>).excludedAttributes ?? '').includes('members'),
        ),
      );
    });

    scim.post('/scim/v2/Groups', async (req, reply) => {
      const c = await auth(req);
      const body = (req.body ?? {}) as Record<string, any>;
      const name = noCtl(String(body.displayName ?? '').trim());
      if (!name || name.length > 80)
        throw new ScimError(400, 'displayName is required (max 80 characters).', 'invalidValue');
      if (
        await db.one(`SELECT 1 FROM groups WHERE tenant_id = $1 AND lower(name) = lower($2) AND deleted_at IS NULL`, [
          c.tenantId,
          name,
        ])
      )
        throw new ScimError(409, 'A group with this displayName already exists.', 'uniqueness');
      const id = newId('grp');
      let changed: ReturnType<typeof diff> | undefined;
      await db.tx(async (t) => {
        await t.query(
          `INSERT INTO groups (id, tenant_id, name, description, source, external_id, scim_managed) VALUES ($1,$2,$3,'Provisioned by SCIM','idp',$4,true)`,
          [id, c.tenantId, name, body.externalId ? String(body.externalId).slice(0, 200) : null],
        );
        await setMembers(c, t, id, memberIds(body.members), 'add');
        changed = diff(new Set(), await membersOf(t, id));
      });
      await record(
        c,
        req,
        'scim.group_created',
        { type: 'group', id, label: name },
        { members: changed!.added, userIds: changed!.addedUserIds },
      );
      return send(reply, 201, await groupOut(c, (await getGroup(c, id))!));
    });

    scim.put('/scim/v2/Groups/:id', async (req, reply) => {
      const c = await auth(req);
      const g = await getWritableGroup(c, (req.params as { id: string }).id);
      const body = (req.body ?? {}) as Record<string, any>;
      const name = noCtl(String(body.displayName ?? '').trim()).slice(0, 80) || g.name;
      let changed: ReturnType<typeof diff> | undefined;
      await db.tx(async (t) => {
        const before = await membersOf(t, g.id);
        await t.query(
          `UPDATE groups SET name = $2, external_id = COALESCE($3, external_id), updated_at = now() WHERE id = $1`,
          [g.id, name, groupText(body.externalId)?.slice(0, 200) ?? null],
        );
        await setMembers(c, t, g.id, memberIds(body.members), 'replace');
        changed = diff(before, await membersOf(t, g.id));
      });
      await record(
        c,
        req,
        'scim.group_updated',
        { type: 'group', id: g.id, label: name },
        { ...changed!, renamed: name !== g.name ? name : null },
      );
      return send(reply, 200, await groupOut(c, (await getGroup(c, g.id))!));
    });

    scim.patch('/scim/v2/Groups/:id', async (req, reply) => {
      const c = await auth(req);
      const g = await getWritableGroup(c, (req.params as { id: string }).id);
      const ops = patchOps(req.body);
      let renamed: string | null = null;
      let changed: ReturnType<typeof diff> | undefined;
      const rename = async (t: Db, name: string | undefined) => {
        if (!name) return;
        renamed = name.slice(0, 80);
        await t.query(`UPDATE groups SET name = $2, updated_at = now() WHERE id = $1`, [g.id, renamed]);
      };
      const setExternal = (t: Db, id: string | undefined) =>
        t.query(`UPDATE groups SET external_id = $2, updated_at = now() WHERE id = $1`, [
          g.id,
          id?.slice(0, 200) ?? null,
        ]);
      await db.tx(async (t) => {
        const before = await membersOf(t, g.id);
        for (const op of ops) {
          const path = (op.path ?? '').trim();
          const filtered = /^members\[value eq "([^"]+)"\]$/i.exec(path);
          if (op.op === 'remove' && filtered) await setMembers(c, t, g.id, [filtered[1]!], 'remove');
          else if (path.toLowerCase() === 'members') {
            const ids = memberIds(op.value);
            if (op.op === 'add') await setMembers(c, t, g.id, ids, 'add');
            else if (op.op === 'remove' && op.value === undefined)
              await setMembers(c, t, g.id, [], 'replace'); // no value = all members (RFC 7644 3.5.2.2)
            else if (op.op === 'remove') await setMembers(c, t, g.id, ids, 'remove');
            else await setMembers(c, t, g.id, ids, 'replace');
          } else if (attrPath(path) === 'displayname') {
            await rename(t, groupText(op.value));
          } else if (!path && op.value && typeof op.value === 'object') {
            // Without a path the value may carry several attributes at once: each counts.
            const v = op.value as Record<string, unknown>;
            if ('displayName' in v) await rename(t, groupText(v.displayName));
            if ('externalId' in v) await setExternal(t, groupText(v.externalId));
            if ('members' in v) {
              const ids = memberIds(v.members);
              await setMembers(
                c,
                t,
                g.id,
                ids,
                op.op === 'remove' ? 'remove' : op.op === 'replace' ? 'replace' : 'add',
              );
            }
          } else if (attrPath(path) === 'externalid') {
            await setExternal(t, op.op === 'remove' ? undefined : groupText(op.value));
          } else if (path && !/^(meta|id|schemas)$/.test(attrPath(path))) {
            throw new ScimError(400, `Unsupported path "${path.slice(0, 120)}".`, 'invalidPath');
          }
        }
        changed = diff(before, await membersOf(t, g.id));
      });
      await record(
        c,
        req,
        'scim.group_updated',
        { type: 'group', id: g.id, label: renamed ?? g.name },
        { ...changed!, renamed },
      );
      return send(reply, 200, await groupOut(c, (await getGroup(c, g.id))!));
    });

    scim.delete('/scim/v2/Groups/:id', async (req, reply) => {
      const c = await auth(req);
      const g = await getWritableGroup(c, (req.params as { id: string }).id);
      const blocking = await denyPoliciesNaming(db, c.tenantId, g.id);
      if (blocking.length)
        throw new ScimError(
          409,
          `Deny policies name this group (${blocking.join(', ')}): change them in the console before deleting it.`,
          'mutability',
        );
      await db.query(`UPDATE groups SET deleted_at = now() WHERE id = $1`, [g.id]);
      await db.query(`DELETE FROM group_memberships WHERE group_id = $1`, [g.id]); // a SCIM-created group
      await record(c, req, 'scim.group_deleted', { type: 'group', id: g.id, label: g.name });
      return reply.status(204).send();
    });
  });
}

/** An attribute path in its short form: `urn:ietf:params:scim:schemas:core:2.0:User:active` → `active` (RFC 7644 3.10). */
export const attrPath = (path: string) =>
  path
    .trim()
    .replace(/^urn:ietf:params:scim:schemas:core:2\.0:(user|group):/i, '')
    .toLowerCase();
/** Standard attributes providers send that DNB doesn't keep: accepted and ignored, not refused. */
const IGNORED_USER_ATTRS =
  /^(emails|phonenumbers|addresses|ims|photos|x509certificates|entitlements|roles|title|usertype|preferredlanguage|locale|timezone|nickname|profileurl|name\.(middlename|honorificprefix|honorificsuffix)|urn:ietf:params:scim:schemas:extension:)/i;

function patchOps(body: unknown): { op: string; path?: string; value?: unknown }[] {
  const b = (body ?? {}) as { schemas?: string[]; Operations?: unknown[] };
  if (!Array.isArray(b.Operations) || b.Operations.length > 100)
    throw new ScimError(400, 'PATCH requires an Operations array (max 100).', 'invalidSyntax');
  return b.Operations.map((o) => {
    const op = (o ?? {}) as { op?: string; path?: unknown; value?: unknown }; // untrusted JSON: path may be anything
    if (op.path != null && typeof op.path !== 'string') throw new ScimError(400, 'path must be text.', 'invalidPath');
    const path = typeof op.path === 'string' ? op.path : undefined;
    const name = String(op.op ?? '').toLowerCase();
    if (!['add', 'remove', 'replace'].includes(name))
      throw new ScimError(400, `Unsupported op "${op.op}".`, 'invalidSyntax');
    return { op: name, path, value: op.value };
  });
}

export { PATCHOP };
