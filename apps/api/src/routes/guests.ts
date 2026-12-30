import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { newId, sha256 } from '../lib/crypto.ts';
import { AppError } from '../lib/errors.ts';
import {
  auditBase,
  can,
  denyInEmergencySession,
  isReservedEmail,
  provedFactor,
  requireAuth,
  requirePerm,
  route,
  safeName,
  type AuthContext,
} from '../lib/http.ts';
import { assertSeen, fingerprint, seen } from '../lib/seen.ts';
import { SESSION_COOKIE, sessionCookieOpts, setCsrfCookie } from '../app.ts';
import { assertQuota } from '../services/tenant.ts';
import { GUEST_DAYS, MAX_GUEST_DAYS, SPONSOR_MAX_DAYS } from '../lib/guestLimits.ts';
import {
  endGuest,
  extendGuest,
  guestLink,
  loadGuest,
  setGuestApps,
  tellSponsor,
  type GuestRow,
} from '../services/guests.ts';
import { createUserSession, endPreviousSession } from './auth.ts';
import { requireRecentStrongAuth } from './passkeys.ts';

const ids = (max: number) => z.array(z.string().max(64)).max(max);
const days = z.number().int().min(1).max(MAX_GUEST_DAYS);

/** Guests (services/guests.ts): administrators invite them, sponsors vouch for them. */
export default async function guestRoutes(app: FastifyInstance) {
  const d = app.deps;
  const { db, audit, config } = d;
  const COLS = `g.id, g.email, g.display_name, g.status, g.guest_company AS company, g.guest_sponsor_id AS sponsor_id, s.email AS sponsor, g.guest_confirmed_at AS confirmed_at, g.guest_expires_at AS expires_at, g.guest_restricted AS restricted, g.last_login_at, g.created_at,
    (g.invite_token_hash IS NOT NULL AND g.invite_expires_at > now()) AS invited,
    COALESCE((SELECT json_agg(json_build_object('id', a.id, 'name', a.name) ORDER BY a.name) FROM policies p JOIN policy_bindings b ON b.policy_id = p.id AND b.target_kind = 'application' JOIN applications a ON a.id = b.target_value WHERE p.tenant_id = g.tenant_id AND p.created_by = 'guest:' || g.id AND p.deleted_at IS NULL), '[]') AS applications`;
  /** Only the apps are saved as a whole list; everything else is sent only when it was changed. */
  const guestSeen = (apps: { id: string }[]) => fingerprint(apps.map((x) => x.id).sort((x, y) => x.localeCompare(y)));
  const target = (g: Pick<GuestRow, 'id' | 'email'>) => ({ type: 'user', id: g.id, label: g.email });
  /** An administrator who may change people and policies: an invitation is both. */
  const admin = (req: Parameters<typeof requirePerm>[0], what: string): AuthContext => {
    const a = requirePerm(req, 'users:write');
    if (!can(a, 'policies:write'))
      throw new AppError('FORBIDDEN', 'You do not have permission to perform this action.', {
        required: ['policies:write'],
      });
    denyInEmergencySession(a, what);
    requireRecentStrongAuth(a, what);
    return a;
  };
  const sponsorOf = async (tenantId: string, id: string) => {
    const s = await db.one<{ id: string; email: string }>(
      `SELECT id, email FROM users WHERE tenant_id = $1 AND id = $2 AND status = 'active' AND deleted_at IS NULL AND kind = 'person' AND NOT guest`,
      [tenantId, id],
    );
    if (!s)
      throw new AppError(
        'VALIDATION_FAILED',
        'The person who vouches must have an active account here, and not be a guest.',
        { fields: [{ path: 'sponsorId', message: 'Choose someone of your organization' }] },
      );
    return s;
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/guests',
      summary: 'Guests, with who vouches for them and until when',
      tag: 'Guests',
      view: 'guests',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write', 'audit:read');
      const rows = await db.query<{ applications: { id: string }[] }>(
        `SELECT ${COLS} FROM users g JOIN users s ON s.id = g.guest_sponsor_id WHERE g.tenant_id = $1 AND g.guest AND g.deleted_at IS NULL ORDER BY (g.status = 'disabled'), g.guest_expires_at LIMIT 1000`,
        [a.tenantId],
      );
      return { items: rows.map((r) => ({ ...r, seen: guestSeen(r.applications) })) };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/guests',
      summary: 'Invite a guest. If someone else vouches, they confirm first; the invitation goes out then',
      tag: 'Guests',
      permission: 'users:write',
      body: z
        .object({
          email: z.string().email().max(254),
          displayName: safeName(120),
          company: safeName(120),
          sponsorId: z.string().max(64).optional(),
          days: days.default(GUEST_DAYS),
          applications: ids(50).default([]),
          groupIds: ids(20).default([]),
        })
        .strict(),
    },
    async (req, reply, { body }) => {
      const a = admin(req, 'inviting a guest');
      const email = body.email.toLowerCase();
      if (isReservedEmail(email))
        throw new AppError('VALIDATION_FAILED', 'That email domain is reserved for emergency accounts.', {
          fields: [{ path: 'email', message: 'Reserved domain' }],
        });
      if (
        await db.one(`SELECT 1 FROM tenant_domains WHERE tenant_id = $1 AND domain = $2 AND verified_at IS NOT NULL`, [
          a.tenantId,
          email.split('@')[1],
        ])
      )
        throw new AppError(
          'VALIDATION_FAILED',
          'This address belongs to your own organization. Invite the person under Users.',
          { fields: [{ path: 'email', message: 'Your own domain' }] },
        );
      const sponsor = await sponsorOf(a.tenantId, body.sponsorId ?? a.userId);
      const own = sponsor.id === a.userId;
      const id = newId('usr');
      if (
        await db.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = $2 AND deleted_at IS NULL`, [
          a.tenantId,
          email,
        ])
      )
        throw new AppError('CONFLICT', 'Someone with this email address already has an account.');
      await db.tx(async (t) => {
        await assertQuota(t, a.tenantId, 'users');
        const { until } = (await t.one<{ until: Date }>(
          `INSERT INTO users (id, tenant_id, email, display_name, status, guest, guest_company, guest_sponsor_id, guest_confirmed_at, guest_expires_at) VALUES ($1,$2,$3,$4,'invited',true,$5,$6, CASE WHEN $7::boolean THEN now() END, now() + make_interval(days => $8)) RETURNING guest_expires_at AS until`,
          [id, a.tenantId, email, body.displayName, body.company, sponsor.id, own, body.days],
        ))!;
        await t.query(
          `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,'user',$3)`,
          [a.tenantId, id, a.userId],
        );
        for (const g of new Set(body.groupIds))
          if (
            !(
              await t.query(
                `INSERT INTO group_memberships (tenant_id, group_id, user_id) SELECT $1, id, $3 FROM groups WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL RETURNING user_id`,
                [a.tenantId, g, id],
              )
            ).length
          )
            throw new AppError('VALIDATION_FAILED', 'One of the selected groups does not exist.');
        const apps = await setGuestApps(
          t,
          { id, email, guest_restricted: true, tenant_id: a.tenantId, until },
          body.applications,
          a.email,
        );
        await audit.record(
          {
            ...auditBase(req),
            action: 'guest.invited',
            result: 'success',
            target: { type: 'user', id, label: email },
            details: {
              company: body.company,
              sponsor: sponsor.email,
              until,
              applications: apps.map((x) => x.name),
              groupIds: body.groupIds,
            },
          },
          t,
        );
      });
      reply.status(201);
      if (own) return { id, waitingFor: null, ...(await guestLink(d, { id, email, tenant_id: a.tenantId }, a.email)) };
      await tellSponsor(
        d,
        a.tenantId,
        sponsor.email,
        'Do you vouch for this guest?',
        `${a.email} wants to invite ${email} as a guest and named you as the person who knows them. Confirm it in the portal; until then they can't sign in.`,
      );
      return { id, waitingFor: sponsor.email, inviteUrl: null, emailed: false };
    },
  );

  route(
    app,
    {
      method: 'PATCH',
      url: '/api/guests/:id',
      summary: 'Change a guest: how long (from now), which apps, who vouches, restricted or not',
      tag: 'Guests',
      permission: 'users:write',
      body: z
        .object({
          days: days.optional(),
          restricted: z.boolean().optional(),
          sponsorId: z.string().max(64).optional(),
          applications: ids(50).optional(),
          seen,
        })
        .strict(),
    },
    async (req, _r, { body }) => {
      const a = admin(req, "changing a guest's access");
      const g = await loadGuest(db, a.tenantId, req.params.id!);
      const sponsor =
        body.sponsorId && body.sponsorId !== g.guest_sponsor_id
          ? await sponsorOf(a.tenantId, body.sponsorId)
          : undefined;
      if (body.days) {
        const now = await db.one<{ by_admin: boolean; sponsor: string; active: boolean }>(
          `SELECT g.status = 'disabled' AND g.disabled_by IS DISTINCT FROM 'guest' AS by_admin, s.email AS sponsor, s.status = 'active' AND s.deleted_at IS NULL AS active
             FROM users g JOIN users s ON s.id = g.guest_sponsor_id WHERE g.id = $1`,
          [g.id],
        );
        if (now?.by_admin)
          throw new AppError(
            'CONFLICT',
            "An administrator disabled this guest's account. Enable it under Users first, then renew the access.",
            { reason: 'DISABLED_BY_ADMIN' },
          );
        // Otherwise the next sweep would end it again a moment later.
        if (now && !now.active && !sponsor)
          throw new AppError(
            'CONFLICT',
            `${now.sponsor}, who vouched for this guest, no longer has an active account. Choose someone else who vouches.`,
            { reason: 'SPONSOR_LEFT', fields: [{ path: 'sponsorId', message: 'Choose someone else' }] },
          );
      }
      await db.tx(async (t) => {
        await t.query(`SELECT 1 FROM users WHERE id = $1 FOR UPDATE`, [g.id]);
        if (body.seen && body.applications)
          assertSeen(
            body.seen,
            guestSeen(
              (await t.one<{ applications: { id: string }[] }>(
                `SELECT ${COLS} FROM users g JOIN users s ON s.id = g.guest_sponsor_id WHERE g.id = $1`,
                [g.id],
              ))!.applications,
            ),
          );
        // Someone new has to say so themselves; until then the guest can't go on on the old one's word. Naming yourself is saying so.
        if (sponsor) {
          await t.query(
            `UPDATE users SET guest_sponsor_id = $2, guest_confirmed_at = CASE WHEN $3::boolean THEN now() END, updated_at = now() WHERE id = $1`,
            [g.id, sponsor.id, sponsor.id === a.userId],
          );
        }
        if (body.restricted !== undefined)
          await t.query(`UPDATE users SET guest_restricted = $2, updated_at = now() WHERE id = $1`, [
            g.id,
            body.restricted,
          ]);
        const until = body.days ? await extendGuest(t, g, body.days) : new Date(g.guest_expires_at);
        const now = await loadGuest(t, a.tenantId, g.id);
        const apps =
          body.applications ??
          (body.restricted
            ? (
                await t.query<{ a: string }>(
                  `SELECT b.target_value AS a FROM policies p JOIN policy_bindings b ON b.policy_id = p.id WHERE p.tenant_id = $1 AND p.created_by = $2 AND p.deleted_at IS NULL`,
                  [a.tenantId, `guest:${g.id}`],
                )
              ).map((x) => x.a)
            : undefined);
        if (apps) await setGuestApps(t, { ...now, tenant_id: a.tenantId, until }, apps, a.email);
        await audit.record(
          {
            ...auditBase(req),
            action: 'guest.updated',
            result: 'success',
            target: target(g),
            details: {
              ...body,
              seen: undefined,
              ...(body.days ? { until } : {}),
              ...(sponsor ? { sponsor: sponsor.email } : {}),
            },
          },
          t,
        );
      });
      if (sponsor && sponsor.id !== a.userId)
        await tellSponsor(
          d,
          a.tenantId,
          sponsor.email,
          'Do you vouch for this guest?',
          `${a.email} named you as the person who knows ${g.email}. Confirm it in the portal; until then they can't open anything.`,
        );
      return { ok: true };
    },
  );

  // Lost their passkey, or never used the link: from the beginning. The old passkeys go, so that a lost phone opens nothing.
  route(
    app,
    {
      method: 'POST',
      url: '/api/guests/:id/reinvite',
      summary: 'New invitation link for a guest: their passkeys are removed and they are signed out',
      tag: 'Guests',
      permission: 'users:write',
      rateLimit: { max: 20, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = admin(req, 'inviting a guest again');
      const g = await loadGuest(db, a.tenantId, req.params.id!);
      if (!g.guest_confirmed_at)
        throw new AppError(
          'CONFLICT',
          'The person who vouches for this guest has not confirmed yet. The invitation goes out when they do.',
        );
      if (g.status === 'disabled') throw new AppError('CONFLICT', "This guest's access has ended. Extend it first.");
      await db.tx(async (t) => {
        await t.query(`DELETE FROM webauthn_credentials WHERE user_id = $1`, [g.id]);
        await t.query(`UPDATE users SET idp_id = NULL, external_id = NULL, status = 'invited' WHERE id = $1`, [g.id]);
        await t.query(`UPDATE user_sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL`, [g.id]);
        await t.query(
          `UPDATE access_sessions SET terminated_at = now(), terminated_by = $2, termination_reason = 'invited again' WHERE user_id = $1 AND terminated_at IS NULL`,
          [g.id, a.userId],
        );
        await audit.record({ ...auditBase(req), action: 'guest.reinvited', result: 'success', target: target(g) }, t);
      });
      return guestLink(d, { ...g, tenant_id: a.tenantId }, a.email);
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/guests/:id/end',
      summary: "End a guest's access now",
      tag: 'Guests',
      permission: 'users:write',
    },
    async (req) => {
      const a = requirePerm(req, 'users:write');
      const g = await loadGuest(db, a.tenantId, req.params.id!);
      await endGuest(d, auditBase(req), { ...g, tenant_id: a.tenantId }, 'Ended by an administrator', a.userId);
      return { ok: true };
    },
  );

  // ---- The person who vouches -------------------------------------------------------------------------
  route(
    app,
    { method: 'GET', url: '/api/portal/guests', summary: 'Guests I vouch for', tag: 'Portal' },
    async (req) => {
      const a = requireAuth(req);
      return {
        items: await db.query(
          `SELECT ${COLS} FROM users g JOIN users s ON s.id = g.guest_sponsor_id WHERE g.tenant_id = $1 AND g.guest_sponsor_id = $2 AND g.guest AND g.deleted_at IS NULL AND (g.status <> 'disabled' OR g.guest_expires_at > now() - interval '30 days') ORDER BY g.guest_expires_at LIMIT 200`,
          [a.tenantId, a.userId],
        ),
        maxDays: SPONSOR_MAX_DAYS,
      };
    },
  );
  const mine = async (a: AuthContext, id: string) => {
    const g = await loadGuest(db, a.tenantId, id);
    if (g.guest_sponsor_id !== a.userId) throw new AppError('NOT_FOUND', 'Guest not found.');
    return { ...g, tenant_id: a.tenantId };
  };
  /** Letting someone in: not with a password alone, and never from an emergency session. */
  const vouching = (a: AuthContext) => {
    denyInEmergencySession(a, 'vouch for guests');
    if (!provedFactor(a))
      throw new AppError('REAUTH_REQUIRED', 'Vouching for a guest needs a sign-in with MFA or a passkey.');
  };

  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/guests/:id/confirm',
      summary: 'Yes, I know this guest: their invitation goes out',
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      vouching(a);
      const g = await mine(a, req.params.id!);
      if (
        !(await db.one(
          `UPDATE users SET guest_confirmed_at = now(), updated_at = now() WHERE id = $1 AND guest_confirmed_at IS NULL AND guest_sponsor_id = $2 AND status <> 'disabled' RETURNING id`,
          [g.id, a.userId],
        ))
      )
        throw new AppError('CONFLICT', "This is already confirmed, or the guest's access has ended.");
      await audit.record({ ...auditBase(req), action: 'guest.vouched', result: 'success', target: target(g) });
      // Someone who took over from another sponsor: the guest has signed in before and needs no new link.
      return g.status === 'invited'
        ? { ok: true, ...(await guestLink(d, g, a.email)) }
        : { ok: true, inviteUrl: null, emailed: false };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/guests/:id/extend',
      summary: `My guest still needs access: up to ${SPONSOR_MAX_DAYS} days from now (never shortens it)`,
      tag: 'Portal',
      body: z.object({ days: z.number().int().min(1).max(SPONSOR_MAX_DAYS) }).strict(),
    },
    async (req, _r, { body }) => {
      const a = requireAuth(req);
      vouching(a);
      const g = await mine(a, req.params.id!);
      if (g.status === 'disabled')
        throw new AppError('CONFLICT', 'This access has ended already. Ask an administrator to renew it.');
      const until = await db.tx((t) => extendGuest(t, g, body.days, true));
      await audit.record({
        ...auditBase(req),
        action: 'guest.extended',
        result: 'success',
        target: target(g),
        details: { days: body.days, until },
      });
      return { ok: true, expiresAt: until.toISOString() };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/portal/guests/:id/end',
      summary: "End my guest's access now (or: I don't know this person)",
      tag: 'Portal',
    },
    async (req) => {
      const a = requireAuth(req);
      const g = await mine(a, req.params.id!);
      await endGuest(
        d,
        auditBase(req),
        g,
        g.guest_confirmed_at
          ? 'Ended by the person who vouched for them'
          : 'The person named as sponsor did not vouch for them',
        a.userId,
      );
      return { ok: true };
    },
  );

  // ---- The guest ---------------------------------------------------------------------------------------
  /** The link works until the guest has a way to sign in: closing the page before the passkey is made must not lock them out. */
  const byToken = (token: string) =>
    db.one<{ id: string; tenant_id: string; email: string; display_name: string; organization: string; slug: string }>(
      `SELECT u.id, u.tenant_id, u.email, u.display_name, t.name AS organization, t.slug FROM users u JOIN tenants t ON t.id = u.tenant_id AND t.status = 'active'
    WHERE u.guest AND u.invite_token_hash = $1 AND u.invite_expires_at > now() AND u.guest_confirmed_at IS NOT NULL AND u.guest_expires_at > now() AND u.status IN ('invited', 'active') AND u.deleted_at IS NULL AND u.external_id IS NULL AND NOT EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)`,
      [sha256(token)],
    );
  const GONE = () =>
    new AppError(
      'NOT_FOUND',
      'This invitation was already used or has expired. If you set up your access before, sign in. Otherwise ask the person who invited you for a new link.',
    );
  const tokenBody = z.object({ token: z.string().min(20).max(200) }).strict();
  const rateLimit = { max: config.env === 'test' ? 1000 : 30, timeWindow: '1 minute' };
  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/guest/invitation',
      summary: "What a guest's invitation link is for, and how they can sign in",
      tag: 'Auth',
      auth: 'none',
      rateLimit,
      body: tokenBody,
    },
    async (_req, _r, { body }) => {
      const u = await byToken(body.token);
      if (!u) throw GONE();
      const providers = await db.query<{ id: string; name: string; kind: string }>(
        `SELECT id, name, kind FROM identity_providers WHERE tenant_id = $1 AND enabled AND for_guests AND deleted_at IS NULL AND kind IN ('oidc', 'saml') AND $2 = ANY(allowed_domains) ORDER BY name`,
        [u.tenant_id, u.email.split('@')[1]],
      );
      return {
        email: u.email,
        displayName: u.display_name,
        organization: u.organization,
        providers: providers.map((p) => ({ name: p.name, startUrl: `/api/auth/${p.kind}/${p.id}/start` })),
      };
    },
  );
  route(
    app,
    {
      method: 'POST',
      url: '/api/auth/guest/accept',
      summary: 'Accept a guest invitation: 30 minutes to add a passkey',
      tag: 'Auth',
      auth: 'none',
      rateLimit,
      body: tokenBody,
    },
    async (req, reply, { body }) => {
      const u = await byToken(body.token);
      if (!u) throw GONE();
      await db.query(`UPDATE users SET status = 'active', updated_at = now() WHERE id = $1 AND status = 'invited'`, [
        u.id,
      ]);
      await endPreviousSession(db, req);
      // The link proves the mailbox, no more: this session opens no app (guests' policies ask for MFA). It is there to add the passkey.
      const s = await createUserSession(db, {
        tenantId: u.tenant_id,
        userId: u.id,
        authStrength: 'none',
        state: 'active',
        ip: req.clientIp,
        ua: req.headers['user-agent'],
        ttlMinutes: 30,
      });
      await db.query(`UPDATE user_sessions SET mfa_setup_until = now() + interval '30 minutes' WHERE id = $1`, [s.id]);
      reply.setCookie(SESSION_COOKIE, s.token, sessionCookieOpts(config, 30 * 60));
      setCsrfCookie(reply, config);
      await audit.record({
        tenantId: u.tenant_id,
        actor: { type: 'user', id: u.id, label: u.email },
        action: 'guest.accepted',
        result: 'success',
        sourceIp: req.clientIp,
        requestId: req.id,
        target: { type: 'user', id: u.id, label: u.email },
      });
      return { ok: true };
    },
  );
}
