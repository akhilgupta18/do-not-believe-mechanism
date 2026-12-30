import { sendResetNotice } from './identityChecks.ts';
import type { AppDeps } from '../app.ts';
import { isReservedEmail } from '../lib/http.ts';
import { newId } from '../lib/crypto.ts';
import { AppError } from '../lib/errors.ts';
import { assertQuota } from './tenant.ts';

/**
 * Account resolution for federated sign-in (OIDC and SAML) — one implementation for both.
 *
 *  - The IdP identity (identity provider + subject/NameID) is authoritative.
 *  - Email links an existing account only the FIRST time, and only when the email is trusted:
 *    OIDC `email_verified`, an explicit per-IdP opt-in for SAML, or a user created by a SCIM token that
 *    is bound to THIS IdP (its email came from the same directory, not the person signing in).
 *  - Administrator accounts (any role beyond 'user') are never auto-linked.
 *  - New accounts, and links by email, only for the provider's allowed email domains (see allowedDomains below).
 *  - A link to a provider that was deleted counts as no link (replacing a provider must not lock everyone out).
 *  - An account an administrator deleted is not created again by the next sign-in: invite or provision it again.
 *  - A trusted new email address from the provider replaces the old one, if nobody else has it.
 *  - New users are created with the `user` role only; IdP group mappings are synced every sign-in
 *    (memberships with source 'idp'; SCIM- and locally-managed memberships are left alone).
 */
/** An email address as invitations accept it: one @, no spaces or control characters, at most 254 characters. */
export function isFederatedEmail(email: string): boolean {
  // Plain string checks, no backtracking: the value comes from a token anyone's provider can shape.
  if (email.length < 3 || email.length > 254 || /[\s\u0000-\u001f\u007f]/.test(email)) return false;
  const parts = email.split('@');
  if (parts.length !== 2 || !parts[0]) return false;
  const domain = parts[1]!;
  const dot = domain.lastIndexOf('.');
  return dot > 0 && dot < domain.length - 1;
}
/** A display name from a provider: control characters become spaces, at most 120 characters. */
export const federatedName = (n: string) =>
  n
    .replace(/[\u0000-\u001f\u007f\u2028\u2029]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 120);

export async function resolveFederatedUser(
  d: AppDeps,
  p: {
    idp: { id: string; tenant_id: string; name: string };
    subject: string;
    email: string;
    name: string;
    emailVerified: boolean;
    mappedGroups: string[];
    /** The provider says in so many words that the person did not confirm this address: then not even its own directory's trust counts. */
    emailRefused?: boolean;
    /** SAML: enterprise IdPs may create new users without an email_verified signal (linking still needs trust). */
    allowNewUnverified?: boolean;
    /** Google Workspace: the `hd` claim, the domain of the account's organization at Google. */
    hostedDomain?: string;
  },
): Promise<{ id: string; status: string }> {
  const { idp, subject } = p;
  // Values inside tokens and assertions never passed the request filters: the same rules as invitations and SCIM.
  // The address later goes to apps as a header, so a line break or control character must never get that far.
  const email = p.email.trim().toLowerCase();
  if (!isFederatedEmail(email))
    throw new AppError(
      'FORBIDDEN',
      "Your identity provider sent an email address that can't be used. Ask your administrator to check its claim mapping.",
      { reason: 'BAD_EMAIL' },
    );
  const name = federatedName(p.name);
  let movedFrom: string | undefined;
  const signedIn = await d.db.tx(async (t) => {
    // A partner's provider signs in guests who were invited, a provider of ours never does: neither can speak for the other's people.
    const partner =
      (await t.one<{ g: boolean }>(`SELECT for_guests AS g FROM identity_providers WHERE id = $1`, [idp.id]))?.g ===
      true;
    const rightDoor = async (id: string) => {
      const x = await t.one<{ guest: boolean; ok: boolean }>(
        `SELECT guest, guest_confirmed_at IS NOT NULL AND guest_expires_at > now() AS ok FROM users WHERE id = $1`,
        [id],
      );
      if (!x || x.guest !== partner)
        throw new AppError(
          'FORBIDDEN',
          partner
            ? 'This sign-in is for invited guests only.'
            : "Guests sign in with their passkey or their own company's sign-in.",
          { reason: 'GUESTS_ONLY' },
        );
      if (x.guest && !x.ok)
        throw new AppError('FORBIDDEN', 'Your guest account is not active. Ask the person who invited you.', {
          reason: 'GUEST_ENDED',
        });
    };
    let u = await t.one<{ id: string; status: string; email?: string }>(
      `SELECT id, status, email FROM users WHERE tenant_id = $1 AND idp_id = $2 AND external_id = $3 AND deleted_at IS NULL AND kind = 'person'`,
      [idp.tenant_id, idp.id, subject],
    );
    if (u) await rightDoor(u.id);
    if (u && !partner && p.emailVerified && u.email?.toLowerCase() !== email)
      if (
        (await updateEmail(d, t, idp, u as { id: string; email: string }, email, p.hostedDomain)) &&
        u.status === 'active'
      )
        movedFrom = u.email;
    if (!u) {
      const byEmail = await t.one<{
        id: string;
        status: string;
        external_id: string | null;
        linked_live: boolean;
        provisioned_by: string | null;
        scim_idp: string | null;
      }>(
        `SELECT u.id, u.status, u.external_id, EXISTS (SELECT 1 FROM identity_providers i WHERE i.id = u.idp_id AND i.deleted_at IS NULL) AS linked_live, u.provisioned_by, st.idp_id AS scim_idp
           FROM users u LEFT JOIN scim_tokens st ON st.id = u.scim_token_id
          WHERE u.tenant_id = $1 AND lower(u.email) = $2 AND u.deleted_at IS NULL AND u.kind = 'person'`,
        [idp.tenant_id, email],
      );
      if (!byEmail && partner)
        throw new AppError(
          'FORBIDDEN',
          'This sign-in is for invited guests only. Ask the person you work with for an invitation.',
          { reason: 'GUESTS_ONLY' },
        );
      if (byEmail) {
        await rightDoor(byEmail.id);
        // Linked to a provider that still exists: another identity. Linked to a deleted one: as good as unlinked.
        if (byEmail.external_id && byEmail.linked_live)
          throw new AppError(
            'FORBIDDEN',
            'This email is already linked to a different sign-in identity. Contact your administrator.',
          );
        // A SCIM-provisioned email is trusted only for the IdP bound to that SCIM token (the same directory).
        const trusted =
          p.emailVerified ||
          (!p.emailRefused && byEmail.provisioned_by === 'scim' && !!byEmail.scim_idp && byEmail.scim_idp === idp.id);
        if (!trusted)
          throw new AppError(
            'FORBIDDEN',
            'Your identity provider did not confirm this email address is verified, so it cannot be linked to an existing account.',
          );
        const privileged = await t.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key <> 'user'`, [
          byEmail.id,
        ]);
        if (privileged)
          throw new AppError(
            'FORBIDDEN',
            'Administrator accounts cannot be linked automatically. Sign in another way and link the account under Security.',
          );
        // The same domain rules as for a new account: otherwise a consumer Google account with that address (no Workspace
        // `hd`), or a provider limited to other domains, could take over an invitation or an unlinked account.
        await assertDomainAllowed(t, idp, email, p.hostedDomain);
        await t.query(
          `UPDATE users SET idp_id = $2, external_id = $3, status = CASE WHEN status = 'invited' THEN 'active' ELSE status END, invite_token_hash = NULL WHERE id = $1`,
          [byEmail.id, idp.id, subject],
        );
        u = { id: byEmail.id, status: byEmail.status === 'invited' ? 'active' : byEmail.status };
        await d.audit.record(
          {
            tenantId: idp.tenant_id,
            actor: { type: 'system', label: 'federation' },
            action: 'user.idp_linked',
            result: 'success',
            target: { type: 'user', id: byEmail.id, label: email },
            details: { idp: idp.name },
          },
          t,
        );
      } else {
        if (!p.emailVerified && !p.allowNewUnverified)
          throw new AppError('FORBIDDEN', 'Your identity provider did not confirm your email address is verified.');
        if (isReservedEmail(email))
          throw new AppError('FORBIDDEN', 'This email address is reserved and cannot sign in with single sign-on.');
        const removed = await t.one(
          `SELECT 1 FROM users WHERE tenant_id = $1 AND deleted_at IS NOT NULL AND kind = 'person' AND ((idp_id = $2 AND external_id = $3) OR lower(email) = $4)`,
          [idp.tenant_id, idp.id, subject, email],
        );
        if (removed)
          throw new AppError('FORBIDDEN', 'Your account was removed by an administrator. Ask them to add you again.', {
            reason: 'ACCOUNT_REMOVED',
          });
        await assertDomainAllowed(t, idp, email, p.hostedDomain);
        await assertQuota(t, idp.tenant_id, 'users');
        u = { id: newId('usr'), status: 'active' };
        await t.query(
          `INSERT INTO users (id, tenant_id, email, display_name, status, idp_id, external_id) VALUES ($1,$2,$3,$4,'active',$5,$6)`,
          [u.id, idp.tenant_id, email, name.slice(0, 120) || email, idp.id, subject],
        );
        await t.query(
          `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,'user','jit')`,
          [idp.tenant_id, u.id],
        );
      }
    }
    await t.query(`DELETE FROM group_memberships WHERE user_id = $1 AND source = 'idp'`, [u.id]);
    for (const g of p.mappedGroups) {
      await t.query(
        `INSERT INTO group_memberships (tenant_id, group_id, user_id, source)
                     SELECT $1, $2, $3, 'idp' WHERE EXISTS (SELECT 1 FROM groups WHERE id = $2 AND tenant_id = $1 AND deleted_at IS NULL AND NOT scim_managed)   -- provisioning owns those
                     ON CONFLICT DO NOTHING`,
        [idp.tenant_id, g, u.id],
      );
    }
    return u;
  });
  // To the old address, as for a change through provisioning: a provider somebody took over could move accounts to their own.
  if (movedFrom)
    void sendResetNotice(d, idp.tenant_id, movedFrom, {
      what: `The email address of your account was changed to ${email}`,
      by: `by your organization's sign-in "${idp.name}"`,
      until: null,
    }).catch(() => undefined);
  return signedIn;
}

/** The provider says the person's address changed (and vouches for it): follow, if the new one is free and allowed. */
async function updateEmail(
  d: AppDeps,
  t: Parameters<Parameters<AppDeps['db']['tx']>[0]>[0],
  idp: { id: string; tenant_id: string; name: string },
  u: { id: string; email: string },
  email: string,
  hostedDomain?: string,
): Promise<boolean> {
  if (isReservedEmail(email)) return false;
  if (
    await t.one(`SELECT 1 FROM users WHERE tenant_id = $1 AND lower(email) = $2 AND id <> $3 AND deleted_at IS NULL`, [
      idp.tenant_id,
      email,
      u.id,
    ])
  )
    return false;
  try {
    await assertDomainAllowed(t, idp, email, hostedDomain);
  } catch {
    return false;
  }
  await t.query(`UPDATE users SET email = $2, email_changed_at = now(), updated_at = now() WHERE id = $1`, [
    u.id,
    email,
  ]);
  await d.audit.record(
    {
      tenantId: idp.tenant_id,
      actor: { type: 'system', label: 'federation' },
      action: 'user.email_changed',
      result: 'success',
      target: { type: 'user', id: u.id, label: email },
      details: { from: u.email, to: email, idp: idp.name },
    },
    t,
  );
  return true;
}

/** Providers anybody can sign in to: without a domain limit, every one of their users could create an account here. */
const SHARED_ISSUERS = [
  /^https:\/\/(gitlab\.com|(appleid|account)\.apple\.com|(www\.)?linkedin\.com|(www|limited|m)\.facebook\.com|(api\.)?login\.yahoo\.(com|co\.jp)|id\.twitch\.tv|slack\.com|discord\.com|access\.line\.me|orcid\.org|(www|api-m|api)\.paypal\.com|(kauth\.)?kakao\.com|login\.live\.com)(\/|$)/,
  /^https:\/\/accounts\.google\.com\/?$/,
  /^https:\/\/login\.microsoftonline\.com\/(common|organizations|consumers|9188040d-6c67-4c5b-b112-36a304b66dad)\//,
];
export const isSharedIssuer = (issuer: string | null | undefined) =>
  !!issuer && SHARED_ISSUERS.some((r) => r.test(issuer));
const isGoogle = (issuer: string | null | undefined) => /accounts\.google\.com/.test(issuer ?? '');
/** Can "everyone who signs in here has used a second factor" be true of this provider? Not of one that signs in anybody's
 *  accounts, except Google, which names the company an account belongs to. */
export const canVouchForMfa = (issuer: string | null | undefined) => isGoogle(issuer) || !isSharedIssuer(issuer);

/** Does the administrator's word (trust_mfa) cover this sign-in? At Google only for accounts of the company's own Workspace. */
export async function mfaVouched(
  db: Pick<AppDeps['db'], 'one'>,
  idpId: string,
  hostedDomain: unknown,
): Promise<boolean> {
  const r = await db.one<{ issuer_url: string | null; trust_mfa: boolean; domains: string[] }>(
    `SELECT i.issuer_url, i.trust_mfa, i.allowed_domains || COALESCE((SELECT array_agg(lower(domain)) FROM tenant_domains WHERE tenant_id = i.tenant_id AND verified_at IS NOT NULL), '{}') AS domains
       FROM identity_providers i WHERE i.id = $1`,
    [idpId],
  );
  if (!r?.trust_mfa || !canVouchForMfa(r.issuer_url)) return false;
  return (
    !isGoogle(r.issuer_url) ||
    (typeof hostedDomain === 'string' && r.domains.some((x) => x.toLowerCase() === hostedDomain.toLowerCase()))
  );
}

/**
 * New accounts only for email domains the organization chose. A provider's own list always applies. A provider that
 * anybody can use (Google, Microsoft's shared tenants) falls back to the organization's verified domains, and creates no
 * accounts without one; the organization's own provider (Okta, Entra tenant) may serve contractors at other domains.
 */
async function assertDomainAllowed(
  t: Pick<AppDeps['db'], 'one'>,
  idp: { id: string; tenant_id: string },
  email: string,
  hostedDomain?: string,
) {
  const r = await t.one<{ issuer_url: string | null; for_guests: boolean; allowed: string[]; verified: string[] }>(
    `SELECT i.issuer_url, i.for_guests, i.allowed_domains AS allowed, COALESCE((SELECT array_agg(lower(domain)) FROM tenant_domains WHERE tenant_id = i.tenant_id AND verified_at IS NOT NULL), '{}') AS verified
       FROM identity_providers i WHERE i.id = $1 AND i.tenant_id = $2`,
    [idp.id, idp.tenant_id],
  );
  const domain = email.slice(email.lastIndexOf('@') + 1).toLowerCase();
  const shared = isSharedIssuer(r?.issuer_url);
  const allowed = (r?.allowed?.length ? r.allowed : shared ? (r?.verified ?? []) : []).map((x) => x.toLowerCase());
  // A partner's provider speaks for its own company only: without its domains it could claim the guests of another one.
  if (!allowed.length && !shared && !r?.for_guests) return;
  if (!allowed.includes(domain))
    throw new AppError(
      'FORBIDDEN',
      allowed.length
        ? `Accounts for ${domain} can't be created through this sign-in. Ask your administrator.`
        : 'This sign-in can only create accounts once your administrator chose the allowed email domains.',
      { reason: 'DOMAIN_NOT_ALLOWED' },
    );
  // Google: the address must belong to a Workspace organization with this domain, not just say so.
  if (isGoogle(r?.issuer_url) && hostedDomain?.toLowerCase() !== domain)
    throw new AppError('FORBIDDEN', `Only accounts of the ${domain} Google Workspace can sign up here.`, {
      reason: 'DOMAIN_NOT_ALLOWED',
    });
}

/**
 * Link an identity to the account of a signed-in person, who started this from that session (POST /api/auth/sso-link,
 * recent MFA) and has just signed in at the provider. This is how administrators, who are never linked by email
 * alone, get single sign-on. The email must match, so a browser signed in to the provider as someone else (or tricked
 * into it) can't attach that identity here. It never creates a session.
 */
export async function linkSessionUser(
  d: AppDeps,
  p: {
    idp: { id: string; tenant_id: string; name: string };
    subject: string;
    email: string;
    sessionId: string;
    ip?: string;
    requestId?: string;
  },
): Promise<void> {
  await d.db.tx(async (t) => {
    const u = await t.one<{ id: string; email: string; idp_id: string | null; external_id: string | null }>(
      `SELECT u.id, u.email, u.idp_id, u.external_id FROM user_sessions s JOIN users u ON u.id = s.user_id
        WHERE s.id = $1 AND s.tenant_id = $2 AND s.state = 'active' AND s.revoked_at IS NULL AND s.expires_at > now() AND NOT s.break_glass
          AND u.status = 'active' AND u.deleted_at IS NULL AND u.kind = 'person' FOR UPDATE OF u`,
      [p.sessionId, p.idp.tenant_id],
    );
    if (!u) throw new AppError('UNAUTHENTICATED', 'Your session expired before the account was linked.');
    if (
      await t.one(
        `SELECT 1 FROM users g JOIN identity_providers i ON i.id = $2 WHERE g.id = $1 AND g.guest <> i.for_guests`,
        [u.id, p.idp.id],
      )
    )
      throw new AppError('FORBIDDEN', 'This provider is for guests only, or not for guests.');
    if (u.email.toLowerCase() !== p.email)
      throw new AppError(
        'FORBIDDEN',
        `The identity provider signed in another address (${p.email}) than this account's.`,
      );
    if (u.idp_id === p.idp.id && u.external_id === p.subject) return;
    const taken = await t.one(
      `SELECT 1 FROM users WHERE idp_id = $1 AND external_id = $2 AND deleted_at IS NULL AND id <> $3`,
      [p.idp.id, p.subject, u.id],
    );
    if (taken)
      throw new AppError('CONFLICT', 'Another account is linked to this: a different sign-in identity is needed.');
    await t.query(`UPDATE users SET idp_id = $2, external_id = $3 WHERE id = $1`, [u.id, p.idp.id, p.subject]);
    await d.audit.record(
      {
        tenantId: p.idp.tenant_id,
        actor: { type: 'user', id: u.id, label: u.email },
        action: 'user.idp_linked',
        result: 'success',
        target: { type: 'user', id: u.id, label: u.email },
        sourceIp: p.ip,
        requestId: p.requestId,
        details: { idp: p.idp.name, by: 'self', replaced: u.external_id ? u.idp_id : undefined },
      },
      t,
    );
  });
}

/** Can a super admin sign in with single sign-on (leaving out one provider)? Without that, turning passwords off locks them out. */
export async function superAdminHasSso(
  db: Pick<AppDeps['db'], 'one'>,
  tenantId: string,
  exceptIdpId?: string,
): Promise<boolean> {
  return !!(await db.one(
    `SELECT 1 FROM users u JOIN role_assignments r ON r.user_id = u.id AND r.role_key = 'super_admin'
       JOIN identity_providers i ON i.id = u.idp_id AND i.tenant_id = u.tenant_id AND i.enabled AND NOT i.for_guests AND i.deleted_at IS NULL
      WHERE u.tenant_id = $1 AND u.external_id IS NOT NULL AND u.status = 'active' AND u.deleted_at IS NULL AND u.kind = 'person' AND i.id IS DISTINCT FROM $2 LIMIT 1`,
    [tenantId, exceptIdpId ?? null],
  ));
}

/** Where a finished or failed "link my account" flow lands. */
export const linkResult = (error?: string) =>
  `/portal/security?${error === undefined ? 'sso=linked' : `sso_error=${ssoErrorCode(error)}`}`;

/**
 * Federated sign-in failures are reported to the browser as a fixed CODE, never as free text, so a
 * crafted /login?error=… link cannot display attacker-written messages. Details go to the audit log.
 */
export const SSO_ERROR_CODES = [
  'temporary_name',
  'account_removed',
  'domain_not_allowed',
  'idp_unreachable',
  'link_email_mismatch',
  'quota_exceeded',
  'sso_expired',
  'account_disabled',
  'admin_link_refused',
  'identity_conflict',
  'unverified_email',
  'provider_disabled',
  'assertion_invalid',
  'missing_email',
  'sso_failed',
] as const;
export function ssoErrorCode(message: string): (typeof SSO_ERROR_CODES)[number] {
  const m = message.toLowerCase();
  if (/removed by an administrator/.test(m)) return 'account_removed';
  if (/can't be created through this sign-in|only create accounts once|google workspace can sign up/.test(m))
    return 'domain_not_allowed';
  if (/could not (reach|resolve)|http 5\d\d/.test(m)) return 'idp_unreachable'; // first: the cause may say "certificate has expired"
  if (/signed in another address/.test(m)) return 'link_email_mismatch';
  if (/your plan allows/.test(m)) return 'quota_exceeded';
  if (/expired|state mismatch|session invalid|start again|request mismatch|unknown sign-in request/.test(m))
    return 'sso_expired';
  if (/disabled|not active/.test(m) && !/not enabled/.test(m)) return 'account_disabled';
  if (/administrator accounts/.test(m)) return 'admin_link_refused';
  if (/different sign-in identity/.test(m)) return 'identity_conflict';
  if (/verified/.test(m) && !/could not be verified/.test(m)) return 'unverified_email';
  if (/not enabled/.test(m)) return 'provider_disabled';
  if (/could not be verified|signature|issuer|audience|nonce|malformed|unsupported/.test(m)) return 'assertion_invalid';
  if (/transient/.test(m)) return 'temporary_name';
  if (/email|nameid/.test(m)) return 'missing_email';
  return 'sso_failed';
}
