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
 *  - Privileged accounts (super/security admin) are never auto-linked.
 *  - New users are created with the `user` role only; IdP group mappings are synced every sign-in
 *    (memberships with source 'idp'; SCIM- and locally-managed memberships are left alone).
 */
export async function resolveFederatedUser(d: AppDeps, p: {
  idp: { id: string; tenant_id: string; name: string };
  subject: string; email: string; name: string; emailVerified: boolean; mappedGroups: string[];
  /** SAML: enterprise IdPs may create new users without an email_verified signal (linking still needs trust). */
  allowNewUnverified?: boolean;
}): Promise<{ id: string; status: string }> {
  const { idp, subject, email, name } = p;
  return d.db.tx(async (t) => {
    let u = await t.one<{ id: string; status: string }>(`SELECT id, status FROM users WHERE tenant_id = $1 AND idp_id = $2 AND external_id = $3 AND deleted_at IS NULL AND kind = 'person'`, [idp.tenant_id, idp.id, subject]);
    if (!u) {
      const byEmail = await t.one<{ id: string; status: string; external_id: string | null; provisioned_by: string | null; scim_idp: string | null }>(
        `SELECT u.id, u.status, u.external_id, u.provisioned_by, st.idp_id AS scim_idp FROM users u LEFT JOIN scim_tokens st ON st.id = u.scim_token_id
          WHERE u.tenant_id = $1 AND lower(u.email) = $2 AND u.deleted_at IS NULL AND u.kind = 'person'`, [idp.tenant_id, email]);
      if (byEmail) {
        if (byEmail.external_id) throw new AppError('FORBIDDEN', 'This email is already linked to a different sign-in identity. Contact your administrator.');
        // A SCIM-provisioned email is trusted only for the IdP bound to that SCIM token (the same directory).
        const trusted = p.emailVerified || (byEmail.provisioned_by === 'scim' && !!byEmail.scim_idp && byEmail.scim_idp === idp.id);
        if (!trusted) throw new AppError('FORBIDDEN', 'Your identity provider did not confirm this email address is verified, so it cannot be linked to an existing account.');
        const privileged = await t.one(`SELECT 1 FROM role_assignments WHERE user_id = $1 AND role_key IN ('super_admin','security_admin')`, [byEmail.id]);
        if (privileged) throw new AppError('FORBIDDEN', 'Administrator accounts cannot be linked automatically. An administrator must link this account explicitly.');
        await t.query(`UPDATE users SET idp_id = $2, external_id = $3, status = CASE WHEN status = 'invited' THEN 'active' ELSE status END, invite_token_hash = NULL WHERE id = $1`, [byEmail.id, idp.id, subject]);
        u = { id: byEmail.id, status: byEmail.status === 'invited' ? 'active' : byEmail.status };
        await d.audit.record({ tenantId: idp.tenant_id, actor: { type: 'system', label: 'federation' }, action: 'user.idp_linked', result: 'success', target: { type: 'user', id: byEmail.id, label: email }, details: { idp: idp.name } }, t);
      } else {
        if (!p.emailVerified && !p.allowNewUnverified) throw new AppError('FORBIDDEN', 'Your identity provider did not confirm your email address is verified.');
        if (isReservedEmail(email)) throw new AppError('FORBIDDEN', 'This email address is reserved and cannot sign in with single sign-on.');
        await assertQuota(t, idp.tenant_id, 'users');
        u = { id: newId('usr'), status: 'active' };
        await t.query(`INSERT INTO users (id, tenant_id, email, display_name, status, idp_id, external_id) VALUES ($1,$2,$3,$4,'active',$5,$6)`, [u.id, idp.tenant_id, email, name.slice(0, 120) || email, idp.id, subject]);
        await t.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,'user','jit')`, [idp.tenant_id, u.id]);
      }
    }
    await t.query(`DELETE FROM group_memberships WHERE user_id = $1 AND source = 'idp'`, [u.id]);
    for (const g of p.mappedGroups) {
      await t.query(`INSERT INTO group_memberships (tenant_id, group_id, user_id, source)
                     SELECT $1, $2, $3, 'idp' WHERE EXISTS (SELECT 1 FROM groups WHERE id = $2 AND tenant_id = $1 AND deleted_at IS NULL)
                     ON CONFLICT DO NOTHING`, [idp.tenant_id, g, u.id]);
    }
    return u;
  });
}

/**
 * Federated sign-in failures are reported to the browser as a fixed CODE, never as free text, so a
 * crafted /login?error=… link cannot display attacker-written messages. Details go to the audit log.
 */
export const SSO_ERROR_CODES = ['quota_exceeded', 'sso_expired', 'account_disabled', 'admin_link_refused', 'identity_conflict', 'unverified_email', 'provider_disabled', 'assertion_invalid', 'missing_email', 'sso_failed'] as const;
export function ssoErrorCode(message: string): (typeof SSO_ERROR_CODES)[number] {
  const m = message.toLowerCase();
  if (/your plan allows/.test(m)) return 'quota_exceeded';
  if (/expired|state mismatch|session invalid|start again|request mismatch|unknown sign-in request/.test(m)) return 'sso_expired';
  if (/disabled|not active/.test(m) && !/not enabled/.test(m)) return 'account_disabled';
  if (/administrator accounts/.test(m)) return 'admin_link_refused';
  if (/different sign-in identity/.test(m)) return 'identity_conflict';
  if (/verified/.test(m) && !/could not be verified/.test(m)) return 'unverified_email';
  if (/not enabled/.test(m)) return 'provider_disabled';
  if (/could not be verified|signature|issuer|audience|nonce|malformed|unsupported/.test(m)) return 'assertion_invalid';
  if (/email|nameid/.test(m)) return 'missing_email';
  return 'sso_failed';
}
