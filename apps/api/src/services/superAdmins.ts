import type { Db } from '../db/index.ts';
import { AppError } from '../lib/errors.ts';

/** Super admins who can sign in: active people linked to a provider that is on or, with password sign-in on, with a password or a passkey. */
const USABLE = `SELECT count(*)::int AS n FROM users u JOIN tenants t ON t.id = u.tenant_id
  WHERE u.tenant_id = $1 AND u.kind = 'person' AND u.status = 'active' AND u.deleted_at IS NULL
    AND EXISTS (SELECT 1 FROM role_assignments r WHERE r.user_id = u.id AND r.role_key = 'super_admin')
    AND ((COALESCE((t.settings->>'localLoginEnabled')::boolean, true)
          AND (u.password_hash IS NOT NULL OR EXISTS (SELECT 1 FROM webauthn_credentials w WHERE w.user_id = u.id)))
         OR (u.external_id IS NOT NULL AND EXISTS (SELECT 1 FROM identity_providers i WHERE i.id = u.idp_id AND i.enabled AND NOT i.for_guests AND i.deleted_at IS NULL)))`;

/** How many super admins could sign in right now. */
export const usableSuperAdmins = async (db: Pick<Db, 'one'>, tenantId: string) =>
  (await db.one<{ n: number }>(USABLE, [tenantId]))?.n ?? 0;

/**
 * Run a change that may take away a super admin's account, role or way to sign in. Refused (and undone) if it would leave
 * the organization without any: nobody could repair that from the console. The organization's row is the lock, so two
 * super admins who remove each other at the same moment are decided one after the other.
 */
export async function keepOneSuperAdmin<T>(db: Db, tenantId: string, change: (t: Db) => Promise<T>): Promise<T> {
  return db.tx(async (t) => {
    await t.query(`SELECT 1 FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, [tenantId]);
    const count = () => usableSuperAdmins(t, tenantId);
    const before = await count();
    const out = await change(t as Db);
    if (before > 0 && (await count()) === 0)
      throw new AppError(
        'CONFLICT',
        'This would leave your organization without a super admin who can sign in. Give another person the role (and a way to sign in) first.',
        { reason: 'LAST_SUPER_ADMIN' },
      );
    return out;
  });
}
