import { z } from 'zod';
import { inviteUrl, type Config } from '../config.ts';
import { SCHEMA_LOCK, type Db } from './index.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AuditLog } from '../lib/audit.ts';

/**
 * Production first run: if no tenant exists, create one plus a super-admin *invitation* for
 * DNB_BOOTSTRAP_ADMIN_EMAIL. The one-time invite link is printed to stdout once; no default
 * password ever exists.
 */
/** True if this call created the first tenant. */
export async function bootstrapTenant(db: Db, config: Config): Promise<boolean> {
  if (await db.one('SELECT 1 FROM tenants LIMIT 1')) return false;
  const email = process.env.DNB_BOOTSTRAP_ADMIN_EMAIL?.trim().toLowerCase();
  // As the sign-in checks it: otherwise the invitation would work, and the first sign-in after it never.
  if (email && !z.email().safeParse(email).success)
    throw new Error(`DNB_BOOTSTRAP_ADMIN_EMAIL is not an email address: "${email}". Example: it@example.com`);
  if (!email) {
    console.warn(
      JSON.stringify({
        level: 'warn',
        msg: 'No tenant exists. Set DNB_BOOTSTRAP_ADMIN_EMAIL to create the first administrator.',
      }),
    );
    return false;
  }
  const tenantId = newId('tnt');
  const userId = newId('usr');
  const token = newToken('inv');
  // Replicas starting together: exactly one creates the tenant (the others wait, then see it exists).
  const created = await db.tx(async (t) => {
    await t.query(SCHEMA_LOCK);
    if (await t.one('SELECT 1 FROM tenants LIMIT 1')) return false;
    await t.query(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, 'default')`, [
      tenantId,
      process.env.DNB_BOOTSTRAP_ORG_NAME ?? 'My organization',
    ]);
    await t.query(
      `INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ($1,$2,$3,$3,'invited',$4, now() + interval '24 hours')`,
      [userId, tenantId, email, sha256(token)],
    );
    for (const r of ['user', 'super_admin'])
      await t.query(
        `INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'bootstrap')`,
        [tenantId, userId, r],
      );
    await new AuditLog(t).record(
      {
        tenantId,
        actor: { type: 'system', label: 'bootstrap' },
        action: 'tenant.bootstrapped',
        result: 'success',
        target: { type: 'user', id: userId, label: email },
      },
      t,
    );
    return true;
  });
  if (!created) return false;
  console.log(
    JSON.stringify({
      level: 'info',
      msg: 'Tenant bootstrapped. Open this one-time link within 24h to set the admin password.',
      inviteUrl: inviteUrl(config, token),
    }),
  );
  return true;
}
