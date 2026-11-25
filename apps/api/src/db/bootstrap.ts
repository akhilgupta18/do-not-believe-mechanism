import type { Config } from '../config.ts';
import type { Db } from './index.ts';
import { newId, newToken, sha256 } from '../lib/crypto.ts';
import { AuditLog } from '../lib/audit.ts';

/**
 * Production first run: if no tenant exists, create one plus a super-admin *invitation* for
 * DNB_BOOTSTRAP_ADMIN_EMAIL. The one-time invite link is printed to stdout once; no default
 * password ever exists.
 */
export async function bootstrapTenant(db: Db, config: Config) {
  if (await db.one('SELECT 1 FROM tenants LIMIT 1')) return;
  const email = process.env.DNB_BOOTSTRAP_ADMIN_EMAIL;
  if (!email) {
    console.warn(JSON.stringify({ level: 'warn', msg: 'No tenant exists. Set DNB_BOOTSTRAP_ADMIN_EMAIL to create the first administrator.' }));
    return;
  }
  const tenantId = newId('tnt');
  const userId = newId('usr');
  const token = newToken('inv');
  await db.tx(async (t) => {
    await t.query(`INSERT INTO tenants (id, name, slug) VALUES ($1, $2, 'default')`, [tenantId, process.env.DNB_BOOTSTRAP_ORG_NAME ?? 'My organization']);
    await t.query(`INSERT INTO users (id, tenant_id, email, display_name, status, invite_token_hash, invite_expires_at) VALUES ($1,$2,$3,$3,'invited',$4, now() + interval '24 hours')`, [userId, tenantId, email.toLowerCase(), sha256(token)]);
    for (const r of ['user', 'super_admin']) await t.query(`INSERT INTO role_assignments (tenant_id, user_id, role_key, granted_by) VALUES ($1,$2,$3,'bootstrap')`, [tenantId, userId, r]);
    await new AuditLog(t).record({ tenantId, actor: { type: 'system', label: 'bootstrap' }, action: 'tenant.bootstrapped', result: 'success', target: { type: 'user', id: userId, label: email } }, t);
  });
  console.log(JSON.stringify({ level: 'info', msg: 'Tenant bootstrapped. Open this one-time link within 24h to set the admin password.', inviteUrl: `${config.webOrigin}/accept-invite?token=${token}` }));
}
