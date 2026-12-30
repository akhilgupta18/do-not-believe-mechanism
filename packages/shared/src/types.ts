export type Sensitivity = 'low' | 'medium' | 'high' | 'critical';
export const SENSITIVITIES: Sensitivity[] = ['low', 'medium', 'high', 'critical'];

export type AppType = 'web' | 'ssh' | 'tcp' | 'database' | 'kubernetes' | 'generic';
export const APP_TYPES: AppType[] = ['web', 'ssh', 'tcp', 'database', 'kubernetes', 'generic'];

export type Environment = 'production' | 'staging' | 'development';
export type PostureStatus = 'healthy' | 'warning' | 'blocked' | 'unknown';
export type ConnectorStatus = 'pending' | 'healthy' | 'degraded' | 'offline';
/**
 * How someone proved who they are. Each level includes the ones before it: `phishing_resistant` means two factors AND a method
 * that a false sign-in page can't misuse. A security key without PIN or fingerprint is one factor: `password`.
 */
export type AuthStrength = 'none' | 'password' | 'mfa' | 'phishing_resistant';
export const AUTH_STRENGTH_RANK: Record<AuthStrength, number> = { none: 0, password: 1, mfa: 2, phishing_resistant: 3 };

/** Built-in platform roles. Least privilege: users get `user` only. */
export type RoleKey = 'super_admin' | 'security_admin' | 'app_owner' | 'auditor' | 'user';
export const ROLE_PERMISSIONS: Record<RoleKey, string[]> = {
  super_admin: ['*'],
  security_admin: [
    'users:read',
    'users:write',
    'groups:read',
    'groups:write',
    'devices:read',
    'devices:write',
    'apps:read',
    'apps:write',
    'connectors:read',
    'connectors:write',
    'policies:read',
    'policies:write',
    'sessions:read',
    'sessions:write',
    'audit:read',
    'audit:write',
    'risk:read',
    'risk:write',
    'idp:read',
    'idp:write',
    'settings:read',
    'onboarding:read',
    'onboarding:write',
    'roles:read',
    'agents:read',
    'agents:write',
    'recordings:read',
  ],
  app_owner: [
    'apps:read',
    'apps:write:owned',
    'connectors:read',
    'policies:read',
    'policies:request',
    'audit:read:owned',
    'groups:read',
    'users:read',
  ],
  auditor: [
    'users:read',
    'groups:read',
    'devices:read',
    'apps:read',
    'connectors:read',
    'policies:read',
    'sessions:read',
    'audit:read',
    'risk:read',
    'idp:read',
    'settings:read',
    'roles:read',
    'agents:read',
    'requests:read',
    'recordings:read',
  ],
  user: ['portal:use'],
};

export function hasPermission(roles: readonly string[], permission: string): boolean {
  for (const r of roles) {
    const perms = ROLE_PERMISSIONS[r as RoleKey];
    if (!perms) continue;
    if (perms.includes('*') || perms.includes(permission)) return true;
  }
  return false;
}
