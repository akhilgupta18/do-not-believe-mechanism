import { describe, it, expect } from 'vitest';
import { hasPermission } from './types.ts';

describe('RBAC permission checks', () => {
  it('super_admin has every permission', () => {
    expect(hasPermission(['super_admin'], 'policies:write')).toBe(true);
    expect(hasPermission(['super_admin'], 'anything:else')).toBe(true);
  });
  it('auditor is read-only', () => {
    expect(hasPermission(['auditor'], 'audit:read')).toBe(true);
    expect(hasPermission(['auditor'], 'policies:write')).toBe(false);
    expect(hasPermission(['auditor'], 'users:write')).toBe(false);
  });
  it('plain users cannot reach admin APIs', () => {
    for (const p of ['users:read', 'apps:write', 'audit:read', 'policies:read']) {
      expect(hasPermission(['user'], p)).toBe(false);
    }
  });
  it('unknown roles grant nothing', () => {
    expect(hasPermission(['root', 'admin'], 'users:read')).toBe(false);
  });
  it('app_owner can only write owned apps', () => {
    expect(hasPermission(['app_owner'], 'apps:write')).toBe(false);
    expect(hasPermission(['app_owner'], 'apps:write:owned')).toBe(true);
  });
});
