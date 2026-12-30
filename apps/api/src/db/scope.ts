import { AsyncLocalStorage } from 'node:async_hooks';

/**
 * Database tenant scope (row-level security context).
 *
 * Every HTTP request runs inside a mutable scope that starts in SYSTEM mode (token lookups across
 * tenants: sessions, connectors, SCIM tokens, launch codes…). Once a request is authenticated for a
 * tenant, it switches to TENANT mode and PostgreSQL itself confines every query to that tenant
 * (policies on all tables carrying tenant_id). Code outside any request (jobs, migrations, seed,
 * CLI) runs in system mode.
 *
 * Escape hatch: `asSystem(fn)` for the few deliberate cross-tenant checks inside tenant requests
 * (global uniqueness of hostnames/domains). Keep its uses rare and reviewed: grep for `asSystem(`.
 */
export interface DbScope {
  system: boolean;
  tenantId?: string;
}
export const dbScope = new AsyncLocalStorage<DbScope>();
const SYSTEM: DbScope = Object.freeze({ system: true });

export const currentScope = (): DbScope => dbScope.getStore() ?? SYSTEM;

/** Confine the rest of this request to one tenant. */
export function scopeToTenant(tenantId: string) {
  const s = dbScope.getStore();
  if (s && s !== SYSTEM) {
    s.system = false;
    s.tenantId = tenantId;
  }
}

/** Run a deliberate cross-tenant check in system mode, then return to the caller's scope. */
export function asSystem<T>(fn: () => Promise<T>): Promise<T> {
  return dbScope.run({ system: true }, fn);
}
