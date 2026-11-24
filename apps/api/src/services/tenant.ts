import { DEFAULT_GUARDRAILS, DEFAULT_POSTURE_PROFILE, type PostureProfile, type SensitivityGuardrails } from '@zt/policy';
import type { Db } from '../db/index.ts';

export interface TenantSettings {
  guardrails: SensitivityGuardrails;
  posture: PostureProfile;
  enforceGuardrails: boolean;
  supportContact: string;
  localLoginEnabled: boolean;
}

export const DEFAULT_SETTINGS: TenantSettings = {
  guardrails: DEFAULT_GUARDRAILS,
  posture: DEFAULT_POSTURE_PROFILE,
  enforceGuardrails: true,
  supportContact: 'your IT help desk',
  localLoginEnabled: true,
};

export async function getSettings(db: Db, tenantId: string): Promise<TenantSettings> {
  const t = await db.one<{ settings: Partial<TenantSettings> }>('SELECT settings FROM tenants WHERE id = $1', [tenantId]);
  const s = t?.settings ?? {};
  return {
    ...DEFAULT_SETTINGS, ...s,
    posture: { ...DEFAULT_POSTURE_PROFILE, ...(s.posture ?? {}), minOsVersions: { ...DEFAULT_POSTURE_PROFILE.minOsVersions, ...(s.posture?.minOsVersions ?? {}) } },
    guardrails: { ...DEFAULT_GUARDRAILS, ...(s.guardrails ?? {}) },
  };
}

export async function defaultTenantId(db: Db): Promise<string | undefined> {
  return (await db.one<{ id: string }>('SELECT id FROM tenants ORDER BY created_at ASC LIMIT 1'))?.id;
}
