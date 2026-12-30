/**
 * Ready-made security packs, applied in one click. A pack only ever adds requirements: every value is merged with
 * what the organization has, and the stricter one wins. Nobody gets access they did not have before.
 */
import type { AuthStrength, Sensitivity } from '@dnb/shared';
import type { CheckLevel, DeeperCheck, DeeperProfile } from './deeper.ts';
import type { DeviceRequirement, SensitivityGuardrails } from './types.ts';

type Guardrail = NonNullable<SensitivityGuardrails[string]>;

export interface PackSettings {
  enforceGuardrails: boolean;
  guardrails: SensitivityGuardrails;
  recoveryCooloffHours: number;
  deeper: DeeperProfile;
}

export interface SecurityPack {
  id: string;
  name: string;
  description: string;
  recommendedFor: string;
  guardrails: Partial<Record<Sensitivity, Guardrail>>;
  recoveryCooloffHours?: number;
  /** Device checks (Linux collectors so far): raised to at least this level. */
  deeper?: Partial<Record<DeeperCheck, CheckLevel>>;
  /** Published apps of these sensitivities ask for a passkey each time they are opened. */
  passkeyEachTime?: Sensitivity[];
  /** Risky changes of one administrator wait for another one (only where there are two). */
  secondAdmin?: boolean;
}

export const SECURITY_PACKS: SecurityPack[] = [
  {
    id: 'small-company-baseline',
    name: 'Small company baseline',
    recommendedFor: 'Every organization, as a start',
    description:
      'A second factor for every app, a registered device for most, a healthy one for sensitive apps, and passkeys for critical apps. Computers are asked for security updates and a screen lock (a warning, not a block).',
    guardrails: {
      low: { minAuthStrength: 'mfa', maxRiskScore: 90 },
      medium: { minAuthStrength: 'mfa', device: 'registered', maxRiskScore: 80 },
      high: { minAuthStrength: 'mfa', device: 'healthy_or_warning', maxRiskScore: 70 },
      critical: {
        minAuthStrength: 'phishing_resistant',
        device: 'healthy',
        requireManagedDevice: true,
        maxRiskScore: 50,
      },
    },
    recoveryCooloffHours: 24,
    deeper: { securityUpdates: 'warn', screenLock: 'warn' },
  },
  {
    id: 'strict-finance',
    name: 'Strict for finance apps',
    recommendedFor: 'Finance, payroll, HR and production apps (sensitivity high or critical)',
    description:
      'High and critical apps need a passkey or security key, a company-managed healthy computer and a low risk score. Missing security updates or a screen lock make a computer unhealthy.',
    guardrails: {
      high: { minAuthStrength: 'phishing_resistant', device: 'healthy', requireManagedDevice: true, maxRiskScore: 40 },
      critical: {
        minAuthStrength: 'phishing_resistant',
        device: 'healthy',
        requireManagedDevice: true,
        maxRiskScore: 30,
      },
    },
    recoveryCooloffHours: 48,
    deeper: { securityUpdates: 'block', screenLock: 'block' },
  },
  {
    id: 'taken-over-computer',
    name: 'Against a taken-over computer',
    recommendedFor: 'Everyone who fears malware or a stolen, unlocked laptop more than an extra touch of a key',
    description:
      'Nobody can stop an attacker who controls a computer from using what is open on it. This limits the rest: high and critical apps ask for a passkey each time they are opened, close when the risk rises (an alert of your endpoint protection, unusual activity), and risky changes by one administrator wait for a second one. Best with security keys that have to be touched.',
    guardrails: {
      high: { minAuthStrength: 'phishing_resistant', device: 'healthy', maxRiskScore: 40 },
      critical: {
        minAuthStrength: 'phishing_resistant',
        device: 'healthy',
        requireManagedDevice: true,
        maxRiskScore: 30,
      },
    },
    recoveryCooloffHours: 48,
    deeper: { securityUpdates: 'block', localAdmins: 'warn', secureBoot: 'warn' },
    passkeyEachTime: ['high', 'critical'],
    secondAdmin: true,
  },
];

const AUTH: AuthStrength[] = ['none', 'password', 'mfa', 'phishing_resistant'];
const DEVICE: DeviceRequirement[] = ['any', 'registered', 'healthy_or_warning', 'healthy'];
const LEVEL: CheckLevel[] = ['off', 'warn', 'block'];
const stricter = <T>(order: T[], a: T | undefined, b: T | undefined): T | undefined =>
  a === undefined ? b : b === undefined ? a : order.indexOf(a) >= order.indexOf(b) ? a : b;

export interface PackChange {
  setting: string;
  from: string;
  to: string;
}

const show = (v: unknown) => (v === undefined || v === null ? 'not set' : String(v));
const AUTH_WORDS: Record<string, string> = {
  none: 'none',
  password: 'password',
  mfa: 'a second factor',
  phishing_resistant: 'a passkey or security key',
};
const DEVICE_WORDS: Record<string, string> = {
  any: 'any device',
  registered: 'a registered device',
  healthy_or_warning: 'a healthy device (warnings allowed)',
  healthy: 'a healthy device',
};

/** The settings after the pack, and each change in words. Applying a pack twice changes nothing the second time. */
export function applyPack(current: PackSettings, pack: SecurityPack): { next: PackSettings; changes: PackChange[] } {
  const changes: PackChange[] = [];
  const guardrails: SensitivityGuardrails = { ...current.guardrails };
  for (const [tier, want] of Object.entries(pack.guardrails) as [Sensitivity, Guardrail][]) {
    const had: Guardrail = { ...(current.guardrails[tier] ?? {}) };
    const g: Guardrail = {
      ...had,
      minAuthStrength: stricter(AUTH, had.minAuthStrength, want.minAuthStrength),
      device: stricter(DEVICE, had.device, want.device),
      requireManagedDevice: had.requireManagedDevice || want.requireManagedDevice ? true : had.requireManagedDevice,
      maxRiskScore:
        had.maxRiskScore === undefined
          ? want.maxRiskScore
          : want.maxRiskScore === undefined
            ? had.maxRiskScore
            : Math.min(had.maxRiskScore, want.maxRiskScore),
    };
    for (const k of Object.keys(g) as (keyof Guardrail)[]) if (g[k] === undefined) delete g[k];
    const words = (k: keyof Guardrail, v: unknown) =>
      k === 'minAuthStrength'
        ? (AUTH_WORDS[String(v)] ?? show(v))
        : k === 'device'
          ? (DEVICE_WORDS[String(v)] ?? show(v))
          : k === 'requireManagedDevice'
            ? v
              ? 'required'
              : 'not required'
            : show(v);
    const label: Record<keyof Guardrail, string> = {
      minAuthStrength: 'sign-in',
      device: 'device',
      requireManagedDevice: 'company-managed device',
      maxRiskScore: 'highest risk score',
    };
    for (const k of ['minAuthStrength', 'device', 'requireManagedDevice', 'maxRiskScore'] as (keyof Guardrail)[]) {
      if (g[k] !== had[k])
        changes.push({
          setting: `${tier[0]!.toUpperCase()}${tier.slice(1)} apps: ${label[k]}`,
          from:
            had[k] === undefined
              ? k === 'requireManagedDevice'
                ? 'not required'
                : 'no requirement'
              : words(k, had[k]),
          to: words(k, g[k]),
        });
    }
    guardrails[tier] = g;
  }
  if (!current.enforceGuardrails)
    changes.push({ setting: 'Sensitivity guardrails', from: 'not enforced', to: 'enforced' });
  const recoveryCooloffHours = Math.max(current.recoveryCooloffHours, pack.recoveryCooloffHours ?? 0);
  if (recoveryCooloffHours !== current.recoveryCooloffHours)
    changes.push({
      setting: 'After a sign-in reset, high and critical apps stay closed for',
      from: `${current.recoveryCooloffHours} h`,
      to: `${recoveryCooloffHours} h`,
    });
  const deeper: DeeperProfile = { ...current.deeper };
  for (const [k, level] of Object.entries(pack.deeper ?? {}) as [DeeperCheck, CheckLevel][]) {
    const was = current.deeper[k].level;
    const now = stricter(LEVEL, was, level)!;
    if (now !== was) {
      (deeper as unknown as Record<string, { level: CheckLevel }>)[k] = { ...current.deeper[k], level: now };
      changes.push({ setting: `Device check: ${CHECK_WORDS[k] ?? k}`, from: was, to: now });
    }
  }
  return { next: { enforceGuardrails: true, guardrails, recoveryCooloffHours, deeper }, changes };
}

const CHECK_WORDS: Partial<Record<DeeperCheck, string>> = {
  securityUpdates: 'security updates installed',
  screenLock: 'screen lock',
  restart: 'restart after updates',
  localAdmins: 'administrator accounts',
  appProtection: 'AppArmor or SELinux',
  secureBoot: 'Secure Boot',
};
