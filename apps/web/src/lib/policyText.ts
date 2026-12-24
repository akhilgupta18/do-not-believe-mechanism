import { DEFAULT_GUARDRAILS } from '@dnb/policy';
import type { SensitivityGuardrails } from './types';
import { DEVICE_REQ_LABEL } from './labels';

type Guardrail = NonNullable<SensitivityGuardrails[string]>;

/** Plain-language list of what a sensitivity tier's guardrail enforces. */
export function describeGuardrail(g: Guardrail | undefined): string[] {
  if (!g) return ['No extra requirements'];
  const out: string[] = [];
  if (g.minAuthStrength === 'mfa') out.push('MFA at sign-in');
  if (g.minAuthStrength === 'phishing_resistant') out.push('Security key (phishing-resistant MFA)');
  if (g.device && g.device !== 'any') out.push(DEVICE_REQ_LABEL[g.device] ?? g.device);
  if (g.requireManagedDevice) out.push('Company-managed device');
  if (g.maxRiskScore !== undefined) out.push(`User risk score at most ${g.maxRiskScore}`);
  return out.length ? out : ['No extra requirements'];
}

export const SENSITIVITY_INFO: Record<string, { title: string; example: string }> = {
  low: { title: 'Low', example: 'Wikis, status pages, internal docs' },
  medium: { title: 'Medium', example: 'Dashboards, ticketing, most internal tools' },
  high: { title: 'High', example: 'Source code, CI/CD, infrastructure consoles' },
  critical: { title: 'Critical', example: 'Payroll, production databases, customer data' },
};

export { DEFAULT_GUARDRAILS };
