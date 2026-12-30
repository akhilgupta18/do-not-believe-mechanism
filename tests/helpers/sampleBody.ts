import { z } from 'zod';
import type { RouteDoc } from '../../apps/api/src/lib/http.ts';
import { CROWDSTRIKE_CLOUDS } from '../../apps/api/src/services/edrClients.ts';

// Whoever may connect it does so in these tests: never to the real service.
CROWDSTRIKE_CLOUDS['eu-1'] = 'https://127.0.0.1:9';

interface Schema {
  type?: string;
  enum?: unknown[];
  const?: unknown;
  anyOf?: Schema[];
  oneOf?: Schema[];
  format?: string;
  pattern?: string;
  minLength?: number;
  minimum?: number;
  minItems?: number;
  items?: Schema;
  required?: string[];
  properties?: Record<string, Schema>;
}
/** Something the route's own schema accepts, so that the answer is about the person and not about the body. */
function sample(s: Schema | undefined, depth = 0): unknown {
  if (!s || depth > 6) return undefined;
  if (s.enum) return s.enum[0];
  if (s.const !== undefined) return s.const;
  const any = s.anyOf ?? s.oneOf;
  if (any) return sample(any.find((x) => x.type !== 'null') ?? any[0], depth + 1);
  if (s.type === 'string')
    return s.format === 'email'
      ? 'sweep@example.com'
      : s.format === 'uri'
        ? 'https://s.example.com'
        : 'sweep'.padEnd(Math.max(s.minLength ?? 1, 5), 'x');
  if (s.type === 'number' || s.type === 'integer') return s.minimum ?? 1;
  if (s.type === 'boolean') return true;
  if (s.type === 'array') return Array.from({ length: s.minItems ?? 0 }, () => sample(s.items, depth + 1));
  return s.type === 'object'
    ? Object.fromEntries((s.required ?? []).map((k) => [k, sample(s.properties?.[k], depth + 1)]))
    : undefined;
}
/** Bodies the generator can't guess: a pattern, or a check across fields. */
const HASH = 'a'.repeat(64);
const KEY = { provider: 'crowdstrike', region: 'eu-1', clientId: 'a'.repeat(32), secret: 's'.repeat(40) };
const POLICY = { name: 'x', effect: 'allow', subjects: { everyone: true }, targets: { applications: ['app_wiki'] } };
const BODY: Record<string, unknown> = {
  'POST /api/auth/mfa': { code: '000000' },
  'POST /api/auth/recovery/code': { code: '000000' },
  'POST /api/auth/mfa/enroll/verify': { code: '000000' },
  'POST /api/portal/demo-location': { country: 'DE' },
  'POST /api/portal/devices/enrollments': { challenge: 'c'.repeat(43) },
  'POST /api/portal/devices': {
    name: 'x',
    osType: 'linux',
    osVersion: '1',
    diskEncrypted: true,
    edrRunning: true,
    firewallEnabled: true,
  },
  'POST /api/portal/devices/:id/checkin': {
    osType: 'linux',
    osVersion: '1',
    diskEncrypted: true,
    edrRunning: true,
    firewallEnabled: true,
  },
  'POST /api/portal/apps/:id/requests': { reason: 'Incident 1', minutes: 60 },
  'POST /api/identity-checks/:id/code': { code: '000000' },
  'POST /api/apps/:id/emergency': { reason: 'The EDR service is down', minutes: 30 },
  'POST /api/policies': POLICY,
  'PATCH /api/policies/:id': POLICY,
  'POST /api/policies/requests': POLICY,
  'POST /api/bad-files': { files: [{ sha256: HASH }] },
  'POST /api/devices/:id/startup-entries/approve': { kind: 'scheduled job', path: '/etc/cron.d/new', sha256: HASH },
  'POST /api/audit/verify-anchor': { seq: 1, hash: HASH },
  'POST /api/access-reviews': { name: 'x', scope: { all: true } },
  'POST /api/guests': { email: 'g@partner.test', displayName: 'G', company: 'P' },
  'PUT /api/apps/:id/sign-in': { kind: 'ssh', logins: ['deploy'], hostKey: `SHA256:${'A'.repeat(43)}` },
  'POST /api/integrations/connect': { name: 'x', key: KEY },
  'PUT /api/integrations/:id/key': KEY,
  'POST /api/agents/:id/trusts': { issuer: 'https://ci.example.com', subject: 'x' },
  'POST /api/settings/domains': { domain: 'example.com' },
  'POST /api/risk-signals': { userId: 'usr_erin', kind: 'manual', severity: 'low', description: 'x' },
};
/** A body that a route's own checks accept, for tests that ask every route. */
export const sampleBody = (r: RouteDoc) =>
  BODY[`${r.method} ${r.url}`] ??
  (r.body
    ? sample(z.toJSONSchema(r.body, { target: 'openapi-3.0', io: 'input', unrepresentable: 'any' }) as Schema)
    : {});
