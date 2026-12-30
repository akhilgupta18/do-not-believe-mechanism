import { safeGetJson } from '../lib/ssrf.ts';
import { isMdm, mdmClient } from './mdmClients.ts';

/**
 * What DNB reads from CrowdStrike Falcon and Microsoft Defender for Endpoint, brought into one form. Only reading, with a key of
 * the customer's own. The addresses are fixed: nobody can enter one, so a stored key can't be sent anywhere else.
 *
 * CrowdStrike: GET /alerts/queries/alerts/v2, POST /alerts/entities/alerts/v2, GET /devices/combined/devices/v1 (github.com/CrowdStrike/gofalcon).
 *   Scopes of the API client: Alerts (Read) and Hosts (Read).
 * Defender: GET /api/alerts, GET /api/machines (learn.microsoft.com/defender-endpoint/api). Application permissions of the app
 *   registration: Alert.Read.All and Machine.Read.All, with the administrator's consent.
 */
export type Severity = 'low' | 'medium' | 'high' | 'critical';
export interface EdrAlert {
  id: string;
  hostId: string | null;
  hostname: string | null;
  severity: Severity | null;
  title: string;
  open: boolean;
  reopened: boolean;
  updatedAt: Date;
}
export interface EdrHost {
  id: string;
  hostname: string | null;
  serialNumber: string | null;
  platform: string | null;
  lastSeenAt: Date | null;
  state: 'running' | 'off' | 'contained';
  /** Only from device management (mdmClients.ts); null: it says nothing about that. */ managed?: boolean | null;
  compliant?: boolean | null;
  encrypted?: boolean | null;
  osVersion?: string | null;
}
export interface EdrKey {
  region: string;
  clientId: string;
  secret: string;
}
export interface EdrClient {
  alerts(since: Date): Promise<EdrAlert[]>;
  hosts(): Promise<EdrHost[]>;
}

export const CROWDSTRIKE_CLOUDS: Record<string, string> = {
  'us-1': 'https://api.crowdstrike.com',
  'us-2': 'https://api.us-2.crowdstrike.com',
  'us-3': 'https://api.us-3.crowdstrike.com',
  'eu-1': 'https://api.eu-1.crowdstrike.com',
  'us-gov-1': 'https://api.laggar.gcw.crowdstrike.com',
  'us-gov-2': 'https://api.us-gov-2.crowdstrike.mil',
};
/** Changed only by tests, which have no such service. */
export const DEFENDER = {
  login: 'https://login.microsoftonline.com',
  api: 'https://api.security.microsoft.com',
  scope: 'https://api.securitycenter.microsoft.com/.default',
};

/** More than this at once is no inventory any more; whatever is beyond it is said, not silently left out. */
export const MOST = 100_000;
const PAGE = 1000;
const LISTED = 10_000;
export const tooMany = () =>
  new EdrError(
    `The service lists more than ${MOST} computers or alerts: more than DNB reads. What it said before still counts.`,
  );
export class EdrError extends Error {
  readonly refused: boolean;
  constructor(m: string, refused = false) {
    super(m);
    this.refused = refused;
  }
}

export type Json = Record<string, unknown>;
export const text = (v: unknown, max = 200): string | null =>
  typeof v === 'string' && v.trim()
    ? v
        .replace(/[\u0000-\u001f\u007f]/g, ' ')
        .trim()
        .slice(0, max)
    : null;
export const time = (v: unknown): Date | null => {
  const t = typeof v === 'string' ? Date.parse(v) : Number.NaN;
  return Number.isNaN(t) ? null : new Date(t);
};
export const list = (v: unknown): Json[] =>
  Array.isArray(v) ? v.filter((x): x is Json => !!x && typeof x === 'object') : [];
const SEVERITY: Record<string, Severity> = { low: 'low', medium: 'medium', high: 'high', critical: 'critical' }; // informational: no signal

export async function call(
  url: string,
  allowPrivate: boolean,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  noneIs404 = false,
): Promise<Json> {
  const r = await safeGetJson(url, allowPrivate, init);
  if (r.status === 401 || r.status === 403)
    throw new EdrError(
      `The service refuses the key (HTTP ${r.status}). Is it still valid, and may it read what DNB asks for?`,
      true,
    );
  if (r.status === 429) throw new EdrError('The service asks DNB to slow down (HTTP 429).');
  if (r.status === 404 && noneIs404) return {}; // Defender: nothing recent
  if (r.status >= 400 || !r.json || typeof r.json !== 'object')
    throw new EdrError(`The service answered HTTP ${r.status}${r.json ? '' : ', and not in a form DNB can read'}.`);
  return r.json as Json;
}
export const form = (o: Record<string, string>) => ({
  method: 'POST',
  headers: { 'content-type': 'application/x-www-form-urlencoded', accept: 'application/json' },
  body: new URLSearchParams(o).toString(),
});
/** A token for about half an hour; asked for once per round. */
export function tokenOf(get: () => Promise<Json>): () => Promise<Record<string, string>> {
  let t: Promise<Record<string, string>> | undefined;
  return () =>
    (t ??= get().then((j) => {
      const v = text(j.access_token, 20_000);
      if (!v) throw new EdrError('The service gave no access token.', true);
      return { authorization: `Bearer ${v}`, accept: 'application/json' };
    }));
}

export function crowdstrike(k: EdrKey, allowPrivate: boolean): EdrClient {
  const base = CROWDSTRIKE_CLOUDS[k.region];
  if (!base) throw new EdrError('Unknown CrowdStrike cloud.', true);
  const auth = tokenOf(() =>
    call(`${base}/oauth2/token`, allowPrivate, form({ client_id: k.clientId, client_secret: k.secret })),
  );
  const get = async (path: string, q: Record<string, string>) =>
    call(`${base}${path}?${new URLSearchParams(q)}`, allowPrivate, { headers: await auth() });
  return {
    async alerts(since) {
      const out: EdrAlert[] = [];
      let from = since;
      let newest = since;
      // Oldest first. The service lists at most 10,000 for one question: after that, the question starts at the newest one read.
      // Not everything at once: the next round goes on where this one ended.
      let offset = 0;
      for (;;) {
        if (offset >= LISTED) {
          if (newest <= from)
            throw new EdrError(
              `More than ${LISTED} alerts changed at the same moment (${from.toISOString()}): DNB can't read past them.`,
            );
          if (out.length >= 5 * LISTED) break;
          from = newest;
          offset = 0;
        }
        const ids = (
          await get('/alerts/queries/alerts/v2', {
            filter: `updated_timestamp:>='${from.toISOString()}'`,
            sort: 'updated_timestamp|asc',
            limit: String(PAGE),
            offset: String(offset),
          })
        ).resources;
        const composite_ids = Array.isArray(ids) ? ids.filter((x) => typeof x === 'string') : [];
        if (!composite_ids.length) break;
        const j = await call(`${base}/alerts/entities/alerts/v2`, allowPrivate, {
          method: 'POST',
          headers: { ...(await auth()), 'content-type': 'application/json' },
          body: JSON.stringify({ composite_ids }),
        });
        for (const a of list(j.resources)) {
          const id = text(a.composite_id, 300);
          const updatedAt = time(a.updated_timestamp);
          if (!id || !updatedAt) continue;
          if (updatedAt > newest) newest = updatedAt;
          const dev = (a.device && typeof a.device === 'object' ? a.device : {}) as Json;
          const status = String(a.status ?? '').toLowerCase();
          out.push({
            id,
            hostId: text(dev.device_id) ?? text(a.agent_id),
            hostname: text(dev.hostname),
            severity: SEVERITY[String(a.severity_name ?? '').toLowerCase()] ?? null,
            title: text(a.display_name) ?? text(a.name) ?? 'Alert',
            open: status !== 'closed',
            reopened: status === 'reopened',
            updatedAt,
          });
        }
        if (composite_ids.length < PAGE) break;
        offset += PAGE;
      }
      return out;
    },
    async hosts() {
      const out: EdrHost[] = [];
      let offset = '';
      for (;;) {
        if (out.length >= MOST) throw tooMany();
        const j = await get('/devices/combined/devices/v1', {
          limit: '5000',
          sort: 'device_id.asc',
          fields: 'device_id,hostname,serial_number,platform_name,last_seen,status,reduced_functionality_mode',
          ...(offset ? { offset } : {}),
        });
        const page = list(j.resources);
        for (const d of page) {
          const id = text(d.device_id);
          if (!id) continue;
          const contained = ['contained', 'containment_pending'].includes(String(d.status ?? '').toLowerCase());
          out.push({
            id,
            hostname: text(d.hostname),
            serialNumber: text(d.serial_number, 100),
            platform: text(d.platform_name, 40),
            lastSeenAt: time(d.last_seen),
            state: contained
              ? 'contained'
              : String(d.reduced_functionality_mode ?? '').toLowerCase() === 'yes'
                ? 'off'
                : 'running',
          });
        }
        const next = ((j.meta as Json | undefined)?.pagination as Json | undefined)?.next;
        if (!page.length || typeof next !== 'string' || !next || next === offset) break;
        offset = next;
      }
      return out;
    },
  };
}

export function defender(k: EdrKey, allowPrivate: boolean): EdrClient {
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(k.region))
    throw new EdrError('The Entra tenant is its ID, like 1a2b3c4d-….', true);
  const auth = tokenOf(() =>
    call(
      `${DEFENDER.login}/${k.region}/oauth2/v2.0/token`,
      allowPrivate,
      form({ grant_type: 'client_credentials', client_id: k.clientId, client_secret: k.secret, scope: DEFENDER.scope }),
    ),
  );
  /** Every page. The link to the next one comes from the answer: followed only at the same service, because the token goes with it. */
  const all = async (first: string) => {
    const out: Json[] = [];
    for (let url: string | null = `${DEFENDER.api}${first}`; url;) {
      if (out.length >= MOST) throw tooMany();
      const j: Json = await call(url, allowPrivate, { headers: await auth() }, !out.length);
      out.push(...list(j.value));
      const next: unknown = j['@odata.nextLink'];
      url = null;
      if (typeof next === 'string') {
        if (new URL(next).origin !== new URL(DEFENDER.api).origin)
          throw new EdrError('The next page is at another address than the service.');
        url = next;
      }
    }
    return out;
  };
  return {
    async alerts(since) {
      return (
        await all(
          `/api/alerts?${new URLSearchParams({ $filter: `lastUpdateTime ge ${since.toISOString()}`, $top: String(PAGE) })}`,
        )
      ).flatMap((a) => {
        const id = text(a.id, 300);
        const updatedAt = time(a.lastUpdateTime) ?? time(a.alertCreationTime);
        if (!id || !updatedAt) return [];
        return [
          {
            id,
            hostId: text(a.machineId),
            hostname: text(a.computerDnsName),
            severity: SEVERITY[String(a.severity ?? '').toLowerCase()] ?? null,
            title: text(a.title) ?? 'Alert',
            open: String(a.status).toLowerCase() !== 'resolved',
            reopened: false,
            updatedAt,
          },
        ];
      });
    },
    async hosts() {
      return (await all('/api/machines')).flatMap((m) => {
        const id = text(m.id);
        if (!id) return [];
        const health = String(m.healthStatus ?? '');
        return [
          {
            id,
            hostname: text(m.computerDnsName),
            serialNumber: null,
            platform: text(m.osPlatform, 40),
            lastSeenAt: time(m.lastSeen),
            state: ['Inactive', 'NoSensorData', 'NoSensorDataImpairedCommunication'].includes(health)
              ? ('off' as const)
              : ('running' as const),
          },
        ];
      });
    },
  };
}
export const edrClient = (provider: string, k: EdrKey, allowPrivate: boolean): EdrClient =>
  isMdm(provider)
    ? mdmClient(provider, k, allowPrivate)
    : provider === 'crowdstrike'
      ? crowdstrike(k, allowPrivate)
      : defender(k, allowPrivate);
