import { isIP } from 'node:net';
import {
  call,
  EdrError,
  form,
  list,
  MOST,
  text,
  time,
  tokenOf,
  tooMany,
  type EdrClient,
  type EdrHost,
  type EdrKey,
  type Json,
} from './edrClients.ts';

/**
 * What DNB reads from Microsoft Intune and Jamf Pro, with a key of the customer's own that may only read computers.
 *
 * Intune: GET /v1.0/deviceManagement/managedDevices (learn.microsoft.com/graph/api/intune-devices-manageddevice-list). Application
 *   permission of the app registration: DeviceManagementManagedDevices.Read.All, with the administrator's consent.
 * Jamf Pro: GET /api/v4/computers-inventory (developer.jamf.com/jamf-pro/reference/get_v4-computers-inventory), a token from
 *   /api/v1/oauth/token. Privilege of the API role: Read Computers. Jamf has no verdict of its own about a computer, so DNB takes
 *   what it knows: managed or not, FileVault, the version.
 */
/** Changed only by tests, which have no such service. */
export const INTUNE = {
  login: 'https://login.microsoftonline.com',
  api: 'https://graph.microsoft.com',
  scope: 'https://graph.microsoft.com/.default',
};
const PAGE = 1000;
const JAMF_PAGE = 200;
export const MDM_NAMES = { intune: 'Microsoft Intune', jamf: 'Jamf Pro' } as const;
export type MdmProvider = keyof typeof MDM_NAMES;
export const isMdm = (provider: string): provider is MdmProvider => provider in MDM_NAMES;

/** A version DNB can compare; anything else says nothing (the same rule as for reports through the webhook). */
const version = (v: unknown): string | null => {
  const s = text(v, 40)?.split(' ')[0] ?? '';
  return /^[0-9][0-9A-Za-z.-]{0,30}$/.test(s) ? s : null;
};
const bool = (v: unknown): boolean | null => (typeof v === 'boolean' ? v : null);

function intune(k: EdrKey, allowPrivate: boolean): EdrClient {
  if (!/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i.test(k.region))
    throw new EdrError('The Entra tenant is its ID, like 1a2b3c4d-….', true);
  const auth = tokenOf(() =>
    call(
      `${INTUNE.login}/${k.region}/oauth2/v2.0/token`,
      allowPrivate,
      form({ grant_type: 'client_credentials', client_id: k.clientId, client_secret: k.secret, scope: INTUNE.scope }),
    ),
  );
  // In the grace period Intune still counts a computer as in order: the person has been told to repair it.
  const verdict: Record<string, boolean> = {
    compliant: true,
    ingraceperiod: true,
    noncompliant: false,
    conflict: false,
    error: false,
  };
  return {
    alerts: () => Promise.resolve([]),
    async hosts() {
      const out: EdrHost[] = [];
      const fields =
        'id,deviceName,serialNumber,operatingSystem,osVersion,complianceState,isEncrypted,lastSyncDateTime,managementState';
      for (
        let url: string | null =
          `${INTUNE.api}/v1.0/deviceManagement/managedDevices?${new URLSearchParams({ $select: fields, $top: String(PAGE) })}`;
        url;
      ) {
        if (out.length >= MOST) throw tooMany();
        const j: Json = await call(url, allowPrivate, { headers: await auth() });
        for (const d of list(j.value)) {
          const id = text(d.id);
          if (!id) continue;
          // Being wiped or retired: no longer the company's, whatever the list still says about it.
          const leaving =
            /^(retire|wipe|delete|unhealthy)/i.test(String(d.managementState ?? '')) &&
            !/failed|canceled/i.test(String(d.managementState));
          out.push({
            id,
            hostname: text(d.deviceName),
            serialNumber: text(d.serialNumber, 100),
            platform: text(d.operatingSystem, 40),
            lastSeenAt: time(d.lastSyncDateTime),
            state: 'running',
            managed: !leaving,
            compliant: verdict[String(d.complianceState ?? '').toLowerCase()] ?? null,
            encrypted: bool(d.isEncrypted),
            osVersion: version(d.osVersion),
          });
        }
        const next: unknown = j['@odata.nextLink'];
        url = null;
        if (typeof next === 'string') {
          if (new URL(next).origin !== new URL(INTUNE.api).origin)
            throw new EdrError('The next page is at another address than the service.');
          url = next;
        }
      }
      return out;
    },
  };
}

/** The customer's own Jamf server: a name, without a path. Public https only (safeGetJson checks the address it connects to). */
export const jamfServer = (v: string): string | null => {
  const name = v
    .trim()
    .toLowerCase()
    .replace(/^https:\/\//, '')
    .replace(/\/$/, '');
  const host = name.replace(/:\d{2,5}$/, '');
  return /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$/.test(host) &&
    host.includes('.') &&
    !isIP(host) &&
    URL.canParse(`https://${name}`)
    ? name
    : null;
};
/** Changed only by tests. */
export const JAMF = { base: (server: string) => `https://${server}` };

function jamf(k: EdrKey, allowPrivate: boolean): EdrClient {
  const server = jamfServer(k.region);
  if (!server) throw new EdrError('The server is a name like acme.jamfcloud.com.', true);
  const base = JAMF.base(server);
  const auth = tokenOf(() =>
    call(
      `${base}/api/v1/oauth/token`,
      allowPrivate,
      form({ grant_type: 'client_credentials', client_id: k.clientId, client_secret: k.secret }),
    ),
  );
  return {
    alerts: () => Promise.resolve([]),
    async hosts() {
      const out: EdrHost[] = [];
      const seen = new Set<string>();
      for (let page = 0; ; page++) {
        if (seen.size >= MOST) throw tooMany();
        const q = new URLSearchParams([
          ...['GENERAL', 'HARDWARE', 'OPERATING_SYSTEM', 'DISK_ENCRYPTION'].map((s) => ['section', s]),
          ['page', String(page)],
          ['page-size', String(JAMF_PAGE)],
          ['sort', 'id:asc'],
        ]);
        const j = await call(`${base}/api/v4/computers-inventory?${q}`, allowPrivate, { headers: await auth() });
        const rows = list(j.results);
        for (const c of rows) {
          const id = text(c.id);
          if (!id || seen.has(id)) continue;
          seen.add(id);
          const part = (name: string) => (c[name] && typeof c[name] === 'object' ? c[name] : {}) as Json;
          const general = part('general');
          const os = part('operatingSystem');
          const boot = (part('diskEncryption').bootPartitionEncryptionDetails ?? {}) as Json;
          const vault = String(boot.partitionFileVault2State ?? '').toUpperCase();
          const status = String(os.fileVault2Status ?? '').toUpperCase();
          out.push({
            id,
            hostname: text(general.name),
            serialNumber: text(part('hardware').serialNumber, 100),
            platform: text(general.platform, 40) ?? 'Mac',
            lastSeenAt: time(general.lastContact) ?? time(general.lastCheckIn) ?? time(general.reportDate),
            state: 'running',
            managed: bool((general.remoteManagement as Json | undefined)?.managed),
            compliant: null,
            osVersion: version(os.version),
            encrypted:
              vault && vault !== 'UNKNOWN'
                ? vault === 'ENCRYPTED' || vault === 'OPTIMIZING'
                : status && status !== 'NOT_APPLICABLE'
                  ? status === 'ALL_ENCRYPTED' || status === 'BOOT_ENCRYPTED'
                  : null,
          });
        }
        if (rows.length < JAMF_PAGE) return out;
      }
    },
  };
}
export const mdmClient = (provider: MdmProvider, k: EdrKey, allowPrivate: boolean): EdrClient =>
  provider === 'intune' ? intune(k, allowPrivate) : jamf(k, allowPrivate);
