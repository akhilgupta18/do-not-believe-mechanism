import type { PostureStatus } from '@dnb/shared';
import { evaluateDeeper, type DeeperCheck, type DeeperProfile, type DeviceHealth } from './deeper.ts';

/** Device facts reported by the device agent / MDM integration. */
export interface DeviceFacts {
  id: string;
  managed: boolean;
  osType: 'macos' | 'windows' | 'linux' | 'ios' | 'android' | 'chromeos' | 'unknown';
  osVersion: string;
  diskEncrypted: boolean;
  edrRunning: boolean;
  firewallEnabled?: boolean;
  lastCheckinAt: string | null; // ISO timestamp
  certificateFingerprint?: string | null;
  /** A valid platform-issued device certificate is bound to this device (and, with mTLS, recently presented). */
  certificateValid?: boolean;
  /** MDM verdict: true/false when an MDM integration reported, undefined/null when no MDM opinion. */
  mdmCompliant?: boolean | null;
  /** Answers to the deeper checks the profile asks for. */
  health?: DeviceHealth | null;
}

/** Tenant-level posture profile. Defaults are deliberately strict. */
export interface PostureProfile {
  requireManaged: boolean;
  requireDiskEncryption: boolean;
  requireEdr: boolean;
  requireFirewall: boolean;
  minOsVersions: Partial<Record<DeviceFacts['osType'], string>>;
  maxCheckinAgeMinutes: number;
  /** Require a platform-issued device certificate (cryptographic device identity). */
  requireDeviceCertificate?: boolean;
  /**
   * Browsers must present the device certificate (mutual TLS at the ingress) on app origins, matching
   * the device bound to the session: a copied cookie or claim link on another machine is refused.
   */
  requireBrowserCertificate?: boolean;
  /** Deeper checks, all off by default (deeper.ts). */
  deeper?: DeeperProfile;
}

export const DEFAULT_POSTURE_PROFILE: PostureProfile = {
  requireManaged: true,
  requireDiskEncryption: true,
  requireEdr: true,
  requireFirewall: false,
  minOsVersions: { macos: '26.0', windows: '10.0.19045', ios: '17.0', android: '13', linux: '0', chromeos: '0' },
  maxCheckinAgeMinutes: 24 * 60,
};

export type PostureCheckId =
  | 'managed'
  | 'disk_encryption'
  | 'edr'
  | 'firewall'
  | 'os_version'
  | 'checkin_fresh'
  | 'known_os'
  | 'device_certificate'
  | 'mdm_compliant'
  | 'security_updates'
  | 'restart'
  | 'screen_lock'
  | 'local_admins'
  | 'app_protection'
  | 'secure_boot'
  | 'required_software'
  | 'forbidden_software'
  | 'known_bad_files'
  | 'startup_entries';
const DEEPER_ID: Record<DeeperCheck, PostureCheckId> = {
  securityUpdates: 'security_updates',
  restart: 'restart',
  screenLock: 'screen_lock',
  localAdmins: 'local_admins',
  appProtection: 'app_protection',
  secureBoot: 'secure_boot',
  requiredSoftware: 'required_software',
  forbiddenSoftware: 'forbidden_software',
  knownBadFiles: 'known_bad_files',
  startupEntries: 'startup_entries',
};

export interface PostureCheckResult {
  id: PostureCheckId;
  passed: boolean;
  /** blocking failures make the device `blocked`; advisory failures make it `warning`. */
  severity: 'blocking' | 'advisory';
  message: string;
  remediation?: string;
}

export interface PostureResult {
  status: PostureStatus;
  checks: PostureCheckResult[];
  failed: PostureCheckId[];
}

/** Compare dotted version strings numerically. Returns -1, 0, 1. */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.\-]/).map((x) => Number.parseInt(x, 10) || 0);
  const pb = b.split(/[.\-]/).map((x) => Number.parseInt(x, 10) || 0);
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d < 0 ? -1 : 1;
  }
  return 0;
}

export function evaluatePosture(
  device: DeviceFacts | null | undefined,
  profile: PostureProfile = DEFAULT_POSTURE_PROFILE,
  now: Date = new Date(),
): PostureResult {
  if (!device) return { status: 'unknown', checks: [], failed: [] };
  const checks: PostureCheckResult[] = [];
  const add = (c: PostureCheckResult) => checks.push(c);

  add({
    id: 'known_os',
    passed: device.osType !== 'unknown',
    severity: 'blocking',
    message:
      device.osType !== 'unknown'
        ? `Operating system identified (${device.osType})`
        : 'Operating system could not be identified',
    remediation: 'Re-install the device agent so the operating system can be detected.',
  });

  if (profile.requireManaged)
    add({
      id: 'managed',
      passed: device.managed,
      severity: 'blocking',
      message: device.managed ? 'Device is managed by your organization' : 'Device is not managed by your organization',
      remediation: "Enroll this device in your organization's device management (MDM).",
    });

  if (profile.requireDiskEncryption)
    add({
      id: 'disk_encryption',
      passed: device.diskEncrypted,
      severity: 'blocking',
      message: device.diskEncrypted ? 'Disk encryption is enabled' : 'Disk encryption is turned off',
      remediation:
        device.osType === 'windows'
          ? 'Turn on BitLocker, then re-run the posture check.'
          : device.osType === 'macos'
            ? 'Turn on FileVault in System Settings › Privacy & Security, then re-run the posture check.'
            : 'Enable full-disk encryption, then re-run the posture check.',
    });

  if (profile.requireEdr)
    add({
      id: 'edr',
      passed: device.edrRunning,
      severity: 'blocking',
      message: device.edrRunning ? 'Endpoint protection (EDR) is running' : 'Endpoint protection (EDR) is not running',
      remediation: 'Start or reinstall your endpoint protection agent. Contact IT if it keeps stopping.',
    });

  if (profile.requireFirewall)
    add({
      id: 'firewall',
      passed: !!device.firewallEnabled,
      severity: 'advisory',
      message: device.firewallEnabled ? 'Firewall is enabled' : 'Firewall is disabled',
      remediation: 'Turn on the operating system firewall.',
    });

  const min = profile.minOsVersions[device.osType];
  if (min && min !== '0') {
    const ok = compareVersions(device.osVersion, min) >= 0;
    add({
      id: 'os_version',
      passed: ok,
      severity: 'blocking',
      message: ok
        ? `OS version ${device.osVersion} meets the minimum (${min})`
        : `OS version ${device.osVersion} is below the required minimum ${min}`,
      remediation: `Update your operating system to version ${min} or later.`,
    });
  }

  if (device.mdmCompliant === false)
    add({
      id: 'mdm_compliant',
      passed: false,
      severity: 'blocking',
      message: 'Your device management (MDM) reports this device as non-compliant',
      remediation:
        'Open your company portal / device management app and resolve the compliance issues it lists, then re-check.',
    });
  else if (device.mdmCompliant === true)
    add({
      id: 'mdm_compliant',
      passed: true,
      severity: 'blocking',
      message: 'Device management (MDM) reports this device as compliant',
    });

  if (profile.requireDeviceCertificate)
    add({
      id: 'device_certificate',
      passed: !!device.certificateValid,
      severity: 'blocking',
      message: device.certificateValid
        ? 'Device identity is proven by a valid device certificate'
        : 'This device has no valid device certificate',
      remediation:
        'Open the device agent so it can (re)enroll its device certificate. Contact IT if this keeps failing.',
    });

  for (const { key, ...c } of evaluateDeeper(profile.deeper, device.osType, device.health, now))
    add({ id: DEEPER_ID[key], ...c });

  const ageMin = device.lastCheckinAt ? (now.getTime() - new Date(device.lastCheckinAt).getTime()) / 60000 : Infinity;
  const fresh = ageMin <= profile.maxCheckinAgeMinutes;
  add({
    // Blocking (as documented): a stopped or removed agent must not keep its last-known facts forever.
    id: 'checkin_fresh',
    passed: fresh,
    severity: 'blocking',
    message: fresh ? 'Device checked in recently' : 'Device has not checked in recently',
    remediation:
      'Check that the computer is online and the device agent runs. "dnb-agent checkin" in a terminal reports at once.',
  });

  const failed = checks.filter((c) => !c.passed);
  const status: PostureStatus = failed.some((c) => c.severity === 'blocking')
    ? 'blocked'
    : failed.length > 0
      ? 'warning'
      : 'healthy';
  return { status, checks, failed: failed.map((c) => c.id) };
}
