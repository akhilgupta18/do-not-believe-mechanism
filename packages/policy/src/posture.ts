import type { PostureStatus } from '@zt/shared';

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
}

/** Tenant-level posture profile. Defaults are deliberately strict. */
export interface PostureProfile {
  requireManaged: boolean;
  requireDiskEncryption: boolean;
  requireEdr: boolean;
  requireFirewall: boolean;
  minOsVersions: Partial<Record<DeviceFacts['osType'], string>>;
  maxCheckinAgeMinutes: number;
}

export const DEFAULT_POSTURE_PROFILE: PostureProfile = {
  requireManaged: true,
  requireDiskEncryption: true,
  requireEdr: true,
  requireFirewall: false,
  minOsVersions: { macos: '14.0', windows: '10.0.19045', ios: '17.0', android: '13', linux: '0', chromeos: '0' },
  maxCheckinAgeMinutes: 24 * 60,
};

export type PostureCheckId = 'managed' | 'disk_encryption' | 'edr' | 'firewall' | 'os_version' | 'checkin_fresh' | 'known_os';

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
  const pa = a.split(/[.\-]/).map((x) => parseInt(x, 10) || 0);
  const pb = b.split(/[.\-]/).map((x) => parseInt(x, 10) || 0);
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
    id: 'known_os', passed: device.osType !== 'unknown', severity: 'blocking',
    message: device.osType !== 'unknown' ? `Operating system identified (${device.osType})` : 'Operating system could not be identified',
    remediation: 'Re-install the device agent so the operating system can be detected.',
  });

  if (profile.requireManaged) add({
    id: 'managed', passed: device.managed, severity: 'blocking',
    message: device.managed ? 'Device is managed by your organization' : 'Device is not managed by your organization',
    remediation: 'Enroll this device in your organization\'s device management (MDM).',
  });

  if (profile.requireDiskEncryption) add({
    id: 'disk_encryption', passed: device.diskEncrypted, severity: 'blocking',
    message: device.diskEncrypted ? 'Disk encryption is enabled' : 'Disk encryption is turned off',
    remediation: device.osType === 'windows' ? 'Turn on BitLocker, then re-run the posture check.'
      : device.osType === 'macos' ? 'Turn on FileVault in System Settings › Privacy & Security, then re-run the posture check.'
      : 'Enable full-disk encryption, then re-run the posture check.',
  });

  if (profile.requireEdr) add({
    id: 'edr', passed: device.edrRunning, severity: 'blocking',
    message: device.edrRunning ? 'Endpoint protection (EDR) is running' : 'Endpoint protection (EDR) is not running',
    remediation: 'Start or reinstall your endpoint protection agent. Contact IT if it keeps stopping.',
  });

  if (profile.requireFirewall) add({
    id: 'firewall', passed: !!device.firewallEnabled, severity: 'advisory',
    message: device.firewallEnabled ? 'Firewall is enabled' : 'Firewall is disabled',
    remediation: 'Turn on the operating system firewall.',
  });

  const min = profile.minOsVersions[device.osType];
  if (min && min !== '0') {
    const ok = compareVersions(device.osVersion, min) >= 0;
    add({
      id: 'os_version', passed: ok, severity: 'blocking',
      message: ok ? `OS version ${device.osVersion} meets the minimum (${min})` : `OS version ${device.osVersion} is below the required minimum ${min}`,
      remediation: `Update your operating system to version ${min} or later.`,
    });
  }

  const ageMin = device.lastCheckinAt ? (now.getTime() - new Date(device.lastCheckinAt).getTime()) / 60000 : Infinity;
  const fresh = ageMin <= profile.maxCheckinAgeMinutes;
  add({
    id: 'checkin_fresh', passed: fresh, severity: 'advisory',
    message: fresh ? 'Device checked in recently' : 'Device has not checked in recently',
    remediation: 'Open the device agent and click "Re-check posture".',
  });

  const failed = checks.filter((c) => !c.passed);
  const status: PostureStatus = failed.some((c) => c.severity === 'blocking') ? 'blocked'
    : failed.length > 0 ? 'warning' : 'healthy';
  return { status, checks, failed: failed.map((c) => c.id) };
}
