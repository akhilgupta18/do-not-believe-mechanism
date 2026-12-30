import { describe, expect, it } from 'vitest';
import {
  onlyAskedSoftware,
  SOFTWARE_NAME,
  softwareRules,
  DEFAULT_DEEPER,
  DEFAULT_POSTURE_PROFILE,
  evaluateDeeper,
  evaluatePosture,
  wantedChecks,
  withSince,
  type DeeperProfile,
  type DeviceHealth,
} from './index.ts';

const NOW = new Date('2026-12-14T12:00:00Z');
const ago = (d: number) => new Date(NOW.getTime() - d * 86_400_000).toISOString();
const profile = (over: Partial<DeeperProfile>): DeeperProfile => ({ ...DEFAULT_DEEPER, ...over });
const one = (over: Partial<DeeperProfile>, h: DeviceHealth | null, os = 'linux') =>
  evaluateDeeper(profile(over), os, h, NOW)[0]!;

describe('deeper checks', () => {
  it('nothing is asked for, or judged, until it is switched on, and only on the chosen systems', () => {
    expect(wantedChecks(DEFAULT_DEEPER, 'linux')).toEqual([]);
    expect(wantedChecks(undefined, 'linux')).toEqual([]);
    const p = profile({ secureBoot: { level: 'warn' }, restart: { level: 'block', graceDays: 1 } });
    expect(wantedChecks(p, 'linux')).toEqual(['restart', 'secureBoot']);
    expect(wantedChecks(p, 'macos')).toEqual([]);
    const dev = {
      id: 'd',
      managed: true,
      osType: 'linux' as const,
      osVersion: '24.04',
      diskEncrypted: true,
      edrRunning: true,
      lastCheckinAt: NOW.toISOString(),
    };
    expect(evaluatePosture(dev, { ...DEFAULT_POSTURE_PROFILE, deeper: DEFAULT_DEEPER }, NOW).status).toBe('healthy');
    const r = evaluatePosture(
      { ...dev, health: { secureBoot: { on: false }, restart: { needed: false } } },
      { ...DEFAULT_POSTURE_PROFILE, deeper: p },
      NOW,
    );
    expect(r).toMatchObject({ status: 'warning', failed: ['secure_boot'] });
  });

  it('security updates and restarts may wait for the grace period, not longer', () => {
    const up = { securityUpdates: { level: 'block' as const, graceDays: 7 } };
    expect(one(up, { securityUpdates: { pending: 0 } }).passed).toBe(true);
    expect(one(up, { securityUpdates: { pending: 3, since: ago(6.9) } })).toMatchObject({
      passed: true,
      message: '3 security updates waiting for 6 days (7 days allowed)',
    });
    expect(one(up, { securityUpdates: { pending: 1, since: ago(7) } })).toMatchObject({
      passed: false,
      severity: 'blocking',
      message: '1 security update waiting for 7 days (at most 7 days allowed)',
    });
    expect(
      one({ restart: { level: 'warn', graceDays: 0 } }, { restart: { needed: true, since: NOW.toISOString() } }),
    ).toMatchObject({ passed: false, severity: 'advisory' });
  });

  it('the waiting time starts at the first sighting, survives an unknown answer, and ends when nothing waits', () => {
    const a = withSince({ securityUpdates: { pending: 2, since: '1999-01-01T00:00:00Z' } }, null, NOW);
    expect(a.securityUpdates!.since).toBe(NOW.toISOString()); // never the agent's own claim
    const later = new Date(NOW.getTime() + 86_400_000);
    expect(withSince({ securityUpdates: { pending: 5 } }, a, later).securityUpdates!.since).toBe(NOW.toISOString());
    const unknown = withSince({ securityUpdates: { pending: null } }, a, later);
    expect(withSince({ securityUpdates: { pending: 5 } }, unknown, later).securityUpdates!.since).toBe(
      NOW.toISOString(),
    );
    expect(withSince({ securityUpdates: { pending: 0 } }, a, later).securityUpdates).toEqual({ pending: 0 });
    const r = withSince({ restart: { needed: true } }, null, NOW);
    expect(withSince({ restart: { needed: true } }, r, later).restart!.since).toBe(NOW.toISOString());
  });

  it('screen lock: on, and soon enough', () => {
    const p = { screenLock: { level: 'block' as const, maxMinutes: 10 } };
    expect(one(p, { screenLock: { locks: true, afterMinutes: 10 } }).passed).toBe(true);
    expect(one(p, { screenLock: { locks: true, afterMinutes: 11 } }).message).toBe(
      'The screen locks after 11 minutes (at most 10 allowed)',
    );
    expect(one(p, { screenLock: { locks: false } }).passed).toBe(false);
  });

  it('names administrators that are not approved, whatever the capitals', () => {
    const p = { localAdmins: { level: 'warn' as const, allowed: ['ITadmin'] } };
    expect(one(p, { localAdmins: { accounts: [{ name: 'itadmin', via: 'group sudo' }] } }).passed).toBe(true);
    expect(
      one(p, {
        localAdmins: {
          accounts: [
            { name: 'bob', via: 'sudo rule' },
            { name: 'itadmin', via: 'x' },
          ],
        },
      }).message,
    ).toMatch(/not approved: bob \(sudo rule\)$/);
    expect(
      one(p, { localAdmins: { accounts: Array.from({ length: 7 }, (_, i) => ({ name: `u${i}`, via: 'g' })) } }).message,
    ).toMatch(/and 2 more$/);
  });

  it('required and forbidden software: judged by the names that apply now', () => {
    const req = (names: string[]) => ({ requiredSoftware: { level: 'block' as const, names } });
    const forb = (names: string[]) => ({ forbiddenSoftware: { level: 'warn' as const, names } });
    const h: DeviceHealth = {
      requiredSoftware: { checked: ['curl', 'edr'], missing: ['edr'] },
      forbiddenSoftware: { checked: ['teamviewer*', 'anydesk'], found: [{ name: 'anydesk', via: 'running program' }] },
    };
    expect(one(req(['curl', 'edr']), h)).toMatchObject({
      passed: false,
      severity: 'blocking',
      message: 'Required software is missing: edr',
    });
    expect(one(req(['curl']), h).passed).toBe(true); // "edr" was taken off the list: no need to wait for the agent
    expect(one(req(['curl', 'vpn']), h).message).toBe('Required software has not been reported yet'); // a new name is not a pass
    expect(one(forb(['teamviewer*', 'anydesk']), h)).toMatchObject({
      passed: false,
      severity: 'advisory',
      message: 'Software your organization does not allow: anydesk (running program)',
    });
    expect(one(forb(['teamviewer*']), h).passed).toBe(true);
    expect(wantedChecks(profile(req([])), 'linux')).toEqual([]); // switched on without names asks for nothing
    expect(
      softwareRules(profile({ ...req(['curl']), forbiddenSoftware: { level: 'off', names: ['x11'] } }), 'linux'),
    ).toEqual({ required: ['curl'], forbidden: [] });
  });

  it('an agent cannot volunteer names it was not asked about', () => {
    const p = profile({
      requiredSoftware: { level: 'warn', names: ['curl'] },
      forbiddenSoftware: { level: 'warn', names: ['anydesk'] },
    });
    expect(
      onlyAskedSoftware(
        {
          requiredSoftware: { checked: ['curl', 'private'], missing: ['private'] },
          forbiddenSoftware: {
            checked: ['anydesk'],
            found: [
              { name: 'diary', via: 'package' },
              { name: 'anydesk', via: 'snap' },
            ],
          },
        },
        p,
      ),
    ).toEqual({
      requiredSoftware: { checked: ['curl'], missing: [] },
      forbiddenSoftware: { checked: ['anydesk'], found: [{ name: 'anydesk', via: 'snap' }] },
    });
  });

  it('names need three real characters: "*" would match everything', () => {
    for (const ok of ['curl', 'teamviewer*', '*viewer*', 'org.mozilla.firefox', 'g++-12', '7zip'])
      expect(SOFTWARE_NAME.test(ok), ok).toBe(true);
    for (const bad of ['*', '**', 'a*', '*ab*', 'a b c', 'x;rm', 'a'.repeat(65), ''])
      expect(SOFTWARE_NAME.test(bad), bad).toBe(false);
  });

  it('"could not be checked" is a failure with the reason, never a pass', () => {
    const all = profile(
      Object.fromEntries(
        Object.entries(DEFAULT_DEEPER)
          .filter(([k]) => k !== 'os')
          .map(([k, v]) => [k, { ...(v as object), level: 'block' }]),
      ) as never,
    );
    all.requiredSoftware.names = ['abc'];
    all.forbiddenSoftware.names = ['def'];
    const unknown: DeviceHealth = {
      securityUpdates: { pending: null, note: 'old lists' },
      restart: { needed: null },
      screenLock: { locks: null },
      localAdmins: { accounts: null },
      appProtection: { on: null },
      secureBoot: { on: null },
      requiredSoftware: { checked: ['abc'], missing: null },
      forbiddenSoftware: { checked: ['def'], found: null },
      knownBadFiles: { found: null },
      startupEntries: { added: null },
    };
    const r = evaluateDeeper(all, 'linux', unknown, NOW);
    expect(r).toHaveLength(10);
    expect(r.every((x) => !x.passed && x.severity === (x.key === 'startupEntries' ? 'advisory' : 'blocking'))).toBe(
      true,
    );
    expect(r[0]!.message).toBe('Security updates could not be checked: old lists');
  });

  it('a known-bad file fails with its name and place; a new startup entry only ever warns', () => {
    const f = { sha256: 'a'.repeat(64), path: '~/Downloads/x' };
    expect(one({ knownBadFiles: { level: 'block' } }, { knownBadFiles: { found: [] } }).passed).toBe(true);
    expect(
      one({ knownBadFiles: { level: 'block' } }, { knownBadFiles: { found: [{ ...f, label: 'Miner' }, f] } }),
    ).toMatchObject({
      passed: false,
      severity: 'blocking',
      message: 'Files your organization lists as harmful: Miner (~/Downloads/x), ~/Downloads/x',
    });
    const e = { kind: 'scheduled job' as const, path: '/etc/cron.d/x', sha256: f.sha256, changed: true };
    expect(one({ startupEntries: { level: 'warn' } }, { startupEntries: { added: [] } }).passed).toBe(true);
    expect(one({ startupEntries: { level: 'warn' } }, { startupEntries: { added: [e] } })).toMatchObject({
      passed: false,
      severity: 'advisory',
      message: 'Programs that newly start by themselves: /etc/cron.d/x (scheduled job, changed)',
    });
  });

  it("an unfinished search only warns, for a day by the server's clock; what was found before stays found", () => {
    const p = { knownBadFiles: { level: 'block' as const } };
    const going: DeviceHealth = { knownBadFiles: { found: null, unfinished: true } };
    const first = withSince(
      { knownBadFiles: { ...going.knownBadFiles!, unfinishedSince: '2020-01-01T00:00:00Z' } },
      null,
      NOW,
    );
    expect(first.knownBadFiles!.unfinishedSince).toBe(NOW.toISOString()); // not the agent's
    expect(one(p, first)).toMatchObject({
      passed: false,
      severity: 'advisory',
      message: expect.stringMatching(/not finished yet/),
    });
    const later = withSince(
      going,
      { knownBadFiles: { found: null, unfinished: true, unfinishedSince: ago(1.1) } },
      NOW,
    );
    expect(one(p, later)).toMatchObject({ severity: 'blocking' });
    expect(withSince({ knownBadFiles: { found: [] } }, later, NOW).knownBadFiles).toEqual({ found: [] });
    const found = [{ sha256: 'a'.repeat(64), path: '~/x' }];
    expect(one(p, withSince(going, { knownBadFiles: { found } }, NOW))).toMatchObject({
      passed: false,
      severity: 'blocking',
      message: expect.stringContaining('~/x'),
    });
    expect(one(p, { knownBadFiles: { found: [], note: '2 files or folders could not be read' } })).toMatchObject({
      passed: true,
      message: expect.stringContaining('(2 files or folders could not be read)'),
    });
  });

  it('a check that was just switched on only warns until agents could answer; staying silent does not help', () => {
    const p = { secureBoot: { level: 'block' as const } };
    expect(one({ ...p, since: new Date(NOW.getTime() - 10 * 60_000).toISOString() }, null)).toMatchObject({
      passed: false,
      severity: 'advisory',
    });
    expect(one({ ...p, since: ago(1) }, null)).toMatchObject({
      passed: false,
      severity: 'blocking',
      message: 'Secure Boot has not been reported yet',
    });
  });
});
