import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
// @ts-expect-error -- a plain script for GitHub Actions, without types
import { needed, problems } from '../../scripts/agent-os-needed.mjs';

const on = (...files: string[]) => {
  const r = needed(files) as { windows: boolean; macos: boolean };
  return `${r.windows ? 'windows ' : ''}${r.macos ? 'macos' : ''}`.trim();
};
describe('which pull requests are tried on Windows and macOS', () => {
  it('each system for its own files, both for what they share, none for the rest', () => {
    for (const f of [
      'apps/agent/packaging/install-windows.ps1',
      'apps/agent/src/windowsPerson.ts',
      'tests/windows/install.ps1',
    ])
      expect(on(f), f).toBe('windows');
    for (const f of [
      'apps/agent/packaging/com.donotbelieve.agent.plist',
      'apps/agent/src/macKeychain.ts',
      'tests/macos/outsider.c',
    ])
      expect(on(f), f).toBe('macos');
    for (const f of [
      'apps/agent/src/agent.ts',
      'apps/agent/src/ownProgram.ts',
      'apps/agent/src/somethingNew.ts',
      'tests/agent-os/flows.mjs',
      'scripts/build-clients.mjs',
      'scripts/agent-os-needed.mjs',
      'apps/api/src/routes/devices.ts',
      'apps/api/src/services/deviceCa.ts',
      'packages/policy/src/posture.ts',
      'package-lock.json',
      '.nvmrc',
      '.github/workflows/agent-os.yml',
    ])
      expect(on(f), f).toBe('windows macos');
    expect(on('docs/install.md', 'apps/web/src/App.tsx', 'apps/gateway/main.go')).toBe('');
    expect(on()).toBe('');
    expect(on('docs/install.md', 'tests/windows/install.ps1', 'tests/macos/install.sh')).toBe('windows macos');
    expect(on('xapps/agent/src/agent.ts', 'docs/apps/agent/src/agent.ts')).toBe('');
  });
  it('the files it speaks of are there', () => {
    const src = readdirSync('apps/agent/src');
    expect(src.some((f) => f.startsWith('windows')) && src.some((f) => f.startsWith('mac'))).toBe(true);
    for (const f of [
      'apps/api/src/services/deviceCa.ts',
      'scripts/build-clients.mjs',
      'tests/security/review19-devices.test.ts',
    ])
      expect(existsSync(f), f).toBe(true);
  });
  it('reads the change from git, and takes nothing but a commit', () => {
    const run = (...a: string[]) =>
      spawnSync(process.execPath, ['scripts/agent-os-needed.mjs', ...a], { encoding: 'utf8' });
    const head = spawnSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8' }).stdout.trim();
    expect(run(head).stdout).toBe('windows=false\nmacos=false\n');
    for (const bad of ['', 'main', '--output=x', `${head};id`, '0'.repeat(40)])
      expect(run(bad).status, bad).not.toBe(0);
  });
});
describe('the one check that a merge waits for', () => {
  const jobs = (w: string, m: string, which = { windows: 'true', macos: 'true' }, result = 'success') => ({
    needed: { result, outputs: which },
    'windows-install': { result: w },
    'windows-user': { result: w },
    'macos-keychain': { result: m },
    macos: { result: m },
  });
  it('passes when all that was needed passed', () => {
    expect(problems('pull_request', jobs('success', 'success'))).toEqual([]);
    expect(problems('pull_request', jobs('skipped', 'success', { windows: 'false', macos: 'true' }))).toEqual([]);
    expect(problems('pull_request', jobs('skipped', 'skipped', { windows: 'false', macos: 'false' }))).toEqual([]);
    expect(problems('workflow_dispatch', jobs('success', 'success', undefined, 'skipped'))).toEqual([]);
  });
  it('fails for anything else: a failure, a stop, a job that should have run, or nothing known', () => {
    for (const bad of ['failure', 'cancelled', 'skipped']) {
      expect(problems('pull_request', jobs(bad, 'success')), bad).toHaveLength(2);
      expect(problems('push', jobs('success', bad, undefined, 'skipped')), bad).toHaveLength(2);
    }
    for (const result of ['failure', 'cancelled', 'skipped'])
      expect(problems('pull_request', jobs('skipped', 'skipped', undefined, result))).toHaveLength(1);
    expect(problems('pull_request', { needed: { result: 'success', outputs: {} } })).toHaveLength(1);
    expect(problems('pull_request', jobs('failure', 'skipped', { windows: 'false', macos: 'false' }))).toHaveLength(2);
  });
  it('the workflow: for pull requests, never with secrets or rights to write, and the result always comes', () => {
    const yml = readFileSync('.github/workflows/agent-os.yml', 'utf8').replace(/#.*$/gm, '');
    expect(yml).toMatch(/^on:\n {2}pull_request:\n/m);
    expect(yml).not.toMatch(/pull_request_target|secrets\.|: write|id-token/);
    expect(yml).toMatch(/^permissions: \{ contents: read \}$/m);
    const result = yml.slice(yml.indexOf('\n  result:'));
    expect(result).toMatch(/name: Device agent on Windows and macOS\n\s+if: always\(\)/);
    const all = [...yml.matchAll(/^ {2}([a-z-]+):\n {4}name:/gm)].map((m) => m[1]);
    for (const j of all.filter((x) => !['result'].includes(x!)))
      expect(result, j).toMatch(new RegExp(`needs: \\[.*\\b${j}\\b.*\\]`));
  });
});
