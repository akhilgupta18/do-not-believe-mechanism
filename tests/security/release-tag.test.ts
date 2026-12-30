import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { beforeAll, describe, expect, it } from 'vitest';
import { tempDir } from '../helpers/tmp.ts';

const script = resolve('scripts/check-release-tag.sh');
/** Real repositories and real signatures: what can be released, and what can't. */
describe.skipIf(process.platform === 'win32')('a release tag', () => {
  const dir = tempDir('dnb-tag-');
  const signers = join(dir, 'signers');
  const repo = join(dir, 'repo');
  const sh = (cmd: string, args: string[], cwd = repo) => {
    const r = spawnSync(cmd, args, {
      cwd,
      encoding: 'utf8',
      env: { PATH: process.env.PATH, HOME: dir, GIT_CONFIG_NOSYSTEM: '1' },
    });
    if (r.status !== 0) throw new Error(`${cmd} ${args.join(' ')}: ${r.stderr}`);
    return r.stdout.trim();
  };
  const git = (...args: string[]) =>
    sh('git', [
      '-c',
      'user.name=t',
      '-c',
      'user.email=ann@example.com',
      '-c',
      'gpg.format=ssh',
      '-c',
      'commit.gpgsign=false',
      ...args,
    ]);
  const check = (tag: string, list = signers) => {
    const r = spawnSync(script, [tag, list], { cwd: repo, encoding: 'utf8' });
    return { ok: r.status === 0, said: (r.stdout + r.stderr).trim(), out: r.stdout.trim() };
  };
  const signed = (tag: string, key = 'ann', commit = 'HEAD') =>
    git('-c', `user.signingkey=${join(dir, key)}`, 'tag', '-s', '-m', tag, tag, commit);
  let good = '';
  beforeAll(() => {
    for (const k of ['ann', 'eve'])
      sh('ssh-keygen', ['-q', '-t', 'ed25519', '-N', '', '-C', k, '-f', join(dir, k)], dir);
    const pub = (k: string) => readFileSync(join(dir, `${k}.pub`), 'utf8').trim();
    writeFileSync(signers, `# who\nann@example.com namespaces="git" ${pub('ann')}\n`);
    sh('git', ['init', '-q', '-b', 'main', repo], dir);
    writeFileSync(join(repo, 'a'), '1');
    git('add', '.');
    git('commit', '-qm', 'one');
    good = git('rev-parse', 'HEAD');
    signed('v1.0.0');
  });
  it('signed by one of us and on main: its commit is given', () => {
    expect(check('v1.0.0')).toMatchObject({ ok: true, out: good });
    // Also later, when main has gone on.
    git('commit', '-qm', 'two', '--allow-empty');
    expect(check('v1.0.0')).toMatchObject({ ok: true, out: good });
  });
  it('unsigned, signed by somebody else, or not there', () => {
    git('tag', 'v1.0.1');
    expect(check('v1.0.1')).toMatchObject({ ok: false, said: expect.stringMatching(/not signed/) });
    git('tag', '-a', '-m', 'x', 'v1.0.2');
    expect(check('v1.0.2')).toMatchObject({ ok: false, said: expect.stringMatching(/signature .* missing/) });
    signed('v1.0.3', 'eve');
    expect(check('v1.0.3')).toMatchObject({ ok: false, said: expect.stringMatching(/not of somebody in/) });
    expect(check('v9.9.9')).toMatchObject({ ok: false, said: expect.stringMatching(/there is no tag/) });
  });
  it('a commit that is not on main, however well it is signed', () => {
    git('checkout', '-q', '-b', 'side', good);
    git('commit', '-qm', 'not reviewed', '--allow-empty');
    signed('v1.1.0');
    git('checkout', '-q', 'main');
    expect(check('v1.1.0')).toMatchObject({ ok: false, said: expect.stringMatching(/not on main/) });
  });
  it('a really signed older tag under a new name, or one that was changed after it was signed', () => {
    git('update-ref', 'refs/tags/v2.0.0', git('rev-parse', 'refs/tags/v1.0.0'));
    expect(check('v2.0.0')).toMatchObject({ ok: false, said: expect.stringMatching(/signed name is not v2\.0\.0/) });
    const forged = join(dir, 'forged');
    writeFileSync(forged, `${git('cat-file', 'tag', 'v1.0.0').replace('tag v1.0.0', 'tag v2.0.1')}\n`);
    git('update-ref', 'refs/tags/v2.0.1', git('hash-object', '-t', 'tag', '-w', forged));
    expect(check('v2.0.1')).toMatchObject({ ok: false, said: expect.stringMatching(/signature/) });
  });
  it('names that are none, and a list with nobody in it', () => {
    for (const t of ['', 'v1', 'main', 'v1.0.0-rc1', 'v1.0.0 x', '--help', '../v1.0.0', 'v1.0.0;id', 'v1.0.0\nv1.0.0'])
      expect(check(t), t).toMatchObject({ ok: false, said: expect.stringMatching(/must look like/) });
    const nobody = join(dir, 'nobody');
    writeFileSync(nobody, '# only words\n\n');
    for (const l of [nobody, join(dir, 'gone')])
      expect(check('v1.0.0', l)).toMatchObject({ ok: false, said: expect.stringMatching(/nobody may sign/) });
    appendFileSync(nobody, 'not a line of that kind\n');
    expect(check('v1.0.0', nobody).ok).toBe(false);
  });
});

describe('the release workflows', () => {
  const read = (f: string) => readFileSync(`.github/${f}`, 'utf8');
  it('what runs the files of a tag never gets the signing key; what has the key runs only files of main, and no packages', () => {
    const built = read('workflows/release.yml');
    expect(built).not.toMatch(/SIGNING_KEY|environment:|--draft=false/);
    const sign = read('workflows/release-sign.yml');
    expect(sign).not.toMatch(/^\s+(push|pull_request|pull_request_target):/m);
    const checkouts = sign.match(/actions\/checkout@[^\n]+\n[^\n]+/g)!;
    expect(checkouts).toHaveLength(2);
    for (const c of checkouts) expect(c).toMatch(/ref: main\b.*persist-credentials: false/);
    expect(sign.match(/secrets\.DNB_RELEASE_SIGNING_KEY/g)).toHaveLength(1);
    expect(sign.replace(/#.*/g, '')).not.toMatch(/npm (ci|install)|npx /);
    // What comes from outside is never pasted into a script.
    for (const run of sign.match(/run: \|\n(?: {10,}[^\n]*\n)+|run: [^|\n]+/g)!) expect(run).not.toContain('${{');
  });
  it.skipIf(process.platform === 'win32')(
    "publishing stops when the draft was changed after the check, or can't be read; otherwise it goes on",
    () => {
      // The step as it stands in the workflow, with a `gh` that serves files from a folder and writes down what it is asked.
      const step = /- name: The release\n[\s\S]*?run: \|\n((?: {10}[^\n]*\n)+)/.exec(
        read('workflows/release-sign.yml'),
      )![1]!;
      const go = (o: { swap?: 'file' | 'both'; offline?: boolean } = {}) => {
        const dir = tempDir('dnb-pub-');
        const bin = join(dir, 'bin');
        const served = join(dir, 'served');
        for (const d of [bin, served]) mkdirSync(d);
        const sum = (x: string) => createHash('sha256').update(x).digest('hex');
        const list = `${sum('program')}  dnb-linux-x64\n`;
        writeFileSync(join(served, 'dnb-linux-x64'), o.swap ? 'evil' : 'program');
        writeFileSync(join(served, 'SHA256SUMS'), o.swap === 'both' ? `${sum('evil')}  dnb-linux-x64\n` : list);
        const tool = (name: string, text: string) =>
          writeFileSync(join(bin, name), `#!/bin/bash\n${text}\n`, { mode: 0o755 });
        tool(
          'gh',
          `echo "$*" >> ${dir}/asked; if [ "$2" = download ]; then ${o.offline ? 'exit 1' : `cp -r ${served} "$5"`}; fi`,
        );
        tool('git', `echo "x refs/tags/v0.1.0"; echo "x refs/tags/v0.2.0"`);
        writeFileSync(join(dir, 'step.sh'), step);
        const env = { PATH: `${bin}:${process.env.PATH}`, TAG: 'v0.2.0', SUMS: sum(list), GITHUB_REPOSITORY: 'a/b' };
        const r = spawnSync('bash', ['-e', join(dir, 'step.sh')], { cwd: dir, encoding: 'utf8', env }); // as GitHub starts it
        return { ok: r.status === 0, asked: readFileSync(join(dir, 'asked'), 'utf8') };
      };
      const fine = go();
      expect(fine.ok).toBe(true);
      expect(fine.asked).toMatch(/release edit v0\.2\.0 --draft=false --latest=true/);
      for (const bad of [{ swap: 'file' }, { swap: 'both' }, { offline: true }] as const) {
        const r = go(bad);
        expect(r.ok, JSON.stringify(bad)).toBe(false);
        expect(r.asked, JSON.stringify(bad)).not.toMatch(/upload|edit/);
      }
    },
  );
  it('the real list of signers: each line is one that git understands, with a public key and no private address', () => {
    for (const l of read('release-signers')
      .split('\n')
      .filter((x) => x.trim() && !x.startsWith('#')))
      expect(l).toMatch(
        /^\S+@users\.noreply\.github\.com namespaces="git" (sk-)?ssh-ed25519(@openssh\.com)? AAAA[A-Za-z0-9+/]+=*$/,
      );
  });
  it('the rules for main ask for checks that exist, and release tags are for administrators', () => {
    const ci = read('workflows/ci.yml');
    const main = JSON.parse(read('rulesets/protect-main.json'));
    const rule = (t: string) => main.rules.find((r: { type: string }) => r.type === t)?.parameters;
    const names = rule('required_status_checks').required_status_checks.map((c: { context: string }) => c.context);
    expect(names.length).toBeGreaterThan(4);
    const agentOs = read('workflows/agent-os.yml');
    for (const n of names) expect(ci + agentOs).toContain(`name: ${n}\n`);
    expect(names).toContain('Device agent on Windows and macOS');
    expect(rule('pull_request')).toMatchObject({ required_approving_review_count: 1, require_code_owner_review: true });
    expect(main.bypass_actors.every((b: { bypass_mode: string }) => b.bypass_mode === 'pull_request')).toBe(true);
    const tags = JSON.parse(read('rulesets/release-tags.json'));
    expect(tags.conditions.ref_name.include).toEqual(['refs/tags/v*']);
    // Administrators may make one; but once made, nobody may move or delete it, they neither.
    const stay = JSON.parse(read('rulesets/release-tags-stay.json'));
    expect([stay.enforcement, stay.bypass_actors, stay.conditions.ref_name.include]).toEqual([
      'active',
      [],
      ['refs/tags/v*'],
    ]);
    expect(stay.rules.map((r: { type: string }) => r.type)).toEqual(expect.arrayContaining(['update', 'deletion']));
    expect(tags.rules.map((r: { type: string }) => r.type)).toEqual(
      expect.arrayContaining(['creation', 'update', 'deletion']),
    );
  });
  it('every file that decides about keys, releases or rights has an owner of its own, and is there', () => {
    const owned = read('CODEOWNERS')
      .split('\n')
      .flatMap((l) => /^(\/\S+)\s+@/.exec(l)?.[1] ?? []);
    for (const f of [
      '/.github/',
      '/apps/agent/',
      '/apps/gateway/',
      '/apps/api/src/lib/crypto.ts',
      '/apps/api/src/services/keys.ts',
      '/packages/policy/',
      '/scripts/',
    ])
      expect(owned).toContain(f);
    for (const f of owned) expect(existsSync(`.${f}`), f).toBe(true);
  });
});
