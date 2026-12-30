/**
 * infra/single-server/setup.sh, the one-command setup of a single server: questions and their checks, the secrets
 * and the backup key pair it generates, the private .env it writes, and what it refuses. Docker is a stand-in here
 * (a script on PATH); the real images are covered by the backup and diagnostics drills.
 */
import { describe, expect, it, vi } from 'vitest';
import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { tempDir } from '../helpers/tmp.ts';

const repo = join(import.meta.dirname, '../..');

/** A copy of the setup folder, with a fake `docker` that records what it was asked and answers like the real one. */
function sandbox(more = '') {
  const dir = tempDir('dnb-setup-');
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  copyFileSync(join(repo, 'infra/single-server/setup.sh'), join(dir, 'setup.sh'));
  chmodSync(join(dir, 'setup.sh'), 0o755);
  copyFileSync(join(repo, 'infra/single-server/.env.example'), join(dir, '.env.example'));
  writeFileSync(
    join(bin, 'docker'),
    `#!/bin/sh
echo "$*" >> "${dir}/docker.log"
case "$*" in
${more}
  *"volume inspect"*) exit 1 ;;
  *"compose config --images"*) echo ghcr.io/x/dnb-api:1; echo ghcr.io/x/dnb-backup:1 ;;
  *keygen*) printf 'Public key (single server: BACKUP_AGE_RECIPIENTS in .env):\\n\\n    age1pq1testpublickey\\n' >&2; echo 'AGE-SECRET-KEY-PQ-1TESTPRIVATEKEY' ;;
esac
exit 0
`,
  );
  chmodSync(join(bin, 'docker'), 0o755);
  const run = (env: Record<string, string>, ...args: string[]) =>
    spawnSync('bash', [join(dir, 'setup.sh'), ...args], {
      env: { PATH: `${bin}:${process.env.PATH}`, HOME: dir, ...env },
      encoding: 'utf8',
      input: '',
      timeout: 30_000,
    });
  return {
    dir,
    run,
    env: () => readFileSync(join(dir, '.env'), 'utf8'),
    docker: () => (existsSync(join(dir, 'docker.log')) ? readFileSync(join(dir, 'docker.log'), 'utf8') : ''),
  };
}
const answers = {
  SETUP_CONSOLE_HOST: 'access.example.test',
  SETUP_APPS_DOMAIN: 'apps.example-apps.test',
  SETUP_ADMIN_EMAIL: 'admin@example.test',
  SETUP_ORG_NAME: 'Example Corp',
  SETUP_SAVED: 'yes',
};

describe('setup.sh', () => {
  it('writes a private .env with the answers, fresh secrets and the backup public key; shows the private key once', () => {
    const s = sandbox();
    const r = s.run(answers, '--build', '--no-start');
    expect(r.status, r.stdout + r.stderr).toBe(0);
    const env = s.env();
    expect(statSync(join(s.dir, '.env')).mode & 0o777).toBe(0o600);
    for (const [k, v] of Object.entries({
      CONSOLE_HOST: 'access.example.test',
      APPS_DOMAIN: 'apps.example-apps.test',
      ADMIN_EMAIL: 'admin@example.test',
      ACME_EMAIL: 'admin@example.test',
      ORG_NAME: "'Example Corp'",
      BACKUP_AGE_RECIPIENTS: 'age1pq1testpublickey',
    })) {
      expect(env).toContain(`\n${k}=${v}\n`);
    }
    const value = (k: string) => new RegExp(`^${k}=(.*)$`, 'm').exec(env)![1]!;
    expect(Buffer.from(value('DNB_ENCRYPTION_KEY'), 'base64')).toHaveLength(32);
    expect(value('POSTGRES_PASSWORD')).toMatch(/^[0-9a-f]{48}$/);
    expect(value('DNB_DB_PASSWORD')).toMatch(/^[0-9a-f]{48}$/);
    expect(value('POSTGRES_PASSWORD')).not.toBe(value('DNB_DB_PASSWORD'));
    expect(env).not.toContain('AGE-SECRET-KEY'); // the private key is never written here
    expect(r.stdout).toContain('AGE-SECRET-KEY-PQ-1TESTPRIVATEKEY');
    expect(r.stdout).toContain(`DNB_ENCRYPTION_KEY=${value('DNB_ENCRYPTION_KEY')}`);
    expect(s.docker()).toContain('compose build api backup gateway');
    expect(s.docker()).not.toContain('compose up');
    expect(s.run(answers, '--no-start').stderr).toMatch(/\.env exists already/); // never overwrites a set-up server
  });

  it("refuses names that can't work, and starts nothing without the two secrets confirmed", () => {
    for (const [k, v, why] of [
      ['SETUP_APPS_DOMAIN', 'x.access.example.test', /must not be the console's name/],
      ['SETUP_CONSOLE_HOST', 'https://access.example.test', /lowercase, no https/],
      ['SETUP_ADMIN_EMAIL', 'nobody', /email address/],
    ] as const) {
      const s = sandbox();
      const r = s.run({ ...answers, [k]: v }, '--no-start');
      expect(r.status, k).toBe(1);
      expect(r.stderr, k).toMatch(why);
      expect(existsSync(join(s.dir, '.env')), k).toBe(false);
    }
    const s = sandbox();
    const { SETUP_SAVED: _saved, ...unsaved } = answers;
    const r = s.run(unsaved);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/SETUP_SAVED=yes/);
    expect(s.docker()).not.toContain('compose up');
  });

  it('refuses to make new passwords for the database of an earlier installation', () => {
    const s = sandbox('  *"volume inspect dnb_pgdata"*) exit 0 ;;');
    const r = s.run(answers, '--no-start');
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/earlier installation.*Put its \.env back/);
    expect(existsSync(join(s.dir, '.env'))).toBe(false);
  });
  it('the variables of the release rehearsal are all it asks for', () => {
    const yml = readFileSync(new URL('../../.github/workflows/release.yml', import.meta.url), 'utf8');
    const line = /run: (cp -r infra\/single-server.*)/.exec(yml)![1]!;
    const env = Object.fromEntries([...line.matchAll(/\b(SETUP_\w+)=(\S+)/g)].map((m) => [m[1]!, m[2]!]));
    expect(Object.keys(env)).toContain('SETUP_CONSOLE_HOST');
    const s = sandbox();
    const r = s.run(env, '--no-start');
    expect(r.status, r.stdout + r.stderr).toBe(0);
  });
  it('stopped before the secrets are saved, it keeps .env and says how to go on; nothing made a volume', () => {
    const s = sandbox();
    const { SETUP_SAVED: _saved, ...unsaved } = answers;
    const r = s.run(unsaved);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/\.env is ready; start with: docker compose up -d/);
    expect(existsSync(join(s.dir, '.env'))).toBe(true);
    expect(s.docker()).toMatch(/^run --rm --network none ghcr\.io\/x\/dnb-backup:1 keygen$/m);
    expect(s.docker()).not.toMatch(/compose (run|up|create)/);
  });
  it('a download that fails leaves nothing half done: the next run starts again', () => {
    const s = sandbox('  *"compose pull"*) [ -e "$HOME/online" ] || exit 1 ;;');
    const r = s.run(answers, '--no-start');
    expect(r.status).toBe(1);
    expect(existsSync(join(s.dir, '.env'))).toBe(false);
    writeFileSync(join(s.dir, 'online'), '');
    expect(s.run(answers, '--no-start').status).toBe(0);
  });
  it('makes the files the containers read readable, also under a strict umask', () => {
    const s = sandbox();
    writeFileSync(join(s.dir, 'postgres-init.sh'), '#!/bin/sh', { mode: 0o700 });
    expect(s.run(answers, '--no-start').status).toBe(0);
    expect(statSync(join(s.dir, 'postgres-init.sh')).mode & 0o004).toBe(0o004);
  });

  it('downloads the published images unless asked to build', () => {
    const s = sandbox();
    expect(s.run(answers, '--no-start').status).toBe(0);
    expect(s.docker()).toContain('compose pull');
    expect(s.docker()).not.toContain('compose build');
  });

  it.each(['HUP', 'TERM'])(
    'a lost connection (%s) during the download leaves no .env: the next run begins again',
    async (signal) => {
      const s = sandbox('  *"compose pull"*) [ -e "$HOME/online" ] || sleep 1 ;;');
      const p = spawn('bash', [join(s.dir, 'setup.sh'), '--no-start'], {
        env: { PATH: `${join(s.dir, 'bin')}:${process.env.PATH}`, HOME: s.dir, ...answers },
        stdio: 'ignore',
      });
      const gone = new Promise((r) => {
        p.on('exit', r);
      });
      await vi.waitFor(() => expect(s.docker()).toContain('compose pull'), { timeout: 10_000 });
      p.kill(`SIG${signal}` as NodeJS.Signals);
      await gone;
      expect(existsSync(join(s.dir, '.env'))).toBe(false);
      writeFileSync(join(s.dir, 'online'), '');
      expect(s.run(answers, '--no-start').status).toBe(0);
    },
  );
  it('a start that fails says that the setup is complete and how to go on', () => {
    const s = sandbox('  *"compose up"*) echo "address already in use" >&2; exit 1 ;;');
    const r = s.run(answers);
    expect(r.status).toBe(1);
    expect(r.stderr).toMatch(/setup is complete.*docker compose up -d.*inviteUrl/s);
    expect(existsSync(join(s.dir, '.env'))).toBe(true);
  });
});
