/**
 * infra/backup/dnb-backup.sh when it is stopped or killed in the middle: the dump is unencrypted until `age` has run, so it must
 * never stay. The programs are stand-ins here (scripts on PATH); the real ones run in scripts/backup-drill.sh.
 */
import { expect, it, vi } from 'vitest';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { tempDir } from '../helpers/tmp.ts';

function sandbox(dump: string) {
  const dir = tempDir('dnb-backup-');
  const bin = join(dir, 'bin');
  const work = join(dir, 'work');
  const out = join(dir, 'out');
  for (const d of [bin, work, out]) mkdirSync(d);
  const tool = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`);
    chmodSync(join(bin, name), 0o755);
  };
  tool('psql', 'case "$*" in *server_version_num*) echo 160004 ;; esac');
  tool(
    'pg_dump',
    `case "$*" in *--version*) echo "pg_dump (PostgreSQL) 16.4"; exit ;; esac\nwhile [ "$1" != -f ]; do shift; done\necho PLAIN > "$2"\n${dump}`,
  );
  tool('pg_restore', 'exit 0');
  tool('age', 'while [ "$1" != -o ]; do shift; done; echo SEALED > "$2"');
  const script = join(dir, 'dnb-backup.sh');
  writeFileSync(
    script,
    readFileSync(join(import.meta.dirname, '../../infra/backup/dnb-backup.sh'), 'utf8').replace(
      '/usr/local/bin/pg_dump',
      join(bin, 'pg_dump'),
    ),
  );
  const env = {
    PATH: `${bin}:${process.env.PATH}`,
    TMPDIR: work,
    DNB_BACKUP_DIR: out,
    DNB_BACKUP_AGE_RECIPIENTS: 'age1test',
  };
  return {
    env,
    script,
    work,
    out,
    left: () => readdirSync(work).filter((f) => f !== 'dnb-backup.lock'),
    run: (more: Record<string, string> = {}) =>
      spawnSync('sh', [script, 'backup'], { env: { ...env, ...more }, encoding: 'utf8', timeout: 20_000 }),
  };
}
const running = async (s: ReturnType<typeof sandbox>, signal: NodeJS.Signals) => {
  const p = spawn('sh', [s.script, 'backup'], { env: s.env, stdio: 'ignore', detached: true });
  const gone = new Promise((r) => {
    p.on('exit', r);
  });
  await vi.waitFor(
    () => {
      const d = s.left()[0];
      expect(d && existsSync(join(s.work, d, 'db.dump'))).toBe(true);
    },
    { timeout: 10_000 },
  );
  const at = Date.now();
  if (signal === 'SIGKILL') process.kill(-p.pid!, signal);
  else p.kill(signal); // a container that is killed takes every process with it
  await gone;
  return Date.now() - at;
};

it('stopped while the database is dumped: ends at once and takes the plain dump with it', async () => {
  const s = sandbox('sleep 5');
  expect(await running(s, 'SIGTERM')).toBeLessThan(3000);
  expect(s.left()).toEqual([]);
}, 20_000);
it('killed: the next backup takes the plain dump away', async () => {
  const s = sandbox('[ -e "$DNB_FAST" ] || sleep 3');
  await running(s, 'SIGKILL');
  expect(s.left()).toHaveLength(1);
  const r = s.run({ DNB_FAST: s.out });
  expect(r.status, r.stderr).toBe(0);
  expect(s.left()).toEqual([]);
  expect(readdirSync(s.out)).toHaveLength(1);
  expect(readFileSync(join(s.out, readdirSync(s.out)[0]!), 'utf8')).toBe('SEALED\n');
}, 30_000);
it('a failed dump is reported with its reason; a private key among the settings is never printed', () => {
  const s = sandbox('echo "disk full" >&2; exit 1');
  const r = s.run();
  expect(r.status).toBe(1);
  expect(r.stderr).toMatch(/backup FAILED: disk full/);
  expect(s.left()).toEqual([]);
  const k = s.run({ DNB_BACKUP_AGE_RECIPIENTS: 'AGE-SECRET-KEY-1SECRET' });
  expect(k.status).toBe(1);
  expect(k.stderr).toMatch(/PRIVATE key/);
  expect(k.stderr).not.toContain('1SECRET');
});
it('the bucket refuses every upload: the new local copy stays, the old ones go all the same', () => {
  const s = sandbox('');
  writeFileSync(join(s.env.PATH.split(':')[0]!, 'rclone'), '#!/bin/sh\necho AccessDenied >&2; exit 1\n');
  chmodSync(join(s.env.PATH.split(':')[0]!, 'rclone'), 0o755);
  for (let d = 10; d < 28; d++)
    for (let t = 2; t < 8; t++) writeFileSync(join(s.out, `dnb-202511${d}T0${t}3000Z.dump.age`), 'x');
  const before = readdirSync(s.out).length;
  const r = s.run({ DNB_BACKUP_S3_BUCKET: 'b' });
  expect(r.status).toBe(1);
  expect(r.stderr).toMatch(/upload to bucket b failed/);
  const left = readdirSync(s.out);
  expect(before).toBe(108);
  expect(left.length).toBeLessThan(15);
  expect(
    left.some((f) => !f.startsWith('dnb-202511')),
    'the new one',
  ).toBe(true);
});
