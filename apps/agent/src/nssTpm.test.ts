import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { certify } from '../../../tests/helpers/certify.ts';
import { defaultRunner, friendlyName, type Runner } from './browserCert.ts';
import { installNss, makeNssKey } from './nssStore.ts';
import { CHIP_STORE, dropChipKey, installChip, makeChipKey, removeChip } from './nssTpm.ts';

const NICK = friendlyName('dev_1');
const work = mkdtempSync(join(tmpdir(), 'dnb-chip-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));
const ok = { status: 0, stdout: '', stderr: '' };

describe.skipIf(process.platform === 'win32')(
  'Linux: what keeps the browsers from the chip is said, and no key is made elsewhere',
  () => {
    const library = [join(work, 'library.so')];
    const db = join(work, 'nssdb');
    beforeEach(() => {
      vi.stubEnv('TPM2_PKCS11_TCTI', '');
      writeFileSync(library[0]!, '');
      mkdirSync(db, { recursive: true });
      writeFileSync(join(db, 'cert9.db'), '');
    });
    afterEach(() => vi.unstubAllEnvs());
    /** Everything works, except what `but` answers. */
    const chip = (but: (cmd: string, args: string[]) => ReturnType<Runner> | undefined = () => undefined) => {
      const calls: string[] = [];
      const run: Runner = (cmd, args) => {
        calls.push([cmd, ...args].join(' '));
        const other = but(cmd, args);
        if (other) return other;
        if (args[0] === 'config') return { ...ok, stdout: "valid keys are: 'empty-user-pin'" };
        if (args[0] === 'init') return { ...ok, stdout: 'action: Created\nid: 3\n' };
        return ok;
      };
      return { run, calls };
    };
    const failed = { status: 1, stdout: '', stderr: 'first line\nno luck' };
    it.each([
      [
        'no packages',
        (c: string) => (c === 'tpm2_ptool' ? { ...failed, status: 127 } : undefined),
        /libtpm2-pkcs11-tools/,
      ],
      ['an old module', (_c: string, a: string[]) => (a[0] === 'config' ? ok : undefined), /1\.9 or later/],
      ['no right to use the chip', (c: string) => (c === 'test' ? failed : undefined), /usermod -aG tss/],
      [
        'the chip makes no store',
        (_c: string, a: string[]) => (a[0] === 'listobjects' || a[0] === 'addtoken' ? failed : undefined),
        /no luck/,
      ],
      [
        'the chip makes no key',
        (_c: string, a: string[]) => (a[0] === 'addkey' ? failed : undefined),
        /made no key: no luck/,
      ],
      [
        'no request comes back',
        (c: string) => (c === 'certutil' ? { ...ok, stdout: 'nothing' } : undefined),
        /made no key/,
      ],
    ] as const)('%s', (_what, but, says) => {
      const { run, calls } = chip(but);
      const r = makeChipKey(run, [db], NICK, library);
      expect(r).toMatchObject({ store: CHIP_STORE, ok: false, later: true, detail: expect.stringMatching(says) });
      expect((r as { detail: string }).detail).toContain('--no-tpm');
      // Never a key in the browser's own database.
      expect(calls.filter((c) => /certutil .*-k ec/.test(c))).toEqual([]);
    });
    it('no library; or only browsers that run closed off', () => {
      expect(makeChipKey(chip().run, [db], NICK, [join(work, 'none.so')])).toMatchObject({ ok: false, later: true });
      const closed = ['/home/a/snap/firefox/common/.mozilla/firefox/x', '/home/a/.var/app/org.mozilla.firefox/x'];
      const r = makeChipKey(chip().run, closed, NICK, library);
      expect(r).toMatchObject({ ok: false, detail: expect.stringMatching(/closed off/) });
      expect(r).not.toHaveProperty('later');
    });
    it('a damaged name of a key reaches no command', () => {
      const { run, calls } = chip();
      for (const bad of ['', '--path=/', 'a'.repeat(39), 'A'.repeat(40)]) {
        dropChipKey(run, bad);
        expect(installChip(run, [db], { certPem: '', keyName: bad, nick: NICK }, library)[0]!.ok).toBe(false);
      }
      expect(calls).toEqual([]);
    });
  },
);

/**
 * The real module, tool and databases, with a software TPM behind the resource manager (as the kernel has one for a real chip):
 * TPM2_PKCS11_TCTI=tabrmd:bus_type=session DNB_TEST_CHIP=1. See .github/workflows/ci.yml.
 */
describe.skipIf(!process.env.DNB_TEST_CHIP)("Linux: the browsers' key in a (software) TPM", () => {
  const home = process.env.HOME!;
  const dbs = [join(home, '.pki', 'nssdb'), join(home, '.mozilla', 'firefox', 'a.default')];
  const closed = join(home, 'snap', 'firefox', 'common', '.mozilla', 'firefox', 'b.default');
  const run = defaultRunner;
  const sql = (db: string) => `sql:${db}`;
  const has = (db: string) =>
    run('certutil', ['-L', '-d', sql(db), '-h', 'all', '-f', '/dev/null'])
      .stdout.split('\n')
      .filter((l) => l.includes(NICK));
  const keysIn = (db: string) =>
    run('certutil', ['-K', '-d', sql(db), '-f', '/dev/null'])
      .stdout.split('\n')
      .filter((l) => /^<\s*\d+>/.test(l));
  const put = async (all = dbs) => {
    const made = makeChipKey(run, all, NICK);
    if (!('csr' in made)) throw new Error(made.detail);
    const certPem = await certify(made.csr);
    return { ...made, certPem, results: installChip(run, all, { certPem, keyName: made.keyName, nick: NICK }) };
  };
  it('goes into every browser at once, a renewal replaces it, and everything goes out again', async () => {
    // Before: a key in one browser's own database, as without --tpm.
    const soft = makeNssKey(run, dbs[0]!) as { csr: string; keyName: string };
    expect(installNss(run, dbs[0]!, { certPem: await certify(soft.csr), keyName: soft.keyName, nick: NICK }).ok).toBe(
      true,
    );
    expect(keysIn(dbs[0]!)).toHaveLength(1);

    const first = await put();
    expect(first.results).toEqual([{ store: CHIP_STORE, ok: true, detail: expect.any(String) }]);
    for (const db of dbs) {
      expect(has(db), db).toEqual([expect.stringMatching(/^DoNotBelieve:.*u,u,u\s*$/)]);
      expect(keysIn(db).filter((l) => l.includes('NSS Certificate DB') || l.includes(soft.keyName))).toEqual([]);
    }
    const second = await put();
    expect(second.results[0]!.ok).toBe(true);
    expect(second.keyName).not.toBe(first.keyName);
    const objects = run('tpm2_ptool', ['listobjects', '--label=DoNotBelieve']).stdout;
    expect(objects).toContain(Buffer.from(second.keyName).toString('hex'));
    expect(objects).not.toContain(Buffer.from(first.keyName).toString('hex'));
    for (const db of dbs) expect(has(db), db).toHaveLength(1);
    expect(readdirSync(tmpdir()).filter((f) => /^dnb-[A-Za-z0-9]{10}$/.test(f))).toEqual([]);

    // A key whose certificate never came.
    const alone = makeChipKey(run, dbs, NICK) as { keyName: string };
    dropChipKey(run, alone.keyName);
    expect(run('tpm2_ptool', ['listobjects', '--label=DoNotBelieve']).stdout).not.toContain(
      Buffer.from(alone.keyName).toString('hex'),
    );

    // The private half: only the chip can read it.
    const out = run('pk12util', [
      '-o',
      join(home, 'out.p12'),
      '-n',
      `DoNotBelieve:${NICK}`,
      '-d',
      sql(dbs[0]!),
      '-W',
      'x',
      '-K',
      '',
    ]);
    expect(out.status).not.toBe(0);

    expect(removeChip(run, home, dbs, NICK)).toEqual({ store: CHIP_STORE, ok: true });
    for (const db of dbs) {
      expect(has(db), db).toEqual([]);
      expect(run('modutil', ['-dbdir', sql(db), '-list']).stdout).not.toContain('Do Not Believe TPM');
    }
    expect(removeChip(run, home, dbs, NICK)).toBeUndefined();
  }, 120_000);
  it('a browser that runs closed off gets none, and is named', async () => {
    mkdirSync(closed, { recursive: true });
    const r = await put([...dbs, closed]);
    expect(r.results.map((x) => [x.store, x.ok])).toEqual([
      [CHIP_STORE, true],
      [closed, false],
    ]);
    expect(keysIn(closed)).toEqual([]);
    removeChip(run, home, dbs, NICK);
  }, 120_000);
  it('a browser signs in with it, without being asked for a PIN', async () => {
    const chrome = process.env.DNB_TEST_CHROME;
    if (!chrome) return console.log('note  no DNB_TEST_CHROME: not tried with a browser');
    const r = await put();
    const sh = (script: string) => spawnSync('bash', ['-c', script], { cwd: home, encoding: 'utf8', timeout: 60_000 });
    const page =
      sh(`openssl req -x509 -newkey rsa:2048 -nodes -keyout s.key -out s.pem -subj /CN=localhost -days 2 2>/dev/null
openssl s_server -accept 9443 -cert s.pem -key s.key -Verify 1 -www >/dev/null 2>&1 & P=$!; sleep 1
timeout 40 '${chrome}' --headless=new --no-sandbox --disable-gpu --user-data-dir="$HOME/prof" --ignore-certificate-errors --dump-dom https://localhost:9443/ 2>/dev/null; kill $P`);
    expect(page.stdout).toContain('Client certificate');
    const theirs = /-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/.exec(page.stdout)?.[0];
    if (theirs) expect(new X509Certificate(theirs).fingerprint256).toBe(new X509Certificate(r.certPem).fingerprint256);
    removeChip(run, home, dbs, NICK);
  }, 120_000);
});
