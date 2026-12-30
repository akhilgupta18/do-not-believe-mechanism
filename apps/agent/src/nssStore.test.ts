import { afterAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'node:child_process';
import { createHash, createPrivateKey, X509Certificate } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { certify } from '../../../tests/helpers/certify.ts';
import {
  browserStores,
  defaultRunner,
  dropBrowserKey,
  friendlyName,
  installBrowserCert,
  makeBrowserKey,
  removeBrowserCert,
  type Runner,
} from './browserCert.ts';
import { fileKeyStore } from './keyStore.ts';

const work = mkdtempSync(join(process.env.DNB_TEST_NSS_TMP ?? tmpdir(), 'dnb-nss-'));
afterAll(() => rmSync(work, { recursive: true, force: true }));
const NICK = friendlyName('dev_1');
const ok = { status: 0, stdout: '', stderr: '' };
const no = (stderr: string) => ({ status: 255, stdout: '', stderr });
const body = (pem: string) => pem.replace(/-----[^-]+-----|\s/g, '');
const pointOf = (pem: string) =>
  createHash('sha1')
    .update(new X509Certificate(pem).publicKey.export({ type: 'spki', format: 'der' }).subarray(-65))
    .digest('hex');

/** `certutil`, as far as the agent uses it, with databases in memory. Key pairs are made beforehand: a runner can't wait. */
async function standIn(pairs: number) {
  const ready = await Promise.all(Array.from({ length: pairs }, () => fileKeyStore.newKey('browser')));
  const dbs = new Map<string, { keys: Set<string>; certs: { nick: string; pem: string }[] }>();
  const run: Runner = (cmd, args, input) => {
    if (cmd === 'mkdir') mkdirSync(args[1]!, { recursive: true });
    if (cmd !== 'certutil') return ok;
    const arg = (k: string) => (args.includes(k) ? args[args.indexOf(k) + 1]! : '');
    const path = arg('-d').slice(4);
    if (args[0] === '-N') {
      writeFileSync(join(path, 'cert9.db'), '');
      return ok;
    }
    if (args[0] === '-H') return { ...ok, status: 1 };
    const db = dbs.get(path) ?? { keys: new Set<string>(), certs: [] };
    dbs.set(path, db);
    const named = db.certs.filter((c) => c.nick === arg('-n'));
    switch (args[0]) {
      case '-R': {
        const k = ready.shift()!;
        const pub = createPrivateKey(k.ref).export({ format: 'jwk' }) as { x: string; y: string };
        const point = Buffer.concat([
          Buffer.from([4]),
          Buffer.from(pub.x, 'base64url'),
          Buffer.from(pub.y, 'base64url'),
        ]);
        db.keys.add(createHash('sha1').update(point).digest('hex'));
        return {
          ...ok,
          stdout: `\nCertificate request generated\n\n${k.csr.replace(/CERTIFICATE REQUEST/g, 'NEW CERTIFICATE REQUEST')}`,
        };
      }
      case '-A':
        if (!named.some((c) => body(c.pem) === body(String(input))))
          db.certs.unshift({ nick: arg('-n'), pem: String(input) });
        return ok;
      case '-K':
        return {
          ...ok,
          stdout: [...db.keys]
            .map((k, i) => `< ${i}> ec       ${k}   ${db.certs.find((c) => pointOf(c.pem) === k)?.nick ?? '(orphan)'}`)
            .join('\n'),
        };
      case '-L':
        if (!args.includes('-n')) return { ...ok, stdout: db.certs.map((c) => `${c.nick}   u,u,u`).join('\n') };
        return named.length ? { ...ok, stdout: named.map((c) => c.pem).join('\n') } : no('could not find certificate');
      case '-D':
      case '-F': {
        const id = arg('-k');
        if (id) return db.keys.delete(id) ? ok : no('could not find the key');
        const c = args[0] === '-F' ? named.find((x) => db.keys.has(pointOf(x.pem))) : named[0];
        if (!c) return no('could not find certificate');
        if (args[0] === '-F') db.keys.delete(pointOf(c.pem));
        db.certs.splice(db.certs.indexOf(c), 1);
        return ok;
      }
      default:
        return no(`not known: ${args[0]}`);
    }
  };
  return run;
}
/** The real one: here, or in a container (DNB_TEST_NSS_CONTAINER, with DNB_TEST_NSS_TMP at the same path in it). */
const container = process.env.DNB_TEST_NSS_CONTAINER;
const real: Runner = container
  ? (cmd, args, input) => {
      const who = ['-u', `${process.getuid!()}:${process.getgid!()}`];
      const r = spawnSync('docker', ['exec', '-i', ...who, container, cmd, ...args], {
        encoding: 'utf8',
        input: input ?? '',
      });
      return { status: r.status, stdout: r.stdout, stderr: r.stderr, error: r.error };
    }
  : defaultRunner;
const hasNss = process.platform === 'linux' && (!!container || !spawnSync('certutil', ['-H']).error);

const kinds: [string, () => Promise<Runner>][] = [['a stand-in', () => standIn(12)]];
if (hasNss) kinds.push(['the real certutil', async () => real]);
describe.skipIf(process.platform === 'win32').each(kinds)(
  'Linux: a key made in each browser database (%s)',
  (kind, runner) => {
    let n = 0;
    /** A person with Chrome and two Firefox profiles, and nothing else in their temporary folder. */
    const person = async (
      f: (p: { home: string; tmp: string; run: Runner; calls: string[][] }) => Promise<void>,
      firefox = 2,
    ) => {
      const home = join(work, `${kind.length}-${n++}`);
      const tmp = join(home, 'tmp');
      mkdirSync(join(home, '.config', 'google-chrome'), { recursive: true });
      mkdirSync(tmp);
      const base = await runner();
      for (let i = 0; i < firefox; i++) {
        const ff = join(home, '.mozilla', 'firefox', `p${i}.default`);
        mkdirSync(ff, { recursive: true });
        expect(base('certutil', ['-N', '-d', `sql:${ff}`, '--empty-password']).status).toBe(0);
      }
      const before = { HOME: process.env.HOME, TMPDIR: process.env.TMPDIR };
      Object.assign(process.env, { HOME: home, TMPDIR: tmp });
      const calls: string[][] = [];
      const run: Runner = (cmd, args, input) => {
        calls.push([cmd, ...args]);
        return base(cmd, args, input);
      };
      try {
        await f({ home, tmp, run, calls });
      } finally {
        for (const [k, v] of Object.entries(before)) {
          if (v === undefined) delete process.env[k];
          else process.env[k] = v;
        }
      }
    };
    const fresh = async (store: string, run: Runner) => {
      const made = makeBrowserKey({ store }, { run, os: 'linux' });
      expect(made, JSON.stringify(made)).toHaveProperty('csr');
      const { csr, keyName } = made as { csr: string; keyName: string };
      return { keyName, certPem: await certify(csr, 'dev_1'), store, deviceId: 'dev_1' };
    };
    const keys = (db: string, run: Runner) => run('certutil', ['-K', '-d', `sql:${db}`, '-f', '/dev/null']).stdout;
    const certs = (db: string, run: Runner) =>
      run('certutil', ['-L', '-d', `sql:${db}`, '-n', NICK, '-a']).stdout.match(
        /-----BEGIN[\s\S]*?END CERTIFICATE-----/g,
      ) ?? [];

    it('each with its own key; a renewal replaces it, never two; removed again. No file, no password, nothing secret on a command line', async () => {
      await person(async ({ home, tmp, run, calls }) => {
        const dbs = browserStores({}, { run, os: 'linux' }) as string[];
        expect(dbs).toHaveLength(3);
        expect(dbs[0]).toBe(join(home, '.local', 'share', 'pki', 'nssdb')); // made where a new Chrome looks
        const first = [];
        for (const db of dbs) {
          const c = await fresh(db, run);
          expect(c.keyName).toBe(pointOf(c.certPem));
          expect(installBrowserCert(c, { run, os: 'linux' })).toEqual([{ store: db, ok: true }]);
          first.push(c);
        }
        expect(new Set(first.map((c) => c.keyName)).size).toBe(3);
        for (const c of first) {
          const next = await fresh(c.store, run);
          expect(installBrowserCert({ ...next, previousCertPem: c.certPem }, { run, os: 'linux' })).toEqual([
            { store: c.store, ok: true },
          ]);
          expect(certs(c.store, run).map(body)).toEqual([body(next.certPem)]);
          expect(keys(c.store, run)).toContain(next.keyName);
          expect(keys(c.store, run)).not.toContain(c.keyName);
          // Once more, as after a try that was cut off.
          expect(installBrowserCert(next, { run, os: 'linux' })[0]!.ok).toBe(true);
          expect(certs(c.store, run)).toHaveLength(1);
        }
        expect(removeBrowserCert({ deviceId: 'dev_1' }, { run, os: 'linux' }).every((r) => r.ok)).toBe(true);
        for (const db of dbs) {
          expect(certs(db, run)).toEqual([]);
          expect(keys(db, run)).not.toMatch(/[0-9a-f]{40}/);
        }
        expect(readdirSync(tmp)).toEqual([]);
        const said = calls.map((c) => c.join(' ')).join('\n');
        expect(said).not.toMatch(/pk12util|PRIVATE|password (?!)|-w /);
        for (const c of calls.filter((x) => x[0] === 'certutil' && x[1] === '-R'))
          expect(c.join(' ')).toContain('sensitive,unextractable');
      });
    }, 120_000);

    it('a certificate for another key, or one that only seems to go in: refused, its key goes, and the earlier pair stays as it was', async () => {
      await person(async ({ home, run }) => {
        const db = join(home, '.mozilla', 'firefox', 'p0.default');
        const good = await fresh(db, run);
        expect(installBrowserCert(good, { run, os: 'linux' })[0]!.ok).toBe(true);
        const same = () => {
          expect(certs(db, run).map(body)).toEqual([body(good.certPem)]);
          expect(keys(db, run).match(/[0-9a-f]{40}/g)).toEqual([good.keyName]);
          expect(keys(db, run)).toContain(NICK);
        };
        const mine = await fresh(db, run);
        const others = await certify((await fileKeyStore.newKey('x')).csr, 'dev_1');
        expect(installBrowserCert({ ...mine, certPem: others }, { run, os: 'linux' })[0]).toMatchObject({
          ok: false,
          later: true,
          detail: expect.stringMatching(/not with its key, afterwards \(the previous certificate is still there\)/),
        });
        same();
        const next = await fresh(db, run);
        for (const [answer, why] of [
          [ok, /does not have it/],
          [no('certutil: disk full'), /disk full \(the previous certificate is still there\)/],
        ] as const) {
          const liar: Runner = (cmd, args, input) =>
            args[0] === '-A' && body(String(input)) === body(next.certPem) ? answer : run(cmd, args, input);
          const asked: string[] = [];
          const watched: Runner = (cmd, args, input) => {
            asked.push(args[0]!);
            return liar(cmd, args, input);
          };
          expect(installBrowserCert(next, { run: watched, os: 'linux' })[0]).toMatchObject({
            ok: false,
            later: true,
            detail: expect.stringMatching(why),
          });
          expect(asked, 'the earlier certificate is not even touched').not.toContain('-D');
          expect(asked.filter((a) => a === '-A')).toHaveLength(1);
          same();
        }
        // A key for which no certificate came.
        const lost = await fresh(db, run);
        dropBrowserKey(lost, { run, os: 'linux' });
        for (const keyName of ['', 'x', `${lost.keyName}0`, '-n'])
          dropBrowserKey({ keyName, store: db }, { run, os: 'linux' });
        same();
      }, 1);
    }, 120_000);
    it.runIf(kind !== 'a stand-in')(
      'a database with a primary password: said, and not tried again; the others get theirs',
      async () => {
        await person(async ({ home, run }) => {
          const db = join(home, '.mozilla', 'firefox', 'locked');
          mkdirSync(db, { recursive: true });
          writeFileSync(join(db, 'pw'), 'secret-1\n');
          expect(run('certutil', ['-N', '-d', `sql:${db}`, '-f', join(db, 'pw')]).status).toBe(0);
          const r = makeBrowserKey({ store: db }, { run, os: 'linux' });
          expect(r).toMatchObject({ store: db, ok: false, detail: expect.stringMatching(/password/i) });
          expect(r).not.toHaveProperty('later');
          expect(browserStores({}, { run, os: 'linux' })).toHaveLength(3);
        }, 1);
      },
      60_000,
    );
  },
);

describe.skipIf(process.platform === 'win32')('Linux: when there is nothing to put it into', () => {
  const home = join(work, 'nobody');
  const at = <T>(f: () => T): T => {
    const old = process.env.HOME;
    mkdirSync(home, { recursive: true });
    process.env.HOME = home;
    try {
      return f();
    } finally {
      process.env.HOME = old;
    }
  };
  it('no browser, no certutil, a database that cannot be made, or an answer that is none', () => {
    const fine: Runner = () => ok;
    const store = { ok: false, later: true };
    expect(at(() => browserStores({}, { run: fine, os: 'linux' }))).toMatchObject({
      ...store,
      detail: expect.stringMatching(/no Chrome, Chromium or Firefox/),
    });
    const gone: Runner = () => ({ status: null, stdout: '', stderr: '', error: new Error('ENOENT') });
    expect(at(() => browserStores({}, { run: gone, os: 'linux' }))).toMatchObject({
      ...store,
      detail: expect.stringMatching(/libnss3-tools/),
    });
    const db = join(home, 'x');
    expect(
      makeBrowserKey({ store: db }, { run: (c) => (c === 'mkdir' ? no('denied') : ok), os: 'linux' }),
    ).toMatchObject({ ...store, detail: expect.stringMatching(/cannot create .*denied/) });
    for (const stdout of [
      '',
      'nonsense',
      '-----BEGIN NEW CERTIFICATE REQUEST-----\nAAAA\n-----END NEW CERTIFICATE REQUEST-----',
    ])
      expect(makeBrowserKey({ store: db }, { run: () => ({ ...ok, stdout }), os: 'linux' })).toMatchObject({
        ok: false,
      });
    for (const os of ['darwin', 'win32']) expect(browserStores({}, { run: fine, os })).toBeUndefined();
    expect(makeBrowserKey({}, { run: fine, os: 'freebsd' })).toMatchObject({
      ok: false,
      detail: expect.stringMatching(/not supported/),
    });
  });
  it('removal reports what it could not remove', () => {
    const ff = join(home, '.mozilla', 'firefox', 'p.default');
    mkdirSync(ff, { recursive: true });
    writeFileSync(join(ff, 'cert9.db'), '');
    const run: Runner = (_c, a) =>
      a[0] === '-L' ? { ...ok, stdout: `${NICK}   u,u,u\n` } : no('SEC_ERROR_BAD_PASSWORD');
    expect(at(() => removeBrowserCert({ deviceId: 'dev_1' }, { run, os: 'linux' }))).toEqual([
      { store: ff, ok: false, detail: expect.stringMatching(/still installed/) },
    ]);
    expect(existsSync(ff)).toBe(true);
  });
});
