import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { Runner, StoreResult } from './browserCert.ts';

/**
 * Linux: the key for a browser is made inside that browser's own certificate database (NSS: Chrome, Chromium, each Firefox profile), with
 * `certutil`, as the person. Out come only a certificate request, and in goes only the certificate, both through a pipe: there is no file
 * of ours with a key, and no password. Each database has a key of its own.
 *
 * What this doesn't do: keep programs of the same person away from it. The database has no password (browsers would ask for it at every
 * start), and although the key is marked as not extractable, NSS' own tools don't keep to that (docs/threat-model.md, R39).
 */
const sql = (db: string) => `sql:${db}`;
/** Only more chance on top: NSS takes its own from the kernel. Without a file it would ask a person to type. Everybody may read this one. */
const NOISE = '/proc/sys/kernel/random/uuid';
/** Instead of a file with the (empty) password. */
const EMPTY = ['-f', '/dev/null'];
/** A public key on P-256 (SubjectPublicKeyInfo), up to the point itself. */
const P256 = Buffer.from('3059301306072a8648ce3d020106082a8648ce3d030107034200', 'hex');

const bodies = (pem: string, what = 'CERTIFICATE') =>
  [...pem.matchAll(new RegExp(`-----BEGIN ${what}-----([\\s\\S]*?)-----END ${what}-----`, 'g'))].map((m) =>
    m[1]!.replace(/\s+/g, ''),
  );
const lastLine = (r: ReturnType<Runner>) =>
  (r.stderr || r.error?.message || r.stdout).trim().split('\n').pop() || `ended with ${r.status}`;
/** A primary password: only the person has it, so trying again is no use. */
const failed = (db: string, r: ReturnType<Runner>): StoreResult => ({
  store: db,
  ok: false,
  ...(/password|SEC_ERROR_(BAD_PASSWORD|TOKEN_NOT_LOGGED_IN)/i.test(`${r.stderr}${r.stdout}`) ? {} : { later: true }),
  detail: lastLine(r),
});

export function noNssTools(run: Runner): StoreResult | undefined {
  // As root the command is started through runuser, which says 127 for "not found".
  const there = run('certutil', ['-H']);
  if (!there.error && there.status !== 127) return undefined;
  const detail = 'certutil not found: install libnss3-tools (Debian, Ubuntu) or nss-tools (Fedora, RHEL)';
  return { store: 'NSS (Chrome, Firefox)', ok: false, later: true, detail };
}

/** The keys in the database, by the names that NSS gives them. */
const keyNames = (run: Runner, db: string) =>
  new Set(run('certutil', ['-K', '-d', sql(db), ...EMPTY]).stdout.match(/\b[0-9a-f]{40}\b/g) ?? []);

/** The database, made if it isn't there. → what went wrong. */
export function ensureNss(run: Runner, db: string): string | undefined {
  if (existsSync(join(db, 'cert9.db'))) return undefined;
  const made = run('mkdir', ['-p', db]);
  const init = made.status === 0 ? run('certutil', ['-N', '-d', sql(db), '--empty-password']) : made;
  return init.status === 0 ? undefined : `cannot create the NSS database: ${init.stderr.trim()}`;
}
/** A certificate request signed by this key. */
export function requestFrom(run: Runner, db: string, key: string[]): { csr: string } | ReturnType<Runner> {
  const r = run('certutil', ['-R', '-d', sql(db), '-s', 'CN=browser', ...key, '-Z', 'SHA256', ...EMPTY, '-a']);
  const [b64] = bodies(r.stdout, '(?:NEW )?CERTIFICATE REQUEST');
  const der = Buffer.from(b64 ?? '', 'base64');
  if (r.status !== 0 || !der.includes(P256)) return r;
  const text = der
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n');
  return { csr: `-----BEGIN CERTIFICATE REQUEST-----\n${text}\n-----END CERTIFICATE REQUEST-----\n` };
}
export const hasNss = (run: Runner, db: string, nick: string) =>
  existsSync(join(db, 'cert9.db')) && run('certutil', ['-L', '-d', sql(db)]).stdout.includes(nick);

/** → the request, and the name of the key: the one that wasn't there before. */
export function makeNssKey(run: Runner, db: string): { csr: string; keyName: string } | StoreResult {
  const problem = ensureNss(run, db);
  if (problem) return { store: db, ok: false, later: true, detail: problem };
  const kind = ['-k', 'ec', '-q', 'nistp256', '--keyAttrFlags', 'token,private,sensitive,unextractable'];
  const before = keyNames(run, db);
  const r = requestFrom(run, db, [...kind, '-z', NOISE]);
  if (!('csr' in r)) return failed(db, r);
  const [keyName, ...more] = [...keyNames(run, db)].filter((k) => !before.has(k));
  if (!keyName || more.length)
    return { store: db, ok: false, later: true, detail: 'the new key could not be told from others in the database' };
  return { csr: r.csr, keyName };
}
export function dropNssKey(run: Runner, db: string, keyName: string): void {
  if (/^[0-9a-f]{40}$/.test(keyName)) run('certutil', ['-F', '-d', sql(db), '-k', keyName, ...EMPTY]);
}

const MANY = 20;
/** The certificate for a key that is there. Beside the earlier one first: a browser must not end up with neither. */
export function installNss(
  run: Runner,
  db: string,
  i: { certPem: string; keyName: string; nick: string },
): StoreResult {
  const d = ['-d', sql(db)];
  const certs = () => bodies(run('certutil', ['-L', ...d, '-n', i.nick, '-a']).stdout);
  /** The keys that have a certificate of this name: certutil says so only if the two belong together. */
  const keys = () =>
    run('certutil', ['-K', ...d, ...EMPTY])
      .stdout.split('\n')
      .filter((l) => l.includes(i.nick))
      .flatMap((l) => /\b[0-9a-f]{40}\b/.exec(l)?.[0] ?? []);
  const add = (pem: string) => run('certutil', ['-A', ...d, '-n', i.nick, '-t', ',,', '-a', ...EMPTY], pem);
  /** The certificates only; their keys stay. */
  const clear = () => {
    for (let n = 0; n < MANY && run('certutil', ['-D', ...d, '-n', i.nick, ...EMPTY]).status === 0; n++) {
      /* one less */
    }
  };
  const [mine] = bodies(i.certPem);
  const isIn = () => certs().includes(mine!) && keys().includes(i.keyName);

  const before = certs();
  const r = add(i.certPem);
  if (!isIn()) {
    // As it was: the key goes, and the certificate, if it got in without one. Otherwise nothing is touched: the disk may be full.
    const alone = certs().includes(mine!) && !before.includes(mine!);
    dropNssKey(run, db, i.keyName);
    if (alone) clear();
    for (const b of alone ? before : [])
      add(`-----BEGIN CERTIFICATE-----\n${b.match(/.{1,64}/g)!.join('\n')}\n-----END CERTIFICATE-----\n`);
    const kept = before.length && keys().length ? ' (the previous certificate is still there)' : '';
    if (r.status !== 0) {
      const f = failed(db, r);
      return { ...f, detail: `${f.detail}${kept}` };
    }
    const detail = `the database does not have it, or not with its key, afterwards${kept}`;
    return { store: db, ok: false, later: true, detail };
  }
  const earlier = keys().filter((k) => k !== i.keyName);
  if (earlier.length || certs().length > 1) {
    for (const k of earlier) dropNssKey(run, db, k);
    clear();
    const again = add(i.certPem);
    if (!isIn()) return { ...failed(db, again), later: true };
  }
  return { store: db, ok: true };
}

/** All certificates of this name, with their keys. */
export function removeNss(run: Runner, db: string, nick: string): StoreResult {
  const d = ['-d', sql(db)];
  let n = 0;
  while (n < MANY && run('certutil', ['-F', ...d, '-n', nick, ...EMPTY]).status === 0) n++;
  // One whose key is gone already.
  for (let k = 0; k < MANY && run('certutil', ['-D', ...d, '-n', nick, ...EMPTY]).status === 0; k++) n++;
  // Report what is really there afterwards (a primary password, for one, makes the delete fail).
  const detail = 'still installed: remove it in the browser settings (the database may have a primary password)';
  return run('certutil', ['-L', ...d]).stdout.includes(nick)
    ? { store: db, ok: false, detail }
    : { store: db, ok: true, detail: `${n} removed` };
}
