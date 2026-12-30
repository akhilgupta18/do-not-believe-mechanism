import { randomBytes } from 'node:crypto';
import { existsSync } from 'node:fs';
import { join } from 'node:path';
import type { Runner, StoreResult } from './browserCert.ts';
import { ensureNss, hasNss, removeNss, requestFrom } from './nssStore.ts';

/**
 * Linux, if asked for (`browser-cert --tpm`): the browsers' key in the security chip, where programs of the person can use it, but not
 * copy it. The package tpm2-pkcs11 stands between browsers and chip: its tool makes the key, and its library is registered in each
 * browser's database. All browsers of the person share this one key and its certificate.
 *
 * Without a PIN: a browser would ask for it at every start, and the person's other programs could read along. Versions before 1.9 always
 * want one. Browsers that run closed off (Snap, Flatpak) can't load the library; they get no key at all rather than one that can be copied.
 */
export const CHIP_STORE = 'TPM chip (Chrome, Firefox)';
const TOKEN = 'DoNotBelieve';
const MODULE = 'Do Not Believe TPM';
const sql = (db: string) => `sql:${db}`;
const closedOff = (db: string) => /\/snap\/|\/\.var\/app\//.test(db);
const LIBRARY = [
  '/usr/lib/x86_64-linux-gnu/pkcs11/libtpm2_pkcs11.so',
  '/usr/lib/aarch64-linux-gnu/pkcs11/libtpm2_pkcs11.so',
  '/usr/lib64/pkcs11/libtpm2_pkcs11.so',
  '/usr/lib/pkcs11/libtpm2_pkcs11.so',
];
const no = (detail: string, later = false): StoreResult => ({
  store: CHIP_STORE,
  ok: false,
  ...(later ? { later } : {}),
  detail: `${detail}. Without the chip: dnb-agent browser-cert --no-tpm`,
});
const why = (r: ReturnType<Runner>) =>
  (r.stderr || r.error?.message || r.stdout || `ended with ${r.status}`).trim().split('\n').pop()!.slice(0, 300);

interface Entry {
  id: string;
  key: string;
  label: string;
}
/** What is in our part of the chip's store. undefined: there is none. */
function entries(run: Runner): Entry[] | undefined {
  const r = run('tpm2_ptool', ['listobjects', `--label=${TOKEN}`]);
  if (r.status !== 0) return undefined;
  // A list in YAML, always of the same form: "- CKA_CLASS: …" starts an entry; the name stands below "CKA_ID:", after a dash.
  const found: Entry[] = [];
  for (const line of r.stdout.split('\n')) {
    if (line.startsWith('- ')) found.push({ id: '', key: '', label: '' });
    const now = found.at(-1);
    if (!now) continue;
    const at = line.indexOf(': ');
    const value = (at < 0 ? line.trim().slice(2) : line.slice(at + 2)).trim().replaceAll("'", '');
    const name = at < 0 ? '' : line.slice(0, at).trim();
    if (name === 'id') now.id = value;
    else if (name === 'CKA_LABEL') now.label = value;
    else if (line.trim().startsWith("- '") && at < 0) now.key = value;
  }
  return found.filter((e) => /^\d+$/.test(e.id) && /^[0-9a-f]+$/.test(e.key));
}
const drop = (run: Runner, which: (e: Entry) => boolean) => {
  for (const e of (entries(run) ?? []).filter(which)) run('tpm2_ptool', ['objdel', e.id]);
};
/** The tool writes the name as text, and shows that text in hex. */
const shown = (keyName: string) => Buffer.from(keyName).toString('hex');
const KEY_NAME = /^[0-9a-f]{40}$/;

/** What is missing before the chip can be used, or undefined. */
function missing(run: Runner, library: readonly string[]): string | undefined {
  const help = run('tpm2_ptool', ['init', '--help']);
  const packages =
    'libtpm2-pkcs11-1 and libtpm2-pkcs11-tools (Debian, Ubuntu) or tpm2-pkcs11 and tpm2-pkcs11-tools (Fedora)';
  if (help.status !== 0 || !library.some((f) => existsSync(f)) || run('modutil', ['-H']).error)
    return `it needs the packages ${packages}, and the tools of NSS`;
  if (!run('tpm2_ptool', ['config', '--help']).stdout.includes('empty-user-pin'))
    return 'the installed tpm2-pkcs11 is too old: it needs 1.9 or later';
  if (!process.env.TPM2_PKCS11_TCTI && run('test', ['-r', '/dev/tpmrm0', '-a', '-w', '/dev/tpmrm0']).status !== 0)
    return 'this person may not use the chip, or there is none: sudo usermod -aG tss <account>, and sign in again';
  return undefined;
}
/** Our part of the store, made once. */
function prepare(run: Runner): string | undefined {
  if (entries(run)) return undefined;
  const made = run('tpm2_ptool', ['init', '--transient-parent=tpm2-tools-ecc-default']);
  const pid = /^id: (\d+)\s*$/m.exec(made.stdout)?.[1];
  if (made.status !== 0 || !pid) return why(made);
  // The second password could only set the first one, which is empty: nobody needs it.
  const so = `--sopin=${randomBytes(16).toString('hex')}`;
  const r = run('tpm2_ptool', ['addtoken', `--pid=${pid}`, `--label=${TOKEN}`, so, '--userpin=']);
  return r.status === 0 ? undefined : why(r);
}
/** The library in a browser's database, unless the system has put it there for all. */
function register(run: Runner, db: string, library: readonly string[]): string | undefined {
  const listed = () => run('modutil', ['-dbdir', sql(db), '-list']).stdout;
  if (new RegExp(`token: ${TOKEN}\\s*$`, 'm').test(listed())) return undefined;
  const file = library.find((f) => existsSync(f))!;
  const r = run('modutil', ['-dbdir', sql(db), '-add', MODULE, '-libfile', file, '-force']);
  return r.status === 0 ? undefined : why(r);
}

/** → the request, and the name of the key. */
export function makeChipKey(
  run: Runner,
  dbs: string[],
  nick: string,
  library: readonly string[] = LIBRARY,
): { csr: string; keyName: string } | StoreResult {
  const lack = missing(run, library);
  if (lack) return no(lack, true);
  const [db] = dbs.filter((x) => !closedOff(x));
  if (!db) return no("this person's browsers run closed off (Snap, Flatpak) and can't use the chip");
  const problem = ensureNss(run, db) ?? prepare(run) ?? register(run, db, library);
  if (problem) return no(problem, true);
  const keyName = randomBytes(20).toString('hex');
  const r = run('tpm2_ptool', [
    'addkey',
    '--algorithm=ecc256',
    `--label=${TOKEN}`,
    `--key-label=${nick}`,
    `--id=${keyName}`,
    '--userpin=',
  ]);
  const made = r.status === 0 ? requestFrom(run, db, ['-h', TOKEN, '-k', shown(keyName)]) : r;
  if ('csr' in made) return { csr: made.csr, keyName };
  dropChipKey(run, keyName);
  return no(`the chip made no key: ${why(made)}`, true);
}
export function dropChipKey(run: Runner, keyName: string): void {
  if (KEY_NAME.test(keyName)) drop(run, (e) => e.key === shown(keyName));
}

/** The certificate for it, and the library in every browser. Only then the earlier keys go: in the chip, and those outside it. */
export function installChip(
  run: Runner,
  dbs: string[],
  i: { certPem: string; keyName: string; nick: string },
  library: readonly string[] = LIBRARY,
): StoreResult[] {
  if (!KEY_NAME.test(i.keyName)) return [no('there is no key in it for this certificate', true)];
  // Nothing secret, and written by the person: no right of ours follows a link of theirs.
  const made = run('mktemp', ['-t', 'dnb-XXXXXXXXXX']);
  const file = made.stdout.trim();
  const wrote = made.status === 0 && file.startsWith('/') ? run('tee', [file], i.certPem) : made;
  const r =
    wrote.status === 0
      ? run('tpm2_ptool', ['addcert', `--label=${TOKEN}`, `--key-id=${shown(i.keyName)}`, file])
      : wrote;
  if (file.startsWith('/')) run('rm', ['-f', file]);
  if (r.status !== 0) {
    dropChipKey(run, i.keyName);
    return [no(`the certificate did not go in: ${why(r)}`, true)];
  }
  const results = dbs.map((db): StoreResult => {
    if (closedOff(db))
      return { ...no("this browser runs closed off (Snap, Flatpak) and can't use the chip"), store: db };
    const problem = ensureNss(run, db) ?? register(run, db, library);
    if (problem) return { ...no(problem), store: db };
    const sees = run('certutil', ['-L', '-d', sql(db), '-h', TOKEN, '-f', '/dev/null']).stdout.includes(i.nick);
    return sees
      ? { store: db, ok: true }
      : { ...no('the browser does not see the certificate in the chip'), store: db };
  });
  if (!results.some((x) => x.ok)) {
    dropChipKey(run, i.keyName);
    return [no('no browser can use it', true), ...results];
  }
  drop(run, (e) => e.label === i.nick && e.key !== shown(i.keyName));
  for (const db of dbs)
    if (hasNss(run, db, i.nick)) {
      const gone = removeNss(run, db, i.nick);
      if (!gone.ok) results.push({ ...gone, detail: `the earlier key outside the chip is ${gone.detail}` });
    }
  return [
    { store: CHIP_STORE, ok: true, detail: 'start your browsers again to use it' },
    ...results.filter((x) => !x.ok),
  ];
}

/** Out of the chip again. undefined: there was nothing of this device. */
export function removeChip(run: Runner, home: string, dbs: string[], nick: string): StoreResult | undefined {
  // Asked only where there is a store: its tool would make one.
  const stores = ['/etc/tpm2_pkcs11', join(home, '.local', 'share', 'tpm2-pkcs11'), join(home, '.tpm2_pkcs11')];
  if (!stores.some((d) => existsSync(d))) return undefined;
  const mine = (e: Entry) => e.label === nick;
  if (!entries(run)?.some(mine)) return undefined;
  drop(run, mine);
  const left = entries(run) ?? [];
  if (left.some(mine)) return { store: CHIP_STORE, ok: false, detail: 'still in the chip' };
  if (!left.length) {
    for (const db of dbs)
      if (run('modutil', ['-dbdir', sql(db), '-list']).stdout.includes(MODULE))
        run('modutil', ['-dbdir', sql(db), '-delete', MODULE, '-force']);
    run('tpm2_ptool', ['rmtoken', `--label=${TOKEN}`]);
  }
  return { store: CHIP_STORE, ok: true };
}
