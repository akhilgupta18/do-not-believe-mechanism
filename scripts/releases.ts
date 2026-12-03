/**
 * The signed release file (docs/install.md, "For maintainers"):
 *   node --import tsx scripts/releases.ts keygen <new private key file>   once; prints the public key for apps/api/src/lib/releases.ts
 *   node --import tsx scripts/releases.ts sign <out file>                 releases/releases.json → dnb-releases.json; key from DNB_RELEASE_SIGNING_KEY
 *   node --import tsx scripts/releases.ts check <version>                 is this version listed, and does the key fit?
 *   node --import tsx scripts/releases.ts notes <version>                 its notes, for the release page
 */
import { createPrivateKey, createPublicKey, generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { openReleases, RELEASE_KEYS, signReleases, sourceSchema } from '../apps/api/src/lib/releases.ts';

const [cmd, arg] = process.argv.slice(2);
const source = () => sourceSchema.parse(JSON.parse(readFileSync(new URL('../releases/releases.json', import.meta.url), 'utf8')));
const der = (k: ReturnType<typeof createPublicKey>) => k.export({ format: 'der', type: 'spki' }).toString('base64');
const die = (m: string): never => { console.error(m); process.exit(1); };
function key() {
  const pem = process.env.DNB_RELEASE_SIGNING_KEY ?? '';
  if (!pem.includes('PRIVATE KEY')) die('Set DNB_RELEASE_SIGNING_KEY to the release private key (PEM). On GitHub: repository settings → Environments → release.');
  const k = createPrivateKey(pem);
  if (!RELEASE_KEYS.includes(der(createPublicKey(k)))) die('This private key does not belong to a public key in apps/api/src/lib/releases.ts: installations would refuse the file.');
  return k;
}
const find = (v: string) => source().releases.find((r) => r.version === v) ?? die(`releases/releases.json has no entry for ${v}. Add it with the date and the notes.`);

if (cmd === 'keygen' && arg) {
  const k = generateKeyPairSync('ed25519'); mkdirSync(dirname(arg), { recursive: true, mode: 0o700 });
  writeFileSync(arg, k.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600, flag: 'wx' });   // never overwrites a key
  console.log(der(k.publicKey));
} else if (cmd === 'sign' && arg) {
  const file = signReleases(source(), key()); openReleases(file); writeFileSync(arg, file); console.log(`wrote ${arg}`);
} else if (cmd === 'check' && arg) { find(arg); key(); console.log(`${arg} is listed and the key fits`); } else if (cmd === 'notes' && arg) console.log(find(arg)!.notes.map((n) => `- ${n}`).join('\n'));
else die('usage: releases.ts keygen <file> | sign <out> | check <version> | notes <version>');
