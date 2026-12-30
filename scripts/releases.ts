/**
 * The release file (what installations are told about versions and vulnerabilities). Signed by scripts/release-key.mjs, which
 * runs without any package: the signing key never is where other people's code runs.
 *   node --import tsx scripts/releases.ts keygen <new private key file>   once; prints the public key for apps/api/src/lib/releases.ts
 *   node --import tsx scripts/releases.ts payload <out file>              releases/releases.json, checked → what gets signed
 *   node --import tsx scripts/releases.ts check <version>                 is this version listed?
 *   node --import tsx scripts/releases.ts notes <version>                 its notes, for the release page
 */
import { generateKeyPairSync } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { sourceSchema } from '../apps/api/src/lib/releases.ts';

const [cmd, arg] = process.argv.slice(2);
const source = () =>
  sourceSchema.parse(JSON.parse(readFileSync(new URL('../releases/releases.json', import.meta.url), 'utf8')));
const die = (m: string): never => {
  console.error(m);
  process.exit(1);
};
const find = (v: string) =>
  source().releases.find((r) => r.version === v) ??
  die(`releases/releases.json has no entry for ${v}. Add it with the date and the notes.`);

if (cmd === 'keygen' && arg) {
  const k = generateKeyPairSync('ed25519');
  mkdirSync(dirname(arg), { recursive: true, mode: 0o700 });
  writeFileSync(arg, k.privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600, flag: 'wx' }); // never overwrites a key
  console.log(k.publicKey.export({ format: 'der', type: 'spki' }).toString('base64'));
} else if (cmd === 'payload' && arg) {
  writeFileSync(arg, JSON.stringify({ ...source(), generatedAt: new Date().toISOString() }));
  console.log(`wrote ${arg}`);
} else if (cmd === 'check' && arg) {
  find(arg);
  console.log(`${arg} is listed`);
} else if (cmd === 'notes' && arg)
  console.log(
    find(arg)!
      .notes.map((n) => `- ${n}`)
      .join('\n'),
  );
else die('usage: releases.ts keygen <file> | payload <out> | check <version> | notes <version>');
