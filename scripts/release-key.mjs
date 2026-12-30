/**
 * The release signing key, and nothing else: only Node's own modules, so that no package ever runs next to the key.
 *   node scripts/release-key.mjs check                  does DNB_RELEASE_SIGNING_KEY belong to a key installations know?
 *   node scripts/release-key.mjs list <out>             signs releases/releases.json as it is here, with the time → dnb-releases.json
 *   node scripts/release-key.mjs sign <payload> <out>   signs what `scripts/releases.ts payload` wrote
 */
import { createPrivateKey, createPublicKey, sign, verify } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const die = (m) => {
  console.error(m);
  process.exit(1);
};
const lib = readFileSync(new URL('../apps/api/src/lib/releases.ts', import.meta.url), 'utf8');
const known = [.../RELEASE_KEYS = \[([^\]]*)\]/.exec(lib)[1].matchAll(/'([A-Za-z0-9+/=]{40,})'/g)].map((m) => m[1]);
const context = JSON.parse(`"${/const CONTEXT = '([^']+)'/.exec(lib)[1]}"`);

const pem = process.env.DNB_RELEASE_SIGNING_KEY ?? '';
if (!pem.includes('PRIVATE KEY'))
  die(
    'Set DNB_RELEASE_SIGNING_KEY to the release private key (PEM). On GitHub: repository settings → Environments → release.',
  );
const key = createPrivateKey(pem);
const publicKey = createPublicKey(key);
if (key.asymmetricKeyType !== 'ed25519') die('The release key must be an Ed25519 key.');
const allowed = process.env.DNB_RELEASE_TEST_KEY ? [...known, process.env.DNB_RELEASE_TEST_KEY] : known; // tests sign with a key of their own
if (!allowed.includes(publicKey.export({ format: 'der', type: 'spki' }).toString('base64')))
  die(
    'This private key does not belong to a public key in apps/api/src/lib/releases.ts: installations would refuse the file.',
  );

const [cmd, from, to] = process.argv.slice(2);
if (cmd === 'check') console.log('the key fits');
else if ((cmd === 'sign' && from && to) || (cmd === 'list' && from)) {
  const out = to ?? from;
  const payload =
    cmd === 'sign'
      ? readFileSync(from, 'utf8')
      : JSON.stringify({
          ...JSON.parse(readFileSync(new URL('../releases/releases.json', import.meta.url), 'utf8')),
          generatedAt: new Date().toISOString(),
        });
  JSON.parse(payload);
  const signature = sign(null, Buffer.from(context + payload), key);
  if (!verify(null, Buffer.from(context + payload), publicKey, signature)) die('The signature does not verify.');
  writeFileSync(out, `${JSON.stringify({ payload, signature: signature.toString('base64') }, null, 1)}\n`);
  console.log(`wrote ${out}`);
} else die('usage: release-key.mjs check | list <out> | sign <payload> <out>');
