// Checks for the device-agent tests on real Windows and macOS machines (plain Node; only `sign` needs the installed packages).
//   node tests/agent-os/check.mjs facts <dnb-agent> <windows|macos>   what the built agent reports, with its evidence
//   node tests/agent-os/check.mjs cert <state.json | ->                the browsers' certificate's SHA-1 fingerprint (hex, upper case)
//   node tests/agent-os/check.mjs field <name> <state.json | ->        one field of the state file (token, deviceId…)
//   node tests/agent-os/check.mjs sign <folder> [other]                 Windows: the certificate for the key asked for in <folder>
//   A state file only root can read: sudo cat <file> | node tests/agent-os/check.mjs cert -
import { spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';

const [what, ...args] = process.argv.slice(2);
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok   ' : 'FAIL '} ${name}${ok ? '' : `  ${detail}`}`);
  if (!ok) failures++;
};

if (what === 'sign') {
  const x509 = await import('@peculiar/x509');
  const alg = { name: 'ECDSA', namedCurve: 'P-256', hash: 'SHA-256' };
  const [dir, other] = args;
  const made = JSON.parse(readFileSync(`${dir}/request.json`, 'utf8'));
  const csr = new x509.Pkcs10CertificateRequest(readFileSync(`${dir}/reply`, 'utf8').trim());
  if (!(await csr.verify())) throw new Error('the request is not signed by its own key');
  const ca = await crypto.subtle.generateKey(alg, true, ['sign', 'verify']);
  const cert = await x509.X509CertificateGenerator.create({
    serialNumber: '0abc',
    subject: 'CN=dnb-test',
    issuer: 'CN=dnb-test-ca',
    notBefore: new Date(Date.now() - 60_000),
    notAfter: new Date(Date.now() + 86_400_000),
    signingAlgorithm: alg,
    publicKey: other ? ca.publicKey : await csr.publicKey.export(),
    signingKey: ca.privateKey,
  });
  const key = made.make ?? made.key;
  writeFileSync(
    `${dir}/request.json`,
    JSON.stringify({ key, cert: Buffer.from(cert.rawData).toString('base64'), label: 'dnb test', drop: [] }),
  );
  console.log(new X509Certificate(Buffer.from(cert.rawData)).fingerprint.replaceAll(':', ''));
} else if (what === 'facts') {
  const [exe, os] = args;
  const r = spawnSync(exe, ['facts'], { encoding: 'utf8', timeout: 120_000 });
  check('dnb-agent facts runs', r.status === 0, r.stderr);
  let f = {};
  try {
    f = JSON.parse(r.stdout);
  } catch {
    check('facts is JSON', false, r.stdout.slice(0, 500));
  }
  console.log(JSON.stringify(f, null, 2));
  check(`the OS is ${os}`, f.osType === os, f.osType);
  check('the OS version is a version number', /^\d+(\.\d+)+$/.test(String(f.osVersion)), f.osVersion);
  for (const k of ['diskEncrypted', 'edrRunning', 'firewallEnabled'])
    check(`${k} is a yes or no`, typeof f[k] === 'boolean', String(f[k]));
  check('the hostname is set', typeof f.hostname === 'string' && f.hostname.length > 0, f.hostname);
  // Every answer comes with what the agent saw; "unavailable" would mean the OS tool it relies on wasn't there.
  for (const k of ['os', 'disk', 'firewall', 'edr']) {
    const e = f.evidence?.[k];
    check(`evidence for ${k}`, typeof e === 'string' && e.length > 0 && !/unavailable|not found/i.test(e), e);
  }
  // Virtual machines may have none: reported, not failed.
  console.log(`note  serial number: ${f.serialNumber ?? '(none)'}`);
  // The deeper checks have Linux collectors only: elsewhere each one must say it couldn't be checked, never crash or pass.
  const all = spawnSync(exe, ['facts', '--all'], { encoding: 'utf8', timeout: 300_000 });
  let deep = {};
  try {
    deep = JSON.parse(all.stdout).health ?? {};
  } catch {
    /* reported below */
  }
  const answers = Object.entries(deep);
  check(
    'facts --all runs and answers the deeper checks',
    all.status === 0 && answers.length >= 6,
    all.stderr || all.stdout.slice(0, 300),
  );
  // "Not checked" is null with a reason. true, 0 or an empty list would read as "all is well".
  const unknown = (a) => Object.entries(a ?? {}).some(([x, v]) => x !== 'note' && v === null);
  const reason = (a) => typeof a?.note === 'string' && a.note.length > 0;
  // Linux really checks them: an answer, or the reason why there is none. Windows and macOS don't yet.
  if (process.platform === 'linux') {
    for (const [k, a] of answers)
      check(
        `${k} has an answer, or says why not`,
        !!a && typeof a === 'object' && Object.keys(a).some((x) => x !== 'note') && (!unknown(a) || reason(a)),
        JSON.stringify(a),
      );
    check(
      'something was really checked',
      answers.some(([, a]) => !unknown(a)),
      JSON.stringify(deep),
    );
  } else
    for (const [k, a] of answers)
      check(`${k} says that it was not checked`, unknown(a) && reason(a), JSON.stringify(a));
  console.log(`note  deeper checks: ${JSON.stringify(deep).slice(0, 600)}`);
} else if (what === 'cert' || what === 'field') {
  const s = JSON.parse(readFileSync(args.at(-1) === '-' ? 0 : args.at(-1), 'utf8'));
  if (what === 'field') {
    console.log(s[args[0]] ?? '');
    process.exit(0);
  }
  if (!s.browserCertPem) {
    console.error('no certificate in the state file');
    process.exit(1);
  }
  console.log(new X509Certificate(s.browserCertPem).fingerprint.replace(/:/g, '').toUpperCase());
  process.exit(0);
} else {
  console.error('usage: check.mjs facts <exe> <os> | cert <state.json|-> | field <name> <state.json|->');
  process.exit(2);
}

if (failures) {
  console.log(`${failures} check(s) failed`);
  process.exit(1);
}
