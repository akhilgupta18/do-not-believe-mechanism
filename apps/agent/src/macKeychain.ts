import { createPublicKey, randomBytes, verify } from 'node:crypto';
import type { Runner } from './browserCert.ts';
import { bits, ctx0, int, oid, seq, set, utf8 } from './der.ts';

/**
 * macOS: the key for the browsers is made in the person's keychain and can't be taken out of it. Not with a file: Apple's import reads a
 * private key only if it is encrypted with 3DES or RC2 and SHA-1 (apple-oss-distributions/Security, pkcs12Utils.cpp), and then the key
 * would have been outside for a moment. macOS has no command for this, but its script language, part of every Mac, can ask the keychain.
 *
 * kSecAttrAccess, the list of who may use the key, is "acls" (Security, SecItemConstants.c; "accc" is another one, kSecAttrAccessControl).
 * "Not extractable" and who may use the key count only beside kSecPrivateKeyAttrs, not in it: macOS ignores them there without a word.
 * So the script looks afterwards, and a key that could be taken out is deleted again.
 *
 * osascript is among those who may use the key without asking: it signs the request. So may any script of this person, then, on this
 * computer (docs/threat-model.md, R39).
 */
const FUNCTIONS = `
ObjC.import('Foundation'); ObjC.import('Security');
const bind = (name, result, ...args) => ObjC.bindFunction(name, [result, args]);
bind('SecKeychainOpen', 'int', 'char *', 'id *');
bind('SecKeychainSetUserInteractionAllowed', 'int', 'bool');
bind('SecTrustedApplicationCreateFromPath', 'int', 'char *', 'id *');
bind('SecAccessCreate', 'int', 'id', 'id', 'id *');
bind('SecKeyCreateRandomKey', 'id', 'id', 'id *');
bind('SecKeyCopyPublicKey', 'id', 'id');
bind('SecKeyCopyExternalRepresentation', 'id', 'id', 'id *');
bind('SecKeyCopyAttributes', 'id', 'id');
bind('SecKeyCreateSignature', 'id', 'id', 'id', 'id', 'id *');
bind('SecItemDelete', 'int', 'id');
const ok = (what, code) => { if (code !== 0) throw new Error(what + ' ' + code); };
const none = (x) => x === undefined || x === null || (typeof x.isNil === 'function' && x.isNil());
const need = (what, x, err) => {
  if (none(x)) throw new Error(what + ' ' + (none(err[0]) ? '' : ObjC.unwrap(err[0].description)));
  return x;
};
const dict = (o) => { const d = $.NSMutableDictionary.alloc.init; for (const k in o) d.setObjectForKey(o[k], $(k)); return d; };
const yes = $.NSNumber.numberWithBool(true), no = $.NSNumber.numberWithBool(false);
const open = (path) => { const k = Ref(); ok('open', $.SecKeychainOpen(path, k)); return k[0]; };
const drop = (keychain, label) =>
  $.SecItemDelete(dict({ class: $('keys'), labl: $(label), m_SearchList: $.NSArray.arrayWithObject(keychain) }));
// Nobody is asked anything: a locked keychain is an error, and tried again later.
ok('quiet', $.SecKeychainSetUserInteractionAllowed(false));
`;
/** The values behind kSecAttrKeyType and the like, as Apple's headers have them: type 73 is an elliptic curve. */
const MAKE = `${FUNCTIONS}
function run([path, label, before, after, ...apps]) {
  const keychain = open(path), err = Ref();
  const trusted = $.NSMutableArray.alloc.init;
  for (const app of ['/usr/bin/osascript', ...apps]) {
    const t = Ref();
    ok('app', $.SecTrustedApplicationCreateFromPath(app, t));
    trusted.addObject(t[0]);
  }
  const access = Ref();
  ok('access', $.SecAccessCreate($(label), trusted, access));
  const key = need('make', $.SecKeyCreateRandomKey(dict({
    type: $('73'), bsiz: $.NSNumber.numberWithInt(256), u_Keychain: keychain, extr: no, acls: access[0],
    private: dict({ perm: yes, labl: $(label) }), public: dict({ perm: no }),
  }), err), err);
  try {
    const can = $.SecKeyCopyAttributes(key).objectForKey($('extr'));
    if (none(can)) throw new Error('the keychain does not say whether the key can be taken out');
    if (can.boolValue) throw new Error('the keychain made a key that can be taken out');
    const point = need('public', $.SecKeyCopyExternalRepresentation(need('public', $.SecKeyCopyPublicKey(key), err), err), err);
    const data = (b64) => $.NSData.alloc.initWithBase64EncodedStringOptions($(b64), 0);
    const signed = $.NSMutableData.alloc.init;
    for (const part of [data(before), point, data(after)]) signed.appendData(part);
    const sig = need('sign', $.SecKeyCreateSignature(key, $('algid:sign:ECDSA:message-X962:SHA256'), signed, err), err);
    return [point, sig].map((x) => ObjC.unwrap(x.base64EncodedStringWithOptions(0))).join(' ');
  } catch (e) {
    drop(keychain, label);
    throw e;
  }
}`;
const DROP = `${FUNCTIONS}
function run([path, label]) { ok('delete', drop(open(path), label)); return 'deleted'; }`;

const script = (run: Runner, text: string, ...args: string[]) =>
  run('osascript', ['-l', 'JavaScript', '-e', text, ...args]);
const KEY_NAME = /^DoNotBelieve-[0-9a-f]{24}$/;
const POINT = 65;
/** What is signed in a certificate request (RFC 2986), for a public key on P-256. */
const request = (point: Buffer) =>
  seq(
    int(0),
    seq(set(seq(oid('2.5.4.3'), utf8('browser')))),
    seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(point)),
    ctx0(),
  );

/** → a certificate request (PEM) signed by the new key, and the name of the key. */
export function makeMacKey(
  run: Runner,
  keychain: string,
  apps: string[],
): { csr: string; keyName: string } | { problem: string } {
  const keyName = `DoNotBelieve-${randomBytes(12).toString('hex')}`;
  const mark = randomBytes(POINT);
  const info = request(mark);
  const at = info.indexOf(mark);
  const parts = [info.subarray(0, at), info.subarray(at + POINT)].map((x) => x.toString('base64'));
  const r = script(run, MAKE, keychain, keyName, ...parts, ...apps);
  const [point, signature] = r.stdout
    .trim()
    .split(' ')
    .map((x) => Buffer.from(x, 'base64'));
  if (r.status !== 0 || point?.length !== POINT || !signature?.length)
    return { problem: (r.stderr || r.error?.message || r.stdout || 'no answer').trim().split('\n')[0]!.slice(0, 300) };
  const signed = request(point);
  const spki = seq(seq(oid('1.2.840.10045.2.1'), oid('1.2.840.10045.3.1.7')), bits(point));
  let good = false;
  try {
    good = verify('sha256', signed, createPublicKey({ key: spki, format: 'der', type: 'spki' }), signature);
  } catch {
    /* no point on the curve */
  }
  if (!good) {
    dropMacKey(run, keychain, keyName);
    return { problem: "the keychain's signature is not right" };
  }
  const der = seq(signed, seq(oid('1.2.840.10045.4.3.2')), bits(signature));
  const text = der
    .toString('base64')
    .match(/.{1,64}/g)!
    .join('\n');
  return { csr: `-----BEGIN CERTIFICATE REQUEST-----\n${text}\n-----END CERTIFICATE REQUEST-----\n`, keyName };
}
/** A key whose certificate never came, or didn't go in. (With its certificate, `security delete-identity` takes both.) */
export function dropMacKey(run: Runner, keychain: string, keyName: string): void {
  if (KEY_NAME.test(keyName)) script(run, DROP, keychain, keyName);
}
