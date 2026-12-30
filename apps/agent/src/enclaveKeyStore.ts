import type { Runner } from './browserCert.ts';
import type { KeyStore } from './keyStore.ts';
import { provenRequest, spkiOf } from './tpmKeyStore.ts';

/**
 * macOS: the computer's own key, made by the Secure Enclave, the security chip of every Mac that macOS 26 runs on. It never leaves it.
 *
 * Nothing is stored in a keychain: that takes an Apple developer certificate. (The system keychain, which needs none, would be worse than
 * a file: macOS opens it for everybody, and the key would have to trust macOS' script language, which everybody can run.) As with a TPM,
 * the chip hands out a piece that is encrypted for itself alone, and that is kept in the agent's state, which only root can read. A copy
 * of it is useless on another Mac. Whoever has it on this one can have the chip sign, so it is given to the script through a pipe:
 * everybody can see the arguments of a running command.
 *
 * "toid" is kSecAttrTokenOID: Security's SecKeyCopyAttributes always gives it out for such a key, and SecKeyCreateWithData takes it back
 * (apple-oss-distributions/Security, SecCTKKey.m). It is in no manual, so each new key has to sign in a second process before it is used.
 */
const PREFIX = 'enclave:';
/**
 * As root, the key is made and used with kSecUseSystemKeychainAlways. Without it, on a real Mac, the chip refused the launchd daemon a key
 * that `sudo dnb-agent enroll` had made (AKSError -536362989); with it, the daemon signs (tests/macos/install.sh). Presumably the key
 * otherwise belongs to the session of whoever ran sudo. Not tried: after a restart, before anybody signs in. The name says which it is.
 */
const SYSTEM = 'enclave-system:';
const COMMON = `
ObjC.import('Foundation'); ObjC.import('Security');
const bind = (name, result, ...args) => ObjC.bindFunction(name, [result, args]);
bind('SecKeyCreateRandomKey', 'id', 'id', 'id *');
bind('SecKeyCreateWithData', 'id', 'id', 'id', 'id *');
bind('SecKeyCopyPublicKey', 'id', 'id');
bind('SecKeyCopyExternalRepresentation', 'id', 'id', 'id *');
bind('SecKeyCopyAttributes', 'id', 'id');
bind('SecKeyCreateSignature', 'id', 'id', 'id', 'id', 'id *');
const none = (x) => x === undefined || x === null || (typeof x.isNil === 'function' && x.isNil());
const need = (what, x, err) => {
  if (none(x)) throw new Error(what + ' ' + (!err || none(err[0]) ? '' : ObjC.unwrap(err[0].description)));
  return x;
};
const dict = (o) => { const d = $.NSMutableDictionary.alloc.init; for (const k in o) d.setObjectForKey(o[k], $(k)); return d; };
const text = (data) => ObjC.unwrap(data.base64EncodedStringWithOptions(0));
const CHIP = 'com.apple.setoken';
const whose = (system) => (system === 'system' ? { u_SystemKeychainAlways: $.NSNumber.numberWithBool(true) } : {});
`;
const MAKE = `${COMMON}
function run([system]) {
  const err = Ref(), no = $.NSNumber.numberWithBool(false);
  const key = need('make', $.SecKeyCreateRandomKey(dict({
    type: $('73'), bsiz: $.NSNumber.numberWithInt(256), tkid: $(CHIP), private: dict({ perm: no }), ...whose(system),
  }), err), err);
  const about = need('about', $.SecKeyCopyAttributes(key));
  if (ObjC.unwrap(need('where', about.objectForKey($('tkid')))) !== CHIP) throw new Error('the key is not in the chip');
  const piece = need('piece', about.objectForKey($('toid')));
  return [need('public', $.SecKeyCopyExternalRepresentation(need('public', $.SecKeyCopyPublicKey(key)), err), err), piece].map(text).join(' ');
}`;
const SIGN = `${COMMON}
function run([system]) {
  const err = Ref();
  const given = ObjC.unwrap($.NSString.alloc.initWithDataEncoding($.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile, $.NSUTF8StringEncoding));
  const [piece, data] = given.split(' ').map((x) => $.NSData.alloc.initWithBase64EncodedStringOptions($(x), 0));
  const key = need('open', $.SecKeyCreateWithData($.NSData.data, dict({ type: $('73'), kcls: $('1'), tkid: $(CHIP), toid: piece, ...whose(system) }), err), err);
  return text(need('sign', $.SecKeyCreateSignature(key, $('algid:sign:ECDSA:message-X962:SHA256'), data, err), err));
}`;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/;

export function enclaveKeyStore(run: Runner, root = process.getuid?.() === 0): KeyStore {
  const script = (text: string, system: boolean, input?: string) => {
    const r = run('osascript', ['-l', 'JavaScript', '-e', text, system ? 'system' : 'person'], input);
    const parts = r.stdout.trim().split(' ');
    if (r.status !== 0 || !parts.every((x) => BASE64.test(x)))
      throw new Error(
        `the Secure Enclave refused: ${(r.stderr || r.error?.message || 'no answer').trim().split('\n')[0]!.slice(0, 300)}`,
      );
    return parts.map((x) => Buffer.from(x, 'base64'));
  };
  const sign = (ref: string, data: Buffer) => {
    const system = ref.startsWith(SYSTEM);
    const piece = ref.slice((system ? SYSTEM : PREFIX).length);
    if (!BASE64.test(piece)) throw new Error('the saved key is damaged');
    return script(SIGN, system, `${piece} ${data.toString('base64')}`)[0]!;
  };
  return {
    kind: 'secure-enclave',
    owns: (ref) => ref.startsWith(PREFIX) || ref.startsWith(SYSTEM),
    async newKey(commonName) {
      const [point, piece] = script(MAKE, root);
      if (point?.length !== 65 || !piece?.length) throw new Error('the Secure Enclave gave no key');
      const ref = `${root ? SYSTEM : PREFIX}${piece.toString('base64')}`;
      return { csr: provenRequest(commonName, spkiOf(point), (data) => sign(ref, data)), ref };
    },
    tls: () => undefined,
    sign,
  };
}
