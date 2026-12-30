import { randomBytes } from 'node:crypto';
import type { Runner } from './browserCert.ts';
import { psQuoted as quoted } from './collectors.ts';
import { seq, uint } from './der.ts';
import type { KeyStore } from './keyStore.ts';
import { provenRequest, spkiOf } from './tpmKeyStore.ts';

/**
 * Windows: the computer's own key, made by Windows and never given out. In the security chip (TPM) where there is one: then nobody can
 * copy it, administrators included. Otherwise in Windows' own key store: no file of ours has it, and no ordinary program gets it out,
 * but it is no hardware protection.
 *
 * It belongs to the computer, not to a person: an administrator enrolls, and the service (SYSTEM) signs. Nobody else may use it; that is
 * set when the key is made, and read back before it is used. Only its name is kept in the agent's state.
 */
const PREFIX = 'cng:';
const NAME = /^DoNotBelieve-device-(tpm-)?[0-9a-f]{24}$/;
const providerOf = (name: string) =>
  `(New-Object Security.Cryptography.CngProvider(${quoted(
    name.startsWith('DoNotBelieve-device-tpm-')
      ? 'Microsoft Platform Crypto Provider'
      : 'Microsoft Software Key Storage Provider',
  )}))`;
const openKey = (name: string) =>
  `[Security.Cryptography.CngKey]::Open(${quoted(name)}, ${providerOf(name)}, [Security.Cryptography.CngKeyOpenOptions]::MachineKey)`;
/** ECS1, 32: a public key on P-256 (BCRYPT_ECDSA_PUBLIC_P256_MAGIC). */
const BLOB = Buffer.from('4543533120000000', 'hex');

export function windowsKeyStore(chip: boolean, run: Runner): KeyStore {
  const powershell = (script: string) => {
    const r = run('powershell', [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      `$ErrorActionPreference = 'Stop'\n${script}`,
    ]);
    if (r.status !== 0)
      throw new Error(
        `${chip ? 'the security chip (TPM)' : "Windows' key store"} refused: ${(r.stderr || r.error?.message || r.stdout || `ended with ${r.status}`).trim().split('\n')[0]!.slice(0, 300)}`,
      );
    return Buffer.from(r.stdout.trim(), 'base64');
  };
  const nameOf = (ref: string) => {
    const name = ref.slice(PREFIX.length);
    if (!NAME.test(name)) throw new Error('the saved name of the key is damaged');
    return name;
  };
  const sign = (ref: string, data: Buffer) => {
    const raw = powershell(`$e = New-Object Security.Cryptography.ECDsaCng(${openKey(nameOf(ref))})
[Convert]::ToBase64String($e.SignData([Convert]::FromBase64String(${quoted(data.toString('base64'))}), [Security.Cryptography.HashAlgorithmName]::SHA256))`);
    if (raw.length !== 64) throw new Error('Windows gave no signature');
    return seq(uint(raw.subarray(0, 32)), uint(raw.subarray(32)));
  };
  const drop = (ref: string) => {
    powershell(`(${openKey(nameOf(ref))}).Delete()`);
  };
  return {
    kind: chip ? 'tpm' : 'windows',
    owns: (ref) => ref.startsWith(`${PREFIX}DoNotBelieve-device-tpm-`) === chip && ref.startsWith(PREFIX),
    async newKey(commonName) {
      const name = `DoNotBelieve-device-${chip ? 'tpm-' : ''}${randomBytes(12).toString('hex')}`;
      const ref = `${PREFIX}${name}`;
      const blob = powershell(`$p = New-Object Security.Cryptography.CngKeyCreationParameters
$p.Provider = ${providerOf(name)}
$p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
$p.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
$p.KeyCreationOptions = [Security.Cryptography.CngKeyCreationOptions]::MachineKey
$dacl = [Enum]::ToObject([Security.Cryptography.CngPropertyOptions], 4)
$d = New-Object Security.AccessControl.RawSecurityDescriptor('D:P(A;;FA;;;SY)(A;;FA;;;BA)')
$b = New-Object byte[] $d.BinaryLength
$d.GetBinaryForm($b, 0)
$p.Parameters.Add((New-Object Security.Cryptography.CngProperty('Security Descr', $b, $dacl)))
$k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, ${quoted(name)}, $p)
try {
  $now = New-Object Security.AccessControl.RawSecurityDescriptor($k.GetProperty('Security Descr', $dacl).GetValue(), 0)
  if ($null -eq $now.DiscretionaryAcl) { throw 'everybody could use the key' }
  foreach ($a in $now.DiscretionaryAcl) { if ($a.SecurityIdentifier.Value -notin 'S-1-5-18', 'S-1-5-32-544') { throw 'somebody else could use the key' } }
  if ($k.ExportPolicy -ne [Security.Cryptography.CngExportPolicies]::None) { throw 'the key could be taken out' }
  [Convert]::ToBase64String($k.Export([Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob))
} catch { $k.Delete(); throw }`);
      if (blob.length !== 72 || !blob.subarray(0, 8).equals(BLOB)) throw new Error('Windows gave no public key');
      try {
        const spki = spkiOf(Buffer.concat([Buffer.from([4]), blob.subarray(8)]));
        return { csr: provenRequest(commonName, spki, (data) => sign(ref, data)), ref };
      } catch (e) {
        try {
          drop(ref);
        } catch {
          /* what went wrong first is said */
        }
        throw e;
      }
    },
    tls: () => undefined,
    sign,
    drop,
  };
}
