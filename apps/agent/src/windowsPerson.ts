import { randomBytes } from 'node:crypto';
import { lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Runner, StoreResult } from './browserCert.ts';
import { psQuoted as quoted } from './collectors.ts';

/**
 * Windows: the certificate store of the person who uses the computer, filled by the service.
 *
 * The key is made by Windows in that person's own key store and never leaves it: not to the service, not into a file. Only a program of
 * the person's own can do that. So the service writes down what is to be done in a folder that only it, administrators and this one
 * person can read, starts this program once as that person through the Task Scheduler, and deletes both. First for the key, which is
 * answered with a certificate request; then for the certificate. The person needs no administrator rights and no password is asked.
 * It works while they are signed in to Windows; otherwise the service tries again later.
 */
const STORE = 'Windows user store (Cert:\\CurrentUser\\My)';
export const isSid = (v: unknown): v is string => typeof v === 'string' && /^S-1-(5-21|12-1)(-\d{1,10}){4,5}$/.test(v); // a person's account (local, domain or Entra ID), never SYSTEM or a group
const powershell = (run: Runner, script: string) =>
  run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script]);

/** "ACME\\ann", "ann" or an identifier → the identifier; undefined: no such person. */
export function personSid(name: string, run: Runner): string | undefined {
  if (isSid(name)) return name;
  if (!/^[^"\p{Cc}]{1,256}$/u.test(name)) return undefined;
  const sid = powershell(
    run,
    `(New-Object Security.Principal.NTAccount(${quoted(name)})).Translate([Security.Principal.SecurityIdentifier]).Value`,
  ).stdout.trim();
  return isSid(sid) ? sid : undefined;
}
/** The account this program runs as. */
export const ownSid = (run: Runner): string | undefined =>
  /"(S-1-[\d-]+)"/.exec(run('whoami', ['/user', '/fo', 'csv', '/nh']).stdout)?.[1];

/** What the person's half is asked to do. No private key is ever in it. */
export interface PersonRequest {
  /** Make a key with this name in their key store, and answer with a certificate request. */ make?: string;
  /** Put this certificate (base64) for that key into their store. */ key?: string;
  cert?: string;
  label?: string;
  /** Then take these certificates out (serial numbers, hex), with their keys. */ drop?: string[];
}
const REQUEST = 'request.json';
const REPLY = 'reply';
/** The name says where the key is: in the security chip (TPM), or with Windows. */
const KEY_NAME = /^DoNotBelieve-(tpm-)?[0-9a-f]{24}$/;
const BASE64 = /^[A-Za-z0-9+/=]{100,8000}$/;
export const newKeyName = (tpm = false) => `DoNotBelieve-${tpm ? 'tpm-' : ''}${randomBytes(12).toString('hex')}`;
const providerOf = (name: string) =>
  `(New-Object Security.Cryptography.CngProvider(${quoted(
    name.startsWith('DoNotBelieve-tpm-')
      ? 'Microsoft Platform Crypto Provider'
      : 'Microsoft Software Key Storage Provider',
  )}))`;
const WITHOUT_CHIP = 'Without the chip: dnb-agent browser-cert --no-tpm';
const pemOf = (what: string, b64: string) =>
  `-----BEGIN ${what}-----\n${b64.match(/.{1,64}/g)!.join('\n')}\n-----END ${what}-----\n`;

/** A key that Windows made and never gives out, in the store of whoever runs this. → a certificate request signed by it, base64. */
export function makeMyKey(name: string, run: Runner): { csr: string } | { problem: string } {
  const r = powershell(
    run,
    `$ErrorActionPreference = 'Stop'
$p = New-Object Security.Cryptography.CngKeyCreationParameters
$p.Provider = ${providerOf(name)}
$p.ExportPolicy = [Security.Cryptography.CngExportPolicies]::None
$p.KeyUsage = [Security.Cryptography.CngKeyUsages]::Signing
$k = [Security.Cryptography.CngKey]::Create([Security.Cryptography.CngAlgorithm]::ECDsaP256, ${quoted(name)}, $p)
$e = New-Object Security.Cryptography.ECDsaCng($k)
$q = New-Object Security.Cryptography.X509Certificates.CertificateRequest('CN=browser', $e, [Security.Cryptography.HashAlgorithmName]::SHA256)
[Convert]::ToBase64String($q.CreateSigningRequest())`,
  );
  const csr = r.stdout.trim();
  if (r.status === 0 && BASE64.test(csr)) return { csr };
  // Asked for the chip: never put elsewhere without a word.
  return {
    problem: name.startsWith('DoNotBelieve-tpm-')
      ? `this computer's security chip (TPM) made no key: ${why(r)}. ${WITHOUT_CHIP}`
      : why(r),
  };
}
/** The certificate for it. Windows itself compares the two: one for another key is refused. → what went wrong. */
export function storeMyCert(name: string, cert: string, label: string, run: Runner): string | undefined {
  const r = powershell(
    run,
    `$ErrorActionPreference = 'Stop'
$c = New-Object Security.Cryptography.X509Certificates.X509Certificate2(,[Convert]::FromBase64String(${quoted(cert)}))
$e = New-Object Security.Cryptography.ECDsaCng([Security.Cryptography.CngKey]::Open(${quoted(name)}, ${providerOf(name)}))
$w = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::CopyWithPrivateKey($c, $e)
$w.FriendlyName = ${quoted(label)}
$s = New-Object Security.Cryptography.X509Certificates.X509Store('My', 'CurrentUser')
$s.Open('ReadWrite'); try { $s.Add($w) } finally { $s.Close() }
'stored'`,
  );
  return r.status === 0 && r.stdout.trim() === 'stored' ? undefined : why(r);
}
/** Out of the store of whoever runs this, and its key too if we made it. */
export function dropMine(serial: string, run: Runner) {
  if (!/^[0-9A-Fa-f]{1,64}$/.test(serial)) return { status: 1, stdout: '', stderr: 'not a serial number' };
  powershell(
    run,
    `foreach ($c in @(Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.SerialNumber -eq ${quoted(serial)} })) {
  $k = [Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($c)
  if ($k.Key.KeyName -like 'DoNotBelieve-*') { $k.Key.Delete() }
}`,
  );
  return run('certutil', ['-user', '-delstore', 'My', serial]);
}
const why = (r: ReturnType<Runner>) =>
  (r.stderr || r.error?.message || r.stdout || `ended with ${r.status}`).trim().split('\n')[0]!.slice(0, 300);

/** A power cut in the middle left the request behind: gone before the next one, and when the service starts. */
export function forgetHalfDone(dir: string) {
  try {
    for (const f of readdirSync(dir))
      if (/^browser-[A-Za-z0-9]{6}$/.test(f)) rmSync(join(dir, f), { recursive: true, force: true });
  } catch {
    /* the folder isn't there yet */
  }
}

interface PersonOptions {
  sid: string;
  dir: string;
  run: Runner;
  /** How to start this program again. */ program: string[];
}
/** The service's half: a key of the person's own, and the request for its certificate. */
export function makeKeyAsPerson(o: PersonOptions, tpm = false): { csr: string; keyName: string } | StoreResult {
  const keyName = newKeyName(tpm);
  let csr = '';
  const r = storeAsPerson({ make: keyName }, o, (text) => (csr = text));
  // Their half can't say why: only how it ended comes back.
  if (!r.ok && tpm && r.detail?.startsWith('the import ended'))
    return { ...r, detail: `this computer's security chip (TPM) may have made no key (${r.detail}). ${WITHOUT_CHIP}` };
  if (!r.ok) return r;
  // Whatever they wrote: it is only ever a certificate request, which the control plane checks.
  if (!BASE64.test(csr))
    return { store: STORE, ok: false, later: true, detail: 'the answer is no certificate request' };
  return { csr: pemOf('CERTIFICATE REQUEST', csr), keyName };
}
export function storeAsPerson(r: PersonRequest, o: PersonOptions, answer?: (text: string) => void): StoreResult {
  if (!isSid(o.sid)) return { store: STORE, ok: false, detail: "this is not a person's account" };
  // Inside the state folder: private from the first moment. Only then is the person let in, to read.
  forgetHalfDone(o.dir);
  const dir = mkdtempSync(join(o.dir, 'browser-'));
  try {
    writeFileSync(join(dir, REQUEST), JSON.stringify(r), { mode: 0o600, flag: 'wx' });
    let let_ = o.run('icacls', [dir, '/grant', `*${o.sid}:(OI)(CI)R`]);
    if (answer && let_.status === 0) {
      // They may write into this one file, and make or replace nothing: a link of theirs in here would be followed by SYSTEM.
      writeFileSync(join(dir, REPLY), '', { mode: 0o600, flag: 'wx' });
      let_ = o.run('icacls', [join(dir, REPLY), '/grant', `*${o.sid}:(R,W)`]);
    }
    if (let_.status !== 0)
      return {
        store: STORE,
        ok: false,
        detail: `could not let the person read the request: ${(let_.stderr || let_.stdout).trim()}`,
      };
    const [exe, ...before] = o.program;
    const args = [...before, 'import-browser-cert', '--from', dir].map((a) => `"${a}"`).join(' ');
    const out = powershell(
      o.run,
      `$ErrorActionPreference = 'Stop'; $n = 'DoNotBelieveBrowser-' + [guid]::NewGuid().ToString('N')
$who = (New-Object Security.Principal.SecurityIdentifier(${quoted(o.sid)})).Translate([Security.Principal.NTAccount]).Value
$t = @{ TaskName = $n; Action = New-ScheduledTaskAction -Execute ${quoted(exe!)} -Argument ${quoted(args)}
  Principal = New-ScheduledTaskPrincipal -UserId $who -LogonType Interactive -RunLevel Limited
  Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 1) }
Register-ScheduledTask @t | Out-Null
try {
  Start-ScheduledTask -TaskName $n; $began = Get-Date
  do { Start-Sleep -Milliseconds 300; $r = (Get-ScheduledTaskInfo -TaskName $n).LastTaskResult; $s = (Get-Date) - $began }
  while (($r -eq 267011 -and $s.TotalSeconds -lt 8) -or (($r -eq 267009 -or $r -eq 267045) -and $s.TotalSeconds -lt 45))
  "result $r"
} finally { Unregister-ScheduledTask -TaskName $n -Confirm:$false }`,
    );
    const code = /^result (\d+)/m.exec(out.stdout)?.[1];
    if (code === '0') {
      if (answer) {
        const file = lstatSync(join(dir, REPLY));
        answer(file.isFile() && file.size <= 8000 ? readFileSync(join(dir, REPLY), 'utf8').trim() : '');
      }
      return { store: STORE, ok: true };
    }
    // 267011: never started. 2147946720: refused, because nobody with this account is signed in.
    if (code === '267011' || code === '2147946720')
      return { store: STORE, ok: false, later: true, detail: 'the person is not signed in to Windows now' };
    return {
      store: STORE,
      ok: false,
      later: true,
      detail: code
        ? `the import ended with ${code}`
        : (out.stderr || 'the Task Scheduler could not be used').trim().split('\n')[0]!.slice(0, 300),
    };
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  }
}

/** The person's half (`dnb-agent import-browser-cert --from <folder>`), with their rights only. `say`: why it failed. */
export function importAsMyself(dir: string, run: Runner, say: (why: string) => void = () => undefined): boolean {
  const r = JSON.parse(readFileSync(join(dir, REQUEST), 'utf8')) as Record<keyof PersonRequest, unknown>;
  const named = (x: unknown): x is string => typeof x === 'string' && KEY_NAME.test(x);
  if (r.make !== undefined) {
    const made = named(r.make) ? makeMyKey(r.make, run) : { problem: "the request is not one of the service's" };
    if ('problem' in made) {
      say(made.problem);
      return false;
    }
    writeFileSync(join(dir, REPLY), made.csr, { flag: 'r+' }); // it is there already; nothing can be made here
    return true;
  }
  if (r.cert !== undefined) {
    const problem =
      named(r.key) && typeof r.cert === 'string' && BASE64.test(r.cert)
        ? storeMyCert(r.key, r.cert, String(r.label ?? '').slice(0, 200), run)
        : "the request is not one of the service's";
    if (problem) {
      say(problem);
      return false;
    }
  }
  // The earlier ones only when the new one is in.
  for (const serial of Array.isArray(r.drop) ? r.drop : []) if (typeof serial === 'string') dropMine(serial, run);
  return true;
}
