import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Runner, StoreResult } from './browserCert.ts';

/**
 * Windows: the certificate store of the person who uses the computer, filled by the service.
 *
 * The service runs as SYSTEM and alone holds the device's key, and only a program of the person's own can write to their store. So
 * the service puts a sealed copy (PKCS#12) into a folder that only it, administrators and this one person can read, starts this
 * program once as that person through the Task Scheduler, and deletes both. The person needs no administrator rights and no
 * password is asked. It works while they are signed in to Windows; otherwise the service tries again later.
 */
const STORE = 'Windows user store (Cert:\\CurrentUser\\My)';
export const isSid = (v: unknown): v is string => typeof v === 'string' && /^S-1-(5-21|12-1)(-\d{1,10}){4,5}$/.test(v);      // a person's account (local, domain or Entra ID), never SYSTEM or a group
const quoted = (s: string) => `'${s.replace(/'/g, '\'\'')}'`;
const powershell = (run: Runner, script: string) => run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script]);

/** "ACME\\ann", "ann" or an identifier → the identifier; undefined: no such person. */
export function personSid(name: string, run: Runner): string | undefined {
  if (isSid(name)) return name;
  if (!/^[^"\p{Cc}]{1,256}$/u.test(name)) return undefined;
  const sid = powershell(run, `(New-Object Security.Principal.NTAccount(${quoted(name)})).Translate([Security.Principal.SecurityIdentifier]).Value`).stdout.trim();
  return isSid(sid) ? sid : undefined;
}
/** The account this program runs as. */
export const ownSid = (run: Runner): string | undefined => /"(S-1-[\d-]+)"/.exec(run('whoami', ['/user', '/fo', 'csv', '/nh']).stdout)?.[1];

export interface PersonRequest { /** Take these certificates out first (serial numbers, hex). */ drop: string[]; p12?: Buffer; password?: string }
const REQUEST = 'request.json'; const FILE = 'device.p12';

/** The service's half. `program`: how to start this program again. */
export function storeAsPerson(r: PersonRequest, o: { sid: string; dir: string; run: Runner; program: string[] }): StoreResult {
  if (!isSid(o.sid)) return { store: STORE, ok: false, detail: 'this is not a person\'s account' };
  // Inside the state folder: private from the first moment. Only then is the person let in, to read.
  const dir = mkdtempSync(join(o.dir, 'browser-'));
  try {
    if (r.p12) writeFileSync(join(dir, FILE), r.p12, { mode: 0o600, flag: 'wx' });
    writeFileSync(join(dir, REQUEST), JSON.stringify({ drop: r.drop, password: r.p12 ? r.password : undefined }), { mode: 0o600, flag: 'wx' });
    const let_ = o.run('icacls', [dir, '/grant', `*${o.sid}:(OI)(CI)R`]);
    if (let_.status !== 0) return { store: STORE, ok: false, detail: `could not let the person read the certificate: ${(let_.stderr || let_.stdout).trim()}` };
    const [exe, ...before] = o.program; const args = [...before, 'import-browser-cert', '--from', dir].map((a) => `"${a}"`).join(' ');
    const out = powershell(o.run, `$ErrorActionPreference = 'Stop'; $n = 'DoNotBelieveBrowser-' + [guid]::NewGuid().ToString('N')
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
} finally { Unregister-ScheduledTask -TaskName $n -Confirm:$false }`);
    const code = /^result (\d+)/m.exec(out.stdout)?.[1];
    if (code === '0') return { store: STORE, ok: true };
    // 267011: never started. 2147946720: refused, because nobody with this account is signed in.
    if (code === '267011' || code === '2147946720') return { store: STORE, ok: false, later: true, detail: 'the person is not signed in to Windows now' };
    return { store: STORE, ok: false, later: true, detail: code ? `the import ended with ${code}` : (out.stderr || 'the Task Scheduler could not be used').trim().split('\n')[0]!.slice(0, 300) };
  } finally { rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); }
}

/** The person's half (`dnb-agent import-browser-cert --from <folder>`), with their rights only. `say`: why it failed. */
export function importAsMyself(dir: string, run: Runner, say: (why: string) => void = () => undefined): boolean {
  const r = JSON.parse(readFileSync(join(dir, REQUEST), 'utf8')) as { drop?: unknown[]; password?: unknown };
  for (const serial of r.drop ?? []) if (typeof serial === 'string' && /^[0-9A-Fa-f]{1,64}$/.test(serial)) run('certutil', ['-user', '-delstore', 'My', serial]);
  if (r.password === undefined) return true;
  if (typeof r.password !== 'string' || !/^[\w-]{20,100}$/.test(r.password)) { say('the request is not one of the service\'s'); return false; }
  const done = run('certutil', ['-f', '-user', '-p', r.password, '-importPFX', 'My', join(dir, FILE), 'NoExport,NoRoot']);
  if (done.status !== 0) say(`certutil ended with ${done.status ?? done.error?.message}: ${`${done.stdout}\n${done.stderr}`.replaceAll(r.password, '…').trim()}`);
  return done.status === 0;
}
