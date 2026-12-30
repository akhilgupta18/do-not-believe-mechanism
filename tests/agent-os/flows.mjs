// Everything a person does with the device agent, on the real operating system it runs on (Windows, macOS, Linux):
// what it reports, enrolling, the device certificate in their own store, linking a browser, check-ins, certificate
// renewal (the store follows), opting out and in again, the device reported lost, and enrolling again.
// Runs as that person (not elevated), against the real API on an in-memory database (control-plane.ts).
//   node tests/agent-os/flows.mjs <dnb-agent> <windows|macos|linux>
import { spawn, spawnSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { createServer } from 'node:net';
import { existsSync, mkdtempSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

const [exe, os] = process.argv.slice(2);
if (!exe || !os) {
  console.error('usage: flows.mjs <dnb-agent> <windows|macos|linux>');
  process.exit(2);
}
const repo = resolve(import.meta.dirname, '../..');
const work = mkdtempSync(join(tmpdir(), 'dnb-flows-'));
const stateDir = join(work, 'state');
const stateFile = join(stateDir, 'state.json');
const env = { ...process.env, DNB_AGENT_STATE_DIR: stateDir };
let failures = 0;
const check = (name, ok, detail = '') => {
  console.log(`${ok ? 'ok   ' : 'FAIL '} ${name}${ok ? '' : `  ${String(detail).slice(0, 1500)}`}`);
  if (!ok) failures++;
  return ok;
};
const section = (s) => console.log(`\n== ${s}`);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (seconds, fn) => {
  const end = Date.now() + seconds * 1000;
  while (Date.now() < end) {
    if (await fn()) return true;
    await sleep(1000);
  }
  return false;
};
const agent = (...args) => spawnSync(exe, args, { env, encoding: 'utf8', timeout: 180_000 });
const powershell = (script) =>
  spawnSync('powershell', ['-NoProfile', '-Command', script], { encoding: 'utf8' }).stdout.trim();
const state = () => JSON.parse(readFileSync(stateFile, 'utf8'));
const sha1 = (pem) => new X509Certificate(pem).fingerprint.replace(/:/g, '').toUpperCase();
const log = () => (existsSync(join(work, 'requests.log')) ? readFileSync(join(work, 'requests.log'), 'utf8') : '');
const checkins = (token, status = 200) =>
  log()
    .split('\n')
    .filter((l) => l === `/api/device-agent/checkin ${status} ${token.slice(-8)}`).length;

/** Is this certificate in the person's own store, with its private key? null: this machine has no store to look in. */
function inStore(pem) {
  const sha = pem && sha1(pem);
  if (os !== 'linux' && !pem) return false;
  if (os === 'windows') {
    const r = spawnSync(
      'powershell',
      [
        '-NoProfile',
        '-Command',
        `$c = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Thumbprint -eq '${sha}' }; if ($c) { "$($c.HasPrivateKey)|$($c.FriendlyName)" }`,
      ],
      { encoding: 'utf8' },
    );
    const [key, name] = r.stdout.trim().split('|');
    return r.stdout.trim() ? { key: key === 'True', name } : false;
  }
  if (os === 'macos') {
    const kc = join(homedir(), 'Library', 'Keychains', 'login.keychain-db');
    const cert = spawnSync('security', ['find-certificate', '-a', '-Z', kc], { encoding: 'utf8' }).stdout.includes(
      `SHA-1 hash: ${sha}`,
    );
    // Without -v: that lists only identities whose chain macOS trusts, and the organization's device CA isn't trusted here.
    const identity = spawnSync('security', ['find-identity', kc], { encoding: 'utf8' }).stdout.includes(sha);
    return cert ? { key: identity } : false;
  }
  const db = join(homedir(), '.pki', 'nssdb');
  if (!existsSync(join(db, 'cert9.db')) || spawnSync('certutil', ['-H']).error) return null;
  if (!pem) return false;
  const nick = `Do Not Believe device ${state().deviceId}`;
  const r = spawnSync('certutil', ['-L', '-d', `sql:${db}`, '-n', nick, '-a'], { encoding: 'utf8' });
  return r.status === 0 && r.stdout.includes(new X509Certificate(pem).toString().split('\n')[1])
    ? { key: spawnSync('certutil', ['-K', '-d', `sql:${db}`], { encoding: 'utf8' }).stdout.includes(nick) }
    : false;
}
const storeCheck = (what, pem, want) => {
  const s = inStore(pem);
  if (s === null) {
    console.log(`skip  ${what} (no browser certificate store on this machine)`);
    return;
  }
  check(what, want ? !!s : !s, JSON.stringify(s));
  if (want && s) check(`${what}: with its private key`, s.key, JSON.stringify(s));
  if (want && s && os === 'windows')
    check(`${what}: named for the device`, /^Do Not Believe device dev_/.test(s.name ?? ''), s.name);
};

const api = spawn(process.execPath, ['--import', 'tsx', 'tests/agent-os/control-plane.ts', work], {
  cwd: repo,
  stdio: ['ignore', 'ignore', 'pipe'],
});
let apiErr = '';
api.stderr.on('data', (d) => {
  apiErr += d;
});
const stopAll = [() => api.kill()];
try {
  if (!(await waitFor(120, () => existsSync(join(work, 'ready.json')))))
    throw new Error(`the control plane did not start: ${apiErr}`);
  const cp = JSON.parse(readFileSync(join(work, 'ready.json'), 'utf8'));
  const act = async (path, body) =>
    (await fetch(`${cp.control}${path}`, { method: 'POST', body: JSON.stringify(body) })).json();
  /** As the person does it: the agent prints a link (the hash of its secret), they open it, the portal shows the code. */
  const codeFor = async (user) => {
    const b = agent('enroll', '--url', cp.url, '--begin');
    const link = /(https?:\/\/\S+\/portal\/device\?enroll=[\w-]{43})/.exec(b.stdout)?.[1];
    if (b.status !== 0 || !link) throw new Error(`dnb-agent enroll --begin: exit ${b.status}: ${b.stdout}${b.stderr}`);
    const r = await act('/code', { user, link });
    if (r.status !== 201) throw new Error(`the portal gave no code: ${JSON.stringify(r)}`);
    return r.body.code;
  };

  section('What the agent sees on this computer');
  check(
    'facts are complete, with evidence',
    spawnSync(process.execPath, [join(repo, 'tests/agent-os/check.mjs'), 'facts', exe, os], { stdio: 'inherit' })
      .status === 0,
  );

  const disk = JSON.parse(agent('facts').stdout || '{}').diskEncrypted;
  if (os === 'windows') {
    // Another source than the agent's. 1 = protection on; 0 = off or suspended; nothing: this Windows has no BitLocker.
    const status = powershell(
      '(Get-CimInstance -Namespace root/CIMV2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -ErrorAction SilentlyContinue | Where-Object DriveLetter -eq $env:SystemDrive).ProtectionStatus',
    );
    console.log(`note  BitLocker protection status of the system drive: ${status || '(no BitLocker)'}`);
    const seen = JSON.parse(agent('facts').stdout || '{}').evidence?.disk ?? '';
    if (status) check('the agent got an answer from BitLocker, too', !/unknown/i.test(seen), seen);
    check(
      'disk encryption is what Windows says about the system drive',
      disk === (status === '1'),
      `agent ${disk}, Windows "${status}"`,
    );
  }
  if (os === 'macos') {
    const fv = spawnSync('fdesetup', ['status'], { encoding: 'utf8' }).stdout;
    check('disk encryption is what FileVault says', disk === /FileVault is On/.test(fv), `agent ${disk}, ${fv}`);
  }

  section('A server that cuts its answer off, or sends it a byte at a time');
  const cut = createServer((s) => {
    s.on('error', () => undefined);
    s.once('data', () => {
      s.write('HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 500\r\n\r\n{"url":');
      setTimeout(() => s.destroy(), 300);
    });
  });
  await new Promise((r) => cut.listen(0, '127.0.0.1', r));
  stopAll.push(() => cut.close());
  // Not spawnSync: the server is this process.
  const half = await new Promise((r) => {
    const at = Date.now();
    let err = '';
    const p = spawn(exe, ['enroll', '--url', `http://127.0.0.1:${cut.address().port}`, '--begin'], {
      env: { ...env, DNB_AGENT_STATE_DIR: join(work, 'cut') },
    });
    p.stderr.on('data', (d) => {
      err += d;
    });
    p.on('exit', (code) => r({ code, err, ms: Date.now() - at }));
    setTimeout(() => p.kill(), 45_000).unref();
  });
  check(
    'the agent gives up at once with a message, and does not wait for ever',
    half.code === 1 && half.ms < 30_000 && /cut off|aborted|reset/i.test(half.err),
    JSON.stringify(half),
  );

  section("Enrolling: the device certificate goes into the person's browser store");
  const firstCode = await codeFor('alice');
  const e = agent('enroll', '--url', cp.url, '--code', firstCode, '--name', 'flows test');
  console.log(e.stdout.trim());
  check('the person enrolls', e.status === 0 && existsSync(stateFile), e.stderr);
  const where = state().keyStore ?? 'file';
  console.log(`note  the computer's own key is in: ${where}`);
  // Linux: the chip is tried in tests of its own (tpmKeyStore.test.ts).
  if (os === 'macos') check("the computer's own key is in the Secure Enclave", where === 'secure-enclave', e.stderr);
  if (os === 'windows')
    check("the computer's own key is with Windows or in its chip", ['windows', 'tpm'].includes(where), e.stderr);
  if (os !== 'linux') check('and not in the state', !readFileSync(stateFile, 'utf8').includes('PRIVATE KEY'));
  if (os !== 'windows')
    check(
      'the state file is theirs alone (0600)',
      (statSync(stateFile).mode & 0o777) === 0o600,
      (statSync(stateFile).mode & 0o777).toString(8),
    );
  if (os === 'windows') {
    // File modes mean nothing there: the folder the agent made, and what is in it, must be closed to everyone else.
    for (const f of [stateDir, stateFile]) {
      const others = powershell(
        `$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; (Get-Acl -LiteralPath '${f}').GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value } | Where-Object { $_ -notin $me, 'S-1-5-18', 'S-1-5-32-544' }; 'read'`,
      );
      check(
        `only this person, SYSTEM and administrators can use ${f === stateDir ? 'the state folder' : 'the state file'}`,
        others === 'read',
        others,
      );
    }
    check(
      'the state folder takes no rights from the folder above it',
      powershell(`(Get-Acl -LiteralPath '${stateDir}').AreAccessRulesProtected`) === 'True',
    );
  }
  const first = state();
  check('the device has a certificate', !!first.certPem);
  check(
    'the enrollment says the browser store got it',
    /✓/.test(e.stdout) || inStore(first.browserCertPem) === null,
    e.stdout,
  );
  check(
    "the browsers' certificate is not the agent's",
    inStore(first.certPem) === null || (!!first.browserCertPem && first.browserCertPem !== first.certPem),
  );
  storeCheck("the browsers' certificate is in the person's store", first.browserCertPem, true);
  storeCheck("the agent's own is not", first.certPem, false);
  if (os === 'windows') {
    const x = spawnSync(
      'powershell',
      [
        '-NoProfile',
        '-Command',
        `$c = Get-ChildItem Cert:\\CurrentUser\\My | Where-Object { $_.Thumbprint -eq '${sha1(first.browserCertPem)}' }; try { $null = $c.Export('Pfx', 'x'); 'exported' } catch { 'refused' }`,
      ],
      { encoding: 'utf8' },
    );
    check('its key cannot be exported (NoExport)', x.stdout.trim() === 'refused', x.stdout + x.stderr);
  }
  const hasStore = inStore(first.browserCertPem) !== null;
  const again = agent('browser-cert');
  if (hasStore)
    check('installing it again (browser-cert) works and replaces it', again.status === 0, again.stdout + again.stderr);

  section('Check-in');
  const c1 = agent('checkin');
  check('it checks in', c1.status === 0 && checkins(first.token) >= 1, c1.stderr);
  check('status shows the enrollment', JSON.parse(agent('status').stdout).deviceId === first.deviceId);

  const before = checkins(first.token);
  const rare = spawn(exe, ['run', '--interval', '99999999999'], { env, stdio: 'ignore' });
  stopAll.push(() => rare.kill());
  await waitFor(30, () => checkins(first.token) > before);
  await sleep(5000);
  rare.kill();
  check(
    'a very long interval is not taken for none (one check-in, not one after the other)',
    checkins(first.token) === before + 1,
    `${checkins(first.token) - before} check-ins`,
  );

  section("Linking this computer's browser (claim link)");
  const cl = agent('claim', '--no-browser');
  const token = /#(dnbcl_[A-Za-z0-9_-]+)/.exec(cl.stdout)?.[1];
  check('dnb-agent claim prints a link', !!token, cl.stdout + cl.stderr);
  if (token) {
    check('someone else cannot use it', (await act('/claim', { user: cp.users[1], token })).status === 404);
    const ok = await act('/claim', { user: cp.users[0], token });
    check('the person who enrolled can', ok.status === 201 || ok.status === 200, JSON.stringify(ok));
    check('only once', (await act('/claim', { user: cp.users[0], token })).status === 404);
  }

  section('Certificate renewal: a new key, and the browser store follows');
  const s0 = state();
  writeFileSync(stateFile, JSON.stringify({ ...s0, certNotAfter: new Date(Date.now() + 2000).toISOString() }), {
    mode: 0o600,
  });
  const run = spawn(exe, ['run', '--interval', '30'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let runOut = '';
  run.stdout.on('data', (d) => {
    runOut += d;
  });
  run.stderr.on('data', (d) => {
    runOut += d;
  });
  stopAll.push(() => run.kill());
  const renewed = await waitFor(90, () => {
    try {
      return state().certPem !== s0.certPem;
    } catch {
      return false;
    }
  });
  check('the agent renews a certificate near its end', renewed, runOut);
  if (renewed) {
    const s1 = state();
    check('with a new key', s1.keyPem !== s0.keyPem);
    check('valid for weeks again', Date.parse(s1.certNotAfter) - Date.now() > 7 * 86_400_000, s1.certNotAfter);
    // The agent saves the new certificate first and updates the store right after: give it that moment.
    await waitFor(30, () => state().browserCertPem !== s0.browserCertPem && !!inStore(state().browserCertPem));
    const now = state().browserCertPem;
    if (hasStore) check('browsers get a new one, too', now !== s0.browserCertPem);
    storeCheck('the new certificate is in the store', now, true);
    storeCheck('the old one is gone from it', s0.browserCertPem, false);
    check('it checks in after renewing', await waitFor(60, () => checkins(s1.token) >= 2), log());
  }
  run.kill();
  await sleep(500);

  section('Opting out, and in again');
  const cur = state();
  const off = agent('browser-cert', '--off');
  check('browser-cert --off', off.status === 0, off.stdout + off.stderr);
  storeCheck('takes the certificate out', cur.browserCertPem, false);
  check('and it stays out at the next check-in', agent('checkin').status === 0);
  storeCheck('still out', cur.browserCertPem, false);
  const on = agent('browser-cert');
  if (hasStore) check('browser-cert puts it back', on.status === 0, on.stdout + on.stderr);
  storeCheck('back in the store', state().browserCertPem, true);

  section('The device is reported lost');
  const lost = await act('/lost', { deviceId: cur.deviceId });
  check('an administrator reports it lost', lost.status === 200, JSON.stringify(lost));
  const refused = agent('checkin');
  check(
    'its check-ins are refused, with a clear message',
    refused.status !== 0 && /revoked|enroll again|invalid/i.test(refused.stdout + refused.stderr),
    refused.stdout + refused.stderr,
  );
  check("the refusal is the server's (401)", checkins(cur.token, 401) >= 1, log());
  const t0 = Date.now();
  const stopped = spawnSync(exe, ['run', '--interval', '30'], { env, encoding: 'utf8', timeout: 60_000 });
  check(
    "dnb-agent run stops at once, with exit code 0 (so the service manager doesn't restart it)",
    stopped.status === 0 && Date.now() - t0 < 30_000,
    `exit ${stopped.status}: ${stopped.stdout}${stopped.stderr}`,
  );
  agent('browser-cert', '--off');

  section('Enrolling again');
  const re = agent(
    'enroll',
    '--url',
    cp.url,
    '--code',
    await codeFor('bob'),
    '--name',
    'flows test again',
    '--no-browser-cert',
  );
  check(
    'a new code enrolls the computer again',
    re.status === 0 && state().deviceId !== cur.deviceId,
    re.stdout + re.stderr,
  );
  check('the new device checks in', agent('checkin').status === 0 && checkins(state().token) >= 1, log());
  const noStart = agent('enroll', '--url', cp.url, '--code', firstCode);
  check(
    'a code without a started enrollment is refused, with what to do',
    noStart.status !== 0 && /dnb-agent enroll --url/.test(noStart.stdout + noStart.stderr),
    noStart.stdout + noStart.stderr,
  );
  agent('enroll', '--url', cp.url, '--begin');
  const now = state().deviceId;
  const used = agent('enroll', '--url', cp.url, '--code', firstCode);
  check("a used code is refused (and one for another agent's link too)", used.status !== 0, used.stdout);
  check('and changes nothing', state().deviceId === now && now !== cur.deviceId && agent('checkin').status === 0);
} catch (e) {
  check('the flows ran to the end', false, e instanceof Error ? e.stack : String(e));
} finally {
  for (const s of stopAll) {
    try {
      s();
    } catch {
      /* gone */
    }
  }
}
console.log(failures ? `\n${failures} check(s) failed` : '\nAll checks passed');
process.exit(failures ? 1 : 0);
