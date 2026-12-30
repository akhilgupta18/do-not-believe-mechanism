/** Windows: the service fills the store of the person who uses the computer. Here with stand-ins; for real in tests/windows/install.ps1. */
import { describe, expect, it } from 'vitest';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tempDir } from '../../../tests/helpers/tmp.ts';
import type { Runner } from './browserCert.ts';
import { makeBrowserKey } from './browserCert.ts';
import { psQuoted } from './collectors.ts';
import { importAsMyself, isSid, makeKeyAsPerson, personSid, storeAsPerson, storeMyCert } from './windowsPerson.ts';
import { spawnSync } from 'node:child_process';

const ANN = 'S-1-5-21-111-222-333-1001';
const KEY = `DoNotBelieve-${'a1'.repeat(12)}`;
const B64 = 'QUJD'.repeat(40);
const answer = (stdout = '', status = 0) => ({ status, stdout, stderr: '' });

describe("the service's half", () => {
  const service = (result: string) => {
    const dir = tempDir('dnb-win-');
    const ran: [string, string[]][] = [];
    const seen: { files: string[]; request: string }[] = [];
    const run: Runner = (cmd, args) => {
      ran.push([cmd, args]);
      if (cmd === 'powershell') {
        const d = join(dir, readdirSync(dir)[0]!);
        seen.push({
          files: readdirSync(d).sort((a, b) => a.localeCompare(b)),
          request: readFileSync(join(d, 'request.json'), 'utf8'),
        });
      }
      return answer(cmd === 'powershell' ? result : '');
    };
    const r = storeAsPerson(
      { key: KEY, cert: B64, label: 'x', drop: ['0A1B'] },
      { sid: ANN, dir, run, program: ["C:\\Program Files\\O'Neil\\dnb-agent.exe"] },
    );
    return { r, ran, seen, left: readdirSync(dir) };
  };
  it('lets only this person read the request, starts the import as them, and leaves nothing behind', () => {
    const s = service('result 0\r\n');
    expect(s.r).toMatchObject({ ok: true });
    expect(s.left).toEqual([]);
    expect(s.ran.map(([c]) => c)).toEqual(['icacls', 'powershell']); // the right to read comes before the start
    expect(s.ran[0]![1].slice(1)).toEqual(['/grant', `*${ANN}:(OI)(CI)R`]);
    expect(s.seen[0]).toEqual({
      files: ['request.json'],
      request: JSON.stringify({ key: KEY, cert: B64, label: 'x', drop: ['0A1B'] }),
    });
    const script = s.ran[1]![1].at(-1)!;
    expect(script).toContain('-LogonType Interactive -RunLevel Limited');
    expect(script).toContain("O''Neil"); // no way out of the quotes
    expect(script).toContain('Unregister-ScheduledTask');
  });
  it("somebody who isn't signed in gets it later; a failed import is said, and tried again", () => {
    for (const code of ['267011', '2147946720'])
      expect(service(`result ${code}`).r).toMatchObject({
        ok: false,
        later: true,
        detail: expect.stringContaining('not signed in'),
      });
    expect(service('result 1').r).toMatchObject({ ok: false, later: true, detail: 'the import ended with 1' });
    const none = service('');
    expect(none.r).toMatchObject({ ok: false, later: true });
    expect(none.left).toEqual([]);
  });
  it("is only for people: not for SYSTEM, a group or something that isn't an identifier", () => {
    for (const sid of ['S-1-5-18', 'S-1-1-0', 'S-1-5-32-545', `${ANN}:(F) *S-1-1-0`, '']) {
      const run: Runner = () => {
        throw new Error('must not run anything');
      };
      expect(storeAsPerson({ drop: [] }, { sid, dir: tempDir('dnb-win-'), run, program: ['x'] }), sid).toMatchObject({
        ok: false,
      });
    }
    expect(isSid('S-1-12-1-1111111111-2222222222-3333333333-444444444')).toBe(true); // Entra ID
  });
});

describe("the person's half", () => {
  const folder = (request: object) => {
    const d = tempDir('dnb-win-');
    writeFileSync(join(d, 'request.json'), JSON.stringify(request));
    return d;
  };
  const says = (stdout: string, status = 0) => {
    const ran: string[][] = [];
    const run: Runner = (c, a) => {
      ran.push([c, ...a]);
      return answer(c === 'powershell' ? stdout : '', status);
    };
    return { ran, run };
  };
  it('makes a key that Windows never gives out, and answers with the request only', () => {
    const d = folder({ make: KEY });
    writeFileSync(join(d, 'reply'), '');
    const { ran, run } = says(`${B64}\r\n`);
    expect(importAsMyself(d, run)).toBe(true);
    expect(readFileSync(join(d, 'reply'), 'utf8')).toBe(B64);
    expect(ran).toHaveLength(1);
    expect(ran[0]!.at(-1)).toContain('CngExportPolicies]::None');
    expect(ran[0]!.at(-1)).toContain(`'${KEY}'`);
    // Where the service made no file for the answer, none is made.
    expect(() => importAsMyself(folder({ make: KEY }), run)).toThrow();
  });
  it('puts the certificate in for that key, and only then takes the old ones out', () => {
    const { ran, run } = says('stored');
    expect(
      importAsMyself(folder({ key: KEY, cert: B64, label: "O'Neil", drop: ['0A1B', '-f', 'My & calc', 5] }), run),
    ).toBe(true);
    expect(ran[0]!.at(-1)).toContain(
      `CngKey]::Open('${KEY}', (New-Object Security.Cryptography.CngProvider('Microsoft Software`,
    );
    expect(ran[0]!.at(-1)).toContain("'O''Neil'");
    expect(ran.filter(([c]) => c === 'certutil')).toEqual([['certutil', '-user', '-delstore', 'My', '0A1B']]);
  });
  it('an odd request, or an answer that is none, changes nothing', () => {
    for (const odd of [
      { make: "x'; calc" },
      { make: 5 },
      { key: 'other', cert: B64 },
      { key: KEY, cert: "'; calc; '" },
      { cert: B64 },
    ]) {
      const { ran, run } = says('stored');
      expect(importAsMyself(folder({ ...odd, drop: ['0A'] }), run), JSON.stringify(odd)).toBe(false);
      expect(ran).toEqual([]);
    }
    const bad = says('Access is denied.', 5);
    const why: string[] = [];
    expect(importAsMyself(folder({ key: KEY, cert: B64, drop: ['0A'] }), bad.run, (w) => why.push(w))).toBe(false);
    expect(why.join()).toContain('Access is denied.');
    expect(bad.ran, 'the old one stays').toHaveLength(1);
    expect(() => importAsMyself(tempDir('dnb-win-'), bad.run)).toThrow();
  });
});

it('from the first step to the last, no private key is ever in the folder, and the person may write into one file only', () => {
  const dir = tempDir('dnb-win-');
  const seen: string[] = [];
  const granted: string[][] = [];
  let reply = B64;
  const run: Runner = (cmd, args) => {
    if (cmd === 'icacls') granted.push(args);
    if (cmd !== 'powershell') return answer();
    const d = join(dir, readdirSync(dir)[0]!);
    // The task: the person's half, with a Windows that answers as the real one.
    if (args.at(-1)!.includes('Register-ScheduledTask')) {
      const ok = importAsMyself(d, (_c, a) => answer(a.at(-1)!.includes('CreateSigningRequest') ? reply : 'stored'));
      for (const f of readdirSync(d)) seen.push(`${f}: ${readFileSync(join(d, f), 'latin1')}`);
      return answer(ok ? 'result 0' : 'result 1');
    }
    return answer();
  };
  const o = { sid: ANN, dir, run, program: ['x'] };
  const made = makeKeyAsPerson(o) as { csr: string; keyName: string };
  expect(made.csr.replace(/-----[^-]+-----|\n/g, '')).toBe(B64);
  expect(storeAsPerson({ key: made.keyName, cert: B64, label: 'x', drop: [] }, o).ok).toBe(true);
  expect(seen.map((x) => x.split(':')[0]).sort((a, b) => a!.localeCompare(b!))).toEqual([
    'reply',
    'request.json',
    'request.json',
  ]);
  expect(seen.join('\n')).not.toMatch(/PRIVATE KEY|p12|password/i);
  expect(granted.map((x) => x[2]!.split(':').slice(1).join(':'))).toEqual(['(OI)(CI)R', '(R,W)', '(OI)(CI)R']);
  expect(granted[1]![0]).toMatch(/reply$/);
  expect(readdirSync(dir)).toEqual([]);
  // What they write is believed to be a request only if it looks like one.
  for (reply of ['', 'x', '-----BEGIN PRIVATE KEY-----'.repeat(9), 'A'.repeat(9000)])
    expect(makeKeyAsPerson(o), reply.slice(0, 30)).toMatchObject({ ok: false, later: true });
});

it('the key in the security chip, if asked for: made and opened there, and never put elsewhere without a word', () => {
  const scripts: string[] = [];
  const run =
    (status = 0): Runner =>
    (_c, a) => {
      scripts.push(a.at(-1)!);
      return status
        ? { status, stdout: '', stderr: 'The device that is required is not ready.' }
        : answer(a.at(-1)!.includes('CreateSigningRequest') ? B64 : 'stored');
    };
  const made = makeBrowserKey({ tpm: true }, { run: run(), os: 'win32' }) as { keyName: string };
  expect(made.keyName).toMatch(/^DoNotBelieve-tpm-[0-9a-f]{24}$/);
  expect(storeMyCert(made.keyName, B64, 'x', run())).toBeUndefined();
  expect(scripts).toHaveLength(2);
  for (const s of scripts) expect(s).toContain("CngProvider('Microsoft Platform Crypto Provider')");
  scripts.length = 0;
  expect(makeBrowserKey({ tpm: true }, { run: run(1), os: 'win32' })).toMatchObject({
    ok: false,
    detail: expect.stringMatching(/security chip \(TPM\) made no key: The device .*--no-tpm/),
  });
  expect(scripts, 'no second try with Windows itself').toHaveLength(1);
  // The service, for the person: only how it ended comes back, and the hint is there all the same. Not signed in is something else.
  const asPerson = (result: string, tpm: boolean) =>
    makeKeyAsPerson(
      { sid: ANN, dir: tempDir('dnb-win-'), run: (c) => answer(c === 'powershell' ? result : ''), program: ['x'] },
      tpm,
    );
  expect(asPerson('result 1', true)).toMatchObject({
    ok: false,
    detail: expect.stringMatching(/\(TPM\).*ended with 1.*--no-tpm/),
  });
  expect(asPerson('result 1', false)).toMatchObject({ ok: false, detail: 'the import ended with 1' });
  expect(asPerson('result 267011', true)).toMatchObject({
    detail: expect.stringMatching(/^the person is not signed in/),
  });
  expect((makeBrowserKey({}, { run: run(), os: 'win32' }) as { keyName: string }).keyName).toMatch(
    /^DoNotBelieve-[0-9a-f]{24}$/,
  );
  expect(scripts.at(-1)).toContain("CngProvider('Microsoft Software Key Storage Provider')");
});
/** Tried with a real PowerShell where there is one: curly quotes end a text there as the straight one does. */
const shell = ['pwsh', 'powershell'].find((x) => !spawnSync(x, ['-NoProfile', '-Command', '1']).error);
it('no text can end the quotes in a PowerShell script, whatever kind of quote is in it', () => {
  const nasty = ["a'b", 'a\u2018b', 'a\u2019; exit 9; \u2019', 'a\u201Ab', 'a\u201Bb', "'\u2019'", '$(exit 9)`"'];
  for (const x of nasty) {
    const q = psQuoted(x);
    expect(q.slice(1, -1).replace(/(['\u2018-\u201B])\1/g, ''), x).not.toMatch(/['\u2018-\u201B]/);
    if (!shell) continue;
    const out = `[Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes(${q}))`;
    const r = spawnSync(shell, ['-NoProfile', '-NonInteractive', '-Command', out], { encoding: 'utf8' });
    expect(Buffer.from(r.stdout.trim(), 'base64').toString('utf16le'), x).toBe(x);
  }
}, 60_000);

it("a person is found by account name or identifier; a name can't become a command", () => {
  const asked: string[] = [];
  const run: Runner = (_c, a) => {
    asked.push(a.at(-1)!);
    return answer(`${ANN}\r\n`);
  };
  expect(personSid('ACME\\ann', run)).toBe(ANN);
  expect(personSid(ANN, run)).toBe(ANN);
  expect(asked).toHaveLength(1);
  personSid("x') ; calc #", run);
  expect(asked[1]).toContain("'x'') ; calc #'");
  expect(personSid('two\nlines', run)).toBeUndefined();
  expect(personSid('gone', () => answer('', 1))).toBeUndefined();
  expect(existsSync('calc')).toBe(false);
});
