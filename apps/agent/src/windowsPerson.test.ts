/** Windows: the service fills the store of the person who uses the computer. Here with stand-ins; for real in tests/windows/install.ps1. */
import { describe, expect, it } from 'vitest';
import { existsSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tempDir } from '../../../tests/helpers/tmp.ts';
import type { Runner } from './browserCert.ts';
import { importAsMyself, isSid, personSid, storeAsPerson } from './windowsPerson.ts';

const ANN = 'S-1-5-21-111-222-333-1001'; const PASSWORD = 'x'.repeat(32);
const answer = (stdout = '', status = 0) => ({ status, stdout, stderr: '' });

describe('the service\'s half', () => {
  const service = (result: string) => {
    const dir = tempDir('dnb-win-'); const ran: [string, string[]][] = []; const seen: { files: string[]; request: string }[] = [];
    const run: Runner = (cmd, args) => { ran.push([cmd, args]); if (cmd === 'powershell') { const d = join(dir, readdirSync(dir)[0]!); seen.push({ files: readdirSync(d).sort((a, b) => a.localeCompare(b)), request: readFileSync(join(d, 'request.json'), 'utf8') }); } return answer(cmd === 'powershell' ? result : ''); };
    const r = storeAsPerson({ drop: ['0A1B'], p12: Buffer.from('sealed'), password: PASSWORD }, { sid: ANN, dir, run, program: ['C:\\Program Files\\O\'Neil\\dnb-agent.exe'] });
    return { r, ran, seen, left: readdirSync(dir) };
  };
  it('lets only this person read the sealed copy, starts the import as them, and leaves nothing behind', () => {
    const s = service('result 0\r\n'); expect(s.r).toMatchObject({ ok: true }); expect(s.left).toEqual([]);
    expect(s.ran.map(([c]) => c)).toEqual(['icacls', 'powershell']);                     // the right to read comes before the start
    expect(s.ran[0]![1].slice(1)).toEqual(['/grant', `*${ANN}:(OI)(CI)R`]);
    expect(s.seen[0]).toEqual({ files: ['device.p12', 'request.json'], request: JSON.stringify({ drop: ['0A1B'], password: PASSWORD }) });
    const script = s.ran[1]![1].at(-1)!;
    expect(script).toContain('-LogonType Interactive -RunLevel Limited'); expect(script).toContain('O\'\'Neil');       // no way out of the quotes
    expect(script).not.toContain(PASSWORD); expect(script).toContain('Unregister-ScheduledTask');
  });
  it('somebody who isn\'t signed in gets it later; a failed import is said, and tried again', () => {
    for (const code of ['267011', '2147946720']) expect(service(`result ${code}`).r).toMatchObject({ ok: false, later: true, detail: expect.stringContaining('not signed in') });
    expect(service('result 1').r).toMatchObject({ ok: false, later: true, detail: 'the import ended with 1' });
    const none = service(''); expect(none.r).toMatchObject({ ok: false, later: true }); expect(none.left).toEqual([]);
  });
  it('is only for people: not for SYSTEM, a group or something that isn\'t an identifier', () => {
    for (const sid of ['S-1-5-18', 'S-1-1-0', 'S-1-5-32-545', `${ANN}:(F) *S-1-1-0`, '']) {
      const run: Runner = () => { throw new Error('must not run anything'); };
      expect(storeAsPerson({ drop: [] }, { sid, dir: tempDir('dnb-win-'), run, program: ['x'] }), sid).toMatchObject({ ok: false });
    }
    expect(isSid('S-1-12-1-1111111111-2222222222-3333333333-444444444')).toBe(true);            // Entra ID
  });
});

describe('the person\'s half', () => {
  const folder = (request: object) => { const d = tempDir('dnb-win-'); writeFileSync(join(d, 'request.json'), JSON.stringify(request)); return d; };
  const record = (status = 0) => { const ran: string[][] = []; const run: Runner = (c, a) => { ran.push([c, ...a]); return answer('', status); }; return { ran, run }; };
  it('takes the old certificates out and the new one in, not exportable', () => {
    const d = folder({ drop: ['0A1B', '-f', 'My & calc'], password: PASSWORD }); const { ran, run } = record(); expect(importAsMyself(d, run)).toBe(true);
    expect(ran).toEqual([['certutil', '-user', '-delstore', 'My', '0A1B'], ['certutil', '-f', '-user', '-p', PASSWORD, '-importPFX', 'My', join(d, 'device.p12'), 'NoExport,NoRoot']]);
  });
  it('only takes out when there is nothing to put in; an odd request or a failed import counts as failed', () => {
    const only = record(); expect(importAsMyself(folder({ drop: ['0A'] }), only.run)).toBe(true); expect(only.ran).toHaveLength(1);
    expect(importAsMyself(folder({ drop: [], password: '-x y' }), record().run)).toBe(false); expect(importAsMyself(folder({ drop: [], password: PASSWORD }), record(1).run)).toBe(false);
    expect(() => importAsMyself(tempDir('dnb-win-'), record().run)).toThrow();
    const why: string[] = []; importAsMyself(folder({ drop: [], password: PASSWORD }), () => answer(`-p ${PASSWORD}: Access is denied.`, 5), (w) => why.push(w));
    expect(why.join()).toContain('Access is denied.'); expect(why.join()).toContain('5'); expect(why.join()).not.toContain(PASSWORD);
  });
});

it('a person is found by account name or identifier; a name can\'t become a command', () => {
  const asked: string[] = []; const run: Runner = (_c, a) => { asked.push(a.at(-1)!); return answer(`${ANN}\r\n`); };
  expect(personSid('ACME\\ann', run)).toBe(ANN); expect(personSid(ANN, run)).toBe(ANN); expect(asked).toHaveLength(1);
  personSid('x\') ; calc #', run); expect(asked[1]).toContain('\'x\'\') ; calc #\'');
  expect(personSid('two\nlines', run)).toBeUndefined(); expect(personSid('gone', () => answer('', 1))).toBeUndefined(); expect(existsSync('calc')).toBe(false);
});
