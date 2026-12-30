import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawn } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, utimesSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { certify } from '../../../tests/helpers/certify.ts';
import { DeviceAgent, type AgentState, type BrowserStore } from './agent.ts';
import { fileKeyStore } from './keyStore.ts';

/** The service and a command (`dnb-agent browser-cert`) save to the same file. Neither may undo what the other has just saved. */
const root = mkdtempSync(join(tmpdir(), 'dnb-saving-'));
afterAll(() => rmSync(root, { recursive: true, force: true }));
const [ANNA, BEN] = ['S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1002'];
let base: AgentState;
beforeAll(async () => {
  const k = await fileKeyStore.newKey('pc');
  const certPem = await certify(k.csr);
  base = {
    url: 'http://127.0.0.1:9',
    deviceId: 'dev_1',
    token: 't',
    keyPem: k.ref,
    certPem,
    browserCertPem: certPem,
    browserSid: ANNA,
    enrolledAt: '2027-01-01T00:00:00.000Z',
  };
});
const computer = (state: Partial<AgentState> = {}) => {
  const dir = mkdtempSync(join(root, 'pc-'));
  const file = join(dir, 'state.json');
  const saved = () => JSON.parse(readFileSync(file, 'utf8')) as AgentState;
  const save = (change: Partial<AgentState>) =>
    writeFileSync(file, JSON.stringify({ ...(existsSync(file) ? saved() : base), ...change }));
  save(state);
  const agent = (store: Partial<BrowserStore> = {}) =>
    new DeviceAgent({
      stateDir: dir,
      log: () => undefined,
      browserStore: {
        makeKey: () => ({ store: 's', ok: false, detail: 'none' }),
        install: () => [],
        remove: () => [],
        ...store,
      },
    });
  return { dir, file, saved, save, agent };
};

describe('the service saves while a command is at work', () => {
  it('a key renewed meanwhile stays, and so does the change of the command', async () => {
    const pc = computer();
    const command = pc.agent({
      // Taking the certificate from the earlier person takes seconds on Windows.
      remove: () => {
        pc.save({ keyPem: 'cng:NEW', certNotAfter: 'later' });
        return [];
      },
    });
    await command.browserCert(true, BEN, false);
    expect(pc.saved()).toMatchObject({
      keyPem: 'cng:NEW',
      certNotAfter: 'later',
      browserSid: BEN,
      browserCertOff: false,
    });
  });
  it('a command started before a change, and saving after it, changes its own part only', async () => {
    const pc = computer({ browserTpm: true });
    const command = pc.agent();
    pc.save({ keyPem: 'cng:NEW', collect: ['screenLock'] });
    await command.browserCert(true, undefined, false);
    expect(pc.saved()).toMatchObject({ keyPem: 'cng:NEW', collect: ['screenLock'] });
    expect(pc.saved().browserTpm).toBeUndefined();
  });
  it('the service, with an old picture in its memory, does not undo the command', async () => {
    const pc = computer({ browserTpm: true });
    let busy = true;
    const service = pc.agent({
      makeKey: () => {
        if (busy) pc.save({ browserTpm: undefined });
        busy = false;
        return { store: 's', ok: false, later: true, detail: 'not signed in' };
      },
    });
    await service.syncBrowserCert();
    expect(pc.saved().browserTpm).toBeUndefined();
    expect(pc.saved().browserPending).toBeDefined();
  });
  it('enrolled again meanwhile: the command says so, and leaves the new device alone', async () => {
    const pc = computer();
    const command = pc.agent({
      remove: () => {
        pc.save({ deviceId: 'dev_2', browserSid: ANNA });
        return [];
      },
    });
    await expect(command.browserCert(true, BEN)).rejects.toThrow(/enrolled again meanwhile/);
    expect(pc.saved()).toMatchObject({ deviceId: 'dev_2', browserSid: ANNA });
  });
});

describe('the lock', () => {
  it('several processes at the same moment: every single change is there afterwards', async () => {
    const pc = computer();
    const script = join(pc.dir, 'save.mts');
    writeFileSync(
      script,
      `import { DeviceAgent } from ${JSON.stringify(new URL('./agent.ts', import.meta.url).href)};
const a = new DeviceAgent({ stateDir: process.argv[2], log: () => undefined });
for (let n = 0; n < 20; n++) a.update((now) => ({ ...now, ['p' + process.argv[3] + '_' + n]: true }));`,
    );
    const ends = await Promise.all(
      [1, 2, 3, 4].map(
        (p) =>
          new Promise<string>((done) => {
            const child = spawn(process.execPath, [script, pc.dir, String(p)], { stdio: ['ignore', 'ignore', 'pipe'] });
            let said = '';
            child.stderr.on('data', (d: Buffer) => (said += d.toString()));
            child.on('exit', (code) => done(code === 0 ? 'good' : said));
          }),
      ),
    );
    expect(ends).toEqual(['good', 'good', 'good', 'good']);
    expect(Object.keys(pc.saved()).filter((k) => /^p\d_\d+$/.test(k))).toHaveLength(80);
    expect(readdirSync(pc.dir).sort()).toEqual(['save.mts', 'state.json']);
  }, 60_000);
  it('one that a crash left behind stops nobody', async () => {
    const pc = computer();
    const lock = join(pc.dir, 'state.lock');
    writeFileSync(lock, '');
    utimesSync(lock, new Date(Date.now() - 60_000), new Date(Date.now() - 60_000));
    await pc.agent().browserCert(true, BEN);
    expect(pc.saved().browserSid).toBe(BEN);
    expect(existsSync(lock)).toBe(false);
  });
  it('a change that fails gives it back, and saves nothing', async () => {
    const pc = computer();
    const a = pc.agent() as unknown as { update: (f: () => never) => void };
    const before = readFileSync(pc.file, 'utf8');
    expect(() =>
      a.update(() => {
        throw new Error('no');
      }),
    ).toThrow('no');
    expect(readFileSync(pc.file, 'utf8')).toBe(before);
    expect(readdirSync(pc.dir)).toEqual(['state.json']);
  });
});
