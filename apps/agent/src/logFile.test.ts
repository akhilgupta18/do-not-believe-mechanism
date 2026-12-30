import { closeSync, existsSync, openSync, readFileSync, statSync, writeFileSync, writeSync } from 'node:fs';
import { join } from 'node:path';
import { expect, it } from 'vitest';
import { DeviceAgent } from './agent.ts';
import { keepLogSmall, MAC_LOG } from './logFile.ts';
import { tempDir } from '../../../tests/helpers/tmp.ts';

// Only the macOS daemon does this (cli.ts), so it isn't tested on Windows.
it.skipIf(process.platform === 'win32')(
  "the macOS daemon's log is started again at the limit, and one older copy is kept",
  () => {
    const log = join(tempDir('dnba-log-'), 'agent.log');
    const fd = openSync(log, 'a'); // as launchd opens it
    try {
      writeSync(fd, 'first\n');
      expect(keepLogSmall(log, 100, fd)).toBe(false);
      expect(existsSync(`${log}.1`)).toBe(false);
      writeSync(fd, 'x'.repeat(100));
      expect(keepLogSmall(log, 100, fd)).toBe(true);
      expect(statSync(log).size).toBe(0);
      expect(readFileSync(`${log}.1`, 'utf8')).toBe(`first\n${'x'.repeat(100)}`);
      writeSync(fd, 'next\n');
      expect(readFileSync(log, 'utf8')).toBe('next\n'); // the same open file goes on
      writeSync(fd, 'y'.repeat(100));
      expect(keepLogSmall(log, 100, fd)).toBe(true);
      expect(readFileSync(`${log}.1`, 'utf8')).toBe(`next\n${'y'.repeat(100)}`); // one copy, not a growing row
    } finally {
      closeSync(fd);
    }
  },
);

it('it leaves every other file alone, and never fails', () => {
  const dir = tempDir('dnba-log-');
  const mine = join(dir, 'mine');
  const other = join(dir, 'other');
  writeFileSync(other, 'z'.repeat(500));
  const fd = openSync(mine, 'a');
  try {
    writeSync(fd, 'x'.repeat(500));
    expect(keepLogSmall(other, 100, fd)).toBe(false);
    expect(keepLogSmall(join(dir, 'none'), 100, fd)).toBe(false);
    expect(statSync(mine).size).toBe(500);
    expect(statSync(other).size).toBe(500);
  } finally {
    closeSync(fd);
  }
  expect(keepLogSmall(mine, 100, fd)).toBe(false); // closed
});

it('is asked before every round, and looks at the file the plist names', async () => {
  const plist = readFileSync(new URL('../packaging/com.donotbelieve.agent.plist', import.meta.url), 'utf8');
  expect(plist.match(/<key>Standard(?:Out|Error)Path<\/key><string>([^<]+)</g)).toHaveLength(2);
  expect(plist.split(`<string>${MAC_LOG}</string>`)).toHaveLength(3);
  let rounds = 0;
  const a = new DeviceAgent({
    stateDir: tempDir('dnba-'),
    log: () => undefined,
    beforeRound: () => {
      rounds++;
    },
  });
  await a.run(60_000);
  a.stop();
  expect(rounds).toBe(1);
});
