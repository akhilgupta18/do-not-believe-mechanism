import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { afterAll } from 'vitest';

const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs.splice(0)) rmSync(d, { recursive: true, force: true });
});

/**
 * A temporary directory that is removed after the test file. Use this instead of mkdtempSync: connector and agent
 * state directories hold secrets and private keys, and leftovers fill the disk.
 */
export function tempDir(prefix = 'dnb-'): string {
  const d = mkdtempSync(join(tmpdir(), prefix));
  dirs.push(d);
  return d;
}
