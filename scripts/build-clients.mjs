/**
 * Builds dnb-agent (device agent) and dnb (client for SSH, databases and other TCP apps) as standalone programs for the
 * computer this runs on: dist/clients/. Users need neither Node.js nor this repository. Run it once per operating system
 * and processor you support (docs/guides/devices.md). The results are not code-signed.
 */
import { execFileSync } from 'node:child_process';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { build } from 'esbuild';

const root = resolve(import.meta.dirname, '..');
const out = join(root, 'dist/clients');
const tmp = join(out, '.build');
const [major] = process.versions.node.split('.').map(Number);
if (major < 26) {
  console.error(`This needs Node.js 26 or later (this is ${process.version}).`);
  process.exit(1);
}
rmSync(out, { recursive: true, force: true });
mkdirSync(tmp, { recursive: true });
for (const [name, entry] of [
  ['dnb-agent', 'apps/agent/src/cli.ts'],
  ['dnb', 'apps/cli/src/cli.ts'],
]) {
  const file = join(out, process.platform === 'win32' ? `${name}.exe` : name);
  await build({
    entryPoints: [join(root, entry)],
    outfile: join(tmp, `${name}.mjs`),
    bundle: true,
    platform: 'node',
    format: 'esm',
    logLevel: 'warning',
    banner: { js: "import { createRequire } from 'node:module'; const require = createRequire(import.meta.url);" },
  });
  writeFileSync(
    join(tmp, `${name}.json`),
    JSON.stringify({
      main: join(tmp, `${name}.mjs`),
      mainFormat: 'module',
      output: file,
      disableExperimentalSEAWarning: true,
    }),
  );
  execFileSync(process.execPath, ['--build-sea', join(tmp, `${name}.json`)], { stdio: 'inherit' });
  if (process.platform === 'darwin') execFileSync('/usr/bin/codesign', ['--sign', '-', '--force', file]); // macOS runs no unsigned program: "-" is a local signature
  console.log(`${file}  (${process.platform}/${process.arch})`);
}
rmSync(tmp, { recursive: true });
