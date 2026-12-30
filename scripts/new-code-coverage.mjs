#!/usr/bin/env node
/**
 * New-code coverage gate, the same as SonarQube Cloud's but without an account (forks, your computer): of the lines added or changed since the base, at
 * least 80 % that the tests can run must have run. Reads the lcov reports `vitest run --coverage` writes.
 *
 *   node scripts/new-code-coverage.mjs [--base <git ref>] [--min 80]
 *
 * The base defaults to where this branch left origin/main, so on your computer it covers what you haven't pushed
 * (committed or not, new files included). CI passes the commit the push or pull request starts from.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';

const ROOT = resolve(import.meta.dirname, '..');
const args = process.argv.slice(2);
const arg = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : dflt;
};
const MIN = Number(arg('--min', '80'));
const REPORTS = ['coverage/lcov.info', 'apps/web/coverage/lcov.info'];
// eslint-disable-next-line sonarjs/no-os-command-from-path -- a developer tool in the developer's own shell (and CI): git is wherever PATH has it
const git = (...a) => execFileSync('git', a, { cwd: ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });

let base = arg('--base');
if (!base || /^0+$/.test(base)) {
  try {
    base = git('merge-base', 'origin/main', 'HEAD').trim();
  } catch {
    console.log('::warning::New-code coverage was NOT checked: no base to compare with (no origin/main); skipped.');
    process.exit(0);
  }
}

// The commit before a force-push is not in a fresh clone.
try {
  git('rev-parse', '--verify', '--quiet', `${base}^{commit}`);
} catch {
  console.log(
    `::warning::New-code coverage was NOT checked: the base ${base.slice(0, 7)} is not in this clone (after a force-push).`,
  );
  process.exit(0);
}

// Lines the tests can run, and whether they did: file (relative to the repository) → line → hit count.
const covered = new Map();
for (const r of REPORTS) {
  const f = resolve(ROOT, r);
  if (!existsSync(f)) {
    console.error(`New-code coverage: ${r} is missing. Run the tests with --coverage first.`);
    process.exit(2);
  }
  let file = null;
  for (const line of readFileSync(f, 'utf8').split('\n')) {
    if (line.startsWith('SF:')) {
      const p = line.slice(3).trim();
      file = relative(ROOT, isAbsolute(p) ? p : resolve(ROOT, p))
        .split('\\')
        .join('/'); // both reports name files from the repository root
      if (!covered.has(file)) covered.set(file, new Map());
    } else if (line.startsWith('DA:') && file) {
      const [n, hits] = line.slice(3).split(',').map(Number);
      const m = covered.get(file);
      m.set(n, Math.max(m.get(n) ?? 0, hits));
    }
  }
}

// Added or changed lines since the base: committed, staged and not yet staged; files git doesn't know yet count whole.
const changed = new Map();
let current = null;
for (const line of git('diff', '-U0', '--no-color', '--no-ext-diff', base, '--').split('\n')) {
  if (line.startsWith('+++ ')) {
    current = line === '+++ /dev/null' ? null : line.slice(6);
    continue;
  }
  const h = /^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@/.exec(line);
  if (h && current) {
    const start = Number(h[1]);
    const count = h[2] === undefined ? 1 : Number(h[2]);
    const s = changed.get(current) ?? new Set();
    for (let i = 0; i < count; i++) s.add(start + i);
    changed.set(current, s);
  }
}
for (const f of git('ls-files', '--others', '--exclude-standard').split('\n').filter(Boolean)) {
  if (!covered.has(f)) continue;
  changed.set(f, new Set(covered.get(f).keys()));
}

let total = 0,
  hit = 0;
const misses = [];
for (const [f, lines] of changed) {
  const m = covered.get(f);
  if (!m) continue; // not measured (tests, scripts, tools, infra)
  const missed = [];
  for (const n of lines) {
    if (!m.has(n)) continue;
    total++;
    if (m.get(n) > 0) hit++;
    else missed.push(n);
  }
  if (missed.length)
    misses.push(
      `${f}: ${missed.length} line${missed.length === 1 ? '' : 's'} not run (${missed.slice(0, 12).join(', ')}${missed.length > 12 ? ', …' : ''})`,
    );
}
const base7 = base.slice(0, 7);
if (!total) {
  console.log(`New-code coverage since ${base7}: no new or changed lines that tests can run.`);
  process.exit(0);
}
const pct = (100 * hit) / total;
console.log(
  `New-code coverage since ${base7}: ${pct.toFixed(1)} % of ${total} new or changed lines (minimum ${MIN} %).`,
);
if (pct < MIN) {
  console.log(misses.join('\n'));
  process.exit(1);
}
