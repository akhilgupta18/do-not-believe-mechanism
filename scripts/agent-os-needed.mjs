/**
 * Must a pull request be tried on Windows and macOS, and did that go well? For .github/workflows/agent-os.yml.
 *   node scripts/agent-os-needed.mjs <base commit>   → windows=true|false and macos=true|false
 *   node scripts/agent-os-needed.mjs --result        reads EVENT and NEEDS (the results of the other jobs); fails unless all is well
 * GitHub's own path filters would leave a required check waiting for ever when nothing matches.
 */
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const WINDOWS = [/^apps\/agent\/packaging\/.*\.ps1$/, /^apps\/agent\/src\/windows[^/]*$/, /^tests\/windows\//];
const MACOS = [/^apps\/agent\/packaging\/.*\.plist$/, /^apps\/agent\/src\/(mac[^/]*|der\.ts)$/, /^tests\/macos\//];
/** What both are made of or tried with. Whatever else lies in the agent's folder counts here, too: new files are not forgotten. */
const BOTH = [
  /^apps\/agent\//,
  /^tests\/(agent-os|helpers)\//,
  /^tests\/security\/review19-devices\.test\.ts$/,
  /^scripts\/(build-clients|agent-os-needed)\.mjs$/,
  /^apps\/(api\/src\/(routes\/devices|services\/device[^/]*)\.ts|cli\/)/,
  /^packages\//,
  /^(package\.json|package-lock\.json|\.nvmrc|vitest\.config\.ts|tsconfig[^/]*\.json)$/,
  /^\.github\/workflows\/(agent-os|release)\.yml$/,
];
/** @param {string[]} files */
export function needed(files) {
  const any = (list, f) => list.some((r) => r.test(f));
  const of = (mine, others) => files.some((f) => any(mine, f) || (any(BOTH, f) && !any(others, f)));
  return { windows: of(WINDOWS, MACOS), macos: of(MACOS, WINDOWS) };
}
/** @param {string} event @param {Record<string, {result: string, outputs?: Record<string, string>}>} needs → what is wrong */
export function problems(event, needs) {
  const { needed: which, ...jobs } = needs;
  const pr = event === 'pull_request';
  if (pr && which?.result !== 'success') return ['it is not known which systems this change concerns'];
  const names = Object.keys(jobs);
  if (names.length < 4) return ['not all jobs are here'];
  return names.flatMap((n) => {
    const wanted = !pr || which.outputs?.[n.startsWith('windows') ? 'windows' : 'macos'] === 'true';
    const good = jobs[n].result === 'success' || (!wanted && jobs[n].result === 'skipped');
    return good ? [] : [`${n}: ${jobs[n].result}`];
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [arg] = process.argv.slice(2);
  if (arg === '--result') {
    const bad = problems(process.env.EVENT ?? '', JSON.parse(process.env.NEEDS ?? '{}'));
    console.log(bad.length ? bad.join('\n') : 'All that was needed passed.');
    process.exitCode = bad.length ? 1 : 0;
  } else {
    if (!/^[0-9a-f]{40}$/.test(arg ?? '')) throw new Error('usage: agent-os-needed.mjs <base commit> | --result');
    // Without following renames: a file that was moved away counts under its old name, too.
    const git = ['diff', '--name-only', '--no-renames', '-z', `${arg}...HEAD`];
    const r = needed(
      execFileSync('/usr/bin/git', git, { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 })
        .split('\0')
        .filter(Boolean),
    );
    console.log(`windows=${r.windows}\nmacos=${r.macos}`);
  }
}
