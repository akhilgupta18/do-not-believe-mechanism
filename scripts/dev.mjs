#!/usr/bin/env node
// Local dev supervisor for `make dev`: runs the API, connector simulator and web console, each in
// its own process group, with prefixed output. On Ctrl-C / SIGTERM — or if any service exits —
// it terminates every group (SIGTERM, then SIGKILL after 5 s), so nothing is left running.
import { spawn } from 'node:child_process';

const services = [
  { name: 'api', color: 35, cmd: 'npx', args: ['tsx', 'watch', 'apps/api/src/server.ts'] },
  { name: 'connector', color: 33, cmd: 'npx', args: ['tsx', 'apps/connector/src/cli.ts', '--demo'] },
  { name: 'web', color: 36, cmd: 'npm', args: ['run', 'dev', '-w', '@dnb/web'] },
];

const children = new Map();
let stopping = false;

const prefix = (s, line) => `\x1b[${s.color}m${s.name.padEnd(9)}\x1b[0m| ${line}`;
const pipe = (s, stream, out) => {
  let buf = '';
  stream.on('data', (d) => {
    buf += d;
    const lines = buf.split('\n');
    buf = lines.pop();
    for (const l of lines) out.write(prefix(s, l) + '\n');
  });
};

for (const s of services) {
  // detached → the child leads a new process group, so we can signal the whole tree at once.
  const child = spawn(s.cmd, s.args, {
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
    env: { ...process.env, FORCE_COLOR: '1' },
  });
  children.set(s.name, child);
  pipe(s, child.stdout, process.stdout);
  pipe(s, child.stderr, process.stderr);
  child.on('exit', (code, signal) => {
    children.delete(s.name);
    if (!stopping) {
      process.stderr.write(prefix(s, `exited (${signal ?? code}); stopping the other services`) + '\n');
      void shutdown(code || 1);
    }
  });
}

const groupAlive = (pid) => {
  try {
    process.kill(-pid, 0);
    return true;
  } catch {
    return false;
  }
};

async function shutdown(code = 0) {
  if (stopping) return;
  stopping = true;
  const pids = [...children.values()].map((c) => c.pid).filter(Boolean);
  for (const pid of pids) {
    try {
      process.kill(-pid, 'SIGTERM');
    } catch {
      /* already gone */
    }
  }
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline && pids.some(groupAlive)) await new Promise((r) => setTimeout(r, 100));
  for (const pid of pids.filter(groupAlive)) {
    try {
      process.kill(-pid, 'SIGKILL');
    } catch {
      /* gone */
    }
  }
  process.exit(code);
}

process.on('SIGINT', () => void shutdown(0));
process.on('SIGTERM', () => void shutdown(0));
process.on('SIGHUP', () => void shutdown(0));
console.log(
  'Admin console: http://localhost:5173/admin   Portal: http://localhost:5173/portal   API docs: http://localhost:8080/api/docs   (Ctrl-C stops everything)',
);
