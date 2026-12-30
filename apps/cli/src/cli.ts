#!/usr/bin/env node
import { constants } from 'node:os';
import { createInterface } from 'node:readline/promises';
import { parseArgs } from 'node:util';
import { spawn } from 'node:child_process';
import { connect, howToSignIn, plain, serve } from './client.ts';
import { Service } from './service.ts';

const help = `dnb — Do Not Believe access client

Usage:
  dnb connect <alias> [--local-port <port>] [--url <control-plane-url>] [-- <command>]

It prints a link: open it in the browser where you are signed in to your portal, and type the code
the portal shows into dnb. Only this dnb can use that code. The app is then reachable on
127.0.0.1:<port> until your access session ends. With a command, dnb runs it, and stops when it is done.

For services and CI jobs, which sign in with what GitHub Actions, GitLab or Kubernetes signs for them:
  dnb connect <alias> --service <client-id> [--id-token-file <file>] [-- <command>]
  dnb token --service <client-id>       prints a token (for services that don't need a key of their own)
`;
const options = {
  'local-port': { type: 'string' },
  url: { type: 'string' },
  service: { type: 'string' },
  'id-token-file': { type: 'string' },
  help: { type: 'boolean', short: 'h' },
} as const;
const read = () => {
  try {
    return parseArgs({ allowPositionals: true, options });
  } catch (e) {
    console.error(`✖ ${(e as Error).message}\n\n${help}`);
    process.exit(1);
  }
};
const { positionals, values } = read();
const [what, alias, ...command] = positionals;
const url = values.url ?? process.env.DNB_URL ?? 'http://localhost:8080';
const known = (what === 'connect' && alias) || (what === 'token' && values.service && !alias);
if (values.help || !known) {
  console.log(help);
  process.exit(values.help ? 0 : 1);
}
const fail = (e: unknown): never => {
  console.error(
    `✖ ${(e as NodeJS.ErrnoException).code === 'EADDRINUSE' ? `Port ${port} on this computer is in use (another dnb connect?). Choose another one with --local-port.` : (e as Error).message}`,
  );
  process.exit(1);
};
const service = (ownKey: boolean) =>
  new Service({ url, clientId: values.service!, file: values['id-token-file'], ownKey });
/** Runs what was given after "--" while the way is open, and ends as it ends. */
const andThen = () => {
  const [program, ...args] = command;
  const stop = () => process.exit(0);
  if (!program) {
    process.on('SIGINT', stop);
    process.on('SIGTERM', stop);
    return;
  }
  const child = spawn(program, args, { stdio: 'inherit' })
    .on('error', fail)
    .on('close', (code, signal) => process.exit(code ?? (signal ? 128 + constants.signals[signal] : 1)));
  // Ctrl-C reaches the program itself (psql stops the statement and goes on). The way stays open until it ends.
  process.on('SIGINT', () => undefined);
  process.on('SIGTERM', () => {
    child.kill('SIGTERM');
  });
};

const port = Number(values['local-port'] ?? 18443);
if (!Number.isInteger(port) || port < 1 || port > 65_535) {
  console.error('✖ --local-port must be a number from 1 to 65535.');
  process.exit(1);
}
if (what === 'token') {
  try {
    console.log(await service(false).access());
    process.exit(0);
  } catch (e) {
    fail(e);
  }
}
if (values.service) {
  try {
    const me = service(true);
    await me.access(); // says at once if something is wrong
    await serve({
      url,
      token: '',
      localPort: port,
      service: { alias: alias!.toLowerCase(), headers: () => me.headers() },
      onClosed: ({ code }) => {
        if (code === 4401) me.forget();
      },
      log: (m) => console.error(plain(m)),
    });
    console.error(`✔ ${alias} is available on 127.0.0.1:${port}.`);
    andThen();
  } catch (e) {
    fail(e);
  }
} else
  try {
    const { info } = await connect({
      url,
      alias: alias!.toLowerCase(),
      localPort: port,
      show: (link) => console.error(`Open this link in the browser where you are signed in:\n\n  ${link}\n`),
      ask: async () => {
        const rl = createInterface({ input: process.stdin, output: process.stderr });
        const closed = new Promise<never>((_r, reject) => {
          rl.once('close', () =>
            reject(
              new Error('Nobody typed the code: dnb connect needs a terminal. Services and CI jobs use --service.'),
            ),
          );
        });
        try {
          return await Promise.race([rl.question('Then type the code the portal shows: '), closed]);
        } finally {
          rl.close();
        }
      },
      log: (m) => console.error(plain(m)),
    });
    console.log(
      `✔ ${info.app.name} is available on 127.0.0.1:${port} until ${new Date(info.expiresAt).toLocaleTimeString()}.`,
    );
    for (const line of howToSignIn(info, port)) console.log(`  ${line}`);
    console.log("  Every connection is checked against your organization's access policy. Press Ctrl-C to stop.");
    andThen();
  } catch (e) {
    fail(e);
  }
