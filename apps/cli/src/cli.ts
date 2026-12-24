#!/usr/bin/env node
import { createInterface } from 'node:readline/promises';
import { parseArgs } from 'node:util';
import { connect, plain } from './client.ts';

const help = `dnb — Do Not Believe access client

Usage:
  dnb connect <alias> [--local-port <port>] [--url <control-plane-url>]

It prints a link: open it in the browser where you are signed in to your portal, and type the code
the portal shows into dnb. Only this dnb can use that code. The app is then reachable on
127.0.0.1:<port> until your access session ends.
`;
const options = { 'local-port': { type: 'string' }, url: { type: 'string' }, help: { type: 'boolean', short: 'h' } } as const;
const read = () => { try { return parseArgs({ allowPositionals: true, options }); } catch (e) { console.error(`✖ ${(e as Error).message}\n\n${help}`); process.exit(1); } };
const { positionals, values } = read();
if (values.help || positionals[0] !== 'connect' || !positionals[1]) { console.log(help); process.exit(values.help ? 0 : 1); }

const port = Number(values['local-port'] ?? 18443);
if (!Number.isInteger(port) || port < 1 || port > 65_535) { console.error('✖ --local-port must be a number from 1 to 65535.'); process.exit(1); }
try {
  const { info } = await connect({
    url: values.url ?? process.env.DNB_URL ?? 'http://localhost:8080', alias: positionals[1].toLowerCase(), localPort: port,
    show: (link) => console.error(`Open this link in the browser where you are signed in:\n\n  ${link}\n`),
    ask: async () => { const rl = createInterface({ input: process.stdin, output: process.stderr }); try { return await rl.question('Then type the code the portal shows: '); } finally { rl.close(); } },
    log: (m) => console.error(plain(m)),
  });
  console.log(`✔ ${info.app.name} is available on 127.0.0.1:${port} until ${new Date(info.expiresAt).toLocaleTimeString()}.`);
  console.log('  Every connection is checked against your organization\'s access policy. Press Ctrl-C to stop.');
  const stop = () => process.exit(0);
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
} catch (e) {
  console.error(`✖ ${(e as NodeJS.ErrnoException).code === 'EADDRINUSE' ? `Port ${port} on this computer is in use (another dnb connect?). Choose another one with --local-port.` : (e as Error).message}`);
  process.exit(1);
}
