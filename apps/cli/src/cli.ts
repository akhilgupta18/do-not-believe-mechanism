#!/usr/bin/env -S npx tsx
import { parseArgs } from 'node:util';
import { exchange, serve } from './client.ts';

const help = `dnb — Do Not Believe access client

Usage:
  dnb connect <alias> --code <code> [--local-port <port>] [--url <control-plane-url>]

Open the app in your portal and copy the command it shows; the code is valid for 5 minutes.
The app is then reachable on 127.0.0.1:<port> until your access session ends.
`;
const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: { code: { type: 'string' }, 'local-port': { type: 'string' }, url: { type: 'string' }, help: { type: 'boolean', short: 'h' } },
});
if (values.help || positionals[0] !== 'connect' || !positionals[1] || !values.code) { console.log(help); process.exit(values.help ? 0 : 1); }

const url = values.url ?? process.env.DNB_URL ?? 'http://localhost:8080';
try {
  const info = await exchange(url, values.code);
  if (info.app.alias !== positionals[1]) console.warn(`Note: this code is for "${info.app.alias}", not "${positionals[1]}".`);
  const port = Number(values['local-port'] ?? 18443);
  await serve({ url, token: info.token, localPort: port, log: (m) => console.error(m) });
  console.log(`✔ ${info.app.name} is available on 127.0.0.1:${port} until ${new Date(info.expiresAt).toLocaleTimeString()}.`);
  console.log('  Every connection is checked against your organization\'s access policy. Press Ctrl-C to stop.');
  const stop = () => process.exit(0);
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
} catch (e) {
  console.error(`✖ ${(e as Error).message}`);
  process.exit(1);
}
