/**
 * Diagnostics for support. Works when the API does not start; changes nothing. Secrets, people's addresses and public IP
 * addresses are removed from everything it prints (lib/scrub.ts).
 *   node apps/api/src/db/diagnose-cli.ts report [--api-stopped]   what is installed, how it is set up, what is wrong
 *   node apps/api/src/db/diagnose-cli.ts scrub  < log             the same log, safe to send
 * `scrub` also accepts a .env file before the log, followed by a line "---- log ----": its secrets are removed as well.
 * DNB_DIAGNOSTICS_SALT: use the same value for several calls to get the same stand-ins.
 * Single server: infra/single-server/diagnostics.sh does all of it and makes one file.
 */
import { text } from 'node:stream/consumers';
import { diagnosticsCommand } from '../services/diagnostics.ts';

const out = await diagnosticsCommand(process.argv.slice(2), () => text(process.stdin));
if (out === null) console.error('usage: diagnose-cli.ts report [--api-stopped] | scrub < log');
else
  await new Promise<void>((r) => {
    process.stdout.write(out, () => r());
  });
process.exit(out === null ? 2 : 0); // a hung database connection must not keep it open
