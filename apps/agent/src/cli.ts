#!/usr/bin/env node
import { parseArgs } from 'node:util';
import { AGENT_VERSION, DeviceAgent } from './agent.ts';
import { collectFacts } from './collectors.ts';
import { installBrowserCert, removeBrowserCert, type StoreResult } from './browserCert.ts';
import { spawn } from 'node:child_process';

/**
 * The claim link comes from the server: only ever open the exact shape we expect, on the control
 * plane's own host (never a file: URL, another site, or shell metacharacters).
 */
export function safeClaimUrl(raw: string, controlPlane: string): string | null {
  try {
    const u = new URL(raw); const cp = new URL(controlPlane);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    if (!(u.protocol === 'https:' || (u.protocol === 'http:' && local))) return null;
    if (u.username || u.password || u.search || u.hostname !== cp.hostname || u.pathname !== '/portal/device/claim' || !/^#dnbcl_[A-Za-z0-9_-]{10,200}$/.test(u.hash)) return null;
    return u.toString();
  } catch { return null; }
}

/** Open a URL in this machine's default browser (best effort; headless machines just print it). */
function openBrowser(url: string) {
  // Windows: rundll32 receives the URL as one argument (no cmd.exe, so & | ^ are never interpreted).
  const [cmd, args] = process.platform === 'darwin' ? ['open', [url]] : process.platform === 'win32' ? ['rundll32', ['url.dll,FileProtocolHandler', url]] : ['xdg-open', [url]];
  try { spawn(cmd as string, args as string[], { stdio: 'ignore', detached: true, shell: false }).on('error', () => undefined).unref(); } catch { /* print only */ }
}
const showClaim = (raw: string, controlPlane: string) => {
  const url = safeClaimUrl(raw, controlPlane);
  if (!url) { console.error('dnb-agent: the server returned an unexpected claim link; not opening it.'); return; }
  console.log(`\nTo use this computer's browser with this device, open (on THIS computer, within 30 minutes):\n  ${url}\n`);
  if (!values['no-browser']) openBrowser(url);
};

const { positionals, values } = parseArgs({ allowPositionals: true, options: {
  url: { type: 'string' }, code: { type: 'string' }, name: { type: 'string' }, interval: { type: 'string' }, 'state-dir': { type: 'string' }, 'no-browser': { type: 'boolean', default: false }, 'no-browser-cert': { type: 'boolean', default: false }, off: { type: 'boolean', default: false }, help: { type: 'boolean', short: 'h' },
} });
const cmd = positionals[0];
const usage = `dnb-agent ${AGENT_VERSION} — Do Not Believe device agent

  dnb-agent facts                                   show what this device reports (and why)
  dnb-agent enroll --url <control plane> --code <code> [--name <device name>] [--no-browser-cert]
                                                   enroll with a code from your portal (My device); also puts the
                                                   device certificate into this user's browsers (not with --no-browser-cert)
  dnb-agent run [--interval <seconds>]              check in periodically (run as a service)
  dnb-agent claim [--no-browser]                    bind a browser on THIS computer to this device
  dnb-agent browser-cert [--off]                    put the device certificate into this user's browsers (again), or
                                                   take it out and stop doing so (--off)
  dnb-agent checkin                                 check in once
  dnb-agent status                                  enrollment state

  State: --state-dir or DNB_AGENT_STATE_DIR (default per OS). Extra EDR process names: DNB_AGENT_EDR_PROCESSES.`;
if (values.help || !cmd) { console.log(usage); process.exit(cmd ? 0 : 2); }
const agent = new DeviceAgent({ stateDir: values['state-dir'], browserStore: { install: (i) => installBrowserCert(i), remove: (i) => removeBrowserCert(i) } });
const showStores = (r: StoreResult[] | undefined) => { for (const x of r ?? []) console.log(`  ${x.ok ? '✓' : '✗'} ${x.store}${x.detail ? `: ${x.detail}` : ''}`); };
try {
  if (cmd === 'facts') console.log(JSON.stringify(await collectFacts(), null, 2));
  else if (cmd === 'enroll') {
    if (!values.url || !values.code) { console.error('enroll needs --url and --code'); process.exit(2); }
    const r = await agent.enroll(values.url, values.code, values.name, { browserCert: !values['no-browser-cert'] });
    console.log(`Enrolled as ${r.deviceId}. Posture: ${r.posture.status}.`);
    if (r.browser) { console.log('Device certificate for browsers:'); showStores(r.browser); }
    if (r.claimUrl) showClaim(r.claimUrl, values.url);
    console.log('Then run the agent as a service: dnb-agent run');
  } else if (cmd === 'claim') {
    if (!agent.state) { console.error('dnb-agent: not enrolled yet (dnb-agent enroll --url … --code …)'); process.exit(2); }
    showClaim(await agent.claimLink(), agent.state.url);
  } else if (cmd === 'browser-cert') {
    if (!agent.state) { console.error('dnb-agent: not enrolled yet (dnb-agent enroll --url … --code …)'); process.exit(2); }
    const r = agent.browserCert(!values.off);
    console.log(values.off ? 'Device certificate removed from browsers; it will not be installed again (run without --off to undo):' : 'Device certificate for browsers:');
    showStores(r);
    if (!values.off && r.some((x) => !x.ok)) process.exit(1);
  } else if (cmd === 'checkin') console.log(JSON.stringify(await agent.checkin(), null, 2));
  else if (cmd === 'status') console.log(JSON.stringify(agent.state ? { enrolled: true, url: agent.state.url, deviceId: agent.state.deviceId, certificateUntil: agent.state.certNotAfter ?? null, stateFile: agent.statePath } : { enrolled: false, stateFile: agent.statePath }, null, 2));
  else if (cmd === 'run') {
    const seconds = Number(values.interval ?? 300);
    if (!Number.isFinite(seconds)) { console.error('--interval must be a number of seconds'); process.exit(2); }
    await agent.run(Math.max(30, seconds) * 1000);
    // Revoked: exit 0 so the service manager doesn't restart-loop against a dead credential.
    if (!agent.running) process.exit(agent.wasRevoked ? 0 : 1);
    for (const sig of ['SIGINT', 'SIGTERM'] as const) process.on(sig, () => { agent.stop(); process.exit(0); });
  } else { console.error(usage); process.exit(2); }
} catch (e) { console.error(`dnb-agent: ${(e as Error).message}`); process.exit(1); }
