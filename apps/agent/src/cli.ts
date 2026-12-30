#!/usr/bin/env node
import { programProblem } from './ownProgram.ts';
import { enclaveKeyStore } from './enclaveKeyStore.ts';
import { tpmProblem } from './tpmKeyStore.ts';
import { windowsKeyStore } from './windowsKeyStore.ts';
import { parseArgs } from 'node:util';
import { AGENT_VERSION, defaultStateDir, DeviceAgent } from './agent.ts';
import { enrollCommand } from './enrollCommand.ts';
import { collectFacts, systemTool } from './collectors.ts';
import { searching } from './detect.ts';
import { HEALTH_CHECKS } from './health.ts';
import { keepLogSmall } from './logFile.ts';
import {
  forgetOldTransfers,
  defaultRunner,
  installBrowserCert,
  browserStores,
  makeBrowserKey,
  dropBrowserKey,
  removeBrowserCert,
  type StoreResult,
} from './browserCert.ts';
import { existsSync } from 'node:fs';
import { forgetHalfDone, importAsMyself, ownSid, personSid } from './windowsPerson.ts';
import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline/promises';

/**
 * The claim link comes from the server: only ever open the exact shape we expect, on the control plane's own host or
 * the console address it gives with the link (the console can have its own name), never a file: URL, another site,
 * or shell metacharacters.
 */
export function safeClaimUrl(raw: string, controlPlane: string, webOrigin?: string): string | null {
  try {
    const u = new URL(raw);
    const hosts = new Set([new URL(controlPlane).hostname]);
    if (webOrigin)
      try {
        hosts.add(new URL(webOrigin).hostname);
      } catch {
        /* not an address: only the control plane */
      }
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    if (!(u.protocol === 'https:' || (u.protocol === 'http:' && local))) return null;
    if (
      u.username ||
      u.password ||
      u.search ||
      !hosts.has(u.hostname) ||
      u.pathname !== '/portal/device/claim' ||
      !/^#dnbcl_[A-Za-z0-9_-]{10,200}$/.test(u.hash)
    )
      return null;
    return u.toString();
  } catch {
    return null;
  }
}

/** Open a URL in this machine's default browser (best effort; headless machines just print it). */
function openBrowser(url: string) {
  // Windows: rundll32 receives the URL as one argument (no cmd.exe, so & | ^ are never interpreted).
  const [cmd, args] =
    process.platform === 'darwin'
      ? [systemTool('open'), [url]]
      : process.platform === 'win32'
        ? [systemTool('rundll32'), ['url.dll,FileProtocolHandler', url]]
        : ['xdg-open', [url]];
  try {
    spawn(cmd as string, args as string[], { stdio: 'ignore', detached: true, shell: false })
      .on('error', () => undefined)
      .unref();
  } catch {
    /* print only */
  }
}
const showClaim = (raw: string, controlPlane: string, webOrigin?: string) => {
  const url = safeClaimUrl(raw, controlPlane, webOrigin);
  if (!url) {
    console.error('dnb-agent: the server returned an unexpected claim link; not opening it.');
    return;
  }
  console.log(
    `\nTo use this computer's browser with this device, open (on THIS computer, within 30 minutes):\n  ${url}\n`,
  );
  // As root (sudo dnb-agent enroll) a browser would start as root: the single-use link would bind root's profile, not
  // the person's. Print it only; they open it in their own browser.
  if (process.getuid?.() === 0) {
    console.log('Open it in your own browser (not as root).');
    return;
  }
  if (!values['no-browser']) openBrowser(url);
};

const { positionals, values } = parseArgs({
  allowPositionals: true,
  options: {
    url: { type: 'string' },
    code: { type: 'string' },
    begin: { type: 'boolean', default: false },
    name: { type: 'string' },
    interval: { type: 'string' },
    look: { type: 'string' },
    'state-dir': { type: 'string' },
    'no-browser': { type: 'boolean', default: false },
    'no-browser-cert': { type: 'boolean', default: false },
    off: { type: 'boolean', default: false },
    tpm: { type: 'boolean', default: false },
    'no-tpm': { type: 'boolean', default: false },
    person: { type: 'string' },
    from: { type: 'string' },
    all: { type: 'boolean', default: false },
    help: { type: 'boolean', short: 'h' },
  },
});
const cmd = positionals[0];
const usage = `dnb-agent ${AGENT_VERSION} — Do Not Believe device agent

  dnb-agent facts [--all]                           show what this device reports (and why); --all also runs the
                                                   deeper checks your organization did not ask for (nothing is sent)
  dnb-agent enroll --url <control plane> [--name <device name>] [--no-browser-cert]
                                                   prints a link: open it signed in to your portal, and type the code it
                                                   shows (only this computer's agent can use it); also puts the device
                                                   certificate into this user's browsers (not with --no-browser-cert)
  dnb-agent enroll … --tpm | --no-tpm               keep the device key in the security chip (TPM, Secure Enclave),
                                                   where nobody can copy it, or don't. Without either: in the
                                                   chip, if there is one (Linux: and tpm2-tools is installed)
  dnb-agent enroll --url <control plane> --begin    the link only (scripts); then: enroll --url … --code <code>
  dnb-agent run [--interval <seconds>] [--look <seconds>]
                                                   check in periodically (run as a service), and at once when a look
                                                   shows a change (every 20 seconds, on Windows 60; 0: don't look)
  dnb-agent claim [--no-browser]                    bind a browser on THIS computer to this device
  dnb-agent browser-cert [--off]                    put the device certificate into this user's browsers (again), or
                                                   take it out and stop doing so (--off). As administrator:
                                                   --person <account> for whoever uses this computer (also for enroll).
                                                   Windows, Linux: --tpm makes their key in the security chip,
                                                   --no-tpm not
  dnb-agent checkin                                 check in once
  dnb-agent status                                  enrollment state

  State: --state-dir or DNB_AGENT_STATE_DIR (default per OS). Extra EDR process names: DNB_AGENT_EDR_PROCESSES.`;
if (values.help || !cmd) {
  console.log(usage);
  process.exit(cmd ? 0 : 2);
}
// Started by the service as the person whose store it is: it needs nothing else of this program.
if (cmd === 'import-browser-cert') {
  const say = (why: string) => console.error(`dnb-agent: the certificate was not taken in: ${why}`);
  let ok = false;
  try {
    ok = !!values.from && importAsMyself(values.from, defaultRunner, say);
  } catch (e) {
    say((e as Error).message); /* such as a folder that is not for us */
  }
  process.exit(ok ? 0 : 1);
}
/** Whose browsers. Said by name, identifier (Windows) or user number; undefined = whoever is known already. */
/** What to type to start this program the same way again. */
const startedAs = () => {
  const path = /node(\.exe)?$/i.test(process.execPath) ? 'dnb-agent' : process.execPath;
  if (process.platform === 'win32') return path.includes(' ') ? `& "${path}"` : path;
  return `${process.getuid?.() === 0 ? 'sudo ' : ''}${/\s/.test(path) ? `"${path}"` : path}`;
};
const person = (): string | undefined => {
  if (values.person === undefined) return undefined;
  if (process.platform !== 'win32') {
    if (process.getuid?.() !== 0) {
      console.error('dnb-agent: --person needs administrator rights: run this with sudo');
      process.exit(2);
    }
    const uid = /^\d+$/.test(values.person)
      ? values.person
      : /^[a-z_][a-z0-9_.@-]{0,63}\$?$/i.test(values.person)
        ? defaultRunner('id', ['-u', values.person]).stdout.trim()
        : '';
    if (!/^[1-9]\d*$/.test(uid)) {
      console.error(`dnb-agent: there is no person with the account "${values.person}" on this computer`);
      process.exit(2);
    }
    return uid;
  }
  const sid = personSid(values.person, defaultRunner);
  if (!sid) {
    console.error(`dnb-agent: there is no person with the account "${values.person}" on this computer`);
    process.exit(2);
  }
  return sid;
};
/** What a crash in the middle of an earlier transfer to the browsers left behind. */
const tidy = () => (process.platform === 'win32' ? forgetHalfDone(agent.stateDir) : forgetOldTransfers());
const CHIPS = { tpm: 'TPM chip', 'secure-enclave': 'Secure Enclave' };
/** Linux: the agent's own default. */
const deviceKeyStores = () => {
  if (process.platform === 'win32')
    return [windowsKeyStore(true, defaultRunner), windowsKeyStore(false, defaultRunner)];
  return process.platform === 'darwin' ? [enclaveKeyStore(defaultRunner)] : undefined;
};
const agent: DeviceAgent = new DeviceAgent({
  stores: deviceKeyStores(),
  stateDir: values['state-dir'],
  beforeRound: () => {
    if (process.platform === 'darwin') keepLogSmall();
    tidy();
  },
  browserStore: {
    stores: (i) => browserStores(i),
    makeKey: (i) => makeBrowserKey(i),
    dropKey: (i) => dropBrowserKey(i),
    install: (i) => {
      tidy();
      return installBrowserCert(i);
    },
    remove: (i) => {
      tidy();
      return removeBrowserCert(i);
    },
  },
});
const NEEDS_ADMIN = `dnb-agent: this computer is enrolled, but its key is kept for administrators (${agent.stateDir}). Run this ${process.platform === 'win32' ? "in an administrator's PowerShell" : 'with sudo'}.`;
/** The system's own folder is there: enrolled with administrator rights, and this command was started without. */
const asService =
  process.platform !== 'win32' &&
  process.getuid?.() !== 0 &&
  !values['state-dir'] &&
  !process.env.DNB_AGENT_STATE_DIR &&
  existsSync(defaultStateDir(process.platform, true));
const NOT_ENROLLED = asService
  ? 'dnb-agent: nothing is enrolled for your account, but this computer has a device agent that runs as a service: run this with sudo'
  : 'dnb-agent: not enrolled yet (dnb-agent enroll --url …)';
const showStores = (r: StoreResult[] | undefined) => {
  for (const x of r ?? []) console.log(`  ${x.ok ? '✓' : '✗'} ${x.store}${x.detail ? `: ${x.detail}` : ''}`);
};
try {
  if (cmd === 'facts')
    console.log(
      JSON.stringify(
        await collectFacts(
          undefined,
          undefined,
          values.all ? HEALTH_CHECKS : (agent.state?.collect ?? []),
          agent.rules(true),
        ),
        null,
        2,
      ),
    );
  else if (cmd === 'enroll') {
    if (!values.url) {
      console.error('enroll needs --url');
      process.exit(2);
    }
    const chip = values.tpm && process.platform === 'linux' ? tpmProblem() : undefined;
    if (chip) {
      console.error(`dnb-agent: ${chip}`);
      process.exit(2);
    }
    const open = programProblem();
    if (open) {
      console.error(`dnb-agent: not enrolled: ${open}.`);
      process.exit(2);
    }
    const interactive = process.stdin.isTTY && !values.begin;
    const r = await enrollCommand(
      agent,
      {
        url: values.url,
        code: values.code,
        begin: values.begin,
        name: values.name,
        browserCert: !values['no-browser-cert'],
        tpm: values.tpm ? true : values['no-tpm'] ? false : undefined,
        person: person(),
        program: startedAs(),
        stateDir: values['state-dir'],
      },
      {
        print: (l) => console.log(l),
        ask: interactive
          ? async () => {
              const rl = createInterface({ input: process.stdin, output: process.stdout });
              try {
                return await rl.question('Then type the code the portal shows: ');
              } finally {
                rl.close();
              }
            }
          : undefined,
        open: process.getuid?.() !== 0 && !values['no-browser'] ? openBrowser : undefined,
      },
    );
    if (!r) process.exit(0);
    console.log(`Enrolled as ${r.deviceId}. Posture: ${r.posture.status}.`);
    if (r.keyIsIn === 'windows') console.log('Windows keeps the device key, and gives it to nobody.');
    else if (r.keyIsIn !== 'file')
      console.log(`The device key is in this computer's ${CHIPS[r.keyIsIn]}: nobody can copy it.`);
    if (r.browser) {
      console.log('Device certificate for browsers:');
      showStores(r.browser);
    }
    if (r.claimUrl) showClaim(r.claimUrl, values.url, r.webOrigin);
    console.log('Then run the agent as a service: dnb-agent run');
  } else if (cmd === 'claim') {
    if (!agent.state && agent.locked()) {
      console.error(NEEDS_ADMIN);
      process.exit(1);
    }
    if (!agent.state) {
      console.error(NOT_ENROLLED);
      process.exit(2);
    }
    const link = await agent.claimLink();
    showClaim(link.claimUrl, agent.state.url, link.webOrigin);
  } else if (cmd === 'browser-cert') {
    if (!agent.state && agent.locked()) {
      console.error(
        `dnb-agent: this computer is enrolled, but its key is kept for administrators (${agent.stateDir}). Its service puts the certificate into your browsers while you are signed in. If it is missing, an administrator runs: dnb-agent browser-cert --person <your Windows account>`,
      );
      process.exit(1);
    }
    if (!agent.state) {
      console.error(NOT_ENROLLED);
      process.exit(2);
    }
    // By hand and nobody known yet: the one who runs it. The service then goes on for them.
    const me =
      process.platform === 'win32' && !agent.state.browserSid
        ? personSid(ownSid(defaultRunner) ?? '', defaultRunner)
        : undefined;
    if ((values.tpm || values['no-tpm']) && process.platform === 'darwin') {
      console.error("dnb-agent: the browsers' key can be in the security chip only on Windows and Linux so far.");
      process.exit(2);
    }
    const r = await agent.browserCert(
      !values.off,
      person() ?? me,
      values.tpm ? true : values['no-tpm'] ? false : undefined,
    );
    console.log(
      values.off
        ? 'Taking the device certificate out of the browsers; it will not be installed again (run without --off to undo):'
        : 'Device certificate for browsers:',
    );
    showStores(r);
    if (values.off && r.some((x) => !x.ok))
      console.error(
        'dnb-agent: it is still in the stores marked ✗. Run this again, on Windows while that person is signed in.',
      );
    if (r.some((x) => !x.ok)) process.exit(1);
  } else if (cmd === 'checkin') console.log(JSON.stringify(await agent.checkin(), null, 2));
  else if (cmd === 'status' && !agent.state && agent.locked()) {
    console.log(
      JSON.stringify(
        { enrolled: true, stateFile: agent.statePath, note: 'Details need administrator rights' },
        null,
        2,
      ),
    );
  } else if (cmd === 'status')
    console.log(
      JSON.stringify(
        agent.state
          ? {
              enrolled: true,
              url: new URL(agent.state.url).origin,
              deviceId: agent.state.deviceId,
              certificateUntil: agent.state.certNotAfter ?? null,
              keyIsIn:
                agent.state.keyStore === 'windows'
                  ? "Windows' key store"
                  : agent.state.keyStore
                    ? `the ${CHIPS[agent.state.keyStore]}`
                    : 'a file',
              stateFile: agent.statePath,
            }
          : { enrolled: false, stateFile: agent.statePath },
        null,
        2,
      ),
    );
  else if (cmd === 'run') {
    // Somebody may have opened the folder since. Said, not stopped: a changed program wouldn't ask.
    const say = (msg: string) => console.error(JSON.stringify({ time: new Date().toISOString(), level: 'error', msg }));
    const open = programProblem(undefined, true);
    if (open) say(open);
    const seconds = Number(values.interval ?? 300);
    if (!Number.isFinite(seconds)) {
      console.error('--interval must be a number of seconds');
      process.exit(2);
    }
    const look = Number(values.look ?? (process.platform === 'win32' ? 60 : 20));
    if (!Number.isFinite(look) || look < 0) {
      console.error('--look must be a number of seconds, or 0');
      process.exit(2);
    }
    await agent.run(Math.min(86_400, Math.max(30, seconds)) * 1000, look && Math.max(5, look) * 1000);
    // Revoked: exit 0 so the service manager doesn't restart-loop against a dead credential.
    if (!agent.running) process.exit(agent.wasRevoked ? 0 : 1);
    for (const sig of ['SIGINT', 'SIGTERM'] as const)
      process.on(sig, () => {
        agent.stop();
        process.exit(0);
      });
  } else {
    console.error(usage);
    process.exit(2);
  }
  // A search that goes on (a network drive that is down) must not keep a single command from ending.
  if (cmd !== 'run' && searching()) process.exit(0);
} catch (e) {
  console.error(`dnb-agent: ${(e as Error).message}`);
  process.exit(1);
}
