import type { DeviceAgent } from './agent.ts';

export interface EnrollIO {
  print: (line: string) => void;
  /** Ask for the code; undefined when nobody can type it (no console): the link is printed and the command ends. */
  ask?: () => Promise<string>;
  /** Open the link in this machine's browser (not as root, not with --no-browser or --begin). */
  open?: (link: string) => void;
}

/** https (http on this machine only), no sign-in data in it, and exactly the portal's enrollment page. */
export function isEnrollLink(link: string): boolean {
  try {
    const u = new URL(link);
    const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
    return (
      (u.protocol === 'https:' || (u.protocol === 'http:' && local)) &&
      !u.username &&
      !u.password &&
      !u.hash &&
      u.pathname === '/portal/device' &&
      /^\?enroll=[\w-]{43}$/.test(u.search)
    );
  } catch {
    return false;
  }
}

/**
 * `dnb-agent enroll`: without a code, start (the agent's secret, and the link to open), then ask for the code if
 * someone can type it; with a code, finish what was started. Returns the enrollment, or null when only the link was shown.
 */
export async function enrollCommand(
  agent: DeviceAgent,
  o: {
    url: string;
    code?: string;
    begin?: boolean;
    name?: string;
    browserCert?: boolean;
    person?: string;
    tpm?: boolean;
    /** How this program was started, for the second command: `sudo /opt/dnb/dnb-agent`. */
    program?: string;
    stateDir?: string;
  },
  io: EnrollIO,
) {
  let code = o.code;
  // The second command is about the same wishes as the first.
  const again = `${o.tpm ? ' --tpm' : o.tpm === false ? ' --no-tpm' : ''}${o.browserCert === false && !o.tpm ? ' --no-browser-cert' : ''}${o.name ? ` --name "${o.name.replace(/["\\$`]/g, '')}"` : ''}${o.person ? ` --person ${o.person}` : ''}${o.stateDir ? ` --state-dir "${o.stateDir}"` : ''}`;
  if (!code) {
    const link = await agent.beginEnroll(o.url);
    io.print(`Open this link in the browser where you are signed in to your portal:\n\n  ${link}\n`);
    if (o.begin || !io.ask) {
      io.print(
        `Then run: ${o.program ?? 'dnb-agent'} enroll --url ${o.url} --code <the code the portal shows>${again}`,
      );
      return null;
    }
    // The server chose this address: only a portal page that asks for a code is opened, never a file, a share or a program.
    if (isEnrollLink(link)) io.open?.(link);
    else io.print('This is not the usual address of a portal, so it is not opened for you. Check it before you do.');
    code = (await io.ask()).trim();
  }
  return agent.enroll(o.url, code, o.name, { browserCert: o.browserCert, person: o.person, tpm: o.tpm });
}
