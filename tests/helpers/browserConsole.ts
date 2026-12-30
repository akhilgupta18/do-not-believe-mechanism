import WebSocket from 'ws';
import { Client } from './harness.ts';
import type { TcpBench } from './tcpApp.ts';

/** What the console page in the browser does, without the page. */
export async function browserTicket(b: TcpBench, appId: string, who = 'alice') {
  const c = new Client(b.h.app);
  await c.login(who);
  await c.post(`/api/portal/devices/dev_${who}_mbp/use-demo`);
  const r = await c.post(`/api/portal/apps/${appId}/access`, { browser: true });
  return {
    c,
    status: r.status,
    body: r.body,
    ticket: r.body?.launch?.ticket as string,
    sessionId: r.body?.sessionId as string,
  };
}
export interface Page {
  screen: string;
  said: Record<string, any>[];
  closed?: { code: number; reason: string };
  type: (s: string) => void;
  say: (m: object) => void;
  until: (f: (p: Page) => unknown, ms?: number) => Promise<void>;
  close: () => void;
}
export function openPage(
  b: TcpBench,
  c: Client,
  start: object,
  origin: string | null = b.h.app.deps.config.webOrigin,
): Page {
  const ws = new WebSocket(`${b.base.replace('http', 'ws')}/api/portal/console`, {
    headers: { cookie: c.cookieHeader(), ...(origin === null ? {} : { origin }) },
  });
  const p: Page = {
    screen: '',
    said: [],
    type: (s) => ws.send(Buffer.from(s)),
    say: (m) => ws.send(JSON.stringify(m)),
    close: () => ws.close(),
    until: async (f, ms = 10_000) => {
      for (const end = Date.now() + ms; !f(p);) {
        if (Date.now() > end)
          throw new Error(
            `not in time: ${JSON.stringify({ screen: p.screen.slice(-300), said: p.said.slice(-3), closed: p.closed })}`,
          );
        await new Promise((r) => setTimeout(r, 30));
      }
    },
  };
  ws.on('open', () => ws.send(JSON.stringify(start)));
  ws.on('error', () => undefined);
  ws.on('message', (d: Buffer, binary: boolean) => {
    if (binary) p.screen += d.toString();
    else p.said.push(JSON.parse(String(d)) as Record<string, unknown>);
  });
  ws.on('close', (code, reason) => {
    p.closed = { code, reason: String(reason) };
  });
  return p;
}
