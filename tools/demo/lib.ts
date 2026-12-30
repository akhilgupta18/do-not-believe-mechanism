/** Shared by the demos in this folder: the page that stands in for Slack and Teams, and small helpers. */
import { createServer } from 'node:http';

export const CONSOLE = 'http://localhost:8080';
export const CHAT = 'http://localhost:8026';
export const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
export const esc = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
export async function waitFor<T>(
  what: string,
  f: () => Promise<T | undefined> | T | undefined,
  seconds = 20,
): Promise<T> {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(200)) {
    try {
      const v = await f();
      if (v) return v;
    } catch {
      /* not up yet */
    }
  }
  throw new Error(`${what}: nothing after ${seconds} s`);
}
export const step = (t: string) => console.log(`\n${t}`);
export const ok = (t: string) => console.log(`  ok  ${t}`);
export function must(r: { status: number; text: string }, what: string) {
  if (r.status >= 300) throw new Error(`${what}: HTTP ${r.status} ${r.text.slice(0, 300)}`);
}

// ---- A page that shows what Slack and Teams would have received ----
export interface Post {
  app: 'Slack' | 'Teams';
  at: string;
  title: string;
  intro: string;
  items: string[];
  button: string;
}
export const posts: Post[] = [];
function read(app: Post['app'], b: any): Post {
  const at = new Date().toISOString().slice(11, 19);
  if (app === 'Slack') {
    const of = (t: string) => b.blocks.filter((x: any) => x.type === t);
    return {
      app,
      at,
      title: of('header')[0].text.text,
      intro: of('context')[0].elements[0].text,
      items: of('section').map((x: any) => x.text.text),
      button: of('actions')[0].elements[0].text.text,
    };
  }
  const c = b.attachments[0].content;
  const text = (x: any): string => x.inlines[0].text;
  return {
    app,
    at,
    title: text(c.body[0]),
    intro: text(c.body[1]),
    items: c.body.slice(2).map((x: any) => x.items.map(text).join('\n')),
    button: c.actions[0].title,
  };
}
const page =
  () => `<!doctype html><meta charset="utf-8"><meta http-equiv="refresh" content="5"><title>Slack and Teams (demo)</title>
<style>body{font:14px/1.5 system-ui,sans-serif;margin:0;padding:24px;background:#f1f5f9;color:#0f172a}.cols{display:grid;grid-template-columns:1fr 1fr;gap:24px;max-width:1100px;margin:auto}
h2{font-size:15px}article{background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:14px 16px;margin-bottom:14px}article h3{margin:0;font-size:15px}small{color:#64748b}p{white-space:pre-line;margin:8px 0;border-left:3px solid #4f46e5;padding-left:10px}span{display:inline-block;border:1px solid #cbd5e1;border-radius:6px;padding:3px 10px}</style>
<div class="cols">${(['Slack', 'Teams'] as const)
    .map(
      (a) =>
        `<section><h2>${a} channel</h2>${
          posts
            .filter((p) => p.app === a)
            .reverse()
            .map(
              (p) =>
                `<article><h3>${esc(p.title)}</h3><small>${esc(p.intro)} ${p.at}</small>${p.items.map((i) => `<p>${esc(i)}</p>`).join('')}<span>${esc(p.button)}</span></article>`,
            )
            .join('') || '<small>Nothing yet</small>'
        }</section>`,
    )
    .join('')}</div>`;
export const chat = createServer((req, res) => {
  if (req.method !== 'POST') {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(page());
    return;
  }
  let raw = '';
  req.on('data', (d) => (raw += d));
  req.on('end', () => {
    posts.push(read(req.url === '/slack' ? 'Slack' : 'Teams', JSON.parse(raw)));
    res.writeHead(200);
    res.end('ok');
  });
});
export const startChat = () =>
  new Promise<void>((r, x) => {
    chat.once('error', x);
    chat.listen(8026, '127.0.0.1', r);
  });
export const stopChat = () => {
  chat.closeAllConnections();
  chat.close();
};
