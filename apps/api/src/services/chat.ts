import type { AppDeps } from '../app.ts';
import { safePost } from '../lib/ssrf.ts';

/**
 * Alerts to a Slack or Microsoft Teams channel through an incoming webhook.
 *
 *  - The URL is a credential (whoever has it can post), so it is stored encrypted and never shown again.
 *  - Any public https address is accepted: Microsoft has changed the address of Teams webhooks before, and
 *    Slack-compatible tools exist. The SSRF guard applies, as for SIEM destinations.
 *  - Values from events (names, addresses, reasons) are shown as plain text: no links, no @channel mentions.
 */
export type ChatKind = 'slack' | 'teams';
export interface ChatMessage {
  title: string;
  intro: string;
  items: { title: string; detail: string }[];
  button: { label: string; url: string };
}
export type PostResult = { ok: true } | { ok: false; error: string };

const cut = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

export function slackBody(m: ChatMessage): object {
  const esc = (s: string) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const plain = (text: string) => ({ type: 'plain_text', text, emoji: false });
  return {
    text: esc(cut(`${m.title}: ${m.items[0]?.detail ?? ''}`, 300)), // notifications and screen readers
    unfurl_links: false,
    unfurl_media: false,
    blocks: [
      { type: 'header', text: plain(cut(m.title, 150)) },
      { type: 'context', elements: [plain(cut(m.intro, 300))] },
      // plain_text: Slack neither links nor mentions anything in it.
      ...m.items.flatMap((i) => [
        { type: 'section', text: plain(cut(i.title ? `${i.title}\n${i.detail}` : i.detail, 1000)) },
      ]),
      { type: 'actions', elements: [{ type: 'button', text: plain(m.button.label), url: m.button.url }] },
    ],
  };
}

/** Teams refuses messages over about 28 KB, and the same one would be refused again and again: shortened until it fits. */
export function teamsBody(m: ChatMessage): object {
  for (const [detail, items] of [
    [600, 30],
    [300, 30],
    [120, 30],
    [120, 10],
    [80, 5],
  ] as const) {
    const b = teamsCard({ ...m, items: m.items.slice(0, items) }, detail);
    if (Buffer.byteLength(JSON.stringify(b)) <= 25_000) return b;
  }
  return teamsCard({ ...m, items: [] }, 0);
}
function teamsCard(m: ChatMessage, max: number): object {
  // RichTextBlock shows its text as it is; a TextBlock would interpret Markdown (links).
  const rich = (text: string, o: object = {}) => ({
    type: 'RichTextBlock',
    inlines: [{ type: 'TextRun', text, ...o }],
  });
  return {
    type: 'message',
    attachments: [
      {
        contentType: 'application/vnd.microsoft.card.adaptive',
        contentUrl: null,
        content: {
          $schema: 'https://adaptivecards.io/schemas/adaptive-card.json',
          type: 'AdaptiveCard',
          version: '1.4',
          msteams: { width: 'Full' },
          body: [
            rich(cut(m.title, 200), { weight: 'Bolder', size: 'Large' }),
            rich(cut(m.intro, 300), { isSubtle: true }),
            ...m.items.map((i) => ({
              type: 'Container',
              separator: true,
              spacing: 'Medium',
              items: [...(i.title ? [rich(cut(i.title, 200), { weight: 'Bolder' })] : []), rich(cut(i.detail, max))],
            })),
          ],
          actions: [{ type: 'Action.OpenUrl', title: m.button.label, url: m.button.url }],
        },
      },
    ],
  };
}

/**
 * A webhook's address is its password, and servers like to repeat it ("Cannot POST /hooks/…"): taken out of whatever is said about it,
 * whole, as path and query, and each long part of the path alone.
 */
export function withoutAddress(text: string, url: string): string {
  const u = new URL(url);
  const parts = [
    url,
    u.pathname + u.search,
    u.pathname,
    u.search.slice(1),
    ...u.pathname.split('/').filter((x) => x.length >= 8),
  ];
  const all = [...new Set(parts.flatMap((x) => [x, decodeURIComponentSafe(x), encodeURIComponent(x)]))]
    .filter((x) => x.length > 1)
    .sort((a, b) => b.length - a.length);
  return all.reduce((t, x) => t.split(x).join('…'), text);
}
const decodeURIComponentSafe = (x: string) => {
  try {
    return decodeURIComponent(x);
  } catch {
    return x;
  }
};

/** Post one message. Never throws; the URL never appears in the error. */
export async function postToChat(
  d: Pick<AppDeps, 'config' | 'metrics'>,
  kind: ChatKind,
  url: string,
  m: ChatMessage,
): Promise<PostResult> {
  let r: PostResult;
  try {
    const res = await safePost(
      url,
      d.config.allowPrivateIdpUrls,
      JSON.stringify(kind === 'slack' ? slackBody(m) : teamsBody(m)),
      { 'content-type': 'application/json', 'user-agent': 'dnb-alerts/1' },
    );
    const said = withoutAddress(res.text, url).replace(/\s+/g, ' ').trim().slice(0, 200);
    // Teams can answer 200 and report the failure in the text.
    if (res.status >= 200 && res.status < 300 && !/delivery failed/i.test(said)) r = { ok: true };
    else if ([401, 403, 404, 410].includes(res.status))
      r = {
        ok: false,
        error: `${kind === 'slack' ? 'Slack' : 'Teams'} no longer accepts this webhook (HTTP ${res.status}${said ? `: ${said}` : ''}). Create a new one and save it here.`,
      };
    else r = { ok: false, error: `HTTP ${res.status}${said ? `: ${said}` : ''}` };
  } catch (e) {
    const x = e as Error & { cause?: Error };
    r = {
      ok: false,
      error:
        x.name === 'TimeoutError'
          ? 'No answer in time.'
          : withoutAddress(x.cause?.message ?? x.message, url).slice(0, 300),
    };
  }
  d.metrics.chatMessages.inc({ kind, result: r.ok ? 'success' : 'failure' });
  return r;
}
