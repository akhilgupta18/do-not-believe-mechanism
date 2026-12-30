import type { RpcMessage } from '@dnb/policy';
import type { AppDeps } from '../app.ts';
import type { Db } from '../db/index.ts';
import { canonical } from '../lib/audit.ts';
import { newId, sha256 } from '../lib/crypto.ts';
import type { AgentPrincipal } from './agents.ts';
import { layout, sendEmail } from './email.ts';

/**
 * "Ask me first": an agent acting for a person wants to change something, and the person decides about this one request.
 *
 *  - Bound to the whole request: method, address, content and the headers that reach the app. Changed in any of them, it is
 *    another request and is asked again. Headers that say nothing about the change are not shown, and not passed on either. An approval works once, within 10 minutes.
 *  - The person sees everything that is sent. What can't be shown whole (too long, not text, compressed) is refused instead:
 *    an agent, or whoever steers it, must not be able to hide the harmful part behind "…".
 *  - The agent's request waits for the answer for a while. After that the agent is told to send the same request again.
 *  - "No" counts for 10 minutes: asking again and again until someone clicks "yes" doesn't work, and counts as misbehaviour.
 */
export const SHOWN_BYTES = 16 * 1024;
const VALID_MINUTES = 10;
const MAX_OPEN = 5;
/** How long a request waits for the answer: shorter than the time after which usual HTTP clients give up. */
export const wait = { ms: 25_000, everyMs: 700 };

/** Headers that say nothing about what is done: the agent's own proof, the connection, and what changes with every request. */
const SILENT =
  /^(host|connection|keep-alive|content-length|transfer-encoding|te|trailer|upgrade|expect|date|user-agent|accept|accept-.*|proxy-.*|dpop|traceparent|tracestate|x-forwarded-.*|x-real-ip|forwarded|via|x-request-id|x-dnb-.*|mcp-session-id|mcp-protocol-version|last-event-id|cache-control|pragma|sec-.*)$/;

const WORDS = /^[\w*/;=,.+ -]{1,300}$/;
/** What of those the app still gets after an approval, and what it may look like. */
const HARMLESS: Record<string, RegExp> = {
  accept: WORDS,
  'accept-encoding': WORDS,
  'accept-language': WORDS,
  'accept-charset': WORDS,
  'mcp-session-id': /^[\x21-\x7e]{1,200}$/,
  'mcp-protocol-version': /^[\d-]{1,20}$/,
};
/**
 * The headers of an approved request as the app gets them: what the person didn't see stays here. The silent ones were not on the page,
 * and whoever steers the agent could have put anything into them (`User-Agent: ${jndi:…}`).
 */
export function onlyWhatWasSeen(headers: Record<string, string>): Record<string, string> {
  const kept = Object.entries(headers).filter(([k, v]) => !SILENT.test(k) || HARMLESS[k]?.test(v));
  return { ...Object.fromEntries(kept), 'user-agent': 'dnb-approved-agent' }; // some apps insist on one
}

/** What nobody can see on the page: control characters, and everything Unicode says is not drawn (marks for direction, tags, fillers). */
const HIDDEN = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\u0085\p{Cf}\p{Default_Ignorable_Code_Point}]/u;
/** The mark that makes "⚠" a colourful one is no secret. */
const UNSEEN = { test: (s: string) => HIDDEN.test(s.replace(/(\p{Extended_Pictographic}|[0-9#*])\ufe0f/gu, '$1')) };

export interface Asked {
  what: string;
  headers: Record<string, string>;
  body: string;
}
export type Shown = { ok: true; asked: Asked; hash: string } | { ok: false; reason: string };

/** Usual names for an agent's own credentials. Only their values are hidden on the page; under any other name everything is shown. */
const CREDENTIAL =
  /^(authorization|cookie|(x-)?(api-?key|auth-?(token|key)|access-token|csrf-token|xsrf-token)|private-token|x-(gitlab|vault|goog-api|amz-security|functions)-?(token|key)?)$/;
const masked = (headers: Record<string, string>) =>
  Object.fromEntries(Object.entries(headers).map(([k, v]) => [k, CREDENTIAL.test(k) ? '[REDACTED]' : v]));

/** `Authorization` and `Cookie` for the app: the person sees that the agent signs in there with something of its own (not what). */
export function httpRequest(o: {
  method: string;
  path: string;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer | undefined;
  tooLarge: boolean;
}): Shown {
  const headers = Object.fromEntries(
    Object.entries(o.headers)
      .filter(([k, v]) => v !== undefined && !SILENT.test(k))
      .map(([k, v]) => [k, String(v)]),
  );
  const no = (reason: string): Shown => ({ ok: false, reason: `A person has to approve this, and ${reason}.` });
  if (o.tooLarge || (o.body?.length ?? 0) + o.path.length > SHOWN_BYTES)
    return no(`it is too long to be checked by one (at most ${SHOWN_BYTES / 1024} KB)`);
  if (o.headers['content-encoding'] !== undefined && o.headers['content-encoding'] !== 'identity')
    return no('it is compressed: send it uncompressed');
  let body = '';
  if (o.body?.length) {
    try {
      body = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(o.body);
    } catch {
      return no('its content is not text');
    }
    if (UNSEEN.test(body)) return no('its content has characters that are not shown');
  }
  if (JSON.stringify(headers).length > 4096) return no('its headers are too long');
  if (UNSEEN.test(o.path) || unseenIn(headers)) return no('its address or headers have characters that are not shown');
  return {
    ok: true,
    asked: { what: `${o.method} ${o.path}`, headers: masked(headers), body },
    hash: sha256(canonical(['http', o.method, o.path, headers, sha256(o.body ?? Buffer.alloc(0))])),
  };
}
const unseenIn = (v: unknown): boolean =>
  typeof v === 'string'
    ? UNSEEN.test(v)
    : !!v && typeof v === 'object' && Object.entries(v).some(([k, x]) => UNSEEN.test(k) || unseenIn(x));
/** The number or short name a program gives a message, to know its answer. Anything longer could carry words to the server. */
const plainId = (v: unknown) =>
  v === undefined || v === null || typeof v === 'number' || (typeof v === 'string' && /^[\w.:-]{1,64}$/.test(v));
/**
 * The message of an approved call as the server gets it: only what the person was shown. Null: its number could hide something, so
 * nobody is asked.
 */
export function onlyTheCall(m: RpcMessage): RpcMessage | null {
  const meta = m.params?._meta as Record<string, unknown> | undefined;
  if (!plainId(m.id) || !plainId(meta?.progressToken)) return null;
  return { jsonrpc: '2.0', ...(m.id === undefined ? {} : { id: m.id }), method: m.method, params: m.params };
}
/**
 * An MCP tool call: the message's id changes when it is sent again, the call doesn't. Everything else that reaches the server
 * is shown and counts: other parameters beside the arguments, the query of the address, and the agent's own headers (some servers take settings from them).
 */
export function toolCall(
  tool: string,
  params: Record<string, unknown> | undefined,
  sent: Record<string, string | string[] | undefined> = {},
  query = '',
): Shown {
  const { name: _n, arguments: args, _meta, ...more } = params ?? {};
  const { progressToken: _p, ...meta } = (
    _meta && typeof _meta === 'object' && !Array.isArray(_meta) ? _meta : _meta === undefined ? {} : { _meta }
  ) as Record<string, unknown>; // the token only names the progress reports
  const extra = {
    ...more,
    ...(Object.keys(meta).length ? { _meta: meta } : {}),
    ...(query ? { 'query of the address': query } : {}),
  };
  const headers = Object.fromEntries(
    Object.entries(sent)
      .filter(([k, v]) => v !== undefined && k !== 'content-type' && !SILENT.test(k))
      .map(([k, v]) => [k, String(v)]),
  );
  const body = JSON.stringify(Object.keys(extra).length ? { arguments: args ?? {}, ...extra } : (args ?? {}), null, 2);
  if (body.length + JSON.stringify(headers).length > SHOWN_BYTES)
    return {
      ok: false,
      reason: `A person has to approve "${tool.slice(0, 120)}", and its arguments are too long to be checked by one (at most ${SHOWN_BYTES / 1024} KB).`,
    };
  if (UNSEEN.test(tool) || unseenIn(args) || unseenIn(extra) || unseenIn(headers))
    return {
      ok: false,
      reason: `A person has to approve "${tool.slice(0, 120)}", and its arguments have characters that are not shown.`,
    };
  return {
    ok: true,
    asked: { what: tool, headers: masked(headers), body },
    hash: sha256(canonical(['mcp', tool, args ?? {}, extra, headers])),
  };
}

export type Verdict =
  | { kind: 'go'; id: string }
  | {
      kind: 'refuse';
      code: 'APPROVAL_DENIED' | 'APPROVAL_PENDING' | 'APPROVAL_TOO_MANY';
      message: string;
      id?: string;
    };
const mailed = new Map<string, number>();

/** Asks, and waits. `gone`: the agent hung up. */
export async function askPerson(
  d: AppDeps,
  p: AgentPrincipal,
  app: { id: string; name: string; internal_host: string; internal_port: number },
  shown: Extract<Shown, { ok: true }>,
  o: { sourceIp: string; requestId: string; gone: () => boolean },
): Promise<Verdict> {
  const g = p.delegation!;
  const { db } = d;
  // For this app, and for the server it is now: the same address and content at another one is another change.
  const key = [g.id, sha256(`${app.id}|${app.internal_host}|${app.internal_port}|${shown.hash}`)];
  const audited = {
    tenantId: p.tenantId,
    actor: { type: 'agent' as const, id: p.agentId, label: p.agentName },
    target: { type: 'application', id: app.id, label: app.name },
    sourceIp: o.sourceIp,
    requestId: o.requestId,
  };
  const expire = `UPDATE agent_approvals SET status = 'expired', request_enc = NULL WHERE delegation_id = $1 AND hash = $2 AND status IN ('pending', 'approved', 'denied') AND expires_at <= now()`;
  await db.query(expire, key);
  const request = await d.keys.encrypt(p.tenantId, 'agent_approval.request', JSON.stringify(shown.asked));
  const asked = await db.tx(async (t) => {
    await t.query(`SELECT 1 FROM agent_delegations WHERE id = $1 FOR UPDATE`, [g.id]); // the limit holds for requests at the same moment
    if (
      await t.one(
        `SELECT 1 FROM agent_approvals WHERE delegation_id = $1 AND hash = $2 AND status IN ('pending', 'approved', 'denied')`,
        key,
      )
    )
      return 'known';
    if (
      (await t.one<{ n: number }>(
        `SELECT count(*)::int AS n FROM agent_approvals WHERE delegation_id = $1 AND status = 'pending' AND expires_at > now()`,
        [g.id],
      ))!.n >= MAX_OPEN
    )
      return 'full';
    const id = newId('aap');
    await t.query(
      `INSERT INTO agent_approvals (id, tenant_id, agent_id, delegation_id, user_id, application_id, what, hash, request_enc, expires_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9, now() + interval '${VALID_MINUTES} minutes')`,
      [id, p.tenantId, p.agentId, g.id, g.userId, app.id, shown.asked.what.slice(0, 500), key[1], request],
    );
    await d.audit.record(
      {
        ...audited,
        action: 'agent.approval_requested',
        result: 'info',
        details: { approvalId: id, onBehalfOf: g.userEmail, what: shown.asked.what.slice(0, 500) },
      },
      t,
    );
    return 'new';
  });
  if (asked === 'full')
    return {
      kind: 'refuse',
      code: 'APPROVAL_TOO_MANY',
      message: `${MAX_OPEN} requests already wait for ${g.userEmail}. Wait for answers first.`,
    };
  if (asked === 'new') void tell(d, p, app.name);
  const until = Date.now() + wait.ms;
  for (;;) {
    // Used in the same statement that finds it: of two identical requests, one goes through.
    const go = await db.one<{ id: string }>(
      `UPDATE agent_approvals SET status = 'used', request_enc = NULL WHERE delegation_id = $1 AND hash = $2 AND status = 'approved' AND expires_at > now() RETURNING id`,
      key,
    );
    if (go) return { kind: 'go', id: go.id };
    const now = await db.one<{ id: string; status: string }>(
      `SELECT id, status FROM agent_approvals WHERE delegation_id = $1 AND hash = $2 AND status IN ('pending', 'approved', 'denied') AND expires_at > now()`,
      key,
    );
    if (now?.status === 'approved') continue; // the answer came between the two questions
    if (now?.status === 'denied')
      return {
        kind: 'refuse',
        code: 'APPROVAL_DENIED',
        id: now.id,
        message: `${g.userEmail} did not approve this. Do not send it again.`,
      };
    if (!now || o.gone() || Date.now() >= until)
      return {
        kind: 'refuse',
        code: 'APPROVAL_PENDING',
        id: now?.id,
        message: `${g.userEmail} has not answered yet. They approve it in the portal under AI agents. Send exactly the same request again in a while.`,
      };
    await new Promise((r) => {
      setTimeout(r, wait.everyMs);
    });
  }
}

/** By email, at most every 5 minutes per person, and without the request: its text is the agent's, and could be a trap. */
async function tell(d: AppDeps, p: AgentPrincipal, app: string): Promise<void> {
  const g = p.delegation!;
  const last = mailed.get(g.userId) ?? 0;
  if (Date.now() - last < 5 * 60_000) return;
  if (mailed.size > 10_000) mailed.clear();
  mailed.set(g.userId, Date.now());
  try {
    await sendEmail(d, p.tenantId, 'account', {
      to: [g.userEmail],
      subject: `${p.agentName} wants to change something in ${app} for you`,
      ...layout({
        title: 'An AI agent waits for your answer',
        intro: [
          `${p.agentName} wants to change something in ${app} in your name. Look at it in the portal, and approve or refuse it within ${VALID_MINUTES} minutes.`,
        ],
        button: { label: 'Look at it', url: `${d.config.webOrigin}/portal/agents` },
        footer: ['You get this because you let this agent act for you in Do Not Believe.'],
      }),
    });
  } catch {
    /* the portal shows it */
  }
}

export const agentApprovalSweep = async (db: Pick<Db, 'query'>) => {
  await db.query(
    `UPDATE agent_approvals SET status = 'expired', request_enc = NULL WHERE status IN ('pending', 'approved', 'denied') AND expires_at <= now()`,
  );
  await db.query(
    `DELETE FROM agent_approvals WHERE status IN ('used', 'expired') AND created_at < now() - interval '30 days'`,
  );
};
