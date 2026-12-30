import type { FastifyRequest } from 'fastify';
import type { AppDeps } from '../app.ts';
import { auditBase } from '../lib/http.ts';
import { getSettings } from './tenant.ts';

/**
 * Who looked at what (Settings → What is logged; off by default): lists and pages about people, their computers and what they did.
 * Written before the answer goes out. The same page again within five minutes is the same look: consoles refresh by themselves.
 */
const AGAIN_MS = 5 * 60_000;
const MOST = 20_000;
const seen = new WeakMap<object, Map<string, number>>();

export async function noteView(d: AppDeps, req: FastifyRequest, what: string): Promise<void> {
  const a = req.auth;
  if (!a || !(await getSettings(d.db, a.tenantId)).readAudit) return;
  let looks = seen.get(d);
  if (!looks) seen.set(d, (looks = new Map()));
  const key = `${a.sessionId}|${req.url}`;
  const now = Date.now();
  if (now - (looks.get(key) ?? 0) < AGAIN_MS) return;
  const id = (req.params as { id?: string } | undefined)?.id;
  const asked = Object.fromEntries(
    Object.entries(req.query as Record<string, unknown>)
      .filter(([k, v]) => v !== '' && k !== 'limit')
      .map(([k, v]) => [k.slice(0, 40), String(v).slice(0, 100)]),
  );
  await d.audit.record({
    ...auditBase(req),
    action: 'view.opened',
    result: 'info',
    target: { type: 'page', id, label: what },
    details: { page: what, ...(Object.keys(asked).length ? { asked } : {}) },
  });
  if (looks.size >= MOST)
    for (const [k, at] of looks) {
      if (now - at < AGAIN_MS && looks.size < MOST) break;
      looks.delete(k);
    }
  looks.delete(key);
  looks.set(key, now);
}
