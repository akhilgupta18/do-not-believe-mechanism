import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { newId } from '../lib/crypto.ts';
import { AppError, notFound } from '../lib/errors.ts';
import { assertSafeOutboundUrl } from '../lib/ssrf.ts';
import { auditBase, denyInEmergencySession, requirePerm, route, safeName } from '../lib/http.ts';
import { assertSeen, fingerprint, seen } from '../lib/seen.ts';
import { requireRecentStrongAuth } from './passkeys.ts';
import {
  ALERT_CATEGORIES,
  auditHead,
  sendWaitingAlerts,
  tellFormer,
  type AlertCategory,
  type ChannelRow,
} from '../services/alerts.ts';
import { postToChat, type ChatKind } from '../services/chat.ts';

const MAX_CHANNELS = 10;
const name = safeName(80);
const url = z.string().trim().min(1).max(2000);
const categories = z
  .array(z.enum(ALERT_CATEGORIES))
  .min(1, 'Choose at least one kind of alert')
  .max(ALERT_CATEGORIES.length);
const createBody = z.object({
  kind: z.enum(['slack', 'teams']),
  name,
  url,
  categories: categories.default([...ALERT_CATEGORIES]),
});
const updateBody = z.object({
  name: name.optional(),
  url: url.optional(),
  categories: categories.optional(),
  enabled: z.boolean().optional(),
  seen,
});
/** With the stored webhook (encrypted, and only its fingerprint leaves): all of Slack's have the same host. */
const channelSeen = (c: Pick<Row, 'name' | 'webhook_host' | 'webhook_url_enc' | 'enabled' | 'categories'>) =>
  fingerprint(c.name, c.webhook_host, c.webhook_url_enc, c.enabled, c.categories);

interface Row {
  id: string;
  kind: ChatKind;
  name: string;
  webhook_host: string;
  webhook_url_enc: string;
  enabled: boolean;
  categories: AlertCategory[];
  failures: number;
  last_delivery_at: Date | null;
  last_error: string | null;
  created_at: Date;
}

/** A public https address, and not the other product's (the message formats differ). */
async function checkUrl(raw: string, kind: ChatKind, allowPrivate: boolean): Promise<string> {
  const bad = (message: string) => new AppError('VALIDATION_FAILED', message, { fields: [{ path: 'url', message }] });
  let host: string;
  try {
    host = (await assertSafeOutboundUrl(raw, allowPrivate)).hostname;
  } catch (e) {
    throw bad(e instanceof AppError ? e.message : 'Enter the webhook URL.');
  }
  if (kind === 'slack' && /(^|\.)(office\.com|logic\.azure\.com|powerplatform\.com)$/.test(host))
    throw bad('This is a Teams webhook. Choose Microsoft Teams.');
  if (kind === 'teams' && /(^|\.)slack(-gov)?\.com$/.test(host)) throw bad('This is a Slack webhook. Choose Slack.');
  return host;
}

/** Settings → Alerts in Slack and Teams. */
export default async function alertChannelRoutes(app: FastifyInstance) {
  const { db, audit, config, keys } = app.deps;
  const PURPOSE = 'alert_channel.webhook_url';
  const load = async (tenantId: string, id: string | undefined) => {
    const c = await db.one<Row & ChannelRow>(
      `SELECT * FROM alert_channels WHERE tenant_id = $1 AND id = $2 AND kind <> 'email'`,
      [tenantId, id],
    );
    if (!c) throw notFound('Alert channel');
    return c;
  };
  const target = (c: { id: string; name: string }) => ({ type: 'alert_channel', id: c.id, label: c.name });

  route(
    app,
    {
      method: 'GET',
      url: '/api/settings/alert-channels',
      summary: 'Slack and Teams channels that get alerts (never the webhook URL)',
      tag: 'Settings',
      permission: 'settings:read',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:read');
      const rows = await db.query<Row>(
        `SELECT * FROM alert_channels WHERE tenant_id = $1 AND kind <> 'email' ORDER BY created_at, id`,
        [a.tenantId],
      );
      return {
        items: rows.map((c) => ({
          id: c.id,
          kind: c.kind,
          name: c.name,
          host: c.webhook_host,
          enabled: c.enabled,
          categories: c.categories,
          lastDeliveryAt: c.last_delivery_at,
          lastError: c.last_error,
          seen: channelSeen(c),
        })),
      };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/settings/alert-channels',
      summary: 'Send alerts to a Slack or Teams channel (incoming webhook)',
      tag: 'Settings',
      permission: 'settings:write',
      body: createBody,
      rateLimit: { max: 30, timeWindow: '1 minute' },
    },
    async (req, reply, { body }) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change alerts');
      requireRecentStrongAuth(a, 'changing alerts');
      const host = await checkUrl(body.url, body.kind, config.allowPrivateIdpUrls);
      const enc = await keys.encrypt(a.tenantId, PURPOSE, body.url);
      const id = newId('alc');
      await db.tx(async (t) => {
        // The organization's row as a lock: concurrent requests can't pass the limit together. NO KEY: rows that
        // refer to the organization can still be added meanwhile (a full lock would block them, or deadlock).
        await t.query(`SELECT 1 FROM tenants WHERE id = $1 FOR NO KEY UPDATE`, [a.tenantId]);
        const n = await t.one<{ n: number }>(
          `SELECT count(*)::int AS n FROM alert_channels WHERE tenant_id = $1 AND kind <> 'email'`,
          [a.tenantId],
        );
        if ((n?.n ?? 0) >= MAX_CHANNELS)
          throw new AppError('CONFLICT', `You can add up to ${MAX_CHANNELS} channels. Remove one first.`);
        await t.query(
          `INSERT INTO alert_channels (id, tenant_id, kind, name, webhook_host, webhook_url_enc, categories, to_admins, cursor_seq) VALUES ($1,$2,$3,$4,$5,$6,$7,false,$8)`,
          [
            id,
            a.tenantId,
            body.kind,
            body.name,
            host,
            enc,
            [...new Set(body.categories)],
            await auditHead(t, a.tenantId),
          ],
        );
        await audit.record(
          {
            ...auditBase(req),
            action: 'alerts.channel_created',
            result: 'success',
            target: target({ id, name: body.name }),
            details: { kind: body.kind, host, categories: body.categories },
          },
          t,
        );
      });
      reply.status(201);
      return { id };
    },
  );

  const sendWaiting = (id: string) => sendWaitingAlerts(app.deps, id);

  route(
    app,
    {
      method: 'PATCH',
      url: '/api/settings/alert-channels/:id',
      summary: 'Change, pause or resume a Slack or Teams channel',
      tag: 'Settings',
      permission: 'settings:write',
      body: updateBody,
    },
    async (req, _r, { body }) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change alerts');
      requireRecentStrongAuth(a, 'changing alerts');
      const c = await load(a.tenantId, req.params.id);
      assertSeen(body.seen, channelSeen(c));
      const host = body.url ? await checkUrl(body.url, c.kind, config.allowPrivateIdpUrls) : null;
      const enc = body.url ? await keys.encrypt(a.tenantId, PURPOSE, body.url) : null;
      const did =
        [
          body.enabled === false && c.enabled && 'Paused.',
          body.enabled && !c.enabled && 'Resumed.',
          body.url && 'It has a new webhook.',
          body.categories && 'Which alerts it gets was changed.',
          body.name && body.name !== c.name && `Renamed to "${body.name}".`,
        ]
          .filter(Boolean)
          .join(' ') || null;
      if (c.enabled && (body.enabled === false || body.url || body.categories)) await sendWaiting(c.id);
      await db.tx(async (t) => {
        assertSeen(
          body.seen,
          channelSeen((await t.one<Row>(`SELECT * FROM alert_channels WHERE id = $1 FOR UPDATE`, [c.id])) ?? c),
        );
        // Resumed: from now on, not everything that happened while it was paused.
        const head = body.enabled && !c.enabled ? await auditHead(t, a.tenantId) : null;
        await t.query(
          `UPDATE alert_channels SET name = COALESCE($3, name), webhook_host = COALESCE($4, webhook_host), webhook_url_enc = COALESCE($5, webhook_url_enc), categories = COALESCE($6, categories), enabled = COALESCE($7, enabled),
                       cursor_seq = GREATEST(cursor_seq, COALESCE($8::bigint, cursor_seq)), last_error = CASE WHEN $5::text IS NULL AND $8::bigint IS NULL THEN last_error END,
                       next_attempt_at = CASE WHEN $5::text IS NULL AND $8::bigint IS NULL THEN next_attempt_at ELSE now() END, updated_at = now()
                      WHERE tenant_id = $1 AND id = $2`,
          [
            a.tenantId,
            c.id,
            body.name ?? null,
            host,
            enc,
            body.categories ? [...new Set(body.categories)] : null,
            body.enabled ?? null,
            head,
          ],
        );
        await audit.record(
          {
            ...auditBase(req),
            action: 'alerts.channel_changed',
            result: 'success',
            target: target(c),
            reason: did ?? undefined,
            details: {
              name: body.name,
              host: host ?? undefined,
              newWebhook: !!body.url,
              categories: body.categories,
              enabled: body.enabled,
            },
          },
          t,
        );
      });
      // Paused, moved or without these alerts from now on: the channel hears it now or never.
      if (body.enabled === false || body.url || (body.categories && !body.categories.includes('monitoring')))
        tellFormer(app.deps, c, {
          action: 'alerts.channel_changed',
          reason: did,
          actor_label: a.email,
          target_label: c.name,
          source_ip: req.clientIp,
        });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/settings/alert-channels/:id',
      summary: 'Stop alerts to a Slack or Teams channel and delete its webhook',
      tag: 'Settings',
      permission: 'settings:write',
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'change alerts');
      requireRecentStrongAuth(a, 'changing alerts');
      const c = await load(a.tenantId, req.params.id);
      if (c.enabled) await sendWaiting(c.id);
      await db.query(`DELETE FROM alert_channels WHERE tenant_id = $1 AND id = $2`, [a.tenantId, c.id]);
      await audit.record({ ...auditBase(req), action: 'alerts.channel_deleted', result: 'success', target: target(c) });
      tellFormer(app.deps, c, {
        action: 'alerts.channel_deleted',
        actor_label: a.email,
        target_label: c.name,
        source_ip: req.clientIp,
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/settings/alert-channels/:id/test',
      summary: 'Post a test message to the channel',
      tag: 'Settings',
      permission: 'settings:write',
      rateLimit: { max: 10, timeWindow: '1 minute' },
    },
    async (req) => {
      const a = requirePerm(req, 'settings:write');
      denyInEmergencySession(a, 'send a test message');
      const c = await load(a.tenantId, req.params.id);
      const org = await db.one<{ name: string }>(`SELECT name FROM tenants WHERE id = $1`, [a.tenantId]);
      const saved = await keys.decrypt(a.tenantId, PURPOSE, c.webhook_url_enc).catch(() => null);
      if (saved === null) return { ok: false, message: 'The saved webhook can no longer be read. Enter it again.' };
      const r = await postToChat(app.deps, c.kind, saved, {
        title: 'Test message',
        intro: `From ${org?.name ?? ''}'s Do Not Believe console:`,
        items: [{ title: 'This channel works', detail: 'Security alerts will be posted here.' }],
        button: { label: 'Open the settings', url: `${config.webOrigin}/admin/settings#alert-channels` },
      });
      await audit.record({
        ...auditBase(req),
        action: 'alerts.channel_tested',
        result: r.ok ? 'success' : 'failure',
        target: target(c),
        reason: r.ok ? undefined : r.error,
      });
      // A working webhook: try waiting alerts now instead of after the back-off.
      if (r.ok)
        await db.query(
          `UPDATE alert_channels SET last_error = NULL, next_attempt_at = CASE WHEN failures > 0 THEN now() ELSE next_attempt_at END WHERE tenant_id = $1 AND id = $2`,
          [a.tenantId, c.id],
        );
      return r.ok
        ? {
            ok: true,
            message: `Posted. Check the ${c.kind === 'slack' ? 'Slack' : 'Teams'} channel: the message should be there.`,
          }
        : { ok: false, message: r.error };
    },
  );
}
