import { rateKey } from '../lib/ssrf.ts';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';
import formbody from '@fastify/formbody';
import { z } from 'zod';
import { scopeToTenant } from '../db/scope.ts';
import { sha256 } from '../lib/crypto.ts';
import { route } from '../lib/http.ts';
import { authenticateClient, issueToken } from '../services/agents.ts';

/**
 * OAuth 2.0 authorization server for agents (RFC 6749 §4.4 client credentials, RFC 8693 token
 * exchange for delegations, RFC 7009 revocation). Client authentication: HTTP Basic (preferred) or
 * client_id/client_secret in the form body. Tokens are opaque and short-lived.
 *
 *   grant_type=client_credentials                       → the agent's own authority
 *   grant_type=client_credentials&delegation_id=…       → on behalf of the delegating user
 *   grant_type=urn:ietf:params:oauth:grant-type:token-exchange
 *     &subject_token=<delegation id>&subject_token_type=urn:dnb:params:oauth:token-type:delegation
 */
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const DELEGATION_TYPE = 'urn:dnb:params:oauth:token-type:delegation';
const s = (max: number) => z.string().max(max).optional();
const tokenBody = z.object({
  grant_type: s(100), client_id: s(100), client_secret: s(200), scope: s(500), delegation_id: s(64),
  subject_token: s(200), subject_token_type: s(100), token: s(300), token_type_hint: s(40),
});

function clientCreds(req: FastifyRequest, body: z.infer<typeof tokenBody>): { id?: string; secret?: string } {
  const m = /^Basic\s+([A-Za-z0-9+/=]+)$/i.exec(req.headers.authorization ?? '');
  if (m) {
    const dec = Buffer.from(m[1]!, 'base64').toString('utf8'); const i = dec.indexOf(':');
    if (i > 0) { try { return { id: decodeURIComponent(dec.slice(0, i)), secret: decodeURIComponent(dec.slice(i + 1)) }; } catch { return {}; } }
    return {};
  }
  return { id: body.client_id, secret: body.client_secret };
}
export const TOKENS_PER_MINUTE = 60;
export const WRONG_CLIENTS_PER_MINUTE = 120;
const oauthError = (reply: FastifyReply, status: number, error: string, description: string) =>
  reply.status(status).header('cache-control', 'no-store').header('pragma', 'no-cache').send({ error, error_description: description });

export default async function oauthRoutes(app: FastifyInstance) {
  const { db, audit, config } = app.deps;
  await app.register(async (o) => {
    await o.register(formbody, { bodyLimit: 16 * 1024 });
    // Agents often share one address (a cluster, an office). A fixed limit per address would let one of them, or anyone
    // behind it, keep the others from getting tokens: so wrong credentials count per address, issued tokens per agent.
    const rateLimit = { max: config.rateLimitPerMinute, timeWindow: '1 minute' };
    const wrongClient = (req: FastifyRequest, reply: FastifyReply) => app.deps.limiter.take(`oauth-miss:${rateKey(req.clientIp)}`, WRONG_CLIENTS_PER_MINUTE)
      ? oauthError(reply.header('www-authenticate', 'Basic realm="dnb"'), 401, 'invalid_client', 'Unknown client or wrong secret.')
      : oauthError(reply, 429, 'slow_down', 'Too many wrong client credentials from this address. Wait a minute.');

    route(o, { method: 'POST', url: '/oauth2/token', summary: 'OAuth 2.0 token endpoint for agents (client credentials; delegation via token exchange)', tag: 'Agents', auth: 'none', rateLimit, body: tokenBody }, async (req, reply, { body }) => {
      const { id, secret } = clientCreds(req, body);
      if (!id || !secret) return oauthError(reply.header('www-authenticate', 'Basic realm="dnb"'), 401, 'invalid_client', 'Client authentication required (HTTP Basic or client_id/client_secret).');
      const c = await authenticateClient(db, id, secret);
      if (!c) return wrongClient(req, reply);
      scopeToTenant(c.tenant_id);
      const actor = { type: 'agent' as const, id: c.agent_id, label: c.name };
      if (!app.deps.limiter.take(`oauth:${c.agent_id}`, TOKENS_PER_MINUTE)) return oauthError(reply, 429, 'slow_down', 'This agent asks for too many tokens. Reuse a token until it expires.');
      if (c.status !== 'active') return oauthError(reply, 400, 'unauthorized_client', 'This agent is disabled.');
      const t = await db.one<{ suspended: boolean }>(`SELECT COALESCE((settings->>'agentsSuspended')::boolean, false) AS suspended FROM tenants WHERE id = $1`, [c.tenant_id]);
      if (t?.suspended) return oauthError(reply, 400, 'unauthorized_client', 'All agent access is suspended for this organization.');

      let delegationId: string | undefined;
      if (body.grant_type === TOKEN_EXCHANGE) {
        if (body.subject_token_type !== DELEGATION_TYPE || !body.subject_token) return oauthError(reply, 400, 'invalid_request', `subject_token_type must be ${DELEGATION_TYPE}.`);
        delegationId = body.subject_token;
      } else if (body.grant_type === 'client_credentials') delegationId = body.delegation_id;
      else return oauthError(reply, 400, 'unsupported_grant_type', 'Use client_credentials or token exchange.');

      let ttl = c.token_ttl_seconds; let actingFor: string | undefined;
      if (delegationId) {
        const d = await db.one<{ id: string; email: string; secs: number }>(
          `SELECT d.id, u.email, EXTRACT(EPOCH FROM (d.expires_at - now()))::int AS secs FROM agent_delegations d JOIN users u ON u.id = d.user_id AND u.status = 'active' AND u.deleted_at IS NULL
            WHERE d.id = $1 AND d.agent_id = $2 AND d.revoked_at IS NULL AND d.expires_at > now()`, [delegationId, c.agent_id]);
        if (!d) {
          await app.deps.agentGuard.denied({ agentId: c.agent_id, agentName: c.name, tenantId: c.tenant_id }, 'INVALID_DELEGATION');
          await audit.record({ tenantId: c.tenant_id, actor, action: 'agent.token_denied', result: 'denied', target: { type: 'agent', id: c.agent_id, label: c.name }, sourceIp: req.clientIp, requestId: req.id, reason: 'delegation invalid, expired, revoked or not for this agent' });
          return oauthError(reply, 400, 'invalid_grant', 'The delegation is invalid, expired, revoked or belongs to another agent.');
        }
        ttl = Math.max(1, Math.min(ttl, d.secs)); actingFor = d.email;
      }
      const tok = await issueToken(db, { tenantId: c.tenant_id, agentId: c.agent_id, credentialId: c.id, delegationId, ttlSeconds: ttl, ip: req.clientIp });
      await db.query(`UPDATE agents SET last_used_at = now() WHERE id = $1`, [c.agent_id]);
      await audit.record({ tenantId: c.tenant_id, actor, action: 'agent.token_issued', result: 'success', target: { type: 'agent', id: c.agent_id, label: c.name }, sourceIp: req.clientIp, requestId: req.id, details: { tokenId: tok.id, expiresIn: ttl, ...(actingFor ? { onBehalfOf: actingFor, delegationId } : {}) } });
      reply.header('cache-control', 'no-store').header('pragma', 'no-cache');
      return { access_token: tok.token, token_type: 'Bearer', expires_in: ttl, ...(actingFor ? { issued_token_type: 'urn:ietf:params:oauth:token-type:access_token', acting_for: actingFor } : {}) };
    });

    route(o, { method: 'POST', url: '/oauth2/revoke', summary: 'Revoke an agent access token (RFC 7009)', tag: 'Agents', auth: 'none', rateLimit, body: tokenBody }, async (req, reply, { body }) => {
      const { id, secret } = clientCreds(req, body);
      const c = id && secret ? await authenticateClient(db, id, secret) : undefined;
      if (!c) return wrongClient(req, reply);
      scopeToTenant(c.tenant_id);
      if (body.token) await db.query(`UPDATE agent_tokens SET revoked_at = now() WHERE token_hash = $1 AND agent_id = $2 AND revoked_at IS NULL`, [sha256(body.token), c.agent_id]);
      return reply.status(200).send({}); // RFC 7009: 200 whether or not the token was valid
    });
  });
}
