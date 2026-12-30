import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { AppError, notFound } from '../lib/errors.ts';
import { auditBase, can, denyInEmergencySession, requirePerm, route } from '../lib/http.ts';
import { assertSeen, fingerprint, seen } from '../lib/seen.ts';
import type { AppFacts } from '../services/context.ts';
import { tryCluster } from '../services/signIn/kubernetesGateway.ts';
import { mysqlSignIn } from '../services/signIn/mysqlClient.ts';
import { MysqlUsers } from '../services/signIn/mysqlGateway.ts';
import { TemporaryUsers } from '../services/signIn/postgresGateway.ts';
import {
  loadSignIn,
  outdated,
  signInKind,
  targetOf,
  type DatabaseSettings,
  type KubernetesSettings,
  type SignInRow,
  type SshSecret,
  type SshSettings,
} from '../services/signIn/settings.ts';
import { keyFromPem, keyToPem, newSshKey, publicKeyLine } from '../services/signIn/sshCert.ts';
import { readHostKey, sshSignIn } from '../services/signIn/sshClient.ts';
import { TunnelSocket } from '../services/webStream.ts';
import { assertAddressApproved, canWriteApp, seesAllApps } from './apps.ts';
import { requireRecentStrongAuth } from './passkeys.ts';

const login = z.string().regex(/^[a-z_][a-z0-9_.-]{0,31}$/i, 'A login name on the server, e.g. deploy');
const pgName = z
  .string()
  .min(1)
  .max(63)
  .regex(/^[^\p{Cc}]+$/u, 'No control characters');
const sshBody = z.object({
  kind: z.literal('ssh'),
  record: z.boolean().default(true),
  watch: z.boolean().optional(),
  seen,
  logins: z
    .array(login)
    .min(1)
    .max(20)
    .transform((l) => [...new Set(l)]),
  hostKey: z
    .string()
    .trim()
    .regex(
      /^SHA256:[A-Za-z0-9+/]{43}$/,
      "The fingerprint of the server's host key, e.g. SHA256:… (ssh-keygen -l shows it)",
    ),
});
const pgBody = z.object({
  kind: z.literal('postgres'),
  record: z.boolean().default(true),
  watch: z.boolean().optional(),
  seen,
  user: pgName,
  role: pgName,
  database: pgName.default('postgres'),
  /** Left out: the saved one stays. */
  password: z.string().min(1).max(500).optional(),
  tls: z.enum(['off', 'require', 'verify']).default('require'),
  ca: z
    .string()
    .max(20_000)
    .regex(/^\s*-----BEGIN CERTIFICATE-----/, 'A certificate in PEM format')
    .optional(),
});

/** Part of statements that DNB runs itself, and of names on both sides. */
const mysqlName = z.string().regex(/^[\w.$-]{1,32}$/, 'Letters, digits and _ . $ - only, at most 32');
const mysqlBody = pgBody.extend({
  kind: z.literal('mysql'),
  user: mysqlName,
  role: mysqlName,
  database: z
    .string()
    .max(64)
    .regex(/^[^\p{Cc}]*$/u, 'No control characters')
    .default(''),
});

/** `system:` groups are the cluster's own: system:masters may do everything, and no rule can limit it. */
const k8sGroup = z
  .string()
  .max(200)
  .regex(/^(?!system:)[A-Za-z0-9][A-Za-z0-9:._@/-]*$/, 'A name like dnb:developers, not starting with system:');
const k8sBody = z.object({
  kind: z.literal('kubernetes'),
  record: z.boolean().default(true),
  watch: z.boolean().optional(),
  seen,
  groups: z
    .array(k8sGroup)
    .min(1)
    .max(20)
    .transform((l) => [...new Set(l)]),
  namespaces: z
    .array(
      z
        .string()
        .max(63)
        .regex(/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/, 'The name of a namespace'),
    )
    .max(50)
    .default([])
    .transform((l) => [...new Set(l)]),
  /** Left out: the saved one stays. */
  token: z
    .string()
    .trim()
    .min(20)
    .max(10_000)
    .regex(/^[A-Za-z0-9._~+/=-]+$/, 'The token of a service account')
    .optional(),
  ca: z
    .string()
    .max(20_000)
    .regex(/^\s*-----BEGIN CERTIFICATE-----/, 'A certificate in PEM format')
    .optional(),
  serverName: z
    .string()
    .max(253)
    .regex(/^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$/, 'The name in the certificate of the cluster')
    .optional(),
});

/** The version counts every save, a new password too. */
const signInSeen = (s: Pick<SignInRow, 'version'> | undefined) => fingerprint(s ? Number(s.version) : null);
type App = AppFacts & { tenant_id: string; owner_user_id: string | null };

/** How DNB signs in to an SSH server or a PostgreSQL database by itself, so that people need no key or password for it. */
export default async function signInRoutes(app: FastifyInstance) {
  const { db, audit, keys, streams } = app.deps;
  const load = async (req: FastifyRequest<{ Params: Record<string, string> }>, write: boolean) => {
    const a = write ? requirePerm(req, 'apps:write', 'apps:write:owned') : requirePerm(req, 'apps:read');
    const row = await db.one<App>(
      `SELECT * FROM applications WHERE tenant_id = $1 AND id = $2 AND deleted_at IS NULL`,
      [a.tenantId, req.params.id],
    );
    if (!row || (!write && !seesAllApps(a) && row.owner_user_id !== a.userId)) throw notFound('Application');
    if (write) {
      if (!canWriteApp(a, row))
        throw new AppError(
          'FORBIDDEN',
          'Only the application owner or a security admin can change how DNB signs in to this app.',
        );
      denyInEmergencySession(a, 'change how DNB signs in to apps');
      requireRecentStrongAuth(a, 'changing how DNB signs in to an app');
    }
    return { a, row };
  };
  const secretOf = (s: SignInRow) => keys.decrypt(s.tenant_id, 'app.sign_in', s.secret_enc);
  const view = async (row: App, s: SignInRow | undefined) => {
    const kind = signInKind(row);
    if (!s) return { kind, configured: false as const, seen: signInSeen(undefined) };
    const caKey =
      s.kind === 'ssh'
        ? publicKeyLine(keyFromPem((JSON.parse(await secretOf(s)) as SshSecret).ca), `dnb-${row.public_alias}`)
        : undefined;
    return {
      kind,
      configured: true as const,
      needsSaving: outdated(s, row),
      record: s.record,
      watch: s.watch,
      settings: s.settings,
      updatedAt: s.updated_at,
      seen: signInSeen(s),
      ...(caKey ? { caKey } : {}),
    };
  };
  const socketTo = (row: App) => {
    if (!row.connector_group_id) throw new AppError('CONFLICT', 'Assign a connector group to this app first.');
    const group = row.connector_group_id;
    return new TunnelSocket(() => streams.open(group, row.id, row.internal_host, row.internal_port));
  };

  route(
    app,
    {
      method: 'GET',
      url: '/api/apps/:id/sign-in',
      summary: 'How DNB signs in to this app (SSH, databases, Kubernetes)',
      tag: 'Applications',
      permission: 'apps:read',
    },
    async (req) => {
      const { row } = await load(req, false);
      return view(row, await loadSignIn(db, row.id));
    },
  );

  route(
    app,
    {
      method: 'PUT',
      url: '/api/apps/:id/sign-in',
      summary: 'Let DNB sign in to this app, so people need no key or password (SSH, databases, Kubernetes)',
      tag: 'Applications',
      permission: 'apps:write',
      body: z.discriminatedUnion('kind', [sshBody, pgBody, mysqlBody, k8sBody]),
    },
    async (req, _r, { body }) => {
      const { a, row } = await load(req, true);
      if (body.kind !== signInKind(row))
        throw new AppError(
          'VALIDATION_FAILED',
          'DNB can sign in to SSH servers, Kubernetes, and databases with the protocol "postgres", "mysql" or "mariadb".',
        );
      const before = await loadSignIn(db, row.id);
      const target = targetOf(row);
      assertSeen(body.seen, signInSeen(before));
      const same = before?.kind === body.kind ? before : undefined;
      if (!body.record && before?.record !== false && !can(a, 'apps:write'))
        throw new AppError('FORBIDDEN', 'Only a security admin can leave sessions unrecorded.');
      if (body.watch && !body.record)
        throw new AppError('VALIDATION_FAILED', 'Somebody can only watch what is recorded: switch recording on.');
      const watch = body.watch ?? (body.record && !!before?.watch); // left out: as it was
      if (!watch && before?.watch && !can(a, 'apps:write'))
        throw new AppError('FORBIDDEN', 'Only a security admin can let sessions start without somebody who watches.');
      let settings: SignInRow['settings'];
      let secret: string;
      if (body.kind === 'ssh') {
        settings = { logins: body.logins, hostKey: body.hostKey };
        secret = same
          ? await secretOf(same)
          : JSON.stringify({ ca: keyToPem(newSshKey()), gateway: keyToPem(newSshKey()) } satisfies SshSecret);
      } else if (body.kind === 'kubernetes') {
        settings = {
          groups: body.groups,
          namespaces: body.namespaces,
          ...(body.ca ? { ca: body.ca.trim() } : {}),
          ...(body.serverName ? { serverName: body.serverName } : {}),
        };
        // As for passwords: the saved token goes only to the cluster it was entered for.
        const old = same?.settings as KubernetesSettings | undefined;
        const keep =
          same &&
          old &&
          same.target === target &&
          (old.ca ?? '') === (settings.ca ?? '') &&
          (old.serverName ?? '') === (settings.serverName ?? '');
        if (!body.token && !keep) throw new AppError('VALIDATION_FAILED', 'Enter the token of the service account.');
        secret = body.token ?? (await secretOf(same!));
      } else {
        settings = {
          user: body.user,
          role: body.role,
          database: body.database,
          tls: body.tls,
          ...(body.ca ? { ca: body.ca.trim() } : {}),
        };
        if (body.user === body.role)
          throw new AppError('VALIDATION_FAILED', 'The role people get must not be the management account.');
        // The saved password goes only where it was entered for, and over a connection that is at least as safe.
        const old = same?.settings as DatabaseSettings | undefined;
        const rank = { off: 0, require: 1, verify: 2 };
        const keep =
          same &&
          old &&
          same.target === target &&
          old.user === body.user &&
          rank[body.tls] >= rank[old.tls] &&
          (old.ca ?? '') === (settings.ca ?? '');
        if (!body.password && !keep)
          throw new AppError('VALIDATION_FAILED', 'Enter the password of the management account.');
        secret = body.password ?? (await secretOf(same!));
      }
      const saved = await db.one<SignInRow>(
        `INSERT INTO app_sign_in (application_id, tenant_id, kind, target, settings, secret_enc, record, watch) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
       ON CONFLICT (application_id) DO UPDATE SET kind = $3, target = $4, settings = $5, secret_enc = $6, record = $7, watch = $8, version = app_sign_in.version + 1, updated_at = now() WHERE $9::text IS NULL OR app_sign_in.version = $10::int RETURNING *`,
        [
          row.id,
          a.tenantId,
          body.kind,
          target,
          JSON.stringify(settings),
          await keys.encrypt(a.tenantId, 'app.sign_in', secret),
          body.record,
          watch,
          body.seen ?? null,
          before?.version ?? 0,
        ],
      );
      if (!saved) assertSeen(body.seen, ''); // somebody else saved between the check and now
      await audit.record({
        ...auditBase(req),
        action: 'app.sign_in_changed',
        result: 'success',
        target: { type: 'application', id: row.id, label: row.name },
        details: {
          kind: body.kind,
          recorded: body.record,
          watched: watch,
          ...(body.kind === 'ssh'
            ? { logins: body.logins, hostKey: body.hostKey }
            : body.kind === 'kubernetes'
              ? { groups: body.groups, namespaces: body.namespaces, tokenChanged: !!body.token }
              : { user: body.user, role: body.role, tls: body.tls, passwordChanged: !!body.password }),
        },
      });
      return view(row, saved);
    },
  );

  route(
    app,
    {
      method: 'DELETE',
      url: '/api/apps/:id/sign-in',
      summary: 'Stop signing in to this app: people use their own key or password again, and nothing is recorded',
      tag: 'Applications',
      permission: 'apps:write',
    },
    async (req) => {
      const { a, row } = await load(req, true);
      const s = await loadSignIn(db, row.id);
      if (!s) throw notFound('Sign-in settings');
      if (s.record && !can(a, 'apps:write'))
        throw new AppError('FORBIDDEN', 'Only a security admin can leave sessions unrecorded.');
      await db.query(`DELETE FROM app_sign_in WHERE application_id = $1`, [row.id]);
      await audit.record({
        ...auditBase(req),
        action: 'app.sign_in_removed',
        result: 'success',
        target: { type: 'application', id: row.id, label: row.name },
        details: { kind: s.kind },
      });
      return { ok: true };
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps/:id/sign-in/host-key',
      summary: "Read the fingerprint of the SSH server's host key, to compare and save it",
      tag: 'Applications',
      permission: 'apps:write',
      rateLimit: { max: 20, timeWindow: '1 minute' },
    },
    async (req) => {
      const { a, row } = await load(req, true);
      await assertAddressApproved(db, a, row);
      if (signInKind(row) !== 'ssh') throw new AppError('VALIDATION_FAILED', 'This app is not an SSH server.');
      try {
        return { hostKey: await readHostKey(socketTo(row)) };
      } catch (e) {
        if (e instanceof AppError) throw e;
        throw new AppError('CONFLICT', `The host key could not be read: ${(e as Error).message}`);
      }
    },
  );

  route(
    app,
    {
      method: 'POST',
      url: '/api/apps/:id/sign-in/test',
      summary: 'Try the saved sign-in settings',
      tag: 'Applications',
      permission: 'apps:write',
      rateLimit: { max: 20, timeWindow: '1 minute' },
    },
    async (req) => {
      const { a, row } = await load(req, true);
      await assertAddressApproved(db, a, row);
      const s = await loadSignIn(db, row.id);
      if (!s) throw notFound('Sign-in settings');
      if (outdated(s, row))
        return {
          ok: false,
          message: 'The address of this app changed since these settings were saved. Check them and save them again.',
        };
      const secret = await secretOf(s);
      let ok = true;
      let message: string;
      try {
        if (s.kind === 'ssh') {
          const settings = s.settings as SshSettings;
          const { ca } = JSON.parse(secret) as SshSecret;
          for (const l of settings.logins)
            (
              await sshSignIn(socketTo(row), {
                ca: keyFromPem(ca),
                login: l,
                keyId: `dnb-test:${a.email}`,
                hostKey: settings.hostKey,
              })
            ).end();
          message = `DNB can sign in as ${settings.logins.join(', ')}.`;
        } else if (s.kind === 'kubernetes') {
          message = await tryCluster({
            open: () => streams.open(row.connector_group_id!, row.id, row.internal_host, row.internal_port),
            host: row.internal_host,
            settings: s.settings as KubernetesSettings,
            token: secret,
            label: a.email,
          });
        } else {
          const settings = s.settings as DatabaseSettings;
          const o = { open: async () => socketTo(row), host: row.internal_host, settings, password: secret };
          if (s.kind === 'mysql') {
            const users = new MysqlUsers(o);
            await users.remove(
              (
                await users.create(a.email, async (user, password) => {
                  (await mysqlSignIn(socketTo(row), row.internal_host, settings, { user, password })).c.destroy();
                })
              ).user,
            );
          } else {
            const users = new TemporaryUsers(o);
            await users.remove((await users.create(a.email, settings.database)).user, settings.database);
          }
          message = 'DNB can create and remove temporary users.';
        }
      } catch (e) {
        if (e instanceof AppError) throw e;
        ok = false;
        message = `It did not work: ${(e as Error).message}`;
      }
      await audit.record({
        ...auditBase(req),
        action: 'app.sign_in_tested',
        result: ok ? 'success' : 'failure',
        target: { type: 'application', id: row.id, label: row.name },
        ...(ok ? {} : { reason: message }),
      });
      return { ok, message };
    },
  );
}
