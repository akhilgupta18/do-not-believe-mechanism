import { RemovedAccessCard } from '../../components/RemovedAccessCard';
import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { KeyRound, Link2, LogOut, Mail, Pencil, Smartphone, Trash2, UserCheck, UserX } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { ROLE_DESCRIPTION, ROLE_LABEL } from '../../lib/labels';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { GroupRow, UserDetail } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  Checkbox,
  CodeBlock,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  Skeleton,
  useToast,
} from '../../components/ui';
import {
  Avatar,
  ErrorBanner,
  KeyValue,
  Notice,
  OutcomeBadge,
  PageHeader,
  SecondFactor,
  PostureBadge,
} from '../../components/common';
import { InviteResult, type InviteResponse } from '../../components/InviteResult';
import { IdentityCheckDialog, type Check } from '../../components/IdentityCheck';
import { STATUS_TONE } from './Users';

export default function UserDetailPage() {
  const { id = '' } = useParams();
  const { can, session } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const q = useApiQuery<UserDetail>(`/api/users/${id}`);
  // Identity checks I started for this person that are still open or already confirmed (the dialog may have been closed).
  const mine = useApiQuery<{ items: (Check & { purpose: 'mfa_reset' | 'mfa_setup' | 'password_reset' })[] }>(
    can('users:write') ? '/api/identity-checks' : null,
    { userId: id },
    { pollMs: 15000 },
  );
  const groups = useApiQuery<{ items: GroupRow[] }>(can('groups:write') ? '/api/groups' : null);
  const u = q.data;
  useDocumentTitle(u?.display_name ?? 'User');
  const [roles, setRoles] = useState<string[]>([]);
  const [addGroup, setAddGroup] = useState('');
  const [confirm, setConfirm] = useState<
    null | 'disable' | 'revoke' | 'delete' | 'end-recovery' | 'unlink' | `lost:${string}`
  >(null);
  const [checkFor, setCheckFor] = useState<null | 'mfa_reset' | 'mfa_setup' | 'password_reset'>(null);
  const [resume, setResume] = useState<Check | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [leaving, setLeaving] = useState<{ id: string; name: string } | null>(null); // a group their provider put them in
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState('');
  const [nameError, setNameError] = useState<string | null>(null);
  const [setupLink, setSetupLink] = useState<string | null>(null);
  const [resetLink, setResetLink] = useState<string | null>(null);
  const [invite, setInvite] = useState<InviteResponse | null>(null);
  // Only when the saved roles themselves change: other actions on this page reload the person, and must not undo ticks not saved yet.
  const savedRoles = u
    ? u.roles
        .filter((r) => r !== 'user')
        .sort((a, b) => a.localeCompare(b))
        .join(',')
    : null;
  useEffect(() => {
    if (savedRoles !== null) setRoles(savedRoles ? savedRoles.split(',') : []);
  }, [id, savedRoles]);

  const [passkey, setPasskey] = useState<{ id: string; name: string } | null>(null);
  const isSelf = session?.user?.id === id;
  const isSuper = session?.user?.roles.includes('super_admin');
  /** The server refuses everyone else's changes to a super admin. */
  const outOfReach = can('users:write') && !isSuper && !!u?.roles.includes('super_admin');
  const canWrite = can('users:write') && !outOfReach;
  const held = u?.roles.filter((r) => r !== 'user');
  const rolesDirty = !!held && (held.length !== roles.length || held.some((r) => !roles.includes(r)));

  const run = async (key: string, fn: () => Promise<unknown>, msg: string) => {
    setBusy(key);
    try {
      await fn();
      toast.success(msg);
      await q.reload();
    } catch (e) {
      toast.error(e);
      throw e;
    } finally {
      setBusy(null);
    }
  };

  const leave = (g: { id: string; name: string }) =>
    run(`rm-${g.id}`, () => http.del(`/api/groups/${g.id}/members/${id}`), `Removed from ${g.name}`);

  if (q.error && !u) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!u)
    return (
      <div className="space-y-4">
        <Skeleton className="h-10 w-72" />
        <Skeleton className="h-48" />
      </div>
    );

  const memberOf = new Set(u.groups.map((g) => g.id));
  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/users', label: 'Users' }}
        title={
          <span className="flex items-center gap-3">
            <Avatar name={u.display_name} className="h-10 w-10 text-sm" />
            {u.display_name}
          </span>
        }
        description={u.email}
        actions={
          canWrite && (
            <>
              <Button
                variant="secondary"
                onClick={() => {
                  setName(u.display_name);
                  setNameError(null);
                  setRenaming(true);
                }}
                icon={<Pencil className="h-4 w-4" aria-hidden />}
              >
                Rename
              </Button>
              {u.status === 'disabled' ? (
                <Button
                  variant="secondary"
                  loading={busy === 'enable'}
                  onClick={() =>
                    run('enable', () => http.patch(`/api/users/${id}`, { status: 'active' }), 'User enabled').catch(
                      () => {},
                    )
                  }
                  icon={<UserCheck className="h-4 w-4" aria-hidden />}
                >
                  Enable
                </Button>
              ) : (
                u.status === 'active' &&
                !isSelf && (
                  <Button
                    variant="secondary"
                    onClick={() => setConfirm('disable')}
                    icon={<UserX className="h-4 w-4" aria-hidden />}
                  >
                    Disable
                  </Button>
                )
              )}
              {u.status === 'invited' && !u.guest && (
                <Button
                  variant="secondary"
                  loading={busy === 'invite'}
                  onClick={() => {
                    setBusy('invite');
                    http
                      .post<InviteResponse>(`/api/users/${id}/resend-invite`)
                      .then(setInvite)
                      .catch((e) => toast.error(e))
                      .finally(() => setBusy(null));
                  }}
                  icon={<Mail className="h-4 w-4" aria-hidden />}
                >
                  Invite again
                </Button>
              )}
              {!u.mfa_enrolled &&
                !u.guest &&
                !isSelf &&
                u.status === 'active' &&
                (u.local_password || !u.passkeys?.length) && (
                  <Button
                    variant="secondary"
                    onClick={() => setCheckFor('mfa_setup')}
                    icon={<Link2 className="h-4 w-4" aria-hidden />}
                  >
                    {u.local_password ? 'MFA setup link' : 'Setup link for a passkey'}
                  </Button>
                )}
              {u.mfa_enrolled && !isSelf && u.status !== 'invited' && (
                <Button
                  variant="secondary"
                  onClick={() => setCheckFor('mfa_reset')}
                  icon={<Smartphone className="h-4 w-4" aria-hidden />}
                >
                  Reset authenticator
                </Button>
              )}
              {u.local_password && u.status !== 'invited' && !isSelf && (
                <Button
                  variant="secondary"
                  onClick={() => setCheckFor('password_reset')}
                  icon={<KeyRound className="h-4 w-4" aria-hidden />}
                >
                  Reset password
                </Button>
              )}
              <Button
                variant="secondary"
                onClick={() => setConfirm('revoke')}
                icon={<LogOut className="h-4 w-4" aria-hidden />}
              >
                Revoke sessions
              </Button>
              {!isSelf && (
                <Button
                  variant="danger"
                  onClick={() => setConfirm('delete')}
                  icon={<Trash2 className="h-4 w-4" aria-hidden />}
                >
                  Delete
                </Button>
              )}
            </>
          )
        }
      />

      {outOfReach && <Notice>Only super admins can change another super admin.</Notice>}
      {(mine.data?.items ?? []).map((c) => (
        <div
          key={c.id}
          className="flex flex-wrap items-center gap-3 rounded-xl border border-indigo-200 bg-indigo-50 p-3 text-sm dark:border-indigo-900 dark:bg-indigo-950/30"
        >
          <span className="flex-1">
            {c.status === 'verified' ? (
              <>
                Identity check confirmed{c.decidedBy?.name ? ` by ${c.decidedBy.name}` : ''}: you can now{' '}
                {c.purpose === 'mfa_reset'
                  ? 'reset their authenticator app'
                  : c.purpose === 'password_reset'
                    ? 'give them a link to choose a new password'
                    : 'give them a setup link'}
                .
              </>
            ) : (
              <>
                Your identity check (
                {c.method === 'second_admin'
                  ? 'waiting for a second administrator'
                  : c.method === 'device'
                    ? 'waiting for their approval'
                    : 'waiting for the code'}
                ) is open until {formatDateTime(c.expiresAt)}.
              </>
            )}
          </span>
          <Button
            size="sm"
            onClick={() => {
              setResume(c);
              setCheckFor(c.purpose);
            }}
          >
            {c.status === 'verified' ? 'Continue' : 'Open'}
          </Button>
        </div>
      ))}
      <Modal
        open={renaming}
        onClose={() => setRenaming(false)}
        size="sm"
        title="Rename user"
        description={`Changes the name shown for ${u.email} across the console and the portal. Earlier entries of the audit log keep the address they were written with.`}
        footer={
          <>
            <Button variant="secondary" onClick={() => setRenaming(false)}>
              Cancel
            </Button>
            <Button
              type="submit"
              form="rename-user"
              loading={busy === 'rename'}
              disabled={!name.trim() || name.trim() === u.display_name}
            >
              Save
            </Button>
          </>
        }
      >
        <form
          id="rename-user"
          noValidate
          onSubmit={async (e) => {
            e.preventDefault();
            const v = name.trim();
            if (!v) {
              setNameError('Enter a name.');
              return;
            }
            setBusy('rename');
            try {
              await http.patch(`/api/users/${id}`, { displayName: v });
              toast.success('Name updated');
              setRenaming(false);
              await q.reload();
            } catch (err) {
              if (isApiError(err) && err.fields.displayName) setNameError(err.fields.displayName);
              else toast.error(err);
            } finally {
              setBusy(null);
            }
          }}
        >
          <Field label="Display name" required error={nameError}>
            <Input
              value={name}
              onChange={(e) => {
                setName(e.target.value);
                setNameError(null);
              }}
              maxLength={120}
              autoFocus
            />
          </Field>
        </form>
      </Modal>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-1">
          <CardHeader title="Profile" />
          <CardBody>
            <KeyValue
              items={[
                [
                  'Status',
                  <Badge key="s" tone={STATUS_TONE[u.status]} dot>
                    {u.status}
                  </Badge>,
                ],
                [
                  'Second factor',
                  <SecondFactor key="m" app={u.mfa_enrolled} passkeys={u.passkeys?.length ?? 0} idp={!!u.idp_id} />,
                ],
                [
                  'Sign-in source',
                  u.idp_id ? (
                    <span key="src" className="flex flex-wrap items-center gap-2">
                      Identity provider
                      {canWrite && (
                        <Button size="sm" variant="ghost" onClick={() => setConfirm('unlink')}>
                          Remove link
                        </Button>
                      )}
                    </span>
                  ) : (
                    'Local account'
                  ),
                ],
                ['Last sign-in', u.last_login_at ? formatDateTime(u.last_login_at) : 'Never'],
                ['Created', formatDateTime(u.created_at)],
                ...(!canWrite && !can('audit:read')
                  ? []
                  : [
                      [
                        'Failed sign-ins',
                        `${u.failed_logins}${u.locked_until && new Date(u.locked_until) > new Date() ? ' (locked)' : ''}`,
                      ] as [string, React.ReactNode],
                    ]),
                ...(u.recovery_until
                  ? [
                      [
                        'Waiting period',
                        <span key="w" className="flex flex-wrap items-center gap-2">
                          <span className="min-w-0 text-amber-800 dark:text-amber-300">
                            High and critical apps closed until {formatDateTime(u.recovery_until)}
                          </span>
                          {canWrite && !isSelf && (
                            <Button size="sm" variant="ghost" onClick={() => setConfirm('end-recovery')}>
                              End now
                            </Button>
                          )}
                        </span>,
                      ] as [string, React.ReactNode],
                    ]
                  : []),
              ]}
            />
          </CardBody>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader
            title="Admin roles"
            description="Everyone has the User role. Changes apply at the user's next request."
            actions={
              canWrite &&
              rolesDirty && (
                <Button
                  size="sm"
                  loading={busy === 'roles'}
                  onClick={() =>
                    run(
                      'roles',
                      () => http.put(`/api/users/${id}/roles`, { roles: ['user', ...roles], was: u.roles }),
                      'Roles updated',
                    ).catch(() => {})
                  }
                >
                  Save roles
                </Button>
              )
            }
          />
          <CardBody className="grid gap-3 sm:grid-cols-2">
            {['security_admin', 'app_owner', 'auditor', 'super_admin'].map((r) => (
              <Checkbox
                key={r}
                checked={roles.includes(r)}
                disabled={!canWrite || (r === 'super_admin' && !isSuper)}
                onChange={(v) => setRoles(v ? [...roles, r] : roles.filter((x) => x !== r))}
                label={ROLE_LABEL[r]}
                description={ROLE_DESCRIPTION[r]}
              />
            ))}
          </CardBody>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Groups" description="Group membership drives which policies apply." />
          {u.groups.length === 0 ? (
            <EmptyState title="Not in any group" description="Add the user to a group so access policies apply." />
          ) : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {u.groups.map((g) => (
                <li key={g.id} className="flex items-center gap-3 px-5 py-2.5">
                  <Link className="link flex-1" to={`/admin/groups/${g.id}`}>
                    {g.name}
                  </Link>
                  {(g.source === 'idp' || g.source === 'scim') && (
                    <Badge tone="info">{g.source === 'idp' ? 'From IdP' : 'From provisioning'}</Badge>
                  )}
                  {can('groups:write') && (
                    <Button
                      size="sm"
                      variant="ghost"
                      loading={busy === `rm-${g.id}`}
                      onClick={() =>
                        g.source === 'idp' || g.source === 'scim' ? setLeaving(g) : void leave(g).catch(() => {})
                      }
                    >
                      Remove
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          )}
          {can('groups:write') && groups.data && (
            <div className="flex gap-2 border-t border-slate-200 p-4 dark:border-slate-800">
              <Select
                aria-label="Group to add"
                value={addGroup}
                onChange={(e) => setAddGroup(e.target.value)}
                className="flex-1"
                placeholder="Add to group…"
                options={groups.data.items
                  .filter((g) => !memberOf.has(g.id))
                  .map((g) => ({ value: g.id, label: g.name }))}
              />
              <Button
                variant="secondary"
                disabled={!addGroup}
                loading={busy === 'add'}
                onClick={() =>
                  run('add', () => http.put(`/api/groups/${addGroup}/members`, { userIds: [id] }), 'Added to group')
                    .then(() => setAddGroup(''))
                    .catch(() => {})
                }
              >
                Add
              </Button>
            </div>
          )}
        </Card>

        {id && <RemovedAccessCard userId={id} />}
        {can('devices:read') && (
          <Card>
            <CardHeader title="Devices" />
            {u.devices.length === 0 ? (
              <EmptyState
                title="No registered devices"
                description="The user registers devices from the portal's My device page."
              />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {u.devices.map((d) => (
                  <li key={d.id} className="flex flex-wrap items-center gap-3 px-5 py-2.5">
                    <div className="min-w-0 flex-1">
                      {can('devices:read') ? (
                        <Link className="link" to={`/admin/devices/${d.id}`}>
                          {d.name}
                        </Link>
                      ) : (
                        <span className="font-medium">{d.name}</span>
                      )}
                      <p className="text-xs text-slate-500">
                        {d.os_type} {d.os_version} · {d.managed ? 'managed' : 'unmanaged'} ·{' '}
                        {timeAgo(d.last_checkin_at)}
                      </p>
                    </div>
                    {d.lost_at ? (
                      <Badge tone="danger">Lost or stolen</Badge>
                    ) : (
                      <PostureBadge status={d.posture_status} />
                    )}
                    {!d.lost_at && can('devices:write') && (
                      <Button size="sm" variant="ghost" onClick={() => setConfirm(`lost:${d.id}`)}>
                        Report lost
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}

        {(canWrite || can('audit:read')) && (
          <Card>
            <CardHeader title="Passkeys" description="Phishing-resistant sign-in credentials." />
            {!u.passkeys?.length ? (
              <EmptyState title="No passkeys" description="The user adds passkeys from the portal's Security page." />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {u.passkeys.map((p) => (
                  <li key={p.id} className="flex flex-wrap items-center gap-3 px-5 py-2.5">
                    <div className="min-w-0 flex-1">
                      <span className="font-medium">{p.name}</span>
                      <p className="text-xs text-slate-500">
                        Added {timeAgo(p.created_at)} ·{' '}
                        {p.last_used_at ? `used ${timeAgo(p.last_used_at)}` : 'never used'}
                        {p.backed_up ? ' · synced' : ''}
                      </p>
                    </div>
                    {canWrite && (
                      <Button variant="ghost" size="sm" loading={busy === `pk-${p.id}`} onClick={() => setPasskey(p)}>
                        Revoke
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}

        {can('sessions:read') && (
          <Card>
            <CardHeader title="Recent app sessions" />
            {u.sessions.length === 0 ? (
              <EmptyState title="No sessions" description="Sessions appear when the user opens an app." />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {u.sessions.map((s) => (
                  <li key={s.id} className="flex items-center gap-3 px-5 py-2.5">
                    <div className="min-w-0 flex-1">
                      <p className="text-sm font-medium">{s.app_name}</p>
                      <p className="text-xs text-slate-500">
                        {timeAgo(s.created_at)}
                        {s.terminated_at
                          ? ' · ended'
                          : s.expires_at && new Date(s.expires_at) < new Date()
                            ? ' · expired'
                            : ''}
                      </p>
                    </div>
                    <OutcomeBadge outcome={s.outcome} />
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}

        {can('risk:read') && (
          <Card>
            <CardHeader
              title="Open risk signals"
              actions={
                can('risk:read') && (
                  <Link to="/admin/risk" className="link text-sm">
                    All signals
                  </Link>
                )
              }
            />
            {u.risk.length === 0 ? (
              <EmptyState title="No open risk" description="Nothing suspicious has been reported for this user." />
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {u.risk.map((r) => (
                  <li key={r.id} className="px-5 py-2.5">
                    <div className="flex items-center gap-2">
                      <Badge tone={r.severity === 'low' ? 'neutral' : r.severity === 'medium' ? 'warning' : 'danger'}>
                        {r.severity}
                      </Badge>
                      <span className="text-sm font-medium">{r.kind.replace(/_/g, ' ')}</span>
                    </div>
                    <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{r.description}</p>
                  </li>
                ))}
              </ul>
            )}
          </Card>
        )}
      </div>

      <ConfirmDialog
        open={!!leaving}
        onClose={() => setLeaving(null)}
        title={`Remove from ${leaving?.name ?? ''}?`}
        confirmLabel="Remove"
        description="They immediately lose any access granted through this group, but your identity provider decides who is in it: they come back with their next sign-in or the next synchronization. Remove them there, too."
        onConfirm={() => leave(leaving!)}
      />
      <ConfirmDialog
        open={confirm === 'disable'}
        onClose={() => setConfirm(null)}
        title={`Disable ${u.display_name}?`}
        confirmLabel="Disable user"
        description="They are signed out everywhere immediately and all app sessions end. You can re-enable them later."
        onConfirm={() => run('disable', () => http.patch(`/api/users/${id}`, { status: 'disabled' }), 'User disabled')}
      />
      <IdentityCheckDialog
        open={!!checkFor}
        onClose={() => {
          setCheckFor(null);
          setResume(null);
          void mine.reload();
        }}
        userId={id}
        userEmail={u.email}
        purpose={checkFor ?? 'mfa_reset'}
        resume={resume}
        onVerified={async (identityCheckId) => {
          if (checkFor === 'password_reset') {
            const p = await http.post<{ resetUrl: string }>(`/api/users/${id}/password-reset-link`, {
              identityCheckId,
            });
            setResetLink(p.resetUrl);
            toast.success('Password reset link ready');
            await mine.reload();
            return;
          }
          const reset = checkFor === 'mfa_reset';
          const r = await http.post<{ setupUrl?: string }>(
            `/api/users/${id}/${reset ? 'reset-mfa' : 'mfa-setup-link'}`,
            { identityCheckId },
          );
          if (r.setupUrl) setSetupLink(r.setupUrl);
          toast.success(
            reset ? 'Authenticator app and passkeys reset: they are signed out everywhere' : 'Setup link ready',
          );
          await q.reload();
          await mine.reload();
        }}
      />
      <ConfirmDialog
        open={confirm === 'unlink'}
        onClose={() => setConfirm(null)}
        title="Remove the single sign-on link?"
        confirmLabel="Remove link"
        description={`They are signed out everywhere at once. ${u.roles.some((r) => r !== 'user') ? `Administrators are never linked by themselves: ${u.display_name} has to sign in another way and link the account under Security.${u.local_password || u.passkeys?.length ? '' : ' But they have no password and no passkey here, so they could not sign in at all. Send them a setup link for a passkey first.'}` : `${u.display_name}'s next single sign-on links the account again (needed after your identity provider was replaced).`} Groups that came from the provider are removed until then.`}
        onConfirm={() => run('unlink', () => http.del(`/api/users/${id}/sso-link`), 'Link removed')}
      />
      <ConfirmDialog
        open={confirm === 'end-recovery'}
        onClose={() => setConfirm(null)}
        title="End the waiting period?"
        confirmLabel="End waiting period"
        description={`${u.display_name} can open high and critical apps again right away. Do this only if you are sure the recent reset was really requested by them.`}
        onConfirm={() => run('end-recovery', () => http.post(`/api/users/${id}/end-recovery`), 'Waiting period ended')}
      />
      <ConfirmDialog
        open={!!confirm?.startsWith('lost:')}
        onClose={() => setConfirm(null)}
        title="Report this device lost or stolen?"
        confirmLabel="Report lost"
        description={`It can never be used again (certificate, device agent and browser binding are revoked), its app sessions end, and ${u.display_name} is signed out everywhere. This can't be undone; they register a new device afterwards.`}
        onConfirm={() =>
          run(
            'lost',
            () => http.post(`/api/devices/${confirm!.slice(5)}/report-lost`),
            'Device blocked and sessions ended',
          )
        }
      />
      <Modal
        open={!!invite}
        shownOnce
        onClose={() => setInvite(null)}
        size="lg"
        title="New invitation"
        description="The previous invitation link no longer works."
        footer={<Button onClick={() => setInvite(null)}>Done</Button>}
      >
        {invite && <InviteResult email={u.email} result={invite} />}
      </Modal>
      <Modal
        open={!!setupLink}
        shownOnce
        onClose={() => setSetupLink(null)}
        size="md"
        title="One-time MFA setup link"
        description={`Give this link to ${u.display_name} through a channel you trust (in person, a call you placed, your ticketing system). It works once, only for this user after they sign in, and expires in 24 hours.`}
        footer={<Button onClick={() => setSetupLink(null)}>Done</Button>}
      >
        {setupLink && <CodeBlock label="Setup link" code={setupLink} />}
        <p className="mt-3 text-xs text-slate-500">It won't be shown again. Issuing a new link replaces this one.</p>
      </Modal>
      <Modal
        open={!!resetLink}
        shownOnce
        onClose={() => setResetLink(null)}
        size="md"
        title="One-time password reset link"
        description={`Give this link to ${u.display_name} through a channel you trust (in person, a call you placed, your ticketing system). It works once and expires in 24 hours. Their old password no longer works. When they use the link, they are signed out everywhere.`}
        footer={<Button onClick={() => setResetLink(null)}>Done</Button>}
      >
        {resetLink && <CodeBlock label="Reset link" code={resetLink} />}
        <p className="mt-3 text-xs text-slate-500">It won't be shown again. Issuing a new link replaces this one.</p>
      </Modal>
      <ConfirmDialog
        open={!!passkey}
        onClose={() => setPasskey(null)}
        title={`Revoke the passkey "${passkey?.name}"?`}
        confirmLabel="Revoke passkey"
        description="It can never be used again, and the person is signed out everywhere. They can add a new one after signing in another way."
        onConfirm={() =>
          run(`pk-${passkey!.id}`, () => http.del(`/api/users/${id}/passkeys/${passkey!.id}`), 'Passkey revoked')
        }
      />
      <ConfirmDialog
        open={confirm === 'revoke'}
        onClose={() => setConfirm(null)}
        title="Revoke all sessions?"
        confirmLabel="Revoke sessions"
        description="Signs the user out of the console and portal and ends every active app session. They can sign in again. What they lent to AI agents goes on: end that under Agents, or disable the account."
        onConfirm={() => run('revoke', () => http.post(`/api/users/${id}/revoke-sessions`), 'Sessions revoked')}
      />
      <ConfirmDialog
        open={confirm === 'delete'}
        onClose={() => setConfirm(null)}
        title={`Delete ${u.display_name}?`}
        confirmLabel="Delete user"
        requireText={u.email}
        description="The account is deprovisioned: sessions end, their devices are removed and the user can no longer sign in. Audit history is kept."
        onConfirm={async () => {
          let left: { agents: string[]; apps: string[] } | undefined;
          await run(
            'delete',
            async () => {
              left = (await http.del<{ stillOwns?: typeof left }>(`/api/users/${id}`))?.stillOwns;
            },
            'User deleted',
          );
          const names = [...(left?.apps ?? []), ...(left?.agents ?? []).map((n) => `${n} (AI agent)`)];
          if (names.length)
            toast.toast({
              variant: 'info',
              title: 'They still own',
              description: `${names.join(', ')}. Give these a new owner; for agents, also rotate the credentials the person may know.`,
            });
          void nav('/admin/users');
        }}
      />
    </div>
  );
}
