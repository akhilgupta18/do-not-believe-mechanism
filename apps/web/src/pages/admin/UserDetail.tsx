import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { Link2, LogOut, Mail, Pencil, Smartphone, Trash2, UserCheck, UserX } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { ROLE_DESCRIPTION, ROLE_LABEL } from '../../lib/labels';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { GroupRow, UserDetail } from '../../lib/types';
import { Badge, Button, Card, CardBody, CardHeader, Checkbox, CodeBlock, ConfirmDialog, EmptyState, Field, Input, Modal, Select, Skeleton, useToast } from '../../components/ui';
import { Avatar, ErrorBanner, KeyValue, OutcomeBadge, PageHeader, PostureBadge } from '../../components/common';
import { InviteResult, type InviteResponse } from '../../components/InviteResult';
import { STATUS_TONE } from './Users';

export default function UserDetailPage() {
  const { id = '' } = useParams();
  const { can, session } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const q = useApiQuery<UserDetail>(`/api/users/${id}`);
  const groups = useApiQuery<{ items: GroupRow[] }>(can('groups:write') ? '/api/groups' : null);
  const u = q.data;
  useDocumentTitle(u?.display_name ?? 'User');
  const [roles, setRoles] = useState<string[]>([]);
  const [addGroup, setAddGroup] = useState('');
  const [confirm, setConfirm] = useState<null | 'disable' | 'revoke' | 'delete' | 'reset-mfa'>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [renaming, setRenaming] = useState(false);
  const [name, setName] = useState('');
  const [nameError, setNameError] = useState<string | null>(null);
  const [setupLink, setSetupLink] = useState<string | null>(null);
  const [invite, setInvite] = useState<InviteResponse | null>(null);
  useEffect(() => { if (u) setRoles(u.roles.filter((r) => r !== 'user')); }, [u]);

  const canWrite = can('users:write');
  const isSelf = session?.user?.id === id;
  const isSuper = session?.user?.roles.includes('super_admin');
  const rolesDirty = u && JSON.stringify([...roles].sort()) !== JSON.stringify(u.roles.filter((r) => r !== 'user').sort());

  const run = async (key: string, fn: () => Promise<unknown>, msg: string) => {
    setBusy(key);
    try { await fn(); toast.success(msg); await q.reload(); } catch (e) { toast.error(e); throw e; } finally { setBusy(null); }
  };

  if (q.error && !u) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!u) return <div className="space-y-4"><Skeleton className="h-10 w-72" /><Skeleton className="h-48" /></div>;

  const memberOf = new Set(u.groups.map((g) => g.id));
  return (
    <div className="space-y-6">
      <PageHeader back={{ to: '/admin/users', label: 'Users' }}
        title={<span className="flex items-center gap-3"><Avatar name={u.display_name} className="h-10 w-10 text-sm" />{u.display_name}</span>}
        description={u.email}
        actions={canWrite && <>
          <Button variant="secondary" onClick={() => { setName(u.display_name); setNameError(null); setRenaming(true); }} icon={<Pencil className="h-4 w-4" aria-hidden />}>Rename</Button>
          {u.status === 'disabled'
            ? <Button variant="secondary" loading={busy === 'enable'} onClick={() => run('enable', () => http.patch(`/api/users/${id}`, { status: 'active' }), 'User enabled').catch(() => {})} icon={<UserCheck className="h-4 w-4" aria-hidden />}>Enable</Button>
            : u.status === 'active' && !isSelf && <Button variant="secondary" onClick={() => setConfirm('disable')} icon={<UserX className="h-4 w-4" aria-hidden />}>Disable</Button>}
          {u.status === 'invited' && <Button variant="secondary" loading={busy === 'invite'}
            onClick={() => { setBusy('invite'); http.post<InviteResponse>(`/api/users/${id}/resend-invite`).then(setInvite).catch((e) => toast.error(e)).finally(() => setBusy(null)); }}
            icon={<Mail className="h-4 w-4" aria-hidden />}>Invite again</Button>}
          {!u.mfa_enrolled && !isSelf && u.status === 'active' && !u.idp_id && <Button variant="secondary" loading={busy === 'setup-link'}
            onClick={() => { setBusy('setup-link'); http.post<{ setupUrl: string }>(`/api/users/${id}/mfa-setup-link`).then((r) => setSetupLink(r.setupUrl)).catch((e) => toast.error(e)).finally(() => setBusy(null)); }}
            icon={<Link2 className="h-4 w-4" aria-hidden />}>MFA setup link</Button>}
          {u.mfa_enrolled && !isSelf && <Button variant="secondary" onClick={() => setConfirm('reset-mfa')} icon={<Smartphone className="h-4 w-4" aria-hidden />}>Reset authenticator</Button>}
          <Button variant="secondary" onClick={() => setConfirm('revoke')} icon={<LogOut className="h-4 w-4" aria-hidden />}>Revoke sessions</Button>
          {!isSelf && <Button variant="danger" onClick={() => setConfirm('delete')} icon={<Trash2 className="h-4 w-4" aria-hidden />}>Delete</Button>}
        </>} />

      <Modal open={renaming} onClose={() => setRenaming(false)} size="sm" title="Rename user" description={`Changes the name shown for ${u.email} across the console, portal and audit log.`}
        footer={<>
          <Button variant="secondary" onClick={() => setRenaming(false)}>Cancel</Button>
          <Button type="submit" form="rename-user" loading={busy === 'rename'} disabled={!name.trim() || name.trim() === u.display_name}>Save</Button>
        </>}>
        <form id="rename-user" noValidate onSubmit={async (e) => {
          e.preventDefault();
          const v = name.trim();
          if (!v) { setNameError('Enter a name.'); return; }
          setBusy('rename');
          try { await http.patch(`/api/users/${id}`, { displayName: v }); toast.success('Name updated'); setRenaming(false); await q.reload(); }
          catch (err) { if (isApiError(err) && err.fields.displayName) setNameError(err.fields.displayName); else toast.error(err); }
          finally { setBusy(null); }
        }}>
          <Field label="Display name" required error={nameError}><Input value={name} onChange={(e) => { setName(e.target.value); setNameError(null); }} maxLength={120} autoFocus /></Field>
        </form>
      </Modal>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="lg:col-span-1">
          <CardHeader title="Profile" />
          <CardBody>
            <KeyValue items={[
              ['Status', <Badge key="s" tone={STATUS_TONE[u.status]} dot>{u.status}</Badge>],
              ['MFA', u.mfa_enrolled ? <Badge key="m" tone="success">Enrolled</Badge> : <Badge key="m" tone="warning">Not enrolled</Badge>],
              ['Sign-in source', u.idp_id ? 'Identity provider' : 'Local account'],
              ['Last sign-in', u.last_login_at ? formatDateTime(u.last_login_at) : 'Never'],
              ['Created', formatDateTime(u.created_at)],
              ['Failed sign-ins', `${u.failed_logins}${u.locked_until && new Date(u.locked_until) > new Date() ? ' (locked)' : ''}`],
            ]} />
          </CardBody>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader title="Admin roles" description="Everyone has the User role. Changes apply at the user's next request."
            actions={canWrite && rolesDirty && <Button size="sm" loading={busy === 'roles'} onClick={() => run('roles', () => http.put(`/api/users/${id}/roles`, { roles: ['user', ...roles] }), 'Roles updated').catch(() => {})}>Save roles</Button>} />
          <CardBody className="grid gap-3 sm:grid-cols-2">
            {['security_admin', 'app_owner', 'auditor', 'super_admin'].map((r) => (
              <Checkbox key={r} checked={roles.includes(r)} disabled={!canWrite || (r === 'super_admin' && !isSuper)}
                onChange={(v) => setRoles(v ? [...roles, r] : roles.filter((x) => x !== r))} label={ROLE_LABEL[r]} description={ROLE_DESCRIPTION[r]} />
            ))}
          </CardBody>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader title="Groups" description="Group membership drives which policies apply." />
          {u.groups.length === 0 ? <EmptyState title="Not in any group" description="Add the user to a group so access policies apply." /> : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {u.groups.map((g) => (
                <li key={g.id} className="flex items-center gap-3 px-5 py-2.5">
                  <Link className="link flex-1" to={`/admin/groups/${g.id}`}>{g.name}</Link>
                  {g.source === 'idp' && <Badge tone="info">From IdP</Badge>}
                  {can('groups:write') && <Button size="sm" variant="ghost" loading={busy === `rm-${g.id}`} onClick={() => run(`rm-${g.id}`, () => http.del(`/api/groups/${g.id}/members/${id}`), `Removed from ${g.name}`).catch(() => {})}>Remove</Button>}
                </li>
              ))}
            </ul>
          )}
          {can('groups:write') && groups.data && (
            <div className="flex gap-2 border-t border-slate-200 p-4 dark:border-slate-800">
              <Select aria-label="Group to add" value={addGroup} onChange={(e) => setAddGroup(e.target.value)} className="flex-1" placeholder="Add to group…"
                options={groups.data.items.filter((g) => !memberOf.has(g.id)).map((g) => ({ value: g.id, label: g.name }))} />
              <Button variant="secondary" disabled={!addGroup} loading={busy === 'add'} onClick={() => run('add', () => http.put(`/api/groups/${addGroup}/members`, { userIds: [id] }), 'Added to group').then(() => setAddGroup('')).catch(() => {})}>Add</Button>
            </div>
          )}
        </Card>

        <Card>
          <CardHeader title="Devices" />
          {u.devices.length === 0 ? <EmptyState title="No registered devices" description="The user registers devices from the portal's My device page." /> : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {u.devices.map((d) => (
                <li key={d.id} className="flex flex-wrap items-center gap-3 px-5 py-2.5">
                  <div className="min-w-0 flex-1">
                    {can('devices:read') ? <Link className="link" to={`/admin/devices/${d.id}`}>{d.name}</Link> : <span className="font-medium">{d.name}</span>}
                    <p className="text-xs text-slate-500">{d.os_type} {d.os_version} · {d.managed ? 'managed' : 'unmanaged'} · {timeAgo(d.last_checkin_at)}</p>
                  </div>
                  <PostureBadge status={d.posture_status} />
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card>
          <CardHeader title="Passkeys" description="Phishing-resistant sign-in credentials." />
          {!u.passkeys?.length ? <EmptyState title="No passkeys" description="The user adds passkeys from the portal's Security page." /> : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {u.passkeys.map((p) => (
                <li key={p.id} className="flex flex-wrap items-center gap-3 px-5 py-2.5">
                  <div className="min-w-0 flex-1">
                    <span className="font-medium">{p.name}</span>
                    <p className="text-xs text-slate-500">Added {timeAgo(p.created_at)} · {p.last_used_at ? `used ${timeAgo(p.last_used_at)}` : 'never used'}{p.backed_up ? ' · synced' : ''}</p>
                  </div>
                  {canWrite && <Button variant="ghost" size="sm" loading={busy === `pk-${p.id}`} onClick={() => run(`pk-${p.id}`, () => http.del(`/api/users/${id}/passkeys/${p.id}`), 'Passkey revoked').catch(() => {})}>Revoke</Button>}
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card>
          <CardHeader title="Recent app sessions" />
          {u.sessions.length === 0 ? <EmptyState title="No sessions" description="Sessions appear when the user opens an app." /> : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {u.sessions.map((s) => (
                <li key={s.id} className="flex items-center gap-3 px-5 py-2.5">
                  <div className="min-w-0 flex-1"><p className="text-sm font-medium">{s.app_name}</p><p className="text-xs text-slate-500">{timeAgo(s.created_at)}{s.terminated_at ? ' · ended' : ''}</p></div>
                  <OutcomeBadge outcome={s.outcome} />
                </li>
              ))}
            </ul>
          )}
        </Card>

        <Card>
          <CardHeader title="Open risk signals" actions={can('risk:read') && <Link to="/admin/risk" className="link text-sm">All signals</Link>} />
          {u.risk.length === 0 ? <EmptyState title="No open risk" description="Nothing suspicious has been reported for this user." /> : (
            <ul className="divide-y divide-slate-100 dark:divide-slate-800">
              {u.risk.map((r) => (
                <li key={r.id} className="px-5 py-2.5">
                  <div className="flex items-center gap-2"><Badge tone={r.severity === 'low' ? 'neutral' : r.severity === 'medium' ? 'warning' : 'danger'}>{r.severity}</Badge><span className="text-sm font-medium">{r.kind.replace(/_/g, ' ')}</span></div>
                  <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">{r.description}</p>
                </li>
              ))}
            </ul>
          )}
        </Card>
      </div>

      <ConfirmDialog open={confirm === 'disable'} onClose={() => setConfirm(null)} title={`Disable ${u.display_name}?`} confirmLabel="Disable user"
        description="They are signed out everywhere immediately and all app sessions end. You can re-enable them later."
        onConfirm={() => run('disable', () => http.patch(`/api/users/${id}`, { status: 'disabled' }), 'User disabled')} />
      <ConfirmDialog open={confirm === 'reset-mfa'} onClose={() => setConfirm(null)} title="Reset authenticator app?" confirmLabel="Reset authenticator"
        description="Use this when the user lost their phone. Their authenticator app is removed and they are signed out everywhere; they can set up a new one with the one-time link you get next. Verify the request through a trusted channel first."
        onConfirm={() => run('reset-mfa', async () => { const r = await http.post<{ setupUrl?: string }>(`/api/users/${id}/reset-mfa`); if (r.setupUrl) setSetupLink(r.setupUrl); }, 'Authenticator reset')} />
      <Modal open={!!invite} onClose={() => setInvite(null)} size="lg" title="New invitation" description="The previous invitation link no longer works."
        footer={<Button onClick={() => setInvite(null)}>Done</Button>}>
        {invite && <InviteResult email={u.email} result={invite} />}
      </Modal>
      <Modal open={!!setupLink} onClose={() => setSetupLink(null)} size="md" title="One-time MFA setup link"
        description={`Give this link to ${u.display_name} through a channel you trust (in person, a call you placed, your ticketing system). It works once, only for this user after they sign in, and expires in 24 hours.`}
        footer={<Button onClick={() => setSetupLink(null)}>Done</Button>}>
        {setupLink && <CodeBlock label="Setup link" code={setupLink} />}
        <p className="mt-3 text-xs text-slate-500">It won't be shown again. Issuing a new link replaces this one.</p>
      </Modal>
      <ConfirmDialog open={confirm === 'revoke'} onClose={() => setConfirm(null)} title="Revoke all sessions?" confirmLabel="Revoke sessions"
        description="Signs the user out of the console and portal and ends every active app session. They can sign in again."
        onConfirm={() => run('revoke', () => http.post(`/api/users/${id}/revoke-sessions`), 'Sessions revoked')} />
      <ConfirmDialog open={confirm === 'delete'} onClose={() => setConfirm(null)} title={`Delete ${u.display_name}?`} confirmLabel="Delete user" requireText={u.email}
        description="The account is deprovisioned: sessions end and the user can no longer sign in. Audit history is kept."
        onConfirm={async () => { await run('delete', () => http.del(`/api/users/${id}`), 'User deleted'); nav('/admin/users'); }} />
    </div>
  );
}
