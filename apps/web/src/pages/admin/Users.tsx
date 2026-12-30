import { useEffect, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { UserPlus, Users as UsersIcon } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDebounced, useDocumentTitle } from '../../lib/hooks';
import { ROLE_DESCRIPTION, ROLE_LABEL } from '../../lib/labels';
import { looksLikeEmail, timeAgo } from '../../lib/format';
import type { GroupRow, UserRow } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  Checkbox,
  EmptyState,
  Field,
  Input,
  Modal,
  Select,
  SkeletonRows,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  useToast,
} from '../../components/ui';
import { Avatar, ErrorBanner, FieldGroup, PageHeader, SecondFactor, SearchInput } from '../../components/common';
import { InviteResult, type InviteResponse } from '../../components/InviteResult';
import { MultiSelect } from '../../components/MultiSelect';
import { PendingIdentityChecks } from '../../components/IdentityCheck';

export const STATUS_TONE = { active: 'success', invited: 'info', disabled: 'danger' } as const;
const ASSIGNABLE = ['security_admin', 'app_owner', 'auditor', 'super_admin'];

function InviteModal({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: () => void }) {
  const { session } = useSession();
  const toast = useToast();
  const groups = useApiQuery<{ items: GroupRow[] }>(open ? '/api/groups' : null);
  const [email, setEmail] = useState('');
  const [name, setName] = useState('');
  const [groupIds, setGroupIds] = useState<string[]>([]);
  const [roles, setRoles] = useState<string[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<InviteResponse | null>(null);
  const isSuper = session?.user?.roles.includes('super_admin');

  const reset = () => {
    setEmail('');
    setName('');
    setGroupIds([]);
    setRoles([]);
    setErrors({});
    setError(null);
    setResult(null);
  };
  // Not while it is being created: the next invitation would open with this one's link.
  const close = () => {
    if (busy) return;
    if (result) onDone();
    reset();
    onClose();
  };

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    // eslint-disable-next-line sonarjs/super-linear-regex -- form check in the admin's own browser; the server validates again with a length cap
    if (!looksLikeEmail(email.trim())) errs.email = 'Enter a valid email address.';
    if (!name.trim()) errs.displayName = "Enter the person's name.";
    setErrors(errs);
    setError(null);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      const r = await http.post<InviteResponse>('/api/users/invite', {
        email: email.trim(),
        displayName: name.trim(),
        groupIds,
        roles: ['user', ...roles],
      });
      setResult(r);
      toast.success(r.emailed ? 'Invitation sent' : 'Invitation created');
    } catch (err) {
      setError(err);
      if (isApiError(err)) setErrors(err.fields);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      shownOnce={!!result}
      onClose={close}
      title={result ? 'Invitation ready' : 'Invite a user'}
      size="lg"
      description={
        result
          ? undefined
          : "They'll get a one-time link to set their password. Put them in groups now so policies apply from day one."
      }
      footer={
        result ? (
          <Button onClick={close}>Done</Button>
        ) : (
          <>
            <Button variant="secondary" onClick={close} disabled={busy}>
              Cancel
            </Button>
            <Button type="submit" form="invite-form" loading={busy} icon={<UserPlus className="h-4 w-4" aria-hidden />}>
              Create invitation
            </Button>
          </>
        )
      }
    >
      {result ? (
        <InviteResult email={email.trim()} result={result} />
      ) : (
        <form id="invite-form" onSubmit={submit} className="space-y-4" noValidate>
          {error ? <ErrorBanner error={error} /> : null}
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Email" required error={errors.email}>
              <Input
                type="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="jane@example.com"
                data-autofocus
              />
            </Field>
            <Field label="Name" required error={errors.displayName}>
              <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Jane Doe" />
            </Field>
          </div>
          <FieldGroup legend="Groups" hint="Groups drive access policies." error={errors.groupIds}>
            <MultiSelect
              label="Groups"
              options={(groups.data?.items ?? []).map((g) => ({
                value: g.id,
                label: g.name,
                hint: `${g.member_count} members`,
              }))}
              value={groupIds}
              onChange={setGroupIds}
              emptyText="No groups yet — create them on the Groups page."
            />
          </FieldGroup>
          <FieldGroup
            legend="Admin roles"
            hint="Everyone gets the User role. Grant admin roles only when needed (least privilege)."
            error={errors.roles}
          >
            <div className="grid gap-3 sm:grid-cols-2">
              {ASSIGNABLE.filter((r) => r !== 'super_admin' || isSuper).map((r) => (
                <Checkbox
                  key={r}
                  checked={roles.includes(r)}
                  onChange={(v) => setRoles(v ? [...roles, r] : roles.filter((x) => x !== r))}
                  label={ROLE_LABEL[r]}
                  description={ROLE_DESCRIPTION[r]}
                />
              ))}
            </div>
          </FieldGroup>
        </form>
      )}
    </Modal>
  );
}

export const PAGE_SIZE = 50;

export default function UsersPage() {
  useDocumentTitle('Users');
  const { can } = useSession();
  const [q, setQ] = useState('');
  const [status, setStatus] = useState('');
  const [groupId, setGroupId] = useState('');
  const [invite, setInvite] = useState(false);
  const dq = useDebounced(q.trim());
  const [page, setPage] = useState(0);
  useEffect(() => {
    setPage(0);
  }, [dq, status, groupId]); // a new filter starts at its first page
  const users = useApiQuery<{ items: UserRow[]; total: number }>('/api/users', {
    q: dq || undefined,
    status: status || undefined,
    groupId: groupId || undefined,
    limit: PAGE_SIZE,
    offset: page * PAGE_SIZE,
  });
  // Users removed while on the last page: step back instead of showing an empty page.
  useEffect(() => {
    if (page > 0 && users.data && users.data.items.length === 0 && users.data.total > 0) setPage((p) => p - 1);
  }, [users.data, page]);
  const groups = useApiQuery<{ items: GroupRow[] }>(can('groups:read') ? '/api/groups' : null);
  const filtered = !!(dq || status || groupId);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Users"
        description="People in your directory, their groups and admin roles."
        actions={
          can('users:write') && (
            <Button onClick={() => setInvite(true)} icon={<UserPlus className="h-4 w-4" aria-hidden />}>
              Invite user
            </Button>
          )
        }
      />
      {can('users:write') && <PendingIdentityChecks />}
      <Card>
        <div className="flex flex-wrap items-center gap-3 border-b border-slate-200 p-4 dark:border-slate-800">
          <SearchInput
            value={q}
            onChange={setQ}
            placeholder="Search by name or email"
            label="Search users"
            className="w-full sm:w-72"
          />
          <Select
            aria-label="Filter by status"
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            className="w-40"
            options={[
              { value: '', label: 'All statuses' },
              { value: 'active', label: 'Active' },
              { value: 'invited', label: 'Invited' },
              { value: 'disabled', label: 'Disabled' },
            ]}
          />
          {groups.data && (
            <Select
              aria-label="Filter by group"
              value={groupId}
              onChange={(e) => setGroupId(e.target.value)}
              className="w-48"
              options={[
                { value: '', label: 'All groups' },
                ...groups.data.items.map((g) => ({ value: g.id, label: g.name })),
              ]}
            />
          )}
          {users.data && (
            <span className="ml-auto text-sm text-slate-500" aria-live="polite">
              {users.data.total === 0
                ? '0 users'
                : `${page * PAGE_SIZE + 1}–${page * PAGE_SIZE + users.data.items.length} of ${users.data.total}`}
            </span>
          )}
        </div>
        {users.error ? (
          <div className="p-4">
            <ErrorBanner error={users.error} onRetry={users.reload} />
          </div>
        ) : null}
        {users.loading && !users.data ? (
          <SkeletonRows />
        ) : users.data && users.data.items.length === 0 ? (
          <EmptyState
            icon={<UsersIcon className="h-6 w-6" />}
            title={filtered ? 'No users match these filters' : 'No users yet'}
            description={
              filtered ? 'Try clearing the search or filters.' : 'Invite your first teammate to get started.'
            }
            action={
              filtered ? (
                <Button
                  variant="secondary"
                  onClick={() => {
                    setQ('');
                    setStatus('');
                    setGroupId('');
                  }}
                >
                  Clear filters
                </Button>
              ) : (
                can('users:write') && <Button onClick={() => setInvite(true)}>Invite user</Button>
              )
            }
          />
        ) : (
          users.data && (
            <Table caption="Users">
              <THead>
                <tr>
                  <TH>User</TH>
                  <TH>Status</TH>
                  <TH>Groups</TH>
                  <TH>Roles</TH>
                  <TH>Second factor</TH>
                  <TH>Devices</TH>
                  <TH>Last sign-in</TH>
                </tr>
              </THead>
              <TBody>
                {users.data.items.map((u) => (
                  <TR key={u.id}>
                    <TD>
                      <Link
                        to={`/admin/users/${u.id}`}
                        className="flex items-center gap-3 font-medium text-slate-900 hover:text-indigo-700 dark:text-slate-100 dark:hover:text-indigo-300"
                      >
                        <Avatar name={u.display_name} />
                        <span className="min-w-0">
                          <span className="block truncate">{u.display_name}</span>
                          <span className="block truncate text-xs font-normal text-slate-500">{u.email}</span>
                        </span>
                      </Link>
                    </TD>
                    <TD>
                      <Badge tone={STATUS_TONE[u.status]} dot>
                        {u.status}
                      </Badge>
                    </TD>
                    <TD>
                      <div className="flex max-w-xs flex-wrap gap-1">
                        {u.groups.length ? (
                          u.groups.map((g) => <Badge key={g.id}>{g.name}</Badge>)
                        ) : (
                          <span className="text-slate-500 dark:text-slate-400">—</span>
                        )}
                      </div>
                    </TD>
                    <TD>
                      <div className="flex flex-wrap gap-1">
                        {u.roles
                          .filter((r) => r !== 'user')
                          .map((r) => (
                            <Badge key={r} tone="accent">
                              {ROLE_LABEL[r] ?? r}
                            </Badge>
                          ))}
                        {u.roles.every((r) => r === 'user') && <span className="text-slate-500">User</span>}
                      </div>
                    </TD>
                    <TD>
                      <SecondFactor app={u.mfa_enrolled} passkeys={u.passkeys ?? 0} idp={!!u.idp_id} />
                    </TD>
                    <TD className="tabular-nums">{u.device_count}</TD>
                    <TD className="whitespace-nowrap text-slate-500">{timeAgo(u.last_login_at)}</TD>
                  </TR>
                ))}
              </TBody>
            </Table>
          )
        )}
        {users.data && users.data.total > PAGE_SIZE && (
          <nav
            aria-label="Users pages"
            className="flex items-center justify-end gap-2 border-t border-slate-200 p-3 dark:border-slate-800"
          >
            <Button
              variant="secondary"
              size="sm"
              disabled={page === 0 || users.loading}
              onClick={() => setPage((p) => p - 1)}
            >
              Previous
            </Button>
            <span className="text-sm text-slate-500">
              Page {page + 1} of {Math.ceil(users.data.total / PAGE_SIZE)}
            </span>
            <Button
              variant="secondary"
              size="sm"
              disabled={(page + 1) * PAGE_SIZE >= users.data.total || users.loading}
              onClick={() => setPage((p) => p + 1)}
            >
              Next
            </Button>
          </nav>
        )}
      </Card>
      <InviteModal open={invite} onClose={() => setInvite(false)} onDone={() => void users.reload()} />
    </div>
  );
}
