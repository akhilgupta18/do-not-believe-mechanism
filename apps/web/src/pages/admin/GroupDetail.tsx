import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { Trash2, UserPlus } from 'lucide-react';
import { http } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import type { GroupDetail } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Modal,
  Skeleton,
  useToast,
} from '../../components/ui';
import { usePaged } from '../../components/Pager';
import { Avatar, ErrorBanner, PageHeader, SearchInput } from '../../components/common';
import { UserMultiSelect, useUserPicker } from '../../components/UserPicker';

export default function GroupDetailPage() {
  const { id = '' } = useParams();
  const { can } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const q = useApiQuery<GroupDetail>(`/api/groups/${id}`);
  const [adding, setAdding] = useState(false);
  const [sel, setSel] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState<GroupDetail['members'][number] | null>(null);
  const [deleting, setDeleting] = useState(false);
  const people = useUserPicker(adding, sel);
  const g = q.data;
  const [find, setFind] = useState('');
  const found = useMemo(
    () =>
      (g?.members ?? []).filter(
        (m) => !find.trim() || `${m.display_name} ${m.email}`.toLowerCase().includes(find.trim().toLowerCase()),
      ),
    [g, find],
  );
  const { shown, pager } = usePaged(found, find);
  useDocumentTitle(g?.name ?? 'Group');
  const canWrite = can('groups:write');

  if (q.error && !g) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!g) return <Skeleton className="h-64" />;
  const members = new Set(g.members.map((m) => m.id));

  const add = async () => {
    setBusy(true);
    try {
      const r = await http.put<{ added: number }>(`/api/groups/${id}/members`, { userIds: sel });
      toast.success(`Added ${r.added} member(s)`);
      setAdding(false);
      setSel([]);
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/groups', label: 'Groups' }}
        title={g.name}
        description={g.description || undefined}
        actions={
          canWrite && (
            <>
              <Button onClick={() => setAdding(true)} icon={<UserPlus className="h-4 w-4" aria-hidden />}>
                Add members
              </Button>
              <Button
                variant="danger"
                onClick={() => setDeleting(true)}
                icon={<Trash2 className="h-4 w-4" aria-hidden />}
              >
                Delete group
              </Button>
            </>
          )
        }
      />
      <Card>
        <CardHeader
          title={`Members (${g.members.length})`}
          description="Policies that reference this group apply to these people."
        />
        {g.members.length > 10 && (
          <div className="border-b border-slate-200 p-4 dark:border-slate-800">
            <SearchInput
              value={find}
              onChange={setFind}
              placeholder="Search name or email"
              label="Search members"
              className="w-full sm:w-72"
            />
          </div>
        )}
        {g.members.length === 0 ? (
          <EmptyState
            title="No members yet"
            description="Add people to this group so policies that reference it apply to them."
            action={canWrite && <Button onClick={() => setAdding(true)}>Add members</Button>}
          />
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {shown.length === 0 && <li className="px-5 py-4 text-sm text-slate-500">Nobody matches.</li>}
            {shown.map((m) => (
              <li key={m.id} className="flex flex-wrap items-center gap-3 px-5 py-3">
                <Avatar name={m.display_name} />
                <div className="min-w-0 flex-1">
                  <Link
                    to={`/admin/users/${m.id}`}
                    className="font-medium hover:text-indigo-700 dark:hover:text-indigo-300"
                  >
                    {m.display_name}
                  </Link>
                  <p className="truncate text-xs text-slate-500">{m.email}</p>
                </div>
                {(m.source === 'idp' || m.source === 'scim') && (
                  <Badge
                    tone="info"
                    title={
                      m.source === 'idp'
                        ? "Managed by your identity provider's group mapping"
                        : 'Managed by your identity provider (provisioning)'
                    }
                  >
                    From IdP
                  </Badge>
                )}
                <Badge tone={m.status === 'active' ? 'success' : m.status === 'invited' ? 'info' : 'danger'} dot>
                  {m.status}
                </Badge>
                {canWrite && (
                  <Button size="sm" variant="ghost" onClick={() => setRemoving(m)}>
                    Remove
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
        {pager}
      </Card>
      <Modal
        open={adding}
        onClose={() => setAdding(false)}
        title={`Add members to ${g.name}`}
        footer={
          <>
            <Button variant="secondary" onClick={() => setAdding(false)}>
              Cancel
            </Button>
            <Button onClick={add} disabled={!sel.length} loading={busy}>
              Add {sel.length || ''} member{sel.length === 1 ? '' : 's'}
            </Button>
          </>
        }
      >
        {!people.ready && !people.error ? (
          <Skeleton className="h-40" />
        ) : (
          <UserMultiSelect
            picker={people}
            label="Users"
            maxHeight="max-h-72"
            value={sel}
            onChange={setSel}
            exclude={members}
            emptyText="Everyone is already a member."
          />
        )}
      </Modal>
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove ${removing?.display_name ?? ''}?`}
        confirmLabel="Remove"
        description={
          removing?.source === 'idp' || removing?.source === 'scim'
            ? 'They immediately lose any access granted through this group, but your identity provider decides who is in it: they come back with their next sign-in or the next synchronization. Remove them there, too.'
            : 'They immediately lose any access granted through this group.'
        }
        onConfirm={async () => {
          try {
            await http.del(`/api/groups/${id}/members/${removing!.id}`);
            toast.success('Member removed');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={deleting}
        onClose={() => setDeleting(false)}
        title={`Delete ${g.name}?`}
        confirmLabel="Delete group"
        requireText={g.name}
        description="Members lose any access granted through this group. Policies referencing it will no longer match anyone through it."
        onConfirm={async () => {
          try {
            await http.del(`/api/groups/${id}`);
            toast.success('Group deleted');
            void nav('/admin/groups');
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
