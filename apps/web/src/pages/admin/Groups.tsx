import { useMemo, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Plus, UsersRound } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDate } from '../../lib/format';
import type { GroupRow } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  EmptyState,
  Field,
  Input,
  Modal,
  SkeletonRows,
  Table,
  TBody,
  TD,
  TH,
  THead,
  TR,
  Textarea,
  useToast,
} from '../../components/ui';
import { ErrorBanner, PageHeader, SearchInput } from '../../components/common';

export function CreateGroupModal({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const toast = useToast();
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setErrors({ name: 'Enter a group name.' });
      return;
    }
    setBusy(true);
    try {
      const r = await http.post<{ id: string }>('/api/groups', { name: name.trim(), description });
      toast.success(`Group "${name.trim()}" created`);
      setName('');
      setDescription('');
      setErrors({});
      onCreated(r.id);
    } catch (err) {
      if (isApiError(err)) setErrors(err.code === 'CONFLICT' ? { name: err.message } : err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create group"
      description="Groups should match teams (Engineering, Finance) rather than individuals."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="group-form" loading={busy}>
            Create group
          </Button>
        </>
      }
    >
      <form id="group-form" onSubmit={submit} className="space-y-4" noValidate>
        <Field label="Name" required error={errors.name}>
          <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={80} data-autofocus />
        </Field>
        <Field label="Description" error={errors.description}>
          <Textarea value={description} onChange={(e) => setDescription(e.target.value)} maxLength={500} rows={3} />
        </Field>
      </form>
    </Modal>
  );
}

export default function GroupsPage() {
  useDocumentTitle('Groups');
  const { can } = useSession();
  const q = useApiQuery<{ items: GroupRow[] }>('/api/groups');
  const [search, setSearch] = useState('');
  const [create, setCreate] = useState(false);
  const items = useMemo(
    () =>
      (q.data?.items ?? []).filter(
        (g) => !search || `${g.name} ${g.description}`.toLowerCase().includes(search.toLowerCase()),
      ),
    [q.data, search],
  );
  return (
    <div className="space-y-6">
      <PageHeader
        title="Groups"
        description="Groups are the building blocks of access policies."
        actions={
          can('groups:write') && (
            <Button onClick={() => setCreate(true)} icon={<Plus className="h-4 w-4" aria-hidden />}>
              Create group
            </Button>
          )
        }
      />
      <Card>
        <div className="border-b border-slate-200 p-4 dark:border-slate-800">
          <SearchInput
            value={search}
            onChange={setSearch}
            placeholder="Search groups"
            label="Search groups"
            className="w-full sm:w-72"
          />
        </div>
        {q.error ? (
          <div className="p-4">
            <ErrorBanner error={q.error} onRetry={q.reload} />
          </div>
        ) : null}
        {q.error && !q.data ? null : q.loading && !q.data ? (
          <SkeletonRows cols={3} />
        ) : items.length === 0 ? (
          <EmptyState
            icon={<UsersRound className="h-6 w-6" />}
            title={search ? 'No groups match' : 'No groups yet'}
            description={
              search ? 'Try a different search.' : 'Create a group for each team, then reference it in policies.'
            }
            action={!search && can('groups:write') && <Button onClick={() => setCreate(true)}>Create group</Button>}
          />
        ) : (
          <Table caption="Groups">
            <THead>
              <tr>
                <TH>Name</TH>
                <TH>Description</TH>
                <TH>Members</TH>
                <TH>Source</TH>
                <TH>Created</TH>
              </tr>
            </THead>
            <TBody>
              {items.map((g) => (
                <TR key={g.id}>
                  <TD>
                    <Link
                      to={`/admin/groups/${g.id}`}
                      className="font-medium text-slate-900 hover:text-indigo-700 dark:text-slate-100 dark:hover:text-indigo-300"
                    >
                      {g.name}
                    </Link>
                  </TD>
                  <TD className="max-w-md text-slate-500">{g.description || '—'}</TD>
                  <TD className="tabular-nums">{g.member_count}</TD>
                  <TD>
                    <Badge tone={g.source === 'idp' ? 'info' : 'neutral'}>
                      {g.source === 'idp' ? 'Identity provider' : 'Local'}
                    </Badge>
                  </TD>
                  <TD className="text-slate-500">{formatDate(g.created_at)}</TD>
                </TR>
              ))}
            </TBody>
          </Table>
        )}
      </Card>
      <CreateGroupModal
        open={create}
        onClose={() => setCreate(false)}
        onCreated={() => {
          setCreate(false);
          void q.reload();
        }}
      />
    </div>
  );
}
