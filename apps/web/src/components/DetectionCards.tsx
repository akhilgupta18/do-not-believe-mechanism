import { useRef, useState, type FormEvent } from 'react';
import { Check, FileWarning, Plus, Trash2 } from 'lucide-react';
import { MAX_BAD_FILES, SHA256, type StartupEntry } from '@dnb/policy';
import { http } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime } from '../lib/format';
import {
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Skeleton,
  Textarea,
  useToast,
} from './ui';
import { ErrorBanner } from './common';

interface BadFile {
  sha256: string;
  label: string | null;
  added_at: string;
  added_by_email: string | null;
}
interface Approval {
  id: string;
  kind: string;
  path: string;
  runs: string | null;
  sha256: string;
  approved_at: string;
  approved_by_email: string | null;
}

/** One file per line, as `sha256sum` prints them: the value, then (optional) a name. */
export function parseBadFiles(text: string): { files: { sha256: string; label?: string }[]; error?: string } {
  const files: { sha256: string; label?: string }[] = [];
  for (const [i, raw] of text.split('\n').entries()) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const [first = '', ...rest] = line.split(/[\s,;]+/);
    const sha256 = first.toLowerCase();
    const label = rest.join(' ').replace(/^\*/, '').slice(0, 80).trim();
    if (!SHA256.test(sha256))
      return {
        files: [],
        error: `Line ${i + 1}: “${first.slice(0, 20)}${first.length > 20 ? '…' : ''}” is not a SHA-256 value (64 characters, 0-9 and a-f).`,
      };
    files.push({ sha256, ...(label ? { label } : {}) });
  }
  return files.length > 1000 ? { files: [], error: 'At most 1000 files at a time.' } : { files };
}

/** Settings → Known-bad files: the organization's own list, looked for on every computer where the check is on. */
export function BadFilesCard({ active }: { active: boolean }) {
  const { can, session } = useSession();
  const canWrite = can('settings:write') && !session?.user?.breakGlass;
  const toast = useToast();
  const [search, setSearch] = useState('');
  const [text, setText] = useState('');
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const [removing, setRemoving] = useState<BadFile | null>(null);
  const q = useApiQuery<{ items: BadFile[]; total: number }>('/api/bad-files', { q: search.trim() || undefined });
  const add = async (ev: FormEvent) => {
    ev.preventDefault();
    const p = parseBadFiles(text);
    setError(p.error);
    if (p.error || !p.files.length) return;
    setBusy(true);
    try {
      const r = await http.post<{ added: number; known: number }>('/api/bad-files', { files: p.files });
      toast.success(
        `${r.added} added`,
        r.known ? `${r.known} were on the list already.` : 'Computers look for them at their next check-in.',
      );
      setText('');
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(false);
    }
  };
  const total = q.data?.total ?? 0;
  const items = q.data?.items ?? [];
  return (
    <Card>
      <CardHeader
        title="Known-bad files"
        description={`Files no computer may have, by their SHA-256 value (up to ${MAX_BAD_FILES}). The device agent compares on the computer itself and reports only files on this list. It never deletes anything.`}
      />
      <CardBody className="space-y-4">
        {!active && (
          <p className="text-xs text-amber-700 dark:text-amber-300">
            Computers don't look for these files until “No known-bad files” is switched on and saved above.
          </p>
        )}
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-16" />
        ) : total === 0 ? (
          <EmptyState
            icon={<FileWarning className="h-5 w-5" aria-hidden />}
            title="The list is empty"
            description={
              canWrite
                ? 'Add values from a security bulletin or your own investigation below.'
                : 'An administrator can add files.'
            }
          />
        ) : (
          <>
            <Field label="Find on the list" className="max-w-sm">
              <Input
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Name or SHA-256"
                maxLength={100}
              />
            </Field>
            <p className="text-xs text-slate-500">
              {total} file{total === 1 ? '' : 's'} on the list{items.length < total ? `, ${items.length} shown` : ''}.
            </p>
            <ul className="max-h-80 divide-y divide-slate-200 overflow-y-auto dark:divide-slate-800">
              {items.map((f) => (
                <li key={f.sha256} className="flex items-center justify-between gap-3 py-2">
                  <div className="min-w-0">
                    <p className="text-sm font-medium">{f.label ?? 'No name'}</p>
                    <p className="break-all font-mono text-xs text-slate-500">{f.sha256}</p>
                    <p className="text-xs text-slate-500">
                      Added {formatDateTime(f.added_at)}
                      {f.added_by_email ? ` by ${f.added_by_email}` : ''}
                    </p>
                  </div>
                  {canWrite && (
                    <Button
                      size="sm"
                      variant="ghost"
                      aria-label={`Remove ${f.label ?? f.sha256}`}
                      onClick={() => setRemoving(f)}
                      icon={<Trash2 className="h-4 w-4" aria-hidden />}
                    >
                      Remove
                    </Button>
                  )}
                </li>
              ))}
            </ul>
          </>
        )}
        {canWrite && (
          <form onSubmit={add} className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800">
            <Field
              label="Add files"
              hint="One per line: the SHA-256 value and, if you like, a name. The output of sha256sum works as it is."
              error={error}
            >
              <Textarea
                rows={3}
                value={text}
                onChange={(e) => setText(e.target.value)}
                className="font-mono text-xs"
                placeholder="275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f  EICAR test file"
              />
            </Field>
            <Button
              type="submit"
              loading={busy}
              disabled={!text.trim()}
              icon={<Plus className="h-4 w-4" aria-hidden />}
            >
              Add to the list
            </Button>
          </form>
        )}
      </CardBody>
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove ${removing?.label ?? 'this file'} from the list?`}
        confirmLabel="Remove file"
        description="Computers that have this file no longer fail the check. Risk signals that were only about this file are resolved too."
        onConfirm={async () => {
          try {
            await http.del(`/api/bad-files/${removing!.sha256}`);
            toast.success('Removed from the list');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}

/** Settings → what was approved to start by itself, with a way back. */
export function StartupApprovalsCard() {
  const { can, session } = useSession();
  const canWrite = can('devices:write') && !session?.user?.breakGlass;
  const toast = useToast();
  const [search, setSearch] = useState('');
  const [removing, setRemoving] = useState<Approval | null>(null);
  const q = useApiQuery<{ items: Approval[] }>('/api/startup-approvals', { q: search.trim() || undefined });
  // Hidden only when there is nothing at all; an answer to a search says nothing about that.
  const seen = useRef(false);
  if (q.data?.items.length || search) seen.current = true;
  if (q.error)
    return (
      <Card>
        <CardHeader title="Approved startup entries" />
        <CardBody>
          <ErrorBanner error={q.error} onRetry={q.reload} />
        </CardBody>
      </Card>
    );
  if (!q.data || (!q.data.items.length && !seen.current)) return null;
  return (
    <Card>
      <CardHeader
        title="Approved startup entries"
        description="Programs that may start by themselves on every computer, with exactly the content that was approved. New ones are approved on the page of the device that reported them."
      />
      <CardBody className="space-y-4">
        <Field label="Find an approval" className="max-w-sm">
          <Input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Part of the path"
            maxLength={100}
          />
        </Field>
        <ul className="max-h-80 divide-y divide-slate-200 overflow-y-auto dark:divide-slate-800">
          {q.data.items.map((e) => (
            <li key={e.id} className="flex items-center justify-between gap-3 py-2">
              <div className="min-w-0">
                <p className="break-all text-sm font-medium">{e.path}</p>
                <p className="text-xs text-slate-500">
                  {e.kind}
                  {e.runs ? ` · starts ${e.runs}` : ''} · approved {formatDateTime(e.approved_at)}
                  {e.approved_by_email ? ` by ${e.approved_by_email}` : ''}
                </p>
              </div>
              {canWrite && (
                <Button
                  size="sm"
                  variant="ghost"
                  aria-label={`Take back ${e.path}`}
                  onClick={() => setRemoving(e)}
                  icon={<Trash2 className="h-4 w-4" aria-hidden />}
                >
                  Take back
                </Button>
              )}
            </li>
          ))}
          {!q.data.items.length && <li className="py-2 text-sm text-slate-500">Nothing matches.</li>}
        </ul>
      </CardBody>
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title="Take back this approval?"
        confirmLabel="Take back"
        description={`Computers where ${removing?.path ?? 'it'} is new report it again at their next check-in.`}
        onConfirm={async () => {
          try {
            await http.del(`/api/startup-approvals/${removing!.id}`);
            toast.success('Approval taken back');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}

/** Device page: what newly starts by itself on this computer, to approve or to look into. */
export function NewStartupEntries({
  deviceId,
  entries,
  more = 0,
  canWrite,
  onDone,
}: {
  deviceId: string;
  entries: StartupEntry[];
  more?: number;
  canWrite: boolean;
  onDone: () => Promise<unknown>;
}) {
  const toast = useToast();
  const { session } = useSession();
  const [asking, setAsking] = useState<StartupEntry | null>(null);
  if (!entries.length) return null;
  return (
    <Card>
      <CardHeader
        title="New startup entries"
        description="These started to run by themselves after the agent's first look, and don't come from an installed package. Ask the owner about the ones you don't recognize."
      />
      <ul className="divide-y divide-slate-100 dark:divide-slate-800">
        {entries.map((e) => (
          <li key={`${e.path} ${e.sha256}`} className="flex flex-wrap items-center justify-between gap-3 px-5 py-3">
            <div className="min-w-0">
              <p className="break-all text-sm font-medium">{e.path}</p>
              <p className="break-all text-xs text-slate-500">
                {e.kind}
                {e.changed ? ' · changed' : ' · new'}
                {e.runs ? ` · starts ${e.runs}` : ''}
              </p>
            </div>
            {canWrite && !session?.user?.breakGlass && (
              <Button
                size="sm"
                variant="secondary"
                aria-label={`Approve ${e.path}`}
                onClick={() => setAsking(e)}
                icon={<Check className="h-4 w-4" aria-hidden />}
              >
                Approve
              </Button>
            )}
          </li>
        ))}
        {more > 0 && (
          <li className="px-5 py-3 text-sm text-slate-500">And {more} more. They appear here as you approve these.</li>
        )}
      </ul>
      <ConfirmDialog
        open={!!asking}
        onClose={() => setAsking(null)}
        title="Approve this startup entry?"
        confirmLabel="Approve"
        description={`${asking?.path ?? ''} is approved on every computer of your organization, with exactly this content. If it changes later, it is reported again.`}
        onConfirm={async () => {
          try {
            await http.post(`/api/devices/${deviceId}/startup-entries/approve`, {
              path: asking!.path,
              sha256: asking!.sha256,
            });
            toast.success('Startup entry approved');
            await onDone();
          } catch (e) {
            toast.error(e);
            await onDone();
            throw e;
          }
        }}
      />
    </Card>
  );
}
