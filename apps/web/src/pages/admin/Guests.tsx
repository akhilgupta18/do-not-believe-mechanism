import { useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { Plus, UserRoundCheck } from 'lucide-react';
import { changedMeanwhile, http, isApiError } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { formatDate, looksLikeEmail } from '../../lib/format';
import {
  Badge,
  Button,
  Card,
  ConfirmDialog,
  EmptyState,
  Field,
  Input,
  Modal,
  SkeletonRows,
  Switch,
  useToast,
} from '../../components/ui';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';
import { MultiSelect } from '../../components/MultiSelect';
import { UserSelect } from '../../components/UserPicker';
import { GuestLinkModal, guestState, type Guest } from '../../components/GuestParts';

const sameItems = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));
interface AppRow {
  id: string;
  name: string;
  app_type: string;
  sensitivity: string;
  status: string;
  mcp?: boolean;
}
const useApps = (restricted: boolean) => {
  const q = useApiQuery<{ items: AppRow[] }>('/api/apps');
  const all = (q.data?.items ?? []).filter((a) => a.status !== 'decommissioned' && !a.mcp);
  const fits = (a: AppRow) => !restricted || (a.app_type === 'web' && ['low', 'medium'].includes(a.sensitivity));
  return {
    options: all.filter(fits).map((a) => ({ value: a.id, label: a.name, hint: a.sensitivity })),
    unfit: all.filter((a) => !fits(a)),
    error: q.error,
  };
};

function InviteModal({
  onClose,
  onDone,
}: {
  onClose: () => void;
  onDone: (r: { waitingFor: string | null; inviteUrl: string | null; emailed: boolean }) => void;
}) {
  const toast = useToast();
  const { session } = useSession();
  const { options, error: appsError } = useApps(true);
  const [f, setF] = useState({
    email: '',
    displayName: '',
    company: '',
    sponsorId: session?.user?.id ?? '',
    days: '30',
    applications: [] as string[],
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    const days = Number(f.days);
    if (!looksLikeEmail(f.email.trim())) errs.email = 'Enter an email address.';
    if (!f.displayName.trim()) errs.displayName = 'Enter a name.';
    if (!f.company.trim()) errs.company = 'Enter their company.';
    if (!Number.isInteger(days) || days < 1 || days > 365) errs.days = 'From 1 to 365 days.';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      onDone(
        await http.post('/api/guests', {
          email: f.email.trim(),
          displayName: f.displayName.trim(),
          company: f.company.trim(),
          days,
          applications: f.applications,
          ...(f.sponsorId ? { sponsorId: f.sponsorId } : {}),
        }),
      );
    } catch (err) {
      if (isApiError(err)) setErrors(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title="Invite a guest"
      description="Someone of another company who needs a few apps for a while. They sign in with a passkey, or with their company's own sign-in if you added it."
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" form="invite-guest" loading={busy}>
            Invite
          </Button>
        </>
      }
    >
      <form id="invite-guest" onSubmit={submit} className="space-y-4" noValidate>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label="Name" required error={errors.displayName}>
            <Input
              value={f.displayName}
              maxLength={120}
              onChange={(e) => setF({ ...f, displayName: e.target.value })}
            />
          </Field>
          <Field label="Company" required error={errors.company}>
            <Input value={f.company} maxLength={120} onChange={(e) => setF({ ...f, company: e.target.value })} />
          </Field>
        </div>
        <Field label="Email" required error={errors.email}>
          <Input type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} />
        </Field>
        <Field
          label="Who vouches for them"
          hint="Someone here who knows them. If it isn't you, they have to confirm first."
          error={errors.sponsorId}
        >
          <UserSelect
            value={f.sponsorId}
            status="active"
            meId={session?.user?.id}
            onChange={(sponsorId) => setF({ ...f, sponsorId })}
            placeholder="Choose a person…"
          />
        </Field>
        <Field label="Ends after (days)" hint="The person who vouches can extend it." error={errors.days}>
          <Input
            type="number"
            min={1}
            max={365}
            value={f.days}
            onChange={(e) => setF({ ...f, days: e.target.value })}
          />
        </Field>
        <div>
          <p className="mb-1.5 text-sm font-medium">Apps</p>
          <MultiSelect
            label="Apps"
            options={options}
            value={f.applications}
            onChange={(applications) => setF({ ...f, applications })}
          />
          {appsError ? (
            <p role="alert" className="mt-1 text-xs text-rose-600">
              The apps could not be loaded. Close this and try again.
            </p>
          ) : null}
          {errors.applications && (
            <p role="alert" className="mt-1 text-xs text-rose-600">
              {errors.applications}
            </p>
          )}
        </div>
        <Notice>
          Guests only look: no changes and no downloads, on web apps of low or medium sensitivity. Rules for “everyone”
          don't include them.
        </Notice>
      </form>
    </Modal>
  );
}

function ChangeModal({ g, onClose, onDone }: { g: Guest; onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const { session } = useSession();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const was = g.applications.map((a) => a.id);
  const [f, setF] = useState({ days: '', restricted: g.restricted, sponsorId: g.sponsor_id, applications: was });
  const { options, unfit, error: appsError } = useApps(f.restricted);
  const lost = unfit.filter((a) => f.applications.includes(a.id));
  const body = {
    ...(f.days ? { days: Number(f.days) } : {}),
    ...(f.restricted !== g.restricted ? { restricted: f.restricted } : {}),
    ...(f.sponsorId !== g.sponsor_id ? { sponsorId: f.sponsorId } : {}),
    ...(!sameItems(f.applications, was) ? { applications: f.applications, seen: g.seen } : {}),
  };
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await http.patch(`/api/guests/${g.id}`, body);
      toast.success('Guest changed');
      onDone();
    } catch (e) {
      if (changedMeanwhile(e)) {
        toast.error(e);
        onDone();
      } else setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open
      onClose={onClose}
      title={`Change ${g.display_name}`}
      footer={
        <>
          <Button variant="secondary" onClick={onClose}>
            Cancel
          </Button>
          <Button loading={busy} disabled={!Object.keys(body).length} onClick={() => void save()}>
            Save
          </Button>
        </>
      }
    >
      <div className="space-y-4">
        {error ? <ErrorBanner error={error} /> : null}
        <Field
          label="Extend: days from today"
          hint={`Now ends on ${formatDate(g.expires_at)}. Leave empty to keep that.`}
        >
          <Input
            type="number"
            min={1}
            max={365}
            value={f.days}
            onChange={(e) => setF({ ...f, days: e.target.value })}
          />
        </Field>
        <Field label="Who vouches for them" hint="Someone else has to confirm before the guest can go on.">
          <UserSelect
            value={f.sponsorId}
            status="active"
            meId={session?.user?.id}
            onChange={(sponsorId) => setF({ ...f, sponsorId: sponsorId || g.sponsor_id })}
          />
        </Field>
        <Switch
          checked={f.restricted}
          onChange={(restricted) => setF({ ...f, restricted })}
          label="Restricted: only look"
          description="Off: they can change things and download, like your own people, and need a registered device where your rules ask for one."
        />
        <div>
          <p className="mb-1.5 text-sm font-medium">Apps</p>
          <MultiSelect
            label="Apps"
            options={options}
            value={f.applications}
            onChange={(applications) => setF({ ...f, applications })}
          />
          {appsError ? (
            <p role="alert" className="mt-1 text-xs text-rose-600">
              The apps could not be loaded. Close this and try again.
            </p>
          ) : null}
        </div>
        {lost.length > 0 && (
          <Notice tone="warning" title="Restricted guests can't open these">
            {lost.map((a) => a.name).join(', ')}: only web apps of low or medium sensitivity.{' '}
            <button
              type="button"
              className="link"
              onClick={() => setF({ ...f, applications: f.applications.filter((x) => !lost.some((a) => a.id === x)) })}
            >
              Take them out
            </button>
          </Notice>
        )}
      </div>
    </Modal>
  );
}

export default function GuestsPage() {
  useDocumentTitle('Guests');
  const { can } = useSession();
  const toast = useToast();
  const write = can('users:write');
  const q = useApiQuery<{ items: Guest[] }>('/api/guests');
  const items = q.data?.items ?? [];
  const [inviting, setInviting] = useState(false);
  const [changing, setChanging] = useState<Guest | null>(null);
  const [ending, setEnding] = useState<Guest | null>(null);
  const [again, setAgain] = useState<Guest | null>(null);
  const [link, setLink] = useState<{ inviteUrl: string; emailed: boolean } | null>(null);
  return (
    <div className="space-y-6">
      <PageHeader
        title="Guests"
        description="People of other companies. Someone here vouches for each of them, and their access ends by itself."
        actions={
          write && (
            <Button onClick={() => setInviting(true)} icon={<Plus className="h-4 w-4" aria-hidden />}>
              Invite a guest
            </Button>
          )
        }
      />
      <Card>
        {q.error ? (
          <div className="p-4">
            <ErrorBanner error={q.error} onRetry={q.reload} />
          </div>
        ) : null}
        {q.loading && !q.data ? (
          <SkeletonRows cols={3} />
        ) : !items.length && !q.error ? (
          <EmptyState
            icon={<UserRoundCheck className="h-6 w-6" />}
            title="No guests"
            description="Invite a contractor or partner who needs a few apps for a while."
          />
        ) : (
          <ul className="divide-y divide-slate-100 dark:divide-slate-800">
            {items.map((g) => {
              const s = guestState(g);
              return (
                <li key={g.id} className="flex flex-wrap items-center gap-4 px-5 py-4">
                  <Badge tone={s.tone} dot>
                    {s.label}
                  </Badge>
                  <div className="min-w-0 flex-1">
                    <p className="font-medium">
                      <Link className="link" to={`/admin/users/${g.id}`}>
                        {g.display_name}
                      </Link>{' '}
                      <span className="text-sm font-normal text-slate-500">
                        {g.company} · {g.email}
                      </span>
                    </p>
                    <p className="text-sm text-slate-600 dark:text-slate-400">
                      {g.applications.length ? g.applications.map((a) => a.name).join(', ') : 'No apps of their own'}
                      {g.restricted ? '' : ' · not restricted'}
                    </p>
                    <p className="mt-1 text-xs text-slate-500">
                      {g.sponsor} vouches · {s.label === 'ended' ? 'ended' : 'ends'} {formatDate(g.expires_at)}
                    </p>
                  </div>
                  {write && (
                    <div className="flex flex-wrap gap-2">
                      <Button
                        size="sm"
                        variant="secondary"
                        aria-label={`Change ${g.display_name}`}
                        onClick={() => setChanging(g)}
                      >
                        {s.label === 'ended' ? 'Renew' : 'Change'}
                      </Button>
                      {g.confirmed_at && s.label !== 'ended' && (
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`New link for ${g.display_name}`}
                          onClick={() => setAgain(g)}
                        >
                          New link
                        </Button>
                      )}
                      {s.label !== 'ended' && (
                        <Button
                          size="sm"
                          variant="ghost"
                          aria-label={`End access of ${g.display_name}`}
                          onClick={() => setEnding(g)}
                        >
                          End
                        </Button>
                      )}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </Card>
      {inviting && (
        <InviteModal
          onClose={() => setInviting(false)}
          onDone={(r) => {
            setInviting(false);
            void q.reload();
            if (r.inviteUrl) setLink({ inviteUrl: r.inviteUrl, emailed: r.emailed });
            else
              toast.success(
                'Asked to vouch',
                `${r.waitingFor} has to confirm in the portal. The invitation goes out then.`,
              );
          }}
        />
      )}
      {changing && (
        <ChangeModal
          g={changing}
          onClose={() => setChanging(null)}
          onDone={() => {
            setChanging(null);
            void q.reload();
          }}
        />
      )}
      <GuestLinkModal link={link} onClose={() => setLink(null)} />
      <ConfirmDialog
        open={!!ending}
        onClose={() => setEnding(null)}
        title={`End the access of ${ending?.display_name}?`}
        confirmLabel="End access"
        description="They are signed out at once. You can renew it later."
        onConfirm={async () => {
          try {
            await http.post(`/api/guests/${ending!.id}/end`);
            toast.success('Access ended');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={!!again}
        onClose={() => setAgain(null)}
        title={`New invitation for ${again?.display_name}?`}
        confirmLabel="Make a new link"
        description="For a lost phone or an unused invitation. Their passkeys are removed, and they are signed out. Make sure that it is really them who asks."
        onConfirm={async () => {
          try {
            setLink(await http.post(`/api/guests/${again!.id}/reinvite`));
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
