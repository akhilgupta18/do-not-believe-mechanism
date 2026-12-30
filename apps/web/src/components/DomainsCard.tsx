import { useState, type FormEvent } from 'react';
import { Globe, Plus, RefreshCw, Trash2 } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime } from '../lib/format';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  CopyButton,
  EmptyState,
  Field,
  Input,
  Skeleton,
  useToast,
} from './ui';
import { ErrorBanner } from './common';

interface DomainRow {
  domain: string;
  verified: boolean;
  verifiedAt: string | null;
  recordNeeded?: boolean;
  missingSince?: string | null;
  unverifiedAt?: string | null;
  dnsRecord: { name: string; type: string; value: string };
}

/**
 * Settings → Email domains: claim a domain, publish the DNS TXT record, verify. Verified domains route
 * sign-in by email address alone (users don't need to know the organization's short name).
 */
export function DomainsCard() {
  const { can } = useSession();
  const canWrite = can('settings:write');
  const toast = useToast();
  const q = useApiQuery<{ items: DomainRow[] }>('/api/settings/domains');
  const [domain, setDomain] = useState('');
  const [error, setError] = useState<string | undefined>();
  const [busy, setBusy] = useState<string | null>(null);
  const [removing, setRemoving] = useState<string | null>(null);
  const [checkErrors, setCheckErrors] = useState<Record<string, string>>({});

  const add = async (ev: FormEvent) => {
    ev.preventDefault();
    setBusy('add');
    setError(undefined);
    try {
      await http.post('/api/settings/domains', { domain: domain.trim() });
      setDomain('');
      await q.reload();
    } catch (e) {
      const field = isApiError(e)
        ? (e.details as { fields?: { path: string; message: string }[] } | undefined)?.fields?.find(
            (f) => f.path === 'domain',
          )?.message
        : undefined;
      setError(field ?? (isApiError(e) ? e.message : 'Could not add the domain'));
    } finally {
      setBusy(null);
    }
  };
  const verify = async (d: string) => {
    setBusy(d);
    setCheckErrors((m) => ({ ...m, [d]: '' }));
    try {
      await http.post(`/api/settings/domains/${encodeURIComponent(d)}/verify`);
      toast.success(`${d} verified`, 'People with this email domain can now sign in with their email address alone.');
      await q.reload();
    } catch (e) {
      setCheckErrors((m) => ({ ...m, [d]: isApiError(e) ? e.message : 'Verification failed' }));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card>
      <CardHeader
        title="Email domains"
        description="Verify the domains your people's email addresses use. Sign-in then finds your organization from the email address, so users don't need your organization's short name."
      />
      <CardBody className="space-y-4">
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !q.data ? (
          <Skeleton className="h-16" />
        ) : q.data.items.length === 0 ? (
          <EmptyState
            icon={<Globe className="h-5 w-5" aria-hidden />}
            title="No domains yet"
            description={
              canWrite
                ? 'Add your email domain below, for example acme.example.'
                : 'An administrator can add your email domain.'
            }
          />
        ) : (
          <ul className="divide-y divide-slate-200 dark:divide-slate-800">
            {q.data.items.map((d) => (
              <li key={d.domain} className="space-y-2 py-3" data-testid={`domain-${d.domain}`}>
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <p className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                    {d.domain}{' '}
                    {d.verified ? (
                      d.missingSince ? (
                        <Badge tone="danger">DNS record missing</Badge>
                      ) : (
                        <Badge tone="success">Verified</Badge>
                      )
                    ) : (
                      <Badge tone="warning">Pending DNS</Badge>
                    )}
                    {d.verifiedAt && (
                      <span className="text-xs font-normal text-slate-500">since {formatDateTime(d.verifiedAt)}</span>
                    )}
                  </p>
                  {canWrite && (
                    <div className="flex gap-2">
                      {!d.verified && (
                        <Button
                          size="sm"
                          variant="secondary"
                          loading={busy === d.domain}
                          onClick={() => verify(d.domain)}
                          icon={<RefreshCw className="h-4 w-4" aria-hidden />}
                        >
                          Verify
                        </Button>
                      )}
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={() => setRemoving(d.domain)}
                        icon={<Trash2 className="h-4 w-4" aria-hidden />}
                      >
                        Remove
                      </Button>
                    </div>
                  )}
                </div>
                {d.verified && d.missingSince && (
                  <p role="alert" className="text-xs text-rose-600 dark:text-rose-400">
                    The TXT record has been missing since {formatDateTime(d.missingSince)}. Put it back
                    {d.unverifiedAt ? ` before ${formatDateTime(d.unverifiedAt)}` : ''}, or people with this domain can
                    no longer sign in with their email address alone, and with Google sign-in their second factor no
                    longer counts (unless the domain is named at the provider under Who may sign up).
                  </p>
                )}
                {d.verified && d.recordNeeded && !d.missingSince && (
                  <p className="text-xs text-slate-600 dark:text-slate-400">
                    Keep the TXT record <code className="break-all font-mono">{d.dnsRecord.name}</code>: it is checked
                    every day, and the domain stops counting as verified a week after it is gone.
                  </p>
                )}
                {(!d.verified || d.missingSince) && (
                  <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs dark:border-slate-800 dark:bg-slate-900">
                    <p className="mb-2 text-slate-600 dark:text-slate-400">
                      {d.verified
                        ? 'The record that is missing:'
                        : 'Add this record at your DNS provider and keep it there, then click Verify (changes can take a few minutes):'}
                    </p>
                    <dl className="grid grid-cols-[5rem_1fr] gap-x-3 gap-y-1.5">
                      <dt className="text-slate-500">Type</dt>
                      <dd className="font-mono">{d.dnsRecord.type}</dd>
                      <dt className="text-slate-500">Name</dt>
                      <dd className="flex items-center gap-2 font-mono break-all">
                        {d.dnsRecord.name} <CopyButton text={d.dnsRecord.name} compact />
                      </dd>
                      <dt className="text-slate-500">Value</dt>
                      <dd className="flex items-center gap-2 font-mono break-all">
                        {d.dnsRecord.value} <CopyButton text={d.dnsRecord.value} compact />
                      </dd>
                    </dl>
                    {checkErrors[d.domain] && (
                      <p role="alert" className="mt-2 text-rose-600 dark:text-rose-400">
                        {checkErrors[d.domain]}
                      </p>
                    )}
                  </div>
                )}
              </li>
            ))}
          </ul>
        )}
        {canWrite && (
          <form
            onSubmit={add}
            className="flex flex-wrap items-end gap-3 border-t border-slate-200 pt-4 dark:border-slate-800"
          >
            <Field label="Domain" error={error} className="min-w-56 flex-1">
              <Input
                value={domain}
                onChange={(e) => setDomain(e.target.value)}
                placeholder="acme.example"
                maxLength={253}
                invalid={!!error}
              />
            </Field>
            <Button
              type="submit"
              loading={busy === 'add'}
              disabled={!domain.trim()}
              icon={<Plus className="h-4 w-4" aria-hidden />}
            >
              Add domain
            </Button>
          </form>
        )}
      </CardBody>
      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove ${removing}?`}
        confirmLabel="Remove domain"
        description="People with this email domain will need your organization's sign-in link (or short name) to sign in. Existing accounts stay. If people sign in with Google or another provider that is open to everybody, two more things depend on this domain unless it is named there under Who may sign up: new people can no longer get an account, and Google's second factor no longer counts, so apps that ask for one close. Name the domain there first."
        onConfirm={async () => {
          try {
            await http.del(`/api/settings/domains/${encodeURIComponent(removing!)}`);
            toast.success('Domain removed');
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
