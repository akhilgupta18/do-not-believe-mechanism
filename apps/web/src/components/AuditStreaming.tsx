import { useState, type FormEvent } from 'react';
import { Pause, Play, Plus, Radio, Send, ShieldCheck, Trash2, Zap } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime, timeAgo } from '../lib/format';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  Field,
  Input,
  Modal,
  SecretField,
  Select,
  Skeleton,
  useToast,
} from './ui';
import { ErrorBanner, Notice } from './common';

interface Sink {
  id: string;
  name: string;
  url: string;
  format: 'json' | 'ndjson' | 'splunk_hec';
  enabled: boolean;
  cursor_seq: string;
  failures: number;
  next_attempt_at: string;
  last_delivery_at: string | null;
  last_error: string | null;
  created_at: string;
  has_auth_header: boolean;
  lag: number;
  log?: string;
}
const LOG_LABEL: Record<string, string> = { installation: 'Installation', requests: 'Requests' };
interface Anchor {
  seq: string;
  occurred_at: string;
  details: { seq: number; hash: string };
}

const FORMAT_LABEL: Record<Sink['format'], string> = { json: 'JSON batch', ndjson: 'NDJSON', splunk_hec: 'Splunk HEC' };

function SinkStatus({ s }: { s: Sink }) {
  if (!s.enabled) return <Badge dot>Paused</Badge>;
  if (s.failures > 0)
    return (
      <Badge tone="danger" dot>
        Failing
      </Badge>
    );
  if (s.lag > 1000)
    return (
      <Badge tone="warning" dot>
        Catching up
      </Badge>
    );
  return (
    <Badge tone="success" dot>
      Streaming
    </Badge>
  );
}

/** Audit → SIEM streaming destinations and hash-chain anchors. */
export function AuditStreaming({
  canWrite,
  installation = false,
}: {
  canWrite: boolean;
  /** May stream the installation's own log, too. */ installation?: boolean;
}) {
  const toast = useToast();
  const sinks = useApiQuery<{ items: Sink[] }>('/api/audit/sinks', undefined, { pollMs: 10_000 });
  const anchors = useApiQuery<{ items: Anchor[]; intervalMinutes: number }>('/api/audit/anchors');
  const [adding, setAdding] = useState(false);
  const [form, setForm] = useState({
    name: '',
    url: '',
    format: 'json' as Sink['format'],
    authHeader: '',
    fromNow: 'false',
    log: 'organization',
  });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [secret, setSecret] = useState<string | null>(null);
  const [removing, setRemoving] = useState<Sink | null>(null);
  const [verify, setVerify] = useState({ seq: '', hash: '', log: 'organization' });
  const [verifyResult, setVerifyResult] = useState<{ ok: boolean; archived?: boolean; message: string } | null>(null);

  const act = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };

  const add = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!form.name.trim()) errs.name = 'Enter a name.';
    if (!/^https?:\/\/\S+$/.test(form.url.trim()))
      errs.url = 'Enter the HTTPS endpoint, e.g. https://splunk.example.com:8088/services/collector/event';
    if (form.authHeader && !/^[A-Za-z0-9-]+:\s*\S/.test(form.authHeader)) errs.authHeader = 'Use "Header-Name: value".';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy('add');
    try {
      const r = await http.post<{ signingSecret: string }>('/api/audit/sinks', {
        name: form.name.trim(),
        url: form.url.trim(),
        format: form.format,
        authHeader: form.authHeader.trim() || undefined,
        fromNow: form.fromNow === 'true',
        ...(form.log !== 'organization' ? { log: form.log } : {}),
      });
      setAdding(false);
      setSecret(r.signingSecret);
      setForm({ name: '', url: '', format: 'json', authHeader: '', fromNow: 'false', log: 'organization' });
      await sinks.reload();
    } catch (err) {
      if (isApiError(err) && Object.keys(err.fields).length) setErrors(err.fields);
      else if (isApiError(err) && err.code === 'VALIDATION_FAILED') setErrors({ url: err.message });
      else toast.error(err);
    } finally {
      setBusy(null);
    }
  };

  const latest = anchors.data?.items[0];

  return (
    <div className="grid gap-6 lg:grid-cols-5">
      <Card className="lg:col-span-3">
        <CardHeader
          title="Stream to your SIEM"
          description="Every audit event is delivered in order, at least once, signed with HMAC. Delivery retries with backoff if your SIEM is down."
          actions={
            canWrite && (
              <Button
                size="sm"
                variant="secondary"
                onClick={() => setAdding(true)}
                icon={<Plus className="h-4 w-4" aria-hidden />}
              >
                Add destination
              </Button>
            )
          }
        />
        <CardBody>
          {sinks.error ? (
            <ErrorBanner error={sinks.error} onRetry={sinks.reload} />
          ) : !sinks.data ? (
            <Skeleton className="h-20" />
          ) : sinks.data.items.length === 0 ? (
            <div className="flex items-start gap-3 text-sm text-slate-600 dark:text-slate-400">
              <Radio className="mt-0.5 h-5 w-5 shrink-0 text-slate-400" aria-hidden />
              <p>
                No destinations yet. Stream audit events to Splunk, Datadog, Elastic or any HTTPS endpoint so they're
                kept outside this database, which is your strongest protection against tampering.
              </p>
            </div>
          ) : (
            <ul className="divide-y divide-slate-200 dark:divide-slate-800">
              {sinks.data.items.map((s) => (
                <li key={s.id} className="space-y-2 py-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                        {s.name} <SinkStatus s={s} /> <Badge>{FORMAT_LABEL[s.format]}</Badge>
                        {LOG_LABEL[s.log ?? ''] && <Badge>{LOG_LABEL[s.log!]} log</Badge>}
                      </p>
                      <p className="truncate font-mono text-xs text-slate-500" title={s.url}>
                        {s.url}
                      </p>
                      <p className="text-xs text-slate-500">
                        {s.lag === 0
                          ? 'Up to date'
                          : `${s.lag > 10_000 ? 'More than 10,000' : s.lag.toLocaleString()} event${s.lag === 1 ? '' : 's'} waiting`}{' '}
                        ·{' '}
                        {s.last_delivery_at ? `last delivery ${timeAgo(s.last_delivery_at)}` : 'nothing delivered yet'}
                      </p>
                    </div>
                    {canWrite && (s.log !== 'installation' || installation) && (
                      <div className="flex flex-wrap gap-1">
                        <Button
                          size="sm"
                          variant="ghost"
                          loading={busy === `test-${s.id}`}
                          icon={<Send className="h-4 w-4" aria-hidden />}
                          onClick={() =>
                            act(`test-${s.id}`, async () => {
                              const r = await http.post<{ ok: boolean; message: string }>(
                                `/api/audit/sinks/${s.id}/test`,
                              );
                              r.ok
                                ? toast.success('Test event delivered', r.message)
                                : toast.error(new Error(r.message), 'Test failed');
                            })
                          }
                        >
                          Test
                        </Button>
                        {s.enabled && (
                          <Button
                            size="sm"
                            variant="ghost"
                            loading={busy === `flush-${s.id}`}
                            icon={<Zap className="h-4 w-4" aria-hidden />}
                            onClick={() =>
                              act(`flush-${s.id}`, async () => {
                                const r = await http.post<{ delivered: number; error: string | null }>(
                                  `/api/audit/sinks/${s.id}/flush`,
                                );
                                r.error
                                  ? toast.error(new Error(r.error), 'Delivery failed')
                                  : toast.success(`Delivered ${r.delivered} event(s)`);
                                await sinks.reload();
                              })
                            }
                          >
                            Deliver now
                          </Button>
                        )}
                        <Button
                          size="sm"
                          variant="ghost"
                          loading={busy === `pause-${s.id}`}
                          icon={
                            s.enabled ? (
                              <Pause className="h-4 w-4" aria-hidden />
                            ) : (
                              <Play className="h-4 w-4" aria-hidden />
                            )
                          }
                          onClick={() =>
                            act(`pause-${s.id}`, async () => {
                              await http.patch(`/api/audit/sinks/${s.id}`, { enabled: !s.enabled });
                              await sinks.reload();
                            })
                          }
                        >
                          {s.enabled ? 'Pause' : 'Resume'}
                        </Button>
                        <Button
                          size="sm"
                          variant="ghost"
                          onClick={() => setRemoving(s)}
                          icon={<Trash2 className="h-4 w-4" aria-hidden />}
                          aria-label={`Remove ${s.name}`}
                        />
                      </div>
                    )}
                  </div>
                  {s.last_error && (
                    <Notice
                      tone="danger"
                      title={`Delivery failed ${s.failures} time${s.failures === 1 ? '' : 's'} in a row${s.enabled ? ` · next retry ${formatDateTime(s.next_attempt_at)}` : ''}`}
                    >
                      {s.last_error}
                    </Notice>
                  )}
                </li>
              ))}
            </ul>
          )}
        </CardBody>
      </Card>

      <Card className="lg:col-span-2">
        <CardHeader
          title="Tamper-evidence anchors"
          description={`Every ${anchors.data?.intervalMinutes ?? 60} minutes the chain's latest hash is recorded and streamed to your SIEM. Compare later to prove nobody rewrote history.`}
        />
        <CardBody className="space-y-4">
          {latest ? (
            <div className="space-y-1 text-sm">
              <p className="text-slate-500">Latest anchor · {formatDateTime(latest.occurred_at)}</p>
              <p>
                Event <span className="font-mono">#{latest.details.seq}</span>
              </p>
              <SecretField value={latest.details.hash} label="Anchor hash" />
            </div>
          ) : (
            <p className="text-sm text-slate-500">
              No anchors yet. The first one is recorded within {anchors.data?.intervalMinutes ?? 60} minutes.
            </p>
          )}
          <form
            className="space-y-3 border-t border-slate-200 pt-4 dark:border-slate-800"
            noValidate
            onSubmit={(e) => {
              e.preventDefault();
              setVerifyResult(null); // what is shown belongs to what is asked now
              void act('verify', async () => {
                const r = await http.post<{ ok: boolean; archived?: boolean; message: string }>(
                  '/api/audit/verify-anchor',
                  {
                    seq: Number(verify.seq),
                    hash: verify.hash.trim().toLowerCase(),
                    ...(verify.log === 'installation' ? { log: 'installation' } : {}),
                  },
                );
                setVerifyResult(r);
              });
            }}
          >
            <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
              Verify against an anchor from your SIEM
            </p>
            {installation && (
              <Field label="Log" hint="Anchors of the installation's own log can only be compared with that log.">
                <Select
                  value={verify.log}
                  onChange={(e) => {
                    setVerify({ ...verify, log: e.target.value });
                    setVerifyResult(null);
                  }}
                  options={[
                    { value: 'organization', label: 'This organization' },
                    { value: 'installation', label: 'The installation' },
                  ]}
                />
              </Field>
            )}
            <div className="grid gap-3 sm:grid-cols-3">
              <Field label="Event #">
                <Input
                  inputMode="numeric"
                  value={verify.seq}
                  onChange={(e) => {
                    setVerify({ ...verify, seq: e.target.value.replace(/\D/g, '') });
                    setVerifyResult(null);
                  }}
                />
              </Field>
              <Field label="Hash" className="sm:col-span-2">
                <Input
                  value={verify.hash}
                  onChange={(e) => {
                    setVerify({ ...verify, hash: e.target.value });
                    setVerifyResult(null);
                  }}
                  className="font-mono text-xs"
                  spellCheck={false}
                />
              </Field>
            </div>
            <Button
              type="submit"
              variant="secondary"
              size="sm"
              loading={busy === 'verify'}
              disabled={!verify.seq || !/^[0-9a-fA-F]{64}$/.test(verify.hash.trim())}
              icon={<ShieldCheck className="h-4 w-4" aria-hidden />}
            >
              Verify
            </Button>
            {verifyResult && (
              <Notice
                tone={verifyResult.ok ? 'success' : verifyResult.archived ? 'warning' : 'danger'}
                title={verifyResult.ok ? 'Intact' : verifyResult.archived ? 'Archived' : 'Mismatch'}
              >
                {verifyResult.message}
              </Notice>
            )}
          </form>
        </CardBody>
      </Card>

      <Modal
        open={adding}
        onClose={() => setAdding(false)}
        title="Add a SIEM destination"
        description="Events are POSTed to this HTTPS endpoint. Only public addresses are allowed."
        footer={
          <>
            <Button variant="secondary" onClick={() => setAdding(false)}>
              Cancel
            </Button>
            <Button type="submit" form="add-sink" loading={busy === 'add'}>
              Add destination
            </Button>
          </>
        }
      >
        <form id="add-sink" onSubmit={add} className="space-y-4" noValidate>
          <Field label="Name" required error={errors.name}>
            <Input
              value={form.name}
              onChange={(e) => setForm({ ...form, name: e.target.value })}
              placeholder="Splunk production"
              maxLength={80}
            />
          </Field>
          <Field label="Endpoint URL" required error={errors.url}>
            <Input
              value={form.url}
              onChange={(e) => setForm({ ...form, url: e.target.value })}
              placeholder="https://splunk.example.com:8088/services/collector/event"
              spellCheck={false}
            />
          </Field>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label="Format">
              <Select
                value={form.format}
                onChange={(e) => setForm({ ...form, format: e.target.value as Sink['format'] })}
                options={[
                  { value: 'json', label: 'JSON batch' },
                  { value: 'ndjson', label: 'NDJSON (Elastic, Loki, Vector)' },
                  { value: 'splunk_hec', label: 'Splunk HEC' },
                ]}
              />
            </Field>
            <Field label="Start with">
              <Select
                value={form.fromNow}
                onChange={(e) => setForm({ ...form, fromNow: e.target.value })}
                options={[
                  { value: 'false', label: 'Full history' },
                  { value: 'true', label: 'New events only' },
                ]}
              />
            </Field>
          </div>
          <Field
            label="Which log"
            hint={`Requests: what people request from apps, if that is switched on in Settings.${installation ? ' Installation: what the operator did, and refused requests of nobody we know.' : ''} One log for each destination.`}
          >
            <Select
              value={form.log}
              onChange={(e) => setForm({ ...form, log: e.target.value })}
              options={[
                { value: 'organization', label: 'Audit log' },
                { value: 'requests', label: 'Requests to apps' },
                ...(installation ? [{ value: 'installation', label: 'Installation' }] : []),
              ]}
            />
          </Field>
          <Field
            label="Authentication header (optional)"
            hint='Stored encrypted, e.g. "Authorization: Splunk <HEC token>" or "DD-API-KEY: <key>".'
            error={errors.authHeader}
          >
            <Input
              type="password"
              value={form.authHeader}
              onChange={(e) => setForm({ ...form, authHeader: e.target.value })}
              autoComplete="off"
            />
          </Field>
        </form>
      </Modal>

      <Modal
        open={!!secret}
        shownOnce
        onClose={() => setSecret(null)}
        title="Copy the signing secret now"
        description="Your receiver can use it to verify that batches really come from this platform. It is shown only once."
        footer={<Button onClick={() => setSecret(null)}>I've copied it</Button>}
      >
        {secret && (
          <div className="space-y-3">
            <SecretField value={secret} label="Signing secret" />
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Verify <code className="font-mono">X-DNB-Signature</code> ={' '}
              <code className="font-mono">v1=HMAC_SHA256(secret, "&lt;X-DNB-Timestamp&gt;.&lt;raw body&gt;")</code>.
            </p>
          </div>
        )}
      </Modal>

      <ConfirmDialog
        open={!!removing}
        onClose={() => setRemoving(null)}
        title={`Remove "${removing?.name}"?`}
        confirmLabel="Remove destination"
        description="Streaming to it stops immediately. Events already delivered stay in your SIEM."
        onConfirm={async () => {
          try {
            await http.del(`/api/audit/sinks/${removing!.id}`);
            toast.success('Destination removed');
            await sinks.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
