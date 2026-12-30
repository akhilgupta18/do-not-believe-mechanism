import { useCallback, useEffect, useRef, useState } from 'react';
import { useSearchParams } from 'react-router-dom';
import { ChevronDown, Download, ScrollText, ShieldCheck } from 'lucide-react';
import { http, withQuery } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useDebounced, useDocumentTitle } from '../../lib/hooks';
import { AUDIT_ACTION_PREFIXES, auditActionLabel } from '../../lib/labels';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { AuditEvent } from '../../lib/types';
import { Button, Card, EmptyState, Field, Input, Select, SkeletonRows, Tabs, cx } from '../../components/ui';
import { ErrorBanner, JsonView, KeyValue, Notice, PageHeader, ResultBadge, SearchInput } from '../../components/common';
import { AuditStreaming } from '../../components/AuditStreaming';
import { RequestLog } from '../../components/RequestLog';

const PAGE = 50;

function Row({ e }: { e: AuditEvent }) {
  const [open, setOpen] = useState(false);
  return (
    <li>
      <button
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        className="grid w-full grid-cols-[1fr_auto] items-center gap-3 px-5 py-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40 md:grid-cols-[10rem_14rem_1fr_6rem_auto]"
      >
        <span className="text-xs text-slate-500 md:text-sm" title={formatDateTime(e.occurred_at)}>
          {timeAgo(e.occurred_at)}
        </span>
        <span className="hidden truncate font-medium md:block">{auditActionLabel(e.action)}</span>
        <span className="col-span-2 min-w-0 md:col-span-1">
          <span className="block truncate text-sm md:hidden">{auditActionLabel(e.action)}</span>
          <span className="block truncate text-sm text-slate-600 dark:text-slate-400">
            {e.actor_label ?? e.actor_type}
            {e.target_label ? ` → ${e.target_label}` : ''}
          </span>
        </span>
        <span>
          <ResultBadge result={e.result} />
        </span>
        <ChevronDown className={cx('h-4 w-4 text-slate-400 transition-transform', open && 'rotate-180')} aria-hidden />
      </button>
      {open && (
        <div className="space-y-4 border-t border-slate-100 bg-slate-50/50 px-5 py-4 dark:border-slate-800 dark:bg-slate-900/40">
          {e.reason && (
            <div>
              <p className="text-xs font-semibold uppercase tracking-wide text-slate-500">Reason</p>
              <pre className="mt-1 whitespace-pre-wrap font-sans text-sm text-slate-800 dark:text-slate-200">
                {e.reason}
              </pre>
            </div>
          )}
          <KeyValue
            items={[
              [
                'Action',
                <code key="a" className="font-mono text-xs">
                  {e.action}
                </code>,
              ],
              ['When', formatDateTime(e.occurred_at)],
              ['Actor', `${e.actor_label ?? '—'} (${e.actor_type}${e.actor_id ? ` · ${e.actor_id}` : ''})`],
              [
                'Target',
                e.target_type
                  ? `${e.target_label ?? '—'} (${e.target_type}${e.target_id ? ` · ${e.target_id}` : ''})`
                  : '—',
              ],
              ['Source IP', e.source_ip ?? '—'],
              [
                'Request ID',
                <code key="r" className="font-mono text-xs">
                  {e.request_id ?? '—'}
                </code>,
              ],
              [
                'Hash',
                <code key="h" className="break-all font-mono text-xs">
                  {e.hash}
                </code>,
              ],
            ]}
          />
          <div className="grid gap-4 lg:grid-cols-2">
            {e.details && Object.keys(e.details).length > 0 && (
              <div>
                <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Details</p>
                <JsonView value={e.details} />
              </div>
            )}
            {e.risk_context && Object.keys(e.risk_context).length > 0 && (
              <div>
                <p className="mb-1 text-xs font-semibold uppercase tracking-wide text-slate-500">Risk context</p>
                <JsonView value={e.risk_context} />
              </div>
            )}
          </div>
        </div>
      )}
    </li>
  );
}

/** A local day as UTC (nothing while the date is being typed: browsers accept a year of six digits). Its end is the last microsecond (the database's precision), so no event of that day is missed. */
const toIso = (local: string, endOfDay = false) =>
  !/^\d{4}-\d\d-\d\d$/.test(local) || Number.isNaN(Date.parse(local))
    ? undefined
    : endOfDay
      ? new Date(`${local}T23:59:59.999`).toISOString().replace('Z', '999Z')
      : new Date(`${local}T00:00:00`).toISOString();

export default function AuditPage() {
  useDocumentTitle('Audit log');
  const { can } = useSession();
  const [params, setParams] = useSearchParams();
  const [log, setLog] = useState('organization');
  const [two, setTwo] = useState(false);
  const [action, setAction] = useState('');
  const [result, setResult] = useState('');
  const [q, setQ] = useState('');
  const [from, setFrom] = useState('');
  const [to, setTo] = useState('');
  const targetId = params.get('targetId') ?? '';
  const dq = useDebounced(q, 300);
  const [items, setItems] = useState<AuditEvent[]>([]);
  const [cursor, setCursor] = useState<number | null>(null);
  const [loading, setLoading] = useState(true);
  const [more, setMore] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [verify, setVerify] = useState<{ ok: boolean; checked: number; brokenAt?: string } | null>(null);
  const [verifying, setVerifying] = useState(false);
  const seq = useRef(0);

  const search = {
    log: log === 'installation' ? log : undefined,
    action: action || undefined,
    result: result || undefined,
    q: dq || undefined,
    from: toIso(from),
    to: toIso(to, true),
    targetId: targetId || undefined,
  };

  const load = useCallback(
    async (before?: number) => {
      const my = ++seq.current;
      before ? setMore(true) : setLoading(true);
      try {
        const r = await http.get<{ items: AuditEvent[]; nextCursor: number | null; installationLog?: boolean }>(
          '/api/audit',
          { ...search, limit: PAGE, before },
        );
        if (my !== seq.current) return;
        setItems((xs) => (before ? [...xs, ...r.items] : r.items));
        setCursor(r.nextCursor);
        setTwo(!!r.installationLog);
        setError(null);
      } catch (e) {
        if (my === seq.current) {
          setError(e);
          if (!before) setItems([]);
        }
      } finally {
        if (my === seq.current) {
          setLoading(false);
          setMore(false);
        }
      }
      // `search` is made from exactly these filters
    },
    [log, action, result, dq, from, to, targetId],
  );

  useEffect(() => {
    void load();
  }, [load]);
  // Visiting the audit log completes the onboarding "Review the audit log" step.
  // Once per visit
  useEffect(() => {
    if (can('audit:read')) void http.post('/api/onboarding/audit-reviewed').catch(() => undefined);
  }, []);

  const runVerify = async () => {
    setVerifying(true);
    try {
      setVerify(await http.get('/api/audit/verify', { log: search.log }));
    } catch (e) {
      setError(e);
    } finally {
      setVerifying(false);
    }
  };
  const filtered = !!(action || result || dq || from || to || targetId);
  const exportHref = withQuery('/api/audit/export', search); // the same filters as on screen

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit log"
        description="Append-only, hash-chained record of every sign-in, access decision and admin change."
        actions={
          can('audit:read') &&
          log !== 'requests' && (
            <>
              <Button
                variant="secondary"
                onClick={runVerify}
                loading={verifying}
                icon={<ShieldCheck className="h-4 w-4" aria-hidden />}
              >
                Verify integrity
              </Button>
              <a
                href={exportHref}
                download
                className="inline-flex h-9 items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 text-sm font-medium shadow-xs hover:bg-slate-50 dark:border-slate-700 dark:bg-slate-900 dark:hover:bg-slate-800"
              >
                <Download className="h-4 w-4" aria-hidden />
                {filtered ? 'Export filtered NDJSON' : 'Export NDJSON'}
              </a>
            </>
          )
        }
      />
      {verify &&
        (verify.ok ? (
          <Notice tone="success" title="Audit chain verified">
            All {verify.checked} events are intact — no tampering detected.
          </Notice>
        ) : (
          <Notice tone="danger" title="Audit chain broken">
            Verification failed at event <code className="font-mono">{verify.brokenAt}</code> after checking{' '}
            {verify.checked} events. Investigate immediately.
          </Notice>
        ))}
      {targetId && (
        <Notice>
          Showing events for target <code className="font-mono">{targetId}</code>.
        </Notice>
      )}
      {can('audit:read') && (
        <Tabs
          idBase="log"
          value={log}
          onChange={(v) => {
            setLog(v);
            setVerify(null);
          }}
          tabs={[
            { id: 'organization', label: 'This organization' },
            { id: 'requests', label: 'Requests' },
            ...(two ? [{ id: 'installation', label: 'Installation' }] : []),
          ]}
        />
      )}
      {log === 'requests' ? (
        <RequestLog />
      ) : (
        <>
          {log === 'installation' && (
            <Notice>
              What the operator and command-line tools did, and refused requests that belong to no organization. Only
              super admins of the organization that runs DNB see this.
            </Notice>
          )}
          <Card>
            <div className="grid gap-3 border-b border-slate-200 p-4 dark:border-slate-800 md:grid-cols-2 xl:grid-cols-5">
              <SearchInput
                value={q}
                onChange={setQ}
                placeholder="Search actor, target, reason, reference"
                label="Search audit events"
              />
              <Select
                aria-label="Action"
                value={action}
                onChange={(e) => setAction(e.target.value)}
                options={AUDIT_ACTION_PREFIXES}
              />
              <Select
                aria-label="Result"
                value={result}
                onChange={(e) => setResult(e.target.value)}
                options={[
                  { value: '', label: 'All results' },
                  { value: 'success', label: 'Success' },
                  { value: 'failure', label: 'Failure' },
                  { value: 'denied', label: 'Denied' },
                  { value: 'info', label: 'Info' },
                ]}
              />
              <Field label="From">
                <Input type="date" value={from} onChange={(e) => setFrom(e.target.value)} aria-label="From date" />
              </Field>
              <Field label="To">
                <Input type="date" value={to} onChange={(e) => setTo(e.target.value)} aria-label="To date" />
              </Field>
            </div>
            {error ? (
              <div className="p-4">
                <ErrorBanner error={error} onRetry={() => void load()} />
              </div>
            ) : null}
            {loading ? (
              <SkeletonRows rows={8} />
            ) : error && !items.length ? null : items.length === 0 ? (
              <EmptyState
                icon={<ScrollText className="h-6 w-6" />}
                title={filtered ? 'No events match these filters' : 'No audit events yet'}
                description={
                  filtered
                    ? 'Try widening the date range or clearing filters.'
                    : 'Events appear as people sign in and use apps.'
                }
                action={
                  filtered && (
                    <Button
                      variant="secondary"
                      onClick={() => {
                        setAction('');
                        setResult('');
                        setQ('');
                        setFrom('');
                        setTo('');
                        setParams({}, { replace: true });
                      }}
                    >
                      Clear filters
                    </Button>
                  )
                }
              />
            ) : (
              <>
                <div
                  className="hidden grid-cols-[10rem_14rem_1fr_6rem_auto] gap-3 bg-slate-50/80 px-5 py-2 text-xs font-semibold uppercase tracking-wide text-slate-500 dark:bg-slate-900/60 md:grid"
                  aria-hidden
                >
                  <span>When</span>
                  <span>Event</span>
                  <span>Actor → target</span>
                  <span>Result</span>
                  <span className="w-4" />
                </div>
                <ul className="divide-y divide-slate-100 dark:divide-slate-800" aria-label="Audit events">
                  {items.map((e) => (
                    <Row key={e.id} e={e} />
                  ))}
                </ul>
                <div className="flex items-center justify-between border-t border-slate-200 px-5 py-3 text-sm dark:border-slate-800">
                  <span className="text-slate-500">{items.length} events shown</span>
                  {cursor ? (
                    <Button variant="secondary" size="sm" onClick={() => load(cursor)} loading={more}>
                      Load more
                    </Button>
                  ) : (
                    <span className="text-slate-500 dark:text-slate-400">End of log</span>
                  )}
                </div>
              </>
            )}
          </Card>
        </>
      )}
      {can('audit:read') && <AuditStreaming canWrite={can('audit:write')} installation={two} />}
    </div>
  );
}
