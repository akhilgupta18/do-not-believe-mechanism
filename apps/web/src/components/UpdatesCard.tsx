import { useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw, ShieldAlert, Upload } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime, timeAgo } from '../lib/format';
import type { Advisory, UpdateStatus } from '../lib/types';
import { Badge, Button, Card, CardBody, CardHeader, Skeleton, useToast } from './ui';
import { ErrorBanner, KeyValue, Notice } from './common';

interface OldConnector {
  name: string;
  version: string;
  latest: string;
  supported: boolean;
  advisories: Advisory[];
}
type Status = UpdateStatus & { connectors: OldConnector[] };

const whatToDo = (a: Advisory) =>
  a.fixed ? `Upgrade to ${a.fixed} or later.` : (a.action ?? 'There is no fixed version yet.');
const Advisories = ({ items }: { items: Advisory[] }) => (
  <ul className="list-disc space-y-1 pl-5">
    {items.map((a) => (
      <li key={a.id}>
        <strong>{a.id}</strong> ({a.severity}): {a.summary} {whatToDo(a)}
      </li>
    ))}
  </ul>
);

/** Overview: only what needs action. A merely newer version is shown in Settings. */
export function UpdateNotice({ s }: { s: UpdateStatus }) {
  const more = (
    <p>
      <Link className="link" to="/admin/settings#updates">
        Version and updates
      </Link>
    </p>
  );
  if (s.advisories.length)
    return (
      <Notice
        tone="danger"
        icon={<ShieldAlert className="h-5 w-5" />}
        title={`The running version (${s.version}) has a known vulnerability`}
      >
        <Advisories items={s.advisories} />
        {more}
      </Notice>
    );
  if (s.supported === false)
    return (
      <Notice tone="warning" title={`Version ${s.version} is no longer supported`}>
        <p>It gets no security fixes any more. The newest version is {s.latest}.</p>
        {more}
      </Notice>
    );
  return null;
}

/** Settings: the running version, newer releases, known vulnerabilities, and where that information comes from. */
export function UpdatesCard() {
  const { can } = useSession();
  const toast = useToast();
  const q = useApiQuery<Status>('/api/updates');
  const [busy, setBusy] = useState<'import' | 'check' | null>(null);
  const input = useRef<HTMLInputElement>(null);
  const d = q.data;
  const info = d?.information;
  // Version information belongs to the organization that runs the installation: others don't get it (and see no card).
  if (isApiError(q.error) && q.error.code === 'NOT_FOUND') return null;

  const run = async (what: 'import' | 'check', f: () => Promise<Status>) => {
    setBusy(what);
    try {
      const r = await f();
      await q.reload();
      if (what === 'check' && r.lastCheck?.error) toast.error(new Error(r.lastCheck.error), 'The check failed');
      else toast.success('Release information is up to date');
    } catch (e) {
      toast.error(e, what === 'import' ? 'File not imported' : 'The check failed');
    } finally {
      setBusy(null);
    }
  };
  const onFile = async (file: File | undefined) => {
    if (input.current) input.current.value = ''; // the same file can be chosen again
    if (file) await run('import', async () => http.post<Status>('/api/updates/import', { file: await file.text() }));
  };

  const state = () => {
    if (!d || !info) return <Badge tone="neutral">Unknown</Badge>;
    if (d.advisories.length) return <Badge tone="danger">Known vulnerability</Badge>;
    if (!d.supported) return <Badge tone="warning">No longer supported</Badge>;
    return d.newer.length ? (
      <Badge tone="info">{d.latest} is available</Badge>
    ) : (
      <Badge tone="success">Newest version</Badge>
    );
  };

  return (
    <Card id="updates">
      <CardHeader
        title="Version and updates"
        description="Compares what runs here with the signed list of releases and known vulnerabilities. Nothing about your installation is sent."
        actions={
          can('settings:write') && (
            <div className="flex flex-wrap gap-2">
              {d?.automatic && (
                <Button
                  variant="secondary"
                  size="sm"
                  loading={busy === 'check'}
                  onClick={() => void run('check', () => http.post<Status>('/api/updates/check'))}
                  icon={<RefreshCw className="h-4 w-4" aria-hidden />}
                >
                  Check now
                </Button>
              )}
              <Button
                variant="secondary"
                size="sm"
                loading={busy === 'import'}
                onClick={() => input.current?.click()}
                icon={<Upload className="h-4 w-4" aria-hidden />}
              >
                Import release file
              </Button>
              <input
                ref={input}
                type="file"
                accept=".json,application/json"
                className="hidden"
                aria-label="Release file"
                onChange={(e) => void onFile(e.target.files?.[0])}
              />
            </div>
          )
        }
      />
      <CardBody className="space-y-4">
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !d ? (
          <Skeleton className="h-24" />
        ) : (
          <>
            <KeyValue
              items={[
                [
                  'Running version',
                  <span key="v" className="inline-flex items-center gap-2">
                    {d.version} {state()}
                  </span>,
                ],
                [
                  'Release information',
                  info ? `${formatDateTime(info.generatedAt)} (${timeAgo(info.generatedAt)})` : 'none yet',
                ],
                [
                  'Automatic check',
                  d.automatic ? (d.lastCheck ? `twice a day, last ${timeAgo(d.lastCheck.at)}` : 'twice a day') : 'off',
                ],
              ]}
            />
            {d.lastCheck?.error && (
              <Notice tone="warning" title="The last automatic check failed">
                {d.lastCheck.error}
              </Notice>
            )}
            {!info && (
              <Notice tone="info" title="No release information yet">
                Download <code>dnb-releases.json</code> from the release page on any computer and import it here. To
                check automatically, the operator sets <code>UPDATE_URL</code> (see “Updates” in docs/operations.md).
              </Notice>
            )}
            {info?.stale && (
              <Notice tone="warning" title={`The release information is ${info.ageDays} days old`}>
                Newer vulnerabilities would not be shown. Import the current file.
              </Notice>
            )}
            {d.advisories.length > 0 && (
              <Notice tone="danger" title="Known vulnerabilities in the running version">
                <Advisories items={d.advisories} />
              </Notice>
            )}
            {d.newer.length > 0 && (
              <div className="space-y-2 text-sm">
                <h3 className="font-medium">Newer releases</h3>
                {d.newer.slice(0, 5).map((r) => (
                  <div key={r.version}>
                    <p>
                      <strong>{r.version}</strong> <span className="text-slate-500">{r.date}</span>
                    </p>
                    <ul className="list-disc pl-5 text-slate-600 dark:text-slate-400">
                      {r.notes.map((n) => (
                        <li key={n}>{n}</li>
                      ))}
                    </ul>
                  </div>
                ))}
                <p>How to upgrade, and go back: “Upgrade” in docs/operations.md.</p>
              </div>
            )}
            {d.connectors.length > 0 && (
              <Notice
                tone={d.connectors.some((c) => c.advisories.length) ? 'danger' : 'info'}
                title="Connectors on an older version"
              >
                <ul className="list-disc pl-5">
                  {d.connectors.map((c) => (
                    <li key={c.name}>
                      {c.name}: {c.version}
                      {c.advisories.length ? `, known vulnerability: ${c.advisories.map((a) => a.id).join(', ')}` : ''}
                    </li>
                  ))}
                </ul>
              </Notice>
            )}
          </>
        )}
      </CardBody>
    </Card>
  );
}
