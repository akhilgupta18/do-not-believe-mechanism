import { lazy, Suspense, useState } from 'react';
import { useParams } from 'react-router-dom';
import { http, isApiError } from '../../lib/api';
import { answerPasskeyQuestion, passkeyErrorMessage } from '../../lib/passkeys';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import type { AccessResult, PortalApp, PublicDecision } from '../../lib/types';
import { Button, ButtonLink, Card, CardBody, Field, Input, Select, Skeleton } from '../../components/ui';
import { ErrorBanner, Notice, PageHeader } from '../../components/common';
import { DecisionDetails } from '../../components/DecisionDetails';

const LiveTerminal = lazy(() => import('../../components/LiveTerminal'));
const SqlPage = lazy(() => import('../../components/SqlPage'));
type Open = Extract<AccessResult['launch'], { step: 'browser' }>;

/** An SSH server or a database in the browser, without the dnb client: for apps DNB signs in to. */
export default function ConsolePage() {
  const { id = '' } = useParams();
  const apps = useApiQuery<{ items: PortalApp[] }>('/api/portal/apps');
  const app = apps.data?.items.find((a) => a.id === id);
  useDocumentTitle(app ? app.name : 'Console');
  const [open, setOpen] = useState<Open | null>(null);
  const [as, setAs] = useState<string | null>(null);
  /** What was typed stays when the connection is made again. */ const [sql, setSql] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  if (apps.error && !apps.data) return <ErrorBanner error={apps.error} onRetry={apps.reload} />;
  if (!apps.data) return <Skeleton className="h-64" />;
  const how = app?.browser;
  if (!app || !how)
    return (
      <Notice tone="warning" title="This app can't be opened in the browser">
        Open it from{' '}
        <ButtonLink size="sm" variant="secondary" to="/portal">
          My apps
        </ButtonLink>
      </Notice>
    );
  const chosen = (as ?? '') || (how.kind === 'ssh' ? how.logins?.[0] : how.database) || '';
  const connect = async () => {
    setBusy(true);
    setError(null);
    setOpen(null);
    try {
      const ask = (passkey?: unknown) =>
        http.post<AccessResult>(`/api/portal/apps/${id}/access`, { browser: true, ...(passkey ? { passkey } : {}) });
      const r = await ask().catch(async (e: unknown) => {
        const passkey = await answerPasskeyQuestion(e);
        if (!passkey) throw e;
        return ask(passkey);
      });
      setOpen(r.launch as Open);
    } catch (e) {
      const m = passkeyErrorMessage(e);
      setError(m ? new Error(m) : e);
    } finally {
      setBusy(false);
    }
  };
  const decision =
    isApiError(error) && error.details && typeof error.details === 'object' && 'reasons' in error.details
      ? (error.details as PublicDecision)
      : null;
  const again = () => void connect();
  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/portal', label: 'My apps' }}
        title={app.name}
        description={
          open
            ? `${how.kind === 'ssh' ? 'Signed in as' : 'Connected to the database'} ${chosen}. Closing this page ends the session.`
            : undefined
        }
      />
      {decision ? (
        <Card>
          <CardBody>
            <DecisionDetails reasons={decision.reasons} remediation={decision.remediation} />
          </CardBody>
        </Card>
      ) : error ? (
        <ErrorBanner error={error} />
      ) : null}
      {open ? (
        <Suspense fallback={<Skeleton className="h-64" />}>
          {how.kind === 'ssh' ? (
            <LiveTerminal key={open.ticket} ticket={open.ticket} login={chosen} onAgain={again} />
          ) : (
            <SqlPage
              key={open.ticket}
              sql={sql}
              setSql={setSql}
              ticket={open.ticket}
              database={chosen}
              onAgain={again}
            />
          )}
        </Suspense>
      ) : (
        <Card>
          <CardBody>
            <form
              className="space-y-4"
              onSubmit={(e) => {
                e.preventDefault();
                void connect();
              }}
            >
              {how.kind === 'ssh' ? (
                <Field label="Sign in as">
                  <Select
                    value={chosen}
                    onChange={(e) => setAs(e.target.value)}
                    options={(how.logins ?? []).map((l) => ({ value: l, label: l }))}
                  />
                </Field>
              ) : (
                <Field label="Database">
                  <Input value={as ?? how.database ?? ''} onChange={(e) => setAs(e.target.value)} maxLength={63} />
                </Field>
              )}
              <p className="text-sm text-slate-700 dark:text-slate-300">
                You need no key or password: DNB signs you in.
                {how.recorded && <strong> What you do is recorded.</strong>}
                {how.watched && <strong> It starts when a colleague watches it: ask someone who may.</strong>}
              </p>
              <Button type="submit" loading={busy}>
                Connect
              </Button>
            </form>
          </CardBody>
        </Card>
      )}
    </div>
  );
}
