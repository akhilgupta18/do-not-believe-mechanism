import { useState, type FormEvent } from 'react';
import { Fingerprint, KeyRound, Pencil } from 'lucide-react';
import { changedMeanwhile, http, isApiError } from '../lib/api';
import { useApiQuery } from '../lib/hooks';
import { useSession } from '../lib/session';
import type { AppDetail, AppSignIn } from '../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  CodeBlock,
  ConfirmDialog,
  Field,
  Input,
  Modal,
  Select,
  Skeleton,
  Switch,
  Textarea,
  useToast,
} from './ui';
import { ErrorBanner, KeyValue, Notice } from './common';

const TLS = [
  { value: 'require', label: 'Required' },
  { value: 'verify', label: 'Required, and the certificate is checked' },
  { value: 'off', label: 'Off (only on a network you trust)' },
];
const blank = {
  record: true,
  watch: false,
  logins: '',
  hostKey: '',
  user: '',
  role: '',
  database: 'postgres',
  password: '',
  tls: 'require',
  ca: '',
  groups: '',
  namespaces: '',
  token: '',
  serverName: '',
};
const words = (s: string) => s.split(/[\s,]+/).filter(Boolean);

/** App detail → DNB signs in to SSH servers and databases itself, and records what happens there. */
export function SignInCard({ app, editable }: { app: AppDetail; editable: boolean }) {
  const possible = app.app_type === 'ssh' || app.app_type === 'database' || app.app_type === 'kubernetes';
  const { can } = useSession();
  const toast = useToast();
  const q = useApiQuery<AppSignIn>(possible ? `/api/apps/${app.id}/sign-in` : null);
  const [form, setForm] = useState<typeof blank | null>(null);
  const [opened, setOpened] = useState<string | undefined>(); // what the form was filled from
  const [removing, setRemoving] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState<string | null>(null);
  const [test, setTest] = useState<{ ok: boolean; message: string } | null>(null);
  const s = q.data;
  if (!possible || (s && !s.kind && !s.configured)) return null;
  const set = (v: Partial<typeof blank>) => setForm((f) => (f ? { ...f, ...v } : f));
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
  const edit = () => {
    setOpened(s?.seen);
    setErrors({});
    setForm({
      ...blank,
      record: s?.record ?? true,
      watch: s?.watch ?? false,
      ...(s?.kind === 'mysql' ? { database: '' } : {}),
      ...s?.settings,
      logins: s?.settings?.logins?.join(', ') ?? '',
      groups: s?.settings?.groups?.join(', ') ?? '',
      namespaces: s?.settings?.namespaces?.join(', ') ?? '',
    });
  };
  /** The server names the exact entry (logins.0): shown at the field that holds the list. */
  const at = (k: string) => Object.entries(errors).find(([x]) => x === k || x.startsWith(`${k}.`))?.[1];
  const save = (ev: FormEvent) => {
    ev.preventDefault();
    if (!form || !s) return;
    const body =
      s.kind === 'ssh'
        ? {
            kind: 'ssh',
            record: form.record,
            watch: form.watch,
            logins: words(form.logins),
            hostKey: /SHA256:[A-Za-z0-9+/=]+/.exec(form.hostKey)?.[0] ?? form.hostKey.trim(),
          }
        : s.kind === 'kubernetes'
          ? {
              kind: 'kubernetes',
              record: form.record,
              watch: form.watch,
              groups: words(form.groups),
              namespaces: words(form.namespaces),
              ...(form.token ? { token: form.token } : {}),
              ...(form.ca.trim() ? { ca: form.ca } : {}),
              ...(form.serverName ? { serverName: form.serverName } : {}),
            }
          : {
              kind: s.kind,
              record: form.record,
              watch: form.watch,
              user: form.user,
              role: form.role,
              database: form.database,
              tls: form.tls,
              ...(form.password ? { password: form.password } : {}),
              ...(form.tls === 'verify' && form.ca.trim() ? { ca: form.ca } : {}),
            };
    setErrors({});
    void act('save', async () => {
      const v = await http
        .put<AppSignIn>(`/api/apps/${app.id}/sign-in`, { ...body, seen: opened })
        .catch((e: unknown) => {
          if (isApiError(e)) setErrors(e.fields);
          if (changedMeanwhile(e)) {
            setForm(null);
            void q.reload();
          }
          throw e;
        });
      q.setData(() => v);
      setForm(null);
      setTest(null);
      toast.success('Sign-in settings saved');
    });
  };
  const ssh = s?.kind === 'ssh';
  const mysql = s?.kind === 'mysql';
  const k8s = s?.kind === 'kubernetes';
  const own = ssh ? 'SSH key or password' : k8s ? 'token or certificate of the cluster' : 'database user and password';

  return (
    <Card className="lg:col-span-3" id="sign-in">
      <CardHeader
        title="Sign-in by DNB"
        description="DNB signs in to this app itself, with access made for each connection. People need no key or password, and what they do can be recorded."
        actions={
          s?.configured ? (
            <Badge tone={s.record ? 'success' : 'neutral'} dot>
              {s.watch ? 'On, recorded and watched' : s.record ? 'On, recorded' : 'On, not recorded'}
            </Badge>
          ) : null
        }
      />
      <CardBody className="space-y-4">
        {q.error ? (
          <ErrorBanner error={q.error} onRetry={q.reload} />
        ) : !s ? (
          <Skeleton className="h-12" />
        ) : (
          <>
            {s.needsSaving && (
              <Notice tone="danger" title="Nobody can open this app right now">
                Its address changed after these settings were saved. Check them and save them again.
              </Notice>
            )}
            {!s.configured && (
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Off: people sign in with their own {own}, and nothing is recorded.
              </p>
            )}
            {s.configured && (
              <KeyValue
                items={
                  ssh
                    ? [
                        ['People sign in as', s.settings?.logins?.join(', ')],
                        [
                          'Host key of the server',
                          <code key="h" className="break-all font-mono">
                            {s.settings?.hostKey}
                          </code>,
                        ],
                      ]
                    : k8s
                      ? [
                          ['People get the groups', s.settings?.groups?.join(', ')],
                          ['Namespaces', s.settings?.namespaces?.join(', ') || 'As the cluster allows'],
                        ]
                      : [
                          ['People get the role', s.settings?.role],
                          ['Management account', s.settings?.user],
                          ['Database', s.settings?.database || '—'],
                          ['TLS', TLS.find((t) => t.value === s.settings?.tls)?.label],
                        ]
                }
              />
            )}
            {s.caKey && (
              <div className="space-y-2">
                <p className="text-sm text-slate-700 dark:text-slate-300">
                  On the server, save this key as <code>/etc/ssh/dnb.pub</code>, add{' '}
                  <code>TrustedUserCAKeys /etc/ssh/dnb.pub</code> to <code>sshd_config</code>, and reload sshd:
                </p>
                <CodeBlock code={s.caKey} label="Key of this app" wrap />
              </div>
            )}
            {test && (
              <Notice tone={test.ok ? 'success' : 'danger'} title={test.ok ? 'It works' : 'It does not work yet'}>
                {test.message}
              </Notice>
            )}
            {editable && (
              <div className="flex flex-wrap gap-2">
                <Button
                  variant="secondary"
                  onClick={edit}
                  icon={
                    s.configured ? (
                      <Pencil className="h-4 w-4" aria-hidden />
                    ) : (
                      <KeyRound className="h-4 w-4" aria-hidden />
                    )
                  }
                >
                  {s.configured ? 'Change' : 'Set up'}
                </Button>
                {s.configured && (
                  <Button
                    variant="secondary"
                    loading={busy === 'test'}
                    onClick={() =>
                      void act('test', async () => setTest(await http.post(`/api/apps/${app.id}/sign-in/test`)))
                    }
                  >
                    Test sign-in
                  </Button>
                )}
                {s.configured && (
                  <Button variant="secondary" onClick={() => setRemoving(true)}>
                    Turn off
                  </Button>
                )}
              </div>
            )}
          </>
        )}
      </CardBody>

      <Modal
        open={!!form}
        onClose={() => setForm(null)}
        title={`How DNB signs in to ${app.name}`}
        description="Open connections are closed when you save."
        footer={
          <>
            <Button variant="secondary" onClick={() => setForm(null)}>
              Cancel
            </Button>
            <Button type="submit" form="sign-in-form" loading={busy === 'save'}>
              Save
            </Button>
          </>
        }
      >
        {form && (
          <form id="sign-in-form" onSubmit={save} className="space-y-4">
            {ssh ? (
              <>
                <Field
                  error={at('logins')}
                  label="People may sign in as"
                  required
                  hint="Login names on the server, separated by commas. Leave out root unless they need it."
                >
                  <Input
                    value={form.logins}
                    onChange={(e) => set({ logins: e.target.value })}
                    placeholder="deploy"
                    required
                  />
                </Field>
                <Field
                  error={at('hostKey')}
                  label="Host key of the server"
                  required
                  hint="Its fingerprint. Compare it with what this shows on the server: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
                >
                  <Input
                    value={form.hostKey}
                    onChange={(e) => set({ hostKey: e.target.value })}
                    placeholder="SHA256:…"
                    className="font-mono"
                    required
                  />
                </Field>
                <Button
                  type="button"
                  variant="secondary"
                  size="sm"
                  loading={busy === 'key'}
                  icon={<Fingerprint className="h-4 w-4" aria-hidden />}
                  onClick={() =>
                    void act('key', async () =>
                      set(await http.post<{ hostKey: string }>(`/api/apps/${app.id}/sign-in/host-key`)),
                    )
                  }
                >
                  Read it from the server
                </Button>
              </>
            ) : k8s ? (
              <>
                <Field
                  error={at('groups')}
                  label="Groups people get"
                  required
                  hint="In the cluster, for example dnb:developers. What a group may do is decided there, with a RoleBinding."
                >
                  <Input
                    value={form.groups}
                    onChange={(e) => set({ groups: e.target.value })}
                    placeholder="dnb:developers"
                    required
                  />
                </Field>
                <Field
                  error={at('namespaces')}
                  label="Only these namespaces"
                  hint="Separated by commas. Empty: what the cluster allows the groups."
                >
                  <Input
                    value={form.namespaces}
                    onChange={(e) => set({ namespaces: e.target.value })}
                    placeholder="web, shop"
                  />
                </Field>
                <Field
                  error={at('token')}
                  label="Token of the service account"
                  required={!s?.configured}
                  hint={
                    s?.configured
                      ? 'Leave empty to keep the saved one.'
                      : 'It needs one right only: to impersonate users and these groups.'
                  }
                >
                  <Input
                    type="password"
                    value={form.token}
                    onChange={(e) => set({ token: e.target.value })}
                    autoComplete="new-password"
                    required={!s?.configured}
                  />
                </Field>
                <Field
                  error={at('ca')}
                  label="CA certificate of the cluster"
                  hint="PEM. Empty: a public certificate authority."
                >
                  <Textarea
                    value={form.ca}
                    onChange={(e) => set({ ca: e.target.value })}
                    rows={4}
                    className="font-mono"
                  />
                </Field>
                <Field
                  error={at('serverName')}
                  label="Name in its certificate"
                  hint="Only if it differs from the address, for example kubernetes."
                >
                  <Input value={form.serverName} onChange={(e) => set({ serverName: e.target.value })} />
                </Field>
              </>
            ) : (
              <>
                <Field
                  error={at('role')}
                  label="Role people get"
                  required
                  hint="An existing role with the rights they need. Each connection gets a temporary user in this role."
                >
                  <Input
                    value={form.role}
                    onChange={(e) => set({ role: e.target.value })}
                    placeholder="readonly"
                    required
                  />
                </Field>
                <Field
                  error={at('user')}
                  label="Management account"
                  required
                  hint={
                    mysql
                      ? 'With the right CREATE USER, and the role with admin option. Not root.'
                      : 'A login with CREATEROLE and the admin option on that role. Not a superuser.'
                  }
                >
                  <Input
                    value={form.user}
                    onChange={(e) => set({ user: e.target.value })}
                    placeholder="dnb_manager"
                    autoComplete="off"
                    required
                  />
                </Field>
                <Field
                  error={at('password')}
                  label="Its password"
                  required={!s?.configured}
                  hint={s?.configured ? 'Leave empty to keep the saved one.' : undefined}
                >
                  <Input
                    type="password"
                    value={form.password}
                    onChange={(e) => set({ password: e.target.value })}
                    autoComplete="new-password"
                    required={!s?.configured}
                  />
                </Field>
                <Field error={at('database')} label="Database" required={!mysql} hint="Used when a program names none.">
                  <Input value={form.database} onChange={(e) => set({ database: e.target.value })} required={!mysql} />
                </Field>
                <Field
                  error={at('tls')}
                  label="TLS between DNB and the database"
                  hint={
                    mysql && form.tls !== 'verify'
                      ? 'MySQL may ask for the whole password: check the certificate, so that only your database gets it.'
                      : undefined
                  }
                >
                  <Select value={form.tls} onChange={(e) => set({ tls: e.target.value })} options={TLS} />
                </Field>
                {form.tls === 'verify' && (
                  <Field error={at('ca')} label="CA certificate" hint="PEM. Empty: a public certificate authority.">
                    <Textarea
                      value={form.ca}
                      onChange={(e) => set({ ca: e.target.value })}
                      rows={4}
                      className="font-mono"
                    />
                  </Field>
                )}
              </>
            )}
            <Switch
              checked={form.record}
              disabled={!can('apps:write') && (s?.record ?? true)} // an app owner may switch it on, not off
              onChange={(record) => set({ record, ...(record ? {} : { watch: false }) })}
              label="Record sessions"
              description={
                k8s
                  ? 'Terminals and commands in containers (kubectl exec). Every other request is in the audit log anyway. Tell people about it: kubectl shows no notice.'
                  : ssh
                    ? 'What the terminal shows, and commands. People are told when they connect. Passwords typed unseen are not recorded.'
                    : "Every statement and how it ended, not the results. Tell people about it: many database programs can't show a notice."
              }
            />
            <Switch
              checked={form.watch}
              disabled={!form.record || (!!s?.watch && !can('apps:write'))}
              onChange={(watch) => set({ watch })}
              label="Somebody has to watch"
              description={
                k8s
                  ? 'Terminals and commands in containers start only when a colleague watches them under Recordings, and end when they stop. Other requests, such as kubectl delete, do not wait: there is nothing to watch.'
                  : 'A session starts only when a colleague watches it under Recordings, and ends when they stop. AI agents and scheduled jobs wait as well.'
              }
            />
          </form>
        )}
      </Modal>
      <ConfirmDialog
        open={removing}
        onClose={() => setRemoving(false)}
        title="Turn off sign-in by DNB?"
        confirmLabel="Turn off"
        description={`People need their own ${own} again, and nothing new is recorded.${ssh ? ' Remove the key of this app from the server as well: a new setup gets a new one.' : ''}`}
        onConfirm={async () => {
          try {
            await http.del(`/api/apps/${app.id}/sign-in`);
            setTest(null);
            await q.reload();
            toast.success('Sign-in by DNB is off');
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </Card>
  );
}
