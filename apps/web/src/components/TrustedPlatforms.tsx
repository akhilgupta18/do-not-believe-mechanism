import { useState, type FormEvent } from 'react';
import { Plus } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import { timeAgo } from '../lib/format';
import { Button, CodeBlock, Field, Input, Modal, Select, Textarea, useToast } from './ui';
import { Notice } from './common';

export interface TrustView {
  issuer: string;
  subject?: string;
  claims: Record<string, string>;
}
export interface Credential {
  id: string;
  client_id: string;
  trust?: TrustView | null;
  created_at: string;
  last_used_at: string | null;
  revoked_at: string | null;
}
type Platform = 'github' | 'gitlab' | 'kubernetes' | 'other';
const PLATFORMS: { value: Platform; label: string }[] = [
  { value: 'github', label: 'GitHub Actions' },
  { value: 'gitlab', label: 'GitLab CI/CD' },
  { value: 'kubernetes', label: 'Kubernetes' },
  { value: 'other', label: 'Another one (OpenID Connect)' },
];
const ISSUER: Record<Platform, string> = {
  github: 'https://token.actions.githubusercontent.com',
  gitlab: 'https://gitlab.com',
  kubernetes: 'https://kubernetes.default.svc.cluster.local',
  other: '',
};
const blank = (platform: Platform) => ({
  platform,
  issuer: ISSUER[platform],
  project: '',
  branch: '',
  environment: '',
  namespace: '',
  account: '',
  subject: '',
  keys: '',
});

/** What is sent for the form: never more than one project or program. */
function bodyOf(f: ReturnType<typeof blank>) {
  const some = (o: Record<string, string>) =>
    Object.fromEntries(
      Object.entries(o)
        .filter(([, v]) => v.trim())
        .map(([k, v]) => [k, v.trim()]),
    );
  const keys = f.keys.trim() ? (JSON.parse(f.keys) as { keys?: unknown } | null)?.keys : undefined;
  if (f.keys.trim() && !(Array.isArray(keys) && keys.length)) throw new SyntaxError('no keys in it'); // another JSON file, saved without a word
  const base = { issuer: f.issuer.trim(), ...(keys ? { keys } : {}) };
  if (f.platform === 'github')
    return {
      ...base,
      claims: some({
        repository: f.project,
        ref: f.branch && `refs/heads/${f.branch.trim()}`,
        environment: f.environment,
      }),
    };
  if (f.platform === 'gitlab')
    return {
      ...base,
      claims: some({
        project_path: f.project,
        ref: f.branch,
        ref_type: f.branch && 'branch',
        environment: f.environment,
      }),
    };
  return {
    ...base,
    subject:
      f.platform === 'kubernetes'
        ? `system:serviceaccount:${f.namespace.trim()}:${f.account.trim()}`
        : f.subject.trim(),
  };
}
const what = (t: TrustView) =>
  [t.subject, ...Object.entries(t.claims).map(([k, v]) => `${k}: ${v}`)].filter(Boolean).join(', ');

/** Agent page → services that sign in with what their platform signs for them, instead of a secret. */
export function TrustedPlatforms({
  agentId,
  credentials,
  write,
  onChange,
  onRevoke,
}: {
  agentId: string;
  credentials: Credential[];
  write: boolean;
  onChange: () => Promise<unknown>;
  onRevoke: (id: string) => void;
}) {
  const toast = useToast();
  const [form, setForm] = useState<ReturnType<typeof blank> | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [made, setMade] = useState<{ clientId: string; audience: string } | null>(null);
  const set = (v: Partial<ReturnType<typeof blank>>) => setForm((f) => (f ? { ...f, ...v } : f));
  const save = async (e: FormEvent) => {
    e.preventDefault();
    if (!form) return;
    let body: object;
    try {
      body = bodyOf(form);
    } catch {
      setErrors({ keys: 'Paste the whole answer, starting with {"keys":' });
      return;
    }
    setBusy(true);
    setErrors({});
    try {
      setMade(await http.post(`/api/agents/${agentId}/trusts`, body));
      setForm(null);
      await onChange();
    } catch (err) {
      if (isApiError(err)) setErrors(err.fields);
      toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  const ci = form?.platform === 'github' || form?.platform === 'gitlab';
  return (
    <div className="mt-4 space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
      <div className="flex items-center justify-between">
        <p className="text-sm font-medium">Sign-in without a secret</p>
        {write && (
          <Button
            size="sm"
            variant="secondary"
            icon={<Plus className="h-4 w-4" aria-hidden />}
            onClick={() => {
              setErrors({});
              setForm(blank('github'));
            }}
          >
            Add
          </Button>
        )}
      </div>
      {credentials.length === 0 && (
        <p className="text-xs text-slate-500">
          For CI jobs and programs in Kubernetes: their platform says who they are, so there is no secret to store.
          Revoke the client credentials above once it works.
        </p>
      )}
      {credentials.map((c) => (
        <div key={c.id} className="flex items-start justify-between gap-2 text-xs">
          <div className={c.revoked_at ? 'min-w-0 text-slate-500 line-through' : 'min-w-0'}>
            <code>{c.client_id}</code>
            <p className="break-words text-slate-600 dark:text-slate-400">{what(c.trust!)}</p>
            <p className="break-all text-slate-500">{c.trust!.issuer}</p>
          </div>
          {!c.revoked_at && write ? (
            <Button size="sm" variant="ghost" onClick={() => onRevoke(c.id)}>
              Revoke
            </Button>
          ) : (
            <span className="shrink-0 text-slate-500">
              {c.revoked_at ? 'revoked' : c.last_used_at ? `used ${timeAgo(c.last_used_at)}` : 'unused'}
            </span>
          )}
        </div>
      ))}
      <Modal
        open={!!form}
        onClose={() => setForm(null)}
        title="Sign-in without a secret"
        description="The platform signs a short token for each job or program. DNB accepts it only from the one you name here."
        footer={
          <>
            <Button variant="secondary" onClick={() => setForm(null)}>
              Cancel
            </Button>
            <Button type="submit" form="trust-form" loading={busy}>
              Save
            </Button>
          </>
        }
      >
        {form && (
          <form id="trust-form" onSubmit={(e) => void save(e)} className="space-y-4">
            <Field label="Where it runs">
              <Select
                value={form.platform}
                onChange={(e) => setForm(blank(e.target.value as Platform))}
                options={PLATFORMS}
              />
            </Field>
            {form.platform !== 'github' && (
              <Field
                label="Issuer"
                required
                error={errors.issuer}
                hint={
                  form.platform === 'kubernetes'
                    ? 'As the cluster calls itself: kubectl get --raw /.well-known/openid-configuration'
                    : 'As in its tokens (iss)'
                }
              >
                <Input
                  value={form.issuer}
                  onChange={(e) => set({ issuer: e.target.value })}
                  placeholder="https://…"
                  required
                />
              </Field>
            )}
            {ci && (
              <>
                <Field
                  label={form.platform === 'github' ? 'Repository' : 'Project'}
                  required
                  error={errors.subject}
                  hint="Its full name, exactly as written there."
                >
                  <Input
                    value={form.project}
                    onChange={(e) => set({ project: e.target.value })}
                    placeholder="acme/shop"
                    required
                  />
                </Field>
                <Field
                  label="Only this branch"
                  hint="Empty: every branch, so everyone who may push to the project can use this service."
                >
                  <Input value={form.branch} onChange={(e) => set({ branch: e.target.value })} placeholder="main" />
                </Field>
                <Field label="Only this environment">
                  <Input
                    value={form.environment}
                    onChange={(e) => set({ environment: e.target.value })}
                    placeholder="production"
                  />
                </Field>
              </>
            )}
            {form.platform === 'kubernetes' && (
              <>
                <Field label="Namespace" required error={errors.subject}>
                  <Input value={form.namespace} onChange={(e) => set({ namespace: e.target.value })} required />
                </Field>
                <Field label="Service account" required>
                  <Input value={form.account} onChange={(e) => set({ account: e.target.value })} required />
                </Field>
              </>
            )}
            {form.platform === 'other' && (
              <Field label="Subject" required error={errors.subject} hint="As in its tokens (sub), exactly.">
                <Input value={form.subject} onChange={(e) => set({ subject: e.target.value })} required />
              </Field>
            )}
            {form.platform !== 'github' && (
              <Field
                label="Public keys"
                error={errors.keys}
                hint={
                  form.platform === 'gitlab'
                    ? "Only if DNB can't reach your GitLab: what https://<your GitLab>/oauth/discovery/keys shows."
                    : "Needed if DNB can't reach the issuer. For Kubernetes: kubectl get --raw /openid/v1/jwks"
                }
              >
                <Textarea
                  value={form.keys}
                  onChange={(e) => set({ keys: e.target.value })}
                  rows={3}
                  className="font-mono"
                  placeholder={'{"keys":[…]}'}
                />
              </Field>
            )}
          </form>
        )}
      </Modal>
      <Modal
        open={!!made}
        onClose={() => setMade(null)}
        title="Ready to use"
        description="None of this is secret."
        footer={<Button onClick={() => setMade(null)}>Done</Button>}
      >
        {made && (
          <div className="space-y-3">
            <CodeBlock label="Client ID" code={made.clientId} />
            <CodeBlock label="Audience the token must be made for" code={made.audience} />
            <CodeBlock
              label="In the job"
              wrap
              code={`dnb connect <app> --url ${made.audience} --service ${made.clientId} -- <command>`}
            />
            <Notice>
              The guide “Services and CI jobs” (docs/guides/services.md) shows a whole example for each platform.
            </Notice>
          </div>
        )}
      </Modal>
    </div>
  );
}
