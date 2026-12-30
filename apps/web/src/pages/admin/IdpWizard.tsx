import { useUnsavedWarning } from '../../lib/unsaved';
import { useEffect, useState, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowLeft, ArrowRight, CheckCircle2, ExternalLink, Plus, Trash2, XCircle } from 'lucide-react';
import { http, isApiError } from '../../lib/api';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import type { DiscoverResponse, GroupRow, IdpRow } from '../../lib/types';
import {
  Badge,
  Button,
  Card,
  CardBody,
  Checkbox,
  Field,
  Input,
  Select,
  SecretField,
  Stepper,
  Textarea,
  useToast,
  cx,
} from '../../components/ui';
import { ErrorBanner, KeyValue, Notice, PageHeader } from '../../components/common';
import { openPendingWindow } from '../../lib/popup';

const OIDC_STEPS = [
  'Choose type',
  'Issuer URL',
  'Client credentials',
  'Claim mappings',
  'Group mappings',
  'Save & test login',
  'Enable',
];
const SAML_STEPS = [
  'Choose type',
  'IdP details',
  'Service provider details',
  'Attribute mappings',
  'Group mappings',
  'Save & test login',
  'Enable',
];

interface Preset {
  id: string;
  name: string;
  kind: 'oidc' | 'saml';
  issuer: string;
  help: string;
  claims: { email: string; name: string; groups: string; mfa: string };
  groupsHint: string;
}
export const PRESETS: Preset[] = [
  {
    id: 'okta',
    name: 'Okta',
    kind: 'oidc',
    issuer: 'https://your-org.okta.com',
    help: 'Okta admin › Applications › Create App Integration › OIDC Web Application.',
    claims: { email: 'email', name: 'name', groups: 'groups', mfa: 'amr' },
    groupsHint: 'Add a "groups" claim to the authorization server (filter: Matches regex .*).',
  },
  {
    id: 'entra',
    name: 'Microsoft Entra ID',
    kind: 'oidc',
    issuer: 'https://login.microsoftonline.com/<tenant-id>/v2.0',
    help: 'Entra admin center › App registrations › New registration (Web platform).',
    claims: { email: 'email', name: 'name', groups: 'groups', mfa: 'amr' },
    groupsHint:
      'Also add the optional claims "email" and "amr" to the ID token there: without "amr" every sign-in counts as password only. Enable "groups" in Token configuration. Entra sends group object IDs — map those IDs below.',
  },
  {
    id: 'google',
    name: 'Google Workspace',
    kind: 'oidc',
    issuer: 'https://accounts.google.com',
    help: 'Google Cloud console › APIs & Services › Credentials › OAuth client ID (Web application).',
    claims: { email: 'email', name: 'name', groups: 'groups', mfa: 'amr' },
    groupsHint: "Google ID tokens don't include groups; manage group membership locally instead.",
  },
  {
    id: 'generic',
    name: 'Generic OIDC',
    kind: 'oidc',
    issuer: 'https://idp.example.com',
    help: 'Create a confidential web client with the authorization code flow and PKCE.',
    claims: { email: 'email', name: 'name', groups: 'groups', mfa: 'amr' },
    groupsHint: "Use whatever claim carries group names in your IdP's ID token.",
  },
  {
    id: 'saml',
    name: 'SAML 2.0',
    kind: 'saml',
    issuer: '',
    help: 'Any SAML 2.0 IdP: ADFS, Ping, OneLogin, Okta or Entra ID (SAML apps). Signed assertions required.',
    claims: { email: 'email', name: 'displayName', groups: 'groups', mfa: '' },
    groupsHint: 'Add a groups attribute statement to the SAML app in your IdP.',
  },
];

function Choice({
  selected,
  onSelect,
  children,
  name,
  value,
}: {
  selected: boolean;
  onSelect: () => void;
  children: ReactNode;
  name: string;
  value: string;
}) {
  return (
    <label
      className={cx(
        'flex cursor-pointer flex-col rounded-xl border p-4 focus-within:ring-2 focus-within:ring-indigo-500',
        selected
          ? 'border-indigo-600 bg-indigo-50/60 ring-1 ring-indigo-600 dark:border-indigo-400 dark:bg-indigo-500/10'
          : 'border-slate-200 hover:border-slate-300 dark:border-slate-700',
      )}
    >
      <input type="radio" name={name} value={value} checked={selected} onChange={onSelect} className="sr-only" />
      {children}
    </label>
  );
}

export default function IdpWizardPage() {
  useDocumentTitle('Add identity provider');
  const toast = useToast();
  const nav = useNavigate();
  const groups = useApiQuery<{ items: GroupRow[] }>('/api/groups');
  const [step, setStep] = useState(0);
  const [preset, setPreset] = useState<Preset | null>(null);
  const [name, setName] = useState('');
  const [issuer, setIssuer] = useState('');
  const [disco, setDisco] = useState<DiscoverResponse | null>(null);
  const [clientId, setClientId] = useState('');
  const [clientSecret, setClientSecret] = useState('');
  const [claims, setClaims] = useState({ email: 'email', name: 'name', groups: 'groups', mfa: 'amr' });
  const [mappings, setMappings] = useState<{ claim: string; groupId: string }[]>([]);
  const [metadata, setMetadata] = useState('');
  const [ssoUrl, setSsoUrl] = useState('');
  const [idpEntityId, setIdpEntityId] = useState('');
  const [cert, setCert] = useState('');
  useUnsavedWarning(!!(name || issuer || clientSecret || metadata) && step < 6);
  const [trustEmail, setTrustEmail] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [idpId, setIdpId] = useState<string | null>(null);
  /** Kind of the saved draft: an OIDC draft can't become a SAML one, so another type starts a new draft. */
  const [savedKind, setSavedKind] = useState<Preset['kind'] | null>(null);
  /** When the running test began, by the server's clock (the browser's may be wrong). */
  const [testStartedAt, setTestStartedAt] = useState<number | null>(null);
  const [lastResult, setLastResult] = useState<IdpRow['last_test_result']>(null);
  /** The settings last saved, and the ones the last test ran with: a result only counts while nothing was changed since. */
  const [savedBody, setSavedBody] = useState('');
  const [testedBody, setTestedBody] = useState('');
  const detail = useApiQuery<IdpRow & { acsUrl?: string; spEntityId?: string; spMetadataUrl?: string }>(
    idpId ? `/api/identity-providers/${idpId}` : null,
    undefined,
    { pollMs: testStartedAt ? 3000 : undefined },
  );
  const [enabled, setEnabled] = useState(false);

  const redirectUri = (disco?.ok ? disco.redirectUri : undefined) ?? detail.data?.redirectUri ?? '';
  useEffect(() => {
    const d = detail.data;
    if (!testStartedAt || !d?.last_test_at || !d.last_test_result || new Date(d.last_test_at).getTime() < testStartedAt)
      return;
    setLastResult(d.last_test_result);
    setTestStartedAt(null); // keep the result, stop polling
  }, [detail.data, testStartedAt]);

  const pick = (p: Preset) => {
    setPreset(p);
    setLastResult(null);
    setTestStartedAt(null);
    setName(p.kind === 'saml' ? 'SAML IdP' : p.name);
    setClaims(p.claims);
    setDisco(null);
  };

  const validate = (): boolean => {
    const e: Record<string, string> = {};
    if (step === 0 && !preset) e.type = 'Choose your identity provider.';
    if (step === 1 && preset?.kind === 'saml') {
      if (!name.trim()) e.name = 'Give this provider a name.';
      if (!/^https?:\/\/\S+$/.test(ssoUrl.trim())) e.samlSsoUrl = 'Enter the IdP single sign-on URL (https://…).';
      if (!/BEGIN CERTIFICATE|^[A-Za-z0-9+/=\s]{200,}$/.test(cert.trim()))
        e.samlCert = 'Paste the IdP signing certificate (PEM).';
    }
    if (step === 1 && preset?.kind === 'oidc') {
      if (!/^https?:\/\/\S+$/.test(issuer.trim())) e.issuerUrl = 'Enter the issuer URL, starting with https://';
      else if (!disco?.ok) e.issuerUrl = 'Click "Validate" to check the issuer before continuing.';
    }
    if (step === 2 && preset?.kind === 'oidc') {
      if (!name.trim()) e.name = 'Give this provider a name.';
      if (!clientId.trim()) e.clientId = 'Paste the client ID from your IdP.';
    }
    if (step === 3) for (const k of ['email'] as const) if (!claims[k].trim()) e[k] = 'Required.';
    if (step === 4)
      mappings.forEach((m, i) => {
        if (!m.claim.trim() || !m.groupId)
          e[`m${i}`] = 'Fill in both the IdP group value and the local group, or remove the row.';
      });
    setErrors(e);
    return Object.keys(e).length === 0;
  };
  const next = async () => {
    if (!validate()) return;
    setError(null);
    // SAML: save the draft after the IdP details so the SP entity ID / ACS URL can be shown.
    if (step === 1 && preset?.kind === 'saml') {
      setBusy('saml');
      const id = await save();
      setBusy(null);
      if (!id) return;
    }
    // Changed after the last save (Back, edit, Continue): save it, or enabling would turn on the older settings.
    if (step === 5 && JSON.stringify(body()) !== savedBody) {
      setBusy('saml');
      const id = await save();
      setBusy(null);
      if (!id) return;
    }
    setStep((s) => s + 1);
  };

  const discover = async () => {
    setBusy('disco');
    setDisco(null);
    setErrors({});
    try {
      setDisco(await http.post<DiscoverResponse>('/api/identity-providers/discover', { issuerUrl: issuer.trim() }));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  };

  const groupMappingsBody = () =>
    mappings.filter((m) => m.claim.trim() && m.groupId).map((m) => ({ claim: m.claim.trim(), groupId: m.groupId }));
  const body = () =>
    preset?.kind === 'saml'
      ? {
          name: name.trim(),
          kind: 'saml' as const,
          samlSsoUrl: ssoUrl.trim(),
          samlIdpEntityId: idpEntityId.trim() || undefined,
          samlCert: cert.trim(),
          trustEmailForLinking: trustEmail,
          claimMappings: { ...claims, mfa: claims.mfa.trim() || 'amr' },
          groupMappings: groupMappingsBody(),
        }
      : {
          name: name.trim(),
          kind: 'oidc' as const,
          issuerUrl: issuer.trim(),
          clientId: clientId.trim(),
          clientSecret: clientSecret || undefined,
          claimMappings: claims,
          groupMappings: groupMappingsBody(),
        };

  const save = async (): Promise<string | null> => {
    try {
      const b = body();
      if (idpId && savedKind === b.kind) {
        const { kind, ...patch } = b;
        // Emptied since the last save: left out, the server would keep the old value. (Only here: what was tested is compared by body().)
        await http.patch(
          `/api/identity-providers/${idpId}`,
          kind === 'saml'
            ? { ...patch, samlIdpEntityId: idpEntityId.trim() }
            : { ...patch, clientSecret: clientSecret || null },
        );
        setSavedBody(JSON.stringify(b));
        return idpId;
      }
      const r = await http.post<{ id: string }>('/api/identity-providers', b);
      const old = idpId;
      setIdpId(r.id);
      setSavedKind(b.kind);
      setSavedBody(JSON.stringify(b));
      // The type was changed after a first draft was saved: that draft (never enabled) is of no use any more.
      if (old)
        await http
          .del(`/api/identity-providers/${old}`)
          .catch((e) => toast.error(e, 'The earlier draft could not be removed'));
      return r.id;
    } catch (e) {
      setError(e);
      if (isApiError(e)) {
        setErrors(e.fields);
        const f = Object.keys(e.fields);
        if (f.some((k) => ['issuerUrl', 'samlSsoUrl', 'samlCert'].includes(k))) setStep(1);
        else if (f.includes('clientId')) setStep(2);
      }
      return null;
    }
  };

  const changedSinceTest = !!lastResult && JSON.stringify(body()) !== testedBody;
  const testResult = changedSinceTest ? null : lastResult;

  const [testLink, setTestLink] = useState<string | null>(null);
  const saveAndTest = async () => {
    const win = openPendingWindow(); // during the click, or the browser blocks it
    setBusy('test');
    setError(null);
    setTestLink(null);
    setLastResult(null);
    setTestStartedAt(null);
    const id = await save();
    if (id) {
      try {
        const r = await http.post<{ testUrl: string; startedAt: string }>(`/api/identity-providers/${id}/test`);
        setTestedBody(JSON.stringify(body()));
        setTestStartedAt(new Date(r.startedAt).getTime());
        if (win.go(r.testUrl))
          toast.success('Test login opened in a new window', 'Sign in there; the result appears here automatically.');
        else setTestLink(r.testUrl);
      } catch (e) {
        win.cancel();
        setError(e);
      }
    } else win.cancel();
    setBusy(null);
  };

  const readMetadata = async () => {
    setBusy('meta');
    setError(null);
    try {
      const r = await http.post<{ ssoUrl: string; entityId: string; cert: string }>(
        '/api/identity-providers/saml/parse-metadata',
        { xml: metadata },
      );
      setSsoUrl(r.ssoUrl);
      setIdpEntityId(r.entityId);
      setCert(r.cert);
      setErrors({});
      toast.success('Metadata read', 'SSO URL, entity ID and signing certificate were filled in.');
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  };

  const enable = async () => {
    setBusy('enable');
    setError(null);
    try {
      await http.patch(`/api/identity-providers/${idpId}`, { enabled: true });
      setEnabled(true);
      toast.success(`${name} enabled`, 'Its sign-in button now appears on the login page.');
    } catch (e) {
      setError(e);
    } finally {
      setBusy(null);
    }
  };

  const groupOpts = (groups.data?.items ?? []).map((g) => ({ value: g.id, label: g.name }));
  const saml = preset?.kind === 'saml';
  const STEPS = saml ? SAML_STEPS : OIDC_STEPS;

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/identity-providers', label: 'Identity providers' }}
        title="Connect an identity provider"
        description="Guided OIDC or SAML setup. The provider stays disabled until a test login succeeds."
      />
      <Stepper steps={STEPS} current={step} />
      <Card>
        <CardBody className="space-y-6">
          <div>
            <p className="text-xs font-semibold uppercase tracking-wide text-indigo-600 dark:text-indigo-400">
              Step {step + 1} of {STEPS.length}
            </p>
            <h2 className="mt-1 text-lg font-semibold">{STEPS[step]}</h2>
          </div>
          {error ? <ErrorBanner error={error} /> : null}

          {step === 0 && (
            <div className="space-y-2">
              <div
                className="grid gap-3 md:grid-cols-2 lg:grid-cols-3"
                role="radiogroup"
                aria-label="Identity provider type"
              >
                {PRESETS.map((p) => (
                  <Choice key={p.id} name="preset" value={p.id} selected={preset?.id === p.id} onSelect={() => pick(p)}>
                    <span className="flex items-center gap-2 font-semibold">
                      {p.name}
                      <Badge tone="accent">{p.kind === 'saml' ? 'SAML' : 'OIDC'}</Badge>
                    </span>
                    <span className="mt-1 text-sm text-slate-600 dark:text-slate-400">{p.help}</span>
                  </Choice>
                ))}
              </div>
              {errors.type && (
                <p role="alert" className="text-xs font-medium text-rose-600">
                  {errors.type}
                </p>
              )}
            </div>
          )}

          {step === 1 &&
            (saml ? (
              <div className="space-y-4">
                <Field
                  label="Display name"
                  required
                  error={errors.name}
                  hint='Shown on the login button, e.g. "Corporate SSO".'
                >
                  <Input value={name} onChange={(e) => setName(e.target.value)} />
                </Field>
                <Field
                  label="IdP metadata XML (optional)"
                  hint="Paste your IdP's federation metadata and we'll fill in the fields below."
                >
                  <Textarea
                    rows={5}
                    value={metadata}
                    onChange={(e) => setMetadata(e.target.value)}
                    className="font-mono text-xs"
                    spellCheck={false}
                  />
                </Field>
                <Button
                  variant="secondary"
                  onClick={readMetadata}
                  loading={busy === 'meta'}
                  disabled={metadata.trim().length < 50}
                >
                  Read metadata
                </Button>
                <div className="grid gap-4 md:grid-cols-2">
                  <Field label="IdP single sign-on URL" required error={errors.samlSsoUrl}>
                    <Input
                      value={ssoUrl}
                      onChange={(e) => setSsoUrl(e.target.value)}
                      placeholder="https://idp.example.com/sso/saml"
                      spellCheck={false}
                    />
                  </Field>
                  <Field
                    label="IdP entity ID (issuer)"
                    hint="Recommended: assertions from any other issuer are rejected."
                  >
                    <Input value={idpEntityId} onChange={(e) => setIdpEntityId(e.target.value)} spellCheck={false} />
                  </Field>
                </div>
                <Field
                  label="IdP signing certificate"
                  required
                  error={errors.samlCert}
                  hint="PEM. Several certificates (for rotation) may be pasted one after another."
                >
                  <Textarea
                    rows={6}
                    value={cert}
                    onChange={(e) => setCert(e.target.value)}
                    className="font-mono text-xs"
                    placeholder="-----BEGIN CERTIFICATE-----"
                    spellCheck={false}
                  />
                </Field>
              </div>
            ) : (
              <div className="space-y-4">
                <Field
                  label="Issuer URL"
                  required
                  error={errors.issuerUrl}
                  hint={`Format: ${preset?.issuer ?? 'https://idp.example.com'}`}
                >
                  <Input
                    value={issuer}
                    onChange={(e) => {
                      setIssuer(e.target.value);
                      setDisco(null);
                    }}
                    placeholder={preset?.issuer}
                    spellCheck={false}
                  />
                </Field>
                <Button variant="secondary" onClick={discover} loading={busy === 'disco'} disabled={!issuer.trim()}>
                  Validate
                </Button>
                {disco &&
                  (disco.ok ? (
                    <Notice
                      tone="success"
                      icon={<CheckCircle2 className="h-5 w-5" />}
                      title="Issuer validated — endpoints found"
                    >
                      <KeyValue
                        items={[
                          ['Issuer', disco.issuer],
                          ['Authorization', disco.authorizationEndpoint],
                          ['Token', disco.tokenEndpoint],
                          ['JWKS', disco.jwksUri],
                          ['Signing algorithms', disco.algorithms.join(', ') || '—'],
                        ]}
                      />
                    </Notice>
                  ) : (
                    <Notice tone="danger" icon={<XCircle className="h-5 w-5" />} title="Validation failed">
                      {disco.message}
                    </Notice>
                  ))}
              </div>
            ))}

          {step === 2 && saml && (
            <div className="space-y-4">
              <Notice title="Configure these in your IdP">
                Create a SAML application in your IdP with these values. Assertions must be signed.
              </Notice>
              <div className="space-y-3">
                <div>
                  <p className="mb-1 text-sm font-medium text-slate-500">ACS (Reply / single sign-on) URL</p>
                  <SecretField value={detail.data?.acsUrl ?? ''} label="ACS URL" />
                </div>
                <div>
                  <p className="mb-1 text-sm font-medium text-slate-500">SP entity ID (Audience)</p>
                  <SecretField value={detail.data?.spEntityId ?? ''} label="SP entity ID" />
                </div>
                <div>
                  <p className="mb-1 text-sm font-medium text-slate-500">SP metadata URL (if your IdP can import it)</p>
                  <SecretField value={detail.data?.spMetadataUrl ?? ''} label="SP metadata URL" />
                </div>
              </div>
              <Checkbox
                checked={trustEmail}
                onChange={setTrustEmail}
                label="Trust this provider's email addresses"
                description="SAML has no 'verified email' signal. Only enable this if your IdP controls users' email addresses. Without it, people who already have an account here are refused until they link it themselves under Security. Administrator accounts are never linked automatically."
              />
            </div>
          )}

          {step === 2 && !saml && (
            <div className="space-y-4">
              <Notice title="Register this redirect URI in your IdP">
                <p>
                  Copy it exactly — including the path — into your IdP application's allowed redirect/callback URLs.
                </p>
              </Notice>
              <SecretField value={redirectUri} label="Redirect URI" />
              <div className="grid gap-4 md:grid-cols-2">
                <Field label="Display name" required error={errors.name} hint='Shown on the login button, e.g. "Okta".'>
                  <Input value={name} onChange={(e) => setName(e.target.value)} />
                </Field>
                <Field label="Client ID" required error={errors.clientId}>
                  <Input
                    value={clientId}
                    onChange={(e) => setClientId(e.target.value)}
                    spellCheck={false}
                    autoComplete="off"
                  />
                </Field>
              </div>
              <Field
                label="Client secret"
                hint="Stored encrypted and never shown again. Leave blank for public clients using PKCE only."
                error={errors.clientSecret}
              >
                <Input
                  type="password"
                  value={clientSecret}
                  onChange={(e) => setClientSecret(e.target.value)}
                  autoComplete="new-password"
                />
              </Field>
            </div>
          )}

          {step === 3 && (
            <div className="space-y-4">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                {saml
                  ? 'Which SAML attributes carry each value? Use "nameID" to take the email from the NameID.'
                  : 'Which ID-token claims carry each attribute? The defaults work for most providers.'}
              </p>
              <div className="grid gap-4 md:grid-cols-2">
                <Field label="Email claim" required error={errors.email}>
                  <Input value={claims.email} onChange={(e) => setClaims({ ...claims, email: e.target.value })} />
                </Field>
                <Field label="Name claim">
                  <Input value={claims.name} onChange={(e) => setClaims({ ...claims, name: e.target.value })} />
                </Field>
                <Field label="Groups claim" hint={preset?.groupsHint}>
                  <Input value={claims.groups} onChange={(e) => setClaims({ ...claims, groups: e.target.value })} />
                </Field>
                <Field
                  label={saml ? 'Authentication methods attribute (optional)' : 'MFA claim'}
                  hint={
                    saml
                      ? 'Leave empty to use the AuthnContextClassRef. MFA needs a value such as MultiFactor or multipleauthn, or two kinds of factor (password and otp). A code or a key alone counts as one factor.'
                      : 'Usually "amr". MFA needs the value mfa, or two kinds of factor (pwd and otp). A code or a key alone counts as one factor.'
                  }
                >
                  <Input value={claims.mfa} onChange={(e) => setClaims({ ...claims, mfa: e.target.value })} />
                </Field>
              </div>
            </div>
          )}

          {step === 4 && (
            <div className="space-y-4">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Map values in the <code className="font-mono">{claims.groups || 'groups'}</code> claim to local groups.
                Membership is synced at each sign-in.
              </p>
              {mappings.length === 0 && (
                <p className="text-sm text-slate-500">No mappings yet. You can skip this and manage groups locally.</p>
              )}
              {mappings.map((m, i) => (
                <div key={i} className="grid gap-2 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                  <Field label={`IdP group value ${i + 1}`} error={errors[`m${i}`]}>
                    <Input
                      value={m.claim}
                      onChange={(e) =>
                        setMappings(mappings.map((x, j) => (j === i ? { ...x, claim: e.target.value } : x)))
                      }
                      placeholder="eng-team"
                    />
                  </Field>
                  <Field label={`Local group ${i + 1}`}>
                    <Select
                      value={m.groupId}
                      onChange={(e) =>
                        setMappings(mappings.map((x, j) => (j === i ? { ...x, groupId: e.target.value } : x)))
                      }
                      placeholder="Choose…"
                      options={groupOpts}
                    />
                  </Field>
                  <Button
                    variant="ghost"
                    onClick={() => setMappings(mappings.filter((_, j) => j !== i))}
                    aria-label={`Remove mapping ${i + 1}`}
                    icon={<Trash2 className="h-4 w-4" aria-hidden />}
                  />
                </div>
              ))}
              <Button
                variant="secondary"
                onClick={() => setMappings([...mappings, { claim: '', groupId: '' }])}
                icon={<Plus className="h-4 w-4" aria-hidden />}
              >
                Add mapping
              </Button>
            </div>
          )}

          {step === 5 && (
            <div className="space-y-4">
              <p className="text-sm text-slate-600 dark:text-slate-400">
                We'll save the configuration (disabled) and open a test login in a new window. Sign in with a test
                account; no session is created.
              </p>
              <Button
                onClick={saveAndTest}
                loading={busy === 'test'}
                icon={<ExternalLink className="h-4 w-4" aria-hidden />}
              >
                {idpId ? 'Save & run test again' : 'Save & test login'}
              </Button>
              {testLink && (
                <Notice tone="warning" title="Your browser blocked the test window">
                  <a href={testLink} target="_blank" rel="noopener noreferrer" className="font-medium underline">
                    Open the test login
                  </a>
                  , then come back here.
                </Notice>
              )}
              {testStartedAt && !testResult && (
                <p className="text-sm text-slate-500" role="status">
                  Waiting for the test login to finish…
                </p>
              )}
              {changedSinceTest && (
                <Notice tone="warning" title="Settings changed since the last test">
                  Run the test login again to check them.
                </Notice>
              )}
              {testResult &&
                (testResult.ok ? (
                  <Notice tone="success" title="Test login succeeded">
                    Signed in as <strong>{String(testResult.email ?? '')}</strong>
                    {testResult.groups?.length ? <> with groups {testResult.groups.join(', ')}</> : null}. Mapped local
                    groups: {testResult.mappedGroups?.length ?? 0}.
                  </Notice>
                ) : (
                  <Notice tone="danger" title="Test login failed">
                    {testResult.error ?? 'Unknown error'} — check{' '}
                    {saml
                      ? 'the ACS URL, entity ID, signing certificate and attribute mappings'
                      : 'the redirect URI, client credentials and claim mappings'}
                    , then try again.
                  </Notice>
                ))}
              {testResult?.ok && testResult.note && (
                <Notice tone="warning" title="First sign-ins will be refused">
                  {testResult.note}
                </Notice>
              )}
            </div>
          )}

          {step === 6 && (
            <div className="space-y-4">
              {enabled ? (
                <Notice tone="success" icon={<CheckCircle2 className="h-5 w-5" />} title={`${name} is live`}>
                  People can now choose "Continue with {name}" on the sign-in page.
                  {testResult?.note && (
                    <>
                      {' '}
                      <strong>But first sign-ins are still refused.</strong> {testResult.note}
                    </>
                  )}
                </Notice>
              ) : (
                <>
                  <p className="text-sm text-slate-600 dark:text-slate-400">
                    Enabling adds a "Continue with {name}" button to the sign-in page. The API only allows this after a
                    successful test login.
                  </p>
                  <Button onClick={enable} loading={busy === 'enable'} disabled={!idpId}>
                    Enable {name}
                  </Button>
                </>
              )}
            </div>
          )}

          {
            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-5 dark:border-slate-800">
              <Button
                variant="ghost"
                onClick={() => {
                  setErrors({});
                  setStep((s) => Math.max(0, s - 1));
                }}
                disabled={step === 0 || enabled}
                icon={<ArrowLeft className="h-4 w-4" aria-hidden />}
              >
                Back
              </Button>
              {step < STEPS.length - 1 ? (
                <Button onClick={() => void next()} loading={busy === 'saml'} disabled={step === 5 && !idpId}>
                  {step === 5 && !testResult?.ok ? 'Continue without a passing test' : 'Continue'}{' '}
                  <ArrowRight className="h-4 w-4" aria-hidden />
                </Button>
              ) : (
                <Button
                  variant="secondary"
                  onClick={() => nav(idpId ? `/admin/identity-providers/${idpId}` : '/admin/identity-providers')}
                >
                  Finish
                </Button>
              )}
            </div>
          }
        </CardBody>
      </Card>
    </div>
  );
}
