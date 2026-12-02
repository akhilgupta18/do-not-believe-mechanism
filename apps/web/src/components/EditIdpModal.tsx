import { useEffect, useState, type FormEvent } from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { http, isApiError } from '../lib/api';
import type { GroupRow, IdpRow } from '../lib/types';
import { Button, Checkbox, Field, Input, Modal, Select, Textarea, useToast } from './ui';
import { Notice } from './common';

interface Form {
  name: string; issuerUrl: string; clientId: string; clientSecret: string; scopes: string;
  samlSsoUrl: string; samlIdpEntityId: string; samlCert: string; trustEmail: boolean;
  claims: { email: string; name: string; groups: string; mfa: string };
  groupMappings: { claim: string; groupId: string }[];
}

const fromIdp = (r: IdpRow): Form => ({
  name: r.name, issuerUrl: r.issuer_url ?? '', clientId: r.client_id ?? '', clientSecret: '', scopes: r.scopes,
  samlSsoUrl: r.saml_sso_url ?? '', samlIdpEntityId: r.saml_idp_entity_id ?? '', samlCert: '', trustEmail: !!r.trust_email_for_linking,
  claims: { email: r.claim_mappings.email ?? 'email', name: r.claim_mappings.name ?? 'name', groups: r.claim_mappings.groups ?? 'groups', mfa: r.claim_mappings.mfa ?? 'amr' },
  groupMappings: r.group_mappings.map((m) => ({ ...m })),
});

/**
 * Edit an identity provider after creation. Changing WHO the provider is (issuer, client ID,
 * SAML endpoints or certificate) makes it untested again, so the API disables it until a new test login
 * succeeds; we say so before saving. Rotating the client secret does not.
 */
export function EditIdpModal({ idp, groups, open, onClose, onSaved }: { idp: IdpRow; groups: GroupRow[]; open: boolean; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const [f, setF] = useState<Form>(() => fromIdp(idp));
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (open) { setF(fromIdp(idp)); setErrors({}); } }, [open, idp]);
  const set = (p: Partial<Form>) => setF((x) => ({ ...x, ...p }));
  const orig = fromIdp(idp);

  const connectionChanged = f.issuerUrl.trim() !== orig.issuerUrl || f.clientId.trim() !== orig.clientId
    || f.samlSsoUrl.trim() !== orig.samlSsoUrl || f.samlIdpEntityId.trim() !== orig.samlIdpEntityId || f.samlCert.trim() !== '';
  const claimsChanged = JSON.stringify(f.claims) !== JSON.stringify(orig.claims);
  const mappings = f.groupMappings.filter((m) => m.claim.trim() && m.groupId);
  const mappingsChanged = JSON.stringify(mappings) !== JSON.stringify(orig.groupMappings);
  const dirty = connectionChanged || f.clientSecret !== '' || claimsChanged || mappingsChanged || f.name.trim() !== orig.name || f.scopes.trim() !== orig.scopes || f.trustEmail !== orig.trustEmail;

  const submit = async (ev: FormEvent) => {
    ev.preventDefault();
    const e: Record<string, string> = {};
    if (!f.name.trim()) e.name = 'Enter a name.';
    if (idp.kind === 'oidc') {
      if (!/^https?:\/\/\S+$/.test(f.issuerUrl.trim())) e.issuerUrl = 'Enter the issuer URL, e.g. https://login.example.com';
      if (!f.clientId.trim()) e.clientId = 'Enter the client ID.';
      if (!/\bopenid\b/.test(f.scopes)) e.scopes = 'Scopes must include "openid".';
    }
    if (idp.kind === 'saml') {
      if (!/^https?:\/\/\S+$/.test(f.samlSsoUrl.trim())) e.samlSsoUrl = 'Enter the IdP single sign-on URL.';
      if (f.samlCert.trim() && !/BEGIN CERTIFICATE/.test(f.samlCert)) e.samlCert = 'Paste a PEM certificate.';
    }
    for (const k of ['email', 'name', 'groups', 'mfa'] as const) if (!f.claims[k].trim()) e[`claimMappings.${k}`] = 'Required';
    setErrors(e);
    if (Object.keys(e).length || !dirty) return;
    const body: Record<string, unknown> = {};
    if (f.name.trim() !== orig.name) body.name = f.name.trim();
    if (f.issuerUrl.trim() !== orig.issuerUrl) body.issuerUrl = f.issuerUrl.trim();
    if (f.clientId.trim() !== orig.clientId) body.clientId = f.clientId.trim();
    if (f.clientSecret) body.clientSecret = f.clientSecret;
    if (f.scopes.trim() !== orig.scopes) body.scopes = f.scopes.trim();
    if (f.samlSsoUrl.trim() !== orig.samlSsoUrl) body.samlSsoUrl = f.samlSsoUrl.trim();
    if (f.samlIdpEntityId.trim() !== orig.samlIdpEntityId) body.samlIdpEntityId = f.samlIdpEntityId.trim();
    if (f.samlCert.trim()) body.samlCert = f.samlCert.trim();
    if (f.trustEmail !== orig.trustEmail) body.trustEmailForLinking = f.trustEmail;
    if (claimsChanged) body.claimMappings = Object.fromEntries(Object.entries(f.claims).map(([k, v]) => [k, v.trim()]));
    if (mappingsChanged) body.groupMappings = mappings.map((m) => ({ claim: m.claim.trim(), groupId: m.groupId }));
    setSaving(true);
    try {
      const r = await http.patch<{ retestRequired?: boolean; disabled?: boolean }>(`/api/identity-providers/${idp.id}`, body);
      toast.success('Identity provider updated', r.retestRequired ? `Run a test login${r.disabled ? ', then enable it again' : ''}.` : undefined);
      onSaved();
      onClose();
    } catch (err) {
      if (isApiError(err) && Object.keys(err.fields).length) setErrors(err.fields);
      else toast.error(err);
    } finally { setSaving(false); }
  };

  return (
    <Modal open={open} onClose={onClose} size="lg" title={`Edit ${idp.name}`} description="The client secret is write-only: leave it blank to keep the current one."
      footer={<>
        <Button variant="secondary" onClick={onClose}>Cancel</Button>
        <Button type="submit" form="edit-idp" loading={saving} disabled={!dirty} variant={connectionChanged && idp.enabled ? 'danger' : 'primary'}>
          {connectionChanged && idp.enabled ? 'Save and disable until re-tested' : 'Save changes'}
        </Button>
      </>}>
      <form id="edit-idp" onSubmit={submit} className="space-y-5" noValidate>
        <Field label="Display name" required hint="Shown on the sign-in page." error={errors.name}><Input value={f.name} onChange={(e) => set({ name: e.target.value })} maxLength={80} /></Field>

        {idp.kind === 'oidc' && (
          <fieldset className="space-y-4">
            <legend className="text-sm font-semibold text-slate-900 dark:text-slate-100">Connection</legend>
            <Field label="Issuer URL" required error={errors.issuerUrl}><Input value={f.issuerUrl} onChange={(e) => set({ issuerUrl: e.target.value })} placeholder="https://login.example.com" /></Field>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="Client ID" required error={errors.clientId}><Input value={f.clientId} onChange={(e) => set({ clientId: e.target.value })} autoComplete="off" /></Field>
              <Field label="Client secret" hint={idp.has_client_secret ? 'A secret is set. Enter a new one to rotate it (the provider stays enabled).' : 'Not set.'} error={errors.clientSecret}>
                <Input type="password" value={f.clientSecret} onChange={(e) => set({ clientSecret: e.target.value })} autoComplete="new-password" placeholder={idp.has_client_secret ? '••••••••  (unchanged)' : ''} />
              </Field>
            </div>
            <Field label="Scopes" hint="Space-separated. Must include openid." error={errors.scopes}><Input value={f.scopes} onChange={(e) => set({ scopes: e.target.value })} /></Field>
            {connectionChanged && (
              <Notice tone="warning" title="This needs a new test login">
                Changing the issuer or client ID means the configuration is untested. {idp.enabled ? 'The provider will be disabled when you save, so people cannot sign in with it' : 'You will be able to enable it'} until a test login succeeds.
              </Notice>
            )}
          </fieldset>
        )}

        {idp.kind === 'saml' && (
          <fieldset className="space-y-4">
            <legend className="text-sm font-semibold text-slate-900 dark:text-slate-100">SAML connection</legend>
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label="IdP SSO URL" required error={errors.samlSsoUrl}><Input value={f.samlSsoUrl} onChange={(e) => set({ samlSsoUrl: e.target.value })} /></Field>
              <Field label="IdP entity ID" error={errors.samlIdpEntityId}><Input value={f.samlIdpEntityId} onChange={(e) => set({ samlIdpEntityId: e.target.value })} /></Field>
            </div>
            <Field label="New signing certificate" hint="Leave blank to keep the current one. Paste old + new certificates together during a rotation." error={errors.samlCert}>
              <Textarea rows={4} value={f.samlCert} onChange={(e) => set({ samlCert: e.target.value })} className="font-mono text-xs" placeholder="-----BEGIN CERTIFICATE-----" />
            </Field>
            <Checkbox checked={f.trustEmail} onChange={(v) => set({ trustEmail: v })} label="Link existing accounts by email" description="Only if your IdP controls users' email addresses. Administrator accounts are never linked automatically." />
            {connectionChanged && <Notice tone="warning" title="This needs a new test login">Changing the SSO URL, entity ID or certificate makes the configuration untested{idp.enabled ? '; the provider will be disabled until a test login succeeds' : ''}.</Notice>}
          </fieldset>
        )}

        <fieldset className="space-y-3">
          <legend className="text-sm font-semibold text-slate-900 dark:text-slate-100">{idp.kind === 'saml' ? 'Attribute mappings' : 'Claim mappings'}</legend>
          <div className="grid gap-4 sm:grid-cols-2">
            {([['email', 'Email'], ['name', 'Display name'], ['groups', 'Groups'], ['mfa', 'Authentication methods (amr)']] as const).map(([k, label]) => (
              <Field key={k} label={label} required error={errors[`claimMappings.${k}`]}>
                <Input value={f.claims[k]} onChange={(e) => set({ claims: { ...f.claims, [k]: e.target.value } })} className="font-mono" />
              </Field>
            ))}
          </div>
        </fieldset>

        <fieldset className="space-y-3">
          <legend className="text-sm font-semibold text-slate-900 dark:text-slate-100">Group mappings</legend>
          <p className="text-xs text-slate-500">When the IdP's groups claim contains a value, the user is placed in the chosen group at sign-in.</p>
          {f.groupMappings.map((m, i) => (
            <div key={i} className="flex items-end gap-2">
              <Field label={i === 0 ? 'IdP group value' : <span className="sr-only">IdP group value</span>} className="flex-1">
                <Input value={m.claim} onChange={(e) => set({ groupMappings: f.groupMappings.map((x, j) => (j === i ? { ...x, claim: e.target.value } : x)) })} placeholder="e.g. eng-team" className="font-mono" />
              </Field>
              <Field label={i === 0 ? 'Platform group' : <span className="sr-only">Platform group</span>} className="flex-1">
                <Select value={m.groupId} onChange={(e) => set({ groupMappings: f.groupMappings.map((x, j) => (j === i ? { ...x, groupId: e.target.value } : x)) })} placeholder="Choose a group"
                  options={groups.map((g) => ({ value: g.id, label: g.name }))} />
              </Field>
              <Button variant="ghost" aria-label={`Remove mapping ${i + 1}`} onClick={() => set({ groupMappings: f.groupMappings.filter((_, j) => j !== i) })} icon={<Trash2 className="h-4 w-4" aria-hidden />} />
            </div>
          ))}
          <Button variant="secondary" size="sm" onClick={() => set({ groupMappings: [...f.groupMappings, { claim: '', groupId: '' }] })} icon={<Plus className="h-4 w-4" aria-hidden />}>Add mapping</Button>
        </fieldset>
      </form>
    </Modal>
  );
}
