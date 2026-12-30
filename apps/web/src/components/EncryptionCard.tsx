import { useState } from 'react';
import { KeyRound } from 'lucide-react';
import { http } from '../lib/api';
import { useSession } from '../lib/session';
import { useApiQuery } from '../lib/hooks';
import { formatDateTime, timeAgo } from '../lib/format';
import { Button, Card, CardBody, CardHeader, ConfirmDialog, useToast } from './ui';
import { ErrorBanner, KeyValue } from './common';

/** Tenant view of envelope encryption: this organization's data key, its age, and rotation. */
export function EncryptionCard() {
  const { can } = useSession();
  const toast = useToast();
  const q = useApiQuery<{
    provider: string;
    activeVersion: number | null;
    activeSince: string | null;
    history: { version: number; status: string; created_at: string }[];
  }>('/api/settings/encryption');
  const [confirm, setConfirm] = useState(false);
  const d = q.data;
  return (
    <Card>
      <CardHeader
        title="Data encryption"
        description="Secrets (IdP client secrets, MFA seeds, app signing keys, integration secrets, the device CA key) are encrypted with your organization's own data key, which is itself protected by the platform's key-management service."
        actions={
          can('settings:write') && (
            <Button
              variant="secondary"
              size="sm"
              icon={<KeyRound className="h-4 w-4" aria-hidden />}
              onClick={() => setConfirm(true)}
            >
              Rotate key
            </Button>
          )
        }
      />
      <CardBody>
        {q.error ? <ErrorBanner error={q.error} onRetry={q.reload} /> : null}
        {d && (
          <KeyValue
            items={[
              ['Key version', d.activeVersion ? `v${d.activeVersion}` : 'created on first use'],
              ['In use since', d.activeSince ? `${formatDateTime(d.activeSince)} (${timeAgo(d.activeSince)})` : '—'],
              [
                'Protected by',
                d.provider === 'vault-transit'
                  ? 'HashiCorp Vault (Transit)'
                  : d.provider === 'aws-kms'
                    ? 'AWS KMS'
                    : d.provider === 'local'
                      ? 'Platform master key'
                      : d.provider,
              ],
              ['Previous versions', String(d.history.filter((h) => h.status !== 'active').length)],
            ]}
          />
        )}
      </CardBody>
      <ConfirmDialog
        open={confirm}
        onClose={() => setConfirm(false)}
        tone="primary"
        title="Rotate your data key?"
        confirmLabel="Rotate"
        description="A new key version is created and every secret is re-encrypted with it. The old key is destroyed once nothing uses it. Nothing else changes for your users."
        onConfirm={async () => {
          try {
            const r = await http.post<{ version: number; reencrypted: number; unreadable?: number }>(
              '/api/settings/encryption/rotate',
            );
            if (r.unreadable)
              toast.error(
                new Error(
                  `${r.reencrypted} others were re-encrypted. Re-enter the unreadable ones (for example a webhook or provider secret).`,
                ),
                `Now using key v${r.version}, but ${r.unreadable} secret${r.unreadable === 1 ? '' : 's'} could not be read`,
              );
            else toast.success(`Now using key v${r.version}`, `${r.reencrypted} secrets re-encrypted.`);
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
