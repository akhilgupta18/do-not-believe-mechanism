import { useState, type ReactNode } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { ChevronDown, RefreshCw, Trash2 } from 'lucide-react';
import { http } from '../../lib/api';
import { useSession } from '../../lib/session';
import { useApiQuery, useDocumentTitle } from '../../lib/hooks';
import { postureCheckLabel } from '../../lib/labels';
import { formatDateTime, timeAgo } from '../../lib/format';
import type { DeviceDetail } from '../../lib/types';
import { Input } from '../../components/ui/Input';
import {
  Badge,
  Button,
  Card,
  CardBody,
  CardHeader,
  ConfirmDialog,
  Skeleton,
  Switch,
  useToast,
  cx,
} from '../../components/ui';
import { ErrorBanner, KeyValue, PageHeader, PostureBadge } from '../../components/common';
import { CheckLine } from '../../components/DecisionDetails';
import { NewStartupEntries } from '../../components/DetectionCards';

/** As its agent says; only the chip's own statement could prove it. */
const KEY_IS_IN = {
  file: 'In a file of the agent',
  tpm: 'In the TPM chip, says its agent',
  windows: 'With Windows, not exportable, says its agent',
  'secure-enclave': 'In the Secure Enclave, says its agent',
};

export default function DeviceDetailPage() {
  const { id = '' } = useParams();
  const { can } = useSession();
  const toast = useToast();
  const nav = useNavigate();
  const q = useApiQuery<DeviceDetail>(`/api/devices/${id}`);
  const [busy, setBusy] = useState<string | null>(null);
  const [revoking, setRevoking] = useState(false);
  const [openHist, setOpenHist] = useState<string | null>(null);
  const [mdmSerial, setMdmSerial] = useState<string | null>(null);
  const [confirmCert, setConfirmCert] = useState(false);
  const [losing, setLosing] = useState(false);
  const d = q.data;
  useDocumentTitle(d?.name ?? 'Device');
  const canWrite = can('devices:write');

  if (q.error && !d) return <ErrorBanner error={q.error} onRetry={q.reload} />;
  if (!d) return <Skeleton className="h-64" />;
  const latest = d.history[0];

  const setManaged = async (v: boolean) => {
    setBusy('managed');
    try {
      await http.patch(`/api/devices/${id}`, { managed: v });
      toast.success(v ? 'Marked as managed' : 'Marked as unmanaged', 'Posture was re-evaluated.');
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  const saveMdmSerial = async () => {
    setBusy('mdm-serial');
    try {
      const serial = (mdmSerial ?? '').trim();
      await http.patch(`/api/devices/${id}`, { mdmSerial: serial || null });
      if (serial) toast.success('MDM serial saved', 'Signals from your MDM for this serial now apply to this device.');
      else toast.success('MDM serial removed', 'Signals from your MDM no longer apply to this device.');
      setMdmSerial(null);
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  const revokeCert = async () => {
    setBusy('revoke-cert');
    try {
      await http.post(`/api/devices/${id}/revoke-certificate`);
      toast.success('Certificate revoked', 'The device must re-enroll before it is trusted again.');
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };
  const recheck = async () => {
    setBusy('recheck');
    try {
      const r = await http.post<{ status: string }>(`/api/devices/${id}/recheck`);
      toast.success('Posture re-evaluated', `Status: ${r.status}`);
      await q.reload();
    } catch (e) {
      toast.error(e);
    } finally {
      setBusy(null);
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        back={{ to: '/admin/devices', label: 'Devices' }}
        title={d.name}
        description={
          <>
            Owned by{' '}
            {d.user_id ? (
              <Link className="link" to={`/admin/users/${d.user_id}`}>
                {d.user_name}
              </Link>
            ) : (
              d.user_email
            )}
          </>
        }
        actions={
          canWrite && (
            <>
              {!d.lost_at && (
                <Button
                  variant="secondary"
                  onClick={recheck}
                  loading={busy === 'recheck'}
                  icon={<RefreshCw className="h-4 w-4" aria-hidden />}
                >
                  Re-check posture
                </Button>
              )}
              {!d.lost_at && (
                <Button variant="secondary" onClick={() => setLosing(true)}>
                  Report lost
                </Button>
              )}
              <Button
                variant="danger"
                onClick={() => setRevoking(true)}
                icon={<Trash2 className="h-4 w-4" aria-hidden />}
              >
                Revoke device
              </Button>
            </>
          )
        }
      />
      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <CardHeader title="Details" />
          <CardBody className="space-y-5">
            <KeyValue
              items={[
                [
                  'Posture',
                  d.lost_at ? (
                    <Badge key="p" tone="danger">
                      Lost or stolen since {formatDateTime(d.lost_at)}
                    </Badge>
                  ) : (
                    <PostureBadge key="p" status={d.posture_status} />
                  ),
                ],
                ['Operating system', `${d.os_type} ${d.os_version}`],
                ['Ownership', d.ownership],
                ['Disk encryption', d.disk_encrypted ? 'On' : 'Off'],
                ['EDR', d.edr_running ? 'Running' : 'Not running'],
                ['Firewall', d.firewall_enabled ? 'On' : 'Off'],
                ['Last check-in', `${timeAgo(d.last_checkin_at)}`],
                ['Registered', formatDateTime(d.created_at)],
              ]}
            />
            <div className="border-t border-slate-200 pt-4 dark:border-slate-800">
              <Switch
                checked={d.managed}
                onChange={setManaged}
                disabled={!canWrite || !!d.lost_at || busy === 'managed'}
                label="Managed by IT"
                description="MDM attestation. Turning this on records that IT manages this device; posture is re-evaluated immediately."
              />
            </div>
            <div className="space-y-2 border-t border-slate-200 pt-4 dark:border-slate-800">
              <label htmlFor="mdm-serial" className="text-sm font-medium text-slate-900 dark:text-slate-100">
                MDM serial number
              </label>
              <p className="text-xs text-slate-500">
                Compliance webhooks from your MDM match this device by this serial. Enter it from the MDM console, not
                from the device: serials the device reports are not trusted.
              </p>
              <div className="flex gap-2">
                <Input
                  id="mdm-serial"
                  value={mdmSerial ?? d.mdm_serial ?? ''}
                  onChange={(e) => setMdmSerial(e.target.value)}
                  disabled={!canWrite}
                  placeholder={d.serial_number ? `Device reports ${d.serial_number}` : 'e.g. C02XK1ABJG5H'}
                  maxLength={100}
                />
                <Button
                  variant="secondary"
                  onClick={saveMdmSerial}
                  disabled={!canWrite || mdmSerial === null || busy === 'mdm-serial'}
                >
                  Save
                </Button>
              </div>
            </div>
          </CardBody>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader
            title="Current checks"
            description={latest ? `Evaluated ${timeAgo(latest.created_at)}` : undefined}
          />
          <CardBody>
            {!latest?.checks?.length ? (
              <p className="text-sm text-slate-500">No checks recorded yet.</p>
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800">
                {[...latest.checks]
                  .sort((a, b) => Number(a.passed) - Number(b.passed))
                  .map((c) => (
                    <CheckLine
                      key={c.id}
                      passed={c.passed}
                      title={postureCheckLabel(c.id)}
                      message={c.message}
                      remediation={c.remediation}
                      severity={c.severity}
                    />
                  ))}
              </ul>
            )}
          </CardBody>
        </Card>
      </div>
      <NewStartupEntries
        deviceId={id}
        entries={d.health?.startupEntries?.added ?? []}
        more={d.health?.startupEntries?.more}
        canWrite={canWrite}
        onDone={q.reload}
      />
      <Card>
        <CardHeader title="Check history" description="The last 20 posture evaluations." />
        <ul className="divide-y divide-slate-100 dark:divide-slate-800">
          {d.history.map((h) => {
            const failed = h.checks.filter((c) => !c.passed);
            const open = openHist === h.id;
            return (
              <li key={h.id}>
                <button
                  type="button"
                  onClick={() => setOpenHist(open ? null : h.id)}
                  aria-expanded={open}
                  className="flex w-full items-center gap-3 px-5 py-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/40"
                >
                  <PostureBadge status={h.status} />
                  <span className="flex-1 text-sm">
                    {failed.length
                      ? `${failed.length} failing: ${failed.map((c) => postureCheckLabel(c.id)).join(', ')}`
                      : h.status === 'blocked'
                        ? 'Blocked (reported lost, or its credential was revoked)'
                        : 'All checks passed'}
                  </span>
                  <span className="text-xs text-slate-500">{formatDateTime(h.created_at)}</span>
                  <ChevronDown
                    className={cx('h-4 w-4 text-slate-400 transition-transform', open && 'rotate-180')}
                    aria-hidden
                  />
                </button>
                {open && (
                  <ul className="mx-5 mb-3 divide-y divide-slate-100 rounded-lg border border-slate-200 px-4 dark:divide-slate-800 dark:border-slate-800">
                    {h.checks.map((c) => (
                      <CheckLine
                        key={c.id}
                        passed={c.passed}
                        title={postureCheckLabel(c.id)}
                        message={c.message}
                        severity={c.severity}
                      />
                    ))}
                  </ul>
                )}
              </li>
            );
          })}
          {d.history.length === 0 && <li className="px-5 py-4 text-sm text-slate-500">No history yet.</li>}
        </ul>
      </Card>
      <Card>
        <CardHeader
          title="Device identity & management"
          description="Cryptographic identity from the platform device CA, and the verdict of your MDM if one is connected."
          actions={
            canWrite && d.cert_fingerprint ? (
              <Button
                size="sm"
                variant="secondary"
                loading={busy === 'revoke-cert'}
                onClick={() => setConfirmCert(true)}
              >
                Revoke certificate
              </Button>
            ) : undefined
          }
        />
        <CardBody>
          <KeyValue
            items={[
              [
                'Device certificate',
                d.cert_fingerprint ? (
                  new Date(d.cert_not_after ?? 0) > new Date() ? (
                    <Badge tone="success" dot>
                      Valid
                    </Badge>
                  ) : (
                    <Badge tone="danger" dot>
                      Expired
                    </Badge>
                  )
                ) : (
                  <Badge dot>Not enrolled</Badge>
                ),
              ],
              ...(d.cert_fingerprint
                ? ([
                    ['Key', KEY_IS_IN[d.key_store ?? 'file']],
                    ['Expires', d.cert_not_after ? formatDateTime(d.cert_not_after) : '—'],
                    ['Key last proved', d.cert_last_seen_at ? timeAgo(d.cert_last_seen_at) : 'Never'],
                    [
                      'Fingerprint (SHA-256)',
                      <span key="fp" className="break-all font-mono text-xs">
                        {d.cert_fingerprint}
                      </span>,
                    ],
                  ] as [string, ReactNode][])
                : []),
              [
                'MDM verdict',
                d.mdm_compliant == null ? (
                  'No MDM connected for this device'
                ) : d.mdm_compliant ? (
                  <Badge tone="success" dot>
                    Compliant
                  </Badge>
                ) : (
                  <Badge tone="danger" dot>
                    Non-compliant
                  </Badge>
                ),
              ],
              ...(d.mdm_source
                ? ([['Reported by', `${d.mdm_source}${d.mdm_updated_at ? ` · ${timeAgo(d.mdm_updated_at)}` : ''}`]] as [
                    string,
                    ReactNode,
                  ][])
                : []),
              ...(d.serial_number || d.hostname
                ? ([['Serial / hostname', `${d.serial_number ?? '—'} / ${d.hostname ?? '—'}`]] as [string, ReactNode][])
                : []),
            ]}
          />
        </CardBody>
      </Card>
      <ConfirmDialog
        open={confirmCert}
        onClose={() => setConfirmCert(false)}
        title="Revoke the device certificate?"
        confirmLabel="Revoke certificate"
        description="The certificate AND the device agent's credential are revoked, browsers bound to this device are unbound, and its app sessions end. The user must enroll the device again."
        onConfirm={async () => {
          await revokeCert();
        }}
      />
      <ConfirmDialog
        open={losing}
        onClose={() => setLosing(false)}
        title={`Report ${d.name} lost or stolen?`}
        confirmLabel="It's lost or stolen"
        description="It is blocked for good: its certificate, agent and browsers stop working, and its owner is signed out everywhere."
        onConfirm={async () => {
          try {
            await http.post(`/api/devices/${id}/report-lost`);
            toast.success('Device blocked');
            await q.reload();
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
      <ConfirmDialog
        open={revoking}
        onClose={() => setRevoking(false)}
        title={`Revoke ${d.name}?`}
        confirmLabel="Revoke device"
        description="The device credential stops working immediately and its active app sessions end. The user must register again."
        onConfirm={async () => {
          try {
            await http.del(`/api/devices/${id}`);
            toast.success('Device revoked');
            void nav('/admin/devices');
          } catch (e) {
            toast.error(e);
            throw e;
          }
        }}
      />
    </div>
  );
}
