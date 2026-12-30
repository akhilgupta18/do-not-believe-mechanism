import { useState, type FormEvent } from 'react';
import { http, isApiError } from '../lib/api';
import { Button, Card, CardBody, CardHeader, Field, Input, useToast } from './ui';

/** Portal → Security: change your own password. Every other sign-in ends, so whoever knew the old one is out. */
export function PasswordCard({ onReauth }: { onReauth: () => void }) {
  const toast = useToast();
  const [f, setF] = useState({ current: '', next: '', confirm: '' });
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const errs: Record<string, string> = {};
    if (!f.current) errs.currentPassword = 'Enter your current password.';
    if (f.next.length < 12) errs.newPassword = 'Use at least 12 characters.';
    else if (f.next !== f.confirm) errs.confirm = 'Passwords do not match.';
    setErrors(errs);
    if (Object.keys(errs).length) return;
    setBusy(true);
    try {
      const r = await http.post<{ otherSessionsEnded: number }>('/api/auth/password', {
        currentPassword: f.current,
        newPassword: f.next,
      });
      setF({ current: '', next: '', confirm: '' });
      toast.success(
        'Password changed',
        r.otherSessionsEnded
          ? `You were signed out on ${r.otherSessionsEnded} other ${r.otherSessionsEnded === 1 ? 'browser' : 'browsers'}.`
          : undefined,
      );
    } catch (err) {
      if (isApiError(err) && err.code === 'REAUTH_REQUIRED') {
        onReauth();
        return;
      }
      if (isApiError(err) && Object.keys(err.fields).length) setErrors(err.fields);
      else toast.error(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card>
      <CardHeader
        title="Password"
        description="Changing it signs you out everywhere else. Change it at once if someone else might know it."
      />
      <CardBody>
        <form onSubmit={submit} className="grid max-w-xl gap-4" noValidate>
          <Field label="Current password" required error={errors.currentPassword}>
            <Input
              type="password"
              autoComplete="current-password"
              value={f.current}
              onChange={(e) => setF({ ...f, current: e.target.value })}
            />
          </Field>
          <Field
            label="New password"
            required
            hint="At least 12 characters. It must not contain the name part of your email address."
            error={errors.newPassword}
          >
            <Input
              type="password"
              autoComplete="new-password"
              value={f.next}
              onChange={(e) => setF({ ...f, next: e.target.value })}
            />
          </Field>
          <Field label="Confirm the new password" required error={errors.confirm}>
            <Input
              type="password"
              autoComplete="new-password"
              value={f.confirm}
              onChange={(e) => setF({ ...f, confirm: e.target.value })}
            />
          </Field>
          <div>
            <Button type="submit" loading={busy}>
              Change password
            </Button>
          </div>
        </form>
      </CardBody>
    </Card>
  );
}
