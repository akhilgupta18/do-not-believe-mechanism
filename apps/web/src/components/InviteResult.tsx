import { SecretField } from './ui';
import { Notice } from './common';

export interface InviteResponse {
  inviteUrl: string;
  expiresInDays: number;
  note: string;
  emailed?: boolean;
  emailError?: string;
}

/** What happened to an invitation: emailed, or a link for the administrator to pass on. */
export function InviteResult({ email, result: r }: { email: string; result: InviteResponse }) {
  return (
    <div className="space-y-4">
      {r.emailError && (
        <Notice tone="danger" title="The email could not be sent">
          {r.emailError}
        </Notice>
      )}
      <Notice tone="success" title={r.emailed ? `Invitation emailed to ${email}` : `Send this link to ${email}`}>
        {r.note} It expires in {r.expiresInDays} days.
      </Notice>
      <SecretField value={r.inviteUrl} label="Invitation link" />
      {!r.emailed && !r.emailError && (
        <p className="text-xs text-slate-500">
          To have invitations emailed, set up your mail server under Settings → Email.
        </p>
      )}
    </div>
  );
}
