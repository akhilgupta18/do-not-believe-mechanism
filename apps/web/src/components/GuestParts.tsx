import { Button, Modal, SecretField } from './ui';

/** What the console (Guests) and the portal (guests I vouch for) share. */
export interface Guest {
  id: string;
  seen?: string;
  email: string;
  display_name: string;
  status: 'invited' | 'active' | 'disabled';
  company: string | null;
  sponsor_id: string;
  sponsor: string;
  confirmed_at: string | null;
  expires_at: string;
  restricted: boolean;
  invited: boolean;
  last_login_at: string | null;
  applications: { id: string; name: string }[];
}
export const guestState = (g: Guest): { label: string; tone: 'success' | 'warning' | 'neutral' } =>
  g.status === 'disabled' || Date.parse(g.expires_at) <= Date.now()
    ? { label: 'ended', tone: 'neutral' }
    : !g.confirmed_at
      ? { label: 'waiting for the sponsor', tone: 'warning' }
      : g.status === 'invited'
        ? { label: g.invited ? 'invited' : 'invitation expired', tone: 'warning' }
        : { label: 'active', tone: 'success' };

/** The link, once: email can fail, or land in spam. */
export function GuestLinkModal({
  link,
  onClose,
}: {
  link: { inviteUrl: string; emailed: boolean } | null;
  onClose: () => void;
}) {
  return (
    <Modal
      open={!!link}
      shownOnce
      onClose={onClose}
      title="Invitation link"
      description={
        link?.emailed
          ? "The invitation was emailed. If it doesn't arrive, send this link another way."
          : 'It could not be emailed. Send this link to the guest over a trusted channel.'
      }
      footer={<Button onClick={onClose}>Done</Button>}
    >
      {link && <SecretField value={link.inviteUrl} label="Link" />}
    </Modal>
  );
}
