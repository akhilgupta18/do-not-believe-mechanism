import { useEffect, useState, type ReactNode } from 'react';
import { isApiError } from '../../lib/api';
import { Modal } from './Modal';
import { Button } from './Button';
import { Field, Input, Textarea } from './Input';

export interface ConfirmDialogProps {
  open: boolean;
  onClose: () => void;
  onConfirm: (input: { text: string }) => Promise<unknown> | unknown;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  confirmLabel?: string;
  tone?: 'danger' | 'primary';
  /** Require typing this exact text to enable the confirm button (e.g. the app name). */
  /** What the decision needs is still being worked out: no confirming yet. */
  waiting?: boolean;
  requireText?: string;
  /** Ask for a free-text reason. */
  reasonLabel?: string;
  reasonPlaceholder?: string;
}

export function ConfirmDialog({
  open,
  onClose,
  onConfirm,
  title,
  description,
  children,
  confirmLabel = 'Confirm',
  tone = 'danger',
  waiting,
  requireText,
  reasonLabel,
  reasonPlaceholder,
}: ConfirmDialogProps) {
  const [text, setText] = useState('');
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) {
      setText('');
      setBusy(false);
    }
  }, [open]);
  const blocked = !!waiting || (requireText !== undefined && text !== requireText);
  const submit = async () => {
    if (blocked || busy) return; // Enter twice is one answer
    setBusy(true);
    try {
      await onConfirm({ text });
      onClose();
    } catch (e) {
      // The caller shows the error. Sent to a second administrator: asked again it would only replace the request.
      if (isApiError(e) && e.code === 'APPROVAL_REQUIRED') onClose();
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={title}
      description={description}
      size="sm"
      dismissible={!busy}
      footer={
        <>
          <Button variant="secondary" onClick={onClose} disabled={busy}>
            Cancel
          </Button>
          <Button variant={tone === 'danger' ? 'danger' : 'primary'} onClick={submit} loading={busy} disabled={blocked}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
        className="space-y-4"
      >
        {children}
        {requireText !== undefined && (
          <Field
            label={
              <>
                Type <span className="font-mono font-semibold">{requireText}</span> to confirm
              </>
            }
          >
            <Input
              value={text}
              onChange={(e) => setText(e.target.value)}
              autoComplete="off"
              data-autofocus
              spellCheck={false}
            />
          </Field>
        )}
        {reasonLabel && (
          <Field label={reasonLabel}>
            <Textarea
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder={reasonPlaceholder}
              maxLength={200}
              rows={3}
            />
          </Field>
        )}
        <button type="submit" hidden aria-hidden tabIndex={-1} />
      </form>
    </Modal>
  );
}
