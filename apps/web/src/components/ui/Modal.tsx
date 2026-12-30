import { useEffect, useId, useRef, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { X } from 'lucide-react';
import { cx } from './cx';

const FOCUSABLE =
  'a[href], button:not([disabled]), textarea:not([disabled]), input:not([disabled]):not([type="hidden"]), select:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** Open dialogs, the topmost last: only that one answers the keyboard, and the page scrolls again when none is left. */
const stack: { node: HTMLElement | null; opener: HTMLElement | null }[] = [];
let pageOverflow = '';

/** Traps Tab focus inside `ref`, closes on Escape and restores focus to the opener on unmount. */
export function useFocusTrap(open: boolean, ref: React.RefObject<HTMLElement | null>, onClose: () => void) {
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  // Remembered while rendering: an input with autoFocus takes the focus before the effect below runs.
  const opener = useRef<HTMLElement | null>(null);
  const wasOpen = useRef(false);
  if (open && !wasOpen.current) opener.current = document.activeElement as HTMLElement | null;
  wasOpen.current = open;
  useEffect(() => {
    if (!open) return;
    const prev = opener.current;
    const node = ref.current;
    const first = node?.querySelector<HTMLElement>('[data-autofocus]') ?? node?.querySelector<HTMLElement>(FOCUSABLE);
    if (!node?.contains(document.activeElement)) (first ?? node)?.focus(); // else: autoFocus already chose
    const me = { node, opener: prev };
    if (!stack.length) {
      pageOverflow = document.body.style.overflow;
      document.body.style.overflow = 'hidden';
    }
    stack.push(me);
    const onKey = (e: KeyboardEvent) => {
      if (stack.at(-1) !== me) return;
      if (e.key === 'Escape') {
        e.stopPropagation();
        closeRef.current();
        return;
      }
      if (e.key !== 'Tab' || !ref.current) return;
      const els = Array.from(ref.current.querySelectorAll<HTMLElement>(FOCUSABLE)).filter(
        (el) => el.offsetParent !== null || el === document.activeElement,
      );
      if (!els.length) {
        e.preventDefault();
        return;
      }
      const f = els[0]!;
      const l = els[els.length - 1]!;
      // After a click on text the dialog itself has the focus: the browser would go on behind it.
      if (!els.includes(document.activeElement as HTMLElement)) {
        e.preventDefault();
        (e.shiftKey ? l : f).focus();
        return;
      }
      if (e.shiftKey && document.activeElement === f) {
        e.preventDefault();
        l.focus();
      } else if (!e.shiftKey && document.activeElement === l) {
        e.preventDefault();
        f.focus();
      }
    };
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('keydown', onKey);
      const top = stack.at(-1) === me;
      stack.splice(stack.indexOf(me), 1);
      // A dialog opened from this one goes back to where this one came from: its own opener is gone with it.
      for (const d of stack) if (d.opener && node?.contains(d.opener)) d.opener = me.opener;
      if (!stack.length) document.body.style.overflow = pageOverflow;
      if (top) me.opener?.focus(); // under another dialog: the focus stays there
    };
  }, [open, ref]);
}

export interface ModalProps {
  open: boolean;
  onClose: () => void;
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  size?: 'sm' | 'md' | 'lg' | 'xl';
  /** Prevent closing by backdrop click (e.g. while a request is running). */
  dismissible?: boolean;
  /** Something shown only once: Escape or a click outside must not throw it away. The buttons still close it. */
  shownOnce?: boolean;
  /** Printing gives this dialog alone, on as few pages as it needs (index.css): otherwise browsers repeat it on every page of what lies beneath. */
  printable?: boolean;
}

const widths = { sm: 'max-w-md', md: 'max-w-lg', lg: 'max-w-2xl', xl: 'max-w-4xl' };

export function Modal({
  open,
  onClose,
  title,
  description,
  children,
  footer,
  size = 'md',
  dismissible = true,
  shownOnce = false,
  printable = false,
}: ModalProps) {
  const ref = useRef<HTMLDivElement>(null);
  const id = useId();
  useFocusTrap(open, ref, () => dismissible && !shownOnce && onClose());
  if (!open) return null;
  return createPortal(
    <div
      className={cx(
        'fixed inset-0 z-50 flex items-end justify-center p-0 sm:items-center sm:p-4',
        printable && 'print-sheet',
      )}
    >
      <div
        className="absolute inset-0 animate-fade-in bg-slate-900/50 backdrop-blur-[2px]"
        aria-hidden
        onClick={() => dismissible && !shownOnce && onClose()}
      />
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-labelledby={`${id}-t`}
        aria-describedby={description ? `${id}-d` : undefined}
        tabIndex={-1}
        className={cx(
          'relative flex max-h-[92vh] w-full animate-pop-in flex-col rounded-t-2xl bg-white shadow-xl ring-1 ring-slate-900/5 dark:bg-slate-900 dark:ring-slate-700 sm:rounded-2xl',
          widths[size],
        )}
      >
        <div className="flex items-start justify-between gap-4 border-b border-slate-200 px-5 py-4 dark:border-slate-800">
          <div className="min-w-0">
            <h2 id={`${id}-t`} className="text-base font-semibold text-slate-900 dark:text-slate-50">
              {title}
            </h2>
            {description && (
              <p id={`${id}-d`} className="mt-1 text-sm text-slate-500 dark:text-slate-400">
                {description}
              </p>
            )}
          </div>
          <button
            type="button"
            onClick={() => dismissible && onClose()}
            disabled={!dismissible}
            aria-label="Close dialog"
            className="-mr-1 disabled:opacity-40 rounded-lg p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-800 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-5 w-5" aria-hidden />
          </button>
        </div>
        <div className="overflow-y-auto px-5 py-4">{children}</div>
        {footer && (
          <div className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-200 bg-slate-50/60 px-5 py-3 dark:border-slate-800 dark:bg-slate-900/60">
            {footer}
          </div>
        )}
      </div>
    </div>,
    document.body,
  );
}
