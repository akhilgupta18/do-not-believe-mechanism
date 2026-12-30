import { useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { ChevronDown, LogOut } from 'lucide-react';
import { useSession } from '../lib/session';
import { ROLE_LABEL } from '../lib/labels';
import { Avatar } from '../components/common';
import { useToast } from '../components/ui';

export function UserMenu() {
  const { session, logout } = useSession();
  const nav = useNavigate();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const onDoc = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
        button.current?.focus();
      }
    };
    document.addEventListener('mousedown', onDoc);
    document.addEventListener('keydown', onKey);
    return () => {
      document.removeEventListener('mousedown', onDoc);
      document.removeEventListener('keydown', onKey);
    };
  }, [open]);
  const u = session?.user;
  if (!u) return null;
  const roles = u.roles.filter((r) => r !== 'user');
  return (
    <div className="relative" ref={ref}>
      <button
        ref={button}
        type="button"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
        aria-label={`Account menu, ${u.displayName}`}
        className="flex items-center gap-2 rounded-lg p-1 pr-2 hover:bg-slate-100 dark:hover:bg-slate-800"
      >
        <Avatar name={u.displayName} />
        <span className="hidden text-left md:block">
          <span className="block max-w-40 truncate text-sm font-medium leading-tight">{u.displayName}</span>
          <span className="block max-w-40 truncate text-xs leading-tight text-slate-500 dark:text-slate-400">
            {roles.map((r) => ROLE_LABEL[r] ?? r).join(', ') || 'User'}
          </span>
        </span>
        <ChevronDown className="h-4 w-4 text-slate-400" aria-hidden />
      </button>
      {open && (
        <div className="absolute right-0 z-40 mt-2 w-64 animate-pop-in rounded-xl border border-slate-200 bg-white p-1 shadow-lg dark:border-slate-700 dark:bg-slate-900">
          <div className="px-3 py-2">
            <p className="truncate text-sm font-medium">{u.displayName}</p>
            <p className="truncate text-xs text-slate-500 dark:text-slate-400">{u.email}</p>
          </div>
          <div className="my-1 h-px bg-slate-200 dark:bg-slate-800" />
          <button
            type="button"
            onClick={async () => {
              setOpen(false);
              try {
                await logout('/login');
                void nav('/login', { replace: true });
              } catch (e) {
                toast.error(e, 'You are still signed in');
              }
            }}
            className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-left text-sm text-slate-700 hover:bg-slate-100 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <LogOut className="h-4 w-4" aria-hidden /> Sign out
          </button>
        </div>
      )}
    </div>
  );
}
