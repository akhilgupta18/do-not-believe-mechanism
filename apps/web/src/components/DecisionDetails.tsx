import { localizeUtcTimes } from '../lib/format';
import { CheckCircle2, Wrench, XCircle } from 'lucide-react';
import type { ReactNode } from 'react';

/** Plain-language "why" + "what you can do" lists for an access decision. */
export function DecisionDetails({
  reasons,
  remediation,
  cta,
}: {
  reasons: string[];
  remediation: string[];
  cta?: ReactNode;
}) {
  return (
    <div className="space-y-4">
      {reasons.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">Why</h4>
          <ul className="mt-2 space-y-1.5" aria-label="Reasons">
            {reasons.map((r, i) => (
              <li key={i} className="flex items-start gap-2 text-sm text-slate-700 dark:text-slate-300">
                <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-rose-500" aria-hidden />
                {localizeUtcTimes(r)}
              </li>
            ))}
          </ul>
        </div>
      )}
      {remediation.length > 0 && (
        <div>
          <h4 className="text-sm font-semibold text-slate-900 dark:text-slate-100">How to fix</h4>
          <ul className="mt-2 space-y-1.5" aria-label="How to fix">
            {remediation.map((r, i) => (
              <li key={i} className="flex items-start gap-2 text-sm text-slate-700 dark:text-slate-300">
                <Wrench className="mt-0.5 h-4 w-4 shrink-0 text-indigo-500" aria-hidden />
                {localizeUtcTimes(r)}
              </li>
            ))}
          </ul>
        </div>
      )}
      {cta && <div className="flex flex-wrap gap-2 pt-1">{cta}</div>}
    </div>
  );
}

export function CheckLine({
  passed,
  title,
  message,
  remediation,
  severity,
}: {
  passed: boolean;
  title: string;
  message: string;
  remediation?: string;
  severity?: string;
}) {
  return (
    <li className="flex items-start gap-3 py-3">
      {passed ? (
        <CheckCircle2 className="mt-0.5 h-5 w-5 shrink-0 text-emerald-600" aria-hidden />
      ) : (
        <XCircle
          className={`mt-0.5 h-5 w-5 shrink-0 ${severity === 'advisory' ? 'text-amber-500' : 'text-rose-600'}`}
          aria-hidden
        />
      )}
      <div className="min-w-0 flex-1">
        <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
          {title} <span className="sr-only">{passed ? 'passed' : 'failed'}</span>
          <span
            className={`ml-2 text-xs font-semibold ${passed ? 'text-emerald-700 dark:text-emerald-400' : severity === 'advisory' ? 'text-amber-700 dark:text-amber-400' : 'text-rose-700 dark:text-rose-400'}`}
            aria-hidden
          >
            {passed ? 'Pass' : severity === 'advisory' ? 'Warning' : 'Fail'}
          </span>
        </p>
        <p className="text-sm text-slate-600 dark:text-slate-400">{message}</p>
        {!passed && remediation && (
          <p className="mt-1 text-sm text-indigo-700 dark:text-indigo-300">How to fix: {remediation}</p>
        )}
      </div>
    </li>
  );
}
