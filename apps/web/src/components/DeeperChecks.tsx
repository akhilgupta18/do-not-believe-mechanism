import type { ReactNode } from 'react';
import { useEffect, useState } from 'react';
import { SOFTWARE_NAME, type CheckLevel, type DeeperCheck, type DeeperProfile } from '@dnb/policy';
import { Checkbox, Field, Input, Select } from './ui';

export const DEEPER_TEXT: Record<DeeperCheck, { label: string; about: string }> = {
  securityUpdates: { label: 'Security updates installed', about: 'How many security fixes are waiting.' },
  restart: { label: 'Restarted after updates', about: 'Some fixes only work after a restart.' },
  screenLock: { label: 'Screen locks by itself', about: 'The screen lock is on, and starts soon enough.' },
  localAdmins: {
    label: 'Only approved administrators',
    about: 'Accounts on the computer with administrator rights. Their names are sent to DNB.',
  },
  appProtection: { label: 'Application protection on', about: 'AppArmor or SELinux, enforcing.' },
  secureBoot: { label: 'Secure Boot on', about: 'The computer starts only signed software.' },
  requiredSoftware: {
    label: 'Required software installed',
    about: 'Programs every computer must have. Only these names are looked up.',
  },
  forbiddenSoftware: {
    label: 'No forbidden software',
    about: 'Programs nobody may have, also when they just run without being installed.',
  },
  knownBadFiles: {
    label: 'No known-bad files',
    about: 'Looks for the files on your list (below) where programs run from and where downloads land.',
  },
  startupEntries: {
    label: 'No new startup entries',
    about: "Warns when something newly starts by itself, until you approve it on the device's page.",
  },
};
const LEVELS: { value: CheckLevel; label: string }[] = [
  { value: 'off', label: 'Off' },
  { value: 'warn', label: 'Warn' },
  { value: 'block', label: 'Block' },
];
const OS = [
  ['linux', 'Linux'],
  ['macos', 'macOS'],
  ['windows', 'Windows'],
] as const;
/** Separated by commas only: a group from a directory can be called "%domain admins". */
const list = (v: string) => [
  ...new Set(
    v
      .split(/[,;\n]+/)
      .map((x) => x.trim())
      .filter(Boolean),
  ),
];

/** One line per change, for "Review & save". */
export function deeperChanges(now: DeeperProfile, was: DeeperProfile): string[] {
  const out: string[] = [];
  const L = (l: CheckLevel) => LEVELS.find((x) => x.value === l)!.label.toLowerCase();
  for (const k of Object.keys(DEEPER_TEXT) as DeeperCheck[])
    if (now[k].level !== was[k].level) out.push(`${DEEPER_TEXT[k].label}: ${L(was[k].level)} → ${L(now[k].level)}`);
  if (now.securityUpdates.graceDays !== was.securityUpdates.graceDays)
    out.push(`Security updates may wait: ${was.securityUpdates.graceDays} → ${now.securityUpdates.graceDays} days`);
  if (now.restart.graceDays !== was.restart.graceDays)
    out.push(`A restart may wait: ${was.restart.graceDays} → ${now.restart.graceDays} days`);
  if (now.screenLock.maxMinutes !== was.screenLock.maxMinutes)
    out.push(`Screen lock at most after: ${was.screenLock.maxMinutes} → ${now.screenLock.maxMinutes} minutes`);
  if (now.localAdmins.allowed.join() !== was.localAdmins.allowed.join())
    out.push(`Approved administrators: ${now.localAdmins.allowed.join(', ') || 'none'}`);
  if (now.requiredSoftware.names.join() !== was.requiredSoftware.names.join())
    out.push(`Required software: ${now.requiredSoftware.names.join(', ') || 'none'}`);
  if (now.forbiddenSoftware.names.join() !== was.forbiddenSoftware.names.join())
    out.push(`Forbidden software: ${now.forbiddenSoftware.names.join(', ') || 'none'}`);
  if (now.os.join() !== was.os.join())
    out.push(
      `Deeper checks apply to: ${
        OS.filter(([k]) => now.os.includes(k))
          .map(([, l]) => l)
          .join(', ') || 'no computers'
      }`,
    );
  return out;
}
/**
 * What is saved: a check that is off keeps its last saved limits and names. Half-typed ones would otherwise be refused
 * without their field being on screen.
 */
export function deeperToSave(now: DeeperProfile, was: DeeperProfile): DeeperProfile {
  const out = { ...now };
  for (const k of Object.keys(DEEPER_TEXT) as DeeperCheck[])
    if (now[k].level === 'off') Object.assign(out, { [k]: { ...was[k], level: 'off' } });
  return out;
}
/** Only checks that are on: the fields of the others are not shown, so nobody could see or fix an error there. */
export function deeperErrors(p: DeeperProfile): Record<string, string> {
  const on = (k: DeeperCheck) => p[k].level !== 'off';
  const e: Record<string, string> = {};
  const whole = (n: number, min: number, max: number) => Number.isInteger(n) && n >= min && n <= max;
  if (on('securityUpdates') && !whole(p.securityUpdates.graceDays, 0, 90)) e.updatesGrace = 'Whole days from 0 to 90.';
  if (on('restart') && !whole(p.restart.graceDays, 0, 90)) e.restartGrace = 'Whole days from 0 to 90.';
  if (on('screenLock') && !whole(p.screenLock.maxMinutes, 1, 240)) e.lockMinutes = 'Whole minutes from 1 to 240.';
  if (on('localAdmins') && (p.localAdmins.allowed.length > 100 || p.localAdmins.allowed.some((x) => x.length > 64)))
    e.allowed = 'At most 100 names of up to 64 characters.';
  for (const k of ['requiredSoftware', 'forbiddenSoftware'] as const) {
    const { names } = p[k];
    if (!on(k)) continue;
    const bad = names.find((n) => !SOFTWARE_NAME.test(n));
    if (bad)
      e[k] =
        `“${bad.slice(0, 40)}” can't be used: at least 3 letters or digits, no spaces. * stands for any characters.`;
    else if (names.length > 50) e[k] = 'At most 50 names.';
    else if (!names.length) e[k] = 'Add at least one name, or switch the check off.';
  }
  const both = p.forbiddenSoftware.names.find((n) =>
    p.requiredSoftware.names.some((r) => r.toLowerCase() === n.toLowerCase()),
  );
  if (both && on('requiredSoftware') && on('forbiddenSoftware')) e.forbiddenSoftware = `“${both}” is also required.`;
  return e;
}

/** A list typed as text. The text is kept as typed ("a, " must not lose its comma) until the list changes elsewhere. */
function ListInput({
  names,
  onNames,
  ...rest
}: {
  names: string[];
  onNames: (n: string[]) => void;
  disabled?: boolean;
  placeholder?: string;
  id?: string;
  invalid?: boolean;
  'aria-describedby'?: string;
  required?: boolean;
}) {
  const [text, setText] = useState(names.join(', '));
  useEffect(() => {
    setText((t) => (list(t).join() === names.join() ? t : names.join(', ')));
  }, [names]);
  return (
    <Input
      {...rest}
      value={text}
      onChange={(e) => {
        setText(e.target.value);
        onNames(list(e.target.value));
      }}
    />
  );
}

/** Settings → Device posture: checks the agent runs only when they are switched on here. */
export function DeeperChecks({
  value,
  onChange,
  disabled,
  errors,
}: {
  value: DeeperProfile;
  onChange: (p: DeeperProfile) => void;
  disabled: boolean;
  errors: Record<string, string>;
}) {
  const set = <K extends DeeperCheck>(k: K, patch: Partial<DeeperProfile[K]>) =>
    onChange({ ...value, [k]: { ...value[k], ...patch } });
  const on = (k: DeeperCheck) => value[k].level !== 'off';
  const extra: Partial<Record<DeeperCheck, ReactNode>> = {
    securityUpdates: (
      <Field label="May wait (days)" error={errors.updatesGrace}>
        <Input
          type="number"
          min={0}
          max={90}
          disabled={disabled}
          value={value.securityUpdates.graceDays}
          onChange={(e) => set('securityUpdates', { graceDays: Number(e.target.value) })}
        />
      </Field>
    ),
    restart: (
      <Field label="Restart may wait (days)" error={errors.restartGrace}>
        <Input
          type="number"
          min={0}
          max={90}
          disabled={disabled}
          value={value.restart.graceDays}
          onChange={(e) => set('restart', { graceDays: Number(e.target.value) })}
        />
      </Field>
    ),
    screenLock: (
      <Field label="Locks at most after (minutes)" error={errors.lockMinutes}>
        <Input
          type="number"
          min={1}
          max={240}
          disabled={disabled}
          value={value.screenLock.maxMinutes}
          onChange={(e) => set('screenLock', { maxMinutes: Number(e.target.value) })}
        />
      </Field>
    ),
    localAdmins: (
      <Field
        label="Approved accounts"
        hint="Account names on the computers, separated by commas. “root” itself is never listed. A group DNB can't look up appears as %group and can be approved the same way."
        error={errors.allowed}
      >
        <ListInput
          disabled={disabled}
          names={value.localAdmins.allowed}
          placeholder="itadmin, ansible"
          onNames={(allowed) => set('localAdmins', { allowed })}
        />
      </Field>
    ),
    requiredSoftware: (
      <Field
        label="Required names"
        hint="As your package manager calls them, separated by commas."
        error={errors.requiredSoftware}
      >
        <ListInput
          disabled={disabled}
          names={value.requiredSoftware.names}
          placeholder="falcon-sensor, openvpn"
          onNames={(names) => set('requiredSoftware', { names })}
        />
      </Field>
    ),
    forbiddenSoftware: (
      <Field
        label="Forbidden names"
        hint="Separated by commas; * stands for any characters."
        error={errors.forbiddenSoftware}
      >
        <ListInput
          disabled={disabled}
          names={value.forbiddenSoftware.names}
          placeholder="teamviewer*, anydesk"
          onNames={(names) => set('forbiddenSoftware', { names })}
        />
      </Field>
    ),
  };
  return (
    <div className="space-y-4 border-t border-slate-200 pt-5 dark:border-slate-800">
      <div>
        <p className="text-sm font-medium">Deeper checks</p>
        <p className="text-xs text-slate-500">
          The device agent collects only what you switch on here. <strong>Warn</strong> marks the device,{' '}
          <strong>Block</strong> closes apps that need a healthy device. A check that can't be carried out counts as
          failed.
        </p>
      </div>
      <ul className="divide-y divide-slate-100 dark:divide-slate-800">
        {(Object.keys(DEEPER_TEXT) as DeeperCheck[]).map((k) => (
          <li key={k} className="grid items-start gap-3 py-3 md:grid-cols-[1fr_8rem_16rem]">
            <div>
              <p className="text-sm font-medium">{DEEPER_TEXT[k].label}</p>
              <p className="text-xs text-slate-500">{DEEPER_TEXT[k].about}</p>
            </div>
            <Select
              aria-label={DEEPER_TEXT[k].label}
              disabled={disabled}
              value={value[k].level}
              onChange={(e) => set(k, { level: e.target.value as CheckLevel } as Partial<DeeperProfile[typeof k]>)}
              options={k === 'startupEntries' ? LEVELS.filter((l) => l.value !== 'block') : LEVELS}
            />
            <div>{on(k) && extra[k]}</div>
          </li>
        ))}
      </ul>
      <fieldset disabled={disabled}>
        <legend className="text-sm font-medium">Applies to</legend>
        <div className="mt-2 flex flex-wrap gap-5">
          {OS.map(([k, label]) => (
            <Checkbox
              key={k}
              disabled={disabled}
              checked={value.os.includes(k)}
              label={`${label} computers`}
              onChange={(v) =>
                onChange({ ...value, os: OS.map(([x]) => x).filter((x) => (x === k ? v : value.os.includes(x))) })
              }
            />
          ))}
        </div>
        {value.os.some((o) => o !== 'linux') && (
          <p className="mt-2 text-xs text-amber-700 dark:text-amber-300">
            The agent can't run these checks on macOS and Windows yet: there they fail as “could not be checked”.
          </p>
        )}
      </fieldset>
    </div>
  );
}
