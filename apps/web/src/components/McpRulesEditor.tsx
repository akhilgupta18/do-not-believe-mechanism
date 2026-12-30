import { Plus, Trash2 } from 'lucide-react';
import { shadowedTool } from '@dnb/policy';
import { Button, Field, Input, Select, Switch } from './ui';

/** One tool rule as the form keeps it (values as typed; turned into the API's shape by toMcpRules). */
export interface ToolRow {
  name: string;
  readOnly: boolean;
  onlyListed?: boolean;
  args: { arg: string; kind: 'oneOf' | 'prefix' | 'glob' | 'readOnlySql'; values: string; required: boolean }[];
}
export interface McpForm {
  tools: ToolRow[];
  resources: boolean;
  prompts: boolean;
}
export const emptyMcp = (): McpForm => ({
  tools: [{ name: '', readOnly: true, args: [] }],
  resources: false,
  prompts: false,
});

const KINDS = [
  { value: 'oneOf', label: 'is one of' },
  { value: 'prefix', label: 'starts with' },
  { value: 'glob', label: 'matches (with *)' },
  { value: 'readOnlySql', label: 'is read-only SQL' },
];
// Commas only: a value may hold spaces ("/srv/My Docs"), and cut in two it would allow more than was typed.
const list = (s: string) =>
  s
    .split(/[,\n]+/)
    .map((x) => x.trim())
    .filter(Boolean);

/** The API's rules, or an error to show (a rule nobody can fill in is better refused here than saved). */
export function toMcpRules(
  f: McpForm,
): { rules: { tools: unknown[]; resources?: boolean; prompts?: boolean } } | { error: string } {
  if (f.tools.some((t) => !t.name.trim() && t.args.some((a) => a.arg.trim() || a.values.trim())))
    return { error: 'A tool with rules has no name.' };
  const tools = f.tools.filter((t) => t.name.trim());
  if (!tools.length) return { error: 'Allow at least one tool (its name, or a name with * such as github_*).' };
  const out = [];
  for (const t of tools) {
    const args: Record<string, Record<string, unknown>> = {};
    // Only a row nobody touched may be left out: a dropped rule would allow the tool without it.
    if (
      t.args.some((a) => !a.arg.trim() && (a.values.trim() || a.kind !== 'oneOf' || a.required)) ||
      (t.onlyListed && t.args.length > 0 && !t.args.some((a) => a.arg.trim()))
    )
      return { error: `"${t.name}": a rule has no argument. Name the argument, or remove the rule.` };
    for (const a of t.args.filter((x) => x.arg.trim())) {
      const r: Record<string, unknown> =
        a.kind === 'readOnlySql' ? { readOnlySql: true } : { [a.kind]: list(a.values) };
      if (a.kind !== 'readOnlySql' && !list(a.values).length)
        return { error: `"${t.name}": say which values "${a.arg}" may have.` };
      if (a.required) r.required = true;
      // Two rules for one argument: both apply. Two of the same kind can't be told apart from a mistake.
      const same = args[a.arg.trim()];
      if (same && a.kind in same)
        return { error: `"${t.name}": "${a.arg}" has the same kind of rule twice. Put the values into one.` };
      args[a.arg.trim()] = { ...same, ...r };
    }
    out.push({
      name: t.name.trim(),
      ...(t.readOnly ? { readOnly: true } : {}),
      ...(Object.keys(args).length ? { args, ...(t.onlyListed ? { onlyListedArgs: true } : {}) } : {}),
    });
  }
  const hidden = shadowedTool(out);
  if (hidden)
    return {
      error: `"${hidden.name}" would never be used: "${hidden.by}" above it already covers it. Put the more exact name first.`,
    };
  return {
    rules: { tools: out, ...(f.resources ? { resources: true } : {}), ...(f.prompts ? { prompts: true } : {}) },
  };
}

/** Which tools an agent may call on an MCP server, and which argument values. Deny by default. */
export function McpRulesEditor({
  value,
  onChange,
  error,
}: {
  value: McpForm;
  onChange: (v: McpForm) => void;
  error?: string;
}) {
  const setTool = (i: number, t: Partial<ToolRow>) =>
    onChange({ ...value, tools: value.tools.map((x, j) => (j === i ? { ...x, ...t } : x)) });
  return (
    <div className="space-y-4">
      <p className="text-sm text-slate-600 dark:text-slate-400">
        Only the tools named here can be called, or seen in the server's tool list. The first line that fits a tool
        decides, so put exact names before names with *. Tools that aren't read-only also need write access (a read-only
        delegation can't call them).
      </p>
      {value.tools.map((t, i) => (
        <div key={i} className="space-y-3 rounded-lg border border-slate-200 p-3 dark:border-slate-700">
          <div className="flex flex-wrap items-end gap-3">
            <Field label="Tool" className="min-w-48 flex-1" hint="Its name, or with * (github_*)">
              <Input
                aria-label={`Tool ${i + 1}`}
                value={t.name}
                onChange={(e) => setTool(i, { name: e.target.value })}
                placeholder="query"
              />
            </Field>
            <Switch checked={t.readOnly} onChange={(v) => setTool(i, { readOnly: v })} label="Only reads" />
            <Button
              size="sm"
              variant="secondary"
              aria-label={`Remove tool ${i + 1}`}
              icon={<Trash2 className="h-4 w-4" aria-hidden />}
              onClick={() => onChange({ ...value, tools: value.tools.filter((_, j) => j !== i) })}
            />
          </div>
          {t.args.map((a, k) => (
            <div key={k} className="flex flex-wrap items-end gap-2 pl-4">
              <Field label="Argument">
                <Input
                  aria-label={`Argument ${k + 1} of tool ${i + 1}`}
                  value={a.arg}
                  onChange={(e) =>
                    setTool(i, { args: t.args.map((x, m) => (m === k ? { ...x, arg: e.target.value } : x)) })
                  }
                  placeholder="repo"
                />
              </Field>
              <Field label="Rule">
                <Select
                  aria-label={`Rule ${k + 1} of tool ${i + 1}`}
                  value={a.kind}
                  onChange={(e) =>
                    setTool(i, {
                      args: t.args.map((x, m) =>
                        m === k ? { ...x, kind: e.target.value as ToolRow['args'][number]['kind'] } : x,
                      ),
                    })
                  }
                  options={KINDS}
                />
              </Field>
              {a.kind !== 'readOnlySql' && (
                <Field label="Values" className="min-w-48 flex-1" hint="Separated by commas">
                  <Input
                    aria-label={`Values ${k + 1} of tool ${i + 1}`}
                    value={a.values}
                    onChange={(e) =>
                      setTool(i, { args: t.args.map((x, m) => (m === k ? { ...x, values: e.target.value } : x)) })
                    }
                    placeholder="acme/web, acme/api"
                  />
                </Field>
              )}
              <label className="inline-flex items-center gap-1.5 pb-2 text-sm">
                <input
                  type="checkbox"
                  checked={a.required}
                  onChange={(e) =>
                    setTool(i, { args: t.args.map((x, m) => (m === k ? { ...x, required: e.target.checked } : x)) })
                  }
                />
                required
              </label>
              <Button
                size="sm"
                variant="secondary"
                aria-label={`Remove argument ${k + 1} of tool ${i + 1}`}
                icon={<Trash2 className="h-4 w-4" aria-hidden />}
                onClick={() => setTool(i, { args: t.args.filter((_, m) => m !== k) })}
              />
            </div>
          ))}
          <div className="flex flex-wrap items-center gap-4">
            <Button
              size="sm"
              variant="secondary"
              icon={<Plus className="h-4 w-4" aria-hidden />}
              onClick={() => setTool(i, { args: [...t.args, { arg: '', kind: 'oneOf', values: '', required: false }] })}
            >
              Rule for an argument
            </Button>
            {t.args.length > 0 && (
              <Switch
                checked={!!t.onlyListed}
                onChange={(v) => setTool(i, { onlyListed: v })}
                label="No other arguments"
                description="Refuse arguments without a rule (another spelling, such as repository for repo, can't go around one)"
              />
            )}
          </div>
        </div>
      ))}
      <Button
        size="sm"
        variant="secondary"
        icon={<Plus className="h-4 w-4" aria-hidden />}
        onClick={() => onChange({ ...value, tools: [...value.tools, { name: '', readOnly: true, args: [] }] })}
      >
        Another tool
      </Button>
      {error && (
        <p className="text-sm text-rose-600" role="alert">
          {error}
        </p>
      )}
      <div className="flex flex-wrap gap-6">
        <Switch
          checked={value.resources}
          onChange={(v) => onChange({ ...value, resources: v })}
          label="Resources"
          description="Files or records the server offers to read"
        />
        <Switch
          checked={value.prompts}
          onChange={(v) => onChange({ ...value, prompts: v })}
          label="Prompts"
          description="The server's prompt templates"
        />
      </div>
    </div>
  );
}
