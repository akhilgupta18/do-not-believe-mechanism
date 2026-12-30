import { afterEach, describe, expect, it, vi } from 'vitest';
import { useState } from 'react';
import { Route, Routes } from 'react-router-dom';
import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { mockFetch, renderWithProviders, session, user } from '../test/utils';
import { emptyMcp, McpRulesEditor, toMcpRules, type McpForm } from './McpRulesEditor';
import AgentDetailPage from '../pages/admin/AgentDetail';
import { EditAppModal } from './EditAppModal';
import type { AppDetail } from '../lib/types';

afterEach(() => vi.unstubAllGlobals());

describe('MCP tool rules', () => {
  it("turn into the API's rules, and say what is missing", () => {
    expect(toMcpRules(emptyMcp())).toEqual({ error: expect.stringContaining('at least one tool') });
    const f: McpForm = {
      tools: [
        { name: ' query ', readOnly: true, args: [{ arg: 'sql', kind: 'readOnlySql', values: '', required: true }] },
        {
          name: 'create_issue',
          readOnly: false,
          args: [
            { arg: 'repo', kind: 'oneOf', values: 'acme/web, acme/api', required: false },
            { arg: '', kind: 'oneOf', values: '', required: false },
          ],
        },
      ],
      resources: true,
      prompts: false,
    };
    expect(toMcpRules(f)).toEqual({
      rules: {
        tools: [
          { name: 'query', readOnly: true, args: { sql: { readOnlySql: true, required: true } } },
          { name: 'create_issue', args: { repo: { oneOf: ['acme/web', 'acme/api'] } } },
        ],
        resources: true,
      },
    });
    expect(
      toMcpRules({
        ...f,
        tools: [{ name: 'gh', readOnly: true, args: [{ arg: 'repo', kind: 'glob', values: ' ', required: false }] }],
      }),
    ).toEqual({ error: expect.stringContaining('which values "repo"') });
    // A rule without an argument is never dropped silently: the tool would be allowed without it.
    for (const a of [
      { kind: 'readOnlySql', required: false },
      { kind: 'oneOf', required: true },
    ] as const)
      expect(
        toMcpRules({ ...f, tools: [{ name: 'query', readOnly: true, args: [{ arg: '', values: '', ...a }] }] }),
      ).toEqual({ error: expect.stringContaining('no argument') });
    expect(
      toMcpRules({
        ...f,
        tools: [
          {
            name: 'query',
            readOnly: true,
            onlyListed: true,
            args: [{ arg: '', kind: 'oneOf', values: '', required: false }],
          },
        ],
      }),
    ).toEqual({ error: expect.stringContaining('no argument') });
    expect(
      toMcpRules({
        ...f,
        tools: [
          { name: 'gh_*', readOnly: true, args: [] },
          { name: 'gh_create', readOnly: false, args: [] },
        ],
      }),
    ).toEqual({ error: expect.stringContaining('would never be used') });
  });

  it('the editor adds and removes tools and argument rules', async () => {
    let last: McpForm = emptyMcp();
    function Host() {
      const [v, setV] = useState(emptyMcp());
      last = v;
      return <McpRulesEditor value={v} onChange={setV} error="Something is missing" />;
    }
    renderWithProviders(<Host />);
    await userEvent.type(screen.getByLabelText('Tool 1'), 'github_*');
    await userEvent.click(screen.getByRole('button', { name: 'Rule for an argument' }));
    await userEvent.type(screen.getByLabelText('Argument 1 of tool 1'), 'repo');
    await userEvent.selectOptions(screen.getByLabelText('Rule 1 of tool 1'), 'glob');
    await userEvent.type(screen.getByLabelText('Values 1 of tool 1'), 'acme/*');
    await userEvent.click(screen.getByRole('button', { name: 'Another tool' }));
    await userEvent.type(screen.getByLabelText('Tool 2'), 'query');
    await userEvent.click(screen.getByRole('switch', { name: 'Resources' }));
    expect(screen.getByRole('alert')).toHaveTextContent('Something is missing');
    expect(toMcpRules(last)).toEqual({
      rules: {
        tools: [
          { name: 'github_*', readOnly: true, args: { repo: { glob: ['acme/*'] } } },
          { name: 'query', readOnly: true },
        ],
        resources: true,
      },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Remove argument 1 of tool 1' }));
    await userEvent.click(screen.getByRole('button', { name: 'Remove tool 2' }));
    expect(last.tools).toEqual([{ name: 'github_*', readOnly: true, args: [] }]);
  });

  it('"No other arguments" is offered once an argument has a rule, and sent with it', async () => {
    let last: McpForm = emptyMcp();
    function Host() {
      const [v, setV] = useState(emptyMcp());
      last = v;
      return <McpRulesEditor value={v} onChange={setV} />;
    }
    renderWithProviders(<Host />);
    await userEvent.type(screen.getByLabelText('Tool 1'), 'create_issue');
    expect(screen.queryByRole('switch', { name: /No other arguments/ })).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Rule for an argument' }));
    await userEvent.type(screen.getByLabelText('Argument 1 of tool 1'), 'repo');
    await userEvent.type(screen.getByLabelText('Values 1 of tool 1'), 'acme/web');
    await userEvent.click(screen.getByRole('switch', { name: /No other arguments/ }));
    expect(toMcpRules(last)).toEqual({
      rules: {
        tools: [
          { name: 'create_issue', readOnly: true, args: { repo: { oneOf: ['acme/web'] } }, onlyListedArgs: true },
        ],
      },
    });
  });
});

const admin = {
  path: '/api/auth/session',
  handler: () => session({ user: user({ roles: ['user', 'super_admin'], permissions: ['*'] }) }),
};
const agentRow = {
  id: 'agt_1',
  name: 'Analyst',
  description: '',
  kind: 'ai_agent',
  status: 'active',
  disabled_reason: null,
  token_ttl_seconds: 900,
  require_dpop: true,
  last_used_at: null,
  created_at: '2026-01-01T00:00:00Z',
  owner_email: null,
  active_tokens: 0,
  credentials: [],
  delegations: [],
  policies: [],
  activity: [],
};
const apps = [
  { id: 'app_db', name: 'Orders MCP', app_type: 'web', sensitivity: 'medium', mcp: true },
  { id: 'app_wiki', name: 'Wiki', app_type: 'web', sensitivity: 'low', mcp: false },
];

describe('giving an agent access to an MCP server', () => {
  it("asks for tools instead of HTTP methods, and sends them as the policy's tool rules", async () => {
    const m = mockFetch([
      admin,
      { path: '/api/agents/agt_1', handler: () => agentRow },
      { path: '/api/apps', handler: () => ({ items: apps }) },
      { method: 'POST', path: '/api/policies', handler: () => ({ id: 'pol_1' }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/agents/:id" element={<AgentDetailPage />} />
      </Routes>,
      { route: '/admin/agents/agt_1' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Give access' }));
    const d = await screen.findByRole('dialog');
    await userEvent.click(await within(d).findByText('Orders MCP'));
    expect(await within(d).findByText('Tools on the MCP server')).toBeInTheDocument();
    expect(within(d).queryByText('HTTP methods')).toBeNull();
    expect(within(d).getByText(/needs to be allowed this server too/)).toBeInTheDocument();
    await userEvent.click(within(d).getByRole('button', { name: 'Create rule' }));
    expect(await within(d).findByRole('alert')).toHaveTextContent('at least one tool');
    await userEvent.type(within(d).getByLabelText('Tool 1'), 'query');
    await userEvent.click(within(d).getByRole('button', { name: 'Create rule' }));
    await waitFor(() => expect(m.find('POST', '/api/policies')).toHaveLength(1));
    const body = m.find('POST', '/api/policies')[0]!.body as {
      conditions: { apiRules: { methods: string[] } };
      obligations: { mcp: unknown };
    };
    expect(body.conditions.apiRules.methods).toEqual(['GET', 'POST', 'DELETE']);
    expect(body.obligations.mcp).toEqual({ tools: [{ name: 'query', readOnly: true }] });
  });

  it('warns that another rule of the agent would supply the tools instead', async () => {
    mockFetch([
      admin,
      {
        path: '/api/agents/agt_1',
        handler: () => ({
          ...agentRow,
          policies: [{ id: 'pol_x', name: 'All agents', effect: 'allow', enabled: true, description: '' }],
        }),
      },
      { path: '/api/apps', handler: () => ({ items: apps }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/agents/:id" element={<AgentDetailPage />} />
      </Routes>,
      { route: '/admin/agents/agt_1' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Give access' }));
    const d = await screen.findByRole('dialog');
    await userEvent.click(await within(d).findByText('Orders MCP'));
    expect(await within(d).findByText(/has another rule already/)).toBeInTheDocument();
  });

  it("an MCP server and an ordinary web app can't share one rule", async () => {
    mockFetch([
      admin,
      { path: '/api/agents/agt_1', handler: () => agentRow },
      { path: '/api/apps', handler: () => ({ items: apps }) },
    ]);
    renderWithProviders(
      <Routes>
        <Route path="/admin/agents/:id" element={<AgentDetailPage />} />
      </Routes>,
      { route: '/admin/agents/agt_1' },
    );
    await userEvent.click(await screen.findByRole('button', { name: 'Give access' }));
    const d = await screen.findByRole('dialog');
    await userEvent.click(await within(d).findByText('Orders MCP'));
    await userEvent.click(within(d).getByText('Wiki'));
    await userEvent.click(within(d).getByRole('button', { name: 'Create rule' }));
    expect(await within(d).findByText(/need separate rules/)).toBeInTheDocument();
  });
});

describe('marking an app as an MCP server', () => {
  const app = {
    id: 'app_db',
    name: 'Orders MCP',
    description: '',
    environment: 'production',
    internal_host: 'mcp.internal',
    internal_port: 8080,
    public_alias: 'orders-mcp',
    sensitivity: 'medium',
    connector_group_id: null,
    owner_user_id: null,
    app_type: 'web',
    status: 'published',
    mcp: false,
  } as unknown as AppDetail;
  it('admins switch it on; switching it off warns', async () => {
    const m = mockFetch([admin, { method: 'PATCH', path: '/api/apps/app_db', handler: () => ({ ok: true }) }]);
    const { unmount } = renderWithProviders(<EditAppModal app={app} open onClose={() => {}} onSaved={() => {}} />);
    await userEvent.click(screen.getByRole('switch', { name: /This is an MCP server/ }));
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(m.find('PATCH', '/api/apps/app_db')[0]?.body).toEqual({ mcpServer: true }));
    unmount();
    renderWithProviders(<EditAppModal app={{ ...app, mcp: true }} open onClose={() => {}} onSaved={() => {}} />);
    await userEvent.click(screen.getByRole('switch', { name: /This is an MCP server/ }));
    expect(screen.getByText(/no longer be limited to their tools/)).toBeInTheDocument();
  });

  it('its one endpoint path: checked as the API checks it, sent when changed', async () => {
    const m = mockFetch([admin, { method: 'PATCH', path: '/api/apps/app_db', handler: () => ({ ok: true }) }]);
    renderWithProviders(
      <EditAppModal app={{ ...app, mcp: true, mcp_path: '/mcp' }} open onClose={() => {}} onSaved={() => {}} />,
    );
    const path = screen.getByLabelText(/MCP endpoint/);
    await waitFor(() => expect(path).toBeEnabled()); // once the session says: admin
    await userEvent.clear(path);
    await userEvent.type(path, '/a/../admin');
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    expect(await screen.findByText(/A path such as \/mcp/)).toBeInTheDocument();
    await userEvent.clear(path);
    await userEvent.type(path, '/v1/mcp');
    await userEvent.click(screen.getByRole('button', { name: 'Save changes' }));
    await waitFor(() => expect(m.find('PATCH', '/api/apps/app_db')[0]?.body).toEqual({ mcpPath: '/v1/mcp' }));
  });
});
