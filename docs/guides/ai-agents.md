# AI agents

Let AI agents and other software use your private apps without giving them a person's password. Each one gets its own identity and reaches nothing until a rule allows it.

(This is about software that *uses* apps. The program on people's computers is the [device agent](devices.md).)

You need the *security admin* or *super admin* role, signed in with MFA recently.

## 1. Create the agent

**Agents → New agent**: name, purpose, and how long its access tokens live (15 minutes unless you change it). **The client secret is shown once.** Put it in the agent's secret store.

Does it run in GitHub Actions, GitLab or Kubernetes? Then it needs no client secret: [Services and CI jobs](services.md).

## 2. Give it access

On the agent's page, **Give access**. Be narrow:

| Setting | Example |
|---|---|
| Apps | Tickets |
| HTTP methods and paths | `GET` on `/api/tickets` |
| Where it may call from | `10.40.0.0/16` |
| Requests per minute | 120 |
| Only on behalf of a user | Yes, for assistants that help a person |
| What to log | Every request, or only changes |

Critical apps have to be named. An agent never reaches them through a rule for "all apps".

## 3. Call an app

A new agent has a key of its own and signs every request with it ([DPoP, RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)). DNB ties the access token to that key: a token copied from a log, a proxy or a prompt is useless to anyone else.

You don't have to write that yourself. Copy one file into your agent:

- **Node.js:** [dnb-agent.mjs](../examples/dnb-agent.mjs), no other packages needed

  ```js
  import { DnbAgent } from './dnb-agent.mjs';
  const dnb = new DnbAgent({ url: 'https://access.example.com', clientId: process.env.DNB_CLIENT_ID, clientSecret: process.env.DNB_CLIENT_SECRET });
  const res = await dnb.fetch('https://tickets.apps.example.com/api/tickets?status=open');
  ```
- **Python:** [dnb_agent.py](../examples/dnb_agent.py), needs the `cryptography` package

  ```python
  from dnb_agent import DnbAgent
  dnb = DnbAgent("https://access.example.com", os.environ["DNB_CLIENT_ID"], os.environ["DNB_CLIENT_SECRET"])
  with dnb.open("https://tickets.apps.example.com/api/tickets?status=open") as res:
      print(res.read())
  ```

Other languages: many OAuth libraries support DPoP. Send the proof in the `DPoP` header and the token as `Authorization: DPoP <token>`. Every request, also a retry, needs a new proof, and the agent's clock has to be right to within a minute or two. Accepted signatures: ES256, EdDSA, RS256, PS256.

If the app needs its own `Authorization` header (an API key), send the token as `Proxy-Authorization: DPoP <token>` instead. Both reach DNB; only the app's own header reaches the app. The two files above do this by themselves when you pass an `Authorization` header.

For SSH, databases and other TCP services, open a WebSocket to `wss://access.example.com/api/tunnel/connect?app=<alias>` with the same two headers. The proof is for method `GET` and is checked once, when the tunnel opens.

**What it doesn't protect:** the client secret. Whoever has that can get tokens with a key of their own. Keep it in a secret store, and limit where the agent may call from.

### Agents that can't sign

Switch off **Require the agent's own key** on the agent's page, or when you create it. It then gets ordinary bearer tokens, and whoever has a copy can use it until it expires:

```bash
TOKEN=$(curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
        https://access.example.com/oauth2/token | jq -r .access_token)
curl -H "Proxy-Authorization: Bearer $TOKEN" 'https://tickets.apps.example.com/api/tickets?status=open'
```

The list shows these agents as **No own key**. To move one to a key of its own: let it sign its requests first, it then gets bound tokens by itself; after that, switch the setting on. That ends its remaining bearer tokens and open connections.

## 4. Act for a person

1. The person, signed in with MFA or a passkey, opens **AI agents** in the portal and grants access to some of *their* apps, for a limited time. They get an id (`dlg_…`).
2. The agent adds it when it asks for a token (`delegationId` in the Node.js file, `delegation_id` in the Python one), or by hand (only for an agent without a key of its own; others have to sign the request):

   ```bash
   curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d delegation_id=dlg_… \
        https://access.example.com/oauth2/token
   ```

The agent may then do only what **all three** allow: its own rule, the person's grant, and what the person's own rules give them at this moment. Conditions about the person's device, sign-in, country or hours don't apply to the agent: set networks and hours in the agent's own rule. Temporary access can't be passed on. If the person leaves or takes the grant back, it stops with the next request.

### Ask before each change

An agent can be tricked by what it reads. For changes that matter, let the person decide on each one:

- **for everyone**, in the agent's rule: **A person approves every change**. The agent must then act for a person; without one it can only read;
- **by the person**, when they grant access: **Ask me before each change** (on unless they switch it off).

What happens:

1. The agent sends its request as usual. Reading goes through; anything else (POST, PUT, DELETE…, or an MCP tool that isn't marked as reading only) waits.
2. The person sees it in the portal, on every page: the agent, the app, the address and **the whole content**. They also get an email, if a mail server is set up. Of the agent's own credentials for the app they see that there are some, not their values. They approve or refuse within 10 minutes.
3. Approved: the request goes on, if everything else still allows it. The approval is for exactly this request (app, address, content and headers) and works **once**.

What the person didn't see doesn't reach the app: headers that say nothing about the change, such as `User-Agent` or `Via`, are left out (except a few that only describe the format or the session, such as `Accept` and `Mcp-Session-Id`, and only with harmless values), and the app sees `dnb-approved-agent` as the program's name. If the app moved to another internal address meanwhile, the person is asked again.

For whoever builds the agent: DNB holds the request for 25 seconds. Without an answer by then it returns `428` with `Retry-After` and the reason `APPROVAL_PENDING` (an MCP server's tool error says the same). Send **exactly the same** request again; it joins the one that waits. `APPROVAL_DENIED` means no: don't send it again within 10 minutes, or it counts towards the agent's suspension.

Requests a person couldn't check are refused (`APPROVAL_IMPOSSIBLE`): longer than 16 KB, with very long headers, compressed, not text, or with invisible characters. SSH, database and other TCP connections can't be approved step by step, so they are refused too. At most 5 requests wait at a time.

## MCP servers: which tools, with which values

Agents often use tools through MCP servers (Model Context Protocol). Put DNB in front of one, and you decide on every tool call.

1. Publish the MCP server as a web app, and switch on **This is an MCP server** on its page (security admins). Then only agents reach it; people are refused. Set its **MCP endpoint**, the one path it answers MCP on (`/mcp` unless you change it): agents reach no other path of the server, so REST or admin pages it also serves stay out of reach.
2. On the agent's page, **Give access**, choose the server, and list the **tools** it may use: a name, or a name with `*` (`github_*`). The first line that fits decides, so exact names come first. Mark the tools that only read. For an argument you can say which values it may have: *is one of*, *starts with*, *matches* (with `*`) or *is read-only SQL*. For example `create_issue`, with `repo` one of `acme/web, acme/api`; `query_orders`, with `sql` read-only SQL. Arguments without a rule are passed on as sent; switch on **No other arguments** when the server also takes another spelling of a restricted one (`repository` for `repo`).

   ![Tools of an MCP server in an agent's access rule](../images/mcp-tool-rules.png)

3. The agent connects to the server's address on the apps domain as to any app (step 3), with an MCP client that speaks *Streamable HTTP*. The older HTTP+SSE transport (a `/sse` stream and a separate `/messages` path) isn't supported.

One rule per agent and MCP server: when several rules let the same agent in, the tools come from the one that decides (the lowest priority number), not from all of them. An agent acting for a person needs that person to be allowed the server too (a person rule naming it), although people can't open an MCP server themselves.

What DNB does with each message:

- **Tool calls** are checked against the rules before they reach the server. A refused call comes back as the tool's error, with the reason (*The argument "repo" of "create_issue" must be one of: acme/web.*), and counts towards the agent's suspension like any refusal. Allowed and refused calls are in the audit log (`agent.mcp_tool_call`, with the tool and its arguments; secrets are masked, long values cut, and at most 60 refusals a minute noted for each agent).
- **The tool list** (`tools/list`) shows the agent only the tools it may use, so it doesn't plan with the others.
- A value for *starts with* or *matches* must not contain `..`, and an argument with a rule must be written as in the rule (`Repo` for `repo` is refused).
- Tools that aren't marked as reading only need **write** access: an agent acting for a person with a read-only grant can't call them.
- **Resources** and **prompts** of the server are refused unless switched on, and so are completions of their names; other methods are refused too. One message per request (no batches), at most 1 MiB.
- The server gets each message **as DNB read it**, written out again: a message with a key twice (`"name":"delete_repo","name":"query"`) means the same to the server as to DNB.
- **HTTP**: POST for messages; GET only to open the server's event stream (`Accept: text/event-stream`, no body), and tool lists on it are filtered too; DELETE only to end a session (`Mcp-Session-Id`, no body). Other methods, other paths, or a body on GET or DELETE are refused (`MCP_TRANSPORT`).
- No tools listed in the agent's rule: no tools at all.

*Read-only SQL* is a first check: one statement, starting with SELECT, WITH, EXPLAIN, SHOW, VALUES or TABLE, and none of the words that write, change the schema or the session, nor functions that do (`set_config`, `nextval`, `pg_*` and `lo_*` functions such as `pg_sleep` or `pg_terminate_backend`, `dblink`, `query_to_xml` which runs SQL given as text; Oracle's `utl_…` and `dbms_…` packages). Comments (also `#` and `//`), control characters, triple quotes, dollar quoting and backslashes are refused. It can't know what your own functions do: let the server connect to the database with a read-only role as well.

Try it: `make demo-mcp` runs a small MCP server, a connector and an agent with its own key, and checks each step.

## 5. Keep control

| To… | Do |
|---|---|
| see what it does | The agent's page → **Recent activity**. Refusals show the exact reason |
| change the secret without a gap | **Add credential**, switch the agent over, then **Revoke** the first: until then both work |
| stop one of its rules for a while | The agent's page → **Access rules** → **Pause**, and later **Resume**. **Remove** deletes the rule. If a rule is also about other agents, DNB says so first: it changes for all of them |
| hand it to somebody else | The field **Owner** on the agent's page. The owner is named in the list of agents; it gives them no rights over apps. The audit log keeps the old and the new owner |
| get rid of it | **Delete**, then confirm. Its credentials, tokens and delegations end; the audit log keeps what it did |
| stop one agent | **Disable agent**. Its tokens, downloads and open connections end at once |
| stop all agents | The kill switch on the **Agents** page. It works even when the agents are flooding the gateway |

**One agent misbehaves.** DNB suspends it by itself after 20 refusals within 5 minutes. That often means it is confused or someone is manipulating it. Guessing names of apps counts as well, and so do methods and paths of an MCP server nobody allowed (asking for its lists of resources and prompts doesn't: many clients do that when they connect). You see it as a risk signal.

**Many misbehave together.** After 100 refusals within 5 minutes by two or more agents, administrators get an alert. For the next 15 minutes, agents that go on are suspended after 5 refusals. Agents that only do what they may carry on. If you expect more to come, use the kill switch.

> Changing a rule can look like an attack: agents that don't know about it yet are refused. Tell their owners first.

**Limits that protect people from agents**

| What | Limit |
|---|---|
| Requests of one agent | 600 a minute, or what its rule says |
| Requests of all your agents together | 12,000 a minute, and at most half of your organization's limit if it has one |
| Requests of one agent at the same time | 50 per gateway server; all agents together 300 |
| Open tunnels of one agent | 200 per gateway server; all agents together 1,000 |
| New tokens for one agent | 60 a minute. Reuse a token until it expires |

Beyond a limit the agent gets `429` (a tunnel too many is closed at once) and should wait before the next try: 20 refusals within 5 minutes suspend it, and a `429` over its own budget counts as one. [Change the limits per minute](../configuration.md#limits).

### When an agent does something unusual

An agent that was taken over, or that follows instructions hidden in a page it read, still sends requests its rules allow. So DNB learns what each agent usually does and compares: apps it never used, several kinds of changes it never made, many addresses it never read from, far more requests than in its busiest hour of the last 30 days. An unusual time of day adds to these; alone it raises nothing.

- It starts after five days with activity. Refused requests don't count; they have [their own limit](#5-keep-control).
- One odd thing raises a risk signal and alerts the administrators. Several together, or a flood, are strong enough to stop the agent, if you choose **Alert, and suspend it if it is clear enough** on the agent's page. The other choices are **Alert the administrators** (default) and **Do nothing**.
- You gave the agent a new task or a new app? Then expect one alert. The signal ends by itself after three days, and an agent you enable again isn't stopped for the same thing. Something else it hadn't done before still counts.

It is no replacement for narrow rules: whoever changes an agent's ways slowly, over days, isn't noticed.

## Reasons for a refusal

| Code | Meaning |
|---|---|
| `NOT_ENTITLED` | No rule names this agent and app |
| `SENSITIVITY_GUARDRAIL` | The app is critical, and no rule names it |
| `EXPLICIT_DENY` | A rule forbids it |
| `OUTSIDE_TIME_WINDOW` | Not at this time, says its rule |
| `RATE_LIMITED` (status 429) | Over one of the [limits](#5-keep-control) |
| `API_NOT_ALLOWED` | Method or path isn't in its rule; on an MCP server: the tool or an argument value isn't allowed, or the tool writes and the agent may only read |
| `MCP_METHOD_DENIED`, `MCP_INVALID`, `MCP_TOO_LARGE` | On an MCP server: a method nobody allowed (resources, prompts, others), not one JSON-RPC message, or over 1 MiB |
| `MCP_TRANSPORT` | On an MCP server: another path than its MCP endpoint, a method other than POST, GET (event stream) or DELETE (end of a session), or a body on GET or DELETE |
| `MCP_UNREADABLE` | On an MCP server: its answer may hold tools but couldn't be read (compressed, or not JSON), so DNB held it back |
| `IP_NOT_ALLOWED` | Called from another network |
| `DELEGATION_REQUIRED` | The rule only allows acting for a person |
| `APPROVAL_PENDING` | The person hasn't answered yet: send the same request again |
| `APPROVAL_DENIED` | The person said no |
| `APPROVAL_IMPOSSIBLE` | [A person couldn't check it](#ask-before-each-change): too long, or not plain text |
| `APPROVAL_TOO_MANY` | 5 requests already wait for the person |
| `APPROVAL_TOO_LATE` | Approved, but no longer allowed (a rule or grant changed meanwhile) |
| `DELEGATION_SCOPE` | The person didn't grant this app or action |
| `DELEGATOR_NOT_ENTITLED`, `DELEGATOR_INACTIVE` | The person may not do this themselves, or their account is off |
| `AGENT_DISABLED`, `AGENT_SUSPENDED`, `AGENTS_SUSPENDED` | This agent, or all agents, are stopped |
| `DPOP_PROOF` (status 401) | The token is bound to a key and came without a valid proof; the message says what is wrong. If the agent itself works fine, somebody may be trying a copied token: look at the address in the audit log, and change the client secret if it is not yours. These refusals don't count towards suspension |

How tokens, delegation and limits work in detail: [Architecture](../architecture.md#ai-agents).
