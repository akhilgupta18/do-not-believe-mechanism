# AI agents

Let AI agents and other software use your private apps without giving them a person's password. Each one gets its own identity and reaches nothing until a rule allows it.

(This is about software that *uses* apps. The program on people's computers is the [device agent](devices.md).)

You need the *security admin* or *super admin* role.

## 1. Create the agent

**Agents → New agent**: name, purpose, and how long its access tokens live (15 minutes unless you change it). **The client secret is shown once.** Put it in the agent's secret store.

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

```bash
# get a token
TOKEN=$(curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials \
        https://access.example.com/oauth2/token | jq -r .access_token)

# use it
curl -H "Proxy-Authorization: Bearer $TOKEN" https://tickets.apps.example.com/api/tickets?status=open
```

`Proxy-Authorization` leaves the app's own `Authorization` header free for the app's API key. If something in between removes `Proxy-Authorization`, send `Authorization: Bearer $TOKEN` instead; the app then gets no `Authorization` header.

For SSH, databases and other TCP services, open a WebSocket to `wss://access.example.com/api/tunnel/connect?app=<alias>` with the token.

## 4. Act for a person

1. The person opens **AI agents** in the portal and grants access to some of *their* apps, for a limited time. They get an id (`dlg_…`).
2. The agent adds it when it asks for a token:

   ```bash
   curl -s -u "$CLIENT_ID:$CLIENT_SECRET" -d grant_type=client_credentials -d delegation_id=dlg_… \
        https://access.example.com/oauth2/token
   ```

The agent may then do only what **all three** allow: its own rule, the person's grant, and what the person may do at this moment. If the person leaves or takes the grant back, it stops with the next request.

## 5. Keep control

| To… | Do |
|---|---|
| see what it does | The agent's page → **Recent activity**. Refusals show the exact reason |
| change the secret without a gap | Add a second credential, switch the agent over, revoke the first |
| stop one agent | **Disable agent**. Its tokens, downloads and open connections end at once |
| stop all agents | The kill switch on the **Agents** page. It works even when the agents are flooding the gateway |

**One agent misbehaves.** DNB suspends it by itself after 20 refusals within 5 minutes. That often means it is confused or someone is manipulating it. Guessing names of apps counts as well. You see it as a risk signal.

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

Beyond a limit the agent gets `429` and should wait. [Change the limits per minute](../configuration.md#limits).

## Reasons for a refusal

| Code | Meaning |
|---|---|
| `NOT_ENTITLED` | No rule names this agent and app |
| `API_NOT_ALLOWED` | Method or path isn't in its rule |
| `IP_NOT_ALLOWED` | Called from another network |
| `DELEGATION_REQUIRED` | The rule only allows acting for a person |
| `DELEGATION_SCOPE` | The person didn't grant this app or action |
| `DELEGATOR_NOT_ENTITLED`, `DELEGATOR_INACTIVE` | The person may not do this themselves, or their account is off |
| `AGENT_DISABLED`, `AGENTS_SUSPENDED` | This agent, or all agents, are stopped |

How tokens, delegation and limits work in detail: [Architecture](../architecture.md#ai-agents).
