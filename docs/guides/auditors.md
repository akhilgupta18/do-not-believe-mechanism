# Auditor guide

Answer "who could open what, who did, and why?" The *auditor* role sees everything in the console and can change nothing.

![The audit log](../images/audit-log.png)

| Question | Where |
|---|---|
| Who opened an app, or was refused, and why? | **Audit log**, action `access.`. Open an entry for the full reasoning: groups, device, sign-in, risk, and which rules were checked |
| Who **may** open an app right now? | **Applications → app → Who has access** |
| Who changed a rule or setting? | **Audit log**, actions `policy.` and `admin.` |
| Who has administrator rights? | **Users**. [What each role may do](../roles.md) |
| What did AI agents do, and for whom? | **Audit log**, action `agent.request`, or the agent's page |
| Were emergency accounts used? | **Audit log**, action `auth.break_glass` |
| What exactly do the rules say? | **Policies**: every rule is described in plain English |

**Export NDJSON** downloads the log for your own tools. With filters set, it exports every event that matches them, not only the ones loaded on screen.

## Has the log been changed?

Every entry contains a fingerprint of the one before it, so a change or a gap breaks the chain.

1. **Audit log → Verify integrity** checks the whole chain.
2. That can't rule out that someone with full control of the database rewrote the whole chain. For this, DNB sends a checkpoint (*anchor*) to your log system every hour. Take one from there and use **Verify against an anchor from your SIEM**.

The second check needs a log system that was connected at the time: **Audit log → Stream to your SIEM**.

## How long is it kept?

Forever, until an operator archives old months. An archive can be checked later on its own ([how](../operations.md#audit-log-retention)).

## Common actions

| Starts with | About |
|---|---|
| `auth.` | Signing in and out, second factors, emergency accounts |
| `access.` | Decisions: `access.allowed`, `access.denied`, `access.challenge` |
| `session.`, `tunnel.` | Opened and closed apps, with the amount of data for TCP connections |
| `user.`, `group.`, `policy.`, `app.`, `connector.`, `idp.`, `device.`, `integration.` | Changes to these |
| `agent.` | AI agents: tokens, requests, grants, stops |
| `admin.setting_changed`, `alerts.`, `backup.`, `system.` | Settings and the installation |
| `tenant.` | What the operator did to your organization |
