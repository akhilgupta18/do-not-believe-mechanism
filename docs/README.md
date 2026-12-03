# Documentation

New here? Read [How it works](how-it-works.md) (5 minutes), then [try the demo](demo-walkthrough.md) (10 minutes).

## I want to open my apps

**[User guide](guides/users.md)**: sign in, register your computer, open websites, SSH and databases, and what to do when access is refused. You can send this page to your staff.

## I'm setting it up

1. **[Install it](install.md)** on one server or on Kubernetes.
2. **[Administrator guide](guides/administrator.md)**: from your first sign-in to your first users, step by step.

| To… | Read |
|---|---|
| let people sign in with Okta, Entra ID, Google or another provider, and create accounts automatically | [Single sign-on](guides/single-sign-on.md) |
| reach the apps in a network | [Connectors](guides/connectors.md) |
| decide who may open what | [Writing policies](guides/policies.md) |
| check computers: install the agent, connect device management | [Devices](guides/devices.md) |
| give someone administrator rights | [Roles and permissions](roles.md) |
| let AI agents or scripts use your apps | [AI agents](guides/ai-agents.md) |

## I look after an app, or check on others

- **[Application owner guide](guides/application-owners.md)**: publish your app, ask for access rules, and know in your app who is calling.
- **[Auditor guide](guides/auditors.md)**: answer "who had access to what, and why?"

## I keep it running

| To… | Read |
|---|---|
| fix a problem | [Troubleshooting](troubleshooting.md) |
| handle an outage now | [Outage runbook](operations.md#outage-runbook) |
| back up, restore, upgrade, monitor, rotate keys | [Operations](operations.md) |
| look up a setting | [Configuration](configuration.md) |
| run several organizations on one installation | [Several organizations](multiple-organizations.md) |

## I want to know how it's built

| | |
|---|---|
| [Architecture](architecture.md) | The parts, how a request travels, data, scaling, and why it is built this way |
| [Threat model](threat-model.md) | Attacks we considered, what stops them, and what remains |
| [Policy reference](policy-model.md) | Every field of a policy and exactly how a decision is made |
| [Connector protocol](connector-model.md) | What travels between a connector and DNB |
| [API reference](api.md) | Every endpoint. Your installation also serves interactive docs at `/api/docs` |
| [Performance](perf/baseline.md) | Measurements and how to repeat them |
| [Development](development/README.md) | Working on the code, releasing, the roadmap |
