# Documentation

New here? Follow these four pages in order. Everything else is for looking things up.

1. **[Understand it](how-it-works.md)** (5 minutes)
2. **[Try it](demo-walkthrough.md)** on your own computer (10 minutes)
3. **[Install it](install.md)** on one server (20 minutes), or [on Kubernetes](install-kubernetes.md)
4. **[Set it up](guides/administrator.md)**, from your own account to the first app

## I want to open my apps

**[User guide](guides/users.md)**: sign in, register your computer, open websites, SSH and databases, and what to do when access is refused. You can send this page to your staff.

## I'm setting it up

| To… | Read |
|---|---|
| know what Okta, Keycloak, CrowdStrike or Intune do for DNB | [How everything fits together](how-it-fits-together.md), and [products to choose from](what-you-need.md) |
| let people sign in with Okta, Entra ID, Google or another provider, and create accounts automatically | [Single sign-on](guides/single-sign-on.md) |
| reach the apps in a network | [Connectors](guides/connectors.md) |
| decide who may open what | [Writing policies](guides/policies.md) |
| check computers: install the agent, connect device management | [Devices](guides/devices.md) |
| give someone administrator rights | [Roles and permissions](roles.md) |
| let AI agents or scripts use your apps, and decide which tools of an MCP server they may call | [AI agents](guides/ai-agents.md) |
| see how well you are protected, apply a baseline in one click, get a weekly report | [Security score](guides/security-score.md) |

## I look after an app, or check on others

- **[Application owner guide](guides/application-owners.md)**: publish your app, ask for access rules, let people ask for it for a while, and know in your app who is calling.
- **[Auditor guide](guides/auditors.md)**: answer "who had access to what, and why?"

## I keep it running

| To… | Read |
|---|---|
| fix a problem | [Troubleshooting](troubleshooting.md) |
| handle an emergency now: outage, single sign-on down, stolen account | [Emergencies](outage.md) |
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
| [API reference](api.md) | The endpoints of the console and the portal. Your installation also serves interactive docs at `/api/docs` (that page loads its viewer from cdn.jsdelivr.net, so it needs internet access) |
| [Performance](perf/baseline.md) | Measurements and how to repeat them |
| [Development](development/README.md) | Working on the code and running the tests |
| [Changelog](../CHANGELOG.md) | What each version adds |
