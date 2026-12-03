# Do Not Believe Access

**Give people access to one private app at a time, instead of to your whole network.**

Do Not Believe (DNB) is a self-hosted alternative to a VPN. Your staff open internal websites, SSH servers and databases from a simple portal. Each time, DNB checks who they are, whether their computer is in order, and whether your rules allow it. Your apps stay private: nothing in your network is opened to the internet.

![The portal: each person sees the apps they may open](docs/images/portal.png)

## Why use it

- **No VPN, no open ports.** A small program in your network, the *connector*, makes outgoing connections only.
- **Access to an app, not a network.** A stolen password or laptop doesn't let someone look around.
- **People are told why.** If access is refused, the portal says what is wrong and how to fix it, so fewer tickets reach IT.
- **Rules you can read.** Write *"Allow Finance to access Grafana from registered devices with MFA"*, try it on a real person, and see who gains or loses access before you save.
- **It keeps checking.** Remove someone's access or block a device, and it takes effect on their next click.
- **A record you can trust.** Every sign-in and decision goes into an audit log that shows if anyone has changed it.
- **Your data stays with you.** You run it on your own server or cluster. It contacts nobody unless you set that up.

| When someone is refused, they learn why | Rules in plain English |
|---|---|
| ![Refused, with reasons and how to fix them](docs/images/access-denied.png) | ![A rule written as a sentence](docs/images/policy-in-plain-english.png) |

## How it works

```mermaid
flowchart LR
  U["Person's browser"] -->|HTTPS| D["DNB<br/>signs in, checks the rules, keeps the log"]
  subgraph N["Your private network"]
    C["Connector"] --> W["Wiki"]
    C --> G["GitLab"]
    C --> P["Database"]
  end
  C -->|"outgoing connection only"| D
```

1. Someone opens an app in the portal.
2. DNB checks the person, their device and your rules.
3. If all is well, DNB passes the request through the connector to that one app.

More in **[How it works](docs/how-it-works.md)** (5 minutes).

## Try it on your computer

You need [Node.js](https://nodejs.org) 22.18 or later and `make`. The demo has its own database, people and apps.

```bash
git clone https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb
cd dnb
make dev
```

Open <http://localhost:5173> and sign in as `alice@demo.dnb.local` with the password `demo-only-Passw0rd!`. When it asks for a code, click **Fetch demo code**.

Then follow the **[10-minute tour](docs/demo-walkthrough.md)**: open an app, get refused, write a rule, read the log.

## Install it for real

| | Good for | Time |
|---|---|---|
| **[One server](docs/install.md#path-a--single-server-docker-compose)** with Docker | Pilots, small and mid-size organizations | about 20 minutes |
| **[Kubernetes](docs/install.md#path-b--kubernetes-helm)** with Helm | Larger organizations, no single point of failure | about 1 hour |

Then set it up for your organization with the **[Administrator guide](docs/guides/administrator.md)**.

## What it can do

| | |
|---|---|
| **Sign-in** | Okta, Microsoft Entra ID, Google and others (OpenID Connect, SAML), automatic user provisioning (SCIM), passkeys, authenticator apps |
| **Apps** | Websites, SSH, databases, Kubernetes and any other TCP service |
| **Rules** | Groups, sign-in strength, device health, country, time of day and risk; read-only access; trial mode before a rule counts |
| **Devices** | An agent for Windows, macOS and Linux that checks disk encryption, firewall, endpoint protection (EDR) and OS version; signals from your device management |
| **AI agents** | Their own identity and narrow rules, acting for a person only with that person's permission, and one switch to stop them all |
| **When things go wrong** | Sealed emergency accounts, emergency mode for critical apps, encrypted backups, alerts by email, Slack and Teams |

What it doesn't do yet is listed in [Limitations](docs/how-it-works.md#limitations).

## Documentation

**[All documentation](docs/README.md)**, by what you want to do. The most used:

| You are… | Start here |
|---|---|
| using DNB to open your apps | [User guide](docs/guides/users.md) |
| setting it up for your organization | [Installation](docs/install.md), then the [Administrator guide](docs/guides/administrator.md) |
| responsible for an app | [Application owner guide](docs/guides/application-owners.md) |
| keeping it running | [Operations](docs/operations.md) and [Troubleshooting](docs/troubleshooting.md) |
| reviewing its security | [Architecture](docs/architecture.md) and [Threat model](docs/threat-model.md) |
| working on the code | [Contributing](CONTRIBUTING.md) |

## Help and security

Something doesn't work? Start with [Troubleshooting](docs/troubleshooting.md). To report a vulnerability, follow [SECURITY.md](SECURITY.md) and please don't open a public issue.
