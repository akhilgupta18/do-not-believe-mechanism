# Do Not Believe Access

**Give people access to one private app at a time, instead of to your whole network.**

Do Not Believe (DNB) is a self-hosted alternative to a VPN. Your staff open internal websites, servers, databases and Kubernetes from a simple portal. Each time, DNB checks who they are, whether their computer is in order, and whether your rules allow it. Your apps stay private: nothing in your network is opened to the internet.

> **DNB is a beta.** It passes its automated tests, but few people have used it with real sign-in providers and mail servers, and some connections (CrowdStrike, Microsoft Defender, Intune, Jamf, AWS KMS and [others](docs/how-it-works.md#limitations)) were tested with stand-ins only. Start with a few people and unimportant apps, and keep another way in. The versions are under [Releases](https://github.com/akhilgupta18/do-not-believe-mechanism/releases).

![The portal: each person sees the apps they may open](docs/images/portal.png)

## Start here

| | | Time |
|---|---|---|
| **1** | **[Understand it](docs/how-it-works.md)**: what DNB does, and how | 5 minutes |
| **2** | **[Try it](docs/demo-walkthrough.md)** on your own computer, with made-up people and apps | 10 minutes |
| **3** | **[Install it](docs/install.md)** on a server of your own | 20 minutes |
| **4** | **[Set it up](docs/guides/administrator.md)**: your account, your network, your first app | half a day |

## Why use it

- **No VPN, no open ports in your network.** A small program in your network, the *connector*, makes outgoing connections only.
- **Access to an app, not a network.** A stolen password or laptop doesn't let someone look around.
- **People are told why.** If access is refused, the portal says what is wrong and how to fix it, so fewer tickets reach IT.
- **Rules you can read.** Write *"Allow Finance to access Grafana from registered devices with MFA"*, try it on a real person, and see who gains or loses access before you save.
- **It keeps checking.** Remove someone's access or block a device, and it takes effect on their next click.
- **No shared passwords or keys.** DNB signs people in to servers, databases and Kubernetes under their own name, and can record the session.
- **A record you can trust.** Every sign-in and decision goes into an audit log that shows if anyone has changed it.
- **Your data stays with you.** You run it on your own server or cluster. On one server it gets its HTTPS certificates from Let's Encrypt, unless you bring your own. Otherwise it contacts nobody unless you set that up.

| When someone is refused, they learn why | Rules in plain English |
|---|---|
| ![Refused, with reasons and how to fix them](docs/images/access-denied.png) | ![A rule written as a sentence](docs/images/policy-in-plain-english.png) |

## How it works

```mermaid
flowchart LR
  U["Person's browser"] -->|HTTPS| D["DNB<br/>signs in, checks the rules, keeps the log"]
  D ~~~ C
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

## How it fits with your tools

DNB asks the tools you already have, and works without them too:

| Tool | What it tells or does for DNB | If you don't have one |
|---|---|---|
| **Sign-in:** Okta, Keycloak, Microsoft Entra ID, Google | Who someone is | DNB has its own accounts |
| **Endpoint protection:** CrowdStrike, Microsoft Defender, SentinelOne | That a computer is protected | Switch this requirement off |
| **Device management:** Intune, Jamf | That a computer belongs to you | Mark computers by hand |
| **Mail, Slack, Teams, Splunk, S3 storage** | Carry invitations and alerts, keep copies of the log and backups | Everything stays in DNB |

More in **[How everything fits together](docs/how-it-fits-together.md)**: a picture, three example companies, and the order to set things up.

## Try it on your computer

With [Node.js](https://nodejs.org) 22.18 or later and `make`:

```bash
git clone https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb
cd dnb
make dev
```

Open <http://localhost:5173> and follow the **[10-minute tour](docs/demo-walkthrough.md)**.

## Install it for production

You need a Linux server with Docker, a domain, and a machine inside your network for the connector. That's all to start.

- **[On one server](docs/install.md)**: about 20 minutes, enough for about 1,000 people. Start here if you're not sure.
- **[On Kubernetes](docs/install-kubernetes.md)**: about an hour, for larger organizations.
- **[Without internet access](docs/install-offline.md)**: one file to carry over, and a certificate of your own.

## What it can do

Each feature as a flow, from the first click to the end: **[Every feature, step by step](docs/flows.md)**.

| | |
|---|---|
| **Sign-in** | Okta, Microsoft Entra ID, Google and others (OpenID Connect, SAML), accounts created and disabled automatically (SCIM), passkeys, authenticator apps |
| **Apps** | Websites, SSH, databases, Kubernetes and any other TCP service. For SSH, PostgreSQL, MySQL, MariaDB and Kubernetes also sign-in without keys or passwords, and recordings. SSH and these databases open in the browser, too |
| **Servers and databases** | Every session recorded, watched live and ended if needed; if you like, only while a colleague watches |
| **Services and CI jobs** | GitHub Actions, GitLab and Kubernetes programs, without a stored secret |
| **Guests** | People of other companies, for a few apps and a limited time; someone of yours vouches for them |
| **Control** | Regular reviews of who still needs access, a second administrator for risky changes, and warnings about unusual sign-ins and mass downloads |
| **Rules** | Groups, sign-in strength, a passkey each time an app is opened, device health, country, time of day and risk; read-only access; a trial (*monitor mode*) before a rule counts; access for a while, which people ask for and an app's owner or a security admin approves |
| **Devices** | An agent for Windows, macOS and Linux that checks disk encryption, firewall, endpoint protection (EDR) and OS version, and on Linux also security updates, screen lock, administrators and required or forbidden software. Its key stays in the computer's security chip where there is one. Signals from your device management |
| **AI agents** | Their own identity and key, narrow rules, acting for a person only with that person's permission, for MCP servers (through which agents use tools) also which tools and values, asking that person before each change, and one switch to stop them all |
| **Security score** | What is really set up, scored, with the next step for each gap; ready-made stricter rules applied in one click; a weekly report by email; an audit log that can go to your own log system |
| **When things go wrong** | Sealed emergency accounts, emergency mode for critical apps, encrypted backups, alerts by email, Slack and Teams |

It comes as four container images: DNB itself, the connector, backups, and an HTTPS gateway for a single server. [What each one does](docs/packages.md).

What it doesn't do yet is listed in [Limitations](docs/how-it-works.md#limitations).

## Documentation

**[All documentation](docs/README.md)**, by what you want to do. The most used:

| You are… | Start here |
|---|---|
| using DNB to open your apps | [User guide](docs/guides/users.md) |
| responsible for an app | [Application owner guide](docs/guides/application-owners.md) |
| keeping it running | [Operations](docs/operations.md) and [Troubleshooting](docs/troubleshooting.md) |
| reviewing its security | [Architecture](docs/architecture.md), [Threat model](docs/threat-model.md), [OWASP ASVS](docs/asvs.md) and [how a release is protected](docs/release-security.md) |
| working on the code | [Contributing](CONTRIBUTING.md) |
| looking for a certain feature | [Every feature, step by step](docs/flows.md) |
| wondering what changed | [Changelog](CHANGELOG.md) |

## Help and security

Something doesn't work? Start with [Troubleshooting](docs/troubleshooting.md), then [open an issue](https://github.com/akhilgupta18/do-not-believe-mechanism/issues). To report a vulnerability, follow [SECURITY.md](SECURITY.md) and please don't open a public issue. Want to help? See [Contributing](CONTRIBUTING.md).

## Licence

Do Not Believe is open source under the [Apache License 2.0](LICENSE).
