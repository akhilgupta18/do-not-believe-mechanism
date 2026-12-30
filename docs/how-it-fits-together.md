# How everything fits together

DNB decides who may open which app. To decide well, it asks other tools two things: *who is this person?* and *is this
computer in order?* You may have these tools already. If not, there are free ones, and you can add them later.

**You don't need to buy anything to start.** Okta and CrowdStrike are examples, not requirements.

## The picture

```mermaid
flowchart LR
  I["<b>Sign-in service</b><br/>Keycloak, Okta, Entra ID, Google"] -->|"who it is"| D
  subgraph PC["Each computer"]
    B["Browser"]
    A["<b>DNB agent</b><br/>also sees whether endpoint protection runs:<br/>Defender, CrowdStrike…"]
  end
  B -->|"opens an app"| D
  A -->|"how the computer is"| D
  M["<b>Device management</b><br/>Intune, Jamf…"] -->|"whether it's yours"| D
  D["<b>DNB</b><br/>on your server<br/>checks the rules, keeps the log"]
  D ~~~ C
  subgraph N["Your private network"]
    C["<b>DNB connector</b>"] --> W["Your apps"]
  end
  C ==>|"outgoing only"| D
  D --> X["Mail, backups,<br/>log storage, chat"]
```

## Who answers what

When someone opens an app, DNB needs up to four answers:

| Question | Who answers | Without it |
|---|---|---|
| **Who is it?** | Your sign-in service (Keycloak, Okta, Microsoft Entra ID, Google) | DNB's own accounts, with a password |
| **Is it really them?** | The second factor of that service | With DNB's own accounts: an authenticator app or a passkey |
| **Is the computer safe?** | The DNB agent: disk encryption, firewall, updates, and whether endpoint protection such as CrowdStrike is running | Apps for which your rules need a healthy computer stay closed |
| **Is it a company computer?** | Your device management (Intune, Jamf) | You mark each computer in the console by hand |

DNB then applies [your rules](guides/policies.md) and opens the app through the connector, or says why not.

## What goes where

| Tool | Do you need it? | Where it runs | How it connects to DNB |
|---|---|---|---|
| **DNB** | Yes | One Linux server, or Kubernetes | [Install it](install.md) |
| **DNB connector** | Yes, to reach private apps | Inside each private network, better two per network | [Connectors](guides/connectors.md) |
| **DNB agent** | For rules about computers | On every computer | [Devices](guides/devices.md#2-install-the-agent) |
| **Sign-in service** | Recommended for more than a few people | With its provider; Keycloak on a server of yours | Built in: [Single sign-on](guides/single-sign-on.md) |
| **Endpoint protection** | Recommended | On every computer | Nothing to do: the agent sees whether it runs. Its *alerts* reach DNB with an API key (CrowdStrike, Microsoft Defender) or a small script of yours (others) |
| **Device management** | Useful with many computers | With its provider | An API key for Intune or Jamf Pro ([how](guides/devices.md#intune-and-jamf-pro)), a small script of yours for others, or mark computers by hand |
| **Mail server** | Recommended | With your mail provider | Built in: console → **Settings → Email** |
| **Storage for backups** | Recommended | Any S3-compatible bucket | Built in: [Backup and restore](operations.md#backup-and-restore) |
| **Slack or Teams, Splunk, Prometheus, Vault** | Optional | Where you have them | Built in: [how](what-you-need.md#log-storage) |

## Three examples

### Small company, nothing to buy

- **Sign-in:** DNB's own accounts with an authenticator app, or [Keycloak](what-you-need.md#sign-in).
- **Computers:** the DNB agent. Windows brings Microsoft Defender. On a Mac or Linux, install a product DNB recognizes, or switch the requirement off.
- **Company computers:** marked by hand in the console.
- **Mail:** the company's own mail server.

### Company with Google Workspace or Microsoft 365

- **Sign-in:** Google or Microsoft Entra ID. Google doesn't tell DNB about the second factor: [read this first](guides/single-sign-on.md#both).
- **Computers:** the DNB agent with Defender or another product. Intune, if you have it, reports which computers are yours.
- **Mail:** Google's or Microsoft's mail relay.

### Larger company

- **Sign-in:** Okta or Entra ID, which also create and remove the accounts in DNB (SCIM).
- **Computers:** CrowdStrike or SentinelOne on every computer, and Intune or Jamf to manage them.
- **Log:** a copy of the audit log in Splunk or another log tool.
- **DNB:** on Kubernetes with a managed PostgreSQL, and two connectors in each network.

## Two tools people ask about

### CrowdStrike Falcon

You don't need it for DNB. If you have it, it works on two levels:

1. **By itself:** the DNB agent sees whether Falcon is running. If it isn't, apps that need a healthy computer stay closed.
2. **With an API key of Falcon:** Falcon's *alerts* reach DNB too. An alert raises the person's risk, and DNB closes the more sensitive apps first. DNB asks CrowdStrike itself; [how to connect it](guides/devices.md#5-connect-device-management-and-endpoint-protection).

DNB doesn't look for viruses or attacks on a computer. That stays the job of the endpoint protection.

### Keycloak or Okta

You need one sign-in service at most, and both do the same job for DNB. **Okta** is a paid service that someone else runs.
**Keycloak** is free, and you run and update it yourself.

If you choose Keycloak:

- Put it on a public address of its own with HTTPS (such as `login.example.com`). People's browsers and DNB must both reach it, and DNB refuses private addresses.
- Don't publish it through DNB. People would need to sign in before they can reach the sign-in page.
- Give it backups too. While it is down, nobody can sign in with it; keep [emergency accounts](outage.md#break-glass-access) for that.

The settings are in [Single sign-on](guides/single-sign-on.md).

## In which order

The [administrator guide](guides/administrator.md) goes through this step by step.

1. **[Install DNB](install.md)** and secure your own account.
2. **Set up email**, so that invitations arrive.
3. **[Connect a network](guides/connectors.md)** and publish one unimportant app.
4. **Connect your sign-in service**, and link your own account to it.
5. **[Look at the device requirements](guides/devices.md#3-decide-what-you-require) before anyone installs the agent.** At first DNB requires a *managed* computer, an encrypted disk, running endpoint protection and a recent system (macOS 26, or Windows 10 22H2 and later). Switch off what you can't meet yet.
6. **Install the agent** on a few computers, then on all.
7. **Publish the important apps**, with rules that need a second factor and a healthy computer.
8. **Add the rest when you want it:** device management, log storage, monitoring.

After each step everything works, so you can stop at any of them.

## What DNB doesn't replace

- **Endpoint protection:** DNB sees that it runs, but doesn't look for malware.
- **Device management:** DNB checks computers, but doesn't install software or change settings on them.
- **The rights inside your apps:** DNB decides who reaches an app. What someone may do in it is still up to the app.
- **Phones and tablets:** there is no DNB agent for them, so they open only low-sensitivity apps (guests, who can only look, also medium ones).

Products to choose from, free ones first: [the list](what-you-need.md). Ready? **[Install it](install.md)**.
