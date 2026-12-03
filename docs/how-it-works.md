# How it works

A 5-minute introduction. No networking background needed.

## The problem

A VPN puts a person's computer *inside* your network. From there it can often reach far more than that person needs, and so can whoever stole their password or laptop.

DNB turns this around. Nobody joins the network. People open **one app at a time**, and every time they do, DNB asks: *should this person, on this computer, open this app, right now?*

## The parts

```mermaid
flowchart LR
  B["Person's browser<br/>or <b>dnb</b> client"] -->|"1 · open GitLab"| CP
  DA["Device agent<br/>on their computer"] -->|"reports its state"| CP
  subgraph S["Your server or cluster"]
    CP["<b>Control plane</b><br/>portal, console, rules, log"] --- DB[("Database")]
  end
  subgraph N["Your private network"]
    CO["<b>Connector</b>"] -->|"3"| APP["GitLab"]
  end
  CO ==>|"outgoing connection, always open"| CP
  CP -->|"2 · allowed"| CO
```

| Part | What it does | Where it runs |
|---|---|---|
| **Control plane** | Signs people in, decides, passes traffic on, keeps the log. It contains the **portal** for everyone and the **console** for administrators. | Your server or Kubernetes cluster |
| **Connector** | The bridge into a private network. It calls out to the control plane, so your firewall needs no opening. It reaches only the apps you registered. | Inside each private network, at least two per network |
| **Device agent** (`dnb-agent`) | Reports whether a computer is encrypted, protected and up to date. It only reads; it changes nothing. | People's computers |
| **Client** (`dnb`) | Connects SSH, database and similar programs. Websites don't need it. | Computers of people who use such apps |

## What happens when someone opens an app

1. Alice clicks **GitLab** in the portal.
2. DNB collects what it knows: she is in *Engineering*, signed in with a second factor, and her laptop is encrypted and was checked a few minutes ago.
3. It looks for a rule that allows this. **Without one, the answer is no.** A rule that forbids it always wins.
4. GitLab opens at its own address, such as `gitlab.apps.example.com`. Her requests travel through the connector to the real GitLab, which is also told who she is.
5. DNB keeps checking while she works. If her account is disabled, her laptop loses its encryption or the rule changes, her next click is refused.
6. The decision and its reasons are in the audit log.

If the answer is no, Alice sees the reasons and what to do about each one.

![Refused: why, and how to fix it](images/access-denied.png)

## The ideas behind the rules

**Sensitivity.** You mark each app as low, medium, high or critical. Every level has minimum requirements that no rule can weaken:

| Sensitivity | Always required |
|---|---|
| Low | No serious warning signs on the account |
| Medium (the default) | A registered device |
| High | A second sign-in factor and a device without serious problems |
| Critical | A passkey or security key, and a healthy device managed by your IT |

**Device state.** *Healthy* means all checks passed. *Warning* means something advisory failed. *Blocked* means something required is missing. *Unknown* means no device is registered.

**Sign-in strength.** A password is the weakest, then a password with a code (MFA), then a passkey or security key, which can't be phished.

**Risk.** Warning signs, such as repeated failed sign-ins or an alert from your endpoint protection, raise a person's risk score. Rules can set a maximum.

## If something fails

DNB refuses when it can't check. There is no "let everyone in" switch. Instead you prepare: sealed **emergency accounts** for when single sign-on is down, **emergency mode** for critical apps when device checks can't be trusted, and a separate way in for administrators if DNB itself is down. See [Outage runbook](operations.md#outage-runbook).

## Limitations

Know these before you choose DNB:

- **DNB is in the path.** When it is down, the apps behind it can't be reached through it. Run two or more copies on Kubernetes if you can't accept that.
- **You build the agent and the client yourself.** Releases contain server images only, so you create `dnb-agent` and `dnb` with one command per operating system. They aren't code-signed, and Windows and macOS may warn about that ([how](guides/devices.md#1-build-the-programs)).
- **The agent reports what the computer tells it.** Someone with administrator rights on their own machine can lie to it. Require *managed* devices for important apps.
- **Device management and endpoint protection** (Intune, Jamf, CrowdStrike and so on) connect through signed webhooks, for which you need a small adapter.
- **Browser isolation is a restricted mode**: read-only, without downloads. It isn't a remote browser.
- **Mail servers that only allow OAuth sign-in** (some Microsoft 365 and Google accounts) aren't supported. Use a relay or an app password.
- **No mobile agent.** Phones and tablets can't report their state themselves.

The full list of known risks is in the [threat model](threat-model.md#6-residual-risks-and-planned-work).

## Words you will meet

| Word | Meaning |
|---|---|
| **App** | Anything private you publish: a website, SSH server, database, Kubernetes API or other service |
| **Connector group** | The connectors of one network. Apps belong to a group, so any of its connectors can serve them |
| **Policy** | A rule that allows or forbids something, such as *"Allow Engineering to access GitLab with MFA"* |
| **Guardrail** | The minimum requirement of a sensitivity level |
| **Monitor mode** | A policy on trial: DNB records what it would do but doesn't apply it |
| **Posture** | The security state of a device |
| **Managed device** | A device your IT vouches for. Nobody can claim this for themselves |
| **Identity provider (IdP)** | The service your staff sign in with, such as Okta, Microsoft Entra ID or Google |
| **SCIM** | A standard by which the identity provider creates and disables accounts automatically |
| **Passkey** | Signing in with a fingerprint, face, PIN or security key instead of a password |
| **MFA** | Multi-factor authentication: a second proof besides the password |
| **EDR / MDM** | Endpoint protection software / software that manages computers |
| **SIEM** | A system that collects security logs |
| **Access session** | One person's permission to use one app, for up to an hour at a time |
| **Audit event** | One entry in the log: who, what, when, from where, and why it was allowed or refused |
| **Agent** | Careful, two meanings: the *device agent* is a program on a computer; an *AI agent* is software that uses your apps |

Next: [try the demo](demo-walkthrough.md) or [install it](install.md).
