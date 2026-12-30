# Products to choose from

Everything DNB relies on outside itself, whether you need it, and good choices for each. Free choices come first.
Only the first three are needed to start. What each one does for DNB: [How everything fits together](how-it-fits-together.md).

| | Needed? | For | Choices |
|---|---|---|---|
| [A server](#a-server) | **Yes** | Running DNB | Any Linux server with Docker |
| [A domain and DNS](#a-domain-and-dns) | **Yes** | The console's address and one per app | Any domain you control |
| [Certificates](#certificates) | **Yes** | HTTPS | Automatic, free (Let's Encrypt) |
| [Sign-in](#sign-in) | No | People sign in with their company account | DNB's own accounts, Keycloak, Authentik, Okta, Microsoft Entra ID, Google Workspace |
| [Email](#email) | Recommended | Invitations, sign-in codes, alerts | Your company's mail server, Amazon SES, Postmark, Mailgun, Microsoft 365, Google Workspace |
| [Backup storage](#backup-storage) | Recommended | A copy of the backups off the server | Any S3-compatible bucket |
| [Device management](#device-management) | No | Proving that computers belong to the company | By hand in the console, Intune or Jamf Pro directly, others (Kandji, Fleet) through a small script |
| [Endpoint protection](#endpoint-protection) | No | Requiring it on computers | Microsoft Defender, CrowdStrike, SentinelOne, and others the agent recognizes |
| [Log storage](#log-storage) | No | Keeping the audit log elsewhere too | Splunk, or any tool that receives JSON over HTTPS |
| [Chat alerts](#chat-alerts) | No | Alerts in a channel | Slack, Microsoft Teams |
| [Monitoring](#monitoring) | No | Graphs and alarms about DNB itself | Prometheus and Grafana |
| [Key management](#key-management) | No | Keeping the encryption key outside the server | HashiCorp Vault, AWS KMS |

## A server

Linux with 2 processors, 4 GB of memory and 20 GB of disk is enough for about 1,000 people. It needs
[Docker Engine](https://docs.docker.com/engine/install/) 24 or later with the Compose plugin, and ports 80 and 443 open
to the internet. Nothing else listens.

Any provider works: a virtual machine at Hetzner, DigitalOcean, Scaleway, OVHcloud, AWS EC2, Azure or Google Cloud,
or a server of your own with a public address. Ubuntu 24.04 LTS or Debian 12 are good choices.

Bigger, or no single point of failure? [Kubernetes](install-kubernetes.md) with a managed PostgreSQL.

## A domain and DNS

DNB needs two names under a domain you control: one for the console (`access.example.com`) and a wildcard for the apps
(`*.apps.example.com`, or better a domain of their own such as `*.example-apps.com`). Both point at your server.

Buy a domain at any registrar (Cloudflare, Namecheap, Gandi, Porkbun, OVHcloud, AWS Route 53…) and create two records
in its DNS settings, as in [step 2 of the installation](install.md#2-create-two-dns-records). Cloudflare users: set
both records to *DNS only* (grey cloud), so the certificates reach your server.

## Certificates

Nothing to buy. On one server, DNB's gateway gets free certificates from Let's Encrypt by itself, the first time each name is
visited, and renews them. On Kubernetes, [cert-manager](https://cert-manager.io/) does it, with a DNS-01 issuer for your
DNS provider (a wildcard certificate needs DNS-01).

## Sign-in

You don't need an identity provider to start. DNB has its own accounts with passwords, authenticator apps and passkeys:
invite people by email from the console.

To let people use their company account, and create and remove accounts automatically, connect one
([Single sign-on](guides/single-sign-on.md)):

| You have | Use |
|---|---|
| Nothing yet, and want it free | [Keycloak](https://www.keycloak.org/) or [Authentik](https://goauthentik.io/), self-hosted (OpenID Connect) |
| Microsoft 365 | Microsoft Entra ID (OpenID Connect, and SCIM for accounts) |
| Google Workspace | Google (OpenID Connect) |
| Okta | Okta (OpenID Connect, and SCIM for accounts) |
| ADFS, Ping, OneLogin, JumpCloud | SAML 2.0, or their OpenID Connect if they offer it |

## Email

DNB sends invitations, sign-in codes for recovery, and alerts. Without email, you copy invitation links from the
console and send them yourself.

Any mail server that accepts SMTP works. Set it up under **Settings → Email** in the console.

| Service | Server and port | Notes |
|---|---|---|
| Your company's mail server | as your IT provides | |
| Microsoft 365 | your domain's MX host (`<domain>.mail.protection.outlook.com`), 25, STARTTLS | An Exchange Online connector that accepts mail from your server's public address (*SMTP relay*), or [an app of your own, without a password](operations.md#mail-without-a-password-microsoft-365-and-google) |
| Google Workspace | `smtp-relay.gmail.com`, 587, STARTTLS | Turn on the SMTP relay service in the admin console, allowing your server's address; or [a service account](operations.md#mail-without-a-password-microsoft-365-and-google) |
| Amazon SES | `email-smtp.<region>.amazonaws.com`, 587, STARTTLS | Verify your domain; SMTP credentials from the SES console |
| Postmark, Mailgun, SendGrid, Brevo | from their dashboard, 587 | A free tier is enough for most organizations |

Many cloud providers block outgoing port 25 (AWS, Google Cloud, Azure, DigitalOcean): there, use a mail service on port 587.

Let the sender's domain pass SPF and DKIM (your mail service tells you which DNS records to add), or the mails land in spam.

## Backup storage

DNB backs itself up every night, encrypted, on the server. Keep a copy elsewhere too: any S3-compatible bucket.
[Backblaze B2](https://www.backblaze.com/cloud-storage) and [Cloudflare R2](https://www.cloudflare.com/developer-platform/r2/)
are inexpensive; AWS S3, Wasabi or your own [MinIO](https://min.io/) work the same. Create a bucket and a key that works
only there (list, read, write and delete), and set `BACKUP_S3_*` in `.env` ([Backup and restore](operations.md#backup-and-restore)).

## Device management

The DNB device agent checks computers itself: disk encryption, firewall, endpoint protection, the operating system's
version and, on Linux, more ([Devices](guides/devices.md)). What the agent can't prove is that a computer belongs to
the company. For that, mark computers as managed in the console by hand (on the device's page), or let your device
management say so. DNB asks Microsoft Intune and Jamf Pro itself ([how](guides/devices.md#intune-and-jamf-pro)). For
Kandji, Fleet and others, a small script or automation reads the state from their API and sends it to DNB
([Devices](guides/devices.md#others-through-a-webhook)).

## Endpoint protection

To require protection on computers, the agent looks for a running one it recognizes: Microsoft Defender, CrowdStrike
Falcon, SentinelOne, VMware Carbon Black, Palo Alto Cortex XDR, Trellix (FireEye) and Elastic. Another product? Add
its process names on the computers with `DNB_AGENT_EDR_PROCESSES` ([Devices](guides/devices.md)). The *alerts* of CrowdStrike Falcon and
Microsoft Defender can reach DNB with an API key; those of other products through a small script
([how](guides/devices.md#5-connect-device-management-and-endpoint-protection)).

## Log storage

The audit log is in DNB, tamper-evident. To keep a copy in your security tools, use **Audit log → Stream to your
SIEM**: Splunk directly (HTTP Event Collector), or any HTTPS endpoint that receives JSON or NDJSON, such as a log
shipper (Vector, Fluent Bit, Logstash) that forwards to Elastic, Datadog or Grafana Loki. Each delivery is signed, so
the receiver can check it came from DNB. The address must be reachable from the internet over https: DNB refuses
private addresses, so for a log server in your network put a small https entry in front of it.

## Chat alerts

Under **Settings → Alerts**, DNB can post to a Slack channel (an incoming webhook) or a Microsoft Teams channel
(a workflow that receives webhooks), next to or instead of email.

## Monitoring

DNB serves Prometheus metrics on `/metrics`, and the repository has alert rules (`infra/observability/`). Grafana shows
them. Without these, the console's **Overview** already shows connectors, backups and errors.

## Key management

The encryption key lives in `.env` by default (keep a copy in your password manager). To keep it in
[HashiCorp Vault](https://www.vaultproject.io/) or AWS KMS instead, see [Encryption keys](configuration.md#encryption-keys).
