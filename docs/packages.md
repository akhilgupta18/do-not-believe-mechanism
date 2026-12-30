# The four packages

DNB comes as four container images. You rarely handle them yourself: the [single-server setup](install.md) and the [Helm charts](install-kubernetes.md) fetch the ones you need. This page says what each one is, for when you decide what may run where.

| Package | What it is | Where it runs | Do you need it? |
|---|---|---|---|
| **`dnb-api`** | DNB itself | Your server or Kubernetes cluster | Always |
| **`dnb-connector`** | The link into a private network | Inside each network with private apps | Always, at least one |
| **`dnb-backup`** | Nightly encrypted backups, and the restore | Next to the database | Yes, unless your database provider makes backups you trust |
| **`dnb-gateway`** | HTTPS for the single server | In front of `dnb-api` | Only on a single server. On Kubernetes, [Envoy Gateway](install-kubernetes.md#have-this-ready) does this |

They are published at `ghcr.io/akhilgupta18/`, for Intel/AMD (`amd64`) and ARM (`arm64`). All four of a release have the same version. Use a full version such as `0.1.0`; `latest` is the newest release.

## `dnb-api`: DNB itself

Everything people see and everything that decides: the portal, the admin console, sign-in, the rules, the audit log, and the traffic to your apps. It also signs in to SSH servers, databases and Kubernetes clusters, records sessions, and shows them in the browser.

- **Needs:** a PostgreSQL database and an encryption key (`DNB_ENCRYPTION_KEY`). Settings: [Configuration](configuration.md).
- **Port:** 8080, plain HTTP. Put `dnb-gateway` or your cluster's gateway in front of it, never the internet directly.
- **Two parts:** it normally runs twice, as `api` (sign-in, portal, console, rules) and as `traffic` (the apps, connectors, SSH, databases). If one fails, the other goes on. [Why](architecture.md#two-parts)
- **Keeps:** nothing of its own; everything is in the database. You can run several copies of each.
- **Runs as** user 10001, without root rights.

## `dnb-connector`: the link into your network

A small program next to your private apps. It connects out to `dnb-api` and passes traffic only to apps that you published. It decides nothing and can't read the traffic of `https` apps, SSH and databases with TLS.

- **Needs:** the address of DNB, an enrollment token for the first start, and a way to reach the apps. [Connectors](guides/connectors.md).
- **Port:** none. It only makes outgoing connections, so you open nothing in your firewall.
- **Keeps:** its own key and certificate in `/var/lib/dnb-connector`. Give each connector its own volume.
- **Runs as** user 10001, without root rights. Run two in each network, so one can fail.

## `dnb-backup`: backups and restore

Backs up the database every night, encrypts it, and stores it in a folder, in S3-compatible storage, or both. It only has the public half of the backup key: whoever breaks into the server can't read old backups with it.

- **Needs:** a database account that may read everything, and the public backup key. `dnb-backup keygen` makes the pair; **keep the private half somewhere else**, because without it nobody can restore. [Backup and restore](operations.md#backup-and-restore).
- **Port:** none.
- **Keeps:** the backups, in `/backups`, if you don't use S3 only.
- **Not in the backup:** `DNB_ENCRYPTION_KEY`. Keep a copy of it too.

## `dnb-gateway`: HTTPS for the single server

The door to the internet in the single-server setup. It gets certificates from Let's Encrypt (or another authority that speaks ACME, `ACME_DIRECTORY`), renews them, and passes requests on to `dnb-api`. A [certificate of your own](install-offline.md#3-put-your-certificate-there) works too.

- **Needs:** ports 80 and 443, and DNS names that point to the server. [Install on one server](install.md).
- **Keeps:** certificates, in `/data`. Keep this volume, or it has to ask for new ones after each start.
- **Runs as** user 10001. Inside is one program and nothing else: no shell and no system tools.

## Programs for people's computers

These are not container images. They are attached to each [release](https://github.com/akhilgupta18/do-not-believe-mechanism/releases), for Linux, macOS (Apple silicon) and Windows:

| Program | What it does |
|---|---|
| **`dnb`** | Opens SSH, databases, Kubernetes and similar apps on the own computer, or in a CI job ([users](guides/users.md), [services](guides/services.md)) |
| **`dnb-agent`** | Tells DNB whether the computer is encrypted, protected and up to date ([devices](guides/devices.md)) |

## Check where they come from

The release workflow scans each image for known holes, and records how it was built and what is inside:

```bash
docker buildx imagetools inspect ghcr.io/akhilgupta18/dnb-api:0.1.0 --format '{{ json .Provenance }}'
docker buildx imagetools inspect ghcr.io/akhilgupta18/dnb-api:0.1.0 --format '{{ json .SBOM }}'
```

For `dnb` and `dnb-agent`: `gh attestation verify <file>` with the options in [Get the programs](guides/devices.md#1-get-the-programs). `SHA256SUMS` alone only finds broken downloads.
