# Installation

Install DNB on your own server or cluster. At the end it runs at your address and you are signed in as the first administrator.

| | **[A. One server](#path-a--single-server-docker-compose)** | **[B. Kubernetes](#path-b--kubernetes-helm)** |
|---|---|---|
| Good for | Pilots, small and mid-size organizations | Larger organizations, no single point of failure |
| You need | A Linux server with Docker | A cluster with ingress-nginx and cert-manager, and a PostgreSQL database |
| Certificates | Created automatically | Through cert-manager |
| Time | about 20 minutes | about 1 hour |

Just want to look at it? [Try the demo](demo-walkthrough.md) on your own computer.

---

## Before you start (both paths)

**1. Choose two names under a domain you control.**

| Name | Example | For |
|---|---|---|
| Console | `access.example.com` | The portal, the console, connectors and devices |
| Apps | `apps.example.com` | Every web app gets an address below it, such as `wiki.apps.example.com` |

The console's name must not be below the apps' name. A separate domain for apps, such as `example-apps.com`, is even safer.

**2. Make sure you can download the images.** They are on GitHub for Intel and ARM processors: `ghcr.io/akhilgupta18/dnb-api`, `dnb-connector` and `dnb-backup`. If the download is *denied*, your GitHub account needs access to them: run `docker login ghcr.io` with an access token that may read packages, or build them yourself.

<details>
<summary>You can't reach GitHub, or use your own registry? Build them yourself.</summary>

```bash
for i in api connector backup; do
  docker build -f infra/docker/$i.Dockerfile -t registry.example.com/dnb-$i:0.1.0 .
  docker push registry.example.com/dnb-$i:0.1.0
done
```

Use these names wherever this guide shows the ones above, and set [`DNB_CONNECTOR_IMAGE`](configuration.md#addresses), so that the console shows your image in its commands.
</details>

---

## Path A — Single server (Docker Compose)

### A1. Prepare the server

- Linux with 2 processors, 4 GB of memory and 20 GB of disk. Enough for a pilot with up to about 1,000 people.
- Docker 24 or later with the Compose plugin. Check with `docker compose version`.
- A public address with ports **80 and 443** open (TCP, and UDP 443 for faster connections). No others.

### A2. Create two DNS records

Both point to the server:

```
access.example.com     A    203.0.113.10
*.apps.example.com     A    203.0.113.10
```

**Check:** `dig +short access.example.com` and `dig +short wiki.apps.example.com` both show your server's address. Don't go on before they do: certificates depend on it.

### A3. Configure

```bash
git clone --branch v0.1.0 https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb
cd dnb/infra/single-server
cp .env.example .env && chmod 600 .env
```

**Fill in `.env`:**

| Setting | Enter |
|---|---|
| `CONSOLE_HOST`, `APPS_DOMAIN` | Your two names |
| `ACME_EMAIL` | Your address, for notices about certificates |
| `ADMIN_EMAIL`, `ORG_NAME` | The first administrator and your organization |
| `DNB_ENCRYPTION_KEY` | The output of `openssl rand -base64 32` |
| `POSTGRES_PASSWORD` | The output of `openssl rand -hex 24` |
| `DNB_DB_PASSWORD` | The output of `openssl rand -hex 24`, run again |

**Create the key pair for backups:**

```bash
docker compose run --rm --no-deps backup keygen
```

Enter the **public** key it prints (`age1…`) as `BACKUP_AGE_RECIPIENTS` in `.env`.

**Now put two things in your password manager.** You can't get them back later:
- `DNB_ENCRYPTION_KEY`. Without it, stored secrets are lost.
- The **private** key for backups, `AGE-SECRET-KEY-1…`. Without it, no backup can be read. Don't leave it on the server.

### A4. Start

```bash
docker compose up -d
docker compose logs api | grep -E 'row-level security|inviteUrl|ready'
```

**Check:** you see three lines within a minute:
- `row-level security enforced`
- `Tenant bootstrapped …` with an `inviteUrl`
- `do-not-believe control plane ready`

Something else? See [Troubleshooting](troubleshooting.md#installing), or run `./diagnostics.sh`.

### A5. Sign in

Open the `inviteUrl` in your browser and choose a password. The first visit takes a few seconds, while the certificate is created. The link works once, for 24 hours.

**Done.** Go on with [After installation](#after-installation-both-paths).

### A6. Operate the single server

- **Upgrade, go back, undo:** [Upgrade](operations.md#upgrade-one-server)
- **Backups:** one is made at the first start and then every night. Check that **Overview** shows no warning, and set `BACKUP_S3_*` for a copy elsewhere. [Backup and restore](operations.md#backup-and-restore)
- **Logs:** `docker compose logs -f api`
- **A problem:** `./diagnostics.sh`

---

## Path B — Kubernetes (Helm)

### B1. Prerequisites

- Kubernetes 1.27 or later.
- [ingress-nginx](https://kubernetes.github.io/ingress-nginx/), installed in the `ingress-nginx` namespace. If yours lives elsewhere, set `networkPolicy.ingressNamespace`.
- [cert-manager](https://cert-manager.io/) with a DNS-01 issuer for your DNS provider. A wildcard certificate for `*.apps.example.com` can only be issued over DNS-01.
- PostgreSQL 16 or later, managed and with point-in-time recovery (RDS, Cloud SQL, Azure Database, Crunchy, …).
- `kubectl` and `helm` v3.

### B2. Database

Connect as an administrative user and create the application user. It must **not** be a superuser and must **not** have `BYPASSRLS`. It needs `CREATEROLE` so the first migration can create the row-level-security role `dnb_app` and grant it to itself:

```sql
CREATE ROLE dnb LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD '<strong password>';
CREATE DATABASE dnb OWNER dnb;
```

On managed services where `CREATEROLE` isn't available to the app user, an administrator can create the role and grant it once instead:

```sql
CREATE ROLE dnb_app NOLOGIN;
GRANT dnb_app TO dnb;
```

In production the API refuses to start, with a clear message, if row-level security would not be enforced.

### B3. DNS and TLS

Point both names at your ingress controller's load balancer:

```
access.example.com     CNAME   <ingress load balancer>
*.apps.example.com     CNAME   <ingress load balancer>
```

Request one certificate for both names; the chart expects it in the secret `dnb-tls`:

```yaml
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: { name: dnb-tls, namespace: do-not-believe }
spec:
  secretName: dnb-tls
  issuerRef: { kind: ClusterIssuer, name: letsencrypt-dns }   # your DNS-01 ClusterIssuer
  dnsNames: [access.example.com, "*.apps.example.com"]
```

```bash
kubectl create namespace do-not-believe
kubectl apply -f certificate.yaml
kubectl -n do-not-believe get certificate dnb-tls -w     # wait for READY=True
```

### B4. Secrets

Create the encryption key and **put it in your password manager now**. Without it, stored secrets are lost.

```bash
openssl rand -base64 32
```

Then create the secret:

```bash
kubectl -n do-not-believe create secret generic dnb-control-plane \
  --from-literal=DATABASE_URL='postgres://dnb:<password>@<host>:5432/dnb?sslmode=require' \
  --from-literal=DNB_ENCRYPTION_KEY='<the encryption key>' \
  --from-literal=DNB_BOOTSTRAP_ADMIN_EMAIL='you@example.com' \
  --from-literal=DNB_METRICS_TOKEN="$(openssl rand -hex 24)"
```

Use External Secrets, Vault or SOPS for this secret if you have them. To keep the encryption key itself in HashiCorp Vault, see [Encryption keys](configuration.md#encryption-keys).

### B5. Install

```bash
git clone --branch v0.1.0 https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb && cd dnb
helm upgrade --install dnb ./infra/helm/dnb-platform -n do-not-believe \
  --set publicUrl=https://access.example.com \
  --set ingress.host=access.example.com \
  --set appsDomain=apps.example.com
kubectl -n do-not-believe rollout status deploy/dnb-api
kubectl -n do-not-believe logs deploy/dnb-api | grep -E 'row-level security|inviteUrl|ready'
```

The chart's defaults:

- 2 replicas, which coordinate through the database;
- the published image of the chart's version;
- a NetworkPolicy, a PodDisruptionBudget, a read-only root filesystem and non-root execution.

All options are in `infra/helm/dnb-platform/values.yaml` and described in [Configuration](configuration.md). The plain manifests in `infra/kubernetes/` do the same without Helm.

Open the `inviteUrl` from the logs (valid 24 hours), choose a password and continue below.

### B6. Backups

Your managed PostgreSQL's point-in-time recovery comes first. DNB can also write encrypted copies to a bucket: set `backup.enabled=true` ([Backup and restore](operations.md#backup-and-restore)).

**Done.** Go on with the next section. Later: [Upgrade on Kubernetes](operations.md#upgrade-kubernetes).

---

## After installation (both paths)

**Check that it works:**

```bash
curl -fsS https://access.example.com/healthz     # {"status":"ok"}
curl -fsS https://access.example.com/readyz      # {"status":"ready", …}
```

Then follow the **[Administrator guide](guides/administrator.md)**. It starts with your own account and ends with your colleagues using their first app:

1. Secure your account
2. Invite a colleague
3. [Connect your network](guides/connectors.md) and publish an app
4. Email, single sign-on, emergency accounts, devices

Something doesn't work? [Troubleshooting](troubleshooting.md).
