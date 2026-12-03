# Installation guide

From zero to a working installation: the control plane running on your domain, you signed in as the first administrator, one private application reachable through a connector, and a user opening it.

Choose one path:

| | **A. Single server (Docker Compose)** | **B. Kubernetes (Helm)** |
|---|---|---|
| Good for | Pilots, small and mid-size organizations | Production at scale, high availability |
| You provide | One Linux VM with Docker | A cluster with ingress-nginx, cert-manager and a managed PostgreSQL |
| TLS | Automatic (Caddy + Let's Encrypt, per hostname) | cert-manager, one certificate for the console and `*.apps` |
| Replicas | 1 | 2 or more |
| Time | ~20 minutes | ~1 hour |

Both paths end at [After installation](#after-installation-both-paths): the same first-week setup.

---

## Before you start (both paths)

**1. Pick two names under a domain you control.**

| Name | Example | Used for |
|---|---|---|
| Console host | `access.example.com` | Admin console, user portal, API, connector and agent endpoints |
| Apps domain | `apps.example.com` | Every published web app gets its own origin, `<alias>.apps.example.com` |

The apps domain must not contain the console host (apps never share the console's origin). Using a separate registrable domain for apps (e.g. `example-apps.com`) is even stronger.

**2. Container images.** Releases are published to GitHub Container Registry for `linux/amd64` and `linux/arm64`:

- `ghcr.io/akhilgupta18/dnb-api:<version>` (control plane, broker and console)
- `ghcr.io/akhilgupta18/dnb-connector:<version>` (connector)
- `ghcr.io/akhilgupta18/dnb-backup:<version>` (encrypted backups and restore)

If you can't pull them (air-gapped network, private registry), build and push your own from a checkout of this repository, then use your image names wherever this guide shows the ones above:

```bash
docker build -f infra/docker/api.Dockerfile       -t registry.example.com/dnb-api:0.1.3 .
docker build -f infra/docker/connector.Dockerfile -t registry.example.com/dnb-connector:0.1.3 .
docker build -f infra/docker/backup.Dockerfile    -t registry.example.com/dnb-backup:0.1.3 .
for i in api connector backup; do docker push registry.example.com/dnb-$i:0.1.3; done
```

When you use your own registry, also set `DNB_CONNECTOR_IMAGE` on the control plane so the connector commands shown in the console point at your image.

**3. Network.** Connectors in your private networks need only **outbound HTTPS (443)** to the console host. Nothing is opened inbound to your private networks.

---

## Path A — Single server (Docker Compose)

### A1. Prepare the server

- Linux VM with 2 vCPU, 4 GB RAM and 20 GB disk (a pilot for up to ~1,000 users).
- Docker Engine 24 or later with the Compose plugin (`docker compose version`).
- A public IP. Inbound **TCP 80 and 443** (and UDP 443 for HTTP/3) open to the internet. No other ports.

### A2. DNS

Create two records pointing at the server's public IP:

```
access.example.com     A    203.0.113.10
*.apps.example.com     A    203.0.113.10
```

Check that both resolve before continuing (`dig +short access.example.com`, `dig +short wiki.apps.example.com`).

### A3. Configure

```bash
git clone https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb   # or copy infra/single-server/ to the server
cd dnb/infra/single-server
cp .env.example .env && chmod 600 .env
openssl rand -base64 32   # → DNB_ENCRYPTION_KEY
openssl rand -hex 24      # → POSTGRES_PASSWORD
openssl rand -hex 24      # → DNB_DB_PASSWORD
```

Edit `.env`: set `CONSOLE_HOST`, `APPS_DOMAIN`, `ACME_EMAIL`, `ADMIN_EMAIL`, `ORG_NAME` and the three secrets.

**Back up `DNB_ENCRYPTION_KEY` now, somewhere other than this server** (a password manager or secret vault). Without it, identity-provider secrets, authenticator seeds and app signing secrets in the database cannot be decrypted.

### A4. Start

```bash
docker compose up -d
docker compose ps                 # postgres healthy, api and caddy running
docker compose logs api | grep -E 'row-level security|inviteUrl|ready'
```

Expect three lines:

- `row-level security enforced` (tenant isolation is active),
- `Tenant bootstrapped … inviteUrl: https://access.example.com/accept-invite#token=…`,
- `do-not-believe control plane ready`.

What the stack does:

- **PostgreSQL** creates the app user `dnb` on first start (`postgres-init.sh`). It is the database owner, *not* a superuser, and has `CREATEROLE`, which the first migration needs to create the row-level-security role `dnb_app`.
- **The API** runs migrations, enforces row-level security, creates your organization and prints a one-time invitation link for `ADMIN_EMAIL` (valid 24 hours).
- **Caddy** terminates HTTPS. It obtains a Let's Encrypt certificate the first time each hostname is visited: the console immediately, and an app's hostname when the app is first opened. It asks the API first, so it only ever requests certificates for the console and your existing apps.

### A5. First sign-in

Open the `inviteUrl` from the logs. The first visit to the console host can take a few seconds while its certificate is issued. Choose a password, then continue at [After installation](#after-installation-both-paths).

Continue with [Connectors on a Docker host](#connectors-on-a-docker-host) when you reach the connector step.

### A6. Operate the single server

- **Backups:** the `backup` service backs up the database daily, encrypted. Before the first start, run `docker compose run --rm backup keygen`, put the public key in `.env` as `BACKUP_AGE_RECIPIENTS` and store the private key offline. Set `BACKUP_S3_*` for an off-site copy. The console warns when backups stop. Restore with one command: see [Backup and restore](operations.md#backup-and-restore). Also keep a copy of `DNB_ENCRYPTION_KEY`, stored separately from the backups.
- **Is there something newer, or a known vulnerability?** Settings → Version and updates ([Updates](operations.md#updates)).
- **Upgrade:**
  1. Take a backup: `docker compose run --rm backup backup`. Note its name: you need it to undo the upgrade.
  2. If the release changed `docker-compose.yml`, `Caddyfile` or `diagnostics.sh` in `infra/single-server/`, replace yours (0.1.3: the compose file changed, `diagnostics.sh` is new), and add any new settings from `.env.example` to your `.env`.
  3. Set `DNB_VERSION` in `.env` to the new release, then run `docker compose pull && docker compose up -d`. Migrations run automatically and are additive.
  4. If the `Caddyfile` changed, run `docker compose restart caddy` (it reads the file only when it starts).
  5. Upgrade the connectors the same way, in `infra/connector-docker/`. They keep their credentials.
- **Roll back:** set the previous `DNB_VERSION` and run `docker compose up -d api`. The other services can stay as they are. The previous version runs on the newer database, and newer connectors keep working with it.
- **Undo an upgrade completely** (only if the newer database itself is the problem; everything since the backup is lost): set the previous `DNB_VERSION`, then restore the backup you took before upgrading: `docker compose stop api`, then `docker compose run --rm -T backup restore <backup name> --yes < private-key.txt`, then `docker compose up -d api`.
- **Logs:** `docker compose logs -f api` (structured JSON lines).
- **Something is wrong, or support asks:** `./diagnostics.sh` names the problems it finds and collects everything in one file without secrets ([Diagnostics](operations.md#diagnostics)).
- **Metrics:** set `DNB_METRICS_TOKEN`, then scrape `https://access.example.com/metrics` with that bearer token.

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

```bash
openssl rand -base64 32 > dnb-encryption.key     # back it up in your vault NOW
kubectl -n do-not-believe create secret generic dnb-control-plane \
  --from-literal=DATABASE_URL='postgres://dnb:<password>@<host>:5432/dnb?sslmode=require' \
  --from-literal=DNB_ENCRYPTION_KEY="$(cat dnb-encryption.key)" \
  --from-literal=DNB_BOOTSTRAP_ADMIN_EMAIL='you@example.com' \
  --from-literal=DNB_METRICS_TOKEN="$(openssl rand -hex 24)"
```

Production environments should manage this secret with External Secrets, Vault or SOPS. To keep the encryption key in Vault instead (Vault Transit), see the `DNB_KMS_PROVIDER` settings in [deployment.md](deployment.md).

### B5. Install

```bash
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

Other options are in `infra/helm/dnb-platform/values.yaml`; optional device mTLS is covered in [deployment.md](deployment.md#device-mtls-optional-recommended).

Open the `inviteUrl` from the logs (valid 24 hours), choose a password and continue below.

### B6. Smoke checks

```bash
curl -fsS https://access.example.com/healthz
curl -fsS https://access.example.com/readyz      # {"status":"ready","database":"pg",...}
```

Upgrades, rollback and runbooks: [deployment.md](deployment.md) and [operations.md](operations.md).

---

## After installation (both paths)

The console's **Onboarding** page tracks these steps.

1. **Secure your account.** Portal → **Security**: add an authenticator app, and ideally a passkey. The invitation session can set up the first authenticator for 30 minutes.
2. **Connect your identity provider** (Okta, Entra ID, Google, any OIDC or SAML 2.0): Admin → Identity providers → *Add*. The wizard shows the redirect URI or ACS URL to register at your IdP and runs a test login before you can enable it. Then link your own administrator account: Portal → *Security* → *Single sign-on* (administrators are never linked automatically). Then, optionally:
   - provision users and groups with SCIM (Identity providers → Provisioning);
   - verify your email domain (Settings → Email domains) so people only need their work email to sign in.
3. **Set up email** (Settings → Email): your own mail server, then **Send test email**. Invitations are then emailed, and administrators get alerts about emergency access, locked accounts, connectors, backups and policy requests, by email and in Slack or Teams (Settings → Alerts). You can skip this: invitation links can be copied by hand. See [Email and alerts](operations.md#email-and-alerts).
4. **Deploy a connector** in the network where your internal apps live. See [Connectors on a Docker host](#connectors-on-a-docker-host) or [On Kubernetes](#connectors-on-kubernetes).
5. **Publish your first application:** Admin → Applications → *Register*. Enter the internal hostname and port as the connector sees them, pick the connector group, and run **Test connectivity**. It works immediately after saving.
   - If the app uses HTTPS with a certificate from an internal CA, give the control plane that CA: set `NODE_EXTRA_CA_CERTS=/path/ca.pem` on the API and mount the file.
6. **Create a policy:** Admin → Policies → *New*. Start from a template such as *"Allow Engineering to access Wiki with MFA from registered devices"*, simulate it for one user, preview its impact, then save. Access is denied by default until a policy allows it.
7. **Devices.** Apps of medium sensitivity (the default) or higher only open from a registered device, whatever the policy says. Users run the device agent from Portal → My device. The default posture profile requires *managed* devices, so freshly enrolled devices stay `blocked` until an admin marks them managed or an MDM integration attests them. Relax this in Settings → Device posture while piloting.
8. **Test as a user.** Invite a colleague (Admin → Users → *Invite*, or sign in through your IdP), open the **portal**, and launch the app. If access is refused, the portal says exactly why and how to fix it.
9. **Audit.** Admin → Audit → *Verify integrity*. Optionally stream to your SIEM (Audit → Streaming).

More detail: [onboarding.md](onboarding.md) for administrators, and the guides in [DESIGN.md](DESIGN.md#part-iv--onboarding-guides) for application owners, end users, AI agents and auditors.

### Connectors on a Docker host

On a Linux host *inside* the private network:

1. Console → **Connectors** → your group → *Deploy connector* → generate a token for **2** registrations (valid 1 hour).
2. Run two connectors from `infra/connector-docker/`:

   ```bash
   cd infra/connector-docker
   DNB_CONTROL_PLANE_URL=https://access.example.com DNB_ENROLLMENT_TOKEN=dnbenroll_… docker compose up -d
   docker compose logs -f     # "registered with control plane", then "connector running"
   ```

3. The group turns **healthy** in the console within about 10 seconds. The token is not needed again: each connector keeps its own credential in its volume, so don't delete the volumes.

The console also shows single-container `docker run`, Kubernetes and Helm commands for the same token.

### Connectors on Kubernetes

```bash
helm upgrade --install dnb-connector ./infra/helm/dnb-connector -n dnb-connector --create-namespace \
  --set controlPlaneUrl=https://access.example.com --set enrollmentToken=dnbenroll_… --set replicas=2
```

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| API exits with `refusing to start: row-level security would not be enforced` | The database user is a superuser, has `BYPASSRLS`, or couldn't get the `dnb_app` role. Use a non-superuser with `CREATEROLE` (see A4/B2), or as an administrator run `GRANT dnb_app TO dnb;`. |
| API exits with `… must be a whole number` or `… is required in production` | A setting is missing or mistyped. The message names it. |
| Browser shows a certificate error on the console (single server) | DNS doesn't point at the server yet, or ports 80/443 are blocked. Run `docker compose logs caddy`. Let's Encrypt limits retries, so fix DNS first, then restart Caddy. |
| An app's hostname has no certificate (single server) | The app doesn't exist (or isn't a web app) yet. Caddy only gets certificates for existing apps. Publish it, then open it again. |
| Connector logs `Registration failed` | The token expired (1 hour) or was already used for its number of registrations. Generate a new one. |
| Connector logs `credential rejected` and exits with status 3 | The connector was revoked or deleted in the console. Remove its volume and enroll it again with a new token. |
| Connector logs `Control plane URL must use https://` | Use the public `https://` console URL. Plain http is only allowed for localhost and the local demo. |
| Opening an app shows "security certificate is not trusted" | The app uses an internal CA. Set `NODE_EXTRA_CA_CERTS` on the API (see step 5 above). |
| The first-admin link expired, or you are locked out | Set `DNB_PLATFORM_TOKEN` (`.env` or the Kubernetes secret) and restart, then issue a new super-admin invitation: `GET /platform/v1/tenants` for the id, then `POST /platform/v1/tenants/<id>/admin-invite` with `{"email":"you@example.com"}` and `Authorization: Bearer <token>` ([platform API](deployment.md#several-organizations-in-one-deployment-operator-api)). |

---

## For maintainers: publishing a release

1. Bump `version` in every `package.json` (then `npm install --package-lock-only --ignore-scripts`), `AGENT_VERSION` in `apps/agent/src/agent.ts`, `VERSION` in `apps/connector/src/connector.ts`, `version` and `appVersion` in `infra/helm/dnb-platform/Chart.yaml` and `infra/helm/dnb-connector/Chart.yaml`, and the default `DNB_VERSION`/image tags in `infra/single-server/.env.example`, `infra/single-server/docker-compose.yml`, `infra/connector-docker/docker-compose.yml`, `infra/kubernetes/*.yaml` and `DNB_CONNECTOR_IMAGE`'s default.
2. Add the version to `releases/releases.json` with its date and notes (a test fails until you do). Put fixed vulnerabilities under `advisories` (`id` `DNB-YYYY-N`, `severity`, `summary`, `introduced`, `fixed`), and raise `minimumSupported` when an old version gets no fixes any more.
3. Commit, then tag and push: `git tag v0.2.0 && git push origin v0.2.0`.
4. The **Release images** workflow (`.github/workflows/release.yml`):
   - checks that the tag matches the charts' `appVersion`;
   - runs the test suites;
   - builds the three images for amd64 and arm64 and scans them (Trivy, HIGH/CRITICAL);
   - pushes `X.Y.Z`, `X.Y` and `latest` with provenance and an SBOM;
   - creates the GitHub release with the notes and the signed `dnb-releases.json`.
5. The first time, open each package on GitHub (`dnb-api`, `dnb-connector`, `dnb-backup`) → *Package settings* and make it **public**. New GHCR packages from a private repository are private, so outside users can't pull them until you do.

**The signing key.** Installations accept only a `dnb-releases.json` signed with the private key that belongs to `RELEASE_KEYS` in `apps/api/src/lib/releases.ts`. Keep the private key in a password manager and as the secret `DNB_RELEASE_SIGNING_KEY` of the GitHub environment `release` (repository settings → Environments; under *Deployment branches and tags* allow only the tag pattern `v*`), nowhere else. A repository secret works too, but any workflow on any branch could read it. Without the secret the release workflow stops at its first step. To replace the key: `node --import tsx scripts/releases.ts keygen <file>`, add the public key next to the old one, release that version (still signed with the old key), then change the secret. If the key is lost, installations need a new version to trust a new one.

**An advisory between two releases:** add it to `releases/releases.json` on `main`, then sign and replace the file of the latest release:

```bash
DNB_RELEASE_SIGNING_KEY="$(cat release-signing-key.pem)" node --import tsx scripts/releases.ts sign dnb-releases.json
gh release upload v0.2.0 dnb-releases.json --clobber
```
