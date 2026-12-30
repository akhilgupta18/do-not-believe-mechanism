# Install it on Kubernetes

[1. Understand it](how-it-works.md) → [2. Try it](demo-walkthrough.md) → **3. Install it** → [4. Set it up](guides/administrator.md)

For larger organizations, or when DNB must survive the loss of a server. Plan about an hour. Everything else fits on [one server](install.md), which is much simpler.

## Have this ready

- Kubernetes 1.34 to 1.37, the versions Envoy Gateway 1.10 is [tested with](https://gateway.envoyproxy.io/news/releases/matrix/). Its versions are supported for about half a year (1.10 until May 2027), so plan to upgrade it regularly.
- [Envoy Gateway](https://gateway.envoyproxy.io/), which receives the traffic from outside (tested with version 1.10.1). If your cluster doesn't have it yet:

  ```bash
  helm install eg oci://docker.io/envoyproxy/gateway-helm --version v1.10.1 -n envoy-gateway-system --create-namespace
  kubectl apply -f - <<'EOF'
  apiVersion: gateway.networking.k8s.io/v1
  kind: GatewayClass
  metadata: { name: envoy }
  spec: { controllerName: gateway.envoyproxy.io/gatewayclass-controller }
  EOF
  ```

  If your GatewayClass isn't called `envoy`, set `gateway.className`. If Envoy Gateway runs in another namespace, set `networkPolicy.ingressNamespace`.

  <details>
  <summary>Using another gateway or ingress controller</summary>

  We have tested only Envoy Gateway. With another one, set `gateway.enabled=false`, tell the chart which pods may reach DNB (`networkPolicy.ingressNamespace` and `networkPolicy.ingressPodLabels`), and route to the chart's two services, both on port 80:

  | Requests | Service |
  |---|---|
  | `*.apps.example.com`, everything | `dnb-traffic` |
  | `access.example.com`, paths that begin with `/connector/` or `/api/tunnel/`, and `/api/portal/console` | `dnb-traffic` |
  | `access.example.com`, everything else | `dnb-api` |

  A request that reaches the wrong one is answered with 421. If your proxy can't tell paths apart, set `traffic.replicas=0`: then `dnb-api` does both, and both names go there. Your proxy must:

  - set `X-Forwarded-For` itself, and pass the `Host` header and the path unchanged;
  - pass WebSockets, and keep quiet connections open for an hour;
  - not limit or buffer request bodies.

  Don't use ingress-nginx: the Kubernetes project [ended it in March 2026](https://www.kubernetes.io/blog/2025/11/11/ingress-nginx-retirement/), and it gets no more security fixes.

  </details>
- The API pods may reach only DNS, PostgreSQL, mail servers and port 443; add other destinations, such as Vault on 8200, in `networkPolicy.extraEgress`.
- [cert-manager](https://cert-manager.io/) with a DNS-01 issuer for your DNS provider. A wildcard certificate for `*.apps.example.com` can only be issued over DNS-01.
- PostgreSQL 16, 17 or 18, managed and with point-in-time recovery (RDS, Cloud SQL, Azure Database, Crunchy, …).
- `kubectl`, and `helm` 3.14 or later.

## 1. Choose two names

| Name | Example | For |
|---|---|---|
| Console | `access.example.com` | Where everyone signs in |
| Apps | `apps.example.com` | Every website gets an address below it, such as `wiki.apps.example.com` |

The console's name must not be below the apps' name. Better still, use a separate domain for the apps, such as `example-apps.com`: then a page of an app can't set cookies for the console's domain.

## 2. Prepare the database

Connect as an administrative user and create the application user. It must **not** be a superuser and must **not** have `BYPASSRLS`. It owns the tables and runs the migrations. It needs `CREATEROLE`: at its first start the API creates the role `dnb_app`, which holds the app's privileges, and a login role of its own, `dnb_login_…`, a member of `dnb_app`. Requests always log in as that login role, never as the owner, so row-level security holds even against an SQL injection:

```sql
CREATE ROLE dnb LOGIN CREATEROLE NOSUPERUSER NOBYPASSRLS PASSWORD '<strong password>';
GRANT dnb TO CURRENT_USER;          -- from PostgreSQL 16 on, only who may act as a role can give it a database (a superuser doesn't need this)
CREATE DATABASE dnb OWNER dnb;
```

**Another installation on the same PostgreSQL server?** The role `dnb_app` is shared by the whole server, and only who made it may pass it on. For a second installation with a database user of its own, run once as administrator: `GRANT dnb_app TO <its user> WITH ADMIN OPTION;`

The master user of managed services (Amazon RDS, Cloud SQL, Azure Database for PostgreSQL) has `CREATEROLE`. If `pg_hba.conf` allows only certain users, allow the roles `dnb_login_…` too, with the same method as `dnb` (password, `scram-sha-256`). The login role's password is random and stays in the database, readable only by `dnb`.

In production the API refuses to start, with a clear message, if row-level security would not be enforced: if the user in `DATABASE_URL` or its login role is a superuser or exempt from row-level security, if the login role can act as the owner of the tables (for example because that role was granted to it), or if a connection pooler hands connections around.

## 3. DNS and certificate

Both names must lead to the load balancer of DNB's gateway. It gets its address during step 5, so add these records right after it:

```
access.example.com     →   <address of the gateway>     (A for an IP address, CNAME for a name)
*.apps.example.com     →   <address of the gateway>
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

## 4. Create the secrets

Create the encryption key and **put it in your password manager now**. Without it, stored secrets are lost.

```bash
openssl rand -base64 32
```

`sslmode=require` checks the database's certificate. Managed databases often use an authority of the provider's own (Amazon RDS, Cloud SQL): download its file from the provider, and tell the chart about it in step 5. Don't switch the check off.

```bash
kubectl -n do-not-believe create configmap extra-ca --from-file=ca.crt=<the provider's file>      # then add --set extraCaCerts=extra-ca in step 5
```

Then create the secret:

```bash
kubectl -n do-not-believe create secret generic dnb-control-plane \
  --from-literal=DATABASE_URL='postgres://dnb:<password>@<host>:5432/dnb?sslmode=require' \
  --from-literal=DNB_ENCRYPTION_KEY='<the encryption key>' \
  --from-literal=DNB_BOOTSTRAP_ADMIN_EMAIL='you@example.com' \
  --from-literal=DNB_METRICS_TOKEN="$(openssl rand -hex 24)"
```

Use External Secrets, Vault or SOPS for this secret if you have them. To keep the encryption key itself in HashiCorp Vault or AWS KMS, see [Encryption keys](configuration.md#encryption-keys).

## 5. Install

```bash
git clone --branch v0.1.0 https://github.com/akhilgupta18/do-not-believe-mechanism.git dnb && cd dnb
helm upgrade --install dnb ./infra/helm/dnb-platform -n do-not-believe \
  --set publicUrl=https://access.example.com \
  --set appsDomain=apps.example.com
kubectl -n do-not-believe rollout status deploy/dnb-api deploy/dnb-traffic
kubectl -n do-not-believe logs -l app.kubernetes.io/name=dnb-api --prefix --tail=-1 | grep -E 'row-level security|inviteUrl|ready'
kubectl -n do-not-believe get gateway dnb-api          # PROGRAMMED must be True; ADDRESS is for your DNS records (step 3)
```

If PROGRAMMED stays False, `kubectl -n do-not-believe describe gateway dnb-api` says why. Usually the certificate `dnb-tls` isn't ready, or the cluster gives out no load balancer addresses.

The chart's defaults:

- 2 replicas of each part (`dnb-api` and `dnb-traffic`), which coordinate through the database;
- at most 512 MiB of memory for each pod. That is enough for some hundred people; in our [measurements](perf/baseline.md) a copy under full load needed up to 545 MB, and the cluster ends a pod that goes over its limit. Raise `resources.limits.memory` in time, for example to `1Gi`;
- the published image of the chart's version;
- a gateway with one proxy pod. For two, so that one can fail, set `replicas` in an [`EnvoyProxy`](https://gateway.envoyproxy.io/docs/tasks/operations/customize-envoyproxy/) for your GatewayClass;
- a NetworkPolicy (needs a network plugin that enforces them, such as Calico or Cilium), a PodDisruptionBudget, a read-only root filesystem and non-root execution.

All options are in `infra/helm/dnb-platform/values.yaml` and described in [Configuration](configuration.md). The plain manifests in `infra/kubernetes/` do the same without Helm, except for the backup job, your own certificate authority and client certificates.

Open the `inviteUrl` from the logs (valid 24 hours), choose a password and continue below. Only the pod that set up the database prints it, so the command above reads the logs of all pods (with the plain manifests, use `-l app=dnb-api`). If the line is gone, [invite an administrator](multiple-organizations.md#recover-access) instead.

## 6. Turn on backups

Your managed PostgreSQL's point-in-time recovery comes first. DNB can also write encrypted copies to a bucket:

1. Create the key pair and keep the private key offline: `docker run --rm ghcr.io/akhilgupta18/dnb-backup:0.1.0 keygen`.
2. Give it a database role that sees every row and can record its results. As a database administrator:

   ```sql
   CREATE ROLE dnb_backup LOGIN BYPASSRLS PASSWORD '<strong password>';
   GRANT pg_read_all_data TO dnb_backup;
   ```

   Then, after DNB's first start, connected to the database `dnb` as the user `dnb`:

   ```sql
   GRANT INSERT ON backup_runs TO dnb_backup;
   GRANT USAGE ON SEQUENCE backup_runs_id_seq TO dnb_backup;
   ```

   Some managed services don't let anyone create a role with `BYPASSRLS`. Without it the backup stops with an error about row-level security, and never leaves rows out silently: use the service's own backups and point-in-time recovery there.

   A restore needs more rights ([Restore on Kubernetes](operations.md#restore-on-kubernetes)).
3. Create the secret `dnb-backup`. Its keys are listed in `infra/helm/dnb-platform/templates/backup-cronjob.yaml`. Add `PGSSLMODE=verify-full`, so that the job checks the database's certificate, too: with `extraCaCerts` it uses your file; for a certificate from a public authority also add `PGSSLROOTCERT=system`, or, if you use `extraCaCerts` for something else, set the Helm value `backup.sslRootCert=system`.
4. Set `backup.enabled=true` ([Backup and restore](operations.md#backup-and-restore)).

## 7. Check and sign in

```bash
curl -fsS https://access.example.com/readyz      # {"status":"ready"}
```

Open the `inviteUrl` from step 5 and choose a password.

**DNB is running.** Next: **[4. Set it up](guides/administrator.md)**, from your own account to the first app a colleague opens. Something doesn't work? [Troubleshooting](troubleshooting.md).

## For later

- **Terraform or OpenTofu:** the chart and an RDS database as modules, in [`infra/terraform`](../infra/terraform/README.md).
- **Upgrade:** [Upgrade on Kubernetes](operations.md#upgrade-kubernetes)
- **Your own image registry:** build the images, and set `image.repository` and, with backups, `backup.image.repository` (and the image in `infra/kubernetes/restore.yaml`).

  ```bash
  for i in api connector backup; do
    docker build -f infra/docker/$i.Dockerfile -t registry.example.com/dnb-$i:0.1.0 .
    docker push registry.example.com/dnb-$i:0.1.0
  done
  ```

  Use these names wherever this guide shows the ones above, and set [`DNB_CONNECTOR_IMAGE`](configuration.md#addresses), so that the console shows your image in its commands. Its Helm command names no image: add `--set image.repository=registry.example.com/dnb-connector` there.
