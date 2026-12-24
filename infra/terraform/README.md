# Terraform (placeholder)

Not yet implemented. Planned modules (each will be a self-contained module under this directory):

| Module | Purpose |
|---|---|
| `postgres` | Managed PostgreSQL 16 (RDS / Cloud SQL / Azure Flexible Server) with PITR enabled, private networking only |
| `secrets` | Secret-manager entries for `DATABASE_URL`, `DNB_ENCRYPTION_KEY` (32 random bytes, base64) and the bootstrap admin email |
| `cluster-addons` | An ingress controller, cert-manager, External Secrets Operator, kube-prometheus-stack |
| `control-plane` | `helm_release` of `infra/helm/dnb-platform` |
| `connector-vpc` | One connector deployment per private network, enrollment token passed from the secret manager |

Until then, use `infra/kubernetes/*.yaml` or the Helm charts directly (see `docs/install-kubernetes.md`).
