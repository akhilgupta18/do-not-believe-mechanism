# Terraform modules

For Terraform 1.7 or later, or OpenTofu 1.8 or later.

| Module | What it sets up |
|---|---|
| [`modules/control-plane`](modules/control-plane) | DNB itself, from the Helm chart in `infra/helm/dnb-platform`, in a cluster you have |
| [`modules/connector`](modules/connector) | Connectors in one private network, from `infra/helm/dnb-connector` |
| [`modules/aws-postgres`](modules/aws-postgres) | PostgreSQL 16 on Amazon RDS: private, encrypted, TLS only, and restorable to any moment of the last 14 days |

[`examples/aws`](examples/aws) puts the first and the last together. The cluster itself, Envoy Gateway, DNS and certificates are not in here: follow [Install on Kubernetes](../../docs/install-kubernetes.md) for those.

## Secrets stay out of the state

Whoever can read a Terraform state can read everything in it. So the modules take the **name** of a Kubernetes Secret and never its content, and RDS makes its administrator password itself, in AWS Secrets Manager. The one exception is a connector's enrollment token: it works for a short time and a fixed number of registrations.

## With the example

```bash
cd infra/terraform/examples/aws
terraform init
terraform apply -target=module.database        # 1. the database
```

2. By hand, following [the guide](../../docs/install-kubernetes.md):
   - its step 2: connect as `dnb_admin` (address: the output `database_address`; password: in AWS Secrets Manager, in the entry that the output `database_admin_secret` names) and create DNB's own user and database;
   - its step 3: the namespace;
   - its step 4: the authority of the database's certificate, and the Secret `dnb-control-plane`:

     ```bash
     curl -fsSO https://truststore.pki.rds.amazonaws.com/global/global-bundle.pem
     kubectl -n do-not-believe create configmap rds-ca --from-file=ca.crt=global-bundle.pem
     ```

```bash
terraform apply                                # 3. DNB
```

## Tests

`scripts/check-terraform.sh` checks the format and runs the tests of each module with made-up providers: nothing is created, and no account is needed. The two Helm modules were also installed on a real cluster. The AWS module has **not** been applied to a real AWS account yet.
