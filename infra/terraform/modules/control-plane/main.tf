# The control plane: the Helm chart of this repository, with the settings most installations need.
# The secrets are NOT here: they would end up readable in the Terraform state. Create the Secret yourself, or with External Secrets.

terraform {
  required_version = ">= 1.7"
  required_providers {
    helm = { source = "hashicorp/helm", version = "~> 3.0" }
  }
}

resource "helm_release" "this" {
  name      = var.name
  namespace = var.namespace
  chart     = coalesce(var.chart, "${path.module}/../../../helm/dnb-platform")
  atomic    = true # a release that doesn't become ready is taken back
  timeout   = 600

  values = concat([yamlencode({
    publicUrl      = var.public_url
    appsDomain     = var.apps_domain
    replicas       = var.replicas
    existingSecret = var.existing_secret
    extraCaCerts   = var.extra_ca_certs
    image          = { tag = var.image_tag }
    gateway        = { className = var.gateway_class, tlsSecret = var.tls_secret }
    backup         = { enabled = var.backups, existingSecret = var.backup_secret }
  })], var.extra_values)
}
