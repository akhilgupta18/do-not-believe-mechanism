# Connectors in one private network, from the Helm chart of this repository.

terraform {
  required_version = ">= 1.7"
  required_providers {
    helm = { source = "hashicorp/helm", version = "~> 3.0" }
  }
}

resource "helm_release" "this" {
  name      = var.name
  namespace = var.namespace
  chart     = coalesce(var.chart, "${path.module}/../../../helm/dnb-connector")
  atomic    = true
  timeout   = 300

  values = concat([yamlencode({
    controlPlaneUrl = var.control_plane_url
    replicas        = var.replicas
    allowedTargets  = var.allowed_targets
    image           = { tag = var.image_tag }
    networkPolicy   = { enabled = true, egress = var.egress }
  })], var.extra_values)

  # In the state, like everything Terraform sends. It works for a short time and `replicas` registrations only.
  set_sensitive = [{ name = "enrollmentToken", value = var.enrollment_token }]
}
