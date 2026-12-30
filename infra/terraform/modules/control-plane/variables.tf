variable "name" {
  description = "Name of the Helm release."
  type        = string
  default     = "dnb"
}
variable "namespace" {
  description = "An existing namespace, with the Secrets named below in it."
  type        = string
  default     = "do-not-believe"
}
variable "public_url" {
  description = "Address of the console, such as https://access.example.com."
  type        = string
  validation {
    condition     = can(regex("^https://[a-z0-9.-]+$", var.public_url))
    error_message = "public_url must be https:// and a name, without a path or a slash at the end."
  }
}
variable "apps_domain" {
  description = "Domain of the published apps, such as apps.example.com. The console must not lie inside it."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", var.apps_domain)) && !endswith(var.public_url, ".${var.apps_domain}")
    error_message = "apps_domain must be a domain name, and the console (public_url) must not lie inside it."
  }
}
variable "existing_secret" {
  description = "Name of the Secret with DATABASE_URL, DNB_ENCRYPTION_KEY and, for the first installation, DNB_BOOTSTRAP_ADMIN_EMAIL."
  type        = string
  default     = "dnb-control-plane"
}
variable "extra_ca_certs" {
  description = "Name of a ConfigMap with ca.crt: the authority of your database's certificate, if it is not a public one (Amazon RDS, Cloud SQL)."
  type        = string
  default     = ""
}
variable "replicas" {
  description = "API pods. With 2 or more, one always stays while a node is emptied."
  type        = number
  default     = 2
  validation {
    condition     = var.replicas >= 1 && floor(var.replicas) == var.replicas
    error_message = "replicas must be a whole number from 1."
  }
}
variable "image_tag" {
  description = "Version of the images. Empty: the chart's own."
  type        = string
  default     = ""
}
variable "gateway_class" {
  description = "Your GatewayClass for Envoy Gateway."
  type        = string
  default     = "envoy"
}
variable "tls_secret" {
  description = "Name of the Secret with the certificate for the console and *.apps_domain."
  type        = string
  default     = "dnb-tls"
}
variable "backups" {
  description = "Encrypted daily backups to a bucket. Needs the Secret named in backup_secret."
  type        = bool
  default     = false
}
variable "backup_secret" {
  description = "Name of the Secret for the backups (its keys: infra/helm/dnb-platform/templates/backup-cronjob.yaml)."
  type        = string
  default     = "dnb-backup"
}
variable "chart" {
  description = "Where the chart is. Null: this repository's."
  type        = string
  default     = null
}
variable "extra_values" {
  description = "More values for the chart, as YAML documents. They win over the ones above."
  type        = list(string)
  default     = []
}
