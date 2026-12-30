# An example to copy: the database on RDS, and the control plane in an existing EKS cluster.
# Two steps, because the database's address and DNB's own user go into the Secret first (README.md).

variable "cluster" {
  type = string
}
variable "public_url" {
  type = string
}
variable "apps_domain" {
  type = string
}

data "aws_eks_cluster" "this" {
  name = var.cluster
}

module "database" {
  source                    = "../../modules/aws-postgres"
  vpc_id                    = data.aws_eks_cluster.this.vpc_config[0].vpc_id
  subnet_ids                = data.aws_eks_cluster.this.vpc_config[0].subnet_ids
  client_security_group_ids = [data.aws_eks_cluster.this.vpc_config[0].cluster_security_group_id]
}

provider "helm" {
  kubernetes = {
    host                   = data.aws_eks_cluster.this.endpoint
    cluster_ca_certificate = base64decode(data.aws_eks_cluster.this.certificate_authority[0].data)
    exec                   = { api_version = "client.authentication.k8s.io/v1", command = "aws", args = ["eks", "get-token", "--cluster-name", var.cluster] }
  }
}

module "control_plane" {
  source      = "../../modules/control-plane"
  public_url  = var.public_url
  apps_domain = var.apps_domain
  # The ConfigMap from step 2 of the README: RDS certificates come from Amazon's own authority.
  extra_ca_certs = "rds-ca"
}

output "database_address" {
  value = module.database.address
}
output "database_admin_secret" {
  value = module.database.admin_secret_arn
}
