variable "name" {
  description = "Name of the database instance and what belongs to it."
  type        = string
  default     = "dnb"
}
variable "vpc_id" {
  description = "The network of the cluster."
  type        = string
}
variable "subnet_ids" {
  description = "Private subnets in at least two availability zones."
  type        = list(string)
  validation {
    condition     = length(var.subnet_ids) >= 2
    error_message = "RDS needs subnets in at least two availability zones."
  }
}
variable "client_security_group_ids" {
  description = "Security groups that may connect: those of the cluster's nodes or pods. Nobody else can."
  type        = list(string)
}
variable "instance_class" {
  description = "Size of the machine."
  type        = string
  default     = "db.t4g.medium"
}
variable "storage_gb" {
  description = "Storage to begin with. It grows by itself up to five times that."
  type        = number
  default     = 50
}
variable "multi_az" {
  description = "A second machine in another zone that takes over."
  type        = bool
  default     = true
}
variable "recovery_days" {
  description = "How far back the database can be restored, to any moment."
  type        = number
  default     = 14
  validation {
    condition     = var.recovery_days >= 1 && var.recovery_days <= 35
    error_message = "recovery_days must be 1 to 35: with 0, RDS turns point-in-time recovery off."
  }
}
variable "kms_key_arn" {
  description = "Your own key for the storage. Null: the one AWS manages."
  type        = string
  default     = null
}
variable "deletion_protection" {
  description = "Refuse to delete the database. Turn it off first when you really want to."
  type        = bool
  default     = true
}
