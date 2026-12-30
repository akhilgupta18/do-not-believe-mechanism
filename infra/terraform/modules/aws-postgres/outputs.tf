output "address" {
  description = "Host name of the database, for DATABASE_URL."
  value       = aws_db_instance.this.address
}
output "admin_secret_arn" {
  description = "Secrets Manager entry with the administrator's password. Only for creating DNB's own user (docs/install-kubernetes.md, step 2)."
  value       = aws_db_instance.this.master_user_secret[0].secret_arn
}
