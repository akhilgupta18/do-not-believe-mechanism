output "version" {
  description = "Version of DNB that is installed."
  value       = helm_release.this.metadata.app_version
}
