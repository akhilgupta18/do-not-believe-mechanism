variable "name" {
  description = "Name of the Helm release."
  type        = string
  default     = "dnb-connector"
}
variable "namespace" {
  description = "An existing namespace."
  type        = string
}
variable "control_plane_url" {
  description = "Address of the console, such as https://access.example.com."
  type        = string
  validation {
    condition     = startswith(var.control_plane_url, "https://")
    error_message = "control_plane_url must begin with https://."
  }
}
variable "enrollment_token" {
  description = "From the console: Connectors → the group → Add connector, for as many registrations as there are replicas."
  type        = string
  sensitive   = true
}
variable "replicas" {
  description = "Connectors. Two, so that one can fail."
  type        = number
  default     = 2
}
variable "image_tag" {
  description = "Version of the image. Empty: the chart's own."
  type        = string
  default     = ""
}
variable "allowed_targets" {
  description = "What the connectors may reach, whatever DNB says, such as 10.20.0.0/16:443 or *.corp.internal:443. Empty: every address that DNB names."
  type        = list(string)
  default     = []
}
variable "egress" {
  description = "What the connectors may reach, as NetworkPolicy egress rules. Better than everything: DNS, the control plane and your apps."
  type        = any
  default     = [{}]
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
