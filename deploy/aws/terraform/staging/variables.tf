variable "environment" {
  type    = string
  default = "staging"
}

variable "primary_region" {
  type    = string
  default = "us-east-1"
}

variable "primary_short" {
  description = "Short region name used in resource names."
  type        = string
  default     = "use1"
}

variable "primary_azs" {
  type    = list(string)
  default = ["us-east-1a", "us-east-1b", "us-east-1c"]
}

variable "primary_cidr" {
  type    = string
  default = "10.10.0.0/16"
}

variable "recovery_region" {
  # About 12 ms from us-east-1. A confirmed critical change waits for its synchronous write here,
  # several round trips; from us-west-2 (about 65 ms) heavier changes missed the 500 ms target.
  type    = string
  default = "us-east-2"
}

variable "recovery_short" {
  type    = string
  default = "use2"
}

variable "recovery_azs" {
  type    = list(string)
  default = ["us-east-2a", "us-east-2b", "us-east-2c"]
}

variable "recovery_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "kubernetes_version" {
  type    = string
  default = "1.34"
}

variable "api_allowed_cidrs" {
  description = "Who may reach the EKS API endpoints. Narrow this to your office and CI egress if you can."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "deployer_role_arn" {
  description = "The GitHub Actions deploy role from ../bootstrap (output deployer_role_arn)."
  type        = string
}

variable "node_instance_types" {
  type    = list(string)
  default = ["m7i.large"]
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "single_nat_gateway" {
  description = "Must match the region module's setting (it decides how many private route tables exist)."
  type        = bool
  default     = true
}

variable "deletion_protection" {
  description = "Protect stores and images from deletion. Off for a disposable staging."
  type        = bool
  default     = false
}

variable "public_ingress_cidrs" {
  description = "Who may reach the control plane's load balancer. Narrow it to your own addresses while staging serves plain HTTP."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "certificate_arn" {
  description = "An ACM certificate for the load balancer (needs a domain you own). Empty: HTTP only, on the load balancer's own address."
  type        = string
  default     = ""
}
