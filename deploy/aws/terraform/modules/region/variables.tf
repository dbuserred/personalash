variable "name" {
  description = "Name of this regional footprint, e.g. cp-staging-use1. Used for every resource."
  type        = string
}

variable "role" {
  description = "primary (the writer control plane) or recovery (its standby, the recovery store and the directory)."
  type        = string
  validation {
    condition     = contains(["primary", "recovery"], var.role)
    error_message = "role is primary or recovery."
  }
}

variable "cidr" {
  description = "VPC CIDR (a /16). Paired regions must not overlap: they are peered."
  type        = string
}

variable "azs" {
  description = "Three availability zones: the control plane, its nodes and the engine spread across them."
  type        = list(string)
  validation {
    condition     = length(var.azs) == 3
    error_message = "Give exactly three availability zones."
  }
}

variable "peer_cidrs" {
  description = "CIDRs of peered regions allowed to reach this region's store (the primary writes Tier 0 to the recovery store)."
  type        = list(string)
  default     = []
}

variable "kubernetes_version" {
  type    = string
  default = "1.34"
}

variable "api_allowed_cidrs" {
  description = "Who may reach the EKS API endpoint (CI runners and operators)."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "deployer_role_arn" {
  description = "IAM role the deploy workflow assumes; granted cluster admin through an EKS access entry."
  type        = string
  default     = ""
}

variable "node_ami_type" {
  type    = string
  default = "AL2023_x86_64_STANDARD"
}

variable "node_instance_types" {
  type    = list(string)
  default = ["m7i.large"]
}

variable "node_min_size" {
  type    = number
  default = 3
}

variable "node_desired_size" {
  type    = number
  default = 3
}

variable "legacy_node_group" {
  description = "Keep the original node group (default) beside hardened, the hop-limit-1 group, while deploy.sh node-swap moves the pods; false removes it."
  type        = bool
  default     = true
}

variable "node_max_size" {
  type    = number
  default = 6
}

variable "single_nat_gateway" {
  description = "One NAT gateway for the region (cheaper; staging) instead of one per AZ (production)."
  type        = bool
  default     = true
}

variable "enable_network_policy" {
  description = "Have the VPC CNI enforce Kubernetes NetworkPolicies (its network policy agent)."
  type        = bool
  default     = false
}

variable "enable_valkey" {
  description = "An ElastiCache Valkey for limits and caches shared by this region's API replicas (valkey.tf)."
  type        = bool
  default     = false
}

variable "valkey_node_type" {
  type    = string
  default = "cache.t4g.micro"
}

variable "valkey_replicas" {
  description = "Read replicas in other AZs, with automatic failover (0: one node, staging)."
  type        = number
  default     = 0
  validation {
    condition     = var.valkey_replicas >= 0 && var.valkey_replicas <= 5
    error_message = "valkey_replicas is 0 to 5."
  }
}

variable "db_name" {
  description = "Database created in the region's store."
  type        = string
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "db_log_retention_days" {
  description = "How long the store's postgresql log (connections, disconnections, errors) is kept in CloudWatch Logs."
  type        = number
  default     = 90
}

variable "flow_log_retention_days" {
  description = "How long the VPC's flow logs (flow_logs.tf) are kept in their S3 bucket."
  type        = number
  default     = 90
  validation {
    condition     = var.flow_log_retention_days >= 1
    error_message = "flow_log_retention_days must be at least 1."
  }
}

variable "enable_guardduty" {
  description = "A GuardDuty detector in this region with EKS audit logs, EKS runtime monitoring, S3 and RDS protection (guardduty.tf). Off: nothing GuardDuty-related is created."
  type        = bool
  default     = false
}

variable "guardduty_alert_email" {
  description = "Where this region's GuardDuty findings (medium severity and above) are emailed through SNS. Empty: no topic; findings stay in the console."
  type        = string
  default     = ""
}

variable "namespace" {
  description = "Kubernetes namespace the control plane and its engine run in."
  type        = string
  default     = "cp"
}

variable "engine_read_bucket_arns" {
  description = "Other regions' engine archives this region's engine may read (a replica cluster)."
  type        = list(string)
  default     = []
}

variable "engine_read_kms_key_arns" {
  description = "Keys those archives are encrypted under."
  type        = list(string)
  default     = []
}

variable "deletion_protection" {
  description = "Protect the store from deletion and keep a final snapshot. Off for a disposable staging."
  type        = bool
  default     = false
}

variable "force_destroy" {
  description = "Let `terraform destroy` delete a non-empty backup bucket."
  type        = bool
  default     = true
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "enable_restore_drills" {
  description = "An IAM role for the weekly restore drill's throwaway cluster (read-only on the engine archives; restore_drill.tf)."
  type        = bool
  default     = false
}

variable "enable_external_secrets" {
  description = "An IAM role (IRSA) for the External Secrets Operator, reading only external_secrets_secret_arns (external_secrets.tf)."
  type        = bool
  default     = false
}

variable "external_secrets_secret_arns" {
  description = "This region's copies of the secrets the operator may read: exact ARNs, no wildcards."
  type        = list(string)
  default     = []
}

variable "external_secrets_kms_key_arns" {
  description = "Customer managed keys those secrets are encrypted under (none for the AWS managed aws/secretsmanager key)."
  type        = list(string)
  default     = []
}

variable "ebs_csi_addon_version" {
  description = "The EBS CSI driver add-on version, e.g. v1.68.1-eksbuild.1. Null follows AWS's default for the cluster, which moves on its own."
  type        = string
  default     = null
}

variable "efs_csi_addon_version" {
  description = "The EFS CSI driver add-on version, e.g. v3.6.0-eksbuild.1. Null follows AWS's default for the cluster, which moves on its own."
  type        = string
  default     = null
}

variable "kyverno_ecr_repository" {
  description = "The ECR repository (its name, e.g. cp-staging/control-plane) whose image signatures Kyverno reads with a role of its own (kyverno.tf). Empty: no role, and Kyverno uses the node's."
  type        = string
  default     = ""
}
