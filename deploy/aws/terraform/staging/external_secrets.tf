# Secrets from Secrets Manager, synced by the cluster itself (deploy/aws/README.md, "Secrets"): the
# External Secrets Operator in each region (deploy.sh installs it) keeps cp-secrets in step with the
# credentials secret (main.tf), refreshing every external_secrets_refresh_interval, so a value
# rotated in AWS reaches the cluster without a deploy (and the pods with `deploy.sh rotate`). Its
# IAM role per region (modules/region/external_secrets.tf) may read only that region's copy of this
# deployment's credentials secret, by exact ARN. On by default: IAM roles cost nothing, and the
# operator's three pods fit in the nodes' spare room (about 30m CPU, 200 MiB).
#
# Off (enable_external_secrets = false), deploy.sh writes cp-secrets itself on every deploy, as it
# did before: it reads the secret with its own credentials and passes the values through an env file.
# The mail relay's credentials (mail.tf) are separate secrets that `deploy.sh mail` copies when the
# mode is set; they stay out of the operator's reach.

variable "enable_external_secrets" {
  description = "Sync cp-secrets from Secrets Manager with the External Secrets Operator (IRSA, read-only on this deployment's secret). Off: deploy.sh writes it on each deploy."
  type        = bool
  default     = true
}

variable "external_secrets_refresh_interval" {
  description = "How often the operator re-reads the secret (a Go duration). Each read is one GetSecretValue ($0.05 per 10,000)."
  type        = string
  default     = "1h"
  validation {
    condition     = can(regex("^[0-9]+(s|m|h)$", var.external_secrets_refresh_interval))
    error_message = "external_secrets_refresh_interval is a duration such as 15m or 1h."
  }
}

locals {
  # The recovery region reads its own replica of the secret: the same ARN in that region.
  control_plane_secret_arns = {
    primary  = aws_secretsmanager_secret.control_plane.arn
    recovery = replace(aws_secretsmanager_secret.control_plane.arn, ":${var.primary_region}:", ":${var.recovery_region}:")
  }
  external_secrets_config = {
    enabled          = var.enable_external_secrets
    refresh_interval = var.external_secrets_refresh_interval
  }
}
