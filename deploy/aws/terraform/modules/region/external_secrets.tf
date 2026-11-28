# External Secrets Operator (deploy/aws/README.md, "Secrets"): deploy.sh installs it in this
# region's cluster (namespace external-secrets, service account external-secrets), and it syncs
# cp-secrets from Secrets Manager with a refresh interval, so a secret rotated in AWS reaches the
# cluster without a deploy. Its role (IRSA, like every other pod identity here) may read exactly the
# secrets in external_secrets_secret_arns, this region's copies of this deployment's credentials:
# no wildcard, no other secret in the account, nothing but reads. The credentials secret uses
# Secrets Manager's AWS managed key (aws/secretsmanager), whose key policy already lets Secrets
# Manager decrypt for whoever may read the secret; external_secrets_kms_key_arns is for a secret on
# a customer managed key (kms:Decrypt on those keys only). IAM only: it costs nothing.

data "aws_iam_policy_document" "external_secrets" {
  count = var.enable_external_secrets ? 1 : 0
  statement {
    sid       = "ReadThisDeploymentsSecrets"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = var.external_secrets_secret_arns
  }
  dynamic "statement" {
    for_each = length(var.external_secrets_kms_key_arns) > 0 ? [1] : []
    content {
      sid       = "DecryptThem"
      actions   = ["kms:Decrypt"]
      resources = var.external_secrets_kms_key_arns
      condition {
        test     = "StringEquals"
        variable = "kms:ViaService"
        values   = ["secretsmanager.${data.aws_region.current.name}.amazonaws.com"]
      }
    }
  }
}

data "aws_region" "current" {}

resource "aws_iam_policy" "external_secrets" {
  count       = var.enable_external_secrets ? 1 : 0
  name        = "${var.name}-external-secrets"
  description = "${var.name}: External Secrets Operator reads this deployment's credentials, nothing else"
  policy      = data.aws_iam_policy_document.external_secrets[0].json
  tags        = local.tags

  lifecycle {
    precondition {
      condition     = length(var.external_secrets_secret_arns) > 0 && alltrue([for a in var.external_secrets_secret_arns : !strcontains(a, "*")])
      error_message = "enable_external_secrets needs the secrets' exact ARNs (external_secrets_secret_arns), without wildcards."
    }
  }
}

module "external_secrets_irsa" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.55"
  count   = var.enable_external_secrets ? 1 : 0

  role_name        = "${var.name}-external-secrets"
  role_policy_arns = { read = aws_iam_policy.external_secrets[0].arn }
  oidc_providers = {
    main = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["external-secrets:external-secrets"]
    }
  }
  tags = local.tags
}
