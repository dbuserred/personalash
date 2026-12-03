# Kyverno's own identity (deploy/aws/README.md, "EFS and the metadata service"). Its controllers
# read our images' signatures and SLSA provenance from ECR (policies/cluster-policies.yaml,
# strata-signed-images) through the AWS SDK's default credentials. Without a role of their own that
# is the node's role, fetched from the metadata service two hops away: the hop limit of 1 (phase 2)
# would close that, and in Enforce every pod of ours would then be refused. deploy.sh annotates
# Kyverno's service accounts with this role (IRSA) once it exists. Read-only, on this deployment's
# repository only, plus the registry token (ecr:GetAuthorizationToken takes no resource). IAM only:
# it costs nothing.
#
# Plain resources, not the IRSA module: a new module call needs `terraform init`, which may install
# a newer release of the module than the other calls use.

locals {
  kyverno_on = var.kyverno_ecr_repository != ""
  # The Kyverno chart's service accounts (release "kyverno", namespace kyverno) that use the
  # registry client: the admission controller verifies images; the reports and background
  # controllers share the same client configuration.
  kyverno_service_accounts = [
    "system:serviceaccount:kyverno:kyverno-admission-controller",
    "system:serviceaccount:kyverno:kyverno-reports-controller",
    "system:serviceaccount:kyverno:kyverno-background-controller",
  ]
}

data "aws_iam_policy_document" "kyverno_trust" {
  count = local.kyverno_on ? 1 : 0
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [module.eks.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "${module.eks.oidc_provider}:aud"
      values   = ["sts.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "${module.eks.oidc_provider}:sub"
      values   = local.kyverno_service_accounts
    }
  }
}

resource "aws_iam_role" "kyverno" {
  count              = local.kyverno_on ? 1 : 0
  name               = "${var.name}-kyverno"
  description        = "${var.name}: Kyverno reads image signatures from ECR (IRSA)"
  assume_role_policy = data.aws_iam_policy_document.kyverno_trust[0].json
  tags               = local.tags
}

data "aws_iam_policy_document" "kyverno_ecr" {
  count = local.kyverno_on ? 1 : 0
  statement {
    sid       = "RegistryToken"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid = "ReadOurRepository"
    actions = [
      "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:DescribeImages",
      "ecr:DescribeRepositories", "ecr:GetDownloadUrlForLayer", "ecr:ListImages",
    ]
    resources = ["arn:${data.aws_partition.current.partition}:ecr:*:${data.aws_caller_identity.current.account_id}:repository/${var.kyverno_ecr_repository}"]
  }
}

resource "aws_iam_policy" "kyverno_ecr" {
  count       = local.kyverno_on ? 1 : 0
  name        = "${var.name}-kyverno-ecr"
  description = "${var.name}: Kyverno reads image signatures from this deployment's ECR repository"
  policy      = data.aws_iam_policy_document.kyverno_ecr[0].json
  tags        = local.tags
}

resource "aws_iam_role_policy_attachment" "kyverno_ecr" {
  count      = local.kyverno_on ? 1 : 0
  role       = aws_iam_role.kyverno[0].name
  policy_arn = aws_iam_policy.kyverno_ecr[0].arn
}
