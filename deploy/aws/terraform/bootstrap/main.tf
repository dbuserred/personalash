# Run once per AWS account, with local state, by someone with admin rights:
#   the bucket the staging state lives in, GitHub's OIDC provider, and the role GitHub Actions
#   assumes to deploy. That role can push images and deploy to the clusters; it cannot change
#   infrastructure (Terraform runs as a person, see deploy/aws/README.md).

terraform {
  required_version = ">= 1.10"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.95"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = { "cp:environment" = var.environment, "cp:managed-by" = "terraform" }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "environment" {
  type    = string
  default = "staging"
}

variable "github_repository" {
  description = "owner/name of the repository whose workflows may deploy."
  type        = string
}

variable "github_environment" {
  description = "Only jobs that run in this GitHub environment may assume the role."
  type        = string
  default     = "staging"
}

variable "create_github_oidc_provider" {
  description = "false if the account already has token.actions.githubusercontent.com."
  type        = bool
  default     = true
}

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  name    = "cp-${var.environment}"
  account = data.aws_caller_identity.current.account_id
  arn     = "arn:${data.aws_partition.current.partition}"
}

# ---- Terraform state -----------------------------------------------------------------------------

resource "aws_s3_bucket" "state" {
  bucket = "${local.name}-tfstate-${local.account}"
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "aws:kms"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ---- GitHub Actions -> AWS, without stored keys -------------------------------------------------

resource "aws_iam_openid_connect_provider" "github" {
  count           = var.create_github_oidc_provider ? 1 : 0
  url             = "https://token.actions.githubusercontent.com"
  client_id_list  = ["sts.amazonaws.com"]
  thumbprint_list = ["6938fd4d98bab03faadb97b34396831e3780aea1"] # not checked by AWS for this issuer; required by the API
}

locals {
  oidc_provider_arn = var.create_github_oidc_provider ? aws_iam_openid_connect_provider.github[0].arn : "${local.arn}:iam::${local.account}:oidc-provider/token.actions.githubusercontent.com"
}

data "aws_iam_policy_document" "trust" {
  statement {
    actions = ["sts:AssumeRoleWithWebIdentity"]
    principals {
      type        = "Federated"
      identifiers = [local.oidc_provider_arn]
    }
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }
    # Only jobs in the protected GitHub environment, so required reviewers can gate deploys.
    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:sub"
      values   = ["repo:${var.github_repository}:environment:${var.github_environment}"]
    }
  }
}

resource "aws_iam_role" "deployer" {
  name                 = "${local.name}-deployer"
  assume_role_policy   = data.aws_iam_policy_document.trust.json
  max_session_duration = 7200 # a first deploy (engine, first backup, tour) can take over an hour
}

data "aws_iam_policy_document" "deployer" {
  statement {
    sid       = "PushImages"
    actions   = ["ecr:GetAuthorizationToken"]
    resources = ["*"]
  }
  statement {
    sid = "PushToOwnRepository"
    actions = [
      "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:CompleteLayerUpload",
      "ecr:DescribeImages", "ecr:DescribeRepositories", "ecr:GetDownloadUrlForLayer",
      "ecr:InitiateLayerUpload", "ecr:PutImage", "ecr:UploadLayerPart",
    ]
    resources = ["${local.arn}:ecr:*:${local.account}:repository/${local.name}/*"]
  }
  statement {
    sid       = "FindClusters"
    actions   = ["eks:DescribeCluster"]
    resources = ["${local.arn}:eks:*:${local.account}:cluster/${local.name}-*"]
  }
  statement {
    sid       = "ReadDeployConfig"
    actions   = ["ssm:GetParameter"]
    resources = ["${local.arn}:ssm:*:${local.account}:parameter/${local.name}/*"]
  }
  statement {
    sid       = "ReadCredentials"
    actions   = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    resources = ["${local.arn}:secretsmanager:*:${local.account}:secret:${local.name}/*"]
  }
}

resource "aws_iam_role_policy" "deployer" {
  name   = "deploy"
  role   = aws_iam_role.deployer.id
  policy = data.aws_iam_policy_document.deployer.json
}

output "state_bucket" {
  value = aws_s3_bucket.state.bucket
}

output "deployer_role_arn" {
  description = "Set as the GitHub variable AWS_DEPLOY_ROLE_ARN, and as deployer_role_arn for ../staging."
  value       = aws_iam_role.deployer.arn
}
