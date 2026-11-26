# Strata's shared sample datasets (docs/strata.md, "Sample datasets and getting started"): one
# read-only catalog of Apache Iceberg tables per environment (NYC taxi 2024, TPC-H SF1, TPC-DS SF1),
# about 2 GB, in the primary region.
#
#   builder  `deploy.sh datasets` runs `python -m control_plane datasets build` once, as a Job in the
#            region that writes, with the write role below (service account `datasets-builder`).
#   sync     then a Job in each region copies the current snapshot to that region's shared volume
#            (EFS), read-only, with the read role (service account `datasets-sync`). The recovery
#            region reads the bucket cross-region: a couple of GB once per rebuild costs cents, and its
#            copy on EFS already exists when it takes over, so no S3 replica is needed. If the primary
#            region is lost for good, rebuild the catalog into a new bucket with `deploy.sh datasets`.
#   API pods analytics sessions read only that local copy; the API pods get no S3 credentials at all.

locals {
  datasets_bucket = "${local.name}-datasets-${data.aws_caller_identity.current.account_id}"
  datasets_prefix = "iceberg"
}

resource "aws_s3_bucket" "datasets" {
  provider      = aws.primary
  bucket        = local.datasets_bucket
  force_destroy = !var.deletion_protection
}

# Versioned: a bad rebuild can be rolled back to the previous objects. No lifecycle rules: the
# catalog is small, and a rebuild replaces rather than accumulates (old snapshot files stay until
# a rebuild with --force is cleaned up by hand; see the docs).
resource "aws_s3_bucket_versioning" "datasets" {
  provider = aws.primary
  bucket   = aws_s3_bucket.datasets.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "datasets" {
  provider = aws.primary
  bucket   = aws_s3_bucket.datasets.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = module.primary.kms_key_arn
    }
    bucket_key_enabled = true # one KMS call per object per session, not per request
  }
}

resource "aws_s3_bucket_public_access_block" "datasets" {
  provider                = aws.primary
  bucket                  = aws_s3_bucket.datasets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "datasets" {
  provider = aws.primary
  bucket   = aws_s3_bucket.datasets.id
  rule {
    object_ownership = "BucketOwnerEnforced" # no ACLs at all
  }
}

# TLS only.
data "aws_iam_policy_document" "datasets_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.datasets.arn, "${aws_s3_bucket.datasets.arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
}

resource "aws_s3_bucket_policy" "datasets" {
  provider   = aws.primary
  bucket     = aws_s3_bucket.datasets.id
  policy     = data.aws_iam_policy_document.datasets_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.datasets]
}

# ---- read: the sync Jobs (both regions), the catalog prefix only --------------------------------

data "aws_iam_policy_document" "datasets_read" {
  statement {
    sid       = "ReadCatalog"
    actions   = ["s3:GetObject", "s3:GetObjectVersion"]
    resources = ["${aws_s3_bucket.datasets.arn}/${local.datasets_prefix}/*"]
  }
  statement {
    sid       = "ListCatalog"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.datasets.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["${local.datasets_prefix}/*", local.datasets_prefix]
    }
  }
  statement {
    sid       = "Decrypt"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = [module.primary.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.primary_region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_policy" "datasets_read" {
  provider    = aws.primary
  name        = "${local.name}-datasets-read"
  description = "Read the shared sample datasets (${local.datasets_bucket}/${local.datasets_prefix})"
  policy      = data.aws_iam_policy_document.datasets_read.json
}

module "datasets_read_irsa" {
  source    = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version   = "~> 5.55"
  providers = { aws = aws.primary }

  role_name        = "${local.name}-datasets-read"
  role_policy_arns = { read = aws_iam_policy.datasets_read.arn }
  oidc_providers = {
    primary = {
      provider_arn               = module.primary.oidc_provider_arn
      namespace_service_accounts = ["cp:datasets-sync"]
    }
    recovery = {
      provider_arn               = module.recovery.oidc_provider_arn
      namespace_service_accounts = ["cp:datasets-sync"]
    }
  }
}

# ---- write: the generator Job only ----------------------------------------------------------------

data "aws_iam_policy_document" "datasets_write" {
  statement {
    sid = "WriteCatalog"
    actions = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:DeleteObject",
    "s3:AbortMultipartUpload", "s3:ListMultipartUploadParts"]
    resources = ["${aws_s3_bucket.datasets.arn}/${local.datasets_prefix}/*"]
  }
  statement {
    sid       = "ListCatalog"
    actions   = ["s3:ListBucket", "s3:GetBucketLocation", "s3:ListBucketMultipartUploads"]
    resources = [aws_s3_bucket.datasets.arn]
  }
  statement {
    sid       = "Keys"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = [module.primary.kms_key_arn]
    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["s3.${var.primary_region}.amazonaws.com"]
    }
  }
}

resource "aws_iam_policy" "datasets_write" {
  provider    = aws.primary
  name        = "${local.name}-datasets-write"
  description = "Build the shared sample datasets (${local.datasets_bucket}/${local.datasets_prefix})"
  policy      = data.aws_iam_policy_document.datasets_write.json
}

# Either region can run the build (whichever writes at the time); the service account exists only
# while `deploy.sh datasets` runs the Job.
module "datasets_write_irsa" {
  source    = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version   = "~> 5.55"
  providers = { aws = aws.primary }

  role_name        = "${local.name}-datasets-write"
  role_policy_arns = { write = aws_iam_policy.datasets_write.arn }
  oidc_providers = {
    primary = {
      provider_arn               = module.primary.oidc_provider_arn
      namespace_service_accounts = ["cp:datasets-builder"]
    }
    recovery = {
      provider_arn               = module.recovery.oidc_provider_arn
      namespace_service_accounts = ["cp:datasets-builder"]
    }
  }
}
