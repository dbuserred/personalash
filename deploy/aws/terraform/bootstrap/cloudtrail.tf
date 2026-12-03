# The account's audit log (BH3-INFRA-3, docs/threat-model.md): one CloudTrail trail recording the
# management events of every region (who called which AWS API, from where), with log file
# validation, delivered to a bucket of its own and encrypted under a key of its own.
#
# Why here and not in ../staging: a trail is per account, like the rest of this stack, and it must
# outlive what it records. `shutdown.sh destroy` and `terraform destroy` in ../staging would
# otherwise delete the trail, and the record of the destroy with it. This stack runs rarely, by an
# administrator, with local state; the deploy role it creates can't touch the trail or its bucket.
#
# Management events only (no data events: S3 object reads, Lambda calls), as the threat model
# decided. The first copy of management events in an account is free; the cost is the bucket's
# storage and the KMS requests, cents to a few dollars a month.
#
# Tampering: nobody deletes a log file. The bucket policy denies s3:DeleteObject and
# s3:DeleteObjectVersion to every principal, the account's administrators included; only the
# lifecycle rule below removes files (S3 lifecycle isn't subject to bucket policies). Versioning
# keeps any overwrite. The deploy role is also denied every change to the bucket's policy, lifecycle,
# versioning and encryption, and to the trail (main.tf). An administrator can still rewrite the
# bucket policy, but that call is itself a management event in this trail, and log file validation
# (`aws cloudtrail validate-logs`) shows any file removed or changed. Object lock was considered:
# governance mode is bypassed by the same administrators who can change the policy, and compliance
# mode would keep every file for its full term even from the root user, so the bucket (and a
# mistaken setting) could never be removed early. It also has to be chosen when the bucket is made.
#
# If the account is in an AWS Organization that already runs an organization trail, set
# enable_cloudtrail = false: a second trail only duplicates it (and its copy isn't free).

variable "enable_cloudtrail" {
  description = "A multi-region CloudTrail trail (management events, log file validation) to its own bucket. false when an AWS Organization trail already records this account."
  type        = bool
  default     = true
}

variable "cloudtrail_transition_days" {
  description = "Days before log files move to S3 Glacier Instant Retrieval (still readable at once; cheaper to keep, dearer to read). Files under 128 KB stay where they are, as S3 does by default."
  type        = number
  default     = 90
}

variable "cloudtrail_retention_days" {
  description = "Days log files are kept before the lifecycle rule deletes them. Must be more than cloudtrail_transition_days."
  type        = number
  default     = 365
  validation {
    condition     = var.cloudtrail_retention_days > var.cloudtrail_transition_days
    error_message = "cloudtrail_retention_days must be more than cloudtrail_transition_days (S3 expires an object only after its transition)."
  }
}

locals {
  trail_on     = var.enable_cloudtrail
  trail_name   = "${local.name}-account"
  trail_arn    = "${local.arn}:cloudtrail:${var.region}:${local.account}:trail/${local.trail_name}"
  trail_bucket = "${local.name}-cloudtrail-${local.account}"
}

# ---- the key -------------------------------------------------------------------------------------

data "aws_iam_policy_document" "cloudtrail_key" {
  count = local.trail_on ? 1 : 0
  # The account's IAM policies decide who else uses the key (administrators read the logs).
  statement {
    sid       = "AccountAdministers"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["${local.arn}:iam::${local.account}:root"]
    }
  }
  # As AWS documents for CloudTrail: only this trail, and only for this account's trails.
  statement {
    sid       = "CloudTrailEncryptsLogs"
    actions   = ["kms:GenerateDataKey*"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
    condition {
      test     = "StringLike"
      variable = "kms:EncryptionContext:aws:cloudtrail:arn"
      values   = ["${local.arn}:cloudtrail:*:${local.account}:trail/*"]
    }
  }
  statement {
    sid       = "CloudTrailDescribesKey"
    actions   = ["kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
  # The deploy role never disables or deletes the key (that would make the logs unreadable).
  statement {
    sid       = "DeployRoleLeavesTheKeyAlone"
    effect    = "Deny"
    actions   = ["kms:DisableKey", "kms:ScheduleKeyDeletion", "kms:PutKeyPolicy", "kms:CreateGrant"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.deployer.arn]
    }
  }
}

resource "aws_kms_key" "cloudtrail" {
  count                   = local.trail_on ? 1 : 0
  description             = "${local.name}: CloudTrail log files"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.cloudtrail_key[0].json
}

resource "aws_kms_alias" "cloudtrail" {
  count         = local.trail_on ? 1 : 0
  name          = "alias/${local.name}-cloudtrail"
  target_key_id = aws_kms_key.cloudtrail[0].key_id
}

# ---- the bucket ----------------------------------------------------------------------------------

resource "aws_s3_bucket" "cloudtrail" {
  count  = local.trail_on ? 1 : 0
  bucket = local.trail_bucket
  # No force_destroy: a destroy of this stack stops at a bucket that still holds logs.
}

resource "aws_s3_bucket_versioning" "cloudtrail" {
  count  = local.trail_on ? 1 : 0
  bucket = aws_s3_bucket.cloudtrail[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

# CloudTrail encrypts each log and digest file under the trail's key itself; this default covers
# anything else written here. No S3 Bucket Key: CloudTrail's own encryption context (the trail's
# ARN) is what the key policy checks.
resource "aws_s3_bucket_server_side_encryption_configuration" "cloudtrail" {
  count  = local.trail_on ? 1 : 0
  bucket = aws_s3_bucket.cloudtrail[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.cloudtrail[0].arn
    }
    bucket_key_enabled = false
  }
}

resource "aws_s3_bucket_public_access_block" "cloudtrail" {
  count                   = local.trail_on ? 1 : 0
  bucket                  = aws_s3_bucket.cloudtrail[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "cloudtrail" {
  count  = local.trail_on ? 1 : 0
  bucket = aws_s3_bucket.cloudtrail[0].id
  rule {
    object_ownership = "BucketOwnerEnforced" # no ACLs at all
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "cloudtrail" {
  count  = local.trail_on ? 1 : 0
  bucket = aws_s3_bucket.cloudtrail[0].id
  rule {
    id     = "age-out-logs"
    status = "Enabled"
    filter {}
    transition {
      days          = var.cloudtrail_transition_days
      storage_class = "GLACIER_IR"
    }
    expiration {
      days = var.cloudtrail_retention_days
    }
    # Nothing overwrites a log file, so there are none in practice; kept short in case.
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "cloudtrail_bucket" {
  count = local.trail_on ? 1 : 0
  # TLS only (TM-INFRA-2).
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.cloudtrail[0].arn, "${aws_s3_bucket.cloudtrail[0].arn}/*"]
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
  # Nobody deletes a log file or one of its versions; the lifecycle rule ages them out.
  statement {
    sid       = "DenyLogDeletion"
    effect    = "Deny"
    actions   = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
    resources = ["${aws_s3_bucket.cloudtrail[0].arn}/*"]
    principals {
      type        = "*"
      identifiers = ["*"]
    }
  }
  # The deploy role changes nothing about the bucket (it has no S3 permissions today; this holds
  # even if someone widens them).
  statement {
    sid    = "DeployRoleLeavesTheBucketAlone"
    effect = "Deny"
    actions = [
      "s3:DeleteBucket", "s3:DeleteBucketPolicy", "s3:PutBucketPolicy", "s3:PutLifecycleConfiguration",
      "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutBucketOwnershipControls",
      "s3:PutBucketPublicAccessBlock", "s3:PutObject",
    ]
    resources = [aws_s3_bucket.cloudtrail[0].arn, "${aws_s3_bucket.cloudtrail[0].arn}/*"]
    principals {
      type        = "AWS"
      identifiers = [aws_iam_role.deployer.arn]
    }
  }
  # As AWS documents for CloudTrail, limited to this trail.
  statement {
    sid       = "CloudTrailAclCheck"
    actions   = ["s3:GetBucketAcl"]
    resources = [aws_s3_bucket.cloudtrail[0].arn]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
  statement {
    sid       = "CloudTrailWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.cloudtrail[0].arn}/AWSLogs/${local.account}/*"]
    principals {
      type        = "Service"
      identifiers = ["cloudtrail.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceArn"
      values   = [local.trail_arn]
    }
  }
}

resource "aws_s3_bucket_policy" "cloudtrail" {
  count      = local.trail_on ? 1 : 0
  bucket     = aws_s3_bucket.cloudtrail[0].id
  policy     = data.aws_iam_policy_document.cloudtrail_bucket[0].json
  depends_on = [aws_s3_bucket_public_access_block.cloudtrail]
}

# ---- the trail -----------------------------------------------------------------------------------

resource "aws_cloudtrail" "account" {
  count                         = local.trail_on ? 1 : 0
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.cloudtrail[0].id
  kms_key_id                    = aws_kms_key.cloudtrail[0].arn
  is_multi_region_trail         = true # every region's API calls, not only this stack's region
  include_global_service_events = true # IAM, STS, CloudFront: logged in us-east-1
  enable_log_file_validation    = true # signed hourly digests: a removed or changed file shows
  enable_logging                = true

  # Management events, read and write; no data events.
  event_selector {
    read_write_type           = "All"
    include_management_events = true
  }

  # CloudTrail checks the bucket policy and the key when the trail is made.
  depends_on = [aws_s3_bucket_policy.cloudtrail, aws_kms_key.cloudtrail]
}

output "cloudtrail" {
  description = "The account's trail and where its logs go (null with enable_cloudtrail = false)."
  value = local.trail_on ? {
    trail  = aws_cloudtrail.account[0].arn
    bucket = aws_s3_bucket.cloudtrail[0].bucket
    key    = aws_kms_key.cloudtrail[0].arn
  } : null
}
