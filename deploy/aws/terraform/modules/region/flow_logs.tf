# VPC flow logs (BH3-INFRA-3, docs/threat-model.md): every connection accepted or rejected in this
# region's VPC (addresses, ports, bytes; no contents), to a bucket in this region, as Parquet with
# Hive-style partitions so Athena can query them cheaply. Delivered to S3 rather than CloudWatch
# Logs: about half the price per GB, and no log group to size. Files are deleted after
# flow_log_retention_days (90 by default).
#
# The bucket and the GuardDuty alerts topic (guardduty.tf) are encrypted under this region's logs
# key, separate from the data key (main.tf) so its policy can name the AWS services that write logs
# without touching the key that encrypts the stores.

locals {
  flow_logs_bucket = "${var.name}-flow-logs-${data.aws_caller_identity.current.account_id}"
  logs_source_arn  = "arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:*"
}

# ---- the logs key --------------------------------------------------------------------------------

data "aws_iam_policy_document" "logs_key" {
  statement {
    sid       = "AccountAdministers"
    actions   = ["kms:*"]
    resources = ["*"]
    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }
  # As AWS documents for vended logs to S3 with SSE-KMS: only for this account's log deliveries
  # in this region.
  statement {
    sid       = "FlowLogDelivery"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = ["*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.logs_source_arn]
    }
  }
  # EventBridge publishes GuardDuty findings to the encrypted alerts topic (guardduty.tf).
  dynamic "statement" {
    for_each = local.guardduty_alerts ? [1] : []
    content {
      sid       = "GuardDutyAlertsTopic"
      actions   = ["kms:GenerateDataKey*", "kms:Decrypt"]
      resources = ["*"]
      principals {
        type        = "Service"
        identifiers = ["events.amazonaws.com"]
      }
      condition {
        test     = "StringEquals"
        variable = "aws:SourceAccount"
        values   = [data.aws_caller_identity.current.account_id]
      }
    }
  }
}

resource "aws_kms_key" "logs" {
  description             = "${var.name}: security logs (VPC flow logs, GuardDuty alerts)"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  policy                  = data.aws_iam_policy_document.logs_key.json
  tags                    = local.tags
}

resource "aws_kms_alias" "logs" {
  name          = "alias/${var.name}-logs"
  target_key_id = aws_kms_key.logs.key_id
}

# ---- the bucket ----------------------------------------------------------------------------------

resource "aws_s3_bucket" "flow_logs" {
  bucket        = local.flow_logs_bucket
  force_destroy = var.force_destroy
  tags          = local.tags
}

resource "aws_s3_bucket_versioning" "flow_logs" {
  bucket = aws_s3_bucket.flow_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "flow_logs" {
  bucket = aws_s3_bucket.flow_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.logs.arn
    }
    bucket_key_enabled = true # one KMS call per object per session, not per request
  }
}

resource "aws_s3_bucket_public_access_block" "flow_logs" {
  bucket                  = aws_s3_bucket.flow_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "flow_logs" {
  bucket = aws_s3_bucket.flow_logs.id
  rule {
    object_ownership = "BucketOwnerEnforced" # no ACLs at all
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "flow_logs" {
  bucket = aws_s3_bucket.flow_logs.id
  rule {
    id     = "expire-flow-logs"
    status = "Enabled"
    filter {}
    expiration {
      days = var.flow_log_retention_days
    }
    noncurrent_version_expiration {
      noncurrent_days = 7
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

data "aws_iam_policy_document" "flow_logs_bucket" {
  # TLS only (TM-INFRA-2).
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.flow_logs.arn, "${aws_s3_bucket.flow_logs.arn}/*"]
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
  # As AWS documents for flow logs to S3. Declared here so AWS doesn't add its own statements to
  # the policy when the flow log is made (Terraform would then undo them on the next apply).
  # AWSLogs/* rather than AWSLogs/<account>/*: Hive-style keys start AWSLogs/aws-account-id=<account>/.
  statement {
    sid       = "AWSLogDeliveryWrite"
    actions   = ["s3:PutObject"]
    resources = ["${aws_s3_bucket.flow_logs.arn}/AWSLogs/*"]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
    condition {
      test     = "StringEquals"
      variable = "s3:x-amz-acl"
      values   = ["bucket-owner-full-control"]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.logs_source_arn]
    }
  }
  statement {
    sid       = "AWSLogDeliveryAclCheck"
    actions   = ["s3:GetBucketAcl", "s3:ListBucket"]
    resources = [aws_s3_bucket.flow_logs.arn]
    principals {
      type        = "Service"
      identifiers = ["delivery.logs.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = [local.logs_source_arn]
    }
  }
}

resource "aws_s3_bucket_policy" "flow_logs" {
  bucket     = aws_s3_bucket.flow_logs.id
  policy     = data.aws_iam_policy_document.flow_logs_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.flow_logs]
}

locals {
  # The VPC module's flow log goes to the bucket once its policy is in place: the ARN is built from
  # the policy resource, so Terraform orders them without a depends_on on the whole VPC module.
  flow_logs_destination_arn = "arn:${data.aws_partition.current.partition}:s3:::${aws_s3_bucket_policy.flow_logs.bucket}"
}
