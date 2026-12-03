# GuardDuty threat detection (BH3-INFRA-3, docs/threat-model.md). Coded, and off until the owner
# turns it on (enable_guardduty, in ../../staging): with it off, nothing here is created.
#
# On, this region gets a detector that reads CloudTrail management events, VPC flow logs and DNS
# queries (always, at no extra setting), plus:
#   EKS_AUDIT_LOGS      the cluster's Kubernetes audit log (who did what through the API server)
#   RUNTIME_MONITORING  with EKS_ADDON_MANAGEMENT: GuardDuty installs and updates its agent as an EKS
#                       add-on (namespace amazon-guardduty) and watches processes, files and network
#                       calls on the nodes. It is the current form of EKS runtime monitoring.
#   S3_DATA_EVENTS      reads and writes on this region's buckets
#   RDS_LOGIN_EVENTS    logins to the store (RDS Postgres)
# Findings of medium severity and above (4.0 and up) are emailed through SNS, like the uptime alarm
# (../../staging/uptime.tf): AWS emails a confirmation first, which must be clicked. Lower ones stay
# in the GuardDuty console.
#
# Cost: per million CloudTrail events and per GB of flow logs and DNS queries analysed, per vCPU-hour
# watched by runtime monitoring, and per S3 and RDS event. A detector starts with a 30-day free trial
# whose usage page (GuardDuty console, Usage) shows the real monthly figure before it bills.
#
# One detector per region per account: if the account already has one (or a delegated administrator
# in an AWS Organization manages GuardDuty), import it instead (deploy/aws/README.md, "Security
# logging").

locals {
  guardduty_on     = var.enable_guardduty
  guardduty_alerts = var.enable_guardduty && var.guardduty_alert_email != ""
}

resource "aws_guardduty_detector" "this" {
  count                        = local.guardduty_on ? 1 : 0
  enable                       = true
  finding_publishing_frequency = "FIFTEEN_MINUTES" # updates to existing findings; new ones are sent at once
  tags                         = local.tags
}

resource "aws_guardduty_detector_feature" "eks_audit_logs" {
  count       = local.guardduty_on ? 1 : 0
  detector_id = aws_guardduty_detector.this[0].id
  name        = "EKS_AUDIT_LOGS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "runtime_monitoring" {
  count       = local.guardduty_on ? 1 : 0
  detector_id = aws_guardduty_detector.this[0].id
  name        = "RUNTIME_MONITORING"
  status      = "ENABLED"
  additional_configuration {
    name   = "EKS_ADDON_MANAGEMENT"
    status = "ENABLED"
  }
  # Only the EKS nodes are watched: no ECS here, and the EC2 agent would watch the same nodes again.
  additional_configuration {
    name   = "ECS_FARGATE_AGENT_MANAGEMENT"
    status = "DISABLED"
  }
  additional_configuration {
    name   = "EC2_AGENT_MANAGEMENT"
    status = "DISABLED"
  }
}

resource "aws_guardduty_detector_feature" "s3_data_events" {
  count       = local.guardduty_on ? 1 : 0
  detector_id = aws_guardduty_detector.this[0].id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "rds_login_events" {
  count       = local.guardduty_on ? 1 : 0
  detector_id = aws_guardduty_detector.this[0].id
  name        = "RDS_LOGIN_EVENTS"
  status      = "ENABLED"
}

# ---- findings by email ---------------------------------------------------------------------------

resource "aws_sns_topic" "guardduty" {
  count             = local.guardduty_alerts ? 1 : 0
  name              = "${var.name}-guardduty-alerts"
  kms_master_key_id = aws_kms_key.logs.arn # its policy lets EventBridge publish (flow_logs.tf)
  tags              = local.tags
}

resource "aws_sns_topic_subscription" "guardduty_email" {
  count     = local.guardduty_alerts ? 1 : 0
  topic_arn = aws_sns_topic.guardduty[0].arn
  protocol  = "email"
  endpoint  = var.guardduty_alert_email
}

resource "aws_cloudwatch_event_rule" "guardduty" {
  count       = local.guardduty_alerts ? 1 : 0
  name        = "${var.name}-guardduty-findings"
  description = "GuardDuty findings of medium severity and above, to the alerts topic"
  event_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", 4] }] }
  })
  tags = local.tags
}

resource "aws_cloudwatch_event_target" "guardduty" {
  count     = local.guardduty_alerts ? 1 : 0
  rule      = aws_cloudwatch_event_rule.guardduty[0].name
  target_id = "email"
  arn       = aws_sns_topic.guardduty[0].arn
  # A readable line rather than the finding's JSON; the console has the rest.
  input_transformer {
    input_paths = {
      severity = "$.detail.severity"
      type     = "$.detail.type"
      title    = "$.detail.title"
      region   = "$.region"
      id       = "$.detail.id"
    }
    input_template = "\"GuardDuty finding, severity <severity>, in <region>: <type>. <title> (finding <id>: GuardDuty console, Findings)\""
  }
}

data "aws_iam_policy_document" "guardduty_topic" {
  count = local.guardduty_alerts ? 1 : 0
  statement {
    sid       = "EventBridgePublishes"
    actions   = ["sns:Publish"]
    resources = [aws_sns_topic.guardduty[0].arn]
    principals {
      type        = "Service"
      identifiers = ["events.amazonaws.com"]
    }
    condition {
      test     = "ArnEquals"
      variable = "aws:SourceArn"
      values   = [aws_cloudwatch_event_rule.guardduty[0].arn]
    }
  }
}

resource "aws_sns_topic_policy" "guardduty" {
  count  = local.guardduty_alerts ? 1 : 0
  arn    = aws_sns_topic.guardduty[0].arn
  policy = data.aws_iam_policy_document.guardduty_topic[0].json
}
