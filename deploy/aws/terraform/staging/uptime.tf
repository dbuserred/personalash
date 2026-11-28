# Uptime from outside (deploy/aws/README.md, "Uptime checks"): a Route 53 health check calls the
# public address, https://<CloudFront domain or public_hostname>/healthz, every 30 seconds from AWS's
# checkers on several continents, and expects 200 with "status":"ok" in the body. It goes through
# CloudFront, the way people do: the load balancer is locked to CloudFront (origin_lockdown) and
# answers 403 without its secret header, so it can't be checked directly. /healthz needs no sign-in
# and CloudFront never caches it (the default behaviour uses CachingDisabled, cloudfront.tf), so a
# check reaches an API pod every time. When it fails for three minutes, a CloudWatch alarm emails
# alert_email (SNS; AWS sends a confirmation email first, which must be clicked).
#
# Why Route 53 and not a CloudWatch Synthetics canary: one HTTPS health check with string matching
# is about $2.50 a month ($0.50 a check, $1 each for HTTPS and string matching; $4.75 if AWS counts
# CloudFront as a non-AWS endpoint), and the alarm $0.10; a canary every 5 minutes runs about 8,600
# times a month at $0.0012 a run, about $10, plus its Lambda, S3 and logs, for a page we only need
# to answer. Route 53's metrics are in us-east-1, so the alarm and topic are too.
#
# This complements the in-cluster alerts (Prometheus, deploy/monitoring), which can't page when the
# whole region or cluster is down; .github/workflows/uptime.yml is a third, free check from GitHub.
# With the check on, `shutdown.sh pause` makes the alarm fire (nothing answers until resume).

variable "alert_email" {
  description = "Where uptime alarms go (SNS email; confirm the subscription AWS emails you). Empty: no topic, no email."
  type        = string
  default     = ""
  validation {
    condition     = var.alert_email == "" || can(regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$", var.alert_email))
    error_message = "alert_email must be an email address (or empty)."
  }
}

variable "enable_uptime_checks" {
  description = "A Route 53 health check of the public /healthz, with a CloudWatch alarm. Unset (null): on when alert_email is set. Needs CloudFront."
  type        = bool
  default     = null
}

locals {
  uptime_on    = local.cf_on && (var.enable_uptime_checks == null ? var.alert_email != "" : var.enable_uptime_checks)
  uptime_email = local.uptime_on && var.alert_email != ""
  # Your own name once CloudFront serves it, else the distribution's.
  uptime_host = length(local.cf_aliases) > 0 ? local.cf_hostname : one(aws_cloudfront_distribution.public[*].domain_name)
}

resource "aws_route53_health_check" "public" {
  provider          = aws.us_east_1
  count             = local.uptime_on ? 1 : 0
  fqdn              = local.uptime_host
  port              = 443
  type              = "HTTPS_STR_MATCH"
  resource_path     = "/healthz"
  search_string     = "\"status\":\"ok\""
  enable_sni        = true
  request_interval  = 30
  failure_threshold = 3
  tags              = { Name = "${local.name}-public-healthz" }
}

resource "aws_sns_topic" "alerts" {
  provider = aws.us_east_1
  count    = local.uptime_email ? 1 : 0
  name     = "${local.name}-uptime-alerts"
  # Not encrypted with aws/sns: CloudWatch can't publish to a topic under that AWS managed key. The
  # messages carry the alarm's name and state, nothing secret.
}

resource "aws_sns_topic_subscription" "alert_email" {
  provider  = aws.us_east_1
  count     = local.uptime_email ? 1 : 0
  topic_arn = aws_sns_topic.alerts[0].arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "public_down" {
  provider            = aws.us_east_1
  count               = local.uptime_on ? 1 : 0
  alarm_name          = "${local.name}-public-down"
  alarm_description   = "https://${local.uptime_host}/healthz has failed Route 53's checks for 3 minutes. Runbook: docs/runbooks/api-down.md"
  namespace           = "AWS/Route53"
  metric_name         = "HealthCheckStatus"
  dimensions          = { HealthCheckId = aws_route53_health_check.public[0].id }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 3
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = aws_sns_topic.alerts[*].arn
  ok_actions          = aws_sns_topic.alerts[*].arn
}

output "uptime_check" {
  description = "The public uptime check (null when off): what it calls, and where alarms go."
  value = local.uptime_on ? {
    url             = "https://${local.uptime_host}/healthz"
    health_check_id = aws_route53_health_check.public[0].id
    alarm           = aws_cloudwatch_metric_alarm.public_down[0].alarm_name
    email           = local.uptime_email ? "${var.alert_email} (confirm the subscription email AWS sends)" : null
  } : null
}
