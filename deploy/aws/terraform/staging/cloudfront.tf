# HTTPS for everyone, with no domain needed: a CloudFront distribution in front of the writer
# region's load balancer, at https://<dXXXX>.cloudfront.net, with AWS WAF in front of it.
# Optionally your own name on it (public_hostname, with route53_zone_id or
# cloudfront_certificate_arn). See deploy/aws/README.md, "HTTPS".
#
# The load balancer is made by the AWS Load Balancer Controller when deploy.sh first deploys, not by
# Terraform, so its name isn't known here (and it doesn't exist on a fresh account, or after
# shutdown.sh destroy or pause). The distribution is therefore created with a placeholder origin,
# and deploy.sh points the origin at the writer's load balancer after every deploy of the writer
# (deploy/aws/edge.py): its name, the protocol, and the secret origin header. That also follows a
# switchover or failover, which changes the writer, with no Terraform run. Terraform ignores the
# origin after creating it (ignore_changes), so a later apply doesn't put the placeholder back.
#
# Only CloudFront may reach the load balancer (origin_lockdown): its security group admits only
# CloudFront's origin-facing prefix list, and it answers 403 unless the request carries the secret
# header below, which CloudFront adds. The secret lives in the credentials secret (Secrets Manager),
# never in outputs or git.

provider "aws" {
  # CloudFront's certificates and WAF (scope CLOUDFRONT) live in us-east-1, whatever primary_region is.
  alias  = "us_east_1"
  region = "us-east-1"
  default_tags { tags = local.tags }
}

locals {
  cf_on       = var.enable_cloudfront
  cf_waf_on   = var.enable_cloudfront && var.enable_waf
  cf_hostname = lower(trimsuffix(trimspace(var.public_hostname), "."))

  # Terraform requests and validates the certificate itself when the domain is in Route 53.
  cf_make_cert = local.cf_on && local.cf_hostname != "" && var.route53_zone_id != "" && var.cloudfront_certificate_arn == ""

  cf_cert_arn = (
    var.cloudfront_certificate_arn != "" ? var.cloudfront_certificate_arn :
    local.cf_make_cert ? aws_acm_certificate_validation.public[0].certificate_arn : ""
  )

  # From inputs only (not the certificate's ARN, unknown until it exists), so plans can count on it.
  cf_has_cert = var.cloudfront_certificate_arn != "" || local.cf_make_cert
  cf_aliases  = local.cf_on && local.cf_hostname != "" && local.cf_has_cert ? [local.cf_hostname] : []

  # deploy/aws/edge.py ORIGIN_ID
  cf_origin_id = "alb"

  # Until the first deploy. Nothing answers there, and no secret header is sent to it.
  cf_placeholder = "origin-pending.example.com"

  # Paths whose bodies, paths or query strings are customers' own data: SQL, table rows, uploaded
  # files, SAML assertions, GitHub webhooks, MCP tool calls, log batches. The core rule set's
  # content rules (below) count there instead of blocking.
  waf_data_paths = [
    "^/p/[^/]+/(rest|storage|pg)/v1/",
    "^/p/[^/]+/mcp$",
    "^/p/[^/]+/auth/v1/sso/saml/acs$",
    "^/strata/v1/projects/",
    "^/strata/v1/github/webhook$",
    "^/v1/dataplane/",
  ]
  # Core rule set rules set to count, and re-blocked by our own rule outside the data paths
  # (by the labels they add). Rule name => label.
  waf_data_rules = {
    CrossSiteScripting_BODY      = "awswaf:managed:aws:core-rule-set:CrossSiteScripting_Body"
    GenericLFI_BODY              = "awswaf:managed:aws:core-rule-set:GenericLFI_Body"
    GenericRFI_BODY              = "awswaf:managed:aws:core-rule-set:GenericRFI_Body"
    EC2MetaDataSSRF_BODY         = "awswaf:managed:aws:core-rule-set:EC2MetaDataSSRF_Body"
    RestrictedExtensions_URIPATH = "awswaf:managed:aws:core-rule-set:RestrictedExtensions_URIPath"
    SizeRestrictions_QUERYSTRING = "awswaf:managed:aws:core-rule-set:SizeRestrictions_QueryString"
  }
}

# The secret origin header's value: letters and digits only (the load balancer's header match
# treats * and ? as wildcards), at most 128 characters.
resource "random_password" "origin_secret" {
  length  = 48
  special = false
}

# CloudFront's origin-facing addresses, per region (the prefix list IDs differ by region).
data "aws_ec2_managed_prefix_list" "cloudfront_primary" {
  provider = aws.primary
  count    = local.cf_on ? 1 : 0
  name     = "com.amazonaws.global.cloudfront.origin-facing"
}

data "aws_ec2_managed_prefix_list" "cloudfront_recovery" {
  provider = aws.recovery
  count    = local.cf_on ? 1 : 0
  name     = "com.amazonaws.global.cloudfront.origin-facing"
}

# ---- policies -------------------------------------------------------------------------------------

data "aws_cloudfront_cache_policy" "disabled" {
  provider = aws.us_east_1
  name     = "Managed-CachingDisabled"
}

data "aws_cloudfront_cache_policy" "optimized" {
  provider = aws.us_east_1
  name     = "Managed-CachingOptimized"
}

# Everything the viewer sent (Authorization, apikey, cookies, query strings, WebSocket upgrade
# headers, and Host), plus the viewer's address for the API's rate limits (clientip.py).
# Host is forwarded so that, over HTTPS, CloudFront checks the load balancer's certificate against
# public_hostname rather than the load balancer's own amazonaws.com name.
resource "aws_cloudfront_origin_request_policy" "all_viewer" {
  provider = aws.us_east_1
  count    = local.cf_on ? 1 : 0
  name     = "${local.name}-all-viewer"
  comment  = "All viewer headers, cookies and query strings, plus CloudFront-Viewer-Address"
  cookies_config {
    cookie_behavior = "all"
  }
  headers_config {
    header_behavior = "allViewerAndWhitelistCloudFront"
    headers {
      items = ["CloudFront-Viewer-Address", "CloudFront-Forwarded-Proto"]
    }
  }
  query_strings_config {
    query_string_behavior = "all"
  }
}

# The app already sets its own security headers (nosniff, Referrer-Policy: no-referrer, HSTS, and
# X-Frame-Options: DENY with frame-ancestors 'none' on every page it serves). These only fill in
# what a response lacks (override = false), so they never weaken the app's stricter choices.
resource "aws_cloudfront_response_headers_policy" "security" {
  provider = aws.us_east_1
  count    = local.cf_on ? 1 : 0
  name     = "${local.name}-security"
  comment  = "HSTS, nosniff, referrer policy, no framing; the app's own headers win"
  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = false
      preload                    = false
      override                   = false
    }
    content_type_options {
      override = false
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = false
    }
    frame_options {
      frame_option = "DENY"
      override     = false
    }
  }
}

# The same for /p/* (projects' data plane), without X-Frame-Options: files in a project's storage
# may be embedded by the project's own sites. The app's /p/* pages (sign-in, consent, SAML) set
# DENY themselves.
resource "aws_cloudfront_response_headers_policy" "data_plane" {
  provider = aws.us_east_1
  count    = local.cf_on ? 1 : 0
  name     = "${local.name}-data-plane"
  comment  = "HSTS, nosniff, referrer policy; framing left to the app"
  security_headers_config {
    strict_transport_security {
      access_control_max_age_sec = 31536000
      include_subdomains         = false
      preload                    = false
      override                   = false
    }
    content_type_options {
      override = false
    }
    referrer_policy {
      referrer_policy = "strict-origin-when-cross-origin"
      override        = false
    }
  }
}

# ---- the distribution -----------------------------------------------------------------------------

resource "aws_cloudfront_distribution" "public" {
  provider        = aws.us_east_1
  count           = local.cf_on ? 1 : 0
  enabled         = true
  comment         = local.name # shutdown.sh finds it by this
  is_ipv6_enabled = true
  http_version    = "http2and3"
  price_class     = var.cloudfront_price_class
  aliases         = local.cf_aliases
  web_acl_id      = local.cf_waf_on ? aws_wafv2_web_acl.public[0].arn : null

  # A placeholder: deploy.sh sets the real origin (see the top of this file).
  origin {
    origin_id   = local.cf_origin_id
    domain_name = local.cf_placeholder
    custom_origin_config {
      http_port                = 80
      https_port               = 443
      origin_protocol_policy   = "http-only"
      origin_ssl_protocols     = ["TLSv1.2"]
      origin_read_timeout      = var.cloudfront_origin_read_timeout
      origin_keepalive_timeout = 60
    }
  }

  # The API, the console, /strata/*, /v1/*, and the terminal's WebSocket: never cached, every
  # method, everything forwarded.
  default_cache_behavior {
    target_origin_id           = local.cf_origin_id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id   = aws_cloudfront_origin_request_policy.all_viewer[0].id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.security[0].id
    compress                   = false
  }

  # Projects' data plane (REST, auth, storage, OAuth, SAML, MCP): as the default, but framing is
  # left to the app (see the data_plane headers policy).
  ordered_cache_behavior {
    path_pattern               = "/p/*"
    target_origin_id           = local.cf_origin_id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id   = aws_cloudfront_origin_request_policy.all_viewer[0].id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.data_plane[0].id
    compress                   = false
  }

  # The website's and dashboard's scripts, styles and icons (control_plane/strata/site.py). Their
  # names aren't versioned and the app sends Cache-Control: no-cache, so CloudFront keeps them only
  # for CachingOptimized's minimum TTL (1 second): a deploy is visible at once. What it adds is
  # compression (gzip, Brotli) and absorbing bursts.
  ordered_cache_behavior {
    path_pattern               = "/strata-static/*"
    target_origin_id           = local.cf_origin_id
    viewer_protocol_policy     = "redirect-to-https"
    allowed_methods            = ["GET", "HEAD"]
    cached_methods             = ["GET", "HEAD"]
    cache_policy_id            = data.aws_cloudfront_cache_policy.optimized.id
    origin_request_policy_id   = aws_cloudfront_origin_request_policy.all_viewer[0].id
    response_headers_policy_id = aws_cloudfront_response_headers_policy.security[0].id
    compress                   = true
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    # With CloudFront's own *.cloudfront.net certificate the minimum protocol can't be raised
    # (AWS requires TLSv1 there); with your own certificate it is TLS 1.2 (TLSv1.2_2021).
    cloudfront_default_certificate = !local.cf_has_cert
    acm_certificate_arn            = local.cf_has_cert ? local.cf_cert_arn : null
    ssl_support_method             = local.cf_has_cert ? "sni-only" : null
    minimum_protocol_version       = local.cf_has_cert ? "TLSv1.2_2021" : "TLSv1"
  }

  lifecycle {
    # deploy.sh owns the origin (the load balancer's name, protocol and secret header).
    ignore_changes = [origin]
  }
}

check "public_hostname_needs_a_certificate" {
  assert {
    condition     = !local.cf_on || local.cf_hostname == "" || local.cf_has_cert
    error_message = "public_hostname is set but nothing has a certificate for it: set route53_zone_id (Terraform makes one) or cloudfront_certificate_arn. Until then the address stays https://<dXXXX>.cloudfront.net."
  }
}

# ---- your own domain: certificate and DNS, when it is in Route 53 ----------------------------------

resource "aws_acm_certificate" "public" {
  provider          = aws.us_east_1
  count             = local.cf_make_cert ? 1 : 0
  domain_name       = local.cf_hostname
  validation_method = "DNS"
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "public_validation" {
  provider = aws.primary
  for_each = local.cf_make_cert ? {
    for o in aws_acm_certificate.public[0].domain_validation_options : o.domain_name => o
  } : {}
  zone_id         = var.route53_zone_id
  name            = each.value.resource_record_name
  type            = each.value.resource_record_type
  records         = [each.value.resource_record_value]
  ttl             = 300
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "public" {
  provider                = aws.us_east_1
  count                   = local.cf_make_cert ? 1 : 0
  certificate_arn         = aws_acm_certificate.public[0].arn
  validation_record_fqdns = [for r in aws_route53_record.public_validation : r.fqdn]
}

# public_hostname -> the distribution (alias records; IPv4 and IPv6).
resource "aws_route53_record" "public_alias" {
  provider = aws.primary
  for_each = length(local.cf_aliases) > 0 && var.route53_zone_id != "" ? toset(["A", "AAAA"]) : toset([])
  zone_id  = var.route53_zone_id
  name     = local.cf_hostname
  type     = each.key
  alias {
    name                   = aws_cloudfront_distribution.public[0].domain_name
    zone_id                = aws_cloudfront_distribution.public[0].hosted_zone_id
    evaluate_target_health = false
  }
}

# ---- WAF -------------------------------------------------------------------------------------------

resource "aws_wafv2_regex_pattern_set" "data_paths" {
  provider    = aws.us_east_1
  count       = local.cf_waf_on ? 1 : 0
  name        = "${local.name}-data-paths"
  scope       = "CLOUDFRONT"
  description = "Paths that carry customers' own data (SQL, rows, files, SAML, webhooks)"
  dynamic "regular_expression" {
    for_each = local.waf_data_paths
    content {
      regex_string = regular_expression.value
    }
  }
}

resource "aws_wafv2_web_acl" "public" {
  provider    = aws.us_east_1
  count       = local.cf_waf_on ? 1 : 0
  name        = "${local.name}-public"
  description = "In front of the control plane's CloudFront distribution"
  scope       = "CLOUDFRONT"

  default_action {
    allow {}
  }

  # Per client address, over 5 minutes. WAF sees the viewer's own address (it runs at CloudFront).
  rule {
    name     = "rate-limit-per-ip"
    priority = 0
    action {
      block {}
    }
    statement {
      rate_based_statement {
        limit                 = var.waf_rate_limit
        aggregate_key_type    = "IP"
        evaluation_window_sec = 300
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "rate-limit-per-ip"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "aws-ip-reputation"
    priority = 1
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAmazonIpReputationList"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-ip-reputation"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "aws-known-bad-inputs"
    priority = 2
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-known-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  # The core rule set. Bodies over 8 KB are normal here (the SQL editor, uploads, storage PUTs,
  # SAML assertions), so SizeRestrictions_BODY only counts. The content rules in waf_data_rules
  # count too, and the next rule blocks on them everywhere except the data paths.
  rule {
    name     = "aws-common"
    priority = 3
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }
        dynamic "rule_action_override" {
          for_each = local.waf_data_rules
          content {
            name = rule_action_override.key
            action_to_use {
              count {}
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-common"
      sampled_requests_enabled   = true
    }
  }

  # What the core rule set flagged (and only counted), blocked unless the path carries customers'
  # data.
  rule {
    name     = "aws-common-outside-data-paths"
    priority = 4
    action {
      block {}
    }
    statement {
      and_statement {
        statement {
          or_statement {
            dynamic "statement" {
              for_each = local.waf_data_rules
              content {
                label_match_statement {
                  scope = "LABEL"
                  key   = statement.value
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              regex_pattern_set_reference_statement {
                arn = aws_wafv2_regex_pattern_set.data_paths[0].arn
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }
    }
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-common-outside-data-paths"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${local.name}-public"
    sampled_requests_enabled   = true
  }
}

# Optional (enable_waf_logging): every request WAF saw, in CloudWatch Logs (us-east-1), 14 days.
resource "aws_cloudwatch_log_group" "waf" {
  provider          = aws.us_east_1
  count             = local.cf_waf_on && var.enable_waf_logging ? 1 : 0
  name              = "aws-waf-logs-${local.name}" # WAF requires the aws-waf-logs- prefix
  retention_in_days = 14
}

resource "aws_wafv2_web_acl_logging_configuration" "public" {
  provider                = aws.us_east_1
  count                   = local.cf_waf_on && var.enable_waf_logging ? 1 : 0
  resource_arn            = aws_wafv2_web_acl.public[0].arn
  log_destination_configs = [aws_cloudwatch_log_group.waf[0].arn]

  # WAF logs every header and the query string: never credentials (bearer tokens, project keys,
  # session cookies) or emailed links' tokens (?token=...). TM-INFRA-1.
  redacted_fields {
    single_header {
      name = "authorization"
    }
  }
  redacted_fields {
    single_header {
      name = "cookie"
    }
  }
  redacted_fields {
    single_header {
      name = "apikey"
    }
  }
  redacted_fields {
    query_string {}
  }
}

# ---- the deploy role may point the distribution's origin (and nothing else) -----------------------

resource "aws_iam_role_policy" "deployer_cloudfront" {
  provider = aws.primary
  count    = local.cf_on && var.deployer_role_arn != "" ? 1 : 0
  name     = "cloudfront-origin"
  role     = element(split("/", var.deployer_role_arn), length(split("/", var.deployer_role_arn)) - 1)
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "PointTheOriginAtTheLoadBalancer"
      Effect   = "Allow"
      Action   = ["cloudfront:GetDistribution", "cloudfront:GetDistributionConfig", "cloudfront:UpdateDistribution"]
      Resource = aws_cloudfront_distribution.public[0].arn
    }]
  })
}
