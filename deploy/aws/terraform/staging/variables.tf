variable "environment" {
  type    = string
  default = "staging"
}

variable "primary_region" {
  type    = string
  default = "us-east-1"
}

variable "primary_short" {
  description = "Short region name used in resource names."
  type        = string
  default     = "use1"
}

variable "primary_azs" {
  type    = list(string)
  default = ["us-east-1a", "us-east-1b", "us-east-1c"]
}

variable "primary_cidr" {
  type    = string
  default = "10.10.0.0/16"
}

variable "recovery_region" {
  # About 12 ms from us-east-1. A confirmed critical change waits for its synchronous write here,
  # several round trips; from us-west-2 (about 65 ms) heavier changes missed the 500 ms target.
  type    = string
  default = "us-east-2"
}

variable "recovery_short" {
  type    = string
  default = "use2"
}

variable "recovery_azs" {
  type    = list(string)
  default = ["us-east-2a", "us-east-2b", "us-east-2c"]
}

variable "recovery_cidr" {
  type    = string
  default = "10.20.0.0/16"
}

variable "kubernetes_version" {
  type    = string
  default = "1.34"
}

variable "api_allowed_cidrs" {
  description = "Who may reach the EKS API endpoints. Narrow this to your office and CI egress if you can."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "deployer_role_arn" {
  description = "The GitHub Actions deploy role from ../bootstrap (output deployer_role_arn)."
  type        = string
}

variable "legacy_node_group" {
  description = "Keep the original node group in both regions beside the hardened one (hop limit 1) until deploy.sh node-swap has moved every pod in that region; then false removes it (deploy/aws/README.md, \"EFS and the metadata service\")."
  type        = bool
  default     = true
}

variable "node_instance_types" {
  type    = list(string)
  default = ["m7i.large"]
}

variable "db_instance_class" {
  type    = string
  default = "db.t4g.medium"
}

variable "single_nat_gateway" {
  description = "Must match the region module's setting (it decides how many private route tables exist)."
  type        = bool
  default     = true
}

variable "deletion_protection" {
  description = "Protect stores and images from deletion. Off for a disposable staging."
  type        = bool
  default     = false
}

variable "public_ingress_cidrs" {
  description = "Who may reach the control plane's load balancer directly. Not used while CloudFront locks the load balancer down (enable_cloudfront and origin_lockdown): then only CloudFront can."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "certificate_arn" {
  description = "An ACM certificate (in primary_region) for the primary region's load balancer, for public_hostname. Optional with CloudFront (then CloudFront reaches the load balancer over HTTPS instead of HTTP). Empty: the load balancer serves HTTP."
  type        = string
  default     = ""
}

variable "recovery_certificate_arn" {
  description = "The same for the recovery region's load balancer: an ACM certificate in recovery_region (certificates are regional)."
  type        = string
  default     = ""
}

# ---- HTTPS for everyone: CloudFront (cloudfront.tf) ----------------------------------------------

variable "enable_cloudfront" {
  description = "Serve the control plane through CloudFront at https://<dXXXX>.cloudfront.net (no domain needed)."
  type        = bool
  default     = true
}

variable "enable_waf" {
  description = "AWS WAF in front of CloudFront: AWS's managed rules and a per-address rate limit (about $10/month plus $0.60 per million requests)."
  type        = bool
  default     = true
}

variable "enable_waf_logging" {
  description = "Log every request WAF sees to CloudWatch Logs (us-east-1, 14 days). Costs per GB logged."
  type        = bool
  default     = false
}

variable "waf_rate_limit" {
  description = "Requests per client address per 5 minutes before WAF blocks it (for the rest of the window)."
  type        = number
  default     = 2000
  validation {
    condition     = var.waf_rate_limit >= 10
    error_message = "waf_rate_limit must be at least 10 (WAF's minimum)."
  }
}

variable "origin_lockdown" {
  description = "Only CloudFront may reach the load balancer (CloudFront's prefix list, and a secret header). false is an escape hatch for debugging: the load balancer is then also open to public_ingress_cidrs on its own address."
  type        = bool
  default     = true
}

variable "public_hostname" {
  description = "Your own name for the control plane, e.g. strata.example.com. Needs a certificate: route53_zone_id (Terraform makes it) or cloudfront_certificate_arn. Empty: https://<dXXXX>.cloudfront.net."
  type        = string
  default     = ""
}

variable "cloudfront_certificate_arn" {
  description = "An ACM certificate in us-east-1 for public_hostname (domains not in Route 53: request and validate it yourself)."
  type        = string
  default     = ""
}

variable "route53_zone_id" {
  description = "The Route 53 hosted zone of public_hostname's domain: Terraform then makes the certificate and the DNS records itself."
  type        = string
  default     = ""
}

variable "cloudfront_price_class" {
  description = "Which CloudFront edge locations serve it. PriceClass_100 (North America, Europe) is the cheapest."
  type        = string
  default     = "PriceClass_100"
}

variable "cloudfront_origin_read_timeout" {
  description = "Seconds CloudFront waits for the API to answer. Up to 60; up to 180 after a Service Quotas increase (CloudFront, Response timeout per origin). Slower requests (a long assistant turn) get a 504."
  type        = number
  default     = 60
  validation {
    condition     = var.cloudfront_origin_read_timeout >= 1 && var.cloudfront_origin_read_timeout <= 180
    error_message = "cloudfront_origin_read_timeout must be between 1 and 180 seconds."
  }
}

variable "enable_network_policy" {
  description = "Have the VPC CNI enforce Kubernetes NetworkPolicies (the mail relay's, the monitoring stack's, the API's). Without it EKS stores them but nothing enforces them."
  type        = bool
  default     = false
}

# ---- email (mail.tf) ------------------------------------------------------------------------------

variable "mail_domain" {
  description = "The domain Strata's emails come from (no-reply@<mail_domain>). Empty: public_hostname. With neither, only capture mode works."
  type        = string
  default     = ""
}

variable "mail_route53_zone_id" {
  description = "The Route 53 hosted zone holding mail_domain, when it isn't route53_zone_id's. Empty: route53_zone_id. With neither, add the records from terraform output mail_dns_records at your registrar."
  type        = string
  default     = ""
}

variable "enable_ses" {
  description = "Amazon SES for deploy.sh mail relay: the domain identity (Easy DKIM, custom MAIL FROM), an IAM user that may only send as it, and its SMTP credentials in Secrets Manager."
  type        = bool
  default     = false
}

variable "enable_direct_mail" {
  description = "Advanced: deploy.sh mail direct (Postfix delivers to recipients' servers itself). A DKIM key in Secrets Manager, SPF with the NAT gateways' addresses, their reverse DNS. Needs AWS to lift the port 25 limit first (deploy/aws/README.md, Email)."
  type        = bool
  default     = false
}

variable "mail_from_subdomain" {
  description = "SES's custom MAIL FROM (bounce) domain: <this>.<mail_domain>."
  type        = string
  default     = "mail"
}

variable "mail_hostname" {
  description = "Direct mode: Postfix's name, which the NAT gateways' reverse DNS must give. Empty: smtp.<mail_domain>."
  type        = string
  default     = ""
}

variable "dkim_selector" {
  description = "Direct mode: the DKIM selector (<selector>._domainkey.<mail_domain>)."
  type        = string
  default     = "strata"
}

variable "dmarc_policy" {
  description = "DMARC policy for mail_domain: none (monitor only), quarantine or reject."
  type        = string
  default     = "quarantine"
  validation {
    condition     = contains(["none", "quarantine", "reject"], var.dmarc_policy)
    error_message = "dmarc_policy must be none, quarantine or reject."
  }
}

variable "dmarc_report_email" {
  description = "Where receivers send DMARC aggregate reports (rua). Empty: no reports."
  type        = string
  default     = ""
}

# ---- security logging (BH3-INFRA-3; the account's CloudTrail trail is in ../bootstrap) -----------

variable "flow_log_retention_days" {
  description = "How long each region's VPC flow logs are kept in its S3 bucket (modules/region/flow_logs.tf)."
  type        = number
  default     = 90
}

variable "enable_guardduty" {
  description = "GuardDuty in both regions: EKS audit logs, EKS runtime monitoring, S3 and RDS protection; findings of medium severity and up emailed to alert_email. Off by default: it bills per event analysed and per vCPU watched (30-day free trial). Turn on with -var enable_guardduty=true or in terraform.tfvars."
  type        = bool
  default     = false
}

variable "ebs_csi_addon_version" {
  description = "The EBS CSI driver add-on version in both regions (the engine's disks). Pinned so a plan never moves it by surprise; change it on purpose, after reading the release notes."
  type        = string
  default     = "v1.68.1-eksbuild.1"
}

variable "efs_csi_addon_version" {
  description = "The EFS CSI driver add-on version in both regions. Pinned so a plan never moves it by surprise; v4 is a major upgrade to review on its own (release notes, a staging check of the shared file mounts)."
  type        = string
  default     = "v3.6.0-eksbuild.1"
}
