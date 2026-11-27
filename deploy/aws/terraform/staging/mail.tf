# Outbound email (deploy/aws/README.md, "Email"). deploy.sh runs the mail component in each cluster
# in one of three modes (`deploy.sh mail <mode>`):
#   capture  Mailpit catches every email (nothing leaves the cluster). Needs nothing here.
#   relay    Postfix relays to Amazon SES (enable_ses): the domain identity with Easy DKIM, a custom
#            MAIL FROM subdomain, an IAM user that may only send as that identity, and its SES SMTP
#            credentials in Secrets Manager.
#   direct   Postfix delivers to recipients' mail servers itself (enable_direct_mail): a DKIM key
#            in Secrets Manager, SPF naming the NAT gateways' addresses, and their reverse DNS.
# With route53_zone_id (or mail_route53_zone_id), Terraform writes the DNS records too; otherwise
# `terraform output mail_dns_records` lists exactly what to add at your registrar.
#
# SES is used in primary_region only: both regions' relays send through its SMTP endpoint (an SES
# identity, its DKIM tokens and its SMTP password are per region).

locals {
  mail_domain      = lower(trimsuffix(trimspace(var.mail_domain != "" ? var.mail_domain : var.public_hostname), "."))
  mail_on          = var.enable_ses || var.enable_direct_mail
  mail_zone        = var.mail_route53_zone_id != "" ? var.mail_route53_zone_id : var.route53_zone_id
  mail_dns         = local.mail_on && local.mail_zone != ""
  mail_from_domain = "${var.mail_from_subdomain}.${local.mail_domain}"
  mail_hostname    = var.mail_hostname != "" ? lower(trimsuffix(var.mail_hostname, ".")) : "smtp.${local.mail_domain}"
  ses_endpoint     = "email-smtp.${var.primary_region}.amazonaws.com"
  nat_ips          = concat(module.primary.nat_public_ips, module.recovery.nat_public_ips)

  ses_dkim_tokens = var.enable_ses ? aws_sesv2_email_identity.mail[0].dkim_signing_attributes[0].tokens : []
  # The DKIM TXT value: the public key's DER (SubjectPublicKeyInfo), base64, as in the PEM body.
  dkim_pem    = var.enable_direct_mail ? tls_private_key.dkim[0].public_key_pem : ""
  dkim_public = join("", [for l in split("\n", local.dkim_pem) : trimspace(l) if trimspace(l) != "" && !startswith(l, "-----")])

  mail_spf_domain = join(" ", concat(["v=spf1"], [for ip in local.nat_ips : "ip4:${ip}"], var.enable_ses ? ["include:amazonses.com"] : [], ["-all"]))
  mail_dmarc      = join("; ", concat(["v=DMARC1", "p=${var.dmarc_policy}", "adkim=r", "aspf=r"], var.dmarc_report_email != "" ? ["rua=mailto:${var.dmarc_report_email}"] : []))

  # Every record the chosen modes need, for the registrar (and what Terraform writes in Route 53).
  mail_dns_records = concat(
    [for t in local.ses_dkim_tokens : { name = "${t}._domainkey.${local.mail_domain}", type = "CNAME", value = "${t}.dkim.amazonses.com" }],
    var.enable_ses ? [
      { name = local.mail_from_domain, type = "MX", value = "10 feedback-smtp.${var.primary_region}.amazonses.com" },
      { name = local.mail_from_domain, type = "TXT", value = "v=spf1 include:amazonses.com -all" },
    ] : [],
    var.enable_direct_mail ? [
      { name = local.mail_domain, type = "TXT", value = local.mail_spf_domain },
      { name = "${var.dkim_selector}._domainkey.${local.mail_domain}", type = "TXT", value = "v=DKIM1; k=rsa; p=${local.dkim_public}" },
      { name = local.mail_hostname, type = "A", value = join(", ", local.nat_ips) },
    ] : [],
    local.mail_on ? [{ name = "_dmarc.${local.mail_domain}", type = "TXT", value = local.mail_dmarc }] : [],
  )

  # What deploy.sh needs (deploy-config, main.tf): names and public values, never a credential.
  mail_config = {
    domain           = local.mail_domain
    from             = local.mail_domain != "" ? "Strata <no-reply@${local.mail_domain}>" : ""
    mail_from_domain = var.enable_ses ? local.mail_from_domain : ""
    hostname         = local.mail_hostname
    ses = {
      enabled     = var.enable_ses
      region      = var.primary_region
      endpoint    = local.ses_endpoint
      secret_name = one(aws_secretsmanager_secret.mail_ses_smtp[*].name)
      dkim_tokens = local.ses_dkim_tokens
    }
    direct = {
      enabled     = var.enable_direct_mail
      secret_name = one(aws_secretsmanager_secret.mail_dkim[*].name)
      selector    = var.dkim_selector
      dkim_public = local.dkim_public
    }
    nat_ips = {
      primary  = module.primary.nat_public_ips
      recovery = module.recovery.nat_public_ips
    }
    dmarc = local.mail_on ? local.mail_dmarc : ""
    dns   = local.mail_dns_records
  }
}

# ---- relay: Amazon SES -----------------------------------------------------------------------------

resource "aws_sesv2_email_identity" "mail" {
  provider       = aws.primary
  count          = var.enable_ses ? 1 : 0
  email_identity = local.mail_domain
  # Easy DKIM: SES signs with keys it rotates; three CNAMEs publish them.
  dkim_signing_attributes {
    next_signing_key_length = "RSA_2048_BIT"
  }
  lifecycle {
    precondition {
      condition     = local.mail_domain != ""
      error_message = "enable_ses needs a domain: set mail_domain (or public_hostname)."
    }
  }
}

# Bounces and SPF use mail.<domain> (MAIL FROM), so SPF aligns with the From domain (DMARC).
resource "aws_sesv2_email_identity_mail_from_attributes" "mail" {
  provider               = aws.primary
  count                  = var.enable_ses ? 1 : 0
  email_identity         = aws_sesv2_email_identity.mail[0].email_identity
  mail_from_domain       = local.mail_from_domain
  behavior_on_mx_failure = "USE_DEFAULT_VALUE"
}

# The relay's identity: it may send raw email as the domain's identity, and nothing else.
resource "aws_iam_user" "ses_smtp" {
  provider = aws.primary
  count    = var.enable_ses ? 1 : 0
  name     = "${local.name}-ses-smtp"
}

resource "aws_iam_user_policy" "ses_smtp" {
  provider = aws.primary
  count    = var.enable_ses ? 1 : 0
  name     = "send-as-${replace(local.mail_domain, ".", "-")}"
  user     = aws_iam_user.ses_smtp[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "SendAsTheStrataDomainOnly"
      Effect   = "Allow"
      Action   = "ses:SendRawEmail"
      Resource = aws_sesv2_email_identity.mail[0].arn
    }]
  })
}

# The SES SMTP password is derived from the secret access key by AWS's documented algorithm
# (HMAC-SHA256 chain over "11111111", the region, "ses", "aws4_request" and "SendRawEmail", with a
# version byte 0x04, base64): the provider computes it for its region (ses_smtp_password_v4), which
# is primary_region, the SES region. Both values are kept only in Secrets Manager (and in the
# encrypted Terraform state, like the stores' passwords): never in outputs or the deploy config.
resource "aws_iam_access_key" "ses_smtp" {
  provider = aws.primary
  count    = var.enable_ses ? 1 : 0
  user     = aws_iam_user.ses_smtp[0].name
}

resource "aws_secretsmanager_secret" "mail_ses_smtp" {
  provider                = aws.primary
  count                   = var.enable_ses ? 1 : 0
  name                    = "${local.name}/mail-ses-smtp"
  description             = "SES SMTP credentials for the ${var.environment} mail relay (deploy.sh mail relay reads them)"
  recovery_window_in_days = 7
  replica {
    region = var.recovery_region
  }
}

resource "aws_secretsmanager_secret_version" "mail_ses_smtp" {
  provider  = aws.primary
  count     = var.enable_ses ? 1 : 0
  secret_id = aws_secretsmanager_secret.mail_ses_smtp[0].id
  secret_string = jsonencode({
    username = aws_iam_access_key.ses_smtp[0].id
    password = aws_iam_access_key.ses_smtp[0].ses_smtp_password_v4
    host     = local.ses_endpoint
    port     = 587
  })
}

resource "aws_route53_record" "ses_dkim" {
  provider = aws.primary
  count    = var.enable_ses && local.mail_zone != "" ? 3 : 0 # Easy DKIM always has three tokens
  zone_id  = local.mail_zone
  name     = "${local.ses_dkim_tokens[count.index]}._domainkey.${local.mail_domain}"
  type     = "CNAME"
  ttl      = 1800
  records  = ["${local.ses_dkim_tokens[count.index]}.dkim.amazonses.com"]
}

resource "aws_route53_record" "ses_mail_from_mx" {
  provider = aws.primary
  count    = var.enable_ses && local.mail_zone != "" ? 1 : 0
  zone_id  = local.mail_zone
  name     = local.mail_from_domain
  type     = "MX"
  ttl      = 1800
  records  = ["10 feedback-smtp.${var.primary_region}.amazonses.com"]
}

resource "aws_route53_record" "ses_mail_from_spf" {
  provider = aws.primary
  count    = var.enable_ses && local.mail_zone != "" ? 1 : 0
  zone_id  = local.mail_zone
  name     = local.mail_from_domain
  type     = "TXT"
  ttl      = 1800
  records  = ["v=spf1 include:amazonses.com -all"]
}

# ---- direct: Postfix delivers itself ---------------------------------------------------------------

# Postfix's DKIM key (OpenDKIM in the relay's pod). Both regions sign with it.
resource "tls_private_key" "dkim" {
  count     = var.enable_direct_mail ? 1 : 0
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "aws_secretsmanager_secret" "mail_dkim" {
  provider                = aws.primary
  count                   = var.enable_direct_mail ? 1 : 0
  name                    = "${local.name}/mail-dkim"
  description             = "DKIM signing key for ${local.mail_domain} (deploy.sh mail direct reads it)"
  recovery_window_in_days = 7
  replica {
    region = var.recovery_region
  }
  lifecycle {
    precondition {
      condition     = local.mail_domain != ""
      error_message = "enable_direct_mail needs a domain: set mail_domain (or public_hostname)."
    }
  }
}

resource "aws_secretsmanager_secret_version" "mail_dkim" {
  provider  = aws.primary
  count     = var.enable_direct_mail ? 1 : 0
  secret_id = aws_secretsmanager_secret.mail_dkim[0].id
  secret_string = jsonencode({
    domain      = local.mail_domain
    selector    = var.dkim_selector
    private_key = tls_private_key.dkim[0].private_key_pem
  })
}

resource "aws_route53_record" "direct_spf" {
  provider = aws.primary
  count    = var.enable_direct_mail && local.mail_zone != "" ? 1 : 0
  zone_id  = local.mail_zone
  name     = local.mail_domain
  type     = "TXT"
  ttl      = 1800
  records  = [local.mail_spf_domain]
}

resource "aws_route53_record" "direct_dkim" {
  provider = aws.primary
  count    = var.enable_direct_mail && local.mail_zone != "" ? 1 : 0
  zone_id  = local.mail_zone
  name     = "${var.dkim_selector}._domainkey.${local.mail_domain}"
  type     = "TXT"
  ttl      = 1800
  # A TXT string holds at most 255 characters: Route 53 takes longer values as quoted pieces.
  records = [join("\"\"", regexall(".{1,255}", "v=DKIM1; k=rsa; p=${local.dkim_public}"))]
}

# The mail hostname resolves to the NAT gateways' addresses, whose reverse DNS names it back
# (forward-confirmed reverse DNS, which receiving servers check).
resource "aws_route53_record" "direct_host" {
  provider = aws.primary
  count    = var.enable_direct_mail && local.mail_zone != "" ? 1 : 0
  zone_id  = local.mail_zone
  name     = local.mail_hostname
  type     = "A"
  ttl      = 300
  records  = local.nat_ips
}

# Reverse DNS on the NAT gateways' Elastic IPs. AWS checks that the name resolves to the address
# first; if the record above hasn't propagated yet, apply again in a minute.
resource "aws_eip_domain_name" "nat_primary" {
  provider      = aws.primary
  count         = var.enable_direct_mail && local.mail_zone != "" ? (var.single_nat_gateway ? 1 : length(var.primary_azs)) : 0
  allocation_id = module.primary.nat_eip_allocation_ids[count.index]
  domain_name   = local.mail_hostname
  depends_on    = [aws_route53_record.direct_host]
}

resource "aws_eip_domain_name" "nat_recovery" {
  provider      = aws.recovery
  count         = var.enable_direct_mail && local.mail_zone != "" ? (var.single_nat_gateway ? 1 : length(var.recovery_azs)) : 0
  allocation_id = module.recovery.nat_eip_allocation_ids[count.index]
  domain_name   = local.mail_hostname
  depends_on    = [aws_route53_record.direct_host]
}

# ---- both: DMARC -----------------------------------------------------------------------------------

resource "aws_route53_record" "dmarc" {
  provider = aws.primary
  count    = local.mail_dns ? 1 : 0
  zone_id  = local.mail_zone
  name     = "_dmarc.${local.mail_domain}"
  type     = "TXT"
  ttl      = 1800
  records  = [local.mail_dmarc]
}

output "mail_dns_records" {
  description = "The DNS records email needs (Terraform has made them when the domain is in Route 53). Add them at your registrar otherwise."
  value       = local.mail_dns_records
}

output "mail_from" {
  description = "The sender Strata's emails use (CP_SMTP_FROM) in relay and direct modes."
  value       = local.mail_config.from
}

output "mail_ses_smtp_secret" {
  description = "The Secrets Manager secret holding the SES SMTP credentials (its name only)."
  value       = one(aws_secretsmanager_secret.mail_ses_smtp[*].name)
}
