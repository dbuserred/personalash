output "deploy_config_parameter" {
  description = "SSM parameter (in both regions) that deploy.sh reads."
  value       = aws_ssm_parameter.deploy_config_primary.name
}

output "ecr_repository_url" {
  value = aws_ecr_repository.control_plane.repository_url
}

output "primary_cluster" {
  value = module.primary.cluster_name
}

output "recovery_cluster" {
  value = module.recovery.cluster_name
}

output "datasets_warehouse" {
  description = "Strata's shared sample datasets (Iceberg); deploy.sh datasets builds them."
  value       = "s3://${aws_s3_bucket.datasets.bucket}/${local.datasets_prefix}"
}

output "secret_name" {
  value = aws_secretsmanager_secret.control_plane.name
}

output "kubeconfig_commands" {
  value = [
    "aws eks update-kubeconfig --region ${var.primary_region} --name ${module.primary.cluster_name} --alias cp-primary",
    "aws eks update-kubeconfig --region ${var.recovery_region} --name ${module.recovery.cluster_name} --alias cp-recovery",
  ]
}

output "public_url" {
  description = "The control plane's HTTPS address (deploy/aws/deploy.sh url prints the same once deployed)."
  value = (
    length(local.cf_aliases) > 0 ? "https://${local.cf_hostname}" :
    local.cf_on ? "https://${aws_cloudfront_distribution.public[0].domain_name}" : null
  )
}

output "security_logging" {
  description = "Each region's VPC flow logs bucket and GuardDuty detector (null while enable_guardduty is false). The account's CloudTrail trail is in ../bootstrap."
  value = {
    primary  = { flow_logs_bucket = module.primary.flow_logs_bucket, guardduty_detector = module.primary.guardduty_detector_id }
    recovery = { flow_logs_bucket = module.recovery.flow_logs_bucket, guardduty_detector = module.recovery.guardduty_detector_id }
  }
}

output "cloudfront_domain" {
  description = "Point your own name here (a CNAME at your registrar) when it isn't in Route 53."
  value       = one(aws_cloudfront_distribution.public[*].domain_name)
}
