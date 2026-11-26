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
