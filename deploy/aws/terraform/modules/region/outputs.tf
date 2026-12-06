output "vpc_id" {
  value = module.vpc.vpc_id
}

output "vpc_cidr" {
  value = var.cidr
}

output "private_route_table_ids" {
  value = module.vpc.private_route_table_ids
}

# The NAT gateways' Elastic IPs: every pod's outbound address (mail sent directly needs their
# reverse DNS and SPF).
output "nat_public_ips" {
  value = module.vpc.nat_public_ips
}

output "nat_eip_allocation_ids" {
  value = module.vpc.nat_ids
}

output "cluster_name" {
  value = module.eks.cluster_name
}

output "oidc_provider_arn" {
  description = "The cluster's IAM OIDC provider, for roles its service accounts assume (IRSA)."
  value       = module.eks.oidc_provider_arn
}

output "kms_key_arn" {
  value = aws_kms_key.this.arn
}

output "efs_id" {
  value = aws_efs_file_system.this.id
}

output "engine_backup_bucket" {
  value = aws_s3_bucket.engine_backups.bucket
}

output "engine_backup_bucket_arn" {
  value = aws_s3_bucket.engine_backups.arn
}

output "engine_role_arn" {
  value = module.engine_irsa.iam_role_arn
}

output "store_address" {
  value = aws_db_instance.store.address
}

output "store_port" {
  value = aws_db_instance.store.port
}

output "store_username" {
  value = aws_db_instance.store.username
}

output "store_password" {
  value     = random_password.db.result
  sensitive = true
}

output "lb_controller_role_arn" {
  value = module.lb_controller_irsa.iam_role_arn
}

# Shared limits (valkey.tf): null without enable_valkey.
output "valkey_address" {
  value = one(aws_elasticache_replication_group.valkey[*].primary_endpoint_address)
}

output "valkey_port" {
  value = one(aws_elasticache_replication_group.valkey[*].port)
}

output "valkey_token" {
  value     = one(random_password.valkey[*].result)
  sensitive = true
}

# The restore drill (restore_drill.tf): null without enable_restore_drills.
output "restore_drill_role_arn" {
  value = one(module.restore_drill_irsa[*].iam_role_arn)
}

# External Secrets Operator (external_secrets.tf): null without enable_external_secrets.
output "external_secrets_role_arn" {
  value = one(module.external_secrets_irsa[*].iam_role_arn)
}

# Security logging (flow_logs.tf, guardduty.tf).
output "flow_logs_bucket" {
  value = aws_s3_bucket.flow_logs.bucket
}

# null without enable_guardduty.
output "guardduty_detector_id" {
  value = one(aws_guardduty_detector.this[*].id)
}

# EFS and the metadata service (deploy/aws/README.md): Kyverno's own role (kyverno.tf; null without
# kyverno_ecr_repository), and the EFS CSI driver's, which `deploy.sh efs-imds-check` compares with
# the identity the driver's node pods mount with.
output "kyverno_role_arn" {
  value = one(aws_iam_role.kyverno[*].arn)
}

output "efs_csi_role_arn" {
  value = module.efs_csi_irsa.iam_role_arn
}
