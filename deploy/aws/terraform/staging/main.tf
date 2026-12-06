# The staging region pair (HA-05, REC-01):
#   primary   the writer control plane, its engine, its store (RDS Multi-AZ)
#   recovery  the standby control plane, the recovery store the primary writes Tier 0 to
#             synchronously, the global directory, and an engine that replicates the primary's
# The two VPCs are peered so the primary reaches the recovery store privately.

provider "aws" {
  alias  = "primary"
  region = var.primary_region
  default_tags { tags = local.tags }
}

provider "aws" {
  alias  = "recovery"
  region = var.recovery_region
  default_tags { tags = local.tags }
}

locals {
  tags = { "cp:environment" = var.environment, "cp:managed-by" = "terraform" }
  name = "cp-${var.environment}"
}

data "aws_caller_identity" "current" {
  provider = aws.primary
}

module "primary" {
  source    = "../modules/region"
  providers = { aws = aws.primary }

  name                  = "${local.name}-${var.primary_short}"
  role                  = "primary"
  cidr                  = var.primary_cidr
  azs                   = var.primary_azs
  peer_cidrs            = [var.recovery_cidr]
  kubernetes_version    = var.kubernetes_version
  api_allowed_cidrs     = var.api_allowed_cidrs
  deployer_role_arn     = var.deployer_role_arn
  node_instance_types   = var.node_instance_types
  ebs_csi_addon_version = var.ebs_csi_addon_version
  efs_csi_addon_version = var.efs_csi_addon_version
  legacy_node_group     = var.legacy_node_group
  single_nat_gateway    = var.single_nat_gateway
  db_name               = "cp"
  db_instance_class     = var.db_instance_class
  deletion_protection   = var.deletion_protection
  enable_network_policy = var.enable_network_policy
  enable_valkey         = var.enable_valkey
  valkey_node_type      = var.valkey_node_type
  enable_restore_drills = var.enable_restore_drills

  # Kyverno reads our images' signatures with a role of its own, never the node's through the
  # metadata service (deploy/aws/README.md, "EFS and the metadata service").
  kyverno_ecr_repository = aws_ecr_repository.control_plane.name

  # The External Secrets Operator reads this region's copy of the credentials secret, and only that
  # (external_secrets.tf).
  enable_external_secrets      = var.enable_external_secrets
  external_secrets_secret_arns = [local.control_plane_secret_arns.primary]

  # Security logging (BH3-INFRA-3): flow logs always, GuardDuty when enable_guardduty.
  flow_log_retention_days = var.flow_log_retention_days
  enable_guardduty        = var.enable_guardduty
  guardduty_alert_email   = var.alert_email

  # After a failover the recovery region writes; to fail back, this region's engine follows the
  # recovery region's archive until it is promoted again (docs/runbooks/region-failover.md).
  engine_read_bucket_arns  = [module.recovery.engine_backup_bucket_arn]
  engine_read_kms_key_arns = [module.recovery.kms_key_arn]
}

module "recovery" {
  source    = "../modules/region"
  providers = { aws = aws.recovery }

  name                  = "${local.name}-${var.recovery_short}"
  role                  = "recovery"
  cidr                  = var.recovery_cidr
  azs                   = var.recovery_azs
  peer_cidrs            = [var.primary_cidr]
  kubernetes_version    = var.kubernetes_version
  api_allowed_cidrs     = var.api_allowed_cidrs
  deployer_role_arn     = var.deployer_role_arn
  node_instance_types   = var.node_instance_types
  ebs_csi_addon_version = var.ebs_csi_addon_version
  efs_csi_addon_version = var.efs_csi_addon_version
  legacy_node_group     = var.legacy_node_group
  node_min_size         = 3
  node_desired_size     = 3
  single_nat_gateway    = var.single_nat_gateway
  db_name               = "cp_replica"
  db_instance_class     = var.db_instance_class
  deletion_protection   = var.deletion_protection
  enable_network_policy = var.enable_network_policy
  enable_valkey         = var.enable_valkey
  valkey_node_type      = var.valkey_node_type
  enable_restore_drills = var.enable_restore_drills

  # Kyverno reads our images' signatures with a role of its own, never the node's through the
  # metadata service (deploy/aws/README.md, "EFS and the metadata service").
  kyverno_ecr_repository = aws_ecr_repository.control_plane.name

  enable_external_secrets      = var.enable_external_secrets
  external_secrets_secret_arns = [local.control_plane_secret_arns.recovery]

  flow_log_retention_days = var.flow_log_retention_days
  enable_guardduty        = var.enable_guardduty
  guardduty_alert_email   = var.alert_email

  # Its engine runs as a replica of the primary's, restored from the primary's archive (and is
  # promoted in a failover).
  engine_read_bucket_arns  = [module.primary.engine_backup_bucket_arn]
  engine_read_kms_key_arns = [module.primary.kms_key_arn]
}

# ---- peering: the primary writes Tier 0 to the recovery store (synchronously) -------------------

resource "aws_vpc_peering_connection" "pair" {
  provider    = aws.primary
  vpc_id      = module.primary.vpc_id
  peer_vpc_id = module.recovery.vpc_id
  peer_region = var.recovery_region
  auto_accept = false
  tags        = { Name = "${local.name}-pair" }
}

resource "aws_vpc_peering_connection_accepter" "pair" {
  provider                  = aws.recovery
  vpc_peering_connection_id = aws_vpc_peering_connection.pair.id
  auto_accept               = true
  tags                      = { Name = "${local.name}-pair" }
}

# The VPC module makes one private route table per NAT gateway: one, or one per AZ.
resource "aws_route" "primary_to_recovery" {
  provider                  = aws.primary
  count                     = var.single_nat_gateway ? 1 : length(var.primary_azs)
  route_table_id            = module.primary.private_route_table_ids[count.index]
  destination_cidr_block    = var.recovery_cidr
  vpc_peering_connection_id = aws_vpc_peering_connection.pair.id
}

resource "aws_route" "recovery_to_primary" {
  provider                  = aws.recovery
  count                     = var.single_nat_gateway ? 1 : length(var.recovery_azs)
  route_table_id            = module.recovery.private_route_table_ids[count.index]
  destination_cidr_block    = var.primary_cidr
  vpc_peering_connection_id = aws_vpc_peering_connection_accepter.pair.id
}

# ---- credentials: one secret, replicated to the recovery region ----------------------------------

resource "random_password" "admin_token" {
  length  = 48
  special = false
}

# Prometheus's token for /metrics: it can read operator metrics and nothing else.
resource "random_password" "metrics_token" {
  length  = 48
  special = false
}

# The platform key (Fernet: 32 random bytes, URL-safe base64). The standby decrypts what the
# primary encrypted, so both regions use the same one.
resource "random_bytes" "master_key" {
  length = 32
}

locals {
  store = {
    primary  = "${module.primary.store_username}:${module.primary.store_password}@${module.primary.store_address}:${module.primary.store_port}"
    recovery = "${module.recovery.store_username}:${module.recovery.store_password}@${module.recovery.store_address}:${module.recovery.store_port}"
  }
  credentials = {
    CP_ADMIN_TOKEN   = random_password.admin_token.result
    CP_MASTER_KEY    = replace(replace(random_bytes.master_key.base64, "+", "-"), "/", "_")
    CP_METRICS_TOKEN = random_password.metrics_token.result
    # CloudFront's secret origin header (cloudfront.tf): the load balancer and the API check it.
    CP_ORIGIN_SECRET = random_password.origin_secret.result
    # Which of these each control plane gets is decided by deploy.sh (primary or standby).
    PRIMARY_STORE_URL  = "postgresql+psycopg://${local.store.primary}/cp"
    RECOVERY_STORE_URL = "postgresql+psycopg://${local.store.recovery}/cp_replica"
    DIRECTORY_URL      = "postgresql+psycopg://${local.store.recovery}/cp_directory"
    RECOVERY_ADMIN_URL = "postgresql://${local.store.recovery}/postgres"
  }
}

# Deleted with a 7-day recovery window, as the mail secrets are: a destroy (or anyone with
# secretsmanager:DeleteSecret) can't remove every generated credential for good at once, and
# `aws secretsmanager restore-secret` brings it back within the window. The name stays taken until
# then: to recreate staging sooner, restore and import it, or delete it for good deliberately
# (deploy/aws/README.md, "Tear down").
resource "aws_secretsmanager_secret" "control_plane" {
  provider                = aws.primary
  name                    = "${local.name}/control-plane"
  description             = "Control plane credentials for ${var.environment} (deploy.sh reads them)"
  recovery_window_in_days = 7
  replica {
    region = var.recovery_region
  }
}

# With enable_valkey, also each region's Valkey address and AUTH token (valkey.tf).
resource "aws_secretsmanager_secret_version" "control_plane" {
  provider      = aws.primary
  secret_id     = aws_secretsmanager_secret.control_plane.id
  secret_string = jsonencode(merge(local.credentials, local.valkey_credentials))
}

# ---- the image ------------------------------------------------------------------------------------

resource "aws_ecr_repository" "control_plane" {
  provider             = aws.primary
  name                 = "${local.name}/control-plane"
  image_tag_mutability = "IMMUTABLE" # a deployed tag always means the same image
  force_delete         = !var.deletion_protection
  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "KMS"
  }
}

resource "aws_ecr_lifecycle_policy" "control_plane" {
  provider   = aws.primary
  repository = aws_ecr_repository.control_plane.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "keep the last 50 images"
      selection    = { tagStatus = "any", countType = "imageCountMoreThan", countNumber = 50 }
      action       = { type = "expire" }
    }]
  })
}

# Images pushed to the primary are copied to the recovery region, so the standby never depends
# on the primary region to start.
resource "aws_ecr_replication_configuration" "control_plane" {
  provider = aws.primary
  replication_configuration {
    rule {
      destination {
        region      = var.recovery_region
        registry_id = data.aws_caller_identity.current.account_id
      }
      repository_filter {
        filter      = "${local.name}/"
        filter_type = "PREFIX_MATCH"
      }
    }
  }
}

# ---- what deploy.sh needs (nothing secret) ---------------------------------------------------------

locals {
  deploy_config = {
    environment = var.environment
    namespace   = "cp"
    secret_name = aws_secretsmanager_secret.control_plane.name
    image_repo  = aws_ecr_repository.control_plane.name
    ingress = {
      cidrs           = var.public_ingress_cidrs
      certificate_arn = var.certificate_arn
      # Certificates are regional: one per region's load balancer.
      certificate_arns = {
        primary  = var.certificate_arn
        recovery = var.recovery_certificate_arn
      }
      public_hostname = local.cf_hostname
    }
    # CloudFront in front of the writer's load balancer (cloudfront.tf); deploy.sh points its
    # origin at the load balancer and sets the public address from it (deploy/aws/edge.py).
    cloudfront = {
      enabled             = local.cf_on
      distribution_id     = one(aws_cloudfront_distribution.public[*].id)
      domain_name         = one(aws_cloudfront_distribution.public[*].domain_name)
      aliases             = local.cf_aliases
      lockdown            = var.origin_lockdown
      origin_read_timeout = var.cloudfront_origin_read_timeout
      waf                 = local.cf_waf_on
      prefix_lists = {
        primary  = one(data.aws_ec2_managed_prefix_list.cloudfront_primary[*].id)
        recovery = one(data.aws_ec2_managed_prefix_list.cloudfront_recovery[*].id)
      }
    }
    # Strata's shared sample datasets (datasets.tf): `deploy.sh datasets` builds and mirrors them.
    datasets = {
      bucket     = aws_s3_bucket.datasets.bucket
      region     = var.primary_region
      warehouse  = "s3://${aws_s3_bucket.datasets.bucket}/${local.datasets_prefix}"
      read_role  = module.datasets_read_irsa.iam_role_arn
      write_role = module.datasets_write_irsa.iam_role_arn
    }
    # Strata's AWS integration (aws_integration.tf): the API pods' role, which customers' roles trust.
    aws_integration = {
      role_arn = module.api_aws_irsa.iam_role_arn
    }
    # The public Postgres endpoint (pg_endpoint.tf): deploy.sh makes its poolers and load balancers.
    pg_endpoint = local.pg_endpoint_config
    # Strata Cache (strata_cache.tf): whether deploy.sh makes the customers' Valkey and its TLS proxy.
    strata_cache = local.strata_cache_config
    # Outbound email (mail.tf): deploy.sh mail <capture|relay|direct>. Names and public values only.
    mail = local.mail_config
    # Shared limits (valkey.tf): whether each region has a Valkey. Its address and token are in the secret.
    valkey = local.valkey_config
    # cp-secrets synced by the External Secrets Operator (external_secrets.tf), and the weekly
    # restore drill (restore_drill.tf). Their roles are per region, below.
    external_secrets = local.external_secrets_config
    restore_drill    = local.restore_drill_config
    regions = {
      primary = {
        region        = var.primary_region
        cluster       = module.primary.cluster_name
        efs_id        = module.primary.efs_id
        kms_key_arn   = module.primary.kms_key_arn
        engine_bucket = module.primary.engine_backup_bucket
        engine_role   = module.primary.engine_role_arn
        lb_role       = module.primary.lb_controller_role_arn
        eso_role      = module.primary.external_secrets_role_arn
        drill_role    = module.primary.restore_drill_role_arn
        kyverno_role  = module.primary.kyverno_role_arn
        efs_csi_role  = module.primary.efs_csi_role_arn
        vpc_id        = module.primary.vpc_id
        vpc_cidr      = var.primary_cidr
      }
      recovery = {
        region        = var.recovery_region
        cluster       = module.recovery.cluster_name
        efs_id        = module.recovery.efs_id
        kms_key_arn   = module.recovery.kms_key_arn
        engine_bucket = module.recovery.engine_backup_bucket
        engine_role   = module.recovery.engine_role_arn
        lb_role       = module.recovery.lb_controller_role_arn
        eso_role      = module.recovery.external_secrets_role_arn
        drill_role    = module.recovery.restore_drill_role_arn
        kyverno_role  = module.recovery.kyverno_role_arn
        efs_csi_role  = module.recovery.efs_csi_role_arn
        vpc_id        = module.recovery.vpc_id
        vpc_cidr      = var.recovery_cidr
      }
    }
  }
}

resource "aws_ssm_parameter" "deploy_config_primary" {
  provider = aws.primary
  name     = "/${local.name}/deploy-config"
  type     = "String"
  value    = jsonencode(local.deploy_config)
}

resource "aws_ssm_parameter" "deploy_config_recovery" {
  provider = aws.recovery
  name     = "/${local.name}/deploy-config"
  type     = "String"
  value    = jsonencode(local.deploy_config)
}
