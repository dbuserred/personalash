# One regional footprint of the control plane: a three-AZ VPC, an EKS cluster whose nodes span
# the AZs, encrypted shared storage (EFS) for backup artifacts and analytics files, a bucket for the
# engine's WAL archive and base backups, and a Multi-AZ RDS Postgres for the control plane's own
# store. Everything at rest is encrypted under this region's KMS key (CMP-01).

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  tags = merge(var.tags, { "cp:region-role" = var.role })
  # Every node group's settings but its metadata options (eks_managed_node_groups below).
  node_group = {
    ami_type       = var.node_ami_type
    instance_types = var.node_instance_types
    min_size       = var.node_min_size
    max_size       = var.node_max_size
    desired_size   = var.node_desired_size
    subnet_ids     = module.vpc.private_subnets
    labels         = { "cp/pool" = "default" }
  }
  # 10.x.0.0/16 → private /20s, public /24s, database /24s, one per AZ.
  private_subnets  = [for i, _ in var.azs : cidrsubnet(var.cidr, 4, i)]
  public_subnets   = [for i, _ in var.azs : cidrsubnet(var.cidr, 8, 48 + i)]
  database_subnets = [for i, _ in var.azs : cidrsubnet(var.cidr, 8, 64 + i)]
}

# ---- keys ---------------------------------------------------------------------------------------

resource "aws_kms_key" "this" {
  description             = "${var.name}: control plane data at rest"
  deletion_window_in_days = 30
  enable_key_rotation     = true
  tags                    = local.tags
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.this.key_id
}

# ---- network ------------------------------------------------------------------------------------

module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 5.21"

  name             = var.name
  cidr             = var.cidr
  azs              = var.azs
  private_subnets  = local.private_subnets
  public_subnets   = local.public_subnets
  database_subnets = local.database_subnets

  create_database_subnet_group = true
  enable_nat_gateway           = true
  single_nat_gateway           = var.single_nat_gateway # staging: one NAT; production: one per AZ
  one_nat_gateway_per_az       = !var.single_nat_gateway
  enable_dns_hostnames         = true

  # Flow logs to this region's flow logs bucket (flow_logs.tf), as Parquet with Hive-style keys.
  # Only one aws_flow_log resource: with an S3 destination the module makes no log group or role.
  enable_flow_log                     = true
  flow_log_destination_type           = "s3"
  flow_log_destination_arn            = local.flow_logs_destination_arn
  flow_log_traffic_type               = "ALL"
  flow_log_max_aggregation_interval   = 600 # one record per flow per 10 minutes, the cheaper choice
  flow_log_file_format                = "parquet"
  flow_log_hive_compatible_partitions = true
  flow_log_per_hour_partition         = false
  vpc_flow_log_tags                   = { Name = "${var.name}-flow-logs" }

  public_subnet_tags  = { "kubernetes.io/role/elb" = 1 }
  private_subnet_tags = { "kubernetes.io/role/internal-elb" = 1 }
  tags                = local.tags
}

# ---- Kubernetes -----------------------------------------------------------------------------------

module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 20.37"

  cluster_name    = var.name
  cluster_version = var.kubernetes_version

  cluster_endpoint_public_access       = true
  cluster_endpoint_public_access_cidrs = var.api_allowed_cidrs

  vpc_id                   = module.vpc.vpc_id
  subnet_ids               = module.vpc.private_subnets
  control_plane_subnet_ids = module.vpc.private_subnets

  create_kms_key = false
  cluster_encryption_config = {
    resources        = ["secrets"]
    provider_key_arn = aws_kms_key.this.arn
  }

  enable_cluster_creator_admin_permissions = true
  access_entries = var.deployer_role_arn == "" ? {} : {
    deployer = {
      principal_arn = var.deployer_role_arn
      policy_associations = {
        admin = {
          policy_arn   = "arn:${data.aws_partition.current.partition}:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy"
          access_scope = { type = "cluster" }
        }
      }
    }
  }

  cluster_addons = {
    coredns    = {}
    kube-proxy = {}
    # With enable_network_policy, the VPC CNI's network policy agent enforces the NetworkPolicies
    # deploy.sh and the chart make (the mail relay, the monitoring stack, the API). Without it,
    # EKS accepts NetworkPolicies but doesn't enforce them. The setting is always sent, "true" or
    # "false": null for false isn't certain to undo a configuration the add-on already has, so turning
    # enforcement back off (deploy/aws/README.md, "Turning on NetworkPolicy enforcement", rollback)
    # could leave it on.
    vpc-cni = {
      before_compute       = true
      configuration_values = jsonencode({ enableNetworkPolicy = var.enable_network_policy ? "true" : "false" })
    }
    eks-pod-identity-agent = {}
    # Pinned like the EFS driver below (ebs_csi_addon_version): unset, a plan for an unrelated change
    # moved it to AWS's newer default (v1.68.1 -> v1.69.0).
    aws-ebs-csi-driver = {
      service_account_role_arn = module.ebs_csi_irsa.iam_role_arn
      addon_version            = var.ebs_csi_addon_version
    }
    # Pinned (efs_csi_addon_version): left unset, the add-on follows AWS's default version for the
    # cluster, and a plan for an unrelated change picked up a new major (v3.6.0 -> v4.0.0).
    aws-efs-csi-driver = {
      service_account_role_arn = module.efs_csi_irsa.iam_role_arn
      addon_version            = var.efs_csi_addon_version
    }
  }

  # One managed node group across every AZ: losing an AZ leaves nodes in the others (HA-02).
  # `hardened` is the group; `default`, its predecessor, stays only while legacy_node_group is true
  # (deploy/aws/README.md, "EFS and the metadata service", phase 2): a second group, then
  # `deploy.sh node-swap` moves the pods, then legacy_node_group = false removes the old nodes. Changing
  # the old group's metadata options in place would replace its nodes with EKS's surge (up to two per
  # AZ at once), more vCPUs than the account's quota allows; two groups of three need twelve.
  eks_managed_node_groups = merge(
    { for k, g in { default = local.node_group } : k => g if var.legacy_node_group },
    {
      # The metadata service answers the node only, never a pod (BH3-INFRA-4 phase 2): IMDSv2
      # required, hop limit 1. Pods that call AWS have roles of their own (phase 1,
      # `deploy.sh efs-imds-check`); host-network pods (the VPC CNI, kube-proxy, the EFS node driver)
      # are one hop away.
      hardened = merge(local.node_group, {
        metadata_options = {
          http_endpoint               = "enabled"
          http_tokens                 = "required"
          http_put_response_hop_limit = 1
        }
      })
    },
  )

  tags = local.tags
}

module "ebs_csi_irsa" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.55"

  role_name             = "${var.name}-ebs-csi"
  attach_ebs_csi_policy = true
  ebs_csi_kms_cmk_ids   = [aws_kms_key.this.arn]
  oidc_providers = {
    main = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["kube-system:ebs-csi-controller-sa"]
    }
  }
  tags = local.tags
}

module "efs_csi_irsa" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.55"

  role_name             = "${var.name}-efs-csi"
  attach_efs_csi_policy = true
  # attach_efs_csi_policy covers access points only; mounting with IAM needs efs_client (below).
  role_policy_arns = { efs_client = aws_iam_policy.efs_client.arn }
  oidc_providers = {
    main = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["kube-system:efs-csi-controller-sa", "kube-system:efs-csi-node-sa"]
    }
  }
  tags = local.tags
}

# ---- shared files (backup artifacts, sealed data, analytics sessions) ------------------------------

resource "aws_security_group" "efs" {
  name        = "${var.name}-efs"
  description = "NFS from the cluster"
  vpc_id      = module.vpc.vpc_id
  ingress {
    description = "NFS from this VPC"
    from_port   = 2049
    to_port     = 2049
    protocol    = "tcp"
    cidr_blocks = [var.cidr]
  }
  tags = local.tags
}

resource "aws_efs_file_system" "this" {
  creation_token   = var.name
  encrypted        = true
  kms_key_id       = aws_kms_key.this.arn
  performance_mode = "generalPurpose"
  throughput_mode  = "elastic"
  tags             = merge(local.tags, { Name = var.name })
}

# BH3-INFRA-4, phase 1 (deploy/aws/README.md, "EFS and the metadata service"): every EFS volume
# mounts with `tls` and `iam`, so efs-utils in the CSI driver's node pods signs each mount with the
# driver's credentials. Until the file system has a policy (phase 2) EFS lets any client in and this
# grants nothing new; with one, the policy names who may mount. No ClientRootAccess: every mount
# goes through an access point that maps the client to uid 10001 (deploy.sh, StorageClass cp-efs).
data "aws_iam_policy_document" "efs_client" {
  statement {
    sid       = "MountAndWrite"
    actions   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
    resources = [aws_efs_file_system.this.arn]
  }
}

resource "aws_iam_policy" "efs_client" {
  name        = "${var.name}-efs-client"
  description = "${var.name}: the EFS CSI driver mounts and writes the shared file system with IAM"
  policy      = data.aws_iam_policy_document.efs_client.json
  tags        = local.tags
}

# BH3-INFRA-4, phase 2: the file system refuses any request without TLS, and only the identities
# efs-utils mounts with may mount and write: the CSI driver's role (IRSA; efs-imds-check shows the
# driver's node pods use it) or a node group's role (were those pods to sign with the instance's
# credentials). An NFS client without IAM, or with any other identity, is refused; mounts already
# made keep working. No ClientRootAccess (above). Rollback in seconds:
# aws efs delete-file-system-policy --file-system-id <id>.
data "aws_iam_policy_document" "efs" {
  statement {
    sid       = "DenyWithoutTls"
    effect    = "Deny"
    actions   = ["*"]
    resources = [aws_efs_file_system.this.arn]
    principals {
      type        = "AWS"
      identifiers = ["*"]
    }
    condition {
      test     = "Bool"
      variable = "aws:SecureTransport"
      values   = ["false"]
    }
  }
  statement {
    sid       = "MountThroughTheCsiDriver"
    effect    = "Allow"
    actions   = ["elasticfilesystem:ClientMount", "elasticfilesystem:ClientWrite"]
    resources = [aws_efs_file_system.this.arn]
    principals {
      type        = "AWS"
      identifiers = concat([module.efs_csi_irsa.iam_role_arn], [for g in values(module.eks.eks_managed_node_groups) : g.iam_role_arn])
    }
  }
}

resource "aws_efs_file_system_policy" "this" {
  file_system_id                     = aws_efs_file_system.this.id
  policy                             = data.aws_iam_policy_document.efs.json
  bypass_policy_lockout_safety_check = false
}

resource "aws_efs_mount_target" "this" {
  count           = length(var.azs)
  file_system_id  = aws_efs_file_system.this.id
  subnet_id       = module.vpc.private_subnets[count.index]
  security_groups = [aws_security_group.efs.id]
}

resource "aws_efs_backup_policy" "this" {
  file_system_id = aws_efs_file_system.this.id
  backup_policy {
    status = "ENABLED"
  }
}

# ---- engine backups (CloudNativePG: WAL archive and base backups) ---------------------------------

resource "aws_s3_bucket" "engine_backups" {
  bucket        = "${var.name}-engine-backups-${data.aws_caller_identity.current.account_id}"
  force_destroy = var.force_destroy
  tags          = local.tags
}

resource "aws_s3_bucket_versioning" "engine_backups" {
  bucket = aws_s3_bucket.engine_backups.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "engine_backups" {
  bucket = aws_s3_bucket.engine_backups.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.this.arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "engine_backups" {
  bucket                  = aws_s3_bucket.engine_backups.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "engine_backups" {
  bucket = aws_s3_bucket.engine_backups.id
  rule {
    object_ownership = "BucketOwnerEnforced" # no ACLs at all
  }
}

# TLS only (TM-INFRA-2).
data "aws_iam_policy_document" "engine_backups_bucket" {
  statement {
    sid       = "DenyInsecureTransport"
    effect    = "Deny"
    actions   = ["s3:*"]
    resources = [aws_s3_bucket.engine_backups.arn, "${aws_s3_bucket.engine_backups.arn}/*"]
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
}

resource "aws_s3_bucket_policy" "engine_backups" {
  bucket     = aws_s3_bucket.engine_backups.id
  policy     = data.aws_iam_policy_document.engine_backups_bucket.json
  depends_on = [aws_s3_bucket_public_access_block.engine_backups]
}

resource "aws_s3_bucket_lifecycle_configuration" "engine_backups" {
  bucket = aws_s3_bucket.engine_backups.id
  rule {
    id     = "expire-old-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 30
    }
  }
}

# The engine's pods (service account `engine` in the control plane's namespace) write their own
# region's archive and may read the archives named in `engine_read_buckets`: each region reads the
# other's, so either can follow the other as a replica (the recovery region normally; the primary
# after a failover, until it is promoted again).
data "aws_iam_policy_document" "engine_backups" {
  statement {
    sid       = "OwnArchive"
    actions   = ["s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:ListBucket", "s3:GetBucketLocation"]
    resources = [aws_s3_bucket.engine_backups.arn, "${aws_s3_bucket.engine_backups.arn}/*"]
  }
  dynamic "statement" {
    for_each = length(var.engine_read_bucket_arns) > 0 ? [1] : []
    content {
      sid       = "SourceArchives"
      actions   = ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]
      resources = flatten([for b in var.engine_read_bucket_arns : [b, "${b}/*"]])
    }
  }
  statement {
    sid       = "Keys"
    actions   = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "kms:DescribeKey"]
    resources = concat([aws_kms_key.this.arn], var.engine_read_kms_key_arns)
  }
}

resource "aws_iam_policy" "engine_backups" {
  name   = "${var.name}-engine-backups"
  policy = data.aws_iam_policy_document.engine_backups.json
  tags   = local.tags
}

module "engine_irsa" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.55"

  role_name        = "${var.name}-engine"
  role_policy_arns = { backups = aws_iam_policy.engine_backups.arn }
  oidc_providers = {
    main = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["${var.namespace}:engine"]
    }
  }
  tags = local.tags
}

# The AWS Load Balancer Controller: turns the control plane's Ingress into an Application Load
# Balancer in the public subnets (tagged kubernetes.io/role/elb above). deploy.sh installs it.
module "lb_controller_irsa" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.55"

  role_name                              = "${var.name}-lb-controller"
  attach_load_balancer_controller_policy = true
  oidc_providers = {
    main = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["kube-system:aws-load-balancer-controller"]
    }
  }
  tags = local.tags
}

# ---- the control plane's own store --------------------------------------------------------------

resource "random_password" "db" {
  length  = 32
  special = false # it goes into connection URLs
}

resource "aws_security_group" "db" {
  name        = "${var.name}-db"
  description = "Postgres from the cluster and the paired region"
  vpc_id      = module.vpc.vpc_id
  ingress {
    description = "Postgres from this VPC and peered regions"
    from_port   = 5432
    to_port     = 5432
    protocol    = "tcp"
    cidr_blocks = concat([var.cidr], var.peer_cidrs)
  }
  tags = local.tags
}

resource "aws_db_parameter_group" "this" {
  name   = "${var.name}-pg16"
  family = "postgres16"
  # CMP-01: no plaintext connections to the store. RDS reports this parameter back as
  # pending-reboot, so declaring the same avoids a diff on every plan. It is already 1 by default
  # on Postgres 16, so no reboot is ever needed.
  parameter {
    name         = "rds.force_ssl"
    value        = "1"
    apply_method = "pending-reboot"
  }
  # Every connection and disconnection to the store (who, from where, how long) lands in the
  # postgresql log, which is exported to CloudWatch Logs (aws_cloudwatch_log_group.db): a login
  # with stolen credentials is recorded outside the instance's rotating local log.
  parameter {
    name  = "log_connections"
    value = "1"
  }
  parameter {
    name  = "log_disconnections"
    value = "1"
  }
  tags = local.tags
}

# Created before the instance exports to it (RDS would otherwise create it with no retention).
resource "aws_cloudwatch_log_group" "db" {
  name              = "/aws/rds/instance/${var.name}-store/postgresql"
  retention_in_days = var.db_log_retention_days
  tags              = local.tags
}

resource "aws_db_instance" "store" {
  identifier            = "${var.name}-store"
  engine                = "postgres"
  engine_version        = "16"
  instance_class        = var.db_instance_class
  allocated_storage     = 50
  max_allocated_storage = 500
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.this.arn
  multi_az              = true # a synchronous standby in another AZ (HA-02, DAT-06)

  db_name  = var.db_name
  username = "cpadmin"
  password = random_password.db.result

  db_subnet_group_name   = module.vpc.database_subnet_group_name
  vpc_security_group_ids = [aws_security_group.db.id]
  parameter_group_name   = aws_db_parameter_group.this.name
  publicly_accessible    = false

  enabled_cloudwatch_logs_exports = ["postgresql"]

  backup_retention_period    = 7
  copy_tags_to_snapshot      = true
  deletion_protection        = var.deletion_protection
  skip_final_snapshot        = !var.deletion_protection
  final_snapshot_identifier  = var.deletion_protection ? "${var.name}-store-final" : null
  auto_minor_version_upgrade = true
  apply_immediately          = true
  tags                       = local.tags

  depends_on = [aws_cloudwatch_log_group.db]
}
