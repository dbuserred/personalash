# Shared limits and caches (control_plane/shared.py; deploy/aws/README.md, "Shared limits"): an
# ElastiCache for Valkey replication group in this region's private subnets, so every API replica
# here draws on the same rate limits, concurrency slots and tool-list cache. Limits are regional, so
# each region has its own (the control plane's keys start with cp:<region>:). Only the EKS nodes'
# security group may reach it (pods use their node's), on 6379 only; TLS is required and every
# client must give the AUTH token (generated here; it reaches the pods through Secrets Manager and
# deploy.sh, never a command line). Encrypted at rest under this region's key. No snapshots: it
# holds counts and caches that rebuild themselves, and the control plane falls back to each pod's
# own limits whenever it can't be reached.
#
# A node-based replication group rather than ElastiCache Serverless: one cache.t4g.micro is about
# $9.30 a month (on-demand, us-east-1/2), fixed whatever the traffic; Serverless for Valkey starts
# at about $6 a month (100 MB minimum) but bills every request (ECPUs), needs an RBAC user group
# instead of an AUTH token, and is cluster-mode only (CROSSSLOT rules for scripts). For staging the
# fixed node is simpler and as cheap; production sets valkey_replicas for a replica in another AZ
# with automatic failover.

resource "random_password" "valkey" {
  count   = var.enable_valkey ? 1 : 0
  length  = 48
  special = false # an AUTH token: 16-128 printable characters, none of @ " /
}

resource "aws_elasticache_subnet_group" "valkey" {
  count       = var.enable_valkey ? 1 : 0
  name        = "${var.name}-valkey"
  description = "${var.name}: Valkey in the private subnets"
  subnet_ids  = module.vpc.private_subnets
  tags        = local.tags
}

resource "aws_security_group" "valkey" {
  count       = var.enable_valkey ? 1 : 0
  name        = "${var.name}-valkey"
  description = "Valkey from the cluster's nodes only"
  vpc_id      = module.vpc.vpc_id
  tags        = local.tags
}

resource "aws_vpc_security_group_ingress_rule" "valkey_from_nodes" {
  count                        = var.enable_valkey ? 1 : 0
  security_group_id            = aws_security_group.valkey[0].id
  description                  = "Valkey from the EKS nodes (the VPC CNI gives pods their node's security groups)"
  referenced_security_group_id = module.eks.node_security_group_id
  ip_protocol                  = "tcp"
  from_port                    = 6379
  to_port                      = 6379
  tags                         = local.tags
}

# noeviction: a limit's key is never dropped to make room (that would reset the limit). A full cache
# refuses writes instead, and the control plane falls back to each pod's own limits (shared.py).
resource "aws_elasticache_parameter_group" "valkey" {
  count       = var.enable_valkey ? 1 : 0
  name        = "${var.name}-valkey8"
  family      = "valkey8"
  description = "${var.name}: shared limits (never evict)"
  parameter {
    name  = "maxmemory-policy"
    value = "noeviction"
  }
  tags = local.tags
}

resource "aws_elasticache_replication_group" "valkey" {
  count                = var.enable_valkey ? 1 : 0
  replication_group_id = "${var.name}-valkey"
  description          = "${var.name}: the control plane's shared limits and caches"
  engine               = "valkey"
  engine_version       = "8.1"
  node_type            = var.valkey_node_type
  num_cache_clusters   = 1 + var.valkey_replicas
  port                 = 6379
  parameter_group_name = aws_elasticache_parameter_group.valkey[0].name
  subnet_group_name    = aws_elasticache_subnet_group.valkey[0].name
  security_group_ids   = [aws_security_group.valkey[0].id]

  # In transit: TLS only (rediss://), with the AUTH token. At rest: this region's KMS key.
  transit_encryption_enabled = true
  transit_encryption_mode    = "required"
  auth_token                 = random_password.valkey[0].result
  auth_token_update_strategy = "ROTATE"
  at_rest_encryption_enabled = true
  kms_key_id                 = aws_kms_key.this.arn

  automatic_failover_enabled = var.valkey_replicas > 0
  multi_az_enabled           = var.valkey_replicas > 0
  snapshot_retention_limit   = 0
  auto_minor_version_upgrade = true
  apply_immediately          = true
  tags                       = local.tags
}
