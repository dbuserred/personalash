# A project's public Postgres endpoint (docs/strata.md, "Connect with a Postgres client";
# deploy/aws/README.md, "Postgres endpoint"). Off by default: it puts two internet-facing Network
# Load Balancers in front of the engine's PgBouncer poolers (about $16 a month each, plus LCUs).
# The load balancers are made by the AWS Load Balancer Controller from the poolers' Services
# (deploy.sh pg_endpoint), not here; Terraform only tells deploy.sh to make them, and from where
# they may be reached at all. Each project's own allow-list (closed by default) is enforced by
# PgBouncer, which sees the client's address (client IP preservation).

variable "enable_pg_endpoint" {
  description = "Offer projects a direct Postgres connection through PgBouncer behind Network Load Balancers."
  type        = bool
  default     = false
}

variable "pg_endpoint_source_cidrs" {
  description = "Addresses the load balancers accept at all (their security group). Empty: any address, each project's allow-list decides. Never needed for the projects' own lists."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for c in var.pg_endpoint_source_cidrs : can(cidrhost(c, 0))])
    error_message = "pg_endpoint_source_cidrs must be CIDR ranges."
  }
}

# The read pooler (docs/strata.md, "Read-only connections"): a third PgBouncer Pooler of type ro,
# routing to the region's replicas, behind its own load balancer (about $16 a month more per
# region). Off by default, and only with enable_pg_endpoint. Turn it on in staging once the kind
# rehearsal (which runs it) passes. deploy.sh's CP_PG_READ_POOLER=on|off overrides this.
variable "enable_pg_read_pooler" {
  description = "With enable_pg_endpoint: also a read-only connection string through a PgBouncer Pooler of type ro (the region's replicas), behind its own Network Load Balancer."
  type        = bool
  default     = false
}

locals {
  pg_endpoint_config = {
    enabled      = var.enable_pg_endpoint
    source_cidrs = var.pg_endpoint_source_cidrs
    read_pooler  = var.enable_pg_endpoint && var.enable_pg_read_pooler
  }
}
