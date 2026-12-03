# Strata Cache (docs/strata.md, "Cache"; deploy/aws/README.md, "Strata Cache"): a per-project
# Redis-compatible cache on one shared Valkey in the cluster (deploy/aws/k8s/cache.yaml), with a TLS
# proxy behind an internet-facing Network Load Balancer for customers' direct connections (about
# $16 a month, plus LCUs). Off by default: on staging only after a rehearsal with it on has passed.
# The Valkey, its volume and the load balancer are made by deploy.sh (strata_cache), not here;
# Terraform only tells deploy.sh to make them, and from where the load balancer may be reached at
# all. Each project's own allow-list (closed by default) is enforced by the proxy, which sees the
# client's address (client IP preservation).

variable "enable_strata_cache" {
  description = "Offer projects Strata Cache (Valkey in the cluster; its TLS proxy behind a Network Load Balancer)."
  type        = bool
  default     = false
}

variable "strata_cache_source_cidrs" {
  description = "Addresses the cache's load balancer accepts at all. Empty: any address, each project's allow-list decides."
  type        = list(string)
  default     = []
  validation {
    condition     = alltrue([for c in var.strata_cache_source_cidrs : can(cidrhost(c, 0))])
    error_message = "strata_cache_source_cidrs must be CIDR ranges."
  }
}

locals {
  strata_cache_config = {
    enabled      = var.enable_strata_cache
    source_cidrs = var.strata_cache_source_cidrs
  }
}
