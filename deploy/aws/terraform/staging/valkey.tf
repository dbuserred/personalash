# Shared limits and caches (control_plane/shared.py; deploy/aws/README.md, "Shared limits"): an
# ElastiCache Valkey in each region (modules/region/valkey.tf). On by default: staging runs three API
# replicas, and without it every per-address, per-project and per-person limit is three times what
# it says (each pod counts on its own). About $9.30 a month per region (one cache.t4g.micro), $19
# for both. Off, each API process keeps its own limits, as in local development.
#
# The address and AUTH token go into the credentials secret (main.tf), which deploy.sh copies into
# each region's cp-secrets: never into the deploy config, an output or a command line.

variable "enable_valkey" {
  description = "An ElastiCache Valkey in each region, so the API replicas share their rate limits, slots and caches."
  type        = bool
  default     = true
}

variable "valkey_node_type" {
  description = "Its node size. cache.t4g.micro (0.5 GiB) holds staging's limits many times over."
  type        = string
  default     = "cache.t4g.micro"
}

locals {
  valkey_config = {
    enabled   = var.enable_valkey
    node_type = var.valkey_node_type
  }
  # Empty without enable_valkey (the module's outputs are null then).
  valkey_credentials = { for k, v in {
    PRIMARY_VALKEY_URL    = var.enable_valkey ? "rediss://${module.primary.valkey_address}:${module.primary.valkey_port}/0" : null
    PRIMARY_VALKEY_TOKEN  = module.primary.valkey_token
    RECOVERY_VALKEY_URL   = var.enable_valkey ? "rediss://${module.recovery.valkey_address}:${module.recovery.valkey_port}/0" : null
    RECOVERY_VALKEY_TOKEN = module.recovery.valkey_token
  } : k => v if var.enable_valkey }
}
