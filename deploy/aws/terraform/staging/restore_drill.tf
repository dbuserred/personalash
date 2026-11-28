# Restore drills (docs/runbooks/restore-drills.md): every week a CronJob in the region that writes
# restores the engine's newest backup from S3 into a throwaway cluster, checks a canary table and
# deletes the cluster again (deploy/aws/k8s/restore_drill.py; `deploy.sh restore-drill` by hand).
# Terraform's part is one read-only IAM role per region for that cluster
# (modules/region/restore_drill.tf). On by default: the role costs nothing, and a drill costs about
# half an hour of a 50 GB gp3 volume and a small pod a week, plus S3 GETs: a few cents a month.

variable "enable_restore_drills" {
  description = "A read-only IAM role per region for the weekly restore drill's throwaway engine cluster. Off: deploy.sh installs no drill."
  type        = bool
  default     = true
}

locals {
  restore_drill_config = {
    enabled = var.enable_restore_drills
  }
}
