# The restore drill (deploy/aws/k8s/restore_drill.py; docs/runbooks/restore-drills.md): every week a
# throwaway CloudNativePG cluster, engine-restore-drill, is restored from the engine's archive and
# deleted again. Its pods (service account engine-restore-drill, named after the cluster) get this
# role: read-only on this region's archive and the ones in engine_read_bucket_arns (the standby
# region restores from the writer's), and decrypt with their keys. No write or delete: a drill can't
# touch the backups it tests. IAM only, so it costs nothing; the drill itself costs minutes of a
# 50 GB gp3 volume a week (cents a month).

data "aws_iam_policy_document" "restore_drill" {
  count = var.enable_restore_drills ? 1 : 0
  statement {
    sid       = "ReadArchives"
    actions   = ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]
    resources = flatten([for b in concat([aws_s3_bucket.engine_backups.arn], var.engine_read_bucket_arns) : [b, "${b}/*"]])
  }
  statement {
    sid       = "DecryptArchives"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = concat([aws_kms_key.this.arn], var.engine_read_kms_key_arns)
  }
}

resource "aws_iam_policy" "restore_drill" {
  count  = var.enable_restore_drills ? 1 : 0
  name   = "${var.name}-engine-restore-drill"
  policy = data.aws_iam_policy_document.restore_drill[0].json
  tags   = local.tags
}

module "restore_drill_irsa" {
  source  = "terraform-aws-modules/iam/aws//modules/iam-role-for-service-accounts-eks"
  version = "~> 5.55"
  count   = var.enable_restore_drills ? 1 : 0

  role_name        = "${var.name}-engine-restore-drill"
  role_policy_arns = { read = aws_iam_policy.restore_drill[0].arn }
  oidc_providers = {
    main = {
      provider_arn               = module.eks.oidc_provider_arn
      namespace_service_accounts = ["${var.namespace}:engine-restore-drill"]
    }
  }
  tags = local.tags
}
