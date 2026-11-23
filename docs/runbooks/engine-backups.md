# EngineArchivingFailing / EngineBackupStale

**Severity:** warning for both.
- **ArchivingFailing:** the engine isn't shipping WAL to its S3 bucket.
- **BackupStale:** the newest base backup is over 26 hours old (the schedule is daily).

**Impact:**
- **Engine recovery point:** it grows. A region failover would lose the unarchived WAL.
- **The recovery region:** its replica (which follows this archive) falls behind.
- **Customer-level PITR is separate:** it uses the platform's own backups and journal, not this
  archive.

## Check

```bash
kubectl -n cp get backup                          # recent base backups and their phase
kubectl -n cp describe cluster engine | grep -A5 -i "continuous archiving\|first recoverability\|last.*backup"
kubectl -n cp logs engine-<primary> | grep -i -E "archive|barman" | tail -30
```

Usual causes:
- **S3 access:** the IRSA role (`engine` service account annotation), the bucket policy, or KMS
  key permissions. Look for `AccessDenied` in the logs.
- **The bucket's region or name changed** in the deploy config.
- **Network egress to S3:** NAT gateway problems.

## Mitigate

- **Fix access**, then check the archiver resumes: `cnpg_pg_stat_archiver_failed_count` stops
  rising, and `cnpg_pg_stat_archiver_archived_count` rises.
- **Take a base backup now:**

  ```bash
  kubectl -n cp apply -f - <<EOF
  apiVersion: postgresql.cnpg.io/v1
  kind: Backup
  metadata: {name: engine-manual-$(date +%s)}
  spec: {cluster: {name: engine}}
  EOF
  ```

## Verify

A `Backup` reaches `completed`, `EngineBackupStale` clears, and the recovery region's engine
(`kubectl --context cp-staging-recovery -n cp get cluster engine`) reports it is following.
