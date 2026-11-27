# AWS staging

A staging region pair on AWS: the same chart, engine and verification as CI, on real
infrastructure. It is where the requirements that need real infrastructure get their evidence:
- **HA-02:** zone-redundant compute and database.
- **DAT-06:** synchronous replication across zones.
- **CMP-01:** volume encryption.
- **HA-01:** a 30-day availability burn-in.

> **Status:** this definition has been validated (Terraform `validate`, chart rendering, and the
> whole Kubernetes layer rehearsed on kind in CI), but **it has not been applied to an AWS account
> yet**. The first `terraform apply` and the first deploy are where AWS-specific problems (quotas,
> IAM, AMIs, add-on versions) will show up. Read the plan before applying.

## What it builds

```
 us-east-1 (primary)                                 us-east-2 (recovery)
 ┌───────────────────────────────────────┐ peering  ┌───────────────────────────────────────┐
 │ VPC 10.10/16, 3 AZs                   │◄────────►│ VPC 10.20/16, 3 AZs                   │
 │ EKS: nodes in every AZ                │          │ EKS: nodes in every AZ                │
 │  · control plane (writer): API ×3,    │          │  · control plane (standby): API ×2,   │
 │    controller ×2, spread by zone      │          │    controller ×1; serves nothing      │
 │  · engine: CloudNativePG, 3 instances,│  S3 WAL  │    until promoted                     │
 │    one per AZ, synchronous standby ───┼─archive─►│  · engine: replica cluster following  │
 │  · canary (every 5 min), test Vault   │          │    the primary's archive              │
 │ RDS Postgres Multi-AZ: the store      │  Tier 0  │ RDS Postgres Multi-AZ: the recovery   │
 │ EFS: backups, sealed data, analytics ─┼─ sync ──►│   store (cp_replica) and the global   │
 │ KMS key: RDS, EFS, EBS, S3, secrets   │  writes  │   directory (cp_directory)            │
 └───────────────────────────────────────┘          └───────────────────────────────────────┘
 ECR (images replicated to us-east-2) · Secrets Manager (replicated) · GitHub OIDC deploy role
```

**Why the engine runs on CloudNativePG, not RDS.** The engine adapter needs real superuser
privileges. It runs `GRANT SET ON PARAMETER`, creates databases from templates with an owner it
creates, grants `pg_read_all_data`, and keeps its own maintenance out of the point-in-time journal
by checking for superuser sessions. RDS's admin user is not a superuser. The control plane's own
stores need none of this, so they run on RDS.

**Latency of confirmed changes.** A critical change (HA-05) is confirmed only once the recovery
region's store has it. Each statement of that synchronous write is a round trip between the
regions. The write is batched: the fence, one statement per changed table, and the commit, so a
change costs four or five round trips before any of its own work. That is why the recovery region is
us-east-2, about 12 ms from us-east-1. Measured with us-west-2 (about 65 ms) as the recovery region:
project deletes took 580–620 ms before batching and 444–475 ms after, and heavier changes 640–700 ms,
against a 500 ms target.

**Cost:** roughly **$900 a month** at on-demand prices. That is two EKS control planes, six
m7i.large nodes, four RDS db.t4g.medium instances (two Multi-AZ pairs), two NAT gateways, EBS,
EFS and S3. This is an estimate from list prices, so check it with the AWS Pricing Calculator for
your account. Run `terraform destroy` when you don't need it.

## Set it up

You need Terraform 1.10 or newer, the AWS CLI, kubectl and Helm 3. Use a dedicated AWS account if
you can. The registry-wide ECR replication rule assumes nothing else in the account uses ECR
replication.

1. **Bootstrap** (once per account, with local state, as an administrator):

   ```bash
   cd deploy/aws/terraform/bootstrap
   terraform init && terraform apply -var github_repository=dbuserred/personalash \
     -var github_owner_id=135758235 -var github_repository_id=1467321240
   ```

   GitHub may identify workflows by name and numeric id (`repo:owner@id/name@id:…`). The role
   accepts that form only for the ids given here. For another repository, find its ids with
   `curl -s https://api.github.com/repos/<owner>/<name>` (`owner.id` and `id`). If a deploy fails
   with "Not authorized to perform sts:AssumeRoleWithWebIdentity", CloudTrail's
   AssumeRoleWithWebIdentity event shows the subject GitHub sent (`userIdentity.userName`).

   It prints two outputs:
   - `state_bucket`, where the staging state lives.
   - `deployer_role_arn`, the role GitHub Actions assumes. It can push images and deploy to the
     clusters, but it cannot change infrastructure.

2. **Staging infrastructure** (as an administrator; about 25 minutes):

   ```bash
   cd ../staging
   terraform init -backend-config="bucket=<state_bucket>"
   terraform plan  -var deployer_role_arn=<deployer_role_arn> -out staging.plan
   terraform apply staging.plan
   ```

   Narrow `api_allowed_cidrs` to your own and CI's egress addresses if you can.

   Run the apply inside `tmux` (or with `nohup`): it takes 35–45 minutes. If the session dies,
   Terraform dies with it. If that happens, see [If an apply is interrupted](#if-an-apply-is-interrupted).

   New accounts often allow only 8 vCPUs per region. That is enough to create staging (6 vCPUs of
   nodes per region), but EKS adds nodes during upgrades, so ask for 16 in both regions
   (Service Quotas → EC2 → Running On-Demand Standard instances).

3. **GitHub:** in the repository, go to Settings → Environments → **New environment `staging`**.
   - Under **Deployment branches and tags**, choose **Selected branches and tags** and add `main`,
     so only `main` can deploy. (Required reviewers aren't available for private repositories
     below GitHub Enterprise.)
   - Under Settings → Secrets and variables → Actions → **Variables**, add the **repository**
     variable `AWS_DEPLOY_ROLE_ARN` = `<deployer_role_arn>`. It must be a repository variable: the
     workflow checks it before a job enters the environment, where environment variables aren't
     visible yet.

   Until that variable exists, the `staging` workflow does nothing.

4. **Deploy:** run the `staging` workflow (Actions → staging → Run workflow, branch `main`).
   Merging to `main` doesn't deploy: starting the workflow is the approval. (On a private
   repository, required reviewers on an environment need GitHub Enterprise.) It runs:
   1. Build the image and push it to ECR, tagged with the commit.
   2. Primary region: install the CloudNativePG operator and the encrypted storage classes; bring
      up the engine (three instances, one per AZ) and wait for its first base backup; create the
      directory database; install the control plane.
   3. Verify: run the guided tour (`demo/tour.py`) inside the cluster against the real API,
      engine and test Vault. The deploy fails if any check fails.
   4. Recovery region: bring up the engine as a replica cluster of the primary's archive, then
      install the standby control plane.

   You can run any step by hand with an operator's AWS credentials:

   ```bash
   deploy/aws/deploy.sh primary --image <tag>     # or recovery
   deploy/aws/deploy.sh verify primary
   ```

## The load balancer

The control plane is served through an AWS Application Load Balancer:
- **Created by:** the AWS Load Balancer Controller, from the chart's Ingress.
- **Where it runs:** across every zone, in front of the API's three replicas, with health checks on
  `/healthz`.

**To turn it on**, once:
1. Run `terraform apply` in `terraform/staging`. This creates the controller's IAM role in both
   regions.
2. Deploy, or run the staging workflow.

`deploy.sh` then installs the controller in `kube-system` and creates the load balancer. It also
sets `CP_PUBLIC_URL` to the load balancer's address, so emailed links and the console's own links
use it. `deploy/aws/deploy.sh url` prints that address.

| | |
|---|---|
| **HTTPS** | It needs a domain you own. Get an ACM certificate for it in each region and set `certificate_arn` (Terraform variable). Then `terraform apply`, deploy, and point a CNAME at the load balancer. The load balancer then serves HTTPS with TLS 1.2+ and redirects HTTP. Without a certificate it serves **plain HTTP** on its own `…elb.amazonaws.com` address: fine for testing, not for real users. |
| **Who can reach it** | `public_ingress_cidrs` (default: everyone). Narrow it to your own addresses while staging is on plain HTTP. |
| **Client addresses** | The API believes `X-Forwarded-For` only from inside the VPC (`CP_TRUSTED_PROXY_CIDRS`). Per-address rate limits and the private-network check therefore see the real client, not the load balancer, and a client can't spoof its own address (`control_plane/clientip.py`). |
| **Before it exists** | Until the role exists, deploys skip the load balancer. The console is then reachable through `deploy.sh proxy` or `console-service` as before; both still work afterwards. |

## Stop paying for it

[`shutdown.sh`](shutdown.sh) stops the bill. It works on both regions, and asks you to type a
confirmation before changing anything.

| Command | What it does | What still bills |
|---|---|---|
| `deploy/aws/shutdown.sh status` | Lists what's running in each region (nodes, NAT gateways, load balancers, disks, RDS) and a rough monthly cost. Changes nothing. | – |
| `deploy/aws/shutdown.sh pause` | <ul><li>Deletes the load balancers.</li><li>Scales the node groups to 0.</li><li>Stops the RDS stores.</li></ul> Bring it back with `shutdown.sh resume`, then the staging workflow (about 10 minutes). | **About $215/month.** AWS can't stop EKS control planes or NAT gateways. RDS **starts itself again after 7 days**: pause again then, or destroy. |
| `deploy/aws/shutdown.sh destroy [--keep-backups]` | <ol><li>Deletes what Kubernetes created in AWS: load balancers, database disks.</li><li>Runs `terraform destroy` on both regions.</li><li>Checks for anything left behind that still bills.</li></ol> Recreate with `terraform apply` and the staging workflow (about 30 minutes). | **About $0–2/month:** the Terraform state bucket, its lock table and the CI role (`terraform/bootstrap`). With `--keep-backups`, also the engine backup buckets. |

- **Order:** run `destroy` from the same machine and Terraform setup you ran `apply` with. Set
  `TF_VAR_FILE` if you used a var file.
- **This machine:** the EC2 instance you run it from keeps billing until you stop it in the EC2
  console. A stopped instance costs only its disk.

## Operate it

| | |
|---|---|
| Console and API | The load balancer's address (`deploy/aws/deploy.sh url`), or `deploy/aws/deploy.sh proxy` (the region that writes), then http://localhost:8080/console. The operator token is `CP_ADMIN_TOKEN` in the `cp-staging/control-plane` secret. |
| Live demo | [`docs/demo-script.md`](../../docs/demo-script.md): what to show and say, step by step. `deploy.sh demo` runs the guided tour, pausing before each chapter for the presenter to narrate; it never prints the operator token. `deploy.sh tokens` shows the last tour's console tokens again. `deploy.sh console-service install` keeps the console reachable on the machine's port 8080 (a systemd service). |
| Availability and drills | `deploy/aws/deploy.sh report`. The workflow also writes it to the run summary daily. |
| Canary | A CronJob runs `k8s/canary.py` every 5 minutes. It signs up, creates a project, connects, deletes it and offboards the tenant. `kubectl get jobs -n cp` shows failures. |
| Alerts | Prometheus and Alertmanager run in each region (`cp-monitoring`); see [`../monitoring`](../monitoring/README.md). Every alert links its runbook in [`docs/runbooks`](../../docs/runbooks/README.md). To send alerts to Slack or a webhook (PagerDuty, Opsgenie), add the repository secrets `ALERT_SLACK_WEBHOOK_URL` or `ALERT_WEBHOOK_URL`. |
| The control plane's store | `deploy/aws/deploy.sh sql primary` (psql inside an API pod, with its credentials) |
| Recovery drills | Console → Platform → Run, or `POST /v1/platform/drills`. Each runs in its own process. |
| Strata's sample datasets | `deploy/aws/deploy.sh datasets [--image <tag>]` builds the shared catalog (NYC taxi 2024, TPC-H and TPC-DS at scale 1, as Iceberg tables in the `datasets` bucket from `terraform/staging/datasets.tf`). It builds once in the region that writes, with the write role, then mirrors the current snapshot read-only onto each region's volume, with the read role. It takes about 30 minutes the first time. A repeat run skips datasets that are up to date. See [docs/strata.md](../../docs/strata.md#sample-datasets-and-getting-started). |
| Strata's GitHub integration | In each region, create a secret `cp-github` in namespace `cp` with `CP_GITHUB_APP_ID`, `CP_GITHUB_APP_SLUG`, `CP_GITHUB_CLIENT_ID`, and the secrets `CP_GITHUB_CLIENT_SECRET`, `CP_GITHUB_APP_PRIVATE_KEY` (the App's `.pem`) and `CP_GITHUB_WEBHOOK_SECRET`: `kubectl -n cp create secret generic cp-github --from-literal=CP_GITHUB_APP_ID=… --from-file=CP_GITHUB_APP_PRIVATE_KEY=app.pem …`. The next deploy carries them into `cp-secrets` (the private key with `\n` escapes). Never commit real values. Creating the App and its permissions: [docs/strata.md](../../docs/strata.md#github-integration). |
| Strata's AWS integration | Nothing to do but `terraform apply`: `terraform/staging/aws_integration.tf` makes one IAM role, `cp-staging-api-aws-integration`, whose only permission is `sts:AssumeRole` and `sts:TagSession` on `arn:aws:iam::*:role/StrataAccess-*`, trusted by the service account `cp:cp-control-plane-api` in both clusters (IRSA). Its ARN goes into the deploy config (`aws_integration.role_arn`), and `deploy.sh` sets `CP_AWS_TRUST_PRINCIPAL_ARN` and the chart's `api.serviceAccount.roleArn` from it, so only the API pods get that service account; the controller keeps one with no AWS role. Customers' roles trust this ARN (with their project's ExternalId), so **don't rename or recreate the role**: every connected project would have to update its trust policy. Partitions: `CP_AWS_PARTITIONS` (default `aws`; `aws-us-gov` or `aws-cn` need a deployment in that partition). To turn the integration off, remove `CP_AWS_TRUST_PRINCIPAL_ARN`. See [docs/strata.md](../../docs/strata.md#aws-integration). |
| Strata's AI assistant | `deploy/aws/deploy.sh assistant-key` asks for an Anthropic API key (input hidden), stores it in each region and restarts the API pods; `assistant-key remove` turns it off. See [docs/strata.md](../../docs/strata.md). |
| Delete every project (test data) | `deploy/aws/deploy.sh wipe-projects`: shows every project, then asks you to type `wipe staging`. Accounts and organizations stay. See [Wipe every project](#wipe-every-project). |
| Kubeconfig | `terraform output kubeconfig_commands` |

### Move the writer between regions

Either region can write. `deploy/aws/deploy.sh topology` shows which one does now. Follow
[docs/runbooks/region-failover.md](../../docs/runbooks/region-failover.md); it ends with a
round-trip exercise checklist. In short:
- **Planned, nothing lost:** `deploy/aws/deploy.sh failover --image <tag>` (us-east-2 writes), and
  later `deploy/aws/deploy.sh failback --image <tag>`. Each takes about 5 minutes of
  management downtime, then about 10 minutes of checks (measured below). It needs the Terraform change that lets us-east-1's engine read us-east-2's
  archive (`terraform apply` once).
- **Emergency (the writer's region is down):** promote the standby
  (`POST /v1/platform/failover:promote`), then
  `deploy/aws/deploy.sh recovery --image <tag> --as-writer`.

Measured switchover times (the `switched over in N min` line: from the old writer stopping to
both regions redeployed; the tour and monitoring checks follow):

| Date | Direction | Switchover | Data lost | Notes |
|---|---|---|---|---|
| 2026-11-25 | us-east-1 → us-east-2 (failover) | 4 min | none | First round-trip exercise. The run found the tour printing the operator token, and Prometheus keeping stale role labels (both fixed, PRs #34, #35). |
| 2026-11-25 | us-east-2 → us-east-1 (fail-back) | 4 min | none | The first attempt stopped at step 2, on the promotion token the failover left; nothing changed, and us-east-2 was redeployed as the writer (PR #36). The second attempt switched; afterwards the engine's superuser password had to be reset (PR #37), and CPBackupsOverdue fired until backups caught up. The operator token was rotated afterwards. |

Record each new exercise here, and rehearse at least once a quarter.

### Staging results

The latest state of staging, after a full deploy and checks. Update it after each exercise.

**2026-11-25: staging run 22 (`main` at 86f2e34), us-east-1 writing.**

| Check | us-east-1 (writer) | us-east-2 (standby) |
|---|---|---|
| Deploy (staging workflow) | passed | passed |
| Guided tour, chapters 1–10 (`deploy.sh demo`) | every check passed | n/a (the tour runs where writes go) |
| `alerts-check`: targets | cp-api, engine ×3, kube-state-metrics, prometheus up | the same |
| `alerts-check`: rules | 26 of 26 loaded, none unhealthy | 26 of 26 loaded, none unhealthy |
| `alerts-check`: firing | none | none |

What the tour measured in us-east-1:

| Chapter | Result |
|---|---|
| 8. Customer-managed key revoked, then restored | Cut off and sealed in 61 s (bound: 10 min). Postgres refused connections. Data restored 59 s after the key was restored: 1000 invoices, same sum, same endpoint and credentials. |
| 9. What the operator sees | Availability 99.935% (critical, target 99.9%) and 100% (standard, target 99.5%). Zone loss, region loss (0 confirmed writes lost, old writer fenced), dependency loss and data-plane-independence drills passed. The operator token wasn't printed. |
| 10. Engines start in order, as one durable workflow | Enabling Vector ran `ec: start → vector: start → all engines: readiness check` under one operation. EC was ready in 3 s and charged once. While Vector's engine API was impaired, the customer saw the pending step `vector: start (readiness check pending)` and the operation wasn't Ready. Once the API was back, the same operation finished, with Vector on the existing EC allocation and no second EC charge. |

Found and fixed along the way, after the round trip:
- **CPBackupsOverdue:** backups kept being scheduled for two tenants whose offboarding had failed
  during the fail-back. Tenants being offboarded now get no new backups, and both offboardings
  were finished with `deploy.sh retry-operation <op_id>` (PR #40).
- **`alerts-check recovery` failed after a Prometheus restart:** rules not yet evaluated were
  reported as broken. The check now waits for every rule's first evaluation (PR #41).
- **CPOperationsFailing fired after those retries:** the failed-operations counter went down when
  a failed operation was retried, and Prometheus read the drop as a counter reset. Failures before
  a retry are now still counted (PR #41).

### If an apply is interrupted

A killed `terraform apply` leaves what AWS was creating at that moment out of Terraform's state:
usually the EKS clusters, the RDS stores, and perhaps a route. The next apply then fails with
"already exists". To recover:

1. `terraform plan` shows the stale lock's ID. Clear it with `terraform force-unlock -force <ID>`.
2. Wait until the clusters are `ACTIVE` and the databases `available`, then import them:

   ```bash
   terraform import -var deployer_role_arn=$ARN 'module.primary.module.eks.aws_eks_cluster.this[0]'  cp-staging-use1
   terraform import -var deployer_role_arn=$ARN 'module.recovery.module.eks.aws_eks_cluster.this[0]' cp-staging-use2
   terraform import -var deployer_role_arn=$ARN 'module.primary.aws_db_instance.store'               cp-staging-use1-store
   terraform import -var deployer_role_arn=$ARN 'module.recovery.aws_db_instance.store'              cp-staging-use2-store
   ```

   For a route the error names, the import ID is `<route table id>_<destination>`.
3. Import can't read two attributes back, and the next plan reacts to that:
   - EKS `bootstrap_self_managed_addons`: the plan wants to **replace both clusters**;
   - RDS `engine_version`: the plan wants to "modify" to `16`.

   **Don't apply that plan.** Correct the state instead: `terraform state pull`, set
   `bootstrap_self_managed_addons` to `true` on the two clusters and `engine_version` to `"16"` on
   the two stores, increase `serial` by one, then `terraform state push`.
4. Plan again. It should show nothing to destroy or replace. Then apply.

### Move the recovery region

The recovery region is `recovery_region` (and `recovery_short`, `recovery_azs`) in
`terraform/staging/variables.tf`. Moving it builds a new region and removes the old one. Staging
moved from us-west-2 to us-east-2 this way.

1. **Remove the old recovery region first, with the current configuration** (in `terraform/staging`,
   before changing the region). Changing the region first would leave the old one running, and
   billing, outside Terraform's state.

   ```bash
   terraform destroy -var deployer_role_arn=$ARN -target=module.recovery \
     -target=aws_vpc_peering_connection.pair -target=aws_ssm_parameter.deploy_config_recovery
   ```

   Terraform also removes what depends on those: the peering routes, the credentials secret's
   current version and the primary's deploy config. Check the plan lists nothing else in the primary
   region. Until step 3, the primary refuses critical changes: it can't confirm them in a recovery
   region (HA-05, failing closed). Reads and the data plane keep working.
2. **Build the new one** with the new region: `terraform plan` (it should add, not destroy), then
   `terraform apply`. About 25 minutes.
3. **Deploy** (the staging workflow, or `deploy.sh primary`). Before upgrading the primary, the deploy
   seeds the new recovery store from the primary: every confirmed write, and every tenant name and
   deletion tombstone into the global directory (`python -m control_plane seed-recovery`). It
   checks that the two stores match, and does nothing once the recovery store has data. Then it
   deploys the recovery region.

### Wipe every project

Staging holds only test data. To delete **every project in every organization**, with its
databases, branches, endpoints, analytics sessions, files and backups, run this from the EC2
machine you deploy from:

```bash
deploy/aws/deploy.sh wipe-projects
```

1. It first runs a dry run in the region that writes and prints, per organization, each project
   (ID, name, state), its branches and its backups, then the totals. Nothing has changed yet.
2. It asks you to type exactly `wipe staging`. Anything else stops it, and nothing is changed.
3. It then deletes each project the normal way (the same `project.delete` operation the console's
   Delete button starts, run by the controller), waits for each, deletes the projects' backups
   straight away instead of after the plan's retention, and checks the database engine for
   anything left over from deleted projects. It ends with a summary.

Accounts and organizations stay, and people can still sign in. Backups on legal hold are kept and
listed; add `--include-legal-hold` to delete them too. `--yes` skips the question (the dry run is
still printed). It refuses in production (`CP_ENVIRONMENT` is checked inside the pod as well) and
in GitHub Actions. If a deletion fails, the summary names its operation:
`deploy/aws/deploy.sh retry-operation <op_…>`, or just run `wipe-projects` again; running it again
is always safe and only does what is left. Inside an API pod it is
`python -m control_plane wipe-projects [--dry-run] [--yes] [--include-legal-hold]`.

**The engine's own archives.** CloudNativePG keeps base backups and WAL of the whole engine in
each region's `…-engine-backups-…` S3 bucket. A plain `wipe-projects` leaves them alone: they
still contain the old data until they age out under the cluster's retention policy
(`retentionPolicy: 14d` in `deploy.sh`), and S3 then keeps the deleted files 30 more days as old
versions (the bucket's lifecycle rule). The command prints the date. To remove them now instead:

```bash
deploy/aws/deploy.sh wipe-projects --purge-engine-backups
```

After the projects are deleted (only if the wipe finished and the engine check was clean), it
asks a second question: type exactly `purge backups staging`. `--yes` does not skip this one.
Then, in the region that writes and then in the standby region
([`engine_purge.py`](engine_purge.py)):

1. It reads where the engine cluster archives to; that must be the region's own engine bucket,
   and nothing outside the cluster's prefix (`engine/engine/`) is touched. If the bucket has S3
   Object Lock it stops and says so; the lock is not bypassed.
2. It takes a fresh base backup (a CloudNativePG `Backup`) and waits until it has completed and
   is in the bucket. Nothing is deleted before that, and nothing at all if it fails, so the engine
   always stays recoverable, from a point after the wipe.
3. It deletes every older base backup and every WAL file older than the new backup's start, with
   `barman-cloud-backup-delete` in the engine's primary pod; anything older still left (if that
   tool is missing or fails) is deleted with your AWS CLI, under the same prefix only.
4. The bucket is versioned, so it then permanently deletes the old versions and delete markers of
   the removed files, with your AWS CLI.
5. It prints, per region: base backups removed, WAL files removed, object versions removed, the
   new base backup, and the cluster's `ContinuousArchiving` status (it should say `True`).

Your AWS credentials on this machine need, on both engine buckets, `s3:ListBucket`,
`s3:ListBucketVersions`, `s3:GetObject`, `s3:DeleteObject`, `s3:DeleteObjectVersion` and
`s3:GetBucketObjectLockConfiguration` (an administrator or the deploy role has them). The engine
pod's own role is not widened: it can delete files in its archive but not old versions, so that
part runs from this machine. Afterwards the engine can be restored only to points after the new
base backups. Running it again is safe. Backups on legal hold in the control plane are still
kept unless you also give `--include-legal-hold`.

### Rotate the operator token

`CP_ADMIN_TOKEN` (the platform operator's token) is generated by Terraform. Rotate it if it may
have been seen, for example in a log:

```bash
cd deploy/aws/terraform/staging
terraform apply -var deployer_role_arn=$ARN -replace=random_password.admin_token
cd ../../../..
deploy/aws/deploy.sh primary  --image <deployed tag>    # rewrites cp-secrets from the new value
deploy/aws/deploy.sh recovery --image <deployed tag>
for ctx in cp-staging-primary cp-staging-recovery; do
  kubectl --context $ctx -n cp rollout restart deploy/cp-control-plane-api deploy/cp-control-plane-controller
done
```

The pods read the token at start, hence the restart. The old token stops working once every pod
has restarted. Get the new one with
`kubectl --context cp-primary -n cp get secret cp-secrets -o jsonpath='{.data.CP_ADMIN_TOKEN}' | base64 -d`.

### Tear down

Run `terraform destroy` in `staging`, then in `bootstrap` if you're done with the account.
`deletion_protection = false` by default (staging is disposable), so the stores, buckets and
images are deleted along with everything else.

## Files

| | |
|---|---|
| `terraform/bootstrap` | State bucket, GitHub OIDC provider, deploy role |
| `terraform/modules/region` | One region: VPC, EKS, EFS, KMS, engine backup bucket and role, RDS store |
| `terraform/staging` | The pair: both regions, peering, credentials, ECR, the deploy config in SSM, and the sample datasets bucket and its roles (`datasets.tf`), and the API pods' role for Strata's AWS integration (`aws_integration.tf`) |
| `deploy.sh` | Deploy a region, rehearse on kind, verify, report, proxy, wipe every project |
| `engine_purge.py` | `wipe-projects --purge-engine-backups`: one region's engine archive emptied of everything older than a fresh base backup |
| `values-staging*.yaml`, `values-rehearsal.yaml` | Chart values for staging, its standby, and the CI rehearsal |
| `k8s/` | Tour Job, canary, the test tenant's Vault, and the sample datasets' build and sync Jobs |
