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
EFS and S3, about $19 for the two Valkey caches (shared limits), plus about $10 for WAF (CloudFront itself is about $0 at staging's traffic). This is an estimate from list prices, so check it with the AWS Pricing Calculator for
your account. Run `terraform destroy` when you don't need it.

Every optional piece is a Terraform variable. What each one adds a month:

| Variable | Default | What it adds | About a month |
|---|---|---|---|
| `enable_valkey` | on | an ElastiCache Valkey per region ([Shared limits](#shared-limits)) | $19 |
| `enable_waf` | on | WAF in front of CloudFront ([HTTPS](#https)) | $10, plus $0.60 per million requests |
| `enable_waf_logging` | off | WAF's request log in CloudWatch Logs | per GB logged |
| `enable_pg_endpoint` | off | two Network Load Balancers per region ([Postgres endpoint](#postgres-endpoint)) | $64 for both regions, plus LCUs |
| `enable_pg_read_pooler` | off (only with `enable_pg_endpoint`) | a third pooler and Network Load Balancer per region for the read-only string ([Read pooler](#read-pooler)) | $32 for both regions, plus LCUs |
| `enable_external_secrets` | on | the External Secrets Operator's IAM role per region ([Secrets](#secrets)) | $0 (IAM); its reads are about $0.01 |
| `enable_restore_drills` | on | a read-only IAM role per region for the weekly [restore drill](#restore-drills) | $0 (IAM); the drills themselves a few cents |
| `alert_email` / `enable_uptime_checks` | off / on with `alert_email` | a Route 53 health check of the public `/healthz`, a CloudWatch alarm, an SNS email ([Uptime checks](#uptime-checks)) | $2.60–4.85 |
| `enable_cloudtrail` (bootstrap) | on | the account's CloudTrail trail, its bucket and key ([Security logging](#security-logging)) | $1–3 |
| `flow_log_retention_days` | 90 days | VPC flow logs to an S3 bucket per region, each with its own key ([Security logging](#security-logging)) | $3–6 for both regions |
| `enable_guardduty` | off | GuardDuty in both regions, findings by email ([Security logging](#security-logging)) | roughly $40–80 for both regions; 30-day free trial |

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

   It prints three outputs:
   - `state_bucket`, where the staging state lives.
   - `deployer_role_arn`, the role GitHub Actions assumes. It can push images and deploy to the
     clusters, but it cannot change infrastructure.
   - `cloudtrail`, the account's audit trail and its bucket ([Security logging](#security-logging)).
     If an AWS Organization trail already records this account, add `-var enable_cloudtrail=false`.

2. **Staging infrastructure** (as an administrator; about 25 minutes):

   ```bash
   cd ../staging
   terraform init -backend-config="bucket=<state_bucket>"
   terraform plan  -var deployer_role_arn=<deployer_role_arn> -out staging.plan
   terraform apply staging.plan
   ```

   Narrow `api_allowed_cidrs` to your own and CI's egress addresses if you can. To be emailed when
   the public address stops answering, add `-var alert_email=you@example.com` (see
   [Uptime checks](#uptime-checks)); AWS then emails you a link you must click to confirm.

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

`deploy.sh` then installs the controller in `kube-system` and creates the load balancer. By default
nobody reaches the load balancer directly: CloudFront sits in front of it (next section).

| | |
|---|---|
| **Who can reach it** | With CloudFront (the default), only CloudFront. Without it (`enable_cloudfront = false`), `public_ingress_cidrs` (default: everyone). |
| **Client addresses** | The API believes `X-Forwarded-For` only from inside the VPC (`CP_TRUSTED_PROXY_CIDRS`). Behind CloudFront it takes the client's address from `CloudFront-Viewer-Address`, but only when the request also carries CloudFront's secret origin header (`CP_ORIGIN_SECRET`). Per-address rate limits and the private-network check therefore see the real client, and a client can't spoof its own address (`control_plane/clientip.py`). |
| **Before it exists** | Until the role exists, deploys skip the load balancer. The console is then reachable through `deploy.sh proxy` or `console-service` as before; both still work afterwards. |

## HTTPS

Staging is served over HTTPS, open to everyone, through **Amazon CloudFront** with **AWS WAF** in
front of it ([`terraform/staging/cloudfront.tf`](terraform/staging/cloudfront.tf)). You don't need a
domain for this: CloudFront gives you an address like `https://d1a2b3c4d5e6f7.cloudfront.net`.
Later you can put your own name on it (Path 2).

### Path 1: HTTPS now, no domain

All of this is on by default (`enable_cloudfront` and `enable_waf` are `true`). On the EC2 machine
you run Terraform from:

1. **Apply Terraform** (as an administrator, in `deploy/aws/terraform/staging`):

   ```bash
   terraform plan  -var deployer_role_arn=<deployer_role_arn> -out staging.plan
   terraform apply staging.plan
   ```

   It works before the load balancer exists (a fresh account, or after `shutdown.sh destroy`).
   Creating the distribution takes a few minutes.
2. **Run the staging workflow** (Actions → staging → Run workflow, branch `main`), or
   `deploy/aws/deploy.sh primary --image <tag>` and `deploy/aws/deploy.sh recovery --image <tag>`.
   The deploy points CloudFront at the load balancer by itself. There is no extra step.
3. **Get the address:**

   ```bash
   deploy/aws/deploy.sh url
   # https://d1a2b3c4d5e6f7.cloudfront.net
   ```

   Open `<that address>/console`. The first time, allow a few minutes for CloudFront to reach every
   edge location. If you only see `502`, wait and reload.

**If the address shows a 502 after a while,** run `deploy/aws/deploy.sh cloudfront`. It does what the
deploy does at the end: it points CloudFront at the writer region's load balancer.

**What changes for people who used the old address.** The load balancer's own
`http://k8s-…elb.amazonaws.com` address stops answering: it only lets CloudFront in. Send people the
new address, and update anything that has the old one: OAuth provider callback URLs, the GitHub App
(below), bookmarks. On the CloudFront address, `http://` redirects to `https://`.

**Why the load balancer's address isn't in Terraform.** The AWS Load Balancer Controller creates the
load balancer when the control plane is first deployed, after Terraform has run, and it is gone again
after `shutdown.sh pause` or `destroy`. So Terraform creates the distribution with a placeholder
origin and leaves the origin alone after that (`ignore_changes`). Each deploy of the writer region
sets it: the load balancer's name, the protocol, and the secret header
([`edge.py`](edge.py) `origin`, through `aws cloudfront update-distribution`; nothing is sent when
it's already right). That also covers a switchover or failover: whichever region writes gets the
traffic, with no Terraform run. Terraform gives the deploy role one extra permission for this: to
read and update that one distribution.

### Path 2: your own domain (later)

Choose the final name **before you invite users**:
- **Passkeys** belong to the name they were created on: a passkey made on
  `d1a2….cloudfront.net` doesn't work on `strata.example.com`. People would have to add new ones.
- **OAuth sign-in** ("Continue with Google", GitHub, a project's own providers) and the **GitHub
  App** have callback URLs that must use the final name. After switching, update them: the GitHub
  App's callback URL, webhook URL and setup URL (see
  [docs/strata.md](../../docs/strata.md#github-integration)), and the redirect URIs at Google and at
  any other provider, to `https://<your name>/…`.

Use a subdomain, such as `strata.example.com`. Most registrars can't point the bare domain
(`example.com`) at CloudFront.

**A. Your domain is in Route 53** (bought there, or its DNS moved there). Terraform does all of it:

1. In the Route 53 console, open **Hosted zones** and copy your domain's **Hosted zone ID**
   (`Z0123456789ABCDEFGHIJ`).
2. Apply with the name and the zone (or put them in a `.tfvars` file):

   ```bash
   terraform apply -var deployer_role_arn=<deployer_role_arn> \
     -var public_hostname=strata.example.com -var route53_zone_id=Z0123456789ABCDEFGHIJ
   ```

   Terraform requests a certificate in us-east-1, validates it through DNS, adds the name to
   CloudFront, and creates the `A`/`AAAA` records. It can take 5–30 minutes, most of it waiting
   for the certificate.
3. Run the staging workflow (it sets the new address as `CP_PUBLIC_URL`), then
   `deploy/aws/deploy.sh url` shows `https://strata.example.com`.

**B. Your domain is at another registrar** (GoDaddy, Namecheap, Cloudflare DNS…):

1. **Request a certificate.** In the AWS console, switch the region to **US East (N. Virginia)
   us-east-1** (CloudFront only uses certificates from there). Open Certificate Manager → Request →
   Request a public certificate → name `strata.example.com` → DNS validation → Request.
2. **Prove you own the name.** Open the certificate. Under Domains it shows a **CNAME name** and a
   **CNAME value**. At your registrar's DNS settings, add a `CNAME` record with exactly that name and
   value. (Some registrars add your domain to the name themselves: enter only the part before
   `.example.com` then.) Wait until the certificate's status is **Issued** (usually minutes, up to
   an hour). Keep that record: ACM renews the certificate with it.
3. **Apply** with the certificate's ARN (copy it from the certificate's page):

   ```bash
   terraform apply -var deployer_role_arn=<deployer_role_arn> \
     -var public_hostname=strata.example.com \
     -var cloudfront_certificate_arn=arn:aws:acm:us-east-1:<account>:certificate/<id>
   ```
4. **Point the name at CloudFront.** `terraform output cloudfront_domain` prints
   `d1a2b3c4d5e6f7.cloudfront.net`. At your registrar, add a `CNAME` record: name `strata`, value
   `d1a2b3c4d5e6f7.cloudfront.net`.
5. Run the staging workflow, then `deploy/aws/deploy.sh url` shows `https://strata.example.com`.

The `…cloudfront.net` address keeps working too, but links in emails, sign-in callbacks and passkeys
use your name from then on.

**Optional: HTTPS between CloudFront and the load balancer.** Without this, CloudFront reaches the
load balancer over **plain HTTP across the internet**: viewers always get HTTPS, and only CloudFront
can talk to the load balancer, but that hop isn't encrypted. To encrypt it too, get an ACM
certificate for the same name **in each region** (us-east-1 and us-east-2; the us-east-1 one
CloudFront uses can serve the primary region too), set `certificate_arn` (us-east-1) and
`recovery_certificate_arn` (us-east-2), apply, and deploy. The load balancer then listens on HTTPS
only, and CloudFront checks its certificate against your name. This needs CloudFront to have your
name (A or B above).

### What it does

| | |
|---|---|
| **Caching** | None for the API, console, `/p/*`, `/strata/*`, `/v1/*` and the terminal's WebSocket: every method, all headers (`Authorization`, `apikey`), cookies and query strings go through. `/strata-static/*` (the website's and dashboard's scripts and styles) is compressed and kept for at most a second, since the app marks it `no-cache`. |
| **TLS** | Viewers: HTTP redirects to HTTPS; HTTP/2 and HTTP/3. With your own certificate, TLS 1.2 or newer (`TLSv1.2_2021`); on the `…cloudfront.net` name AWS doesn't allow raising the minimum. |
| **Security headers** | HSTS (one year, no preload), `X-Content-Type-Options: nosniff`, `Referrer-Policy: strict-origin-when-cross-origin`, `X-Frame-Options: DENY` (not on `/p/*`, where projects' files may be embedded). Each only when the app didn't set its own: the app's stricter `Referrer-Policy: no-referrer` and its own frame rules stay. |
| **The load balancer** | Admits only CloudFront: its security group allows only CloudFront's origin-facing addresses (`security-group-prefix-lists`), on one port, and it answers `403` unless the request carries the secret header `X-Origin-Verify`, which CloudFront adds. The secret is generated by Terraform and kept in the credentials secret (Secrets Manager), never in outputs or git. |
| **Timeouts** | CloudFront waits up to 60 s for an answer (`cloudfront_origin_read_timeout`), so an assistant turn or query slower than that gets a `504`. To allow up to 180 s, ask for an increase of CloudFront's "Response timeout per origin" quota (Service Quotas), then set the variable and apply. |
| **WAF** | AWS's managed rules (core rule set, known bad inputs, Amazon IP reputation) and a per-address limit of `waf_rate_limit` requests per 5 minutes (default 2000; then that address is blocked for the rest of the window). Bodies over 8 KB are allowed (SQL editor, uploads, storage). The core rules that look inside bodies, paths and query strings only count on paths that carry customers' own data (SQL, table rows, storage files, SAML assertions, MCP calls, GitHub webhooks: `waf_data_paths` in `cloudfront.tf`), and block everywhere else. `enable_waf_logging = true` logs every request to CloudWatch Logs, with `Authorization`, `Cookie`, `apikey` and query strings redacted (off by default; it costs per GB). |

**Cost:** CloudFront bills per use, and its free tier covers 1 TB out and 10 million requests a
month, so staging's CloudFront is about $0. WAF is about **$10 a month** ($5 for the web ACL and $1
for each of its 5 rules) plus $0.60 per million requests. Turn WAF off with `enable_waf = false`.

**Debugging the load balancer directly.** `deploy/aws/deploy.sh proxy` always reaches the API, past
CloudFront and the load balancer. To open the load balancer itself again, apply with
`-var origin_lockdown=false` and deploy: it then admits `public_ingress_cidrs` on its own address
(narrow that to your own address first), and CloudFront keeps working. Set it back afterwards.

**Without CloudFront** (`enable_cloudfront = false`): the load balancer serves **plain HTTP** on its
own `…elb.amazonaws.com` address, or, with `certificate_arn` (and `recovery_certificate_arn`) and
`public_hostname`, HTTPS with TLS 1.2+ on your name, redirecting HTTP. Point a CNAME for your name at
the load balancer (`kubectl get ingress -n cp`).

## Email

Strata sends email: sign-up confirmations, magic links and sign-in codes, organization invitations,
security notices (two-factor sign-in turned off, a recovery code used, an email change) and alert
emails. `deploy/aws/deploy.sh mail <mode>` decides where those emails go. There are three modes, and
you go through them in this order:

| Mode | What happens to an email | Needs | Cost |
|---|---|---|---|
| **`capture`** (the default) | It lands in **Mailpit**, a test inbox inside the cluster. Nobody receives it. You read it in your browser. | Nothing | Free |
| **`relay`** (recommended) | **Postfix** in the cluster hands it to **Amazon SES**, which delivers it. | A domain, Terraform with `enable_ses`, and SES production access | SES: **$0.10 per 1,000 emails** |
| **`direct`** (advanced) | Postfix delivers it to each recipient's mail server itself. | A domain, AWS lifting the port 25 limit, reverse DNS, SPF, DKIM, DMARC | Free, but much more work |

`deploy.sh mail off` turns email off: sign-up then shows the confirmation link on the page instead
(staging's old behaviour). Every deploy keeps the mode you chose. A cluster that has never had a mode
gets `capture`.

**What is the same in every mode.**
- **Nothing is reachable from outside.** The mail server is a cluster-internal Service (`cp-mail`,
  port 587): no load balancer, no public address. A NetworkPolicy lets only the control plane's pods
  connect to it, on that one port.
- **It is never an open relay.** Postfix accepts mail only from the cluster's pod network (the
  VPC's addresses), refuses every other client as soon as it connects, has no password login (SMTP
  AUTH), and accepts only senders at your domain.
- **Plain SMTP inside the cluster.** Strata talks to Postfix without TLS: the traffic never leaves
  the VPC, only the control plane can connect, and AWS encrypts traffic between its Nitro instances
  (m7i). The hops that cross the internet (to SES, or to recipients' servers) use TLS.
- **Emails are sent as** `Strata <no-reply@<your domain>>`. Each carries a `Message-ID`, a `Date` and
  `Auto-Submitted: auto-generated` (so auto-replies and out-of-office messages don't answer it).
  Alert emails also carry `List-Unsubscribe`, pointing at the project's Alerts page.
- **Limits against abuse.** A project's end-user sign-ups and magic links send at most
  `CP_STRATA_PROJECT_EMAILS_PER_DAY` emails a day (default 1,000), on top of the per-address limits.
  Invitations are limited to 200 per organization per day. Postfix also rate-limits each pod. In
  `relay` mode, SES's own sending quota applies too.

**Enforce the NetworkPolicies.** EKS stores NetworkPolicies but doesn't enforce them unless the VPC
CNI's network policy agent is on. Turn it on once, for both regions, step by step and checked:
[Turning on NetworkPolicy enforcement](#turning-on-networkpolicy-enforcement).
`deploy.sh mail check` reports whether it is on.

**Privacy.** Postfix logs every delivery to its pod's output, **including each recipient's email
address** (`kubectl logs -n cp deploy/cp-postfix`). Those logs stay in the cluster: Kubernetes keeps
them only while the pod exists. `deploy.sh mail status` shows only the domain of each address
(`…@example.com`). Mailpit keeps its last 1,000 emails in memory, with their links and codes, until
its pod restarts. Strata never logs links, codes or passwords.

### Step 1: capture (see every email in Mailpit)

Nothing to set up: the next staging deploy starts Mailpit. To switch to it by hand:

```bash
deploy/aws/deploy.sh mail capture
```

To read the emails, run this on your own computer (it keeps running; Ctrl-C stops it):

```bash
deploy/aws/deploy.sh mail ui
```

Then open **http://localhost:8025**. Every email Strata sent is listed there, with its links.

- The inbox is reachable only this way: Mailpit's web page listens only inside its own pod, and
  `mail ui` forwards it to `localhost` on your machine (`kubectl port-forward`). Nobody else can open it.
- The banner on a project's **Authentication** page says **"Email is captured for testing (not
  delivered)"**.
- While mail is only captured, Strata also shows confirmation links on the page and in API replies,
  as before (for tests and `loadtest/strata_100.py`). That means anyone can sign up with any address,
  so never use `capture` for real users.

### Step 2: real delivery through Amazon SES (relay)

You need a domain. It is the domain Strata's emails come from: by default `public_hostname` (for
example `strata.example.com`, see [HTTPS, Path 2](#path-2-your-own-domain-later)), or set
`mail_domain`. A subdomain like `strata.example.com` is best: its email records don't touch your
main domain's.

1. **Create the SES pieces with Terraform.**

   ```bash
   terraform apply -var deployer_role_arn=<deployer_role_arn> \
     -var public_hostname=strata.example.com -var route53_zone_id=Z0123456789ABCDEFGHIJ \
     -var enable_ses=true
   ```

   Terraform creates:
   - an **SES identity** for the domain, with **Easy DKIM** (SES signs every email; three `CNAME`
     records publish its keys);
   - a **custom MAIL FROM** domain, `mail.strata.example.com`, so bounces and SPF use your domain;
   - an **IAM user** that may only send email as that identity (`ses:SendRawEmail`, nothing else);
   - its **SES SMTP password**, which is derived from the user's secret access key by
     [AWS's documented algorithm](https://docs.aws.amazon.com/ses/latest/dg/smtp-credentials.html#smtp-credentials-convert)
     (Terraform's `ses_smtp_password_v4`). The username and password are stored **only in Secrets
     Manager** (`cp-staging/mail-ses-smtp`, replicated to us-east-2) and in Terraform's encrypted
     state. They are never in Terraform's outputs, the deploy config, git, or a command line.
2. **Add the DNS records.**
   - **Domain in Route 53** (`route53_zone_id` set): Terraform has already added them: the three DKIM
     `CNAME`s, the MAIL FROM `MX` and SPF `TXT`, and a DMARC `TXT` record (`_dmarc.strata.example.com`,
     `p=quarantine` by default; see `dmarc_policy` and `dmarc_report_email`).
   - **Domain elsewhere:** `terraform output mail_dns_records` lists every record (name, type,
     value). Add each one at your registrar's DNS settings. Some registrars add your domain to the
     name themselves: then enter only the part before it.

   SES checks the records itself. It usually takes minutes, sometimes up to 72 hours.
3. **Request production access.** A new SES account is in the **sandbox**: it sends only to
   addresses (or domains) you have verified in SES, at most 200 emails a day. To send to anyone:
   open the SES console in **us-east-1** → **Account dashboard** → **Request production access**.
   Say what the emails are (sign-up confirmations, sign-in links, invitations and alerts for your
   own users; no marketing), how you handle bounces and complaints (Strata only emails people who
   asked for it), and roughly how many a day. AWS usually answers within a day. Until then, you can
   verify your own test addresses in **Identities → Create identity → Email address**.
4. **Switch to relay** (both regions):

   ```bash
   deploy/aws/deploy.sh mail relay
   ```

   It copies the SMTP credentials from Secrets Manager into a Kubernetes secret only Postfix can
   read, starts Postfix (which relays to `email-smtp.us-east-1.amazonaws.com:587` over STARTTLS,
   checking SES's certificate), restarts the control plane, then runs the checks below. The banner
   on the Authentication page disappears, and links are no longer shown on the page.
5. **Check it.**

   ```bash
   deploy/aws/deploy.sh mail check     # each requirement: ok or MISSING, with what to do
   deploy/aws/deploy.sh mail status    # mode, queue, last delivery errors, SES quota
   ```

Both regions send through SES in us-east-1. **Cost:** $0.10 per 1,000 emails, plus data transfer
(negligible for text emails). Mailpit and Postfix are free; they run on the nodes staging already has.

### Advanced: direct delivery (direct)

Postfix delivers to each recipient's mail server itself, with no SES. It is free, but large
providers (Gmail, Outlook) reject or junk mail from addresses without a long good reputation, so use
`relay` unless you have a reason not to. It is off by default and needs four things:

1. **AWS must lift the port 25 limit.** EC2 blocks outgoing port 25 by default. Ask AWS to remove
   it: open the [request form](https://console.aws.amazon.com/support/contacts#/rdns-limits)
   ("Request to remove email sending limitations"), once per region (us-east-1 and us-east-2). In the
   same form you can ask for the reverse DNS below.
2. **Reverse DNS for the NAT gateways.** Every pod's outgoing address is its region's NAT gateway's
   Elastic IP. Receiving servers check that this address's reverse DNS (PTR) names your mail host
   (`smtp.strata.example.com`, or `mail_hostname`), and that the name points back to it.
3. **SPF, DKIM and DMARC** for your domain: SPF names both NAT addresses, DKIM publishes the public
   half of the key Postfix signs with (OpenDKIM, built into the Postfix image), DMARC says what
   receivers do with mail that fails them.
4. **Terraform:**

   ```bash
   terraform apply -var deployer_role_arn=<deployer_role_arn> \
     -var public_hostname=strata.example.com -var route53_zone_id=Z0123456789ABCDEFGHIJ \
     -var enable_direct_mail=true
   ```

   It generates the DKIM key (kept only in Secrets Manager, `cp-staging/mail-dkim`, and the
   encrypted state). With `route53_zone_id` it also adds the SPF, DKIM, DMARC and `A` records and sets
   the NAT gateways' reverse DNS (AWS checks the `A` record first: if the apply fails on it, run it
   again a minute later). Without a Route 53 zone, add the records from
   `terraform output mail_dns_records` at your registrar, and ask for the reverse DNS in the form
   in step 1.

Then check and switch:

```bash
deploy/aws/deploy.sh mail check direct   # port 25 from a pod, PTR, SPF, DKIM, DMARC: what's missing
deploy/aws/deploy.sh mail direct
```

`mail check direct` starts a throwaway pod to test whether port 25 is open, looks up each NAT
address's reverse DNS and each record with `dig` on your machine (install `bind9-dnsutils` or
`bind-utils` if you don't have it), and prints exactly what is missing.

### Pausing and tearing down

- `shutdown.sh pause` scales the mail server to zero with everything else; the next deploy starts it
  again. Emails still waiting in Postfix's queue are lost (it keeps no disk).
- `shutdown.sh destroy` removes the mail server and its Kubernetes secrets, then `terraform destroy`
  removes the SES identity, the IAM user, the secrets and the DNS records Terraform made. Re-creating
  the identity later gives it new DKIM keys: with Route 53, Terraform updates the records; at another
  registrar, replace the three DKIM `CNAME`s. SES production access belongs to the account, so it
  stays. To keep the identity through a destroy, remove it from the state first:
  `terraform state rm 'aws_sesv2_email_identity.mail[0]' 'aws_sesv2_email_identity_mail_from_attributes.mail[0]'`.

## Postgres endpoint

Projects can offer a direct Postgres connection (docs/strata.md, "Connect with a Postgres client"),
and Fivetran uses it. It is **off** until you turn it on here, and then each project is still closed
until its owner lists addresses.

What it adds, per region:

- two PgBouncer poolers on the engine (CloudNativePG `Pooler`s `engine-pooler-tx`, transaction mode,
  and `engine-pooler-session`, session mode; two instances each), with Strata's own auth_query (only
  per-project logins, never `postgres` or a replication role) and the allow-list rules the
  controller writes from the projects' settings;
- **two internet-facing Network Load Balancers**, one per pooler, made by the AWS Load Balancer
  Controller from the poolers' Services: TCP passthrough to the pods' IPs with **client IP
  preservation**, so PgBouncer sees each client's address and applies the project's allow-list.
  TLS is terminated by PgBouncer with the engine cluster's certificate (clients use
  `sslmode=require`). It is deliberately **not** terminated on the load balancer with an ACM
  certificate: that would hide the client's address from PgBouncer (which has no PROXY protocol
  support) and leave the last hop in plaintext;
- a Role letting the controller `get` and `patch` those two Poolers only, and a NetworkPolicy
  allowing the poolers' port (5432) and, from inside the cluster, their metrics port.

**Cost:** about **$16 a month per load balancer** (two: about $33), plus LCUs (about $6 per LCU-month;
one LCU covers 800 new TCP connections a second, 100,000 active ones or 1 GB an hour, so light use
stays near one LCU each), plus the poolers' small pods on the existing nodes.

Turn it on:

```sh
cd deploy/aws/terraform/staging
terraform apply -var enable_pg_endpoint=true
# optional: only these addresses reach the load balancers at all (projects' lists still apply)
#   -var 'pg_endpoint_source_cidrs=["203.0.113.0/24"]'
cd - && deploy/aws/deploy.sh primary --image <tag>    # and recovery: each region gets its own
```

The deploy waits for the load balancers' names (a few minutes the first time) and gives them to the
control plane (`CP_PG_ENDPOINT_MODE=pooler`, `CP_PG_ENDPOINT_HOST`, `CP_PG_ENDPOINT_SESSION_HOST`).
If they aren't ready yet it says so: run the deploy again. `kubectl get svc -n cp
engine-pooler-tx engine-pooler-session` shows them. A redeploy keeps the allow-lists the controller
wrote; the controller also writes them again every five minutes.

Certificates: the poolers present the engine cluster's own certificate (CloudNativePG's CA), so
`sslmode=require` works and `verify-full` doesn't. `require` authenticates no server, and PgBouncer
has no SCRAM channel binding, so a client's sign-in can be relayed by someone on its network path
(docs/threat-model.md, TM-PGEP-3). For `verify-full`, give the poolers a certificate for a name you
own (a cert-manager certificate in a secret, set as the Pooler's `spec.pgbouncer.clientTLSSecret`),
point that name (a CNAME) at the load balancer, set `CP_PG_ENDPOINT_HOST` (and the session and read
hosts) to it, and set `CP_PG_ENDPOINT_SSLMODE=verify-full` in the control plane's configuration:
every connection string then says `sslmode=verify-full`. CloudNativePG's own CA is not handed to
customers for `verify-ca`: the control plane can't read it and the operator renews it.

Sign-in capacity: PgBouncer runs its auth query as `cp_pooler_auth` in `postgres` (CloudNativePG
1.28+ sets `auth_dbname = postgres`; 1.25 set none, and the query ran in the database each client
named, with an auth connection per database and pooler pod), keeping an auth connection per pooler
pod. The control plane still installs the lookup in every project database a pooler login opens,
so Poolers mid-upgrade (still on an older operator's configuration) sign in too. The Poolers close
idle server connections after 30 s (`server_idle_timeout`), and the control plane sizes
`cp_pooler_auth`'s connection limit to the databases it may open (20 + databases x 6 pods x 2, at
most a third of the engine's non-reserved `max_connections`; `endpoint.size_auth_limit`). Every
sign-in attempt, from any address, needs such a connection before the allow-list is applied
(TM-PGEP-12), and PgBouncer keeps about 3 kB for every name tried at a database until its pools
have been idle for `autodb_idle_timeout` (120 s): if you see probing, narrow
`pg_endpoint_source_cidrs`.

Turn it off: `terraform apply -var enable_pg_endpoint=false`, then deploy: the poolers and their
load balancers are deleted (every direct connection closes; projects' settings are kept). `shutdown.sh
pause` and `destroy` delete the poolers (and so their load balancers) along with the Ingress's.

Watch: PgBouncer logs every connection and refusal (`kubectl logs -n cp -l
cnpg.io/poolerName=engine-pooler-tx`). There is no automatic lock-out of an address that keeps
failing; if you see probing, narrow `pg_endpoint_source_cidrs`.

On kind (`deploy.sh rehearsal`) the endpoint is off unless `PG_ENDPOINT=1`; then the poolers run
with ClusterIP Services (kind has no load balancer).

Every pooler's pods (`pg_endpoint.py`, "the pooler pods") pass the cluster's admission policies:
PgBouncer is the operator's version pinned by digest (`PGBOUNCER_IMAGE`, PgBouncer 1.26.1 with
CloudNativePG 1.30.2; update it with the operator: "CloudNativePG upgrades" below), each container
requests CPU and memory and has a memory limit, and CloudNativePG runs
them non-root with a read-only root filesystem, no privilege escalation and all capabilities
dropped (its writable files are on an emptyDir at `/controller`). The init container runs the
operator's own image, pinned where the operator is installed. Changing the template (as the deploy
that introduced it did) rolls the poolers' pods once: open connections through them close and
clients reconnect.

### Read pooler

An optional third string, **Read-only (replicas, same region)** (docs/strata.md, "Read-only
connections"): a third PgBouncer Pooler, `engine-pooler-read`, of CloudNativePG `type: ro`, so its
server connections go to the engine's `-ro` Service, this region's hot standbys (staging runs three
instances: one primary, two replicas). Everything else is the transaction pooler's: transaction
mode, the same PgBouncer image pinned by digest, the same pod hardening and resource requests
(`pg_endpoint.py`, "the pooler pods"), two instances, the
same auth_query and `engine-pooler-auth` secret, the same pg_hba (whose leading `hostnossl` rejects are what require TLS)
(starts closed; the controller writes the same rules into every Pooler it is given), the same
`strata.dev/pg-endpoint` label (the `engine-pooler` NetworkPolicy) and its own internet-facing NLB
with the same annotations and `pg_endpoint_source_cidrs`. The engine's policy admits it by its
`cnpg.io/poolerName` label, as the other two. The transaction and session hostnames and strings
don't change.

Why `ro` and not `r` (any instance, the primary included): a read string that sometimes lands on
the primary would accept writes some of the time, and a client couldn't tell when; with `ro` every
write fails the same way (SQLSTATE 25006) and the primary's connections stay with the writers. The
price: with no healthy replica the read string has nowhere to go (connections time out) while the
other two keep working. `EngineSyncStandbyMissing` pages in that case anyway.

**Cost:** one more NLB per region, about **$16 a month** each (about $32 for both regions), plus LCUs;
its two small pods run on the existing nodes (each requests 100m CPU and 128 MiB, limited to
512 MiB, like the other poolers' pods). The controller
also reads `pg_stat_replication` for the page's lag figure (cached 15 s) and, when a login is rotated
or removed, connects to each replica to end its sessions there.

**Switch.** Off by default, and never without the endpoint (turning the endpoint off removes all
three poolers). `CP_PG_READ_POOLER=on|off` in the deploy's environment decides when set; otherwise
Terraform's `enable_pg_read_pooler` (with `enable_pg_endpoint`) for staging, and **on** for a kind
rehearsal (CI's rehearsal deploys with `PG_ENDPOINT=1` and runs `deploy.sh pg-read-check rehearsal`).
Turn it on in staging only once that rehearsal passes:

```sh
cd deploy/aws/terraform/staging
terraform apply -var enable_pg_endpoint=true -var enable_pg_read_pooler=true
cd - && deploy/aws/deploy.sh primary --image <tag>    # and recovery
# or, for one deploy only: CP_PG_READ_POOLER=on deploy/aws/deploy.sh primary --image <tag>
```

The deploy makes the Pooler, waits for its load balancer's name, adds `engine-pooler-read` to the
controller's Role and `CP_PG_ENDPOINT_POOLERS`, and gives the control plane
`CP_PG_ENDPOINT_READ_HOST`; the Connect dialog then shows the third string.

**Verify:**

```sh
deploy/aws/deploy.sh pg-read-check primary        # in the cluster: type ro, the same rules and TLS,
                                                  # a throwaway login reads from a replica, a write,
                                                  # another database, plaintext, the superuser and an
                                                  # address on no list are refused; then cleaned up
kubectl -n cp get pooler engine-pooler-read; kubectl -n cp get svc engine-pooler-read
# From an address on a test project's allow-list, with its login (Connect, Read-only string):
psql "postgresql://<login>@<read host>:5432/<database>?sslmode=require" \
  -c 'select pg_is_in_recovery()'                  # t: a replica
psql "...same..." -c 'create table t (x int)'      # ERROR: cannot execute CREATE TABLE in a read-only transaction
```

The isolation canary probes it too where it can: set `CP_ISOLATION_CANARY_PG_CIDRS` to the region's
NAT gateways' public addresses (`/32`s; not secret) for `deploy.sh isolation-canary setup`, and the
canary projects get a direct login and that allow-list; each run then tries A's login on B's
database through the read pooler (`pg_read.other_database`) and a write (`pg_read.write_refused`),
with a positive control that reads A's marker from a replica. Without it, setup says the probe is
not set up and the other probes run as before.

**Lag:** the page shows the replicas streaming and the furthest one's lag; `EngineReadReplicaLag`
warns when a standby is over 10 s behind for 5 minutes while the read pooler runs
([runbook](../../docs/runbooks/pg-read-replicas.md)).

**Roll back:** `terraform apply -var enable_pg_read_pooler=false` (or `CP_PG_READ_POOLER=off`) and
deploy: the read Pooler and its load balancer are deleted, the controller stops patching it and the
Connect dialog stops showing the string; connections on it close. The other two strings, and every
project's allow-list, are untouched.

Pipelines to customers' S3 buckets run in the controller: when the AWS integration is set up
(`aws_integration.tf`), deploy.sh gives the controller the API pods' service account (and so its
IRSA role) too. Nothing else changes in AWS for pipelines.

## Strata Cache

Projects can enable a Redis-compatible cache (docs/strata.md, "Cache"). It is **off on staging**
(`enable_strata_cache = false`, so `CP_STRATA_CACHE=off`) and **on in the rehearsal** (kind;
`STRATA_CACHE=0 deploy.sh rehearsal` turns it off). Turn it on for staging only after a rehearsal
with it on has passed (CI's `deploy.sh rehearsal`, which then runs the isolation canary's cache
probes).

What it adds, per region, in its own namespace `cp-cache` (`k8s/cache.yaml`; Pod Security
`restricted`):

- **one Valkey 8.1** (`valkey/valkey:8.1.12-alpine`, pinned by digest; BSD-3-Clause), a StatefulSet
  of one with its **append-only file** (`appendfsync everysec`) on a 10 GiB `cp-gp3` volume,
  `maxmemory 1gb` and `noeviction` in a 1.5 GiB container (the rest for fragmentation and the
  append-only file's rewrite), `databases 1`, the `default` user off. Every project shares it,
  each as its own ACL user limited to `p:<project>:*` (control_plane/strata/cache/acl.py). No
  value over 8 MB (`proto-max-bulk-len`, the largest plan's request); a client leaving more than
  64 MB of replies unread (32 MB for a minute) is disconnected (`client-output-buffer-limit
  normal`), and every client's buffers together are held to an eighth of `maxmemory`
  (`maxmemory-clients`), so no tenant's unread replies fill the server. `maxclients 4000`, of which
  the proxy may use 3,000 for every project together (`CP_STRATA_CACHE_PROXY_MAX_UPSTREAM`): the
  rest is the platform's (the control plane's two pools of 64 per process, the proxy's own, the
  exporter);
- its **metrics exporter** (`oliver006/redis_exporter:v1.97.0`, pinned by digest; MIT) as a sidecar,
  signed in as `cp-exporter` (INFO and the like, no keys), scraped as job `strata-cache`;
- the **TLS proxy** (`deploy/cache-proxy`, two replicas of the control plane's own image) behind an
  **internet-facing Network Load Balancer** on port 6380, TCP passthrough with **client IP
  preservation**, so the proxy applies each project's allow-list. TLS ends at the proxy with a
  certificate from the cluster's own CA (`strata-cache-ca`, made once and kept; customers are
  shown the CA). The proxy signs in as `cp-proxy`, which may only read who may connect, count
  commands and bytes per project (`_cp:ops:*`, `_cp:opsm:*`, `_cp:wr:*`), and size the sources of
  amplifying commands (`MEMORY USAGE`, `OBJECT ENCODING`, `XLEN`, in an ACL selector, read-only);
- NetworkPolicies: Valkey (6379) only from the control plane's pods and the proxy, the exporter
  (9121) only from `cp-monitoring`, no egress at all; the proxy only to Valkey.

Every container runs as non-root with a read-only root filesystem, all capabilities dropped and
requests and limits set, as the cluster's admission policies require.

Secrets: `deploy.sh` makes the three platform users' passwords once (`strata-cache-users` in
`cp-cache`), writes `valkey.conf` with their **SHA-256 hashes only** (`cache.py conf`, from
environment variables, never argv) into `strata-cache-config`, and gives the control plane the
`cp-admin` password through `cp-secrets` (`CP_STRATA_CACHE_PASSWORD`, with `CP_STRATA_CACHE_URL`).
Customers' passwords are never on the server in clear either: each project's ACL user holds hashes.

**Cost:** the Valkey pod's 1.25 GiB request on the existing nodes, the 10 GiB volume (about $0.80 a
month), and **about $16 a month for the load balancer**, plus LCUs.

Turn it on:

```sh
cd deploy/aws/terraform/staging
terraform apply -var enable_strata_cache=true
# optional: only these addresses reach the load balancer at all (projects' lists still apply)
#   -var 'strata_cache_source_cidrs=["203.0.113.0/24"]'
cd - && deploy/aws/deploy.sh primary --image <tag>    # and recovery: each region gets its own
```

The deploy waits for the load balancer's name, puts it in the proxy's certificate and gives it to
the control plane (`CP_STRATA_CACHE=on`, `CP_STRATA_CACHE_HOST`, `CP_STRATA_CACHE_PORT=6380`,
`CP_STRATA_CACHE_CA_B64`). A changed `valkey.conf` restarts Valkey; the append-only file keeps the
keys, and the controller re-creates the projects' ACL users from the store within 30 seconds.

Turn it off: `terraform apply -var enable_strata_cache=false`, then deploy. The control plane stops
offering it and the proxy and its load balancer are deleted (every direct connection closes). The
cache and its volume are **kept**, so turning it on again loses no project's keys. `shutdown.sh
pause` deletes the proxy (and its load balancer); `destroy` deletes the whole namespace with its
volume.

Each region's cache is its own: a regional failover starts the recovery region's projects with an
empty cache (it's a cache; the docs say so). Dedicated instances for Pro projects are planned once
the cluster has room (docs/strata.md, "Cache").

The control plane refuses to start with `CP_STRATA_CACHE=on` and no `CP_MASTER_KEY` (the HTTP API's
per-project cache passwords derive from it). Every API pod also refuses request bodies over
`CP_MAX_BODY_BYTES` (16 MB by default; Storage uploads may be an object's size).

The isolation canary probes the cache's TLS proxy only where it knows its own outbound public
addresses (the proxy allows only public ones): set `CP_ISOLATION_CANARY_CACHE_CIDRS` (default
`CP_ISOLATION_CANARY_PG_CIDRS`, the NAT gateways' addresses) on `isolation-canary setup` and the
CronJob. Until then its HTTP probes run, and the setup log says the TLS ones aren't set up.

Watch: alerts `CPStrataCacheDown`, `CPStrataCacheMemoryHigh`, `CPStrataCacheMeterStale` and
`CPStrataCacheUsersFailing` ([runbook](../../docs/runbooks/strata-cache.md)). The proxy logs every
connection and refusal (project, address, reason; never a password, command or key):
`kubectl logs -n cp-cache deploy/cache-proxy`.

## Shared limits

The control plane's rate limits, concurrency caps and the Enterprise MCP tool-list cache
(control_plane/shared.py) are shared by every API replica of a region through **ElastiCache for
Valkey**. Without it each API pod counts on its own, so with staging's three replicas a limit of 10 an
hour is really 30. It is **on** by default (`enable_valkey = true`).

What it adds, per region (`terraform/modules/region/valkey.tf`):

- one `cache.t4g.micro` Valkey 8.1 node (`valkey_node_type`), in the private subnets;
- a security group admitting only the EKS nodes' security group, on 6379 (pods use their node's);
- TLS required (`rediss://`), an AUTH token Terraform generates (`random_password`), encryption at
  rest under the region's KMS key, `maxmemory-policy noeviction` (a limit's key is never dropped to
  make room), no snapshots (counts and caches rebuild themselves).

The address and token go into the credentials secret in Secrets Manager (`PRIMARY_VALKEY_URL`,
`PRIMARY_VALKEY_TOKEN`, and the same for `RECOVERY_`); `deploy.sh` copies the region's own pair into
`cp-secrets` (`CP_VALKEY_URL`, `CP_VALKEY_TOKEN`; with the External Secrets Operator, the operator does,
see [Secrets](#secrets)), which the pods read as environment variables. Neither
is in the deploy config, an output or a command line. Each region has its own cache: limits are
regional, and every key starts with `cp:<region>:`.

**Cost:** about **$9.30 a month per region** (on-demand `cache.t4g.micro` for Valkey, $0.0128 an
hour), about **$19** for both. ElastiCache Serverless for Valkey starts lower (about $6 a month for
its 100 MB minimum) but bills every request, needs an RBAC user group instead of an AUTH token and
is cluster-mode only, so a fixed node is simpler at staging's size. It can't be paused:
`shutdown.sh pause` leaves it running, `destroy` deletes it. For production set
`valkey_replicas = 1` (a replica in another AZ, with automatic failover).

If Valkey can't be reached, nothing fails: each pod falls back to its own limits (as without it),
logs a warning at most once a minute, and `/healthz` says `"shared_limits": "fallback"` (the pod stays
ready); `cp_shared_limits_fallback` is 1 on `/metrics`. The management API's buckets fall back to the
regional store (as before Valkey), so they stay shared.

Turn it off: `terraform apply -var enable_valkey=false`, then deploy both regions. The pods restart
without `CP_VALKEY_URL` and keep their own limits. On kind, `deploy.sh rehearsal` runs a Valkey in
the cluster instead (`k8s/valkey.yaml`, with a generated token).

## Sandbox workers and gVisor

Customer code runs in its own pods, not in the API's and the controller's (docs/strata.md,
"Sandbox workers"; TM-SANDBOX-8): analytics runners in `cp-control-plane-sandbox`, dbt in
`cp-control-plane-sandbox-dbt`, which mounts no data at all (TM-SANDBOX-11). Staging has them
**on, under runc**: `sandbox.enabled: true` in `values-staging.yaml`, two analytics workers with
250m CPU and 1Gi requested each (3Gi limit: 3 analytics runners per worker) and two dbt workers
(100m, 768Mi; one run each), on the existing nodes. gVisor (`sandbox.runtimeClassName: gvisor`) is proved first in CI: the kind
rehearsal (`values-rehearsal.yaml`) runs its workers under gVisor and checks them end to end.

**Turn the workers on or off:** `sandbox.enabled` in `values-staging.yaml`, then deploy both
regions. Off (the rollback): the API and controller lose `CP_SANDBOX_URL` and run runners and dbt
in their own pods again, as before; nothing is stored on the workers, so nothing is lost. A dbt run
in flight on a stopped worker fails as interrupted; start it again.

**Turn gVisor on:** `sandbox.runtimeClassName: gvisor`, then deploy. Before the chart, `deploy.sh`:

1. labels the nodes `cp.sandbox/gvisor=true` (every node; a node added later gets it on the next
   deploy, and no gVisor worker is scheduled on it until then), **one node at a time**: it labels
   a node, waits for that node's installer to be ready, then labels the next, so no two nodes
   restart containerd together, and a failure stops before the next node (TM-SANDBOX-9);
2. applies `k8s/gvisor.yaml` (with the first node): the `gvisor` RuntimeClass (handler `runsc`, those nodes only, 50m
   and 160Mi of overhead per pod) and the `cp-gvisor-installer` DaemonSet in `kube-system`, whose
   privileged init container installs gVisor 20261116.0 (checksums pinned) in
   `/opt/gvisor/<version>` on the node and adds the `runsc` handler to
   `/etc/containerd/config.toml`, between `# BEGIN cp-gvisor` and `# END cp-gvisor` (AL2023's and
   kind's file alike), with runsc's settings in `/etc/containerd/runsc.toml` (systrap, directfs,
   root overlay in memory). containerd restarts only if that changed, only after it accepts the
   new file, and only with `KillMode=process`, so running pods keep running: the installer checks
   every container that ran before still runs with the same PID, and refuses to restart when it
   can't list them. One node at a time;
3. waits for the DaemonSet, then starts `k8s/gvisor-check.yaml` under the runtime and requires
   gVisor's kernel in its output. If either fails, the deploy stops with the installer's log and
   how to go on without gVisor (`runtimeClassName: ""`).

**Check it:**

**Network confinement, and the metadata service.** The workers' network limits are
NetworkPolicies (the analytics workers may reach nothing; the dbt workers DNS and the engine's
5432), which EKS enforces only with the VPC CNI's network policy agent: Terraform
`enable_network_policy = true` (staging's default is false). `deploy.sh` prints a loud warning when
it deploys workers without it; it doesn't refuse, because the alternative, customer code back in
the API's and controller's pods beside every platform secret, is worse (TM-SANDBOX-19).
`deploy.sh sandbox-check` proves it from inside each kind of worker: the node's metadata service
(169.254.169.254), the API's Service and the Kubernetes API must not answer (nor the engine, from
an analytics worker), and the engine must answer a dbt worker (the positive control); it fails
otherwise. It can't tell a policy's refusal from another one's; with the engine answering and the
rest not, the dbt workers' egress is filtered as their policy says (`netpol` in its output).
Turning enforcement on, and checking every staging flow with it: [Turning on NetworkPolicy
enforcement](#turning-on-networkpolicy-enforcement). Independently of the policies, set the nodes'
**IMDS hop limit to 1** (IMDSv2 is already required), so that no pod (only the node itself) can
reach the metadata service and the node role's credentials: see
[EFS and the metadata service](#efs-and-the-metadata-service) (phase 1 gives Kyverno its own role
first; phase 2 sets the hop limit).

```sh
deploy/aws/deploy.sh sandbox-check primary   # health, the token, a session's query, import and read on a worker,
                                             # then, from inside each kind of worker, what it must not reach
kubectl -n cp get pods -l app.kubernetes.io/component=sandbox -o wide
kubectl -n cp exec deploy/cp-control-plane-sandbox -- uname -r    # 4.19.0-gvisor under gVisor; the node's kernel under runc
kubectl -n cp exec deploy/cp-control-plane-sandbox -- dmesg       # "Starting gVisor..." under gVisor
kubectl -n kube-system logs -l app.kubernetes.io/name=cp-gvisor-installer -c install
```

The workers' `/healthz` also says `"runtime": "gvisor"`, and Prometheus has
`cp_sandbox_info{runtime="gvisor"}` (job `cp-sandbox`).

**Turn gVisor off:** `sandbox.runtimeClassName: ""` and deploy: the workers restart under runc.
runsc stays on the nodes, unused. To remove it from a node: `kubectl label node <node>
cp.sandbox/gvisor-`, delete the lines between the markers in `/etc/containerd/config.toml`, and
restart containerd once no pod there uses `runsc`.

**Rehearsal (CI):** kind's nodes share one directory of the runner (`deploy/ci/kind.yaml`), which
`k8s/rehearsal-shared-volume.yaml` makes the control plane's ReadWriteMany data volume in place of
EFS; `deploy.sh rehearsal` installs gVisor on kind's workers as above, and the workflow runs
`deploy.sh sandbox-check rehearsal`.

## Turning on NetworkPolicy enforcement

EKS stores NetworkPolicies but doesn't enforce them until the VPC CNI's network policy agent is on
(Terraform `enable_network_policy`, off by default). Until then the policies deploy.sh and the
chart make are only paper, and staging's isolation depends on them: the sandbox workers (customer
code) reaching nothing, or only DNS and the engine; the engine's Postgres port admitting only the
platform's pods; the mail relay, the monitoring stack and Strata Cache admitting only their
clients; no control plane pod reaching the node's metadata service. Every deploy prints
`WARNING: NetworkPolicies are NOT enforced` until it is on.

**What was checked before this was written.** Every staging flow (the ALB and the NLBs, RDS and
the peered region's store, ElastiCache, S3, STS, Secrets Manager, SES, the engine's replication
and archive, the operators, Prometheus, the canaries, kubelet probes) is in a table,
`tests/test_netpol_staging_flows.py`, evaluated against every policy as the VPC CNI enforces them
and as kind does; CI fails if a policy change would break one, or open an isolation path. Notes
on how the VPC CNI differs from kind, and what that means here:

- **Load balancers.** The ALB (IP targets) reaches the API pods from its own VPC addresses, and so
  do its health checks; the API's policy admits port 8080 from anywhere. The NLBs keep the client's
  public address (client IP preservation): the poolers' and the cache proxy's policies admit their
  port from anywhere, and who may connect is the NLB's security group (`pg_endpoint_source_cidrs`,
  `strata_cache_source_cidrs`) plus each project's own allow-list. No VPC CIDR is needed in a
  policy, so none is configured.
- **Services.** The agent checks a pod's egress against a Service's ClusterIP, matched by the
  rule's selector against the Service's selector, through a numeric `targetPort`. The restricted
  pods' Services (engine-rw for the dbt workers, kube-dns, strata-cache for the cache proxy) all
  qualify; the test keeps it that way.
- **Across regions** only the API's own connections cross (the peered region's store, over VPC
  peering, allowed by its `0.0.0.0/0` egress). The recovery region's engine follows the writer's
  archive in S3 (CloudNativePG `externalClusters` with `barmanObjectStore`), not a streaming
  connection: no cross-region rule is needed.
- **Kubelet probes** come from the node's own address, which the agent always admits (as
  Kubernetes says a policy can't block a pod's own node).
- **Left alone:** kube-system (CoreDNS, the load balancer controller and its webhook,
  metrics-server, gVisor's installer and its download from storage.googleapis.com), kyverno (its
  fetches from Sigstore's TUF and Rekor, and ECR), external-secrets, cnpg-system. No policy of
  ours selects their pods; EFS is mounted by the node, not the pods.

**What changes.** Only the `vpc-cni` add-on's configuration, in both regions:
`{"enableNetworkPolicy":"true"}`. EKS then restarts the `aws-node` DaemonSet, one node at a time
(running pods keep their network; a pod starting during that minute waits a few seconds). The
network policy controller runs in EKS's control plane; nothing else is installed. (The add-on's
setting is now always sent: a plan with `enable_network_policy = false` shows it set to
`{"enableNetworkPolicy":"false"}` once, the add-on's default, which changes nothing in the cluster.)

### Before you start

- An operator's AWS credentials (administrator: this is a Terraform change), kubectl, Helm, the
  AWS CLI, and Terraform as in [Set it up](#set-it-up).
- No switchover in progress (`deploy/aws/deploy.sh topology`), and no `staging` workflow run.
- Do it from `main` as it is, without other Terraform changes pending (provider or module
  upgrades): step 3 must show only the add-on change.

### Steps

1. **Baseline**, before changing anything. Every check must say PASS or SKIP; the isolation checks
   say OPEN (expected: nothing is enforced yet). A FAIL here is a problem of its own: fix it first.

   ```bash
   bash deploy/aws/deploy.sh netpol-check primary
   bash deploy/aws/deploy.sh netpol-check recovery
   ```

2. **Turn it on** in your variables file, `deploy/aws/terraform/staging/terraform.tfvars` (create
   it if you pass everything with `-var`; Terraform reads it by itself, and it isn't committed):

   ```hcl
   enable_network_policy = true
   ```

   (or add `-var enable_network_policy=true` to both commands below, next to your other `-var`s).

3. **Review the plan.** It must change exactly two resources, in place: the `vpc-cni` add-on of
   each region (`module.primary.module.eks.aws_eks_addon.before_compute["vpc-cni"]` and the same
   under `module.recovery`), and in each only `configuration_values`, to
   `{"enableNetworkPolicy":"true"}`. Anything else (a node group, a version, a replacement): stop,
   don't apply, and find out why first.

   ```bash
   cd deploy/aws/terraform/staging
   terraform plan -var deployer_role_arn=<deployer_role_arn> -out netpol.plan
   ```

4. **Apply** (a few minutes; the add-on updates one region after the other):

   ```bash
   terraform apply netpol.plan
   cd -
   ```

5. **Check both regions** with enforcement on. Every check must PASS (or SKIP for something not
   deployed there); OPEN must be gone. It takes a few minutes per region (the canaries run once, the
   sandbox workers are probed from inside, ESO syncs once).

   ```bash
   bash deploy/aws/deploy.sh netpol-check primary
   bash deploy/aws/deploy.sh netpol-check recovery
   ```

   It checks: the agent is on and has every policy (PolicyEndpoints); every pod is ready (kubelet
   probes); each load balancer's targets are healthy (the ALB to the API pods, the NLBs to the
   poolers and the cache proxy) and the NLBs admit only the configured CIDRs; the public address
   answers through CloudFront (the writer); the engine is healthy, its replicas stream from its
   primary (in the standby region, from a primary that follows the writer's archive) and the
   writer archives to S3; admission webhooks answer; Prometheus has every target up; the External
   Secrets Operator syncs from Secrets Manager; the API and controller reach RDS, the peered
   store, Valkey, STS, S3, the engine and the Kubernetes API but not the metadata service; the
   cache proxy reaches the cache only; a pod no policy admits can't reach the engine, the workers,
   the mail relay or the cache; the sandbox workers reach nothing (analytics) or only DNS and the
   engine (dbt) (`deploy.sh sandbox-check` and more); the canaries pass. The output is names,
   addresses and outcomes, never a credential.

6. **A day later**, run step 5 again (after the nightly backups and a few idle hours: long-lived
   connections, such as the replicas' streams and the control plane's pools, are then proved to
   survive the agent's connection tracking), and once `deploy.sh restore-drill primary` (the
   drill's own pods to S3). The deploy's warning is gone, and `deploy.sh mail check` reports
   enforcement on.

### Rollback

If a check fails and staging is broken (pods not ready, the console unreachable, replication
stopped), turn enforcement off again, then find the cause at leisure (the failing check names the
flow; `tests/test_netpol_staging_flows.py` is where to add it):

```bash
cd deploy/aws/terraform/staging
# terraform.tfvars: enable_network_policy = false   (or -var enable_network_policy=false)
terraform plan -var deployer_role_arn=<deployer_role_arn> -out netpol-off.plan   # the same two add-ons, to "false"
terraform apply netpol-off.plan
cd -
bash deploy/aws/deploy.sh netpol-check primary    # the baseline again: PASS, isolation OPEN
bash deploy/aws/deploy.sh netpol-check recovery
```

Terraform sends `{"enableNetworkPolicy":"false"}` explicitly: an empty configuration (what it sent
before for false) isn't certain to undo a configuration the add-on already has. Faster, from any machine with the AWS CLI, region by region
(Terraform then shows no change once its variable is false):

```bash
aws eks update-addon --region us-east-1 --cluster-name <primary cluster> --addon-name vpc-cni \
  --configuration-values '{"enableNetworkPolicy":"false"}' --resolve-conflicts OVERWRITE
```

If a pod still can't connect after the add-on is back to false (`kubectl -n kube-system rollout
status ds/aws-node` done), restart it (`kubectl -n cp rollout restart deploy/<name>`): its new
network has no policy attached.

### The metadata service: hop limit 1

The nodes' launch template came from the EKS module's defaults: IMDSv2 required
(`http_tokens = "required"`) but `http_put_response_hop_limit = 2`, so any pod could fetch the node
role's credentials (ECR pulls, the VPC CNI's network-interface rights) from 169.254.169.254. With
enforcement on, the API, controller and capacity pods can't (their egress excepts that address)
and the sandbox workers can't reach anything; every pod without an egress policy (the engine, the
poolers, the operators, Prometheus, the jobs) still can. Hop limit 1 closes it for every pod off
the host network, whatever the policies. It is rolled out in two phases with the EFS hardening:
[EFS and the metadata service](#efs-and-the-metadata-service).

## EFS and the metadata service

Two hardening steps from the threat model (BH3-INFRA-4 and the IMDS hop limit), rolled out in two
phases so that nothing that runs today loses access on the way:

- **The shared EFS** let in any NFS client in the VPC: the mount targets admit port 2049 from the
  whole VPC and the file system had no policy, so a pod that could open that port (a userspace NFS
  client needs no privilege) read and wrote every tenant's analytics sessions, backup artifacts and
  sealed data. Phase 1 makes every mount use TLS and IAM; phase 2 gives the file system a policy
  that refuses anything else.
- **The metadata service** answered pods two hops away (above). Phase 1 gives every pod that calls
  AWS a role of its own (and its region); phase 2 sets the hop limit to 1.

Phase 1 changes nothing a running component depends on; phase 2 is applied only once
`deploy.sh efs-imds-check` passes in both regions, and each part has a rollback that takes effect
in seconds.

### Who uses AWS from a pod

What every component we deploy does with AWS, and why none needs the metadata service from a pod
after phase 1. Pods on the host network reach it in one hop and are unaffected by the hop limit.
`tests/test_efs_imds_hardening.py` keeps this honest: a new workload in `k8s/` or the monitoring
stack fails it until it is classified, and every boto3 client of the control plane names its region.

| Component | Network | Uses the metadata service for | After phase 1 |
|---|---|---|---|
| Kyverno (admission, reports and background controllers) | pod | **credentials**: it read our images' signatures from ECR with the SDK's default credentials, the node's role | Its own role (`terraform/modules/region/kyverno.tf`, read-only on the image repository), on its three service accounts (deploy.sh). The one component hop limit 1 would have broken: in Enforce, every pod of ours refused |
| AWS Load Balancer Controller | pod | region and VPC ID, unless given | Its own role; `region` and `vpcId` set by deploy.sh (already so) |
| External Secrets Operator | pod | nothing | Its own role; the SecretStore names the region (already so) |
| engine (CloudNativePG, barman-cloud to S3), restore-drill clusters | pod | nothing | Their own roles (engine, drill); region from the role's environment (already so) |
| EBS CSI controller (add-on) | pod | region, if not in its environment | Its own role, which brings `AWS_REGION` (already so) |
| EBS CSI node (add-on) | pod | instance ID and zone | Reads them from the Kubernetes API when the metadata service doesn't answer (its default sources: `imds`, then `kubernetes`) |
| EFS CSI controller (add-on) | pod | region and zone | Its own role; v3.6.0 reads its region and zone from the Kubernetes API when the metadata service doesn't answer |
| EFS CSI node (add-on; efs-utils mounts) | host | its credentials for `iam` mounts, its region | Unaffected (one hop). Mounts with the driver's role when its service account has one, else the node's; phase 2's policy allows both |
| VPC CNI (`aws-node`), kube-proxy, EKS Pod Identity agent | host | network interfaces, credentials | Unaffected |
| API and controller | pod | nothing | Their own role (Strata's AWS integration); every boto3 client names its region. Without that role they have no AWS identity, by design (their NetworkPolicy already blocks 169.254.169.254) |
| sample datasets build and sync Jobs | pod | nothing | Their own roles; `AWS_REGION` set |
| CoreDNS, metrics-server, Prometheus, Alertmanager, kube-state-metrics, the CloudNativePG operator and poolers, Valkey, Strata Cache, Mailpit and Postfix (SES by SMTP), the test Vault, the canaries, the restore drill's Job, the capacity test, the tour, gVisor's installer (host PID, not host network) | pod | nothing | Nothing to do |
| sandbox workers (customer code) | pod | must not | Hop limit 1 is for them, besides their NetworkPolicy |

### Phase 1: TLS and IAM mounts, and a role for every AWS caller

**What it changes.**

- Terraform, IAM only, in both regions: `elasticfilesystem:ClientMount` and `ClientWrite` on the
  file system for the EFS CSI driver's role (`aws_iam_policy.efs_client`; the module's
  `attach_efs_csi_policy` covers access points only, and no `ClientRootAccess`: every mount goes
  through an access point that makes the client uid 10001); a role for Kyverno; both roles in the
  deploy config.
- deploy.sh: the `cp-efs` StorageClass gets `mountOptions: [tls, iam]`, for volumes made from now
  on. A StorageClass change doesn't touch existing volumes, so deploy.sh also adds the options to
  every EFS PersistentVolume (`spec.mountOptions` may change on a volume; it is read when a pod
  mounts it, at the pod's start) and stamps it (`cp/efs-mount-options-at`). The stamp becomes a pod
  annotation of the chart's pods, so that deploy rolls the API, the controller and the analytics
  workers once: each new pod mounts with `tls,iam` and is ready before an old one stops
  (`maxUnavailable: 0`). A new pod that couldn't mount would wait in `ContainerCreating` while the
  old ones keep serving, and the deploy would fail at `helm --wait`. Later deploys find the options
  in place and roll nothing.
- deploy.sh: Kyverno's admission, reports and background controllers get the role (a service
  account annotation, and the same as a pod annotation, since a pod gets a role's credentials only
  when it starts: they restart once, one replica at a time).

`tls` changes nothing for running mounts: the driver already mounts every access-point volume
through efs-utils' TLS tunnel. Listed, it makes a volume marked `encryptInTransit: false` fail to
mount instead of mounting in plain text; the driver logs a deprecation note for it, which is
harmless. `iam` is the real change: efs-utils signs each mount with the driver's credentials.
Without a file system policy (until phase 2) EFS lets IAM mounts in as before.

**Steps.**

1. Terraform, from `deploy/aws/terraform/staging` (run `terraform init` first if it asks; no
   module or provider version changes). The plan must show, per region (`module.primary`,
   `module.recovery`), only additions: `aws_iam_policy.efs_client`,
   `module.efs_csi_irsa.aws_iam_role_policy_attachment.this["efs_client"]`,
   `aws_iam_role.kyverno[0]`, `aws_iam_policy.kyverno_ecr[0]` and
   `aws_iam_role_policy_attachment.kyverno_ecr[0]`; and in place, the two
   `aws_ssm_parameter.deploy_config_*` (the deploy config gains `kyverno_role` and
   `efs_csi_role`). Nothing to destroy or replace. Then apply.

   ```bash
   terraform plan -var deployer_role_arn=<deployer_role_arn> -out phase1.plan
   terraform apply phase1.plan
   ```

2. Deploy the standby region, then the writer (or let the `staging` workflow deploy both), from
   `main` with this change: `deploy/aws/deploy.sh recovery --image <tag>`, then
   `deploy/aws/deploy.sh primary --image <tag>`. Each logs `EFS volume pvc-…: mounts with tls,iam
   from now on` once, then the rollout.

3. Check both regions; each must end with `phase 1 is complete here`:

   ```bash
   deploy/aws/deploy.sh efs-imds-check recovery
   deploy/aws/deploy.sh efs-imds-check primary
   ```

   It checks: the StorageClass and every EFS volume have `tls,iam`; no running pod mounted a
   volume before it had them; who mounts EFS (the driver's role, or the node's: phase 2 allows
   both); the file system's policy (`none` in phase 1); that Kyverno's three controllers, the EBS
   and EFS CSI controllers, the engine, the load balancer controller, the External Secrets Operator
   and (with Strata's AWS integration) the API and controller all run with a role of their own; that
   the load balancer controller is given its region and VPC; that every pod is ready; the nodes'
   metadata options (`hop limit 2` in phase 1); and, from a throwaway pod off the host network,
   whether the metadata service answers (`reachable`: expected until phase 2). It prints names,
   options and role names, never a credential (the probe pod drops the token it may get).

4. Also `deploy/aws/deploy.sh policies report primary` (no new image-signature failures: Kyverno
   reads ECR with its role now) and `deploy/aws/deploy.sh verify primary`.

**Rollback.** Revert the change and deploy: the controllers lose the role and use the node's again
(still reachable at hop limit 2). The volumes keep their options until they are taken off by hand,
then the pods roll:

```bash
kubectl get pv -o custom-columns=NAME:.metadata.name,DRIVER:.spec.csi.driver,OPTIONS:.spec.mountOptions
kubectl patch pv <pv> --type json -p '[{"op":"remove","path":"/spec/mountOptions"}]'   # each EFS volume
kubectl patch storageclass cp-efs --type json -p '[{"op":"remove","path":"/mountOptions"}]'
kubectl -n cp rollout restart deploy/cp-control-plane-api deploy/cp-control-plane-controller deploy/cp-control-plane-sandbox
```

The Terraform additions can stay (they grant nothing anyone uses), or go with a revert and apply.

### Phase 2: the file system policy and hop limit 1

Only after phase 1 is deployed and `efs-imds-check` passes in both regions.

**Why two node groups.** Changing the nodes' metadata options in place gives the group a new launch
template, and EKS then replaces its nodes with its surge: up to twice its number of zones (six
`m7i.large`, 12 vCPUs) on top of the 6 running and the operator instance, more than a 16-vCPU
On-Demand quota allows. Instead Terraform adds a second group, `hardened` (hop limit 1), beside the
old one, `default`: three more nodes per region (12 vCPUs in all, 14 with the operator instance in
us-east-1). `deploy.sh node-swap` moves the pods across, then `legacy_node_group = false` removes the
old group. No quota increase.

**Before you start:**

- Room for three more nodes in each region: the On-Demand Standard vCPU quota must be at least the
  vCPUs running now plus 6 (16 covers 6 nodes and the operator instance):

  ```bash
  aws service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A --region us-east-1
  aws service-quotas get-service-quota --service-code ec2 --quota-code L-1216C47A --region us-east-2
  ```

- No switchover in progress and no `staging` workflow run; keep `CP_POLICY_MODE` as it is (Audit).

**All four steps in one command**, from this checkout on the machine you apply staging's Terraform
from: `deploy/aws/deploy.sh phase2`. It runs steps 1 to 4 below in order and applies each Terraform
plan only when `phase2_plan.py` finds it exactly as described there (anything else, above all
anything about the `default` group in apply 1, stops it before the apply). It stops at the first
failed check, forcing nothing; run it again after fixing the cause (applies already made and nodes
already drained are skipped). At the end it sets `legacy_node_group = false` in `terraform.tfvars`.
About an hour. The steps, to run by hand instead or to follow what it does:

**1. Terraform, apply 1** (both regions): the file system policy and the `hardened` group.

- `aws_efs_file_system_policy.this`: deny any request without TLS (`aws:SecureTransport` false), and
  allow `ClientMount` and `ClientWrite` only to the EFS CSI driver's role and the node groups' roles
  (whichever efs-utils mounts with: `efs-imds-check`'s "who mounts EFS"). No `ClientRootAccess`;
  `bypass_policy_lockout_safety_check = false`. An NFS client without IAM, or with any other identity,
  can no longer mount; mounts already made keep working.
- `module.eks.module.eks_managed_node_group["hardened"]`: the same instance type, sizes, subnets and
  labels as `default`, with `metadata_options` `http_tokens = "required"`,
  `http_put_response_hop_limit = 1`.

The plan must show, per region, only additions: `aws_efs_file_system_policy.this`, and the hardened
group's `aws_launch_template.this[0]`, `aws_eks_node_group.this[0]`, `aws_iam_role.this[0]` and its
`aws_iam_role_policy_attachment.this[...]` (the worker, ECR read-only and CNI policies). **Nothing
for `eks_managed_node_group["default"]`**, nothing to destroy or replace. Anything else: stop.

```bash
cd deploy/aws/terraform/staging
terraform plan -var deployer_role_arn=<deployer_role_arn> -out phase2a.plan
terraform apply phase2a.plan
```

Wait for the three new nodes in each region (`kubectl get nodes -L eks.amazonaws.com/nodegroup`).
The old ones keep every pod: nothing moves yet.

**2. Move the pods**, the standby region first, then the writer:

```bash
deploy/aws/deploy.sh node-swap recovery
deploy/aws/deploy.sh node-swap primary
```

Each checks that the `hardened` group has three ready nodes covering every zone an old node is in
(a pod with an EBS volume, the engine's or the cache's, can only run in its volume's zone) and stops,
changing nothing, if not. Then: gVisor on the new nodes when the cluster uses it (the same
one-node-at-a-time step as a deploy), every old node cordoned, and the old nodes drained one at a
time, the engine's primary's node last. Before that one, the primary is switched over to a ready
instance on a new node (a planned switchover: a few seconds of reconnects, no committed write
lost). Every drain respects every PodDisruptionBudget and forces nothing; after each, it waits until
no pod is pending and every engine instance is ready (15 minutes at most). About 20 to 40 minutes a
region. If it stops, nothing was forced: fix what it names and run it again (done nodes are skipped),
or `kubectl uncordon` the old nodes to undo.

**3. Check**, in each region: `deploy/aws/deploy.sh efs-imds-check <region>` and `deploy/aws/deploy.sh
netpol-check <region>`. Every pod runs on the hardened nodes; the old nodes are empty but still
listed, so efs-imds-check reports phase 2 as partly in effect until step 4.

**4. Terraform, apply 2:** remove the old group.

```bash
terraform plan -var deployer_role_arn=<deployer_role_arn> -var legacy_node_group=false -out phase2b.plan
terraform apply phase2b.plan
```

The plan must show, per region, the `default` group's launch template, node group, IAM role and its
three policy attachments to destroy, and `aws_efs_file_system_policy.this` updated in place (the old
group's role leaves the policy); nothing for `hardened`. Then set `legacy_node_group = false` in
`terraform.tfvars` so later applies keep it so.

**After**, in each region: `deploy/aws/deploy.sh efs-imds-check <region>` must end with `phase 2 is
in effect` (the file system policy requires TLS and names the roles; every node has hop limit 1; the
probe pod gets no answer from the metadata service), and `deploy/aws/deploy.sh netpol-check <region>`
must pass as before. Then, once: `deploy/aws/deploy.sh policies report primary`,
`deploy/aws/deploy.sh verify primary`, and `deploy/aws/deploy.sh restore-drill <region>` (a new EBS
volume, and S3 as the engine reads it).

**Rollback**, fastest first; each takes effect at once:

- Mounts refused (pods in `ContainerCreating`, `access denied` from efs-utils in `kubectl describe
  pod`): remove the file system's policy, then find the cause:

  ```bash
  aws efs delete-file-system-policy --region <region> --file-system-id <efs id>
  ```

- Something needs the metadata service from a pod: give the running nodes hop limit 2 back (no
  restart, no new node):

  ```bash
  aws ec2 modify-instance-metadata-options --region <region> --instance-id <id> \
    --http-put-response-hop-limit 2 --http-endpoint enabled      # each node
  ```

- Before apply 2, the old nodes are still there: `kubectl uncordon` them and the pods can go back.

## Secrets

The generated credentials (operator and metrics tokens, the platform key, the stores' URLs,
CloudFront's origin secret, the Valkey address and token) live in one Secrets Manager secret,
`cp-staging/control-plane`, replicated to us-east-2. **The External Secrets Operator** brings them
into each cluster's `cp-secrets` and keeps it in step (`enable_external_secrets`, on by default):

- **What it is:** [External Secrets Operator](https://external-secrets.io), installed by `deploy.sh`
  in both regions from its Helm chart (`ESO_CHART_VERSION`, 2.15.0; image pinned by tag and
  digest, `ESO_IMAGE`), in namespace `external-secrets`. It reconciles only the `cp` namespace.
- **Its identity:** IRSA, like every other pod identity here. Its role in each region
  (`terraform/modules/region/external_secrets.tf`) may call `secretsmanager:GetSecretValue` and
  `DescribeSecret` on that region's copy of this deployment's secret, by exact ARN: no wildcard and
  no other secret. The secret uses Secrets Manager's AWS managed key, so no KMS permission is
  needed (`external_secrets_kms_key_arns` is there for a customer managed key).
- **What deploy.sh renders** ([`external_secrets.py`](external_secrets.py)): a `SecretStore`
  (Secrets Manager in the region, the operator's own identity) and an `ExternalSecret` that owns
  `cp-secrets`, mapping each key from the secret's properties for the region and its role (its
  own store; the other's as replica in the writer; its own Valkey). It refreshes every
  `external_secrets_refresh_interval` (1 hour).
- **What stays with deploy.sh:** what is made in the cluster (the engine's superuser URL, the
  data-plane token, the assistant's and GitHub/Vercel keys, the pooler's password) goes to
  `cp-secrets-cluster`, which the pods read too (the chart's `secrets.extraSecrets`). The mail
  relay's SES credentials and DKIM key are separate secrets: `deploy.sh mail` copies them when the
  mode is set, and the operator can't read them. The writer's deploy still reads the secret itself
  to create the directory database and seed the standby's store.
- **Rotating a value:** change it in Secrets Manager (or `terraform apply -replace=…`), then
  `deploy/aws/deploy.sh rotate` (both regions; or `rotate primary`). It asks the operator to sync
  now, refreshes Prometheus' copy of the metrics token and restarts the API and controller pods,
  which read their secrets at start. Without `rotate`, the new value reaches `cp-secrets` within the
  refresh interval, and the pods at the next deploy (a checksum of the secrets is a pod
  annotation, so a changed value restarts them). A new `CP_ORIGIN_SECRET` also needs a deploy of the
  writer: the load balancer's rule and CloudFront's header carry it.
- **Fallback:** `terraform apply -var enable_external_secrets=false`, then deploy both regions:
  the operator lets go of `cp-secrets` and `deploy.sh` writes it on every deploy, from Secrets
  Manager, through an env file, as before. The kind rehearsal (no AWS) always works that way.

No value is ever on a command line or in a log: the operator writes the Kubernetes Secret itself,
and `deploy.sh` passes what it handles on stdin or through file descriptors.

**Cost:** nothing for the IAM roles; the operator's three pods (controller, webhook, cert
controller) take about 30m CPU and 200 MiB on the existing nodes; at a 1-hour refresh, about 1,500
`GetSecretValue` calls a month in both regions, under a cent.

## Uptime checks

The in-cluster alerts can't page when a whole region or cluster is down, so the public address is
also checked from outside, two ways:

1. **Route 53 health check** (`terraform/staging/uptime.tf`): every 30 seconds, from AWS's checkers
   on several continents, `GET https://<CloudFront address or your own name>/healthz`, expecting
   `200` with `"status":"ok"` in the body. It goes through CloudFront, the way people do: the load
   balancer accepts only CloudFront's requests (origin lockdown), so it can't be checked directly.
   `/healthz` needs no sign-in and CloudFront never caches it (the default behaviour uses
   `CachingDisabled`). After three failed minutes a CloudWatch alarm (us-east-1, where Route 53's
   metrics are) emails `alert_email` through SNS, and again when it recovers.
   - **Turn it on:** `terraform apply -var alert_email=you@example.com` (it is on whenever
     `alert_email` is set; `enable_uptime_checks = true` checks without email, `false` turns it off).
     It needs CloudFront (`enable_cloudfront`, the default).
   - **Confirm the email:** AWS sends "AWS Notification - Subscription Confirmation" to that
     address. Click its link, or nothing is delivered (`terraform output uptime_check` shows what is
     checked and where alarms go).
   - **Cost:** about **$2.50 a month** for the check ($0.50, plus $1 each for HTTPS and string
     matching; $4.75 if AWS bills CloudFront as a non-AWS endpoint) and $0.10 for the alarm; SNS
     email is free at this volume. A CloudWatch Synthetics canary would do the same for about $10 a
     month (every 5 minutes) plus its Lambda and S3, so the health check is the cheaper fit for a
     page that only has to answer.
   - `shutdown.sh pause` makes the alarm fire (nothing answers until resume).
2. **A scheduled GitHub workflow** ([`.github/workflows/uptime.yml`](../../.github/workflows/uptime.yml)),
   free and independent of AWS: every 15 minutes it fetches `<STAGING_URL>/healthz` (three tries).
   While it fails, one open issue labelled `uptime` says so; it closes itself once the check
   passes. **Turn it on:** add the repository variable `STAGING_URL` (Settings → Secrets and
   variables → Actions → Variables), the address `deploy/aws/deploy.sh url` prints. Unset, the
   workflow skips. It needs no secrets: the job's own token may only write issues. GitHub can run
   scheduled workflows late and pauses them after 60 days without repository activity.

## Security logging

A durable record of who did what in the account, and of the network's traffic (BH3-INFRA-3,
[docs/threat-model.md](../../docs/threat-model.md)). CloudTrail and VPC flow logs are on.
GuardDuty is written but off until you choose to pay for it.

- **CloudTrail** (`terraform/bootstrap/cloudtrail.tf`): one trail, `cp-staging-account`, for every
  region. It records management events only: every AWS API call (the deploy role's, an operator's,
  a pod's IRSA role, Secrets Manager reads, KMS decrypts), read and write. No data events (S3
  object reads, Lambda calls): those cost per event. Log file validation is on: CloudTrail signs an
  hourly digest, so a file removed or changed afterwards shows. Logs go to
  `cp-staging-cloudtrail-<account>`, encrypted under their own KMS key (`alias/cp-staging-cloudtrail`),
  and move to Glacier Instant Retrieval after 90 days (`cloudtrail_transition_days`) and are
  deleted after a year (`cloudtrail_retention_days`).
  - **Why bootstrap:** a trail is per account, like the rest of that stack, and it must outlive
    what it records. In `staging`, `shutdown.sh destroy` would delete the trail, and the record of
    the destroy with it.
  - **Nobody deletes a log file.** The bucket policy denies `s3:DeleteObject` and
    `s3:DeleteObjectVersion` to everyone, administrators included; only the lifecycle rule removes
    files. The deploy role is also denied any change to the bucket, its key and the trail. An
    administrator could still rewrite the bucket policy, but that call is in the trail itself.
    (Object lock was the other choice: governance mode is bypassed by the same administrators, and
    compliance mode can't be undone even by the root user, so a mistake would stay for a year.)
  - **Read it:** `aws cloudtrail lookup-events --region us-east-1` for the last 90 days (free; per
    region), or the bucket with Athena for older ones. Check nothing was touched:
    `aws cloudtrail validate-logs --trail-arn <cloudtrail.trail output> --start-time 2026-12-01T00:00:00Z`.
  - **An AWS Organization trail already records this account:** `-var enable_cloudtrail=false` in
    bootstrap. Ours would only duplicate it, and a second copy of management events isn't free.
- **VPC flow logs** (`terraform/modules/region/flow_logs.tf`): every accepted and rejected
  connection in each region's VPC (addresses, ports, bytes; no contents), aggregated per 10
  minutes. They go to S3, not CloudWatch Logs (half the price per GB), as Parquet with Hive-style
  partitions, to `cp-staging-<use1|use2>-flow-logs-<account>`, encrypted under the region's logs
  key (`alias/cp-staging-<use1|use2>-logs`). Deleted after `flow_log_retention_days` (90). Query
  them with Athena (a Glue table over `s3://<bucket>/AWSLogs/`). `terraform output security_logging`
  names the buckets.
- **GuardDuty** (`terraform/modules/region/guardduty.tf`, off): a detector in both regions that
  reads the trail, the flow logs and DNS queries, with these protections on: EKS audit logs, EKS
  runtime monitoring (GuardDuty installs its agent as an EKS add-on, in namespace
  `amazon-guardduty`), S3 and RDS (logins to the stores). Findings of medium severity and above
  are emailed to `alert_email`, through an SNS topic per region, as the uptime alarm is. Off, the
  plan creates nothing GuardDuty-related.

### Apply it

1. **Bootstrap** (as an administrator, from the same machine and local state as before):

   ```bash
   cd deploy/aws/terraform/bootstrap
   terraform plan -var github_repository=dbuserred/personalash \
     -var github_owner_id=135758235 -var github_repository_id=1467321240 -out bootstrap.plan
   ```

   It should show **10 to add, 1 to change, 0 to destroy**: `aws_kms_key.cloudtrail[0]`,
   `aws_kms_alias.cloudtrail[0]`, `aws_s3_bucket.cloudtrail[0]` with its `_versioning`,
   `_server_side_encryption_configuration`, `_public_access_block`, `_ownership_controls`,
   `_lifecycle_configuration` and `_policy`, and `aws_cloudtrail.account[0]`; the change is the
   deploy role's policy (`aws_iam_role_policy.deployer`, a new Deny on stopping or changing the
   trail). Anything else, stop and look. Then `terraform apply bootstrap.plan`.

2. **Staging:**

   ```bash
   cd ../staging
   terraform plan -var deployer_role_arn=<deployer_role_arn> -out staging.plan
   ```

   It should show **20 to add, 1 to change, 0 to destroy**. In each region (`module.primary` and
   `module.recovery`): `aws_kms_key.logs`, `aws_kms_alias.logs`, `aws_s3_bucket.flow_logs` with its
   `_versioning`, `_server_side_encryption_configuration`, `_public_access_block`,
   `_ownership_controls`, `_lifecycle_configuration` and `_policy`, and
   `module.vpc.aws_flow_log.this[0]`. The change is `aws_secretsmanager_secret.control_plane`
   (`recovery_window_in_days` 0 → 7; Terraform-only, no call to AWS). Nothing is replaced: the VPCs,
   clusters and stores are untouched. Then `terraform apply staging.plan`.

### Turn GuardDuty on

Each region can have only one detector. If the account already has one (`aws guardduty
list-detectors --region us-east-1`, and `us-east-2`), or an AWS Organization's delegated
administrator runs GuardDuty, adopt it first:
`terraform import -var deployer_role_arn=<deployer_role_arn> -var enable_guardduty=true 'module.primary.aws_guardduty_detector.this[0]' <detector id>`
(and `module.recovery` with the us-east-2 id), or leave it to the organization.

```bash
terraform plan -var deployer_role_arn=<deployer_role_arn> -var enable_guardduty=true \
  -var alert_email=you@example.com -out staging.plan
```

Or put `enable_guardduty = true` in `terraform.tfvars` (never committed). The plan shows **20 to
add, 2 to change** with `alert_email` set: per region the detector, its four
`aws_guardduty_detector_feature`s (`EKS_AUDIT_LOGS`, `RUNTIME_MONITORING`, `S3_DATA_EVENTS`,
`RDS_LOGIN_EVENTS`), the SNS topic, its policy and email subscription, the EventBridge rule and its
target; the changes are the two logs keys' policies (EventBridge may now publish to the encrypted
topic). Without `alert_email`: 10 to add, and findings stay in the GuardDuty console. Confirm the
two emails AWS sends ("AWS Notification - Subscription Confirmation"), one per region.

- **Cost:** GuardDuty bills per million CloudTrail events, per GB of flow logs and DNS queries
  analysed, per million EKS audit log events, per vCPU of nodes watched, and per S3 and RDS event.
  At staging's size that is roughly $40–80 a month for both regions, from list prices. The first
  30 days are free, and the console's Usage page shows the real monthly figure before it bills.
- **Runtime monitoring makes things Terraform doesn't own:** in each cluster the EKS add-on
  `aws-guardduty-agent`, and in each VPC a VPC endpoint for GuardDuty with its security group.
  They can stay after GuardDuty is turned off, and the endpoint stops `terraform destroy` from
  deleting the VPC.
- **Turn it off:** `-var enable_guardduty=false`. The detectors and their findings are deleted.
  Then check each region for what GuardDuty made, and remove it:
  `aws eks delete-addon --region <region> --cluster-name <cluster> --addon-name aws-guardduty-agent`,
  and the endpoint `aws ec2 describe-vpc-endpoints --region <region> --filters Name=service-name,Values=com.amazonaws.<region>.guardduty-data`
  (then `aws ec2 delete-vpc-endpoints`). Do this before a destroy too.

## Restore drills

Backups count only if they restore. Every week (Sundays 04:17 UTC) a CronJob in the region that
writes ([`k8s/restore_drill.py`](k8s/restore_drill.py), [`k8s/restore-drill-cronjob.yaml`](k8s/restore-drill-cronjob.yaml)):

1. writes a canary row (`cp_restore_canary` in the engine's `postgres` database), switches WAL and
   waits for the archiver to ship it;
2. restores the engine's newest base backup and every archived WAL file from S3 into a throwaway
   CloudNativePG cluster, `engine-restore-drill` (one instance, a 50 GB volume, no backups of its
   own), whose IAM role may only read the archives (`terraform/modules/region/restore_drill.tf`);
3. checks the canary rows there (count and md5 the same, the fresh row present), measures the RTO
   (creating the cluster to the verified answer; target one hour), and deletes the cluster;
4. records the result with the HA-09 drills (`engine_restore` in `/v1/platform/recovery-tests`;
   `deploy.sh report` shows it), and `/metrics` exports `cp_restore_drill_last_success_timestamp`,
   `cp_restore_drill_duration_seconds` and `cp_restore_drill_last_run_success`.
   **CPRestoreDrillStale** warns when none has passed in 8 days
   ([runbook](../../docs/runbooks/restore-drills.md)).

By hand: `deploy/aws/deploy.sh restore-drill` (the writer), or `restore-drill recovery` to restore
the writer's archive in the standby region, the region-loss case (recorded through the writer).
`--store` also restores the control plane's own store, RDS, to its latest restorable time as a
throwaway single-AZ instance, checks it against the live store from inside an API pod and deletes
it; that needs an operator's AWS credentials (RDS restore and delete), so it isn't in the weekly
job. The four HA-09 drills (zone, region, dependency loss, data-plane independence) still run in
sandboxes; this is the one that touches the real backups, and it doesn't count toward launch
readiness. The kind rehearsal has no object store, so CI tests the drill's logic and manifests
offline (`tests/test_restore_drill.py`).

**Cost:** IAM only for the role (`enable_restore_drills`, on by default). A drill keeps a 50 GB gp3
volume and a small pod for about half an hour a week, plus S3 requests: a few cents a month.
`--store` runs a `db.t4g.medium` for 15–30 minutes: about $0.05 a run.

## Isolation canary

A detective control for tenant isolation ([threat model](../../docs/threat-model.md), "Detective
controls"). Every five minutes, in the region that writes, a CronJob
([`k8s/isolation-canary-cronjob.yaml`](k8s/isolation-canary-cronjob.yaml), running
`python -m control_plane isolation-canary run` from the control plane's image) has two permanent
canary tenants try to reach each other's data through every customer-facing surface: the
management API and its MCP server, Strata's dashboard API, each project's data plane (REST, RPC,
storage, SQL, auth, MCP), and the shared engine from the SQL editor. Every probe must be refused and
the other tenant's marker must never come back; a positive control per tenant and surface makes
sure a broken canary can't pass for "all refused". The probes and what to do when one gets through
are in the [runbook](../../docs/runbooks/isolation-breach.md).

- **The tenants:** Strata organizations `zz-isolation-canary-a` and `zz-isolation-canary-b`, on the
  paid `pro` plan so their databases are never paused for being free and idle (their main
  endpoints are also set to stay up). Each has a project, `isolation-canary`, with a marker row,
  a private storage object, an environment secret, an end user, a read-only agent token, a
  dashboard, a notebook and a backup. They show up in the operator's tenant list under those
  names; there is no separate test-tenant flag, as with the tour's tenants.
- **Setup, once:** every deploy of the writer runs it (`fixtures`), and it is idempotent: what
  works is kept, what is missing is made again. By hand (after `wipe-projects`, or to rotate the
  canary's credentials after deleting the `cp-isolation-canary` secret):

  ```bash
  deploy/aws/deploy.sh isolation-canary setup
  ```

  It runs inside an API pod (`kubectl exec`), where the operator token and the store are: the canary
  accounts are written to the store as confirmed (their `.invalid` addresses can't receive email;
  only these two addresses are accepted), everything else goes through the API as a customer would.
  The previous credentials go in on stdin and the new ones come out on stdout straight into the
  `cp-isolation-canary` Kubernetes secret, which the CronJob mounts as a file. They are never
  printed, logged or put on a command line.
- **Results:** each run reports to `POST /v1/platform/isolation-canary` (with the operator token
  from `cp-secrets`) and `/metrics` exports `cp_isolation_canary_*`. **CPIsolationBreach** pages on
  any breach at once; **CPIsolationCanaryStale** warns when no run has reported for 20 minutes;
  **CPIsolationCanaryBroken** when a positive control fails for 15. The job itself fails on a
  breach (exit 1) or when it can't tell (exit 2).
- **By hand:** `deploy/aws/deploy.sh isolation-canary` runs it once in the writer and fails on any
  breach (it prints only probe names, outcomes and HTTP statuses).
- **CI:** the kind rehearsal (`staging-rehearsal` in `.github/workflows/test.yml`) deploys, sets
  the canary up and runs it once (`deploy.sh isolation-canary rehearsal`); any breach fails the job.
  `tests/test_isolation_canary.py` runs every probe in process against two tenants, checks each one
  reaches a live route, and opens deliberate holes to prove each is reported.
- **Network:** the canary talks only to the API (`cp-control-plane:8080`); the engine's
  NetworkPolicy doesn't admit it.

**Cost:** two small `pro` projects that stay up, and a 20m-CPU pod for a few seconds every five
minutes.

## Dependency updates

[`renovate.json`](../../renovate.json) configures [Renovate](https://docs.renovatebot.com) for
the Python packages (`pyproject.toml`), the Dockerfile's base image, the GitHub Actions (kept pinned
by commit SHA, the version in a comment), the Helm charts and images `deploy.sh` and the manifests
deploy (the `# renovate:` comments and the `*_IMAGE` pins), and the Terraform providers and modules.

- Nothing is proposed before it is **14 days old** (`minimumReleaseAge`, the repository's rule), and
  images and actions stay **pinned by digest** (`pinDigests`).
- Minor and patch updates come **grouped**, one PR per ecosystem on the first weekend of the month;
  majors come one PR each. PRs open on weekends only, at most 2 an hour and 5 open at once.
- **Security fixes** (GitHub's alerts and OSV) open at any time, still after 14 days.
- Nothing merges itself: CI runs on each PR, then a person reads and merges it. The Dependency
  Dashboard issue lists what is waiting.
- **Chart bumps need their checksum too.** Each chart `deploy.sh` installs is pinned by version and
  by the SHA-256 of its `.tgz` (`CNPG_CHART_SHA256`, `LBC_CHART_SHA256`, `ESO_CHART_SHA256`,
  `KYVERNO_CHART_SHA256`), and a
  chart that doesn't match is refused. A Renovate PR changes only the version, so its staging
  rehearsal fails with `has sha256 <new>, not the pinned <old>`: check the new release, then put
  `<new>` in the pin on the same PR.

**Install it (once, by a repository admin; nothing in the repository can do this):** open
[github.com/apps/renovate](https://github.com/apps/renovate), choose **Configure**, pick the
account, and under **Repository access** select **Only select repositories** with this repository.
Renovate then reads `renovate.json` on the default branch; its first PR, if any, comes on the next
weekend. To pause it, uninstall the app or set `"enabled": false` in `renovate.json`.
`tests/test_renovate.py` checks the rules and runs the custom managers' patterns against the files
they read, since the Renovate CLI isn't run in CI.

### CloudNativePG upgrades

The operator (`CNPG_OPERATOR_IMAGE`), its chart (`CNPG_CHART_VERSION`, `CNPG_CHART_SHA256`) and the
PgBouncer it ships (`pg_endpoint.py` `PGBOUNCER_IMAGE`) move together, in one Renovate PR; a minor
or major operator release waits for approval on the Dependency Dashboard. Today: CloudNativePG
1.30.2 (chart 0.29.2), PgBouncer 1.26.1. Upgrade staging by the runbook,
[docs/runbooks/cnpg-upgrade.md](../../docs/runbooks/cnpg-upgrade.md): writer region first, every
instance restarts once (replicas, then a switchover), poolers roll, no acknowledged write is lost.
`.github/workflows/cnpg-upgrade.yml` rehearses exactly that path on kind, from the pins staging
ran before (`deploy/ci/cnpg-upgrade-from.env`; move them forward once staging has the new ones).

- `deploy.sh` installs the CRDs with the operator (the chart carries them as templates, so `helm
  upgrade` updates them) and checks the cluster serves the chart's schemas before applying any
  Cluster or Pooler (`cnpg_crds_check`).
- The exporter runs our metrics queries (`deploy/monitoring/cnpg-queries.yaml`), not the chart's:
  since 1.26 the chart's set has a query that runs in every database, tenants' included.
- In-tree Barman Cloud (`barmanObjectStore`: WAL archive, base backups, the recovery region's
  replica cluster, restore drills, `wipe-projects --purge-engine-backups`) works in 1.30 and 1.31
  with a deprecation warning, and is gone in 1.32: move to the Barman Cloud Plugin before
  1.32 (runbook, "Next: the Barman Cloud Plugin").

## Admission policies

Kyverno (namespace `kyverno`) checks every pod in `cp`, `cp-*`, `cnpg-system` and
`external-secrets` before it runs (and our labelled installers in `kube-system`, in the background
scan):

- our image must be signed by the staging workflow on main, with SLSA provenance, under whichever
  ECR hostname names it;
- every other image must come from a repository `deploy/` pins (the list is in
  `policies/cluster-policies.yaml`, `allowed-registries`), be pinned by digest, and never be
  `:latest`;
- every container must request CPU and memory;
- pods must run non-root, with no privilege escalation, with every capability dropped and a
  read-only root filesystem, and without privileged mode, host namespaces or `hostPath`;
- with no exception possible: no capability beyond `NET_BIND_SERVICE` and Postfix's few, a seccomp
  profile, `/proc` masked, no AppArmor `Unconfined`, safe sysctls only, the usual volume types only,
  no Windows host process; `kubectl debug`'s ephemeral containers are checked like the others.

The PgBouncer Poolers are checked too (`strata-poolers`): their pod template must be the one
`pg_endpoint.py` writes, with its pinned image, and the controller's service account may change only
their `pg_hba`.

A pod may skip a pod-security check only through an annotation that gives a reason. The rules, the
exceptions and how the image is signed are in
[docs/security-scanning.md, "Signing and admission"](../../docs/security-scanning.md#signing-and-admission).
Every deploy installs them first (`deploy.sh policies`): the chart pinned by version and SHA-256,
three admission replicas spread over the zones, and a PodDisruptionBudget that keeps two.

| | Mode | What it does |
|---|---|---|
| Staging | **Audit** (default) | Failures are reported, never refused. The webhooks fail open (`failurePolicy: Ignore`). |
| Staging with `CP_POLICY_MODE=Enforce` | **Enforce** | Failures are refused. The webhooks fail closed for `cp`, `cp-*`, `cnpg-system` and `external-secrets` only. A verified pod is pinned to its digest. |
| CI rehearsal | **Enforce** | Signed with a key made for the run. `policies selftest` and `policies report --strict` must pass. |
| Anywhere, `CP_POLICY_MODE=off` | (unchanged) | The deploy leaves Kyverno and the policies as they are. |

**Read the reports.** Run `deploy/aws/deploy.sh policies report primary` (or `recovery`, or
`rehearsal`). It prints each rule's pass, fail, error and skip counts, then every violation: the
namespace, the kind and name, the rule and the message. `--strict` exits 1 on any violation. Results come
from two places:

- **admission:** a pod is checked as it is created;
- **the background scan:** pods already running are scanned within the hour.

The signature check reports at admission only. A deploy restarts the API, so a fresh report has
its pods. The raw reports are `kubectl get policyreports -n cp -o yaml`. To fix a violation, change
the workload, or give its pod template an exception and its reason.

**Switch staging from Audit to Enforce:**

1. Deploy in Audit and wait an hour. `deploy.sh policies report primary` and `... recovery` must
   both show `Violations: 0`.
   - With `enable_pg_endpoint`, the Poolers must have been re-applied by this version's deploy
     (their template names the pinned PgBouncer image); `strata-poolers` reports any that weren't.
   - A new third-party image must be added to `allowed-registries` before it can run.
   - Check the image you will deploy is signed. See the cosign commands in
     docs/security-scanning.md.
2. Under **Settings → Secrets and variables → Actions → Variables**, set `CP_POLICY_MODE` to
   `Enforce`. The next staging run installs Enforce in both regions. To switch now instead, run
   `CP_POLICY_MODE=Enforce deploy/aws/deploy.sh policies install primary`, then the same for
   `recovery`.
3. Run `deploy/aws/deploy.sh policies selftest primary`. Its dry runs must admit our image, and must
   refuse a third-party image by tag, an image from a registry `deploy/` doesn't pin, root, an
   exception without a reason, `SYS_ADMIN` even with an exception, and seccomp `Unconfined`.

**What Enforce risks, and what limits it:**

- **Kyverno down means no new pods in our namespaces.** Its webhooks fail closed, so an
  outage, or a timeout of more than 10 to 15 seconds, stops new pods in `cp`, `cp-*` and
  `cnpg-system`. That covers rollouts, a rescheduled API pod, and the engine's failover pods.
  Limits:
  - three replicas, one per zone where possible, at most one down in a drain (the PDB);
  - the webhooks' `matchConditions` limit fail-closed to those namespaces (they name `kube-system`
    too, for the background scan, but the webhooks are never sent it);
  - `kube-system` and `kyverno` are never sent to the webhooks, so DNS, the CNI, the load balancer
    controller and Kyverno itself always start;
  - running pods are never evicted.
- **Signature checks need the network.** Kyverno reads the signature from ECR and Sigstore's
  trust root from `tuf-repo-cdn.sigstore.dev`. Both go through the NAT gateway, and results are
  cached. If either can't be reached, our pods are refused. Kyverno reads ECR with a role of its
  own (`terraform/modules/region/kyverno.tf`, read-only on the image repository), which deploy.sh
  gives its controllers; before that role existed it used the node's role through the metadata
  service ([EFS and the metadata service](#efs-and-the-metadata-service)).
- **Images signed before this existed.** An image tag built before signing was added has no
  signature, so Enforce refuses it. A re-run of the staging workflow's `image` job no longer signs
  an existing tag it can't show this workflow signed: delete the tag (after checking it) and run
  the workflow again to rebuild it, or deploy it in Audit.
- **A tag someone else pushed.** The `image` job signs only the digest its own push printed, and
  `deploy.sh sign` stops if a region's tag names another digest. Find out who pushed it (CloudTrail
  `PutImage`), delete the tag, and run again.
- **A failover needs no GitHub.** The image is signed in both regions' ECR at build time, so the
  standby can be promoted and rolled while GitHub is down.
- **The engine.** CloudNativePG's operator and the engine image are pinned by digest
  (`CNPG_OPERATOR_IMAGE`, `ENGINE_IMAGE`). A bump that dropped the digest would be refused, and
  `tests/test_admission_policies.py` fails it first. A PgBouncer bump (`pg_endpoint.py`) changes the
  rendered `strata-poolers`: the same deploy re-applies the Poolers right after the operator
  (before the engine's rolling update, so within a minute or two of the policies), and until it
  has, the controller's `pg_hba` patches are refused (it retries). The pods the operator makes
  (instances, initdb, join and recovery jobs, poolers) are checked against the policies in
  `tests/test_admission_regressions.py` from the pinned operator's own pod builders
  (`tests/cnpg_operator_pods.json`).
- **Debugging a pod.** `kubectl debug` adds an ephemeral container, which the policies check: use an
  allowed image by digest and a custom profile that is non-root, read-only, drops every capability
  and keeps seccomp, or debug in Audit.

**Roll back** (from least to most drastic):

1. **Back to Audit.** Set the variable to `Audit`, or run
   `CP_POLICY_MODE=Audit deploy/aws/deploy.sh policies install primary` (then `recovery`).
   Nothing is refused and the webhooks fail open again.
2. **Remove the policies.** `deploy/aws/deploy.sh policies remove primary` deletes the
   ClusterPolicies and their policies.kyverno.io equivalents, and Kyverno drops their webhook rules. The next deploy puts them back unless
   `CP_POLICY_MODE=off` (set the variable to `off`).
3. **Kyverno itself is stuck and refusing pods.** Run
   `kubectl delete validatingwebhookconfiguration,mutatingwebhookconfiguration -l webhook.kyverno.io/managed-by=kyverno`
   (Kyverno recreates them once it is healthy). Then do step 1 or 2. To uninstall it, run
   `helm uninstall kyverno -n kyverno`.

**Moving off the ClusterPolicies.** Kyverno 1.20 no longer runs `kyverno.io` ClusterPolicies; its
policies are the `policies.kyverno.io` types, whose checks are CEL expressions. The migration has
three steps, each its own deploy:

1. **Side by side (now).** `policies/strata-policies.yaml` holds the same checks as
   `cluster-policies.yaml`: an ImageValidatingPolicy for the signature, and one ValidatingPolicy per
   ClusterPolicy rule (`strata-pod-security-run-as-non-root` for `strata-pod-security`'s
   `run-as-non-root`, and so on), with the same namespaces and the same exception annotations.
   deploy.sh installs both. The new ones are always in **Audit** (`policies.py render --cel-mode`):
   they report and refuse nothing, while the ClusterPolicies keep `CP_POLICY_MODE`. Their results
   appear in `policies report` under their own names. A new policy that isn't ready is a warning,
   not a failed deploy.
2. **Switch over.** The new policies take `CP_POLICY_MODE`, and the ClusterPolicies are removed.
3. **Upgrade** Kyverno to 1.20.

Before step 2, the two must agree. CI checks this on every change: `tests/admission/parity.py`
runs both files through the pinned Kyverno CLI over the sample pods and Poolers in
`tests/admission/cases.yaml`, and fails unless both refuse exactly what the table says. The
signature check, and the Poolers' `pg_hba`-only rule (an update by a service account), can't run
there: the rehearsal checks the first for real, and `tests/test_admission_policies.py` checks the
second's expression. In staging, `policies report` should show the same failures under both names.
To change a check, change it in both files and add a case to the table.

## Stop paying for it

[`shutdown.sh`](shutdown.sh) stops the bill. It works on both regions, and asks you to type a
confirmation before changing anything.

| Command | What it does | What still bills |
|---|---|---|
| `deploy/aws/shutdown.sh status` | Lists what's running in each region (nodes, NAT gateways, load balancers, disks, RDS, Valkey), CloudFront and WAF, and a rough monthly cost. Changes nothing. After a destroy it says `staging is not deployed (destroyed or never applied)` and lists anything still left behind. | – |
| `deploy/aws/shutdown.sh pause` | <ul><li>Deletes the load balancers.</li><li>Scales the node groups to 0.</li><li>Stops the RDS stores.</li></ul> Bring it back with `shutdown.sh resume`, then the staging workflow (about 10 minutes). | **About $225/month** (plus about $19 for the Valkey caches). AWS can't stop EKS control planes, NAT gateways or ElastiCache. RDS **starts itself again after 7 days**: pause again then, or destroy. CloudFront stays (about $0 idle; it answers `502` until the next deploy) and so does WAF (about $10). |
| `deploy/aws/shutdown.sh destroy [--keep-backups]` | <ol><li>Deletes what Kubernetes created in AWS: load balancers, database disks.</li><li>Runs `terraform destroy` on both regions. It disables the CloudFront distribution, waits, then deletes it and its WAF: about 15 minutes of the run.</li><li>Checks for anything left behind that still bills: running EC2 instances of either cluster (by `eks:cluster-name`, `kubernetes.io/cluster/<name>` or the `cp-staging-*` node security group), the node groups' `eks-*` Auto Scaling groups, EKS clusters and node groups, NAT gateways not yet deleted, load balancers, unattached cluster disks, Elastic IPs, RDS instances and CloudFront. Each is printed with the command that removes it, and the destroy fails until none is left.</li></ol> Recreate with `terraform apply` and the staging workflow (about 30 minutes). After `--keep-backups`, first adopt the kept buckets: `terraform import module.primary.aws_s3_bucket.engine_backups cp-staging-use1-engine-backups-<account>` and the same for `module.recovery` with `use2`; otherwise the apply stops with BucketAlreadyExists. Within 7 days of the destroy, the credentials secret must be restored or deleted for good first ([Tear down](#tear-down)). | **About $0–5/month:** the Terraform state bucket, its lock table, the CI role and the account's CloudTrail trail with its logs (`terraform/bootstrap`). With `--keep-backups`, also the engine backup buckets. |

- **Order:** run `destroy` from the same machine and Terraform setup you ran `apply` with. Set
  `TF_VAR_FILE` if you used a var file.
- **This machine:** the EC2 instance you run it from keeps billing until you stop it in the EC2
  console. A stopped instance costs only its disk.

## Operate it

| | |
|---|---|
| Console and API | The HTTPS address (`deploy/aws/deploy.sh url`; see [HTTPS](#https)), or `deploy/aws/deploy.sh proxy` (the region that writes), then http://localhost:8080/console. The operator token is `CP_ADMIN_TOKEN` in the `cp-staging/control-plane` secret. |
| Live demo | [`docs/demo-script.md`](../../docs/demo-script.md): what to show and say, step by step. `deploy.sh demo` runs the guided tour, pausing before each chapter for the presenter to narrate; it never prints the operator token. `deploy.sh tokens` shows the last tour's console tokens again. `deploy.sh console-service install` keeps the console reachable on the machine's port 8080 (a systemd service). |
| Availability and drills | `deploy/aws/deploy.sh report`. The workflow also writes it to the run summary daily. |
| Canary | A CronJob runs `k8s/canary.py` every 5 minutes. It signs up, creates a project, connects, deletes it and offboards the tenant. `kubectl get jobs -n cp` shows failures. |
| Alerts | Prometheus and Alertmanager run in each region (`cp-monitoring`); see [`../monitoring`](../monitoring/README.md). Every alert links its runbook in [`docs/runbooks`](../../docs/runbooks/README.md). To send alerts to Slack or a webhook (PagerDuty, Opsgenie), add the repository secrets `ALERT_SLACK_WEBHOOK_URL` or `ALERT_WEBHOOK_URL`. |
| The control plane's store | `deploy/aws/deploy.sh sql primary` (psql inside an API pod, with its credentials) |
| Recovery drills | Console → Platform → Run, or `POST /v1/platform/drills`. Each runs in its own process. |
| Restore drill | Weekly by itself; `deploy/aws/deploy.sh restore-drill [primary\|recovery] [--store]` by hand. See [Restore drills](#restore-drills). |
| Rotate a secret | Change it in Secrets Manager, then `deploy/aws/deploy.sh rotate`. See [Secrets](#secrets). |
| Strata's sample datasets | `deploy/aws/deploy.sh datasets [--image <tag>]` builds the shared catalog (NYC taxi 2024, TPC-H and TPC-DS at scale 1, as Iceberg tables in the `datasets` bucket from `terraform/staging/datasets.tf`). It builds once in the region that writes, with the write role, then mirrors the current snapshot read-only onto each region's volume, with the read role. It takes about 30 minutes the first time. A repeat run skips datasets that are up to date. See [docs/strata.md](../../docs/strata.md#sample-datasets-and-getting-started). |
| Strata's GitHub integration | In each region, create a secret `cp-github` in namespace `cp` with `CP_GITHUB_APP_ID`, `CP_GITHUB_APP_SLUG`, `CP_GITHUB_CLIENT_ID`, and the secrets `CP_GITHUB_CLIENT_SECRET`, `CP_GITHUB_APP_PRIVATE_KEY` (the App's `.pem`) and `CP_GITHUB_WEBHOOK_SECRET`: `kubectl -n cp create secret generic cp-github --from-literal=CP_GITHUB_APP_ID=… --from-file=CP_GITHUB_APP_PRIVATE_KEY=app.pem …`. The next deploy carries them into `cp-secrets` (the private key with `\n` escapes). Never commit real values. Creating the App and its permissions: [docs/strata.md](../../docs/strata.md#github-integration). |
| Strata's Vercel integration | In each region, create a secret `cp-vercel` in namespace `cp` with `CP_VERCEL_CLIENT_ID`, `CP_VERCEL_INTEGRATION_SLUG` and the secret `CP_VERCEL_CLIENT_SECRET` (from Vercel's Integrations Console): `kubectl -n cp create secret generic cp-vercel --from-literal=CP_VERCEL_CLIENT_ID=… --from-literal=CP_VERCEL_INTEGRATION_SLUG=… --from-literal=CP_VERCEL_CLIENT_SECRET=…`. The next deploy carries them into `cp-secrets`. Never commit real values. Without them nothing about Vercel shows. `CP_PUBLIC_URL` should be set: it is the URL linked Vercel projects get. Creating the integration (Redirect URL, webhook URL and events, scopes): [docs/strata.md](../../docs/strata.md#vercel). |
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

### Change a node group's instance type

Terraform replaces the group: it creates the new nodes first, then drains and deletes the old ones.
That needs room for both groups at once within the account's on-demand vCPU limit (16 per region by
default; the operator EC2 instance counts against it too). Three `m7i.large` nodes use 6 vCPUs,
three `m7i.xlarge` 12, so a swap between them doesn't fit under 16. Without a quota increase:

1. Shrink the old group first: `aws eks update-nodegroup-config --scaling-config
   minSize=1,maxSize=6,desiredSize=1` on it. Some pods wait as `Pending` until step 2.
2. If the drain stalls (nodes stay `SchedulingDisabled`), the engine's disruption budget is the
   cause: it never lets the primary go. Set `kubectl -n cp patch cluster engine --type merge -p
   '{"spec":{"enablePDB":false}}'` in that region; the instances keep their disks.
3. `terraform plan`, then apply. Then turn the budget back on (`"enablePDB":true`).

Do this in the recovery region first; in the writer region the drain moves the live database.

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
deploy/aws/deploy.sh rotate     # both regions: cp-secrets synced now, the pods restarted
```

The pods read the token at start, hence the restart. (With `enable_external_secrets = false`,
`rotate` rewrites `cp-secrets` from Secrets Manager itself; a deploy of each region does the same.) The old token stops working once every pod
has restarted. Get the new one with
`kubectl --context cp-primary -n cp get secret cp-secrets -o jsonpath='{.data.CP_ADMIN_TOKEN}' | base64 -d`.

### Tear down

Run `terraform destroy` in `staging` (or `shutdown.sh destroy`), then in `bootstrap` if you're done
with the account. `deletion_protection = false` by default (staging is disposable), so the stores,
buckets and images are deleted along with everything else. With GuardDuty on, first remove what it
made outside Terraform ([Turn GuardDuty on](#turn-guardduty-on)), or the VPCs can't be deleted.

**The credentials secret waits 7 days.** `cp-staging/control-plane` (and `cp-staging/mail-ses-smtp`
and `cp-staging/mail-dkim`, when mail was on) is deleted with a 7-day recovery window, so a destroy
can't lose every credential at once. Until the window ends its name is taken, and an apply fails
with "You can't create this secret because a secret with this name is already scheduled for
deletion". To create staging again within 7 days, choose one, on purpose:

- **Keep the old values** (a destroy by mistake, or you need the old platform key): restore the
  secret and let Terraform adopt it. The apply then writes the new credentials as a new version;
  the old ones stay readable as `AWSPREVIOUS` (`aws secretsmanager get-secret-value --version-stage AWSPREVIOUS`).

  ```bash
  aws secretsmanager restore-secret --region us-east-1 --secret-id cp-staging/control-plane
  terraform import -var deployer_role_arn=<deployer_role_arn> aws_secretsmanager_secret.control_plane \
    "$(aws secretsmanager describe-secret --region us-east-1 --secret-id cp-staging/control-plane --query ARN --output text)"
  ```

- **Start fresh:** delete it for good. Nothing can bring it back afterwards.

  ```bash
  aws secretsmanager delete-secret --region us-east-1 --secret-id cp-staging/control-plane --force-delete-without-recovery
  ```

Do the same for `cp-staging/mail-ses-smtp` and `cp-staging/mail-dkim` if mail was on (they import
as `'aws_secretsmanager_secret.mail_ses_smtp[0]'` and `'aws_secretsmanager_secret.mail_dkim[0]'`).
`shutdown.sh destroy` prints both choices at the end. After 7 days the names are free and a plain
apply works.

`terraform destroy` in `bootstrap` deletes the trail and the CloudTrail bucket's policy, then stops
at the bucket while it holds logs (it has no `force_destroy`). Empty it yourself, or let the
lifecycle rule do it, then destroy again.

## Files

| | |
|---|---|
| `terraform/bootstrap` | State bucket, GitHub OIDC provider, deploy role, the account's CloudTrail trail with its bucket and key (`cloudtrail.tf`) |
| `terraform/modules/region` | One region: VPC, EKS, EFS, KMS, engine backup bucket and role, RDS store, the Valkey for shared limits (`valkey.tf`), the External Secrets Operator's role (`external_secrets.tf`), the restore drill's (`restore_drill.tf`) and Kyverno's (`kyverno.tf`), VPC flow logs with their bucket and the logs key (`flow_logs.tf`), GuardDuty, off by default (`guardduty.tf`) |
| `terraform/staging` | The pair: both regions, peering, credentials, ECR, the deploy config in SSM, the sample datasets bucket and its roles (`datasets.tf`), the API pods' role for Strata's AWS integration (`aws_integration.tf`), CloudFront, WAF and your own domain's certificate and DNS (`cloudfront.tf`), Amazon SES and email DNS (`mail.tf`), whether the Postgres endpoint is on (`pg_endpoint.tf`), whether Strata Cache is on (`strata_cache.tf`), whether each region has a Valkey (`valkey.tf`), the External Secrets Operator (`external_secrets.tf`), restore drills (`restore_drill.tf`), and the uptime check with its alarm and email (`uptime.tf`) |
| `deploy.sh` | Deploy a region, rehearse on kind, verify, report, proxy, wipe every project, rotate secrets, run a restore drill, set up and run the isolation canary, check the sandbox workers, check every staging flow with NetworkPolicies enforced (`netpol-check`), check the EFS and metadata-service hardening between its phases (`efs-imds-check`) |
| `netpol_check.py`, `k8s/netpol_probe.py` | `deploy.sh netpol-check`: its judgements over kubectl's and the AWS CLI's output, and the probes it runs in pods ([Turning on NetworkPolicy enforcement](#turning-on-networkpolicy-enforcement)) |
| `efs_imds.py` | The EFS volumes' mount options (`deploy.sh` adds them to existing volumes) and `deploy.sh efs-imds-check`'s judgements; its probe is `k8s/netpol_probe.py imds` ([EFS and the metadata service](#efs-and-the-metadata-service)) |
| `node_swap.py` | `deploy.sh node-swap`'s judgements: which nodes are old and new, whether the new ones are ready in every zone, the drain order and the engine's switchover target ([EFS and the metadata service](#efs-and-the-metadata-service), phase 2) |
| `phase2_plan.py` | `deploy.sh phase2`'s check that each Terraform plan of phase 2 is exactly what that step should change, before it is applied |
| `external_secrets.py` | The External Secrets Operator's `SecretStore` and `ExternalSecret` for each region and role (`deploy.sh` renders them) |
| `mail.py` | Outbound email: the mail server for each mode (Mailpit, or Postfix to SES or direct), its Service and NetworkPolicy, the control plane's SMTP settings, and `mail check`'s DNS checks (`deploy.sh mail` renders them) |
| `cache.py` | Strata Cache: `valkey.conf` with the platform users' password hashes, the TLS proxy's Service (a Network Load Balancer on staging) and its address (`deploy.sh strata_cache` renders them; off on staging unless `enable_strata_cache`) |
| `pg_endpoint.py` | The Postgres endpoint's poolers, load balancer annotations and NetworkPolicy (`deploy.sh` renders them; off unless `enable_pg_endpoint`; the read pooler only with `enable_pg_read_pooler` or `CP_PG_READ_POOLER=on`) |
| `pg_read_check.py` | `deploy.sh pg-read-check`: the read pooler checked in the cluster (type ro, parity with the transaction pooler, a throwaway login end to end); [Read pooler](#read-pooler) |
| `edge.py` | The public edge: the load balancer's annotations (CloudFront only, with the secret header), the public address, and pointing CloudFront's origin at the writer's load balancer |
| `engine_purge.py` | `wipe-projects --purge-engine-backups`: one region's engine archive emptied of everything older than a fresh base backup |
| `values-staging*.yaml`, `values-rehearsal.yaml` | Chart values for staging, its standby, and the CI rehearsal |
| `policies/`, `policies.py` | The admission policies (Kyverno's values and the ClusterPolicies, and the External Secrets Operator's resource requests they require) and their renderer and report ([Admission policies](#admission-policies)) |
| `../monitoring/cnpg-queries.yaml` | The metrics queries every CloudNativePG cluster's exporter runs, in place of the chart's (none in a tenant's database; [CloudNativePG upgrades](#cloudnativepg-upgrades)) |
| `../ci/cnpg-upgrade-from.env`, `../ci/cnpg_upgrade_probe.py` | The operator upgrade rehearsal's starting pins (what staging ran before) and its data probe (`.github/workflows/cnpg-upgrade.yml`) |
| `k8s/` | Tour Job, canary, the isolation canary's CronJob, the restore drill (`restore_drill.py` and its CronJob), the test tenant's Vault, the sample datasets' build and sync Jobs, the rehearsal's Valkey and shared volume, gVisor's RuntimeClass and installer (`gvisor.yaml`, `gvisor-check.yaml`), the sandbox workers' check (`sandbox_check.py`), and Strata Cache (`cache.yaml`: the customers' Valkey, its exporter and TLS proxy) |
