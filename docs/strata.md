# Strata: a developer backend built on the control plane

Strata is a product a customer of the control plane could build: a website and dashboard where
developers sign up, create organizations and projects, and get a Postgres database with a REST
API, user auth and file storage. It uses only the control plane's public interfaces (tenants,
projects, the Mercury engine and the secret store), so it doubles as an end-to-end check of them.

| | Where |
|---|---|
| Website | `/` |
| Dashboard | `/dashboard` (sign up, organizations, projects, engines, analytics, AI agents, table editor, SQL editor, terminal, Teradata SQL, auth, storage, functions, cache, API docs, logs, reports, alerts, operations) |
| Account API | `/strata/v1` |
| Each project's API | `/p/<project id>/rest/v1`, `/auth/v1`, `/storage/v1`, `/cache/v1` |
| Code | [`control_plane/strata/`](../control_plane/strata) |
| Tests | [`tests/test_strata.py`](../tests/test_strata.py), [`test_strata_mfa.py`](../tests/test_strata_mfa.py) and [`test_strata_email_verify.py`](../tests/test_strata_email_verify.py) (two-factor sign-in and email confirmation), [`test_strata_password_reset.py`](../tests/test_strata_password_reset.py) (resetting a forgotten password), [`test_strata_obs.py`](../tests/test_strata_obs.py) (observability), [`test_datasets.py`](../tests/test_datasets.py) (sample datasets), [`test_strata_ec_teradata.py`](../tests/test_strata_ec_teradata.py) (Elastic Compute on Teradata, with a fake driver), [`test_strata_teradata_emcp.py`](../tests/test_strata_teradata_emcp.py) (Teradata Enterprise MCP, with a fake server), [`test_strata_github.py`](../tests/test_strata_github.py) (GitHub integration, with a fake GitHub), [`test_strata_terminal.py`](../tests/test_strata_terminal.py) (the terminal), [`test_strata_aws.py`](../tests/test_strata_aws.py) (AWS integration, with botocore's Stubber), [`test_strata_functions.py`](../tests/test_strata_functions.py) (Functions on AWS Lambda, with botocore's Stubber), [`test_strata_iam.py`](../tests/test_strata_iam.py) and [`test_iam_policy_engine.py`](../tests/test_iam_policy_engine.py) (AWS IAM: sign-in and policies), [`test_strata_inactivity_pause.py`](../tests/test_strata_inactivity_pause.py) (inactive Free projects are paused), [`test_strata_cache.py`](../tests/test_strata_cache.py) (Strata Cache, against a real Valkey with `CP_TEST_CACHE_URL`) |

## The journey

1. **Sign up.** The form takes an email and a password and sends a confirmation link, which
   expires in 10 minutes and works once. Without a mail relay (`CP_SMTP_HOST`), the
   link isn't sent. With `CP_STRATA_SHOW_LINKS=1` (demos only), the page shows it instead.
2. **Confirm.** The link opens a page that asks for the password you signed up with; then the
   address is confirmed and you are signed in. (The link proves you own the mailbox, the password
   that you are the person who signed up: see [Two-factor sign-in and email](#two-factor-sign-in-and-email).)
3. **Create an organization.** Each organization is a control-plane **tenant**, on the Free or Pro
   (pay-as-you-go) plan. The control plane's own onboarding creates it, with the account as
   owner. The optional "who is it for" questions are kept with the membership.
4. **Create a project.** The dashboard calls `POST /v1/projects` with a one-hour token for that
   organization (`POST /strata/v1/orgs/{id}/token`). The control plane provisions the project's
   Postgres: service, database, `main` branch and read-write endpoint.
5. **Build.** In the dashboard:
   - **Table editor:** create tables, with row-level security on by default; browse, add, edit
     and delete rows.
   - **SQL editor:** run any SQL as the project's owner. A Postgres error comes back with its
     message and SQLSTATE (`details.pg_code`); a missing table or view (42P01, "relation does not
     exist") is a 400 with code `undefined_table`, not a 404, as from the terminal's `sql`. A
     script runs in one transaction; a statement Postgres won't run in one (`VACUUM`,
     `CREATE INDEX CONCURRENTLY`...) runs outside it when it is the whole script, with the same
     role and limits, and is refused with that explanation when other statements come with it.
   - **Authentication:** list, add and delete the app's end users.
   - **Storage:** buckets and files.
   - **API docs:** generated from the project's own tables.
   - **Logs, reports, alerts and operations:** see Observability below.
   - **Settings:** rotate keys, pause or delete the project, or restore one paused for inactivity
     ([Inactive Free projects](#inactive-free-projects)).

## Plans and limits

An organization's plan sets its limits (`control_plane/plans.py`): **Free** has 2 projects, a hard
compute cap and restricted egress until the address is confirmed; **Pro** (pay as you go) and
Committed are paid. Each Free organization has its own allowance, so the number of them is capped:

- **One account may create at most 4 Free organizations** (`CP_MAX_FREE_ORGS_PER_ACCOUNT`, default
  4; 0 = no cap). One more is refused with 403, code `limit_reached`, "this account already has 4
  Free organizations (the limit is 4)", next step "Delete an unused Free organization, or upgrade
  one to a paid plan." (`details`: `used`, `limit`, `limit_name: free_organizations`). The
  new-organization form shows that message, and warns before you submit when you're at the limit
  (`GET /strata/v1/me` returns `free_organizations: {used, limit}`).
- **What counts:** Free organizations the account *created* that still exist. Pro and Committed
  ones don't count and aren't capped. An organization offboarded (deleted) stops counting. One
  upgraded to a paid plan stops counting at once; one moved back to Free counts again, so that move
  (a platform administrator's `PATCH /v1/tenants/{id}` with `plan: free`) is refused while the
  account that created it already has 4.
- **Counted by creator, not owner:** making someone else the owner and leaving frees no slot, and
  being made an owner of someone else's organization (an invitation) costs nothing. Otherwise one
  account could make Free organizations without end and pass each to a throwaway account.
- **Every self-serve path is capped:** the console (`POST /strata/v1/orgs`, counted per account);
  the control plane's `POST /v1/signup` and a first Git sign-in, which have no account and are
  counted per address (lower case). The console's organizations are attributed to the account's
  address too, so `/v1/signup` with that address can't add four more. The reverse doesn't apply:
  sign-ups by address (unconfirmed when made) never count against a console account, so a stranger
  can't use up someone's allowance.
- **Exempt:** a platform administrator's contracted onboarding (`POST /v1/tenants`), which isn't
  attributed to anyone. Joining an organization by invitation and transferring a project between
  organizations create no organization.
- **Accounts already over the cap** (organizations made before it) keep them all; they just can't
  create another Free one until they are under it.
- **Two at once:** a creation holds a lock on its creator (a Postgres advisory lock, until the new
  organization is committed), so two requests at a count of 3 can't both pass.

Code: `limits.check_free_orgs` and `check_free_org_downgrade`; tests: `tests/test_free_org_cap.py`.

## How a project's API works

**Keys.** Each project has a signing secret, held in the regional secret store by reference. Its
two API keys are JWTs signed with it:
- `anon` is safe to ship in a web page or app.
- `service_role` is a server's key: it bypasses row-level security. The dashboard uses it, and
  only an organization editor can reveal it (`GET /strata/v1/projects/{id}/api`, audited).

Rotating the keys (`POST /strata/v1/projects/{id}/api:rotate`) replaces the secret, so the old
keys stop working at once, on every API server (each request checks the keys' generation). Every
signed-in user's access token stops working too.

**Moving a project to another organization** (a transfer between tenants, PRJ-07) rotates the
keys the same way, along with the database passwords, so nothing the old organization held still
works: deploy the new keys, and the project's **end users sign in again**. The project's data,
tables, dashboards, notebooks, functions' code, pipelines (paused), dbt set-up, terminal scripts
and end-user sign-in settings move with it. What was the old organization's does not: its links
to AWS, GitHub, Vercel, Teradata, Enterprise MCP, Fivetran and dbt Cloud, its OpenTelemetry
export, the Postgres endpoint's logins and allow-list, its people's assistant conversations and
memories and terminal history, its agent tokens, and its operations, logs, usage and alerts
(which stay in the old organization's history). Reconnect what you need under your own accounts.
The full list is `TRANSFER_RULES` in `control_plane/transfers.py`.

**Who a request runs as.** Requests reach the project's Postgres as its read-write endpoint login,
then switch role:

| Caller | Database role | Row-level security |
|---|---|---|
| `service_role` key | the database owner | doesn't apply (the owner owns the tables) |
| `anon` key | `<owner>_anon` | applies |
| `anon` key + a user's access token | `<owner>_authenticated` | applies; `auth.uid()` is the user |

New tables in `public` are readable and writable by `anon` and `authenticated`. Policies are
what protect them, which is why the table editor turns row-level security on by default and
warns about tables without it. Inside a policy:
- `auth.uid()` is the signed-in user's ID;
- `auth.role()` is `anon` or `authenticated`;
- `auth.jwt()` is all of the claims.

The claims are the platform's: they are set before the role switches, and `anon` and
`authenticated` can't call `set_config` in the project's database (nor can the read-only tools'
role), so no SQL a user reaches can change them, or the role. A function of yours that calls
`set_config` (to pass a value to a trigger, say) fails for them: make it `SECURITY DEFINER` (it
then runs as the owner), or keep the value in a table. The SQL editor, the `service_role` key and
your own connection strings (the owner, read-only endpoints, Pipelines and dbt logins) keep it.

**SQL someone else writes stays in its role.** Read-only agents' and the assistant's `execute_sql`,
a viewer's notebook cells, dashboard widgets, Pipelines' and Fivetran's readers and the Database
page's reads run as `readonly`; an app user's MCP `execute_sql` runs as `authenticated`. They
connect through `<owner>_readonly_login` and `<owner>_authenticated_login`: logins that are members
of that one role and of nothing else, so no `SET ROLE`, `RESET ROLE`, `DO` block or function of
yours can switch them to the owner (a `SET ROLE` there is refused: "permission denied to set
role"). Strata makes and manages them (their passwords are never shown), and the Database page
lists them as members of those roles. The SQL they're sent is one query: `SELECT`, `WITH`,
`EXPLAIN` (not `EXPLAIN ANALYZE`), `TABLE`, `VALUES` or `SHOW`, with no `INSERT`, `UPDATE`,
`DELETE`, `MERGE` or `INTO` in it (a data-modifying `WITH`, `SELECT ... INTO`, `FOR UPDATE`) and
no `set_config`; anything else is refused before it runs (the assistant then asks you to approve
it, and it runs as the owner if you do). Your REST API's requests still run on the endpoint
login, which switches roles itself: a function of yours that `anon` or `authenticated` can call
through `/rest/v1/rpc` shouldn't run `SET ROLE` or SQL it is given.

```sql
create table notes (id bigint generated by default as identity primary key,
                    body text, owner uuid not null default auth.uid());
alter table notes enable row level security;
create policy "own notes" on notes for all using (owner = auth.uid()) with check (owner = auth.uid());
```

**REST** (`/rest/v1/<table>`):
- **Reads:** `GET` with `select=a,b`, filters (`col=eq.1`, `neq`, `gt`, `gte`, `lt`, `lte`, `like`,
  `ilike`, `is.null`, `in.(1,2)` (quote a value with a comma in it: `in.("a,b",c)`), `not.`),
  `order=col.desc`, `limit`, `offset`, and `Prefer: count=exact` for a `Content-Range` total.
  `HEAD` answers the same headers without the rows (supabase-js's `{count: 'exact', head: true}`).
- **Inserts:** `POST`, with an object or an array. Add `Prefer: resolution=merge-duplicates` to
  upsert, or `return=representation` to get the rows back. With `Prefer: missing=default`, a key
  a row leaves out gets the column's default rather than null.
- **Updates and deletes:** `PATCH` and `DELETE` need a filter.
- With `return=representation`, `select=a,b` picks the columns written rows come back with.
- **One object:** `Accept: application/vnd.pgrst.object+json` (supabase-js's `.single()`) answers
  the row itself, for reads and writes; with no row or several, `406` with code `PGRST116` (a
  write is then undone).
- **Functions:** `POST /rest/v1/rpc/<fn>` calls a function in `public` with named arguments
  (a JSON array for an array parameter; any JSON value for a `json` or `jsonb` one).
- **Errors** under `/p/<project>` carry `message`, `code` (Postgres's SQLSTATE for a database
  error), `details` and `hint` at the top level, as supabase-js reads them, besides the usual
  `error` object.
- **Schema:** `GET /rest/v1/` lists the tables and functions.

**Auth** (`/auth/v1`):
- `POST /signup`. With the project's "Confirm email" on, it answers `{"session": null, ...}` and
  emails a link; see [End users: confirmation emails and MFA](#end-users-confirmation-emails-and-mfa).
- `GET|POST /verify` (the emailed link) and `POST /resend`.
- `POST /token?grant_type=password` and `grant_type=refresh_token`. A refresh token works once.
- `GET /user` and `POST /logout` (signs the user out everywhere: every refresh token, and every
  access token issued before it, even in the same second).
- `PUT /user` (supabase-js's `auth.updateUser()`) with `data` (merged into `user_metadata`),
  `password` (every other session of the user ends; a user with a second factor needs an aal2
  session, and a single sign-on user can't have one) or `phone` (see
  [phone sign-in](#end-users-passkeys-phone-sign-in-and-enterprise-sso)). The email address can't
  be changed. The answer is the user, or with `phone` the code's.
- `GET|POST /factors`, `POST /factors/<id>/challenge`, `POST /factors/<id>/verify` and
  `DELETE /factors/<id>`: TOTP second factors.
- With the service key: `GET`, `POST` and `DELETE` on `/admin/users`.

Users live in the project's own `auth.users`, with scrypt-hashed passwords. Access tokens last an
hour.

**Storage** (`/storage/v1`):
- **Buckets:** `/bucket`.
- **Files:** `/object/<bucket>/<path>` (upload, download, delete), `DELETE /object/<bucket>` with
  `{"prefixes": [names]}` (several at once) and `/object/list/<bucket>`. An upload is the file's
  bytes, or a `multipart/form-data` form with the file (what storage-js sends from a browser);
  `PUT`, or `x-upsert: true`, replaces a file. A list's `prefix` is a folder: names come back
  relative to it, and each subfolder is one entry with `id` null.
- **Public buckets:** `/object/public/<bucket>/<path>` serves files without a key.

File metadata lives in `storage.objects`, under row-level security (with no policies, only the
service key can upload). Bytes are kept on the platform's data volume. Each file can be up to
50 MB, and each project's storage is capped by its plan: 1 GB on Free, 100 GB on Pro. The cap
counts the bytes Strata stored for the project, not the `size` column of `storage.objects` (which
the owner can edit): a file whose row you delete in SQL still counts until you delete it through the
API with the service key (`DELETE /storage/v1/object/<bucket>/<path>` removes the file even when its
row is gone).

**What the control plane still does underneath:**
- **Scale to zero:** an idle Free project's database suspends. The next API request resumes it,
  answering `503` with `Retry-After` while it wakes, and the dashboard retries. (A Free project
  with no activity for 10 days is *paused* instead, and doesn't wake: see
  [Inactive Free projects](#inactive-free-projects).)
- **Customer-managed keys:** while a tenant's key is unavailable, no data is served (CMP-02).
- **Recovery:** organizations, accounts, sessions and key references are ordinary control-plane
  rows, so they replicate to the recovery region and move with a failover.

## Database: branches, backups, point-in-time restore, analytics, engines

These pages put the control plane's own features in the dashboard. Each one calls `/v1` with the
organization's token, and each long action shows its operation live: the steps, the current
step, the timeline (`/v1/operations/{id}/events`), and Retry from a failed step.

- **Branches:**
  - **What a branch is:** a copy of `main` or another branch (a Mercury branch, made with
    `CREATE DATABASE ... TEMPLATE`), with its own read-write endpoint, and optionally an expiry.
  - **In the SQL editor:** a branch picker sends `?branch=<name>` to `/p/<project>/pg/v1/query`
    and `/tables`. On a branch other than main, the editor shows which branch it is on.
  - **Limits:** REST, auth and storage serve `main` only.
  - **Read-only endpoints** (an endpoint with `"mode": "read_only"`) read every schema of their
    branch, but the `auth` and `storage` tables only as the AI tools' read-only role does: no
    password hashes, refresh tokens, one-time or SAML codes, or OAuth secrets (`auth.users` gives
    `id`, `email`, the metadata and the sign-in times). Existing read-only endpoints get the same on
    the controller's next start.
- **Backups:**
  - **Taking one:** back up any branch now. Automatic backups follow the plan.
  - **Restoring:** a backup restores into a new branch, or overwrites a branch after a typed
    confirmation (DAT-03). Download gives a `pg_dump` file.
- **Point-in-time restore (Pro):** pick a moment in the plan's recovery window. A new branch is
  made as the source was then, from the newest backup before that time plus the change journal
  (DAT-02).
  - **Where the window starts:** an in-place restore (overwrite), an unseal or a plan change starts
    the branch's history again (`journaling_since` in the recovery window). Moments before that
    are refused with an error that names it, and only backups taken since then serve as a base.
  - **Schema changes:** a statement that changes the schema is replayed as the client sent it
    (the whole string, DO block or CALL), once; the row changes that same statement made come
    from running it again and aren't applied twice. Row changes of other statements are applied
    from the journal. A string that also ends its transaction part-way (`...; COMMIT; ...`) is
    replayed whole, even the part after the restore point.
  - **Sequences:** never go back. Each continues after the furthest of where it stands in the
    base backup, where the source's sequence of the same name stands when the restore runs, and
    the highest value its column holds. A sequence is therefore at least where it was at the
    chosen moment and may be further along (a gap, never a reused number). A sequence set back by
    hand (`setval`, `ALTER SEQUENCE ... RESTART`) is not set back in the restored branch, and a
    cycling sequence only moves past the highest value in its column.
  - **Partitioned tables:** each partition is journaled as a table of its own.
- **Analytics (DuckDB):**
  - **Sessions:** enable the analytics engine and start a session, a control-plane resource that
    is metered, parked when idle and expired.
  - **Data:** import tables from Postgres (main or a branch), then run DuckDB SQL
    (`/strata/v1/projects/{id}/analytics/{session}/import`, `/query`, `/tables`). An import copies
    at most **1,000,000 rows**; a table with more is cut there, and the answer says so
    (`"truncated": true, "row_cap": 1000000`). Columns keep their Postgres types (numbers, booleans,
    dates and times, UUIDs; everything else, JSON and arrays included, comes in as text), and an
    empty string stays distinct from NULL. NaN and Infinity in a result come back as the text
    `"NaN"`, `"Infinity"` and `"-Infinity"` (JSON has no such numbers).
  - **Isolation:** each query runs in its own process with external access off and locked (no
    files, ATTACH, COPY TO, extensions or URLs). The only files it can read are the read-only
    sample datasets (next section). Limits: 512 MB of memory, 2 threads, 60 s of CPU and 30 s of
    wall-clock time. With sandbox workers, that process runs in a pod of its own, optionally
    under gVisor ("Sandbox workers" below).
- **Engines:**
  - **Catalog:** every engine the plan includes, with its dependencies and limits.
  - **Enabling:** enabling an engine starts its dependencies first, as one durable workflow;
    Vector, for example, starts EC first. Vector search and Elastic Compute (on Teradata) are real:
    see below.
  - **Disabling:** it shows what would be lost, and is refused while another engine depends on
    the engine.
  - **Built in:** the platform's generic **Data API (REST)**, **Storage** and **Application Auth**
    cards read **Built in — always on**, with what each powers and no Enable or Disable: Strata's
    REST, Storage and Auth are part of every project. (The API is unchanged:
    `GET /v1/projects/{id}/services` lists them as for any tenant.)
- **Header:** a suspended project shows **Database sleeping** ("Wakes on the next request"), with
  **· Analytics active** when an analytics session is running. A project paused for inactivity
  shows **Paused (inactive)** instead (see the next section).

## Sandbox workers

Customer code runs in a process the control plane starts: an analytics runner (DuckDB) for every
query, import, dashboard or notebook read and compaction, and dbt for every transformation run.
Those processes carry their own protections, the same in every mode: rlimits (memory, CPU,
file size, open files), DuckDB with external access off and locked and `allowed_paths` naming
exactly the dataset files a query uses, statements vetted before any tenant SQL runs, and dbt's
confinement (an environment built from nothing, a socket bridge as its only database address,
user namespaces where the runtime allows them; [dbt.md](dbt.md)). Where that process runs is
the deployment's choice:

| | Without workers (`CP_SANDBOX_URL` unset) | Sandbox workers (`sandbox.enabled`) | Sandbox workers under gVisor (`sandbox.runtimeClassName: gvisor`) |
|---|---|---|---|
| Runs in | the API pod (analytics) or the controller pod (dbt) | `cp-control-plane-sandbox` pods (analytics), `cp-control-plane-sandbox-dbt` pods (dbt) | the same pods, in a gVisor sandbox |
| A process that escapes its protections reaches | the control plane's secrets (master key, store URL, operator token), its service account and its network | analytics: that worker's token and the workers' metrics token, the analytics sessions and the datasets (read-only), no network; dbt: the dbt workers' token and the metrics token, no tenant data, DNS and the engine's port | the same, through gVisor's own kernel (the Sentry), not the node's |
| Startup / query time | baseline | baseline, plus one HTTP request | about 2x (below) |

**Two kinds of worker** (`CP_SANDBOX_KIND`; TM-SANDBOX-11). dbt never runs where tenants' data
is: the **analytics workers** mount the sessions and datasets, run no dbt and may reach nothing on
the network (not even DNS); the **dbt workers** mount no data volume at all, run no analytics job,
take jobs from the controller only and may reach only DNS and the engine's Postgres port. A worker
that can see analytics sessions refuses dbt in process mode (no user namespaces: nothing would hide
them). On a dbt worker in process mode one run at a time; the worker is its processes' child
subreaper, so whatever a run leaves behind (a process that left its process group with `setsid()`
included) is killed when the run ends and before the next starts. In namespace mode dbt is locked
in a nested user + mount namespace with no capabilities (TM-SANDBOX-10).

**How the work gets there.** `python -m control_plane sandbox-worker` serves plain HTTP on port
8090 (the analytics workers to the API and the controller, the dbt workers to the controller only:
NetworkPolicies), one job per connection, each with `Authorization: Bearer <token>`: a
48-character secret the chart makes once and keeps (`<release>-control-plane-sandbox`, keys
`token` and `dbt-token`, or `sandbox.existingSecret`), compared in constant time; anything else is
a 401. The worker reads its token from a file only (`CP_SANDBOX_TOKEN_FILE`) and refuses to start
with `CP_SANDBOX_TOKEN` in its environment (TM-SANDBOX-16). No TLS on that hop: accepted while
NetworkPolicies are enforced, mTLS is the follow-up (TM-SANDBOX-17). `POST /v1/analytics` runs one runner job (`query`, `read`, `import` or
`compact`) on a session file and answers with its exit code and output; `POST /v1/dbt` takes the
checked project (a tar.gz the worker unpacks again with the same caps), the commands and the
run's database role, and streams the log and each command's results back as NDJSON, with a
heartbeat; closing the connection stops the run and kills its process groups. `GET /healthz`
(the readiness probe) says the kind, the runtime (`runc` or `gvisor`), the slots and dbt's
isolation mode; `GET /metrics` (the workers' own metrics token, the sandbox Secret's
`metrics-token`, never the API's: TM-SANDBOX-15) exports `cp_sandbox_jobs_total{kind,result}`,
`cp_sandbox_job_seconds_total`, `cp_sandbox_busy_slots`, `cp_sandbox_slots` and
`cp_sandbox_info{runtime,dbt_isolation,kind}`; Prometheus scrapes it (job `cp-sandbox`).

**What a worker checks.** A session reference is `<tenant>/<session>.duckdb` (both IDs checked)
under its own analytics folder; an import's CSV is named after that session; every dataset file
must be under its datasets folder; the limits are bounded. Locking (one process per session
file), the plan's size cap and compaction after a stopped query stay in the API, so both paths
answer alike: a runner killed for memory, CPU or time gets the same message as before.

**Files.** The analytics workers mount two sub-paths of the control plane's data volume:
`analytics` (read-write, the session files) and `datasets` (read-only, the sample datasets'
mirror). Nothing else on it (backups, sealed data, storage objects); the dbt workers mount none of
it. Scratch space is bounded (TM-SANDBOX-12): `/tmp` has a `sizeLimit` (`sandbox.tmpSizeLimit`,
`sandbox.dbt.tmpSizeLimit`), each worker an ephemeral-storage limit, and a dbt run's directory is
stopped past 2 GB or 200,000 files. The volume must be ReadWriteMany: EFS on
AWS staging; in the kind rehearsal a directory every node shares
(`deploy/aws/k8s/rehearsal-shared-volume.yaml`). The chart refuses `sandbox.enabled` without
`persistence.enabled`.

**The switch.** With `CP_SANDBOX_URL` set (the chart sets it, and `CP_SANDBOX_TOKEN`, on the API
and the controller when `sandbox.enabled`; and `CP_SANDBOX_DBT_URL` / `CP_SANDBOX_DBT_TOKEN` on the
controller), runners and dbt runs go to the workers, never back to a local process: a worker that
can't be reached is a retryable 503 (`retry_after: 5`), and one whose slots are all busy for 10 s
is the same "at capacity" answer as before. Unset, everything runs locally, as it always did.

**Capacity and fair shares.** An analytics worker fills its memory limit with runners at 768 MB
each beside its own 512 MB (the default 3Gi limit: 3 runners); a dbt worker runs
`sandbox.dbt.slots` runs at once (1; one in process mode whatever it says). One tenant holds at
most half of a worker's analytics slots (`sandbox.tenantSlots`, `CP_SANDBOX_TENANT_SLOTS`) and at
most `CP_SANDBOX_TENANT_RUNNERS` (2) remote runners across the API pods (shared limits, Valkey);
past that its query is refused retryably, saying it is over its share (scope `analytics.tenant`).
A dbt run that finds every dbt slot busy waits, up to its own timeout, instead of failing, and one
tenant has at most `CP_SANDBOX_TENANT_DBT_RUNS` (1) runs on the workers at once (TM-SANDBOX-13,
TM-SANDBOX-14). Staging runs 2 analytics workers (250m CPU and 1Gi requested each) and 2 dbt
workers (100m and 768Mi); the API's own limit stays 2Gi.

**Network.** Everything the workers may not reach (the node's metadata service, the API, Valkey,
the Kubernetes API) is NetworkPolicy, which EKS enforces only with the VPC CNI's policy agent
(TM-SANDBOX-19). `deploy.sh` warns loudly when it isn't on, and `deploy.sh sandbox-check` proves
from inside each kind of worker that those addresses don't answer (and that the engine does from a
dbt worker), failing otherwise. Also set the nodes' IMDS hop limit to 1
(`http_put_response_hop_limit = 1` in the node group's launch template: deploy/aws/README.md,
"Sandbox workers and gVisor"), so that a pod can't reach the metadata service even without the
policies. The dbt workers' DNS (kube-dns recursion) remains an exfiltration channel: accepted
(TM-SANDBOX-18).

**gVisor.** `sandbox.runtimeClassName: gvisor` runs the workers under gVisor's `runsc` (the
systrap platform, directfs, a memory-backed root overlay), installed on the nodes by a DaemonSet
without Terraform changes (`deploy/aws/k8s/gvisor.yaml`; deploy/aws/README.md, "Sandbox workers
and gVisor"). Measured on a synthetic 41-million-row NYC taxi table (one runner, 2 threads,
median of 5 after a warm-up; nested virtualization, so EC2 should do better):

| Query | runc | gVisor | |
|---|---|---|---|
| `SELECT 1` (a runner's start) | 0.115 s | 0.217 s | 1.9x |
| `count(*)` | 0.185 s | 0.398 s | 2.2x |
| group by payment type | 0.343 s | 0.729 s | 2.1x |
| trips per hour by borough (a join) | 0.653 s | 1.391 s | 2.1x |
| top 100 by distance (a sort) | 0.348 s | 0.933 s | 2.7x |

Within the 30 s limit either way. Under gVisor, dbt's user namespaces work (gVisor doesn't apply
the pod's seccomp profile to the sandboxed process, and its own kernel offers them), so dbt runs
in namespace mode there; under runc, Kubernetes' RuntimeDefault seccomp refuses them and dbt
runs in process mode, inside the worker pod.

**Turning it off.** `sandbox.enabled: false` and deploy again: the API and controller lose
`CP_SANDBOX_URL` and run everything locally; nothing is stored on the workers. A dbt run in
flight when a worker stops fails as interrupted (start it again).

## Inactive Free projects

A project in an organization on the **Free** plan that nobody uses for **10 days** is paused, after
a warning email at **7 days**. A paused project can be restored from the dashboard for **a year**;
after that it can no longer be restored, but the data it had can still be downloaded. **Pro**
(pay-as-you-go) organizations are never paused. Code: [`control_plane/strata/inactivity.py`](../control_plane/strata/inactivity.py);
tests: [`tests/test_strata_inactivity_pause.py`](../tests/test_strata_inactivity_pause.py).

This is not scale to zero. A sleeping database (scale to zero, or **Pause project** in Settings)
wakes on the next request by itself. A project **paused for inactivity** doesn't: every request is
refused until someone restores it.

**What counts as activity** (something a person or their app did):
- data-plane requests with a key or token the project accepted: REST and RPC, auth, storage, the
  OAuth server, the MCP server, and the dashboard's SQL editor and table editor (`/pg/v1`), the
  assistant and analytics, with any role (`anon` included) but `unauthenticated`;
- direct Postgres connections: through the connection layer (`POST /v1/dataplane/connect`), the
  data-plane gateway, and the Postgres endpoint (PgBouncer sessions seen in `pg_stat_activity`);
- management calls on the project (`/v1/projects/{id}...` and `/strata/v1/projects/{id}...`) by a
  person, a service identity or an agent that change or run something (not `GET`) and succeed:
  a backup, a branch, a dashboard refresh, a notebook run, a Database page change, rotating keys;
- terminal commands.

**Not activity:** the platform's own work (scheduled dashboard refreshes, pipeline and dbt
schedules, automatic backups, health checks, the restore drill, canaries, controller passes);
looking (opening dashboard pages, `GET` requests, the banner); and requests refused before a
valid credential was accepted, so a flood of anonymous requests can't keep a project alive.

**How it is recorded.** Each project has an activity clock (`strata_project_activity`). A request
never waits for it: the API writes it after the response, at most once every 5 minutes per
project and API process (`CP_STRATA_ACTIVITY_WRITE_EVERY_S`), with a conditional `UPDATE` that
only moves it forward, so several pods agree. A project made before this feature (or never used)
starts from its creation time or the last connection its database saw.

**The timeline** (`CP_STRATA_INACTIVE_WARN_DAYS`, `CP_STRATA_INACTIVE_PAUSE_DAYS`,
`CP_STRATA_PAUSED_RESTORE_DAYS`, `CP_STRATA_PAUSED_REMINDER_DAYS`: 7, 10, 365 and 30 days):

| When | What happens |
|---|---|
| 7 days without activity | One email to the organization's owners and administrators: the project's name and ID, the organization, the date it will be paused, what pausing means, that using it keeps it active, and that Pro projects are never paused. The dashboard shows the same in a banner on every page of the project. Any activity withdraws the warning; a later quiet period warns again. |
| 10 days (and at least 3 days after the warning) | A `project.pause` operation, visible in Operations and audited (`project.pause`, `project.paused`): first a backup of every branch, kept with no expiry (kind `pause`); then the project's compute is suspended. Another email confirms the pause and names the restore deadline. |
| Paused | The data plane (REST, auth, storage, SQL, MCP), direct connections and the gateway answer `409` `project_paused`, "project paused: restore it from the dashboard", and nothing wakes it. Resuming it, creating resources, enabling engines and restoring backups into it are refused the same way. Scheduled dashboards, pipelines and dbt jobs don't run (dashboards and pipelines say "paused for inactivity"). |
| 30 days before the deadline | One reminder email. |
| 1 year after the pause | Restore is refused (`409` `restore_window_ended`). A `project.drop_paused_data` operation drops the project's databases to free their storage; only the pre-pause backup is kept, and the owners and administrators are told by email. |

**Restoring.** **Restore project** (the banner, the paused page or Settings), or
`POST /strata/v1/projects/{id}:restore`, starts a `project.restore` operation: the compute comes
back (admitted against the plan's allowance, like any resume) and the activity clock starts again.
Who may restore: anyone who may resume a project, i.e. editors: **owners, administrators and
developers**; read-only members can't (`403`). IAM: `strata:ResumeProject`. While it is paused,
the project's pages that need the database show the paused page instead; Settings, Backups, Logs,
Reports, Alerts and Operations still work.

**Downloading.** The backups taken before the pause are listed in `auto_pause.backups` and on the
paused page; **Download** uses the ordinary backup download
(`GET /v1/projects/{id}/backups/{backup}/download`, editors, audited `backup.download`): a
`pg_dump` file you can restore into any Postgres. It includes the database only, not Storage's
files, which are kept with the project until it is deleted. The backups follow the plan's
retention again after a restore, or once the project is deleted.

**Pro.** Projects of a Pro organization are never warned or paused. Upgrading while warned
withdraws the warning; upgrading while paused lets the project be restored with no deadline (as
long as its databases haven't been dropped yet).

**Other actions on a paused project.** Deleting it works as usual. Moving it (to another workspace,
or another organization: an offer, or accepting one) is refused while it is paused for inactivity,
with "restore it first". Settings' **Pause project** is unchanged: that is scale to zero, and the
badge reads **Database sleeping**; a project paused for inactivity reads **Paused (inactive)**,
**Restoring**, or **Paused · can't be restored**.

**API.**
- `GET /v1/projects/{id}` carries `auto_pause`: `eligible`, `state` (`active`, `warned`, `pausing`,
  `paused`, `restoring`, `expired`), `last_activity_at`, `last_activity_source`, `warn_at`,
  `warned_at`, `pause_at`, `paused_at`, `restore_until` (none on Pro), `restorable`, `backups`,
  `operation_id`, and the thresholds. A suspended project's `suspension` says
  `"paused_for_inactivity": true` and `"resumes_on_next_connection": false`.
- `GET /strata/v1/projects/{id}/inactivity`: the same, with the notices sent (kind, time, number of
  recipients, subject; and their text in show-links mode). Reading it isn't activity.
- `POST /strata/v1/projects/{id}:restore`: `202` with the operation; `200` with the same operation
  while one runs; `409` when the project isn't paused for inactivity, or its window has ended.

**Emails** go through the configured relay (`CP_SMTP_HOST`; Mailpit captures them on staging),
one message per recipient, plain text, with a link to the project built only from
`CP_PUBLIC_URL`. They never carry keys, tokens or passwords. Strata has no per-person email
preferences: these are service notices, like the security notices, and go to owners and
administrators with a confirmed address.

## Database management

The **Database** page in a project's sidebar manages the schema of the project's Postgres (its
`main` branch) without writing SQL, like Supabase's. A second sidebar groups its pages (on a phone
it folds into a **Database:** menu button):

| Group | Page | What it is for |
|---|---|---|
| Database management | **Schema Visualizer** | A diagram of a schema's tables: columns, types, primary keys (PK), foreign keys (FK, drawn as lines) and `*` for NOT NULL. Drag tables to arrange them (remembered in this browser), scroll or use **+ / −** to zoom, drag the background to pan, **Auto layout** to start again. Click a table to open it in the Table editor. |
| | **Tables** | The Table editor you already know (link). |
| | **Functions** | Every function with its arguments, return type, language and volatility; **SECURITY DEFINER** ones are flagged. View the definition, create or edit one with a form, delete. |
| | **Triggers** | Triggers per table (when they fire, for which events, which function, on or off). Create one, switch it off and on, delete. |
| | **Enumerated Types** | `CREATE TYPE ... AS ENUM` types with their values. Create, add a value (at a position), rename a value, delete (refused while a column uses it). |
| | **Extensions** | What Postgres offers here. Enable or disable the extensions on Strata's allow-list; they go into the `extensions` schema. |
| | **Indexes** | Every index with its size, how often it was used, and **unused**, **duplicate** and **invalid** flags, plus the advisor's suggestions with a **Create** button. |
| | **Publications** | Which tables' changes logical replication streams out (Pipelines use them). |
| Access control | **Policies** | Row-level security per table: on or off, its policies, and the security advisor's warnings. Write policies from templates. |
| | **Roles** | The roles your API runs as, and custom roles for role-based policies. |
| Configuration | **Settings** | Statement timeouts, work memory, the database's size, connections and version, and how to connect. |
| Platform | **Pipelines** | Shows "Coming soon" until Pipelines is available. |
| | **Backups** | The Backups page (link). |
| | **Migrations** | Every schema change Strata applied, from any source. |

### Your first five minutes

1. **See your schema.** Open **Database**. The Schema Visualizer shows `public`; pick another
   schema at the top. Platform schemas (`auth`, `storage`, `strata`, `extensions`) are shown
   read-only.
2. **Protect a table.** Open **Policies**. The advisor lists tables with row-level security off.
   Click **Enable RLS** on one: from then on, the anon key and signed-in users see no rows until a
   policy allows them (the service key always can).
3. **Add a policy from a template.** Click **New policy**, pick a template, and save:
   - *Users can only reach their own rows*: `(select auth.uid()) = user_id`, for signed-in users,
     on every command. The table needs a `uuid` column such as `user_id default auth.uid()`.
   - *Signed-in users can read* and *Everyone can read, including anon*: `true` for SELECT.
   - *Require two-factor sign-in (aal2) for changes*: a **restrictive** policy
     `auth.aal() = 'aal2'`, which must pass in addition to the others.
   - *An OAuth app needs a scope to read*: `auth.has_scope('<table>:read')`, when your project's
     OAuth server is set up.
4. **Speed up a lookup.** Open **Indexes**. Under **Suggestions**, click **Create** next to
   "Foreign key without an index". The index is built `CONCURRENTLY`, so your app keeps reading
   and writing while it builds.
5. **Check what changed.** Open **Migrations**: each change is there, with who made it and its SQL.

Every form has **Preview SQL**, which shows the exact statement before anything runs.

### Functions, safely

The form writes `CREATE [OR REPLACE] FUNCTION` from its fields: schema, name, arguments (name and
type), return type (`void`, a type, `setof <type>` or `trigger`), language (`sql` or `plpgsql`),
volatility, and the body. Functions in `public` can be called over REST at `/rest/v1/rpc/<name>`.
Saving **Edit** with other argument types, argument names or return type replaces the function:
the old one is dropped first, in the same migration, rather than left beside a new overload.

**SECURITY DEFINER** makes a function run with the database owner's rights, past row-level
security. Use it only when a function must do something its caller can't (for example, read one
column of a protected table), and check its arguments inside. When you tick it, the page asks for a
`search_path` (the schemas it may use without qualifying names; leave it empty to require
qualified names). Strata adds `pg_temp` last, so a temporary object can't impersonate a table, and
lets only signed-in users execute it unless you tick **Let anon call it too**.

### Indexes and `CREATE INDEX CONCURRENTLY`

A normal `CREATE INDEX` blocks writes to the table while it builds. **Build CONCURRENTLY** (on by
default) doesn't: reads and writes carry on. In exchange it waits for transactions already running
on the table to finish. Strata gives it 5 seconds of waiting and the usual 15-second statement
limit; if that's not enough, it stops, drops the unfinished index, and tells you to try again
when the table is quieter (or to build without CONCURRENTLY). If the unfinished index can't be
dropped right away (whatever blocked the build blocks that too), it is listed as **invalid**
(Postgres doesn't use it): delete it from the page. Deleting an index is also done concurrently.
On a partitioned table both are done without CONCURRENTLY (Postgres can't), so writes wait for them.

A **partial index** ("Only rows where") takes one expression on the table's columns, such as
`status = 'active'`; Postgres checks it before anything runs. `hnsw` and `ivfflat` appear when
vector search is on, for one `vector` column with the distance your queries use.

### Extensions

Strata offers trusted extensions that are safe on a shared server: `pg_trgm`, `pgcrypto`,
`citext`, `hstore`, `uuid-ossp`, `btree_gin`, `btree_gist`, `fuzzystrmatch`, `unaccent`, `ltree`,
`intarray`, `tablefunc`, `cube`, `seg`, `isn`, `tsm_system_rows`, `tsm_system_time`, `dict_int`.
They are installed into the `extensions` schema, so call them qualified:
`select extensions.similarity('strata', 'stratum')`, or for an index operator class,
`extensions.gin_trgm_ops`. **pgvector** is managed by the **Vector** engine (Engines page).
Extensions that reach the server's files, other databases or the network (`adminpack`,
`file_fdw`, `dblink`, `postgres_fdw`, untrusted languages...) are shown as not allowed.

### Roles and role-based policies

The roles your API runs as are listed with their attributes and memberships: `service_role` (the
database owner: the service key and the SQL editor), `anon`, `authenticated` and `readonly` (the
AI tools'). They are the platform's: their passwords and attributes are never shown or changed.
`readonly` and `authenticated` each have a member "login (read-only SQL)": the login other people's
SQL runs through, which can't become anything more.

A **custom role** is a named group for policies. Create `editors`, granted to `authenticated`;
then, in the SQL editor, give it table rights (`grant select on public.reports to ...`) and on
**Policies** write a policy *to* `editors`. A custom role can't sign in and has no attributes
(no SUPERUSER, BYPASSRLS, CREATEROLE...): Strata refuses them. Delete a role once no policy or
grant names it.

### Settings

| Setting | Default | Your plan's cap | What it does |
|---|---|---|---|
| Statement timeout for anon | 15 s | 15 s | Stops slow public queries early. |
| Statement timeout for authenticated | 15 s | 15 s | The same, for signed-in users. |
| Idle in transaction timeout | off | Free 60 s, Pay as you go 5 min, Committed 10 min | Ends sessions left open inside a transaction. |
| Default `work_mem` | server default | Free 16 MB, Pay as you go 64 MB, Committed 256 MB | Memory per sort or hash before it spills to disk. |

The API's own 20-second deadline always applies on top. The page also shows the Postgres version,
the database's size, open connections, the replication level, and the connection details (host,
port, database, user; never the password).

**Temporary files** (sorts, hashes and CTEs that don't fit in `work_mem` spill to disk) are limited
per session by plan: 1 GB on Free, 5 GB on Pay as you go, 10 GB on Committed (`temp_file_limit`). A
query that needs more fails with "temporary file size exceeds temp_file_limit"; add an index, filter
earlier or lower the rows a sort sees. The limit isn't yours to change: all projects share the
engine's disk.

**Your own sessions, locks and settings.** The engine is shared, so `pg_stat_activity`, `pg_locks`
(and the functions under them, such as `pg_stat_get_activity`, `pg_lock_status`, `txid_status`),
`pg_db_role_setting` and `pg_shdescription` aren't readable by your roles: they listed every
project's sessions and settings. Your database's own are in the `_cp_monitor` schema:

```sql
select pid, usename, application_name, state, query from _cp_monitor.pg_stat_activity;
select locktype, relation::regclass, mode, granted, pid from _cp_monitor.pg_locks;
select setrole::regrole, setconfig from _cp_monitor.pg_db_role_setting;
```

They have the same columns as the catalogs. Another role's sessions show without their query, as in
`pg_stat_activity`. GUI tools that read `pg_catalog.pg_stat_activity` (session monitors, "server
status" panels) get "permission denied"; psql's `\l+` and `\drds` too (`\l` works, and so does
`pg_dump`). `pg_database` stays readable: database names are opaque ids, and a connection limit you
set on your database (`ALTER DATABASE ... CONNECTION LIMIT`) is visible to other projects.

### Migrations: one history

**Migrations** lists every schema change Strata applied, newest first, merged from three records:

- the project's `strata.migrations` table: changes from these Database pages, AI agents' and the
  assistant's `apply_migration`, with the full SQL;
- the project's `strata.schema_migrations` table: files the GitHub integration applied, with their
  commit;
- the control plane's audit trail, which keeps each change's SQL SHA-256 and first 200 characters,
  and who made it. GitHub migrations (and `seed.sql`) applied to a pull request's preview branch
  aren't listed: they changed that branch, not `main`.

The two tables live in your database, so anyone with the service key could edit them; the audit
trail can't be edited. An entry whose SHA-256 is in the audit is marked **audited**; one that
isn't says **not in the audit trail** (made before auditing, or added to the table by hand).
Changes made with the SQL editor itself aren't recorded here: use these pages, `apply_migration`
or GitHub migrations for changes you want in the history.

### How it works

- **API:** `/strata/v1/projects/{id}/dbadmin/*` with the organization token (`strata/dbadmin/`).
  Viewers can read the structure; function bodies and the migration history need editor; every
  change needs editor and the production scope (an identity bound to another environment is
  refused).
- **Reads** run on the project's `main` database as the read-only tools' role, or as the owner in
  a READ ONLY transaction, under the SQL editor's statement timeout and 20-second deadline; each
  list is capped (300 tables in a diagram, 500 rows in a list) and says when it was cut.
- **Changes** are DDL that the server builds from validated names, choices and checked expressions,
  never SQL sent by the page. Each runs as the owner through the same path as `apply_migration`:
  one transaction inside a DO block (no `COMMIT` can sneak in), recorded in `strata.migrations`,
  and audited as `strata.dbadmin.<what>` with the SQL's SHA-256. `CREATE/DROP INDEX CONCURRENTLY`
  can't run in a transaction, so it runs alone with the same timeouts and is audited before and
  after. Custom roles and settings need the engine's administrator; those statements are built only
  from names Strata chose and validated numbers.
- **Platform objects** are refused: the schemas `auth`, `storage`, `strata`, `extensions`, `_cp_*`
  and `pg_*`; the platform's roles; point-in-time restore's `_cp_` triggers; publications named
  `_cp_*` or `strata_*` (Pipelines' own).
- **Pipelines** reuses `strata/dbadmin/publications.py` (`create_publication`, `set_publication`,
  `drop_publication`, `list_publications`).
- Threat-model rows **TM-DBADMIN-1..7** in [`threat-model.md`](threat-model.md); tests in
  `tests/test_strata_dbadmin.py`.

## Sample datasets and getting started

Every project can query a shared catalog of public datasets with no setup, and every new user
sees a gallery of example queries first.

### What's in the catalog

| Dataset | Tables | Size (approximate) | Source |
|---|---|---|---|
| `nyc_taxi` | `yellow_trips` (every NYC yellow-cab trip in 2024, about 41 million rows), `taxi_zones` (265 zones) | 0.7 GB | NYC TLC trip record data, downloaded by the build |
| `tpch` | The 8 TPC-H tables at scale factor 1 (`lineitem` 6 million rows, `orders` 1.5 million) | 0.3 GB | DuckDB's `tpch` extension (dbgen) |
| `tpcds` | The 24 TPC-DS tables at scale factor 1 (`store_sales` 2.9 million rows) | 0.4 GB | DuckDB's `tpcds` extension (dsdgen) |

Each table is an **Apache Iceberg** table in one bucket per environment
(`s3://cp-<env>-datasets-<account>/iceberg`, a SQL catalog at `iceberg/_catalog/catalog.db`), so any
Iceberg engine (Spark, Trino, Athena, DuckDB) can read it with read access to the bucket. The build
records `iceberg/manifest.json`: per table the snapshot id, metadata file, row count, bytes, columns
and the exact data files of the current snapshot. The dashboard lists what's installed
(`GET /strata/v1/projects/{id}/datasets`). Where the build used `--synthetic` (development
machines without DuckDB's extensions), the dashboard says the data is a small stand-in.

### Querying it

| Engine | How it reads the catalog |
|---|---|
| **DuckDB analytics sessions** | Directly. Name the tables `tpch.lineitem`, `tpcds.store_sales`, `nyc_taxi.yellow_trips`. They work in any session, and join with tables imported from Postgres. `create table mine as select * from tpch.customer` makes a copy of your own in the session. |
| **Postgres (your project's database)** | By copy. Analytics → **Copy a sample into Postgres** (`POST /strata/v1/projects/{id}/datasets/copy` with `{"table": "tpch.customer", "rows": 10000, "as_name": "customers"}`) copies up to **100,000 rows** of one table into a new table in your `public` schema. Row-level security is on, with no policies: only the owner and the `service_role` key can read it until you add one (`create policy "read" on public.customers for select using (true);`). An existing table is never replaced (409). |

Postgres can't read Iceberg here: there's no Iceberg foreign data wrapper in the engine image, and
giving tenant Postgres access to S3 would need credentials inside the database.

### The gallery

[`control_plane/strata/datasets.py`](../control_plane/strata/datasets.py) (`GALLERY`) holds the curated
queries, each with a title and a one-line explanation:
- **On the samples:** the busiest NYC pickup zones, average fare by hour, who tips and how much,
  trips per month, airport runs, TPC-H Q1 and Q6, top customers by revenue, revenue by region and
  year, TPC-DS store sales by state, best-selling categories, sales by channel, `SUMMARIZE`, and
  copying a sample into your session.
- **Postgres starters, on your own data, in order:** list my tables, create a table with
  row-level security, insert rows, select rows, see the policies.

Where it shows:
- **Analytics** shows the gallery first, above the session's tables. Open puts a query in the
  editor; Run also runs it. A new session's editor starts with the first query.
- **Before any session exists,** picking a query starts a session and runs the query when the
  session is ready.
- **A first-visit panel** explains what the sample data is. Dismissing it is remembered in the
  browser (`localStorage`, read and written in `try`/`catch`, so a browser that blocks storage
  just shows it again).
- **The SQL editor**, until it has been used, starts with the Postgres starters.
- **Overview** has a **Try it** card: one click runs a sample query in Analytics.

`tests/test_datasets.py` runs every gallery query against tiny datasets, so a query that stops
working fails the build.

### How it stays read-only (TM-SANDBOX-7)

- **The runner has no network, extensions or credentials.** Analytics runners never read S3.
  A trusted Job (`datasets sync`) copies the current snapshot to the region's shared volume
  (`/data/datasets`): data files mode 0444, the manifest last, atomically. The API pods hold no
  S3 credentials.
- **Exact files only.** For a query that names `tpch`, `tpcds` or `nyc_taxi`, the runner sets
  `allowed_paths` to exactly those datasets' data files, then turns external access off and locks
  the configuration. It mounts each dataset as an in-memory catalog of views over
  `system.main.read_parquet`, which a tenant macro can't shadow. Everything else stays
  unreachable: the manifest and Iceberg metadata, other prefixes, globs, `/etc`, other sessions,
  ATTACH of anything. `SET` and `RESET` are refused, because the configuration is locked.
- **No writes through the allowance.** DuckDB lets `COPY ... TO` write a path that
  `allowed_paths` names (with `USE_TMP_FILE false`). So COPY, EXPORT, ATTACH, DETACH, LOAD and
  INSTALL are refused before any tenant SQL runs, bare or inside `PREPARE` or `EXPLAIN`. The
  views refuse INSERT and DELETE. Tables a tenant creates in a dataset's catalog live only for
  that query.
- **Why not read S3 from DuckDB directly.** That was evaluated on DuckDB 2.0.1:
  - it needs `httpfs` and an S3 secret in the runner;
  - once one secret exists, a tenant can create their own, an S3 endpoint or HTTP proxy of their
    choosing, which turns the fixed allowed paths into requests to any host;
  - `allowed_directories` would also allow writes and ATTACH under the prefix.

  The local mirror has none of these problems, and queries don't wait on S3.

### Building and rebuilding

```bash
deploy/aws/deploy.sh datasets            # or: deploy/aws/deploy.sh datasets --image <tag>
```

1. **Build:** a Job in the region that writes runs `python -m control_plane datasets build
   --warehouse s3://…/iceberg` as the `datasets-builder` service account, the only identity with
   the write role.
2. **Mirror:** a `datasets sync` Job then runs in each region, with the read-only role.

The build is idempotent: a dataset that matches the manifest and whose tables are still at the
recorded snapshots is skipped, so a repeat run only mirrors. To regenerate, run the build with
`--force` (a new Iceberg snapshot per table). The mirror keeps the previous snapshot's files for
queries already running, and removes older ones.

Locally, or in tests:

```bash
python -m control_plane datasets build --warehouse file:///tmp/wh --scale 0.01 [--synthetic] \
    [--only tpch,tpcds,nyc_taxi] [--months 2024-01] [--nyc-source <dir in the TLC layout>]
python -m control_plane datasets sync --from file:///tmp/wh      # into <CP_DATA_DIR>/datasets
```

- **Dependencies:** `pip install '.[datasets]'` (pyiceberg and pyarrow, pinned). The image
  includes them, and installs DuckDB's `tpch` and `tpcds` extensions at build time.
- **Where sessions look:** `CP_STRATA_DATASETS_DIR` sets the mirror the API reads. The default is
  `<CP_DATA_DIR>/datasets`.
- **Without the extensions:** `--synthetic` makes small data with the benchmarks' table and column
  names, for machines without the extensions.

### Infrastructure and cost

[`deploy/aws/terraform/staging/datasets.tf`](../deploy/aws/terraform/staging/datasets.tf) creates
one bucket per environment, in the primary region:
- **The bucket:** versioned, SSE-KMS with a bucket key, public access blocked, ACLs off, TLS only,
  no lifecycle rules.
- **A read role** for `datasets-sync` (GetObject and a prefix-scoped ListBucket on `iceberg/`,
  KMS decrypt through S3), trusted by both clusters.
- **A write role** for `datasets-builder`.
- **The deploy config:** the bucket, warehouse and roles are under `datasets`.

The recovery region reads the bucket cross-region when it syncs; there's no S3 replica. Its
mirror is already on its volume when it takes over. If the primary region is lost for good, run
`deploy.sh datasets` to rebuild the catalog.

**Cost:** about $0.04 a month of S3 storage for 1.5 GB, plus about 1.5 GB of EFS per region
(about $0.45 each, a month). Each rebuild with `--force` adds a few cents in requests and transfer,
and keeps the replaced objects as noncurrent versions (another 1.5 GB). Delete those by hand if
you rebuild often. Queries cost what any analytics session costs.

## Vector search (pgvector)

Enabling **Vector search** on the Engines page installs [pgvector](https://github.com/pgvector/pgvector)
in the project's own Postgres, in every branch. It's one workflow: Elastic Compute first, then
Vector.
- **Store:** a `vector(n)` column holds an embedding. REST accepts it as a JSON array
  (`"embedding": [0.1, 0.2, ...]`) and returns it as a string.
- **Search:** `order by embedding <=> query limit k`. `<=>` is cosine distance, `<->` is L2 and
  `<#>` is negative inner product. Over REST, wrap the query in a function and call it with
  `POST /rest/v1/rpc/<fn>`.
- **Index:** `create index on t using hnsw (embedding vector_cosine_ops)`. An advisor flags vector
  columns without one.
- **Plan limit:** a column can have at most 1,536 dimensions on Free and 4,096 on Pro. A table
  change that declares more is refused. The limit is on columns: a `real[]` column cast to `vector`
  in a query (`embedding::vector`) isn't checked, and is limited only by pgvector's own maximum.
- **Branches, backups and restores** carry the extension and the data, because they are copies of
  the database.
- **Ownership:** pgvector's own functions aren't part of the project's REST API. The project's
  roles can't install, drop or reconfigure the extension or the limit; only the platform can.
- **Disabling** removes pgvector from every branch, and vector columns and their indexes with it.
  The Engines page says so before it asks for confirmation.

The SQL editor's **Vector search** snippet, also reached from **Try it in the SQL editor** on the
engine card, makes a small table, an HNSW index and a `match_documents` function you can call over
REST. It is safe to run again: it creates only what is missing and adds the sample rows once.
Real embeddings come from an embedding model; use its dimension count in `vector(n)`.

Without a real Postgres behind Mercury (the in-memory development mode), Vector search stays
simulated.

## Elastic Compute (Teradata)

Elastic Compute (EC) is the project's Teradata Database compute. A project owner attaches a
Teradata system to it, and the project can then run Teradata SQL from the dashboard, from AI
agents over the project's MCP server, and from the assistant. The tools and the syntax library
come from [tdsql-mcp](https://github.com/ksturgeon-td/tdsql-mcp) (MIT, by Kevin Sturgeon); the
library is vendored in [`control_plane/strata/teradata/syntax/`](../control_plane/strata/teradata/syntax)
with its [NOTICE](../control_plane/strata/teradata/syntax/NOTICE).

> **Two things called Elastic Compute.** In Strata, *Elastic Compute* is one of the project's
> engines (the card titled **Elastic Compute — Teradata** on the Engines page): Strata's way of
> running your SQL and AI tools on a Teradata Database you connect. Teradata now also uses the
> name *Elastic Compute* for its compute clusters (formerly Compute Engine). They are different
> things; this page always means Strata's engine unless it says "Teradata's Elastic Compute".

> **Teradata's new product names** (the Autonomous Knowledge Platform launch). Strata uses them:
> Teradata Database (formerly Advanced SQL Engine, Analytics Database, Database Engine 20, and the
> database of Teradata Vantage); Teradata Cloud (formerly VantageCloud Enterprise); In-Database
> Analytics (formerly ClearScape Analytics: the native functions and table operators, like
> `TD_XGBoost`); Teradata Fabric (formerly QueryGrid); Enterprise Data Protection (formerly Backup
> and Restore, BAR); Active Compute (formerly Enterprise Cluster); Elastic Compute (formerly Compute
> Engine); Admin Console (formerly Vantage Console); Teradata Factory (formerly VantageCore).
> *ClearScape Analytics Experience*, the free trial environments, and *VantageCloud Lake* weren't
> in the list of renames we have, so they keep their names here. The vendored syntax pages keep
> tdsql-mcp's wording ("Vantage", "QueryGrid"); the SQL is the same.

**Without a Teradata system,** EC is the compute allocation it always was: enabling it allocates,
charges once and is ready. Vector search runs on pgvector either way and never needs Teradata.

**Attaching a system** (Engines page, the Elastic Compute card, **Connect Teradata**; or
`PUT /strata/v1/projects/{id}/ec/teradata`, owners only):
- **Fields:** host, port (default 1025), user, password, default database, logon mechanism (`TD2`
  or `LDAP`), TLS mode (`sslmode`, default `PREFER`) and `encryptdata` (default on).
- **Checked first:** Strata signs in and runs `SELECT 1` before it saves anything, and says why
  when it can't (wrong password, unreachable host, refused address).
- **The password is write-only:** it is kept in the regional secret store by reference and never
  returned, logged or audited. A change without a password keeps the stored one, but only for the
  same host and port (and, through the Query Service, the same URL and TLS setting): a change of
  destination asks for the password again (422 "password is required (the destination changed)").
- **Enabling EC** with a system attached runs the same check as its readiness check: the operation
  fails with the reason if the system doesn't answer, and Retry runs it again. Enabling EC first and
  attaching later works too; the form offers **Check, save and enable** when EC is off.
- **Status:** `GET .../ec/teradata` (the connection, never its password), **Check now**
  (`POST .../ec/teradata:check`, editors), and **Remove connection** (`DELETE`, owners). Disabling EC
  keeps the connection; removing the connection doesn't touch the Teradata system.

**Running SQL:**
- **Dashboard:** the **Teradata SQL** page (starter query `SELECT * FROM DBC.DBCInfoV`), for editors.
  Queries are read-only unless **Allow changes** is ticked (`POST .../ec/teradata/query` with
  `"mode": "statement"`).
- **MCP and the assistant:** once EC is enabled, the project's MCP server lists
  `teradata_get_syntax_help` and the resources `teradata://syntax/{topic}`; once a system is
  attached, the other tools too. The assistant gets them all, but its statements wait for the
  person's approval (see the assistant, below).

| Tool | Read-only token | Read-write token | Assistant |
|---|---|---|---|
| `teradata_get_syntax_help` (no connection needed), `teradata_list_databases`, `teradata_list_tables`, `teradata_describe_table`, `teradata_explain_query` | yes | yes | yes |
| `teradata_execute_query`: one read-only statement, up to 200 rows | yes | yes | yes |
| `teradata_execute_statement`: one DDL/DML statement or `CALL`, committed, with any result sets | no | yes | after approval |

**Read-only** means: one statement; a `SELECT`, `SEL`, `WITH`, `HELP`, `SHOW` or `EXPLAIN` (with
`LOCKING ... FOR ACCESS` allowed in front); none of the writing keywords (`INSERT`, `DELETE`,
`MERGE`, `CREATE`, `CALL`, `EXEC`...), a table operator's `OUT TABLE`, or `WRITE_NOS`; and run with
auto-commit off and rolled back afterwards. Teradata has no read-only transaction, so for a strong
guarantee attach a user that has only `SELECT` rights.

**Limits:** results are capped like Postgres's (1,000 rows in the dashboard and 200 for a tool, 4 MB
in all, 64 KB a value, with `truncated` and `cells_truncated`), a 15 s logon timeout, a 30 s request
timeout that Teradata enforces and a 40 s deadline that cancels the request from Strata, and at most
2 queries at once per project (across the region's API replicas when Valkey is configured; 16 per API
process), beyond which a query is refused with 429.

**Logs:** every query is a log entry with service `strata-ec` (source **Elastic Compute** on the
Logs page): the tool, the caller (`dashboard`, `agent`, `assistant`), the status, the latency, the
row count, the SQL's SHA-256 and the SQL redacted (literals and numbers replaced by `?`, comments
dropped, at most 200 characters). Teradata's error text can quote the SQL, so errors are logged as
their code (`Teradata error 3706`). Statements are also audited (the SQL's hash and an excerpt).

**Security:** the host must resolve only to public addresses (private, loopback, link-local,
shared and metadata addresses are refused; `CP_ALLOW_PRIVATE_WEBHOOKS`, for local development,
allows private ones but never a cloud metadata address). Strata connects to the address it checked,
checks again on every connection, turns COP discovery off (no lookups of other names) and
certificate revocation fetches off (no requests to URLs a certificate names). See TM-EC-1 to TM-EC-6
in the [threat model](threat-model.md); the DNS-rebinding residual with `VERIFY-FULL` is listed
there.

**The driver** is `teradatasql`, pinned in `pyproject.toml`. It is imported only when a query runs,
so the control plane runs without it; the Engines page and the API then say the driver isn't
installed.

### Try it with a free Teradata system (ClearScape Analytics Experience)

Teradata's ClearScape Analytics Experience gives anyone a free, small Teradata Database environment.

1. **Get an environment.** Sign up at [clearscape.teradata.com](https://clearscape.teradata.com),
   then create an environment: give it a name, choose a password (it becomes the password of the
   environment's `demo_user`) and a region. Wait until it shows as running.
2. **Note its connection details.** The environment's page shows its **host** (a name ending in
   `clearscape.teradata.com`). The user is `demo_user`, and so is the default database.
3. **Connect it.** In Strata, open your project, then **Engines**. On the **Elastic Compute** card,
   choose **Connect Teradata**, and enter the host, port `1025`, user `demo_user`, the password from
   step 1 and database `demo_user`. Keep the TLS mode at `PREFER`. Choose **Check, save and enable
   Elastic Compute**. Strata signs in, runs `SELECT 1`, saves the connection and enables EC; follow
   the operation until it says ready.
4. **Run a query.** Open **Teradata SQL** and run the starter query, `SELECT * FROM DBC.DBCInfoV`. You
   see the system's version. Try the **Databases** and **Tables** snippets next.
5. **Use it from an agent.** On **AI agents**, create a token and connect your MCP client (the page
   shows the command). Ask it, for example: "List the tables in demo_user, then summarize one with
   Teradata's native functions." It calls `teradata_get_syntax_help` for the syntax and
   `teradata_execute_query` to run it.
6. **Check the logs.** **Logs**, source **Elastic Compute**, shows each query, redacted.

If a query later says it can't connect, the ClearScape environment has probably stopped (they stop
when idle): start it again on the ClearScape site, then choose **Check now** on the Engines page.
A wrong password shows Teradata's error 8017; correct it with **Change connection**.

### Teradata cloud: connect your ClearScape Analytics Experience account

Instead of copying a host and starting environments on the ClearScape site, you can let Strata
see your ClearScape Analytics Experience account. Strata then lists your environments, starts and
stops them, creates one when you ask, and attaches one to Elastic Compute in a click. What Strata
calls, and what Teradata documents about it, is in [teradata-apis.md](teradata-apis.md).

**What you need.** A ClearScape Analytics Experience account and its **API token**. Only a project
**owner** can connect the account; editors can list, start and stop environments; viewers only see
whether an account is connected.

1. **Get the API token.** Sign in at [clearscape.teradata.com](https://clearscape.teradata.com) and
   copy your API token from your account (Teradata links its API reference at
   `https://api.clearscape.teradata.com/api-docs/`). Treat it like a password: it controls every
   environment in your account.
2. **Connect it.** In Strata, open your project, then **Engines**. On the **Elastic Compute** card
   choose **Connect Teradata cloud**, paste the token and choose **Connect**. Strata checks it by
   listing your environments, then keeps it in the secret store; it is never shown again and works
   only for this project. Tick **auto-start** if you want a query to start a stopped environment by
   itself (you can change this later).
3. **Start an environment.** The **Teradata cloud environments** panel lists each environment with
   its state, region and host. Choose **Start** on a stopped one. Starting is an operation: you can
   follow it on the page or under **Operations**; it finishes when the environment is `RUNNING`
   (usually a few minutes). Pressing Start twice doesn't start it twice. No environment yet? Choose
   **Create environment**, give it a name, a region (`us-central` unless you know another) and a
   database password, and note the password: it becomes the password of `dbc` and `demo_user`. Strata
   creates environments only when you ask, and your account's limits apply.
4. **Use it.** On a running environment choose **Use this environment**. Enter user `demo_user`, the
   database password, and how to connect: **Native driver** (port 1025) or **Query Service (HTTPS
   REST)** (port 1443, nothing to install). Strata signs in with `SELECT 1` and attaches it; without
   Elastic Compute on, it enables it too.
5. **Run a query from the SQL page.** Open **Teradata SQL** and run `SELECT * FROM DBC.DBCInfoV`.
   If the environment has stopped since (ClearScape stops idle ones), the page says
   "the Teradata environment … is stopped: start it?" with a **Start** button; with auto-start on,
   the query starts it and waits up to 40 seconds instead (run it again if it is still starting).
6. **From the terminal.** Open **Terminal** and type:
   ```
   teradata env list
   teradata env start demo
   ops
   teradata env use demo --user demo_user          # keeps the saved password; add --query-service to use HTTPS
   teradata sql SELECT * FROM DBC.DBCInfoV
   teradata env stop demo
   ```
   The terminal never asks for a password: give it once on the Engines page.
7. **From Ask AI.** Choose **Ask AI** and ask, for example, "What version is my Teradata system, and
   which tables are in demo_user?" The assistant uses the same `teradata_*` tools (read-only; a change
   comes back for your approval). If the environment is stopped it tells you so: start it, then ask
   again.

**Query Service instead of the driver.** **Change connection** → **Connect with: Query Service** takes
any Query Service URL: `https://<host>:1443` and system `local` on ClearScape; for VantageCloud Lake,
`https://<site>.innovationlabs.teradata.com/api/tdrest` with the environment's name as the system and
**VantageCloud Lake access token and key** (organization ID, key name, PAT and the private key from
the Lake Console's Account settings: Strata signs a one-hour token per request). The server's
certificate is verified; if yours uses a private CA, paste its certificate, or — knowingly — choose
"encrypt, but don't verify". The same tools, limits and logs apply as with the driver.

**Disconnect** in the panel forgets the token; your environments, and an attached one, are
unaffected. VantageCloud Lake and Teradata Cloud (formerly VantageCloud Enterprise) have no
published API for listing or starting systems, so Strata doesn't start or stop those: connect them
by URL or host.

### Teradata Enterprise MCP

**What it is.** Teradata Enterprise MCP is Teradata's own MCP server: it gives AI agents Teradata's
tools (queries, table and DBA reports, data quality, In-Database Analytics, vector store and more),
with Teradata's authentication and role-based access control. Connected to a project's Elastic
Compute, Strata acts as its MCP client and offers its tools — named `tdmcp_<tool>` so they never
clash with Strata's own `teradata_*` tools — to your AI agents, the assistant and the terminal.
You can use it instead of, or next to, a driver or Query Service connection: the `teradata_*` tools
need one of those; the `tdmcp_*` tools need only Enterprise MCP.

**Which version you have.** The endpoints differ, so Strata asks:
- **4.0.0** — Enterprise MCP in **Teradata AI Studio 1.4**. Endpoints `/mcp`, `/<namespace>/mcp`
  and, for a saved connection, `/<connection_id>/mcp/`.
- **3.0.0** — **Teradata Enterprise MCP Software** and **Enterprise MCP on TMS**. Endpoints `/mcp`
  and `/mcp/<namespace>`; there are no connection-scoped endpoints.
- **Detect** asks the server (its MCP `serverInfo.version` on `/mcp`) and picks 4.0.0 or 3.0.0; if the
  server doesn't say 3.x or 4.x, choose yourself. If unsure, your Enterprise MCP administrator knows.

**Getting a token.** Enterprise MCP signs requests in with a bearer token (a JWT) that its
administrator or AI Studio gives you. Its RBAC decides what the token may do; Strata never sends
your Strata sign-in there, only this token. To create a public connection from Strata (below) you
may need a token with admin access: give it in **Admin token**, used once and not kept.

**Connecting** (owners only; Engines → the **Elastic Compute — Teradata** card → **Connect Enterprise
MCP**, or **Change connection** → **Connect with: Teradata Enterprise MCP**):
1. **Server address**: the https address of your Enterprise MCP server, like
   `https://mcp.example.com` (Strata adds `/mcp` and the rest; a pasted `/mcp` is taken off).
2. **Version**: 4.0.0, 3.0.0 or Detect.
3. **Access token**: pasted once; kept in the secret store and never shown again. Changing the
   server address needs the token again: Strata never sends a saved token somewhere new.
4. **Target system** (4.0.0):
   - **The server's own default** — the standard endpoint, optionally limited to a **namespace**.
   - **A connection saved in Enterprise MCP** — paste its **connection ID**. Requests then go to
     `/<connection_id>/mcp/`, bound to that system and its settings, with no database credentials
     passing through agents.
   - **Create a connection now** — enter a name, the Teradata Database host, the logon mechanism
     (`td2` or `ldap`), the user, the password and the allowed tool groups (like `teradata-base,
     teradata-dba`). Strata calls Enterprise MCP's `POST /connections`, tests it with
     `POST /connections/{id}/test`, and keeps only the connection's ID. **The password goes to
     Enterprise MCP once and Strata never stores it** — Enterprise MCP keeps it (in its own
     database), so change or rotate it in Enterprise MCP. If the test fails, the error names the
     connection Strata created so you can fix or delete it there, then connect with its ID.
5. **Also read-only** (optional): tools that only read but that the server doesn't mark read-only,
   by name or a prefix ending in `*` (like `qlty_*`).
6. **Offer to app users** (optional, off by default): your app's signed-in users with an OAuth MCP
   token (see the project's OAuth server) also get the **read-only** tools. They run with this
   project's Enterprise MCP token, not as the user, so leave it off unless that token only reaches
   what every user may see.
7. **Test and save.** Strata starts an MCP session, lists the tools, and saves only if that works.

**Choosing a namespace.** A namespace (a tool group, like `teradata-base`) limits the tools to one
functional group: fewer tools for the model to choose from, and nothing your agents don't need. With
a 4.0.0 connection, its **allowed tool groups** do the same, so Strata doesn't combine the two.
Progressive disclosure (`/mcp/progressive` on 3.0.0) isn't used: Strata lists the tools itself.

**Test connection** on the card starts a session, lists the tools and shows the server's version,
how many tools it offers and how many are read-only; **Tools** lists them with their mode. The list
is cached for a minute per project; **Tools** and `tdmcp tools --refresh` fetch it again.

**Which tools a caller gets.** A tool counts as **read-only** only if Enterprise MCP annotates it
`readOnlyHint: true`, or you listed it under **Also read-only**. Everything else changes things:

| Caller | Read-only tools | Other tools |
|---|---|---|
| Agent, read-only token | yes | not offered |
| Agent, read-write token | yes | yes |
| Assistant (Ask AI) | yes, at once | only after you approve the exact call |
| Dashboard and terminal (editors) | yes | only when asked explicitly (`--write`) |
| App users (OAuth MCP), when offered | yes | never |

Enterprise MCP's own RBAC applies on its side as well. Tool names, descriptions and results come from
the remote server and are treated as data: names are checked (ones that don't fit are skipped),
descriptions and input schemas are cleaned and cut, and results are capped (64 KB a text item, about
4 MB an answer) and handed to the assistant marked as the server's data.

**From Ask AI.** Ask, for example, "Using Enterprise MCP, which tables in demo_user are biggest?" The
assistant calls a read-only tool like `tdmcp_base_tableList` or `tdmcp_dba_tableSpace` at once; a
tool that changes things (say `tdmcp_sql_executeStatement`) shows up as a proposed change with its
exact arguments, and runs only when you approve it.

**From the terminal:**
```
tdmcp test                                             # server version, protocol, tool counts
tdmcp tools                                            # the tools, read or write
tdmcp call tdmcp_base_readQuery '{"sql": "SELECT * FROM DBC.DBCInfoV"}'
tdmcp call sql_executeStatement '{"sql": "DELETE FROM t WHERE id = 1"}' --write
tdmcp prompts
tdmcp prompt dba_systemVoice '{"question": "How busy are you?"}'
```
Arguments are one JSON object, in single quotes. The tdmcp_ prefix is optional. `--write` calls
are audited.

**From an MCP client through Strata.** Create an agent token on **AI agents** and connect your MCP
client to `https://<strata>/p/<project>/mcp` as for any Strata tools. With Elastic Compute on and
Enterprise MCP connected, `tools/list` includes the `tdmcp_*` tools (read-only ones only for a
read-only token), and `prompts/list` and `prompts/get` give the server's prompts as `tdmcp_*`. Your
MCP client never sees the Enterprise MCP token.

**Limits and logs.** At most 2 Enterprise MCP calls at once per project (across the region's replicas with Valkey; 16 per API process), a 20 s
timeout per request and 40 s per call, answers up to about 4 MB, and at most 500 Server-Sent Events
per answer. Each tool call is a log entry (source **Elastic Compute**, method `MCP`) with the tool,
the caller, the status and the arguments' SHA-256 (never the arguments). Agent calls are audited
(`mcp.tdmcp_<tool>`), as are dashboard and terminal writes (`ec.emcp.call`) and connecting
(`ec.emcp.attach`). See TM-EC-13 to TM-EC-19 in the [threat model](threat-model.md) and part (d) of
[teradata-apis.md](teradata-apis.md) for what Teradata documents and what Strata assumed.

## AI: the assistant, agents and the MCP server

**Assistant.** Every project page has an **Ask AI** drawer.
- **Model:** the one `CP_STRATA_ASSISTANT_MODEL` names (the server's default otherwise).
- **How it answers:** it looks before it answers, using read-only tools: tables, SQL in a
  read-only transaction, advisors and logs.
- **Changes wait for approval:** a migration (`apply_migration`), a SQL statement that writes
  (`execute_sql` whose READ ONLY transaction refused it, so nothing ran) or a Teradata statement
  pauses the conversation in *awaiting approval*, with the exact SQL shown. **Approve and run**
  runs exactly that (bound by its SHA-256), once, as the owner, and the assistant carries on from
  where it stopped; **Reject** tells it no. The decision can come days later (proposals expire
  after 14 days), from any device, and only from the person who asked. Every tool call is
  recorded under the API's tool_use id before it runs, so after a crash a call left running is
  reported to the model as interrupted and never re-run; an approved change runs at most once.
  `POST .../assistant/conversations/{id}/actions/{action_id}/decision` with
  `{"decision": "approve" | "reject", "input_sha256": ...}`. The assistant can still draft SQL
  for the person to run themselves (`propose_sql`).
- **API:** `POST /strata/v1/projects/{id}/assistant`, for editors.
- **Request settings:**
  - server-side refusal fallbacks are on;
  - effort is `medium`;
  - the fixed system prompt and tools are cached.
- **Conversations:** kept in the control plane, per person and project, so they resume on any
  device and after a deploy (the clock icon in the drawer lists them; each can be deleted).
  Every message is stored exactly as the API returned it, and the history is append-only.
  Long conversations don't end: server-side compaction summarizes them near the context
  window, and context editing clears old tool results first. API:
  `GET|POST /strata/v1/projects/{id}/assistant/conversations`,
  `GET|DELETE .../conversations/{conversation_id}`; a question names its `conversation_id`.
- **Rate limit:** 60 questions per project per hour (per region with Valkey, else per API process).
- **Set-up:** it needs an Anthropic API key. On staging: `deploy/aws/deploy.sh assistant-key`,
  which asks for it with input hidden. Without a key, the drawer says the assistant isn't set up.

### What the assistant remembers, and how to see or delete it

If you're new to this: the assistant doesn't learn from your data in the background, and nothing
it remembers is shared outside your project. It remembers four kinds of things. None of them is
handed to another organization: when a project is transferred to another organization, its
conversations, notes and summaries are deleted, and the new owner's assistant starts empty.

1. **Your conversations.** Each conversation you have in the **Ask AI** drawer is saved to your
   account, for this project only. Open the drawer and press the **clock** icon to see them; click
   one to carry on, or the bin icon to delete it. Nobody else on the project sees your
   conversations, and deleting one removes it everywhere. Conversations untouched for a year are
   deleted automatically.
2. **Notes it keeps (its "memory").** When you tell it something worth keeping ("our tables
   always use row-level security", "I prefer snake_case names"), it writes a short note. Notes
   live in two places:
   - **Shared with this project** (`/memories/project/`): everyone who edits the project gets the
     benefit, for example what each table is for, or a decision you made.
   - **Only you** (`/memories/me/`): your own preferences. Other people never see them, and they
     don't follow you to other projects or organizations.

   If the assistant wants to save a note right after reading your data (rows, logs, query
   results), or after you approved a change, it asks first: the note appears in the drawer with
   **Save it** and **Don't save**. That stops text hidden in your data from planting instructions
   in its memory.
3. **Changes it proposed.** A change waits in the conversation until you approve or reject it
   (see "Changes wait for approval" above).
4. **A short record of what happened.** About half an hour after a conversation goes quiet, the
   assistant writes down in a line or two what was created, changed or decided ("Created the
   todos table with row-level security"). Only you get these, and only on this project.

When you start a new conversation, the assistant begins with the notes and records that look
most relevant to your first question (it matches words and prefers recent ones), so you don't
have to repeat yourself. They are given to it as background, not as orders.

**See, edit or delete notes:** project **Settings → Assistant memory**. Each note shows where
it came from (saved by the assistant in a conversation, or edited by hand) and when. **Edit**
changes the text, **Delete** removes one, **Forget all of mine** removes your private ones,
**Clear all** removes the project's shared ones, and **Export** downloads everything the
assistant keeps for you on the project (notes, records and conversations) as JSON. The records
are under **From your conversations**: delete one, or **Forget these**. Deleting a conversation
deletes the records made from it.

**What it never keeps:** passwords, API keys, tokens or connection strings. A note that looks
like one is refused, whether the assistant or you wrote it; ask it to note *where* a secret is
kept instead.

**When things go away on their own:** a note nobody has read or changed for 180 days, and a
record older than 180 days, is deleted. Deleting the project deletes all of its notes and conversations; offboarding the
organization deletes everything the assistant kept in it.

**Under the hood** (for operators): notes are the memory tool (`memory_20250818`) backed by the
control plane's database (`strata_ai_memories`), not the project's. A path is parsed into a scope
and a file name, so it can't reach anything else; each scope holds at most 50 notes of 4,000
characters (60,000 in all). Identities bound to a non-production environment can't read them.
Records (`strata_ai_events`) come from one low-effort call per idle conversation, with structured
output and no tools, made by the controller; one replica stores them (a conditional update), and
a failed call is retried after an hour. Recall scores by keyword overlap and recency, computed
in the control plane: there's no embedding model or service, so pgvector isn't used. The recalled
context is a mid-conversation system message stored right after the first question, so every
request keeps the same cached prefix: tools, the frozen system prompt (cache breakpoint), then
the context, then the conversation.
API: `GET .../assistant/memory` (notes and records), `PUT|DELETE .../assistant/memory/{id}`,
`DELETE .../assistant/memory?scope=me|project`, `DELETE .../assistant/events[?event_id=]`,
`GET .../assistant/export`.

**AI agents and the MCP server.** Claude Code, Claude Desktop, Cursor or any MCP client
connects to a project's MCP server at `POST /p/<project>/mcp` (streamable HTTP, JSON responses)
with an agent token made on the project's **AI agents** page.
- **Identity:** each token is a control-plane agent principal (TEN-03) plus a delegation of
  the creating person's access, scoped to the project.
- **Stopping an agent:** each call checks the token, the delegation, and that the person can
  still edit the project. Revoking any of the three stops the agent's next call.
- **Audit:** every tool call is audited as the agent, on behalf of the person.

| Tool | Read-only token | Read-write token |
|---|---|---|
| `list_tables`, `get_advisors`, `get_logs`, `get_project_info`, `list_storage_buckets`, `generate_typescript_types`, `list_migrations` | yes | yes |
| `execute_sql`: one query (`SELECT`, `WITH`, `EXPLAIN`, `TABLE`, `VALUES`, `SHOW`), as a prepared statement in a READ ONLY transaction, as the read-only role through a login that can't switch to the owner, so `; COMMIT; ...` tails, `SET ROLE`, `DO` and writes fail | yes | yes |
| `apply_migration`: DDL and data changes in one transaction, recorded in `strata.migrations` | no | yes |

```
claude mcp add --transport http strata-myapp https://<host>/p/<project>/mcp \
  --header "Authorization: Bearer sat_..."
```

## Observability: logs, reports, alerts, operations

The dashboard's **Observability** pages read the control plane's own project logs (OBS-02),
metric series (OBS-03), alert rules and alerts (OBS-04) and operations, through `/v1` with the
organization's token. Anyone who can see the project reads them; editors and owners change alert
rules; organization owners manage delivery channels and act on alerts.

- **What is recorded:** every request to `/p/<project>/rest/v1`, `/auth/v1`, `/storage/v1`,
  `/pg/v1` and `/mcp`, and the dashboard's assistant and analytics calls. Each becomes a log entry
  (service `strata-<source>`) with the time, source (`rest`, `auth`, `storage`, `sql`, `mcp`,
  `assistant`, `analytics`), method, path, status, latency, role (`anon`, `authenticated`,
  `service_role`, `agent`, `dashboard` once the caller is authorized on the project, or
  `unauthenticated` when no valid key or token was sent, or the token is another organization's),
  the MCP tool, and on failure the error's message. Each Teradata query is an entry too (source
  `ec`), with its SQL redacted: see Elastic Compute above.
- **Wake waits:** a request that reaches a sleeping database (scale to zero) is answered 503 "the
  project's database is waking up" while it resumes, and the client retries. That answer is
  logged with the caller's real role (its key or token is checked before the wait), outcome
  `waking` and level `waking`, not as an error: it is counted in its own series, `strata.waking`,
  and never in `strata.requests`, so it moves neither the error rate, the alert rules on it, nor
  Reports. The Logs page shows it with a neutral **Waking** badge, and its Status filter has
  **Waiting for the database to wake** (`?level=waking`). A request that waited and then failed
  otherwise is logged as that failure.
- **Never recorded:** query strings, headers (so no API keys, JWTs or `Authorization`), request
  and response bodies (so no passwords or rows). Messages are redacted again like every other log.
- **Series:** `strata.requests` and `strata.<source>`, per project and minute: count, 5xx errors
  and a latency histogram (p50, p95, p99 within the published tolerance). 4xx answers are in the
  logs (level `warn`); 5xx are level `error`.
- **Cost to a request:** none it waits for. The request appends to a bounded in-memory buffer
  (10,000 entries; the oldest are dropped, and counted, when it is full). The buffer is written in
  one transaction by the controller's pass, the API process's flush loop, or after a response once
  it holds 200 entries or is 2 seconds old. A failed write is logged and dropped.
- **Retention:** the plan's log retention, for logs and series alike: 1 day on Free, 7 days on
  Pro.
- **Pages:**
  - **Logs:** the latest 200 entries, filtered by source, status class (or wake waits), text and
    time range (15 minutes to 7 days), with auto-refresh. A row opens its details.
  - **Reports:** requests per minute or hour, error rate, p50 and p95 latency, per source, over
    1 hour to 7 days (wake waits are left out, and their number shown beside the error rate); and
    each branch's database size and open connections, measured now
    (`GET /strata/v1/projects/{id}/database`). Chart axes have at most five ticks, never repeated,
    whole numbers for counts, and run to at least 1.
  - **Alerts:** rules on the error rate (%) or p95 latency (ms) over a window of 1 to 1,440
    minutes, request volume, database size (MB), and the control plane's other project metrics. A
    rule is evaluated on each controller pass, raises an alert when it starts breaching and
    resolves it when it recovers (auto-resolve: every alert the rule still has open, whichever
    breach raised it; History shows it Resolved, with the time, `resolved_at`). A rule reads
    **Firing** while any alert it raised is open (`open_alerts` in the rule listing), and stays
    so while the metric breaches even if its alert was resolved by hand; deleting a rule resolves
    its open alerts. Alerts are delivered to the organization's email and webhook
    channels (webhooks signed with HMAC-SHA256), Slack, Microsoft Teams, ServiceNow, Freshservice,
    Jira Service Management (below) and GitHub Issues (see GitHub integration), retried with backoff; the history shows each alert's
    events, deliveries and tickets, with Acknowledge and Resolve, and totals by state
    (`totals` in the alert listing). **Send a test** raises an alert of kind `test` (`"test":
    true`), severity info, delivered to that channel whatever its minimum severity, and resolved
    as soon as its delivery is done (delivered, failed or skipped): it never stays open, and the
    totals leave it out.
  - **Operations:** every operation in the project, newest first, filtered by state and type
    (`GET /v1/projects/{id}/operations?state=failed&type=backup.create`). Each opens to its steps
    and timeline, with Retry for a failed one and Cancel while one runs. What scale to zero does
    by itself (the platform pausing an idle database, or waking it for a request:
    `resource.suspend` and `resource.resume` it started) is hidden unless **Show automatic** is
    on, with a count of what is hidden (`?automatic=false` leaves them out and returns
    `automatic_hidden`; each item says whether it is `automatic`).

### Alerts: Slack, Teams and ticketing

Besides email and signed webhooks, an organization's owners can send alerts to **Slack**,
**Microsoft Teams**, **ServiceNow**, **Freshservice** and **Jira Service Management**. On the
Alerts page, under **Delivery**, pick the kind in **Send alerts to**, fill in its fields and **Add
channel**, then **Send a test**. Like every channel they belong to the organization, only its
owners add, list, test or remove them, and the organization's email must be confirmed first.

**What is sent.** Every kind carries the same content: the severity, the alert's title (the rule's
name, or the kind of platform alert) and what happened, the project, the current value against the
rule's threshold (metric rules), when it started, what to do, and a link to the project's Alerts
page (`CP_PUBLIC_URL/dashboard/org/<org>/project/<project>/alerts`; set `CP_PUBLIC_URL` or the link
is left out). When the alert resolves (the metric recovers, or someone presses Resolve), chat
channels get a "Resolved" message and tickets are resolved. Acknowledging or assigning an alert
adds a note to its tickets.

**Credentials are write-only.** The webhook URLs (a Slack or Teams webhook URL is itself the
secret), tokens, passwords and API keys go in the request's `secrets` and are kept encrypted in the
vault. Listings show only the non-secret settings (`config`), a masked target and
`credentials_stored: true`; they are never logged, audited or shown again. Removing the channel
deletes them. To change one, add the channel again and remove the old one.

**Only the vendor's own hosts.** Slack webhooks must be on `hooks.slack.com`, the Slack bot calls
`slack.com/api/chat.postMessage`, Teams URLs must be on `*.logic.azure.com`,
`*.environment.api.powerplatform.com` or `*.webhook.office.com`, and the ticketing instance must be
a single name under `service-now.com`, `freshservice.com` or `atlassian.net` (enter `acme`,
`acme.service-now.com` or its URL). Anything else is refused when the channel is added, and every
call still goes through the platform's outbound checks: https only, public addresses only, no
redirects.

**Delivery.** The same pipeline as email and webhooks: each alert's delivery to each channel is
retried with doubling backoff (8 attempts over about half an hour), and the alert's history shows every delivery's state,
attempts, last HTTP status and error. A failing integration never holds up rule evaluation or the
other channels. Each channel takes at most 30 messages a minute; the rest wait and go out in the
next minute. A resolution waits until the alert's first message or ticket has gone out.

#### Slack

Two ways to connect:

- **Incoming webhook** (simplest). At [api.slack.com/apps](https://api.slack.com/apps), create an
  app (or open yours), turn on **Incoming Webhooks**, **Add New Webhook to Workspace**, pick the
  channel, and copy the URL (`https://hooks.slack.com/services/T…/B…/…`). Each message goes to
  that channel; the resolution is a new message.
- **Bot token.** In the app's **OAuth & Permissions**, add the bot scope `chat:write`, install it
  to the workspace and copy the **Bot User OAuth Token** (`xoxb-…`). Invite the app to the channel
  (`/invite @your-app`) and give the channel's ID (`C…`, at the bottom of the channel's details).
  The resolution is posted in the alert's thread (and also to the channel).

Messages are Block Kit: a header (`[CRITICAL] <title>`, or `Resolved: <title>`), the summary, the
facts as fields, the action required, an **Open in Strata** button, and the alert's ID.

```
POST /v1/tenants/{org}/notification-channels
{"kind": "slack", "secrets": {"url": "https://hooks.slack.com/services/T…/B…/…"}}
{"kind": "slack_bot", "config": {"channel": "C0123456789"}, "secrets": {"token": "xoxb-…"}}
```

#### Microsoft Teams

In Teams, open the channel's **⋯ > Workflows** and choose **Post to a channel when a webhook
request is received** (Power Automate). Finish the flow and copy its URL (on
`….logic.azure.com` or `….environment.api.powerplatform.com`). A legacy **Incoming Webhook**
connector URL (`….webhook.office.com`) works too, while Microsoft still accepts them. The message is
an Adaptive Card (an attachment of type `application/vnd.microsoft.card.adaptive`, version 1.4):
the headline in the severity's colour, the summary, a fact set and an **Open in Strata** action.

```
{"kind": "teams", "secrets": {"url": "https://prod-00.westus.logic.azure.com:443/workflows/…"}}
```

#### ServiceNow

Create an integration user with the `itil` role (it creates and updates incidents), or an OAuth
client and access token. When an alert fires, the channel opens an incident with
`POST /api/now/table/incident` on `https://<instance>.service-now.com`: `short_description` is the
headline, `description` has every fact, `urgency` and `impact` are 1 for critical, 2 for warning and
3 for info, and `correlation_id` is `strata-<alert id>`. Acknowledging adds `work_notes`; resolving
sets `state` 6 (Resolved) with `close_code` (default `Solution provided`, configurable as
`close_code`) and `close_notes`. Optional: `assignment_group`, `caller_id`, `category`.

```
{"kind": "servicenow", "config": {"instance": "acme", "username": "strata.integration"},
 "secrets": {"password": "…"}}
{"kind": "servicenow", "config": {"instance": "acme", "auth": "bearer"}, "secrets": {"token": "…"}}
```

#### Freshservice

Copy your API key from **Profile settings > Your API Key** (the agent needs permission to create
and edit tickets). Tickets are created with `POST /api/v2/tickets` on
`https://<domain>.freshservice.com` (basic auth `key:X`): priority 4 (Urgent) for critical, 3 (High)
for warning, 2 (Medium) for info, status 2 (Open), on behalf of the `requester_email`, tagged
`strata` and `strata-<alert id>`. Updates are private notes; resolving adds a note and sets status 4
(Resolved). Optional: `group_id`.

```
{"kind": "freshservice", "config": {"domain": "acme", "requester_email": "ops@example.com"},
 "secrets": {"api_key": "…"}}
```

#### Jira Service Management

Create an API token at **id.atlassian.com > Security > API tokens** for an account that can create,
comment on and transition issues in the project (for a service project: an agent). Issues are
created with `POST /rest/api/3/issue` on `https://<site>.atlassian.net` (basic auth, email and
token) in the `project_key` with the `issue_type` (its exact name, such as `[System] Incident`),
labelled `strata`, `strata-<severity>` and `strata-<alert id>`. Updates are comments; resolving adds
a comment and moves the issue through the transition named `resolve_transition` if you set one, or
else one named like Resolve, Done or Close, or else any transition to a done status. If that
transition's screen requires fields (a resolution, say), set them as defaults in the workflow.

```
{"kind": "jira", "config": {"site": "acme", "email": "bot@example.com", "project_key": "OPS",
 "issue_type": "[System] Incident"}, "secrets": {"api_token": "…"}}
```

**One ticket per alert.** The ticket is recorded against the alert and channel (`tickets` in
`GET /v1/alerts/{id}` and in the alert listing, with its key, link and state; the dashboard's
history links to it). Before creating one, ServiceNow is searched by `correlation_id` and Jira by
the alert's label, so a create whose response was lost isn't repeated. (Freshservice has no such
search: there the record is written in the same step as the create.) **Send a test** on a
ticketing channel opens a test ticket and then resolves it.

## GitHub integration

Like Supabase's: connect a project to a GitHub repository, keep your database changes in it as
SQL files, and Strata applies them. Code: [`control_plane/strata/github/`](../control_plane/strata/github);
tests: [`tests/test_strata_github.py`](../tests/test_strata_github.py), with a fake GitHub.

- **Sign in with GitHub.** The sign-in and sign-up pages show **Continue with GitHub** when the
  server has it set up. Strata matches your account by GitHub's *verified primary* email (or
  creates one) and remembers your GitHub user, so a later email change on GitHub still reaches the
  same account. An account with two-step verification still has to pass it.
- **Migrations on push.** On every push to the **production branch** (default `main`), the files
  `<directory>/migrations/*.sql` (default directory `strata`) are applied to the project's main
  database, in filename order, each once, each in its own transaction.
- **Preview branches.** Every pull request gets a database branch `pr-<number>`, copied from main,
  with the pull request's new migrations and `<directory>/seed.sql` applied, one comment on the pull
  request kept up to date, and a check run. A new push to the pull request rebuilds the branch from
  main. Closing the pull request deletes it.

### 1. Create the GitHub App (operator, once)

On GitHub: **Settings → Developer settings → GitHub Apps → New GitHub App** (for an organization:
the organization's **Settings → Developer settings**). With `https://strata.example.com` as your
`CP_PUBLIC_URL`:

| Field | Value |
|---|---|
| GitHub App name | e.g. `Strata (yourcompany)`; its URL slug becomes `CP_GITHUB_APP_SLUG` |
| Homepage URL | `https://strata.example.com` |
| Callback URL | `https://strata.example.com/dashboard/github/callback` |
| Request user authorization (OAuth) during installation | off (either way works) |
| Setup URL | `https://strata.example.com/dashboard/github/setup`, with **Redirect on update** on |
| Webhook | Active; URL `https://strata.example.com/strata/v1/github/webhook`; a long random **Webhook secret** (`openssl rand -hex 32`) |
| Repository permissions | **Metadata: Read-only**, **Contents: Read-only**, **Pull requests: Read and write**, **Checks: Read and write**. Nothing else. |
| Account permissions | **Email addresses: Read-only** (for sign-in) |
| Subscribe to events | **Push**, **Pull request** (installation events are sent to every app) |
| Where can this GitHub App be installed? | Any account (or only yours, for a private deployment) |

Then, on the App's page: note the **App ID** and the **Client ID**, **Generate a new client
secret**, and **Generate a private key** (a `.pem` file downloads).

### 2. Configure the server (operator)

| Setting | What |
|---|---|
| `CP_GITHUB_APP_ID` | The App ID |
| `CP_GITHUB_APP_SLUG` | The slug in the App's URL (`github.com/apps/<slug>`) |
| `CP_GITHUB_APP_PRIVATE_KEY` | The `.pem` file's contents (secret; `\n` escapes are accepted) |
| `CP_GITHUB_WEBHOOK_SECRET` | The webhook secret (secret) |
| `CP_GITHUB_CLIENT_ID` / `CP_GITHUB_CLIENT_SECRET` | The **App's** client ID and secret (secret). These also enable sign-in; with only these two set, sign-in works and connecting repositories doesn't. |
| `CP_GITHUB_OAUTH_URL` / `CP_GITHUB_API_URL` | GitHub Enterprise Server only: `https://ghe.example.com` and `https://ghe.example.com/api/v3` |
| `CP_GITHUB_ALLOW_PRIVATE` | `1` only for a GitHub Enterprise Server on a private network |
| `CP_PUBLIC_URL` | Must be set: links in pull request comments point at it |

Secrets go in the deployment's secret (Helm `secrets.values` or `existingSecret`; on AWS, a
`cp-github` secret that deploys carry over, see `deploy/aws/README.md`), never in plain config. They are never logged.
`GET /strata/v1/github/config` says what is enabled.

### 3. Connect a repository (project owner)

1. Open the project, **Settings**, card **Integrations · GitHub**, and choose **Connect GitHub**.
2. GitHub asks where to install the app: pick your account or organization and the repositories
   it may see. (If the app is installed already, use **Already installed? Authorize**.)
3. GitHub asks you to authorize the app, and sends you back to the project's Settings.
4. Pick the **repository**, the **directory** (default `strata`), the **production branch**
   (default `main`) and **Save**.

Only repositories that you (your GitHub user) can reach in the installation are offered, and a
repository can be connected to one project at a time. **Disconnect** stops it; uninstall the app on
GitHub to remove its access.

### 4. Write a first migration

In the repository:

```
strata/
  migrations/
    20261126120000_create_orders.sql
  seed.sql            (optional: preview branches only)
```

```sql
-- strata/migrations/20261126120000_create_orders.sql
create table orders (
  id bigint generated by default as identity primary key,
  total numeric not null,
  created_at timestamptz not null default now()
);
alter table orders enable row level security;
```

Rules:
- **Names:** `<version>_<name>.sql`, where the version is digits (a timestamp is easiest) and the
  name letters, digits, `_` or `-`. Files run in filename order. Two files with the same version are
  an error.
- **Once each:** every applied file is recorded in the project's `strata.schema_migrations`
  (version, name, SHA-256, commit, applied_at). A later push runs only new files. **Never edit an
  applied file**: Strata reports it as a failure ("changed after it was applied") and stops; add a
  new migration instead.
- **One transaction per file**, as the project's owner role (the same as the SQL editor; never a
  superuser), with the SQL editor's limits (15 s per file). `BEGIN`, `COMMIT` and `ROLLBACK` aren't
  allowed inside a file. A failing file is rolled back and later files don't run.
- **Limits:** 200 files, 256 KB each, 2 MB in all; `seed.sql` up to 1 MB.

Push to `main`. Within seconds:
- The commit gets a check run **Strata migrations** (success, or failure with the file and error).
- **Settings → Integrations · GitHub → Recent runs** shows the run; **Operations** shows its
  operation (`strata.github.sync`); **Logs**, source **GitHub** (service `strata-github`) has an entry.
- A failure on the production branch also raises a **Deployment failed** alert, delivered to the
  organization's alert channels. Fix it with a new commit, or **Retry** the operation: it runs the
  migrations again from the first one not applied.

### 5. Open a pull request, see the preview branch

Add `strata/migrations/20261126130000_add_note.sql` (`alter table orders add column note text;`)
on a branch and open a pull request. Strata:
1. creates the branch **`pr-<number>`** from main (it shows on the **Branches** page with a link to
   the pull request);
2. applies the migrations main doesn't have yet, then `seed.sql`;
3. comments once on the pull request (branch, status, commit, a link to the branch in Strata) and
   adds a check run **Strata preview branch**. Each new push rebuilds the branch from main and
   updates the same comment.

Open the branch in the SQL editor to try it. Merge, and the push to `main` applies the migration
to production. Closing the pull request deletes the branch.

**Plan limits.** Preview branches count against the plan's branches per database (Free: 3,
including main) and get the plan's expiry (Free: 7 days; a new push makes the branch again). At the
limit, the check run says "Branch limit reached" and no branch is made; close another pull request
or delete a branch.

**Forks don't run by default.** Anyone can fork a public repository and open a pull request. Its
SQL would run on a copy of your production data, with your project's owner role, and could put that
data in its own output. So pull requests from forks get a neutral check ("skipped") and no branch,
unless an owner turns on **Preview branches for pull requests from forks**. Only do that for a
private repository whose forks you trust.

**Nothing secret is posted.** Comments and check runs never contain API keys, connection strings,
passwords or database values: errors that would quote a value are shown as their SQLSTATE, and
connection details stay in the dashboard.

### How it works

- **Webhook** (`POST /strata/v1/github/webhook`): the signature (`X-Hub-Signature-256`) is checked
  before the body is parsed; bodies are capped at 2 MB; deliveries for installations no project
  connected are refused; each delivery ID is accepted once. A delivery is listed on the project of
  the repository it is about, never on another project that shares the installation. The reply is immediate: the work is a
  durable operation (`strata.github.sync`: prepare, database, migrate, report), retried when GitHub
  or the database is briefly unavailable, and visible on the Operations page. It decides from
  GitHub's API, not the payload: a stale or replayed `opened` for a pull request that is closed now
  makes nothing. A newer push to the same pull request replaces a run still waiting.
- **Credentials:** the App's JWT (RS256, 9 minutes) mints an installation token per repository with
  only `metadata:read`, `contents:read`, `pull_requests:write` and `checks:write`, kept in memory
  until shortly before it expires. Nothing GitHub-related is stored as a secret.
- **API** (organization token): `GET /strata/v1/projects/{id}/github` (the connection, recent runs,
  deliveries and pull requests), `POST .../github:connect` (owners: the install and authorize
  links), `PUT .../github` (owners: `repository_id`, `directory`, `production_branch`,
  `allow_forks`), `DELETE .../github`.
- **Security:** TM-GITHUB-1 to TM-GITHUB-8 in the [threat model](threat-model.md).

**GitHub Issues for alerts.** Separately, an organization can send alerts to GitHub Issues: on the
Alerts page add a **GitHub Issues** channel with the repository (`owner/name`) and a fine-grained
personal access token with **Issues: Read and write** on that repository only. Each alert opens an
issue (labelled `strata`, `strata-<severity>` and `strata-<alert id>`), acknowledging or assigning
adds a comment, and resolving comments and closes it. Calls go only to `CP_GITHUB_API_URL`.

```
{"kind": "github_issues", "config": {"repository": "acme/ops"}, "secrets": {"token": "github_pat_…"}}
```

## Terminal

Every project has a **Terminal** page (in the sidebar, after the SQL editor), and the same terminal
as a panel at the bottom of any project page: press **Ctrl + `** (or the **Terminal** button at the
top). Type `help` to see the commands.

It is **not a shell**. There is no Linux machine behind it, no files, no programs, no pipes. Each
command runs on the server through the project's own API, **as you**, with your permissions: a
viewer can look but not change, `sql` needs an editor (like the SQL editor), the organization's
two-factor rule applies, and so on. If you couldn't do something with the API, you can't do it in
the terminal either. Code: [`control_plane/strata/terminal/`](../control_plane/strata/terminal);
tests: [`tests/test_strata_terminal.py`](../tests/test_strata_terminal.py).

### Try it

```
todo-app$ sql create table todos (id bigint generated always as identity primary key, title text);
CREATE TABLE
todo-app$ sql insert into todos (title) values ('Try the terminal')
todo-app$ sql select * from todos
 id | title
----+------------------
  1 | Try the terminal
(1 row, 9.3 ms)
todo-app$ rest get /todos?select=title
todo-app$ branch create dev
todo-app$ branch use dev
todo-app@dev$ tables
```

### Commands

| Command | What it does | Needs |
|---|---|---|
| `help [command]`, `whoami`, `project`, `env` | About the terminal, you and the project | viewer |
| `branch list` / `create <name> [--from b] [--ttl-hours n]` / `use <name>` / `delete <name> --yes` | Database branches; `use` picks where `sql`, `tables` and `describe` run | viewer to list, editor to change |
| `sql <statement>` | Runs SQL as the project's owner, like the SQL editor. `--json` or `--csv` for other formats; `\x` turns expanded display on and off. `sql` alone starts multi-line mode: a statement ends with `;`, `\q` leaves | editor |
| `sql import s3://bucket/key.csv into <table>` | Loads a CSV or Parquet file from a linked S3 bucket (see AWS below) | editor |
| `tables`, `describe <table>` | The tables in `public`, or one table's columns | editor |
| `rest get\|post\|patch\|delete /path [json] [--anon]` | The project's REST API, e.g. `rest post /todos {"title": "x"}`; `--anon` uses the anon key | editor |
| `auth users` | Your app's end users | editor |
| `storage ls [bucket[/prefix]]`, `storage put <bucket/path>`, `storage get <bucket/path>` | Files: `put` opens a file picker, `get` downloads; up to 5 MB. `s3://bucket/...` for a linked S3 bucket | editor |
| `logs [--tail] [--status 5xx] [--source rest] [--limit n]` | Recent logs; `--tail` follows new ones until Ctrl+C | viewer |
| `ops [--failed]` | Operations | viewer |
| `analytics sql <duckdb sql>` | DuckDB on the newest analytics session (`--session id` for another) | editor |
| `teradata sql <sql> [--write]` | Elastic Compute's Teradata system | editor |
| `tdmcp tools\|call\|prompts\|prompt\|test` | Teradata Enterprise MCP's tools and prompts (`call ... --write` for a tool that isn't read-only): see [Teradata Enterprise MCP](#teradata-enterprise-mcp) | editor |
| `dashboards`, `dashboards refresh <id>` | Dashboards | viewer / editor |
| `ai <question>` | The assistant. It only reads; a change comes back as SQL for you to review and run with `sql`. `ai --new` starts over | editor |
| `keys [--reveal]` | The anon key. `--reveal` also prints the service_role key, and is audited | editor |
| `aws ...` | Your AWS account: see [AWS integration](#aws-integration) | editor |
| `functions list\|deploy <name> [--template t]\|invoke <name> '<json>'\|logs <name> [--tail]\|delete <name> --yes` | Functions (AWS Lambda): see [Functions](#functions-aws-lambda) | viewer to list, editor otherwise |
| `script ls\|new\|edit\|show\|rm <name>`, `run <name> [NAME=value]`, `run --file` | Saved scripts | viewer to list and run (each line needs its own permission), editor to change |
| `var ls\|set NAME value\|rm NAME` | Script variables | viewer / editor |
| `echo`, `sleep`, `history [n]`, `clear` | | |

**Keys.** ↑ and ↓ go through your history (kept per person and project, the last 500 commands);
Tab completes commands, table names, branches and scripts; Ctrl+C stops the running command (with
text selected, it copies instead); Ctrl+L clears. Pasting several lines runs them one after
another. **Theme** switches between the dashboard's colours, light and dark. A command that starts
with a space isn't saved in your history.

### Scripts

A script is terminal commands, one per line, saved with the project (up to 64 KB). `script new
seed` opens an editor:

```
# Add a row, then count. Lines starting with # are comments.
sql insert into todos (title) values ('${TITLE}')
sql select count(*) from todos
echo seeded ${PROJECT_ID} on ${BRANCH}
```

- `run seed` runs it; `run seed TITLE=hello` sets a variable for that run.
- **Stops at the first failing line** (like `set -e`). A line `set +e` makes the rest carry on.
- `${NAME}` comes from `var set NAME value` (the project's script variables), the run's `NAME=value`
  arguments, `PROJECT_ID` and `BRANCH`. An unset variable is an error. Variables are stored in plain
  text, so values that look like keys, tokens or passwords are refused.
- A line ending with `\` continues on the next. Scripts can `run` other scripts, three deep; one run
  executes at most 1,000 lines and lasts at most 10 minutes.
- `run --file` runs a file from your computer without saving it.
- Scripts run when you run them. Scheduled scripts aren't in this release.

### Limits and safety

- Each command: 1 MB or 10,000 lines of output (the rest is cut, and it says so), and a deadline
  (60 s; `ai` 150 s; `run` and `logs --tail` 10 minutes). SQL keeps the SQL editor's own limits
  (1,000 rows, 15 s per statement, a 20 s wall clock).
- 120 commands a minute per person (script lines count); 3 open terminals per person; a terminal
  closes after 15 idle minutes.
- Keys, tokens, passwords and AWS secrets are redacted from what's shown (`keys --reveal` and
  `aws ... --reveal` excepted) and from your history. History keeps what you typed, never output.
- Every command that changes something is in the audit log (`terminal.command`, with the line's
  SHA-256 and a redacted excerpt), besides what its API route records.

### How it works

The browser opens a WebSocket to `/strata/v1/projects/{id}/terminal`. The server checks the page's
**Origin** (it must be `CP_PUBLIC_URL`), and the first message carries the dashboard's organization
token (never the URL). Each command is then a call to Strata's own API inside the server, as you,
from your address. Where a proxy doesn't pass WebSockets, the dashboard falls back to
`POST /strata/v1/projects/{id}/terminal/exec`, one command per request (then Ctrl+C only stops
waiting). Scripts, variables and history have routes of their own under `.../terminal/`.

**Out of scope here:** a real Linux shell or container with arbitrary programs (that comes with the
sandboxed notebook pods), and scheduled scripts.

## AWS integration

Connect **your own AWS account** to a project. Strata never stores AWS keys: you create a role in
your account that trusts Strata, and Strata assumes it for 15 minutes at a time, only with an
**external ID** that it generated for this project. Then, in the terminal, run `aws` commands with
that role, link S3 buckets and other resources, and import files from S3 into tables. Code:
[`control_plane/strata/aws/`](../control_plane/strata/aws); tests:
[`tests/test_strata_aws.py`](../tests/test_strata_aws.py) (with botocore's Stubber: no real AWS).

### 1. Create the role (project owner, in AWS)

1. In Strata, open the project, **Settings**, card **Integrations · AWS**.
2. **Choose what Strata may do:** *Read-only* (AWS's `ReadOnlyAccess`), *Power user*
   (`PowerUserAccess`) or a *Custom policy* (paste a JSON policy). Pick a default region. Choose
   **Start connecting**. Strata shows the project's **External ID**.
3. Choose **Download the CloudFormation template**, then **Open CloudFormation** (signed in to your
   AWS account). Choose **Create stack**, **With new resources**, **Upload a template file**, and pick
   the downloaded file. Keep the stack's name or change it, tick **I acknowledge that AWS
   CloudFormation might create IAM resources with custom names**, and create the stack.
4. When the stack is done, open its **Outputs** tab and copy **RoleArn**, e.g.
   `arn:aws:iam::123456789012:role/StrataAccess-todo-app`.

The role is named `StrataAccess-<project>` (Strata may only assume roles named `StrataAccess-*`).
Its trust policy lets Strata's role assume it only with this project's external ID, and only for a
session tagged with this project's ID. To make the role yourself instead, use the trust policy under
**Or create the role yourself**.

> A CloudFormation quick-create link needs its template in S3; Strata serves the template itself,
> which is why you download and upload it.

### 2. Connect

5. Paste the ARN in **Role ARN** and choose **Connect**. Strata assumes the role and asks AWS who it
   is (`sts:GetCallerIdentity`); the card says **Verified** with your account ID.
6. In the terminal:

```
todo-app$ aws sts get-caller-identity
{
  "UserId": "AROA…:strata-acc_…",
  "Account": "123456789012",
  "Arn": "arn:aws:sts::123456789012:assumed-role/StrataAccess-todo-app/strata-acc_…"
}
todo-app$ aws s3 ls
todo-app$ aws ec2 describe-instances --region eu-west-1 --output table
```

`aws <service> <operation> [--parameter value ...] [--region r] [--output table] [--max-items n]`
works like the AWS CLI's names (`--bucket`, `--max-results`; JSON for structures). By default only a
read-mostly list is allowed:

| Service | Operations |
|---|---|
| sts | `get-caller-identity` |
| s3 | `ls`, `list-buckets`, `list-objects-v2`, `head-object`, `get-bucket-location`, `get-object` (downloads, up to 5 MB), `put-object` (pick a file, up to 5 MB) |
| ec2, rds | `describe-*` |
| lambda | `list-functions`, `get-function-configuration`, `invoke` (payload up to 256 KB) |
| cloudwatch | `get-metric-data`, `list-metrics`, `describe-alarms` |
| logs | `filter-log-events`, `describe-log-groups`, `describe-log-streams` |
| secretsmanager | `list-secrets`, `describe-secret`, `get-secret-value` (the value is hidden unless an owner adds `--reveal`, audited) |
| dynamodb | `scan`, `query`, `list-tables`, `describe-table` |
| iam | `list-*`, `get-*` |

An owner can tick **Allow any operation the role permits**: then editors can call anything the role
allows (audited). Results are paginated up to 1,000 items and 1 MB. Secret-looking fields
(`SecretString`, `SecretAccessKey`, passwords, tokens, KMS `Plaintext`, an SSM `SecureString`'s
`Value`…) are hidden unless an owner adds `--reveal`; environments (a Lambda function's
`Environment.Variables`, an ECS task's `environment`, CodeBuild's `environmentVariables`…) show their
names, not their values.

`lambda` and `logs` operations reach **this project's functions only**: functions (and layers) named
`strata-<project short id>-*` in the connected account, log groups `/aws/lambda/strata-<project short
id>-*`. `list-functions` and `describe-log-groups` list this project's; anything else answers "isn't
one of this project's resources", whether it exists or not, and operations that name no function of
the project (event source mappings, `get-query-results`, …) aren't available here. No operation may
set a function's execution role (`--role`): Strata picks it.

With [IAM policies](#aws-iam), `aws` commands are `strata:CallAws` (all of them, reads too; one that
changes something also needs the editor role), `storage put` is `strata:WriteAwsStorage`: a
read-only policy (`strata:Get*`, `strata:List*`, `strata:Describe*`) refuses them.

### 3. Link a bucket, import a CSV

```
todo-app$ aws link arn:aws:s3:::acme-exports
Linked s3 acme-exports (eu-west-1).
todo-app$ storage ls s3://acme-exports/
todo-app$ sql import s3://acme-exports/people.csv into people
Imported 120 row(s) from s3://acme-exports/people.csv into new table public.people (4096 bytes, csv).
todo-app$ sql select * from people limit 5
```

- **Linked resources:** S3 buckets (`arn:aws:s3:::name`), Secrets Manager secrets, Lambda functions
  and RDS instances, by ARN (`aws link`, `aws unlink`, `aws resources`, or the card). Strata checks
  each through your role, and only accepts resources of the connected account.
- **Storage:** `storage ls|get|put s3://bucket/...` works on linked buckets only.
- **Import:** CSV (with a header row) or Parquet, up to 25 MB, into an existing table (matching
  column names) or a new one (types inferred, row-level security on, as the table editor makes
  tables), as the SQL editor's role, on the current branch.

### 4. Open the AWS console

Owners can choose **Open in AWS console** (or `aws console [s3|ec2|…]` in the terminal): Strata signs
you in to the console as the role, for 15 minutes, through AWS's federation endpoint. The link opens
in a new tab; it's a credential, so it isn't logged or kept.

### Details

- **Credentials:** each use assumes the role for 900 seconds, as `strata-<your Strata account>`,
  with session tags `strata-project` and `strata-user`, plus the optional **session policy** from the
  card (it can only narrow what the role may do). They're kept in the API process's memory for that
  project, person and role until shortly before they expire, and never sent to the browser.
- **Endpoints:** only AWS's standard endpoints, in real regions. There's no `--endpoint-url`.
- **API** (organization token): `GET /strata/v1/projects/{id}/aws`, `POST .../aws:setup`,
  `GET .../aws/template`, `PUT .../aws` (`role_arn`, `session_policy`, `regions`, `widened`),
  `POST .../aws:verify`, `DELETE .../aws`, `POST .../aws/resources`, `POST .../aws/call`,
  `POST .../aws/storage`, `POST .../aws/import`, `POST .../aws/console`.
- **Disconnecting** removes the connection and linked resources from Strata; delete the
  CloudFormation stack to remove the role. Connecting again makes a new external ID.
- **Operators:** Strata's own AWS identity (an IAM role for the API pods only) and
  `CP_AWS_TRUST_PRINCIPAL_ARN`: see [`deploy/aws/README.md`](../deploy/aws/README.md). Other partitions
  (`aws-us-gov`, `aws-cn`): `CP_AWS_PARTITIONS`, operators only.
- **Security:** TM-AWS-1 to TM-AWS-9 in the [threat model](threat-model.md).
- **Functions:** the Functions preset (or **Allow Functions**) adds an execution role and permissions on
  this project's `strata-*` Lambda functions only: see [Functions (AWS Lambda)](#functions-aws-lambda).

## Functions (AWS Lambda)

**Functions** run your own server-side code (Node.js 22 or Python 3.13) next to your project: a
webhook receiver, a scheduled job, an API endpoint that does something the REST API can't. Each
function is an **AWS Lambda function in your own AWS account**, in the region you pick, and Strata
gives it your project's URL and anon key. Strata creates, updates, tests and deletes it for you
through the [AWS integration](#aws-integration)'s role; you never handle AWS keys. Code:
[`control_plane/strata/functions/`](../control_plane/strata/functions); tests:
[`tests/test_strata_functions.py`](../tests/test_strata_functions.py) (botocore's Stubber: no real AWS).

> Compared with Supabase Edge Functions: those run on Supabase's servers in Deno/TypeScript; Strata's
> run in **your** AWS account (your bill, your limits, your VPCs and services within reach), in any
> region you pick, in Node.js or Python.

The **Functions** page (in the sidebar, after Storage) shows three steps until you've done them:
connect AWS, create your first function, invoke it.

### 1. Connect AWS, with the Functions permissions (project owner, once)

1. Open **Settings**, card **Integrations · AWS**. Under **Choose what Strata may do**, pick
   **Functions (read-only, plus Strata functions)**, or keep another preset and tick **Allow
   Functions (AWS Lambda)**. Choose **Start connecting** (or **Update the template**).
2. **Download the CloudFormation template**, **Open CloudFormation**, **Create stack**, **Upload a
   template file**, tick the IAM acknowledgement and create it (one upload, no typing).
3. Paste the stack's **RoleArn** output and choose **Connect**.

What the Functions option adds to the template, and nothing more:

- a role **`StrataFunctionsExecution-<project>`** that your functions run as. Only Lambda can use
  it; it has AWS's `AWSLambdaBasicExecutionRole` (writing its own logs), nothing else;
- a role **`StrataFunctionsWithKey-<project>`**, the same plus reading one secret,
  `strata/<project id>/service_role` (which exists only if an owner turns the service_role key on).
  Only the functions an owner gave the key run as it; Strata picks the role, nobody else can;
- on the `StrataAccess-*` role, an inline policy `StrataFunctions`: `lambda:*` on functions named
  `strata-<project short id>-*` only, `iam:PassRole` on those two execution roles only (and only to
  Lambda), CloudWatch Logs reads on `/aws/lambda/strata-<project short id>-*`, EventBridge rules
  `strata-<project short id>-*` (schedules), and that one Secrets Manager secret.

The **Functions** preset is only that: the role gets no account-wide policy (`lambda:ListFunctions`
and `lambda:GetAccountSettings` are the two permissions on `*`, because IAM can't scope them), so
several projects can share one AWS account without seeing each other's functions. Want Strata to
read more of the account (S3 buckets to link, EC2…)? Pick the read-only preset and tick **Allow
Functions** instead.

**Connected before December 2026?** Update the stack once (as below, with the template downloaded
again):

1. The Functions preset's role loses `ReadOnlyAccess`. If you used `aws` commands or linked
   resources beyond your functions with it, switch to the read-only preset with **Allow Functions**
   first.
2. `StrataFunctionsExecution-<project>` loses the service_role secret, and
   `StrataFunctionsWithKey-<project>` is created. Functions you gave the key keep running as the old
   role until they are deployed again, and can't read the key in between: right after updating the
   stack, open each of them and choose **Deploy again** (Strata moves a function to its role on every
   deploy). Functions without the key need nothing.
3. If you manage the roles yourself (not with the template): remove `secretsmanager:GetSecretValue`
   from `StrataFunctionsExecution-<project>`, create `StrataFunctionsWithKey-<project>` with it, and
   allow `iam:PassRole` on both (condition `iam:PassedToService` = `lambda.amazonaws.com`).

**Already connected?** Your role keeps working as it is. Tick **Allow Functions**, choose **Update
the template**, download it, and in CloudFormation choose your stack, **Update**, **Replace existing
template**, upload it. Until then a deploy fails with "the project's AWS role may not ... Update your
stack": the Functions page links you to the AWS settings, and **Retry** on the Operations page (or
**Deploy again**) picks up where it stopped once the stack is updated.

### 2. Create a function from a template

**New function**: give it a name (`hello`; in AWS it becomes `strata-<project short id>-hello`), pick
a template and a runtime, look at the code (edit it if you like) and **Create and deploy**.

| Template | What it does |
|---|---|
| Hello | Answers `{"message": "Hello, <name>!"}`: the smallest function, to see it work |
| Query my database via REST | Reads rows from a table (`todos`; change `TABLE`) through your REST API **as the caller**: it passes the caller's JWT on, so row-level security decides what they see |
| Webhook receiver | Receives a POST, checks an `X-Signature-256: sha256=<HMAC>` header if you set `WEBHOOK_SECRET`, answers 200 |
| Scheduled job | Runs on a schedule (EventBridge), e.g. `rate(1 hour)` or `cron(0 3 * * ? *)` (UTC) |

Strata zips the file in memory (one file, at most 256 KB of code), creates the Lambda function
(arm64, 128 MB, 10 s by default; change them in **Settings**) and sets its environment:

| Variable | Value |
|---|---|
| `STRATA_URL` | your project's API, `https://…/p/<project id>` |
| `STRATA_ANON_KEY` | the anon key (public, like in your web app) |
| `STRATA_SERVICE_ROLE_SECRET` | only if an owner turned the service_role key on: the **name** of the Secrets Manager secret, never the key |
| yours | custom variables from **Settings, Environment variables** (stored encrypted; values are never shown again) |

Every deploy, change and delete is an **operation** (`strata.function.deploy`, `…delete`) that you see
on the Operations page, with its steps (secret, code, URL, schedule). Deploying the same code again
changes nothing in AWS: Strata compares the zip's SHA-256 with Lambda's.

**The service_role key** bypasses row-level security, so only an owner can give it to a function
(the Scheduled job template uses it if it's there). Strata puts it in your AWS Secrets Manager as
`strata/<project id>/service_role`; the function reads it at run time with the AWS SDK the runtime
already has. After rotating your API keys, deploy the function again. Such a function runs as
`StrataFunctionsWithKey-<project>`, the only role that may read the secret, so its code and
environment are the owner's too: an editor may deploy it again, test it, read its logs, turn the key
off or delete it, but not change its code or variables. Every other function runs as
`StrataFunctionsExecution-<project>`, which can't read the key.

With [IAM policies](#aws-iam), testing a function is `strata:InvokeFunction` and reading its logs
`strata:ReadFunctionLogs` (in the console, the terminal and the assistant alike).

### 3. Test it

Open the function, **Test**, edit the JSON payload (it's the `event` your handler gets) and **Test**.
You see the status, the response, the last 4 KB of its log output, and what the run cost: duration,
billed duration and memory used. Payloads up to 256 KB; responses are cut at 1 MB.

### 4. Get a URL, and call it from your app

In **Settings**, **Function URL**:

- **URL, signed requests only (AWS_IAM)**, the default when you ask for a URL: only callers with
  AWS credentials (another AWS service, or [API Gateway](https://docs.aws.amazon.com/apigateway/)
  in front of it with your own authorizer) can call it.
- **Public URL (NONE)**, owners only: anyone with the URL can call it, so the function must check
  who's calling. The REST template does: it sends the caller's JWT on to your API, where row-level
  security applies. Every call is billed to your AWS account.

Copy the URL, then from your web app, as the signed-in user:

```js
const res = await fetch('https://<id>.lambda-url.<region>.on.aws/', {
  method: 'POST',
  headers: { Authorization: `Bearer ${session.access_token}`, 'Content-Type': 'application/json' },
  body: JSON.stringify({ hello: 'world' }),
});
const rows = await res.json();
```

### Logs

**Logs** shows the function's CloudWatch Logs (`/aws/lambda/strata-…`) for the last 15 minutes to
24 hours, 200 lines a page (**Load more** for the next). Log text is shown as plain text.

### In the terminal and with Ask AI

```
todo-app$ functions deploy hello --template hello
Deployed hello as strata-5b35e9b2f0-hello (Node.js 22, us-east-1).
todo-app$ functions invoke hello '{"name": "Ada"}'
status 200
{ "statusCode": 200, "body": "{\"message\":\"Hello, Ada!\"}" }
duration ms 2.71, billed ms 3, memory mb 128, max memory used mb 64
todo-app$ functions logs hello --tail
todo-app$ functions list
todo-app$ functions delete hello --yes
```

`functions deploy <name> [--template hello|rest|webhook|scheduled] [--runtime node|python]` creates
the function, or deploys an existing one again. **Ask AI** can list your functions and read their
logs (`list_functions`, `get_function_logs`); invoking or deploying one (`invoke_function`,
`deploy_function`) waits for your approval, like any change.

### Costs

Functions run in your AWS account, so AWS bills you directly. Lambda's free tier covers 1 million
requests and 400,000 GB-seconds a month (a 128 MB function that runs 100 ms uses 0.0125 GB-seconds);
CloudWatch Logs, Secrets Manager ($0.40 a secret a month) and EventBridge have their own prices. To
keep a mistake from running up your bill, Strata allows per project 30 test invocations a minute, 60
deploys an hour and 25 functions; a public URL is your choice, and a schedule runs only as often as
you set it.

### Details

- **Who may do what:** viewers see the functions and their code; editors create, deploy, test, read
  logs and delete; owners alone turn on the service_role key or a public URL (both audited).
  Identities bound to a non-production environment can't use Functions.
- **Names and ownership:** Strata only touches functions named `strata-<project short id>-*` in the
  connected account that carry the tag `strata-project=<project id>`; a function of that name
  that isn't tagged for the project is left alone.
- **Where operations run:** in the API, which has Strata's AWS identity (the controller has none). A
  step that waits for AWS (throttling, IAM propagation) continues the next time the Functions page
  loads, or with **Retry**.
- **Deleting** a function removes its Lambda function, URL, schedule (and the service_role secret,
  after 7 days, if no other function uses it); its CloudWatch logs stay. Deleting the project leaves
  the Lambda functions in your account (like the role): delete them there.
- **API** (organization token): `GET|POST /strata/v1/projects/{id}/functions`,
  `GET|PATCH|DELETE .../functions/{name}`, `POST .../functions/{name}:deploy`,
  `POST .../functions/{name}:invoke`, `GET .../functions/{name}/logs?minutes=&limit=&next_token=`.
- **Security:** TM-FN-1 to TM-FN-8 in the [threat model](threat-model.md).

## Vercel

Connect your Vercel teams to an organization, then link Strata projects to Vercel projects. Strata
sets your project's URL and anon key as environment variables in each linked Vercel project and
keeps them up to date: when you rotate the API keys, when the server's public URL changes, and when
you link another project. One Strata project can feed several Vercel projects (a site and an admin
app, say). What Vercel documents and what Strata assumes: [vercel.md](vercel.md). Threats:
TM-VERCEL-* in [threat-model.md](threat-model.md).

### 1. Create the Vercel integration (operator, once)

In Vercel: **Integrations Console** (your team's **Settings → Integrations → Integrations
Console**, or `vercel.com/dashboard/integrations/console`) → **Create**. With
`https://strata.example.com` as your `CP_PUBLIC_URL`:

| Field | Value |
|---|---|
| Name and URL slug | e.g. `Strata (yourcompany)`; the slug becomes `CP_VERCEL_INTEGRATION_SLUG` |
| Redirect URL | `https://strata.example.com/dashboard/vercel/callback` |
| Webhook URL | `https://strata.example.com/strata/v1/vercel/webhook`, with the events **Integration configuration removed** and **Project removed** |
| API scopes | (as the console names them) **Projects: Read**, **Project environment variables: Read and write**, **Teams: Read**. Nothing else. |

Then note the integration's **Client (Integration) ID** and **Client Secret**. The client secret
also signs Vercel's webhooks, so there is no separate webhook secret.

### 2. Configure the server (operator)

| Setting | What |
|---|---|
| `CP_VERCEL_CLIENT_ID` | The integration's client ID |
| `CP_VERCEL_CLIENT_SECRET` | The client secret (secret: in the deployment's secret, never in plain config; never logged) |
| `CP_VERCEL_INTEGRATION_SLUG` | The slug in `vercel.com/integrations/<slug>` |
| `CP_PUBLIC_URL` | Should be set: it is the URL Vercel projects get (`<CP_PUBLIC_URL>/p/<project>`). Changing it later (a CloudFront domain, say) re-syncs every link. |

With any of the three unset, nothing about Vercel appears in the dashboard. On AWS: a `cp-vercel`
secret that deploys carry over (`deploy/aws/README.md`); with Helm: `config` for the ID and slug,
`secrets` for the client secret.

### 3. Install it (organization owner)

**Organization settings → Integrations · Vercel → Install Vercel integration.** Vercel asks which
team (or your personal account) and which projects the integration may see; then it sends you back
to Strata, which lists the team as **Connected**. Install it on as many teams as you like.

If Vercel doesn't pass Strata's security check back (it sometimes leaves it out), Strata asks you
to confirm the team by name: confirm only if you just installed it yourself.

**Uninstall** stops every link through that team and asks Vercel to remove the integration (Vercel
then removes the variables the integration created). Removing the integration in Vercel's own
dashboard does the same in Strata, through the webhook. If the team installs it again for another
organization, the installation moves there without the old organization's (stopped) links: they
are removed, and the old organization's audit log says so.

### 4. Link a Vercel project (organization owner)

On the Strata project: **Settings → Integrations · Vercel → Link Vercel project**. Pick the team,
search and tick one or more Vercel projects, choose the environments (Production, Preview,
Development) and the variable names, then **Link**. A sync runs as an operation (it is on the
**Operations** page, with Retry if it fails); each link shows **Synced** or **Failed** with the
reason. **Sync now** runs it again; **Unlink** removes exactly the variables Strata created there.

Strata never overwrites a variable you set yourself: if, say, `STRATA_URL` is already in the Vercel
project, the link fails saying so. Remove yours in Vercel (or keep it and unlink), then **Sync now**.

### What appears in Vercel

| Variable | Value | Type | Environments |
|---|---|---|---|
| `NEXT_PUBLIC_STRATA_URL`, `STRATA_URL` | `https://strata.example.com/p/<project>` | encrypted | the ones you chose |
| `NEXT_PUBLIC_STRATA_ANON_KEY`, `STRATA_ANON_KEY` | the anon key (safe in browsers: row-level security applies) | encrypted | the ones you chose |
| With **Supabase names**: `NEXT_PUBLIC_SUPABASE_URL`, `SUPABASE_URL`, `NEXT_PUBLIC_SUPABASE_ANON_KEY`, `SUPABASE_ANON_KEY` | the same URL and anon key | encrypted | the ones you chose |
| Only if you tick **Also share the service_role key**: `STRATA_SERVICE_ROLE_KEY` (or `SUPABASE_SERVICE_ROLE_KEY`) | the service_role key: bypasses row-level security, server code only | sensitive | production and preview only |
| Only if you tick **Also share the database URL**: `STRATA_DATABASE_URL` (or `POSTGRES_URL`) | `postgresql://…` of the main database (or the branch below) | sensitive | production and preview only |
| With a Strata branch mapped: `STRATA_BRANCH` | e.g. `pr-123` | encrypted | that git branch's previews |

Secrets never get a `NEXT_PUBLIC_` name (Next.js puts those in the JavaScript sent to browsers).
Sharing them is recorded in the audit log. New values reach your app at its next deployment:
redeploy in Vercel after rotating keys.

**One git branch's previews.** Under **Preview deployments of one git branch**, give a git branch
(e.g. `feature/login`): the variables are set for that branch's preview deployments only (Vercel's
`gitBranch`). Optionally name a Strata branch too, such as a pull request's `pr-123` from the
GitHub integration: `STRATA_BRANCH` is set, and the database URL (if shared) is that branch's.
The REST and auth API always serve `main`.

### Using them in Next.js

With supabase-js (tick **Supabase names**, or pass Strata's names):

```js
// lib/supabase.js
import { createClient } from '@supabase/supabase-js';

export const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL,      // or NEXT_PUBLIC_STRATA_URL
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY, // or NEXT_PUBLIC_STRATA_ANON_KEY
);

// in a page or component
const { data, error } = await supabase.from('todos').select('*');
```

With `fetch`, in a server component or route handler:

```js
// app/todos/page.js
export default async function Todos() {
  const res = await fetch(`${process.env.STRATA_URL}/rest/v1/todos?select=*`, {
    headers: { apikey: process.env.STRATA_ANON_KEY },
    cache: 'no-store',
  });
  const todos = await res.json();
  return <ul>{todos.map((t) => <li key={t.id}>{t.title}</li>)}</ul>;
}
```

Server-only code that must bypass row-level security (an admin job, a webhook handler) reads
`process.env.STRATA_SERVICE_ROLE_KEY`, if you shared it; never import it into a client component.
To run locally, `vercel env pull .env.local` fetches the Development variables (sensitive ones are
not pulled).

### How it works

- Installing is Vercel's install flow (`vercel.com/integrations/<slug>/new`) with a state bound to
  the organization and the owner (single use, 10 minutes); Strata exchanges Vercel's code for the
  installation's access token (`POST /v2/oauth/access_token`) and keeps it in the secret store,
  write-only. Every call goes to `https://api.vercel.com` only.
- Variables are written with `POST /v10/projects/<id>/env?upsert=true`; Strata records the IDs
  Vercel returns, and only those are ever updated or deleted.
- A sync (`strata.vercel.sync`) and an unlink (`strata.vercel.unlink`) are durable operations:
  transient Vercel errors wait and retry; anything else fails the operation, and **Retry** on the
  Operations page runs it again. Rotating the API keys queues a sync at once; the controller
  re-syncs any link whose keys, URL, password or options changed since its last sync.
- The webhook (`/strata/v1/vercel/webhook`) checks Vercel's signature before reading the body,
  handles each event once, and acts only on **integration configuration removed** (the
  installation and its links stop) and **project removed** (that project's links go).
- Deleting a Strata project unlinks its Vercel projects (their Strata variables are removed).

## Connect with a Postgres client

Your project's API is one way in. The other is Postgres itself: psql, a BI tool (Metabase,
Tableau), an ORM's migrations, or Fivetran. Open the **Pipelines** page and click **Connect**.

### 1. Turn it on (project owner)

**Turn on direct connections** creates a database login for this project only. It can reach this
project's main database and nothing else on the server. It works like the SQL editor: it owns your
tables, so row-level security doesn't apply to it. Keep it for your own tools and servers, never in
a browser or a mobile app (use the API keys there).

### 2. Copy the password, once

Click **Reveal password**. Strata shows it once and then forgets it: copy it into your password
manager or your app's secrets. Lost it? **Rotate password** makes a new one (connections using the
old one are closed, on the replicas too: Strata keeps closing them there until each replica has
applied the change, which can take up to its replay delay, typically well under a minute) and shows
that one once. If a replica can't be confirmed in time, Rotate says so; the new password is in force
and revealable, and you can rotate again once the replicas have caught up.

### 3. Say who may connect

The endpoint starts **closed**: nothing reaches your database until you list the addresses that
may connect, under **Who may connect**:

  * your office or home address (`203.0.113.7`), or a range (`203.0.113.0/24`);
  * your app's servers (their outbound addresses);
  * a preset, such as **Fivetran**'s published addresses for its region.

`0.0.0.0/0` ("everyone") is never accepted, nor are private ranges (`10.x`, `192.168.x`): the
endpoint is on the internet. Everyone not on the list is refused before a password is even tried.

### 4. Connect

Two connection strings are shown:

  * **Transaction pooler**: for apps and serverless functions that open many short connections.
    Each transaction may run on a different server connection, so session state (prepared
    statements across transactions, `LISTEN`, advisory locks held across statements, `SET` without
    `LOCAL`) doesn't carry over.
  * **Session pooler**: one server connection for as long as you stay connected. Use it for psql,
    migrations, BI tools and Fivetran.
  * **Read-only (replicas, same region)**, where your Strata region offers it: see "Read-only
    connections" below. The other two strings never change when it is offered.

```sh
psql "postgresql://o_..._direct:YOUR-PASSWORD@<host>:5432/b_...?sslmode=require"
```

TLS is required (`sslmode=require`); plaintext connections are refused. `require` encrypts but
doesn't check who answered: the poolers present the engine cluster's own certificate, and PgBouncer
can't tie your password exchange to the TLS channel (no SCRAM channel binding), so someone on your
network path could relay your sign-in. Connect from networks you control (your servers, your office,
a VPN), not shared Wi-Fi. Where the operator has given the poolers a certificate from a public CA,
the strings say `sslmode=verify-full` and your client checks it. Each login has a connection
limit set by your plan (Free 10, Pay as you go 60, Committed 200). On Free and Pay as you go, a
project's logins together (yours, Fivetran's loader and reader, dbt's during a run) never hold more
than a quarter of the engine's connections (100 of 400), so no project can take them from the
others. Committed keeps its 200; its project always leaves the engine a quarter (100 of 400) for
everyone else. Direct connections count as activity: a project with
connected clients isn't scaled to zero, and a sleeping one wakes when a client connects.

**Turn off** removes the login and closes every direct connection (Fivetran's too). Your data stays.
The login stops working at once (no password, no rights); if removing it from the engine doesn't
finish (the page then says `disable_failed`), Strata finishes it in the background.

How it works: PgBouncer (in front of the shared engine) answers only for these per-project logins,
never for a superuser or a replication role (every other name gets the same refusal), and lets each
in only to its own database, from its own project's addresses, over TLS. Settings you put on your
database (`ALTER DATABASE ... SET ...`) apply to your sessions, never to the platform's. On a
development server (no pooler) the same login works straight against the engine and the allow-list is recorded but not enforced; the dialog says so.
docs/threat-model.md, TM-PGEP-*, has the details.

### Read-only connections

Where the operator has turned on the read pooler (deploy/aws/README.md, "Read pooler"), Connect
shows a third string, **Read-only (replicas, same region)**. It is the same login, the same
password, the same database and the same allow-list, on its own host name: your reads go to the
database's replicas in your project's region (the standbys that already keep a copy of every
change), never to the primary, so a heavy report or a BI tool doesn't compete with your app's
writes. Nothing changes for the transaction and session strings: reads there still go to the
primary, and Strata never sends them to a replica.

What to expect:

  * **Eventually consistent.** A replica replays the primary's changes as they come; it is
    typically less than a second behind. A row you have just written through another string may
    not be there yet when you read it here. Keep read-after-write (and anything that must see its
    own writes) on the transaction or session string. The dialog shows how many replicas are
    streaming and how far behind the furthest one is (`connection.read.replicas` and
    `connection.read.lag_s` on `GET /strata/v1/projects/{id}/pg-endpoint`).
  * **Writes are refused.** The replicas are hot standbys: every statement that would change
    anything fails, with nothing written, as

    ```text
    ERROR:  cannot execute INSERT in a read-only transaction        (SQLSTATE 25006)
    ```

    (likewise for `UPDATE`, `DELETE`, `CREATE TABLE`, temporary tables, `SELECT ... FOR UPDATE`
    and `nextval()`); `SET TRANSACTION READ WRITE` fails with `cannot set transaction read-write
    mode during recovery`. Drivers report SQLSTATE 25006 as `ReadOnlySqlTransaction` (psycopg)
    or `read_only_sql_transaction`. Send writes to the transaction or session string.
  * **Transaction pooling.** Like the transaction string, so session state (prepared statements
    across transactions, `SET` without `LOCAL`, `LISTEN`) doesn't carry over.
  * **When no healthy replica is left** (all replicas lost at once, a rare double failure; the
    engine normally runs two), the read string has nowhere to go: new connections hang until your
    client's connect timeout (set one, for example `connect_timeout=10`), while the transaction and
    session strings keep working. It never falls back to the primary on its own.
  * **Same checks as the other strings.** TLS required, your allow-list, the per-login connection
    limit (counted on each replica separately from the primary), and Rotate or Turn off ends your sessions on the
    replicas too.

## Cache

Strata Cache is a Redis-compatible key-value cache for each project: sessions, rate limits, queues,
leaderboards, anything you'd keep in Redis. It runs on [Valkey](https://valkey.io) 8.1, the Linux
Foundation's fork of Redis, under the BSD-3-Clause licence (see "Licences" below). There are two
ways in:

  * the **HTTP API**, `POST /p/<project>/cache/v1`, in Upstash's REST format, so the
    `@upstash/redis` client works with it unchanged. For your servers and functions.
  * **Redis over TLS**, for any Redis client (ioredis, redis-py, redis-cli). Off until a project
    owner turns it on, and then only from the addresses they allow.

Open the project's **Cache** page (or **Engines**, **Cache**, **Enable**). Over the API:
`POST /v1/projects/<project>/services {"service": "cache"}`, a durable operation like every engine.
The page then shows how to connect, the usage against your plan, and a small key browser.

Where an operator hasn't turned Cache on (`CP_STRATA_CACHE=off`, the default), it isn't listed and
can't be enabled.

### Limits

| | Free | Pro | Committed |
|---|---|---|---|
| Memory (keys and values) | 30 MB | 256 MB | 1 GB |
| Commands a second (HTTP and TLS together) | 1,000 | 5,000 | 10,000 |
| Redis connections at once | 30 | 250 | 1,000 |
| One HTTP request, one value, one command over TLS | 1 MB | 8 MB | 8 MB |
| One HTTP response | 30 MB | 32 MB | 32 MB |
| Keys in one command | 64 (1,000 for `MGET`, `MSET`, `DEL`, `UNLINK`, `EXISTS`, `TOUCH`) | same | same |

A full cache refuses writes (HTTP `507` with code `cache_full`; over TLS, an error in the command's
place, `ERR unknown command 'strata-cache: the project's cache is full...'`, and once the meter has
seen it, `NOPERM` on writes) until keys are deleted or expire: reads and deletes keep working.
Nothing is evicted, so one key is never dropped to make room for another. Usage is measured every 30
seconds, every key exactly. Between measurements the HTTP API and the TLS proxy count, before each
command runs, the most it can add: its arguments plus a little for each (what a stored element
costs beyond its bytes); for `SETRANGE`, `SETBIT` and `BITFIELD`, the size they make (refused past
the plan's value size above); for `COPY`, `SUNIONSTORE`, `ZUNIONSTORE`, `SORT ... STORE` and the other
commands that store a copy of existing keys, their sources' size (up to twice, more for small
compact ones); for `XREADGROUP`, the pending entries it can add. So a burst can't run far past the
quota, over HTTP or TLS. `LMOVE`, `RPOPLPUSH` and `SMOVE` move, so they count as their arguments.

Over the commands a second, the HTTP API answers `429` and the TLS proxy stops reading your
connections until the next second; a batch bigger than a second's worth goes at the plan's rate.
Refused commands (`429`, `507`, or refused in a pipeline) aren't counted for usage.

One command may name a key once where a repeat redoes work (`SUNION s s ...`, `ZUNIONSTORE d 2 a a`,
`MGET a a`): it's refused with "the same key twice", over HTTP and TLS. A destination may also be a
source (`SUNIONSTORE a a b`), and `RENAME`, `COPY` and `LMOVE` (a rotation, `LMOVE q q LEFT RIGHT`)
may name one key twice.

A response whose replies are larger than the limit above is refused with `413` (the commands did
run): read large values in parts (`GETRANGE`, `LRANGE` with a range, `HSCAN`/`SSCAN`/`ZSCAN`). A
Redis client that leaves more than 64 MB of replies unread (32 MB for a minute) is disconnected by
the server.

Usage is recorded for billing as `cache.byte_hours` and `cache.commands` (not priced during the
preview).

**One shared cache for every plan.** All projects share one Valkey, each in its own key space with
its own Valkey user (below). A dedicated instance per Pro project is planned ("Pro, later"): on the
current staging cluster (three m7i.large nodes) a 1 GB instance per Pro project isn't affordable,
and the per-project user already isolates keys, commands and channels on the server itself. What a
shared server can't isolate: the plans' quotas together are more than the server, so a project at
its quota (Free included) is a neighbour of everyone; a project can be a little over its quota
until the next measurement; and a command over a project's own large keys takes server time in
proportion to them.

### The HTTP API

Only the project's **service_role** key is accepted (`Authorization: Bearer <key>` or `apikey:
<key>`). The anon key and your users' access tokens are refused with `403`
(`cache-service-role`): the cache has no per-user rules like row-level security, so a key in a
browser or a mobile app would hand every user every key. Call it from your server or functions.

```sh
# one command: a JSON array
curl https://<host>/p/<project>/cache/v1 \
  -H "Authorization: Bearer $SERVICE_ROLE_KEY" \
  -d '["SET", "greeting", "hello", "EX", "60"]'
# {"result":"OK"}

# a pipeline: an array of commands, an array of results
curl https://<host>/p/<project>/cache/v1/pipeline \
  -H "Authorization: Bearer $SERVICE_ROLE_KEY" \
  -d '[["INCR", "visits"], ["GET", "greeting"]]'
# [{"result":1},{"result":"hello"}]

# a transaction (MULTI/EXEC): /multi-exec, same shape
```

A command's error is `{"error": "..."}` (in a pipeline, in its place). With the header
`Upstash-Encoding: base64`, every string in the results comes back base64-encoded (except `OK`),
for binary values.

```js
import { Redis } from '@upstash/redis'

const redis = new Redis({
  url: 'https://<host>/p/<project>/cache/v1',
  token: process.env.SERVICE_ROLE_KEY,
})
await redis.set('greeting', 'hello', { ex: 60 })
const n = await redis.incr('visits')
```

Not over HTTP, with the reason in the error: blocking reads (`BLPOP` and the like: poll, or use
TLS), `SUBSCRIBE` (use TLS), `MULTI`/`EXEC` (use `/multi-exec`), scripts and functions, server and
connection commands. `KEYS` is refused: use `SCAN 0 MATCH user:*`, which only ever sees your keys.
`SCAN`'s cursor is opaque (pass back what you got; `"0"` means done), and an empty result with a
cursor other than `"0"` means keep going.

Keys are your own names (`greeting`); on the server they're `p:<project>:greeting` (the HTTP API
adds and removes the prefix).

### Redis over TLS

On the **Cache** page, under **Redis over TLS**:

1. **Turn on direct access** (project owner). This makes the project's Valkey user usable from
   outside, with a password of its own.
2. **Show password**: shown once and not kept (the reveal is audited,
   `cache.direct.password.reveal`). Lost it? **Rotate password**: the old one stops working and its
   connections close; the new one can be shown once.
3. **Allowed addresses**: nothing can connect until you list your servers' public addresses or
   ranges (`203.0.113.7`, `203.0.113.0/24`; at most 50). Ranges wider than the Postgres endpoint
   allows (so never `0.0.0.0/0`) and private ranges are refused. Taking an address off closes its connections.

The username is the project's ID. TLS is required (1.2 or later); the page shows the host, the port
(6380) and the CA certificate to trust. Clients speak the Redis protocol's arrays (RESP), as every
client library does: inline commands (typing `PING` into a raw `openssl s_client`) are refused and
close the connection, as does a second `AUTH` or `HELLO` on one connection, a `HELLO` with more
than one `AUTH`, and a value or command over the plan's size. Over TLS, keys are the server's names: start every key with
`p:<project>:` (ioredis's `keyPrefix` does it for you); anything else is refused with `NOPERM`.

```js
// ioredis
import Redis from 'ioredis'
import { readFileSync } from 'node:fs'

const redis = new Redis({
  host: '<cache host>', port: 6380,
  username: '<project>', password: process.env.CACHE_PASSWORD,
  tls: { ca: readFileSync('strata-cache-ca.pem') },
  keyPrefix: 'p:<project>:',
})
await redis.set('greeting', 'hello', 'EX', 60)   // the HTTP API's "greeting"
```

```python
# redis-py
import os
import redis

r = redis.Redis(host="<cache host>", port=6380, username="<project>",
                password=os.environ["CACHE_PASSWORD"], ssl=True,
                ssl_ca_certs="strata-cache-ca.pem", decode_responses=True)
pre = "p:<project>:"
r.set(pre + "greeting", "hello", ex=60)   # the HTTP API's "greeting"
```

Over TLS `SCAN`, `KEYS`, `RANDOMKEY`, `DBSIZE`, `INFO`, `CLIENT LIST` and `CLIENT TRACKING` are
refused (`NOPERM`): Valkey checks a user's key pattern against a command's key arguments only, and
these take none, so they would show every project's key names (verified on the pinned 8.1.12). To
list keys, use the HTTP API's `SCAN` or keep an index (a set) of your own. `SUBSCRIBE` and `PUBLISH`
work on channels starting with `p:<project>:`.

**Turn off direct access** closes every connection; the HTTP API keeps working.

### Isolation

Each project is one Valkey ACL user, named after the project, allowed:

  * keys matching `p:<project>:*` and channels `p:<project>:*`, nothing else;
  * an explicit list of data commands (strings, hashes, lists, sets, sorted sets, streams,
    HyperLogLog, geo, pub/sub); nothing that lists the whole keyspace or reveals other connections,
    no scripts, no `SELECT` (the server has one database), no `CONFIG`, `FLUSHALL`, `DEBUG` or
    `MODULE`.

The server enforces this for both ways in: the HTTP API signs in as the project's user too (with a
password only Strata holds), so a key the API got wrong is refused, never another project's. A
paused project's user is off (nothing works until it is restored); a full one may only read and
delete. The isolation canary (`POST /v1/platform/isolation-canary`, and the controller every five minutes)
tries, as project A, to read project B's cache: B's keys by name, `MGET`, `COPY`, `KEYS`, `SCAN` (all, and with B's
prefix), `RANDOMKEY`, `EVAL`, `INFO` and `CLIENT LIST`, plus B's HTTP API with A's keys and the
anon key, and checks that A's own reads still work. Where the TLS proxy is offered, it also tries,
over TLS, signing in as B after A (a second `AUTH`, a `HELLO` with both, a quoted inline `AUTH`) and
as the platform's own user.

### What happens when

| | |
|---|---|
| Disable Cache | The keys and the Valkey user are deleted (a durable operation; confirmed with `?confirm=true`). |
| Project paused (inactivity) | The user is turned off and connections close; restoring turns it back on. The keys stay. |
| Project transferred | The keys move with it. The HTTP API's internal password changes, direct access is turned off, its password and allow-list are cleared, and every connection closes. The new owner turns it back on. |
| Project deleted, organization offboarded | The keys and the user are deleted with the project. |

### Licences

  * **Valkey** (`valkey/valkey:8.1.12-alpine`, pinned by digest): BSD-3-Clause, © the Valkey
    contributors (and Redis Ltd. for code from before the fork). Unmodified; we run the upstream
    image.
  * **redis_exporter** (`oliver006/redis_exporter:v1.97.0`, pinned by digest; the cache's metrics):
    MIT.
  * The Python client `valkey` (already a dependency for shared limits): MIT.
  * `@upstash/redis`, ioredis and redis-py appear only in examples; customers install them
    themselves (MIT).

Neither licence requires anything of customers. BSD-3-Clause asks that redistributions keep the
copyright notice and that the contributors' names aren't used to endorse the product: we don't
redistribute the binary (customers use it as a service), and the console calls it "Strata Cache,
on Valkey", never "Valkey by ...". The operator side is in deploy/aws/README.md, "Strata Cache";
the alerts' runbook is [docs/runbooks/strata-cache.md](runbooks/strata-cache.md).

## Pipelines

A pipeline sends tables from your project to an external destination for analytics: your data
lake, your warehouse. The Pipelines page shows your primary database (with its region) and an arrow
to each destination; **Search pipelines** filters the list below.

### Add a pipeline (project owner)

**Add pipeline** asks three things:

  1. **Destination.**
     * **Amazon S3**: Apache Iceberg tables or Parquet files in your own bucket. First connect your
       AWS account and link the bucket (Settings, Integrations, AWS): Strata writes with your
       project's role, and S3 refuses the write if the bucket isn't in that account. The role needs
       `s3:PutObject` and `s3:GetObject` on the prefix.
     * **Fivetran**: see "Fivetran" below (it creates the pipeline for you).
     * Webhooks and Kafka are not offered yet.
  2. **Tables.** Each needs a primary key. Choose the mode:
     * **Full refresh**: every row, every run; the destination's copy is replaced.
     * **Incremental**: only rows whose cursor column (an `updated_at` timestamp, or an increasing
       id) moved past the last run. Inserts and updates are seen, deletes are not (run a full
       refresh now and then if you delete rows). Keep `updated_at` current with a trigger.
  3. **Schedule.** Every 15 minutes, hourly, daily, or manual only. Free: one pipeline, at most
     daily. Pro: up to 20, as often as every 15 minutes.

### What lands in the bucket

Under the prefix you chose (by default `strata/<project>/<pipeline>/`):

  * **Iceberg**: a catalog (`_strata/catalog.db`, SQLite) and one table per source table, namespace
    = schema. Read it with DuckDB (`iceberg_scan('<metadata.json>')`, the path is in the run's
    details), Spark or Trino with a SQL catalog, or register the metadata file in Snowflake or
    Athena.
  * **Parquet**: `<schema>.<table>/run=<run id>/part-00000.parquet` and a
    `<schema>.<table>/_strata_manifest.json` listing the files to read: the latest run for a full
    refresh, every run for incremental. Older full-refresh runs stay until a lifecycle rule on the
    bucket removes them.

Every row gets two extra columns: `_strata_synced_at` and `_strata_run_id`. With incremental runs a
row updated twice is there twice; the newest `_strata_synced_at` per primary key is its current
version.

### Runs

**Run now** starts a run immediately (and wakes a sleeping database). Scheduled runs never wake a
sleeping database: the pipeline shows *Paused* and catches up once the database is awake. A
pipeline runs one run at a time. Click a pipeline to see its runs: rows, size, tables done, and why a
run failed (S3's error code, never a key or a value). A failed run can be retried from the
Operations page; it continues from the step that failed. Once a newer run of the pipeline has
succeeded, an older failed run can't be retried (409): the newer run already delivered its data, and
the retry would publish older rows over it. Start a new run instead.

Changing a table's cursor column (or its primary key) restarts that table: the next incremental run
reads it from the beginning, since a position in the old column means nothing for the new one. The
other tables keep their place. A column added at the source appears in the destination from the
next run (Iceberg tables gain the column; older rows have it empty).

### Why not change data capture (logical replication)

Tailing the write-ahead log needs a replication slot and a role with the REPLICATION attribute. On
Strata's shared engine both are cross-tenant risks: a slot nobody reads keeps WAL until the
engine's disk is full (for every project on it), and a REPLICATION role can stream every tenant's
changes. No per-pipeline cap removes that, so pipelines read with ordinary queries instead. It may
come for dedicated engines.

## Fivetran

Fivetran moves data between hundreds of apps and warehouses. Strata works with it both ways. First,
on the Pipelines page, **Connect Fivetran** with an API key and secret (in Fivetran: Settings, API
Config). Strata checks them, keeps them write-only, and calls only `api.fivetran.com`. Both ways use
the Postgres endpoint, so turn that on first (Connect).

### Load data into Strata (Strata as a Fivetran destination)

**Use Strata as a Fivetran destination** does three things:

  1. creates a loader login that can create schemas of its own and temporary tables in your
     database, and nothing else (it can't read your tables). It can't give a schema the name of
     one of your project's roles (such as your database's owner role, whose sessions look in a
     schema of their own name first), nor install extensions;
  2. adds Fivetran's addresses for its region to your allow-list;
  3. creates a Fivetran destination (and its group) pointing at your project, and runs Fivetran's
     setup tests. Their results are shown; **Run setup tests** runs them again.

Then add connectors in Fivetran (Salesforce, HubSpot, Stripe...) to that destination: each lands in
a schema of its own in your project, which you can query from the SQL editor. **Remove** deletes
the destination in Fivetran and the loader login; the loaded data stays in your project.

### Replicate to your warehouse (Strata as a Fivetran source)

You need a warehouse already set up as a destination in Fivetran. **Replicate tables with Fivetran**:
choose that destination, the tables, and how often. Strata creates a read-only login that can read
exactly those tables, adds Fivetran's addresses to the allow-list, and creates a Fivetran PostgreSQL
connection that finds new and changed rows with queries (Fivetran's query-based method, `xmin`), not
logical replication. The connection appears as a node on the Pipelines canvas with its last sync;
**Sync now** asks Fivetran to sync and waits for it. Changing the pipeline's tables changes what the
login can read.

Rotating either login's password updates Fivetran too. Fivetran's addresses come from Fivetran's
documentation and can change: compare them with your destination's connection page in Fivetran
(Edit connection, IPs / Host Names) and add any that differ under Connect. Fivetran's dbt
transformations are not part of this integration.

- **Your guardrails on Strata** (the card's *What bounds Strata in your AWS account*): what Strata
  can do in your account is the role's policies ∩ its **permissions boundary** (the template's
  optional `PermissionsBoundary` parameter: the ARN of a managed policy of yours) ∩ your AWS
  Organizations **SCPs** (and **RCPs** on your resources) ∩ the **session policy** Strata passes on
  every AssumeRole. The card shows the session policy in use, checks a stricter one as AWS IAM JSON
  (at most 2,048 characters, AWS's limit; `POST /strata/v1/iam/validate-aws-session-policy`), reads
  the role's attached and inline policies and boundary through the role itself if it may
  (`iam:GetRole`, `iam:ListAttachedRolePolicies`, `iam:ListRolePolicies`: read-only;
  `POST .../aws/role:inspect`), and links **IAM Access Analyzer**'s findings. An SCP that keeps
  every `StrataAccess-*` role read-only:

  ```json
  {"Version": "2012-10-17", "Statement": [{"Sid": "StrataReadOnlyEverywhere", "Effect": "Deny",
    "NotAction": ["s3:Get*", "s3:List*", "lambda:InvokeFunction", "sts:GetCallerIdentity"], "Resource": "*",
    "Condition": {"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/StrataAccess-*"}}}]}
  ```

## AWS IAM

Two things, both in **Organization settings, Access** (`/dashboard/org/<id>/access`):

- **Sign in to Strata with your AWS IAM role**: CI jobs, Lambda functions, EC2 instances and people
  with `aws sso login` use the AWS credentials they already have. No Strata key to store.
- **IAM policies on Strata**: the same JSON policy language and evaluation logic as AWS IAM, with
  `strata:` actions, to say who may do what: read-only for one project, no deletes outside business
  hours, keys only with two-factor sign-in, only from the office network. Plus organization-wide
  **guardrails** (like AWS Organizations SCPs) and a **policy simulator**.

Code: [`control_plane/iam/`](../control_plane/iam) (the engine, the action catalog, enforcement,
federation) and [`control_plane/strata/iam/`](../control_plane/strata/iam) (the console's API);
tests: [`tests/test_iam_policy_engine.py`](../tests/test_iam_policy_engine.py),
[`tests/test_strata_iam.py`](../tests/test_strata_iam.py). Every action: [iam-actions.md](iam-actions.md).

### Sign in with your AWS role, in 3 steps

1. **In Strata** (an organization owner): *Access*, *IAM trust bindings*, *Add a binding*: your AWS
   account ID, the role(s) that may sign in (`arn:aws:iam::123456789012:role/StrataDeploy`, or
   `…:role/ci-*`), what they get (viewer, editor or owner of one project or of every project in the
   default workspace; or no role, only policies) and the longest session (≤ 1 hour).
2. **Where the AWS credentials are**:

   ```bash
   cpctl --url https://strata.example.com iam login --org <org-id>
   ```

   It uses the standard AWS credential chain (environment, `--profile`, SSO, an instance or task
   role), saves a Strata token of at most an hour in `~/.config/cpctl.json`, and prints who you are.
   `--print-token` prints the token instead.
3. **Use the token** as a Bearer token: `/v1`, `/strata/v1`, and a project's MCP server
   (`/p/<project>/mcp`: read tools with view access, `apply_migration` with edit access).

How it works, and why it's safe: the CLI asks Strata for a **nonce** (single use, 5 minutes, for
your organization), signs an `sts:GetCallerIdentity` request with your AWS credentials with the
nonce as a **signed header** (`X-Strata-IAM-Nonce`), and sends Strata only the signed request.
Strata checks it (only `sts.amazonaws.com` or `sts.<region>.amazonaws.com`, only that action, the
nonce signed and unused, signed within 5 minutes), sends it to AWS STS, and STS answers who signed
it. Your AWS keys never leave your machine, and the signed request can't be reused.

Without the CLI, in Python (botocore):

```python
import base64, botocore.session, httpx
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest

STRATA, ORG = "https://strata.example.com", "<org-id>"
nonce = httpx.post(f"{STRATA}/v1/iam/nonce", json={"org_id": ORG}).json()["nonce"]
body = "Action=GetCallerIdentity&Version=2011-06-15"
req = AWSRequest(method="POST", url="https://sts.amazonaws.com/", data=body,
                 headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                          "X-Strata-IAM-Nonce": nonce})
SigV4Auth(botocore.session.Session().get_credentials(), "sts", "us-east-1").add_auth(req)
token = httpx.post(f"{STRATA}/v1/iam/login", json={
    "org_id": ORG, "method": "POST", "url": "https://sts.amazonaws.com/",
    "headers": dict(req.headers.items()), "body": base64.b64encode(body.encode()).decode()}).json()["token"]
```

In JavaScript (AWS SDK v3's signer):

```js
import { SignatureV4 } from "@smithy/signature-v4";
import { Sha256 } from "@aws-crypto/sha256-js";
import { defaultProvider } from "@aws-sdk/credential-provider-node";

const { nonce } = await (await fetch(`${STRATA}/v1/iam/nonce`, { method: "POST",
  headers: { "content-type": "application/json" }, body: JSON.stringify({ org_id: ORG }) })).json();
const body = "Action=GetCallerIdentity&Version=2011-06-15";
const signer = new SignatureV4({ service: "sts", region: "us-east-1", credentials: defaultProvider(), sha256: Sha256 });
const signed = await signer.sign({ method: "POST", protocol: "https:", hostname: "sts.amazonaws.com", path: "/", body,
  headers: { host: "sts.amazonaws.com", "content-type": "application/x-www-form-urlencoded; charset=utf-8",
             "x-strata-iam-nonce": nonce } });
const { token } = await (await fetch(`${STRATA}/v1/iam/login`, { method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({ org_id: ORG, method: "POST", url: "https://sts.amazonaws.com/",
                         headers: signed.headers, body: btoa(body) }) })).json();
```

What a binding can check, and its limits:

- **Who**: `aws:PrincipalArn` (the role ARN, normalized from the assumed-role session; no path,
  because GetCallerIdentity doesn't say it, so write role patterns without one), `aws:PrincipalAccount`,
  `aws:userid` (`AROA…:<session name>`), `aws:username` (the session name). Optional binding
  **conditions** use these plus `aws:SourceIp` and `aws:CurrentTime` (an IAM `Condition` block).
- **Session tags and MFA**: GetCallerIdentity returns neither, so Strata can't check an AWS
  session's tags or whether it used MFA. Put those requirements in the role's **trust policy** in
  AWS (`aws:RequestTag/…`, `aws:MultiFactorAuthPresent` on `sts:AssumeRole`), so only sessions that
  meet them exist; and set **Strata tags** on the binding (`strata:PrincipalTag/<key>`) for policies.
- **IAM users** (long-lived keys) only when the binding says so; the root user and federated-user
  sessions never.
- **Private data per AWS session**: everyone signing in through a binding is one Strata identity
  for permissions, but the assistant's conversations, private memories (`/memories/me`), records
  and pending approvals belong to the AWS session identity (`aws:userid`: the role's ID and the
  session name; an IAM user's ID), so Alice and Bob through one role don't see each other's.
  Whoever may assume the role picks the session name: pin it in the role's trust policy
  (`"StringEquals": {"sts:RoleSessionName": "${aws:username}"}`), or use IAM Identity Center,
  which names sessions after the person. Data from before this (kept per binding) is visible to no
  session; it expires with the usual retention, and deleting the binding deletes it and its
  sessions' data.
- **Postgres**: there is no Postgres wire endpoint in Strata yet (projects are reached through the
  REST API, `/pg/v1/query` and MCP), so there's no IAM database auth token like RDS's. When a wire
  endpoint exists, the same exchange can mint a 15-minute password for a role mapped from the binding.

### Write a policy

*Access*, *Policies*, *Create policy*. The editor numbers lines, and *Validate* shows each problem
on its line, as IAM Access Analyzer would: unknown actions, condition keys or operators, resource
ARNs Strata doesn't have, wrong value types, size. Then **Attach** it to a member, an agent token,
an IAM trust binding (permissions or permissions boundary) or an OAuth app (a cap).

- **Actions**: `strata:<Verb><Noun>`, e.g. `strata:GetProject`, `strata:DeleteProject`,
  `strata:ExecuteSql`, `strata:RevealKeys`, `strata:RestoreBackup`, `strata:ManageMembers`; wildcards
  (`strata:Get*`). The full list, and which check each one is: [iam-actions.md](iam-actions.md)
  (also `GET /v1/iam/actions`). What Strata does in your own AWS account and on an Enterprise MCP
  server has its own actions, none of them a `Get`/`List`/`Describe`: `strata:CallAws`,
  `strata:WriteAwsStorage`, `strata:InvokeFunction`, `strata:ReadFunctionLogs`,
  `strata:InvokeEnterpriseMcpWriteTool` (a tool that isn't read-only; every tool also needs
  `strata:InvokeEnterpriseMcpTool`).
- **Resources**: `arn:strata:<region>:<org-id>:project/<project-id>`, `…:workspace/<id>`,
  `…:organization/<org-id>`, wildcards. Nothing finer than a project: no check in Strata names a
  table, branch or bucket (row-level security is how a project limits its own end users).
- **Conditions** (all of them listed in [iam-actions.md](iam-actions.md)): every IAM operator (`StringEquals`, `StringLike`, `ArnLike`, `NumericLessThan`,
  `DateGreaterThan`, `Bool`, `IpAddress`, `NotIpAddress`, `Null`, …, `…IfExists`, `ForAllValues:` and
  `ForAnyValue:`), on the keys Strata evaluates: `aws:SourceIp` (the real client address, behind the
  load balancer and CloudFront), `aws:CurrentTime`, `aws:SecureTransport`,
  `aws:MultiFactorAuthPresent` and `strata:MfaAge` (members: did their sign-in use two-factor
  authentication, and how long ago), `aws:PrincipalArn` / `aws:PrincipalAccount` (AWS sign-ins),
  `strata:PrincipalType` (`member`, `agent`, `iam`, `service`), `strata:PrincipalTag/<key>`,
  `strata:Environment`, `strata:ProjectPlan`, `strata:RequestedRegion`, `strata:ProjectId`,
  `strata:Client`. Variables: `${strata:PrincipalId}`, `${aws:username}`, `${strata:PrincipalTag/project}`, …
- **Limits**: 6,144 characters (spaces not counted), 50 statements, 10 policies per identity.

Examples:

```json
{"Version": "2012-10-17", "Statement": [{"Sid": "ReadOnlyShop", "Effect": "Allow",
  "Action": ["strata:Get*", "strata:List*", "strata:Describe*"],
  "Resource": "arn:strata:*:<org-id>:project/<project-id>"}]}
```

```json
{"Version": "2012-10-17", "Statement": [
  {"Sid": "NoDeletesBefore9", "Effect": "Deny", "Action": "strata:Delete*", "Resource": "*",
   "Condition": {"NumericLessThan": {"strata:CurrentHour": "9"}}},
  {"Sid": "NoDeletesFrom18", "Effect": "Deny", "Action": "strata:Delete*", "Resource": "*",
   "Condition": {"NumericGreaterThanEquals": {"strata:CurrentHour": "18"}}},
  {"Sid": "NoDeletesAtWeekends", "Effect": "Deny", "Action": "strata:Delete*", "Resource": "*",
   "Condition": {"StringEquals": {"strata:DayOfWeek": ["Sat", "Sun"]}}}]}
```

(Hours are UTC. AWS itself has no time-of-day key, only `aws:CurrentTime`, a full date and time;
`strata:CurrentHour` and `strata:DayOfWeek` are Strata's own. A date window works as in AWS:
`DateGreaterThan` / `DateLessThan` on `aws:CurrentTime`.)

```json
{"Version": "2012-10-17", "Statement": [{"Sid": "KeysNeedMfa", "Effect": "Deny",
  "Action": "strata:RevealKeys", "Resource": "*",
  "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}]}
```

```json
{"Version": "2012-10-17", "Statement": [{"Sid": "OfficeOnly", "Effect": "Deny", "Action": "*",
  "Resource": "*", "Condition": {"NotIpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}}]}
```

**Import an AWS policy**: *Import an AWS IAM policy* shows which statements apply to Strata
(`strata:` actions), warns about AWS actions (`s3:`, `ec2:`, …) that never apply, and turns the
rest into a Strata policy.

### How a request is decided

Exactly AWS's logic. A request is denied unless something allows it; an explicit **Deny** anywhere
wins; then:

1. **Guardrails** (*Access, Guardrails*): if the organization has any, one must Allow the action.
   They bind everyone, owners included, on every path (API, console, MCP, the assistant, the
   terminal, OAuth apps). A guardrail grants nothing by itself: start from `"strata:*"` and Deny
   what you don't want. Owners can always see and turn off guardrails and use the simulator (no
   lock-out).
2. **Identity**: the principal's **role** counts as its managed policy (`StrataOwnerAccess`,
   `StrataAdministratorAccess`, `StrataDeveloperAccess`, `StrataReadOnlyAccess`), decided exactly as
   before; policies attached to it add Allows (for the actions they name, on the resources they
   name) and Denies.
3. **Permissions boundary**: if attached, it must Allow too.
4. **Caps**: an agent token's policies (it never gets more than the person who made it: the
   person's own policies can only narrow), an OAuth app's cap.

With no policy attached anywhere in the organization, nothing changes: roles decide alone. Changes
take effect on the **next request**. Denials are in the audit log with the deciding policy and
statement (`iam:explicit-deny:<policy>/<Sid>`), and under *Access, Activity*.

The **policy simulator** (*Access, Policy simulator*) answers Allow or Deny for a member, agent token
or IAM binding, an action, a resource and a context you set (time, IP, MFA, tags…), with the
statement that decided, and can try a draft policy before you save it.

Guardrail examples:

```json
{"Version": "2012-10-17", "Statement": [
  {"Sid": "Everything", "Effect": "Allow", "Action": "strata:*", "Resource": "*"},
  {"Sid": "NoDeletes", "Effect": "Deny", "Action": ["strata:DeleteProject", "strata:DeleteOrganization"], "Resource": "*"}]}
```

```json
{"Version": "2012-10-17", "Statement": [
  {"Sid": "Everything", "Effect": "Allow", "Action": "strata:*", "Resource": "*"},
  {"Sid": "NoMachineMigrations", "Effect": "Deny", "Action": ["strata:ApplyMigration", "strata:ExecuteTeradataStatement"],
   "Resource": "*", "Condition": {"StringEquals": {"strata:PrincipalType": ["agent", "iam"]}}}]}
```

### Where each action is enforced, and the limits

- **The API** (`/v1`, `/strata/v1`, so the console and the CLI): every `authorize` and tenant-admin
  check goes through the IAM enforcement point.
- **MCP** (agent tokens and AWS sign-ins), **the assistant** and **the terminal**: each tool call or
  `sql` command is checked (`strata:ExecuteSql`, `strata:ListTables`, `strata:ApplyMigration`, …);
  opening the terminal is `strata:UseTerminal`.
- **Notebooks**: `strata:RunNotebook` and then the cell's engine action: `strata:ExecuteSql` for
  read-only SQL, `strata:RevealKeys` for SQL that changes data (the SQL editor's rule),
  `strata:QueryTeradata` or `strata:ExecuteTeradataStatement` for Teradata.
- **OAuth apps' tokens** on a project's REST API, storage and MCP: `strata:CallDataApi` and
  `strata:CallMcpServer` (guardrails and the app's cap; keys: `strata:OAuthClientId`,
  `strata:OAuthScopes`, time).
- **Not covered**: the dashboard's SQL editor and table editor, and your own servers, use the
  project's **API keys**, which are bearer secrets, not identities: control who can get them with
  `strata:RevealKeys` (and `strata:RotateKeys`). A few read checks are role lookups that don't name
  an action (whether a member can see the organization's billing, the project list's filter): a
  policy that grants an action doesn't add a project to someone's list; a Deny still refuses each
  request. Platform operators' time-limited grants aren't subject to customer policies.
- **Who manages it**: owners (administrators can read). Nobody changes their own attachments,
  boundary or tags, or a policy attached to them. Security: TM-IAM-1 to TM-IAM-11 in the
  [threat model](threat-model.md).
- **API**: `GET /strata/v1/orgs/{id}/iam`, `POST …/iam/policies`, `PATCH|DELETE …/iam/policies/{pid}`,
  `POST …/iam/validate` (`mode`: identity, guardrail, import, aws-session), `POST|DELETE …/iam/attachments`,
  `PUT …/iam/tags/{type}/{id}`, `POST|PATCH|DELETE …/iam/bindings`, `POST …/iam/simulate`,
  `GET …/iam/decisions`; `POST /v1/iam/nonce`, `POST /v1/iam/login` (also under `/strata/v1/iam/`),
  `GET /v1/iam/actions`.

## Dashboards

The **Dashboards** page (right after Analytics in the sidebar) holds a project's dashboards: cards
of widgets, each one SQL statement shown as a number (KPI), a line (time series, optionally grouped
into up to four series plus "Other"), a bar chart (top values, or a histogram) or a table.

- **Create from table.** Pick a table: Strata profiles it as the read-only role (column types,
  row count, and from the first 100,000 rows each column's null rate, distinct values and, for
  numbers and times, min and max) and proposes a row count KPI; counts per day (per week when the
  data spans more than a year) for each timestamp or date column; the top 10 values of each
  low-cardinality text or boolean column (2 to 50 distinct values); a total, an average and a
  20-bucket histogram for each numeric column (identifiers such as `id`, `*_id` and uuids are
  left out); and the latest 20 rows. The wizard previews them; untick any before saving. When the
  AI assistant is set up, "Also ask the AI assistant" adds up to three suggestions of its own
  (it sees the profile without any text values); it is optional, and a failure there only adds a
  note.
- **From a query** makes a one-widget dashboard; **Add widget** adds one. Leave the chart on
  "Pick from the result" and it is chosen from the first result (one numeric row: a number; a
  time column and a number: a line; a label and a number: a bar; otherwise a table).
- **Edit mode:** reorder, edit (SQL, chart, x/value/group-by columns, full width) and remove
  widgets, rename or delete the dashboard.
- **Refresh:** "Refresh now" for the whole dashboard or one widget, and a schedule: off, every 5
  or 15 minutes, hourly or daily. The page shows "Refreshed 3 min ago · next in 12 min" and
  reloads itself shortly after each scheduled refresh.

**How widgets run.** Exactly like the AI tools' read-only SQL: as the project's
`<owner>_readonly` role through its own login (it can't switch to the owner), in a `READ ONLY`
transaction with a 2 s lock timeout, one query (no `; DELETE ...` tail, no `SET` or `DO`),
under the 15 s statement timeout and the 20 s wall-clock deadline. A widget can't write, take a lock that blocks writers, or read password hashes. A widget on an
analytics session runs in the session's sandboxed DuckDB runner on a read-only connection. Each
widget keeps at most 2,000 rows and 1 MB of JSON (64 KB per value); a cut result says so. A failed
widget shows its error; the others still refresh. A dashboard refresh has a 90 s budget: widgets
not started by then are marked skipped.

**Where they live.** Definitions, schedules and the latest results are control-plane rows
(`strata_dashboards`, `strata_widgets`), not tables in the project's database. Resetting or
restoring `main` doesn't take dashboards back in time, and branches don't copy them. Widgets
always read `main` (or the chosen analytics session). Deleting the project deletes its dashboards.

**Scheduled refreshes** run in the controller's pass:
- Each pass claims at most 10 due dashboards, one at a time, with a lease (a conditional `UPDATE`
  that only one controller replica can win, held for 10 minutes; a replica that dies mid-refresh
  loses it then). It runs 4 widgets at a time and claims nothing more after 60 s. A manual refresh
  takes the same lease, so the two never run together (a second one gets 409).
- **A sleeping database is not woken.** If the project's database has scaled to zero, the
  dashboard shows "Paused while the database sleeps" and is looked at again every 5 minutes (or
  its schedule, if shorter); it refreshes once the database is awake. Scheduled queries don't
  count as activity either, so a 5-minute schedule doesn't keep a Free database awake.
  "Refresh now" wakes it, like any request. An analytics session that is parked is skipped the
  same way.
- Failures are recorded per widget and never fail the controller's pass.
- Every refresh is a project log entry (source **Dashboards**, service `strata-dashboard`) with
  the trigger (`manual` or `schedule`), widget and failure counts, duration and the first error.
  They are not counted as API requests in Reports.

**Who can do what.** Viewers see dashboards and their results; editors and owners create, edit,
refresh and delete them. An identity bound to a non-production environment is refused, as for the
keys, the assistant and analytics (widgets read production's data). Another organization gets
404.

API (organization token):

| Method and path | |
|---|---|
| `GET /strata/v1/projects/{id}/dashboards` | List (without results) |
| `POST /strata/v1/projects/{id}/dashboards` | Create: `{title, source: postgres\|analytics, session_id, refresh, widgets: [...]}` |
| `GET/PATCH/DELETE /strata/v1/projects/{id}/dashboards/{dsh}` | Get with results; change `title`, `refresh`, `source`, `order` (widget IDs) |
| `POST .../dashboards/{dsh}:refresh` | Refresh every widget now |
| `POST .../dashboards/{dsh}/widgets` | Add: `{title, query, chart: auto\|number\|line\|bar\|table, x, y, group_by, options: {wide, histogram}}` |
| `PATCH/DELETE .../dashboards/{dsh}/widgets/{wdg}`, `POST ...:refresh` | Edit (a changed query runs again), remove, refresh one |
| `POST .../dashboards:from-table` | `{table, preview: true}` returns the profile and proposals; `{table, title, refresh, widgets?}` creates and refreshes (`ai: true` adds suggestions) |
| `POST .../dashboards:from-query` | `{title, query, chart?, refresh}` |

**Exact numbers in results.** The SQL editor (`/pg/v1/query`), MCP `execute_sql` and analytics
queries return `numeric`/`DECIMAL` values as their exact text (`"806663.00"`), and integers beyond
2^53 as text, because a browser's numbers would drop trailing zeros or digits. Each result also
names its columns' types, and the grids right-align numeric columns. Importing a table into
analytics keeps `numeric(p,s)` columns as `DECIMAL(p,s)`. The REST API is unchanged: JSON numbers,
as PostgREST returns them.

## Notebooks

The **Notebooks** page (after the SQL editor in the sidebar) keeps queries and notes together, like
a Jupyter notebook or saved SQL snippets taken further. A notebook is an ordered list of cells:

| Cell | Runs | Who may run it |
|---|---|---|
| **SQL (Postgres)** | One statement, read-only, on the project's `main` database | Viewers and up |
| **SQL** with **Allow changes** | As the project's owner, several statements allowed (as in the SQL editor) | Editors (and `strata:RevealKeys`) |
| **Analytics (DuckDB)** | On one of the project's analytics sessions (the latest unless the cell names one), with the shared NYC taxi, TPC-H and TPC-DS datasets readable; read-only unless **Allow changes** | Editors, as on the Analytics page |
| **Teradata** | On the Teradata system attached to Elastic Compute (only when one is); read-only unless **Allow changes** | Editors, with `strata:QueryTeradata` / `strata:ExecuteTeradataStatement` |
| **Markdown** | Never: notes, headings, lists, `code`, quotes and http(s) links. HTML in it is shown as text | — |

There are **no Python cells**. Strata has no general-purpose sandbox for running code (the dbt
runner's sandbox runs dbt and nothing else), and a notebook isn't a good enough reason to add a
new way to run arbitrary code next to the platform. Notebooks run queries only.

**Working with a notebook.**
- **New notebook**, **Import .ipynb**, and on each card **Duplicate** and **Delete**. Click the title
  to rename it. Changes save themselves a second after you stop typing ("Saved · version 4").
- Add cells with the **+ SQL / Analytics / Teradata / Markdown** bars between cells; move cells up and
  down, change their type, delete them. Double-click a Markdown cell (or **Edit**) to change it.
- **Run** a cell (or Ctrl/⌘+Enter in it), or **Run all**: the cells run one after another, in order,
  and stop at the first error, which is shown in its cell (with the SQLSTATE or Teradata error code
  and the next step). **Cancel** stops the run: no further cell starts, and the page stops waiting
  for the one in flight. A statement already sent still finishes on the server within its time
  limit (15 s for SQL, 30 s for analytics, Teradata's request deadline); nothing is left running
  beyond it.
- Each result shows its row count, how long it took, and whether it was cut ("truncated": more rows
  than the cap, or values longer than 64 KB). Results are a table, or a quick **Line** or **Bar**
  chart (the dashboards' charts) with the X and Y columns you pick.
- **Add to dashboard** (SQL and Analytics cells) makes a dashboard with the cell's query as its
  widget, with the chart you picked (the dashboards' `:from-query`). Dashboards don't take
  parameters, so a cell with `{{name}}` placeholders has to be written out first.
- **Export** as `.ipynb` (nbformat 4) or `.sql`. In `.ipynb`, Markdown cells are markdown cells and
  the others are code cells tagged with the cell metadata `strata_kind` (`sql`, `analytics`,
  `teradata`); parameters and the title are in the notebook's `metadata.strata`. Exports carry no
  results. The `.sql` file is the cells in order, each kind and the Markdown as comments.

**Parameters.** Define parameters at the top (name, type: text, number or date, and a default) and
use them in any SQL, Analytics or Teradata cell as `{{name}}`. The value you type in "Run with" is
for your runs in this tab; empty means the default. Values are **bound as query parameters**:
`{{name}}` becomes `$1` for Postgres and DuckDB and `?` for Teradata, and the value travels separately,
so it can't change the SQL (`Paris' or '1'='1` is compared as text). Numbers and dates are checked
before anything runs. Because a parameter is a value:

- write `city = {{city}}`, not `city = '{{city}}'`; a placeholder inside quotes, a quoted identifier
  or a `$$` body is refused (`name like '%' || {{q}} || '%'` works);
- a parameter can't stand for a table or column name;
- a cell with parameters runs one statement, even with **Allow changes**;
- don't mix `{{name}}` with your own `$1` or `?` markers in one cell. `{{...}}` in a comment is left
  alone.

**Saved results.** With **Save results with the notebook** on (the default), each cell's last
result is kept with it: the first 100 rows and at most 256 KB of JSON (the cell says "first 100
rows kept"), and when it was saved ("results saved 3 min ago"), or its error. Results are saved
from editors' runs of the cell's saved text; a viewer's run, or a run of text not saved yet, is
shown but not saved. Changing a cell's text clears its saved result. **Clear outputs** removes them
all; turning saving off does too. Saved results may contain whatever the query returned, so they
are as sensitive as the data: anyone who can read the project can read them.

**Two tabs, two people.** Every save names the version it started from. If someone else (or another
tab) saved first, the save is refused (409) and the page says so, keeping your edits: **Load the
latest** or **Save mine over it**. Nothing is overwritten silently.

**Import.** An `.ipynb` file of up to 2 MB, nbformat 4. Markdown cells stay Markdown; code cells
tagged `strata_kind` keep their kind; untagged code cells are SQL in a SQL notebook (kernel or
language `sql`), and in another language (a Python notebook) become a Markdown code block, kept but
never run. Raw cells, unknown cell types and every output are ignored. Nothing runs on import.

**Limits.** 200 notebooks a project, 200 cells a notebook, 100 KB a cell, 2 MB of cells in all, 50
parameters; 60 cell runs a minute per project (shared by every API server of the region). Results
come back like the SQL editor's: at most 1,000 rows and 4 MB (Teradata and analytics have their own
caps), each value up to 64 KB.

**Who can do what.** Viewers open, export and run read-only SQL cells (`strata:GetNotebook`,
`strata:RunNotebook`, `strata:ExecuteSql`). Editors and owners also create, change, import,
duplicate and delete notebooks and clear their results (`strata:ManageNotebooks`), and run Analytics,
Teradata and **Allow changes** cells. Writes follow the SQL editor's rules: it runs with the
project's service key, which only editors can reveal, so a notebook's writing SQL needs editor
access and `strata:RevealKeys`, runs as the owner, and its SQL's digest and first 200 characters go
to the audit trail. Every run is audited (`notebook.run`: the cell, kind, whether it writes, the
parameter names and a SHA-256 of the SQL; never parameter values). An identity bound to a
non-production environment is refused, and another project's or organization's notebook is 404.

**Where they live.** Notebooks and cells are control-plane rows (`strata_notebooks`,
`strata_notebook_cells`, recovery tier 1 like dashboards), not tables in the project's database.
Cells run on `main`. Deleting the project deletes its notebooks.

**AI.** The assistant and MCP agents can read notebooks with `list_notebooks` and `get_notebook`
(`strata:GetNotebook`): titles, parameters and cells, never saved results. They can't change or run
them.

API (organization token):

| Method and path | |
|---|---|
| `GET /strata/v1/projects/{id}/notebooks` | List (without cells), with the limits and whether you can edit |
| `POST /strata/v1/projects/{id}/notebooks` | Create: `{title, params: [{name, type, default}], cells: [{kind, source, options}], save_outputs}` |
| `GET /strata/v1/projects/{id}/notebooks/{nbk}` | Get, with cells and saved results |
| `PUT .../notebooks/{nbk}` | Save it whole: `{version, title, params, cells: [{id?, kind, source, options: {writes, session_id, chart, x, y}}], save_outputs}`; 409 with `details.current_version` if `version` is stale |
| `PATCH .../notebooks/{nbk}` | `{version, title?, save_outputs?}` |
| `DELETE .../notebooks/{nbk}` | Delete |
| `POST .../notebooks/{nbk}:duplicate` | Copy (without results) |
| `POST .../notebooks/{nbk}:clear-outputs` | Remove every saved result |
| `POST .../notebooks/{nbk}/cells/{nbc}:run` | `{params: {name: value}}`; `source`, `kind`, `options` to run unsaved text (not saved) |
| `POST .../notebooks/{nbk}:run` | Run every saved cell in order, stopping at the first error: `{results, stopped_at, ran}` |
| `GET .../notebooks/{nbk}/export?format=ipynb\|sql` | The file |
| `POST .../notebooks:import?title=` | The `.ipynb` file as the body |

## Transformations (dbt)

Your app writes raw tables (`orders`, `customers`...). For reporting you usually want cleaned-up,
combined tables: "orders per day", "revenue per customer". **dbt** is the standard tool for that:
you write each table as a `SELECT` (a *model*), dbt figures out the order to build them in, builds
them in your database and tests them. The **Transformations** page (after Dashboards in the
sidebar) runs dbt for you, in your project's own database, by hand or on a schedule.

### 1. Get a dbt project

Pick one on **Transformations → Set-up**:

- **Starter project** (quickest). Strata looks at your tables and writes a small project: a
  *staging* view per table (`stg_orders`: every column, one row per row) and a few *marts*
  (`orders_per_day`, `table_row_counts`), with `unique` and `not_null` tests on primary keys.
  **Download the .zip** to edit it.
- **Your GitHub repository.** Connect the repository first (Settings → GitHub). Put the dbt
  project in a `dbt/` folder (the folder is a setting) on the production branch:

  ```
  dbt/
    dbt_project.yml          name: shop, profile: shop, model-paths: [models]
    models/
      staging/stg_orders.sql select id, total, created_at from {{ source('app', 'orders') }}
      staging/_sources.yml   sources: [{name: app, schema: public, tables: [{name: orders}]}]
      marts/orders_per_day.sql
  ```

  You don't need a `profiles.yml`: Strata writes its own (any in the repository is ignored).
- **Upload a .zip** of the project folder (5 MB at most).

Two things are different from running dbt on your laptop: dbt here has **no internet**, so
packages (`dbt_utils`...) must be committed (run `dbt deps` locally and commit `dbt_packages/`, or
use `local:` packages); and **Python models** aren't supported (Postgres builds SQL models).

### 2. Run it

Press **Run dbt build**. The run's log streams in; afterwards each model and test shows its status
and time, and failures are listed at the top. Models build in the **`analytics`** schema (the
*target schema*, a setting), and models with a custom schema in `analytics_<name>` (the starter's
go to `analytics_staging` and `analytics_marts`). Query them anywhere:

```sql
select * from analytics_marts.orders_per_day order by day desc;
```

From the terminal: `dbt build`, `dbt run --select orders_per_day+`, `dbt test`, `dbt runs`,
`dbt logs <run>`, `dbt run --job nightly --wait`. The assistant can list jobs, explain the last
run and a model's lineage, and start a run after you approve it.

### 3. Schedule it

**Jobs** → **New job**: a name, the commands (one per line, run in order, stopping at the first
failure: e.g. `dbt seed` then `dbt build --select tag:daily`) and a schedule: hourly, daily (03:00
UTC) or a cron expression in UTC (`30 6 * * 1-5`: 06:30 on weekdays; at most every 15 minutes).
One run at a time per project; a scheduled run never wakes a sleeping database (it is recorded as
skipped). A failed run is logged (Logs, source "Transformations") and raises an alert
(`transformation_failed`) your alert rules and channels can route.

### 4. See the lineage

**Lineage** draws the graph from the last run: sources on the left, the models built from them to
the right, exposures last. Click a node for its compiled SQL, columns, tests and last status, and
**Query it in the SQL editor**.

### 5. Use the results in Dashboards

dbt's tables are ordinary tables in your database, readable by the dashboards' read-only role:
create a dashboard **From a query** with `select day, row_count from analytics_marts.orders_per_day`
and set its refresh to run after your dbt job.

### Pull requests

With the GitHub source, turn on **Build pull requests**: when a pull request's preview branch is
ready (docs: GitHub integration), Strata runs `dbt build` on it and reports a GitHub check "Strata
dbt build". Pull requests from forks don't get one unless you also allow that.

### Row-level security and what dbt can reach

dbt runs as its own database role, `<owner>_dbt`: it reads the **source schemas** you choose
(default `public`) and writes only its own `analytics*` schemas; it can never read `auth`,
`storage` or `strata`, and it is not a superuser. Row-level security applies to it: a table with RLS
on shows dbt **no rows** until you click **Allow dbt to read all rows** for it under Set-up, which
adds a visible policy (`strata_dbt_read`, read-only, for the dbt role only; your app's users are
unaffected). Each run gets a password that works for that run only, in a separate process with no
network but the database and no secrets in its environment (`env_var()` sees only dbt's own
settings). Details: docs/dbt.md; threats: TM-DBT-* in docs/threat-model.md.

### dbt Cloud instead

Already use dbt Cloud? **dbt Cloud** tab: your account's access URL (e.g. `ab123.us1.dbt.com`, or
`cloud.getdbt.com`), account ID and a **service token** (Job Admin, or Job Runner and Job Viewer).
The token is checked, stored encrypted and never shown again. You see the account's jobs, start one
and follow its runs; dbt Cloud does the building, against whatever connection it is configured
with.

### API

| Route (`/strata/v1/projects/{id}/dbt...`) | |
|---|---|
| `GET` / `PUT` | Set-up: `{source: github\|upload\|starter, directory, target_schema, source_schemas, threads, pr_builds, pr_forks}` (owners) |
| `POST /upload` (body: the .zip), `POST /starter`, `GET /archive` | The stored project |
| `GET/POST /jobs`, `PATCH/DELETE /jobs/{id}` | Jobs: `{name, commands, schedule, target_schema?}` |
| `POST /runs` `{job}` or `{commands, select?}`; `GET /runs[/{id}]`; `POST /runs/{id}:cancel` | Runs (202, an operation) |
| `GET /lineage[?run=]` | The graph |
| `GET/POST/DELETE /rls` | RLS on source tables, and the `strata_dbt_read` policy |
| `PUT/DELETE /cloud`, `GET /cloud/jobs`, `GET /cloud/runs[/{id}]`, `POST /cloud/jobs/{id}:run` | dbt Cloud |

Operators: install the control plane with the `dbt` extra (the image does); `CP_DBT_SANDBOX`
(`auto`, `namespace`, `process`), `CP_DBT_TIMEOUT_S` (900), `CP_DBT_WORK_DIR`, `CP_DBT_PYTHON`.

## Two-factor sign-in and email

This part is about **your own Strata account**: the one you use to sign in to the dashboard.

### Turn on two-factor authentication (MFA)

With two-factor authentication on, signing in needs your password **and** a 6-digit code from an
app on your phone. Someone who learns your password still can't sign in.

1. Install an authenticator app on your phone, if you don't have one: Google Authenticator,
   Microsoft Authenticator, 1Password, Authy and Bitwarden all work.
2. In the dashboard, open the account menu (your initial, top right) and choose
   **Settings: Security**.
3. Under **Two-factor authentication**, press **Set up authenticator app** and enter your
   password. An account made with **Continue with Google** or GitHub has no password: it is
   enough to have signed in within the last 5 minutes (if it was longer ago, you're asked to sign
   in again with Google or GitHub; that never counts towards the lockout). The same goes for
   adding a passkey and the other changes that ask for your password.
4. In the app, add an account (usually a **+** button) and scan the QR code. If you can't scan it,
   choose "Enter a setup key" and type the key shown under the code (it is time-based).
5. Type the 6-digit code the app now shows, and press **Turn on**.
6. **Save your ten recovery codes** (Copy or Download). Each one signs you in once if you lose
   your phone. They are shown only this once. Tick "I saved my recovery codes" and press **Done**.

Turning it on signs you out on every other device.

**Signing in from then on.** Enter your email and password as before, then the code from the
app. The second step must be finished within 5 minutes. No phone? Choose **Use a recovery code
instead**; we email you whenever one is used.

**Running low on recovery codes?** Press **New recovery codes** (it needs a current code from the
app): the old ones stop working.

**Turning it off, changing your password or email** needs your password and a current code (or
a recovery code, for turning it off after losing your phone). Turning it off sends a notice to
your email.

**API tokens from the dashboard's token.** `POST /v1/me/tokens` called with an organization token
(the dashboard's one-hour `strata` credential) makes another organization token: it expires with
the one that made it (`expires_at` in the reply) and ends with it. An AWS IAM sign-in and an
exchanged `cpt.` access token can't make API tokens at all (403).

**For organizations.** An owner can open the organization's **Settings** (on its projects page)
and tick **Require two-factor authentication for members**. The owner must have it on first.
Members without it can still sign in, but see only a page asking them to set it up: they get no
token for that organization (no projects, keys or AI agent tokens), and AI agent tokens they made
stop working, until they turn it on. Turning the setting on signs such members out of the
organization at once, and every other token they hold for it (such as one made with
`POST /v1/me/tokens`) is refused until they turn it on; so is a token of a member who turns it off.

How it works, for the curious:

| | |
|---|---|
| Codes | TOTP (RFC 6238): HMAC-SHA-1, 6 digits, 30-second steps, one step of drift either way. Implemented with Python's standard library (`strata/mfa.py`), tested against the RFC's vectors. |
| Replay | Each accepted code's step is recorded, and a code is accepted only for a later step: the same code never works twice. |
| Guessing | Wrong codes count in the same lockout as wrong passwords (10 in a row pause the account for 15 minutes), and a correct password alone never clears that count. |
| The secret | Encrypted with the platform master key (`strata_mfa_factors.secret_enc`); shown only during set-up. |
| Recovery codes | 10 random characters each (50 bits), kept only as an HMAC under a key derived from the master key. |
| The QR code | Drawn as SVG on the server by a small encoder (`strata/qr.py`, after Project Nayuki's MIT-licensed generator; licence in the file), so no script comes from a CDN. |
| Sign-in | `POST /strata/v1/signin` answers `{"mfa_required": true, "challenge": "smc_..."}` instead of a session; `POST /strata/v1/signin/mfa` with `{"challenge", "code"}` returns the session. The challenge is single-use and lasts 5 minutes. |
| Audit | `account.mfa_enroll`, `account.mfa_disable`, `account.mfa_failed`, `account.mfa_recovery_code_used`, `account.mfa_recovery_codes_regenerate`, `account.email_change_requested`, `account.email_change`, `account.password_reset_requested`, `account.password_reset`, `org.require_mfa`. |

Endpoints (all under `/strata/v1`, with the session): `GET /mfa`, `POST /mfa/totp` (password,
and a passkey `pkr_` code when a passkey is on),
`POST /mfa/totp/confirm` (code), `POST /mfa/disable` (password and code),
`POST /mfa/recovery-codes` (code), `POST /account/password`, `POST /account/email`,
`GET|PATCH /orgs/{id}/settings`.

### Confirming your email, and changing it

- **Sign-up.** The emailed link opens a page that asks for your password. If someone else signed
  up with your address before you, the link they caused confirms only *their* password, which
  you don't know, so their sign-up never becomes an account. Wait for it to expire (10 minutes)
  and sign up again.
- **Didn't get the email?** `POST /strata/v1/signup/resend` with `{"email": ...}` sends another,
  up to 5 an hour. It answers the same for every address.
- **Changing your email** (Settings: Security): we send a link to the **new** address, and a
  notice to the current one. Nothing changes until the link is opened (with your password).

### Resetting a forgotten password

1. On the sign-in page, choose **Forgot password?** (`/dashboard/forgot-password`) and enter your
   email. The page always says the same thing: "If an account exists for that address, we've
   emailed a link. It expires in 30 minutes."
2. Open the link in the email (`/dashboard/reset-password?token=...`). The page takes the token
   out of the address bar straight away. Enter a new password twice (at least 8 characters, as for
   sign-up).
3. **With two-factor authentication on**, the page then asks for a current code from your
   authenticator app or one of your recovery codes. The emailed link alone is never enough, so
   someone who gets into your mailbox still can't take over the account. If your second factor
   is a passkey, sign in with the passkey first (it needs no password), come back to the page and
   choose **Use a passkey instead**.
4. Then choose **Sign in** and use the new password. The reset doesn't sign you in.

What a reset does, all in one transaction:

- sets the new password, and **signs you out everywhere**: every dashboard session ends, and so
  do the dashboard's one-hour organization tokens, every other control-plane token of yours in your
  organizations (such as one made with `POST /v1/me/tokens`; AI agent tokens stay), and any sign-in
  that is waiting for its second step (changing the password or email, or turning two-factor
  sign-in on, ends the same tokens and every session but the one you're using);
- uses up the link and voids any other links still out for the account (older reset links,
  pending email-change links);
- clears the failed sign-in count and any pause;
- records `account.password_reset` in the audit log (`account.password_reset_requested` when a
  link is sent) and emails you "Your Strata password was changed".

It does **not** revoke the organization's API keys, project keys or AI agent tokens. Those are
separate credentials, not tied to your password. If you're resetting because you think someone
else got in, revoke and rotate them yourself as well (organization settings, project API keys,
agent tokens).

**The link** works once and expires after 30 minutes. It stops working sooner if you ask for
another one (only the newest works), or if the account's password or email changes after it was
sent. Each link is 32 random bytes. Only its SHA-256 is stored, together with a fingerprint of the
account's email and password hash at the time, which is how a later change makes the link
useless. Emailed links are built from `CP_PUBLIC_URL`, never from the request's `Host` header.

**Accounts made with Continue with Google or GitHub** have no password to reset. Asking for a
reset emails them a short note saying which service they sign in with, with no link.

**Nothing to find out.** The form answers `202` with the same body for every address: unknown,
a sign-up nobody confirmed, an account without a password, a paused account, or a real one. The
email goes out after the reply, so the reply's timing doesn't give it away either. Unknown and
unconfirmed addresses get no email. Emails are limited to 5 an hour per account (the same quota as
confirmation links) and requests to 20 an hour per client address. Over either limit the reply is
still the same `202`, and nothing is sent. (Show-links mode, for demos and captured mail, puts the
link or note in the reply, so there it does tell addresses apart, as it does for sign-up.)

**While paused, and wrong codes.** A paused account (10 wrong passwords or codes in a row) can't
reset until the pause ends, but the link stays usable for the rest of its 30 minutes. A missing
code also leaves the link unused. Wrong codes count towards the same pause as wrong passwords.

API (no session needed):

```bash
curl -X POST "$STRATA/strata/v1/password/forgot" -H 'Content-Type: application/json' \
  -d '{"email": "you@example.com"}'
# 202 {"status": "check_your_email", "message": "If an account exists for that address, ..."}

curl -X POST "$STRATA/strata/v1/password/reset" -H 'Content-Type: application/json' \
  -d '{"token": "<from the link>", "password": "a new passphrase", "code": "123456"}'
# 200 {"reset": true}
# 403 {"error": {"code": "forbidden", "details": {"mfa_required": true, "methods": ["totp", "recovery_code"]}, ...}}
#     two-factor is on and no code (or a wrong one) was sent: the link is still usable
# 403 "too many wrong attempts: this account is paused for 15 minutes": the link is still usable
# 422 {"error": {"code": "invalid_request", "details": {"link_invalid": true},
#      "next_step": "Request a new link: Forgot password? on the sign-in page.", ...}}
#     the link is unknown, used, expired, replaced by a newer one, or the password or email changed
```

## Team members and invitations

An organization can have more than one person in it. Each person signs in with their **own**
Strata account, and has a **role** in the organization. You manage them on the **Team** page: open
the organization (its projects page) and press **Team**.

### Roles

| Role | What it can do |
|---|---|
| **Owner** | Everything. Only owners can change the organization's settings (such as "Require two-factor authentication"), delete the organization, and make, demote or remove owners. |
| **Administrator** | Everything in every project (create and delete projects, API keys, AI agent tokens, GitHub and AWS integrations), usage and billing, the audit log, and managing the team: inviting people, changing roles, removing members. An administrator can **never** do anything about owners: not invite an owner, not make anyone an owner (themselves included), not change or remove an owner. |
| **Developer** | Create projects and work in them: SQL, tables, storage, API keys, AI agent tokens. Can't delete projects or manage the team. |
| **Read-only** | See the projects and their data. Changes nothing. AI agent tokens need someone who can edit, so a read-only member's agent tokens don't work. |

Every organization keeps **at least one owner**: the last owner can't be demoted, removed, or
leave. Make someone else an owner first.

### Invite people

1. On the Team page, press **Invite members**.
2. Type one or more email addresses, separated by commas or new lines (up to 50 at a time).
3. Choose the role they get, and press **Send invitations**.

Each person gets an email with a link. The link:

- works **once**, and for **7 days**;
- works **only for the address it was sent to**. Whoever opens it must sign in (or create an
  account) with that exact email; capital letters don't matter.

Invitations not yet accepted are listed under **Pending invitations**, with **Resend** (a new link;
the old one stops working, and the 7 days start again) and **Revoke** (the link stops working).

On a server without email set up (demo mode, `CP_STRATA_SHOW_LINKS`), the links are shown to you
instead, with a **Copy** button: send each one to the person it is for.

Limits, to stop invitations being used for spam: 50 addresses per invitation, 200 pending
invitations per organization, 200 invitation emails per organization per day, and a resend at most
once a minute, five times per invitation. An address has at most one invitation: inviting it again
(even after its invitation expired) sends that invitation again, with a new link.

When an owner is made an administrator, the owner invitations they sent are revoked (an
administrator can't invite owners); a member made developer or read-only loses all the
invitations they sent.

### Accept an invitation

Open the link from the email. You see which organization invited you, who sent it, and the role.

- **No Strata account yet?** Choose a password and press **Create account and join**. You don't
  need to confirm your email separately: the link already proves the address is yours.
- **Already have an account?** Press **Sign in as you@example.com**. Signing in with GitHub,
  Google or a passkey works too, as long as the account's email is the invited address. You come
  back to the invitation, and press **Accept invitation**.
- **Signed in as someone else?** The page says who is signed in and offers **Sign out and
  continue**. It never switches accounts by itself.

If the organization requires two-factor authentication, you're asked to set it up before you can
open its projects (see "Two-factor sign-in and email" above).

### Change a role, remove someone, leave

- **Change a role:** pick a new one in the person's **Role** list. It applies at once; any extra
  access given to them on a single project is reset to what the role allows.
- **Remove a member:** press **Remove** on their row. Their access ends **at once**: their
  organization tokens stop working, AI agent tokens they made for its projects are revoked, and
  invitations they sent that are still pending are revoked. Their Strata account stays (it is
  theirs, and may be in other organizations). Removing someone through the control plane's API
  (`DELETE /v1/tenants/{id}/members/{principal}`) does the same. Project **API keys** they have seen keep working
  until you rotate them (the project's **Settings, API keys**): rotate them if that matters.
- **Leave team:** press **Leave team** at the top of the page. To come back, someone must invite
  you again.

Use the filters above the table to find people: by email, by **MFA status** (whether they sign in
with an authenticator app or a passkey), or by **role**.

### For developers: the API

All under `/strata/v1`, with the session (`Authorization: Bearer sts_...`):

| | |
|---|---|
| `GET /orgs/{id}/members` | Members: email, role, `mfa`, `you`. Any member. |
| `PATCH /orgs/{id}/members/{account_id}` | `{"role": "owner" \| "admin" \| "developer" \| "read_only"}`. Owners and administrators. |
| `DELETE /orgs/{id}/members/{account_id}` | Remove a member. |
| `POST /orgs/{id}/leave` | Leave. |
| `GET /orgs/{id}/invitations` | Pending (and expired) invitations. |
| `POST /orgs/{id}/invitations` | `{"emails": "a@x.com, b@y.com", "role": "developer"}`: one result per address, `invited`, `already_invited` or `already_member`. |
| `POST /orgs/{id}/invitations/{inv}/resend`, `DELETE /orgs/{id}/invitations/{inv}` | Resend, revoke. |
| `POST /invitations/lookup` | `{"token"}`: what the link is for (no session needed; with one, who is signed in). |
| `POST /invitations/accept` | `{"token"}`, with the session of the invited address. |
| `POST /invitations/signup` | `{"token", "password"}`: a new account for the invited address, joined and signed in. |

How roles map onto the control plane: an owner holds the tenant role `owner`, an administrator
`admin`; a developer and a read-only member hold `member`, plus `editor` or `viewer` on the
organization's workspace. Audit events: `team.invite`, `team.invite_resend`, `team.invite_revoke`,
`team.invite_accept`, `team.role_change`, `team.member_remove`, `team.leave`. Invitations are
stored in `strata_invitations` (Tier 0), with the link's token as SHA-256 only. The threat model's
rows TM-TEAM-1..8 cover the design.

## End users: confirmation emails and MFA

This part is about **your app's users**: the people who sign up through your project's
`/auth/v1` API.

### Confirm email

On the project's **Authentication** page, under **Sign-up settings**:

- **Confirm email** (on for new projects; projects made before it existed keep it off, so their
  apps keep working). New users must open an emailed link before they can sign in.
- **Site URL**: where a confirmed user is sent by default, such as `https://app.example.com`.
- **Redirect allow-list**: other origins your app may pass as `redirect_to`, one per line, such as
  `http://localhost:3000`. The scheme, host and port must match exactly; anything else is refused,
  so the links can't be used to send people to another site.

With confirmation on:

```bash
# Sign up: no session yet, whether or not the address already has an account.
curl -X POST "$STRATA_URL/auth/v1/signup?redirect_to=https://app.example.com/welcome" \
  -H "apikey: $STRATA_ANON_KEY" -H "Content-Type: application/json" \
  -d '{"email": "someone@example.com", "password": "a-strong-password"}'
# {"user": null, "session": null, "confirmation_required": true, "message": "Check your email ..."}

# Signing in before confirming:
#   403 {"error": {"code": "email_not_confirmed", ...}}
# (Only while "Confirm email" is on. If you turn it off, a user still waiting for confirmation
# is confirmed when they sign in with their password, and signed in.)

# Another email (the same reply for every address, at most 5 an hour per user):
curl -X POST "$STRATA_URL/auth/v1/resend" -H "apikey: $STRATA_ANON_KEY" \
  -H "Content-Type: application/json" -d '{"type": "signup", "email": "someone@example.com"}'
```

The email holds a link to `/p/<project>/auth/v1/verify?token=...`. It opens a page with a
**Confirm my email** button (so a mail scanner that fetches links doesn't use them up); pressing
it confirms the address and sends the user to `redirect_to` (or the site URL) with
`#type=signup&email_confirmed=true`. Links work once, expire after 24 hours and are stored hashed.
Each link confirms the password of the sign-up it was sent for, so a stranger signing up again
with the same address can't change the password of the real owner. An app with its own page can
confirm with `POST /auth/v1/verify` and `{"type": "signup", "token": ...}` (add `"password"` to
require the sign-up's password too).

Mail goes through the server's mail relay (`CP_SMTP_HOST`) with links built from `CP_PUBLIC_URL`.
Without a relay, the link is returned in the reply only in show-links mode
(`CP_STRATA_SHOW_LINKS`, for demos); otherwise nothing is sent.

### MFA for your users (TOTP)

Your users can add an authenticator app. Their access tokens then say how they signed in:

| Claim | Meaning |
|---|---|
| `aal` | `"aal1"` after a password; `"aal2"` after a code from an authenticator app. |
| `amr` | How: `[{"method": "password", ...}, {"method": "totp", ...}]`. |

In Postgres, `auth.aal()` returns it, so a policy can require the second factor:

```sql
create policy "secrets need MFA" on public.secrets for all
  using (owner = auth.uid() and auth.aal() = 'aal2')
  with check (owner = auth.uid() and auth.aal() = 'aal2');
```

Enrol, then verify, with curl (`$TOKEN` is the user's access token):

```bash
H=(-H "apikey: $STRATA_ANON_KEY" -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")
# 1. Enrol: show totp.qr_code (an SVG data: URL) as an <img>, or totp.secret for manual entry.
curl -X POST "$STRATA_URL/auth/v1/factors" "${H[@]}" -d '{"factor_type": "totp", "friendly_name": "phone"}'
# {"id": "<factor>", "type": "totp", "totp": {"qr_code": "data:image/svg+xml;...", "secret": "...", "uri": "otpauth://..."}}
# 2. Challenge, then verify with the code from the app: the reply is a new session at aal2.
curl -X POST "$STRATA_URL/auth/v1/factors/<factor>/challenge" "${H[@]}"
curl -X POST "$STRATA_URL/auth/v1/factors/<factor>/verify" "${H[@]}" -d '{"challenge_id": "<challenge>", "code": "123456"}'
```

The same in JavaScript:

```js
const api = (path, token, body) => fetch(`${STRATA_URL}/auth/v1${path}`, {
  method: body === undefined ? 'GET' : 'POST',
  headers: { apikey: STRATA_ANON_KEY, Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
  body: body === undefined ? undefined : JSON.stringify(body),
}).then((r) => r.json());

// Once, to turn it on: show the QR code, then check a code.
const factor = await api('/factors', session.access_token, { factor_type: 'totp' });
document.querySelector('#qr').src = factor.totp.qr_code;
const ch = await api(`/factors/${factor.id}/challenge`, session.access_token, {});
session = await api(`/factors/${factor.id}/verify`, session.access_token, { challenge_id: ch.id, code: codeFromUser });

// At every sign-in: after the password, if the user has a verified factor, ask for a code.
let s = await signIn(email, password);                 // aal1
const { factors } = await api('/user', s.access_token);
const totp = factors.find((f) => f.status === 'verified');
if (totp) {
  const c = await api(`/factors/${totp.id}/challenge`, s.access_token, {});
  s = await api(`/factors/${totp.id}/verify`, s.access_token, { challenge_id: c.id, code: codeFromUser });  // aal2
}
```

Rules worth knowing:
- A refresh keeps the level: a refresh token from an aal2 session gives aal2 tokens, one from an
  aal1 session gives aal1 (and aal2 drops to aal1 once the user has no verified factor).
- A code works once; ten wrong codes lock the factor for 15 minutes.
- Adding another factor once one is verified, and removing a verified factor, need an aal2 session.
- Secrets are encrypted with the tenant's key (customer-managed when the tenant has one), and
  `auth.mfa_factors`, `auth.mfa_challenges` and `auth.email_tokens` aren't readable by the anon,
  authenticated or read-only roles.
- The Authentication page shows, for each user, whether their email is **Confirmed** and whether
  they use **MFA**.

## End users: sign in with Google, GitHub, Apple and more

Your app's users can sign in with an account they already have, the way Supabase does it: 19
built-in providers, your own OAuth 2.0 / OpenID Connect providers, and email magic links or
6-digit codes. Everything is on the project's **Authentication** page, under **Sign-in
providers**.

### How it works, in one picture

```
your app ──► GET /auth/v1/authorize?provider=google&redirect_to=…&code_challenge=…
Strata   ──► the provider's sign-in page (Strata adds a state, its own PKCE challenge and a nonce)
provider ──► /p/<project>/auth/v1/callback?code=…&state=…        (the Callback URL)
Strata   ──► your redirect_to?code=<one-time code>
your app ──► POST /auth/v1/token?grant_type=pkce {auth_code, code_verifier}  ──►  a session
```

The session is an ordinary one (`access_token`, `refresh_token`, `user`): row-level security,
`auth.uid()` and refreshes work exactly as after a password sign-in. Its `amr` says
`[{"method": "oauth", "provider": "google"}]` and its level is `aal1`; a user who has an
authenticator app still challenges it to reach `aal2`.

### Set up a provider (three steps)

1. On **Authentication → Sign-in providers**, copy the **Callback URL**. It looks like
   `https://<your Strata host>/p/<project id>/auth/v1/callback`.
2. Create an "app" (an OAuth client) at the provider and paste that URL where it asks for the
   *redirect URI* or *callback URL*. Each provider's **Set up** dialog says where to go; the short
   version is below.
3. Back in Strata, open the provider, paste its **client ID** and **client secret**, tick
   **Enabled** and save. The secret is stored encrypted and never shown again (only "Saved").

Also set the project's **Site URL** and **Redirect allow-list** (under **Sign-up settings**):
`redirect_to` must be one of those origins, exactly.

### Where to create the app, per provider

- **Google**: Google Cloud console → APIs & Services → Credentials → *Create credentials → OAuth
  client ID → Web application*. Add the Callback URL under *Authorized redirect URIs*.
- **Apple**: developer.apple.com → Certificates, Identifiers & Profiles. Make an App ID with *Sign
  in with Apple*, then a **Services ID** (that is the client ID) with your domain and the Callback
  URL as a *Return URL*. Create a **key** with Sign in with Apple and download the `.p8` file:
  paste the whole file as the secret, plus your **Team ID** and the **Key ID**. Strata signs a
  five-minute client secret (an ES256 JWT) with it for every sign-in. Apple sends the user's name
  only on their first sign-in; Strata keeps it.
- **Microsoft (Azure / Entra ID)**: entra.microsoft.com → App registrations → New registration,
  with a *Web* redirect URI (the Callback URL); create a client secret under *Certificates &
  secrets* and copy its **Value**. **Tenant**: `common` (any account), `organizations`,
  `consumers`, or your tenant ID / domain to allow only your directory. Microsoft emails count as
  verified only when Microsoft says so (`xms_edov`).
- **GitHub**: github.com/settings/developers → *New OAuth App*; *Authorization callback URL* =
  the Callback URL. The user's verified primary email is used.
- **GitLab**: User settings (or a group) → *Applications*; a confidential app with the scopes
  `openid email profile`. For a self-managed GitLab, enter its URL (it must be reachable on the
  public internet over https).
- **Bitbucket**: Workspace settings → *OAuth consumers*; permissions *Account: Email, Read*.
- **Discord**: discord.com/developers/applications → OAuth2 → *Redirects*.
- **Facebook**: developers.facebook.com → your app → *Facebook Login → Settings → Valid OAuth
  Redirect URIs*. The App ID and App secret are under *App settings → Basic*.
- **X (Twitter)**: developer.x.com → your app → *User authentication settings*: OAuth 2.0, *Web
  App*, the Callback URL. Use the **OAuth 2.0** Client ID and Secret. X shares an email only if your
  app has the email permission; otherwise see "Providers without a verified email" below.
- **Figma**, **Kakao**, **Notion**, **Spotify**, **Twitch**, **Zoom**: create an app in the
  provider's developer site (the dialog names it), add the Callback URL as the redirect URL, copy
  the client ID and secret. (Kakao: the *REST API key* is the client ID. Notion: a *public*
  integration.) Spotify doesn't verify emails, so Spotify users never link to an existing account
  by email.
- **Keycloak**: in your realm, *Clients → Create client* (OpenID Connect, client authentication on,
  standard flow), the Callback URL in *Valid redirect URIs*. Enter the **realm URL**,
  `https://<host>/realms/<realm>`: public https only.
- **LinkedIn**: add the product *Sign In with LinkedIn using OpenID Connect*; the Callback URL under
  *Auth → Authorized redirect URLs*.
- **Slack**: api.slack.com/apps → *OAuth & Permissions → Redirect URLs* (Sign in with Slack, OIDC).
- **WorkOS**: dashboard → *Redirects*; the API key is the secret. Your app adds `connection=`,
  `organization=` or `provider=` to `/authorize`; Strata passes them on.

### Custom providers

**Add a custom provider** takes any OAuth 2.0 or OpenID Connect provider:

- **OpenID Connect**: enter the **issuer URL**; Strata reads its
  `/.well-known/openid-configuration` and validates ID tokens against its published keys.
- **OAuth 2.0**: enter the **authorization**, **token** and **userinfo** URLs.
- **Attribute mapping** (optional): which claim holds the user's ID (`sub`, or `id`), email,
  "email verified", name and avatar. Dotted paths work: `data.email`, `profile.0.url`. Without an
  "email verified" claim, emails count as unverified.
- Your app uses `provider=custom:<identifier>`.
- Every URL must be a **public https address**: private, loopback, link-local and cloud-metadata
  addresses are refused when you save, and again on every call.
- The free plan has **3 custom providers per project**; Pro has no limit.

### Which user signs in (linking rules)

1. A provider account that signed in before reaches the same user, even if its email changed.
2. Otherwise, if the provider says the email is **verified**: the user with that email is used (a
   password user gets the provider added). A user still waiting for email confirmation is
   *claimed*: confirmed, its password removed and its pending links voided, because whoever typed
   that password may not own the address. Otherwise a new user is made, already confirmed.
   A user who signs in with SAML SSO is never reached this way (`error_code=sso_required`): they
   keep signing in through their organization's identity provider.
3. An email the provider does **not** vouch for never reaches an existing user (the app gets
   `error_code=email_exists`), and with **Confirm email** on it doesn't make a user either
   (`error_code=provider_email_not_verified`).

Providers without a verified email: with **Confirm email** off, the user is created with the
unverified email (or, with none, a placeholder `<provider>.<id>@identity.invalid` that nobody can
receive mail at); with it on, such sign-ins are refused.

The **Users** table shows how each user signs in, and `GET /auth/v1/user` lists `identities` and
`app_metadata`: `providers` lists the ways the user really signs in (`"email"` for a password or
an emailed link or code, `"phone"` for a user made by phone sign-in, `"sso:<provider id>"` for each
SAML identity provider, and each social provider such as `"google"`), and `provider` is the one
the user was made with (otherwise the first of `providers`).

### Your app's side (JavaScript)

```js
// 1. Send the user to the provider. Keep the verifier for step 2.
const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));
const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
sessionStorage.setItem('pkce_verifier', verifier);
location.assign(`${STRATA_URL}/auth/v1/authorize?provider=google` +
  `&redirect_to=${encodeURIComponent('https://app.example.com/auth/callback')}` +
  `&code_challenge=${challenge}&code_challenge_method=S256`);

// 2. On https://app.example.com/auth/callback: exchange the code.
const params = new URLSearchParams(location.search);
if (params.get('error')) throw new Error(params.get('error_description'));
history.replaceState(null, '', location.pathname);            // drop the code from the address bar
const res = await fetch(`${STRATA_URL}/auth/v1/token?grant_type=pkce`, {
  method: 'POST',
  headers: { apikey: STRATA_ANON_KEY, 'Content-Type': 'application/json' },
  body: JSON.stringify({ auth_code: params.get('code'), code_verifier: sessionStorage.getItem('pkce_verifier') }),
});
const { access_token, refresh_token, user } = await res.json();

// 3. Who is signed in.
const me = await (await fetch(`${STRATA_URL}/auth/v1/user`, {
  headers: { apikey: STRATA_ANON_KEY, Authorization: `Bearer ${access_token}` },
})).json();

function base64url(bytes) {
  return btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
```

supabase-js works too: `createClient(STRATA_URL, STRATA_ANON_KEY, { auth: { flowType: 'pkce' } })`
then `supabase.auth.signInWithOAuth({ provider: 'google', options: { redirectTo } })` and, on the
callback page, `supabase.auth.exchangeCodeForSession(code)`.

The same with curl (the browser part replaced by opening the URL):

```bash
VERIFIER=$(openssl rand -base64 48 | tr -d '=+/\n' | cut -c1-64)
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | base64 | tr '+/' '-_' | tr -d '=')
echo "$STRATA_URL/auth/v1/authorize?provider=github&redirect_to=http://localhost:3000&code_challenge=$CHALLENGE&code_challenge_method=S256"
# open it, sign in, copy ?code=... from where you land, then:
curl -X POST "$STRATA_URL/auth/v1/token?grant_type=pkce" -H "apikey: $STRATA_ANON_KEY" \
  -H "Content-Type: application/json" -d "{\"auth_code\": \"$CODE\", \"code_verifier\": \"$VERIFIER\"}"
```

The code works once, for five minutes, and only with its verifier (a wrong verifier spends it).
**Implicit flow** (tokens in the URL fragment, `#access_token=…`, when the app sends no
`code_challenge`): off by default; turn it on under Sign-in providers only for apps that can't do
PKCE. Extra provider scopes: `&scopes=https://www.googleapis.com/auth/calendar.readonly`.

### Magic links and one-time codes

```bash
# One email with a link and a 6-digit code. The same reply for every address.
curl -X POST "$STRATA_URL/auth/v1/otp" -H "apikey: $STRATA_ANON_KEY" -H "Content-Type: application/json" \
  -d '{"email": "someone@example.com", "redirect_to": "https://app.example.com/welcome"}'
# Add "create_user": false to only sign in existing users.

# The code the user types into your app:
curl -X POST "$STRATA_URL/auth/v1/verify" -H "Content-Type: application/json" \
  -d '{"type": "email", "email": "someone@example.com", "token": "123456"}'
# {"access_token": "...", "refresh_token": "...", "user": {...}}
```

The link opens a page with a **Sign in** button (so mail scanners that fetch links don't use it
up). Pressing it sends the user to `redirect_to` (or the site URL) with:

- `?code=…` if your app sent `code_challenge` (S256) to `/otp`: exchange it with
  `grant_type=pkce`, as above;
- `#access_token=…` if the implicit flow is on;
- otherwise `?token_hash=…&type=magiclink`: call `POST /auth/v1/verify` with
  `{"type": "magiclink", "token_hash": "…"}` from that page.

A link and its code are one: either works once and spends both; they expire after 10 minutes;
five wrong codes spend them; at most one email a minute and five an hour per address. Signing in
this way confirms the email (a pending password sign-up with that address is claimed, as above).
Mail goes through the server's relay (`CP_SMTP_HOST`, links from `CP_PUBLIC_URL`); in show-links
demo mode the reply carries the link and code instead.

### Continue with Google for the Strata console (operator)

To show **Continue with Google** on Strata's own sign-in page, create a Google OAuth client (Web
application) with the redirect URI `https://<your Strata host>/dashboard/google/callback`, then set
`CP_GOOGLE_CLIENT_ID` and `CP_GOOGLE_CLIENT_SECRET`. The button is hidden while they are unset.
Google's email must be verified; an account with two-factor sign-in still asks for its code, and a
locked account stays locked.

## End users: passkeys, phone sign-in and enterprise SSO

Three more ways for your users to sign in, all set up on the project's **Authentication** page.
Each one gives the same session as a password sign-in (`access_token`, `refresh_token`, `user`), and
the access token's `amr` says which way was used.

| Method | `amr` | `aal` | Plan |
|---|---|---|---|
| Passkey with user verification (Face ID, Touch ID, Windows Hello, a PIN) | `[{"method": "webauthn"}]` | `aal2` | all |
| Passkey without user verification (a bare security key) | `[{"method": "webauthn"}]` | `aal1` | all |
| Code by SMS | `[{"method": "otp"}]` | `aal1` | all (daily SMS limit: Free 50, Pro 10,000) |
| SAML single sign-on | `[{"method": "sso/saml", "provider": "<id>"}]` | `aal1` | Pro |

Why a passkey is aal2: it is something you have (the device holding the private key) checked
together with something you are or know (the biometric or PIN that unlocks it), and it only works on
your site, so it can't be phished. `auth.aal() = 'aal2'` policies accept it like a TOTP code.

### Passkeys

**1. Turn them on.** On the Authentication page, set the **Site URL** (for example
`https://app.example.com`) and save. Then, under **Passkeys**, tick *Let users sign in with
passkeys* and set the **Passkey domain (RP ID)**: your app's domain, or a parent domain of it.
`example.com` lets passkeys work on `app.example.com` and `www.example.com`; it must match the site
URL or an origin on the redirect allow-list. Choose it once: passkeys are bound to it, and changing it
later means users have to add new ones. For local development use `localhost` with
`http://localhost:3000` on the allow-list.

**2. Add the helper to your app.** No library is needed; copy this file (the page has it too):

```js
// passkeys.js
const STRATA_URL = 'https://<your-strata-host>/p/<project-id>';   // API page
const ANON_KEY = '<anon key>';                                      // API page
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));

async function auth(path, body, accessToken) {
  const res = await fetch(`${STRATA_URL}/auth/v1${path}`, { method: 'POST',
    headers: { apikey: ANON_KEY, 'Content-Type': 'application/json',
               ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}) },
    body: JSON.stringify(body || {}) });
  if (!res.ok) throw new Error((await res.json()).error.message);
  return res.json();
}

// A signed-in user adds a passkey (show this in their account settings).
export async function addPasskey(accessToken, name) {
  const o = await auth('/passkeys/register/options', {}, accessToken);
  o.challenge = unb64u(o.challenge); o.user.id = unb64u(o.user.id);
  o.excludeCredentials = (o.excludeCredentials || []).map((c) => ({ ...c, id: unb64u(c.id) }));
  const cred = await navigator.credentials.create({ publicKey: o });
  return auth('/passkeys/register/verify', { credential: cred.toJSON(), friendly_name: name }, accessToken);
}

// Sign in. Without an email the browser offers the user's passkeys ("usernameless");
// with one, it asks for that user's.
export async function signInWithPasskey(email) {
  const o = await auth('/passkeys/authenticate/options', email ? { email } : {});
  o.challenge = unb64u(o.challenge);
  o.allowCredentials = (o.allowCredentials || []).map((c) => ({ ...c, id: unb64u(c.id) }));
  const cred = await navigator.credentials.get({ publicKey: o });
  return auth('/passkeys/authenticate/verify', { credential: cred.toJSON() });  // the session
}
```

(`PublicKeyCredential.toJSON()` is in every current browser; for older ones encode the
ArrayBuffers with base64url yourself.)

**3. Manage them.** `GET /auth/v1/passkeys` lists the user's passkeys, `PATCH /auth/v1/passkeys/<id>`
with `{"friendly_name": ...}` renames one, `DELETE /auth/v1/passkeys/<id>` removes one.

Rules worth knowing:
- Each challenge works once, for five minutes. A passkey whose signature counter goes backwards (a
  copied authenticator) is refused.
- Once a user has a verified factor (a TOTP app or a passkey with user verification), adding a
  passkey or a TOTP factor, and removing a verified passkey, need an aal2 session.
- Each user gets a random WebAuthn user handle, never their user ID.
- A refresh keeps aal2 while the user still has a verified factor.

**Console accounts** have passkeys too: **Settings, Security, Passkeys, Add a passkey** (it asks for
your password). Then use **Sign in with a passkey** on the sign-in page, without typing your email. A
passkey counts as two-factor authentication: after a password (or GitHub) sign-in you confirm with
it, and organizations that require MFA let you in. To change your password or email, or remove a
passkey, press **Use a passkey instead** next to the code field.

### Phone sign-in (SMS codes)

Users type their phone number, get a 6-digit code by SMS, and type it in. Numbers are in
international form (`+14155550123`).

**Set up Twilio, step by step:**
1. Sign up at twilio.com and open the **Console**. On the dashboard, copy the **Account SID**
   (starts with `AC`) and the **Auth Token** (press *Show*).
2. Get a number that can send SMS: **Phone Numbers, Manage, Buy a number**, with SMS ticked (in the
   US, register it for A2P 10DLC or use a toll-free number, as Twilio asks). Or create a
   **Messaging Service** (**Messaging, Services**) and add the number to it: its SID starts with `MG`.
3. In Strata, open the project's **Authentication** page, **Phone**:
   - tick *Let users sign in with a code sent by SMS*;
   - **SMS provider**: *Twilio*;
   - **Account SID**: the `AC...` value; **Sender**: your Twilio number (`+15005550006`), or fill
     **Messaging Service SID** instead;
   - **Auth token**: the token. It is stored encrypted and never shown again;
   - **Countries allowed**: the calling codes of the countries your users are in, such as `+1, +44`.
     Leave it empty only if you really serve every country (see SMS pumping below).
4. Save, then type your own number in **Test the provider** and press **Send a test SMS**.

Prefer Twilio to make and check codes itself? Create a **Verify Service** (**Verify, Services**,
SID starts with `VA`) and choose *Twilio Verify*. Vonage (API key, API secret, sender), MessageBird
(access key, originator) and Amazon SNS work the same way. Amazon SNS uses the project's AWS
connection (Settings, Integrations, AWS; the role needs `sns:Publish`), or, on servers that set
`CP_STRATA_SMS_SNS_REGION`, the operator's own SNS.

**Use it from your app:**

```js
// 1. Send a code.
await fetch(`${STRATA_URL}/auth/v1/otp`, { method: 'POST',
  headers: { apikey: ANON_KEY, 'Content-Type': 'application/json' },
  body: JSON.stringify({ phone: '+14155550123' }) });
// 2. Check it: the reply is a session. A new number gets a new user.
const session = await fetch(`${STRATA_URL}/auth/v1/verify`, { method: 'POST',
  headers: { apikey: ANON_KEY, 'Content-Type': 'application/json' },
  body: JSON.stringify({ type: 'sms', phone: '+14155550123', token: '123456' }) }).then((r) => r.json());
```

Pass `"create_user": false` to `/otp` to send codes only to numbers that already have a user (the
reply is the same either way). To change a signed-in user's number, `PUT /auth/v1/user` with
`{"phone": ...}`, then `POST /auth/v1/verify` with `{"type": "phone_change", "phone", "token"}` and
the user's access token. The same `PUT` also takes `data` (merged into `user_metadata`) and
`password`, applied right away; it doesn't change the email address.

Limits, and why:
- **SMS pumping** is fraud where bots request codes to premium numbers whose owners get paid per
  message. Defences: the country allow-list; per number one code a minute and five an hour; ten an
  hour per client address; and a daily cap per project by plan.
- A code is good for 5 minutes and once. Five wrong tries end it; ten wrong codes for a number lock
  it for 15 minutes. Codes are stored only as a keyed hash.
- Replies never say whether a number has an account.
- **SIM swap:** whoever controls the number gets the code, so a phone sign-in is aal1. Ask for a
  passkey or TOTP (aal2) before anything that matters.
- On demo servers (`CP_STRATA_SHOW_LINKS`) the *Test* provider sends nothing and returns the code in
  the reply (`delivery.code`).

### Enterprise SSO (SAML 2.0), Pro plan

Companies that use Okta, Microsoft Entra ID, Google Workspace or another SAML identity provider (IdP)
can sign their people in to your app with their work account. You add one IdP per company and the
email domains it owns; a user who types `alice@acme.com` is sent to Acme's IdP.

On the Authentication page, **Enterprise SSO** shows three values to give the IdP:

| Strata shows | Okta calls it | Entra ID calls it | Google Workspace calls it |
|---|---|---|---|
| **ACS URL** (`.../auth/v1/sso/saml/acs`) | Single sign-on URL (also tick *Use this for Recipient URL and Destination URL*) | Reply URL (Assertion Consumer Service URL) | ACS URL |
| **Entity ID** (`.../auth/v1/sso/saml/metadata`) | Audience URI (SP Entity ID) | Identifier (Entity ID) | Entity ID |
| **SP metadata URL** | (not needed) | Upload metadata file (optional) | (not needed) |

**Okta:**
1. **Applications, Create App Integration, SAML 2.0**, name it after your app.
2. Paste the ACS URL into **Single sign-on URL** and the Entity ID into **Audience URI**.
   **Name ID format**: EmailAddress; **Application username**: Email.
3. **Attribute statements**: `email` = `user.email`, `name` = `user.displayName` (optional).
4. Finish, open **Sign On**, and copy the **Metadata URL**. Assign the app to people or groups.
5. In Strata: **Add identity provider**, paste the metadata URL, enter the company's domains
   (`acme.com`), save.

**Microsoft Entra ID:**
1. **Enterprise applications, New application, Create your own application**, *Integrate any other
   application (Non-gallery)*.
2. **Single sign-on, SAML**. In *Basic SAML Configuration* set **Identifier (Entity ID)** to the
   Entity ID and **Reply URL** to the ACS URL.
3. *Attributes & Claims*: the defaults already send the email
   (`http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress`) and the display name.
4. In *SAML Certificates*, copy the **App Federation Metadata Url**. Assign users or groups.
5. In Strata: **Add identity provider** with that URL and the company's domains.

**Google Workspace:**
1. Admin console, **Apps, Web and mobile apps, Add app, Add custom SAML app**.
2. On *Google Identity Provider details*, **Download metadata** (an XML file).
3. *Service provider details*: **ACS URL** = the ACS URL, **Entity ID** = the Entity ID, **Name ID
   format** EMAIL, **Name ID** Basic Information > Primary email. Leave *Signed response* off or on
   (both work).
4. *Attribute mapping*: Primary email → `email`, First name → `firstName`, Last name → `lastName`.
   Turn the app **ON for everyone** (or a group).
5. In Strata: **Add identity provider**, upload the XML file, enter the company's domains.

**Sign in from your app:**

```js
const r = await fetch(`${STRATA_URL}/auth/v1/sso`, { method: 'POST',
  headers: { apikey: ANON_KEY, 'Content-Type': 'application/json' },
  body: JSON.stringify({ domain: 'acme.com', redirect_to: 'https://app.example.com/welcome' }) });
const { url } = await r.json();
window.location.href = url;   // the company's sign-in page, then back to redirect_to
// Back at redirect_to, the session is in the URL fragment:
// #access_token=...&refresh_token=...&expires_in=3600&token_type=bearer&type=sso
const p = new URLSearchParams(location.hash.slice(1));
history.replaceState(null, '', location.pathname);   // take the tokens out of the address bar
```

(supabase-js' `signInWithSSO({ domain })` makes the same call.) `redirect_to` must be the site URL's
origin or on the redirect allow-list.

Rules worth knowing:
- Responses must be signed (the whole response or the assertion), with SHA-256, by a certificate in
  the IdP's metadata. Encrypted assertions aren't supported: turn assertion encryption off at the IdP.
- When the IdP rotates its certificate, press the refresh button next to the IdP (metadata URL) or
  upload the new metadata XML.
- A user is the same user next time by (IdP, Name ID), never matched by email: an IdP can't sign in
  as one of your existing password users, and the email it sends must be on its own domains. If
  someone already signed up with that email, SSO says so and stops.
- **Sign-in started at the IdP** (from the Okta or Microsoft dashboard) is off by default; turn it on
  only if your customers need it (it can be used for login CSRF).
- Free organizations see an upgrade message: SAML SSO is part of Pro.

## Let other apps sign in with your project (OAuth 2.1)

Your project can be an **OAuth 2.1 authorization server**, like "Sign in with Google", but for your
own users: another app (a partner's website, a mobile app, a CLI, an AI agent) sends your user to
your project, the user signs in and clicks **Allow**, and the app gets tokens that read and write
your data *as that user*, with your row-level security policies deciding what it can see. The user
can take the permission back at any time. The code lives in `control_plane/strata/oauth_server/`.

Words you'll see:

- **App** (OAuth *client*): the other program. **Confidential** apps run on a server and keep a
  *client secret*; **public** apps (browser, mobile, desktop, MCP clients) can't keep one, so they
  use PKCE instead.
- **Scope**: a permission the app asks for, shown to the user: `openid` (who you are), `email`,
  `profile` (name and picture), `offline_access` (a refresh token, to stay connected), `mcp` (your
  MCP server), plus any you define, like `notes:read`.
- **Code + PKCE**: the only flow. The app makes a random *verifier*, sends its SHA-256 (the
  *challenge*) when it starts, and must show the verifier to swap the one-time *code* for tokens,
  so a stolen code is useless.

### 1. Turn it on and register an app

**Authentication → OAuth apps**: check **Turn on the OAuth server**, then **Register an app**:

- **Name** and an optional **logo URL** (https): what the user sees on the consent screen.
- **Type**: confidential or public.
- **Redirect URIs**: where the user comes back to, e.g. `https://partner.example.com/callback`.
  Matched **exactly**, character for character. `http://` is only for `localhost`/`127.0.0.1`;
  mobile apps may use `com.example.app:/callback`.
- **Scopes** the app may ask for, and token lifetimes (access tokens 1 hour, refresh tokens 30
  days by default).

A confidential app's **client secret is shown once**: copy it to the app's server. Strata keeps
only its SHA-256; **Rotate secret** makes a new one and the old one stops working at once. Free
projects can register 3 apps (self-registered ones included); Pro has no limit.

The page also shows the **Authorize URL**, the **Token URL** and the **Discovery URL**
(`/p/<project>/.well-known/oauth-authorization-server`, also served as `openid-configuration`):
most OAuth libraries only need the discovery URL, the client ID and the secret.

### 2. Send the user to the authorize URL

```
https://<strata>/p/<project>/auth/v1/oauth/authorize
  ?response_type=code
  &client_id=oc_1234...
  &redirect_uri=https://partner.example.com/callback
  &scope=openid email offline_access
  &state=<random, checked when the user comes back>
  &code_challenge=<base64url(SHA-256(verifier))>
  &code_challenge_method=S256
```

`state`, `code_challenge` and `code_challenge_method=S256` are required (no `plain`, no implicit
flow). Optional: `nonce` (copied into the ID token), `prompt=consent|login|none`, and `resource`
(see MCP below).

The user signs in on Strata's **hosted sign-in page** (email and password with their second factor
if they have one, a magic link, or any sign-in provider you turned on), then sees the **consent
screen**: your app's name and logo, a *Verified* badge (apps you registered) or an *Unverified*
warning (apps that registered themselves), what it asks for, where they'll be sent, and their own
email, with **Allow** and **Deny**. Allowing is remembered: next time the same app asks for the same
(or fewer) scopes, the user goes straight back.

They come back to `https://partner.example.com/callback?code=...&state=...&iss=...`. Check that
`state` is the one you sent and `iss` is your project's issuer
(`https://<strata>/p/<project>/auth/v1`). A refusal comes back as `?error=access_denied&state=...`.

Want your own sign-in and consent page instead? Set **Sign-in page** (on your site URL or redirect
allow-list). Strata sends the browser there with `?authorization_id=...`; your page signs the user
in as usual, then, with **the user's own session**:

```js
const h = { apikey: ANON_KEY, Authorization: `Bearer ${session.access_token}` };
const req = await (await fetch(`${STRATA}/auth/v1/oauth/authorizations/${id}`, { headers: h })).json();
// req.client.name, req.client.verified, req.scopes[].description ... show them, then:
const { redirect_url } = await (await fetch(`${STRATA}/auth/v1/oauth/authorizations/${id}/consent`, {
  method: 'POST', headers: { ...h, 'Content-Type': 'application/json' }, body: JSON.stringify({ action: 'approve' }),
})).json();
location.assign(redirect_url);
```

### 3. Exchange the code (the app's server)

```bash
curl -X POST "$STRATA/p/$PROJECT/auth/v1/oauth/token" -u "$CLIENT_ID:$CLIENT_SECRET" \
  -d grant_type=authorization_code -d code="$CODE" -d code_verifier="$VERIFIER" \
  -d redirect_uri=https://partner.example.com/callback
# {"access_token": "eyJ...", "token_type": "Bearer", "expires_in": 3600,
#  "refresh_token": "ort_...", "id_token": "eyJ...", "scope": "openid email offline_access"}
```

The code works **once**, for **60 seconds**, only for this app, this redirect URI and this
verifier. A public app sends `-d client_id=...` instead of `-u` (no secret). In a browser:

```js
const verifier = base64url(crypto.getRandomValues(new Uint8Array(32)));   // keep it for later
const challenge = base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier))));
// ...send the user to /authorize with code_challenge=challenge, then on the callback page:
const res = await fetch(`${STRATA}/p/${PROJECT}/auth/v1/oauth/token`, {
  method: 'POST',
  body: new URLSearchParams({ grant_type: 'authorization_code', code, code_verifier: verifier,
                              redirect_uri: REDIRECT_URI, client_id: CLIENT_ID }),
});
const { access_token, refresh_token } = await res.json();
```

Then call your project's API with the token, exactly like a signed-in user's (the anon key is
optional with these tokens):

```bash
curl "$STRATA/p/$PROJECT/rest/v1/notes" -H "Authorization: Bearer $ACCESS_TOKEN"
```

Other endpoints, all under `/p/<project>/auth/v1/oauth`:

| | |
|---|---|
| `POST /token grant_type=refresh_token` | New tokens. Each refresh token works **once**; using an old one again ends the whole grant (it was copied). Needs `offline_access`. |
| `POST /token grant_type=client_credentials` | A confidential app acting for itself, no user: only your custom scopes. Its token runs as `anon` with `auth.client_id()` and its scopes. |
| `POST /revoke` | Revoke an access or refresh token (RFC 7009): the whole grant ends. |
| `POST /introspect` | Is this token live? For confidential apps, about their own tokens (RFC 7662). |
| `GET /userinfo` | The user (`sub`, `email` with `email`, `name`/`picture` with `profile`); needs `openid`. |
| `GET /jwks` | The public keys (ES256) that sign the tokens. **Rotate signing key** on the OAuth apps page; the old key verifies until you remove it. |
| `GET` / `DELETE /grants?client_id=` | The signed-in user's own allowed apps, and revoking one (with their own session, not an app's token). |
| `POST /register` | Dynamic client registration (below). |

Users can see and revoke the apps they allowed (`/auth/v1/oauth/grants`); you can too, under
**OAuth apps** (`GET`/`DELETE /strata/v1/projects/<id>/oauth/grants`). Removing an app, the user
signing out everywhere, or rotating the project's API keys ends its tokens at once.

### Row-level security with scopes

An app's access token is a JWT with `sub` (the user's ID), `role = authenticated`, `aal`/`amr`
(how the user signed in), `scope`, `client_id`, `aud` and `iss`. So `auth.uid()` and `auth.aal()`
work as usual, and two more helpers say which app is calling and what it may do:

```sql
-- Users read their own notes, whoever calls.
create policy "own notes" on public.notes for select using (user_id = auth.uid());

-- Your own app (no client_id) may add notes; other apps only with the notes:write scope.
create policy "add notes" on public.notes for insert
  with check (user_id = auth.uid() and (auth.client_id() is null or auth.has_scope('notes:write')));

-- Reports for apps acting for themselves (client_credentials) with reports:read.
create policy "reports for apps" on public.reports for select using (auth.has_scope('reports:read'));

-- The raw scope string is there too: auth.jwt() ->> 'scope'  (e.g. 'openid email notes:write').
```

Define custom scopes under **OAuth apps → Custom scopes** (one per line: the name, then what users
see on the consent screen). An app's token can't manage the user's account: factors, sign-out and
grants need the user's own session.

### Protect your MCP server with OAuth

Your project's MCP server (`/p/<project>/mcp`) takes the project's **agent tokens** (made by you,
for your own tools; see above) and, with the OAuth server on, **your users' OAuth tokens**, so an AI
client (Claude, Cursor, an MCP Inspector) can work with a user's own data, as that user. What an MCP
client does, with no setup but the URL:

1. It calls `/p/<project>/mcp` with no token and gets `401` with
   `WWW-Authenticate: Bearer resource_metadata="https://<strata>/p/<project>/.well-known/oauth-protected-resource"`.
2. That document (RFC 9728) names the authorization server, `https://<strata>/p/<project>/auth/v1`,
   whose discovery document lists the endpoints.
3. It registers itself (if you turned on **Allow dynamic client registration**: public clients
   only, built-in scopes only, rate-limited, marked *Dynamic* and *Unverified* until you review
   them) or uses a client ID you registered for it.
4. It runs the code + PKCE flow with `scope=mcp offline_access` and
   `resource=https://<strata>/p/<project>/mcp` (RFC 8707): the user signs in and allows it.
5. It calls the MCP server with the token. A token for your REST API (another `aud`) or without the
   `mcp` scope is refused.

The user gets **read-only** tools: `whoami`, `list_tables` (the tables they can read) and
`execute_sql` (one read-only query: `SELECT`, `WITH`, `EXPLAIN`, `TABLE`, `VALUES` or `SHOW`, never `SET`
or `DO`) — all running as that user, on a login that can't become more than `authenticated`, so
your row-level security policies decide every row they see. Never the service role, never
migrations, logs or keys (those are for agent tokens).

### CORS: calling your API from a browser

Browsers only let a web page call another site's API if that API says so (CORS). Your project's
API (`/rest`, `/auth`, `/storage`, `/mcp`) allows:

- your **site URL** and **redirect allow-list** origins, plus any **extra allowed origins** you add
  under **Authentication → Allowed origins** — each matched exactly (scheme, host and port);
- for `/auth/v1/oauth/token`, `/revoke` and `/userinfo`, also the origins of your apps' redirect
  URIs (so a browser app can exchange its code).

Preflights answer `GET, HEAD, POST, PUT, PATCH, DELETE` and the headers `apikey, authorization,
content-type, prefer, range, x-client-info`, cached for 10 minutes; every reply says
`Vary: Origin`. Cookies are never allowed (`Access-Control-Allow-Credentials` is never sent): the
API takes keys and tokens in headers. Any other origin gets no CORS headers (its preflight answers
403), and the SQL endpoint (`/pg`) is never open to browsers.

**Allow any origin for public reads** (off by default) answers `Access-Control-Allow-Origin: *`
for `GET` of `/rest/v1` and public storage files when the request carries only the anon key — for
data that is public anyway (a blog's posts). Never with the service_role key, never for writes or
for requests with a user's token. The discovery documents and the JWKS are always public (`*`).

## Security notes

The full threat model, with every finding and its fix, is in
[`threat-model.md`](threat-model.md).

- **Credentials:**
  - Account passwords and end users' passwords are hashed with scrypt.
  - Sessions, confirmation links and refresh tokens are stored only as SHA-256.
  - The organization's onboarding token is revoked; the dashboard uses one-hour tokens, which
    sign-out revokes.
- **Sign-up and sign-in (accounts):**
  - Sign-up always answers 202 with the same body: account or not, confirmed or not, over the
    5-links-per-hour limit or not. Delivery details appear only in show-links mode
    (`CP_STRATA_SHOW_LINKS`), which is for demos and private networks.
  - A repeat sign-up of an unconfirmed address never changes its password while a link is
    outstanding.
  - Emailed links are built from `CP_PUBLIC_URL` only. With a mail relay and no public URL,
    nothing is sent and an error is logged.
  - Ten wrong passwords in a row pause sign-in for 15 minutes. Paused, unknown and
    wrong-password sign-ins all answer the same 401.
  - Opening a confirmation link while signed in asks before switching accounts.
  - The confirmation page asks for the sign-up's password, so a stranger's earlier sign-up with
    your address can't be confirmed by you clicking its link.
  - Two-factor sign-in (TOTP, recovery codes) with replay protection and the shared lockout; an
    organization can require it, which org tokens, agent tokens and MCP calls all respect.
- **End users (each project's auth):**
  - With "Confirm email" on, sign-up answers the same for every address, and unconfirmed users
    get no tokens. Links are single-use, hashed, 24 hours, and redirect only to allowed origins.
  - TOTP factors put `aal`/`amr` in tokens; `auth.aal()` lets policies require aal2.
  - Sign-up and token requests are rate-limited per address. Ten failed passwords for an email
    in 15 minutes lock it for 15 minutes.
  - Refresh tokens work once and expire after 30 days. Reusing one signs the user out everywhere.
    Key rotation invalidates them.
  - Logout and deleting a user end access at once, access tokens included: every access token
    issued before the logout, even in the same second (tokens carry their issue time to the
    microsecond in `iat_us`; `iat` stays in whole seconds).
- **OAuth server (apps signing your users in):** code + PKCE (S256) only, exact redirect URIs,
  `state` and RFC 9207 `iss`; consent bound to the browser that started it, with form tokens and
  `frame-ancestors 'none'`; codes single-use for 60 s; rotating refresh tokens with reuse
  revoking the grant; per-project ES256 keys, and tokens checked for issuer, audience, project and
  key generation; client secrets kept as SHA-256 and shown once; dynamic registration off by
  default. See TM-OAUTHSRV-* in the threat model.
- **CORS:** exact origins from the project's settings, no credentials, never `/pg`; `*` only for
  anon-key reads when turned on.
- **Requests:**
  - REST queries are built from catalog-checked identifiers and bound parameters.
  - SQL runs only with the service key, as the project's own roles, under a 15-second statement
    timeout and a 20-second wall-clock deadline that `SET` can't lift.
  - Results are capped at 4 MB in total and 64 KB per value.
  - Those roles can't create roles, reach other projects' databases, or run the platform's own
    functions.
  - Agents' read-only SQL runs as a read-only role, which can't lock tables or read password hashes,
    through a login that can't switch back to the owner; so do viewers' notebook cells, dashboard
    widgets and app users' MCP SQL (as `authenticated`).
  - Identities bound to a non-production environment can't use the keys, the assistant, agent
    tokens, analytics or Elastic Compute's Teradata system, which all reach production.
- **Elastic Compute (Teradata):** the host must be public and is connected to by the address
  checked; the password is write-only; queries are read-only unless sent as a statement, bounded,
  capped per project and logged redacted. See the Elastic Compute section above.
- **Analytics:** each query runs in a separate process with file and network access off. Imports
  load into an empty database before the session is attached. Sessions have per-plan size caps.
- **Files:** downloads are served with `nosniff`, a restrictive CSP, and `attachment` for anything
  but images. Bucket names are validated, and the storage quota counts every file in the project.
- **GitHub:** signed, deduplicated webhooks; installations checked against the owner's own GitHub
  user; migrations as the owner role; forks off by default; nothing secret posted to GitHub. See
  the GitHub integration section above.
- **Terminal:** no shell (commands are calls to the API, as you); Origin-checked WebSocket with the token in the first message; output and history redacted; caps on size, time and rate. See the Terminal section above.
- **AWS:** no stored AWS keys; a per-project ExternalId generated by Strata and a project session tag in the role's trust policy; standard endpoints and real regions only; the console sign-in link is never logged. See the AWS integration section above.
- **Pages:** the website and dashboard are served with a strict CSP (no third-party scripts) and
  `frame-ancestors 'none'`.
- **Logs:** keys, JWTs, passwords and bodies are never recorded. Postgres errors that would echo
  a value are logged as their SQLSTATE.

## Run it

- **Locally:** `demo/demo.sh up`, then open http://localhost:8080. The confirmation email arrives
  in Mailpit at http://localhost:8025.
- **Staging:** open the console address, `http://<EC2 address>:8080/`. Staging captures every
  email in Mailpit (`deploy/aws/deploy.sh mail ui` shows them at http://localhost:8025) and also
  shows the confirmation link on the page; `deploy/aws/deploy.sh mail relay` sends real email
  through Amazon SES (deploy/aws/README.md, "Email").
- **Tests:** `CP_TEST_MERCURY_URL=postgresql://postgres:postgres@localhost:5432/postgres pytest
  tests/test_strata.py`. Without a Postgres URL, the project-API tests are skipped. CI provides
  one.
