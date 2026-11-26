# Strata threat model

A threat model of Strata, the developer product built on the control plane, done after its
Phase 3. It complements [`security-review.md`](security-review.md), which covers the control
plane itself.

**Method.**
- **Reviewers:** four reviewers each took one area and worked as attackers, using STRIDE.
- **Evidence:** a finding counts as confirmed only if it was reproduced against the running code.
- **Fixes:** every confirmed finding got a regression test before its fix. Each such test was run
  against the unfixed code and failed there.
- **Test files:** `tests/test_threat_model_engine.py`, `_analytics.py`, `_accounts.py` and
  `_dataplane.py`.
- **Severity:** as in the security review.
  - High: crosses a tenant or project boundary, escapes a sandbox, or leaks a secret.
  - Medium: crosses a boundary inside a tenant, or needs an unusual precondition.
  - Low: defence in depth.

## What is protected, from whom

| | |
|---|---|
| **Assets** | Each project's data and API keys; end users' credentials; the shared Postgres engine (its superuser can reach every project); the control plane's environment (tokens, store URLs); other tenants' analytics files; plan limits; logs. |
| **Attackers** | Anyone on the internet; an end user with the anon key or their own token; a project owner or editor (full SQL on their own database); a delegated AI agent; a member of another organization; a dev or CI identity bound to a non-production environment. |
| **Trust boundaries** | Browser → `/strata/v1`; `/strata/v1` → `/v1` (organization token); project API → the project's Postgres (role switch, row-level security); project roles → the platform's own functions in each database; the API process → the DuckDB runner; tenant-chosen URLs → the outside network. |
| **Entry points** | Sign-up, sign-in and verify; `/p/<project>/rest`, `/auth`, `/storage`, `/pg` and `/mcp`; the assistant; analytics; alert channels; the dashboard. |

## Findings and fixes

### High

| ID | Finding | Fix |
|---|---|---|
| TM-DATAPLANE-1 / TM-SANDBOX-1 | A project owner could run code as the Postgres **superuser**. The platform's PITR and vector functions ran as the superuser with a search path that a temporary view could shadow. From there the owner could read every project. | Every platform function sets `search_path = pg_catalog, pg_temp`, qualifies every catalog name, and has `EXECUTE` revoked from `PUBLIC`. The vector checker runs as the invoker. The journal trigger function is owned by a journal-only role. On start, the controller hardens every existing database once. |
| TM-ENGINE (found while fixing) | Four more ways to the superuser: <ul><li>an owner-defined cast ran in the journal trigger;</li><li>`pg_restore` of a customer's dump could `RESET ROLE`;</li><li>an unqualified `format()` ran in the read-only endpoint grants;</li><li>an owner could pre-create a platform schema.</li></ul> | <ul><li>The journal trigger function is owned by the journal-only role.</li><li>Restores log in as a role that is only a member of the owner.</li><li>Tenant connections use `search_path = pg_catalog, pg_temp`.</li><li>Platform schemas that the superuser doesn't own are moved aside.</li></ul> |
| TM-SANDBOX-2 | **DuckDB import escape.** A tenant macro named `read_csv` ran while the import still had file access, and could read host files: the control plane's environment and other tenants' sessions. | Imports load into a fresh in-memory DuckDB with no tenant objects, using the built-in `system.main.read_csv`. The session is then attached with file access off and locked, and the table is copied in without calling any functions. |

### Medium

| ID | Finding | Fix |
|---|---|---|
| TM-ACCOUNTS-1 | Emailed sign-up links were built from the `Host` header. | Links come only from `CP_PUBLIC_URL`. With a mail relay and no public URL, nothing is sent. |
| TM-ACCOUNTS-2 | A repeat sign-up replaced the password that a pending account's link would confirm. | A repeat sign-up never changes the password while a link is outstanding. Verify is single-use. *Residual: see below.* |
| TM-ACCOUNTS-3 | Parallel wrong passwords skipped the 10-attempt lockout. | The failure count is one atomic `UPDATE`. |
| TM-DATAPLANE-2 / TM-SANDBOX-4 | The pgvector dimension limit could be bypassed with an unsized column, a domain, an array or shadowing. | The check resolves domains, arrays and ranges, and refuses unsized vector columns. |
| TM-DATAPLANE-3 | The storage quota was summed under the caller's row-level security, and concurrent uploads raced. | It is summed as the owner, under a per-project lock. |
| TM-AI-1 | One SQL result could make the API process hold hundreds of MB. | Results stream in single-row mode, capped at 4 MB in total and 64 KB per cell, with `truncated` set when cut. MCP output is clipped. |
| TM-AI-2 | An identity bound to a development environment could read production through the assistant, get the production `service_role` key, and import production into analytics. | All of these are refused for identities bound to a non-production environment. `get_logs` is filtered to the caller's environment. |
| TM-AI-3 | A read-only agent could lock tables or run `DO` blocks. | Read-only tools run as a per-project `<owner>_readonly` role: `SELECT` only, no password hashes, and a 2 s lock timeout. |
| Dashboards (new) | Widgets run tenant SQL on a schedule from the controller, which could write, lock, hold large results in the control plane, wake sleeping databases, or run twice across replicas. | Widgets use the TM-AI-3 path (`<owner>_readonly`, `READ ONLY`, one statement, lock and statement timeouts, the wall-clock deadline) or a read-only DuckDB connection. Results are capped at 2,000 rows and 1 MB. Each refresh is leased with a conditional `UPDATE`, and passes are bounded. Sleeping databases are skipped. Environment-bound identities are refused (TM-AI-2). |
| TM-SANDBOX-7 | **Shared sample datasets in the sandbox (design review).** Making the read-only catalog (NYC taxi, TPC-H, TPC-DS) queryable from analytics sessions risked giving tenants files, the network or credentials. On DuckDB 2.0, `allowed_directories` also allows writes and ATTACH, `allowed_paths` lets `COPY ... (USE_TMP_FILE false)` overwrite the files it names (also through `EXPLAIN ANALYZE` and `PREPARE`), and once any secret exists a tenant can create their own (an S3 endpoint or HTTP proxy of their choosing). | The runner gets no network, no extensions and no secrets: a trusted Job mirrors the catalog's current snapshot onto the region's volume, read-only. Before external access is turned off and locked, `allowed_paths` names exactly the data files of the datasets a query uses, as views in in-memory catalogs over `system.main.read_parquet`. COPY, EXPORT, ATTACH, DETACH, LOAD and INSTALL statements are refused before any tenant SQL runs, bare or wrapped in `PREPARE` or `EXPLAIN`. Copies into Postgres run on a trusted path, capped at 100,000 rows, into a new table with row-level security on. `tests/test_datasets.py` tries every escape. |
| TM-SANDBOX-3 | Analytics sessions had no disk quota. | Per-plan size caps (Free 1 GiB, Pro 10 GiB), and compaction after a stopped query. Concurrent runners are capped. |

### Low

| ID | Finding | Fix |
|---|---|---|
| TM-ACCOUNTS-4 | Accounts could be enumerated: a locked account answered 429, the link quota differed, and delivery details were shown. | The same 401 for locked, unknown and wrong-password sign-ins, and the same 202 for sign-up. Delivery details appear only in show-links mode. |
| TM-ACCOUNTS-5 | Sign-out left the one-hour organization tokens working. | Sign-out revokes them, and `strata` is a reserved token name. |
| TM-AI-4 | A migration could `COMMIT` part-way and go unrecorded. | Migrations run inside a `DO` block. The audit records the SQL's SHA-256 and an excerpt. |
| TM-DATAPLANE-4 | End-user sign-in had no rate limit or lockout. | A per-address limit, and a lockout of 10 failures in 15 minutes per email. |
| TM-DATAPLANE-5 | A storage bucket named `..` could write outside the project's directory. | Bucket names are validated. Blob paths must stay under the project. |
| TM-ALERTS-1 (design) | Alert integrations (Slack, Teams, ServiceNow, Freshservice, Jira) take tenant-chosen hosts and third-party credentials: an owner could aim them at internal addresses, and a Slack or Teams webhook URL is itself a secret that a log line could leak. | Each kind accepts only its vendor's hosts (`hooks.slack.com`, `slack.com`, Teams' Workflows and Office hosts, one name under `service-now.com`, `freshservice.com` or `atlassian.net`), and every call goes through `outbound` with private addresses refused regardless of `CP_ALLOW_PRIVATE_WEBHOOKS`. Credentials live in the vault, are write-only, and are deleted with the channel; error messages name only the vendor and status; httpx's request log is off. Owners only, with a confirmed email. Tests in `tests/test_integrations.py`. |
| TM-DATAPLANE-6 | `SET statement_timeout = 0` lifted the 15 s limit. | A 20 s wall-clock deadline per request cancels the query. |
| TM-DATAPLANE-7 | Refresh tokens survived key rotation and never expired, and access tokens outlived logout and deletion. | <ul><li>Rotation invalidates refresh tokens, and refresh tokens expire after 30 days.</li><li>Reusing a revoked token signs the user out everywhere.</li><li>Logout and deletion end access at once.</li></ul> |
| TM-SANDBOX-5 | JWTs, and values echoed in Postgres errors, reached the logs. | JWTs are redacted. Errors that echo a value are logged as their SQLSTATE. |
| TM-SANDBOX-6 | Anyone could write chosen text into a project's logs, and flood the shared buffer. | Control characters are stripped. Unauthenticated requests are tagged as such, with per-project and unauthenticated caps on the buffer. |
| Hardening | DuckDB errors exposed host paths. Verify links switched accounts silently (login CSRF). | Paths are removed from errors. Opening a link while signed in asks before switching accounts. |

## Open, accepted or documented

- **Pending sign-up race.** If an attacker signs up with someone's address first, and that person
  signs up within the attacker's 10-minute link window, the link they click can still confirm the
  attacker's password.
  - Fix planned: the confirmation page asks for the password (the link proves mailbox ownership).
- **Duplicate end-user sign-up answers 409.** This is the Supabase-like contract.
  - Mitigation: the per-address limit slows harvesting.
  - Fix: a reply that reveals nothing needs end-user confirmation emails.
- **Organization tokens and long-lived tokens.** The one-hour token can still create a long-lived
  token for its own tenant. That is what the owner could do anyway, but it outlives sign-out.
  - Fix planned: record the credential on the request context, and cap child tokens to their
    parent's expiry.
- **Analytics runner cap.** The cap is per API process, not global.
  - Fix planned: shared limits (Postgres or Redis), together with multiple replicas.
- **Session paths.** A session can still see its own file's absolute path through
  `duckdb_databases()`.
  - Impact: this reveals only its own tenant ID and the directory layout.
- **Vector after restore.** A project restored from a dump doesn't get the vector limit back
  until vector search is re-enabled.
- **Read-only tools.** A `SECURITY DEFINER` function that the owner wrote can still take locks as
  the owner. `pg_sleep` is allowed, within the 20 s deadline.

## Dependencies and images

- **Python packages:** pip-audit finds no known vulnerabilities in the packages the image ships.
- **CI checks on every PR:**
  - pip-audit;
  - Trivy on our image, failing on a fixable critical;
  - Trivy on every third-party image we deploy, report only, but each tag must exist.
- **Our image:** applies Debian security updates and leaves out pip and setuptools.
- **Upgraded past known critical CVEs:**
  - the engine image, now `cloudnative-pg/postgresql:17.12-system-trixie`;
  - Prometheus 3.15.1;
  - Alertmanager 0.34.2;
  - kube-state-metrics 2.17.0;
  - the staging test Vault 2.2.2.
