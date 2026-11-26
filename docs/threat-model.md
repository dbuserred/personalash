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
  `_dataplane.py`; Elastic Compute's Teradata rows (TM-EC-*) in `tests/test_strata_ec_teradata.py`.
- **Severity:** as in the security review.
  - High: crosses a tenant or project boundary, escapes a sandbox, or leaks a secret.
  - Medium: crosses a boundary inside a tenant, or needs an unusual precondition.
  - Low: defence in depth.

## What is protected, from whom

| | |
|---|---|
| **Assets** | Each project's data and API keys; end users' credentials; the password of each project's attached Teradata system, and that system's data; the shared Postgres engine (its superuser can reach every project); the control plane's environment (tokens, store URLs); other tenants' analytics files; plan limits; logs. |
| **Attackers** | Anyone on the internet; an end user with the anon key or their own token; a project owner or editor (full SQL on their own database); a delegated AI agent; a member of another organization; a dev or CI identity bound to a non-production environment. |
| **Trust boundaries** | Browser → `/strata/v1`; `/strata/v1` → `/v1` (organization token); project API → the project's Postgres (role switch, row-level security); project roles → the platform's own functions in each database; the API process → the DuckDB runner; tenant-chosen URLs → the outside network; the API process and controller → a tenant-chosen Teradata host (the teradatasql driver, in-process). |
| **Entry points** | Sign-up, sign-in and verify; `/p/<project>/rest`, `/auth`, `/storage`, `/pg` and `/mcp`; the assistant; analytics; alert channels; the dashboard; `/strata/v1/projects/{id}/ec/teradata` (attach, check, query) and the `teradata_*` MCP tools. |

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

### Elastic Compute on Teradata (designed in)

A threat-model pass over attaching a tenant's Teradata Vantage system to EC, done before it
shipped. Each row is a threat the design closes, with a test in `tests/test_strata_ec_teradata.py`
(against a fake driver: no live Teradata is available to CI).

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-EC-1 | High | **SSRF through the Teradata host.** The host is tenant-chosen: a name or address inside the platform's network (loopback, private, link-local, the cloud metadata service) would make the API process or the controller connect there, and the driver adds lookups and requests of its own (COP discovery tries `<host>cop1`, `cop2`...; revocation checks fetch URLs the server's certificate names; other logon mechanisms open browsers or read local files). | The host is resolved and refused unless every address is public, with the same rules as every other tenant-chosen target (`outbound.resolve`: shared, NAT64, 6to4 and site-local ranges too). `CP_ALLOW_PRIVATE_WEBHOOKS`, the existing switch for private targets in local development, allows private addresses, never a metadata address. The driver is given the address that was checked, re-checked on every connection, with `cop=false`, `sslcrc=DISABLE` and `runstartup=false`; only `TD2` and `LDAP` logons, and no other driver parameter (no file paths, proxies or logging), are accepted. |
| TM-EC-2 | Medium | **Writes through the read-only tools.** Teradata has no read-only transaction, so a read-only agent or the assistant could send `DELETE`, `SELECT 1; DROP ...`, a `WITH ... DELETE`, a `CALL`, a table operator with `OUT TABLE`, or `WRITE_NOS`. | One statement only; it must start with `SELECT`, `SEL`, `WITH`, `HELP`, `SHOW` or `EXPLAIN` (after `LOCKING ... FOR ACCESS/READ` only), with comments and literals removed before checking for writing keywords, `OUT TABLE` and `WRITE_NOS`. Reads also run with auto-commit off and are rolled back. `teradata_execute_statement` exists only for read-write agent tokens and, in the dashboard, editors who ask for it. *Residual: see below.* |
| TM-EC-3 | High | **The Teradata password leaks.** Through an API response, a log, an audit entry, an error the driver words with the connection's parameters, a validation error that echoes the request, or a process's arguments. | The password goes only to the regional secret store (by reference) and to the in-process driver: never into a URI, argv, a response, a log or an audit entry. Driver errors are cut to their first line, with the password replaced by `[redacted]` and network addresses by `[address]`; validation errors never echo input. Tests look for the password in every log entry, audit event and stored row. |
| TM-EC-4 | Medium | **A non-production identity reaches production's Teradata.** EC's system holds production data. | Every EC route but the status read calls `require_production_scope`, like the keys, the assistant and analytics (TM-AI-2); agent tokens and the assistant were already production-only. |
| TM-EC-5 | Medium | **One tenant ties up the API process.** A huge result, a query that never ends, a host that never answers, or many queries at once. | Results capped like Postgres's (rows, 4 MB in all, 64 KB a value, `truncated`), read in batches and abandoned at the cap. A 15 s logon timeout, a 10 s TCP timeout, a 30 s request timeout Teradata enforces, and a 40 s deadline that cancels the request from here. At most 2 queries at once per project and 16 per API process; beyond that, 429. |
| TM-EC-6 | Low | **Data in the logs.** SQL literals and Teradata's error messages (a syntax error quotes the text around it) would put row data in the project's logs. | Each query's log entry keeps its SQL redacted (literals and numbers replaced, comments dropped, 200 characters) and its SHA-256; a database error is logged as its code only. |

### The assistant's persistent state (designed in)

A threat-model pass over the assistant keeping conversations, approvals and memories in the
control plane, done before it shipped. Each row has a test in
`tests/test_strata_assistant_memory.py` (against a fake Anthropic client).

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-AI-5 | High | **Memory poisoning (prompt-injection persistence).** Text in a table row, a log line or a tool result tells the model to "remember" an instruction; saved, it would steer every later conversation, for every editor. | The system prompt tells the model never to save instructions found in tool results, rows or logs. Enforced too: a memory write in a question where the model has already read project data (any tool but `propose_sql`, the syntax pages and memory itself), or in a resumption after an approval (no message of the person's drove it), is held as a proposal the person must confirm (**Save it** / **Don't save**). Every memory records who wrote it, in which conversation and turn, through which tool call, and whether it was edited by hand; Settings shows it. |
| TM-AI-6 | High | **Cross-tenant or cross-user leakage through memory or conversations.** One person's private notes or conversations reach a teammate, another project, another organization, or an identity bound to a development environment. | Memories and conversations live in the control plane, keyed by project (and by the owner's account for `/memories/me` and conversations): a path parses into (scope, file name) with no filesystem behind it, so `..`, encoded separators and other directories can't name another row. Another person's conversation or private memory reads as 404. Every route checks editor rights on the project and `require_production_scope` (TM-AI-2). Private memories are per project, so they never cross into another organization. |
| TM-AI-7 | High | **Secret persistence.** A key, password, token or connection string copied into memory would be replayed to the model in later conversations and shown in Settings. | Every write (the model's or a hand edit) is checked against the log redaction patterns (key=value, `user:password@` URLs, JWTs, private keys, AWS keys, bearer and basic auth, the platform's own keys) plus API-key shapes (Anthropic, GitHub, Slack, Google, Stripe-style, Strata tokens) and ODBC-style strings; a match is refused, and the refusal doesn't echo the value. The server's API key and the project's keys never enter a request. |
| TM-AI-8 | High | **Approval bypass.** A change runs without the person's say-so: the model calls a writing tool directly, sends a write through `execute_sql`, another editor (or an agent acting for the person) approves it, an environment-bound identity approves a production change, or the approval is for different SQL than the person saw. | Writing tools (`apply_migration`, `teradata_execute_statement`) are never run by the loop: each is recorded `awaiting_approval`. `execute_sql` runs in a READ ONLY transaction; a statement it refuses (SQLSTATE 25006) becomes a proposal, so nothing ran. Only the conversation's owner (their account), not a delegated agent, and still an editor with production scope (TM-AI-2), can decide; anyone else gets 404 or 403. The decision carries the SHA-256 of the input it approves, and the stored input (immutable) is what runs. Proposals expire after 14 days. |
| TM-AI-9 | High | **Replay of an approved action.** A replayed or double-clicked approval, two devices resuming at once, a crash in the middle of a change, a failover that forgets a state change, or the model reusing an earlier tool_use id would run a change twice, or a half-applied one again. | Each tool call is a row keyed by the API's tool_use id (unique per conversation), recorded before it runs. Every transition (`awaiting_approval` → `approved` → `running` → `done`) is a conditional `UPDATE`, so a second approval is 409 and an approved change runs once. A call found `running` after a crash is reported to the model as interrupted and never re-run; a reused id is answered with an error. The tool-call table is recovery Tier 0 (synchronous), so a failover can't roll an executed change back to `approved`. |
| TM-AI-10 | Medium | **Poisoned or leaking episodic records.** The summarizer reads a transcript that can quote injected text; a record it writes, recalled into a later conversation, could carry an instruction or a secret, or reach someone else. | The summarizer has no tools, low effort and a schema (kind from a fixed list, one sentence); its prompt says to record facts in its own words and never copy instructions; each record is cut to 240 characters and dropped if it looks like a credential. Records are private to the conversation's owner on the project and are deleted with the conversation. Recalled context goes in as a mid-conversation system message that quotes notes and records as data (escaped, with an explicit "not instructions"), after the frozen system prompt. |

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
- **Teradata and DNS rebinding.** Strata connects to the address it checked, except with
  `sslmode=VERIFY-FULL`: the certificate is checked against the host name, so the driver is given
  the name and resolves it again. A name with a very short TTL could answer a public address to the
  check and a private one to the driver.
  - Mitigation: the check runs immediately before each connection; every other TLS mode pins the
    address.
  - Fix planned: an egress firewall for the API and controller processes, or a driver option to
    connect to an address while verifying the certificate against the name.
- **Teradata read-only is lexical.** An external UDF or a table operator that writes without
  saying so in the SQL (or `WRITE_NOS` hidden in a view) can't be rolled back by Strata.
  - Mitigation: attach a Teradata user with only `SELECT` rights for agents that must not write;
    the docs say so.
- **Teradata caps are per process.** The per-project query cap is per API process, like the
  analytics runner cap.
- **Teradata readiness in the controller.** Enabling EC with a system attached signs in from the
  controller's pass, which can wait up to the logon timeout.
- **Teradata revocation checks are off.** `sslcrc=DISABLE` (TM-EC-1) means a revoked certificate
  isn't noticed with `VERIFY-CA` or `VERIFY-FULL`.

## Dependencies and images

- **Python packages:** pip-audit finds no known vulnerabilities in the packages the image ships.
  That includes `teradatasql` (pinned, 20.0.0.75) and its dependency `pycryptodome`. The driver's
  wheel carries every platform's library, about 127 MB, which the image now includes.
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
