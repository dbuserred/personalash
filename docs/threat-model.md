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
  `_dataplane.py`; Elastic Compute's Teradata rows (TM-EC-*) in `tests/test_strata_ec_teradata.py`;
  two-factor sign-in and email confirmation (TM-ACCOUNTS-6..15) in `tests/test_strata_mfa.py` and
  `tests/test_strata_email_verify.py`; the GitHub
  integration's (TM-GITHUB-*) in `tests/test_strata_github.py`; the terminal's (TM-TERM-*) in
  `tests/test_strata_terminal.py`; the AWS integration's (TM-AWS-*) in `tests/test_strata_aws.py`;
  the OAuth server's and CORS (TM-OAUTHSRV-*) in `tests/test_strata_oauth_server.py`.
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
| **Entry points** | Sign-up, sign-in (both steps) and verify; Settings, Security (MFA, password, email); an organization's settings; an end user's confirmation link and `/auth/v1/factors`; `/p/<project>/rest`, `/auth`, `/storage`, `/pg` and `/mcp`; the assistant; analytics; alert channels; the dashboard; `/strata/v1/projects/{id}/ec/teradata` (attach, check, query) and the `teradata_*` MCP tools; `/strata/v1/github/*` (sign-in, connect, the webhook); the project's OAuth server (`/p/<project>/auth/v1/oauth/*`, its hosted sign-in and consent pages, discovery and dynamic registration) and browsers calling the project API (CORS). |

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
| TM-ACCOUNTS-2 | A repeat sign-up replaced the password that a pending account's link would confirm. | A repeat sign-up never changes the password while a link is outstanding. Verify is single-use. The remaining race is closed by TM-ACCOUNTS-12. |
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

### Two-factor sign-in and email confirmation (designed in)

A threat-model pass over TOTP MFA for console accounts and project end users, and email
confirmation for both, done with the feature. Each row has a regression test in
`tests/test_strata_mfa.py` or `tests/test_strata_email_verify.py`.

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-ACCOUNTS-6 | Medium | **Replay of a TOTP code.** A code seen once (over a shoulder, in a proxy log, phished in real time) is valid for up to 90 s. | The step of every accepted code is stored (`last_step`) and a code is accepted only for a later step, claimed in one conditional `UPDATE` (console) or under `SELECT ... FOR UPDATE` (end users), so two requests with one code can't both pass. The verified factor's enrolment code is spent too. |
| TM-ACCOUNTS-7 | Medium | **Guessing 6-digit codes.** One in a million per guess, three valid codes at a time. With the password, an attacker could also sign in again to reset a counter. | Console: wrong codes count in the account's atomic lockout with wrong passwords (10 in a row: 15 minutes), and a correct password at step one never clears that count; only a completed second step does. End users: 10 wrong codes lock the factor for 15 minutes (atomic, per factor), on top of the per-address limit. *Residual: see below.* |
| TM-ACCOUNTS-8 | Medium | **Theft of the sign-in challenge.** The token between the password and the code step. | It is not a session: `/me`, org tokens and every other route refuse it. It is random (256 bits), stored as SHA-256, bound to one account, lasts 5 minutes and is claimed once (conditional `UPDATE`) only after a right code; a thief still needs the code. |
| TM-ACCOUNTS-9 | High | **The TOTP secret leaks.** From a response, the database, or a project role. | Console secrets are encrypted with the platform master key, end users' with the tenant's key (customer-managed when it has one); neither is returned after enrolment (`/mfa`, `/me`, `/user` show status only). `auth.mfa_factors`, `auth.mfa_challenges` and `auth.email_tokens` are revoked from the anon, authenticated and read-only roles. Enrolment needs the password, so a stolen session can't add a factor and lock the owner out. |
| TM-ACCOUNTS-10 | High | **Downgrade or bypass of the second factor.** A refresh token minting aal2 from an aal1 session; an aal1 (password-only) session adding the thief's own factor and verifying it to reach aal2, or removing the user's; an emailed link plus the password standing in for a session. | Refresh tokens keep the `aal`/`amr` they were issued with (aal1 never becomes aal2; aal2 drops to aal1 once no verified factor is left). Adding a factor once one is verified, and removing a verified one, need aal2 (`insufficient_aal`). A console confirmation link for an account with MFA confirms but issues no session. Sessions from before enrolment, and other sessions after a password or email change, are ended. |
| TM-ACCOUNTS-11 | High | **Bypassing "Require MFA for members"** through an org token issued before, a long-lived `/v1` token, an agent token, or the MCP server. | The rule is checked where credentials are issued and used: `POST /orgs/{id}/token`, agent-token creation (whatever credential calls it) and every MCP call (the delegating person's account must have MFA). Turning the rule on ends the org tokens of members without MFA; turning MFA off ends the account's org tokens. Only an owner with MFA can turn it on. |
| TM-ACCOUNTS-12 | Medium | **Pending sign-up race** (was open). A stranger signs up with someone's address first; the owner, signing up within the link's 10 minutes, clicks the link that confirms the stranger's password. | The confirmation page asks for the password: the link proves the mailbox, the password proves it is the person who signed up. A wrong password leaves the link unused and counts in the lockout. End users: each link carries the password of the sign-up it was sent for, and confirming sets that one, so the owner's own (newest) email confirms the owner's password; `POST /verify` can require it too. |
| TM-ACCOUNTS-13 | Medium | **Open redirect through confirmation links.** `redirect_to` sending a user who trusts the project's email to another site. | Only `http(s)` URLs whose origin is exactly the site URL's or on the project's allow-list (scheme, host and port; no user info), checked at sign-up and again when the link is used. |
| TM-ACCOUNTS-14 | Low | **Enumeration** (end-user sign-up's 409 was open). | With "Confirm email" on (the default for new projects), sign-up answers byte-for-byte the same for new, pending and existing addresses, with no session, and spends a password hash in every case. Resend, console resend and email change answer the same for every address. Unconfirmed users learn they must confirm (`email_not_confirmed`) only after the right password. |
| TM-ACCOUNTS-15 | Low | **Recovery codes and links guessed or reused.** | Recovery codes: 10 random symbols of 32 (50 bits), shown once, stored as HMAC-SHA-256 under a key derived from the master key (a database copy alone can't test guesses), used once (conditional `UPDATE`), counted in the lockout; each use is audited and emailed. Links: 256 bits, SHA-256 at rest, single-use, 10 minutes (console) or 24 hours (end users); the end-user link opens a page with a button, so mail scanners that fetch links don't use them up. Notices go out when MFA is turned off, a recovery code is used, or the email changes. |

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

### GitHub integration (designed in)

A threat-model pass over signing in with GitHub, connecting a repository through the platform's
GitHub App, migrations on push and preview branches per pull request, done before it shipped. Each
row has a test in `tests/test_strata_github.py` named after it (`test_tm_github_<n>_...`), against
a fake GitHub (`tests/fake_github.py`).

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-GITHUB-1 | High | **Webhook forgery and replay.** The webhook is unauthenticated: anyone could post a `push` or `pull_request` naming a project's installation and repository, replay a real delivery, or send a huge body. | `X-Hub-Signature-256` (HMAC-SHA256 with `CP_GITHUB_WEBHOOK_SECRET`) is checked in constant time on the raw body before anything is parsed; bodies over 2 MB are refused (413) before and while reading. A delivery naming an installation no project connected is refused (404) and not recorded. Each `X-GitHub-Delivery` is accepted once (a replay answers "duplicate" and does nothing). A delivery only triggers work: what is done is decided from GitHub's API at the time (the pull request's current state and head, the branch's current head), so even a replay of an old signed delivery past the dedupe window can't reopen a closed PR's branch or apply an old commit. |
| TM-GITHUB-2 | High | **Installation hijack.** The installation ID comes back from GitHub through the browser: an owner could send someone else's installation ID (from a link or a guess) and connect their repository, reading its migrations into their own project. | After the redirect, Strata exchanges the code for the person's own user token (OAuth web flow with state and PKCE, the state bound to the Strata account that started it, single use, 10 minutes) and lists `GET /user/installations` and `/user/installations/{id}/repositories` with it. Only an installation that person can reach, and only repositories they can access in it, can be connected; the owner role is checked again at the end. One repository connects to one project. |
| TM-GITHUB-3 | High | **Malicious migrations.** A migration file is SQL from a repository: it could try to escalate to the superuser, `COMMIT` part-way, or reach other projects. | Migrations run on the SQL editor's path: the project's endpoint login, `SET ROLE` to the project's owner role (never a superuser), inside a `DO` block (no transaction control, TM-AI-4), one transaction per file, the 15 s statement timeout and the 20 s deadline. Each applied file is recorded in the project's `strata.schema_migrations` and its SHA-256 audited in the control plane. A file changed after it was applied is a failure, never run again. Limits: 200 files, 256 KB each, 2 MB in all, seed 1 MB. |
| TM-GITHUB-4 | High | **Pull requests from forks.** Anyone can fork a public repository and open a pull request: its SQL would run on a preview branch copied from production data, and its seed or errors could carry that data out (check output, the comment), or use up the plan's branches. | Off by default: a fork's pull request gets a neutral check run ("skipped") and no branch. An owner can allow forks per project, and the setting's hint says why it is off. Same-repository pull requests come from people with push access, who could merge to production anyway. |
| TM-GITHUB-5 | High | **Secrets and data in PR comments, check runs and logs.** Repositories may be public; a comment or check run showing a key, a connection string, or a Postgres error quoting a production value would publish it. | Comments and check runs carry only the branch name, status, commit, file names and errors, and a link to the console ("connection details and API keys are in the Strata dashboard; they are never posted here"). Postgres errors that echo a value become their SQLSTATE; every text is redacted like the logs; the project's own secrets (JWT secret, both API keys, every endpoint password) are struck out before anything is sent. The test reads every request body sent to GitHub. Installation tokens, the App's key, the webhook secret and the client secret are never logged (`repr=False`, httpx's request log off). |
| TM-GITHUB-6 | Medium | **SSRF through the GitHub URLs.** GitHub Enterprise needs configurable URLs; a tenant who could set them could aim the platform at internal hosts. | `CP_GITHUB_API_URL` / `CP_GITHUB_OAUTH_URL` are operator configuration only. Tenants choose names (repository, directory, branch), which are validated and URL-encoded into paths of that host. Every call goes through `outbound` (https only, addresses checked and pinned, no redirects, bounded responses); a private address is refused unless the operator sets `CP_GITHUB_ALLOW_PRIVATE` (an internal GitHub Enterprise Server), and URLs GitHub returns are never followed. |
| TM-GITHUB-7 | Medium | **Token scope.** A broad, long-lived GitHub credential stored by the platform would be a prize. | No personal tokens: the App mints installation tokens per call (JWT RS256, 9 minutes), each limited to the connected repository and to `metadata:read`, `contents:read`, `pull_requests:write`, `checks:write`, kept in process memory only until five minutes before they expire. User tokens are used once and dropped. |
| TM-GITHUB-8 | Medium | **Account takeover through a pending sign-up.** Someone signs up with another person's email and a password of their own, unconfirmed; GitHub sign-in by the address's real owner would then link to an account whose password the squatter knows. | GitHub sign-in matches by GitHub's verified primary email. Linking to an unconfirmed account confirms it and removes its password and outstanding confirmation links. An account linked to one GitHub user can't be taken by another. An account with two-step verification must still pass it (until the MFA work merges, such accounts are refused GitHub sign-in: fail closed). |

### Sign-in providers, magic links and codes (designed in)

A threat-model pass over end users signing in through OAuth 2.0 / OpenID Connect providers
(`/p/<project>/auth/v1/authorize`, `/callback`, `grant_type=pkce`), custom providers, email magic
links and codes (`/otp`, `/verify`), and "Continue with Google" for console accounts
(control_plane/strata/oauth). Each row has a regression test in `tests/test_strata_oauth.py`.

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-OAUTH-1 | High | **Login CSRF and replay of the callback.** An attacker's own code fed to a victim's browser (signing them into the attacker's account), or a callback URL replayed from history or a log. | The state is 256 random bits, stored as SHA-256 only, server-side, claimed once by a conditional `UPDATE`, for ten minutes, and bound to the project (another project's callback refuses it). An unknown, used or expired state gets an error page and no redirect. Test: `test_state_is_single_use_bound_to_project_provider_and_expires`. |
| TM-OAUTH-2 | High | **Code interception.** The provider's code, or the code Strata gives the app, read from a redirect, a log or another app on the device. | Strata sends providers that support it a PKCE challenge of its own (S256) and keeps the verifier server-side. The app's code is 256 bits, stored hashed, works once for five minutes and only with the verifier for the challenge the app sent at `/authorize` (S256 only; `plain` is refused); a wrong verifier spends it. Tests: `test_google_sign_in_with_pkce_gives_an_oauth_session_and_an_identity`, `test_the_apps_code_is_single_use_short_lived_and_bound_to_its_verifier`. |
| TM-OAUTH-3 | Medium | **Open redirect.** `redirect_to` sending users (and their code or tokens) to another site. | Only origins exactly equal (scheme, host, port) to the site URL's or on the project's allow-list, checked at `/authorize` and again at the callback (an origin removed since is refused, with no redirect). Test: `test_redirects_go_only_to_allowed_origins`. |
| TM-OAUTH-4 | High | **Account takeover through an email the provider doesn't vouch for, or a pending sign-up.** A provider (or custom IdP) that lets anyone claim any email; a squatter's unconfirmed password sign-up waiting for the owner. | Identities link by (provider, subject) first. By email only when the provider says it is verified (`email_verified`, Microsoft's `xms_edov`, GitHub's/Bitbucket's verified primary, ...; a custom provider without the claim counts as unverified). An unverified email never reaches an existing user (`email_exists`) and, with "Confirm email" on, never creates one. A verified email (or a magic link) for a user still pending claims it: confirmed, its password removed, pending links voided, identities that arrived unverified unlinked, sessions ended. Tests: `test_linking_rules`, `test_a_magic_link_claims_a_strangers_pending_sign_up`. |
| TM-OAUTH-5 | High | **Forged or replayed ID tokens.** `alg: none`, HS256 signed with the provider's public key (alg confusion), a key of the wrong type, another client's token, an expired token, a token from another sign-in. | Only RS256 and ES256, with a key of the matching type and `kid` from the provider's JWKS (fetched through outbound, cached an hour, refetched at most once a minute for an unknown `kid`); `iss` exact (Microsoft multi-tenant: the token's own `tid`), `aud` contains the client ID (`azp` required with several audiences), `exp`/`iat` with 60 s leeway, and the nonce of this sign-in, compared in constant time. The token is taken from the back-channel token response, not the browser. Tests: `test_id_tokens_are_checked_strictly`, `test_a_forged_id_token_signs_no_one_in`. |
| TM-OAUTH-6 | High | **SSRF through tenant-entered URLs** (custom providers, Keycloak realm, self-managed GitLab, and endpoints in their discovery documents). | https only; no credentials or fragments; IP literals and names resolving now to private, loopback, link-local, CGNAT or metadata addresses (and names like `localhost`, `*.internal`) are refused when saved; every call goes through outbound, which resolves again, refuses non-public addresses, pins the address it checked (DNS rebinding), never follows redirects and bounds size and time. Errors name no address. Tests: `test_custom_provider_urls_must_be_public_https`, `test_a_rebound_name_is_refused_when_called`. |
| TM-OAUTH-7 | High | **Client secret leakage.** Secrets (and Apple's .p8 key) returned by the API, logged, audited or readable from the database. | Write-only: stored as vault secrets (encrypted, by id), never returned (`secret_set` only), never in audit events or logs; deleting a provider or the project deletes them. Apple's .p8 only signs a five-minute client secret per sign-in. Test: `test_the_providers_page_lists_every_provider_with_help_and_keeps_secrets_write_only`. |
| TM-OAUTH-8 | Medium | **Free-plan abuse of custom providers** (many tenant-controlled endpoints per project). | At most 3 custom providers per project on the free plan (a plan limit, shown with the project's limits; Pro has none). Test: `test_free_projects_have_three_custom_providers_and_pro_unlimited`. |
| TM-OAUTH-9 | Medium | **Mix-up between providers.** A response from one provider accepted as another's (an attacker-controlled custom provider learning a code meant for Google, or the reverse). | The state names its provider: the callback uses only that provider's endpoints and client, never a provider named in the request; an RFC 9207 `iss` naming another issuer is refused (`issuer_mismatch`); OIDC ID tokens must carry that provider's issuer and client ID. Test: `test_state_is_single_use_bound_to_project_provider_and_expires`. |
| TM-OAUTH-10 | Medium | **Tokens leaking through URLs** (Referer, history, logs). | The default hands the app a one-time code, not tokens; tokens in a URL only in the fragment (never sent to servers), only in the implicit flow, which is off unless the project turns it on. Redirects carry `Referrer-Policy: no-referrer` and `Cache-Control: no-store`; provider tokens are never passed to the app. Test: `test_implicit_flow_only_when_the_project_allows_it`. |
| TM-OAUTH-11 | Medium | **Mail scanners consuming magic links.** | The link opens a page with a button (a POST): a GET uses nothing. Test: `test_magic_link_page_needs_a_press_and_then_hands_the_app_a_code`. |
| TM-OAUTH-12 | Medium | **Guessing 6-digit codes.** | Ten minutes; five wrong codes spend it; one live code per address (a new email retires the old); at most one email a minute and five an hour per address; the per-address request limit on every call. Codes are stored as HMAC-SHA-256 under the project's secret (a table copy alone can't test candidates), links as SHA-256. Test: `test_codes_expire_and_five_wrong_guesses_spend_them`. |
| TM-OAUTH-13 | Low | **Enumeration through `/otp`.** | The same reply for every address, whether it has an account, `create_user` is false or the quota is used; a code for an address that never got one is just "invalid". Test: `test_otp_replies_alike_for_every_address`. |
| TM-OAUTH-14 | Medium | **Console Google sign-in skipping account protections.** | The same rules as GitHub sign-in: Google's `email_verified` must be true; an account linked to one Google user can't be taken by another; an unconfirmed sign-up is claimed (TM-GITHUB-8); a locked account stays locked; two-factor accounts get the second step (`accounts.mfa_challenge`), not a session. Tests: `test_console_google_sign_in`, `test_console_google_needs_mfa_and_respects_lockout`. |

### OAuth 2.1 authorization server, MCP authorization and CORS (designed in)

A threat-model pass over a project acting as an OAuth 2.1 authorization server for third-party apps
and MCP clients (`/p/<project>/auth/v1/oauth/*`, the hosted sign-in and consent pages, discovery,
dynamic registration), its tokens at `/rest`, `/storage` and `/mcp`, and CORS for the project API
(control_plane/strata/oauth_server). Each row has a regression test in
`tests/test_strata_oauth_server.py`.

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-OAUTHSRV-1 | High | **Code interception.** A code read from a redirect, a log, browser history or another app on the device, exchanged by the attacker. | Code + PKCE only: `code_challenge` with `S256` is required (`plain`, a missing method, the implicit flow and the password grant are refused). The code is 256 bits, stored as SHA-256, single use (claimed by a conditional `UPDATE`), 60 seconds; a wrong verifier spends it. Test: `test_code_flow_with_pkce_tokens_work_with_rls_like_a_user_session`. |
| TM-OAUTHSRV-2 | High | **Code replay or substitution.** A code exchanged twice, by another client, or with another redirect URI. | The code is bound to the client, the redirect URI and the challenge; a second exchange is refused and revokes the grant the first one created (RFC 6749 §4.1.2). Test: `test_code_flow_with_pkce_tokens_work_with_rls_like_a_user_session`. |
| TM-OAUTHSRV-3 | High | **Redirect URI manipulation and mix-up.** A look-alike redirect URI (trailing slash, extra query, another host or scheme) receiving the code; a client confusing this server's response with another's. | Redirect URIs are matched exactly, character for character; `http` only for loopback, custom schemes only reverse-domain and only for apps the project registers; no fragments, `javascript:`, `data:` or user info. Every response carries `iss` (RFC 9207, advertised in the metadata) and `state` (required). Test: `test_redirect_uri_is_exact_and_authorize_is_never_an_open_redirect`. |
| TM-OAUTHSRV-4 | Medium | **Open redirect.** `/authorize` (or the hosted sign-in's provider and magic-link returns) sending a browser to an attacker's site. | Until the client and its exact redirect URI are known good, every error is a page, never a redirect. The hosted page's return URL is accepted as a sign-in `redirect_to` only exactly (this server's origin from `CP_PUBLIC_URL`, this project, only `authorization_id`), checked at `/authorize`, at the callback and on the magic-link page. Tests: `test_redirect_uri_is_exact_and_authorize_is_never_an_open_redirect`, `test_hosted_sign_in_with_a_provider_and_a_magic_link`. |
| TM-OAUTHSRV-5 | High | **Forged tokens.** Edited claims, `alg` switched to HS256 with the public key as the secret, `none`, an ID token used as an access token. | Only ES256 with a `kid` of this project's keys (from the control plane's store, never fetched from a URL in the token); `typ` must be `at+jwt`. The project's own HS256 sessions keep their own path. Test: `test_tokens_are_bound_to_their_project_audience_and_key`. |
| TM-OAUTHSRV-6 | High | **CSRF on consent / sign-in.** A link to someone else's authorization request, or a forged form post, makes a user approve an app (or sign in as the attacker). | The request is bound to the browser that started it by an HttpOnly, SameSite=Lax cookie scoped to `/p/<project>/auth/v1/oauth` (its hash in the request row); the sign-in and consent pages refuse other browsers, and every form carries an HMAC of the request and the binding under the project's secret. A request is answered once. Test: `test_consent_needs_the_browser_that_started_it_and_a_form_token`. |
| TM-OAUTHSRV-7 | Medium | **Consent phishing.** A malicious app posing as a trusted one. | The consent screen shows the app's name (escaped), whether it is verified (registered by the project) or registered itself (*Unverified*, a warning, and no logo), the scopes in plain words, the host the browser goes to, and the signed-in user's email. Self-registered apps are listed for review in the console and can be removed. Test: `test_consent_screen_shows_who_and_what_and_cannot_be_framed`. |
| TM-OAUTHSRV-8 | Medium | **Clickjacking** of the Allow button. | Hosted pages send `frame-ancestors 'none'` and `X-Frame-Options: DENY`, no scripts (`default-src 'none'`), `form-action` limited to this server and the redirect target, `no-store`. Test: `test_consent_screen_shows_who_and_what_and_cannot_be_framed`. |
| TM-OAUTHSRV-9 | High | **Audience confusion between projects and resources.** A token from project A used at project B; an MCP token at the REST API or the reverse. | Per-project signing keys; `iss` must be this project's issuer (exactly, when `CP_PUBLIC_URL` is set), `ref` this project, `gen` its current key generation, and `aud` the resource being called (`<base>/p/<ref>` or `<base>/p/<ref>/mcp`; RFC 8707 `resource` at `/authorize` and `/token`). The client must still exist. Removing a retired key, rotating the API keys or removing the app ends its tokens. Test: `test_tokens_are_bound_to_their_project_audience_and_key`. |
| TM-OAUTHSRV-10 | High | **Refresh token replay.** A copied refresh token used by the attacker after (or before) the app. | Refresh tokens are 256 bits, stored as SHA-256, single use; each use returns a new one in the same grant. A used one presented again revokes the grant: its refresh tokens and, at once, its access tokens (each request checks the grant). Another client presenting it also revokes it. Sign-out everywhere and revoked consent end it too. Test: `test_refresh_rotation_and_reuse_revokes_the_grant`. |
| TM-OAUTHSRV-11 | Medium | **Dynamic registration abuse.** Floods of clients, confidential clients or broad scopes registered by anyone. | Off by default. When on: public clients only (`none`, PKCE), the built-in scopes only (never the project's own), https or loopback redirect URIs, five registrations per address then one every two minutes, at most 100 per project and within the plan's app limit (3 on Free); marked *Dynamic* and *Unverified*. Test: `test_dynamic_client_registration`. |
| TM-OAUTHSRV-12 | High | **Client secret leakage.** Secrets returned by the API, logged, audited or readable from the store. | 256-bit secrets shown once (on creation and rotation); only SHA-256 and a 4-character hint are stored; compared in constant time; never in audit events. Rotation stops the old one at once. Test: `test_client_authentication_and_client_credentials`. |
| TM-OAUTHSRV-13 | High | **Scope escalation.** An app widening its scopes on refresh, getting user scopes with no user, or using a user's token to manage the account. | Scopes must be the client's and consented; a refresh can only narrow them. `client_credentials` is for confidential clients and only the project's own scopes; its token runs as `anon` (no `sub` for `auth.uid()`), never service_role. App tokens can't enroll factors, sign out, read `/auth/v1/user` or manage grants (the user's own session only), nor reach `/pg`. Tests: `test_client_authentication_and_client_credentials`, `test_an_apps_token_cannot_manage_the_users_account`, `test_rls_scopes_and_client_id_in_policies`. |
| TM-OAUTHSRV-14 | Medium | **CORS misconfiguration.** A wildcard or reflected origin letting any site call the API with a user's token, credentials allowed, or `/pg` open to browsers. | Exact origins from the site URL, the redirect allow-list and the project's extra origins (OAuth endpoints also the apps' redirect origins); never credentials; preflights from other origins answer 403; `Vary: Origin` always; no CORS on `/pg`. `*` only when the project turns on public reads, and then only for `GET`/`HEAD` of `/rest/v1` and public storage with the anon key and no other credential (a preflight asking for `authorization` is refused). Test: `test_cors_for_the_project_api`. |
| TM-OAUTHSRV-15 | High | **MCP privilege through an end user's token.** An MCP client with a user's token reaching other users' rows, writing, or using the agent tools (migrations, logs, keys). | The MCP server takes a user's token only for its own resource and with the `mcp` scope; the user gets `whoami`, `list_tables` and `execute_sql` only, run as `authenticated` with the token's claims (row-level security applies) in a READ ONLY transaction with a lock timeout and bounded results; never the read-only tools' role or service_role. A 401 points to the protected-resource metadata (RFC 9728). Agent tokens are unchanged. Test: `test_mcp_authorization_with_project_oauth_tokens`. |
| TM-OAUTHSRV-16 | Medium | **Token leakage** through URLs, Referer, caches or the database. | Tokens never travel in URLs (only the code does, once, for 60 s); token responses and hosted pages are `no-store` with `Referrer-Policy: no-referrer`; codes, refresh tokens and authorization IDs are stored as SHA-256; the hosted page's own session is an HttpOnly cookie scoped to the OAuth path that no API accepts. Test: `test_code_flow_with_pkce_tokens_work_with_rls_like_a_user_session`. |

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

### Developer terminal (designed in)

A threat-model pass over the project terminal (a command interpreter on the server, over a
WebSocket), done with the feature. Each row has a test in `tests/test_strata_terminal.py`, named in
the row.

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-TERM-1 | High | **Command injection.** A terminal invites `;`, `$(...)`, backticks, pipes and paths: anything reaching a shell or a subprocess would run on the API pod, next to every tenant's credentials. | There is no shell. A line is split into words (quotes only: no variables, globs, pipes, redirection or substitution), the first word must be one of a fixed set of commands, and every command is an in-process call to Strata's own HTTP API. Nothing is passed to a subprocess or `os.system` (`test_nothing_reaches_a_subprocess_or_a_shell`, which fails on any subprocess or exec call; `test_lines_are_split_like_words_never_run_by_a_shell`). Script `${VAR}` substitution is textual within one command line. |
| TM-TERM-2 | High | **Authorization bypass through the terminal.** A second way to do things invites a second, weaker set of checks: a viewer running SQL, an environment-bound identity reaching production, a member skipping the organization's MFA rule. | Parity by construction: each command calls the same route the dashboard calls (ASGI, in-process), with the person's own organization token and client address, so the route's own checks decide (viewer/editor/owner, `require_production_scope`, `require_member_mfa`, the tenant's network policy, rate limits). The terminal itself admits only people (not agents, service identities or the platform token) who can view the project and meet the MFA rule. The service_role key the data-plane commands need comes from the audited, editor-only `/api` route. `test_every_command_is_refused_when_its_api_would_be` checks each command against its route for a viewer; `test_other_organizations_and_non_people_cant_open_a_terminal`; `test_an_organizations_mfa_rule_applies_to_the_terminal` (including a long-lived token made before the rule). |
| TM-TERM-3 | High | **Cross-site WebSocket hijacking.** Browsers send cookies and allow cross-origin WebSockets: a page elsewhere could open a terminal as its visitor. A token in the URL would end up in proxy and access logs. | The handshake is refused unless `Origin` is exactly `CP_PUBLIC_URL`'s (with none configured, the Host's own origin); no Origin is refused. The credential is the dashboard's bearer token (not a cookie), in the first message, within 10 s; a later token must be the same person's. 64 KB per message (256 KB a command, 8 MB with a file). `test_websocket_checks_origin_and_takes_the_token_in_the_first_message`. |
| TM-TERM-4 | High | **Secrets leaking** through output, the saved history, logs or variables: the service_role key, AWS keys, a password typed into `rest post`, a secret read from a table. | Output is redacted on the way out (JWTs other than the anon key, platform tokens, AWS key IDs and secrets, `Bearer` values, URL passwords, `password=`-style fields, private keys) unless the command was asked to reveal (`keys --reveal`, owners' `aws ... --reveal`), which is audited. History keeps typed lines only, redacted, never output; a line starting with a space isn't kept; it's per person and capped at 500. Script variables refuse secret-looking values. Audit entries keep a line's SHA-256 and a redacted excerpt. `test_reveal_is_audited_and_secrets_stay_out_of_history_and_output`, `test_secrets_are_redacted`, `test_history_is_per_person_and_capped`. |
| TM-TERM-5 | Medium | **Resource exhaustion:** huge outputs, endless commands, command floods, many terminals, Ctrl+C used to start query after query. | 1 MB / 10,000 lines of output per command; a deadline per command (60 s; longer for `ai`, `run`, `logs --tail`); 120 commands a minute per person (script lines count); 3 terminals per person; 15 idle minutes; scripts at most 1,000 lines and 3 deep; files 5 MB. One command at a time per terminal, and while two stopped commands are still finishing on the server, no new one starts. `test_output_deadline_and_rate_caps`, `test_ctrl_c_stops_a_command_and_caps_hold`. |
| TM-TERM-6 | Medium | **Reaching other routes through `rest`.** The in-process call could be steered off the REST API with `..`, encoded slashes or a second host. | The path must match a strict pattern, with no `..`, `//`, backslashes or encoded dots and slashes, and it's appended to the project's `/rest/v1/`. `test_rest_paths_stay_under_the_rest_api`. |
| TM-TERM-7 | Low | **Audit coverage.** Changes made from the terminal must be traceable. | Every changing command records `terminal.command` (client `terminal`, the subcommand, the line's SHA-256 and a redacted excerpt), besides its API route's own audit; scripts and variables are audited on save and delete. `test_mutating_commands_are_audited`. |

### AWS integration (designed in)

A threat-model pass over connecting customers' own AWS accounts (cross-account role assumption,
the terminal's `aws` command, linked resources, S3 imports, console sign-in), done with the feature.
Each row has a test in `tests/test_strata_aws.py` (AWS faked: Strata's STS decides AssumeRole from
each fake role's trust policy; other services are botocore clients with a Stubber).

| ID | Severity | Threat | Mitigation |
|---|---|---|---|
| TM-AWS-1 | High | **Confused deputy.** Strata's single AWS identity is trusted by many customers' roles. A tenant who learns or guesses another customer's role ARN could have Strata assume it for them. | Each project has an ExternalId that Strata generates (`strata-` + 160 random bits) and the customer can't choose; the template's trust policy requires it (`sts:ExternalId`), and also requires the session tag `strata-project` to equal the project's ID (`sts:TagSession` statement), which Strata always sets to the calling project. `test_setup_generates_the_external_id_and_template`. |
| TM-AWS-2 | High | **Strata's own identity too broad.** An API-pod role with wider AWS rights would be one compromised pod away from Strata's account; the controller doesn't need any. | Terraform gives the API pods' own service account (not the controller's) one IAM role whose only permission is `sts:AssumeRole`/`sts:TagSession` on `arn:aws:iam::*:role/StrataAccess-*` (a condition on the customer's ExternalId can't be written on our side, hence the name prefix). Strata refuses any role ARN not named `StrataAccess-*`, with a path, or in a partition the operator didn't enable. `test_role_arns_are_validated`. |
| TM-AWS-3 | High | **A project using another project's role** (same organization or not) without its owner re-verifying. | The role trusts one project's ExternalId and project tag, so another project's AssumeRole fails at AWS even with the same ARN; only if the customer adds that project to the trust policy does verification pass. A new role ARN or session policy is unusable until verified, and nothing runs on an unverified role. `test_confused_deputy_another_project_cant_use_the_role`. |
| TM-AWS-4 | High | **Who may do what.** Connecting a role, widening it, revealing secrets and the console are owner powers; non-production identities must not reach production's surroundings. | Owners: set-up, template, connect, widen, disconnect, console, `--reveal`. Editors: calls, linking, storage, import, verify. Viewers: status. Every route but the status read calls `require_production_scope`. `test_only_owners_connect_and_non_production_identities_are_refused`. |
| TM-AWS-5 | Medium | **Probing other customers' accounts** (role existence, bucket names) through verification errors, linking or storage. | AssumeRole failures answer the same whatever the reason (only AWS's error code, no ARN or message); 20 verifications an hour per project. Linked resources must be in the connected account (ARN check, and S3's `ExpectedBucketOwner` on every bucket call). Storage and import work only on linked buckets. `test_another_customers_role_gives_nothing_away`, `test_verification_is_rate_limited`, `test_linking_checks_the_arn_and_the_account`. |
| TM-AWS-6 | High | **SSRF** through an endpoint URL, a fake region or an environment override, aiming the SDK (with credentials) at an internal host. | No endpoint parameter exists (parameters are validated against the operation's model before any call); regions only from a fixed list of real ones; `ignore_configured_endpoint_urls` so `AWS_ENDPOINT_URL*` and config files don't apply. The federation call goes through `outbound` (public addresses only). `test_no_custom_endpoints_or_fake_regions`. |
| TM-AWS-7 | High | **Console sign-in link leaking.** The federation login URL is a bearer credential for 15 minutes. | Owners only; a fresh 900-second session; the destination is built from a fixed list on `console.aws.amazon.com`; the reply is `no-store`; the URL and token are never logged or audited (the audit records that one was made); the terminal shows it as a link (new tab, `noopener noreferrer`), never as text, and it's not in history. `test_console_link_for_owners_only_never_logged`. |
| TM-AWS-8 | Medium | **Credential scope and lifetime.** Cached assumed-role credentials reused across people, roles or projects, or outliving a change. | Never stored or returned: process memory only, keyed by project, person, role ARN, ExternalId and session policy, dropped 2 minutes before expiry, and dropped for the whole project when its role changes or it disconnects. `test_credentials_are_cached_per_project_person_and_role`. |
| TM-AWS-9 | Medium | **Secrets and size** in AWS output: `get-secret-value`, credentials in responses, huge objects or listings. | Secret-holding fields are masked unless an owner reveals them (audited); results are paginated to 1,000 items and cut at 1 MB; objects 5 MB (25 MB for imports), Lambda payloads 256 KB in and 1 MB out; every call is audited (service, operation, region, whether it changes something). `test_secret_values_are_masked_unless_an_owner_reveals_them`, `test_s3_object_sizes_are_capped`, `test_terminal_aws_calls_the_allow_list_and_widening_is_audited`. |

## Open, accepted or documented

- **OAuth server: what remains.**
  - An app's own sign-in page (the "Sign-in page" setting) receives `authorization_id` in a URL;
    someone who sends a user that link gets no more than sending them the `/authorize` URL itself:
    the user still sees and answers the consent.
  - Removing an app stops its tokens at once in this process and within 15 seconds in others
    (cached client list); its grants are revoked in the project's database at once when it is
    reachable. A removed signing key is forgotten by other processes within a minute.
  - The dynamic-registration and hosted sign-in rate limits are per API process, like the other
    per-address limits.
  - End users' MCP tool calls are in the project's request logs, not in the control plane's audit
    trail (they act as the user, on the user's own data, under row-level security).
- **Pending sign-up race: fixed** (TM-ACCOUNTS-12). The confirmation page asks for the password.
  - Residual: someone who signed up first with your address blocks your own sign-up until their
    link expires (10 minutes; you learn this from the page). For end users, an older email from
    a stranger's sign-up still confirms the stranger's password if the owner opens that one
    instead of their own; apps that care can send `password` to `POST /auth/v1/verify`.
- **Duplicate end-user sign-up answers 409: fixed for projects with "Confirm email" on**
  (TM-ACCOUNTS-14), the default for new projects. Projects made before it keep the old contract
  until their owner turns it on.
  - Mitigation for those: the per-address limit slows harvesting.
- **Guessing second-factor codes.** With the password, 10 guesses per 15 minutes is about 960 a
  day, three valid codes each: roughly a 0.3% chance a day against one account.
  - Mitigation: the password is needed first, failures are audited (`account.mfa_failed`), and a
    lock means the owner can't sign in either, which they notice.
  - Fix planned: an emailed notice after repeated failures, and longer locks for repeat offenders.
- **Long-lived tokens and "Require MFA".** A `/v1` token a member made before the rule (see the
  next item) keeps working for `/v1` itself; agent tokens and the MCP server check the rule on
  every call, but `/v1` doesn't know about Strata accounts.
  - Fix planned: with the parent-expiry cap below, such tokens end with the org token.
- **Show-links mode reveals more.** In `CP_STRATA_SHOW_LINKS` mode (demos), replies carry links
  and notices, so they differ for addresses with accounts, as before.
- **Mail timing.** Sign-up for a new address sends an email in the request; for an existing one it
  doesn't. A relay that answers slowly makes that measurable.
  - Fix planned: send through a queue.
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
- **GitHub delivery dedupe window.** Delivery IDs are kept 30 days. A signed delivery replayed later
  is processed again, but the work is decided from GitHub's current state, and migrations run once,
  so the effect is at most a preview branch rebuilt for a pull request that is still open.
- **GitHub preview branches copy production data.** A same-repository pull request's migrations run
  on a copy of main, as the owner role. Anyone with push access can read that copy through SQL in a
  migration; that is the access they already have by merging to the production branch.
- **Teradata revocation checks are off.** `sslcrc=DISABLE` (TM-EC-1) means a revoked certificate
  isn't noticed with `VERIFY-CA` or `VERIFY-FULL`.

- **Terminal: Ctrl+C and a statement already sent.** Ctrl+C frees the terminal at once and stops
  the command between steps, but a SQL statement (or an AWS call) already running on the server
  finishes, within its own limits (the 20 s SQL deadline).
  - Mitigation: at most two stopped commands may still be finishing per terminal before a new one
    is refused.
- **Terminal and AWS caps are per API process** (commands a minute, open terminals, AWS calls,
  verifications, console links), like the analytics runner cap.
  - Fix planned: with the shared limits.
- **Terminal redaction is pattern-based.** A secret in a shape the patterns don't know (an
  application's own token format in a table) is shown as stored, as the SQL editor shows it.
- **AWS: customers' trust policies decide.** Strata's role may assume any role named
  `StrataAccess-*` in any account. A customer who writes a trust policy for it without the
  ExternalId and project-tag conditions (instead of using the template) can be reached from any
  Strata project that knows the ARN.
  - Mitigation: the template and the documented trust policy always have both; the dashboard shows
    them; never create `StrataAccess-*` roles in Strata's own account.
- **AWS federation call.** AWS's documented `getSigninToken` takes the session credentials in the
  query string (over TLS, to AWS's sign-in host, through `outbound`, which never logs URLs).
- **Linked resources are checked when linked**, not on every use; a resource deleted or moved later
  fails at its next use.

## Dependencies and images

- **Python packages:** pip-audit finds no known vulnerabilities in the packages the image ships.
  That includes `boto3`/`botocore` (pinned, 1.43.127; imported only when an AWS route runs) and
  `websockets` (pinned, 17.4; uvicorn's WebSocket support, for the terminal).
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
