# Security review

An adversarial review of the whole control plane: identity, authorization, outbound requests, the
engine adapter, secrets, logging, and the deploy tooling. It ran in five areas in parallel, each
reviewer trying to break its area as an attacker would. Every finding was then checked by hand
before anything was fixed.

**Method.** Each finding we could reproduce got a regression test in
[`tests/test_security_review.py`](../tests/test_security_review.py) before the fix. Every test
in that file was run against the unfixed code, and each failed there. A few outbound tests failed
there only because `control_plane/outbound.py` did not exist yet: the old checks already refused
plain loopback and RFC 1918 addresses, but not the ranges in SR-31. The test names below are in
that file unless another file is named.

**Severity.**
- **High:** a tenant, or someone outside the platform, can read or change another tenant's data,
  or take over an account.
- **Medium:** it crosses a boundary inside a tenant, or needs an unusual precondition.
- **Low:** defence in depth, or information disclosure that helps an attacker without being an
  exploit by itself.

**Numbering.**
- 1: the engine
- 2–19: identity
- 20–29: authorization
- 30–39: outbound requests
- 40–49: secrets, logs and deployment
- 50 and up: accepted or documented

## Summary

| | High | Medium | Low | Total |
|---|---|---|---|---|
| Fixed | 8 | 17 | 10 | 35 |
| Accepted / documented | – | 1 | 4 | 5 |

## Fixed

### The engine

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-1 | High | A read-only endpoint's role was granted `pg_read_all_data`, which covers **every database on the server**. Any database that lets PUBLIC connect, such as `postgres` or a store that shares the server, could be read from another tenant's read-only endpoint. | The role gets `USAGE` and `SELECT` on the schemas, tables and sequences of its own database only, plus default privileges for objects the owner creates later (`mercury._grant_reads`). `regrant` applies the same to existing endpoints. | `test_read_only_endpoint_reads_only_its_own_database` (needs `CP_TEST_MERCURY_URL`) |

### Identity

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-2 | High | Token exchange (`/v1/oauth/token`) checked only revocation, so an **expired** API token could be swapped for a fresh access token, and then for another, without end. | The exchange accepts exactly what the API accepts: not revoked, not expired, constant-time hash comparison. | `test_token_exchange_refuses_an_expired_subject_token` |
| SR-3 | High | Under enforced SSO, the API refused a member's pre-SSO token, but the exchange still turned it into a valid access token. | The exchange applies `sso_required`. | `test_token_exchange_honours_enforced_sso` |
| SR-4 | Medium | `POST /v1/me/tokens` with `name: "sso"` produced a token that SSO enforcement treated as an SSO session. | The names the platform uses for its own credentials (`sso`, `git`, `signup`, `invite`, `session`, and Strata's `strata` and `iam`) are reserved. | `test_chosen_token_names_cannot_impersonate_platform_issued_ones` |
| SR-5 | High | Replaying a sign-up request with the same `Idempotency-Key` (from a proxy log, a shared CI log, or a retrying client) returned the **new owner's token** to whoever replayed it. | A replay returns the original outcome without the token. The token went to the first caller only. | `test_replaying_a_sign_up_does_not_hand_out_the_owner_token`; `tests/test_tenancy.py` |
| SR-6 | Medium | A tenant admin could add a new owner (for example themselves, under a second email) or remove the existing owners, and so take over the tenant. | Adding an owner, or removing one, needs an owner. The last owner can't be removed. | `test_a_tenant_admin_cannot_make_or_remove_owners` |
| SR-12 | Medium | While identity was impaired (HA-06), callers served from the 60-second authentication cache **skipped the tenant's `private_only` policy and the rate limits**. | The cached path falls through to the same policy and rate-limit checks. | `test_impaired_identity_still_applies_the_tenant_network_policy` |
| SR-13 | Medium | Anonymous endpoints (sign-up, token exchange, SSO and Git callbacks, email verification) had **no rate limit**. They charge no tenant, so nothing slowed guessing or sign-up floods. | Per-address token bucket in each API process, or shared by the region's replicas with `CP_VALKEY_URL` (`CP_ANON_BURST`, default 30; `CP_ANON_REFILL`, default 1/s). A limited request gets `429` and `Retry-After`. Use an edge limit as well in production. | `test_anonymous_endpoints_are_rate_limited_per_address` |
| SR-14 | High | SSO linked a sign-in to an **existing member by email** unless the provider said `email_verified: false`. A provider that leaves the claim out (several do for some account types) let anyone with an account there, using that email, sign in as the invited member, including an admin. | Linking an existing member needs `email_verified: true` exactly. | `test_sso_links_an_existing_member_only_with_an_explicitly_verified_email` |
| SR-15 | Medium | Log shippers and the connection layer (activity, egress and log ingestion) authenticated with the **operator token**, which can do anything on the platform. | `CP_DATAPLANE_TOKEN` is accepted on those endpoints and nowhere else. `deploy.sh` generates it. Without one configured (local development), the operator token is still accepted there. | `test_dataplane_token_is_separate_from_the_operator_token` |
| SR-16 | Low | The operator token was compared with `==` in five places, which leaks timing. | `crypto.bearer_is` and `crypto.eq` (constant-time) everywhere. | Code fix; covered by the existing operator-token tests |

### Authorization

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-20 | Medium | Tenant-level operations (onboarding, offboarding, upgrades) could be read by **any member** who knew the id. Operators were not checked against the tenant either. | A tenant admin, or the requester for read-only access. Anyone else gets `404`. | `test_tenant_level_operations_are_not_readable_by_every_member` |
| SR-21 | High | A project's **publishable key**, which is meant to be embedded in browsers, passed the tenant-member check on tenant endpoints such as members, budgets and usage. | `has_tenant_role` refuses publishable keys and environment-bound identities, and requires an unscoped delegation for agents. | `test_a_publishable_key_reads_no_tenant_data` |
| SR-22 | Medium | An environment-bound identity (PRJ-06) could read the project's other environments' operations and logs. | Operation reads and lists, and logs, are filtered to the caller's environment. | Code fix (`projects._op_for`, `list_operations`, `logs`) |
| SR-23 | Medium | **Rejecting** an operation that was waiting for approval needed only `viewer`. | Needs `editor`. | `test_a_viewer_cannot_reject_an_operation` |
| SR-24 | Medium | A person demoted after delegating to an agent could still approve that agent's held actions. | A non-owner approver needs `editor` now, and the delegation must still stand. | Code fix (`approve_operation`); `tests/test_agents_mcp.py` covers the normal path |
| SR-25 | Medium | Billing endpoints (usage, budgets) accepted any delegated agent of a billing member, whatever the delegation's scopes. | `has_tenant_role(..., ("owner", "admin", "billing"))` needs an unscoped delegation. | Code fix |
| SR-26 | Low | Creating a budget for another tenant's project id gave a distinct error, an oracle for project ids. | The same `404` for another tenant's project and a missing one. | `test_budget_project_ids_are_not_an_oracle` |
| SR-27 | Medium | The MCP `query` tool didn't apply the delegation's scopes, so a delegation scoped away from `data.query` could still run queries. | `authorize(..., "data.query", VIEWER)`. A refusal reads as "not found". | Code fix (`mcp._query`) |
| SR-28 | Low | Operators (platform staff) could read any tenant's alert by id without the tenant-admin check that applies everywhere else. | `require_tenant_admin` for operators. | Code fix (`freetier.get_alert`) |
| SR-29 | Low | An alert could be assigned to a principal from another tenant. | The assignee must be in the alert's tenant. | Code fix |

### Access rules

Every HTTP route has a declared access rule in
[`control_plane/access_rules.py`](../control_plane/access_rules.py), one entry per method and path
template, written with a few rule kinds: `public`, `credential` (the request carries it: a sign-in,
a link, a code), `webhook`, `nobody` (a credential no ordinary caller holds), `account` and
`org(role)` (Strata dashboard sessions), `authenticated`, `tenant(role)`, `workspace(level)`,
`project(level)`, `platform` and `dataplane(role)`.
[`tests/test_access_matrix.py`](../tests/test_access_matrix.py) reads the routes from the live app
and drives each one with every kind of caller (two tenants' members by role, agents under scoped
and unscoped delegations, project and environment identities, publishable and data-plane keys,
operators with and without a grant, the platform token, anonymous callers), checking that a refused
caller gets 401 (no usable credential), 404 (another tenant's object) or 403/404 (inside the
tenant) and none of another tenant's data, and that an allowed caller isn't refused. About two and
a half minutes; the data plane's rows need Postgres and run in the Postgres CI shard.

**Adding a route.** The matrix fails with "add a rule to control_plane/access_rules.py for METHOD
PATH" until it has one:

1. Find the rule kind the handler implements: the level its `authorize(...)` asks for
   (`project("editor")`), `require_tenant_admin` (`tenant("admin", operator=True)`), a Strata
   session's membership (`org("manager")`), and so on. Say `env=True` when an identity bound to one
   environment may do it (`authz.ENV_ACTIONS`), `operator=True` when an operator's grant lets them,
   and `plus=`/`minus=` with a comment for the exceptions (agents, the publishable key).
2. Add the route with `_add(rule, "METHOD /path/{template}")` next to its neighbours.
3. If the schema can't give a body that reaches the handler's authorization (a 422 for every
   caller), or the route acts on the data plane's Postgres, give one in `BODIES` in the test.
4. Run `pytest tests/test_access_matrix.py -k "<path fragment>"`: only the selected routes run.

A mismatch is a bug in the code or in the rule; never loosen a rule to pass. If it isn't clear which,
keep the rule strict and add a strict xfail with the reason to `XFAIL` in `access_rules.py`. Removing
a route fails `test_every_rule_names_a_live_route` until its rule goes too. Findings: TM-ACCESS-* in
the [threat model](threat-model.md).

### Outbound requests (SSRF)

Every request to an address a tenant chooses goes through [`control_plane/outbound.py`](../control_plane/outbound.py). That covers alert webhooks, telemetry collectors, customer key services, and SSO discovery, token and JWKS endpoints. Alert integrations (Slack, Teams, ServiceNow, Freshservice, Jira: [`control_plane/integrations.py`](../control_plane/integrations.py)) also go through it, always with private addresses refused, and accept only their vendor's own hosts on top (tests in `tests/test_integrations.py`). httpx's own request log is off, since a Slack or Teams webhook URL is a credential.

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-30 | High | **DNS rebinding.** The address check and the connection each resolved the name, so DNS could answer a public address to the check and an internal one (the metadata service, the store) to the connection. | Resolve once and connect to the checked address. The name is kept for TLS (SNI and certificate verification) and for the `Host` header. | `test_outbound_connects_to_the_address_it_checked` |
| SR-31 | Medium | The address check used `is_private`, which lets through CGNAT `100.64.0.0/10` (often internal on cloud networks), site-local `fec0::/10`, NAT64 and 6to4 forms of private IPv4 addresses, and IPv4-mapped IPv6. | `is_global` plus an explicit block list, and IPv4-mapped addresses are unwrapped first. | `test_outbound_refuses_non_public_addresses` |
| SR-32 | High | SSO **token and JWKS endpoints** came from the provider's discovery document and were fetched without any check. A tenant admin could point them at internal addresses. | Discovery and both endpoints go through `outbound`. Any failure is a plain `401`. | Code fix; `tests/test_signin.py` covers the flows |
| SR-33 | Low | Only per-read timeouts and no size cap, so a slow-drip or huge response could hold a worker. | A total deadline, a response size cap (64 KB for webhooks), and no redirects. | `test_outbound_caps_the_response_size` |
| SR-34 | Low | Customer key service errors echoed the service's response body and network errors back to the tenant, which helps map the internal network. | Generic messages; a 4xx reports only its status. | `tests/test_customer_keys.py` |

### Secrets, logs and deployment

| ID | Severity | Finding | Fix | Test |
|---|---|---|---|---|
| SR-40 | Low | Uvicorn's access log recorded full URLs, including the token in email verification links. | Access log off. The platform's own request log is redacted. | Code fix (`__main__.py`) |
| SR-41 | Low | No `X-Content-Type-Options`, `Referrer-Policy` or HSTS. Verification links could leak through `Referer`. | `nosniff`, `no-referrer`, and HSTS when served over https or behind an https proxy. | `test_responses_carry_browser_security_headers` |
| SR-42 | Medium | Log redaction missed JSON-quoted secrets (`"client_secret": "…"`), credentials in non-Postgres URLs, Basic auth, private keys and AWS access keys. | Broader patterns in `observability.redact`. | `test_log_redaction_covers_common_secret_shapes` |
| SR-43 | Low | Operation failure reasons and engine health carried raw exception text, including engine addresses, internal host names and file paths. | `observability.public_error` for anything a tenant sees. Engine health says only that the engine is not answering. Details go to the operator log. | `test_tenant_visible_errors_do_not_map_the_platform`, `test_engine_health_does_not_echo_the_exception` |
| SR-44 | Low | Mail went over plain SMTP even to relays that offer STARTTLS, and sign-up returned the relay's exception text. | `control_plane/mail.py`: STARTTLS when offered (`CP_SMTP_TLS=auto`), or required (`required`). Generic errors. | `test_mail_refuses_a_relay_without_tls_when_required`, `test_sign_up_does_not_return_the_mail_relays_error` |
| SR-45 | Medium | Prometheus ran with `--web.enable-lifecycle`, so anything in the cluster could shut it down and silence every alert. Alertmanager accepted silences from anywhere in the cluster. | No lifecycle API. NetworkPolicies allow only the monitoring namespace and the control plane's namespace. | `test_demo_ports_and_monitoring_are_not_open_to_the_network` |
| SR-46 | Medium | `deploy.sh` put every credential on command lines, which any local process can read in `/proc/<pid>/cmdline`, and put a store URL in a pod's env. | Secrets go through stdin and file descriptors (`--from-env-file=<(…)`, `read -r URL`). | `test_deploy_script_keeps_secrets_off_command_lines` |
| SR-48 | Medium | Found on AWS staging: the verification tour printed the platform operator token and the test tenants' tokens and database passwords, and `deploy.sh verify` copies the tour's output into the GitHub Actions log. | Under CI (`CP_TOUR_HIDE_SECRETS`, set by `deploy.sh` when `GITHUB_ACTIONS` is set) the tour prints a short token prefix, masks passwords and doesn't print the operator token. Run by hand, it still shows them. Tokens already in old logs: rotate (staging README, "Rotate the operator token"). | `test_the_tour_shows_no_credentials_in_ci_logs`, `test_the_staging_tour_job_hides_credentials_under_github_actions` |
| SR-47 | Medium | The Mac demo published Postgres, Vault (dev mode, root token), Mailpit and the API on **every interface**, so anyone on the same café Wi-Fi could reach them. | Bound to `127.0.0.1`. | `test_demo_ports_and_monitoring_are_not_open_to_the_network` |

## Accepted or documented

| ID | Severity | Finding | Decision |
|---|---|---|---|
| SR-50 | Low | Cross-tenant transfer (PRJ-07) tells the sender whether a destination tenant slug exists. | Accepted. Slugs are public identifiers (they appear in SSO URLs), and sign-up already reveals whether a name is taken (CX-07). |
| SR-51 | Medium | The staging EKS API endpoints are public by default (`api_allowed_cidrs = ["0.0.0.0/0"]`). | Documented. Access needs IAM credentials. [`deploy/aws/README.md`](../deploy/aws/README.md) says to narrow the CIDRs; production should use a private endpoint. |
| SR-52 | Low | Audit export links are signed with the current key and stop working after a key rotation. | Documented. Re-export after rotating. Failing closed is the safe direction. |
| SR-53 | Low | Postgres shows every role and database name on a server in its catalogs (`pg_database`, `pg_roles`) to any connected role. | Documented. Names are opaque ids (`b_<hex>`, `e_<hex>`) with no tenant names in them. Real isolation of catalog metadata needs a server per tenant (a dedicated plan). |
| SR-54 | Low | Project health and metrics aren't filtered to an environment-bound caller's environment. | Accepted at the time; fixed later: they list the other environments' resources (state, CU, connections), so they are now filtered to the caller's environment ([threat model](threat-model.md) TM-MGMT-8). |

## Configuration this adds

| Variable | Default | |
|---|---|---|
| `CP_DATAPLANE_TOKEN` | unset (the operator token is accepted on data-plane endpoints) | Set it in every real deployment. `deploy.sh` does this for you. |
| `CP_ANON_BURST`, `CP_ANON_REFILL` | 30, 1.0 | Per-address limit for anonymous endpoints, per API process (per region with `CP_VALKEY_URL`). |
| `CP_VALKEY_URL`, `CP_VALKEY_TOKEN` | unset | Valkey (or Redis) for limits and caches shared by the region's API replicas (control_plane/shared.py); `rediss://` for TLS, the AUTH token from the deployment's secret. Unset or unreachable: each process's own. |
| `CP_SMTP_TLS` | `auto` | `required` for any relay outside the host. |

## Later features

AWS IAM for Strata (signing in with AWS identities, IAM policies, guardrails, the enforcement point
in `authz`) was reviewed with its design: TM-IAM-1 to TM-IAM-11 in the
[threat model](threat-model.md), with tests in `tests/test_strata_iam.py` and
`tests/test_iam_policy_engine.py`. The outbound call it makes (to AWS STS) is to two fixed host
patterns only, checked before anything is sent (TM-IAM-2), not through `outbound`.

## Not covered

- No external penetration test, and no fuzzing.
- No review of third-party dependencies beyond pinning. Run `pip-audit` in CI as a next step.
- The AWS definition has not been applied yet ([`deploy/aws/README.md`](../deploy/aws/README.md)), so IAM and network policies are reviewed as written, not as deployed.
