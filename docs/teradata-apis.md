# Teradata APIs: what is documented, and what Strata uses

Research notes behind Elastic Compute's Teradata integrations (control_plane/strata/teradata/qs.py, emcp.py
and cloud.py). Every request and response shape below is copied from a Teradata source named next to
it. Where a detail could not be confirmed from Teradata's own material it says so, and Strata either
does not use it or treats it as an assumption that is visible in code (a named constant) and in the
product (the API's own answer is shown when it disagrees).

**How this was researched (November 2026).** From this build environment, developers.teradata.com,
docs.teradata.com, quickstarts.teradata.com, downloads.teradata.com and api.clearscape.teradata.com
were not reachable (the network allowlist refused them). Teradata's GitHub organization was: the
Developer Portal's own source (Teradata/developer-resources, which publishes the Query Service
OpenAPI document the portal renders, and the quickstarts), Teradata's Terraform provider for
ClearScape, and Teradata's demo and CI repositories that call the ClearScape API. Everything below
comes from those. Before relying on a detail marked *unconfirmed*, read the live pages:
<https://developers.teradata.com/api/teradata_datalabs/>, <https://api.clearscape.teradata.com/api-docs/>,
and the Query Service guide on docs.teradata.com.

## (a) Teradata Query Service (REST SQL API)

Sources:
- OpenAPI (Swagger 2.0) document: `apis/query-service.yaml` in
  <https://github.com/Teradata/developer-resources> (the Developer Portal's "Query Service API" page).
- Quickstart "Send queries using REST API":
  `quickstarts/create-applications/send-queries-using-rest-api.md` in the same repository
  (<https://developers.teradata.com/quickstarts/create-applications/send-queries-using-rest-api/>,
  last updated July 2026).
- VantageCloud Lake: `quickstarts/vantagecloud-lake/_partials/create-jwt.mdx` (same repository) and
  `Fundamentals/Query_Service/Query_Service_Lake.ipynb` in <https://github.com/Teradata/lake-demos>.
- Teradata's own web SQL editor library, <https://github.com/Teradata/vantage-ui-platform>
  (`src/lib/sqle/query.service.ts`, `spooled-query.service.ts`, `connection.service.ts`).
- Teradata's sample app <https://github.com/Teradata/teddy-retailers-query-service> (`db_service.py`).

### Base URL and port

- Self-managed and ClearScape Analytics Experience: `https://<QS_HOSTNAME>:1443/` (the quickstart:
  "The examples in this document use the URL `https://<QS_HOSTNAME>:1443/`"). Paths start at
  `/systems/<SYSTEM_NAME>/...`. The OpenAPI document's examples also show `$HOST:1443/api/query/systems/...`
  (Query Service behind a gateway path), so the base path is part of the configuration, not fixed.
- ClearScape Analytics Experience: "If your Teradata instance is provided through Teradata Trial,
  `<QS_HOSTNAME>` is the host URL of your Teradata Trial environment, and `<SYSTEM_NAME>` is 'local'."
  The sample app uses `https://{host}:1443/systems/local/queries`.
- VantageCloud Lake: `https://<site>.innovationlabs.teradata.com/api/tdrest/systems/<environment>/queries`
  (the Lake quickstart and notebook), i.e. base `https://<site-host>/api/tdrest`, system = the
  database environment's name, default HTTPS port 443.

Strata: the connection keeps a base URL (https only, a host name, optional port and path, default
port 1443) and a system name (default `local`).

### Headers

From the OpenAPI document's description:

| Header | Value | Required |
| --- | --- | --- |
| Authorization | `Bearer TOKEN` ("an access token issued by the Query Service") | one of the two |
| Authorization | `Basic base64("username:password")` | one of the two |
| Accept | `application/vnd.com.teradata.rest-v1.0+json` | yes |
| Accept-Encoding | `gzip` | no |
| Content-Type | `application/json` | yes |

The Lake examples send `Accept: application/json` with `Authorization: Bearer <JWT>` and
`"logMech": "JWT"` in the body.

### Authentication

- **Basic**: database user and password, Base64 (quickstart, OpenAPI). `logMech` in the body may be
  `DEFAULT | TD1 | TD2 | KRB5 | LDAP | JWT` (OpenAPI `QueryRequest.log_mech`).
- **JWT / Bearer**: "The user must already exist in the database. The database must be JWT enabled."
  `Authorization: Bearer <JWT>` (quickstart).
- **VantageCloud Lake JWT** (documented): built by the client from a Personal Access Token (PAT), an
  RSA key pair created in the Lake Console (Account settings, "Access tokens and keys") and the
  site's organization ID, signed RS256:
  - header `{"alg": "RS256", "kid": "<key name>", "typ": "JWT"}`
  - payload `{"aud": ["td:service:authentication"], "exp": now+3600, "iat": now, "iss": "<any>",
    "org_id": "<org id>", "multi-use": true, "pat": "<PAT>", "sub": "<database user who owns the PAT>"}`
  - signature: RSASSA-PKCS1-v1_5 SHA-256 over `b64url(header).b64url(payload)` with the private key.

Strata supports Basic (password), Bearer (a token pasted by the owner; it is used as is and fails when
it expires) and Lake (PAT + private key + org ID + key name: Strata mints a fresh one-hour JWT per
request; the PAT and key stay in the secret store).

### Status codes and errors (OpenAPI)

`200` OK, `201` Created, `400` bad request, `401` unauthorized, `404` not found, `412` "the specified
session is currently in use or there are no available threads ... and the queue timeout is exceeded",
`420` "Database Error: the target Teradata Database returned an error", `429` "Too Many Sessions",
`500`. Error bodies: `{"error": "3802", "message": "Database 'MyDatabase' does not exist."}`.
A `responseError` field may appear at the end of a 200 response when an error happens while
the query is RESPONDING.

### Submitting a query: `POST /systems/{systemName}/queries`

Request (`QueryRequest`; the OpenAPI definitions spell fields in snake_case, every Teradata example
spells them in camelCase — `includeColumns`, `rowLimit`, `logMech`, `spooledResultSet`, `rowOffset` —
and the quickstart mixes both, e.g. `spooled_result_set`; responses are camelCase):

```json
{"query": "SELECT * FROM DBC.DBCInfo", "format": "OBJECT | ARRAY | CSV", "includeColumns": true,
 "includeColumnTypes": false, "rowLimit": 1000, "rowOffset": 0, "session": 1366010,
 "logMech": "TD2", "queryTimeout": 30, "queueTimeout": 30, "params": [["joe"]],
 "spooledResultSet": true, "clientId": "...", "queryBands": {"ApplicationName": "..."}}
```

`rowLimit`: "The maximum number of rows of data to include in the response. Set to zero for no limit.
Default: 1000." `queryTimeout`: "The maximum number of seconds the request will be allowed to execute.
Default: unlimited." `params`: "An array of arrays containing parameters to the SQL statement."

Synchronous response (format ARRAY, `includeColumns: true`):

```json
{"queueDuration": 3, "queryDuration": 11,
 "results": [{"resultSet": true, "columns": [{"name": "InfoKey", "type": "VARCHAR"}, {"name": "InfoData", "type": "VARCHAR"}],
              "data": [["VERSION", "16.20.00.00"], ["RELEASE", "16.20.00.00"]],
              "rowCount": 3, "rowLimitExceeded": false}]}
```

`results` has one element per statement or procedure result set; an update count is
`{"resultSet": false, "rowCount": <count>}`.

Strata sends camelCase (as Teradata's examples and its own web editor do) and reads both spellings.

### Asynchronous (spooled) queries

1. `POST /systems/{s}/queries` with `"spooledResultSet": true` → `{"id": 1366025}`.
2. `GET /systems/{s}/queries/{id}` → `QueryDetails`:
   ```json
   {"queryId": 1366025, "query": "...", "batch": false, "system": "testsystem", "user": "dbc",
    "session": 1366015, "queryState": "RESULT_SET_READY", "queueOrder": 0, "queueDuration": 6,
    "queryDuration": 9, "statusCode": 200, "resultSets": {}, "counts": {}, "exceptions": {}, "outParams": {}}
   ```
   `queryState` ∈ `QUEUED, PENDING, SUBMITTED, RESPONDING, SPOOLING, RESULT_SET_READY`;
   `statusCode`: "If the query has failed, this field will contain the status code."
   Teradata's web editor polls this with exponential back-off (2 s × 1.4ⁿ, at most 10 s) until
   `RESULT_SET_READY`.
3. `GET /systems/{s}/queries/{id}/results?rowOffset=<n>&rowLimit=<m>` → the same body as a
   synchronous response. `404`: "The spool file for the specified query is missing or not yet ready."
   This is the documented result paging.
4. `DELETE /systems/{s}/queries/{id}`: "If the query was still queued, it has been removed from the
   queue; if it was running, then it has been aborted." (cancel)

### Sessions

- `POST /systems/{s}/sessions` with a `SessionRequest`
  (`autoCommit`, `account`, `charSet`, `defaultDatabase`, `logMech`, `queryBands`, `transactionMode`
  `DEFAULT | ANSI | TERA`) → e.g.
  `{"sessionId": 1366010, "system": "testsystem", "user": "dbc", "tdSessionNo": 1626922,
  "createMode": "EXPLICIT", "state": "LOGGINGON", "autoCommit": true}`; `429` when the session limit
  is reached. Session states: `NOTREADY, LOGGINGON, READY, QUEUED, ACTIVE, ABORTING, LOGGINGOFF`.
- A query uses it with `"session": <sessionId>`; "If a request references an explicit session that
  is already in use, the request will be queued."
- `DELETE /systems/{s}/sessions/{id}` closes it ("Only explicit sessions can be closed").
- Without `session`, Query Service uses an *implicit* session, reused for the same credentials.

Strata: one explicit session per Strata request (opened on first use, reused by that request's
statements — the read, and the ROLLBACK after it — and closed at the end, best effort).

### Not confirmed

- Whether every Query Service release accepts camelCase *and* snake_case request fields (both appear
  in Teradata's examples). Strata sends camelCase.
- Whether ClearScape Analytics Experience serves Query Service with a certificate that a standard
  trust store accepts: every Teradata example calls it with certificate verification turned off
  (`verify=False`, `curl --insecure`). Strata verifies by default; the owner can give the server's CA
  certificate (PEM), or explicitly choose "encrypted, certificate not verified" (like the native
  driver's `sslmode=REQUIRE`), which is shown on the card and audited.

## (b) ClearScape Analytics Experience environment API

Sources:
- <https://github.com/Teradata/terraform-provider-teradata-cs> (Teradata's Terraform provider for
  ClearScape): `internal/client/client.go`, `environments.go`, `models.go`,
  `internal/provider/environments_resource.go`.
- <https://github.com/Teradata/jupyter-demos> `.tests/environments.ts`, `.tests/cleanup_all_envs.ts`.
- <https://github.com/Teradata/dbt-teradata> `.github/workflows/scripts/createTestEnvironments.sh`,
  `deleteTestEnvironments.sh`; <https://github.com/Teradata/feast-teradata>
  `.github/workflows/ci-integeration-tests.yml`.
- The Developer Portal's getting-started guide (`quickstarts/get-access-to-vantage/clearscape-analytics-experience/getting-started-with-teradata-trial.md`)
  links the API reference at <https://api.clearscape.teradata.com/api-docs/> (not reachable from here).

### Base URL and authentication

`https://api.clearscape.teradata.com/` (`const HostURL` in the provider). Every request:
`Authorization: Bearer <API token>` (the provider's `doRequest`; the CI scripts' `$CSAE_TOKEN`,
the demos' `CSAE_CLEARSCAPE_API_KEY`). Where the token is issued (the ClearScape Analytics
Experience console's API token page) is not described in the sources; docs/strata.md says where to
look. Token scope (per account, all environments) is what the API implies: the same token lists,
creates, starts and deletes every environment of the account.

### Environment object (`models.go`)

```json
{"name": "demo", "region": "us-central", "state": "STOPPED", "ip": "…", "dnsName": "…", "owner": "…",
 "type": "clearscape",
 "services": [{"name": "Jupyterlab", "url": "https://…/Demo.index?token=…", "credentials": [{"name": "…", "value": "…"}]}]}
```

The demos read `state === 'STOPPED'`; a service's `url` can carry a token (`?token=` for Jupyter),
and `credentials` are name/value pairs whose names are not documented.

### Operations

| Operation | Request | Response |
| --- | --- | --- |
| List | `GET /environments` | `[Environment, …]` |
| Get | `GET /environments/{name}` | `Environment` |
| Create | `POST /environments` `{"name", "region", "password"}` (+ optional `"startupScript"`, `"type"`) | `Environment` (the CI scripts read `.dnsName` from it) |
| Start | `PATCH /environments/{name}` `{"operation": "start"}` | `Environment` |
| Stop | `PATCH /environments/{name}` `{"operation": "<op>"}` — see below | `Environment` |
| Delete | `DELETE /environments/{name}` | (body unused) |

The provider treats anything but `200` as an error (`status: <code>, body: <body>`).

The database password given at creation is assigned to the `dbc` and `demo_user` users (the
getting-started guide: "this password will be assigned to `dbc` and `demo_user` users"). Host names
look like `<name>-<id>.env.clearscape.teradata.com` (an environment URL in the Model Factory
quickstart: `airflow-u9usja4twtauvt3s.env.clearscape.teradata.com`).

### Not confirmed

- **`"operation": "stop"`.** Only `"start"` appears in Teradata's code; the provider sends whatever
  operation it is given. Strata sends `"stop"` (the console offers Stop), and if the API refuses it
  the refusal is shown as the API worded it.
- **`RUNNING`.** Only `STOPPED` appears as a state value. Strata treats `RUNNING` as ready
  (`cloud.READY_STATES`), `STOPPED` as stopped, and any other value as in progress, shown verbatim.
- **Regions.** Only `us-central` appears. Strata accepts any region name the API accepts and offers
  `us-central` as the default.
- **Quotas.** The free tier's environment limit is not documented. Strata never creates an
  environment on its own; Create is a person's explicit action, and the API's refusal (e.g. at the
  limit) is shown.
- **The `credentials` names** in `services[]`. Strata does not read them: attaching an environment uses
  its `dnsName`, user `demo_user` (changeable) and a password the person types (or the one they
  just chose when creating it through Strata).
- **Whether the token can be scoped** (read-only, single environment). Not documented: Strata treats
  it as full control of the ClearScape account.

## (c) VantageCloud Lake and Teradata Cloud (formerly VantageCloud Enterprise) management APIs

- **VantageCloud Lake**: the Lake quickstart says "VantageCloud Lake exposes a set of REST APIs to
  manage environments", and documents only the JWT construction above and Query Service calls with it.
  No environment or compute-group (cluster) endpoints — list, start/stop, resize — are published in
  the sources reachable here. *Not implemented*: Strata connects to a Lake environment through
  Query Service only (base `https://<site-host>/api/tdrest`, system = environment name, Lake JWT
  auth). Compute groups can still be managed in SQL from the Teradata SQL page by people who know
  Lake's SQL for it.
- **Teradata Cloud (formerly VantageCloud Enterprise)**: the only published Enterprise API in the Developer Portal repository
  is Backup as a Service (`apis/baas-service.yaml`, server `https://api3.baas.intellicloud.teradata.com`,
  `/data-protection/v2/sites/{site-id}/jobs|executions|restores`, Bearer token from the Admin Console (formerly Vantage Console) or
  Basic). It manages backups, not compute. No system start/stop/resize API is published. *Not
  implemented.* An Enterprise system is attached with the native driver or its Query Service URL.

## (d) Teradata Enterprise MCP

What Strata's Enterprise MCP client (control_plane/strata/teradata/emcp.py) relies on, and where each
piece comes from.

**How this was researched (27 November 2026).** docs.teradata.com (the *Teradata Enterprise MCP User
Guide*) was again not reachable from this build environment: the session's network allowlist does not
include it, so a fetch fails to resolve. A web search found only Teradata's product pages
(teradata.com/platform/ai-studio/enterprise-mcp), which describe Enterprise MCP as giving agents
enterprise data and tools "with authentication and role-based access control" and nothing about its
API. Teradata's GitHub organization was reachable: **Teradata/teradata-mcp-server** (the open-source
Teradata MCP Server, commit `2df7fcb`, 25 October 2026) was read. It is not Enterprise MCP, but it is
Teradata's MCP server code and its tool names and annotations match what the user guide's facts
describe. The facts the user copied from the user guide are treated as confirmed and are marked
**[guide]** below; what was read in teradata-mcp-server is marked **[oss]**; the rest is
*unconfirmed* and kept small and visible in code.

### Versions and endpoints [guide]

| | Enterprise MCP 4.0.0 (Teradata AI Studio 1.4) | Enterprise MCP 3.0.0 (Enterprise MCP Software; Enterprise MCP on TMS) |
|---|---|---|
| Standard | `/mcp` | `/mcp` |
| Namespace (tool group) | `/<namespace>/mcp` | `/mcp/<namespace>` |
| Connection-scoped | `/<connection_id>/mcp/` (trailing slash) | none |
| Progressive disclosure | on the standard `/mcp` (do not append `/progressive`) | `/mcp/progressive` |

A namespace endpoint limits the functional groups exposed; a connection-scoped endpoint binds the
request to a saved target system and its connection settings, so agents reach it without passing
credentials. Strata builds exactly these paths (`emcp.Config.mcp_path`), on the owner's base URL.
Strata never uses the progressive endpoint: it lists the tools itself (on 4.0.0, a server with
progressive disclosure on answers `/mcp` with its proxy tools — `search_tool`/`execute_tool` in
teradata-mcp-server [oss] — and Strata offers those like any others: unannotated, so not read-only).

### Transport [oss, and the MCP specification]

teradata-mcp-server runs FastMCP with `--mcp_transport streamable-http` at `MCP_PATH` (default
`/mcp/`). Strata speaks MCP Streamable HTTP as its specification (2025-06-18) defines it: each
JSON-RPC message is an HTTP POST with `Accept: application/json, text/event-stream`; the answer is
JSON or Server-Sent Events carrying the JSON-RPC response (possibly after notifications, or requests
from the server); `initialize` may return an `Mcp-Session-Id` header that later requests repeat; after
initialization every request carries `MCP-Protocol-Version`; a 404 for a known session means the
session ended (Strata initializes again, once); `DELETE` on the endpoint ends a session. Strata
declares no client capabilities, so a compliant server sends it no sampling, elicitation or roots
requests; any it does send are answered with JSON-RPC error -32601.

### Authentication and authorization [guide]

Requests carry `Authorization: Bearer <token>`. The guide has sections "How authorization works"
and "Order of authorization enforcement" (RBAC on Enterprise MCP's side) that could not be read here;
Strata doesn't depend on their details: it sends the project's own token and shows Enterprise MCP's
401 or 403 as it comes. *Unconfirmed:* how tokens are issued and how long they last; Strata treats
the token as opaque and write-only.

### Tool annotations [oss]

teradata-mcp-server annotates tools with MCP `ToolAnnotations` by name prefix (`app.py`,
`_PREFIX_ANNOTATIONS`): `base_`, `dba_`, `sec_`, `rag_`, `qlty_`, `graph_`, `plot_` and `tdvs_` are
`read_only_hint=True`; `sql_` and `tdml_` are `read_only_hint=False`; `bar_` is `read_only_hint=False,
destructive_hint=True`; three `tdvs_` permission and destroy tools are destructive. On the wire these
are `annotations.readOnlyHint` and `destructiveHint`. Strata treats a tool as read-only only when
`readOnlyHint` is exactly `true` (or the owner lists it); a tool without annotations is not.
*Unconfirmed:* that Enterprise MCP annotates its tools the same way; the owner's allow-list covers a
server that doesn't.

### Connections API (4.0.0) [guide]

```http
POST https://<host>:443/connections
Authorization: Bearer <token>
Content-Type: application/json

{"connection_name": "sales-prod", "system_hostname": "sales.example.com", "log_mech": "td2",
 "username": "svc_sales", "password": "<password>", "allowed_tool_patterns": ["teradata-base", "teradata-dba"]}
```
The response includes the connection identifier. `POST /connections/{connection_id}/test` tests it.
Prerequisites: PostgreSQL configured through `APP_DB_URL` on the server side (where Enterprise MCP
keeps connections), an authentication token, and admin access with a JWT to create a public
connection. Agents then reach the target system through `/{connection_id}/mcp/` without passing
credentials. The guide also has update / rotate-credentials pages and a reference page that could
not be read here.

*Unconfirmed, and how Strata handles it:*
- **The identifier's key** in the create response: Strata reads `connection_id`, then `connectionId`,
  then `id` (also inside a `connection` or `data` object) — `emcp._connection_id`. If none is
  there it says so and asks for the ID.
- **The test response**: Strata takes a 2xx as success unless the body says `success`/`ok` false or
  `status` failed/error, and then shows its message (with the password and token removed).
- **Update and rotate**: their shapes couldn't be confirmed, so Strata doesn't call them; credentials
  are changed in Enterprise MCP. Strata never stores the connection's password: it is sent once, to
  `POST /connections`, and Enterprise MCP keeps it. There is nothing for Strata to rotate.
- **Which `log_mech` values** are accepted: the guide shows `td2`; Strata offers `td2` and `ldap`.

### Health and version [guide sections; details unconfirmed]

The guide has "Verify server health" and "Management APIs (AI Studio)" sections that couldn't be
read; teradata-mcp-server's configuration guide mentions `curl http://localhost:8001/mcp/ping`
[oss], but no such route is in its code. So "Test connection" uses only MCP itself: `initialize`
(the server's `serverInfo.name` and `version`, the negotiated protocol version), then `tools/list`;
the tool count and read-only count come from that. **Detect** reads `serverInfo.version` on `/mcp`
(the same path on both versions) and accepts it only when it starts with `4.` or `3.`.

### Other guide sections, not used

Environment variables, Connect MCP clients, Enterprise MCP Tools (the tool reference), Prompts and
Prompt Templates (Strata passes `prompts/list` and `prompts/get` through), Category-specific endpoints
(AI Studio), Managing Skills, Limitations & Best Practices.

## Product names

Teradata renamed several products with the Teradata Autonomous Knowledge Platform launch (from the
user, who read Teradata's announcement): VantageCloud Enterprise → **Teradata Cloud**; QueryGrid →
**Teradata Fabric**; Backup and Restore (BAR) → **Enterprise Data Protection**; Enterprise Cluster →
**Active Compute**; Compute Engine → **Elastic Compute**; Vantage Console → **Admin Console**;
ClearScape Analytics → **In-Database Analytics**; VantageCore → **Teradata Factory**; Advanced SQL
Engine / Analytics Database / Database Engine 20 → **Teradata Database**. Not in that list, so
unchanged here: **ClearScape Analytics Experience** (the free environments and their API at
api.clearscape.teradata.com) and **VantageCloud Lake**; whether they were renamed couldn't be
checked. Strata's own engine is also called Elastic Compute; the dashboard titles its card
"Elastic Compute — Teradata" and says it is not Teradata's Elastic Compute (compute clusters).
The sections above keep the names their sources used where they quote them.
