# Fivetran: what Strata relies on, and where it comes from

Strata's Fivetran integration (control_plane/strata/fivetran, docs/strata.md "Fivetran") uses only
documented API calls and fields. This page records each fact it relies on, its source, and whether
it was confirmed from a primary source or is an assumption to check.

Researched 2026-11-27. fivetran.com was not reachable from the build environment (proxy refusal), so
Fivetran's own docs were read through (a) Fivetran's official Go SDK, `github.com/fivetran/go-fivetran`
(the client Fivetran's Terraform provider uses), (b) the provider's generated reference,
`github.com/fivetran/terraform-provider-fivetran/docs/resources/*.md`, and (c) search-engine
extracts of fivetran.com pages. (a) and (b) are Fivetran's own code and docs: **confirmed**. (c) is
marked **from a search extract**: re-check against the page before relying on it.

## The REST API

| Fact | Status | Source |
|---|---|---|
| Base URL `https://api.fivetran.com/v1` | confirmed | go-fivetran `client.go` (`defaultBaseURL`) |
| HTTP Basic auth, `base64(api_key:api_secret)` | confirmed | go-fivetran `client.go` (`credentials := fmt.Sprintf("Basic %v", ...)`) |
| `Accept: application/json;version=2` for destination create/details/update/setup tests (and v2 connection calls) | confirmed | go-fivetran `client.go` (`restAPIv2`), README table (connection create/details/update/setup tests are "v2") |
| Answers are `{"code", "message", "data"}` | confirmed | go-fivetran `common/common_types.go` (`CommonResponse`), destination/connection response types |
| Setup test results: `data.setup_tests[]` of `{title, status, message, details}` | confirmed | go-fivetran `common/common_types.go` (`SetupTestResponse`) |
| Setup test status values `PASSED`, `FAILED`, `SKIPPED`, `WARNING` | **assumption** (Strata treats PASSED/SKIPPED/WARNING as passing) | not in the SDK's types |
| `GET /groups` (paginated: `items`, `next_cursor`), `POST /groups {name}`, `DELETE /groups/{id}` | confirmed | go-fivetran `groups/group_create.go`, README ("List all groups", "Create a group", "Delete a group") |
| A destination is one-to-one with a group; create the group first, then the destination with its `group_id` | confirmed | terraform-provider `docs/resources/destination.md` ("Groups and destinations are mapped 1:1") |
| `POST /destinations` with `group_id`, `service`, `region`, `time_zone_offset`, `config`, `trust_certificates`, `trust_fingerprints`, `run_setup_tests`, ... | confirmed | go-fivetran `destinations/common_types.go` (`destinationCreateRequest`), `destination_create.go` (201) |
| `PATCH /destinations/{id}` (`config`, `run_setup_tests`, `trust_certificates`, ...), `POST /destinations/{id}/test` (`trust_certificates`, `trust_fingerprints`), `GET`, `DELETE` | confirmed | go-fivetran `destinations/destination_update.go`, `destination_setup_tests.go` |
| `POST /connections` with `service`, `group_id`, `paused`, `sync_frequency`, `run_setup_tests`, `trust_certificates`, `config`, ... (formerly "connectors") | confirmed | go-fivetran `connections/common_types.go` (`connectionCreateRequestBase`), `connection_create.go` (201) |
| `PATCH /connections/{id}` (`paused`, `sync_frequency`, `config`, ...), `POST /connections/{id}/test`, `GET /connections/{id}`, `DELETE` | confirmed | go-fivetran `connections/connection_update.go`, `connection_setup_tests.go`, `connection_details.go` |
| Sync now: `POST /connections/{id}/force` | confirmed | go-fivetran `connections/connection_sync.go` |
| Connection status: `status.setup_state`, `status.sync_state`, `status.update_state`, `succeeded_at`, `failed_at`, `paused`, `sync_frequency` | confirmed | go-fivetran `connections/common_types.go` (`DetailsResponseDataCommon`, `StatusResponse`) |
| `sync_state` is `syncing` while a sync runs | **assumption** (from Fivetran's dashboards and SDK usage; the value list isn't in the types) | |
| `trust_certificates: true` trusts the destination's/source's TLS certificate automatically (otherwise it must be approved by API) | confirmed | terraform-provider `destination.md`, `connector.md` (`trust_certificates`) |

## Strata as a destination: `postgres_warehouse`

| Fact | Status | Source |
|---|---|---|
| Service id `postgres_warehouse` | confirmed | terraform-provider `destination.md` ("Service `postgres_warehouse`" entries) |
| Config fields `host`, `port`, `database`, `user`, `password`, `connection_type` (default `Directly`), `always_encrypted`, `auth_method` (default `PASSWORD`), `tunnel_*` | confirmed | terraform-provider `destination.md`, config schema |
| Strata sends: `host`, `port`, `database`, `user`, `password`, `connection_type: Directly` | — | control_plane/strata/fivetran/core.py |
| The destination user needs `GRANT CREATE, TEMPORARY ON DATABASE <db>` (CREATE: make schemas; TEMPORARY: temporary tables); a setup test checks temporary tables | from a search extract | https://fivetran.com/docs/destinations/postgresql/setup-guide-new, https://fivetran.com/docs/destinations/postgresql/setup-guide, https://fivetran.com/docs/destinations/postgresql/changelog |

## Strata as a source: `postgres`

| Fact | Status | Source |
|---|---|---|
| Service id `postgres` (generic PostgreSQL) | confirmed | terraform-provider `connector.md` |
| Config fields `host`, `port`, `database`, `user`, `password`, `connection_type`, `update_method`, `publication_name`, `replication_slot`, `always_encrypted`, `tunnel_*`; `destination_schema.prefix` maps to `config.schema_prefix` | confirmed | terraform-provider `connector.md` |
| `update_method`: `WAL_PGOUTPUT` (logical replication with pgoutput; needs `publication_name` and `replication_slot`) or `QUERY_BASED` (new, changed and deleted rows via the `xmin` and `ctid` system columns) | confirmed | terraform-provider `connector.md` (`update_method` for service `postgres`) |
| Strata sends `update_method: QUERY_BASED`, never `WAL_PGOUTPUT` | — | docs/strata.md, "Pipelines" (why no logical replication on the shared engine) |
| The source user needs read access (USAGE on the schema, SELECT on the tables); logical replication additionally needs a replication slot | from a search extract | https://fivetran.com/docs/connectors/databases/postgresql/setup-guide, https://fivetran.com/docs/databases/postgresql/gcs-setup-guide |
| `sync_frequency` in minutes (Strata maps 15m→15, hourly→60, daily→1440) | confirmed (field and type) | go-fivetran `connectionCreateRequestBase.SyncFrequency *int`; minute values: **assumption** consistent with Fivetran's dashboard choices |

## Fivetran's IP addresses (the allow-list presets)

Fivetran connects from fixed ranges that depend on the destination's cloud provider and region.
Strata ships presets in `control_plane/strata/pipelines/ip_presets.json`, each with its source and
the date checked, all marked `verified: false` because they were read from search extracts:

| Preset | Range | Source |
|---|---|---|
| `fivetran:GCP_US_EAST4` (Fivetran's default region) | 35.234.176.144/29 | https://fivetran.com/docs/using-fivetran/ips |
| `fivetran:AWS_US_WEST_2` | 35.80.36.104/29 | https://fivetran.com/docs/security-and-privacy/ips |
| `fivetran:AWS_EU_WEST_1` | 3.251.214.192/29 | https://fivetran.com/docs/security-and-privacy/ips |

Fivetran says its ranges may change and that the authoritative list for an account is the
destination's connection page (Edit connection, IPs / Host Names). The console links each preset to
its source and says to compare. The region identifiers (`GCP_US_EAST4` is confirmed as a `region`
value in the provider's example; `AWS_US_WEST_2` and `AWS_EU_WEST_1` follow the same pattern) are
an **assumption** for the AWS ones.

## Not used

* dbt transformations (another integration).
* Connect Card, webhooks, schema configuration endpoints: Strata limits what the source reads with
  database grants instead (the reader login can SELECT exactly the chosen tables).
