# personalash — multi-tenant control plane

A control plane for managing tenants and the resources they own. Each tenant gets
scoped API keys, quotas set by its plan, and declarative resources (`database`, `cache`,
`queue`, `worker`, `duckdb`). A background reconciler provisions those resources through a
pluggable data-plane `Provisioner`.

## Concepts

| Concept | Notes |
|---|---|
| **Tenant** | `active` → `suspended` (read-only, not reconciled) → `deleting` → `deleted` (kept as a record). |
| **Plan** | `free` / `pro` / `enterprise`, defined in `control_plane/plans.py`: max resources, max units (sum of `size`), max API keys, allowed kinds. `duckdb` is available on every plan. |
| **API key** | `cpk_<prefix>_<secret>`, stored as a SHA-256 hash and shown only once. Roles: `owner > admin > member > viewer`. |
| **Resource** | Desired state plus `generation`. The reconciler sets `observed_generation` once the resource has converged. |
| **Audit log** | Every change, by an API key, a platform admin or `system:reconciler`. It is kept after the tenant is deleted. |

### Isolation and security
- Every tenant-scoped query is filtered by the caller's tenant in the service layer, not the HTTP layer.
- Cross-tenant access returns **404** (not 403), so tenant and resource IDs can't be probed.
- No privilege escalation: a key can mint or revoke keys only at or below its own role. The last owner key can't be revoked.
- Plan and status changes and tenant create/delete require the platform-admin token (`CP_ADMIN_TOKEN`).
- Deleting a tenant revokes its keys immediately, then tears down its resources in the background.

### Reconciler
- Status flow: `pending → provisioning → ready`, `ready → updating → ready`, `* → deleting → (row removed)`.
- Failures retry with exponential backoff. After `CP_MAX_ATTEMPTS` attempts, or on a `ProvisionError(permanent=True)`, the resource becomes `failed`. Recover it with `POST …/retry` or a `PATCH`.
- Deletes retry forever, so infrastructure is never leaked.
- Resources are claimed with a time-limited lease (a conditional `UPDATE`), so you can run several replicas.
- Spec changes made while an apply is running are detected (by generation) and applied again.
- The provisioner is called outside DB transactions and must be idempotent.

## API

All routes need `Authorization: Bearer <admin-token | api-key>`.

```
POST   /v1/tenants                                  (admin) → tenant + owner key
GET    /v1/tenants                                  (admin)
GET    /v1/tenants/{id}
PATCH  /v1/tenants/{id}                             display_name (tenant admin); plan/status (platform admin)
DELETE /v1/tenants/{id}                             (admin) async teardown, 202
GET    /v1/tenants/{id}/usage
POST   /v1/tenants/{id}/api-keys                    (tenant admin+)
GET    /v1/tenants/{id}/api-keys
DELETE /v1/tenants/{id}/api-keys/{key_id}
POST   /v1/tenants/{id}/resources                   (member+) 202
GET    /v1/tenants/{id}/resources[?kind=]           (viewer+)
GET    /v1/tenants/{id}/resources/{rid}             ETag = generation
PATCH  /v1/tenants/{id}/resources/{rid}             optional If-Match: <generation>
POST   /v1/tenants/{id}/resources/{rid}/retry
DELETE /v1/tenants/{id}/resources/{rid}             202
GET    /v1/tenants/{id}/audit[?action=]             (tenant admin+)
GET    /v1/whoami, /healthz
```

List endpoints take `limit` and `cursor`, and return `{items, next_cursor}`. Errors look like
`{"error": {"code", "message", "details"}}`. The OpenAPI docs are served at `/docs`.

## Run

```bash
pip install -e '.[dev]'
pytest
CP_ADMIN_TOKEN=change-me python -m control_plane      # :8080
```

Config (env): `CP_DATABASE_URL` (default SQLite file; any SQLAlchemy URL, e.g.
`postgresql+psycopg://…` after `pip install -e '.[postgres]'`), `CP_ADMIN_TOKEN`,
`CP_RECONCILE_INTERVAL` (seconds, `0` = off), `CP_MAX_ATTEMPTS`, `CP_BACKOFF_BASE`,
`CP_AUTO_MIGRATE` (default on).

## Database migrations

The schema is managed with Alembic; migrations live in `control_plane/migrations/versions/`
and ship inside the package.

- **At startup** the server runs `upgrade head` unless `CP_AUTO_MIGRATE=0`.
- **As a deploy step** (recommended with several replicas), set `CP_AUTO_MIGRATE=0` and run
  `python -m control_plane migrate` once before rolling out. `python -m control_plane downgrade <rev>`
  rolls back.
- **Changing the schema:** edit `models.py`, then
  `CP_DATABASE_URL=… alembic revision --autogenerate -m "describe change"`, review the generated
  file, and commit it. `tests/test_migrations.py` fails if models and migrations drift, and CI also
  runs `alembic check` against Postgres.
- **Database created before migrations existed** (by the old `create_all`): mark it as current with
  `CP_DATABASE_URL=… alembic stamp 0001` instead of migrating.

## DuckDB resources

`duckdb` resources are real databases, not simulations. Each one is a DuckDB file at
`$CP_DUCKDB_DIR/<tenant_id>/<resource_id>.duckdb` (default `./data/duckdb`), created by
`control_plane/duckdb_provisioner.py`. Install with `pip install -e '.[duckdb]'`.

```bash
curl -X POST localhost:8080/v1/tenants/$TID/resources -H "Authorization: Bearer $KEY" \
  -d '{"name": "warehouse", "kind": "duckdb", "size": 2}'
# once ready: outputs = {"path", "uri": "duckdb:///…", "size_bytes", "capacity_units", "duckdb_version"}
```

- Each database has a `_control_plane` table recording its resource ID, tenant, name, generation
  and capacity units. It is updated on every reconcile; tenant data is left alone.
- Deleting the resource removes the file (and its WAL); the tenant directory goes when it's empty.
- `size` is recorded and counts toward quota, but DuckDB has no file-size cap, so it isn't enforced.
- The provisioner never runs SQL from `spec`. DuckDB can read local files and `ATTACH` other
  databases, so running tenant SQL on the control-plane host would break isolation.
- Files are local to the host running the reconciler. With several replicas, `CP_DUCKDB_DIR`
  must be shared storage.

## Plugging in a real data plane

Implement `control_plane.provisioner.Provisioner` (`apply(snapshot) -> outputs`,
`destroy(snapshot)`) and pass it to `create_app(settings, provisioner)`. Use `KindRouter` to
send each kind to its own provisioner. By default, `duckdb` goes to `DuckDBProvisioner` and
every other kind to `InMemoryProvisioner`, which simulates the data plane.

## Not included yet
Per-tenant request rate limiting, SSO/user accounts (auth is API-key only), metrics.
