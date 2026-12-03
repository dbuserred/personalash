"""The access-rule matrix: every HTTP route of the live app has a declared access rule
(control_plane/access_rules.py), and every route is driven with every kind of caller
(tests/access_world.py) to check the outcome matches its rule. How to add a rule for a new
route: docs/security-review.md, "Access rules".

How it works
- Inventory. The routes come from the app itself (`app_routes`), so the matrix always reflects
  what is served. A route without a rule fails `test_every_route_has_an_access_rule` (and its
  `test_access` rows); a rule naming a route that no longer exists fails
  `test_every_rule_names_a_live_route`.
- Callers. One module-scoped world: tenants A and B, built alike, with every kind of caller of A
  (members by role, an agent under an unscoped and a project-scoped delegation, the project's and
  an environment's service identities, the publishable key, the data plane's keys and an end
  user), operators with and without a grant on A, the platform token, anonymous callers, and B's
  owner, session, keys and end user. Two more probes use A's owner: `a_owner_on_b` with every id
  taken from B, and `a_owner_mixed` on A's own project naming B's objects (members, agents,
  dashboards...) in the path or the body.
- Requests. Path parameters are A's real ids (placeholders where the world holds no such object:
  the handler then answers for a missing object, after authorization). Bodies are generated from
  each route's request schema (OpenAPI), with the world's ids in id-named fields, or given in
  BODIES, so a caller is answered for who it is, not refused for a malformed request. The optional
  integrations are switched on and nothing calls out (`no_outbound`).
- State. Writes are real, so the metadata store (SQLite in memory, whatever CP_TEST_DATABASE_URL
  says: it has to be restorable) is restored from a snapshot after every request that isn't a GET.
  Each caller meets the same world, and a route that deletes, revokes, rotates or signs out can't
  change what later rows see; within a route the callers the rule refuses go first. The data
  plane's Postgres (CP_TEST_MERCURY_URL) isn't restored: its routes get harmless bodies (a probe
  table, `select 1`, a second end user to delete), and the end user's sign-out runs last.
- Checks (`test_access`, one per route and caller, named "METHOD path | caller"). A caller the
  rule refuses never gets a 2xx, is refused the codebase's way (401 without a usable credential,
  404 across tenants, 403 or 404 inside one; a credential carried by the request: any 4xx), and
  never sees the probed tenant's data (each tenant's names and addresses carry a marker). A caller
  the rule allows is never refused with 401 or 403, nor answered with a 500. Whatever the rule, no
  answer carries another tenant's data, identities scoped to the project or an environment see
  neither the tenant's other project nor its name and people, the environment's identity sees no
  production resource, and `a_owner_mixed` never acts on B's object.
- Postgres. Data-plane rows (`dataplane(...)` rules, the end users' callers) need a real engine and
  are skipped without one, like the repo's other Postgres-only tests; they run in the Postgres CI
  shard. About 110 s without Postgres and 150 s with it.

Unclear cases are strict xfails (access_rules.XFAIL), each with its reason, never a loosened rule.
`CP_ACCESS_MATRIX_DUMP=<file>` writes every row's status and body, for working on rules.
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import sqlite3
import tempfile
import uuid

import pytest
from fastapi.testclient import TestClient

from control_plane import access_rules as AR
from control_plane import clock, create_app
from control_plane.config import Settings
from tests import access_world as W
from tests.conftest import ADMIN, MASTER_KEY, MERCURY_URL

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")


# ---- the inventory: the live app's routes -----------------------------------------------------------------

def app_routes(app) -> list[tuple[str, str]]:
    """(METHOD, path template) for every route the app serves, HEAD aside (Starlette adds it to
    GET). A WebSocket route is method "WS". Read from the app, never listed by hand."""
    try:  # FastAPI with lazily included routers
        from fastapi.routing import iter_route_contexts

        contexts = list(iter_route_contexts(app.routes))
    except ImportError:  # pragma: no cover - older FastAPI: app.routes is flat
        contexts = list(app.routes)
    out = set()
    for r in contexts:
        path = getattr(r, "path", None)
        if path is None:
            continue
        methods = getattr(r, "methods", None) or {"WS"}
        for m in methods:
            if m != "HEAD":
                out.add((m, path))
    return sorted(out, key=lambda mp: (mp[1], mp[0]))


def _bare_settings(tmp: str, **kw) -> Settings:
    return Settings(database_url="sqlite://", admin_token=ADMIN, controller_interval=0, sweep_every_s=0,
                    meter_every_s=0, flush_interval_s=0, max_attempts=3, backoff_base=0, data_dir=tmp,
                    master_key=MASTER_KEY, mercury_admin_url=MERCURY_URL, capacity_units=1000, **kw)


@pytest.fixture(scope="module")
def routes():
    app = create_app(_bare_settings(tempfile.mkdtemp(prefix="cp-access-")))
    try:
        yield app_routes(app)
    finally:
        app.state.close()


def test_every_route_has_an_access_rule(routes):
    missing = [f"add a rule to control_plane/access_rules.py for {m} {p}" for m, p in routes if (m, p) not in AR.RULES]
    assert not missing, "\n".join(missing)


def test_every_rule_names_a_live_route(routes):
    live = set(routes)
    stale = [f"{m} {p}" for m, p in AR.RULES if (m, p) not in live]
    assert not stale, "these rules name routes the app no longer serves; remove them:\n" + "\n".join(stale)


def test_every_declared_caller_has_a_credential_in_the_world(world):
    missing = set(AR.CALLERS) - set(world.callers) - (set() if MERCURY_URL else DATA_PLANE_CALLERS)
    assert not missing, f"tests/test_access_matrix.py builds no credential for {sorted(missing)}"


# ---- request bodies -----------------------------------------------------------------------------------------

# Field names that carry an id: filled with the probed tenant's real one.
ID_FIELDS = {"workspace_id": "workspace_id", "project_id": "project_id", "tenant_id": "tenant_id",
             "principal_id": "service_principal", "agent_id": "agent_id", "operator_id": "operator_id",
             "delegation_id": "delegation_id", "resource_id": "resource_id", "parent_id": "resource_id",
             "account_id": "account_id", "to_tenant": "to_tenant"}


@dataclasses.dataclass
class Req:
    """A request's parts beyond the path and the caller's headers."""
    json: object = None
    params: dict | None = None
    headers: dict | None = None
    content: bytes | None = None


def _email(_ids=None) -> str:
    return f"probe-{uuid.uuid4().hex[:10]}@example.com"


DP = "/p/{ref}"
RPC = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
# Requests the schema can't give (handlers that read the request themselves), or that must stay
# harmless on the data plane's Postgres (which the snapshot doesn't restore). A value is a JSON
# body, a Req, or a function of the probed tenant's ids returning either.
BODIES: dict[tuple[str, str], object] = {
    ("POST", "/mcp"): RPC,
    ("POST", "/strata/v1/account/passkeys/options"): {"password": W.PW},
    ("POST", "/strata/v1/orgs/{tenant_id}/iam/bindings"): {
        "name": "probe", "account_id": "111122223333", "principal_patterns": ["arn:aws:iam::111122223333:role/probe"]},
    ("POST", f"{DP}/mcp"): RPC,
    # The data plane: rows that don't exist, statements that change nothing.
    ("POST", f"{DP}/rest/v1/{{table}}"): {"id": 1, "note": "dup"},  # the existing row: a conflict
    ("PATCH", f"{DP}/rest/v1/{{table}}"): Req(json={"note": "x"}, params={"id": "eq.-1"}),
    ("DELETE", f"{DP}/rest/v1/{{table}}"): Req(params={"id": "eq.-1"}),
    ("POST", f"{DP}/rest/v1/rpc/{{fn}}"): {},
    ("POST", f"{DP}/pg/v1/query"): {"query": "select 1"},
    ("POST", f"{DP}/auth/v1/admin/users"): lambda ids: {"email": _email(), "password": W.PW},
    ("POST", f"{DP}/auth/v1/signup"): lambda ids: {"email": _email(), "password": W.PW},
    # The project's end user signing in again (a key lets the request in; the password decides).
    ("POST", f"{DP}/auth/v1/token"): lambda ids: Req(json={"email": ids["user_email"], "password": W.PW},
                                                    params={"grant_type": "password"}),
    ("POST", f"{DP}/auth/v1/resend"): lambda ids: {"type": "signup", "email": _email()},
    ("POST", f"{DP}/auth/v1/otp"): lambda ids: {"email": _email()},
    ("POST", f"{DP}/auth/v1/sso"): {"domain": "nowhere.example.com"},
    ("PUT", f"{DP}/auth/v1/user"): {"data": {"probe": 1}},
    ("POST", f"{DP}/auth/v1/factors"): {"factor_type": "totp"},
    ("POST", f"{DP}/storage/v1/bucket"): {"name": "probe2"},
    ("POST", f"{DP}/storage/v1/object/list/{{bucket}}"): {"prefix": ""},
    ("DELETE", f"{DP}/storage/v1/object/{{bucket}}"): {"prefixes": ["missing.txt"]},
    ("POST", f"{DP}/storage/v1/object/{{bucket}}/{{path:path}}"): Req(content=b"x", headers={"content-type": "text/plain"}),
    ("PUT", f"{DP}/storage/v1/object/{{bucket}}/{{path:path}}"): Req(content=b"x", headers={"content-type": "text/plain"}),
}
# Routes that end the caller's own credential where the snapshot can't bring it back (the data
# plane's sign-out): run after every other route.
LAST = {("POST", f"{DP}/auth/v1/logout")}
# Path parameters taken from another of the world's objects for one route: (method, path) ->
# {parameter: id name}. Revealing and rotating credentials need the project's endpoint.
_R = "/v1/projects/{project_id}/resources/{resource_id}"
PATH_IDS = {("POST", f"{_R}/credentials:reveal"): {"resource_id": "endpoint_id"},
            ("POST", f"{_R}:rotate-credentials"): {"resource_id": "endpoint_id"},
            ("POST", f"{_R}:suspend"): {"resource_id": "endpoint_id"},
            ("POST", f"{_R}:resume"): {"resource_id": "endpoint_id"}}


def _resolve(spec: dict, s: dict) -> dict:
    while "$ref" in s:
        node = spec
        for part in s["$ref"].lstrip("#/").split("/"):
            node = node[part]
        s = node
    return s


def example(spec: dict, s: dict, ids: dict, name: str = "", depth: int = 0):
    """A small value valid for the JSON schema `s`: required fields only, defaults where given."""
    s = _resolve(spec, s or {})
    if depth > 6:
        return None
    if name in ID_FIELDS and ids.get(ID_FIELDS[name]) and _fits(s, ids[ID_FIELDS[name]]):
        return ids[ID_FIELDS[name]]
    if "const" in s:
        return s["const"]
    if "enum" in s:
        return s["enum"][0]
    if "default" in s and s["default"] is not None:
        return s["default"]
    for key in ("anyOf", "oneOf"):
        if key in s:
            opts = [o for o in s[key] if _resolve(spec, o).get("type") != "null"] or s[key]
            return example(spec, opts[0], ids, name, depth + 1)
    if "allOf" in s:
        merged: dict = {}
        for o in s["allOf"]:
            merged.update(_resolve(spec, o))
        return example(spec, merged, ids, name, depth + 1)
    t = s.get("type")
    if t == "object" or "properties" in s:
        props = s.get("properties", {})
        return {k: example(spec, props[k], ids, k, depth + 1) for k in s.get("required", []) if k in props}
    if t == "array":
        n = s.get("minItems", 0)
        return [example(spec, s.get("items", {}), ids, name, depth + 1) for _ in range(n)]
    if t == "integer":
        return int(s.get("minimum", s.get("exclusiveMinimum", 0) + 1 if "exclusiveMinimum" in s else 1))
    if t == "number":
        return float(s.get("minimum", 1))
    if t == "boolean":
        return False
    if t == "string":
        return _string(s, name)
    return None


def _fits(s: dict, value) -> bool:
    """Whether an id from the world suits a string field's schema (an `account_id` may be another
    kind of account's number)."""
    for o in s.get("anyOf", [s]):
        if o.get("type") in (None, "string") and len(value) <= o.get("maxLength", 10**6) \
                and (not o.get("pattern") or re.search(o["pattern"], value)):
            return True
    return False


def _string(s: dict, name: str) -> str:
    """A string the schema accepts: its format, its pattern (a few candidates, or the pattern's
    first alternative) and its length limits."""
    fmt, pattern = s.get("format"), s.get("pattern")
    lo, hi = s.get("minLength", 0), s.get("maxLength", 10**6)
    cands = []
    if "password" in name:
        return W.PW  # the world's accounts' password, where a route asks for it again
    if fmt == "email" or "email" in name:
        cands.append(f"probe-{uuid.uuid4().hex[:8]}@example.com")
    if fmt in ("uri", "url") or "url" in name or "uri" in name:
        cands.append("https://example.com/probe")
    if fmt == "date-time":
        cands.append("2026-01-01T00:00:00Z")
    if pattern:
        m = re.match(r"^\^?\(?(?:\?:)?([A-Za-z0-9_.\-|: ]+)\)?\$?$", pattern)
        if m:
            cands.extend(a for a in m.group(1).split("|") if a)
    cands += ["probe1", "probe", "probe-1", "probe_1", "p1", "a", "1", "public.probe", "probe.probe", "PROBE",
              "x" * max(lo, 1), "1" * max(lo, 1)]
    for v in cands:
        if lo <= len(v) <= hi and (not pattern or re.search(pattern, v)):
            return v
    v = ("probe" + "x" * lo)[:max(lo, 5)]
    return v[:hi]


def schema_bodies(app) -> dict:
    """(METHOD, path) -> (request body schema, required query parameters, integer path parameters)."""
    spec = app.openapi()
    out = {}
    for path, ops in spec["paths"].items():
        for method, op in ops.items():
            rb = op.get("requestBody", {}).get("content", {})
            media = rb.get("application/json") or next(iter(rb.values()), None)
            params = op.get("parameters", [])
            query = [p for p in params if p["in"] == "query" and p.get("required")]
            ints = {p["name"] for p in params if p["in"] == "path" and p.get("schema", {}).get("type") == "integer"}
            out[(method.upper(), path)] = (media["schema"] if media else None, query, ints)
    return spec, out


# ---- the callers ---------------------------------------------------------------------------------------------

CALLER_ORDER = tuple(AR.CALLERS)
DATA_PLANE_CALLERS = {"a_user", "b_user"}  # need an end-user sign-in: a real engine only


@dataclasses.dataclass
class Probe:
    method: str
    path: str
    caller: str


def _settings(tmp: str) -> Settings:
    """Limits out of the way, and the optional integrations switched on, so a route answers for
    its caller rather than "not set up on this server" before it looks at who is asking."""
    s = _bare_settings(tmp, anon_burst=10**9, anon_refill=10**6, read_burst=10**9, change_burst=10**9,
                       read_refill=10**6, change_refill=10**6)
    return dataclasses.replace(
        s, strata_show_links=True, metrics_token="matrix-metrics-token", dataplane_token="matrix-dataplane-token",
        aws_trust_principal_arn="arn:aws:iam::111122223333:role/strata-matrix", pg_endpoint_mode="pooler",
        vercel_client_id="matrix", vercel_client_secret="matrix-secret", vercel_integration_slug="strata-matrix",
        github_client_id="matrix", github_client_secret="matrix-secret", google_client_id="matrix",
        google_client_secret="matrix-secret",
        strata_cache=True, strata_cache_host="cache.matrix.test")  # Strata Cache (in-process stand-in)


@pytest.fixture(scope="module")
def no_outbound():
    """The matrix never calls out: every outbound request and AWS client fails at once."""
    from control_plane import outbound
    from control_plane.strata.aws import core

    def refuse(*a, **kw):
        raise outbound.OutboundFailed("the access matrix makes no outbound calls")

    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(outbound, "request", refuse)
        mp.setattr(core, "base_client", refuse)
        mp.setattr(core, "tenant_client", refuse)
        yield


PROBE_SQL = ("create table probe (id bigint primary key, note text); "
             "insert into probe values (1, 'row of {mark}'); "
             "create function probe_fn() returns int language sql as 'select 1'")


def _data_plane(c, app, t: dict) -> None:
    """On a real engine: the project's probe objects (a table, a function, a public bucket with a
    file) and a signed-in end user (their access token and id)."""
    t["user_jwt"] = t["user_id"] = t["victim_user_id"] = None
    if not MERCURY_URL:
        return
    p, api = t["project_id"], t["api"]
    base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
    t["base"] = base
    W.ok(c.patch(f"/strata/v1/projects/{p}/auth/settings", json={"confirm_email": False},
                 headers=W.bearer(t["tokens"]["owner"])))
    svc = {"apikey": api["service_role_key"]}
    mark = W.MARK[t["tag"]]
    for _ in range(20):  # the other tenant's build left this one idle long enough to scale to zero
        r = c.post(f"{base}/pg/v1/query", headers=svc, json={"query": "select 1"})
        if r.status_code != 503:
            break
        W.drive(app, 2)
    clock.reset()
    W.ok(c.post(f"{base}/pg/v1/query", headers=svc, json={"query": PROBE_SQL.format(mark=mark)}))
    W.ok(c.post(f"{base}/storage/v1/bucket", headers=svc, json={"name": "probe", "public": True}), 201)
    W.ok(c.post(f"{base}/storage/v1/object/probe/probe.txt", headers={**svc, "content-type": "text/plain"},
                content=f"file of {mark}".encode()), 200, 201)
    email = f"user-{mark}@example.com"
    h = {"apikey": api["anon_key"]}
    W.ok(c.post(f"{base}/auth/v1/signup", json={"email": email, "password": W.PW}, headers=h), 200, 201)
    r = W.ok(c.post(f"{base}/auth/v1/token?grant_type=password", json={"email": email, "password": W.PW}, headers=h))
    t["user_jwt"], t["user_id"] = r["access_token"], r["user"]["id"]
    # A second end user, for the route that deletes one (DELETE .../auth/v1/admin/users/{user_id}).
    v = W.ok(c.post(f"{base}/auth/v1/admin/users", json={"email": f"victim-{mark}@example.com", "password": W.PW},
                    headers=svc), 200, 201)
    t["victim_user_id"] = v.get("id") or v.get("user", {}).get("id")


@pytest.fixture(scope="module")
def world(no_outbound):
    tmp = tempfile.mkdtemp(prefix="cp-access-")
    app = create_app(_settings(tmp))
    with TestClient(app, raise_server_exceptions=False) as c:
        a = W.build_tenant(c, app, "a")
        b = W.build_tenant(c, app, "b")
        clock.reset()  # tokens below are minted on the real clock (each test resets it too)
        h = {"Authorization": f"Bearer {ADMIN}"}
        ops = {}
        for name in ("granted", "plain"):
            ops[name] = W.ok(c.post("/v1/platform/operators", json={"name": f"op-{name}", "email": f"{name}@ops.example"},
                                    headers=h), 201)
        W.ok(c.post("/v1/platform/operator-grants", json={"operator_id": ops["granted"]["principal_id"],
                                                         "tenant_id": a["tenant_id"], "role": "editor",
                                                         "reason": "access matrix"}, headers=h), 201)
        linked = W.link_tenants(c, a, b)
        for t in (a, b):
            t["tokens"] = W.mint_tokens(c, app, t)
            _data_plane(c, app, t)
        A, B = a, b
        T = W.bearer
        callers = {
            "anonymous": {},
            "a_owner": T(A["tokens"]["owner"]), "a_admin": T(A["tokens"]["admin"]),
            "a_developer": T(A["tokens"]["developer"]), "a_readonly": T(A["tokens"]["read_only"]),
            "a_billing": T(A["billing_token"]), "a_agent": T(A["tokens"]["agent"]),
            "a_agent_scoped": T(A["tokens"]["agent_scoped"]), "a_service": T(A["service_token"]),
            "a_env": T(A["env_token"]), "a_publishable": T(A["publishable_key"]),
            "operator_granted": T(ops["granted"]["token"]), "operator": T(ops["plain"]["token"]),
            "platform": T(ADMIN), "b_owner": T(B["tokens"]["owner"]), "a_owner_on_b": T(A["tokens"]["owner"]),
            "a_owner_mixed": T(A["tokens"]["owner"]),
            "a_session_owner": T(A["s_owner"]), "a_session_readonly": T(A["s_read_only"]), "b_session": T(B["s_owner"]),
            "a_anon_key": {"apikey": A["api"]["anon_key"], **T(A["api"]["anon_key"])},
            "a_service_key": {"apikey": A["api"]["service_role_key"], **T(A["api"]["service_role_key"])},
            "b_anon_key": {"apikey": B["api"]["anon_key"], **T(B["api"]["anon_key"])},
            "b_service_key": {"apikey": B["api"]["service_role_key"], **T(B["api"]["service_role_key"])},
        }
        if MERCURY_URL:
            callers["a_user"] = {"apikey": A["api"]["anon_key"], **T(A["user_jwt"])}
            # B's end user on A's project, with A's (public) anon key: must stay anonymous at most.
            callers["b_user"] = {"apikey": A["api"]["anon_key"], **T(B["user_jwt"])}
        ids = {tag: _ids(t, ops, linked) for tag, t in (("a", A), ("b", B))}
        # The objects whose ids differ between the tenants, below the tenant, workspace and project.
        foreign = {k: v for k, v in ids["b"].items() if k not in SHARED_IDS and v != ids["a"].get(k)}
        yield W.World(app=app, client=c, tenants={"a": A, "b": B}, callers=callers, ids=ids,
                      extra={"ops": ops, "foreign": foreign})
    app.state.close()


def _ids(t: dict, ops: dict, linked: dict) -> dict:
    """Path parameter name -> this tenant's value. Placeholders (`probe...`) where the world holds
    no such object: the handler then answers for a missing object, after authorization."""
    return {
        "tenant_id": t["tenant_id"], "tenant": t["tenant_id"], "workspace_id": t["workspace_id"],
        "project_id": t["project_id"], "ref": t["project_id"], "resource_id": t["resource_id"],
        "op_id": t["project_op"], "env": t["env"], "principal_id": t["billing_principal"],
        "service_principal": t["service_principal"], "agent_id": t["agent_id"],
        "delegation_id": t["delegation_scoped"], "account_id": t["account_ids"]["readonly"],
        "operator_id": ops["plain"]["principal_id"], "to_tenant": linked["tenant_c"],
        **{k: t[k] for k in ("dashboard_id", "notebook_id", "conversation_id", "token_id", "invitation_id",
                             "template_id", "channel_id", "rule_id", "transfer_id", "alert_id", "client_id")},
        "endpoint_id": t["endpoint_id"], "name": "probe", "user_email": f"user-{W.MARK[t['tag']]}@example.com",
        # The data plane's objects (_data_plane), on a real engine.
        "table": "probe", "fn": "probe_fn", "bucket": "probe", "path": "probe.txt",
        "user_id": t.get("victim_user_id") or UUID0, "factor_id": UUID0, "passkey_id": UUID0, "authorization_id": UUID0,
    }


# ---- running the matrix ------------------------------------------------------------------------------------

PLACEHOLDER = "probe0000000000000000"
SHARED_IDS = {"tenant_id", "tenant", "workspace_id", "project_id", "ref"}
UUID0 = "00000000-0000-4000-8000-000000000000"
PARAM = re.compile(r"{([a-zA-Z_]+)(?::path)?}")


def fill(path: str, ids: dict, ints: set = frozenset()) -> str:
    return PARAM.sub(lambda m: "1" if m.group(1) in ints else str(ids.get(m.group(1), PLACEHOLDER)), path)


class Snapshot:
    """The metadata store (SQLite in memory, one connection) copied once, and copied back."""

    def __init__(self, app):
        self.app = app
        eng = app.state.platform.sessions.kw["bind"]
        self.raw = eng.raw_connection()
        self.live = self.raw.driver_connection
        self.copy = sqlite3.connect(":memory:", check_same_thread=False)
        self.live.backup(self.copy)

    def restore(self):
        self.copy.backup(self.live)
        st = self.app.state
        if hasattr(st, "strata_cache"):
            st.strata_cache.clear()  # data-plane connections hold keys' generations

    def close(self):
        self.raw.close()
        self.copy.close()


def ids_for(world, caller: str) -> dict:
    """The ids a caller's requests are filled with: A's; B's for `a_owner_on_b`; for `a_owner_mixed`
    A's tenant, workspace and project with every other object's id taken from B."""
    if caller == "a_owner_on_b":
        return world.ids["b"]
    if caller == "a_owner_mixed":
        return {**world.ids["a"], **world.extra["foreign"]}
    return world.ids["a"]


def send(world, spec, schemas, method: str, path: str, caller: str):
    """(status, body text, whether the request carried another tenant's object id)."""
    ids = ids_for(world, caller)
    if (method, path) in PATH_IDS:
        ids = {**ids, **{k: ids[v] for k, v in PATH_IDS[(method, path)].items()}}
    schema, query, ints = schemas.get((method, path), (None, [], set()))
    url = fill(path, ids, ints)
    headers = {**world.callers[caller], "X-Request-ID": uuid.uuid4().hex}
    c = world.client
    if method == "WS":
        return (*_ws(c, url, headers), False)
    req = BODIES.get((method, path))
    if callable(req):
        req = req(ids)
    if not isinstance(req, Req):
        req = Req(json=req if req is not None else (example(spec, schema, ids) if schema is not None else None))
    params = {q["name"]: example(spec, q.get("schema", {}), ids, q["name"]) for q in query}
    params.update(req.params or {})
    headers.update(req.headers or {})
    kw: dict = {"params": params} if params else {}
    if req.content is not None:
        kw["content"] = req.content
    elif req.json is not None and method != "GET":
        kw["json"] = req.json
    sent = url + json.dumps(params) + json.dumps(kw.get("json"))
    crossed = caller == "a_owner_mixed" and any(v in sent for v in world.extra["foreign"].values())
    r = c.request(method, url, headers=headers, follow_redirects=False, **kw)
    return r.status_code, r.text[:4000], crossed


def _ws(c, url: str, headers: dict):
    from starlette.websockets import WebSocketDisconnect

    token = (headers.get("Authorization") or " ")[7:]
    try:
        with c.websocket_connect(url, headers={"origin": "http://testserver"}) as ws:
            ws.send_text(json.dumps({"type": "auth", "token": token}))
            msg = json.loads(ws.receive_text())
            if msg.get("type") == "ready":
                return 200, json.dumps(msg)[:4000]
            try:
                ws.receive_text()
            except WebSocketDisconnect as exc:
                return {4401: 401, 4403: 403}.get(exc.code, 400), json.dumps(msg)
            return 400, json.dumps(msg)
    except WebSocketDisconnect as exc:
        return {4401: 401, 4403: 403}.get(exc.code, 400), ""


def run_matrix(world, probes: list[Probe]) -> dict:
    spec, schemas = schema_bodies(world.app)
    snap = Snapshot(world.app)
    out = {}
    try:
        by_route: dict = {}
        for p in probes:
            by_route.setdefault((p.method, p.path), []).append(p.caller)
        for (method, path), callers in sorted(by_route.items(), key=lambda kv: (kv[0] in LAST, kv[0][0] != "GET", kv[0][1])):
            rule = AR.RULES.get((method, path))
            callers.sort(key=lambda c: (rule is not None and rule.allows(c), CALLER_ORDER.index(c)))
            for caller in callers:
                clock.reset()
                try:
                    out[(method, path, caller)] = send(world, spec, schemas, method, path, caller)
                except Exception as exc:  # noqa: BLE001 - recorded, and fails that row
                    out[(method, path, caller)] = (599, f"{type(exc).__name__}: {exc}", False)
                if method != "GET":
                    snap.restore()
    finally:
        snap.close()
    dump = os.environ.get("CP_ACCESS_MATRIX_DUMP")
    if dump:
        with open(dump, "w") as f:
            json.dump([[m, p, c, s, b[:600]] for (m, p, c), (s, b, _) in sorted(out.items())], f, indent=0)
    return out


@pytest.fixture(scope="module")
def matrix(request, world):
    probes = []
    for item in request.session.items:
        cs = getattr(item, "callspec", None)
        if item.module is request.module and cs and "route" in cs.params and "caller" in cs.params:
            m, p = cs.params["route"]
            skipped = any(mk.args and mk.args[0] for mk in item.iter_markers("skipif"))
            if cs.params["caller"] in world.callers and not skipped:
                probes.append(Probe(m, p, cs.params["caller"]))
    return run_matrix(world, probes)


# ---- the test ---------------------------------------------------------------------------------------------

def _params():
    app = create_app(_bare_settings(tempfile.mkdtemp(prefix="cp-access-")))
    try:
        live = app_routes(app)
    finally:
        app.state.close()
    out = []
    for m, p in live:
        rule = AR.RULES.get((m, p))
        for caller in CALLER_ORDER:
            marks = []
            if caller in DATA_PLANE_CALLERS or (rule is not None and rule.needs_engine):
                marks.append(needs_pg)
            reason = AR.XFAIL.get((m, p, caller))
            if reason:
                marks.append(pytest.mark.xfail(strict=True, reason=reason))
            out.append(pytest.param((m, p), caller, marks=marks, id=f"{m} {p} | {caller}"))
    return out


@pytest.mark.parametrize("route,caller", _params())
def test_access(matrix, world, route, caller):
    method, path = route
    rule = AR.RULES.get(route)
    assert rule is not None, f"add a rule to control_plane/access_rules.py for {method} {path}"
    status, body, crossed = matrix[(method, path, caller)]
    assert status != 599, body
    if crossed and rule.allows(caller) and not rule.foreign_noop:
        # A's owner on A's own project, naming another tenant's object (a dashboard, a member, an
        # agent, a delegation...) in the path or the body: never found, never acted on.
        assert status in CROSSED_REFUSALS, f"{caller} acted on tenant B's object through A's path: {status} {body[:400]}"
        assert W.MARK["b"] not in body, f"{caller} sees tenant B's data: {body[:400]}"
        return
    # Identities scoped to the project (or one of its environments) never see the tenant's other
    # project, nor what only the tenant's members see: its name and its people's addresses.
    if caller in ("a_agent_scoped", "a_service", "a_env", "a_publishable"):
        a = world.tenants["a"]
        for secret in (a["side_project_id"], f"Org {W.MARK['a']}", f"-{W.MARK['a']}@example.com"):
            assert secret not in body, f"{caller} sees {secret!r}, outside its scope: {body[:400]}"
    # An identity bound to the staging environment never sees production's branch or endpoint (PRJ-06).
    if caller == "a_env":
        for rid in world.tenants["a"]["production_ids"]:
            assert rid not in body, f"a_env sees production's {rid}: {body[:400]}"
    # Whatever the rule: no tenant's data reaches a caller of another tenant (lists included).
    for tag in ("a", "b"):
        if tag not in SEES[caller] and not (rule.discloses and tag == probed_tenant(caller)):
            assert W.MARK[tag] not in body, f"{caller} sees tenant {tag.upper()}'s data: {body[:400]}"
    if rule.allows(caller):
        assert status not in rule.refused, f"{caller} is allowed by {rule} but was refused: {status} {body[:400]}"
        assert status != 500, f"{caller}: {status} {body[:400]}"
    else:
        assert status in rule.refusals(caller), f"{caller} must be refused by {rule}, got {status} {body[:400]}"
        assert W.MARK[probed_tenant(caller)] not in body, \
            f"{caller} was refused but the body shows the probed tenant's data: {body[:400]}"


CROSSED_REFUSALS = {400, 403, 404, 409, 422}


def probed_tenant(caller: str) -> str:
    return "b" if caller == "a_owner_on_b" else "a"


# Whose data each caller may ever see: its own tenant's (the platform: both; an operator: the tenant
# it holds a grant on).
SEES = {c: ({"b"} if c.startswith("b_") else {"a"} if c.startswith("a_") else set()) for c in AR.CALLERS}
SEES.update({"a_owner_on_b": {"a"}, "operator_granted": {"a"}, "platform": {"a", "b"}})


# ---- what the matrix found (docs/threat-model.md, TM-ACCESS-*) ---------------------------------------------

def test_tm_access_1_a_publishable_key_cannot_read_the_tenants_availability(world):
    c, a = world.client, world.tenants["a"]
    url = f"/v1/tenants/{a['tenant_id']}/availability"
    r = c.get(url, headers=world.callers["a_publishable"])
    assert r.status_code == 403 and "plan" not in r.json(), r.text
    assert c.get(url, headers=world.callers["a_owner"]).status_code == 200


def test_tm_access_2_an_environment_identity_sees_only_its_own_branches(world):
    c, a = world.client, world.tenants["a"]
    url = f"/strata/v1/projects/{a['project_id']}/database"
    mine = c.get(url, headers=world.callers["a_env"])
    assert mine.status_code == 200, mine.text
    names = {b["name"] for b in mine.json()["branches"]}
    assert names and "main" not in names and not set(a["production_ids"]) & {b["id"] for b in mine.json()["branches"]}
    everything = {b["name"] for b in c.get(url, headers=world.callers["a_owner"]).json()["branches"]}
    assert "main" in everything and names < everything


def test_every_tm_access_row_names_tests_that_exist():
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    rows = [ln for ln in (root / "docs" / "threat-model.md").read_text().splitlines() if ln.startswith("| TM-ACCESS-")]
    assert [r.split("|")[1].strip() for r in rows] == [f"TM-ACCESS-{i}" for i in range(1, len(rows) + 1)] and rows
    # A row's tests may live in any test file (TM-ACCESS-3's direct test is with the API regressions).
    here = "\n".join(f.read_text() for f in sorted((root / "tests").glob("test_*.py")))
    for r in rows:
        names = re.findall(r"`(test_[a-z0-9_]+)`", r)
        assert names and all(f"def {n}(" in here for n in names), r
        for m, p, caller in re.findall(r"matrix row `([A-Z]+) (\S+) \\\| (\w+)`", r):
            assert (m, p) in AR.RULES and caller in AR.CALLERS, r
