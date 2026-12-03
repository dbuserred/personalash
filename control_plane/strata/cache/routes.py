"""Strata Cache's routes.

The HTTP API (the data plane; Upstash's REST format, so @upstash/redis works with it):

  POST /p/{ref}/cache/v1               one command, a JSON array: ["SET", "k", "v"] -> {"result": "OK"}
  POST /p/{ref}/cache/v1/pipeline      [[...], [...]] -> [{"result": ...} | {"error": "..."}, ...]
  POST /p/{ref}/cache/v1/multi-exec    the same, as one MULTI/EXEC transaction

  Authorization: Bearer <the project's service_role key> (or the apikey header). The anon key and
  end-users' access tokens are refused (403): they live in browsers, and the cache has no row-level
  rules, so whoever holds a key may read and write every key of the project. `Upstash-Encoding:
  base64` returns strings base64-encoded ("OK" excepted), as Upstash does. Errors are
  {"error": "..."} with a 4xx/5xx status (in a pipeline, per command with 200).

Management (the console; owners change direct access, viewers see the page):

  GET  /strata/v1/projects/{id}/cache                           connection details, plan limits, usage
  POST .../cache/direct:enable | /direct:disable | /direct:rotate   direct Redis protocol over TLS
  PUT  .../cache/direct/allow-list   {cidrs: [{cidr, label}]}       who may connect (empty: nobody)
  POST .../cache/direct/password:reveal                         the new password, once (audited)

Enabling and disabling the cache itself is the project's services API (POST /v1/projects/{id}/services
{"service": "cache"}; DELETE /v1/projects/{id}/services/cache?confirm=true): durable operations.
"""
from __future__ import annotations

import base64
import json
import time
from typing import Annotated

from fastapi import APIRouter, Depends, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from ... import errors
from ...api.deps import CTX, DB
from . import acl, commands as C, service as S
from .backend import AuthFailed, CommandError, Unreachable

router = APIRouter(prefix="/p/{ref}", tags=["strata cache"])
manage = APIRouter(prefix="/strata/v1", tags=["strata cache"])
BASE = "/projects/{project_id}/cache"

MAX_PIPELINE = 1000
MAX_SCAN_COUNT = 1000

Key = Annotated[str | None, Header(alias="apikey")]
Auth = Annotated[str | None, Header()]
Encoding = Annotated[str | None, Header(alias="upstash-encoding")]


class OverQuota(errors.QuotaExceeded):
    status_code, code = 507, "cache_full"


# ---- the HTTP API ----------------------------------------------------------------------------------------------

def _fail(request: Request, exc: errors.ControlPlaneError) -> JSONResponse:
    request.state.error = exc.message
    headers = {}
    if exc.status_code == 401:
        headers["WWW-Authenticate"] = "Bearer"
    if exc.retry_after is not None:
        headers["Retry-After"] = str(max(1, int(exc.retry_after + 0.999)))
    return JSONResponse({"error": exc.message, "code": exc.code, "next_step": exc.next_step},
                        status_code=exc.status_code, headers=headers)


def _caller(db, platform, proj, apikey: str | None, authorization: str | None) -> None:
    """Only the project's current service_role key."""
    from .. import tokens
    from ..dataplane import project_secret

    bearer = authorization[7:].strip() if (authorization or "").lower().startswith("bearer ") else None
    presented = [k for k in (apikey, bearer) if k]
    if not presented:
        raise errors.Unauthorized("no API key", next_step="Send the project's service_role key: "
                                                          "Authorization: Bearer <key>.")
    row, secret = project_secret(db, platform, proj, create=False)

    def _claims(key: str) -> dict | None:
        if row is None:
            return None
        try:
            c = tokens.verify(key, secret)
        except Exception:  # noqa: BLE001 - malformed: not one of this project's keys
            return None
        return c if c and c.get("ref") == proj.id and c.get("gen") == row.generation else None

    # Every credential presented must be this project's, as on the rest of the data plane: another
    # project's token beside this project's (public) anon key is invalid (401), never judged by role.
    checked = [_claims(k) for k in presented]
    if any(c is None for c in checked):
        raise errors.Unauthorized("invalid API key", next_step="Use a current key from the project's API page.")
    claims = checked[-1]  # the bearer when there is one, as elsewhere: it says who is calling
    if any(c.get("role") != "service_role" for c in checked):
        raise errors.Forbidden("Strata Cache's HTTP API takes the project's service_role key only", scope=proj.id,
                               policy="cache-service-role",
                               next_step="Call it from your server with the service_role key; anon keys and "
                                         "users' access tokens are refused (the cache has no per-user rules).")


def _project_and_row(db, platform, ref: str, apikey, authorization):
    from ..dataplane import live_project

    if not S.offered(platform.settings):
        raise errors.NotFound("not found")
    proj = live_project(db, ref)  # deleted: 404; paused for inactivity: refused (409); key unavailable
    _caller(db, platform, proj, apikey, authorization)
    from ...models import StrataCache

    res = S.service_resource(db, proj.id)
    row = db.get(StrataCache, proj.id)
    if res is None or not S.ready(res) or row is None or row.resource_id != res.id:
        raise errors.Conflict("Cache isn't enabled for this project", scope=proj.id,
                              next_step="Enable Cache on the project's Engines or Cache page.")
    return proj, row


def _argv(cmd) -> list[str]:
    if not isinstance(cmd, list) or not cmd:
        raise errors.InvalidRequest("a command is a non-empty JSON array of strings, like [\"GET\", \"key\"]")
    out = []
    for a in cmd:
        if isinstance(a, bool) or a is None or isinstance(a, (list, dict)):
            raise errors.InvalidRequest("command arguments are strings or numbers")
        out.append(a if isinstance(a, str) else json.dumps(a))
    return out


def _enc(v, b64: bool):
    if isinstance(v, CommandError):
        return str(v)
    if isinstance(v, (bytes, bytearray)):
        v = bytes(v)
        if v == b"OK":
            return "OK"
        return base64.b64encode(v).decode() if b64 else v.decode("utf-8", "replace")
    if isinstance(v, str):
        return v if (v == "OK" or not b64) else base64.b64encode(v.encode()).decode()
    if isinstance(v, (list, tuple)):
        return [_enc(x, b64) for x in v]
    if isinstance(v, dict):
        out = []
        for k, x in v.items():
            out += [_enc(k, b64), _enc(x, b64)]
        return out
    if isinstance(v, float):
        return repr(v)
    return v


def _clean(msg: str, pid: str) -> str:
    return str(msg).replace(acl.prefix(pid), "")


def _scan(b, pid: str, argv: list[str]):
    """SCAN, as the platform, only ever under the project's prefix; names come back without it."""
    pre = acl.prefix(pid)
    cursor = argv[1] if len(argv) > 1 else "0"
    if not cursor.isdigit():
        raise C.Refused("invalid cursor")
    match, count, typ = "*", 10, None
    i = 2
    while i < len(argv):
        o = argv[i].lower()
        if i + 1 >= len(argv) or o not in ("match", "count", "type"):
            raise C.Refused("SCAN takes a cursor and MATCH, COUNT and TYPE")
        if o == "match":
            match = argv[i + 1]
        elif o == "count":
            if not argv[i + 1].isdigit() or int(argv[i + 1]) < 1:
                raise C.Refused("COUNT must be a positive number")
            count = min(int(argv[i + 1]), MAX_SCAN_COUNT)
        else:
            typ = argv[i + 1]
        i += 2
    cmd = ["SCAN", cursor, "MATCH", pre + match, "COUNT", str(count)] + (["TYPE", typ] if typ else [])
    nxt, keys = b.admin(*cmd)
    own = []
    for k in keys:
        name = k if isinstance(k, bytes) else str(k).encode()
        if name.startswith(pre.encode()):
            own.append(name[len(pre):])
    return [nxt, own]


def _size(n: int) -> str:
    """A quota for people: '30 MB', '1 GB', or '146 KB' for a small one."""
    if n >= 1024 ** 3 and n % 1024 ** 3 == 0:
        return f"{n // 1024 ** 3} GB"
    if n >= 1024 ** 2:
        return f"{n // 1024 ** 2} MB"
    return f"{max(1, n // 1024)} KB"


def _admit(b, proj, row, lim: dict, n: int, grow: int) -> None:
    """The plan's commands-a-second (shared by every API pod and the TLS proxy, counted on the
    cache) and memory quota (the meter's last reading, plus what was written since)."""
    sec = int(time.time())
    ops_key = S.OPS_KEY.format(pid=proj.id, sec=sec)
    cmds = [["INCRBY", ops_key, str(n)], ["EXPIRE", ops_key, "2"],
            ["INCRBY", S.METER_OPS_KEY.format(pid=proj.id), str(n)]]
    if grow:
        cmds.append(["INCRBY", S.WRITTEN_KEY.format(pid=proj.id), str(grow)])
    out = b.admin_many(cmds)
    if any(isinstance(x, CommandError) for x in out):
        raise errors.Unavailable("the cache didn't answer", retry_after=1)
    if int(out[0]) > lim["ops_per_s"]:
        raise errors.Throttled(f"more than {lim['ops_per_s']} cache commands a second for this project "
                               f"({lim['plan']} plan)", retry_after=1, scope=proj.id,
                               next_step="Slow down, batch commands in a pipeline, or move to a larger plan.")
    if grow:
        if row.over_quota or (row.used_bytes or 0) + int(out[3]) > lim["memory_bytes"]:
            b.admin("DECRBY", S.WRITTEN_KEY.format(pid=proj.id), str(grow))
            raise OverQuota(f"the project's cache is full: the {lim['plan']} plan holds "
                            f"{_size(lim['memory_bytes'])}", scope=proj.id,
                            next_step="Delete keys or let them expire (reads and deletes still work), or move "
                                      "to a larger plan.")


def _run(request: Request, db, ref: str, apikey, authorization, encoding, mode: str):
    platform = request.app.state.platform
    try:
        proj, row = _project_and_row(db, platform, ref, apikey, authorization)
        lim = S.limits(db, proj)
        raw = _body_limited(request, lim["request_bytes"])
        try:
            body = json.loads(raw or b"null")
        except ValueError:
            raise errors.InvalidRequest("the body isn't JSON") from None
        cmds = [body] if mode == "one" else body
        if mode != "one" and (not isinstance(cmds, list) or not cmds):
            raise errors.InvalidRequest("a pipeline is a non-empty JSON array of commands")
        if len(cmds) > MAX_PIPELINE:
            raise errors.PayloadTooLarge(f"at most {MAX_PIPELINE} commands in one request")
        argvs = [_argv(c) for c in cmds]
        names, refusals = [], {}
        for i, a in enumerate(argvs):
            try:
                name = C.check(a)
                if mode == "multi" and name in C.PLATFORM:
                    raise C.Refused("SCAN can't run inside a transaction")
                C.key_positions(a)
            except C.Refused as exc:
                name, refusals[i] = None, str(exc)
            names.append(name)
        if refusals and mode != "pipeline":
            raise errors.InvalidRequest("ERR " + next(iter(refusals.values())))
        grow = sum(sum(len(x.encode()) for x in a) for i, a in enumerate(argvs)
                   if i not in refusals and C.growing(names[i]))
        b = S.backend(platform)
        _admit(b, proj, row, lim, len(argvs), grow)
        results = _execute(b, platform, proj, row, argvs, names, refusals, transaction=mode == "multi")
    except errors.ControlPlaneError as exc:
        return _fail(request, exc)
    except (Unreachable, AuthFailed) as exc:
        db.rollback()
        S.log.warning("cache: %s's request failed: %s", ref, type(exc).__name__)
        return _fail(request, errors.Unavailable("the cache isn't answering just now", retry_after=2,
                                                  next_step="Retry shortly."))
    from ..inactivity import touch

    touch(platform, proj.id, "cache")
    b64 = (encoding or "").strip().lower() == "base64"
    pid = proj.id
    if mode == "one":
        r = results[0]
        if isinstance(r, CommandError):
            request.state.error = "command error"
            return JSONResponse({"error": _clean(str(r), pid)}, status_code=400)
        return JSONResponse({"result": _enc(r, b64)})
    if mode == "multi" and results and all(isinstance(r, CommandError) for r in results) \
            and str(results[0]).startswith("EXECABORT"):
        return JSONResponse({"error": _clean(str(results[0]), pid)}, status_code=400)
    return JSONResponse([{"error": _clean(str(r), pid)} if isinstance(r, CommandError) else {"result": _enc(r, b64)}
                         for r in results])


def _execute(b, platform, proj, row, argvs, names, refusals, *, transaction: bool) -> list:
    pid, user, password = proj.id, acl.username(proj.id), S.internal_password(platform, row)
    out: list = [None] * len(argvs)
    batch: list[int] = []

    def flush():
        if not batch:
            return
        res = b.as_user(user, password, [C.prefixed(argvs[i], pid) for i in batch], transaction=transaction)
        for i, r in zip(batch, res):
            out[i] = r if isinstance(r, CommandError) else C.unprefixed(names[i], r, pid)
        batch.clear()

    for i, a in enumerate(argvs):
        if i in refusals:
            flush()
            out[i] = CommandError("ERR " + refusals[i])
        elif names[i] in C.PLATFORM:
            flush()
            try:
                out[i] = _scan(b, pid, a)
            except C.Refused as exc:
                out[i] = CommandError("ERR " + str(exc))
            except CommandError as exc:
                out[i] = exc
        else:
            batch.append(i)
    flush()
    return out


def _body_limited(request: Request, limit: int) -> bytes:
    n = request.headers.get("content-length")
    if n and n.isdigit() and int(n) > limit:
        raise errors.PayloadTooLarge(f"the request is larger than the plan's {limit // 1024} KB")
    raw = request.state.cache_body
    if len(raw) > limit:
        raise errors.PayloadTooLarge(f"the request is larger than the plan's {limit // 1024} KB")
    return raw


async def _read(request: Request, ceiling: int = 64 * 1024 ** 2) -> None:
    """The body, read before the (sync) handler runs; refused past the largest plan's size."""
    n = request.headers.get("content-length")
    if n and n.isdigit() and int(n) > ceiling:
        raise errors.PayloadTooLarge("the request is too large")
    chunks, size = [], 0
    async for c in request.stream():
        size += len(c)
        if size > ceiling:
            raise errors.PayloadTooLarge("the request is too large")
        chunks.append(c)
    request.state.cache_body = b"".join(chunks)


Body = Depends(_read)


@router.post("/cache/v1", dependencies=[Body])
def cache_command(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None,
                  upstash_encoding: Encoding = None):
    return _run(request, db, ref, apikey, authorization, upstash_encoding, "one")


@router.post("/cache/v1/pipeline", dependencies=[Body])
def cache_pipeline(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None,
                   upstash_encoding: Encoding = None):
    return _run(request, db, ref, apikey, authorization, upstash_encoding, "pipeline")


@router.post("/cache/v1/multi-exec", dependencies=[Body])
def cache_multi_exec(ref: str, request: Request, db: DB, apikey: Key = None, authorization: Auth = None,
                     upstash_encoding: Encoding = None):
    return _run(request, db, ref, apikey, authorization, upstash_encoding, "multi")


# ---- management -------------------------------------------------------------------------------------------------

def _project(db, ctx, project_id: str, level: int, action: str, *, production: bool = True):
    from ...api.projects import _project_for
    from ..dataplane import require_production_scope

    proj = _project_for(db, ctx, project_id, level, action)
    if production:
        require_production_scope(db, ctx, proj, action)
    return proj


def _limit(key: str, n: int, window_s: float, what: str) -> None:
    from ..teradata.cloud import limit

    limit("cache:" + key, n, window_s, what)


def view(request: Request, db, proj) -> dict:
    from ...clock import as_utc, now
    from ...models import StrataCache

    platform = request.app.state.platform
    s = platform.settings
    res = S.service_resource(db, proj.id)
    row = db.get(StrataCache, proj.id)
    if row is not None and (res is None or row.resource_id != res.id):
        row = None
    lim = S.limits(db, proj)
    base = s.public_url or str(request.base_url).rstrip("/")
    out = {
        "offered": S.offered(s), "direct_offered": S.direct_offered(s),
        "enabled": res is not None, "state": res.state if res is not None else None,
        "resource_id": res.id if res is not None else None,
        "operation_id": res.last_operation_id if res is not None else None,
        "limits": lim,
        "http": {"url": f"{base}/p/{proj.id}/cache/v1", "key": "service_role",
                 "pipeline": f"{base}/p/{proj.id}/cache/v1/pipeline",
                 "multi_exec": f"{base}/p/{proj.id}/cache/v1/multi-exec"},
        "usage": None, "direct": None,
    }
    if row is None:
        return out
    stale = row.measured_at is None or (now() - as_utc(row.measured_at)) > S.stale_after(s)
    out["usage"] = {"used_bytes": int(row.used_bytes or 0), "keys": int(row.keys or 0),
                    "measured_at": row.measured_at.isoformat() if row.measured_at else None, "stale": stale,
                    "over_quota": bool(row.over_quota),
                    "percent": round(100.0 * (row.used_bytes or 0) / max(1, lim["memory_bytes"]), 1)}
    out["access"] = row.acl_state
    out["last_error"] = row.last_error
    out["direct"] = {
        "enabled": bool(row.direct_enabled),
        "host": s.strata_cache_host or None, "port": s.strata_cache_port, "tls": True,
        "username": acl.username(proj.id),
        "password_set_at": row.password_set_at.isoformat() if row.password_set_at else None,
        "password_pending_reveal": bool(row.reveal_ref), "revealed_at": row.revealed_at.isoformat()
        if row.revealed_at else None,
        "cidrs": list(row.cidrs or []), "ca_pem": s.strata_cache_ca or None,
        "uri": (f"rediss://{acl.username(proj.id)}:<password>@{s.strata_cache_host}:{s.strata_cache_port}"
                if s.strata_cache_host else None),
    }
    return out


def _ready_or_raise(fn, *a):
    try:
        return fn(*a)
    except (Unreachable, CommandError):
        raise errors.Unavailable("the cache didn't take the change; nothing was changed", retry_after=5,
                                 next_step="Retry shortly.") from None


@manage.get(BASE)
def get_cache(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import VIEWER

    proj = _project(db, ctx, project_id, VIEWER, "project.read", production=False)
    return view(request, db, proj)


def _direct_change(project_id: str, request: Request, db, ctx, on: bool):
    from ...authz import OWNER, audit
    from ...keys import require_key

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    S.require_offered(platform.settings)
    require_key(db, proj.tenant_id)
    _limit(f"{proj.id}:direct", 20, 3600, "cache access changes")
    row = _ready_or_raise(S.set_direct, db, platform, proj, on)
    audit(db, ctx, "cache.direct." + ("enable" if on else "disable"), tenant_id=proj.tenant_id, project_id=proj.id,
          result="ok", username=acl.username(proj.id), cidrs=[c["cidr"] for c in row.cidrs or []])
    db.commit()
    return view(request, db, proj)


@manage.post(BASE + "/direct:enable")
def enable_direct(project_id: str, request: Request, db: DB, ctx: CTX):
    return _direct_change(project_id, request, db, ctx, True)


@manage.post(BASE + "/direct:disable")
def disable_direct(project_id: str, request: Request, db: DB, ctx: CTX):
    return _direct_change(project_id, request, db, ctx, False)


class AllowEntry(BaseModel):
    cidr: str = Field(max_length=64)
    label: str | None = Field(default=None, max_length=64)


class AllowIn(BaseModel):
    cidrs: list[AllowEntry] = Field(default_factory=list, max_length=S.MAX_CIDRS + 10)


@manage.put(BASE + "/direct/allow-list")
def put_allow_list(project_id: str, body: AllowIn, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    S.require_offered(platform.settings)
    _limit(f"{proj.id}:allow", 60, 3600, "allow-list changes")
    before, after = _ready_or_raise(S.set_allow_list, db, platform, proj, [c.model_dump() for c in body.cidrs])
    audit(db, ctx, "cache.direct.allow_list", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          cidrs=after, before_cidrs=before)
    db.commit()
    return view(request, db, proj)


@manage.post(BASE + "/direct:rotate")
def rotate_password(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    S.require_offered(platform.settings)
    _limit(f"{proj.id}:rotate", 20, 3600, "password rotations")
    _ready_or_raise(S.rotate, db, platform, proj)
    audit(db, ctx, "cache.direct.rotate", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          username=acl.username(proj.id))
    db.commit()
    return view(request, db, proj)


@manage.post(BASE + "/direct/password:reveal")
def reveal_password(project_id: str, request: Request, db: DB, ctx: CTX):
    from ...authz import OWNER, audit, refuse_operator_secrets

    platform = request.app.state.platform
    proj = _project(db, ctx, project_id, OWNER, "project.update")
    S.require_offered(platform.settings)
    refuse_operator_secrets(db, ctx, proj.tenant_id, "credentials.reveal")
    _limit(f"{proj.id}:reveal", 10, 3600, "password reveals")
    try:
        password = S.reveal(db, platform, proj)
    except errors.ControlPlaneError as exc:
        audit(db, ctx, "cache.direct.password.reveal", tenant_id=proj.tenant_id, project_id=proj.id, result="error",
              reason=exc.message[:200])
        db.commit()
        raise
    audit(db, ctx, "cache.direct.password.reveal", tenant_id=proj.tenant_id, project_id=proj.id, result="ok",
          username=acl.username(proj.id))
    db.commit()
    s = platform.settings
    user = acl.username(proj.id)
    out = {"username": user, "password": password,
           "note": "Shown once. Strata doesn't keep it: store it in your password manager now, or rotate for a "
                   "new one."}
    if s.strata_cache_host:
        out["uri"] = f"rediss://{user}:{password}@{s.strata_cache_host}:{s.strata_cache_port}"
    return JSONResponse(out, headers={"Cache-Control": "no-store"})
