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

  The key is checked before a byte of the body is read; then at most the plan's request size is.
  Each command is checked (commands.py: allowed, at most 64 keys, none twice where a copy redoes
  work) and charged what it can add to the project's memory (commands.growth, its sources sized
  for COPY and the stores) before anything runs. The replies are read against a budget (the plan's
  memory, at most MAX_RESPONSE_BYTES): past it, 413. SCAN's cursor is sealed for the project.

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
import hashlib
import hmac
import json
import secrets
import time
from typing import Annotated

from fastapi import APIRouter, Header, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from ... import errors
from ...api.deps import CTX, DB
from . import acl, commands as C, service as S
from .backend import AuthFailed, CommandError, ReplyTooLarge, Unreachable, reply_size

router = APIRouter(prefix="/p/{ref}", tags=["strata cache"])
manage = APIRouter(prefix="/strata/v1", tags=["strata cache"])
BASE = "/projects/{project_id}/cache"

MAX_PIPELINE = 1000
MAX_SCAN_COUNT = 1000
SCAN_STEP = 1000                 # server buckets one SCAN step looks at
SCAN_STEPS = 100                 # steps one HTTP SCAN may take before it hands back a (sealed) cursor
MAX_RESPONSE_BYTES = 32 * 1024 ** 2   # one HTTP response, at most (and at most the plan's memory)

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


def _cursor_key(platform) -> bytes:
    return hashlib.sha256(b"strata-cache-scan-cursor\0" + (platform.settings.master_key or "").encode()).digest()


def _seal_cursor(platform, pid: str, cursor: int) -> str:
    """The server's SCAN cursor, sealed for one project: a project can hand it back, never read it
    (its value is a position in the whole server's hash table, so it would tell how many keys every
    tenant holds), and it opens for no other project."""
    key, nonce = _cursor_key(platform), secrets.token_bytes(8)
    pad = hmac.new(key, b"pad\0" + pid.encode() + nonce, hashlib.sha256).digest()[:8]
    body = nonce + bytes(a ^ b for a, b in zip(int(cursor).to_bytes(8, "big"), pad))
    tag = hmac.new(key, b"tag\0" + pid.encode() + body, hashlib.sha256).digest()[:8]
    return base64.urlsafe_b64encode(body + tag).decode().rstrip("=")


def _open_cursor(platform, pid: str, token: str) -> int:
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except (ValueError, TypeError):
        raise C.Refused("invalid cursor") from None
    if len(raw) != 24:
        raise C.Refused("invalid cursor")
    key, body, tag = _cursor_key(platform), raw[:16], raw[16:]
    if not hmac.compare_digest(tag, hmac.new(key, b"tag\0" + pid.encode() + body, hashlib.sha256).digest()[:8]):
        raise C.Refused("invalid cursor")
    pad = hmac.new(key, b"pad\0" + pid.encode() + body[:8], hashlib.sha256).digest()[:8]
    return int.from_bytes(bytes(a ^ b for a, b in zip(body[8:], pad)), "big")


def _scan(b, platform, pid: str, argv: list[str]):
    """SCAN, as the platform, only ever under the project's prefix; names come back without it.
    The server's walk covers every tenant's keys, so it goes on here (SCAN_STEP buckets a step, at
    most SCAN_STEPS steps) until it has the COUNT asked for or is done: a project with no keys gets
    cursor "0" at once, however many keys the others hold, and any other cursor is sealed."""
    pre = acl.prefix(pid)
    token = argv[1] if len(argv) > 1 else "0"
    cursor = 0 if token == "0" else _open_cursor(platform, pid, token)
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
    own: list[bytes] = []
    for _ in range(SCAN_STEPS):
        cmd = ["SCAN", str(cursor), "MATCH", pre + match, "COUNT", str(SCAN_STEP)] + (["TYPE", typ] if typ else [])
        nxt, keys = b.admin(*cmd)
        for k in keys:
            name = k if isinstance(k, bytes) else str(k).encode()
            if name.startswith(pre.encode()):
                own.append(name[len(pre):])
        cursor = int(nxt)
        if cursor == 0 or len(own) >= count:
            break
    return ["0" if cursor == 0 else _seal_cursor(platform, pid, cursor), own]


def _size(n: int) -> str:
    """A quota for people: '30 MB', '1 GB', or '146 KB' for a small one."""
    if n >= 1024 ** 3 and n % 1024 ** 3 == 0:
        return f"{n // 1024 ** 3} GB"
    if n >= 1024 ** 2:
        return f"{n // 1024 ** 2} MB"
    return f"{max(1, n // 1024)} KB"


def size_sources(b, need: list[tuple[bytes, str]]) -> dict:
    """What commands.growth needs to size amplifying commands: {(key, kind): n} (and each byte-sized
    key's encoding), asked as the platform (the keys are the project's own: the API prefixed them)."""
    if not need:
        return {}
    ask: list[list] = []
    for key, kind in need:
        ask += [["XLEN", key]] if kind == "entries" else [["MEMORY", "USAGE", key, "SAMPLES", "0"],
                                                          ["OBJECT", "ENCODING", key]]
    got, out, i = b.admin_many(ask), {}, 0
    for key, kind in need:
        if kind == "entries":
            out[(key, "entries")] = got[i] if isinstance(got[i], int) else 0
            i += 1
            continue
        n, enc = got[i], got[i + 1]
        i += 2
        if isinstance(n, CommandError):
            raise errors.Unavailable("the cache didn't answer", retry_after=1)
        out[(key, "bytes")] = n if isinstance(n, int) else 0
        out[(key, "encoding")] = enc.decode() if isinstance(enc, bytes) else (enc if isinstance(enc, str) else "")
    return out


def _admit(b, proj, row, lim: dict, n: int, run: int, grow: int) -> None:
    """The plan's commands a second (shared by every API pod and the TLS proxy, counted on the
    cache) and memory quota (the meter's last reading, plus what was let in since: commands.growth,
    an upper bound on what each command can add). Only commands let through count for usage
    (`run`: those not refused one by one in a pipeline)."""
    sec = int(time.time())
    ops_key = S.OPS_KEY.format(pid=proj.id, sec=sec)
    wkey = S.WRITTEN_KEY.format(pid=proj.id)
    cmds = [["INCRBY", ops_key, str(n)], ["EXPIRE", ops_key, "2"]]
    if grow:
        cmds.append(["INCRBY", wkey, str(grow)])
    out = b.admin_many(cmds)
    if any(isinstance(x, CommandError) for x in out):
        raise errors.Unavailable("the cache didn't answer", retry_after=1)
    if int(out[0]) > lim["ops_per_s"]:
        if grow:
            b.admin("DECRBY", wkey, str(grow))
        raise errors.Throttled(f"more than {lim['ops_per_s']} cache commands a second for this project "
                               f"({lim['plan']} plan)", retry_after=1, scope=proj.id,
                               next_step="Slow down, batch commands in a pipeline, or move to a larger plan.")
    if grow:
        if row.over_quota or (row.used_bytes or 0) + int(out[2]) > lim["memory_bytes"]:
            b.admin("DECRBY", wkey, str(grow))
            raise OverQuota(f"the project's cache is full: the {lim['plan']} plan holds "
                            f"{_size(lim['memory_bytes'])}", scope=proj.id,
                            next_step="Delete keys or let them expire (reads and deletes still work), or move "
                                      "to a larger plan.")
    if run:
        b.admin("INCRBY", S.METER_OPS_KEY.format(pid=proj.id), str(run))


def response_cap(lim: dict) -> int:
    """The most one HTTP response may hold: the plan's memory, at most MAX_RESPONSE_BYTES."""
    return min(MAX_RESPONSE_BYTES, int(lim["memory_bytes"]))


def _authorize(platform, ref: str, apikey, authorization):
    """Who is calling, and their plan: everything that needs no body. A request without the project's
    service_role key is refused here, before a byte of its body is read."""
    with platform.sessions() as db:
        proj, row = _project_and_row(db, platform, ref, apikey, authorization)
        lim = S.limits(db, proj)
        db.expunge(proj)
        db.expunge(row)
        return proj, row, lim


def _run(request: Request, platform, proj, row, lim, raw: bytes, encoding, mode: str):
    try:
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
        pid = proj.id
        names, refusals, needs = [], {}, {}
        for i, a in enumerate(argvs):
            try:
                name = C.check(a)
                if mode == "multi" and name in C.PLATFORM:
                    raise C.Refused("SCAN can't run inside a transaction")
                C.key_positions(a)
                C.check_keys(a)
                if C.growing(name):
                    needs[i] = C.sources(C.prefixed(a, pid))
            except C.Refused as exc:
                name, refusals[i] = None, str(exc)
            names.append(name)
        b = S.backend(platform)
        sizes = size_sources(b, sorted({x for n in needs.values() for x in n}))
        grow = 0
        for i in needs:
            if i in refusals:
                continue
            try:
                grow += C.growth(C.prefixed(argvs[i], pid), int(lim["request_bytes"]), sizes)
            except C.Refused as exc:
                names[i], refusals[i] = None, str(exc)
        if refusals and mode != "pipeline":
            raise errors.InvalidRequest("ERR " + next(iter(refusals.values())))
        _admit(b, proj, row, lim, len(argvs), len(argvs) - len(refusals), grow)
        cap = response_cap(lim)
        try:
            results = _execute(b, platform, proj, row, argvs, names, refusals, transaction=mode == "multi",
                               max_reply_bytes=cap)
        except ReplyTooLarge:
            raise errors.PayloadTooLarge(
                f"the replies are larger than the {_size(cap)} one response may hold (the commands ran)",
                scope=pid, next_step="Read large values in parts (GETRANGE, LRANGE with a range, HSCAN/SSCAN/ZSCAN "
                                     "with COUNT) or over several requests.") from None
    except errors.ControlPlaneError as exc:
        return _fail(request, exc)
    except (Unreachable, AuthFailed) as exc:
        S.log.warning("cache: %s's request failed: %s", proj.id, type(exc).__name__)
        return _fail(request, errors.Unavailable("the cache isn't answering just now", retry_after=2,
                                                  next_step="Retry shortly."))
    from ..inactivity import touch

    touch(platform, proj.id, "cache")
    b64 = (encoding or "").strip().lower() == "base64"
    if mode == "one":
        r = results[0]
        if isinstance(r, CommandError):
            request.state.error = "command error"
            return JSONResponse({"error": _clean(str(r), pid)}, status_code=400)
        out = JSONResponse({"result": _enc(r, b64)})
    elif mode == "multi" and results and all(isinstance(r, CommandError) for r in results) \
            and str(results[0]).startswith("EXECABORT"):
        return JSONResponse({"error": _clean(str(results[0]), pid)}, status_code=400)
    else:
        out = JSONResponse([{"error": _clean(str(r), pid)} if isinstance(r, CommandError) else {"result": _enc(r, b64)}
                            for r in results])
    if len(out.body) > cap:  # encoded (base64, JSON escapes) past the cap: refused all the same
        del out
        return _fail(request, errors.PayloadTooLarge(
            f"the response is larger than the {_size(cap)} one response may hold (the commands ran)", scope=pid,
            next_step="Read large values in parts (GETRANGE, LRANGE with a range, HSCAN/SSCAN/ZSCAN with COUNT) "
                      "or over several requests."))
    return out


def _execute(b, platform, proj, row, argvs, names, refusals, *, transaction: bool, max_reply_bytes: int) -> list:
    pid, user, password = proj.id, acl.username(proj.id), S.internal_password(platform, row)
    out: list = [None] * len(argvs)
    batch: list[int] = []
    left = [max_reply_bytes]

    def spend(v) -> None:
        left[0] -= reply_size(v)
        if left[0] < 0:
            raise ReplyTooLarge("the replies are larger than one response may hold")

    def flush():
        if not batch:
            return
        res = b.as_user(user, password, [C.prefixed(argvs[i], pid) for i in batch], transaction=transaction,
                        max_reply_bytes=max(0, left[0]))
        for i, r in zip(batch, res):
            out[i] = r if isinstance(r, CommandError) else C.unprefixed(names[i], r, pid)
            spend(r)
        batch.clear()

    for i, a in enumerate(argvs):
        if i in refusals:
            flush()
            out[i] = CommandError("ERR " + refusals[i])
        elif names[i] in C.PLATFORM:
            flush()
            try:
                out[i] = _scan(b, platform, pid, a)
                spend(out[i])
            except C.Refused as exc:
                out[i] = CommandError("ERR " + str(exc))
            except CommandError as exc:
                out[i] = exc
        else:
            batch.append(i)
    flush()
    return out


async def _read_body(request: Request, limit: int) -> bytes:
    """The body, up to the plan's request size (read only once the caller is known)."""
    n = request.headers.get("content-length")
    if n and n.isdigit() and int(n) > limit:
        raise errors.PayloadTooLarge(f"the request is larger than the plan's {limit // 1024} KB")
    chunks, size = [], 0
    async for c in request.stream():
        size += len(c)
        if size > limit:
            raise errors.PayloadTooLarge(f"the request is larger than the plan's {limit // 1024} KB")
        chunks.append(c)
    return b"".join(chunks)


async def _serve(request: Request, ref: str, apikey, authorization, encoding, mode: str):
    """The credential first (no body read: TM-CACHE-6), then the body up to the plan's size, then the
    commands (sync: the cache client and the store, in the thread pool)."""
    platform = request.app.state.platform
    try:
        proj, row, lim = await run_in_threadpool(_authorize, platform, ref, apikey, authorization)
        raw = await _read_body(request, int(lim["request_bytes"]))
    except errors.ControlPlaneError as exc:
        return _fail(request, exc)
    except (Unreachable, AuthFailed) as exc:
        S.log.warning("cache: %s's request failed: %s", ref, type(exc).__name__)
        return _fail(request, errors.Unavailable("the cache isn't answering just now", retry_after=2,
                                                  next_step="Retry shortly."))
    return await run_in_threadpool(_run, request, platform, proj, row, lim, raw, encoding, mode)


@router.post("/cache/v1")
async def cache_command(ref: str, request: Request, apikey: Key = None, authorization: Auth = None,
                        upstash_encoding: Encoding = None):
    return await _serve(request, ref, apikey, authorization, upstash_encoding, "one")


@router.post("/cache/v1/pipeline")
async def cache_pipeline(ref: str, request: Request, apikey: Key = None, authorization: Auth = None,
                         upstash_encoding: Encoding = None):
    return await _serve(request, ref, apikey, authorization, upstash_encoding, "pipeline")


@router.post("/cache/v1/multi-exec")
async def cache_multi_exec(ref: str, request: Request, apikey: Key = None, authorization: Auth = None,
                           upstash_encoding: Encoding = None):
    return await _serve(request, ref, apikey, authorization, upstash_encoding, "multi")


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
