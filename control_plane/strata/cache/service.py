"""Strata Cache's lifecycle: provisioning a project's ACL user, direct access and its password, the
meter and the memory quota, and what pause, transfer, disable and delete do.

Desired state of a project's ACL user (apply_acl), re-derived and re-applied whenever something
changes it and by every controller pass (reconcile):

    the cache service isn't ready, or the project is paused for inactivity  -> off (connections killed)
    the meter found it over the plan's memory                               -> over_quota: reads and
                                                                               deletes only
    otherwise                                                               -> on

The user's passwords: the HTTP API's own (acl.internal_password: derived, never stored, changed
with `generation`) and, while direct access is on, the customer's (its SHA-256). The TLS proxy reads
`_cp:proxy:user:<project>` (on, the allow-list, the plan's connection and command limits) on every
new connection; it is written here with the ACL and removed when direct access is off.
"""
from __future__ import annotations

import json
import logging
from datetime import timedelta

from sqlalchemy import select

from ... import clock, errors
from . import acl
from .backend import AuthFailed, CommandError, Unreachable, for_platform

log = logging.getLogger("control_plane.strata.cache")

SERVICE = "cache"
PROXY_KEY = acl.PLATFORM_PREFIX + "proxy:user:{pid}"
WRITTEN_KEY = acl.PLATFORM_PREFIX + "wr:{pid}"       # bytes the HTTP API let in since the meter's last pass
OPS_KEY = acl.PLATFORM_PREFIX + "ops:{pid}:{sec}"     # commands this second (HTTP API rate limit)
METER_OPS_KEY = acl.PLATFORM_PREFIX + "opsm:{pid}"    # commands since the meter's last pass (usage)
EXACT_KEYS = 2000          # kept for the stand-in's tests: every key is measured, on the server and here
SAMPLE_EVERY = 16
SCAN_COUNT = 1000
METER_BATCH = 200          # keys one meter script measures (it holds the server while it runs)
# One step of the meter, run by the server itself (as cp-admin: no tenant can run a script): a SCAN
# batch, and every project key in it measured exactly (MEMORY USAGE ... SAMPLES 0: every element of
# an aggregate, not an estimate from its first few), summed per project. Nothing is sampled, so no
# choice of key names or element order hides a byte; and the API process gets back one small reply
# per batch instead of a reply per key.
METER_SCRIPT = """
local r = redis.call('SCAN', ARGV[1], 'MATCH', 'p:prj_*', 'COUNT', ARGV[2])
local per, order = {}, {}
for _, k in ipairs(r[2]) do
  if string.len(k) > 27 and string.sub(k, 27, 27) == ':' then
    local pid = string.sub(k, 3, 26)
    local m = redis.call('MEMORY', 'USAGE', k, 'SAMPLES', '0')
    if not per[pid] then per[pid] = {0, 0}; table.insert(order, pid) end
    per[pid][1] = per[pid][1] + 1
    if m then per[pid][2] = per[pid][2] + m end
  end
end
local out = {r[1]}
for _, pid in ipairs(order) do
  table.insert(out, pid); table.insert(out, per[pid][1]); table.insert(out, per[pid][2])
end
return out
"""
DELETE_BATCH = 500
MAX_CIDRS = 50


# ---- what is offered -------------------------------------------------------------------------------------

def offered(settings) -> bool:
    return bool(getattr(settings, "strata_cache", False))


def direct_offered(settings) -> bool:
    return offered(settings) and bool(settings.strata_cache_host)


def require_offered(settings) -> None:
    if not offered(settings):
        raise errors.Unavailable("Strata Cache isn't offered on this server",
                                 next_step="An operator turns it on (CP_STRATA_CACHE=on; deploy/aws/README.md).")


def limits(db, proj) -> dict:
    from ...metering import project_plan

    p = project_plan(db, proj)
    return {"plan": p.name, "memory_bytes": p.cache_memory_bytes, "ops_per_s": p.cache_ops_per_s,
            "connections": p.cache_connections, "request_bytes": p.cache_request_bytes}


def backend(platform):
    return for_platform(platform)


def service_resource(db, project_id: str):
    from ...models import Resource

    return db.scalars(select(Resource).where(Resource.project_id == project_id, Resource.kind == "service",
                                             Resource.service == SERVICE, Resource.deleted_at.is_(None))).first()


def ready(res) -> bool:
    return res is not None and res.state in ("ready", "degraded", "updating")


def internal_password(platform, row) -> str:
    return acl.internal_password(platform.settings.master_key, row.project_id, row.generation)


# ---- the project's row --------------------------------------------------------------------------------------

def row_for(db, proj, res, by: str | None = None):
    """The project's row for this cache resource. A row left by an earlier cache (disabled, then
    enabled again) starts over: a new generation, no customer password, direct access off."""
    from ...models import StrataCache

    row = db.get(StrataCache, proj.id)
    if row is None:
        row = StrataCache(project_id=proj.id, tenant_id=proj.tenant_id, resource_id=res.id, generation=1,
                          cidrs=[], direct_enabled=False, used_bytes=0, keys=0, over_quota=False, acl_state="none",
                          created_by=by)
        db.add(row)
        db.flush()
    elif row.resource_id != res.id:
        reset(db, row)
        row.resource_id, row.used_bytes, row.keys, row.measured_at = res.id, 0, 0, None
    row.tenant_id = proj.tenant_id
    return row


def reset(db, row) -> None:
    """Everything that let anyone in goes: a new generation (the HTTP API's password changes), the
    customer's password and its reveal, direct access and its allow-list."""
    retire_reveal(db, row)
    row.generation = (row.generation or 0) + 1
    row.password_hash, row.password_set_at, row.revealed_at = None, None, None
    row.direct_enabled, row.cidrs = False, []


def retire_reveal(db, row) -> None:
    from ...models import Secret

    if row.reveal_ref:
        sec = db.get(Secret, row.reveal_ref.split("/")[-1].split("#")[0])
        if sec is not None and sec.deleted_at is None:
            sec.deleted_at = clock.now()
    row.reveal_ref = None


def store_reveal(db, platform, proj, row, password: str) -> None:
    """Keep a new password only until it is revealed (or replaced)."""
    from ...crypto import put_secret, secret_ref

    retire_reveal(db, row)
    sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                     name="cache-password", value=password)
    row.reveal_ref, row.password_set_at, row.revealed_at = secret_ref(sec), clock.now(), None


# ---- the ACL user --------------------------------------------------------------------------------------------

def desired(db, proj, row) -> str:
    from ..inactivity import paused_row

    res = service_resource(db, proj.id)
    if proj.deleted_at is not None or res is None or res.id != row.resource_id or not ready_or_starting(res):
        return "off"
    if paused_row(db, proj.id) is not None:
        return "off"
    return "over_quota" if row.over_quota else "on"


def ready_or_starting(res) -> bool:
    return res.state in ("ready", "degraded", "updating", "creating")


def apply_acl(db, platform, proj, row, state: str | None = None, *, kill: bool = False) -> str:
    """Give the server the project's user as it should be now; returns the state applied. Raises
    Unreachable when the cache doesn't answer (the controller tries again)."""
    state = state or desired(db, proj, row)
    b = backend(platform)
    user = acl.username(proj.id)
    hashes = [acl.sha256_hex(internal_password(platform, row))]
    if row.direct_enabled and row.password_hash:
        hashes.append(row.password_hash)
    rule = acl.project_rule(proj.id, hashes, on=state in ("on", "over_quota"), over_quota=state == "over_quota")
    b.admin("ACL", "SETUSER", user, *rule)
    lim = limits(db, proj)
    pkey = PROXY_KEY.format(pid=proj.id)
    if row.direct_enabled and state != "off":
        from ..pipelines.endpoint import check_cidr

        cidrs = []
        for c in row.cidrs or []:
            try:
                cidrs.append(check_cidr(c["cidr"]))
            except (errors.ControlPlaneError, KeyError, TypeError):
                continue
        b.admin_many([["DEL", pkey],
                      ["HSET", pkey, "project", proj.id, "on", "1", "cidrs", json.dumps(cidrs),
                       "connections", str(lim["connections"]), "ops_per_s", str(lim["ops_per_s"]),
                       # The memory quota, for the proxy's count between the meter's passes (TM-CACHE-6).
                       "memory", str(lim["memory_bytes"]), "used", str(int(row.used_bytes or 0)),
                       "max_value", str(lim["request_bytes"])]])
    else:
        b.admin("DEL", pkey)
    if kill or state == "off":
        _kill(b, user)
    row.acl_state, row.acl_applied_at, row.last_error = state, clock.now(), None
    return state


def _kill(b, user: str) -> None:
    try:
        b.admin("CLIENT", "KILL", "USER", user)
    except CommandError:
        pass  # no such user, or nobody connected


def sync_project(db, platform, proj) -> None:
    """Re-apply after something changed (a pause, a restore, the plan). Never raises: the
    controller's pass converges whatever this couldn't do."""
    from ...models import StrataCache

    row = db.get(StrataCache, proj.id)
    if row is None:
        return
    try:
        before = row.acl_state
        state = desired(db, proj, row)
        apply_acl(db, platform, proj, row, state, kill=state == "off" and before != "off")
    except (Unreachable, CommandError) as exc:
        row.last_error = f"the cache didn't take the change: {exc}"[:300]
        log.warning("cache: applying %s's ACL failed: %s", proj.id, type(exc).__name__)


def provision_check(db, platform, res) -> str | None:
    """The cache's readiness step (platform.engine_checks["cache"]): the project's row and ACL user
    exist and the HTTP API can sign in as it. None when it passes."""
    from ...models import Project

    proj = db.get(Project, res.project_id) if res.project_id else None
    if proj is None:
        return "the cache isn't a project's"
    row = row_for(db, proj, res)
    try:
        apply_acl(db, platform, proj, row, "over_quota" if row.over_quota else "on")
        backend(platform).as_user(acl.username(proj.id), internal_password(platform, row), [["PING"]])
    except (Unreachable, CommandError, AuthFailed) as exc:
        return f"the cache didn't accept the project's user: {exc}"[:300]
    return None


def delete_everything(b, project_id: str) -> int:
    """A project's keys, its ACL user (and its connections) and its platform counters. Returns the
    number of keys deleted. Idempotent."""
    pre = acl.prefix(project_id)
    user = acl.username(project_id)
    try:
        b.admin("ACL", "SETUSER", user, "reset", "off")  # nobody signs in while the keys go
    except CommandError:
        pass
    _kill(b, user)
    gone, cursor = 0, b"0"
    while True:
        cursor, keys = b.admin("SCAN", cursor, "MATCH", pre + "*", "COUNT", str(SCAN_COUNT))
        keys = [k for k in keys if _s(k).startswith(pre)]
        for i in range(0, len(keys), DELETE_BATCH):
            gone += int(b.admin("UNLINK", *keys[i:i + DELETE_BATCH]) or 0)
        if _s(cursor) == "0":
            break
    b.admin_many([["DEL", PROXY_KEY.format(pid=project_id), WRITTEN_KEY.format(pid=project_id),
                   METER_OPS_KEY.format(pid=project_id)], ["ACL", "DELUSER", user]])
    return gone


def purge(db, platform, project_id: str) -> None:
    """The row of a cache that is gone (its keys and user went with the resource)."""
    from ...models import StrataCache

    row = db.get(StrataCache, project_id)
    if row is None:
        return
    retire_reveal(db, row)
    db.delete(row)


def _s(v) -> str:
    return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)


# ---- direct access (the TLS proxy) --------------------------------------------------------------------------------

def require_ready(db, proj):
    from ...models import StrataCache

    res = service_resource(db, proj.id)
    row = db.get(StrataCache, proj.id)
    if res is None or not ready(res) or row is None or row.resource_id != res.id:
        raise errors.Conflict("Cache isn't enabled for this project", scope=proj.id,
                              next_step="Enable Cache on the Engines page (or the Cache page) first.")
    return res, row


def set_direct(db, platform, proj, on: bool):
    """Turn direct access on (a new password, waiting to be revealed once) or off (the password goes
    and every direct connection is closed)."""
    if on and not direct_offered(platform.settings):
        raise errors.Unavailable("direct Redis connections aren't offered on this server",
                                 next_step="Use the HTTP API, or ask an operator (CP_STRATA_CACHE_HOST).")
    _, row = require_ready(db, proj)
    password = None
    if on and not (row.direct_enabled and row.password_hash):
        password = acl.new_password()
        row.password_hash = acl.sha256_hex(password)
        store_reveal(db, platform, proj, row, password)
    if not on:
        row.password_hash, row.password_set_at, row.revealed_at = None, None, None
        retire_reveal(db, row)
    row.direct_enabled = on
    apply_acl(db, platform, proj, row, kill=not on)
    return row


def set_allow_list(db, platform, proj, cidrs: list) -> tuple[list, list]:
    from ..pipelines.endpoint import check_cidr

    _, row = require_ready(db, proj)
    out, seen = [], set()
    for item in cidrs or []:
        cidr = item.get("cidr") if isinstance(item, dict) else item
        label = (item.get("label") if isinstance(item, dict) else None) or ""
        norm = check_cidr(str(cidr or ""))
        if norm in seen:
            continue
        seen.add(norm)
        out.append({"cidr": norm, "label": "".join(ch for ch in str(label) if ch.isprintable())[:64]})
    if len(out) > MAX_CIDRS:
        raise errors.InvalidRequest(f"at most {MAX_CIDRS} address ranges")
    before = [c["cidr"] for c in row.cidrs or []]
    row.cidrs = out
    # A range taken off the list ends the connections open from it (all of the project's are
    # closed; clients reconnect, and the proxy checks the new list).
    apply_acl(db, platform, proj, row, kill=bool(set(before) - {c["cidr"] for c in out}))
    return before, [c["cidr"] for c in out]


def rotate(db, platform, proj):
    _, row = require_ready(db, proj)
    if not row.direct_enabled:
        raise errors.Conflict("direct access is off, so there is no password to rotate",
                              next_step="Turn on direct access first.")
    password = acl.new_password()
    row.password_hash = acl.sha256_hex(password)
    store_reveal(db, platform, proj, row, password)
    apply_acl(db, platform, proj, row, kill=True)  # connections signed in with the old password end
    return row


def reveal(db, platform, proj) -> str:
    """The new password, once: its secret is retired as it is read."""
    from ...crypto import read_secret

    _, row = require_ready(db, proj)
    if not row.direct_enabled:
        raise errors.Conflict("direct access is off", next_step="Turn on direct access first.")
    if not row.reveal_ref:
        raise errors.Conflict("the password was already shown once and isn't kept",
                              next_step="Rotate it for a new password (connections using the old one stop).")
    value = read_secret(db, platform.vault, row.reveal_ref, tenant_id=row.tenant_id)
    retire_reveal(db, row)
    row.revealed_at = clock.now()
    return value


def transfer_reset(db, platform, proj) -> bool:
    """A transfer: the keys stay the project's (they move with it), but every way in that the source
    held stops: a new generation (the HTTP API's password), no customer password, direct access off
    and its allow-list cleared, every connection closed."""
    from ...models import StrataCache

    row = db.get(StrataCache, proj.id)
    if row is None:
        return False
    reset(db, row)
    row.tenant_id = proj.tenant_id
    try:
        apply_acl(db, platform, proj, row, kill=True)
    except (Unreachable, CommandError) as exc:
        # Not applied yet: the ACL still has the old password. The step fails and is retried.
        raise errors.StepError(f"the cache didn't take the new credentials: {exc}", "dependency") from None
    return True


# ---- the meter, the quota and the controller's pass ----------------------------------------------------------------

def _project_of(key: str) -> str | None:
    if not key.startswith("p:prj_"):
        return None
    pid = key[2:2 + 24]
    return pid if acl.PROJECT_ID.match(pid) and key[2 + 24:2 + 25] == ":" else None


def measure(b) -> dict[str, list]:
    """One pass over the keyspace: {project: [keys, bytes]}, every key measured exactly (MEMORY USAGE
    with SAMPLES 0), on the server by METER_SCRIPT a batch at a time. Valkey can't sum memory by
    prefix; this is what quotas are enforced on. (The stand-in has no scripts: it is asked key by key.)"""
    per: dict[str, list] = {}
    cursor = b"0"
    while True:
        if b.real:
            got = b.admin("EVAL", METER_SCRIPT, "0", cursor, str(METER_BATCH))
            cursor = got[0]
            for i in range(1, len(got) - 2, 3):
                pid = _s(got[i])
                if acl.PROJECT_ID.match(pid):
                    st = per.setdefault(pid, [0, 0])
                    st[0] += int(got[i + 1])
                    st[1] += int(got[i + 2])
        else:
            cursor, keys = b.admin("SCAN", cursor, "MATCH", "p:prj_*", "COUNT", str(SCAN_COUNT))
            mine = [(pid, k) for k in keys if (pid := _project_of(_s(k))) is not None]
            for (pid, _), r in zip(mine, b.admin_many([["MEMORY", "USAGE", k, "SAMPLES", "0"] for _, k in mine])):
                st = per.setdefault(pid, [0, 0])
                st[0] += 1
                st[1] += r if isinstance(r, int) else 0
        if _s(cursor) == "0":
            break
    return per


def written_since(b, project_id: str) -> int:
    try:
        return int(b.admin("GET", WRITTEN_KEY.format(pid=project_id)) or 0)
    except (CommandError, ValueError):
        return 0


def meter_pass(platform, mine=None) -> int:
    """Measure every project's keys, enforce the quota (flip the ACL user to reads-and-deletes, or
    back), record usage, and re-apply any ACL user the server lost (a restart). Returns projects
    whose ACL changed."""
    from ...models import Project, Resource, StrataCache

    b = backend(platform)
    changed = 0
    with platform.sessions() as db:
        rows = list(db.scalars(select(StrataCache)))
        if mine is not None:
            rows = [r for r in rows if mine(db, r.tenant_id)]
        if not rows:
            return 0
        # The counters first. What was written so far is read, not reset: it keeps counting against
        # the quota until this pass's reading is in the store, and only then is it taken off (below),
        # so the quota never forgets a write while the pass runs. (Writes during the scan may count
        # twice for a pass: on the safe side.)
        resets = b.admin_many([["GET", WRITTEN_KEY.format(pid=r.project_id)] for r in rows]
                              + [["GETDEL", METER_OPS_KEY.format(pid=r.project_id)] for r in rows])
        written = {r.project_id: _int(v) for r, v in zip(rows, resets[:len(rows)])}
        ops = {r.project_id: _int(v) for r, v in zip(rows, resets[len(rows):])}
        per = measure(b)
        users = {_s(u) for u in (b.admin("ACL", "USERS") or [])}
        now = clock.now()
        followups: list[list] = []
        measured: set[str] = set()
        for row in rows:
            proj = db.get(Project, row.project_id)
            res = db.get(Resource, row.resource_id) if row.resource_id else None
            if proj is None or proj.deleted_at is not None or res is None or res.deleted_at is not None:
                purge(db, platform, row.project_id)
                continue
            n, used = per.get(row.project_id, [0, 0])
            measured.add(row.project_id)
            quota = limits(db, proj)["memory_bytes"]
            _usage(db, platform, proj, res, row, used, ops.get(row.project_id, 0), now)
            row.keys, row.used_bytes, row.measured_at = n, int(used), now
            row.over_quota = used > quota
            state = desired(db, proj, row)
            lost = acl.username(proj.id) not in users and state != "off"
            if state != row.acl_state or lost:
                try:
                    apply_acl(db, platform, proj, row, state, kill=state == "off")
                    changed += 1
                except (Unreachable, CommandError) as exc:
                    row.last_error = f"the cache didn't take the change: {exc}"[:300]
            elif row.direct_enabled and state != "off":
                # The proxy's view of the quota: this reading (it counts what it lets in on top).
                pkey = PROXY_KEY.format(pid=proj.id)
                followups.append(["HSET", pkey, "used", str(int(used)), "memory", str(quota)])
        db.commit()
        # This reading is stored: what it measured comes off the written counters.
        followups += [["DECRBY", WRITTEN_KEY.format(pid=pid), str(n)] for pid, n in written.items()
                      if n and pid in measured]
        if followups:
            b.admin_many(followups)
    return changed


def _int(v) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _usage(db, platform, proj, res, row, used: float, ops: int, now) -> None:
    """Usage for the ledger: memory held (byte-hours since the last reading) and commands run. Not
    priced yet (metering.PRICE_BOOK has no cache units, so they rate at 0)."""
    since = row.measured_at
    stamp = f"{now.timestamp():.3f}"
    if since is not None and used > 0:
        hours = max(0.0, (clock.as_utc(now) - clock.as_utc(since)).total_seconds() / 3600)
        if hours > 0:
            platform.ledger.record(db, event_id=f"cache:{proj.id}:bytes:{stamp}", tenant_id=proj.tenant_id,
                                   workspace_id=proj.workspace_id, project_id=proj.id, service=SERVICE,
                                   resource_id=res.id, unit="cache.byte_hours", quantity=float(used) * hours,
                                   region=proj.region, isolation=res.isolation, occurred_at=now)
    if ops > 0:
        platform.ledger.record(db, event_id=f"cache:{proj.id}:ops:{stamp}", tenant_id=proj.tenant_id,
                               workspace_id=proj.workspace_id, project_id=proj.id, service=SERVICE,
                               resource_id=res.id, unit="cache.commands", quantity=float(ops),
                               region=proj.region, isolation=res.isolation, occurred_at=now)


def stale_after(settings) -> timedelta:
    return timedelta(seconds=max(60.0, 10 * settings.strata_cache_meter_every_s))


def controller_pass(platform, mine=None) -> int:
    """The controller's cache pass: with the cache offered, the meter (meter_pass); without, only
    the rows of caches that are gone. Never raises."""
    from ...models import Project, Resource, StrataCache

    try:
        if offered(platform.settings):
            return meter_pass(platform, mine)
        with platform.sessions() as db:
            for row in list(db.scalars(select(StrataCache))):
                proj = db.get(Project, row.project_id)
                res = db.get(Resource, row.resource_id) if row.resource_id else None
                if proj is None or proj.deleted_at is not None or res is None or res.deleted_at is not None:
                    purge(db, platform, row.project_id)
            db.commit()
    except (Unreachable, CommandError) as exc:
        log.warning("cache pass: the cache didn't answer (%s)", type(exc).__name__)
    except Exception:  # noqa: BLE001 - never fails the controller's pass
        log.exception("cache pass failed")
    return 0
