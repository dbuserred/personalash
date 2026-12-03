"""What Strata makes in a project's Fivetran account, and keeps in step with the project.

Account. An owner pastes a Fivetran API key and secret (Fivetran: Settings, API Config). They are
checked by listing the account's groups, then kept in the secret store as one write-only secret;
only the key's last four characters are shown again.

Strata as a destination ("Load data into Strata"). For Fivetran's SaaS connectors to write into the
project's Postgres:
  1. a login `<owner>_ft_load` (strata/pipelines/endpoint.py): CREATE and TEMPORARY on the project's
     main database only (what Fivetran's PostgreSQL destination requires: it creates a schema per
     connection and temporary tables while loading), no other privilege;
  2. Fivetran's published addresses for the chosen data processing region are added to the
     project's allow-list as a preset (ip_presets.json), since Fivetran connects from them;
  3. a Fivetran group (a destination is one-to-one with a group) and a `postgres_warehouse`
     destination in it pointing at the session pooler, with Fivetran's setup tests run; their
     results are kept and shown.
  Re-running it updates the destination and runs the tests again.

Strata as a source ("Replicate to your warehouse"). For Fivetran to copy chosen tables into a
warehouse the customer already has in Fivetran (a group with a destination):
  1. a login `<owner>_ft_read`: SELECT on exactly the chosen tables, read-only transactions,
     BYPASSRLS (Fivetran copies every row);
  2. the region's Fivetran addresses on the allow-list, as above;
  3. a Fivetran `postgres` connection with update_method QUERY_BASED, which finds new and changed
     rows from the xmin and ctid system columns with ordinary SELECTs. WAL_PGOUTPUT (logical
     replication) is not used: it needs a REPLICATION role and a replication slot on the shared
     engine (strata/pipelines/core.py says why that is not offered). Fivetran's schedule
     (sync_frequency) follows the pipeline's;
  4. a pipeline of kind `fivetran` on the Pipelines page: its node shows the connection's last
     status, and "Sync now" is a run that asks Fivetran to sync and waits for it to finish.

Passwords for both logins are random, sent to Fivetran in the API call, and kept (by reference) so
that rotating them can update Fivetran too. Removing a part deletes what Strata made in Fivetran
and drops the login; a loader's schemas are reassigned to the project's owner, so the loaded data
stays the project's.
"""
from __future__ import annotations

import json
import re
import time

from sqlalchemy import select

from ... import clock, errors
from ...models import StrataFivetran, StrataPgEndpoint
from . import client as C

SYNC_FREQUENCY = {"15m": 15, "hourly": 60, "daily": 1440}
DEFAULT_REGION = "GCP_US_EAST4"   # Fivetran's default data processing region
REGION = re.compile(r"^[A-Z0-9_]{3,40}\Z")
STATUS_TTL_S = 60.0
SYNC_TIMEOUT_S = 6 * 3600
_status_cache: dict[str, tuple[float, dict]] = {}


def _limit(key: str, n: int, window_s: float, what: str) -> None:
    from ..teradata.cloud import limit

    limit("fivetran:" + key, n, window_s, what)


# ---- the account --------------------------------------------------------------------------------------

def load(db, platform, project_id: str) -> tuple[StrataFivetran | None, C.Api | None]:
    from ...crypto import read_secret
    from ...keys import require_key

    row = db.get(StrataFivetran, project_id)
    if row is None:
        return None, None
    require_key(db, row.tenant_id)
    creds = json.loads(read_secret(db, platform.vault, row.secret_ref, tenant_id=row.tenant_id))
    hide = tuple(_passwords(db, platform, row))
    return row, C.Api(creds["key"], creds["secret"], hide=hide)


def _passwords(db, platform, row) -> list[str]:
    from ...crypto import read_secret

    out = []
    for part in (row.destination or {}, row.source or {}):
        ref = part.get("password_ref")
        if ref:
            try:
                out.append(read_secret(db, platform.vault, ref, tenant_id=row.tenant_id))
            except Exception:  # noqa: BLE001 - a retired secret: nothing to hide
                pass
    return out


def require(db, platform, proj) -> tuple[StrataFivetran, C.Api]:
    row, api = load(db, platform, proj.id)
    if row is None:
        raise errors.NotFound("this project has no Fivetran account connected",
                              next_step="An owner connects one on the Pipelines page (Fivetran, Connect).")
    return row, api


def save_account(db, platform, proj, key: str, secret: str, by: str | None) -> StrataFivetran:
    from ...crypto import put_secret, rotate_secret, secret_ref
    from ...models import Secret

    value = json.dumps({"key": key, "secret": secret})
    row = db.get(StrataFivetran, proj.id)
    if row is None:
        sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name="fivetran-api-key", value=value)
        row = StrataFivetran(project_id=proj.id, tenant_id=proj.tenant_id, api_key_hint=key[-4:],
                             secret_ref=secret_ref(sec), destination={}, source={}, created_by=by)
        db.add(row)
    else:
        sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
        row.secret_ref = secret_ref(rotate_secret(db, platform.vault, sec, value))
        row.api_key_hint = key[-4:]
    row.status, row.status_detail, row.checked_at = "ok", None, clock.now()
    db.flush()
    return row


def _retire(db, ref: str | None) -> None:
    from ...models import Secret

    if not ref:
        return
    sec = db.get(Secret, ref.split("/")[-1].split("#")[0])
    if sec is not None and sec.deleted_at is None:
        sec.deleted_at = clock.now()


def forget(db, project_id: str) -> bool:
    row = db.get(StrataFivetran, project_id)
    if row is None:
        return False
    if (row.destination or {}).get("destination_id") or (row.source or {}).get("connection_id"):
        raise errors.Conflict("remove the Fivetran destination and replication first",
                              next_step="They are on the Pipelines page; removing them deletes what Strata made in "
                                        "Fivetran.")
    _retire(db, row.secret_ref)
    db.delete(row)
    return True


def purge(db, project_id: str) -> None:
    """A deleted project's Fivetran row and secrets. What Strata made in the customer's Fivetran
    account stays there (it can no longer connect: the logins went with the database)."""
    row = db.get(StrataFivetran, project_id)
    if row is None:
        return
    for part in (row.destination or {}, row.source or {}):
        _retire(db, part.get("password_ref"))
    _retire(db, row.secret_ref)
    db.delete(row)


def _part_view(part: dict) -> dict | None:
    if not part:
        return None
    return {k: v for k, v in part.items() if k not in ("password_ref",)}


def view(row: StrataFivetran | None) -> dict | None:
    if row is None:
        return None
    return {"api_key_hint": row.api_key_hint, "status": row.status, "status_detail": row.status_detail,
            "checked_at": row.checked_at.isoformat() if row.checked_at else None,
            "destination": _part_view(row.destination or {}), "source": _part_view(row.source or {})}


# ---- shared steps ---------------------------------------------------------------------------------------

def _endpoint(db, proj) -> StrataPgEndpoint:
    ep = db.get(StrataPgEndpoint, proj.id)
    if ep is None or not ep.enabled:
        raise errors.Conflict("turn on the project's Postgres endpoint first: Fivetran connects through it",
                              next_step="Open Connect on the Pipelines page and turn it on.")
    return ep


def check_region(region: str | None) -> str:
    region = (region or DEFAULT_REGION).strip().upper()
    if not REGION.match(region):
        raise errors.InvalidRequest("that isn't a Fivetran data processing region (like GCP_US_EAST4)")
    return region


def _add_preset(ep: StrataPgEndpoint, region: str) -> str | None:
    """Fivetran's addresses for `region` on the allow-list; None when Strata has no preset for it."""
    from ..pipelines import endpoint as E

    pid = f"fivetran:{region}"
    if pid not in E.presets():
        return None
    if pid not in (ep.presets or []):
        ep.presets = list(ep.presets or []) + [pid]
    return pid


def _address(platform):
    from ..pipelines import endpoint as E

    a = E.addresses(platform.settings, E.engine(platform))
    host, port = a["session"]  # Fivetran's cursors and temporary tables want a session
    return host, port


def _store_password(db, platform, proj, part: dict, name: str, password: str) -> dict:
    from ...crypto import put_secret, secret_ref

    _retire(db, part.get("password_ref"))
    sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                     name=name, value=password)
    return {**part, "password_ref": secret_ref(sec)}


def _tests(api: C.Api, data: dict) -> list[dict]:
    return [{**t, "message": api._clean(t["message"])} for t in C.setup_tests(data)]


# ---- Strata as a Fivetran destination ----------------------------------------------------------------------

def setup_destination(db, platform, proj, region: str | None, by: str | None) -> StrataFivetran:
    from ..pipelines import endpoint as E

    row, api = require(db, platform, proj)
    ep = _endpoint(db, proj)
    region = check_region(region)
    backend = E.engine(platform)
    database, owner = E.main_database(db, proj)
    host, port = _address(platform)
    dest = dict(row.destination or {})
    password = E.new_password()
    preset = _add_preset(ep, region)
    db.commit()
    role = E.ensure_loader(backend, database, owner, password)
    api.hide = api.hide + (password,)
    config = {"host": host, "port": int(port), "database": database, "user": role, "password": password,
              "connection_type": "Directly"}
    try:
        if dest.get("destination_id"):
            data = api.update_destination(dest["destination_id"], config)
        else:
            group = dest.get("group_id")
            if not group:
                g = api.create_group(f"Strata {proj.name}"[:100])
                group = C.check_id(g.get("id"), "group ID")
                row = db.get(StrataFivetran, proj.id)
                row.destination = {**dest, "group_id": group, "made_group": True}
                db.commit()
                dest = dict(row.destination)
            data = api.create_destination(group, config, region=region)
    except errors.ControlPlaneError:
        row = db.get(StrataFivetran, proj.id)
        row.destination = _store_password(db, platform, proj, dest, "fivetran-loader-password", password) \
            if dest.get("destination_id") else dest
        db.commit()
        raise
    row = db.get(StrataFivetran, proj.id)
    tests = _tests(api, data)
    dest = {**dest, "destination_id": C.check_id(data.get("id") or dest.get("destination_id"), "destination ID"),
            "group_id": data.get("group_id") or dest.get("group_id"), "role": role, "database": database,
            "host": host, "port": int(port), "region": region, "preset": preset,
            "setup_status": str(data.get("setup_status") or "")[:40] or None, "setup_tests": tests,
            "tests_passed": C.tests_passed(tests), "updated_at": clock.now().isoformat()}
    row.destination = _store_password(db, platform, proj, dest, "fivetran-loader-password", password)
    row.status, row.status_detail, row.checked_at = "ok", None, clock.now()
    return row


def test_destination(db, platform, proj) -> StrataFivetran:
    row, api = require(db, platform, proj)
    dest = dict(row.destination or {})
    if not dest.get("destination_id"):
        raise errors.NotFound("Strata isn't a Fivetran destination yet")
    db.commit()
    data = api.test_destination(dest["destination_id"])
    row = db.get(StrataFivetran, proj.id)
    tests = _tests(api, data)
    row.destination = {**dest, "setup_tests": tests, "tests_passed": C.tests_passed(tests),
                       "setup_status": str(data.get("setup_status") or dest.get("setup_status") or "")[:40] or None}
    return row


def remove_destination(db, platform, proj) -> StrataFivetran:
    from ..pipelines import endpoint as E

    row, api = require(db, platform, proj)
    dest = dict(row.destination or {})
    db.commit()
    if dest.get("destination_id"):
        try:
            api.delete_destination(dest["destination_id"])
        except errors.NotFound:
            pass
    if dest.get("group_id") and dest.get("made_group"):
        try:
            api.delete_group(dest["group_id"])
        except (errors.NotFound, errors.Conflict):
            pass  # it has other connections now: the customer's to remove
    if dest.get("role"):
        database, owner = E.main_database(db, proj)
        E.drop_login(E.engine(platform), dest["role"], database, owner)  # loaded schemas become the owner's
    row = db.get(StrataFivetran, proj.id)
    _retire(db, dest.get("password_ref"))
    row.destination = {}
    return row


# ---- Strata as a Fivetran source -----------------------------------------------------------------------------

def _tables_exist(platform, db, proj, request, tables: list[dict]) -> list[dict]:
    from ..dataplane import project_db_waiting
    from ..pipelines.core import IDENT, PLATFORM_SCHEMAS, describe_tables
    from ..tools import _run_read

    if not tables:
        raise errors.InvalidRequest("choose at least one table")
    asked = []
    for t in tables:
        s, n = str(t.get("schema") or "public"), str(t.get("name") or "")
        if not IDENT.match(s) or not IDENT.match(n) or s in PLATFORM_SCHEMAS or s.startswith(("pg_", "_cp_")):
            raise errors.InvalidRequest(f"{s}.{n} can't be replicated")
        asked.append((s, n))
    pdb = project_db_waiting(request, db, proj.id)
    found = {(t["schema"], t["name"]): t for t in _run_read(pdb, lambda conn: describe_tables(conn, asked))}
    missing = [f"{s}.{n}" for s, n in asked if (s, n) not in found]
    if missing:
        raise errors.NotFound(f"there's no table {missing[0]} in the project's main database")
    return [{"schema": s, "name": n, "key": found[(s, n)]["key"], "cursor": None} for s, n in dict.fromkeys(asked)]


def setup_source(db, platform, proj, request, *, group_id: str, tables: list[dict], schedule: str,
                 schema_prefix: str | None, region: str | None, by: str | None) -> tuple[StrataFivetran, object]:
    from ...models import StrataPipeline
    from ..pipelines import core as P
    from ..pipelines import endpoint as E

    row, api = require(db, platform, proj)
    if (row.source or {}).get("connection_id"):
        raise errors.Conflict("this project already replicates to Fivetran",
                              next_step="Change its tables on the pipeline, or remove it first.")
    ep = _endpoint(db, proj)
    group_id = C.check_id(group_id, "group ID")
    region = check_region(region)
    P.check_schedule(db, proj, schedule, "fivetran")
    if schedule == "off":
        raise errors.InvalidRequest("choose how often Fivetran syncs (15m, hourly or daily)")
    count = len(db.scalars(select(StrataPipeline).where(StrataPipeline.project_id == proj.id)).all())
    lim = P.limits(db, proj)
    if count >= lim["pipelines"]:
        raise errors.QuotaExceeded(f"the {lim['plan']} plan has {lim['pipelines']} pipeline"
                                   f"{'s' if lim['pipelines'] != 1 else ''}", next_step="Remove one, or upgrade.")
    prefix = (schema_prefix or f"strata_{proj.name}").lower()
    prefix = re.sub(r"[^a-z0-9_]+", "_", prefix).strip("_")[:40] or "strata"
    if not re.match(r"^[a-z_][a-z0-9_]*$", prefix):
        prefix = "strata_" + prefix
    chosen = _tables_exist(platform, db, proj, request, tables)
    backend = E.engine(platform)
    database, owner = E.main_database(db, proj)
    host, port = _address(platform)
    password = E.new_password()
    preset = _add_preset(ep, region)
    db.commit()
    role = E.ensure_reader(backend, database, owner, password, [(t["schema"], t["name"]) for t in chosen])
    api.hide = api.hide + (password,)
    config = {"schema_prefix": prefix, "host": host, "port": int(port), "database": database, "user": role,
              "password": password, "connection_type": "Directly", "update_method": "QUERY_BASED"}
    try:
        data = api.create_connection(group_id, config, sync_frequency=SYNC_FREQUENCY[schedule])
    except errors.ControlPlaneError:
        E.drop_login(backend, role, database, owner)
        raise
    row = db.get(StrataFivetran, proj.id)
    tests = _tests(api, data)
    conn_id = C.check_id(data.get("id"), "connection ID")
    src = {"connection_id": conn_id, "group_id": group_id, "role": role, "database": database, "host": host,
           "port": int(port), "region": region, "preset": preset, "schema_prefix": prefix,
           "setup_tests": tests, "tests_passed": C.tests_passed(tests), "update_method": "QUERY_BASED",
           "status": _status(data), "updated_at": clock.now().isoformat()}
    row.source = _store_password(db, platform, proj, src, "fivetran-reader-password", password)
    p = StrataPipeline(tenant_id=proj.tenant_id, project_id=proj.id, name=f"Fivetran: {prefix}"[:100],
                       destination_kind="fivetran", destination={"connection_id": conn_id, "group_id": group_id},
                       tables=chosen, mode="incremental", schedule=schedule, state="active", next_run_at=None,
                       cursors={}, created_by=by, last_status=None)
    db.add(p)
    db.flush()
    row.source = {**row.source, "pipeline_id": p.id}
    return row, p


def update_source_tables(db, platform, proj, request, p, tables: list[dict]) -> list[dict]:
    from ..pipelines import endpoint as E

    row, _ = require(db, platform, proj)
    chosen = _tables_exist(platform, db, proj, request, tables)
    database, owner = E.main_database(db, proj)
    db.commit()
    E.ensure_reader(E.engine(platform), database, owner, None, [(t["schema"], t["name"]) for t in chosen])
    return chosen


def update_source_schedule(db, platform, proj, schedule: str) -> None:
    row, api = require(db, platform, proj)
    src = row.source or {}
    if not src.get("connection_id") or schedule not in SYNC_FREQUENCY:
        return
    db.commit()
    api.update_connection(src["connection_id"], {"sync_frequency": SYNC_FREQUENCY[schedule]})


def remove_source(db, platform, proj) -> StrataFivetran:
    from ...models import StrataPipeline
    from ..pipelines import endpoint as E

    row, api = require(db, platform, proj)
    src = dict(row.source or {})
    db.commit()
    if src.get("connection_id"):
        try:
            api.delete_connection(src["connection_id"])
        except errors.NotFound:
            pass
    if src.get("role"):
        database, owner = E.main_database(db, proj)
        E.drop_login(E.engine(platform), src["role"], database, owner)
    row = db.get(StrataFivetran, proj.id)
    _retire(db, src.get("password_ref"))
    row.source = {}
    for p in db.scalars(select(StrataPipeline).where(StrataPipeline.project_id == proj.id,
                                                       StrataPipeline.destination_kind == "fivetran")):
        db.delete(p)
    return row


def rotate(db, platform, proj, part: str) -> StrataFivetran:
    """A new password for the loader or the reader, set on the engine and in Fivetran."""
    from ..pipelines import endpoint as E

    row, api = require(db, platform, proj)
    data = dict(getattr(row, part) or {})
    if not data.get("role"):
        raise errors.NotFound("nothing to rotate")
    password = E.new_password()
    db.commit()
    backend = E.engine(platform)
    E._set_password(backend, data["role"], password)
    api.hide = api.hide + (password,)
    try:
        if part == "destination":
            api.update_destination(data["destination_id"], {"password": password})
        else:
            api.update_connection(data["connection_id"], {"config": {"password": password}})
    finally:
        # The new password is kept before the old one's sessions are ended: ending them on a lagging
        # replica may fail loudly (endpoint.ReplicaRevocationIncomplete), with the new one in force.
        row = db.get(StrataFivetran, proj.id)
        setattr(row, part, _store_password(db, platform, proj, data,
                                           f"fivetran-{'loader' if part == 'destination' else 'reader'}-password",
                                           password))
        db.commit()
        E.terminate(backend, data["role"])
    return db.get(StrataFivetran, proj.id)


# ---- status ------------------------------------------------------------------------------------------------

def _status(data: dict) -> dict:
    st = (data or {}).get("status") or {}
    return {"setup_state": str(st.get("setup_state") or "")[:40] or None,
            "sync_state": str(st.get("sync_state") or "")[:40] or None,
            "update_state": str(st.get("update_state") or "")[:40] or None,
            "succeeded_at": (data or {}).get("succeeded_at"), "failed_at": (data or {}).get("failed_at"),
            "paused": (data or {}).get("paused"), "sync_frequency": (data or {}).get("sync_frequency"),
            "seen_at": clock.now().isoformat()}


def refresh_status(db, platform, proj, *, force: bool = False) -> dict | None:
    """The source connection's status from Fivetran, at most once a minute per project."""
    row = db.get(StrataFivetran, proj.id)
    src = (row.source or {}) if row else {}
    if not src.get("connection_id"):
        return None
    hit = _status_cache.get(proj.id)
    if hit and not force and hit[0] > time.monotonic():
        return hit[1]
    _, api = load(db, platform, proj.id)
    db.commit()
    try:
        st = _status(api.connection(src["connection_id"]))
    except errors.ControlPlaneError as exc:
        st = {**(src.get("status") or {}), "error": exc.message[:200]}
    _status_cache[proj.id] = (time.monotonic() + STATUS_TTL_S, st)
    row = db.get(StrataFivetran, proj.id)
    row.source = {**(row.source or {}), "status": st}
    return st


def pipeline_sync_step(w, run, p, proj):
    """A Fivetran pipeline's run: ask Fivetran to sync, then wait until it reports the sync done."""
    from datetime import datetime

    from ...operations import Wait

    row, api = load(w.db, w.p, proj.id)
    if row is None or not (row.source or {}).get("connection_id"):
        raise errors.PermanentStepError("the project's Fivetran replication was removed", "not_found")
    conn_id = row.source["connection_id"]
    prog = dict(run.progress or {})
    f = dict(prog.get("fivetran") or {})
    if not f.get("forced_at"):
        api.sync(conn_id)
        f["forced_at"] = clock.now().isoformat()
        run.progress = {**prog, "fivetran": f}
        return Wait(15, "Fivetran is starting the sync")
    data = api.connection(conn_id)
    st = _status(data)
    f.update(sync_state=st["sync_state"], succeeded_at=st["succeeded_at"], failed_at=st["failed_at"])
    run.progress = {**prog, "fivetran": f}
    row.source = {**row.source, "status": st}
    forced = datetime.fromisoformat(f["forced_at"])

    def after(v):
        try:
            return v and datetime.fromisoformat(str(v).replace("Z", "+00:00")) >= forced
        except ValueError:
            return False

    if st["sync_state"] == "syncing":
        return Wait(30, "Fivetran is syncing")
    if after(st["failed_at"]) and not after(st["succeeded_at"]):
        raise errors.PermanentStepError("Fivetran reported the sync failed", "destination",
                                        next_step="Open the connection in Fivetran to see why, then sync again.")
    if after(st["succeeded_at"]):
        return {"fivetran": "synced"}
    if (clock.now() - forced).total_seconds() > SYNC_TIMEOUT_S:
        raise errors.PermanentStepError("Fivetran didn't finish the sync in 6 hours", "timeout")
    return Wait(30, "waiting for Fivetran to start syncing")
