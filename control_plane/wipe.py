"""Delete every project in a non-production deployment: `python -m control_plane wipe-projects`.

For staging full of test data. Accounts and organizations stay; every project goes, with its
databases, branches, endpoints, analytics sessions, files and backups. Run by an operator inside an
API pod of the region that writes (deploy/aws/deploy.sh wipe-projects does that, after a typed
confirmation).

Nothing here takes a shortcut around the normal teardown:
  - each live project gets the ordinary `project.delete` operation, submitted as the platform
    operator through the API's own path (api.projects.start_project_delete), and the controller
    runs it like any other: every resource is torn down by its adapter, then the project is
    finalized (keys retired, Strata files, dashboards, assistant, GitHub and Teradata rows purged);
  - an operation already running on a project is waited for, or cancelled where the API's cancel
    allows it (api.projects.cancel_op);
  - the projects' backups are then deleted now instead of after the plan's retention, the way the
    retention sweep deletes them (controller.delete_backup): the encrypted file is removed and the
    row is kept, marked deleted. Backups on legal hold are kept unless --include-legal-hold;
  - finally the engine is checked for databases and roles that belong to deleted projects (left by
    a teardown that was interrupted, for example) and only those are dropped. Nothing whose name
    belongs to a live resource, or to no resource at all, is touched.

It refuses unless CP_ENVIRONMENT names a non-production environment, refuses outright for
production (no flag overrides that), and refuses on a standby. Running it again is safe: there is
less to do each time, and nothing once everything is gone.

Engine-level archives (CloudNativePG base backups and WAL in S3) are outside the control plane:
they still hold the old data until they age out under the engine cluster's retention policy.
deploy.sh prints when; `deploy.sh wipe-projects --purge-engine-backups` removes them (deploy/aws/engine_purge.py).
"""
from __future__ import annotations

import time
import uuid
from pathlib import Path
from typing import Callable

from sqlalchemy import func, select

from . import clock, errors
from .authz import Ctx, audit
from .models import Backup, Operation, Project, Resource, Tenant

PRODUCTION = {"production", "prod", "prd", "live"}
NON_PRODUCTION = {"staging", "stage", "rehearsal", "development", "dev", "test", "testing", "ci", "local",
                  "sandbox", "demo"}
IN_FLIGHT = ("accepted", "running", "awaiting_approval")
DONE = ("succeeded", "failed", "cancelled")


class Refused(Exception):
    pass


def check_environment(settings) -> str:
    env = (settings.environment or "").strip().lower()
    if env in PRODUCTION or "prod" in env:
        raise Refused(f"refusing: CP_ENVIRONMENT is {settings.environment!r}. wipe-projects never runs in "
                      "production, and no option changes that.")
    if env not in NON_PRODUCTION:
        raise Refused(f"refusing: CP_ENVIRONMENT is {settings.environment or 'not set'!r}; wipe-projects runs only "
                      f"where it names a non-production environment ({', '.join(sorted(NON_PRODUCTION))}).")
    if settings.standby:
        raise Refused("refusing: this is the standby control plane; run it in the region that writes.")
    return env


def operator_ctx(run_id: str) -> Ctx:
    return Ctx(principal_id="platform:admin", kind="platform", tenant_id=None, client="wipe-projects",
               correlation_id=run_id)


def _size(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


# ---- what there is ------------------------------------------------------------------------------

def _mercury(platform):
    try:
        return platform.registry.get("mercury")
    except errors.ControlPlaneError:
        return None


def engine_leftovers(platform, db) -> dict:
    """Databases, roles and sealed copies on the engine that belong to deleted projects. Names are
    derived from the deleted projects' own resource records; a name that also belongs to a live
    resource is never included. Also counts branch-like databases that match no resource at all,
    which are reported and left alone."""
    from .adapters.mercury import db_name, ep_role, owner_role

    out = {"databases": [], "roles": [], "sealed": [], "unrecognised_databases": [], "engine": "none"}
    m = _mercury(platform)
    if m is None:
        return out
    out["engine"] = "postgres" if m.real else "simulated"
    gone = select(Project.id).where(Project.deleted_at.is_not(None))
    rows = list(db.execute(select(Resource.id, Resource.kind, Resource.deleted_at, Resource.project_id)
                           .where(Resource.service == "mercury",
                                  (Resource.project_id.in_(gone)) | (Resource.deleted_at.is_(None)))))
    names = {"branch": db_name, "database": owner_role, "endpoint": ep_role}
    live, dead = set(), {"branch": set(), "database": set(), "endpoint": set()}
    dead_branch_ids = []
    known = set()
    for rid, kind, deleted_at, _pid in rows:
        if kind not in names:
            continue
        name = names[kind](rid)
        known.add(name)
        if deleted_at is None:
            live.add(name)
        else:
            dead[kind].add(name)
            if kind == "branch":
                dead_branch_ids.append(rid)
    # Every branch database there has ever been, deleted projects' or not, so a database that
    # matches no record at all can be told apart.
    known |= {db_name(rid) for rid in db.scalars(select(Resource.id).where(Resource.service == "mercury",
                                                                           Resource.kind == "branch"))}
    for name in m.backend.list_databases("b_"):
        if name in dead["branch"] and name not in live:
            out["databases"].append(name)
        elif name not in known:
            out["unrecognised_databases"].append(name)
    owners, eps = dead["database"] - live, dead["endpoint"] - live
    for role in sorted(m.backend.roles_with_prefix("o_")):
        # The owner role itself, or one derived from it (`<owner>_anon`), which goes with it.
        # Resource IDs are hex after their prefix, so the owner is the name up to its second "_".
        if role not in live and "_".join(role.split("_")[:2]) in owners:
            out["roles"].append(role)
    out["roles"] += [r for r in sorted(m.backend.roles_with_prefix("e_")) if r in eps]
    sealed_dir = m.backup_dir.parent / "sealed"
    out["sealed"] = [str(sealed_dir / f"{rid}.enc") for rid in dead_branch_ids
                     if (sealed_dir / f"{rid}.enc").exists()]
    return out


def inventory(platform, include_legal_hold: bool = False) -> dict:
    with platform.sessions() as db:
        tenants = {t.id: t for t in db.scalars(select(Tenant))}
        projects = list(db.scalars(select(Project).where(Project.deleted_at.is_(None))
                                   .order_by(Project.tenant_id, Project.created_at)))
        branches = dict(db.execute(select(Resource.project_id, func.count()).where(
            Resource.service == "mercury", Resource.kind == "branch", Resource.deleted_at.is_(None))
            .group_by(Resource.project_id)).all())
        backups: dict[str, list[Backup]] = {}
        gone = set(db.scalars(select(Project.id).where(Project.deleted_at.is_not(None))))
        for b in db.scalars(select(Backup).where(Backup.deleted_at.is_(None))):
            backups.setdefault(b.project_id, []).append(b)
        orgs: dict[str, dict] = {}

        def org(tid):
            t = tenants.get(tid)
            return orgs.setdefault(tid, {"id": tid, "slug": t.slug if t else "?", "name": t.name if t else "?",
                                         "projects": [], "earlier": {"projects": 0, "backups": 0, "bytes": 0,
                                                                     "legal_hold": 0}})
        for p in projects:
            bs = backups.get(p.id, [])
            org(p.tenant_id)["projects"].append({
                "id": p.id, "name": p.name, "state": p.state, "branches": branches.get(p.id, 0),
                "backups": len(bs), "backup_bytes": sum(b.size_bytes or 0 for b in bs),
                "legal_hold": sum(1 for b in bs if b.legal_hold)})
        for pid in sorted(gone & set(backups)):
            bs = backups[pid]
            e = org(bs[0].tenant_id)["earlier"]
            e["projects"] += 1
            e["backups"] += len(bs)
            e["bytes"] += sum(b.size_bytes or 0 for b in bs)
            e["legal_hold"] += sum(1 for b in bs if b.legal_hold)
        left = engine_leftovers(platform, db)
    allp = [p for o in orgs.values() for p in o["projects"]]
    totals = {
        "organizations": len(orgs), "organizations_kept": len(tenants), "projects": len(allp),
        "branches": sum(p["branches"] for p in allp),
        "backups": sum(p["backups"] for p in allp) + sum(o["earlier"]["backups"] for o in orgs.values()),
        "backup_bytes": sum(p["backup_bytes"] for p in allp) + sum(o["earlier"]["bytes"] for o in orgs.values()),
        "legal_hold": sum(p["legal_hold"] for p in allp) + sum(o["earlier"]["legal_hold"] for o in orgs.values()),
        "leftover_databases": len(left["databases"]), "leftover_roles": len(left["roles"]),
        "leftover_sealed": len(left["sealed"]),
    }
    return {"organizations": list(orgs.values()), "totals": totals, "leftovers": left,
            "include_legal_hold": include_legal_hold}


def print_inventory(inv: dict, out: Callable[[str], None] = print) -> None:
    for o in inv["organizations"]:
        out(f"organization {o['slug']} ({o['id']}): {len(o['projects'])} project(s)")
        for p in o["projects"]:
            hold = f", {p['legal_hold']} on legal hold" if p["legal_hold"] else ""
            out(f"  {p['id']}  {p['name']:<24} {p['state']:<10} branches {p['branches']:<3} "
                f"backups {p['backups']} ({_size(p['backup_bytes'])}{hold})")
        e = o["earlier"]
        if e["backups"]:
            hold = f", {e['legal_hold']} on legal hold" if e["legal_hold"] else ""
            out(f"  backups kept from {e['projects']} project(s) deleted earlier: {e['backups']} "
                f"({_size(e['bytes'])}{hold})")
    t, left = inv["totals"], inv["leftovers"]
    out("")
    out(f"totals: {t['projects']} project(s) in {t['organizations']} organization(s), {t['branches']} branch(es), "
        f"{t['backups']} backup(s) ({_size(t['backup_bytes'])})")
    if t["legal_hold"]:
        out(f"        {t['legal_hold']} backup(s) on legal hold: "
            + ("deleted too (--include-legal-hold)" if inv["include_legal_hold"] else "kept (--include-legal-hold deletes them)"))
    if left["databases"] or left["roles"] or left["sealed"]:
        out(f"engine: left over from deleted projects: {len(left['databases'])} database(s), "
            f"{len(left['roles'])} role(s), {len(left['sealed'])} sealed copy file(s)")
    if left["unrecognised_databases"]:
        out(f"engine: {len(left['unrecognised_databases'])} branch-like database(s) match no project; "
            f"they are left alone: {', '.join(left['unrecognised_databases'][:10])}")
    out(f"kept: all accounts and {t['organizations_kept']} organization(s)")


# ---- deleting -----------------------------------------------------------------------------------

def _delete_projects(platform, ctx: Ctx, *, timeout_s: float, poll_s: float, window: int,
                     drive: Callable[[], None] | None, out) -> dict:
    from .api.projects import cancel_op, start_project_delete

    with platform.sessions() as db:
        pending = list(db.scalars(select(Project.id).where(Project.deleted_at.is_(None))
                                  .order_by(Project.tenant_id, Project.created_at)))
    inflight: dict[str, str] = {}  # project -> its project.delete operation
    deleted, failed, waiting = [], [], {}
    cancelled: set[str] = set()
    deadline = time.monotonic() + timeout_s
    total = len(pending)
    while pending or inflight:
        with platform.sessions() as db:
            full: set[str] = set()  # tenants at their concurrent-operations limit this round
            for pid in list(pending):
                if len(inflight) >= window:
                    break
                proj = db.get(Project, pid)
                if proj is None or proj.deleted_at is not None:
                    pending.remove(pid)
                    deleted.append(pid)
                    continue
                if proj.tenant_id in full:
                    continue
                busy = list(db.scalars(select(Operation).where(Operation.project_id == pid,
                                                               Operation.state.in_(IN_FLIGHT))))
                running_delete = next((o for o in busy if o.type == "project.delete"
                                       and o.state != "awaiting_approval"), None)
                if running_delete is not None:  # someone (or an earlier run) already started it
                    inflight[pid] = running_delete.id
                    pending.remove(pid)
                    continue
                others = [o for o in busy if o.id not in cancelled]
                for o in others:
                    was = o.state
                    try:
                        cancel_op(db, ctx, o)
                        db.commit()
                        cancelled.add(o.id)
                        done = "cancelled" if o.state == "cancelled" else "asked to cancel"
                        out(f"  {pid}: {done} {o.type} {o.id} (it was {was}) so the project can be deleted")
                    except errors.ControlPlaneError:
                        db.rollback()  # its current step can't be cancelled: wait for it to finish
                if busy:
                    waiting[pid] = ", ".join(f"{o.type} {o.id} ({o.state})" for o in busy)
                    continue
                try:
                    resp = start_project_delete(db, ctx, platform, proj)
                except errors.QuotaExceeded:
                    db.rollback()
                    full.add(proj.tenant_id)
                    continue
                except errors.ControlPlaneError as exc:  # e.g. "project is suspending": wait
                    db.rollback()
                    waiting[pid] = exc.message
                    continue
                inflight[pid] = resp.headers["Operation-Id"]
                pending.remove(pid)
                waiting.pop(pid, None)
            for pid, op_id in list(inflight.items()):
                op = db.get(Operation, op_id)
                db.refresh(op)
                if op.state not in DONE:
                    continue
                del inflight[pid]
                proj = db.get(Project, pid)
                db.refresh(proj)
                if op.state == "succeeded" and proj.deleted_at is not None:
                    deleted.append(pid)
                    out(f"  deleted {pid} {proj.name} ({len(deleted)}/{total})")
                else:
                    failed.append({"project_id": pid, "name": proj.name, "operation_id": op.id,
                                   "state": op.state, "reason": op.failure_reason})
                    out(f"  FAILED  {pid} {proj.name}: {op.id} {op.state}: {op.failure_reason}")
        if not (pending or inflight):
            break
        if time.monotonic() > deadline:
            break
        if drive is not None:
            drive()
        else:
            time.sleep(poll_s)
    stuck = [{"project_id": pid, "waiting_for": waiting.get(pid, "its turn (timed out)")} for pid in pending]
    stuck += [{"project_id": pid, "operation_id": op, "waiting_for": "project.delete still running"}
              for pid, op in inflight.items()]
    return {"deleted": deleted, "failed": failed, "stuck": stuck}


def _delete_backups(platform, include_legal_hold: bool) -> dict:
    """Backups of every deleted project (this run's, and earlier deletions still within their
    retention): removed now, as the retention sweep removes them."""
    from .controller import delete_backup

    out = {"deleted": 0, "bytes": 0, "kept_legal_hold": []}
    now = clock.now()
    with platform.sessions() as db:
        gone = select(Project.id).where(Project.deleted_at.is_not(None))
        for b in db.scalars(select(Backup).where(Backup.deleted_at.is_(None), Backup.project_id.in_(gone))):
            if b.legal_hold and not include_legal_hold:
                out["kept_legal_hold"].append({"backup_id": b.id, "project_id": b.project_id,
                                               "tenant_id": b.tenant_id})
                continue
            delete_backup(b, now)
            out["deleted"] += 1
            out["bytes"] += b.size_bytes or 0
        db.commit()
    return out


def _sweep_engine(platform) -> dict:
    m = _mercury(platform)
    with platform.sessions() as db:
        left = engine_leftovers(platform, db)
    dropped = {"databases": [], "roles": [], "sealed": [], "errors": []}
    if m is None:
        return {**dropped, "unrecognised_databases": []}
    for name in left["databases"]:
        try:
            m.backend.drop_database(name)
            dropped["databases"].append(name)
        except Exception as exc:  # noqa: BLE001 - report it and go on
            dropped["errors"].append(f"database {name}: {exc}")
    # Derived roles (o_x_anon) before their owner role (o_x), which can't go while others depend on it.
    for role in sorted(left["roles"], key=len, reverse=True):
        try:
            m.backend.drop_role(role)
            dropped["roles"].append(role)
        except Exception as exc:  # noqa: BLE001
            dropped["errors"].append(f"role {role}: {exc}")
    for path in left["sealed"]:
        Path(path).unlink(missing_ok=True)
        dropped["sealed"].append(path)
    return {**dropped, "unrecognised_databases": left["unrecognised_databases"]}


def wipe(platform, *, yes: bool = False, include_legal_hold: bool = False, timeout_s: float = 1800,
         poll_s: float = 2.0, window: int = 20, drive: Callable[[], None] | None = None,
         out: Callable[[str], None] = print) -> dict:
    """Dry run unless `yes`. Returns a summary; `ok` is False when anything is left to do."""
    env = check_environment(platform.settings)
    inv = inventory(platform, include_legal_hold)
    out(f"wipe-projects in {env} ({platform.settings.region}){'' if yes else ': DRY RUN, nothing is changed'}")
    out("")
    print_inventory(inv, out)
    if not yes:
        out("")
        out("dry run: nothing was changed. Run with --yes to delete all of the above.")
        return {"dry_run": True, "inventory": inv, "ok": True}

    run_id = "wipe_" + uuid.uuid4().hex[:16]
    ctx = operator_ctx(run_id)
    t = inv["totals"]
    with platform.sessions() as db:
        audit(db, ctx, "platform.wipe_projects.started", result="started", environment=env, run_id=run_id,
              projects=t["projects"], organizations=t["organizations"], backups=t["backups"],
              include_legal_hold=include_legal_hold)
        for o in inv["organizations"]:  # each organization's own audit log shows it too
            audit(db, ctx, "platform.wipe_projects", tenant_id=o["id"], result="started", run_id=run_id,
                  projects=[p["id"] for p in o["projects"]])
        db.commit()

    out("")
    out(f"deleting {t['projects']} project(s) with the normal project.delete operation (run {run_id})")
    res = _delete_projects(platform, ctx, timeout_s=timeout_s, poll_s=poll_s, window=window, drive=drive, out=out)
    out(f"deleting the backups of deleted projects{' (legal holds too)' if include_legal_hold else ''}")
    bk = _delete_backups(platform, include_legal_hold)
    out("checking the engine for databases and roles of deleted projects")
    sweep = _sweep_engine(platform)

    with platform.sessions() as db:
        live = list(db.scalars(select(Project).where(Project.deleted_at.is_(None))))
    after = inventory(platform, include_legal_hold)
    ok = not live and not res["failed"] and not sweep["errors"] and not after["leftovers"]["databases"]
    summary = {"run_id": run_id, "environment": env, "projects_deleted": len(res["deleted"]),
               "failed": res["failed"], "stuck": res["stuck"], "live_projects_left": [p.id for p in live],
               "backups_deleted": bk["deleted"], "backup_bytes_deleted": bk["bytes"],
               "backups_kept_legal_hold": bk["kept_legal_hold"], "engine_dropped": sweep, "ok": ok}
    with platform.sessions() as db:
        audit(db, ctx, "platform.wipe_projects.finished", result="ok" if ok else "incomplete", run_id=run_id,
              environment=env, projects_deleted=len(res["deleted"]), failed=len(res["failed"]),
              stuck=len(res["stuck"]), backups_deleted=bk["deleted"],
              backups_kept_legal_hold=len(bk["kept_legal_hold"]),
              engine_databases_dropped=len(sweep["databases"]), engine_roles_dropped=len(sweep["roles"]))
        db.commit()

    out("")
    out("summary")
    out(f"  projects deleted:      {len(res['deleted'])}")
    out(f"  backups deleted:       {bk['deleted']} ({_size(bk['bytes'])})")
    if bk["kept_legal_hold"]:
        out(f"  kept on legal hold:    {len(bk['kept_legal_hold'])} backup(s): "
            + ", ".join(f"{b['backup_id']} (project {b['project_id']})" for b in bk["kept_legal_hold"]))
    out(f"  engine leftovers dropped: {len(sweep['databases'])} database(s), {len(sweep['roles'])} role(s), "
        f"{len(sweep['sealed'])} sealed copy file(s)")
    for e in sweep["errors"]:
        out(f"  engine: could not drop {e}")
    if sweep["unrecognised_databases"]:
        out(f"  left alone: {len(sweep['unrecognised_databases'])} database(s) that match no project")
    for f in res["failed"]:
        out(f"  FAILED: {f['project_id']} ({f['name']}): operation {f['operation_id']} {f['state']}: {f['reason']}")
        out(f"          retry it: deploy/aws/deploy.sh retry-operation {f['operation_id']}  (or run wipe-projects again)")
    for s in res["stuck"]:
        out(f"  NOT DONE (timed out): {s['project_id']}: waiting for {s['waiting_for']}"
            + (f" (operation {s['operation_id']})" if s.get("operation_id") else ""))
    out(f"  live projects left:    {len(live)}")
    out(f"  accounts and organizations: kept ({after['totals']['organizations_kept']} organization(s))")
    out("  done: nothing is left to delete." if ok else
        "  NOT finished: see above; running wipe-projects again is safe and picks up where this stopped.")
    return summary


def main(argv: list[str], settings) -> None:
    import argparse
    import dataclasses

    ap = argparse.ArgumentParser(prog="python -m control_plane wipe-projects",
                                 description="Delete every project (non-production only). Dry run unless --yes.")
    ap.add_argument("--dry-run", action="store_true", help="show what would be deleted (the default without --yes)")
    ap.add_argument("--yes", action="store_true", help="delete")
    ap.add_argument("--include-legal-hold", action="store_true", help="delete backups on legal hold too")
    ap.add_argument("--timeout", type=float, default=1800, help="seconds to wait for the deletions (default 1800)")
    ap.add_argument("--drive", action="store_true",
                    help="run controller passes in this process (local development, where no controller runs)")
    a = ap.parse_args(argv)
    try:
        check_environment(settings)
    except Refused as exc:
        raise SystemExit(str(exc)) from None
    from . import create_app

    app = create_app(dataclasses.replace(settings, controller_interval=0))
    try:
        drive = (lambda: app.state.controller.run_until_idle(50)) if a.drive else None
        summary = wipe(app.state.platform, yes=a.yes and not a.dry_run, include_legal_hold=a.include_legal_hold,
                       timeout_s=a.timeout, drive=drive, out=lambda line: print(line, flush=True))
    except Refused as exc:
        raise SystemExit(str(exc)) from None
    finally:
        app.state.close()
    raise SystemExit(0 if summary["ok"] else 1)
