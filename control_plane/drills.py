"""Recovery drills (HA-09): each scenario runs in an isolated sandbox built from this release,
injects the failure, measures against the targets, and is recorded for the region.

    python -m control_plane drill region_loss
    POST /v1/platform/drills {"scenario": "zone_loss"}

Restore drills are recorded here too, under the scenario `engine_restore`: the proof that the
engine's real backups restore. They don't run in a sandbox: a weekly CronJob in the region that
writes (deploy/aws/k8s/restore_drill.py, `deploy.sh restore-drill`) restores the newest base
backup and WAL from the object store into a throwaway CloudNativePG cluster, checks a canary table
written just before, and reports here (POST /v1/platform/restore-drills).
"""
from __future__ import annotations

import dataclasses
import tempfile
import time
import uuid
from pathlib import Path

from sqlalchemy import select

from . import clock
from .config import Settings
from .models import RecoveryTest

TARGETS = {
    "region_loss": {"failover_start_s": 300, "tier0_recovery_s": 60, "confirmed_writes_lost": 0,
                    "in_flight_completed_once": True, "old_writer_fenced": True},
    "zone_loss": {"workloads_recovered": "all", "endpoint_changed": False, "unaffected_tenants_changed": 0},
    "dependency_loss": {"behaviour_matches_published": True, "usage_events_lost": 0},
    "data_plane_independence": {"new_connections_served": True, "revocation_bound_s": 60,
                                "resume_within_allowance": True},
}
SCENARIOS = tuple(TARGETS)

# The restore drill (docs/runbooks/restore-drills.md): what a passing one shows, and how often.
ENGINE_RESTORE = "engine_restore"
RESTORE_TARGETS = {"canary_rows_match": True, "checksum_match": True, "fresh_canary_restored": True,
                   "rto_s": 3600}
RESTORE_EVERY_DAYS = 8  # a weekly drill, with a day's slack (CPRestoreDrillStale)


def _sandbox(base: Settings, d: Path, **overrides) -> Settings:
    values = dict(database_url=f"sqlite:///{d}/primary.db", data_dir=str(d / "data"), controller_interval=0,
                  mercury_admin_url="", admin_token=base.admin_token or "drill", replica_url="", standby=False,
                  directory_url="", sweep_every_s=0, meter_every_s=0, flush_interval_s=0,
                  # The sandbox's stores are new: it builds their schema itself, whatever the live
                  # deployment does (under Helm, migrations run as a hook and CP_AUTO_MIGRATE=0).
                  auto_migrate=True)
    return dataclasses.replace(base, **{**values, **overrides})


def _client(app):
    from fastapi.testclient import TestClient

    return TestClient(app)


def _signup(c, run) -> dict:
    r = c.post("/v1/signup", json={"email": f"drill-{uuid.uuid4().hex[:6]}@drill.example", "name": "Drill"})
    run()
    body = r.json()
    return {"h": {"Authorization": f"Bearer {body['token']}"}, "ws": body["workspace"]["id"],
            "tenant": body["tenant"]["id"]}


def _project(c, run, dev, name="drill") -> str:
    r = c.post("/v1/projects", json={"workspace_id": dev["ws"], "name": name}, headers=dev["h"])
    run()
    pid = r.json()["project"]["id"]
    c.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=dev["h"])
    return pid


def region_loss(base: Settings, d: Path) -> tuple[bool, dict, dict]:
    from sqlalchemy import create_engine

    from .app import create_app, default_adapters
    from .crypto import Vault
    from .db import Base
    from .tiers import TIER0

    s = _sandbox(base, d, directory_url=f"sqlite:///{d}/dir.db", recovery_region="recovery")
    adapters = default_adapters(s, Vault(s.master_key))
    a = create_app(dataclasses.replace(s, replica_url=f"sqlite:///{d}/replica.db"), adapters=adapters)
    b = create_app(dataclasses.replace(s, database_url=f"sqlite:///{d}/replica.db", standby=True), adapters=adapters,
                   gateway=a.state.platform.gateway)
    ca, cb = _client(a), _client(b)
    run_a, run_b = a.state.controller.run_until_idle, b.state.controller.run_until_idle
    dev = _signup(ca, run_a)
    pid = _project(ca, run_a, dev)
    inflight = ca.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev["h"]).json()["operation"]["id"]
    eng_a, eng_b = create_engine(f"sqlite:///{d}/primary.db"), create_engine(f"sqlite:///{d}/replica.db")
    confirmed = {}
    with eng_a.connect() as c:
        for t in TIER0:
            table = Base.metadata.tables[t]
            confirmed[t] = {tuple(r[col.name] for col in table.primary_key.columns) for r in c.execute(select(table)).mappings()}
    loss_detected = time.perf_counter()
    t0 = time.perf_counter()
    rep = cb.post("/v1/platform/failover:promote", json={"served_by": "recovery"},
                  headers={"Authorization": f"Bearer {s.admin_token}"}).json()
    recovered_s = time.perf_counter() - t0
    lost = 0
    with eng_b.connect() as c:
        for t in TIER0:
            table = Base.metadata.tables[t]
            have = {tuple(r[col.name] for col in table.primary_key.columns) for r in c.execute(select(table)).mappings()}
            lost += len(confirmed[t] - have)
    run_b()
    op = cb.get(f"/v1/operations/{inflight}", headers=dev["h"]).json()
    creates = [x for x in b.state.platform.registry.get("auth").calls if x[2] == "create"]
    fenced = ca.post(f"/v1/projects/{pid}:suspend", headers=dev["h"]).json().get("error", {}).get("code") == "fenced"
    measured = {"failover_start_s": round(t0 - loss_detected, 3), "tier0_recovery_s": round(recovered_s, 3),
                "confirmed_writes_lost": lost, "in_flight_completed_once": op["state"] == "succeeded" and len(creates) == 1,
                "old_writer_fenced": fenced, "epoch": rep.get("epoch")}
    t = TARGETS["region_loss"]
    passed = (measured["failover_start_s"] <= t["failover_start_s"] and measured["tier0_recovery_s"] <= t["tier0_recovery_s"]
              and lost == 0 and measured["in_flight_completed_once"] and fenced)
    eng_a.dispose()
    eng_b.dispose()
    return passed, measured, {"promotion": rep}


def zone_loss(base: Settings, d: Path) -> tuple[bool, dict, dict]:
    from .app import create_app
    from .models import Resource

    app = create_app(_sandbox(base, d))
    c, run, p = _client(app), app.state.controller.run_until_idle, app.state.platform
    devs = [_signup(c, run) for _ in range(4)]
    pids = [_project(c, run, dv, "z") for dv in devs]
    with p.sessions() as db:
        before = {r.id: (r.placement["zone"], r.outputs.get("host"), r.state_changed_at)
                  for r in db.scalars(select(Resource).where(Resource.current_cu > 0))}
    lost = sorted({z for z, _, _ in before.values()})[0]
    t0 = time.perf_counter()
    c.post("/v1/platform/failures", json={"type": "zone_lost", "region": base.region, "zone": lost},
           headers={"Authorization": f"Bearer {app.state.platform.settings.admin_token}"})
    critical_ok = all(c.get(f"/v1/projects/{pid}", headers=dv["h"]).status_code == 200 for dv, pid in zip(devs, pids))
    run()
    elapsed = time.perf_counter() - t0
    with p.sessions() as db:
        after = {r.id: r for r in db.scalars(select(Resource).where(Resource.id.in_(list(before))))}
        hit = [rid for rid, (z, _, _) in before.items() if z == lost]
        recovered = all(after[rid].state == "ready" and after[rid].placement["zone"] != lost for rid in hit)
        endpoint_changed = any(after[rid].outputs.get("host") != before[rid][1] for rid in before)
        untouched = sum(1 for rid, (z, _, changed) in before.items()
                        if z != lost and after[rid].state_changed_at != changed)
    measured = {"workloads_in_lost_zone": len(hit), "workloads_recovered": "all" if recovered else "some",
                "endpoint_changed": endpoint_changed, "unaffected_tenants_changed": untouched,
                "critical_api_available": critical_ok, "recovery_s": round(elapsed, 3)}
    return recovered and not endpoint_changed and untouched == 0 and critical_ok, measured, {"zone": lost}


def dependency_loss(base: Settings, d: Path) -> tuple[bool, dict, dict]:
    from sqlalchemy import func

    from .api.phase1 import set_impairment
    from .app import create_app
    from .models import UsageEvent, UsageOutbox

    app = create_app(_sandbox(base, d))
    c, run, p = _client(app), app.state.controller.run_until_idle, app.state.platform
    dev = _signup(c, run)
    pid = _project(c, run, dev)
    checks = {}
    set_impairment(p, "identity", True)
    checks["identity"] = (c.get(f"/v1/projects/{pid}", headers=dev["h"]).status_code == 200
                          and c.post(f"/v1/projects/{pid}:suspend", headers=dev["h"]).status_code == 503)
    set_impairment(p, "identity", False)
    set_impairment(p, "secrets", True)
    ep = c.get(f"/v1/projects/{pid}/resources", params={"kind": "endpoint"}, headers=dev["h"]).json()["items"][0]["id"]
    checks["secrets"] = (c.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev["h"]).status_code == 503
                         and c.get(f"/v1/projects/{pid}", headers=dev["h"]).status_code == 200)
    set_impairment(p, "secrets", False)
    set_impairment(p, "metering", True)
    clock.advance(300)
    run()
    with p.sessions() as db:
        held = list(db.scalars(select(UsageOutbox.event_id)))
    set_impairment(p, "metering", False)
    run()
    run()
    with p.sessions() as db:
        recorded = db.scalar(select(func.count()).select_from(UsageEvent).where(UsageEvent.event_id.in_(held)))
    checks["metering"] = bool(held) and recorded == len(held)
    set_impairment(p, "engine", True, "mercury")
    r = c.post(f"/v1/projects/{pid}/resources", headers=dev["h"], json={
        "service": "mercury", "kind": "branch", "name": "drill",
        "parent_id": c.get(f"/v1/projects/{pid}/resources", params={"kind": "database"}, headers=dev["h"]).json()["items"][0]["id"]})
    run(5)
    waiting = c.get(f"/v1/operations/{r.json()['operation']['id']}", headers=dev["h"]).json()["state"] in ("accepted", "running")
    set_impairment(p, "engine", False, "mercury")
    clock.advance(120)
    run()
    checks["engine"] = waiting and c.get(f"/v1/operations/{r.json()['operation']['id']}", headers=dev["h"]).json()["state"] == "succeeded"
    measured = {"behaviour_matches_published": all(checks.values()), "usage_events_lost": len(held) - recorded}
    return all(checks.values()) and recorded == len(held), measured, {"checks": checks}


def data_plane_independence(base: Settings, d: Path) -> tuple[bool, dict, dict]:
    from . import errors
    from .app import create_app
    from .gateway import REVOCATION_BOUND_S

    app = create_app(_sandbox(base, d))
    c, run, p = _client(app), app.state.controller.run_until_idle, app.state.platform
    dev = _signup(c, run)
    pid = _project(c, run, dev)
    eps = c.get(f"/v1/projects/{pid}/resources", params={"kind": "endpoint"}, headers=dev["h"]).json()["items"]
    ep = eps[0]["id"]
    cr = c.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev["h"]).json()
    run()
    gw = p.gateway
    session = gw.connect(ep, cr["user"], cr["password"])["session_id"]
    c.post(f"/v1/projects/{pid}/resources/{ep}:rotate-credentials", headers=dev["h"])
    run()
    new = c.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev["h"]).json()
    c.post(f"/v1/projects/{pid}/resources/{ep}:suspend", headers=dev["h"])
    run()
    gw.reachable = False  # the control plane is gone from here on
    t0 = clock.now()
    cut = session in gw.enforce()
    revocation_s = (clock.now() - t0).total_seconds()
    try:
        resumed = gw.connect(ep, new["user"], new["password"])["status"] == "ready"
    except errors.ControlPlaneError:
        resumed = False
    served = all(gw.connect(ep, new["user"], new["password"])["status"] == "ready" for _ in range(3))
    measured = {"new_connections_served": served, "revocation_bound_s": revocation_s if cut else None,
                "resume_within_allowance": resumed}
    return served and cut and revocation_s <= REVOCATION_BOUND_S and resumed, measured, {}


RUNNERS = {"region_loss": region_loss, "zone_loss": zone_loss, "dependency_loss": dependency_loss,
           "data_plane_independence": data_plane_independence}


# Each drill runs in its own process. Drills move the clock (idle windows, outboxes, retries) and
# build whole control planes; in the live process that would shift the clock every request sees.
ISOLATE = True
DRILL_TIMEOUT_S = 600


def _child(scenario: str, settings: Settings, tmp: str, conn) -> None:
    try:
        conn.send(RUNNERS[scenario](settings, Path(tmp)))
    except BaseException as exc:  # noqa: BLE001 - reported to the parent as a failed drill
        conn.send((False, {}, {"error": f"{exc.__class__.__name__}: {exc}"}))
    finally:
        conn.close()


def _run(scenario: str, settings: Settings, tmp: str) -> tuple[bool, dict, dict]:
    if not ISOLATE:
        return RUNNERS[scenario](settings, Path(tmp))
    import multiprocessing as mp

    ctx = mp.get_context("spawn")  # a fresh interpreter: nothing shared with the live process
    parent, child = ctx.Pipe(duplex=False)
    proc = ctx.Process(target=_child, args=(scenario, settings, tmp, child), name=f"drill-{scenario}", daemon=True)
    proc.start()
    child.close()
    try:
        if not parent.poll(DRILL_TIMEOUT_S):
            proc.kill()
            return False, {}, {"error": f"the drill did not finish within {DRILL_TIMEOUT_S} s"}
        return parent.recv()
    except EOFError:
        return False, {}, {"error": f"the drill process exited ({proc.exitcode}) without a result"}
    finally:
        proc.join(10)
        parent.close()


def run_drill(platform, scenario: str) -> RecoveryTest:
    if scenario not in RUNNERS:
        from . import errors

        raise errors.InvalidRequest(f"unknown scenario {scenario}", next_step=f"One of {list(SCENARIOS)}.")
    started = clock.now()
    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix=f"drill-{scenario}-") as tmp:
        try:
            passed, measured, details = _run(scenario, platform.settings, tmp)
        except Exception as exc:  # a drill that crashes fails, with the reason recorded
            passed, measured, details = False, {}, {"error": f"{exc.__class__.__name__}: {exc}"}
    rec = RecoveryTest(region=platform.settings.region, scenario=scenario, started_at=started,
                       duration_s=round(time.perf_counter() - t0, 3), passed=passed, targets=TARGETS[scenario],
                       measured=measured, details={**details, "sandbox": "isolated stores built from this release"})
    with platform.sessions() as db:
        db.add(rec)
        db.commit()
    return rec


def record_restore(platform, passed: bool, rto_s: float, measured: dict, details: dict) -> RecoveryTest:
    """A restore drill's result, as the drill job reported it. Kept apart from the HA-09 scenarios:
    it never counts toward launch readiness, and has its own alert (CPRestoreDrillStale)."""
    from datetime import timedelta

    started = clock.now() - timedelta(seconds=max(0.0, float(rto_s)))
    rec = RecoveryTest(region=platform.settings.region, scenario=ENGINE_RESTORE, started_at=started,
                       duration_s=round(float(rto_s), 3), passed=bool(passed), targets=RESTORE_TARGETS,
                       measured=measured, details=details)
    with platform.sessions() as db:
        db.add(rec)
        db.commit()
        db.refresh(rec)
        db.expunge(rec)
    return rec


ISOLATION_KEEP_DAYS = 3  # isolation canary runs kept (every 5 minutes); the newest is always kept


def record_isolation_canary(platform, body: dict) -> RecoveryTest:
    """A tenant isolation canary run (control_plane/isolation_canary.py), recorded beside the drills
    under its own scenario. Never part of HA-09's record. Each row carries the running count of
    breaches (`breaches_total`), so cp_isolation_canary_breaches_total never goes down when old
    runs are pruned."""
    from datetime import timedelta

    from sqlalchemy import delete

    from .isolation_canary import SCENARIO

    region = platform.settings.region
    dur = max(0.0, float(body.get("duration_s") or 0.0))
    probes = {f"{p['direction']} {p['probe']}": [p["surface"], p["outcome"]] for p in body.get("probes") or []}
    controls = {f"{c['tenant']} {c['surface']}": bool(c["ok"]) for c in body.get("positive_controls") or []}
    breaches = list(body.get("breaches") or [])
    with platform.sessions() as db:
        prev = db.scalars(select(RecoveryTest).where(RecoveryTest.region == region, RecoveryTest.scenario == SCENARIO)
                          .order_by(RecoveryTest.started_at.desc())).first()
        total = int(((prev.details or {}).get("breaches_total") or 0) if prev else 0) + len(breaches)
        now = clock.now()
        # started_at is when the run reported (it finished then): the newest run is the newest row.
        rec = RecoveryTest(region=region, scenario=SCENARIO, started_at=now,
                           duration_s=round(dur, 3), passed=bool(body.get("passed")) and not breaches, targets={},
                           measured={"probes": probes, "positive_controls": controls,
                                     "engine": bool(body.get("engine", True))},
                           details={"breaches": breaches[:50], "breaches_total": total})
        db.add(rec)
        db.flush()
        db.execute(delete(RecoveryTest).where(RecoveryTest.region == region, RecoveryTest.scenario == SCENARIO,
                                              RecoveryTest.started_at < now - timedelta(days=ISOLATION_KEEP_DAYS),
                                              RecoveryTest.id != rec.id)
                   .execution_options(synchronize_session=False))
        db.commit()
        db.refresh(rec)
        db.expunge(rec)
    return rec


def restore_record(db, region: str) -> dict:
    """The newest restore drill, and the newest that passed (`restore_drill` in the record)."""
    now = clock.now()
    q = select(RecoveryTest).where(RecoveryTest.region == region, RecoveryTest.scenario == ENGINE_RESTORE)
    last = db.scalars(q.order_by(RecoveryTest.started_at.desc())).first()
    ok = db.scalars(q.where(RecoveryTest.passed.is_(True)).order_by(RecoveryTest.started_at.desc())).first()
    return {"last_run": last.started_at.isoformat() if last else None,
            "last_run_passed": bool(last and last.passed),
            "last_pass": ok.started_at.isoformat() if ok else None,
            "rto_s": ok.duration_s if ok else None,
            "current": bool(ok and (now - clock.as_utc(ok.started_at)).total_seconds()
                            <= RESTORE_EVERY_DAYS * 86400)}


def record(db, region: str) -> dict:
    """HA-09: a passing test per scenario before launch, and a quarterly record afterwards. The
    restore drill is reported beside it (`restore_drill`), never as one of the scenarios."""
    now = clock.now()
    out = {}
    for s in SCENARIOS:
        last = db.scalars(select(RecoveryTest).where(RecoveryTest.region == region, RecoveryTest.scenario == s,
                                                     RecoveryTest.passed.is_(True))
                          .order_by(RecoveryTest.started_at.desc())).first()
        out[s] = {"last_pass": last.started_at.isoformat() if last else None,
                  "current": bool(last and (now - last.started_at).days <= 92)}
    return {"region": region, "scenarios": out, "launch_ready": all(v["current"] for v in out.values()),
            "restore_drill": restore_record(db, region)}
