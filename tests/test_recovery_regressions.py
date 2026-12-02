"""Regional recovery, gateway and Teradata regressions: one test per bug, named for what went wrong.

Tier 1/2 shipping (deletions, rows that commit late, batches of rows sharing one watermark), the
gateway handing its offline resumes back, a directory move left pending at promotion, a Teradata
start overtaken by a stop, one long Teradata value dropping the rest of a result, and
`seed-recovery --if-empty` with Tier 0 rows but no tenant.
"""
from datetime import datetime, timezone

import pytest
from sqlalchemy import delete, select

from control_plane import clock
from tests.conftest import ADMIN, auth
from tests.test_regional_recovery import PG, Pair, _rows, pair  # noqa: F401
from tests.test_strata import account, org, project, sapp, sc  # noqa: F401
from tests.test_strata import run as strata_run
from tests.test_strata_ec_teradata import fake  # noqa: F401
from tests.test_strata_teradata_cloud import cloud, connect_cloud, td  # noqa: F401


# ---- Tier 1/2 shipping -------------------------------------------------------------------------------------

def _secret(db, platform, tenant):
    from control_plane.crypto import put_secret, secret_ref
    sec = put_secret(db, platform.vault, tenant_id=tenant, project_id=None, region="us-east-1",
                     name="td", value="pw")
    return secret_ref(sec)


def _td_connection(pair, dev, pid):
    from control_plane.models import StrataTeradataConnection

    p = pair.a.state.platform
    with p.sessions() as db:
        ref = _secret(db, p, dev.tenant_id)
        db.add(StrataTeradataConnection(project_id=pid, tenant_id=dev.tenant_id, host="td.example.com",
                                        username="u", secret_ref=ref))
        db.commit()


def test_a_tier1_row_deleted_on_the_writer_is_deleted_on_the_standby(pair):
    """A Teradata connection removed (strata/teradata.remove: hard delete) must not come back
    after a failover/switchover: Tier 1 loses at most 60 s of changes, not a deletion forever."""
    from control_plane.strata import teradata as TD

    dev = pair.signup()
    pid, _ = dev.create_project("p", run=pair.run_a)
    p = pair.a.state.platform
    _td_connection(pair, dev, pid)
    pair.run_a()
    assert (pid,) in _rows(pair.url["replica"], ["strata_teradata_connections"])["strata_teradata_connections"]
    with p.sessions() as db:
        assert TD.remove(db, pid)
        db.commit()
    clock.advance(61)
    pair.run_a()
    for _ in range(3):
        p.replicator.ship(p.sessions, (1, 2))
    assert (pid,) not in _rows(pair.url["primary"], ["strata_teradata_connections"])["strata_teradata_connections"]
    left = _rows(pair.url["replica"], ["strata_teradata_connections"])["strata_teradata_connections"]
    assert (pid,) not in left, "deleted on the writer, still on the standby after shipping"


def test_a_bulk_delete_of_tier1_rows_reaches_the_standby_but_a_row_made_again_stays(pair):
    """A DELETE statement (not one object at a time) is shipped too; a row deleted and then made again
    under the same key before shipping stays on the standby (the writer's current rows decide)."""
    from control_plane.models import StrataTeradataConnection, Template

    dev = pair.signup()
    pid, _ = dev.create_project("p", run=pair.run_a)
    p = pair.a.state.platform
    _td_connection(pair, dev, pid)
    t = clock.now()
    with p.sessions() as db:
        for i in range(3):
            db.add(Template(**_template_kw(i, t)))
        db.commit()
    pair.run_a()
    assert {f"tpl_rr{i}" for i in range(3)} <= {k[0] for k in _rows(pair.url["replica"], ["templates"])["templates"]}
    with p.sessions() as db:
        db.execute(delete(Template).where(Template.id.in_(["tpl_rr0", "tpl_rr1"])))
        db.execute(delete(StrataTeradataConnection).where(StrataTeradataConnection.project_id == pid))
        db.commit()
    _td_connection(pair, dev, pid)  # made again under the same key
    pair.run_a()
    have = {k[0] for k in _rows(pair.url["replica"], ["templates"])["templates"]}
    assert "tpl_rr2" in have and not {"tpl_rr0", "tpl_rr1"} & have
    assert (pid,) in _rows(pair.url["replica"], ["strata_teradata_connections"])["strata_teradata_connections"]
    with p.sessions() as db:  # every deletion was applied, none is left to ship
        from control_plane.models import ReplicationDelete

        assert db.scalars(select(ReplicationDelete)).all() == []


def _template_kw(i, t):
    from control_plane.models import Template

    kw = {"id": f"tpl_rr{i}", "updated_at": t, "created_at": t}
    for c in Template.__table__.c:
        if c.name in kw or c.nullable or c.primary_key or c.default is not None:
            continue
        kw[c.name] = {"String": f"x{i}", "JSON": {}, "Integer": 0, "Boolean": False}.get(type(c.type).__name__,
                                                                                            f"x{i}")
    return kw


def test_shipping_progresses_past_a_batch_of_rows_sharing_one_watermark(pair):
    """More rows with the same updated_at than one batch holds: shipping must still move on."""
    from control_plane.models import Template

    p = pair.a.state.platform
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    cols = {c.name for c in Template.__table__.c}
    with p.sessions() as db:
        for i in range(5):
            kw = dict(id=f"tpl_bh{i}", updated_at=t, created_at=t)
            row = Template(**{k: v for k, v in kw.items() if k in cols})
            # fill required columns
            for c in Template.__table__.c:
                if getattr(row, c.key, None) is None and not c.nullable and c.default is None and not c.primary_key:
                    setattr(row, c.key, {"String": f"x{i}", "JSON": {}, "Integer": 0, "Boolean": False}.get(
                        type(c.type).__name__, f"x{i}"))
            db.add(row)
        db.commit()
    for _ in range(10):
        p.replicator.ship(p.sessions, (1,), limit=2)
    have = _rows(pair.url["replica"], ["templates"])["templates"]
    assert {f"tpl_bh{i}" for i in range(5)} <= {k[0] for k in have}, sorted(have)


def test_the_switchover_ship_command_says_when_it_gave_up_with_rows_left(pair, monkeypatch, capsys):
    """`python -m control_plane ship` stops after a bounded number of passes; it must not then say
    the recovery store is up to date."""
    from control_plane import __main__ as cli
    from control_plane.config import Settings

    pair.signup()
    monkeypatch.setattr(Settings, "from_env", staticmethod(lambda: pair.a_settings))
    monkeypatch.setattr(cli, "SHIP_BATCH", 1)
    monkeypatch.setattr(cli, "SHIP_MAX_PASSES", 2)
    with pytest.raises(SystemExit, match="more remain"):
        cli.main(["ship"])
    assert "up to date" not in capsys.readouterr().out
    monkeypatch.setattr(cli, "SHIP_BATCH", 5000)
    monkeypatch.setattr(cli, "SHIP_MAX_PASSES", 100)
    cli.main(["ship"])
    assert "up to date" in capsys.readouterr().out


@pytest.mark.skipif(not PG, reason="a transaction committing late needs Postgres (CP_TEST_REGION_PG)")
def test_an_audit_event_committed_late_is_still_shipped(pair):
    """Tier 1 shipping on Postgres: a row that commits after a later-numbered row was shipped."""
    from control_plane.models import AuditEvent

    p = pair.a.state.platform
    pair.run_a()
    s1, s2 = p.sessions(), p.sessions()
    slow = AuditEvent(action="bh.slow", result="ok", decision="allow")
    s1.add(slow)
    s1.flush()            # takes id k from the sequence; transaction still open
    fast = AuditEvent(action="bh.fast", result="ok", decision="allow")
    s2.add(fast)
    s2.commit()           # id k+1 commits first
    p.replicator.ship(p.sessions, (1,))
    s1.commit()           # id k commits after the shipping pass
    slow_id = slow.id
    for _ in range(3):
        clock.advance(30)
        p.replicator.ship(p.sessions, (1,))
    s1.close()
    s2.close()
    have = _rows(pair.url["replica"], ["audit_events"])["audit_events"]
    assert (slow_id,) in have, "a Tier 1 row committed late is never shipped"


# ---- the gateway after an impairment ----------------------------------------------------------------------

def _creds(client, dev, pid):
    ep = dev.one(pid, "endpoint")["id"]
    c = client.post(f"/v1/projects/{pid}/resources/{ep}/credentials:reveal", headers=dev.h).json()
    return ep, c["user"], c["password"]


def test_the_control_plane_reconciles_offline_resumes_when_it_returns(client, dev, run, platform):
    """HA-04: 'Usage incurred meanwhile is reconciled once when the control plane returns.'
    Nothing but tests called gateway.reconcile: after the impairment the endpoint stayed suspended in
    the control plane, its usage was never recorded, and the gateway kept it pinned (offline_resumed)
    so later state changes (suspend, delete) never reached it."""
    pid, _ = dev.create_project(run=run)
    ep, user, pw = _creds(client, dev, pid)
    clock.advance(301)
    run()
    gw = platform.gateway
    assert gw.endpoints[ep].state == "suspended"
    gw.reachable = False
    assert gw.connect(ep, user, pw)["status"] == "ready"
    clock.advance(120)
    gw.reachable = True           # the control plane returns
    for _ in range(3):
        clock.advance(60)
        run()
    assert not gw.offline_resumed, "the gateway's offline resume was never handed back"
    assert dev.one(pid, "endpoint")["state"] == "ready"


def test_a_reconcile_that_cannot_commit_hands_the_usage_back_to_the_gateway(client, dev, run, platform, monkeypatch):
    """Drained usage and resumes that the control plane fails to record are not lost: the next pass
    tries again."""
    from control_plane import gateway as G

    pid, _ = dev.create_project(run=run)
    ep, user, pw = _creds(client, dev, pid)
    clock.advance(301)
    run()
    gw = platform.gateway
    gw.reachable = False
    gw.connect(ep, user, pw)
    clock.advance(120)
    gw.reachable = True
    real = platform.ledger.record

    def broken(*a, **kw):
        raise RuntimeError("store hiccup")

    monkeypatch.setattr(platform.ledger, "record", broken)
    with pytest.raises(RuntimeError):
        G.reconcile(platform)
    assert ep in gw.offline_resumed and gw.pending_usage
    monkeypatch.setattr(platform.ledger, "record", real)
    out = G.reconcile(platform)
    assert out["usage_recorded"] >= 1 and ep in out["adopted_resumes"]
    assert not gw.offline_resumed and not gw.pending_usage


# ---- failover:promote and the global directory ------------------------------------------------------------

def test_a_directory_move_left_pending_at_promotion_is_completed_later(pair):
    """Promotion while the global directory is down reports directory_tenants_moved
    'pending: global directory unavailable'. Nothing completed it: promote can't be called again
    (409 'already the writer'), and no controller pass retried, so the directory kept telling
    clients the old (lost) region serves the tenant."""
    dev = pair.signup()
    pair.b.state.platform.directory.available = False
    r = pair.cb.post("/v1/platform/failover:promote", json={"served_by": "us-west-2"}, headers=auth(ADMIN))
    assert r.status_code == 200, r.text
    assert str(r.json()["directory_tenants_moved"]).startswith("pending")
    pair.run_b()                                    # still down: stays pending, the pass doesn't fail
    pair.b.state.platform.directory.available = True
    for _ in range(3):
        clock.advance(60)
        pair.run_b()
    entry = pair.b.state.platform.directory.lookup(dev.tenant_id)
    assert entry["active_region"] == "us-west-2", entry
    from control_plane.models import DirectoryMove

    with pair.b.state.platform.sessions() as db:
        assert db.scalars(select(DirectoryMove)).all() == []  # done: nothing left pending


# ---- seed-recovery --if-empty ---------------------------------------------------------------------------------

def test_if_empty_with_strata_accounts_but_no_tenant_is_nothing_to_do(pair, tmp_path):
    """Strata accounts signed up before anyone created an organization (no tenants yet) are Tier 0:
    they are already in the recovery store. The next deploy's `seed-recovery --if-empty` must say
    'nothing to do' (NotEmpty), not try to copy them again and crash."""
    from control_plane.models import StrataAccount
    from control_plane.seed import NotEmpty, seed_recovery

    p = pair.a.state.platform
    with p.sessions() as db:
        db.add(StrataAccount(email="early@x.example", password_hash="h"))
        db.commit()
    assert _rows(pair.url["replica"], ["strata_accounts"])["strata_accounts"]  # replicated
    with pytest.raises(NotEmpty):
        seed_recovery(pair.url["primary"], pair.url["replica"], f"sqlite:///{tmp_path}/d2.db", pair.a_settings)


# ---- Teradata cloud environments: start and stop -------------------------------------------------------------

def test_a_start_overtaken_by_a_stop_does_not_swallow_the_next_start(sc, sapp, project, td):
    """Start a stopped environment, then stop it while it is still starting. The stop wins (STOPPED).
    The first start operation kept waiting for RUNNING (up to 15 minutes), and every new start
    request (the owner's, or auto-start's) was returned that dead operation instead of starting
    the environment: it stayed STOPPED."""
    p = project
    td.cs.add("demo", state="STOPPED")
    td.cs.polls_to_change = 3
    connect_cloud(sc, p, td)
    s1 = sc.post(cloud(p) + "/environments/demo:start", headers=p["h"])
    assert s1.status_code == 202, s1.text
    strata_run(sapp, 1)                      # start requested: STARTING
    assert td.cs.envs["demo"]["state"] == "STARTING"
    t1 = sc.post(cloud(p) + "/environments/demo:stop", headers=p["h"])
    assert t1.status_code == 202, t1.text
    strata_run(sapp, 10)
    assert td.cs.envs["demo"]["state"] == "STOPPED"
    assert sc.get(f"/v1/operations/{t1.json()['operation']['id']}", headers=p["h"]).json()["state"] == "succeeded"
    first = sc.get(f"/v1/operations/{s1.json()['operation']['id']}", headers=p["h"]).json()
    assert first["state"] in ("cancelled", "failed"), first["state"]  # overtaken: it no longer waits
    # The owner starts it again.
    s2 = sc.post(cloud(p) + "/environments/demo:start", headers=p["h"])
    assert s2.json()["operation"]["id"] != s1.json()["operation"]["id"]
    strata_run(sapp, 10)
    assert td.cs.envs["demo"]["state"] in ("STARTING", "RUNNING"), "a start request after the stop did nothing"


def test_a_start_whose_environment_is_stopped_outside_strata_starts_it_again_once(sc, sapp, project, td):
    """Stopped by someone else (not a Strata operation) while starting: the start asks once more, and
    fails (rather than waiting 15 minutes) if it is stopped again."""
    p = project
    td.cs.add("demo", state="STOPPED")
    td.cs.polls_to_change = 1000              # starting takes a long time
    connect_cloud(sc, p, td)
    s1 = sc.post(cloud(p) + "/environments/demo:start", headers=p["h"])
    strata_run(sapp, 1)
    assert td.cs.envs["demo"]["state"] == "STARTING"
    td.cs.envs["demo"].update(state="STOPPED", _target=None)  # stopped in the ClearScape console
    strata_run(sapp, 3)
    assert td.cs.envs["demo"]["state"] == "STARTING"          # asked again
    assert sc.get(f"/v1/operations/{s1.json()['operation']['id']}", headers=p["h"]).json()["state"] == "running"
    td.cs.envs["demo"].update(state="STOPPED", _target=None)  # and stopped again
    strata_run(sapp, 3)
    op = sc.get(f"/v1/operations/{s1.json()['operation']['id']}", headers=p["h"]).json()
    assert op["state"] == "failed", op


# ---- Teradata results -------------------------------------------------------------------------------------------

def _td_conn(handler):
    from tests.fake_teradatasql import FakeTeradata

    f = FakeTeradata()
    f.handler = handler
    m = f.module()
    return f, m.connect(user=f.user, password=f.password)


def test_one_long_teradata_value_does_not_drop_the_rest_of_the_rows():
    """A value over 64 KB is cut (cells_truncated), as in Postgres's runner; the other rows are still
    returned up to max_rows and the 4 MB budget. Reading stopped after the first fetchmany batch
    (100 rows) because a cut cell also set `truncated`, and read_set broke on it."""
    from control_plane.strata import teradata as TD
    from tests.fake_teradatasql import Result

    rows = [("x" * 70_000,)] + [(f"r{i}",) for i in range(299)]
    f, conn = _td_conn(lambda sql, p: Result([("v", str)], rows))
    out = TD.execute(conn, "SELECT v FROM t", None, read_only=True, max_rows=1000, all_sets=False)
    assert out["cells_truncated"] is True and out["truncated"] is True
    assert len(out["rows"]) == 300, len(out["rows"])
    capped = TD.execute(conn, "SELECT v FROM t", None, read_only=True, max_rows=10, all_sets=False)
    assert len(capped["rows"]) == 10 and capped["truncated"] is True


def test_one_long_value_from_the_query_service_does_not_drop_the_rest_of_the_rows(sc, sapp, project, td):
    """The same over Query Service (qs.py): a cut value stopped paging after the first page."""
    from tests.fake_teradata_cloud import Rows
    from tests.test_strata_ec_teradata import enable_ec
    from tests.test_strata_teradata_cloud import attach_qs, q

    p = project
    attach_qs(sc, p, td)
    enable_ec(sc, sapp, p)
    rows = [["x" * 70_000]] + [[f"r{i}"] for i in range(299)]
    td.qs.handler = lambda sql, params: Rows([("v", "VARCHAR")], rows) if "FROM T" in sql.upper() else None
    r = q(sc, p, "SELECT v FROM t")
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["cells_truncated"] is True and out["truncated"] is True
    assert len(out["rows"]) == 300, len(out["rows"])
