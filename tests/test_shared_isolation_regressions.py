"""Tenant isolation regressions in shared infrastructure: a project transfer between tenants (the
transferred project's operations, credentials, telemetry, assistant data, backups under a customer-managed
key, analytics files, spend alert rules), a dbt run's view of its sibling runs, the anonymous end-user auth
limit, and the rule that classifies every project-scoped table at transfer (transfers.TRANSFER_RULES)."""
import dataclasses
import os
import stat
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from control_plane import clock, create_app
from control_plane.keys import CHECK_INTERVAL_S
from control_plane.models import Tenant
from control_plane.strata.dbt import sandbox
from tests.conftest import MERCURY_URL, auth
from tests.servers import FakeVaultTransit, Receiver
from tests.test_customer_keys import _backup, _connect
from tests.test_strata import account, org, project, sapp, sc  # noqa: F401 (fixtures)
from tests.test_strata import run as strata_run
from tests.test_transfer_billing import _offer_and_accept
from tests.test_strata_aws import ACCOUNT, aapp, ac, aws, connect, world  # noqa: F401 (fixtures)


@pytest.fixture
def settings(settings):
    return dataclasses.replace(settings, allow_private_webhooks=True)


@pytest.fixture
def vault():
    v = FakeVaultTransit()
    yield v
    v.close()


@pytest.fixture
def receiver():
    r = Receiver()
    yield r
    r.close()


def _attrs(obj):
    return {a["key"]: list(a["value"].values())[0] for a in obj.get("attributes", [])}


def _transfer(client, src, dst, pid, run):
    offer = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": dst.signup["tenant"]["slug"]},
                        headers=src.h)
    assert offer.status_code == 201, offer.text
    r = client.post(f"/v1/transfers/{offer.json()['id']}:accept", json={"workspace_id": dst.workspace_id},
                    headers=dst.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    run()
    op = dst.op(r.json()["operation"]["id"])
    assert op["state"] == "succeeded", op
    return op


def test_old_owner_can_retry_a_pre_transfer_operation_against_the_new_owners_project(
        client, dev, paid_tenant, run, platform):
    """After the transfer the source tenant has lost every kind of access to the project (PRJ-07).
    But POST /v1/operations/{id}:retry authorizes against op.tenant_id (still the source), so the
    old owner can re-run a failed operation of its own on the destination's project: here, delete
    a branch the new owner now owns."""
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    db_ = dev.one(pid, "database")
    r = client.post(f"/v1/projects/{pid}/resources",
                    json={"service": "mercury", "kind": "branch", "name": "keep", "parent_id": db_["id"]},
                    headers=dev.h)
    assert r.status_code == 202, r.text
    run()
    br = dev.one(pid, "branch", "keep")
    assert br["state"] == "ready"

    # The old owner's delete of that branch fails before it ran (simulated: marked failed, the
    # branch put back to ready, as a failed step leaves it after an operator repair) ...
    r = client.delete(f"/v1/projects/{pid}/resources/{br['id']}", headers=dev.h)
    assert r.status_code == 202, r.text
    op_id = r.json()["operation"]["id"]
    from control_plane.models import Operation, Project, Resource
    with platform.sessions() as db:
        op = db.get(Operation, op_id)
        op.state, op.failure_class, op.failure_reason = "failed", "dependency", "engine unavailable"
        steps = [dict(s) for s in op.steps]
        steps[0].update(state="error", last_error="engine unavailable")
        op.steps = steps
        db.get(Resource, br["id"]).state = "ready"
        db.get(Project, pid).state = "ready"
        db.commit()
    run()
    assert dev.op(op_id)["state"] == "failed"
    assert dev.one(pid, "branch", "keep")["state"] == "ready"

    _transfer(client, dev, corp, pid, run)
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 404  # access revoked

    # ... and after the transfer the old owner retries it.
    r = client.post(f"/v1/operations/{op_id}:retry", headers=dev.h)
    run()
    still = [x for x in corp.resources(pid, kind="branch") if x["id"] == br["id"]]
    assert (r.status_code, still and still[0]["state"]) == (404, "ready"), (r.status_code, still)


def test_strata_integration_secrets_are_moved_but_their_rows_are_not(client, dev, paid_tenant, run, platform):
    """_move handed every Secret of the project to the destination, but left StrataDbtCloud (and
    StrataFivetran, StrataTeradataCloudAccount, StrataFunction ...) with tenant_id = source. Their
    loaders read the secret with tenant_id=row.tenant_id, so after a transfer the integration was
    unreadable for its new owner (NotFound).

    Fixed by the classification rule (transfers.TRANSFER_RULES). A dbt Cloud token is the source's
    credential into its own dbt Cloud account: revoked at the transfer (row gone, its secret retired
    and left the source's), so its loader finds no integration instead of failing, and the new owner
    can't use the source's token. A function is a definition: its row moves (re-owned, loadable),
    while its environment secret (the source's values) is dropped."""
    from control_plane.crypto import put_secret, secret_ref
    from control_plane.models import Project, Secret, StrataDbtCloud, StrataFunction
    from control_plane.strata.dbt import cloud

    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    with platform.sessions() as db:
        proj = db.get(Project, pid)
        sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=pid, region=proj.region,
                         name="dbt-cloud-token", value="dbt-token")
        db.add(StrataDbtCloud(project_id=pid, tenant_id=proj.tenant_id, host="cloud.getdbt.com",
                              account_id="1", secret_ref=secret_ref(sec)))
        env = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=pid, region=proj.region,
                         name="function/fn/env", value='{"API_KEY": "the-source-s-key"}')
        fn = StrataFunction(tenant_id=proj.tenant_id, project_id=pid, name="hello", aws_name="strata-x-hello",
                            runtime="python3.12", template="http", handler="main.handler", source="def handler(): 1",
                            code_sha256="0" * 64, region="us-east-1", env_secret_ref=secret_ref(env),
                            env_names=["API_KEY"], arn="arn:aws:lambda:us-east-1:111111111111:function:strata-x-hello",
                            status="active")
        db.add(fn)
        db.commit()
        sec_id, env_id, fn_id = sec.id, env.id, fn.id
        assert cloud.load(db, platform, pid)[1] is not None
    _transfer(client, dev, corp, pid, run)
    with platform.sessions() as db:
        row, api = cloud.load(db, platform, pid)  # no NotFound: the source's token is simply gone
        assert row is None and api is None
        for sid in (sec_id, env_id):
            s = db.get(Secret, sid)
            assert s.deleted_at is not None and s.tenant_id == dev.tenant_id, sid
        fn = db.get(StrataFunction, fn_id)
        assert fn.tenant_id == corp.tenant_id and fn.env_secret_ref is None and fn.env_names == []
        assert fn.arn is None and fn.status == "pending"


def test_offboarding_the_old_owner_deletes_the_new_owners_assistant_memories(client, dev, paid_tenant, run, platform):
    """A project's assistant memories, conversations and events kept tenant_id = source after a
    transfer (transfers._move didn't touch them, while every read is by project_id). When the
    source tenant was later offboarded, strata.assistant.purge_tenant deleted by tenant_id: the
    destination's project lost them.

    Decision (transfers.TRANSFER_RULES): they are the source's people's private content (prompts,
    answers, what they asked it to remember), so they are deleted at the transfer rather than handed
    to another organization. The destination never sees the source's memory, and what it writes
    after the transfer is its own: offboarding the source doesn't touch it."""
    from control_plane.models import StrataAiMemory

    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    with platform.sessions() as db:
        db.add(StrataAiMemory(tenant_id=dev.tenant_id, project_id=pid, scope="project", owner_id="",
                              name="schema-notes", content="orders.total is in cents"))
        db.commit()
    _transfer(client, dev, corp, pid, run)
    with platform.sessions() as db:
        assert db.query(StrataAiMemory).filter(StrataAiMemory.project_id == pid).count() == 0  # not handed over
        db.add(StrataAiMemory(tenant_id=corp.tenant_id, project_id=pid, scope="project", owner_id="",
                              name="schema-notes", content="amounts are in euros"))
        db.commit()
    r = client.post(f"/v1/tenants/{dev.tenant_id}:offboard", headers=dev.h)
    assert r.status_code == 202, r.text
    run()
    from control_plane.models import Operation
    with platform.sessions() as db:
        assert db.get(Operation, r.json()["operation"]["id"]).state == "succeeded"
    assert client.get(f"/v1/projects/{pid}", headers=corp.h).status_code == 200  # still the new owner's
    with platform.sessions() as db:
        left = db.query(StrataAiMemory).filter(StrataAiMemory.project_id == pid).count()
        mine = db.query(StrataAiMemory).filter(StrataAiMemory.project_id == pid).one()
    assert left == 1
    assert (mine.tenant_id, mine.content) == (corp.tenant_id, "amounts are in euros")


def test_analytics_session_file_stays_under_the_old_tenants_directory_after_transfer(
        client, dev, paid_tenant, run, platform):
    """Analytics sessions live at <data_dir>/analytics/<tenant_id>/<session>.duckdb, the tenant taken
    from the resource row. A transfer changes the row's tenant_id but moves no file: the new owner's
    session resolves to a path under its own tenant that doesn't exist (its data is gone for it), and
    the project's data stays on disk under the source tenant's directory."""
    from pathlib import Path

    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "analytics"}, headers=dev.h)
    run()
    svc = dev.one(pid, "service", "analytics")
    r = client.post(f"/v1/projects/{pid}/resources", headers=dev.h, json={
        "service": "analytics", "kind": "session", "name": "s1", "parent_id": svc["id"], "spec": {"max_cu": 1}})
    assert r.status_code == 202, r.text
    run()
    sid = r.json()["resource"]["id"]
    old = Path(dev.one(pid, "session")["outputs"]["path"])
    assert old.exists() and dev.tenant_id in str(old)
    _transfer(client, dev, corp, pid, run)
    from control_plane.models import Resource
    from control_plane.operations import W
    with platform.sessions() as db:
        snap = W(db, None, platform).snapshot(db.get(Resource, sid))
    now = platform.registry.get("analytics").path_for(snap)
    assert now.exists(), (str(now), str(old), old.exists())


def test_new_owners_spend_alert_rule_reads_the_old_owners_spend(client, paid_tenant, run, platform,
                                                                 away_from_month_end):
    """notify.metric_value sums LedgerEntry by project_id only (no tenant). After a transfer the
    destination's spend / compute_cu_s rule includes the source's pre-transfer usage of the period:
    the source's spend becomes readable to the destination (rule last_value) and alerts fire on
    money the destination never spent. The console's own usage (telemetry.console_metrics) is
    tenant-filtered and disagrees."""
    from control_plane import clock

    src, dst = paid_tenant(), paid_tenant()
    pid, _ = src.create_project(run=run)
    client.patch(f"/v1/projects/{pid}", json={"idle_window_s": 10 ** 6}, headers=src.h)
    clock.advance(3600)
    run()
    _transfer(client, src, dst, pid, run)
    r = client.post(f"/v1/projects/{pid}/alert-rules", headers=dst.h, json={
        "name": "spend", "metric": "spend", "comparator": ">", "threshold": 10 ** 9})
    assert r.status_code == 201, r.text
    run()
    rule = client.get(f"/v1/projects/{pid}/alert-rules", headers=dst.h).json()["items"][0]
    from control_plane.metering import period_of, spend
    with platform.sessions() as db:
        mine = spend(db, dst.tenant_id, period_of(clock.now()), pid)
        theirs = spend(db, src.tenant_id, period_of(clock.now()), pid)
    assert theirs > 0
    assert abs(rule["last_value"] - mine) < 1e-9, (rule["last_value"], mine, theirs)


# ---- customer-managed keys ----

def test_source_revoking_its_key_locks_the_destination_out_of_a_transferred_projects_backups(
        client, paid_tenant, run, platform, vault):
    src = paid_tenant(plan="committed")
    dst = paid_tenant(plan="committed")
    pid, _ = src.create_project(run=run)
    br = src.one(pid, "branch", "main")
    _connect(client, src, vault, run)
    bid = _backup(client, src, pid, br["id"], run)
    offer = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": dst.signup["tenant"]["slug"]},
                        headers=src.h)
    assert offer.status_code == 201, offer.text
    r = client.post(f"/v1/transfers/{offer.json()['id']}:accept", json={"workspace_id": dst.workspace_id},
                    headers=dst.headers(key=uuid.uuid4().hex))
    assert r.status_code == 202, r.text
    run()
    assert dst.op(r.json()["operation"]["id"])["state"] == "succeeded"
    assert client.get(f"/v1/projects/{pid}/backups/{bid}/download", headers=dst.h).status_code == 200

    # The SOURCE revokes its own key; the destination has none.
    vault.mode = "revoked"
    clock.advance(CHECK_INTERVAL_S + 1)
    run()
    r = client.get(f"/v1/projects/{pid}/backups/{bid}/download", headers=dst.h)
    assert r.status_code == 200, r.text


# ---- dbt sandbox ----

FAKE_PY = r'''#!{py}
import sys, types
# The real BOOT, with a stand-in for dbt's CLI: "untrusted project code" that reads a path.
args = sys.argv[1:]
boot, spec = args[args.index("-c") + 1], args[args.index("-c") + 2]
def cli():
    target = sys.argv[-1]
    try:
        print("READ:" + open(target).read())
    except Exception as exc:
        print("REFUSED:" + type(exc).__name__)
for name in ("dbt", "dbt.cli"):
    sys.modules[name] = types.ModuleType(name)
m = types.ModuleType("dbt.cli.main"); m.cli = cli; sys.modules["dbt.cli.main"] = m
sys.argv = ["-c", spec]
exec(compile(boot, "<boot>", "exec"), {{"__name__": "__main__"}})
'''


@pytest.mark.skipif(not sandbox.namespaces_available(), reason="needs unprivileged namespaces")
def test_a_dbt_run_reads_another_concurrent_runs_profiles(tmp_path, settings):
    base = tmp_path / "dbt-work"
    base.mkdir()
    fake = tmp_path / "fakepy"
    fake.write_text(FAKE_PY.format(py=sys.executable))
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    s = dataclasses.replace(settings, dbt_work_dir=str(base))
    s = dataclasses.replace(s, dbt_python=str(fake)) if hasattr(s, "dbt_python") else s
    # Tenant A's run, in progress: its directory as runner.py makes it.
    ws_a = Path(tempfile.mkdtemp(prefix="sdbt-", dir=str(base)))
    os.chmod(ws_a, 0o700)
    (ws_a / "profiles").mkdir(mode=0o700)
    (ws_a / "profiles" / "profiles.yml").write_text("tenant-a-run-password\n")  # (redaction of log lines aside: the code can put it anywhere)
    # Tenant B's run.
    ws_b = Path(tempfile.mkdtemp(prefix="sdbt-", dir=str(base)))
    os.chmod(ws_b, 0o700)
    for d in ("project", "profiles", "out", "home", "tmp", "pg"):
        (ws_b / d).mkdir(mode=0o700)
    sink = sandbox.LogSink([])
    out = sandbox.run_command(settings=s, ws=ws_b, project=ws_b / "project",
                              argv=[str(ws_a / "profiles" / "profiles.yml")], sink=sink, timeout_s=30,
                              isolation_mode="namespace", hide=sandbox.hidden_paths(s))
    text = sink.text()
    assert "READ:" in text or "REFUSED:" in text, (out, text)
    print("OUT", out, text)
    assert "tenant-a-run-password" not in text, text


# ---- shared limits ----

@pytest.fixture
def small_anon(settings):
    return create_app(dataclasses.replace(settings, anon_burst=3, anon_refill=0.0001))


def test_one_projects_end_user_auth_traffic_throttles_every_other_projects(small_anon):
    """A Strata project's end-user sign-up / token endpoints draw on one per-address bucket for the
    whole region (strata.dataplane._anon_limit: key = client address only, taken before the project
    is even looked up). Requests to project A (or to a project that doesn't exist) from an address
    use up project B's end users' (or B's server-side auth calls') allowance from that address: a
    shared egress address (a serverless platform, a NAT) lets one tenant deny another's sign-ins."""
    with TestClient(small_anon) as c:
        for _ in range(3):
            c.post("/p/prj_aaaaaaaaaaaaaaaaaaaa/auth/v1/signup", json={"email": "x@example.com", "password": "pw"})
        r = c.post("/p/prj_bbbbbbbbbbbbbbbbbbbb/auth/v1/signup", json={"email": "y@example.com", "password": "pw"})
        assert r.status_code != 429, r.text


# ---- Strata integrations ----

def _transfer_strata(c, app, src_h, dst_o, dst_t, dst_h, pid):
    with app.state.platform.sessions() as db:
        slug = db.get(Tenant, dst_o["id"]).slug
    offer = c.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": slug}, headers=src_h)
    assert offer.status_code == 201, offer.text
    r = c.post(f"/v1/transfers/{offer.json()['id']}:accept", json={"workspace_id": dst_t["workspace_id"]},
               headers={**dst_h, "Idempotency-Key": uuid.uuid4().hex})
    assert r.status_code == 202, r.text
    strata_run(app)
    op = c.get(f"/v1/operations/{r.json()['operation']['id']}", headers=dst_h).json()
    assert op["state"] == "succeeded", op


def test_new_owner_assumes_the_old_owners_aws_role_after_transfer(ac, aapp, world, aws):  # noqa: F811
    """The source organization connected its own AWS account (its role trusts this project's
    ExternalId and project tag). After the transfer the destination is the project's owner and calls
    AWS with the source's role: the connection (StrataAwsConnection, keyed by project id) moves
    silently and nothing in transfers.py revokes it."""
    pid, h = world["pid"], world["h"]
    arn = f"arn:aws:iam::{ACCOUNT}:role/StrataAccess-shop"
    assert connect(ac, aws, pid, h, arn)[0].status_code == 200
    o2, t2, h2 = org(ac, account(ac, "mallory@example.com"), "Mallory Inc")
    strata_run(aapp, 5)
    _transfer_strata(ac, aapp, h, o2, t2, h2, pid)
    n = len(aws.assumed)
    aws.who(arn)
    r = ac.post(f"/strata/v1/projects/{pid}/aws/call", json={"service": "sts", "operation": "get-caller-identity"},
                headers=h2)
    assumed = [a["RoleArn"] for a in aws.assumed[n:]]
    assert r.status_code != 200 and arn not in assumed, (r.status_code, r.text[:300], assumed)


# ---- OTLP export ----

def test_old_owners_collector_keeps_receiving_the_new_owners_telemetry_after_transfer(
        client, dev, paid_tenant, run, receiver):
    """The source tenant's OTLP export (its collector, its auth header) moves with the project and
    keeps running: the destination tenant's logs, spans and metrics go to the source's collector
    after the transfer revoked the source's access."""
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    dev.verify(client.app.state.platform)
    exp = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=dev.h,
                      json={"endpoint": receiver.url, "headers": {"x-api-key": "source-collector-key"}})
    assert exp.status_code == 201, exp.text
    run()
    _transfer(client, dev, corp, pid, run)
    receiver.requests.clear()
    # The new owner works on its project.
    client.get(f"/v1/projects/{pid}/resources/res_00000000000000000000", headers=corp.h)
    run()
    leaked = [req for req in receiver.requests
              if any(_attrs(rl["resource"]).get("cp.tenant_id") == corp.tenant_id
                     for rl in (req["json"].get("resourceLogs") or req["json"].get("resourceSpans")
                                or req["json"].get("resourceMetrics") or []))]
    assert not leaked, f"{len(leaked)} OTLP batches of {corp.tenant_id} sent to the source's collector"


def test_new_owners_export_ships_the_old_owners_operation_history(client, dev, paid_tenant, run, receiver):
    """Logs are exported only where LogEntry.tenant_id == the project's tenant (the source's history
    stays the source's), but traces select Operation by project_id only: the destination's first
    export ships every pre-transfer operation of the source (types, failure reasons, clients)."""
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    _transfer(client, dev, corp, pid, run)
    corp.verify(client.app.state.platform)
    exp = client.post(f"/v1/projects/{pid}/telemetry-exports", headers=corp.h, json={"endpoint": receiver.url})
    assert exp.status_code == 201, exp.text
    client.post(f"/v1/projects/{pid}/telemetry-exports/{exp.json()['id']}:flush", headers=corp.h)
    spans = [s for req in receiver.on("/v1/traces") for rs in req["json"]["resourceSpans"]
             for ss in rs["scopeSpans"] for s in ss["spans"]]
    with client.app.state.platform.sessions() as db:
        from control_plane.models import Operation
        src_ops = {o.id for o in db.query(Operation).filter(Operation.project_id == pid,
                                                            Operation.tenant_id == dev.tenant_id)}
    shipped = {_attrs(s)["cp.operation_id"] for s in spans}
    assert src_ops and not (shipped & src_ops), sorted(shipped & src_ops)


# ---- Strata project keys across a transfer ----

needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")


def _dest(sc, admin_h):
    slug = f"corp-{uuid.uuid4().hex[:6]}"
    r = sc.post("/v1/tenants", json={"slug": slug, "name": slug, "home_region": "us-east-1", "plan": "payg",
                                    "admin_email": f"admin@{slug}.example"}, headers=admin_h)
    assert r.status_code == 202, r.text
    return r.json()


class _T:
    def __init__(self, body, h):
        self.signup, self.tenant_id, self.workspace_id, self.h = body, body["tenant"]["id"], body["workspace"]["id"], h

    def headers(self, key=None):
        return {**self.h, **({"Idempotency-Key": key} if key else {})}

    def op(self, op_id):
        return self._c.get(f"/v1/operations/{op_id}", headers=self.h).json()


@needs_pg
def test_service_role_key_of_source_tenant_survives_project_transfer(sc, sapp, project, admin):
    p = project
    b = p["base"]
    assert sc.get(f"{b}/rest/v1/", headers=p["service"]).status_code == 200
    me = sc.get("/v1/whoami", headers=p["h"]).json()
    src = _T({"tenant": {"id": me["tenant_id"], "slug": None}, "workspace": {"id": None}}, p["h"])
    src._c = sc
    body = _dest(sc, admin)
    strata_run(sapp, 5)
    dst = _T(body, auth(body["token"]))
    dst._c = sc
    dst.signup["tenant"]["slug"] = body["tenant"]["slug"]
    _offer_and_accept(sc, src, dst, p["pid"], lambda: strata_run(sapp, 10))
    # the project now belongs to the other tenant; the source tenant lost /v1 access
    assert sc.get(f"/v1/projects/{p['pid']}", headers=p["h"]).status_code == 404
    sapp.state.strata_cache.clear()  # as after the 60 s connection cache expires
    # ...but the service_role key the source tenant held still reads and writes the data, bypassing RLS
    r = sc.post(f"{b}/pg/v1/query", json={"query": "select current_user"}, headers=p["service"])
    assert r.status_code == 401, f"old service_role key still works after transfer: {r.status_code} {r.text[:200]}"


@needs_pg
def test_strata_api_unavailable_after_endpoint_password_rotation(sc, sapp, project):
    """Functional: rotating the main endpoint's password (/v1 credentials:rotate) leaves the Strata data
    plane's cached DSN with the old password, so every REST call fails with 503 until the cache expires."""
    p = project
    b = p["base"]
    assert sc.get(f"{b}/rest/v1/", headers=p["service"]).status_code == 200
    eps = sc.get(f"/v1/projects/{p['pid']}/resources", params={"kind": "endpoint"}, headers=p["h"]).json()["items"]
    ep = eps[0]
    r = sc.post(f"/v1/projects/{p['pid']}/resources/{ep['id']}:rotate-credentials", headers=p["h"])
    if r.status_code == 404:
        r = sc.post(f"/v1/projects/{p['pid']}/resources/{ep['id']}/credentials:rotate", headers=p["h"])
    assert r.status_code in (200, 202), r.text
    strata_run(sapp, 5)
    r = sc.post(f"{b}/pg/v1/query", json={"query": "select 1"}, headers=p["service"])
    assert r.status_code == 200, f"{r.status_code} {r.text[:200]}"


# ---- what a transfer leaves behind in /v1 (operations keep the source tenant's ID) ----

def test_source_tenant_can_retry_its_old_failed_operation_on_the_transferred_project(
        client, dev, paid_tenant, run, platform):
    """After the project moves to tenant B, tenant A's admin still passes _op_for on A's old
    operations (authorized against op.tenant_id == A) and can retry one, changing B's project."""
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    platform.registry.get("auth").fail_next[pid] = "signing key service unreachable"
    r = client.post(f"/v1/projects/{pid}/services", json={"service": "auth"}, headers=dev.h)
    run()
    old_op = r.json()["operation"]["id"]
    assert dev.op(old_op)["state"] == "failed"
    _transfer(client, dev, corp, pid, run)
    # The project is B's now: A can't see it ...
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 404
    # ... but A can still read and act on the project's operations.
    before = corp.one(pid, "service", "auth")["state"]
    r = client.post(f"/v1/operations/{old_op}:retry", headers=dev.h)
    run()
    after = corp.one(pid, "service", "auth")["state"]
    assert r.status_code == 404, (f"source tenant retried an operation on another tenant's project: "
                                  f"{r.status_code}; B's auth service went {before} -> {after}")


def test_destination_lists_source_tenants_operations(client, dev, paid_tenant, run):
    """B's operation list for the transferred project returns A's operations (A's tenant ID,
    A's principals, A's idempotency keys and correlation IDs)."""
    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    _transfer(client, dev, corp, pid, run)
    items = client.get(f"/v1/projects/{pid}/operations", headers=corp.h).json()["items"]
    leaked = [o for o in items if o["tenant_id"] == dev.tenant_id]
    assert not leaked, f"{len(leaked)} of tenant A's operations listed to tenant B, e.g. requester " \
                       f"{leaked[0]['requester_id']} key {leaked[0]['idempotency_key']}"


def test_source_replays_project_create_and_reads_transferred_project(client, dev, paid_tenant, run):
    """The transfer replaces the publishable key so the source loses it; replaying the original
    POST /v1/projects (same Idempotency-Key, same body, within the key's window) answers the source
    with project_view of the project as it now is in the destination: new publishable key,
    destination workspace, policy."""
    corp = paid_tenant()
    key = uuid.uuid4().hex
    body = {"workspace_id": dev.workspace_id, "name": "moving"}
    r = client.post("/v1/projects", json=body, headers=dev.headers(key=key))
    assert r.status_code == 202
    run()
    pid = r.json()["project"]["id"]
    _transfer(client, dev, corp, pid, run)
    new_pk = client.get(f"/v1/projects/{pid}", headers=corp.h).json()["publishable_key"]
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 404
    again = client.post("/v1/projects", json=body, headers=dev.headers(key=key))
    leaked = again.json().get("project") or {}
    assert leaked.get("publishable_key") != new_pk, \
        f"replay ({again.status_code}) gave the source tenant B's project: tenant {leaked.get('tenant_id')}, " \
        f"workspace {leaked.get('workspace_id')}, new publishable key"


def test_retrying_a_stale_failed_transfer_takes_the_project_from_its_new_owner(
        client, dev, paid_tenant, run, platform, monkeypatch):
    """A transfer A->B fails in its first step; the project stays A's and A transfers it to C. B's
    admin then retries the old failed transfer operation (_op_for authorizes against
    op.tenant_id == B, whatever tenant owns the project now) and _move moves the project from C to
    B: _move only checks "already moved to B", never that the project is still with the offer's
    source."""
    from control_plane import clock

    b, c = paid_tenant(), paid_tenant()
    pid, _ = dev.create_project(run=run)
    real = platform.admission.release

    def broken(db, res):
        raise RuntimeError("metering store unavailable")
    monkeypatch.setattr(platform.admission, "release", broken)
    offer = client.post(f"/v1/projects/{pid}/transfers", json={"to_tenant": b.tenant_id}, headers=dev.h).json()
    acc = client.post(f"/v1/transfers/{offer['id']}:accept", json={"workspace_id": b.workspace_id},
                      headers=b.headers(key=uuid.uuid4().hex))
    assert acc.status_code == 202, acc.text
    stale_op = acc.json()["operation"]["id"]
    for _ in range(6):
        run()
        clock.advance(30)
    assert b.op(stale_op)["state"] == "failed", b.op(stale_op)["state"]
    monkeypatch.setattr(platform.admission, "release", real)
    assert client.get(f"/v1/projects/{pid}", headers=dev.h).status_code == 200  # still A's

    _transfer(client, dev, c, pid, run)
    assert client.get(f"/v1/projects/{pid}", headers=c.h).status_code == 200  # C owns it

    r = client.post(f"/v1/operations/{stale_op}:retry", headers=b.h)
    run()
    owner_c = client.get(f"/v1/projects/{pid}", headers=c.h).status_code
    owner_b = client.get(f"/v1/projects/{pid}", headers=b.h).status_code
    assert r.status_code in (404, 409) and owner_c == 200, \
        f"retry -> {r.status_code}; afterwards C sees the project: {owner_c}, B sees it: {owner_b}"


# ---- the transfer rule: every project-scoped table is classified -----------------------------------------------

def test_every_table_with_a_project_id_is_classified_for_transfer():
    """transfers.TRANSFER_RULES says, for every model with a project_id column, whether a transfer
    re-owns its rows (move), revokes them as the source's configuration or credentials (revoke), or
    keeps them as the source's history (source). A new table can't be forgotten: this fails until
    it is classified, and a revoked one until a handler covers it."""
    from control_plane import transfers
    from control_plane.db import Base

    scoped = {m.class_.__name__: m.class_ for m in Base.registry.mappers
              if "project_id" in m.class_.__table__.columns}
    rules = transfers.TRANSFER_RULES
    missing, stale = sorted(set(scoped) - set(rules)), sorted(set(rules) - set(scoped))
    assert not missing, f"not classified in transfers.TRANSFER_RULES: {missing}"
    assert not stale, f"classified but no such project-scoped model: {stale}"
    assert {r for r, _ in rules.values()} <= {transfers.MOVE, transfers.REVOKE, transfers.SOURCE}
    revoked = {n for n, (r, _) in rules.items() if r == transfers.REVOKE}
    covered = {n for names in transfers.REVOKED_BY.values() for n in names}
    assert revoked == covered, (sorted(revoked - covered), sorted(covered - revoked))
    assert {k for k, _ in transfers._REVOKE_AT_MOVE} | {"service_identities"} == set(transfers.REVOKED_BY)
    for n, (r, _) in rules.items():
        cols = scoped[n].__table__.columns
        if r == transfers.MOVE:  # re-owned by the generic mover (or a special case): it needs a tenant to change
            assert "tenant_id" in cols or n == "StrataOauthState", n
        if r == transfers.SOURCE:  # kept as the source's: readers filter by tenant (the transfer record has both)
            assert "tenant_id" in cols or n == "ProjectTransfer", n


def test_the_source_tenants_open_rule_alerts_are_resolved_at_transfer(client, dev, paid_tenant, run, platform):
    """After a transfer the rule moves to the new owner, so the source's open alerts from it (and any
    other open alert of the source on the project) were never resolved: they stayed open forever in
    the source's alert list. They are resolved at the transfer; the rule starts over for the new
    owner and its next breach is the new owner's alert."""
    from control_plane.models import Alert

    corp = paid_tenant()
    pid, _ = dev.create_project(run=run)
    r = client.post(f"/v1/projects/{pid}/alert-rules", headers=dev.h, json={
        "name": "always", "metric": "connections", "comparator": ">", "threshold": -1})
    assert r.status_code == 201, r.text
    run()
    with platform.sessions() as db:
        src_open = [a.id for a in db.query(Alert).filter(Alert.tenant_id == dev.tenant_id, Alert.project_id == pid,
                                                          Alert.state != "resolved")]
    assert src_open
    _transfer(client, dev, corp, pid, run)
    run()
    with platform.sessions() as db:
        assert all(db.get(Alert, i).state == "resolved" for i in src_open)
        dst_open = db.query(Alert).filter(Alert.tenant_id == corp.tenant_id, Alert.project_id == pid,
                                          Alert.state != "resolved").all()
    rule = client.get(f"/v1/projects/{pid}/alert-rules", headers=corp.h).json()["items"][0]
    assert rule["state"] == "firing" and dst_open and set(rule["open_alerts"]) <= {a.id for a in dst_open}


def test_a_project_ignores_an_aws_connection_of_another_tenant(client, dev, paid_tenant, run, platform):
    """Readers of a project's AWS connection take it only while it is the project's current tenant's
    (one left by a transfer made before connections were revoked is the old owner's role)."""
    from control_plane.models import StrataAwsConnection
    from control_plane.strata.aws.core import owned

    other = paid_tenant()
    pid, _ = dev.create_project(run=run)
    arn = "arn:aws:iam::123456789012:role/StrataAccess-x"
    with platform.sessions() as db:
        db.add(StrataAwsConnection(project_id=pid, tenant_id=other.tenant_id, external_id="strata-" + "a" * 40,
                                   role_arn=arn, status="verified", verified_role_arn=arn))
        db.commit()
        assert owned(db, pid) is None
        db.get(StrataAwsConnection, pid).tenant_id = dev.tenant_id
        db.commit()
        assert owned(db, pid) is not None
