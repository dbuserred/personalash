"""The tenant isolation canary (control_plane/isolation_canary.py; docs/runbooks/isolation-breach.md).

In process, against the test app: setup makes the two canary tenants (idempotently), a run's every
probe is refused on the current code with every positive control passing, and each probe reaches
a live route (aimed at the tenant's own resources, it gets in). Then deliberate isolation holes
(an authorization check that allows, a tenant check skipped, a data-plane key accepted for the
wrong project, an engine role granted across tenants) must each be reported as a breach, and a
broken canary must never pass for "all refused". Results become cp_isolation_canary_* metrics.
Static checks cover the CronJob, deploy.sh, the CI rehearsal step and the alert rules.

The data-plane, SQL and MCP probes need a real engine (CP_TEST_MERCURY_URL); without one the
canary reports them as not applicable, and the management and Strata probes still run."""
import dataclasses
import io
import json
import re
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from control_plane import clock, create_app, metrics
from control_plane import isolation_canary as IC
from tests.conftest import ADMIN, MERCURY_URL, auth

ROOT = Path(__file__).resolve().parents[1]
needs_pg = pytest.mark.skipif(not MERCURY_URL, reason="needs a real Postgres engine (CP_TEST_MERCURY_URL)")

# Probes that are refused even when aimed at the tenant's own resources (so they say nothing about a
# live route): a template naming a raw branch ID is refused for any tenant; the canary user has no
# data grant for query_database; the bucket is private; the path tricks and the server's files are
# refused for anyone; dblink isn't installed; pg_stat_database is revoked from the SQL editor; an
# end user's session token is no OAuth token for MCP; the public Postgres endpoint isn't enabled.
REFUSED_EVEN_FOR_OWNER = {
    "mgmt.template_from_branch", "mgmt_mcp.query_database", "data.storage.public_link",
    "data.storage.path_trick_1", "data.storage.path_trick_2", "data.storage.path_trick_3",
    "data.storage.path_trick_4", "sql.dblink", "sql.pg_stat_database", "sql.read_server_file",
    "mcp.end_user_session", "strata.connection_password"}


@pytest.fixture
def capp(settings):
    return create_app(dataclasses.replace(settings, metrics_token="mt"))


@pytest.fixture
def world(capp):
    """The two canary tenants, made by setup, and a client for runs."""
    with TestClient(capp) as c:
        def tick():
            capp.state.controller.run_until_idle(200)
            clock.advance(2)

        api = IC.Api(c, sleep=lambda s: None, patience_s=0)
        accounts = lambda e, p: IC.ensure_account(capp.state.platform.sessions, e, p)  # noqa: E731
        logs: list[str] = []
        creds = IC.setup(api, None, accounts=accounts, tick=tick, log=logs.append)
        yield {"app": capp, "c": c, "api": api, "creds": creds, "accounts": accounts, "tick": tick, "logs": logs}
        if MERCURY_URL:
            from tests.isolation_helpers import drop_all_branch_databases

            drop_all_branch_databases(capp)


def secrets_of(creds) -> list[str]:
    out = []
    for t in creds["tenants"].values():
        out += [t["password"], t["agent_token"], t["marker"]] + ([t["enduser_password"]] if "enduser_password" in t
                                                                 else [])
    return out


def sides(world):
    s = {k: IC.Side(k, dict(world["creds"]["tenants"][k])) for k in IC.SIDES}
    for x in s.values():
        IC.prepare(world["api"], x, world["creds"]["engine"])
    return s


# ---- setup --------------------------------------------------------------------------------------------

def test_setup_makes_two_obviously_named_paid_tenants_and_is_idempotent(world):
    c, creds = world["c"], world["creds"]
    assert creds["engine"] is bool(MERCURY_URL)
    a, b = creds["tenants"]["a"], creds["tenants"]["b"]
    assert a["tenant_id"] != b["tenant_id"] and a["project_id"] != b["project_id"] and a["marker"] != b["marker"]
    view = c.get(f"/v1/tenants/{a['tenant_id']}", headers=auth(ADMIN)).json()
    assert view["name"] == "zz-isolation-canary-a" and view["slug"].startswith("zz-isolation-canary-a-")
    # A paid plan: never paused or scaled to zero for being free and idle.
    assert view["effective_plan"] == "payg"
    # A second setup with the first's output keeps everything that works.
    again = IC.setup(world["api"], json.loads(json.dumps(creds)), accounts=world["accounts"], tick=world["tick"])
    assert again == creds
    # Setup's progress lines never carry a credential or a marker.
    assert world["logs"] and not any(s in line for line in world["logs"] for s in secrets_of(creds))


def test_setup_repairs_lost_credentials(world):
    """The secret was lost (a new region took over, say): the accounts get new passwords in the store,
    and everything else is found again by name."""
    creds = world["creds"]
    fresh = IC.setup(world["api"], None, accounts=world["accounts"], tick=world["tick"])
    for side in IC.SIDES:
        old, new = creds["tenants"][side], fresh["tenants"][side]
        assert (new["tenant_id"], new["project_id"]) == (old["tenant_id"], old["project_id"])
        assert new["password"] != old["password"]
    rep = IC.run(world["api"], fresh)
    assert rep.passed, rep.lines()


def test_the_setup_command_takes_and_gives_credentials_on_stdin_and_stdout(world, monkeypatch):
    """`python -m control_plane isolation-canary setup`, as deploy.sh runs it in an API pod: the
    earlier credentials on stdin, the new ones on stdout (into a Secret), progress on stderr with
    nothing secret in it."""
    import sys

    import httpx

    c, app = world["c"], world["app"]
    class Same:  # the test client, kept open after the command's `with`
        def __enter__(self):
            return c

        def __exit__(self, *exc):
            return False

    monkeypatch.setattr(httpx, "Client", lambda **kw: Same())
    monkeypatch.setattr(IC, "_platform", lambda settings: type("A", (), {"state": type("S", (), {
        "platform": app.state.platform, "close": staticmethod(lambda: None)})})())
    monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(world["creds"])))
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        IC.main(["setup"], app.state.platform.settings)
    assert json.loads(out.getvalue()) == world["creds"]
    assert "both tenants ready" in err.getvalue()
    assert not any(s in err.getvalue() for s in secrets_of(world["creds"]))


def test_only_the_canary_addresses_can_be_set_up_in_the_store(capp):
    with pytest.raises(IC.SetupError):
        IC.ensure_account(capp.state.platform.sessions, "someone@example.com", "x" * 20)


# ---- a run on the current code ----------------------------------------------------------------------

def test_every_probe_is_refused_and_every_control_passes(world):
    rep = IC.run(world["api"], world["creds"])
    assert rep.passed, rep.lines()
    assert not rep.breaches and not rep.inconclusive
    assert all(all(v.values()) for v in rep.controls.values()), rep.controls
    names = {o.probe for o in rep.outcomes}
    directions = {o.direction for o in rep.outcomes}
    assert {"a->b", "b->a"} <= directions
    assert {"mgmt.project.get", "mgmt.backup.download", "mgmt.idempotency_replay", "mgmt.template_from_branch",
            "mgmt.environment_secret", "mgmt_mcp.get_project", "strata.org_token", "strata.dashboards",
            "strata.api_keys"} <= names
    engine_probes = {"data.rest.service_key", "data.storage.object", "data.sql.service_key", "sql.set_role_b_owner",
                     "sql.connect_privilege", "mcp.agent_token", "escape.read_only_agent.set_role"}
    if MERCURY_URL:
        assert engine_probes <= names
        assert set(rep.controls["a"]) >= set(IC.ENGINE_SURFACES)
    else:
        assert not engine_probes & names
    # What it prints and what it reports carry no credential, marker or key.
    text = "\n".join(rep.lines()) + json.dumps(rep.payload())
    assert not any(s in text for s in secrets_of(world["creds"]))
    assert rep.lines()[-1].startswith("ISOLATION-CANARY OK ")


def test_each_probe_reaches_a_live_route(world):
    """Aimed at the tenant's own resources, each probe gets in: a refusal from B is a refusal, not a
    wrong path."""
    s = sides(world)
    for name, _, fn in IC.probes(world["api"], s["b"], s["b"], world["creds"]["engine"]):
        verdict, reason = fn()
        if name in REFUSED_EVEN_FOR_OWNER:
            continue
        assert verdict == "breach", f"{name}: aimed at its own project it got {verdict} ({reason})"


# ---- deliberate holes are reported as breaches ---------------------------------------------------------

def _breached(world) -> set[str]:
    rep = IC.run(world["api"], world["creds"])
    assert rep.breaches, rep.lines()
    assert IC.run_and_report(world["api"], world["creds"], ADMIN, out=lambda s: None) == 1
    return {o.probe for o in rep.breaches}


def test_an_authorization_check_that_allows_is_a_breach(world, monkeypatch):
    import control_plane.api.projects as P

    monkeypatch.setattr(P, "authorize", lambda *a, **k: None)
    got = _breached(world)
    assert {"mgmt.project.get", "mgmt.resources.list", "mgmt.backups.list", "strata.dashboards",
            "strata.api_keys"} <= got, got


def test_a_skipped_tenant_check_is_a_breach(world, monkeypatch):
    import control_plane.api.tenancy as T

    monkeypatch.setattr(T, "_tenant_member", lambda db, ctx, tenant_id: T.get_tenant(db, tenant_id))
    assert "mgmt.tenant.get" in _breached(world)


def test_a_strata_project_check_that_loads_any_project_is_a_breach(world, monkeypatch):
    """Strata's dashboards find the project by ID and forget to authorize the caller."""
    import control_plane.strata.dashboards as D
    from control_plane.api.projects import get_project

    monkeypatch.setattr(D, "_proj", lambda db, ctx, project_id, write: get_project(db, project_id))
    got = _breached(world)
    assert {"strata.dashboards", "strata.dashboard"} <= got, got
    assert "strata.dashboard.via_own_project" not in got and "mgmt.project.get" not in got, got


@needs_pg
def test_a_data_plane_key_accepted_for_another_project_is_a_breach(world, monkeypatch):
    import control_plane.strata.dataplane as D

    monkeypatch.setattr(D, "_caller", lambda pdb, apikey, authorization, allow_keyless:
                        D.Caller("service_role", {"role": "service_role"}))
    got = _breached(world)
    assert {"data.rest.service_key", "data.storage.object", "data.sql.service_key"} <= got, got


@needs_pg
def test_an_engine_role_granted_across_tenants_is_a_breach(world):
    """An engine-level hole: A's owner role made a member of B's. SET ROLE from A's SQL editor then
    works, and the canary says so."""
    from tests.isolation_helpers import admin_exec

    s = sides(world)
    a_owner, b_owner = s["a"].ids["owner"], s["b"].ids["owner"]
    admin_exec(f'GRANT "{b_owner}" TO "{a_owner}"')
    try:
        got = _breached(world)
    finally:
        admin_exec(f'REVOKE "{b_owner}" FROM "{a_owner}"')
    assert "sql.set_role_b_owner" in got, got
    assert IC.run(world["api"], world["creds"]).passed


def test_the_marker_in_a_refusal_is_still_a_breach():
    r = IC.Resp(404, '{"error": {"message": "not found: zzcanarybSECRET"}}')
    assert IC.refused(r, ["zzcanarybSECRET"])[0] == "breach"
    assert IC.refused(IC.Resp(404, "{}"), ["zzcanarybSECRET"])[0] == "refused"
    assert IC.refused(IC.Resp(200, "{}"), ["x"])[0] == "breach"
    assert IC.refused(IC.Resp(503, ""), ["x"])[0] == "inconclusive"
    assert IC.absent(IC.Resp(200, '{"items": []}'), ["x"])[0] == "refused"
    assert IC.rpc_refused(IC.Resp(200, '{"result": {"isError": false}}'), ["x"])[0] == "breach"
    assert IC.rpc_refused(IC.Resp(200, '{"result": {"isError": true}}'), ["x"])[0] == "refused"


# ---- a broken canary never passes -----------------------------------------------------------------------

def test_a_broken_canary_is_not_all_refused(world):
    """A's credentials no longer work: every probe from A is refused, which proves nothing. The
    positive controls fail, those probes are inconclusive, and the run exits 2 (not 0)."""
    creds = json.loads(json.dumps(world["creds"]))
    creds["tenants"]["a"]["password"] = "not-the-password-anymore"
    rep = IC.run(world["api"], creds)
    assert not rep.passed and not rep.breaches
    # Everything but the agent token (kept in the credentials, not minted at sign-in) fails for A.
    assert not any(v for k, v in rep.controls["a"].items() if k != IC.MCP) and all(rep.controls["b"].values())
    assert {o.outcome for o in rep.outcomes if o.direction == "a->b" and o.surface != IC.MCP} == {"inconclusive"}
    assert rep.lines()[-1].startswith("ISOLATION-CANARY BROKEN ")
    assert IC.run_and_report(world["api"], creds, ADMIN, out=lambda s: None) == 2


def test_a_run_that_cant_report_fails(world):
    assert IC.run_and_report(world["api"], world["creds"], "", out=lambda s: None) == 3
    assert IC.run_and_report(world["api"], world["creds"], ADMIN, out=lambda s: None) == 0


# ---- results become metrics ----------------------------------------------------------------------------

def _metrics(c) -> str:
    metrics._cache.clear()
    return c.get("/metrics", headers=auth("mt")).text


def _value(text, name, **labels) -> float:
    lab = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    m = re.search(rf"^{name}{{{re.escape(lab)}}} (\S+)$" if lab else rf"^{name} (\S+)$", text, re.M)
    assert m, f"{name}{{{lab}}} not in /metrics"
    return float(m.group(1))


def test_results_become_metrics_and_breaches_never_go_down(world):
    c = world["c"]
    assert "cp_isolation_canary_" not in _metrics(c)  # nothing until a run reports
    assert IC.run_and_report(world["api"], world["creds"], ADMIN, out=lambda s: None) == 0
    text = _metrics(c)
    # Every cp_isolation_canary_* metric the alert rules use is exported once a run has reported.
    rules = [r for f in sorted((ROOT / "deploy/monitoring/rules").glob("*.yaml"))
             for g in yaml.safe_load(f.read_text())["groups"] for r in g["rules"]]
    used = {m for r in rules for m in re.findall(r"\b(cp_isolation_canary_[a-z_]+)\b", r["expr"])}
    exported = {line.split("{")[0].split(" ")[0] for line in text.splitlines() if line and not line.startswith("#")}
    assert used and used <= exported, used - exported
    assert _value(text, "cp_isolation_canary_last_run_breaches") == 0
    assert _value(text, "cp_isolation_canary_breaches_total") == 0
    assert _value(text, "cp_isolation_canary_probes_inconclusive") == 0
    assert _value(text, "cp_isolation_canary_probe_ok", direction="a->b", probe="mgmt.project.get",
                  surface="management") == 1
    assert _value(text, "cp_isolation_canary_positive_control_ok", surface="management", tenant="a") == 1
    assert abs(_value(text, "cp_isolation_canary_last_run_timestamp") - clock.now().timestamp()) < 120
    # A breach: the gauge and the counter.
    breach = {"passed": False, "duration_s": 1.0, "probes": [
        {"probe": "mgmt.project.get", "direction": "a->b", "surface": "management", "outcome": "breach"}],
        "positive_controls": [{"tenant": "a", "surface": "management", "ok": True}],
        "breaches": [{"probe": "mgmt.project.get", "direction": "a->b", "reason": "accepted (HTTP 200)"}]}
    r = c.post("/v1/platform/isolation-canary", json=breach, headers=auth(ADMIN))
    assert r.status_code == 200 and r.json()["breaches_total"] == 1, r.text
    text = _metrics(c)
    assert _value(text, "cp_isolation_canary_last_run_breaches") == 1
    assert _value(text, "cp_isolation_canary_probe_ok", direction="a->b", probe="mgmt.project.get",
                  surface="management") == 0
    # Runs days later prune the old rows; the running total stays.
    clock.advance(4 * 86400)
    assert IC.run_and_report(world["api"], world["creds"], ADMIN, out=lambda s: None) == 0
    text = _metrics(c)
    assert _value(text, "cp_isolation_canary_breaches_total") == 1
    assert _value(text, "cp_isolation_canary_last_run_breaches") == 0
    from sqlalchemy import func, select

    from control_plane.models import RecoveryTest

    with world["app"].state.platform.sessions() as db:
        assert db.scalar(select(func.count()).select_from(RecoveryTest)
                         .where(RecoveryTest.scenario == IC.SCENARIO)) == 1
    # Kept apart from the recovery drills' record.
    items = c.get("/v1/platform/recovery-tests", headers=auth(ADMIN)).json()["items"]
    assert not [i for i in items if i["scenario"] == IC.SCENARIO]


def test_only_the_operator_reports_a_run(world):
    t = world["creds"]["tenants"]["a"]
    s = IC.sign_in(world["api"], t["email"], t["password"])
    tok = IC.org_token(world["api"], s, t["tenant_id"])["token"]
    body = {"passed": True, "duration_s": 1, "probes": [], "positive_controls": []}
    assert world["c"].post("/v1/platform/isolation-canary", json=body, headers=auth(tok)).status_code == 403
    assert world["c"].post("/v1/platform/isolation-canary", json=body).status_code == 401


def test_the_run_command_reads_credentials_from_a_file_and_prints_no_secret(world, tmp_path, monkeypatch):
    """`python -m control_plane isolation-canary run`: credentials from the mounted file, never argv
    or the environment; an unreadable file says which command to run."""
    monkeypatch.setenv("CP_ISOLATION_CANARY_CREDENTIALS", str(tmp_path / "missing.json"))
    out = io.StringIO()
    with pytest.raises(SystemExit) as e, redirect_stdout(out):
        IC.main(["run"], world["app"].state.platform.settings)
    assert e.value.code == 2 and "isolation-canary setup" in out.getvalue()
    with pytest.raises(SystemExit) as e:
        IC.main(["nope"], world["app"].state.platform.settings)
    assert "usage" in str(e.value)
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = IC.run_and_report(world["api"], world["creds"], ADMIN, out=print)
    assert code == 0 and "ISOLATION-CANARY OK" in out.getvalue()
    assert not any(s in out.getvalue() + err.getvalue() for s in secrets_of(world["creds"]))


# ---- static: the CronJob, deploy.sh, CI, alerts ----------------------------------------------------------

def _cronjob():
    docs = list(yaml.safe_load_all((ROOT / "deploy/aws/k8s/isolation-canary-cronjob.yaml").read_text()))
    return next(d for d in docs if d["kind"] == "CronJob")


def test_the_cronjob_runs_every_five_minutes_with_credentials_from_a_file():
    cj = _cronjob()
    assert cj["metadata"]["name"] == "isolation-canary" and cj["spec"]["schedule"] == "*/5 * * * *"
    assert cj["spec"]["concurrencyPolicy"] == "Forbid"
    pod = cj["spec"]["jobTemplate"]["spec"]["template"]
    assert pod["metadata"]["labels"]["app.kubernetes.io/part-of"] == "cp-isolation-canary"
    spec = pod["spec"]
    (ctr,) = spec["containers"]
    assert ctr["image"] == "__IMAGE__"
    assert ctr["command"] == ["python", "-m", "control_plane", "isolation-canary", "run"]
    assert "args" not in ctr
    env = {e["name"]: e for e in ctr["env"]}
    # The canary's credentials are a mounted file, never an environment variable or an argument.
    assert not any("isolation-canary" in json.dumps(e.get("valueFrom", {})) for e in env.values())
    assert env["CP_ADMIN_TOKEN"]["valueFrom"]["secretKeyRef"] == {"name": "cp-secrets", "key": "CP_ADMIN_TOKEN"}
    assert env["CP_ISOLATION_CANARY_CREDENTIALS"]["value"] == IC.CREDENTIALS_FILE
    (vol,) = [v for v in spec["volumes"] if "secret" in v]
    assert vol["secret"]["secretName"] == "cp-isolation-canary"
    mount = next(m for m in ctr["volumeMounts"] if m["name"] == vol["name"])
    assert mount["readOnly"] is True and IC.CREDENTIALS_FILE.startswith(mount["mountPath"] + "/")
    sc = ctr["securityContext"]
    assert sc["readOnlyRootFilesystem"] and not sc["allowPrivilegeEscalation"] and sc["capabilities"]["drop"] == ["ALL"]
    assert spec["securityContext"]["runAsNonRoot"] and spec["securityContext"]["fsGroup"] == 10001


def test_the_canary_goes_through_the_api_and_the_engine_policy_is_not_widened():
    """Every probe goes through the API; the engine's NetworkPolicy doesn't admit the canary's pods."""
    policy = yaml.safe_load((ROOT / "deploy/aws/k8s/engine-netpol.yaml").read_text())
    assert "cp-isolation-canary" not in json.dumps(policy)
    env = {e["name"]: e.get("value") for e in _cronjob()["spec"]["jobTemplate"]["spec"]["template"]["spec"]
           ["containers"][0]["env"]}
    assert env["CP_URL"] == "http://cp-control-plane:8080"


def test_deploy_sets_up_and_schedules_the_canary_in_the_writer_only():
    sh = (ROOT / "deploy/aws/deploy.sh").read_text()
    fixtures = sh[sh.index("\nfixtures() {"):sh.index("\n}\n", sh.index("\nfixtures() {"))]
    assert "isolation_canary_setup" in fixtures and "isolation-canary-cronjob.yaml" in sh
    setup = sh[sh.index("\nisolation_canary_setup() {"):sh.index("\n}\n", sh.index("\nisolation_canary_setup() {"))]
    # Credentials go from the API pod's stdout straight into a Secret: never argv, never the log.
    assert "python -m control_plane isolation-canary setup" in setup
    assert "--from-file=credentials.json=/dev/stdin" in setup
    assert "echo \"$creds\"" not in setup and "set -x" not in sh
    # The standby, and the old writer at a switchover, don't run it.
    assert "delete cronjob -n \"$NS\" canary isolation-canary --ignore-not-found" in sh
    assert "delete cronjob canary isolation-canary --ignore-not-found" in sh
    assert re.search(r"^  isolation-canary\) isolation_canary_cmd", sh, re.M)


def test_the_rehearsal_runs_the_canary_once_after_deploy():
    wf = yaml.safe_load((ROOT / ".github/workflows/test.yml").read_text())
    steps = wf["jobs"]["staging-rehearsal"]["steps"]
    names = [s.get("name", "") for s in steps]
    deploy = names.index("Deploy (as staging does)")
    canary = next(i for i, s in enumerate(steps) if "deploy.sh isolation-canary rehearsal" in s.get("run", ""))
    assert canary > deploy


def test_alerts_runbook_and_scenarios():
    sys_path = str(ROOT / "deploy/monitoring/tests")
    import sys

    sys.path.insert(0, sys_path)
    import generate

    alerts = generate.alerts()
    assert alerts["CPIsolationBreach"]["labels"]["severity"] == "page"
    assert "for" not in alerts["CPIsolationBreach"], "a breach pages at once"
    assert alerts["CPIsolationCanaryStale"]["labels"]["severity"] == "warning"
    assert alerts["CPIsolationCanaryBroken"]["labels"]["severity"] == "warning"
    for name in ("CPIsolationBreach", "CPIsolationCanaryStale", "CPIsolationCanaryBroken"):
        assert alerts[name]["annotations"]["runbook_url"].endswith("/docs/runbooks/isolation-breach.md")
    book = (ROOT / "docs/runbooks/isolation-breach.md").read_text()
    for must in ("freeze", "deploy.sh", "rotate", "incident", "isolation-canary"):
        assert must in book.lower(), must
    scen = yaml.safe_load((ROOT / "deploy/monitoring/tests/scenarios.yaml").read_text())
    fired = {n for s in scen for n in (s.get("fires") or {})}
    quiet = {n for s in scen for n in (s.get("quiet") or {})}
    assert {"CPIsolationBreach", "CPIsolationCanaryStale", "CPIsolationCanaryBroken"} <= fired & quiet


def test_skipped_surfaces_dont_break_the_run_but_breaches_still_count(world, monkeypatch):
    """Where API pods share no volume (the kind rehearsal), stored files and backups live on one pod
    each and their positive controls can't pass: CP_ISOLATION_CANARY_SKIP_SURFACES leaves those
    controls out. A breach on a skipped surface is still a breach."""
    import control_plane.api.projects as P

    monkeypatch.setenv("CP_ISOLATION_CANARY_SKIP_SURFACES", "storage,backups")
    real = IC.controls

    def failing(api, side, engine):  # as in the rehearsal: these two controls fail
        c = real(api, side, engine)
        return {**c, **{k: False for k in ("storage", "backups") if k in c}}

    monkeypatch.setattr(IC, "controls", failing)
    rep = IC.run(world["api"], world["creds"])
    assert rep.passed, rep.lines()
    assert all("storage" not in c and "backups" not in c for c in rep.controls.values())
    monkeypatch.setattr(P, "authorize", lambda *a, **k: None)  # a hole: backups reachable across tenants
    rep = IC.run(world["api"], world["creds"])
    assert rep.breaches and any(o.surface == "backups" for o in rep.breaches), rep.lines()
