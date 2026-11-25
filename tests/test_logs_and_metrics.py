"""Engine-side logs (OBS-02) and request rate, latency and error series (OBS-03)."""
import random
import uuid

from control_plane import clock
from control_plane.logship import parse
from control_plane.series import TOLERANCE
from tests.conftest import ADMIN, auth

DP = auth(ADMIN)


def test_database_data_api_and_auth_logs_are_searchable_per_project(client, dev, run):
    """OBS-02 acceptance: logs per project and service, including database, Data API and auth
    logs; found by time and request ID; no secret or token appears."""
    pid, _ = dev.create_project(run=run)
    for svc in ("auth", "data_api"):
        client.post(f"/v1/projects/{pid}/services", json={"service": svc}, headers=dev.h)
    run()
    br = dev.one(pid, "branch")
    db_name = "b_" + br["id"].split("_", 1)[1][:20]
    rid = uuid.uuid4().hex
    entries = [
        {"database": db_name, "service": "mercury", "level": "error", "request_id": rid,
         "message": 'duplicate key value violates unique constraint "users_pkey"'},
        {"database": db_name, "service": "mercury", "level": "info",
         "message": "statement: ALTER ROLE app PASSWORD 'hunter2-secret'"},
        {"resource_id": dev.one(pid, "service", "data_api")["id"], "service": "data_api", "level": "warn",
         "request_id": rid, "message": "GET /rest/v1/users 409 with Authorization: Bearer eyJhbGciOi.abc.def"},
        {"resource_id": dev.one(pid, "service", "auth")["id"], "service": "auth", "level": "info",
         "message": "sign-in for user 42 with password=correct-horse"},
        {"resource_id": "res_00000000000000000000", "service": "auth", "message": "orphan"},
        {"database": db_name, "service": "mercury", "region": "us-west-2", "message": "wrong region"},
    ]
    r = client.post("/v1/dataplane/logs", json={"entries": entries}, headers=DP)
    assert r.status_code == 200 and r.json()["accepted"] == 4 and len(r.json()["refused"]) == 2
    assert client.post("/v1/dataplane/logs", json={"entries": entries}, headers=dev.h).status_code == 401

    found = client.get(f"/v1/projects/{pid}/logs", params={"request_id": rid}, headers=dev.h).json()["items"]
    assert {e["service"] for e in found} == {"mercury", "data_api"}
    db_logs = client.get(f"/v1/projects/{pid}/logs", params={"service": "mercury"}, headers=dev.h).json()["items"]
    everything = str(client.get(f"/v1/projects/{pid}/logs", params={"limit": 1000}, headers=dev.h).json())
    for secret in ("hunter2-secret", "eyJhbGciOi.abc.def", "correct-horse"):
        assert secret not in everything
    assert any("duplicate key" in e["message"] and e["level"] == "error" for e in db_logs)
    assert all(e["region"] == "us-east-1" for e in db_logs)
    # Another tenant's project never shows them.
    other = client.post("/v1/signup", json={"email": "o@example.com", "name": "O"},
                        headers={"Idempotency-Key": uuid.uuid4().hex}).json()
    assert client.get(f"/v1/projects/{pid}/logs", headers=auth(other["token"])).status_code == 404


def test_failed_database_connections_are_in_the_projects_logs(client, dev, run):
    pid, _ = dev.create_project(run=run)
    ep = dev.one(pid, "endpoint")
    client.post("/v1/dataplane/connect", json={"endpoint_id": ep["id"], "user": ep["outputs"]["user"],
                                              "password": "wrong"})
    logs = client.get(f"/v1/projects/{pid}/logs", params={"service": "mercury", "level": "warn"},
                      headers=dev.h).json()["items"]
    assert any("authentication failed" in e["message"] and "wrong" not in e["message"] for e in logs)


def test_postgres_csvlog_lines_ship_to_their_branch():
    """The shipper reads Postgres csvlog and files each line under its branch database."""
    text = (
        '2026-11-22 10:00:01.123 UTC,"e_abc","b_0123456789abcdef0123",42,"10.0.0.1:5000",abc.1,3,"INSERT",'
        '2026-11-22 09:59:00 UTC,3/7,0,ERROR,23505,"duplicate key value violates unique constraint ""t_pkey""",'
        '"Key (id)=(1) already exists.",,,,,"INSERT INTO t VALUES (1)",,,"psql","client backend",,0\n'
        '2026-11-22 10:00:02.000 UTC,"postgres","postgres",43,,abc.2,1,,2026-11-22 09:59:00 UTC,,0,LOG,00000,'
        '"checkpoint starting",,,,,,,,,"","checkpointer",,0\n'
    )
    out = parse(text)
    assert len(out) == 1  # the platform's own database is not a project's
    e = out[0]
    assert e["database"] == "b_0123456789abcdef0123" and e["level"] == "error" and e["service"] == "mercury"
    assert 't_pkey' in e["message"] and "already exists" in e["message"]
    assert e["attrs"]["sqlstate"] == "23505" and e["at"].startswith("2026-11-22T10:00:01.123")


def test_request_rate_latency_and_errors_match_the_services_own_measurements(client, dev, run):
    """OBS-03 acceptance: metrics for a load test match the service's own measurements within the
    published tolerance."""
    pid, _ = dev.create_project(run=run)
    client.post(f"/v1/projects/{pid}/services", json={"service": "data_api"}, headers=dev.h)
    run()
    api = dev.one(pid, "service", "data_api")
    rng = random.Random(7)
    measured = [round(rng.lognormvariate(3.0, 0.8), 3) for _ in range(5000)]  # ~20 ms median, long tail
    # Start just after a minute (and 5-minute) boundary. The series is stored per minute; the five
    # posts below take about a second, and on CI they once straddled a minute boundary, leaving 4000
    # of the 5000 in the last 5-minute point.
    clock.advance(300 - clock.now().timestamp() % 300 + 1)
    try:
        _post_and_check(client, dev, pid, api, measured)
    finally:
        clock.reset()


def _post_and_check(client, dev, pid, api, measured):
    for i in range(0, len(measured), 1000):
        r = client.post("/v1/dataplane/metrics", headers=DP, json={"points": [
            {"resource_id": api["id"], "metric": "data_api.requests", "latencies_ms": measured[i:i + 1000],
             "errors": 3}]})
        assert r.status_code == 200
    series = client.get(f"/v1/projects/{pid}/metrics/series", params={"metric": "data_api.requests",
                                                                       "minutes": 5, "step_s": 300},
                        headers=dev.h).json()
    assert series["tolerance"] == TOLERANCE
    pt = series["points"][-1]
    exact = sorted(measured)

    def q(p):
        return exact[min(len(exact) - 1, int(p * len(exact)))]

    assert pt["count"] == 5000 and pt["errors"] == 15 and abs(pt["rate_per_s"] - 5000 / 300) < 1e-3
    for p, key in ((0.5, "p50_ms"), (0.95, "p95_ms"), (0.99, "p99_ms")):
        tol = TOLERANCE["relative"] * q(p) + TOLERANCE["absolute_ms"]
        assert abs(pt[key] - q(p)) <= tol, (key, pt[key], q(p))
    assert abs(pt["mean_ms"] - sum(measured) / len(measured)) < 1e-3 and pt["max_ms"] == max(measured)
    # The console shows the same figures beside the limits.
    view = client.get(f"/v1/projects/{pid}/metrics", headers=dev.h).json()
    perf = view["performance_5m"]["data_api.requests"]
    assert perf["count"] == 5000 and perf["p95_ms"] == pt["p95_ms"] and view["limits"]


def test_management_requests_are_measured_per_project_per_minute(client, dev, run):
    pid, _ = dev.create_project(run=run)
    for _ in range(12):
        client.get(f"/v1/projects/{pid}", headers=dev.h)
    clock.advance(60)
    for _ in range(3):
        client.get(f"/v1/projects/{pid}/resources/res_00000000000000000000", headers=dev.h)  # 404s
    pts = client.get(f"/v1/projects/{pid}/metrics/series", params={"minutes": 10}, headers=dev.h).json()["points"]
    assert sum(p["count"] for p in pts) >= 15 and len(pts) >= 2
    assert all(p["p95_ms"] is not None and p["p95_ms"] >= p["p50_ms"] for p in pts)
    assert client.post("/v1/dataplane/metrics", headers=DP, json={"points": [
        {"resource_id": "res_00000000000000000000", "metric": "x", "latencies_ms": [1]}]}).status_code == 404
