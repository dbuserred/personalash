"""Operator metrics (GET /metrics): read from the regional store, behind their own token, in the
Prometheus text format. The alerts in deploy/monitoring are written against these names."""
import dataclasses
import re

import pytest
from fastapi.testclient import TestClient

from control_plane import clock, create_app, metrics

TOKEN = "metrics-token"
LINE = re.compile(r'^[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*="([^"\\]|\\.)*",?)*\})? -?[0-9.eE+-]+$|^.* NaN$')


@pytest.fixture
def mapp(settings):
    metrics._cache.clear()
    return create_app(dataclasses.replace(settings, metrics_token=TOKEN))


def scrape(client) -> dict:
    metrics._cache.clear()
    r = client.get("/metrics", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200, r.text
    out = {}
    for line in r.text.splitlines():
        if line.startswith("#") or not line:
            continue
        assert LINE.match(line), f"not Prometheus text format: {line!r}"
        name_labels, value = line.rsplit(" ", 1)
        out[name_labels] = float(value)
    return out


def get(m: dict, name: str, **labels) -> float:
    want = ",".join(f'{k}="{v}"' for k, v in sorted(labels.items()))
    key = f"{name}{{{want}}}" if want else name
    return m[key]


def test_metrics_need_their_own_token(client, settings):
    assert client.get("/metrics").status_code == 404  # not configured: not there at all
    with TestClient(create_app(dataclasses.replace(settings, metrics_token=TOKEN))) as c:
        assert c.get("/metrics").status_code == 401
        assert c.get("/metrics", headers={"Authorization": "Bearer wrong"}).status_code == 401
        # the operator token is not the metrics token
        assert c.get("/metrics", headers={"Authorization": f"Bearer {settings.admin_token}"}).status_code == 401


def test_metrics_describe_the_region(mapp, signup):
    with TestClient(mapp) as c:
        from tests.conftest import Dev

        r = c.post("/v1/signup", json={"email": "m@example.com", "name": "M"})
        dev = Dev(c, r.json())
        mapp.state.controller.run_until_idle(50)
        dev.create_project(run=lambda: mapp.state.controller.run_until_idle(100))
        c.get("/v1/projects", headers=dev.h)
        mapp.state.controller.run_once()  # flushes the SLI counters and writes a heartbeat
        m = scrape(c)
        info = [k for k in m if k.startswith("cp_info{")]
        assert info and 'role="writer"' in info[0]
        assert get(m, "cp_writer_fenced") == 0
        beats = {k: v for k, v in m.items() if k.startswith("cp_controller_last_pass_timestamp_seconds")}
        assert beats and max(beats.values()) > clock.now().timestamp() - 60
        assert get(m, "cp_sli_target", **{"class": "critical"}) == 0.995  # no recovery pair in tests
        assert get(m, "cp_sli_requests_total", **{"class": "critical"}) > 0
        assert get(m, "cp_sli_good_requests_total", **{"class": "critical"}) > 0
        assert get(m, "cp_operations", state="running") == 0
        assert get(m, "cp_operation_oldest_active_age_seconds") == 0
        assert get(m, "cp_operations_finished_total", state="succeeded") >= 2
        assert get(m, "cp_customer_keys", state="sealed") == 0
        assert get(m, "cp_branches_backed_up") >= 1 and get(m, "cp_backups_overdue") == 0
        assert get(m, "cp_projects") >= 1 and get(m, "cp_tenants") >= 1
        assert get(m, "cp_resources", kind="endpoint", state="ready") >= 1


def test_overdue_backups_and_a_stalled_controller_show(mapp):
    """What the alerts look for: a branch whose backups stopped, and a controller that stopped."""
    with TestClient(mapp) as c:
        from tests.conftest import Dev

        dev = Dev(c, c.post("/v1/signup", json={"email": "o@example.com", "name": "O"}).json())
        mapp.state.controller.run_until_idle(50)
        dev.create_project(run=lambda: mapp.state.controller.run_until_idle(100))
        before = scrape(c)
        last_pass = max(v for k, v in before.items() if k.startswith("cp_controller_last_pass_timestamp"))
        clock.advance(3 * 86400)  # three days with no controller: no backups taken, no passes
        try:
            m = scrape(c)
            assert get(m, "cp_backups_overdue") >= 1
            assert clock.now().timestamp() - last_pass > 2 * 86400
        finally:
            clock.reset()


def test_metrics_are_read_from_the_store_and_cached_briefly(mapp, monkeypatch):
    with TestClient(mapp) as c:
        calls = []
        real = metrics.collect
        monkeypatch.setattr(metrics, "collect", lambda p: calls.append(1) or real(p))
        metrics._cache.clear()
        h = {"Authorization": f"Bearer {TOKEN}"}
        assert c.get("/metrics", headers=h).status_code == 200
        assert c.get("/metrics", headers=h).status_code == 200
        assert len(calls) == 1  # the second scrape within CACHE_S is served from the cache


def test_a_standby_reports_metrics_as_a_standby(settings):
    """The recovery region's standby serves nothing until promoted, but it is monitored: /metrics
    answers there and says what it is."""
    app = create_app(dataclasses.replace(settings, metrics_token=TOKEN, standby=True))
    with TestClient(app) as c:
        assert c.get("/v1/projects").status_code == 503  # still serves nothing else
        app.state.controller.run_once()  # a standby's controller does no work, but reports in
        m = scrape(c)
        assert any('role="standby"' in k for k in m if k.startswith("cp_info{"))
        assert any(k.startswith("cp_controller_last_pass_timestamp_seconds{") and 'role="standby"' in k for k in m)
