"""The load-test harness (loadtest/) at a small scale, so it keeps working as the code changes. The
full-scale run (100,000 projects) is `python -m loadtest`; its results are in loadtest/README.md."""
import asyncio
import dataclasses
import threading
import time

import httpx

from control_plane import create_app
from loadtest.bench import bench
from loadtest.seed import seed
from loadtest.traffic import run as traffic
from tests.conftest import MASTER_KEY, auth


def test_seeded_store_is_what_project_creation_leaves(tmp_path, settings):
    url = f"sqlite:///{tmp_path / 'seed.db'}"
    out = seed(url, MASTER_KEY, tenants=20, per_tenant=5, active_share=0.2, sample_tokens=5)
    assert out["counts"]["projects"] == 100 and out["counts"]["resources"] == 400 and len(out["tokens"]) == 5
    app = create_app(dataclasses.replace(settings, database_url=url))
    from fastapi.testclient import TestClient

    with TestClient(app) as c:
        t = out["tokens"][0]
        projects = c.get("/v1/projects", headers=auth(t["token"])).json()["items"]
        assert len(projects) == 5 and all(p["state"] == "ready" for p in projects)
        kinds = {r["kind"] for r in c.get(f"/v1/projects/{t['projects'][0]}/resources", headers=auth(t["token"]))
                 .json()["items"]}
        assert kinds == {"service", "database", "branch", "endpoint"}
        # A controller pass over the seeded store starts no spurious work (backups are recent,
        # journaling is on), so a benchmark measures steady state.
        from control_plane.models import Operation

        app.state.controller.run_once()
        with app.state.platform.sessions() as db:
            assert db.query(Operation).filter(Operation.type == "backup.create").count() == 0


def test_controller_bench_reports_every_part(tmp_path):
    url = f"sqlite:///{tmp_path / 'bench.db'}"
    seed(url, MASTER_KEY, tenants=30, per_tenant=4)
    out = bench(url, MASTER_KEY, passes=3, sweep_every_s=0)
    for part in ("_backups", "_idle", "gateway_sync", "total"):
        assert part in out and out[part]["first_s"] >= 0
    assert out["total"]["steady_s"] is not None


def test_traffic_runner_measures_against_the_targets(tmp_path, settings):
    import uvicorn

    url = f"sqlite:///{tmp_path / 'traffic.db'}"
    tokens = seed(url, MASTER_KEY, tenants=10, per_tenant=3, sample_tokens=10)["tokens"]
    app = create_app(dataclasses.replace(settings, database_url=url))
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="warning"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.05)
    port = server.servers[0].sockets[0].getsockname()[1]
    try:
        report = asyncio.run(traffic(f"http://127.0.0.1:{port}", tokens, concurrency=4, seconds=3))
    finally:
        server.should_exit = True
        t.join(10)
    for kind in ("read", "change"):
        assert report[kind]["requests"] > 0 and report[kind]["errors"] == 0, report
        assert report[kind]["p99_ms"] is not None and report[kind]["target_p99_ms"] in (750.0, 500.0)
    assert isinstance(httpx.__version__, str)
