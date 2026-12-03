"""Usage:
    python -m control_plane            # run the API server on :8080
    python -m control_plane serve                       # API (CP_WORKERS processes; CP_CONTROLLER_INTERVAL=0 to serve only)
    python -m control_plane controller                  # the controller loop alone, no HTTP
    python -m control_plane migrate [revision]          # default: head
    python -m control_plane downgrade <revision>
    python -m control_plane rebuild <source-url> <target-url>   # REC-02
    python -m control_plane digest                                # release digest
    python -m control_plane seed-recovery [--if-empty|--replace]  # URLs on stdin (deploy.sh)
    python -m control_plane ship                                  # ship Tier 1 and 2 now (a planned switchover)
    python -m control_plane drill <scenario>                      # HA-09 recovery drill
    python -m control_plane ship-logs <csvlog> --url U --token T [--follow]   # OBS-02 database logs
    python -m control_plane datasets build --warehouse s3://<bucket>/iceberg [--only tpch,tpcds,nyc_taxi] [--scale 1]
    python -m control_plane datasets sync --from s3://<bucket>/iceberg [--to DIR]   # the region's read-only mirror
    python -m control_plane wipe-projects [--dry-run] [--yes] [--include-legal-hold]  # non-production only:
                                                  # delete every project and its backups (control_plane/wipe.py)
    python -m control_plane isolation-canary setup   # the two canary tenants; credentials JSON in (stdin) and out
    python -m control_plane isolation-canary run     # one run of the tenant isolation canary (its CronJob)
    python -m control_plane sandbox-worker           # run customer code (analytics, dbt) for the API and
                                                     # controller (CP_SANDBOX_URL; control_plane/sandbox.py)
"""
import sys

from .config import Settings
from .db import make_engine

SHIP_BATCH = 5000        # rows per table per pass of `ship`
SHIP_MAX_PASSES = 100    # `ship` stops (and says rows remain) after this many passes


def main(argv: list[str]) -> None:
    cmd = argv[0] if argv else "serve"
    settings = Settings.from_env()

    if cmd == "serve":
        import uvicorn

        from . import create_app

        if not settings.admin_token:
            raise SystemExit("CP_ADMIN_TOKEN must be set")
        tls = {}
        if settings.tls_cert_file or settings.tls_key_file:
            if not (settings.tls_cert_file and settings.tls_key_file):
                raise SystemExit("set both CP_TLS_CERT and CP_TLS_KEY")
            tls = {"ssl_certfile": settings.tls_cert_file, "ssl_keyfile": settings.tls_key_file}
        if settings.workers > 1:
            # Several API processes: each builds its app from the environment.
            uvicorn.run("control_plane.app:create_app", factory=True, host=settings.host, port=settings.port,
                        workers=settings.workers, access_log=False, **tls)
        else:
            # The platform keeps its own request log (redacted); uvicorn's would record full URLs,
            # including the tokens in verification links (SR-40).
            uvicorn.run(create_app(settings), host=settings.host, port=settings.port, access_log=False, **tls)
    elif cmd == "controller":
        import dataclasses
        import logging
        import signal
        import threading

        from . import create_app

        logging.basicConfig(level=logging.INFO)
        interval = settings.controller_interval or 1.0
        app = create_app(dataclasses.replace(settings, controller_interval=0))
        ctl, stop = app.state.controller, threading.Event()
        signal.signal(signal.SIGTERM, lambda *_: stop.set())
        signal.signal(signal.SIGINT, lambda *_: stop.set())
        logging.info("controller running, a pass every %.1fs", interval)
        import os
        from pathlib import Path

        heartbeat = os.environ.get("CP_HEARTBEAT_FILE")  # a liveness probe checks it is recent
        express = None
        if settings.express_interval_s > 0:
            def express_loop():  # wakes run here, never behind a pass (controller.EXPRESS)
                while not stop.is_set():
                    try:
                        busy = ctl.express_once()
                    except Exception:  # noqa: BLE001 - keep the lane alive; the work is retried
                        logging.exception("express lane failed")
                        busy = 0
                    if not busy:
                        stop.wait(settings.express_interval_s)

            express = threading.Thread(target=express_loop, name="express", daemon=True)
            express.start()
        while not stop.is_set():
            try:
                ctl.run_once()
                if heartbeat:
                    Path(heartbeat).touch()
            except Exception:  # noqa: BLE001 - keep the controller alive; the pass is retried
                logging.exception("controller pass failed")
            stop.wait(interval)
        if express is not None:
            express.join(timeout=30)  # it finishes the wake it is running
        app.state.close()
    elif cmd in ("migrate", "downgrade"):
        from alembic import command

        from . import migrate

        if cmd == "downgrade" and len(argv) < 2:
            raise SystemExit("usage: python -m control_plane downgrade <revision>")
        engine = make_engine(settings.database_url)
        if cmd == "migrate":
            migrate.upgrade(engine, argv[1] if len(argv) > 1 else "head")
        else:
            cfg = migrate.alembic_config(settings.database_url)
            with engine.begin() as conn:
                cfg.attributes["connection"] = conn
                command.downgrade(cfg, argv[1])
        print(f"{cmd}: ok")
    elif cmd == "rebuild":
        import json

        from .rebuild import rebuild

        if len(argv) < 3:
            raise SystemExit("usage: python -m control_plane rebuild <source-url> <target-url>")
        print(json.dumps(rebuild(argv[1], argv[2], settings), indent=2))
    elif cmd == "seed-recovery":
        # URLs on stdin, one per line (primary, new recovery store, new directory): never in argv.
        import json
        import sys

        from .seed import NewerLease, NotEmpty, seed_recovery

        lines = [ln.strip() for ln in sys.stdin.read().splitlines() if ln.strip()]
        if len(lines) != 3:
            raise SystemExit("usage: printf '%s\\n' <writer-url> <standby-url> <directory-url> | "
                             "python -m control_plane seed-recovery [--if-empty | --replace]")
        try:
            out = seed_recovery(*lines, settings, replace="--replace" in argv)
        except NewerLease as exc:
            raise SystemExit(f"refusing to replace: {exc}") from None
        except NotEmpty as exc:
            if "--if-empty" in argv:
                print(f"nothing to do: {exc}")
                return
            raise SystemExit(str(exc)) from None
        print(json.dumps(out, indent=2))
        if not out["confirmed_writes_match"]:
            raise SystemExit("the recovery store does not match the primary")
    elif cmd == "ship":
        # A planned switchover: ship every Tier 1 and 2 change to the recovery store now, so the
        # region taking over starts with them (the controller otherwise ships them every few minutes).
        import dataclasses

        from . import create_app

        app = create_app(dataclasses.replace(settings, controller_interval=0))
        rep = app.state.platform.replicator
        if rep is None:
            raise SystemExit("this control plane has no recovery store to ship to (a standby, or no CP_REPLICA_URL)")
        # Each pass ships a batch per table, deletions included, and lets the trailing (settling)
        # pass catch up at once: done once a pass leaves nothing pending. A store with more than
        # the passes allowed is reported, never called up to date.
        total, done = 0, False
        try:
            for _ in range(SHIP_MAX_PASSES):
                total += rep.ship(app.state.platform.sessions, (1, 2), limit=SHIP_BATCH, settle_all=True)
                if rep.fenced:
                    raise SystemExit("fenced: another region holds the writer lease")
                if not rep.pending:
                    done = True
                    break
        finally:
            app.state.close()
        if not done:
            raise SystemExit(f"shipped {total} rows in {SHIP_MAX_PASSES} passes and more remain: "
                             "run `python -m control_plane ship` again before stopping the writer")
        print(f"shipped {total} rows: the recovery store is up to date")
    elif cmd == "drill":
        import json

        from . import create_app
        from .drills import SCENARIOS, run_drill

        if len(argv) < 2 or argv[1] not in SCENARIOS:
            raise SystemExit(f"usage: python -m control_plane drill <{'|'.join(SCENARIOS)}>")
        app = create_app(settings)
        rec = run_drill(app.state.platform, argv[1])
        print(json.dumps({"scenario": rec.scenario, "passed": rec.passed, "measured": rec.measured,
                          "targets": rec.targets, "details": rec.details}, indent=2, default=str))
        raise SystemExit(0 if rec.passed else 1)
    elif cmd == "ship-logs":
        import argparse

        from .logship import UnknownLogTimezone, ship

        ap = argparse.ArgumentParser(prog="python -m control_plane ship-logs")
        ap.add_argument("path")
        ap.add_argument("--url", required=True)
        ap.add_argument("--token", required=True)
        ap.add_argument("--follow", action="store_true")
        a = ap.parse_args(argv[1:])
        try:
            print(f"shipped {ship(a.path, a.url, a.token, a.follow)} entries")
        except UnknownLogTimezone as exc:
            raise SystemExit(f"ship-logs: {exc}") from None
    elif cmd == "datasets":
        # Strata's shared sample datasets: build the Iceberg catalog, mirror it, show it.
        from .datasets_build import run_cli as datasets_cli

        datasets_cli(argv[1:], settings)  # exits the process (pyarrow's S3 threads can hold it open)
    elif cmd == "wipe-projects":
        from .wipe import main as wipe_main

        wipe_main(argv[1:], settings)
    elif cmd == "isolation-canary":
        from .isolation_canary import main as canary_main

        canary_main(argv[1:], settings)
    elif cmd == "sandbox-worker":
        from .sandbox import main as sandbox_main

        sandbox_main(settings)
    elif cmd == "digest":
        from .rebuild import release_digest

        print(release_digest())
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
