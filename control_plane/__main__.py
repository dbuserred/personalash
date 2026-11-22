"""Usage:
    python -m control_plane            # run the API server on :8080
    python -m control_plane serve
    python -m control_plane migrate [revision]          # default: head
    python -m control_plane downgrade <revision>
    python -m control_plane rebuild <source-url> <target-url>   # REC-02
    python -m control_plane digest                                # release digest
    python -m control_plane drill <scenario>                      # HA-09 recovery drill
"""
import sys

from .config import Settings
from .db import make_engine


def main(argv: list[str]) -> None:
    cmd = argv[0] if argv else "serve"
    settings = Settings.from_env()

    if cmd == "serve":
        import uvicorn

        from . import create_app

        if not settings.admin_token:
            raise SystemExit("CP_ADMIN_TOKEN must be set")
        uvicorn.run(create_app(settings), host="0.0.0.0", port=8080)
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
    elif cmd == "digest":
        from .rebuild import release_digest

        print(release_digest())
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
