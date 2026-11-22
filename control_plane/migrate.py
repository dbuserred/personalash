"""Programmatic Alembic entry points, so migrations work from an installed package
without an alembic.ini in the current directory."""
from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy.engine import Engine

SCRIPT_LOCATION = str(Path(__file__).parent / "migrations")


def alembic_config(url: str | None = None) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", SCRIPT_LOCATION)
    if url:
        # ConfigParser treats % as interpolation; URLs may contain encoded chars.
        cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


# One key for "this store's schema is being changed", so processes that start together (API
# workers, the controller, replicas) migrate one at a time.
MIGRATION_LOCK = 0x6370_6D69_6772  # "cpmigr"


def upgrade(engine: Engine, revision: str = "head") -> None:
    cfg = alembic_config(engine.url.render_as_string(hide_password=False))
    with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            from sqlalchemy import text

            # Held until this transaction ends. The next process then finds the schema at head and
            # does nothing, instead of racing to create the same tables.
            conn.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": MIGRATION_LOCK})
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, revision)
