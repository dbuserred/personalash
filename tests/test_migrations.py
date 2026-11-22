"""Migrations must reproduce the models exactly, and run cleanly up and down.

Runs on SQLite always, and also on Postgres when CP_TEST_POSTGRES_URL is set (as in CI).
"""
import os

import pytest
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text

from control_plane import migrate, models  # noqa: F401
from control_plane.db import Base, make_engine

URLS = ["sqlite://"]
if os.environ.get("CP_TEST_POSTGRES_URL"):
    URLS.append(os.environ["CP_TEST_POSTGRES_URL"])


@pytest.fixture(params=URLS, ids=lambda u: u.split(":")[0])
def engine(request):
    eng = make_engine(request.param)
    with eng.begin() as conn:  # start from an empty database
        if eng.dialect.name == "postgresql":
            conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    yield eng
    eng.dispose()


def _downgrade(engine, rev):
    cfg = migrate.alembic_config(engine.url.render_as_string(hide_password=False))
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, rev)


def _diff(engine):
    with engine.connect() as conn:
        ctx = MigrationContext.configure(conn, opts={"compare_type": True})
        return compare_metadata(ctx, Base.metadata)


def test_head_matches_models(engine):
    migrate.upgrade(engine)
    assert _diff(engine) == [], "models changed without a migration: run `alembic revision --autogenerate`"


def test_single_head():
    heads = ScriptDirectory.from_config(migrate.alembic_config()).get_heads()
    assert len(heads) == 1, f"multiple migration heads: {heads}"


def test_upgrade_downgrade_roundtrip(engine):
    migrate.upgrade(engine)
    migrate.upgrade(engine)  # idempotent at head
    _downgrade(engine, "base")
    assert set(inspect(engine).get_table_names()) <= {"alembic_version"}
    if engine.dialect.name == "postgresql":
        with engine.connect() as conn:
            assert conn.execute(text("SELECT typname FROM pg_type WHERE typtype = 'e'")).all() == []
    migrate.upgrade(engine)
    assert _diff(engine) == []
