from __future__ import annotations

import uuid

from sqlalchemy import DateTime, create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool
from sqlalchemy.types import TypeDecorator

from .clock import as_utc


class UTCDateTime(TypeDecorator):
    """Always returns timezone-aware UTC, including on SQLite, which drops tzinfo."""

    impl = DateTime(timezone=True)
    cache_ok = True

    def process_bind_param(self, value, dialect):
        return as_utc(value)

    def process_result_value(self, value, dialect):
        return as_utc(value)


class Base(DeclarativeBase):
    pass


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:20]}"


def make_engine(url: str, require_tls: bool = False, pool_size: int = 20, max_overflow: int = 30) -> Engine:
    """`require_tls`: Postgres connections must be encrypted (CMP-01); a server that offers no TLS
    is refused rather than used in the clear. The pool must cover the API's worker threads (40 by
    default) plus the controller, or requests queue for connections under load."""
    kwargs: dict = {}
    if url.startswith("postgresql"):
        kwargs.update(pool_size=pool_size, max_overflow=max_overflow, pool_pre_ping=True, pool_timeout=10)
    if require_tls and url.startswith("postgresql"):
        kwargs["connect_args"] = {"sslmode": "require"}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        if ":memory:" in url or url == "sqlite://":
            kwargs["poolclass"] = StaticPool
    engine = create_engine(url, **kwargs)

    if url.startswith("sqlite"):

        in_memory = ":memory:" in url or url == "sqlite://"

        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _):  # pragma: no cover - trivial
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            if not in_memory:
                # A file database shared by concurrent requests (development, tests): in the default
                # journal mode a reader that then writes is refused at once ("database is locked")
                # whenever another connection is writing, without waiting. WAL lets readers and the
                # writer proceed together, and a writer waits its turn.
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA busy_timeout=30000")
            cur.close()

    return engine


def make_sessionmaker(engine: Engine) -> sessionmaker:
    return sessionmaker(bind=engine, expire_on_commit=False)
