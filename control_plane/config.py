from __future__ import annotations

import os
from dataclasses import dataclass, field


@dataclass(frozen=True)
class Settings:
    database_url: str = "sqlite:///./control_plane.db"
    # Bootstrap credential for platform operators. Must be set in production.
    admin_token: str = ""
    # Seconds between background reconcile passes; 0 disables the loop.
    reconcile_interval: float = 2.0
    # Max provisioning attempts before a resource is marked failed.
    max_attempts: int = 5
    # Base backoff in seconds (exponential: base * 2**attempt).
    backoff_base: float = 1.0
    # Apply pending schema migrations at startup. Disable when migrations are run as a
    # separate deploy step (`python -m control_plane migrate`).
    auto_migrate: bool = True
    # Where `duckdb` resources are stored: <dir>/<tenant_id>/<resource_id>.duckdb
    duckdb_dir: str = "./data/duckdb"
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            database_url=os.environ.get("CP_DATABASE_URL", cls.database_url),
            admin_token=os.environ.get("CP_ADMIN_TOKEN", ""),
            reconcile_interval=float(os.environ.get("CP_RECONCILE_INTERVAL", cls.reconcile_interval)),
            max_attempts=int(os.environ.get("CP_MAX_ATTEMPTS", cls.max_attempts)),
            backoff_base=float(os.environ.get("CP_BACKOFF_BASE", cls.backoff_base)),
            duckdb_dir=os.environ.get("CP_DUCKDB_DIR", cls.duckdb_dir),
            auto_migrate=os.environ.get("CP_AUTO_MIGRATE", "1").lower() not in ("0", "false", "no"),
        )
