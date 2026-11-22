"""Provisions real DuckDB databases: one file per resource, in a directory per tenant.

    <root>/<tenant_id>/<resource_id>.duckdb

Each database gets a `_control_plane` metadata table recording which resource and generation
it belongs to. Tenant-supplied SQL is deliberately never executed here: DuckDB can read
arbitrary local files and ATTACH other databases, which would break tenant isolation.
"""
from __future__ import annotations

import re
import shutil
from pathlib import Path
from typing import Any

from .provisioner import ProvisionError, ResourceSnapshot

_SAFE_ID = re.compile(r"^[a-z]{3}_[0-9a-f]{20}$")


class DuckDBProvisioner:
    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).resolve()

    def path_for(self, res: ResourceSnapshot) -> Path:
        # IDs are server-generated, but check anyway so a bad ID can never escape the root.
        if not (_SAFE_ID.match(res.tenant_id) and _SAFE_ID.match(res.id)):
            raise ProvisionError(f"unsafe identifier for {res.id!r}", permanent=True)
        return self.root / res.tenant_id / f"{res.id}.duckdb"

    def apply(self, res: ResourceSnapshot) -> dict[str, Any]:
        try:
            import duckdb
        except ImportError:  # pragma: no cover - depends on install
            raise ProvisionError("duckdb is not installed (pip install '.[duckdb]')", permanent=True)

        path = self.path_for(res)
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        meta = {
            "resource_id": res.id,
            "tenant_id": res.tenant_id,
            "name": res.name,
            "generation": str(res.generation),
            "capacity_units": str(res.size),
        }
        try:
            con = duckdb.connect(str(path))
        except duckdb.Error as exc:  # e.g. locked by another process: retry later
            raise ProvisionError(f"cannot open {path.name}: {exc}") from exc
        try:
            con.execute("CREATE TABLE IF NOT EXISTS _control_plane (key VARCHAR PRIMARY KEY, value VARCHAR)")
            con.executemany("INSERT OR REPLACE INTO _control_plane VALUES (?, ?)", list(meta.items()))
            con.execute("CHECKPOINT")
        finally:
            con.close()
        return {
            "path": str(path),
            "uri": f"duckdb:///{path}",
            "size_bytes": path.stat().st_size,
            "capacity_units": res.size,
            "duckdb_version": duckdb.__version__,
        }

    def destroy(self, res: ResourceSnapshot) -> None:
        path = self.path_for(res)
        for p in (path, path.with_name(path.name + ".wal")):
            p.unlink(missing_ok=True)
        tenant_dir = path.parent
        try:
            tenant_dir.rmdir()  # only succeeds once the tenant has no databases left
        except OSError:
            pass

    def destroy_tenant(self, tenant_id: str) -> None:  # pragma: no cover - ops helper
        if _SAFE_ID.match(tenant_id):
            shutil.rmtree(self.root / tenant_id, ignore_errors=True)
