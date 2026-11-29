"""The controller, for a load test whose databases were seeded straight into the store.

    python -m loadtest.fleet_controller

Without an engine URL Mercury runs on an in-memory simulation that knows only the databases it
created itself. The seeder writes a million databases to the store without the engine, so this
starts the controller with a simulation in which every seeded database and endpoint role exists,
suspended until resumed. Everything the control plane does (admission, capacity, the operation,
metering, idle suspension) is unchanged; only the engine behind it is simulated.
"""
from __future__ import annotations

import sys

from control_plane.adapters import mercury


class FleetPostgres(mercury.SimulatedPostgres):
    def role_state(self, role: str) -> tuple[bool, bool]:
        r = self.roles.get(role)
        if r is None:
            return True, False  # a seeded endpoint's role: present, suspended (no login)
        return True, bool(r.get("login"))

    def set_login(self, role: str, on: bool) -> None:
        self.roles.setdefault(role, {})["login"] = on

    def database_exists(self, name: str) -> bool:
        return True

    def _seeded(self, name: str) -> None:
        """A seeded database exists, empty, the first time the engine touches it (a backup of one
        that was used failed with KeyError and was retried every pass)."""
        self.databases.setdefault(name, {"owner": "", "rows": {}, "pitr": False, "journal": []})

    def dump(self, name: str) -> bytes:
        self._seeded(name)
        return super().dump(name)

    def dump_point(self, name: str):
        self._seeded(name)
        return super().dump_point(name)


def main() -> None:
    mercury.SimulatedPostgres = FleetPostgres
    from control_plane.__main__ import main as cp_main

    cp_main(["controller"])


if __name__ == "__main__":
    sys.exit(main())
