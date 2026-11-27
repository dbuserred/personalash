"""A stand-in for Fivetran's REST API (https://api.fivetran.com/v1), built from what Fivetran's own
Go SDK and Terraform provider send and read (docs/fivetran.md): Basic auth with the key and secret;
{"code", "message", "data"} answers; groups; `postgres_warehouse` destinations with setup tests;
`postgres` connections with status {setup_state, sync_state, update_state}, `/force` to sync.

It replaces control_plane.outbound.request. Every call is recorded; a request with a field the
documentation doesn't have is refused (400), so Strata can only send documented fields. Setup
tests really connect: the destination test logs in to Postgres with the config it was given (as
Fivetran's would through the pooler) and tries CREATE SCHEMA and a temporary table."""
from __future__ import annotations

import base64
import itertools
import json
from datetime import timezone
from urllib.parse import urlsplit

from control_plane import outbound

DEST_FIELDS = {"group_id", "service", "region", "time_zone_offset", "config", "trust_certificates",
               "trust_fingerprints", "run_setup_tests", "daylight_saving_time_enabled", "private_link_id",
               "hybrid_deployment_agent_id", "networking_method", "proxy_agent_id"}
DEST_CONFIG = {"host", "port", "database", "user", "password", "connection_type", "always_encrypted", "auth_method",
               "tunnel_host", "tunnel_port", "tunnel_user"}
CONN_FIELDS = {"service", "group_id", "trust_certificates", "trust_fingerprints", "run_setup_tests", "paused",
               "sync_frequency", "schedule_type", "daily_sync_time", "pause_after_trial", "config", "auth",
               "networking_method", "proxy_agent_id", "private_link_id", "hybrid_deployment_agent_id"}
CONN_CONFIG = {"schema_prefix", "host", "port", "database", "user", "password", "connection_type", "update_method",
               "publication_name", "replication_slot", "always_encrypted", "tunnel_host", "tunnel_port", "tunnel_user"}
UPDATE_METHODS = {"WAL_PGOUTPUT", "QUERY_BASED"}


def _now():
    from control_plane import clock  # the tests' clock: Strata compares with its own

    return clock.now().astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class FakeFivetran:
    def __init__(self, key="ft_key_1234567", secret="ft_secret_abcdefgh", pg_host=None, pg_port=None):
        self.key, self.secret = key, secret
        self.calls: list[dict] = []
        self.groups = {"warehouse_main": {"id": "warehouse_main", "name": "Snowflake prod"}}
        self.destinations: dict = {}
        self.connections: dict = {}
        self.ids = itertools.count(1)
        self.pg_host, self.pg_port = pg_host, pg_port  # where "Fivetran" reaches the database in tests
        self.fail_next: tuple[int, str] | None = None
        self.sync_polls = 1  # how many status reads a sync stays "syncing"

    def _id(self, prefix):
        return f"{prefix}_{next(self.ids)}"

    # outbound.request's signature
    def request(self, method, url, *, headers=None, content=None, timeout=10.0, max_bytes=1_000_000, **kw):
        u = urlsplit(url)
        body = json.loads(content) if content else None
        self.calls.append({"method": method, "host": u.hostname, "path": u.path, "query": u.query, "body": body,
                           "headers": dict(headers or {})})
        if u.scheme != "https" or u.hostname != "api.fivetran.com":
            raise outbound.OutboundRefused("not Fivetran")
        auth = (headers or {}).get("Authorization", "")
        want = "Basic " + base64.b64encode(f"{self.key}:{self.secret}".encode()).decode()
        if auth != want:
            return self._out(401, {"code": "AuthFailed", "message": "Invalid API key or secret"})
        if self.fail_next:
            status, msg = self.fail_next
            self.fail_next = None
            return self._out(status, {"code": "Error", "message": msg})
        path = u.path.removeprefix("/v1")
        try:
            status, data = self.route(method, path, body)
        except ValueError as exc:
            return self._out(400, {"code": "InvalidInput", "message": str(exc)})
        return self._out(status, {"code": "Success", "message": "ok", "data": data})

    @staticmethod
    def _out(status, payload):
        return outbound.Response(status, json.dumps(payload).encode(), {"content-type": "application/json"})

    @staticmethod
    def _only(body, allowed, what):
        extra = set(body or {}) - allowed
        if extra:
            raise ValueError(f"unknown {what} fields {sorted(extra)}")

    def route(self, method, path, body):
        parts = [p for p in path.split("/") if p]
        if parts == ["groups"] and method == "GET":
            return 200, {"items": list(self.groups.values()), "next_cursor": None}
        if parts == ["groups"] and method == "POST":
            self._only(body, {"name"}, "group")
            gid = self._id("grp")
            self.groups[gid] = {"id": gid, "name": body["name"]}
            return 201, self.groups[gid]
        if parts[:1] == ["groups"] and len(parts) == 2 and method == "DELETE":
            if parts[1] not in self.groups:
                return 404, None
            self.groups.pop(parts[1])
            return 200, None
        if parts == ["destinations"] and method == "POST":
            self._only(body, DEST_FIELDS, "destination")
            self._only(body.get("config"), DEST_CONFIG, "destination config")
            if body["service"] != "postgres_warehouse" or body["group_id"] not in self.groups:
                raise ValueError("bad service or group")
            did = body["group_id"]  # a destination's ID is its group's
            d = {"id": did, "group_id": did, "service": body["service"], "region": body.get("region", "GCP_US_EAST4"),
                 "time_zone_offset": body["time_zone_offset"], "config": dict(body["config"])}
            self.destinations[did] = d
            return 201, self._tested_destination(d)
        if parts[:1] == ["destinations"] and len(parts) >= 2:
            d = self.destinations.get(parts[1])
            if d is None:
                return 404, None
            if len(parts) == 3 and parts[2] == "test" and method == "POST":
                return 200, self._tested_destination(d)
            if method == "PATCH":
                self._only(body, DEST_FIELDS - {"group_id", "service"}, "destination")
                self._only(body.get("config"), DEST_CONFIG, "destination config")
                d["config"].update(body.get("config") or {})
                return 200, self._tested_destination(d)
            if method == "GET":
                return 200, {k: v for k, v in d.items() if k != "config"}
            if method == "DELETE":
                self.destinations.pop(parts[1])
                return 200, None
        if parts == ["connections"] and method == "POST":
            self._only(body, CONN_FIELDS, "connection")
            self._only(body.get("config"), CONN_CONFIG, "connection config")
            if body["service"] != "postgres" or body["group_id"] not in self.groups:
                raise ValueError("bad service or group")
            if body["config"].get("update_method") not in UPDATE_METHODS:
                raise ValueError("bad update_method")
            cid = self._id("conn")
            c = {"id": cid, "group_id": body["group_id"], "service": "postgres", "paused": body.get("paused", True),
                 "sync_frequency": body.get("sync_frequency", 360), "config": dict(body["config"]),
                 "status": {"setup_state": "connected", "sync_state": "scheduled", "update_state": "on_schedule"},
                 "succeeded_at": None, "failed_at": None, "polls": 0}
            self.connections[cid] = c
            return 201, {**self._public(c), "setup_tests": [{"title": "Connecting to host", "status": "PASSED",
                                                              "message": ""}]}
        if parts[:1] == ["connections"] and len(parts) >= 2:
            c = self.connections.get(parts[1])
            if c is None:
                return 404, None
            if len(parts) == 3 and parts[2] == "force" and method == "POST":
                c["status"]["sync_state"], c["polls"] = "syncing", 0
                return 200, None
            if len(parts) == 3 and parts[2] == "test" and method == "POST":
                return 200, {**self._public(c), "setup_tests": []}
            if method == "GET":
                if c["status"]["sync_state"] == "syncing":
                    c["polls"] += 1
                    if c["polls"] > self.sync_polls:
                        c["status"]["sync_state"], c["succeeded_at"] = "scheduled", _now()
                return 200, self._public(c)
            if method == "PATCH":
                self._only(body, CONN_FIELDS - {"service", "group_id"}, "connection")
                self._only(body.get("config"), CONN_CONFIG, "connection config")
                c["config"].update(body.get("config") or {})
                for k in ("paused", "sync_frequency"):
                    if k in body:
                        c[k] = body[k]
                return 200, self._public(c)
            if method == "DELETE":
                self.connections.pop(parts[1])
                return 200, None
        return 404, None

    @staticmethod
    def _public(c):
        return {k: v for k, v in c.items() if k not in ("config", "polls")}

    def _tested_destination(self, d):
        """Fivetran's setup tests, for real: log in with the destination's config and make a schema
        and a temporary table, as Fivetran's PostgreSQL destination would."""
        import psycopg

        cfg = d["config"]
        tests = []
        try:
            with psycopg.connect(host=self.pg_host or cfg["host"], port=self.pg_port or cfg["port"],
                                 dbname=cfg["database"], user=cfg["user"], password=cfg["password"],
                                 connect_timeout=5, autocommit=True) as conn:
                tests.append({"title": "Connecting to host", "status": "PASSED", "message": ""})
                conn.execute("CREATE SCHEMA IF NOT EXISTS fivetran_setup_test")
                conn.execute("CREATE TEMPORARY TABLE ft_tmp (a int)")
                conn.execute("INSERT INTO ft_tmp VALUES (1)")
                tests.append({"title": "Validate Permissions", "status": "PASSED", "message": ""})
                tests.append({"title": "Validate Temporary Table Test", "status": "PASSED", "message": ""})
        except Exception as exc:  # noqa: BLE001 - a failed test, as Fivetran reports it
            tests.append({"title": "Connecting to host", "status": "FAILED", "message": str(exc)[:200]})
        return {"id": d["id"], "group_id": d["group_id"], "service": d["service"], "region": d["region"],
                "setup_status": "connected" if all(t["status"] == "PASSED" for t in tests) else "incomplete",
                "setup_tests": tests, "config": {k: ("******" if k == "password" else v) for k, v in cfg.items()}}
