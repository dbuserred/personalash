"""Fivetran's REST API, as one account's API key and secret (docs/fivetran.md has the sources).

  base         https://api.fivetran.com/v1, HTTP Basic auth with the key and secret
  Accept       application/json;version=2 for destinations and connections (as Fivetran's own Go
               SDK sends), application/json otherwise
  answers      {"code": ..., "message": ..., "data": {...}}

Only documented endpoints and fields are used:
  GET  /groups                      POST /groups {name}                     DELETE /groups/{id}
  POST /destinations                PATCH /destinations/{id}                POST /destinations/{id}/test
  GET  /destinations/{id}           DELETE /destinations/{id}
  POST /connections                 PATCH /connections/{id}                 POST /connections/{id}/test
  GET  /connections/{id}            POST /connections/{id}/force (sync now) DELETE /connections/{id}

Every call goes through control_plane.outbound (public addresses only, no redirects, a deadline,
a size cap) to the one host Fivetran's API is on: nothing a tenant sends chooses the host or the
path (IDs are checked to be Fivetran-shaped), so there is no request forgery to aim elsewhere. The
key, the secret and the passwords sent to Fivetran never appear in an error, a log or a reply:
Fivetran's messages are redacted and struck through with them before they are shown.
"""
from __future__ import annotations

import base64
import json
import re
from urllib.parse import urlsplit

from ... import errors

API = "https://api.fivetran.com/v1"
HOSTS = ("api.fivetran.com",)
V2 = "application/json;version=2"
TIMEOUT_S = 60.0     # Fivetran runs setup tests inside the request
ID = re.compile(r"^[A-Za-z0-9_]{1,64}\Z")


class FivetranUnavailable(errors.Unavailable):
    pass


def check_id(v: str, what: str = "ID") -> str:
    if not ID.match(str(v or "")):
        raise errors.InvalidRequest(f"that isn't a Fivetran {what}")
    return str(v)


class Api:
    def __init__(self, key: str, secret: str, *, hide: tuple[str, ...] = ()):
        self.key, self.secret = key or "", secret or ""
        self.hide = tuple(h for h in (self.key, self.secret, *hide) if h)

    def _clean(self, text: str) -> str:
        from ...observability import redact

        text = str(text or "")
        for h in self.hide:
            text = text.replace(h, "[REDACTED]")
        return redact(text)[:300]

    def call(self, method: str, path: str, body: dict | None = None, *, v2: bool = False):
        from ... import outbound

        url = API + path
        if urlsplit(url).hostname not in HOSTS:  # belt and braces: the path is ours, never a tenant's
            raise errors.InvalidRequest("refusing a Fivetran call to another host")
        token = base64.b64encode(f"{self.key}:{self.secret}".encode()).decode()
        headers = {"Authorization": "Basic " + token, "Accept": V2 if v2 else "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            r = outbound.request(method, url, headers=headers,
                                 content=json.dumps(body).encode() if body is not None else None,
                                 timeout=TIMEOUT_S, max_bytes=2_000_000)
        except (outbound.OutboundRefused, outbound.OutboundFailed) as exc:
            raise FivetranUnavailable(f"could not reach Fivetran: {exc}", retry_after=10,
                                      next_step="Retry in a minute.") from None
        try:
            data = json.loads(r.content) if r.content else {}
        except ValueError:
            data = {}
        msg = self._clean((data or {}).get("message") if isinstance(data, dict) else "")
        tail = f": {msg}" if msg else ""
        if 200 <= r.status_code < 300:
            return (data or {}).get("data") if isinstance(data, dict) else None
        if r.status_code in (401, 403):
            raise errors.Forbidden(f"Fivetran refused the API key ({r.status_code})" + tail,
                                   next_step="An owner pastes a current API key and secret (Fivetran, Settings, API "
                                             "Config) under Pipelines, Fivetran.")
        if r.status_code == 404:
            raise errors.NotFound("Fivetran has no such object in this account" + tail)
        if r.status_code == 429:
            raise errors.Throttled("Fivetran is limiting requests" + tail, retry_after=60,
                                   next_step="Wait a minute and try again.")
        if r.status_code >= 500:
            raise FivetranUnavailable(f"Fivetran failed ({r.status_code})" + tail, retry_after=30,
                                      next_step="Retry in a minute.")
        raise errors.Conflict(f"Fivetran refused the request ({r.status_code})" + tail,
                              next_step="Check the account's permissions and limits in Fivetran.")

    # -- groups
    def groups(self) -> list[dict]:
        out, cursor = [], None
        for _ in range(20):
            data = self.call("GET", "/groups?limit=100" + (f"&cursor={cursor}" if cursor else "")) or {}
            out += [{"id": g.get("id"), "name": g.get("name")} for g in data.get("items", []) if isinstance(g, dict)]
            cursor = data.get("next_cursor")
            if not cursor or not re.match(r"^[A-Za-z0-9_=+/-]{1,500}$", str(cursor)):
                break
        return out

    def create_group(self, name: str) -> dict:
        return self.call("POST", "/groups", {"name": name}) or {}

    def delete_group(self, group_id: str) -> None:
        self.call("DELETE", "/groups/" + check_id(group_id, "group ID"))

    # -- destinations (service postgres_warehouse)
    def create_destination(self, group_id: str, config: dict, *, region: str | None, time_zone_offset: str = "0") -> dict:
        body = {"group_id": check_id(group_id, "group ID"), "service": "postgres_warehouse",
                "time_zone_offset": time_zone_offset, "run_setup_tests": True, "trust_certificates": True,
                "config": config}
        if region:
            body["region"] = region
        return self.call("POST", "/destinations", body, v2=True) or {}

    def update_destination(self, destination_id: str, config: dict) -> dict:
        return self.call("PATCH", "/destinations/" + check_id(destination_id, "destination ID"),
                         {"config": config, "run_setup_tests": True, "trust_certificates": True}, v2=True) or {}

    def test_destination(self, destination_id: str) -> dict:
        return self.call("POST", f"/destinations/{check_id(destination_id, 'destination ID')}/test",
                         {"trust_certificates": True}, v2=True) or {}

    def destination(self, destination_id: str) -> dict:
        return self.call("GET", "/destinations/" + check_id(destination_id, "destination ID"), v2=True) or {}

    def delete_destination(self, destination_id: str) -> None:
        self.call("DELETE", "/destinations/" + check_id(destination_id, "destination ID"))

    # -- connections (service postgres)
    def create_connection(self, group_id: str, config: dict, *, sync_frequency: int) -> dict:
        body = {"service": "postgres", "group_id": check_id(group_id, "group ID"), "paused": False,
                "sync_frequency": int(sync_frequency), "run_setup_tests": True, "trust_certificates": True,
                "config": config}
        return self.call("POST", "/connections", body, v2=True) or {}

    def update_connection(self, connection_id: str, body: dict) -> dict:
        return self.call("PATCH", "/connections/" + check_id(connection_id, "connection ID"), body, v2=True) or {}

    def test_connection(self, connection_id: str) -> dict:
        return self.call("POST", f"/connections/{check_id(connection_id, 'connection ID')}/test",
                         {"trust_certificates": True}, v2=True) or {}

    def connection(self, connection_id: str) -> dict:
        return self.call("GET", "/connections/" + check_id(connection_id, "connection ID"), v2=True) or {}

    def sync(self, connection_id: str) -> None:
        self.call("POST", f"/connections/{check_id(connection_id, 'connection ID')}/force")

    def delete_connection(self, connection_id: str) -> None:
        self.call("DELETE", "/connections/" + check_id(connection_id, "connection ID"))


def setup_tests(data: dict) -> list[dict]:
    """Fivetran's setup test results ({title, status, message}), as Strata shows them."""
    out = []
    for t in (data or {}).get("setup_tests") or []:
        if isinstance(t, dict):
            out.append({"title": str(t.get("title") or "")[:120], "status": str(t.get("status") or "")[:20],
                        "message": str(t.get("message") or "")[:300]})
    return out[:30]


def tests_passed(tests: list[dict]) -> bool:
    return bool(tests) and all(t["status"].upper() in ("PASSED", "SKIPPED", "WARNING") for t in tests)
