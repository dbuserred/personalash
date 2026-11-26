"""A local stand-in for Slack, Microsoft Teams, ServiceNow, Freshservice and Jira, as far as alert
integrations use them, and a router that sends the platform's calls to those vendors' hosts to it.

The router replaces control_plane.outbound.request: a call to a vendor host (https, private
addresses refused, as production makes it) is sent to the local server over plain http, with the
host it was meant for in X-Test-Host. Calls to any other host go to the real function untouched,
so SSRF checks still apply to them."""
from __future__ import annotations

import itertools
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse, urlsplit


def vendor_of(host: str) -> str | None:
    host = (host or "").lower()
    if host == "hooks.slack.com":
        return "slack"
    if host == "slack.com":
        return "slack_bot"
    if host.endswith((".logic.azure.com", ".environment.api.powerplatform.com", ".webhook.office.com")):
        return "teams"
    for suffix, name in ((".service-now.com", "servicenow"), (".freshservice.com", "freshservice"),
                         (".atlassian.net", "jira")):
        if host.endswith(suffix):
            return name
    return None


class FakeVendors:
    """Records every request. `fail[vendor]` is a list of statuses its next requests answer;
    `fail_after_create` makes the next ticket create succeed and still answer 503 (a lost response);
    `passthrough` lists hosts the router leaves to the real outbound.request."""

    def __init__(self):
        self.requests: list[dict] = []
        self.fail: dict[str, list[int]] = {}
        self.fail_after_create = False
        self.passthrough: set[str] = set()
        self.incidents: dict[str, dict] = {}   # ServiceNow sys_id -> row
        self.tickets: dict[int, dict] = {}     # Freshservice id -> ticket
        self.issues: dict[str, dict] = {}      # Jira key -> issue
        self.slack_error: str | None = None
        seq = itertools.count(1)
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, code, body=None, raw=None):
                data = raw if raw is not None else json.dumps(body if body is not None else {}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self):  # noqa: C901 - one fake per vendor, kept together
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                u = urlparse(self.path)
                host = self.headers.get("X-Test-Host", "")
                v = vendor_of(host)
                req = {"method": self.command, "host": host, "vendor": v, "path": u.path,
                       "query": {k: x[0] for k, x in parse_qs(u.query).items()},
                       "headers": {k.lower(): x for k, x in self.headers.items()}, "raw": raw,
                       "json": json.loads(raw) if raw else None}
                outer.requests.append(req)
                if outer.fail.get(v):
                    return self._answer(outer.fail[v].pop(0), {"error": "unavailable"})
                body, m, p = req["json"], self.command, u.path
                if v == "slack":
                    return self._answer(200, raw=b"ok")
                if v == "teams":
                    return self._answer(202, raw=b"")
                if v == "slack_bot":
                    if outer.slack_error:
                        return self._answer(200, {"ok": False, "error": outer.slack_error})
                    return self._answer(200, {"ok": True, "channel": body["channel"],
                                              "ts": f"1700000000.{next(seq):06d}"})
                if v == "servicenow":
                    if m == "GET" and p == "/api/now/table/incident":
                        cid = req["query"].get("sysparm_query", "").split("=", 1)[-1]
                        return self._answer(200, {"result": [{"sys_id": r["sys_id"], "number": r["number"]}
                                                             for r in outer.incidents.values()
                                                             if r.get("correlation_id") == cid][:1]})
                    if m == "POST" and p == "/api/now/table/incident":
                        i = next(seq)
                        row = {**body, "sys_id": f"{i:032x}", "number": f"INC{i:07d}", "state": "1", "notes": []}
                        outer.incidents[row["sys_id"]] = row
                        if outer.fail_after_create:
                            outer.fail_after_create = False
                            return self._answer(503, {"error": "lost"})
                        return self._answer(201, {"result": {"sys_id": row["sys_id"], "number": row["number"]}})
                    if m == "PATCH" and p.startswith("/api/now/table/incident/"):
                        row = outer.incidents.get(p.rsplit("/", 1)[1])
                        if row is None:
                            return self._answer(404, {})
                        if "work_notes" in body:
                            row["notes"].append(body["work_notes"])
                        row.update({k: x for k, x in body.items() if k != "work_notes"})
                        return self._answer(200, {"result": {"sys_id": row["sys_id"]}})
                if v == "freshservice":
                    if m == "POST" and p == "/api/v2/tickets":
                        i = next(seq)
                        outer.tickets[i] = {**body, "id": i, "notes": []}
                        if outer.fail_after_create:
                            outer.fail_after_create = False
                            return self._answer(503, {})
                        return self._answer(201, {"ticket": {"id": i, "status": 2}})
                    parts = p.split("/")  # ['', 'api', 'v2', 'tickets', id, ('notes')]
                    t = outer.tickets.get(int(parts[4])) if len(parts) > 4 and parts[4].isdigit() else None
                    if t is None:
                        return self._answer(404, {})
                    if m == "POST" and p.endswith("/notes"):
                        t["notes"].append(body["body"])
                        return self._answer(201, {"conversation": {"id": next(seq)}})
                    if m == "PUT":
                        t.update(body)
                        return self._answer(200, {"ticket": {"id": t["id"], "status": t["status"]}})
                if v == "jira":
                    if m == "GET" and p == "/rest/api/3/search/jql":
                        label = req["query"]["jql"].split('labels = "', 1)[1].rstrip('"')
                        return self._answer(200, {"issues": [{"id": x["id"], "key": x["key"]}
                                                             for x in outer.issues.values()
                                                             if label in x["fields"]["labels"]][:1]})
                    if m == "POST" and p == "/rest/api/3/issue":
                        i = next(seq)
                        key = f"{body['fields']['project']['key']}-{i}"
                        outer.issues[key] = {"id": str(10000 + i), "key": key, "fields": body["fields"],
                                             "comments": [], "status": "Open"}
                        if outer.fail_after_create:
                            outer.fail_after_create = False
                            return self._answer(503, {})
                        return self._answer(201, {"id": str(10000 + i), "key": key})
                    parts = p.split("/")  # ['', 'rest', 'api', '3', 'issue', key, ...]
                    issue = outer.issues.get(parts[5]) if len(parts) > 5 else None
                    if issue is None:
                        return self._answer(404, {"errorMessages": ["Issue does not exist"]})
                    if p.endswith("/comment") and m == "POST":
                        issue["comments"].append(body["body"])
                        return self._answer(201, {"id": str(next(seq))})
                    if p.endswith("/transitions") and m == "GET":
                        return self._answer(200, {"transitions": [
                            {"id": "11", "name": "In progress", "to": {"statusCategory": {"key": "indeterminate"}}},
                            {"id": "31", "name": "Resolve", "to": {"name": "Resolved",
                                                                   "statusCategory": {"key": "done"}}}]})
                    if p.endswith("/transitions") and m == "POST":
                        issue["status"] = {"31": "Resolved", "11": "In progress"}[body["transition"]["id"]]
                        return self._answer(204, raw=b"")
                return self._answer(404, {})

            do_GET = do_POST = do_PUT = do_PATCH = _handle  # noqa: N815

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def on(self, vendor: str, method: str | None = None) -> list[dict]:
        return [r for r in self.requests if r["vendor"] == vendor and (method is None or r["method"] == method)]

    def route(self, real):
        """A replacement for outbound.request that sends vendor calls here."""
        outer = self

        def request(method, url, *, allow_private=False, headers=None, **kw):
            u = urlsplit(url)
            host = (u.hostname or "").lower()
            if vendor_of(host) is None or host in outer.passthrough:
                return real(method, url, allow_private=allow_private, headers=headers, **kw)
            # What production would do: https only, and never a private address.
            assert u.scheme == "https" and not allow_private, (u.scheme, allow_private)
            local = outer.url + (u.path or "/") + (f"?{u.query}" if u.query else "")
            return real(method, local, allow_private=True, headers={**(headers or {}), "X-Test-Host": host}, **kw)

        return request

    def close(self):
        self.server.shutdown()
        self.server.server_close()
