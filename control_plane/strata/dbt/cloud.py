"""dbt Cloud, as an alternative to running dbt in Strata: connect an account (its access URL,
account ID and a service token), list its jobs, trigger a run, follow the run's status.

Only documented endpoints of the dbt Cloud Administrative API v2 are called (docs/dbt.md records
what was confirmed and where):

  GET  /api/v2/accounts/{account_id}/                    the account (to check the token)
  GET  /api/v2/accounts/{account_id}/jobs/               jobs (limit, offset, order_by)
  POST /api/v2/accounts/{account_id}/jobs/{job_id}/run/  trigger a run ({"cause": ...}, required)
  GET  /api/v2/accounts/{account_id}/runs/               runs (job_definition_id, limit, order_by)
  GET  /api/v2/accounts/{account_id}/runs/{id}/          one run
  POST /api/v2/accounts/{account_id}/runs/{id}/cancel/   cancel a run

Answers are enveloped ({"data": ..., "status": {...}}); a run's `status` is 1 queued, 2 starting,
3 running, 10 success, 20 error, 30 cancelled. Authentication is `Authorization: Bearer <token>`.

The host is never free-form (TM-DBT-8): it must be cloud.getdbt.com, emea.dbt.com, au.dbt.com or
an account access URL `<prefix>.<region cell>.dbt.com` for the regions dbt documents; every call
goes through `outbound` (https only, public addresses only, pinned, no redirects, bounded). The
token is kept in the regional secret store by reference, write-only: no API returns it, logs and
errors never include it.
"""
from __future__ import annotations

import re
from urllib.parse import urlencode, urlsplit

from ... import errors, outbound

USER_AGENT = "strata-dbt-cloud/1"
EXACT_HOSTS = ("cloud.getdbt.com", "emea.dbt.com", "au.dbt.com")
CELLS = ("us1", "us2", "us3", "us5", "eu1", "eu2", "eu3", "eu4", "au1", "au2", "jp1")
CELL_HOST = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}\.(" + "|".join(CELLS) + r")\.dbt\.com$")
STATUS = {1: "queued", 2: "starting", 3: "running", 10: "success", 20: "error", 30: "cancelled"}
SECRET_NAME = "strata-dbt-cloud-token"


def check_host(value: str) -> str:
    v = (value or "").strip().lower()
    if "://" in v:
        u = urlsplit(v)
        if u.scheme != "https" or u.username or u.password or u.port not in (None, 443):
            raise errors.InvalidRequest("use your dbt Cloud access URL, like https://ab123.us1.dbt.com")
        v = u.hostname or ""
    v = v.rstrip("/").rstrip(".")
    if v in EXACT_HOSTS or CELL_HOST.fullmatch(v):
        return v
    raise errors.InvalidRequest(
        "that isn't a dbt Cloud address Strata connects to",
        next_step="Use your account's access URL (Account settings in dbt Cloud), like ab123.us1.dbt.com, or "
                  "cloud.getdbt.com, emea.dbt.com or au.dbt.com.")


def check_account(value) -> str:
    v = str(value or "").strip()
    if not v.isdigit() or len(v) > 18:
        raise errors.InvalidRequest("the account ID is the number in your dbt Cloud URL (…/accounts/<id>/…)")
    return v


class Cloud:
    def __init__(self, host: str, account_id: str, token: str):
        self.host, self.account = check_host(host), check_account(account_id)
        self.token = token

    def __repr__(self):
        return f"Cloud({self.host!r}, {self.account!r})"

    def _call(self, method: str, path: str, *, query: dict | None = None, body: dict | None = None,
              what: str = "dbt Cloud"):
        import json

        url = f"https://{self.host}/api/v2/accounts/{self.account}{path}" + (f"?{urlencode(query)}" if query else "")
        hdrs = {"Authorization": f"Bearer {self.token}", "Accept": "application/json", "User-Agent": USER_AGENT}
        raw = None
        if body is not None:
            raw = json.dumps(body).encode()
            hdrs["Content-Type"] = "application/json"
        try:
            r = outbound.request(method, url, headers=hdrs, content=raw, timeout=20.0, max_bytes=4_000_000)
        except outbound.OutboundRefused as exc:
            raise errors.InvalidRequest(f"{what}: the address is refused ({exc})") from None
        except outbound.OutboundFailed as exc:
            raise errors.Unavailable(f"{what}: {exc}", retry_after=10) from None
        if r.status_code in (401, 403):
            raise errors.Forbidden(f"{what}: dbt Cloud refused the token ({r.status_code})",
                                   next_step="Use a service token with Job Admin (or Job Runner and Job Viewer) "
                                             "permissions on this account.")
        if r.status_code == 404:
            raise errors.NotFound(f"{what}: not found in this dbt Cloud account")
        if r.status_code == 429 or r.status_code >= 500:
            raise errors.Unavailable(f"{what}: dbt Cloud answered {r.status_code}", retry_after=10)
        if r.status_code >= 300:
            raise errors.InvalidRequest(f"{what}: dbt Cloud answered {r.status_code}")
        try:
            out = r.json()
        except ValueError:
            raise errors.InvalidRequest(f"{what}: dbt Cloud answered something that isn't JSON") from None
        if not isinstance(out, dict):
            raise errors.InvalidRequest(f"{what}: unexpected answer")
        return out.get("data")

    def account_info(self) -> dict:
        d = self._call("GET", "/", what="Reading the account") or {}
        return {"id": d.get("id"), "name": str(d.get("name") or "")[:200]}

    def jobs(self) -> list[dict]:
        rows = self._call("GET", "/jobs/", query={"limit": 100, "order_by": "name"}, what="Listing jobs") or []
        out = []
        for j in rows if isinstance(rows, list) else []:
            if not isinstance(j, dict) or j.get("state") == 2:
                continue
            out.append({"id": j.get("id"), "name": str(j.get("name") or "")[:200],
                        "environment_id": j.get("environment_id"), "project_id": j.get("project_id"),
                        "steps": [str(s)[:300] for s in (j.get("execute_steps") or [])][:20],
                        "job_type": j.get("job_type")})
        return out

    def trigger(self, job_id: int, cause: str) -> dict:
        d = self._call("POST", f"/jobs/{int(job_id)}/run/", body={"cause": cause[:255] or "Triggered from Strata"},
                       what="Triggering the job")
        return run_view(d or {})

    def run(self, run_id: int) -> dict:
        return run_view(self._call("GET", f"/runs/{int(run_id)}/", what="Reading the run") or {})

    def runs(self, job_id: int | None = None, limit: int = 10) -> list[dict]:
        q = {"limit": max(1, min(int(limit), 50)), "order_by": "-id"}
        if job_id is not None:
            q["job_definition_id"] = int(job_id)
        rows = self._call("GET", "/runs/", query=q, what="Listing runs") or []
        return [run_view(r) for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    def cancel(self, run_id: int) -> dict:
        return run_view(self._call("POST", f"/runs/{int(run_id)}/cancel/", what="Cancelling the run") or {})


def run_view(d: dict) -> dict:
    code = d.get("status")
    href = d.get("href")
    return {"id": d.get("id"), "job_id": d.get("job_definition_id") or d.get("job_id"),
            "status": STATUS.get(code, str(code) if code is not None else None),
            "status_humanized": str(d.get("status_humanized") or "")[:40] or None,
            "is_complete": bool(d.get("is_complete")), "is_success": bool(d.get("is_success")),
            "created_at": d.get("created_at"), "started_at": d.get("started_at"), "finished_at": d.get("finished_at"),
            "duration": str(d.get("duration_humanized") or d.get("duration") or "")[:40] or None,
            "git_sha": str(d.get("git_sha") or "")[:40] or None,
            "status_message": str(d.get("status_message") or "")[:500] or None,
            "href": href if isinstance(href, str) and href.startswith("https://") and len(href) < 500 else None}


# ---- the project's connection ---------------------------------------------------------------------------

def load(db, platform, project_id: str):
    from ...crypto import read_secret
    from ...models import StrataDbtCloud

    row = db.get(StrataDbtCloud, project_id)
    if row is None:
        return None, None
    return row, Cloud(row.host, row.account_id, read_secret(db, platform.vault, row.secret_ref, tenant_id=row.tenant_id))


def save(db, platform, proj, *, host: str, account_id: str, token: str | None, by: str | None):
    from ... import clock
    from ...crypto import put_secret, rotate_secret, secret_ref
    from ...models import Secret, StrataDbtCloud

    host, account_id = check_host(host), check_account(account_id)
    row = db.get(StrataDbtCloud, proj.id)
    if token is not None:
        token = token.strip()
        if not (16 <= len(token) <= 400) or re.search(r"\s", token):
            raise errors.InvalidRequest("that doesn't look like a dbt Cloud service token")
    if row is None and not token:
        raise errors.InvalidRequest("paste a dbt Cloud service token")
    if token:
        Cloud(host, account_id, token).account_info()  # the token works for this account before it is kept
    if row is None:
        sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name=SECRET_NAME, value=token)
        row = StrataDbtCloud(project_id=proj.id, tenant_id=proj.tenant_id, host=host, account_id=account_id,
                             secret_ref=secret_ref(sec), created_by=by)
        db.add(row)
    else:
        if token:
            sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
            row.secret_ref = secret_ref(rotate_secret(db, platform.vault, sec, token))
        elif (host, account_id) != (row.host, row.account_id):
            raise errors.InvalidRequest("changing the address or account needs the token again")
        row.host, row.account_id = host, account_id
    row.status, row.status_detail, row.checked_at = "ok", None, clock.now()
    db.flush()
    return row


def remove(db, project_id: str) -> bool:
    from ... import clock
    from ...models import Secret, StrataDbtCloud

    row = db.get(StrataDbtCloud, project_id)
    if row is None:
        return False
    sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
    if sec is not None and sec.deleted_at is None:
        sec.deleted_at = clock.now()
    db.delete(row)
    return True


def view(row) -> dict | None:
    if row is None:
        return None
    return {"host": row.host, "account_id": row.account_id, "status": row.status, "status_detail": row.status_detail,
            "checked_at": row.checked_at.isoformat() if row.checked_at else None, "token": "set"}
