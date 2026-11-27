"""Talking to Vercel's REST API (https://api.vercel.com) as one installation of the integration.

  * Every call goes to https://api.vercel.com and nowhere else: the host is fixed here, checked
    against ALLOWED_HOSTS before each call, and the call goes through control_plane/outbound.py
    (https only, the host's addresses checked and pinned, no redirects, bounded responses).
    Tenants choose only IDs, which are checked and URL-encoded into paths (TM-VERCEL-6).
  * The access token comes from the code exchange (POST /v2/oauth/access_token) and is stored in
    the secret store; it is read for a call and dropped. It is never in an error, a log line or an
    audit record: errors say which call failed and Vercel's status, never a token or a body.
  * A team installation's calls carry `teamId` (Vercel: "provide the teamId as a query parameter
    while interacting with the API").

What each call does and where it is documented: docs/vercel.md.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote, urlencode, urlsplit

from ... import errors, outbound

API = "https://api.vercel.com"
ALLOWED_HOSTS = frozenset({"api.vercel.com"})
INSTALL_BASE = "https://vercel.com/integrations"
USER_AGENT = "strata-vercel/1"
MAX_PAGES = 10
PAGE_SIZE = 50

ID = re.compile(r"[A-Za-z0-9_-]{1,64}")                 # prj_…, team_…, icfg_…, env IDs
SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")             # an integration's URL slug (32 at most)
CODE = re.compile(r"[A-Za-z0-9_.~-]{4,400}")
ENV_KEY = re.compile(r"[A-Z_][A-Z0-9_]{0,127}")
TARGETS = ("production", "preview", "development")
TYPES = ("encrypted", "sensitive", "plain")


class VercelError(Exception):
    """A call to Vercel failed. The message is safe to show the tenant (no token, no body)."""

    def __init__(self, message: str, status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.status, self.retryable = status, retryable


def configured(settings) -> bool:
    return bool(settings.vercel_client_id and settings.vercel_client_secret and settings.vercel_integration_slug
                and SLUG.fullmatch(settings.vercel_integration_slug))


def check_id(value, what: str = "ID") -> str:
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise errors.InvalidRequest(f"not a Vercel {what}")
    return value


def install_url(settings, state: str) -> str:
    """Where an owner installs the integration from Strata (the external install flow)."""
    return f"{INSTALL_BASE}/{quote(settings.vercel_integration_slug, safe='')}/new?" + urlencode({"state": state})


# ---- HTTP ---------------------------------------------------------------------------------------------

def call(method: str, path: str, *, token: str | None = None, body=None, query: dict | None = None,
         form: dict | None = None, what: str = "Vercel", max_bytes: int = 2_000_000) -> outbound.Response:
    """One request to api.vercel.com. `path` is built by the callers from checked IDs."""
    url = API + path + (("?" + urlencode({k: v for k, v in query.items() if v is not None})) if query else "")
    host = (urlsplit(url).hostname or "").lower()
    if host not in ALLOWED_HOSTS or urlsplit(url).scheme != "https":  # TM-VERCEL-6
        raise VercelError(f"{what}: refused (not api.vercel.com)")
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    raw = None
    if body is not None:
        raw = json.dumps(body, separators=(",", ":")).encode()
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    if form is not None:
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        return outbound.request(method, url, headers=hdrs, content=raw, data=form, timeout=15.0,
                                allow_private=False, max_bytes=max_bytes)
    except outbound.OutboundRefused as exc:
        raise VercelError(f"{what}: Vercel's address is refused ({exc})") from None
    except outbound.OutboundFailed as exc:
        raise VercelError(f"{what}: {exc}", retryable=True) from None


def _ok(r: outbound.Response, what: str, *, allow: tuple = ()):
    if r.status_code in allow:
        return None
    if r.status_code >= 300:
        hint = {400: "Vercel refused the request", 401: "the integration's access was revoked",
                403: "permission denied", 404: "not found", 409: "conflict",
                429: "rate limited"}.get(r.status_code, "Vercel is unavailable" if r.status_code >= 500 else "")
        raise VercelError(f"{what} answered {r.status_code}" + (f" ({hint})" if hint else ""), r.status_code,
                          retryable=r.status_code >= 500 or r.status_code == 429)
    if r.status_code == 204 or not r.content:
        return {}
    try:
        return r.json()
    except ValueError:
        raise VercelError(f"{what} answered something that isn't JSON", r.status_code) from None


def _team(team_id: str | None) -> dict:
    return {"teamId": team_id} if team_id else {}


# ---- installing ---------------------------------------------------------------------------------------------

def exchange_code(settings, *, code: str, redirect_uri: str) -> dict:
    """POST /v2/oauth/access_token: the installation's long-lived token for the code Vercel sent
    back (usable once). Returns {access_token, installation_id, user_id, team_id}."""
    if not isinstance(code, str) or not CODE.fullmatch(code):
        raise errors.Unauthorized("Vercel didn't send a usable code", next_step="Install the integration again.")
    form = {"client_id": settings.vercel_client_id, "client_secret": settings.vercel_client_secret, "code": code,
            "redirect_uri": redirect_uri}
    r = call("POST", "/v2/oauth/access_token", form=form, what="Exchanging Vercel's code")
    if r.status_code >= 500 or r.status_code == 429:
        raise VercelError(f"Exchanging Vercel's code answered {r.status_code}", r.status_code, retryable=True)
    try:
        out = r.json() if r.status_code == 200 else None
    except ValueError:
        out = None
    token = out.get("access_token") if isinstance(out, dict) else None
    if not isinstance(token, str) or not token:
        raise errors.Unauthorized("Vercel refused the code", next_step="Install the integration again.")
    team = out.get("team_id")
    return {"access_token": token, "installation_id": str(out.get("installation_id") or "") or None,
            "user_id": str(out.get("user_id") or "") or None,
            "team_id": team if isinstance(team, str) and ID.fullmatch(team) else None}


def team(token: str, team_id: str) -> dict:
    """GET /v2/teams/{teamId}: the team's name and slug, for the dashboard."""
    out = _ok(call("GET", f"/v2/teams/{quote(check_id(team_id, 'team'), safe='')}", token=token,
                   what="Reading the Vercel team"), "Reading the Vercel team")
    return {"name": str(out.get("name") or "")[:200] or None, "slug": str(out.get("slug") or "")[:100] or None}


def delete_configuration(token: str, configuration_id: str, team_id: str | None) -> bool:
    """DELETE /v1/integrations/configuration/{id}: uninstall on Vercel (Vercel removes the
    configuration's webhooks, log drains and project environment variables with it). False if it
    was already gone."""
    r = call("DELETE", f"/v1/integrations/configuration/{quote(check_id(configuration_id, 'configuration'), safe='')}",
             token=token, query=_team(team_id), what="Uninstalling on Vercel")
    if r.status_code in (401, 403, 404):
        return False  # already uninstalled (the token is revoked with it), or gone
    _ok(r, "Uninstalling on Vercel")
    return True


# ---- projects -------------------------------------------------------------------------------------------------

def _project_view(p: dict) -> dict | None:
    pid, name = p.get("id"), p.get("name")
    if not isinstance(pid, str) or not ID.fullmatch(pid) or not isinstance(name, str):
        return None
    return {"id": pid, "name": name[:200], "framework": str(p.get("framework") or "")[:40] or None}


def projects(token: str, team_id: str | None, search: str | None = None, *, pages: int = 1) -> list[dict]:
    """GET /v10/projects (paginated with `from` = pagination.next): the projects the
    installation can see, optionally only those whose name matches `search`."""
    out: list[dict] = []
    cursor = None
    q = {**_team(team_id), "limit": str(PAGE_SIZE)}
    if search:
        q["search"] = search[:100]
    for _ in range(max(1, min(pages, MAX_PAGES))):
        data = _ok(call("GET", "/v10/projects", token=token, query={**q, "from": cursor},
                        what="Listing Vercel projects"), "Listing Vercel projects")
        rows = data.get("projects") if isinstance(data, dict) else data if isinstance(data, list) else None
        for p in rows or []:
            v = _project_view(p) if isinstance(p, dict) else None
            if v:
                out.append(v)
        nxt = ((data.get("pagination") or {}).get("next")) if isinstance(data, dict) else None
        if not nxt or not rows:
            break
        cursor = str(nxt)
    return out


def project(token: str, team_id: str | None, project_id: str) -> dict | None:
    """GET /v9/projects/{idOrName}, or None if the installation can't see it."""
    r = call("GET", f"/v9/projects/{quote(check_id(project_id, 'project'), safe='')}", token=token,
             query=_team(team_id), what="Reading the Vercel project")
    if r.status_code in (403, 404):
        return None
    out = _ok(r, "Reading the Vercel project")
    return _project_view(out) if isinstance(out, dict) else None


# ---- environment variables -----------------------------------------------------------------------------------

def list_env(token: str, team_id: str | None, project_id: str) -> list[dict]:
    """GET /v10/projects/{id}/env: the project's variables (keys, targets, IDs; values are not
    asked for)."""
    out = _ok(call("GET", f"/v10/projects/{quote(check_id(project_id, 'project'), safe='')}/env", token=token,
                   query=_team(team_id), what="Listing the project's environment variables"),
              "Listing the project's environment variables")
    rows = out.get("envs") if isinstance(out, dict) else out if isinstance(out, list) else []
    res = []
    for e in rows or []:
        if not isinstance(e, dict) or not isinstance(e.get("key"), str):
            continue
        tg = e.get("target")
        res.append({"id": str(e.get("id") or ""), "key": e["key"],
                    "target": [t for t in (tg if isinstance(tg, list) else [tg]) if isinstance(t, str)],
                    "gitBranch": e.get("gitBranch") or None,
                    "configurationId": e.get("configurationId") or None})
    return res


def upsert_env(token: str, team_id: str | None, project_id: str, items: list[dict]) -> tuple[list[dict], list[dict]]:
    """POST /v10/projects/{id}/env?upsert=true with an array of {key, value, type, target,
    gitBranch?, comment}: created (or, for an existing variable, updated). Returns (created
    [{id, key, target, gitBranch}], failed [{key, code, message}]). Values are never returned."""
    for it in items:
        assert ENV_KEY.fullmatch(it["key"]) and it["type"] in TYPES and set(it["target"]) <= set(TARGETS)
    r = call("POST", f"/v10/projects/{quote(check_id(project_id, 'project'), safe='')}/env", token=token,
             query={**_team(team_id), "upsert": "true"}, body=items, what="Setting environment variables")
    out = _ok(r, "Setting environment variables") or {}
    made = out.get("created")
    made = made if isinstance(made, list) else [made] if isinstance(made, dict) else []
    created = [{"id": str(c.get("id") or ""), "key": c.get("key"), "gitBranch": c.get("gitBranch") or None,
                "target": c.get("target") if isinstance(c.get("target"), list) else [c.get("target")]}
               for c in made if isinstance(c, dict) and isinstance(c.get("key"), str) and c.get("id")]
    failed = []
    for f in out.get("failed") or []:
        err = (f or {}).get("error") if isinstance(f, dict) else None
        if isinstance(err, dict):
            failed.append({"key": str(err.get("key") or err.get("envVarKey") or "")[:128],
                           "code": str(err.get("code") or "")[:60], "message": str(err.get("message") or "")[:200]})
    return created, failed


def delete_env(token: str, team_id: str | None, project_id: str, env_id: str) -> bool:
    """DELETE /v9/projects/{id}/env/{envId}. False if it (or the project) was already gone."""
    r = call("DELETE", f"/v9/projects/{quote(check_id(project_id, 'project'), safe='')}/env/"
                       f"{quote(check_id(env_id, 'environment variable'), safe='')}",
             token=token, query=_team(team_id), what="Removing an environment variable")
    if r.status_code == 404:
        return False
    _ok(r, "Removing an environment variable")
    return True
