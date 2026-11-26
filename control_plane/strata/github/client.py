"""Talking to GitHub (or GitHub Enterprise): as the platform's GitHub App, and as a person through
the OAuth web flow.

  * The App authenticates with a JWT it signs itself (RS256, with CP_GITHUB_APP_PRIVATE_KEY; ten
    minutes at most, as GitHub requires), only to mint installation tokens.
  * Installation tokens are minted per repository with the least permissions the integration needs
    (PERMISSIONS: metadata and contents read, pull requests and checks write) and kept in this
    process's memory only, until five minutes before they expire. They are never written anywhere.
  * People authorize through the OAuth web flow with state and PKCE (S256); their token is used
    for the call that needs it (who they are, which installations they can reach) and dropped.

Every call goes to the operator-configured CP_GITHUB_API_URL / CP_GITHUB_OAUTH_URL, through
control_plane/outbound.py: https only, the host's addresses checked and pinned, no redirects,
bounded responses. Only CP_GITHUB_ALLOW_PRIVATE (operator configuration, never a tenant's) lets
those URLs be private addresses, for a GitHub Enterprise Server on an internal network. Tenants
choose only names (a repository, a directory, a branch), which are checked and URL-encoded into
paths of that host (TM-GITHUB-6). Errors say which call failed and GitHub's status, never a token.
"""
from __future__ import annotations

import base64
import json
import re
import threading
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode, urlsplit

from ... import clock, errors, outbound

USER_AGENT = "strata-github/1"
API_VERSION = "2022-11-28"
# What an installation token may do, and nothing more (TM-GITHUB-7).
PERMISSIONS = {"metadata": "read", "contents": "read", "pull_requests": "write", "checks": "write"}
TOKEN_MARGIN_S = 300
MAX_PAGES = 10

REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
BRANCH = re.compile(r"[A-Za-z0-9._/-]{1,200}")
DIRECTORY = re.compile(r"[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*")
SHA = re.compile(r"[0-9a-f]{40}")


class GitHubError(Exception):
    """A call to GitHub failed. The message is safe to show the tenant (no token, no body)."""

    def __init__(self, message: str, status: int | None = None, retryable: bool = False):
        super().__init__(message)
        self.status, self.retryable = status, retryable


def app_configured(settings) -> bool:
    return bool(settings.github_app_id and settings.github_app_private_key and settings.github_webhook_secret
                and settings.github_app_slug)


def signin_configured(settings) -> bool:
    return bool(settings.github_client_id and settings.github_client_secret)


def check_repo(name: str) -> str:
    if not isinstance(name, str) or not REPO.fullmatch(name) or ".." in name:
        raise errors.InvalidRequest("not a repository name (owner/name)")
    return name


def check_branch(name: str) -> str:
    if not isinstance(name, str) or not BRANCH.fullmatch(name) or ".." in name or name.startswith(("/", "-")) \
            or name.endswith(("/", ".lock")) or "//" in name:
        raise errors.InvalidRequest("not a branch name", next_step="Use the branch's name, like main.")
    return name


def check_directory(path: str) -> str:
    path = (path or "").strip().strip("/")
    if not path or len(path) > 200 or not DIRECTORY.fullmatch(path) or any(p in (".", "..") for p in path.split("/")):
        raise errors.InvalidRequest("not a directory in the repository",
                                    next_step="Use a relative path such as strata or db/strata.")
    return path


# ---- HTTP ---------------------------------------------------------------------------------------------

def _url(base: str, path: str, query: dict | None = None) -> str:
    return base.rstrip("/") + path + (("?" + urlencode(query)) if query else "")


def call(settings, method: str, path: str, *, token: str | None = None, body=None, query: dict | None = None,
         base: str | None = None, accept: str = "application/vnd.github+json", form: dict | None = None,
         max_bytes: int = 1_000_000, what: str = "GitHub"):
    """One request to the configured GitHub. `path` is built here from checked names."""
    url = _url(base or settings.github_api_url, path, query)
    hdrs = {"User-Agent": USER_AGENT, "Accept": accept, "X-GitHub-Api-Version": API_VERSION}
    if token:
        hdrs["Authorization"] = f"Bearer {token}"
    raw = None
    if body is not None:
        raw = json.dumps(body, separators=(",", ":")).encode()
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    try:
        return outbound.request(method, url, headers=hdrs, content=raw, data=form, timeout=15.0,
                                allow_private=bool(settings.github_allow_private), max_bytes=max_bytes)
    except outbound.OutboundRefused as exc:
        raise GitHubError(f"{what}: the configured GitHub address is refused ({exc})") from None
    except outbound.OutboundFailed as exc:
        raise GitHubError(f"{what}: {exc}", retryable=True) from None


def _ok(r, what: str):
    if r.status_code >= 300:
        hint = {401: "the credentials were refused", 403: "permission denied", 404: "not found",
                422: "GitHub refused the request"}.get(r.status_code, "GitHub is unavailable" if r.status_code >= 500
                                                       else "")
        raise GitHubError(f"{what} answered {r.status_code}" + (f" ({hint})" if hint else ""), r.status_code,
                          retryable=r.status_code >= 500 or r.status_code == 429)
    try:
        return r.json()
    except ValueError:
        raise GitHubError(f"{what} answered something that isn't JSON", r.status_code) from None


# ---- the App -------------------------------------------------------------------------------------------

def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


_key_cache: dict[str, object] = {}


def _private_key(pem: str):
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    k = _key_cache.get(pem)
    if k is None:
        try:
            k = load_pem_private_key(pem.encode(), password=None)
        except (ValueError, TypeError):
            # Never the key, or the library's message about it.
            raise GitHubError("CP_GITHUB_APP_PRIVATE_KEY is not a PEM private key") from None
        _key_cache.clear()
        _key_cache[pem] = k
    return k


def app_jwt(settings) -> str:
    """The App's own JWT: RS256, issued a minute in the past (clock drift) and valid 9 minutes."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    now = int(clock.now().timestamp())
    head = _b64(json.dumps({"alg": "RS256", "typ": "JWT"}, separators=(",", ":")).encode())
    claims = _b64(json.dumps({"iat": now - 60, "exp": now + 540, "iss": str(settings.github_app_id)},
                             separators=(",", ":")).encode())
    sig = _private_key(settings.github_app_private_key).sign(f"{head}.{claims}".encode(), padding.PKCS1v15(),
                                                             hashes.SHA256())
    return f"{head}.{claims}.{_b64(sig)}"


_tokens: dict[tuple, tuple[str, datetime]] = {}
_tokens_lock = threading.Lock()


def installation_token(settings, installation_id: str, repository_id: str | None) -> str:
    """A token for one installation, limited to one repository and PERMISSIONS. Cached until
    TOKEN_MARGIN_S before it expires."""
    key = (settings.github_api_url, str(installation_id), str(repository_id or ""))
    now = clock.now()
    with _tokens_lock:
        hit = _tokens.get(key)
        if hit and hit[1] - timedelta(seconds=TOKEN_MARGIN_S) > now:
            return hit[0]
    if not str(installation_id).isdigit():
        raise GitHubError("not a GitHub App installation")
    body: dict = {"permissions": dict(PERMISSIONS)}
    if repository_id:
        body["repository_ids"] = [int(repository_id)]
    r = call(settings, "POST", f"/app/installations/{installation_id}/access_tokens", token=app_jwt(settings),
             body=body, what="Minting an installation token")
    out = _ok(r, "Minting an installation token")
    token, exp = out.get("token"), out.get("expires_at")
    if not isinstance(token, str) or not token:
        raise GitHubError("GitHub did not return an installation token")
    try:
        expires = datetime.fromisoformat(str(exp).replace("Z", "+00:00"))
    except ValueError:
        expires = now + timedelta(minutes=55)
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    with _tokens_lock:
        if len(_tokens) > 5000:
            _tokens.clear()
        _tokens[key] = (token, expires)
    return token


def forget_installation(installation_id: str) -> None:
    with _tokens_lock:
        for k in [k for k in _tokens if k[1] == str(installation_id)]:
            _tokens.pop(k, None)


def installation(settings, installation_id: str) -> dict:
    """The installation as the App sees it (its account, whether it is suspended)."""
    if not str(installation_id).isdigit():
        raise GitHubError("not a GitHub App installation")
    r = call(settings, "GET", f"/app/installations/{installation_id}", token=app_jwt(settings),
             what="Reading the installation")
    return _ok(r, "Reading the installation")


def install_url(settings, state: str) -> str:
    """Where an owner installs the App (or changes which repositories it can see)."""
    base = settings.github_oauth_url.rstrip("/")
    host = (urlsplit(base).hostname or "").lower()
    path = "apps" if host == "github.com" else "github-apps"  # GitHub Enterprise Server's path
    return f"{base}/{path}/{quote(settings.github_app_slug, safe='')}/installations/new?" + urlencode({"state": state})


# ---- people (OAuth web flow) --------------------------------------------------------------------------------

def authorize_url(settings, *, state: str, challenge: str, redirect_uri: str, scope: str = "") -> str:
    q = {"client_id": settings.github_client_id, "redirect_uri": redirect_uri, "state": state,
         "code_challenge": challenge, "code_challenge_method": "S256", "allow_signup": "true"}
    if scope:
        q["scope"] = scope
    return f"{settings.github_oauth_url.rstrip('/')}/login/oauth/authorize?{urlencode(q)}"


def exchange_code(settings, *, code: str, verifier: str | None, redirect_uri: str) -> str:
    """A person's token for an authorization code. Refused codes all say the same."""
    if not isinstance(code, str) or not re.fullmatch(r"[A-Za-z0-9_-]{4,200}", code):
        raise errors.Unauthorized("GitHub didn't send a usable authorization code", next_step="Start again.")
    form = {"client_id": settings.github_client_id, "client_secret": settings.github_client_secret, "code": code,
            "redirect_uri": redirect_uri}
    if verifier:
        form["code_verifier"] = verifier
    r = call(settings, "POST", "/login/oauth/access_token", base=settings.github_oauth_url, form=form,
             accept="application/json", what="GitHub sign-in")
    try:
        token = r.json().get("access_token") if r.status_code == 200 else None
    except (ValueError, AttributeError):
        token = None
    if not isinstance(token, str) or not token:
        raise errors.Unauthorized("GitHub refused the authorization code", next_step="Start again.")
    return token


def user(settings, token: str) -> dict:
    return _ok(call(settings, "GET", "/user", token=token, what="Reading your GitHub user"), "Reading your GitHub user")


def primary_email(settings, token: str) -> str | None:
    """The person's verified primary email, or None."""
    rows = _ok(call(settings, "GET", "/user/emails", token=token, what="Reading your GitHub emails"),
               "Reading your GitHub emails")
    for e in rows if isinstance(rows, list) else []:
        if isinstance(e, dict) and e.get("primary") is True and e.get("verified") is True and \
                isinstance(e.get("email"), str):
            return e["email"].strip().lower()
    return None


def _pages(settings, path: str, token: str, key: str, what: str) -> list:
    out: list = []
    for page in range(1, MAX_PAGES + 1):
        data = _ok(call(settings, "GET", path, token=token, query={"per_page": 100, "page": page}, what=what), what)
        items = data.get(key) if isinstance(data, dict) else None
        if not isinstance(items, list):
            break
        out.extend(i for i in items if isinstance(i, dict))
        if len(items) < 100:
            break
    return out


def user_installation_ids(settings, token: str) -> set[str]:
    """The installations of this App that the person can reach (their own account's, or an
    organization's they belong to): GitHub answers this only for the App's own user tokens."""
    rows = _pages(settings, "/user/installations", token, "installations", "Listing your installations")
    return {str(i.get("id")) for i in rows if i.get("id") is not None}


def user_installation_repos(settings, token: str, installation_id: str) -> list[dict]:
    """The repositories of the installation that the person can access."""
    rows = _pages(settings, f"/user/installations/{int(installation_id)}/repositories", token, "repositories",
                  "Listing the installation's repositories")
    out = []
    for r in rows:
        if r.get("id") is None or not isinstance(r.get("full_name"), str) or not REPO.fullmatch(r["full_name"]):
            continue
        out.append({"id": str(r["id"]), "full_name": r["full_name"], "private": bool(r.get("private")),
                    "default_branch": str(r.get("default_branch") or "main")[:200]})
    return out[:1000]


# ---- a repository, as the App ----------------------------------------------------------------------------

class Repo:
    """Calls on one connected repository with an installation token scoped to it."""

    def __init__(self, settings, installation_id: str, repository_id: str, full_name: str):
        self.settings, self.installation_id, self.repository_id = settings, installation_id, repository_id
        self.full_name = check_repo(full_name)
        self.path = "/repos/" + "/".join(quote(p, safe="") for p in self.full_name.split("/"))

    def _call(self, method, path, what, **kw):
        token = installation_token(self.settings, self.installation_id, self.repository_id)
        r = call(self.settings, method, self.path + path, token=token, what=what, **kw)
        if r.status_code == 401:  # revoked early: mint a new one next time
            forget_installation(self.installation_id)
        return r

    def pull(self, number: int) -> dict:
        return _ok(self._call("GET", f"/pulls/{int(number)}", "Reading the pull request"), "Reading the pull request")

    def branch_head(self, branch: str) -> str:
        out = _ok(self._call("GET", f"/branches/{quote(check_branch(branch), safe='')}", "Reading the branch"),
                  "Reading the branch")
        sha = ((out.get("commit") or {}).get("sha") if isinstance(out, dict) else None) or ""
        if not SHA.fullmatch(sha):
            raise GitHubError("GitHub did not return the branch's commit")
        return sha

    def list_dir(self, path: str, ref: str) -> list[dict] | None:
        """The entries of a directory at a commit, or None if there is no such directory."""
        r = self._call("GET", f"/contents/{quote(path, safe='/')}", "Listing files", query={"ref": ref})
        if r.status_code == 404:
            return None
        out = _ok(r, "Listing files")
        if not isinstance(out, list):
            return None  # a file, not a directory
        return [e for e in out if isinstance(e, dict)]

    def blob(self, sha: str, max_bytes: int) -> bytes:
        if not SHA.fullmatch(sha or ""):
            raise GitHubError("not a file")
        out = _ok(self._call("GET", f"/git/blobs/{sha}", "Reading a file", max_bytes=max_bytes * 2 + 10_000),
                  "Reading a file")
        if out.get("encoding") != "base64":
            raise GitHubError("GitHub returned a file in an unexpected encoding")
        try:
            return base64.b64decode(out.get("content") or "")
        except (ValueError, TypeError):
            raise GitHubError("GitHub returned a file that can't be decoded") from None

    def create_check(self, body: dict) -> str:
        out = _ok(self._call("POST", "/check-runs", "Creating the check run", body=body), "Creating the check run")
        return str(out.get("id"))

    def update_check(self, check_id: str, body: dict) -> None:
        _ok(self._call("PATCH", f"/check-runs/{int(check_id)}", "Updating the check run", body=body),
            "Updating the check run")

    def create_comment(self, number: int, body: str) -> str:
        out = _ok(self._call("POST", f"/issues/{int(number)}/comments", "Commenting on the pull request",
                             body={"body": body}), "Commenting on the pull request")
        return str(out.get("id"))

    def update_comment(self, comment_id: str, body: str) -> bool:
        """False if the comment is gone (deleted by someone)."""
        r = self._call("PATCH", f"/issues/comments/{int(comment_id)}", "Updating the pull request comment",
                       body={"body": body})
        if r.status_code == 404:
            return False
        _ok(r, "Updating the pull request comment")
        return True

