"""The connected repository's dbt folder, through the GitHub integration (strata/github): the
production branch's head, and the repository's tarball at a commit, with the integration's
installation token (scoped to the one repository, contents:read).

GitHub answers `GET /repos/{owner}/{repo}/tarball/{ref}` with a redirect to a short-lived download
URL (codeload.github.com on github.com; the same host on GitHub Enterprise Server). That one
redirect is followed only to those hosts, over https, through `outbound` (addresses checked and
pinned, bounded size), without the token (the URL carries its own short-lived authorization).
"""
from __future__ import annotations

from urllib.parse import urlsplit

from ... import errors, outbound
from ..github import client as gh
from . import source

DOWNLOAD_HOSTS = ("codeload.github.com",)


def _repo(settings, conn) -> gh.Repo:
    return gh.Repo(settings, conn.installation_id, conn.repository_id, conn.repository)


def _call(fn, *a, **kw):
    try:
        return fn(*a, **kw)
    except gh.GitHubError as exc:
        if exc.retryable:
            raise errors.Unavailable(str(exc), retry_after=10) from None
        raise errors.InvalidRequest(str(exc), next_step="Check the GitHub App's installation, then retry.") from None


def branch_head(settings, conn) -> str:
    return _call(_repo(settings, conn).branch_head, conn.production_branch)


def tarball(settings, conn, sha: str) -> bytes:
    if not gh.SHA.fullmatch(sha or ""):
        raise errors.InvalidRequest("not a commit")
    repo = _repo(settings, conn)
    r = _call(repo._call, "GET", f"/tarball/{sha}", "Downloading the repository",
              max_bytes=source.MAX_DOWNLOAD_BYTES + 1)
    if r.status_code == 200:
        data = r.content
    elif r.status_code in (301, 302, 307, 308):
        loc = str(r.headers.get("location") or r.headers.get("Location") or "")
        u = urlsplit(loc)
        api = (urlsplit(settings.github_api_url).hostname or "").lower()
        allowed = set(DOWNLOAD_HOSTS) | {api}
        if u.scheme != "https" or (u.hostname or "").lower() not in allowed:
            raise errors.InvalidRequest("GitHub sent the download somewhere Strata doesn't fetch from")
        try:
            d = outbound.request("GET", loc, headers={"User-Agent": gh.USER_AGENT}, timeout=60.0,
                                 allow_private=bool(settings.github_allow_private),
                                 max_bytes=source.MAX_DOWNLOAD_BYTES + 1)
        except outbound.OutboundRefused as exc:
            raise errors.InvalidRequest(f"the repository download was refused ({exc})") from None
        except outbound.OutboundFailed as exc:
            if "too large" in str(exc):
                raise errors.InvalidRequest(
                    f"the repository archive is larger than {source.MAX_DOWNLOAD_BYTES // 1024 ** 2} MB") from None
            raise errors.Unavailable(f"downloading the repository failed: {exc}", retry_after=10) from None
        if d.status_code != 200:
            raise errors.Unavailable(f"downloading the repository answered {d.status_code}", retry_after=10)
        data = d.content
    else:
        raise errors.InvalidRequest(f"GitHub answered {r.status_code} for the repository archive",
                                    next_step="Check that the app can read the repository's contents.")
    if len(data) > source.MAX_DOWNLOAD_BYTES:
        raise errors.InvalidRequest(f"the repository archive is larger than {source.MAX_DOWNLOAD_BYTES // 1024 ** 2} MB")
    return data
