"""Teradata Query Service: Teradata SQL over HTTPS (docs/teradata-apis.md, part a).

An attached system can be reached either with the native driver (teradatasql, in __init__) or
through its Query Service. Both give the same tools the same results: this module turns Query
Service's JSON into the shape `execute()` returns for the driver, under the same caps.

Every call:
  * goes to the connection's base URL (https only, a host name or address without credentials,
    query or fragment), after `vet()` checked the host resolves only to public addresses and is not
    a metadata address (CP_ALLOW_PRIVATE_WEBHOOKS allows private ones, as for the driver), through
    `outbound.request` (the address checked is the one dialled, no redirects, bounded size and time);
  * verifies the server's certificate, against the system trust store or a CA certificate the owner
    gave; "unverified" (encrypted, not verified, like the driver's sslmode REQUIRE) only when the
    owner chose it;
  * signs in with Basic (database user and password), Bearer (a token the owner pasted) or a
    VantageCloud Lake JWT minted here per request from the owner's PAT and private key;
  * uses one explicit session per Strata request: read-only requests run with auto-commit off and
    are rolled back, like the driver's;
  * is submitted as a spooled (asynchronous) query, polled until its result is ready or the deadline
    (DEADLINE_S, the driver's) passes, when it is deleted (cancelled) on the server; results are
    read in pages (`rowOffset`/`rowLimit`) and abandoned at the caps.

Errors carry Teradata's error code where Query Service gives one, with the secrets and network
addresses removed from its message, like the driver's.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
import ssl
import time
from dataclasses import dataclass
from urllib.parse import quote, urlencode, urlsplit

from ... import errors

DEFAULT_PORT = 1443
ACCEPT = "application/vnd.com.teradata.rest-v1.0+json"
AUTHS = ("basic", "bearer", "lake")
TLS_MODES = ("verify", "ca", "unverified")
SYSTEM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
PATH = re.compile(r"^(?:/[A-Za-z0-9._~-]{1,64}){0,6}$")
PAGE_ROWS = 100              # rows per results page
PAGE_BYTES = 8_000_000       # one page's response; a page that is bigger is asked for again, smaller
CALL_TIMEOUT_S = 15.0        # one HTTP call
POLL_FIRST_S, POLL_MAX_S = 0.2, 2.0
LAKE_JWT_TTL_S = 3600
MAX_CA_PEM = 20_000
READY = "RESULT_SET_READY"

_sleep = time.sleep  # tests replace it


@dataclass(frozen=True)
class Endpoint:
    """Where a Query Service is: https://host[:port][path], and the system's name in it."""
    host: str
    port: int = DEFAULT_PORT
    path: str = ""
    system: str = "local"

    def url(self, rest: str) -> str:
        try:
            lit = ipaddress.ip_address(self.host)
            h = f"[{lit}]" if lit.version == 6 else str(lit)
        except ValueError:
            h = self.host
        port = "" if self.port == 443 else f":{self.port}"
        return f"https://{h}{port}{self.path}/systems/{quote(self.system, safe='')}{rest}"

    @property
    def base_url(self) -> str:
        return self.url("").rsplit("/systems/", 1)[0]


def parse_base_url(raw: str, system: str | None) -> Endpoint:
    """The endpoint a base URL names. Raises InvalidRequest without echoing the input."""
    from . import HOSTNAME

    raw = (raw or "").strip()
    bad = errors.InvalidRequest("base_url must be an https URL like https://myenv.env.clearscape.teradata.com:1443 "
                                "or https://mysite.innovationlabs.teradata.com/api/tdrest (no user, query or fragment)")
    if len(raw) > 300 or any(ord(c) < 33 for c in raw):
        raise bad
    try:
        u = urlsplit(raw)
        port = u.port
    except ValueError:
        raise bad from None
    if u.scheme != "https" or not u.hostname or u.username or u.password or u.query or u.fragment or "@" in u.netloc:
        raise bad
    host = u.hostname
    try:
        host = str(ipaddress.ip_address(host))
    except ValueError:
        if not HOSTNAME.match(host):
            raise bad from None
        host = host.rstrip(".").lower()
    path = (u.path or "").rstrip("/")
    if "systems" in path.split("/"):
        raise errors.InvalidRequest("base_url is the Query Service's address only; give the system's name separately",
                                    next_step="For example base_url https://host:1443 and system local.")
    if not PATH.match(path):
        raise bad
    system = (system or "local").strip()
    if not SYSTEM.match(system):
        raise errors.InvalidRequest("system must be the Query Service's name for the system (letters, digits, "
                                    "_ . -), like local on ClearScape Analytics Experience")
    return Endpoint(host=host, port=port or (DEFAULT_PORT if not path else 443), path=path, system=system)


# ---- credentials ------------------------------------------------------------------------------------

def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def check_lake_secret(secret: str) -> dict:
    """The stored Lake secret, a JSON object {pat, private_key}: both present, the key an RSA key."""
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    try:
        s = json.loads(secret)
        pat, pem = str(s["pat"]), str(s["private_key"])
    except (ValueError, KeyError, TypeError):
        raise errors.InvalidRequest("a VantageCloud Lake connection needs the access token (PAT) and the private key")
    if not pat or len(pat) > 2000:
        raise errors.InvalidRequest("the access token (PAT) is empty or too long")
    try:
        key = load_pem_private_key(pem.encode(), password=None)
    except Exception:  # noqa: BLE001 - never echo the key or the parser's message
        raise errors.InvalidRequest("the private key must be an unencrypted PEM key (the .pem file the VantageCloud "
                                    "Lake Console downloads)") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise errors.InvalidRequest("the private key must be an RSA key")
    return {"pat": pat, "private_key": pem}


def lake_jwt(*, org_id: str, key_id: str, user: str, pat: str, private_key: str, now: float | None = None) -> str:
    """A VantageCloud Lake API JWT (RS256), as Teradata documents it (docs/teradata-apis.md)."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    t = int(now if now is not None else time.time())
    head = _b64u(json.dumps({"alg": "RS256", "kid": key_id, "typ": "JWT"}).encode())
    body = _b64u(json.dumps({"aud": ["td:service:authentication"], "exp": t + LAKE_JWT_TTL_S, "iat": t,
                             "iss": "strata", "org_id": org_id, "multi-use": True, "pat": pat, "sub": user}).encode())
    key = load_pem_private_key(private_key.encode(), password=None)
    sig = key.sign(f"{head}.{body}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return f"{head}.{body}.{_b64u(sig)}"


def tls_context(mode: str, ca_pem: str | None):
    """What `outbound.request` verifies the server with."""
    if mode == "ca":
        try:
            return ssl.create_default_context(cadata=ca_pem or "")
        except (ssl.SSLError, ValueError, TypeError):
            raise errors.InvalidRequest("the CA certificate must be PEM (-----BEGIN CERTIFICATE-----...)") from None
    if mode == "unverified":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    return True


# ---- the client -------------------------------------------------------------------------------------

class QsDatabaseError(Exception):
    """Teradata's own error, worded as the driver words it so describe_error() finds the code."""

    def __init__(self, code: str | None, message: str):
        super().__init__(f"[Teradata Database] [Error {code}] {message}" if code else message)
        self.code = code


def _get(d: dict, *names, default=None):
    for n in names:
        if isinstance(d, dict) and n in d and d[n] is not None:
            return d[n]
    return default


class Client:
    """One Query Service, for the calls of one Strata request: its sessions are reused by them,
    and closed by close()."""

    def __init__(self, cfg, secret: str, *, allow_private: bool, deadline: float | None = None):
        self.cfg, self.secret, self.allow_private = cfg, secret or "", allow_private
        self.ep = Endpoint(host=cfg.host, port=cfg.port, path=cfg.path or "", system=cfg.system or "local")
        self.verify = tls_context(cfg.tls or "verify", cfg.ca_pem)
        self.sessions: dict[bool, int | str] = {}
        self._auth: str | None = None
        self._secrets: tuple[str, ...] = ()
        self.deadline = deadline

    # -- plumbing
    def auth(self) -> str:
        if self._auth is None:
            if self.cfg.auth == "bearer":
                self._auth, self._secrets = "Bearer " + self.secret, (self.secret,)
            elif self.cfg.auth == "lake":
                s = check_lake_secret(self.secret)
                tok = lake_jwt(org_id=self.cfg.org_id or "", key_id=self.cfg.key_id or "", user=self.cfg.user,
                               pat=s["pat"], private_key=s["private_key"])
                self._auth, self._secrets = "Bearer " + tok, (tok, s["pat"])
            else:
                pair = base64.b64encode(f"{self.cfg.user}:{self.secret}".encode()).decode()
                self._auth, self._secrets = "Basic " + pair, (self.secret, pair)
        return self._auth

    def secrets(self) -> tuple[str, ...]:
        self.auth()
        return self._secrets

    def _remaining(self) -> float:
        if self.deadline is None:
            return CALL_TIMEOUT_S
        return max(0.5, min(CALL_TIMEOUT_S, self.deadline - time.monotonic()))

    def call(self, method: str, rest: str, body: dict | None = None, *, query: dict | None = None,
             max_bytes: int = 1_000_000, timeout: float | None = None):
        """(status, parsed JSON or None). Network and refusal errors raise; HTTP errors don't."""
        from ... import outbound
        from . import TeradataUnavailable, vet

        vet(self.ep.host, self.ep.port, allow_private=self.allow_private)
        url = self.ep.url(rest) + (("?" + urlencode(query)) if query else "")
        headers = {"Accept": ACCEPT, "Content-Type": "application/json", "Authorization": self.auth()}
        try:
            r = outbound.request(method, url, allow_private=self.allow_private, headers=headers,
                                 content=json.dumps(body).encode() if body is not None else None,
                                 timeout=timeout or self._remaining(), max_bytes=max_bytes, verify=self.verify)
        except outbound.OutboundRefused as exc:
            raise errors.InvalidRequest(f"this Query Service can't be used: {exc}",
                                        next_step="Use the https address of a Query Service on the internet.") from None
        except outbound.OutboundFailed as exc:
            if str(exc) == "the response was too large":
                raise _TooLarge() from None
            raise TeradataUnavailable(f"could not reach the Query Service at {self.cfg.host}: {exc}",
                                      next_step="Check the base URL and that the system is running.") from None
        try:
            data = json.loads(r.content) if r.content else None
        except ValueError:
            data = None
        return r.status_code, data

    def raise_for(self, status: int, data, what: str):
        """Turn a Query Service error answer into the error the driver's path raises."""
        from . import TeradataUnavailable, _scrub

        if 200 <= status < 300:
            return
        msg = ""
        code = None
        if isinstance(data, dict):
            msg = str(_get(data, "message", "detail", default="") or "")
            e = _get(data, "error", "code")
            if e is not None and re.fullmatch(r"\d{1,6}", str(e)):
                code = str(e)
        msg = _scrub(msg, self.secrets())
        if status == 401:
            raise TeradataUnavailable("the Query Service refused the sign-in (401)", td_code=code,
                                      next_step="Check the user and password, or the token, on the Engines page.")
        if status in (412, 429):
            raise errors.Throttled("the Query Service is busy (no free session)" if status == 412 else
                                   "the Query Service's session limit for this user is reached", retry_after=5,
                                   next_step="Retry in a few seconds.")
        if status == 404 and what == "session":
            raise TeradataUnavailable(f"the Query Service has no system named {self.ep.system}",
                                      next_step="Check the system name (on ClearScape Analytics Experience: local).")
        if code is not None or status == 420:
            raise QsDatabaseError(code, msg or "the request failed")
        raise TeradataUnavailable(f"the Query Service answered {status} to the {what} request"
                                  + (f": {msg[:200]}" if msg and status < 500 else ""))

    # -- sessions
    def session(self, autocommit: bool):
        if autocommit in self.sessions:
            return self.sessions[autocommit]
        body = {"autoCommit": autocommit, "transactionMode": "TERA", "charSet": "UTF8"}
        if self.cfg.database:
            body["defaultDatabase"] = self.cfg.database
        lm = self._logmech()
        if lm:
            body["logMech"] = lm
        st, data = self.call("POST", "/sessions", body)
        self.raise_for(st, data, "session")
        sid = _get(data or {}, "sessionId", "session_id", "id")
        if sid is None:
            from . import TeradataUnavailable

            raise TeradataUnavailable("the Query Service didn't return a session")
        self.sessions[autocommit] = sid
        return sid

    def _logmech(self) -> str | None:
        if self.cfg.auth in ("bearer", "lake"):
            return "JWT"
        return self.cfg.logmech if self.cfg.logmech and self.cfg.logmech != "TD2" else None

    def close(self) -> None:
        for sid in list(self.sessions.values()):
            try:
                self.call("DELETE", f"/sessions/{quote(str(sid), safe='')}", timeout=5)
            except Exception:  # noqa: BLE001 - closing is best effort (Query Service closes idle sessions too)
                pass
        self.sessions.clear()

    # -- queries
    def sync(self, sql: str, *, autocommit: bool, max_rows: int = 10) -> dict:
        body = {"query": sql, "format": "ARRAY", "includeColumns": True, "rowLimit": max_rows,
                "session": self.session(autocommit)}
        lm = self._logmech()
        if lm:
            body["logMech"] = lm
        st, data = self.call("POST", "/queries", body)
        self.raise_for(st, data, "query")
        return data or {}

    def submit(self, sql: str, params: list | None, *, autocommit: bool):
        from . import QUERY_TIMEOUT_S, TeradataUnavailable

        body = {"query": sql, "format": "ARRAY", "includeColumns": True, "session": self.session(autocommit),
                "spooledResultSet": True, "queryTimeout": QUERY_TIMEOUT_S, "clientId": "strata"}
        if params:
            body["params"] = [list(params)]
        lm = self._logmech()
        if lm:
            body["logMech"] = lm
        st, data = self.call("POST", "/queries", body)
        self.raise_for(st, data, "query")
        qid = _get(data or {}, "id", "queryId", "query_id")
        if qid is None:
            if isinstance(data, dict) and "results" in data:
                return None, data  # answered at once, not spooled
            raise TeradataUnavailable("the Query Service didn't return a query id")
        return qid, None

    def wait(self, qid) -> None:
        """Poll until the result is ready; past the deadline, delete (cancel) the query and raise."""
        from . import DEADLINE_S, QUERY_TIMEOUT_S

        deadline = self.deadline or (time.monotonic() + DEADLINE_S)
        delay = POLL_FIRST_S
        path = f"/queries/{quote(str(qid), safe='')}"
        while True:
            st, data = self.call("GET", path)
            if st == 404:
                self.raise_for(st, data, "query")
            self.raise_for(st, data, "query")
            d = data or {}
            status = _get(d, "statusCode", "status_code")
            if status is not None and int(status) >= 300:
                # Failed: the error is in the results' answer.
                st2, data2 = self.call("GET", path + "/results")
                self.raise_for(st2 if st2 >= 300 else int(status), data2 if st2 >= 300 else d, "query")
                raise QsDatabaseError(None, "the request failed")
            state = _get(d, "queryState", "query_state")
            if state == READY:
                return
            if time.monotonic() + delay > deadline:
                self.cancel(qid)
                raise errors.InvalidRequest(f"the request took longer than {QUERY_TIMEOUT_S} s and was cancelled",
                                            next_step="Narrow the query, or summarize in-database.")
            _sleep(delay)
            delay = min(delay * 1.5, POLL_MAX_S)

    def cancel(self, qid) -> None:
        try:
            self.call("DELETE", f"/queries/{quote(str(qid), safe='')}", timeout=5)
        except Exception:  # noqa: BLE001 - the deadline error is what the caller needs
            pass

    def page(self, qid, offset: int, limit: int) -> dict:
        st, data = self.call("GET", f"/queries/{quote(str(qid), safe='')}/results",
                             query={"rowOffset": offset, "rowLimit": limit}, max_bytes=PAGE_BYTES)
        self.raise_for(st, data, "results")
        return data or {}

    def run(self, sql: str, params: list | None, *, read_only: bool, max_rows: int, all_sets: bool) -> dict:
        """One request, read like the driver's execute(): the same output, the same caps."""
        from ..dataplane import MAX_RESULT_BYTES

        qid, direct = self.submit(sql, params, autocommit=not read_only)
        budget = {"bytes": 0}
        if qid is not None:
            self.wait(qid)
        sets: list[dict] = []
        rowcount = -1
        first = direct if qid is None else self._page(qid, 0, min(PAGE_ROWS, max_rows))
        results = [r for r in (_get(first, "results", default=[]) or []) if isinstance(r, dict)]
        for i, res in enumerate(results):
            if not _get(res, "resultSet", "result_set", default=False):
                if rowcount < 0:
                    rowcount = int(_get(res, "rowCount", "row_count", default=-1))
                continue
            s = _new_set(res)
            more = _add_rows(s, _get(res, "data", default=[]) or [], max_rows, budget)
            exceeded = bool(_get(res, "rowLimitExceeded", "row_limit_exceeded", default=False))
            if not sets and qid is not None and not s["truncated"]:
                # The first result set is paged until it ends or a cap is reached.
                offset = len(s["rows"])
                while exceeded and not s["truncated"]:
                    if len(s["rows"]) >= max_rows or budget["bytes"] >= MAX_RESULT_BYTES:
                        s["truncated"] = True
                        break
                    page = self._page(qid, offset, min(PAGE_ROWS, max_rows - len(s["rows"])))
                    nxt = next((r for r in (_get(page, "results", default=[]) or [])
                                if isinstance(r, dict) and _get(r, "resultSet", "result_set", default=False)), {})
                    data = _get(nxt, "data", default=[]) or []
                    if not data:
                        break
                    _add_rows(s, data, max_rows, budget)
                    offset += len(data)
                    exceeded = bool(_get(nxt, "rowLimitExceeded", "row_limit_exceeded", default=False))
            elif exceeded or more:
                s["truncated"] = True
            if rowcount < 0 and i == 0:
                rowcount = int(_get(res, "rowCount", "row_count", default=len(s["rows"])))
            # Until here `truncated` meant rows were left out (a cap: read no further sets); a cut
            # value only cut that value. Reported, as by the driver and Postgres, as truncated.
            left_out = s["truncated"]
            s["truncated"] = left_out or s["cells_truncated"]
            sets.append(s)
            if not all_sets or left_out:
                break
        if read_only:
            try:
                self.sync("ROLLBACK", autocommit=False)
            except Exception:  # noqa: BLE001 - nothing is committed without auto-commit either way
                pass
        out: dict = {"rowcount": rowcount}
        if sets:
            out.update(sets[0])
            if len(sets) > 1:
                out["additional_result_sets"] = sets[1:]
        return out

    def _page(self, qid, offset: int, limit: int) -> dict:
        """A page of results; one too big to fetch is asked for again with fewer rows."""
        while True:
            try:
                return self.page(qid, offset, limit) if qid is not None else {}
            except _TooLarge:
                if limit <= 1:
                    from . import TeradataUnavailable

                    raise TeradataUnavailable("one row of the result is too large to fetch") from None
                limit = max(1, limit // 4)

    def check(self) -> None:
        from . import TeradataUnavailable

        out = self.sync("SELECT 1", autocommit=True, max_rows=1)
        res = (_get(out, "results", default=[]) or [{}])[0] or {}
        data = _get(res, "data", default=[]) or []
        v = data[0] if data else None
        if isinstance(v, list):
            v = v[0] if v else None
        elif isinstance(v, dict):
            v = next(iter(v.values()), None)
        if v is None or str(v).strip() != "1":
            raise TeradataUnavailable("the Teradata system answered SELECT 1 unexpectedly")


class _TooLarge(Exception):
    pass


def _new_set(res: dict) -> dict:
    cols = _get(res, "columns", default=[]) or []
    return {"columns": [str(_get(c, "name", default="")) for c in cols if isinstance(c, dict)],
            "types": [_get(c, "type") for c in cols if isinstance(c, dict)],
            "rows": [], "truncated": False, "cells_truncated": False}


def _add_rows(s: dict, data: list, max_rows: int, budget: dict) -> bool:
    """Add a page's rows under the caps. True when rows were left out (`truncated`); a value over
    MAX_CELL_BYTES is cut (`cells_truncated`) and the rest still read."""
    from ..dataplane import MAX_CELL_BYTES, MAX_RESULT_BYTES
    from . import _cut, _size

    for raw in data:
        if len(s["rows"]) >= max_rows or budget["bytes"] >= MAX_RESULT_BYTES:
            s["truncated"] = True
            return True
        if isinstance(raw, dict):  # format OBJECT, if a server ignores ARRAY
            raw = [raw.get(c) for c in s["columns"]] if s["columns"] else list(raw.values())
        row = []
        for v in raw if isinstance(raw, list) else [raw]:
            if isinstance(v, (dict, list)):
                v = json.dumps(v)
            n = _size(v)
            if n > MAX_CELL_BYTES:
                row.append(_cut(v, MAX_CELL_BYTES))
                s["cells_truncated"] = True
                n = MAX_CELL_BYTES
            else:
                row.append(v)
            budget["bytes"] += n
        s["rows"].append(row)
    return False
