"""A project's Teradata cloud account: ClearScape Analytics Experience (docs/teradata-apis.md, part b).

The owner gives the account's API token once. It is kept in the regional secret store, by
reference, write-only (no response, log, audit entry or error carries it), and used only for this
project: every call reads it by the project's own row, and every operation names its project.

With it, Strata:
  * lists the account's environments (name, state, region, host: never their services, whose URLs
    can carry tokens, or their credentials);
  * starts and stops one as a Strata operation (it shows in Operations, is idempotent — an
    environment already in the state asked for is left alone, and an operation already running for
    it is returned instead of a second one — and polls until the environment is there), rate limited
    per project and audited;
  * creates one when a person asks (never on its own: the account's quota is the customer's);
  * attaches one as the project's Teradata system ("use"): its host comes from the API's answer,
    and is used only if it is a ClearScape host name that resolves to public addresses
    (`safe_host`, then `vet` before every connection);
  * optionally starts the attached environment when a query finds it stopped (auto-start, off
    unless the owner turns it on). Off, the query is answered "the environment is stopped: start
    it?" (409, with the path to start it).

The API base is fixed (API_BASE): a tenant never chooses where the token is sent. States other than
READY_STATES and STOPPED_STATES are shown as the API names them and treated as "in progress".
"""
from __future__ import annotations

import json
import re
import time
from urllib.parse import quote

from ... import errors, shared

API_BASE = "https://api.clearscape.teradata.com"
PROVIDER = "clearscape"
# docs/teradata-apis.md: STOPPED is in Teradata's code; RUNNING is inferred (not confirmed).
READY_STATES = frozenset({"RUNNING"})
STOPPED_STATES = frozenset({"STOPPED"})
HOST_SUFFIXES = (".clearscape.teradata.com",)
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
REGION = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
DEFAULT_REGION = "us-central"
SECRET_NAME = "strata-teradata-cloud-token"
MAX_TOKEN = 4096
CALL_TIMEOUT_S = 15.0
START_STOP_PER_HOUR = 12     # start and stop operations per project (each one costs the customer)
LIST_PER_MINUTE = 30         # environment lists per project
CREATE_PER_DAY = 3           # environments created per project
WAKE_POLL_S = 2.0
STEP_POLL_S = 5.0
READY_MAX_WAITS = 180        # 15 minutes of polling before a start or stop operation gives up
TYPES = {"start": "teradata.environment.start", "stop": "teradata.environment.stop"}

_sleep = time.sleep  # tests replace it to run the controller while a query waits


class CloudUnavailable(errors.ControlPlaneError):
    """The cloud API couldn't be reached or failed on its side. Safe to show."""
    status_code, code = 502, "teradata_cloud_unavailable"


# ---- the API -----------------------------------------------------------------------------------------

def _message(data, token: str) -> str:
    """The API's own reason, cut short, without the token or any network address."""
    from . import _ADDR, _scrub

    msg = ""
    if isinstance(data, dict):
        for k in ("message", "error", "detail", "errorMessage"):
            v = data.get(k)
            if isinstance(v, str) and v.strip():
                msg = v
                break
    elif isinstance(data, str):
        msg = data
    msg = _scrub(msg.strip().splitlines()[0] if msg.strip() else "", (token,))
    return _ADDR.sub("[address]", msg)[:200]


class Api:
    """The ClearScape Analytics Experience API, as one account's token."""

    def __init__(self, token: str):
        self.token = token or ""

    def call(self, method: str, path: str, body: dict | None = None):
        from ... import outbound

        headers = {"Authorization": "Bearer " + self.token, "Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            r = outbound.request(method, API_BASE + path, headers=headers,
                                 content=json.dumps(body).encode() if body is not None else None,
                                 timeout=CALL_TIMEOUT_S, max_bytes=2_000_000)
        except (outbound.OutboundRefused, outbound.OutboundFailed) as exc:
            raise CloudUnavailable(f"could not reach ClearScape Analytics Experience: {exc}", retry_after=10,
                                   next_step="Retry in a minute.") from None
        try:
            data = json.loads(r.content) if r.content else None
        except ValueError:
            data = None
        if 200 <= r.status_code < 300:
            return data
        why = _message(data, self.token)
        tail = f": {why}" if why else ""
        if r.status_code in (401, 403):
            raise errors.Forbidden(f"ClearScape Analytics Experience refused the API token ({r.status_code})",
                                   next_step="An owner pastes a current API token under Engines, Elastic Compute, "
                                             "Teradata cloud.")
        if r.status_code == 404:
            raise errors.NotFound("ClearScape Analytics Experience has no such environment in this account" + tail)
        if r.status_code == 429:
            raise errors.Throttled("ClearScape Analytics Experience is limiting requests" + tail, retry_after=30,
                                   next_step="Wait a minute and try again.")
        if r.status_code >= 500:
            raise CloudUnavailable(f"ClearScape Analytics Experience failed ({r.status_code})" + tail, retry_after=10,
                                   next_step="Retry in a minute.")
        raise errors.Conflict(f"ClearScape Analytics Experience refused the request ({r.status_code})" + tail,
                              next_step="Check the account's limits and the environment's state in ClearScape "
                                        "Analytics Experience.")

    def list(self) -> list[dict]:
        data = self.call("GET", "/environments")
        if isinstance(data, dict):  # tolerate a wrapped list
            data = data.get("environments") or data.get("items") or []
        return [e for e in (data or []) if isinstance(e, dict)]

    def get(self, name: str) -> dict:
        data = self.call("GET", "/environments/" + quote(check_name(name), safe=""))
        if not isinstance(data, dict):
            raise CloudUnavailable("ClearScape Analytics Experience answered without the environment")
        return data

    def create(self, name: str, region: str, password: str) -> dict:
        data = self.call("POST", "/environments", {"name": check_name(name), "region": region, "password": password})
        return data if isinstance(data, dict) else {"name": name, "region": region}

    def operate(self, name: str, operation: str) -> dict:
        assert operation in TYPES
        data = self.call("PATCH", "/environments/" + quote(check_name(name), safe=""), {"operation": operation})
        return data if isinstance(data, dict) else {}


def check_name(name: str) -> str:
    if not isinstance(name, str) or not NAME.match(name):
        raise errors.InvalidRequest("an environment name is letters, digits, - and _ (up to 64)")
    return name


def state_of(env: dict) -> str:
    return str(env.get("state") or "").strip().upper()


def safe_host(dns) -> str | None:
    """The environment's host, only if it is a ClearScape host name (TM-EC-8): the API's answer
    decides where Strata connects with the customer's password, so it is checked before use, and
    `vet` checks its addresses again before every connection."""
    from . import HOSTNAME

    if not isinstance(dns, str):
        return None
    h = dns.strip().rstrip(".").lower()
    if not h or not HOSTNAME.match(h) or not any(h.endswith(s) and len(h) > len(s) for s in HOST_SUFFIXES):
        return None
    return h


def env_view(e: dict) -> dict:
    """What Strata shows of an environment: never its services (their URLs can carry tokens) or
    their credentials, nor its owner's address."""
    state = state_of(e)
    region = e.get("region")
    return {"name": str(e.get("name") or "")[:64], "state": state or "UNKNOWN",
            "region": str(region)[:32] if region else None, "host": safe_host(e.get("dnsName")),
            "type": str(e.get("type"))[:32] if e.get("type") else None,
            "ready": state in READY_STATES, "stopped": state in STOPPED_STATES}


# ---- where the account lives ---------------------------------------------------------------------------

def load(db, platform, project_id: str):
    """(row, token) for the project's own account, or (None, None)."""
    from ...crypto import read_secret
    from ...keys import require_key
    from ...models import StrataTeradataCloudAccount

    row = db.get(StrataTeradataCloudAccount, project_id)
    if row is None:
        return None, None
    require_key(db, row.tenant_id)
    return row, read_secret(db, platform.vault, row.secret_ref, tenant_id=row.tenant_id)


def save(db, platform, proj, token: str, by: str | None, auto_start: bool | None):
    from ... import clock
    from ...crypto import put_secret, rotate_secret, secret_ref
    from ...models import Secret, StrataTeradataCloudAccount

    row = db.get(StrataTeradataCloudAccount, proj.id)
    if row is None:
        sec = put_secret(db, platform.vault, tenant_id=proj.tenant_id, project_id=proj.id, region=proj.region,
                         name=SECRET_NAME, value=token)
        row = StrataTeradataCloudAccount(project_id=proj.id, tenant_id=proj.tenant_id, provider=PROVIDER,
                                         secret_ref=secret_ref(sec), auto_start=bool(auto_start), created_by=by)
        db.add(row)
    else:
        sec = db.get(Secret, row.secret_ref.split("/")[-1].split("#")[0])
        row.secret_ref = secret_ref(rotate_secret(db, platform.vault, sec, token))
        if auto_start is not None:
            row.auto_start = bool(auto_start)
    row.status, row.status_detail, row.verified_at = "ok", None, clock.now()
    db.flush()
    return row


def remove(db, project_id: str) -> bool:
    """Forget the project's account: the row goes and the token's secret is retired. The attached
    system (if it is one of the account's environments) stays attached."""
    from ... import clock
    from ...models import Secret, StrataTeradataCloudAccount

    row = db.get(StrataTeradataCloudAccount, project_id)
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
    return {"provider": row.provider, "auto_start": bool(row.auto_start), "status": row.status,
            "status_detail": row.status_detail, "verified_at": row.verified_at.isoformat() if row.verified_at else None,
            "token_set": True}


def record(row, err: str | None) -> None:
    from ... import clock

    if err:
        row.status, row.status_detail = "error", err[:300]
    else:
        row.status, row.status_detail, row.verified_at = "ok", None, clock.now()


# ---- rate limits (per region with CP_VALKEY_URL, else per API process; control_plane/shared.py) ----------
# Pipelines and Fivetran use these too, under their own keys.

limits = shared.Window("td.cloud")


def limit(key: str, n: int, window_s: float, what: str) -> None:
    if not limits.take(key, n, window_s):
        raise errors.Throttled(f"too many {what} for this project just now", retry_after=60,
                               next_step="Wait a while and try again.")


# ---- start and stop, as operations --------------------------------------------------------------------------

_OPPOSITE = {"start": "stop", "stop": "start"}
_PAST = {"start": "started", "stop": "stopped"}


def live_operation(db, project_id: str, name: str, action: str):
    """An operation already starting (or stopping) this environment, if one is in flight (one being
    cancelled is not)."""
    from sqlalchemy import select

    from ...models import Operation

    for op in db.scalars(select(Operation).where(Operation.project_id == project_id, Operation.type == TYPES[action],
                                                 Operation.state.in_(("accepted", "running")))):
        if (op.request or {}).get("environment") == name and not op.cancel_requested:
            return op
    return None


def submit(db, ctx, platform, proj, name: str, action: str, *, key: str | None, trigger: str):
    """Queue a start or stop. Returns (operation, replayed); never two at once for one environment.
    A start (or stop) still in flight when the opposite is asked for is overtaken: it is cancelled,
    so it neither waits out its 15 minutes for a state that won't come nor swallows the next request
    (which would be returned that dead operation)."""
    from ...authz import audit
    from ...operations import submit as submit_op

    check_name(name)
    op = live_operation(db, proj.id, name, action)
    if op is not None:
        return op, True
    limit(f"{proj.id}:startstop", START_STOP_PER_HOUR, 3600, "environment starts and stops")
    op = submit_op(db, ctx, type=TYPES[action], tenant_id=proj.tenant_id, scope_id=proj.id,
                   request={"environment": name, "action": action},
                   ttl_hours=platform.settings.idempotency_ttl_hours, workspace_id=proj.workspace_id,
                   project_id=proj.id, idempotency_key=key, trigger=trigger)
    audit(db, ctx, f"ec.teradata.environment.{action}", tenant_id=proj.tenant_id, project_id=proj.id,
          operation_id=op.id, result="submitted", environment=name, trigger=trigger)
    other = live_operation(db, proj.id, name, _OPPOSITE[action])
    if other is not None and other.id != op.id:
        other.cancel_requested = True
        other.next_step = f"Overtaken by a later {action} of the environment ({op.id})."
    return op, False


def _api_for(w) -> Api:
    from ...crypto import read_secret
    from ...models import StrataTeradataCloudAccount

    row = w.db.get(StrataTeradataCloudAccount, w.op.project_id)
    if row is None:
        raise errors.PermanentStepError("the project's Teradata cloud account was disconnected", "not_found",
                                        next_step="An owner connects it again on the Engines page.")
    return Api(read_secret(w.db, w.p.vault, row.secret_ref, tenant_id=row.tenant_id))


def _step(fn):
    """A cloud call inside a step: an outage waits (the engine retries); a refusal fails it."""
    try:
        return fn()
    except CloudUnavailable as exc:
        raise errors.Unavailable(exc.message, retry_after=10) from None
    except errors.Throttled as exc:
        raise errors.Unavailable(exc.message, retry_after=30) from None
    except errors.ControlPlaneError as exc:
        raise errors.PermanentStepError(exc.message, "teradata_cloud", next_step=exc.next_step) from None


def _target(action: str) -> frozenset:
    return READY_STATES if action == "start" else STOPPED_STATES


def _request_step(w):
    name, action = w.op.request["environment"], w.op.request["action"]
    api = _api_for(w)
    env = _step(lambda: api.get(name))
    if state_of(env) in _target(action):
        return {"environment": name, "state": state_of(env), "requested": False}
    try:
        _step(lambda: api.operate(name, action))
    except errors.PermanentStepError as exc:
        if "(409)" not in str(exc):  # already starting (or stopping): the next step waits for it
            raise
    w.log(f"asked ClearScape Analytics Experience to {action} the Teradata environment {name}")
    return {"environment": name, "requested": True}


def _ready_step(w):
    from ...operations import Wait

    name, action = w.op.request["environment"], w.op.request["action"]
    api = _api_for(w)
    env = _step(lambda: api.get(name))
    state = state_of(env)
    if state in _target(action):
        return {"state": state, "host": env_view(env)["host"]}
    opposite = _OPPOSITE[action]
    if state in _target(opposite):
        # It ended up the other way (stopped while starting, or started while stopping): waiting
        # would only time out. Overtaken by a later operation of ours: fail now. Otherwise (changed
        # outside Strata, or the request didn't take) ask once more, then fail.
        again = f"{action.capitalize()} it again if you still want it {_target_word(action)}."
        later = _later_operation(w, name, opposite)
        if later is not None:
            raise errors.PermanentStepError(
                f"the environment {name} is {state.lower()}: a later {opposite} ({later.id}) overtook this {action}",
                "teradata_cloud", next_step=again)
        if (w.op.result or {}).get("asked_again"):
            raise errors.PermanentStepError(
                f"the environment {name} is {state.lower()} again: it was {_PAST[opposite]} outside this operation",
                "teradata_cloud", next_step=again)
        try:
            _step(lambda: api.operate(name, action))
        except errors.PermanentStepError as exc:
            if "(409)" not in str(exc):
                raise
        w.op.result = {**(w.op.result or {}), "asked_again": True}
        w.log(f"the Teradata environment {name} was {state.lower()}: asked again to {action} it")
    return Wait(STEP_POLL_S, f"the environment {name} is {state.lower() or 'changing'}")


def _target_word(action: str) -> str:
    return "running" if action == "start" else "stopped"


def _later_operation(w, name: str, action: str):
    """An operation to `action` this environment submitted after this one (not cancelled)."""
    from sqlalchemy import select

    from ...models import Operation

    for op in w.db.scalars(select(Operation).where(
            Operation.project_id == w.op.project_id, Operation.type == TYPES[action],
            Operation.created_at > w.op.created_at, Operation.state != "cancelled")):
        if (op.request or {}).get("environment") == name and not op.cancel_requested:
            return op
    return None


def _register() -> None:
    from ...operations import WORKFLOWS, Step, workflow

    for action, t in TYPES.items():
        if t not in WORKFLOWS:
            workflow(t, Step("request", _request_step), Step("ready", _ready_step, max_waits=READY_MAX_WAITS))


_register()


# ---- a query that finds the environment stopped -------------------------------------------------------------

def wake(request, proj, name: str, original: Exception, *, started: float) -> None:
    """Called when the attached system didn't answer and it is one of the account's environments.
    Returns once it is running again (the caller retries); raises the original error when it is
    running anyway (or there is no account), 409 "stopped: start it?" without auto-start, and 503
    "starting" when auto-start couldn't finish within the query's deadline."""
    from ...authz import SYSTEM, audit
    from ...models import Project
    from . import DEADLINE_S

    platform = request.app.state.platform
    with platform.sessions() as db:
        try:
            row, token = load(db, platform, proj.id)
        except errors.ControlPlaneError:
            raise original from None
        if row is None:
            raise original
        auto = bool(row.auto_start)
    api = Api(token)
    try:
        state = state_of(api.get(name))
    except errors.ControlPlaneError:
        raise original from None
    if state in READY_STATES:
        raise original
    word = state.lower() or "not running"
    start_path = f"/strata/v1/projects/{proj.id}/ec/teradata/cloud/environments/{name}:start"
    if not auto:
        raise errors.Conflict(f"the Teradata environment {name} is {word}: start it?", td_environment=name,
                              environment_state=state, start_path=start_path,
                              next_step=f"Start it on the Engines page or with `teradata env start {name}`, then "
                                        "run the query again. An owner can turn on auto-start.")
    with platform.sessions() as db:
        p = db.get(Project, proj.id)
        try:
            op, _ = submit(db, SYSTEM, platform, p, name, "start", key=None, trigger="auto-start")
        except errors.Throttled:
            db.rollback()
            raise errors.Conflict(f"the Teradata environment {name} is {word}, and it was started too often just now",
                                  td_environment=name, environment_state=state, start_path=start_path,
                                  next_step="Start it by hand, or wait an hour.") from None
        audit(db, SYSTEM, "ec.teradata.environment.auto_start", tenant_id=p.tenant_id, project_id=p.id,
              operation_id=op.id, result="submitted", environment=name)
        db.commit()
        op_id = op.id
    deadline = started + DEADLINE_S
    while time.perf_counter() + WAKE_POLL_S < deadline:
        _sleep(WAKE_POLL_S)
        try:
            if state_of(api.get(name)) in READY_STATES:
                return
        except errors.ControlPlaneError:
            continue
    raise errors.Unavailable(f"the Teradata environment {name} is starting", retry_after=15, td_environment=name,
                             operation_id=op_id, next_step="Starting an environment takes a few minutes: run the "
                                                           "query again shortly (Operations shows its progress).")
