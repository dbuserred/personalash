"""Chat and ticketing integrations for alerts (OBS-04): Slack, Microsoft Teams, ServiceNow,
Freshservice, Jira Service Management and GitHub Issues.

Each integration is a notification channel kind with a provider here. A provider
  * `configure`s a channel: checks what the owner entered, splits it into settings that are safe to
    show (`config`) and write-only credentials (kept in the vault, never returned or logged), and
    names a display `target`;
  * `deliver`s one event of one alert: `raised`, `acknowledged`, `assigned` or `resolved`.

Delivery reuses notify.Notifier: the same Notification rows, attempts, backoff and per-channel
rate limit. Chat providers post a message per event (the Slack bot replies in the alert's thread).
Ticketing providers open one ticket per alert, add a note on updates and resolve it when the alert
resolves; the ticket is an AlertLink row keyed by (alert, channel), and the vendor is searched for
the alert's correlation id before a create where its API allows, so a retried create can't open a
second ticket.

Hosts are fixed per provider: hooks.slack.com, slack.com, Teams' Workflows and Office hosts, and
<name>.service-now.com, <name>.freshservice.com, <name>.atlassian.net, and for GitHub Issues the
operator's CP_GITHUB_API_URL (api.github.com, or a GitHub Enterprise host: operator configuration,
never the tenant's). Every call still goes
through control_plane/outbound.py, which refuses non-public addresses and redirects (SR-30..34).
Adding PagerDuty, Opsgenie or Zendesk is one more Provider subclass in PROVIDERS.
"""
from __future__ import annotations

import html
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import quote, urlencode, urlsplit

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import clock, errors, outbound
from .models import Alert, AlertLink, AlertRule, Notification, NotificationChannel, Project

USER_AGENT = "strata-alerts/1"
SEVERITY_LABEL = {"critical": "Critical", "warning": "Warning", "info": "Info"}
KIND_TITLE = {"metric": "Metric alert", "cap": "Plan cap", "budget": "Budget", "incident": "Platform incident",
              "deployment_failed": "Deployment failed", "recovery": "Recovery", "test": "Test alert"}


class IntegrationError(Exception):
    """A delivery failed. The message is safe to show the tenant: no URL, token or response body."""

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class Defer(Exception):
    """Not now, and not a failed attempt: retry after `seconds`."""

    def __init__(self, seconds: int, reason: str):
        super().__init__(reason)
        self.seconds = seconds


def _invalid(msg: str, step: str | None = None):
    return errors.InvalidRequest(msg, next_step=step)


# ---- what an alert says -----------------------------------------------------------------------------

def facts(db: Session, settings, alert: Alert) -> dict:
    """The content every provider renders: the same facts, in each vendor's format."""
    proj = db.get(Project, alert.project_id) if alert.project_id else None
    rule = None
    if alert.dedupe_key and alert.dedupe_key.startswith("rule:"):
        rule = db.get(AlertRule, alert.dedupe_key.split(":")[1])
    from .notify import DEFAULT_WINDOW_MIN, WINDOWED

    value = threshold = None
    if rule is not None:
        cleared = next((h for h in reversed(alert.history or []) if h.get("event") == "cleared"), None)
        v = cleared.get("value") if cleared and alert.state == "resolved" else rule.last_value
        value = None if v is None else f"{v:g}"
        threshold = f"{rule.comparator} {rule.threshold:g}"
        if rule.metric in WINDOWED:
            threshold += f" over {rule.window_minutes or DEFAULT_WINDOW_MIN} min"
    resolved = next((h for h in reversed(alert.history or []) if h.get("event") in ("cleared", "resolve")), None)
    base = (settings.public_url or "").rstrip("/")
    link = None
    if base:
        link = f"{base}/dashboard/org/{quote(alert.tenant_id)}" + (
            f"/project/{quote(alert.project_id)}/alerts" if alert.project_id else "")
    return {
        "alert_id": alert.id, "kind": alert.kind, "severity": alert.severity,
        "severity_label": SEVERITY_LABEL.get(alert.severity, alert.severity.title()),
        "title": (rule.name if rule is not None else KIND_TITLE.get(alert.kind, alert.kind))[:150],
        "summary": alert.reason, "action_required": alert.action_required,
        "project": (f"{proj.name} ({proj.id})" if proj is not None else None),
        "metric": rule.metric if rule is not None else None, "value": value, "threshold": threshold,
        "started_at": alert.created_at, "resolved_at": (datetime.fromisoformat(resolved["at"]) if resolved else None),
        "link": link, "state": alert.state,
    }


def _when(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "-"


def _fact_rows(f: dict, event: str) -> list[tuple[str, str]]:
    rows = [("Severity", f["severity_label"])]
    if f["project"]:
        rows.append(("Project", f["project"]))
    if f["value"] is not None:
        rows.append(("Value" if event != "resolved" else "Value at recovery", f"{f['value']} ({f['metric']})"))
        rows.append(("Threshold", f["threshold"]))
    rows.append(("Started", _when(f["started_at"])))
    if event == "resolved":
        rows.append(("Resolved", _when(f["resolved_at"] or clock.now())))
    return rows


def _headline(f: dict, event: str) -> str:
    return (f"Resolved: {f['title']}" if event == "resolved" else f"[{f['severity_label'].upper()}] {f['title']}")


def _plain(f: dict, event: str) -> str:
    lines = [_headline(f, event), f["summary"]]
    lines += [f"{k}: {v}" for k, v in _fact_rows(f, event)]
    if f["action_required"] and event != "resolved":
        lines.append(f"Action required: {f['action_required']}")
    if f["link"]:
        lines.append(f"Open in Strata: {f['link']}")
    lines.append(f"Alert: {f['alert_id']}")
    return "\n".join(lines)


def _slack_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_blocks(f: dict, event: str) -> dict:
    """A Block Kit message: a header, the facts, what to do, and a button to the dashboard."""
    blocks: list[dict] = [
        {"type": "header", "text": {"type": "plain_text", "text": _headline(f, event)[:150], "emoji": False}},
        {"type": "section", "text": {"type": "mrkdwn", "text": _slack_escape(f["summary"])[:2900]}},
        {"type": "section", "fields": [{"type": "mrkdwn", "text": f"*{k}*\n{_slack_escape(v)}"[:1900]}
                                       for k, v in _fact_rows(f, event)][:10]},
    ]
    if f["action_required"] and event != "resolved":
        blocks.append({"type": "context", "elements": [
            {"type": "mrkdwn", "text": "*Action required:* " + _slack_escape(f["action_required"])[:2800]}]})
    if f["link"]:
        blocks.append({"type": "actions", "elements": [
            {"type": "button", "text": {"type": "plain_text", "text": "Open in Strata"}, "url": f["link"],
             "action_id": "open_strata", **({"style": "danger"} if event == "raised" and f["severity"] == "critical"
                                              else {})}]})
    blocks.append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"Alert `{f['alert_id']}` · {f['kind']}"}]})
    return {"text": _headline(f, event) + ": " + f["summary"][:200], "blocks": blocks}


def teams_card(f: dict, event: str) -> dict:
    """An Adaptive Card in a message, the shape Teams' Workflows ("When a Teams webhook request is
    received") and the older Office connectors both accept."""
    color = "Good" if event == "resolved" else {"critical": "Attention", "warning": "Warning"}.get(f["severity"],
                                                                                                  "Accent")
    body: list[dict] = [
        {"type": "TextBlock", "text": _headline(f, event), "weight": "Bolder", "size": "Medium", "color": color,
         "wrap": True},
        {"type": "TextBlock", "text": f["summary"], "wrap": True},
        {"type": "FactSet", "facts": [{"title": k, "value": v} for k, v in _fact_rows(f, event)]},
    ]
    if f["action_required"] and event != "resolved":
        body.append({"type": "TextBlock", "text": "Action required: " + f["action_required"], "wrap": True,
                     "isSubtle": True})
    body.append({"type": "TextBlock", "text": f"Alert {f['alert_id']} · {f['kind']}", "isSubtle": True,
                 "size": "Small", "wrap": True})
    card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
            "version": "1.4", "body": body}
    if f["link"]:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open in Strata", "url": f["link"]}]
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                "contentUrl": None, "content": card}]}


# ---- HTTP -------------------------------------------------------------------------------------------

HINTS = {401: "check the credentials", 403: "check the credentials' permissions", 404: "check the instance and names",
         429: "the service is rate limiting us", 400: "the service refused the request"}


def http(method: str, url: str, *, headers: dict | None = None, body=None, timeout: float = 10.0):
    """Every vendor call. Vendors are public SaaS, so private addresses are never allowed, whatever
    the platform's webhook setting is."""
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
    raw = None
    if body is not None:
        raw = json.dumps(body, separators=(",", ":")).encode()
        hdrs["Content-Type"] = "application/json; charset=utf-8"
    try:
        return outbound.request(method, url, headers=hdrs, content=raw, timeout=timeout, allow_private=False,
                                max_bytes=256_000)
    except outbound.OutboundRefused as exc:
        raise IntegrationError(f"refused: {exc}") from None
    except outbound.OutboundFailed as exc:
        raise IntegrationError(str(exc)) from None


def expect(r, what: str, detail: str | None = None):
    if r.status_code >= 300:
        hint = detail or HINTS.get(r.status_code) or ("the service is unavailable" if r.status_code >= 500 else "")
        raise IntegrationError(f"{what} answered {r.status_code}" + (f" ({hint})" if hint else ""), r.status_code)
    return r


def _json(r) -> dict:
    try:
        out = r.json()
    except ValueError:
        return {}
    return out if isinstance(out, dict) else {}


# ---- providers --------------------------------------------------------------------------------------

@dataclass
class Delivery:
    event: str                      # raised | acknowledged | assigned | resolved
    facts: dict
    config: dict
    secrets: dict
    correlation_id: str
    link: AlertLink | None = None
    note: str | None = None
    github_api: str = "https://api.github.com"  # the operator's CP_GITHUB_API_URL (GitHub Issues)
    # outputs
    status: int | None = None
    new_link: dict | None = None    # external_id, external_key, url, data
    link_state: str | None = None
    skipped: str | None = None
    calls: list = field(default_factory=list)


class Provider:
    kind = ""
    label = ""
    ticketing = False
    events = ("raised", "resolved")

    def configure(self, config: dict, secrets: dict) -> tuple[dict, dict, str]:
        raise NotImplementedError

    def deliver(self, d: Delivery) -> None:
        raise NotImplementedError


def _https_url(raw: str, what: str) -> tuple:
    try:
        u = urlsplit((raw or "").strip())
        port = u.port
    except ValueError:
        raise _invalid(f"the {what} is not a valid URL") from None
    if u.scheme != "https" or not u.hostname:
        raise _invalid(f"the {what} must be an https URL")
    if u.username or u.password or port not in (None, 443):
        raise _invalid(f"the {what} must not carry credentials or a port")
    return u, u.hostname.lower().rstrip(".")


SLACK_HOOK_PATH = re.compile(r"/services/[A-Z0-9]+/[A-Z0-9]+/[A-Za-z0-9]+")


class SlackWebhook(Provider):
    kind, label = "slack", "Slack (incoming webhook)"

    def configure(self, config, secrets):
        u, host = _https_url(secrets.get("url", ""), "Slack webhook URL")
        if host != "hooks.slack.com" or not SLACK_HOOK_PATH.fullmatch(u.path) or u.query:
            raise _invalid("not a Slack incoming webhook URL",
                           "Use the URL Slack shows for the app's incoming webhook: https://hooks.slack.com/services/...")
        team, bot, _ = u.path.split("/")[2:5]
        return {}, {"url": f"https://hooks.slack.com{u.path}"}, f"hooks.slack.com/services/{team}/{bot}/****"

    def deliver(self, d):
        r = http("POST", d.secrets["url"], body=slack_blocks(d.facts, d.event))
        d.status = r.status_code
        expect(r, "Slack", _slack_error(r))


def _slack_error(r) -> str | None:
    if r.status_code < 300:
        return None
    text = r.content[:100].decode(errors="replace").strip()
    return text if re.fullmatch(r"[a-z_]{3,60}", text) else None


SLACK_CHANNEL = re.compile(r"[CGDZ][A-Z0-9]{6,20}|#[a-z0-9._-]{1,80}")


class SlackBot(Provider):
    kind, label = "slack_bot", "Slack (bot token)"
    api = "https://slack.com/api/chat.postMessage"

    def configure(self, config, secrets):
        token = (secrets.get("token") or "").strip()
        channel = (config.get("channel") or "").strip()
        if not re.fullmatch(r"xoxb-[A-Za-z0-9-]{10,250}", token):
            raise _invalid("a Slack bot token starts with xoxb-",
                           "Copy the Bot User OAuth Token from the app's OAuth & Permissions page.")
        if not SLACK_CHANNEL.fullmatch(channel):
            raise _invalid("give the channel's ID, like C0123456789",
                           "In Slack, open the channel's details: the ID is at the bottom.")
        return {"channel": channel}, {"token": token}, f"Slack channel {channel}"

    def deliver(self, d):
        body = {"channel": d.config["channel"], **slack_blocks(d.facts, d.event), "unfurl_links": False}
        if d.event != "raised" and d.link is not None:
            body["thread_ts"] = d.link.external_id
            body["reply_broadcast"] = d.event == "resolved"
        r = http("POST", self.api, headers={"Authorization": f"Bearer {d.secrets['token']}"}, body=body)
        d.status = r.status_code
        expect(r, "Slack")
        out = _json(r)
        if not out.get("ok"):
            err = str(out.get("error") or "unknown_error")
            raise IntegrationError("Slack said " + (err if re.fullmatch(r"[a-z_]{3,60}", err) else "an error"),
                                   r.status_code)
        if d.event == "raised" and out.get("ts"):
            d.new_link = {"external_id": str(out["ts"]), "external_key": None, "url": None,
                          "data": {"channel": str(out.get("channel") or d.config["channel"])}}


TEAMS_HOST = re.compile(r"[a-z0-9-]+(\.[a-z0-9-]+)*\.(logic\.azure\.com|environment\.api\.powerplatform\.com"
                        r"|webhook\.office\.com)")


class Teams(Provider):
    kind, label = "teams", "Microsoft Teams"

    def configure(self, config, secrets):
        u, host = _https_url(secrets.get("url", ""), "Teams webhook URL")
        if not TEAMS_HOST.fullmatch(host):
            raise _invalid("not a Microsoft Teams webhook URL",
                           "Use the URL of a Teams Workflows webhook (…logic.azure.com or "
                           "…environment.api.powerplatform.com) or a legacy …webhook.office.com connector.")
        url = f"https://{host}{u.path or '/'}" + (f"?{u.query}" if u.query else "")
        return {}, {"url": url}, f"{host}/…"

    def deliver(self, d):
        r = http("POST", d.secrets["url"], body=teams_card(d.facts, d.event))
        d.status = r.status_code
        expect(r, "Teams")


# ---- ticketing ------------------------------------------------------------------------------------

def instance_host(raw: str, suffix: str, what: str, example: str) -> str:
    """`acme`, `acme.service-now.com` or `https://acme.service-now.com/...` -> `acme.service-now.com`.
    Anything that isn't a single name directly under the vendor's domain is refused."""
    v = (raw or "").strip().lower()
    if "://" in v:
        _, v = _https_url(v, what)
    v = v.rstrip("/").rstrip(".")
    if "." not in v:
        v += suffix
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?" + re.escape(suffix), v):
        raise _invalid(f"the {what} must be a {suffix[1:]} address", f"Like {example}.")
    return v


def _basic(user: str, password: str) -> str:
    import base64

    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


NOTE_EVENTS = {"acknowledged": "acknowledge", "assigned": "assign"}  # event -> the alert action behind it


class TicketProvider(Provider):
    ticketing = True
    events = ("raised", "acknowledged", "assigned", "resolved")

    def deliver(self, d):
        link = d.link
        if d.event == "raised":
            if link is not None:  # opened on an earlier attempt
                return
            d.new_link = self.find(d) or self.open(d)
            return
        if link is None:
            d.skipped = "no ticket was opened for this alert"
            return
        if link.state == "resolved":
            d.skipped = "the ticket is already resolved"
            return
        if d.event in NOTE_EVENTS:
            self.note(d, link, d.note or f"Alert {d.event} in Strata.")
        else:
            self.resolve(d, link)
            d.link_state = "resolved"

    def find(self, d) -> dict | None:
        return None

    def open(self, d) -> dict:
        raise NotImplementedError

    def note(self, d, link: AlertLink, text: str) -> None:
        raise NotImplementedError

    def resolve(self, d, link: AlertLink) -> None:
        raise NotImplementedError

    def _call(self, d, method, url, what, **kw):
        r = http(method, url, headers={"Authorization": self.auth(d)}, **kw)
        d.status = r.status_code
        d.calls.append((method, urlsplit(url).path))
        return expect(r, what)

    def auth(self, d) -> str:
        raise NotImplementedError


SN_LEVEL = {"critical": "1", "warning": "2", "info": "3"}


class ServiceNow(TicketProvider):
    kind, label = "servicenow", "ServiceNow"

    def configure(self, config, secrets):
        host = instance_host(config.get("instance", ""), ".service-now.com", "ServiceNow instance",
                             "acme.service-now.com")
        mode = config.get("auth") or ("bearer" if secrets.get("token") else "basic")
        out = {"instance": host, "auth": mode}
        if mode == "basic":
            user = (config.get("username") or "").strip()
            if not user or not secrets.get("password"):
                raise _invalid("basic auth needs a username and password",
                               "Use an integration user with the itil role.")
            out["username"], sec = user[:100], {"password": secrets["password"]}
        elif mode == "bearer":
            if not secrets.get("token"):
                raise _invalid("OAuth needs an access token")
            sec = {"token": secrets["token"]}
        else:
            raise _invalid("auth is basic or bearer")
        for k in ("assignment_group", "caller_id", "category"):
            if config.get(k):
                out[k] = str(config[k])[:100]
        out["close_code"] = str(config.get("close_code") or "Solution provided")[:60]
        return out, sec, f"https://{host}"

    def auth(self, d):
        if d.config.get("auth") == "bearer":
            return f"Bearer {d.secrets['token']}"
        return _basic(d.config["username"], d.secrets["password"])

    def _base(self, d):
        return f"https://{d.config['instance']}/api/now/table/incident"

    def _link(self, d, row):
        sys_id = str(row["sys_id"])
        return {"external_id": sys_id, "external_key": row.get("number"), "data": {},
                "url": f"https://{d.config['instance']}/nav_to.do?uri=" + quote(f"incident.do?sys_id={sys_id}", safe="")}

    def find(self, d):
        q = urlencode({"sysparm_query": f"correlation_id={d.correlation_id}", "sysparm_fields": "sys_id,number",
                       "sysparm_limit": "1"})
        rows = _json(self._call(d, "GET", f"{self._base(d)}?{q}", "ServiceNow")).get("result") or []
        return self._link(d, rows[0]) if rows and isinstance(rows[0], dict) and rows[0].get("sys_id") else None

    def open(self, d):
        f = d.facts
        body = {"short_description": _headline(f, "raised")[:160], "description": _plain(f, "raised"),
                "urgency": SN_LEVEL.get(f["severity"], "3"), "impact": SN_LEVEL.get(f["severity"], "3"),
                "correlation_id": d.correlation_id, "correlation_display": "Strata"}
        for k in ("assignment_group", "caller_id", "category"):
            if d.config.get(k):
                body[k] = d.config[k]
        row = _json(self._call(d, "POST", self._base(d) + "?sysparm_fields=sys_id,number", "ServiceNow",
                               body=body)).get("result") or {}
        if not row.get("sys_id"):
            raise IntegrationError("ServiceNow did not return the incident", d.status)
        return self._link(d, row)

    def note(self, d, link, text):
        self._call(d, "PATCH", f"{self._base(d)}/{quote(link.external_id)}", "ServiceNow", body={"work_notes": text})

    def resolve(self, d, link):
        self._call(d, "PATCH", f"{self._base(d)}/{quote(link.external_id)}", "ServiceNow", body={
            "state": "6", "close_code": d.config.get("close_code") or "Solution provided",
            "close_notes": f"Resolved in Strata: the alert cleared at {_when(d.facts['resolved_at'] or clock.now())}."})


FS_PRIORITY = {"critical": 4, "warning": 3, "info": 2}
FS_LEVEL = {"critical": 3, "warning": 2, "info": 1}


class Freshservice(TicketProvider):
    kind, label = "freshservice", "Freshservice"

    def configure(self, config, secrets):
        host = instance_host(config.get("domain") or config.get("instance", ""), ".freshservice.com",
                             "Freshservice domain", "acme.freshservice.com")
        email = (config.get("requester_email") or "").strip()
        from .notify import EMAIL

        if not EMAIL.match(email):
            raise _invalid("Freshservice needs a requester email", "The address tickets are raised on behalf of.")
        if not secrets.get("api_key"):
            raise _invalid("Freshservice needs an API key", "Profile settings > Your API Key.")
        out = {"instance": host, "requester_email": email[:200]}
        if config.get("group_id"):
            try:
                out["group_id"] = int(config["group_id"])
            except (TypeError, ValueError):
                raise _invalid("group_id is a number") from None
        return out, {"api_key": secrets["api_key"]}, f"https://{host}"

    def auth(self, d):
        return _basic(d.secrets["api_key"], "X")

    def open(self, d):
        f = d.facts
        desc = "<br>".join(html.escape(line) for line in _plain(f, "raised").split("\n"))
        body = {"subject": _headline(f, "raised")[:255], "description": desc, "email": d.config["requester_email"],
                "priority": FS_PRIORITY.get(f["severity"], 2), "status": 2,
                "urgency": FS_LEVEL.get(f["severity"], 1), "impact": FS_LEVEL.get(f["severity"], 1),
                "tags": ["strata", d.correlation_id]}
        if d.config.get("group_id"):
            body["group_id"] = d.config["group_id"]
        t = _json(self._call(d, "POST", f"https://{d.config['instance']}/api/v2/tickets", "Freshservice",
                             body=body)).get("ticket") or {}
        if not t.get("id"):
            raise IntegrationError("Freshservice did not return the ticket", d.status)
        tid = str(t["id"])
        return {"external_id": tid, "external_key": f"#{tid}", "data": {},
                "url": f"https://{d.config['instance']}/a/tickets/{tid}"}

    def note(self, d, link, text):
        self._call(d, "POST", f"https://{d.config['instance']}/api/v2/tickets/{quote(link.external_id)}/notes",
                   "Freshservice", body={"body": html.escape(text), "private": True})

    def resolve(self, d, link):
        self.note(d, link, f"Resolved in Strata: the alert cleared at {_when(d.facts['resolved_at'] or clock.now())}.")
        self._call(d, "PUT", f"https://{d.config['instance']}/api/v2/tickets/{quote(link.external_id)}",
                   "Freshservice", body={"status": 4})


JIRA_DONE = ("resolve", "resolve issue", "resolved", "done", "mark as done", "close", "close issue", "closed",
             "complete")


def _adf(text: str, link: str | None = None) -> dict:
    content = [{"type": "paragraph", "content": [{"type": "text", "text": line}]} for line in text.split("\n") if line]
    if link:
        content.append({"type": "paragraph", "content": [{"type": "text", "text": "Open in Strata",
                                                          "marks": [{"type": "link", "attrs": {"href": link}}]}]})
    return {"type": "doc", "version": 1, "content": content}


class Jira(TicketProvider):
    kind, label = "jira", "Jira Service Management"

    def configure(self, config, secrets):
        host = instance_host(config.get("site") or config.get("instance", ""), ".atlassian.net", "Jira site",
                             "acme.atlassian.net")
        email = (config.get("email") or "").strip()
        from .notify import EMAIL

        if not EMAIL.match(email) or not secrets.get("api_token"):
            raise _invalid("Jira needs the account's email and an API token",
                           "Create a token at id.atlassian.com > Security > API tokens.")
        key = (config.get("project_key") or "").strip().upper()
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,19}", key):
            raise _invalid("give the project key, like OPS")
        issue_type = (config.get("issue_type") or "").strip()
        if not issue_type:
            raise _invalid("give the issue type", "Its exact name, like [System] Incident or Task.")
        out = {"instance": host, "email": email[:200], "project_key": key, "issue_type": issue_type[:60]}
        if config.get("resolve_transition"):
            out["resolve_transition"] = str(config["resolve_transition"])[:60]
        return out, {"api_token": secrets["api_token"]}, f"https://{host} · {key}"

    def auth(self, d):
        return _basic(d.config["email"], d.secrets["api_token"])

    def _api(self, d, path):
        return f"https://{d.config['instance']}/rest/api/3{path}"

    def _link(self, d, issue):
        return {"external_id": str(issue["key"]), "external_key": str(issue["key"]), "data": {"id": str(issue.get("id"))},
                "url": f"https://{d.config['instance']}/browse/{quote(str(issue['key']))}"}

    def find(self, d):
        jql = f'project = "{d.config["project_key"]}" AND labels = "{d.correlation_id}"'
        q = urlencode({"jql": jql, "fields": "key", "maxResults": "1"})
        issues = _json(self._call(d, "GET", self._api(d, f"/search/jql?{q}"), "Jira")).get("issues") or []
        return self._link(d, issues[0]) if issues and isinstance(issues[0], dict) and issues[0].get("key") else None

    def open(self, d):
        f = d.facts
        body = {"fields": {"project": {"key": d.config["project_key"]}, "issuetype": {"name": d.config["issue_type"]},
                           "summary": _headline(f, "raised")[:250], "description": _adf(_plain(f, "raised"), f["link"]),
                           "labels": ["strata", f"strata-{f['severity']}", d.correlation_id]}}
        issue = _json(self._call(d, "POST", self._api(d, "/issue"), "Jira", body=body))
        if not issue.get("key"):
            raise IntegrationError("Jira did not return the issue", d.status)
        return self._link(d, issue)

    def note(self, d, link, text):
        self._call(d, "POST", self._api(d, f"/issue/{quote(link.external_id)}/comment"), "Jira", body={"body": _adf(text)})

    def resolve(self, d, link):
        path = f"/issue/{quote(link.external_id)}/transitions"
        ts = _json(self._call(d, "GET", self._api(d, path), "Jira")).get("transitions") or []
        want = (d.config.get("resolve_transition") or "").lower()
        names = {str(t.get("name", "")).lower(): t for t in ts if isinstance(t, dict)}
        pick = names.get(want) if want else None
        pick = pick or next((names[n] for n in JIRA_DONE if n in names), None)
        pick = pick or next((t for t in ts if isinstance(t, dict) and
                             ((t.get("to") or {}).get("statusCategory") or {}).get("key") == "done"), None)
        if pick is None:
            raise IntegrationError("Jira offers no transition to a done status for this issue "
                                   "(set resolve_transition to its name)")
        self.note(d, link, f"Resolved in Strata: the alert cleared at {_when(d.facts['resolved_at'] or clock.now())}.")
        self._call(d, "POST", self._api(d, path), "Jira", body={"transition": {"id": str(pick["id"])}})


GITHUB_REPO = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")


class GitHubIssues(TicketProvider):
    """An issue per alert in one repository, with a fine-grained personal access token that has
    Issues: read and write on that repository only. The host is the platform's configured GitHub
    API (api.github.com, or GitHub Enterprise): tenants name only the repository, which is checked
    and URL-encoded into the path. GitHub drops labels a token may not set, so the alert's
    correlation id is also in the issue's body."""
    kind, label = "github_issues", "GitHub Issues"

    def configure(self, config, secrets):
        repo = (config.get("repository") or "").strip().strip("/")
        if repo.startswith("https://"):
            repo = "/".join(urlsplit(repo).path.strip("/").split("/")[:2])
        if not GITHUB_REPO.fullmatch(repo) or ".." in repo:
            raise _invalid("give the repository as owner/name", "Like acme/ops.")
        token = (secrets.get("token") or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9_]{20,255}", token):
            raise _invalid("GitHub Issues needs a token",
                           "A fine-grained personal access token with Issues: read and write on this repository.")
        out = {"repository": repo}
        labels = [str(x).strip()[:50] for x in (config.get("labels") or []) if str(x).strip()][:5]
        if labels:
            out["labels"] = labels
        return out, {"token": token}, f"GitHub {repo}"

    def auth(self, d):
        return f"Bearer {d.secrets['token']}"

    def _api(self, d, path):
        owner, name = d.config["repository"].split("/")
        return f"{d.github_api.rstrip('/')}/repos/{quote(owner, safe='')}/{quote(name, safe='')}{path}"

    def _call(self, d, method, url, what, **kw):
        r = http(method, url, headers={"Authorization": self.auth(d), "Accept": "application/vnd.github+json",
                                       "X-GitHub-Api-Version": "2022-11-28"}, **kw)
        d.status = r.status_code
        d.calls.append((method, urlsplit(url).path))
        return expect(r, what)

    def _link(self, issue):
        n = str(issue["number"])
        url = str(issue.get("html_url") or "")
        return {"external_id": n, "external_key": f"#{n}", "data": {},
                "url": url if url.startswith("https://") else None}

    def find(self, d):
        q = urlencode({"labels": d.correlation_id, "state": "all", "per_page": "1"})
        r = self._call(d, "GET", self._api(d, f"/issues?{q}"), "GitHub")
        try:
            rows = r.json()
        except ValueError:
            rows = []
        hit = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None
        return self._link(hit) if hit and hit.get("number") else None

    def open(self, d):
        f = d.facts
        body = {"title": _headline(f, "raised")[:250],
                "body": (_plain(f, "raised") + f"\n\nStrata correlation id: {d.correlation_id}")[:60_000],
                "labels": ["strata", f"strata-{f['severity']}", d.correlation_id, *d.config.get("labels", [])]}
        issue = _json(self._call(d, "POST", self._api(d, "/issues"), "GitHub", body=body))
        if not issue.get("number"):
            raise IntegrationError("GitHub did not return the issue", d.status)
        return self._link(issue)

    def note(self, d, link, text):
        self._call(d, "POST", self._api(d, f"/issues/{int(link.external_id)}/comments"), "GitHub",
                   body={"body": text[:60_000]})

    def resolve(self, d, link):
        self.note(d, link, f"Resolved in Strata: the alert cleared at {_when(d.facts['resolved_at'] or clock.now())}.")
        self._call(d, "PATCH", self._api(d, f"/issues/{int(link.external_id)}"), "GitHub",
                   body={"state": "closed", "state_reason": "completed"})


PROVIDERS: dict[str, Provider] = {p.kind: p for p in (SlackWebhook(), SlackBot(), Teams(), ServiceNow(),
                                                       Freshservice(), Jira(), GitHubIssues())}
TICKETING = frozenset(k for k, p in PROVIDERS.items() if p.ticketing)


# ---- channels -----------------------------------------------------------------------------------------

def configure(kind: str, config: dict, secrets: dict) -> tuple[dict, dict, str]:
    p = PROVIDERS.get(kind)
    if p is None:
        raise _invalid(f"unknown channel kind {kind}")
    if not isinstance(config, dict) or not isinstance(secrets, dict):
        raise _invalid("config and secrets are objects")
    secrets = {k: v.strip() for k, v in secrets.items() if isinstance(v, str) and v.strip()}
    if any(len(v) > 2000 for v in secrets.values()):
        raise _invalid("a secret is too long")
    return p.configure(config, secrets)


def correlation_id(alert: Alert) -> str:
    return f"strata-{alert.id}"


def deliver(db: Session, settings, vault, channel: NotificationChannel, alert: Alert, n: Notification) -> str | None:
    """Deliver one Notification of an integration channel. Raises IntegrationError (a failed
    attempt) or Defer; returns a reason when there was nothing to do."""
    from .crypto import read_secret

    p = PROVIDERS[channel.kind]
    if n.event not in p.events:
        return f"{p.label} channels don't take {n.event} events"
    if n.event != "raised":
        first = db.scalars(select(Notification).where(Notification.alert_id == alert.id,
                                                      Notification.channel_id == channel.id,
                                                      Notification.event == "raised")).first()
        if first is not None and first.state == "pending":
            raise Defer(15, "waiting for the first message to be delivered")
    link = db.scalars(select(AlertLink).where(AlertLink.alert_id == alert.id,
                                              AlertLink.channel_id == channel.id)).first()
    if not channel.credentials_ref:
        raise IntegrationError("the channel has no credentials; add it again")
    secrets = json.loads(read_secret(db, vault, channel.credentials_ref, tenant_id=channel.tenant_id))
    note = None
    if n.event in NOTE_EVENTS:
        action = NOTE_EVENTS[n.event]
        last = next((h for h in reversed(alert.history or []) if h.get("event") == action), None)
        note = f"Alert {n.event} in Strata" + (f": {last['note']}" if last and last.get("note") else ".")
        note = note[:2000]
    d = Delivery(event=n.event, facts=facts(db, settings, alert), config=dict(channel.config or {}), secrets=secrets,
                 correlation_id=correlation_id(alert), link=link, note=note,
                 github_api=getattr(settings, "github_api_url", None) or "https://api.github.com")
    try:
        p.deliver(d)
    finally:
        n.last_status = d.status
    if d.new_link is not None and link is None:
        db.add(AlertLink(tenant_id=alert.tenant_id, alert_id=alert.id, channel_id=channel.id, provider=channel.kind,
                         correlation_id=d.correlation_id, external_id=d.new_link["external_id"][:200],
                         external_key=(d.new_link.get("external_key") or None),
                         url=(d.new_link.get("url") or None), data=d.new_link.get("data") or {}))
        db.flush()
    if d.link_state and link is not None:
        link.state = d.link_state
    return d.skipped


def link_view(link: AlertLink) -> dict:
    return {"channel_id": link.channel_id, "provider": link.provider, "label": PROVIDERS[link.provider].label
            if link.provider in PROVIDERS else link.provider, "ticket": link.provider in TICKETING,
            "external_id": link.external_id, "key": link.external_key, "url": link.url, "state": link.state,
            "correlation_id": link.correlation_id, "created_at": link.created_at.isoformat()}


def links_for(db: Session, alert_ids: list[str]) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    if not alert_ids:
        return out
    for link in db.scalars(select(AlertLink).where(AlertLink.alert_id.in_(alert_ids)).order_by(AlertLink.created_at)):
        if link.provider in TICKETING:
            out.setdefault(link.alert_id, []).append(link_view(link))
    return out
