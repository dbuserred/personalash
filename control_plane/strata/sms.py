"""SMS providers for phone sign-in (strata/phone.py): Twilio (Messages API, and Verify), Vonage,
MessageBird, AWS SNS, and a test provider.

Each provider
  * `configure`s: checks what the owner entered, splits it into settings safe to show (`config`)
    and write-only credentials (`secrets`, kept in the secret store, never returned or logged);
  * `send`s one message (or, for Twilio Verify, asks Twilio to send its own code, and later
    `check`s a code with Twilio).

Hosts are fixed per provider (api.twilio.com, verify.twilio.com, rest.nexmo.com,
rest.messagebird.com); every call goes through control_plane/outbound.py (public addresses only, no
redirects, bounded time and size), and a URL whose host isn't the provider's is refused before
anything is sent. AWS SNS goes through boto3: with the project's own AWS connection (its verified
`StrataAccess-*` role, strata/aws) when it has one, else the operator's (CP_STRATA_SMS_SNS_REGION).

The test provider sends nothing; it exists only on servers in show-links mode (CP_STRATA_SHOW_LINKS,
demos and development), where the code is returned in the reply instead.
"""
from __future__ import annotations

import base64
import json
import logging
import re
from urllib.parse import urlencode, urlsplit

from .. import errors, outbound

log = logging.getLogger("control_plane.strata")
USER_AGENT = "strata-auth-sms/1"


class SmsError(Exception):
    """A send failed. The message is safe to show the project's owner (no credentials or bodies)."""


def _invalid(msg: str, step: str | None = None):
    return errors.InvalidRequest(msg, next_step=step)


def _call(provider, method: str, url: str, *, headers: dict | None = None, form: dict | None = None,
          body: dict | None = None):
    host = (urlsplit(url).hostname or "").lower()
    if host not in provider.hosts:
        raise SmsError(f"refused: {host} isn't {provider.label}'s API host")
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})}
    content = None
    if form is not None:
        content = urlencode(form).encode()
        hdrs["Content-Type"] = "application/x-www-form-urlencoded"
    elif body is not None:
        content = json.dumps(body, separators=(",", ":")).encode()
        hdrs["Content-Type"] = "application/json"
    try:
        r = outbound.request(method, url, headers=hdrs, content=content, timeout=10.0, allow_private=False,
                             max_bytes=64_000)
    except outbound.OutboundRefused as exc:
        raise SmsError(f"refused: {exc}") from None
    except outbound.OutboundFailed as exc:
        raise SmsError(f"{provider.label}: {exc}") from None
    return r


def _expect(provider, r, what: str = "the request"):
    if r.status_code >= 300:
        hint = {401: "check the credentials", 403: "check the credentials' permissions",
                429: "the provider is rate limiting", 400: "the provider refused the message"}.get(r.status_code, "")
        raise SmsError(f"{provider.label} answered {r.status_code} to {what}" + (f" ({hint})" if hint else ""))
    try:
        out = r.json()
    except ValueError:
        return {}
    return out if isinstance(out, dict) else {}


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def _field(cfg: dict, name: str, pattern: str, what: str, example: str) -> str:
    v = str(cfg.get(name) or "").strip()
    if not re.fullmatch(pattern, v):
        raise _invalid(f"the {what} isn't valid", f"It looks like {example}.")
    return v


class Provider:
    kind = ""
    label = ""
    hosts: tuple[str, ...] = ()
    secret_fields: tuple[str, ...] = ()
    config_fields: tuple[str, ...] = ()
    verify_service = False  # the provider makes and checks the code itself

    def configure(self, cfg: dict) -> dict:
        return {}

    def send(self, ctx: dict, to: str, text: str) -> None:
        raise NotImplementedError

    def start(self, ctx: dict, to: str) -> None:  # verify services
        raise NotImplementedError

    def check(self, ctx: dict, to: str, code: str) -> bool:  # verify services
        raise NotImplementedError


SID = r"AC[0-9a-f]{32}"


class Twilio(Provider):
    kind, label, hosts = "twilio", "Twilio", ("api.twilio.com",)
    secret_fields, config_fields = ("auth_token",), ("account_sid", "from", "messaging_service_sid")

    def configure(self, cfg):
        out = {"account_sid": _field(cfg, "account_sid", SID, "Account SID", "AC followed by 32 hex characters")}
        frm, mg = str(cfg.get("from") or "").strip(), str(cfg.get("messaging_service_sid") or "").strip()
        if mg:
            out["messaging_service_sid"] = _field(cfg, "messaging_service_sid", r"MG[0-9a-f]{32}",
                                                  "Messaging Service SID", "MG followed by 32 hex characters")
        elif re.fullmatch(r"\+[1-9][0-9]{6,14}|[A-Za-z0-9 ]{1,11}", frm):
            out["from"] = frm
        else:
            raise _invalid("enter the Twilio phone number to send from, or a Messaging Service SID",
                           "A number in E.164 form, such as +14155550123.")
        return out

    def send(self, ctx, to, text):
        c, s = ctx["config"], ctx["secrets"]
        form = {"To": to, "Body": text}
        if c.get("messaging_service_sid"):
            form["MessagingServiceSid"] = c["messaging_service_sid"]
        else:
            form["From"] = c["from"]
        r = _call(self, "POST", f"https://api.twilio.com/2010-04-01/Accounts/{c['account_sid']}/Messages.json",
                  headers={"Authorization": _basic(c["account_sid"], s["auth_token"])}, form=form)
        _expect(self, r, "the message")


class TwilioVerify(Provider):
    kind, label, hosts = "twilio_verify", "Twilio Verify", ("verify.twilio.com",)
    secret_fields, config_fields = ("auth_token",), ("account_sid", "verify_service_sid")
    verify_service = True

    def configure(self, cfg):
        return {"account_sid": _field(cfg, "account_sid", SID, "Account SID", "AC followed by 32 hex characters"),
                "verify_service_sid": _field(cfg, "verify_service_sid", r"VA[0-9a-f]{32}", "Verify Service SID",
                                             "VA followed by 32 hex characters")}

    def _auth(self, ctx):
        return {"Authorization": _basic(ctx["config"]["account_sid"], ctx["secrets"]["auth_token"])}

    def start(self, ctx, to):
        svc = ctx["config"]["verify_service_sid"]
        r = _call(self, "POST", f"https://verify.twilio.com/v2/Services/{svc}/Verifications", headers=self._auth(ctx),
                  form={"To": to, "Channel": "sms"})
        _expect(self, r, "the verification")

    def check(self, ctx, to, code):
        svc = ctx["config"]["verify_service_sid"]
        r = _call(self, "POST", f"https://verify.twilio.com/v2/Services/{svc}/VerificationCheck",
                  headers=self._auth(ctx), form={"To": to, "Code": code})
        if r.status_code == 404:  # no pending verification (expired, used or too many tries)
            return False
        return _expect(self, r, "the code check").get("status") == "approved"

    def send(self, ctx, to, text):  # a test message from the console
        self.start(ctx, to)


class Vonage(Provider):
    kind, label, hosts = "vonage", "Vonage", ("rest.nexmo.com",)
    secret_fields, config_fields = ("api_secret",), ("api_key", "from")

    def configure(self, cfg):
        return {"api_key": _field(cfg, "api_key", r"[A-Za-z0-9]{6,20}", "API key", "a1b2c3d4"),
                "from": _field(cfg, "from", r"[0-9]{7,15}|[A-Za-z0-9 ]{1,11}", "sender", "14155550123 or a name")}

    def send(self, ctx, to, text):
        c, s = ctx["config"], ctx["secrets"]
        r = _call(self, "POST", "https://rest.nexmo.com/sms/json",
                  form={"api_key": c["api_key"], "api_secret": s["api_secret"], "to": to.lstrip("+"),
                        "from": c["from"], "text": text})
        msgs = _expect(self, r, "the message").get("messages") or [{}]
        if str(msgs[0].get("status")) != "0":
            raise SmsError(f"Vonage refused the message (status {str(msgs[0].get('status'))[:4]})")


class MessageBird(Provider):
    kind, label, hosts = "messagebird", "MessageBird", ("rest.messagebird.com",)
    secret_fields, config_fields = ("access_key",), ("originator",)

    def configure(self, cfg):
        return {"originator": _field(cfg, "originator", r"\+?[0-9]{7,15}|[A-Za-z0-9 ]{1,11}", "originator",
                                     "+14155550123 or a name of up to 11 characters")}

    def send(self, ctx, to, text):
        r = _call(self, "POST", "https://rest.messagebird.com/messages",
                  headers={"Authorization": f"AccessKey {ctx['secrets']['access_key']}"},
                  body={"recipients": [to.lstrip("+")], "originator": ctx["config"]["originator"], "body": text})
        _expect(self, r, "the message")


REGION = r"[a-z]{2}(-gov)?-[a-z]+-[0-9]"


class AwsSns(Provider):
    kind, label = "aws_sns", "Amazon SNS"
    config_fields = ("region",)

    def configure(self, cfg):
        return {"region": _field(cfg, "region", REGION, "AWS region", "us-east-1")}

    def send(self, ctx, to, text):
        from botocore.exceptions import BotoCoreError, ClientError

        from .aws import core

        region = ctx["config"].get("region") or "us-east-1"
        try:
            if ctx.get("aws") is not None:  # the project's own AWS connection
                conn = ctx["aws"]
                creds = core.assume(ctx["settings"], conn, account_id="strata-auth", principal_id="strata-auth")
                client = core.tenant_client(creds, "sns", region)
            else:
                client = core.base_client("sns", ctx["settings"].strata_sms_sns_region or region)
            client.publish(PhoneNumber=to, Message=text, MessageAttributes={
                "AWS.SNS.SMS.SMSType": {"DataType": "String", "StringValue": "Transactional"}})
        except ClientError as exc:
            code = str((getattr(exc, "response", {}) or {}).get("Error", {}).get("Code") or "Error")[:80]
            raise SmsError(f"Amazon SNS refused the message ({code})") from None
        except BotoCoreError:
            raise SmsError("Amazon SNS couldn't be reached") from None
        except errors.ControlPlaneError as exc:
            raise SmsError(exc.message) from None


class Test(Provider):
    kind, label = "test", "Test (shows codes, sends nothing)"

    def send(self, ctx, to, text):
        log.info("test SMS provider: a message to %s… was not sent", to[:4])


PROVIDERS: dict[str, Provider] = {p.kind: p for p in (Twilio(), TwilioVerify(), Vonage(), MessageBird(), AwsSns(),
                                                       Test())}


def available(settings, kind: str) -> bool:
    if kind == "test":
        return bool(settings.strata_show_links)
    return kind in PROVIDERS


def catalog(settings) -> list[dict]:
    return [{"kind": p.kind, "label": p.label, "config_fields": list(p.config_fields),
             "secret_fields": list(p.secret_fields), "verify_service": p.verify_service}
            for p in PROVIDERS.values() if available(settings, p.kind)]


def configure(settings, kind: str, cfg: dict, secrets: dict, *, has_stored: bool) -> tuple[dict, dict]:
    p = PROVIDERS.get(kind)
    if p is None or not available(settings, kind):
        raise _invalid(f"unknown SMS provider {str(kind)[:20]}",
                       "Choose Twilio, Twilio Verify, Vonage, MessageBird or Amazon SNS.")
    if not isinstance(cfg, dict) or not isinstance(secrets, dict):
        raise _invalid("config and credentials are objects")
    if any(len(v) > 500 for v in secrets.values()):
        raise _invalid("a credential is too long")
    config = p.configure(cfg)
    secrets = {k: secrets[k].strip() for k in p.secret_fields if k in secrets}
    if p.secret_fields and set(secrets) != set(p.secret_fields) and not (has_stored and not secrets):
        raise _invalid(f"{p.label} needs {', '.join(p.secret_fields)}", "Paste it from the provider's console.")
    return config, secrets
