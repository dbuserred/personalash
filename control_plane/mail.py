"""Sending email through the configured relay (alerts, verification links).

`CP_SMTP_TLS`:
  * `required`: STARTTLS or nothing is sent. Use this for any relay outside the host.
  * `auto` (default): STARTTLS when the relay offers it. A local relay without TLS
    (the demo's mailpit) still works.
  * `off`: never (a relay on localhost or a sidecar, or on the pod network: AWS staging's in-cluster
    relay, deploy/aws/mail.py).

`CP_MAIL_MODE` says what the relay does with mail, for the console (it can't tell by itself):
`capture` (a catcher such as Mailpit: nothing is delivered), `relay` or `direct` (delivered), or
unset (a relay of unknown kind: delivered, if CP_SMTP_HOST is set).

Every message gets the headers an automated sender should carry (`Message-ID`, `Date`,
`Auto-Submitted: auto-generated`, and a request not to send auto-replies) unless the caller set
them. Headers are built with `email.message.EmailMessage`, whose default policy refuses CR or LF in
a header value; `send` checks again, so a header can never be split by text a user chose.
"""
from __future__ import annotations

import re
import secrets
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import formatdate, parseaddr


class MailError(RuntimeError):
    """Delivery failed. The message is safe to show: it never carries the relay's own reply."""


_CONTROL = re.compile(r"[\x00-\x1f\x7f]+")


def header_text(value: str, limit: int = 120) -> str:
    """User-chosen text (a project's name) made safe for a header: control characters, CR and LF
    become spaces, and it is cut to `limit` characters."""
    return _CONTROL.sub(" ", str(value or "")).strip()[:limit]


def delivery_mode(settings) -> str:
    """What happens to email here: `none` (no relay), `capture` (caught, never delivered) or
    `delivered`."""
    if not settings.smtp_host:
        return "none"
    return "capture" if (getattr(settings, "mail_mode", "") or "").lower() == "capture" else "delivered"


def also_show_links(settings) -> bool:
    """Show-links mode while mail is only captured: the reply also carries the link, as it does with
    no relay, since nobody can read the captured email but the operator."""
    return bool(settings.strata_show_links) and delivery_mode(settings) == "capture"


def _sender_domain(settings) -> str:
    local, at, domain = parseaddr(getattr(settings, "smtp_from", "") or "")[1].rpartition("@")
    return domain if at and local and re.fullmatch(r"[A-Za-z0-9.-]{1,253}", domain) else "localhost"


def finish(settings, msg: EmailMessage) -> EmailMessage:
    """Add the standard headers of an automated message, and refuse a header with a line break."""
    for v in msg.values():
        if "\r" in str(v) or "\n" in str(v):
            raise MailError("a header of the email has a line break")
    if msg["Message-ID"] is None:
        # Random, not make_msgid(): that would carry the pod's hostname and process ID.
        msg["Message-ID"] = f"<{secrets.token_hex(16)}@{_sender_domain(settings)}>"
    if msg["Date"] is None:
        msg["Date"] = formatdate(usegmt=True)
    if msg["Auto-Submitted"] is None:
        msg["Auto-Submitted"] = "auto-generated"  # RFC 3834: nobody's auto-responder answers it
    if msg["X-Auto-Response-Suppress"] is None:
        msg["X-Auto-Response-Suppress"] = "All"   # the same for Exchange's
    return msg


def send(settings, msg: EmailMessage) -> None:
    finish(settings, msg)
    mode = (settings.smtp_tls or "auto").lower()
    try:
        with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=10) as s:
            s.ehlo()
            if mode != "off" and s.has_extn("starttls"):
                s.starttls(context=ssl.create_default_context())
                s.ehlo()
            elif mode == "required":
                raise MailError("the mail relay does not offer TLS (CP_SMTP_TLS=required)")
            s.send_message(msg)
    except MailError:
        raise
    except (smtplib.SMTPException, OSError, ssl.SSLError):
        raise MailError("the email could not be sent") from None
