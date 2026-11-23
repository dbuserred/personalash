"""Sending email through the configured relay (alerts, verification links).

`CP_SMTP_TLS`:
  * `required`: STARTTLS or nothing is sent. Use this for any relay outside the host.
  * `auto` (default): STARTTLS when the relay offers it. A local relay without TLS
    (the demo's mailpit) still works.
  * `off`: never (a relay on localhost or a sidecar).
"""
from __future__ import annotations

import smtplib
import ssl
from email.message import EmailMessage


class MailError(RuntimeError):
    """Delivery failed. The message is safe to show: it never carries the relay's own reply."""


def send(settings, msg: EmailMessage) -> None:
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
