"""Strata's outbound email (control_plane/mail.py and its callers): the standard headers of an
automated message, headers that can't be split by user text (TM-MAIL-2), delivery through the relay
CP_SMTP_HOST names (a local SMTP stand-in), the console's banner for each mail mode, links shown
while mail is only captured, List-Unsubscribe on alerts, and the per-project daily cap on end-user
auth emails (TM-MAIL-7)."""
import dataclasses
import re
import socketserver
import threading
from datetime import datetime, timezone
from email import message_from_bytes, policy
from email.message import EmailMessage, Message
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from control_plane import create_app, mail
from control_plane.config import Settings
from tests.test_strata import account, needs_pg, org, run

ROOT = Path(__file__).resolve().parents[1]


# ---- a local SMTP server standing in for the relay -----------------------------------------------

class _Handler(socketserver.StreamRequestHandler):
    def handle(self):
        srv = self.server
        w = self.wfile.write
        w(b"220 stand-in ESMTP\r\n")
        env = {"from": None, "to": []}
        while True:
            line = self.rfile.readline()
            if not line:
                return
            cmd = line.decode("ascii", "replace").strip()
            up = cmd.upper()
            if up.startswith(("EHLO", "HELO")):
                w(b"250-stand-in\r\n250 SIZE 10485760\r\n")  # no STARTTLS, like the in-cluster relay
            elif up.startswith("MAIL FROM:"):
                env = {"from": re.search(r"<([^>]*)>", cmd).group(1), "to": []}
                w(b"250 ok\r\n")
            elif up.startswith("RCPT TO:"):
                env["to"].append(re.search(r"<([^>]*)>", cmd).group(1))
                w(b"250 ok\r\n")
            elif up == "DATA":
                w(b"354 go ahead\r\n")
                data = b""
                while True:
                    chunk = self.rfile.readline()
                    if chunk in (b".\r\n", b""):
                        break
                    data += chunk[1:] if chunk.startswith(b"..") else chunk
                srv.received.append({**env, "msg": message_from_bytes(data, policy=policy.default)})
                w(b"250 queued\r\n")
            elif up == "QUIT":
                w(b"221 bye\r\n")
                return
            else:
                w(b"250 ok\r\n")


@pytest.fixture
def relay():
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    srv.received = []
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def smtp_settings(relay, **kw):
    return Settings(smtp_host="127.0.0.1", smtp_port=relay.server_address[1], smtp_tls="auto",
                    smtp_from="Strata <no-reply@strata.example.com>", **kw)


# ---- headers ---------------------------------------------------------------------------------------

def test_send_goes_through_the_relay_with_the_headers_of_an_automated_message(relay):
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "Strata <no-reply@strata.example.com>", "a@example.org", "Hi"
    msg.set_content("Text body.\n")
    mail.send(smtp_settings(relay), msg)
    (got,) = relay.received
    assert got["from"] == "no-reply@strata.example.com" and got["to"] == ["a@example.org"]
    m = got["msg"]
    assert re.fullmatch(r"<[0-9a-f]{32}@strata\.example\.com>", m["Message-ID"])
    assert m["Date"].datetime.utcoffset().total_seconds() == 0 and m["Auto-Submitted"] == "auto-generated"
    assert m["X-Auto-Response-Suppress"] == "All"
    assert m.get_content_type() == "text/plain" and m.get_content().strip() == "Text body."
    # A second message gets another Message-ID; one set by the caller is kept.
    other = EmailMessage()
    other["From"], other["To"], other["Message-ID"] = "x@strata.example.com", "b@example.org", "<mine@strata.example.com>"
    other["Auto-Submitted"] = "auto-replied"
    other.set_content("x")
    mail.send(smtp_settings(relay), other)
    assert relay.received[1]["msg"]["Message-ID"] == "<mine@strata.example.com>"
    assert relay.received[1]["msg"]["Auto-Submitted"] == "auto-replied"


def test_the_message_id_never_names_the_pod():
    import socket

    msg = EmailMessage()
    mail.finish(Settings(smtp_from="Strata <no-reply@strata.example.com>"), msg)
    assert socket.gethostname() not in msg["Message-ID"]
    msg = EmailMessage()
    mail.finish(Settings(smtp_from="not an address"), msg)
    assert msg["Message-ID"].endswith("@localhost>")


def test_tm_mail_2_headers_cant_be_split_by_user_text(relay):
    """Strata builds headers with EmailMessage (default policy), which refuses CR/LF in a value;
    send() checks every header again, so even a message built another way can't add a Bcc."""
    msg = EmailMessage()
    for bad in ("x\r\nBcc: victim@example.org", "x\nBcc: victim@example.org"):
        with pytest.raises(ValueError):
            msg["Subject"] = bad
        with pytest.raises(ValueError):
            msg["To"] = "a@example.org" + bad[1:]
    legacy = Message()
    legacy["From"], legacy["To"] = "no-reply@strata.example.com", "a@example.org"
    legacy["Subject"] = "hello\r\nBcc: victim@example.org"
    legacy.set_payload("x")
    with pytest.raises(mail.MailError, match="line break"):
        mail.send(smtp_settings(relay), legacy)
    assert relay.received == []
    # User-chosen text for a subject (a project's name) is flattened and cut.
    assert mail.header_text("my\r\nBcc: x@y\tproject", 200) == "my Bcc: x@y project"
    assert len(mail.header_text("a" * 500)) == 120


def test_tls_required_refuses_a_relay_without_starttls(relay):
    msg = EmailMessage()
    msg["From"], msg["To"] = "no-reply@strata.example.com", "a@example.org"
    msg.set_content("x")
    with pytest.raises(mail.MailError, match="TLS"):
        mail.send(dataclasses.replace(smtp_settings(relay), smtp_tls="required"), msg)
    assert relay.received == []


def test_a_relay_that_is_down_gives_a_safe_error():
    msg = EmailMessage()
    msg["From"], msg["To"] = "no-reply@strata.example.com", "a@example.org"
    msg.set_content("x")
    with pytest.raises(mail.MailError) as e:
        mail.send(Settings(smtp_host="127.0.0.1", smtp_port=1, smtp_from="x@strata.example.com"), msg)
    assert str(e.value) == "the email could not be sent"


# ---- the mail mode: the console's banner, and links while mail is only captured ---------------------

@pytest.mark.parametrize("host,mode,want", [
    ("", "", "none"), ("", "capture", "none"), ("cp-mail.cp.svc", "capture", "capture"),
    ("cp-mail.cp.svc", "CAPTURE", "capture"), ("cp-mail.cp.svc", "relay", "delivered"),
    ("cp-mail.cp.svc", "direct", "delivered"), ("smtp.internal", "", "delivered"),
])
def test_delivery_mode(host, mode, want):
    s = Settings(smtp_host=host, mail_mode=mode)
    assert mail.delivery_mode(s) == want
    from control_plane.strata.endusers import _mail_view

    assert _mail_view(s) == {"mail_configured": want != "none", "mail_mode": want}
    assert mail.also_show_links(dataclasses.replace(s, strata_show_links=True)) == (want == "capture")
    assert not mail.also_show_links(s)


def test_the_settings_read_the_mail_mode_and_the_cap(monkeypatch):
    monkeypatch.setenv("CP_MAIL_MODE", " Capture ")
    monkeypatch.setenv("CP_STRATA_PROJECT_EMAILS_PER_DAY", "7")
    s = Settings.from_env()
    assert s.mail_mode == "capture" and s.strata_project_emails_per_day == 7


def test_the_console_banner_follows_the_mode():
    js = (ROOT / "control_plane/strata/static/app.js").read_text()
    fn = js[js.index("function mailNotice(mode)"):js.index("function errorBox(")]
    assert "mode === 'capture'" in fn and "Email is captured for testing (not delivered)" in fn and "notice info" in fn
    assert "mode === 'none'" in fn and "This server can't send email yet" in fn and "notice warn" in fn
    assert fn.rstrip().endswith("return null;\n}") or "return null;" in fn  # delivered: no banner
    assert "mailNotice(st.mail_mode || (st.mail_configured ? 'delivered' : 'none'))" in js


@pytest.fixture
def mailer(settings, relay):
    """Strata whose relay is the local stand-in, in capture mode with show-links (AWS staging's capture)."""
    s = dataclasses.replace(settings, smtp_host="127.0.0.1", smtp_port=relay.server_address[1], smtp_tls="off",
                            smtp_from="Strata <no-reply@strata.example.com>", public_url="https://strata.example",
                            mail_mode="capture", strata_show_links=True)
    app = create_app(s)
    with TestClient(app) as c:
        c.app_ = app
        yield c


def test_strata_sends_through_cp_smtp_host_and_capture_also_shows_the_link(mailer, relay):
    r = mailer.post("/strata/v1/signup", json={"email": "new@example.org", "password": "correct horse"})
    assert r.status_code == 202, r.text
    (got,) = [m for m in relay.received if m["to"] == ["new@example.org"]]
    m = got["msg"]
    assert m["Subject"] == "Confirm your Strata account" and m["Auto-Submitted"] == "auto-generated"
    body = m.get_content()
    link = re.search(r"https://strata\.example/dashboard/verify\?token=\S+", body).group(0)
    d = r.json()["delivery"]
    assert d["sent"] is True and d["link"] == link and "captured" in d["reason"]
    # The account works with the emailed link.
    assert mailer.post("/strata/v1/verify", json={"token": link.split("token=")[1], "password": "correct horse"}
                       ).status_code == 200


def test_real_delivery_never_shows_the_link(settings, relay):
    s = dataclasses.replace(settings, smtp_host="127.0.0.1", smtp_port=relay.server_address[1], smtp_tls="off",
                            smtp_from="Strata <no-reply@strata.example.com>", public_url="https://strata.example",
                            mail_mode="relay", strata_show_links=True)
    with TestClient(create_app(s)) as c:
        r = c.post("/strata/v1/signup", json={"email": "real@example.org", "password": "correct horse"})
        assert r.status_code == 202 and "token=" not in r.text
    assert [m["to"] for m in relay.received] == [["real@example.org"]]


def test_the_auth_settings_page_reports_the_mail_mode(mailer):
    s = account(mailer)
    o, t, h = org(mailer, s)
    run(mailer.app_, 5)
    r = mailer.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "mailmode"}, headers=h)
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    st = mailer.get(f"/strata/v1/projects/{pid}/auth/settings", headers=h).json()
    assert st["mail_mode"] == "capture" and st["mail_configured"] is True
    st = mailer.patch(f"/strata/v1/projects/{pid}/auth/settings", json={"confirm_email": True}, headers=h).json()
    assert st["mail_mode"] == "capture"


# ---- alerts: List-Unsubscribe ---------------------------------------------------------------------

def test_alert_emails_carry_list_unsubscribe_to_the_alerts_page(monkeypatch):
    from control_plane.notify import Notifier

    sent = []
    monkeypatch.setattr(mail, "send", lambda settings, msg: sent.append(msg))
    alert = SimpleNamespace(id="alr_1", kind="error_rate", severity="warning", reason="errors over 5%\r\nBcc: x@y",
                            action_required=None, tenant_id="tnt_1", project_id="prj_1", resource_id=None,
                            state="firing", created_at=datetime(2026, 11, 27, tzinfo=timezone.utc))
    channel = SimpleNamespace(kind="email", target="ops@example.org")
    n = SimpleNamespace(id="ntf_1", event="raised")
    me = SimpleNamespace(settings=Settings(smtp_host="relay", smtp_from="Strata <no-reply@strata.example.com>",
                                           public_url="https://strata.example/"))
    Notifier._send(me, None, None, channel, alert, n)
    (msg,) = sent
    assert msg["List-Unsubscribe"] == "<https://strata.example/dashboard/org/tnt_1/project/prj_1/alerts>"
    assert "\n" not in msg["Subject"] and "Bcc" in msg["Subject"]  # flattened, not a header
    # Without a public address there is no page to point at.
    sent.clear()
    me.settings = dataclasses.replace(me.settings, public_url="")
    Notifier._send(me, None, None, channel, alert, n)
    assert sent[0]["List-Unsubscribe"] is None


# ---- TM-MAIL-7: a project's daily cap on end-user auth emails ---------------------------------------

class _Conn:
    def __init__(self, n):
        self.n, self.sql = n, []

    def execute(self, q, *a):
        self.sql.append(q)
        return SimpleNamespace(fetchone=lambda: (self.n,))


def test_project_email_cap_counts_links_and_codes_of_the_last_day():
    from control_plane.strata.endusers import project_email_allowed

    s = Settings(strata_project_emails_per_day=3)
    assert project_email_allowed(_Conn(2), s)
    c = _Conn(3)
    assert not project_email_allowed(c, s)
    assert "auth.email_tokens" in c.sql[0] and "auth.otp_tokens" in c.sql[0] and "1 day" in c.sql[0]
    assert project_email_allowed(_Conn(10 ** 6), Settings(strata_project_emails_per_day=0))  # 0: no cap


@needs_pg
def test_tm_mail_7_a_project_sends_at_most_its_daily_cap(settings, monkeypatch):
    sent = []
    monkeypatch.setattr(mail, "send", lambda s, msg: sent.append(msg))
    s = dataclasses.replace(settings, smtp_host="relay.internal", public_url="https://strata.example",
                            strata_show_links=True, strata_project_emails_per_day=3)
    app = create_app(s)
    with TestClient(app) as c:
        # The console sign-up itself is mailed (and capped per account, not by this).
        h_s = c.post("/strata/v1/signup", json={"email": "dev@example.com", "password": "correct horse"})
        assert h_s.status_code == 202
        tok = re.search(r"token=([A-Za-z0-9_\-]+)", sent[-1].get_content()).group(1)
        sess = c.post("/strata/v1/verify", json={"token": tok, "password": "correct horse"}).json()["session"]
        o, t, h = org(c, {"Authorization": f"Bearer {sess}"})
        run(app, 5)
        r = c.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "capped"}, headers=h)
        pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
        run(app)
        api = c.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
        base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
        anon = {"apikey": api["anon_key"]}
        before = len(sent)

        def signup(i):
            r = c.post(f"{base}/auth/v1/signup", json={"email": f"user{i}@example.org", "password": "secret123"},
                       headers=anon)
            assert r.status_code == 200, r.text
            return r.json()

        def magic(i):
            r = c.post(f"{base}/auth/v1/otp", json={"email": f"magic{i}@example.org"}, headers=anon)
            assert r.status_code == 200, r.text
            return r.json()

        replies = [signup(0), signup(1)]
        m0 = magic(0)                        # magic links and codes count against the same cap
        replies += [signup(2), signup(3)]    # over the cap: nothing sent
        m1 = magic(1)
        mailed = [m["To"] for m in sent[before:]]
        assert mailed == ["user0@example.org", "user1@example.org", "magic0@example.org"]
        # The same reply whether or not the cap was reached (no oracle).
        assert {tuple(sorted(x)) for x in replies} == {tuple(sorted(replies[0]))}
        assert sorted(m0) == sorted(m1)


def test_every_tm_mail_row_names_tests_that_exist():
    doc = (ROOT / "docs/threat-model.md").read_text()
    rows = [line for line in doc.splitlines() if line.startswith("| TM-MAIL-")]
    assert [r.split(" | ")[0][2:] for r in rows] == [f"TM-MAIL-{i}" for i in range(1, 8)]
    here = set()
    for f in ("test_mail.py", "test_deploy_mail.py", "test_shutdown.py"):
        here |= set(re.findall(r"^def (test_\w+)", (ROOT / "tests" / f).read_text(), re.M))
    for r in rows:
        for n in re.findall(r"`(test_\w+)`", r):
            assert n in here, (r[:12], n)
