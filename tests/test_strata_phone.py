"""Phone sign-in with SMS codes: /auth/v1/otp and /auth/v1/verify (type sms and phone_change), the
SMS providers (Twilio Messages and Verify, Vonage, MessageBird, Amazon SNS, the test provider),
their write-only credentials and fixed hosts, and the limits against SMS pumping and guessing.
Vendors are faked in-process (outbound.request is replaced for their hosts only, as tests/vendors.py
does for alert integrations). Threat-model rows TM-SMS-* (docs/threat-model.md)."""
import json
import re
from urllib.parse import parse_qs

import pytest
from sqlalchemy import select

from control_plane import clock, outbound
from control_plane.strata import phone, sms, tokens
from tests.test_strata import account, needs_pg, org, project, run, sapp, sc, sql  # noqa: F401

NUMBER = "+14155550123"


class FakeSms:
    """Twilio, Vonage and MessageBird as far as phone sign-in uses them. Records every request."""

    HOSTS = {"api.twilio.com", "verify.twilio.com", "rest.nexmo.com", "rest.messagebird.com"}

    def __init__(self):
        self.requests, self.fail, self.verify_codes = [], [], {}
        self.real = outbound.request

    def __call__(self, method, url, **kw):
        from urllib.parse import urlsplit

        host = urlsplit(url).hostname
        if host not in self.HOSTS:
            return self.real(method, url, **kw)
        raw = kw.get("content") or b""
        ctype = (kw.get("headers") or {}).get("Content-Type", "")
        body = json.loads(raw) if "json" in ctype else {k: v[0] for k, v in parse_qs(raw.decode()).items()}
        req = {"method": method, "host": host, "path": urlsplit(url).path, "headers": kw.get("headers") or {},
               "body": body}
        self.requests.append(req)
        if self.fail:
            return outbound.Response(self.fail.pop(0), b'{"message":"no"}')
        if host == "verify.twilio.com" and req["path"].endswith("/Verifications"):
            self.verify_codes[body["To"]] = "424242"
            return outbound.Response(201, b'{"status":"pending"}')
        if host == "verify.twilio.com" and req["path"].endswith("/VerificationCheck"):
            ok = self.verify_codes.get(body["To"]) == body["Code"]
            return outbound.Response(200, json.dumps({"status": "approved" if ok else "pending"}).encode())
        if host == "rest.nexmo.com":
            return outbound.Response(200, b'{"messages":[{"status":"0"}]}')
        return outbound.Response(201, b'{"sid":"SM1"}')

    def codes(self):
        out = []
        for r in self.requests:
            text = r["body"].get("Body") or r["body"].get("text") or r["body"].get("body") or ""
            m = re.match(r"^(\d{6}) is your", text)
            if m:
                out.append(m.group(1))
        return out


@pytest.fixture
def vendors(monkeypatch):
    f = FakeSms()
    monkeypatch.setattr(outbound, "request", f)
    return f


TWILIO = {"provider": "twilio", "config": {"account_sid": "AC" + "a" * 32, "from": "+15005550006"},
          "credentials": {"auth_token": "tw-secret-token"}}


def configure(sc, p, phone_cfg=None, **extra):
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/methods",
                 json={"phone": {"enabled": True, **(phone_cfg or {"provider": "test"}), **extra}}, headers=p["h"])
    assert r.status_code == 200, r.text
    return r.json()


def otp(sc, p, number=NUMBER, **kw):
    return sc.post(f"{p['base']}/auth/v1/otp", json={"phone": number, **kw}, headers=p["anon"])


def verify(sc, p, token, number=NUMBER, kind="sms", headers=None):
    return sc.post(f"{p['base']}/auth/v1/verify", json={"type": kind, "phone": number, "token": token},
                   headers=headers or p["anon"])


# ---- units ---------------------------------------------------------------------------------------------

def test_numbers_must_be_e164():
    assert phone.normalize("+1 (415) 555-0123") == NUMBER
    assert phone.normalize("0044 20 7946 0958") == "+442079460958"
    for bad in ("4155550123", "+0123456789", "+1", "+1234567890123456", "+1415abc0123", ""):
        with pytest.raises(Exception):
            phone.normalize(bad)


def test_a_provider_only_calls_its_own_host(vendors):
    """TM-SMS-6: credentials only ever go to the vendor's fixed API host, through outbound."""
    with pytest.raises(sms.SmsError, match="isn't Twilio's API host"):
        sms._call(sms.PROVIDERS["twilio"], "POST", "https://evil.example/2010-04-01/Accounts/x/Messages.json",
                  form={"To": NUMBER})
    assert vendors.requests == []


def test_configuring_checks_fields_and_never_returns_credentials(sc, sapp):
    s = account(sc)
    o, t, h = org(sc, s)
    run(sapp, 5)
    pid = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": "app"}, headers=h).json()
    pid = pid["project"]["id"] if "project" in pid else pid["operation"]["project_id"]
    url = f"/strata/v1/projects/{pid}/auth/methods"
    r = sc.patch(url, json={"phone": {"provider": "twilio", "config": {"account_sid": "nope"}}}, headers=h)
    assert r.status_code == 422
    r = sc.patch(url, json={"phone": {"provider": "twilio", "config": TWILIO["config"]}}, headers=h)
    assert r.status_code == 422 and "auth_token" in r.json()["error"]["message"]
    r = sc.patch(url, json={"phone": {**TWILIO, "enabled": True, "countries": ["+1", "44"]}}, headers=h)
    assert r.status_code == 200, r.text
    body = r.text + sc.get(url, headers=h).text
    assert "tw-secret-token" not in body and r.json()["phone"]["credentials_set"] is True
    assert r.json()["phone"]["countries"] == ["+1", "+44"]
    from control_plane.models import Secret

    with sapp.state.platform.sessions() as db:
        sec = db.scalars(select(Secret).where(Secret.name == f"strata-sms-{pid}")).one()
        assert "tw-secret-token" not in sec.value_enc
    # Changing the sender keeps the stored token.
    r = sc.patch(url, json={"phone": {"config": {**TWILIO["config"], "from": "+15005550007"}}}, headers=h)
    assert r.status_code == 200 and r.json()["phone"]["credentials_set"]
    assert sc.patch(url, json={"phone": {"countries": ["one"]}}, headers=h).status_code == 422


def test_the_test_provider_exists_only_in_show_links_mode(settings):
    import dataclasses

    assert sms.available(dataclasses.replace(settings, strata_show_links=True), "test")
    assert not sms.available(dataclasses.replace(settings, strata_show_links=False), "test")
    with pytest.raises(Exception):
        sms.configure(dataclasses.replace(settings, strata_show_links=False), "test", {}, {}, has_stored=False)


# ---- end users -----------------------------------------------------------------------------------------

@needs_pg
def test_sign_in_with_a_code_creates_the_user_and_gives_aal1(sc, project):
    p = project
    configure(sc, p)
    r = otp(sc, p, "+1 415 555 0123")
    assert r.status_code == 200, r.text
    code = r.json()["delivery"]["code"]
    assert re.fullmatch(r"\d{6}", code)
    r = verify(sc, p, code)
    assert r.status_code == 200, r.text
    s = r.json()
    claims = tokens.unverified_claims(s["access_token"])
    assert claims["aal"] == "aal1" and claims["amr"][0]["method"] == "otp" and claims["phone"] == NUMBER
    assert s["user"]["phone"] == NUMBER and s["user"]["email"] is None and s["user"]["phone_confirmed_at"]
    # Single use.
    assert verify(sc, p, code).status_code == 401
    # The same user next time.
    clock.advance(61)
    sql(sc, p, "update auth.sms_sends set created_at = created_at - interval '2 minutes'")
    code2 = otp(sc, p).json()["delivery"]["code"]
    assert verify(sc, p, code2).json()["user"]["id"] == s["user"]["id"]
    # A phone user has no password to guess.
    rows = sql(sc, p, "select encrypted_password from auth.users where phone = '+14155550123'")["rows"]
    assert rows[0][0] == phone.NO_PASSWORD


@needs_pg
def test_codes_are_hashed_expire_and_wrong_codes_lock(sc, project):
    """TM-SMS-2: six digits, five minutes, HMAC at rest, five tries per code, ten wrong codes lock the
    number for 15 minutes."""
    p = project
    configure(sc, p)
    code = otp(sc, p).json()["delivery"]["code"]
    rows = sql(sc, p, "select code_hash from auth.otp_codes")["rows"]
    assert code not in rows[0][0] and len(rows[0][0]) == 64
    wrong = "000000" if code != "000000" else "111111"
    for _ in range(4):
        assert verify(sc, p, wrong).status_code == 401
    assert verify(sc, p, wrong).status_code == 401  # the fifth try ends the code
    assert verify(sc, p, code).status_code == 401
    # Ten wrong codes for a number lock it, even with a fresh right code.
    sql(sc, p, "delete from auth.sms_sends")
    code = otp(sc, p).json()["delivery"]["code"]
    for _ in range(5):
        verify(sc, p, wrong)
    sql(sc, p, "delete from auth.sms_sends")
    code = otp(sc, p).json()["delivery"]["code"]
    r = verify(sc, p, code)
    assert r.status_code == 429
    # An expired code doesn't work.
    sql(sc, p, "delete from auth.phone_attempts; delete from auth.sms_sends")
    code = otp(sc, p).json()["delivery"]["code"]
    sql(sc, p, "update auth.otp_codes set expires_at = now() - interval '1 second'")
    assert verify(sc, p, code).status_code == 401


@needs_pg
def test_replies_dont_reveal_who_has_an_account(sc, project, vendors):
    """TM-SMS-3: the same reply for a number with an account, without one, and (with create_user:
    false) without one and nothing sent; a wrong code and no code answer the same."""
    p = project
    configure(sc, p, TWILIO)
    a = otp(sc, p, "+14155550100")
    code = vendors.codes()[-1]
    verify(sc, p, code, "+14155550100")
    known = otp(sc, p, "+14155550101")
    sent = len(vendors.requests)
    unknown = otp(sc, p, "+14155550102", create_user=False)
    assert len(vendors.requests) == sent  # nothing sent to a number without an account
    assert a.json() == known.json() == unknown.json() == phone.SENT
    r1, r2 = verify(sc, p, "123456", "+14155550199"), verify(sc, p, "123456", "+14155550101")
    assert r1.status_code == r2.status_code == 401 and r1.json()["error"]["message"] == r2.json()["error"]["message"]


@needs_pg
def test_sms_pumping_limits_per_number_address_country_and_day(sc, project, sapp):
    """TM-SMS-1: one code a minute and five an hour per number, ten an hour per client address, a
    country allow-list, and a daily cap per project by plan (counted where the project can't reset it)."""
    from control_plane.models import StrataSmsUsage

    p = project
    configure(sc, p, countries=["+1"])
    assert otp(sc, p).status_code == 200
    assert otp(sc, p).status_code == 429  # within a minute
    assert otp(sc, p, "+442079460958").status_code == 422  # not on the allow-list
    sql(sc, p, "delete from auth.sms_sends")
    for i in range(10):
        assert otp(sc, p, f"+1415555{i:04d}").status_code == 200
    assert otp(sc, p, "+14155559999").status_code == 429  # ten an hour from one address
    sql(sc, p, "delete from auth.sms_sends")
    # The daily cap (free plan: 50) is in the control plane.
    with sapp.state.platform.sessions() as db:
        row = db.scalars(select(StrataSmsUsage).where(StrataSmsUsage.project_id == p["pid"])).one()
        assert row.sent == 11
        row.sent = 50
        db.commit()
    r = otp(sc, p, "+14155558888")
    assert r.status_code == 429 and "limit for today" in r.json()["error"]["message"]


@needs_pg
def test_twilio_messages_api(sc, project, vendors):
    p = project
    configure(sc, p, TWILIO)
    sc.patch(f"/strata/v1/projects/{p['pid']}/auth/settings", json={"site_url": "https://app.example.com"},
             headers=p["h"])
    r = otp(sc, p)
    assert r.json() == phone.SENT  # no code in the reply with a real provider
    req = vendors.requests[-1]
    assert req["host"] == "api.twilio.com" and req["path"] == f"/2010-04-01/Accounts/AC{'a' * 32}/Messages.json"
    import base64

    assert req["headers"]["Authorization"] == "Basic " + base64.b64encode(f"AC{'a' * 32}:tw-secret-token".encode()).decode()
    assert req["body"]["To"] == NUMBER and req["body"]["From"] == "+15005550006"
    assert req["body"]["Body"].endswith(f"@app.example.com #{vendors.codes()[-1]}")  # WebOTP
    assert verify(sc, p, vendors.codes()[-1]).status_code == 200
    vendors.fail.append(500)
    sql(sc, p, "delete from auth.sms_sends")
    assert otp(sc, p).status_code == 503


@needs_pg
def test_twilio_verify_makes_and_checks_the_code(sc, project, vendors):
    p = project
    configure(sc, p, {"provider": "twilio_verify", "config": {"account_sid": "AC" + "b" * 32,
                                                              "verify_service_sid": "VA" + "c" * 32},
                      "credentials": {"auth_token": "tv-token"}})
    assert otp(sc, p).status_code == 200
    assert vendors.requests[-1]["path"] == f"/v2/Services/VA{'c' * 32}/Verifications"
    assert verify(sc, p, "111111").status_code == 401
    r = verify(sc, p, "424242")
    assert r.status_code == 200, r.text
    assert vendors.requests[-1]["path"].endswith("/VerificationCheck")


@needs_pg
def test_vonage_and_messagebird(sc, project, vendors):
    p = project
    configure(sc, p, {"provider": "vonage", "config": {"api_key": "abcd1234", "from": "Acme"},
                      "credentials": {"api_secret": "vs"}})
    otp(sc, p)
    req = vendors.requests[-1]
    assert req["host"] == "rest.nexmo.com" and req["body"]["to"] == NUMBER[1:] and req["body"]["api_secret"] == "vs"
    assert verify(sc, p, vendors.codes()[-1]).status_code == 200
    configure(sc, p, {"provider": "messagebird", "config": {"originator": "Acme"}, "credentials": {"access_key": "mb"}})
    otp(sc, p, "+14155550111")
    req = vendors.requests[-1]
    assert req["host"] == "rest.messagebird.com" and req["headers"]["Authorization"] == "AccessKey mb"
    assert req["body"]["recipients"] == ["14155550111"]


@needs_pg
def test_amazon_sns_through_the_projects_aws_role(sc, project, sapp, monkeypatch):
    from control_plane.models import StrataAwsConnection
    from control_plane.strata.aws import core

    p = project
    published = []

    class Client:
        def publish(self, **kw):
            published.append(kw)
            return {"MessageId": "m1"}

    monkeypatch.setattr(core, "assume", lambda settings, conn, **kw: {"AccessKeyId": "a", "SecretAccessKey": "b",
                                                                      "SessionToken": "c"})
    monkeypatch.setattr(core, "tenant_client", lambda creds, service, region: Client())
    configure(sc, p, {"provider": "aws_sns", "config": {"region": "eu-west-1"}})
    assert otp(sc, p).status_code == 503  # no AWS connection, no operator SNS
    from control_plane.models import Project

    with sapp.state.platform.sessions() as db:
        db.add(StrataAwsConnection(project_id=p["pid"], tenant_id=db.get(Project, p["pid"]).tenant_id,
                                   external_id="strata-x", role_arn="arn:aws:iam::123456789012:role/StrataAccess-x",
                                   account_id="123456789012", status="verified"))
        db.commit()
    sql(sc, p, "delete from auth.sms_sends")
    assert otp(sc, p).status_code == 200
    assert published[0]["PhoneNumber"] == NUMBER and re.match(r"^\d{6} is your", published[0]["Message"])


@needs_pg
def test_changing_the_phone_number(sc, project):
    p = project
    configure(sc, p)
    r = sc.post(f"{p['base']}/auth/v1/signup", json={"email": "ph@example.com", "password": "secret123"},
                headers=p["anon"])
    s = r.json()
    h = {**p["anon"], "Authorization": f"Bearer {s['access_token']}"}
    r = sc.put(f"{p['base']}/auth/v1/user", json={"phone": NUMBER}, headers=h)
    assert r.status_code == 200, r.text
    code = r.json()["delivery"]["code"]
    assert verify(sc, p, code, kind="phone_change").status_code == 401  # needs the user's session
    r = verify(sc, p, code, kind="phone_change", headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["user"]["phone"] == NUMBER and r.json()["user"]["email"] == "ph@example.com"
    # A number another user has: the same reply, no code.
    r2 = sc.post(f"{p['base']}/auth/v1/signup", json={"email": "ph2@example.com", "password": "secret123"},
                 headers=p["anon"]).json()
    h2 = {**p["anon"], "Authorization": f"Bearer {r2['access_token']}"}
    sql(sc, p, "delete from auth.sms_sends")
    r = sc.put(f"{p['base']}/auth/v1/user", json={"phone": NUMBER}, headers=h2)
    assert r.status_code == 200 and "delivery" not in r.json() and r.json() == phone.SENT


@needs_pg
def test_owners_send_a_test_message(sc, project, vendors):
    p = project
    configure(sc, p, TWILIO)
    r = sc.post(f"/strata/v1/projects/{p['pid']}/auth/phone/test", json={"phone": NUMBER}, headers=p["h"])
    assert r.status_code == 200, r.text
    assert "test message" in vendors.requests[-1]["body"]["Body"]
    vendors.fail.append(401)
    r = sc.post(f"/strata/v1/projects/{p['pid']}/auth/phone/test", json={"phone": NUMBER}, headers=p["h"])
    assert r.status_code == 422 and "check the credentials" in r.json()["error"]["message"]
    assert "tw-secret-token" not in r.text


@needs_pg
def test_phone_sign_in_off_and_the_read_only_role(sc, project):
    p = project
    assert otp(sc, p).status_code == 422
    configure(sc, p)
    otp(sc, p)
    out = sql(sc, p, "select has_table_privilege(current_user || '_readonly', 'auth.otp_codes', 'select')")
    assert out["rows"][0][0] is False


# ---- one /auth/v1/otp for phone and email (merged with strata/oauth/otp.py) ------------------------------

@needs_pg
def test_one_otp_route_sends_phone_codes_and_email_links(sc, project):
    """Both modules once registered POST /auth/v1/otp; whichever came first shadowed the other.
    It is one route now: `phone` sends an SMS code, `email` a magic link and code."""
    p = project
    configure(sc, p)
    r = otp(sc, p)
    assert r.status_code == 200 and r.json()["delivery"]["code"], r.text
    r = sc.post(f"{p['base']}/auth/v1/otp", json={"email": "both@example.com"}, headers=p["anon"])
    assert r.status_code == 200, r.text
    assert "link" in r.json().get("delivery", {}) or r.json().get("message"), r.text


@needs_pg
def test_no_magic_link_for_a_user_who_signs_in_with_sso(sc, sapp, project):
    """A user linked to the company's SAML identity provider gets no magic link: it would skip the
    IdP's own checks. The reply is the same as for any address."""
    from control_plane.strata.dataplane import _owner, _run, project_db

    p = project
    sc.post(f"{p['base']}/auth/v1/signup", json={"email": "sso@example.com", "password": "pw-123456789x"},
            headers=p["anon"])
    with sapp.state.platform.sessions() as db:
        class R:  # project_db only needs the app and headers of a request
            app = sapp
            headers = {}
            client = None
        pdb = project_db(R(), db, p["pid"])
        _run(pdb, _owner(pdb), lambda conn: conn.execute(
            "INSERT INTO auth.saml_identities (provider_id, name_id, user_id, email) "
            "SELECT 'idp_1', 'sso@example.com', id, email FROM auth.users WHERE email = 'sso@example.com'"))
    plain = sc.post(f"{p['base']}/auth/v1/otp", json={"email": "plain@example.com"}, headers=p["anon"])
    sso = sc.post(f"{p['base']}/auth/v1/otp", json={"email": "sso@example.com"}, headers=p["anon"])
    assert plain.status_code == sso.status_code == 200
    assert "delivery" not in sso.json(), sso.text
    assert sso.json().get("message") == plain.json().get("message")
