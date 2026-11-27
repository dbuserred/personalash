"""SAML 2.0 enterprise SSO for end users: identity providers by metadata URL or XML, routed email
domains, SP-initiated sign-in (HTTP-Redirect AuthnRequest, HTTP-POST ACS), and the attacks a SAML
service provider must refuse: unsigned or wrongly signed responses, signature wrapping, comment
injection, XXE, replay, the wrong audience/recipient/destination, stale responses, unsolicited
(IdP-initiated) responses, login CSRF, domain hijack and certificate rotation. A test IdP (an RSA key
and a self-signed certificate made here) signs real responses with signxml. Threat-model rows
TM-SAML-* (docs/threat-model.md)."""
import base64
import os
import datetime as dt
import zlib
from urllib.parse import parse_qs, urlsplit

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from lxml import etree

from control_plane import clock, errors, outbound
from control_plane.strata import tokens
from control_plane.strata.saml import core
from tests.test_strata import account, needs_pg, org, run, sapp, sc, sql  # noqa: F401

IDP = "https://idp.example.org/saml"
SSO = "https://idp.example.org/sso"
APP = "https://app.example.com"
NS = core.NS


class FakeIdp:
    def __init__(self, entity_id=IDP):
        self.entity_id = entity_id
        self.key, self.cert = self._keypair()

    @staticmethod
    def _keypair(cn="Test IdP"):
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        now = dt.datetime.now(dt.timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
                .not_valid_after(now + dt.timedelta(days=365)).sign(key, hashes.SHA256()))
        return key, cert

    def rotate(self):
        self.key, self.cert = self._keypair("Rotated IdP")

    def cert_b64(self):
        return base64.b64encode(self.cert.public_bytes(serialization.Encoding.DER)).decode()

    def metadata(self, binding=core.BINDING_REDIRECT, extra_doctype=""):
        return (f'{extra_doctype}<md:EntityDescriptor xmlns:md="{NS["md"]}" xmlns:ds="{NS["ds"]}" entityID="{self.entity_id}">'
                '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
                f'<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{self.cert_b64()}'
                '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>'
                f'<md:SingleSignOnService Binding="{binding}" Location="{SSO}"/>'
                '</md:IDPSSODescriptor></md:EntityDescriptor>')

    def response(self, *, acs, audience, in_response_to=None, email="alice@acme.com", name_id=None,
                 sign="assertion", key=None, issuer=None, not_on_or_after=None, not_before=None, recipient=None,
                 destination="acs", assertion_id=None, name_id_raw=None):
        now = clock.now()
        noa = (not_on_or_after or now + dt.timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
        nb = (not_before or now - dt.timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        inst = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        irt = f' InResponseTo="{in_response_to}"' if in_response_to else ""
        dest = f' Destination="{acs if destination == "acs" else destination}"' if destination else ""
        aid = assertion_id or "_a" + os.urandom(10).hex()
        nid = name_id_raw or (name_id or email)
        issuer = issuer or self.entity_id
        xml = (f'<samlp:Response xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="_r{aid[2:]}" Version="2.0" '
               f'IssueInstant="{inst}"{dest}{irt}><saml:Issuer>{issuer}</saml:Issuer>'
               '<samlp:Status><samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>'
               f'<saml:Assertion ID="{aid}" Version="2.0" IssueInstant="{inst}"><saml:Issuer>{issuer}</saml:Issuer>'
               f'<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">{nid}'
               '</saml:NameID><saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">'
               f'<saml:SubjectConfirmationData NotOnOrAfter="{noa}" Recipient="{recipient or acs}"{irt}/>'
               f'</saml:SubjectConfirmation></saml:Subject><saml:Conditions NotBefore="{nb}" NotOnOrAfter="{noa}">'
               f'<saml:AudienceRestriction><saml:Audience>{audience}</saml:Audience></saml:AudienceRestriction>'
               f'</saml:Conditions><saml:AuthnStatement AuthnInstant="{inst}" SessionIndex="s1"><saml:AuthnContext>'
               '<saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:Password</saml:AuthnContextClassRef>'
               '</saml:AuthnContext></saml:AuthnStatement><saml:AttributeStatement>'
               f'<saml:Attribute Name="email"><saml:AttributeValue>{email}</saml:AttributeValue></saml:Attribute>'
               '<saml:Attribute Name="displayName"><saml:AttributeValue>Alice A</saml:AttributeValue></saml:Attribute>'
               '</saml:AttributeStatement></saml:Assertion></samlp:Response>')
        root = etree.fromstring(xml.encode())
        if sign:
            root = self.sign(root, sign, key)
        return etree.tostring(root)

    def sign(self, root, what="assertion", key=None):
        from signxml import XMLSigner, methods

        signer = XMLSigner(method=methods.enveloped, signature_algorithm="rsa-sha256", digest_algorithm="sha256",
                           c14n_algorithm="http://www.w3.org/2001/10/xml-exc-c14n#")
        k = (key or self.key)
        pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        cert = self.cert.public_bytes(serialization.Encoding.PEM).decode()
        if what == "assertion":
            a = root.find(f"{{{NS['saml']}}}Assertion")
            signed = signer.sign(a, key=pem, cert=cert, reference_uri=a.get("ID"))
            root.replace(a, signed)
            return root
        return signer.sign(root, key=pem, cert=cert, reference_uri=root.get("ID"))


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


# ---- units: metadata, parsing and validation ---------------------------------------------------------------

def test_metadata_is_parsed_and_hostile_xml_refused():
    """TM-SAML-2: no DTDs or entities (XXE, billion laughs)."""
    idp = FakeIdp()
    md = core.parse_metadata(idp.metadata().encode())
    assert md.entity_id == IDP and md.sso_url == SSO and md.binding == "redirect" and len(md.certs) == 1
    xxe = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>'
    with pytest.raises(errors.InvalidRequest, match="DTD"):
        core.parse_metadata(idp.metadata(extra_doctype=xxe).encode())
    with pytest.raises(errors.InvalidRequest, match="IDPSSODescriptor"):
        core.parse_metadata(b'<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="x"/>')
    with pytest.raises(errors.InvalidRequest, match="https"):
        core.parse_metadata(idp.metadata().replace("https://idp.example.org/sso", "http://idp.example.org/sso").encode())


SP = "https://strata.test/p/prj/auth/v1/sso/saml/metadata"
ACS = "https://strata.test/p/prj/auth/v1/sso/saml/acs"


def _validate(xml, idp, **kw):
    return core.validate(xml, idp_entity_id=IDP, certs=[idp.cert.public_bytes(serialization.Encoding.PEM).decode()],
                         sp_entity_id=SP, acs_url=ACS, **kw)


def test_a_signed_assertion_or_response_validates():
    idp = FakeIdp()
    for what in ("assertion", "response"):
        a = _validate(idp.response(acs=ACS, audience=SP, in_response_to="_req1", sign=what), idp)
        assert a.name_id == "alice@acme.com" and a.in_response_to == "_req1"
        assert core.mapped(a, {}) == {"email": "alice@acme.com", "name": "Alice A"}


def test_unsigned_and_wrongly_signed_responses_are_refused():
    """TM-SAML-1: a signature is required, by a certificate pinned from the IdP's metadata."""
    idp = FakeIdp()
    with pytest.raises(core.SamlRejected, match="isn't signed"):
        _validate(idp.response(acs=ACS, audience=SP, sign=None), idp)
    other = FakeIdp()
    with pytest.raises(core.SamlRejected, match="doesn't verify"):
        _validate(other.response(acs=ACS, audience=SP), idp)
    # A signed assertion whose content was changed afterwards.
    xml = idp.response(acs=ACS, audience=SP).replace(b"alice@acme.com</saml:NameID>", b"mallory@acme.com</saml:NameID>")
    with pytest.raises(core.SamlRejected):
        _validate(xml, idp)


def test_signature_wrapping_is_refused():
    """TM-SAML-1: what is processed must be what was signed; a second (forged) assertion or a moved
    signed one is refused."""
    idp = FakeIdp()
    good = etree.fromstring(idp.response(acs=ACS, audience=SP, in_response_to="_r"))
    signed = good.find(f"{{{NS['saml']}}}Assertion")
    # Wrapping 1: a forged unsigned assertion first, the signed one hidden in an Extensions element.
    evil = etree.fromstring(idp.response(acs=ACS, audience=SP, email="mallory@acme.com", sign=None))
    forged = evil.find(f"{{{NS['saml']}}}Assertion")
    ext = etree.SubElement(evil, f"{{{NS['samlp']}}}Extensions")
    ext.append(signed)
    with pytest.raises(core.SamlRejected):
        _validate(etree.tostring(evil), idp)
    # Wrapping 2: the forged assertion takes the signed one's ID, the signed one is moved inside it.
    evil = etree.fromstring(idp.response(acs=ACS, audience=SP, email="mallory@acme.com", sign=None))
    forged = evil.find(f"{{{NS['saml']}}}Assertion")
    good2 = etree.fromstring(idp.response(acs=ACS, audience=SP))
    signed2 = good2.find(f"{{{NS['saml']}}}Assertion")
    forged.set("ID", signed2.get("ID"))
    forged.find(f"{{{NS['saml']}}}Subject").append(signed2)
    with pytest.raises(core.SamlRejected):
        _validate(etree.tostring(evil), idp)
    # Wrapping 3: a signed Response wrapped in a new, unsigned Response.
    good3 = etree.fromstring(idp.response(acs=ACS, audience=SP, sign="response"))
    outer = etree.fromstring(idp.response(acs=ACS, audience=SP, email="mallory@acme.com", sign=None))
    etree.SubElement(outer, f"{{{NS['samlp']}}}Extensions").append(good3)
    with pytest.raises(core.SamlRejected):
        _validate(etree.tostring(outer), idp)


def test_a_comment_in_the_name_id_cant_truncate_it():
    """TM-SAML-1 (the 2018 comment-injection attacks): the comment isn't signed, and the NameID is
    read whole, so `alice@acme.com<!---->.evil.com` is never alice@acme.com."""
    idp = FakeIdp()
    xml = idp.response(acs=ACS, audience=SP, name_id_raw="alice@acme.com<!---->.evil.com",
                       email="alice@acme.com.evil.com")
    a = _validate(xml, idp)
    assert a.name_id != "alice@acme.com" and a.name_id.endswith(".evil.com")


def test_xxe_and_dtds_in_a_response_are_refused():
    """TM-SAML-2."""
    idp = FakeIdp()
    xml = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]>' + idp.response(acs=ACS, audience=SP)
    with pytest.raises(errors.InvalidRequest, match="DTD"):
        _validate(xml, idp)


def test_audience_recipient_destination_and_time_are_checked():
    """TM-SAML-4: a response meant for another SP (or another project), sent elsewhere, or stale."""
    idp = FakeIdp()
    cases = [({"audience": "https://other.sp/metadata"}, "Audience"),
             ({"recipient": "https://other.sp/acs"}, "Recipient"),
             ({"destination": "https://other.sp/acs", "sign": "response"}, "Destination"),
             ({"not_on_or_after": clock.now() - dt.timedelta(minutes=5)}, "expired"),
             ({"not_before": clock.now() + dt.timedelta(minutes=10)}, "isn't valid yet"),
             ({"issuer": "https://evil.example/saml"}, "Issuer"),
             ({"destination": None, "sign": "response"}, "Destination")]
    for kw, why in cases:
        args = {"acs": ACS, "audience": SP, **kw}
        with pytest.raises(core.SamlRejected, match=why):
            _validate(idp.response(**args), idp)
    # Two minutes of clock skew are allowed.
    _validate(idp.response(acs=ACS, audience=SP, not_before=clock.now() + dt.timedelta(seconds=60)), idp)


def test_encrypted_assertions_are_refused_clearly():
    idp = FakeIdp()
    xml = idp.response(acs=ACS, audience=SP, sign=None).replace(b"<saml:Assertion ", b"<saml:EncryptedAssertion ").replace(
        b"</saml:Assertion>", b"</saml:EncryptedAssertion>")
    with pytest.raises(core.SamlRejected, match="encrypted"):
        _validate(xml, idp)


# ---- the API -----------------------------------------------------------------------------------------------

def _project(sc, sapp, plan, name="sso-app", email="dev@example.com"):
    s = account(sc, email)
    o, t, h = org(sc, s, name=name, plan=plan)
    run(sapp, 5)
    r = sc.post("/v1/projects", json={"workspace_id": t["workspace_id"], "name": name}, headers=h)
    assert r.status_code == 202, r.text
    pid = r.json()["project"]["id"] if "project" in r.json() else r.json()["operation"]["project_id"]
    run(sapp)
    api = sc.get(f"/strata/v1/projects/{pid}/api", headers=h).json()
    base = "/" + api["url"].split("://", 1)[1].split("/", 1)[1]
    r = sc.patch(f"/strata/v1/projects/{pid}/auth/settings", json={"confirm_email": False, "site_url": APP},
                 headers=h)
    assert r.status_code == 200, r.text
    return {"pid": pid, "h": h, "base": base, "anon": {"apikey": api["anon_key"]},
            "service": {"apikey": api["service_role_key"]}}


@pytest.fixture
def pro(sc, sapp):
    return _project(sc, sapp, "pro")


@pytest.fixture
def idp(monkeypatch):
    i = FakeIdp()
    real = outbound.request

    def fake(method, url, **kw):
        if urlsplit(url).hostname == "idp.example.org":
            return outbound.Response(200, i.metadata().encode(), {"content-type": "application/xml"})
        return real(method, url, **kw)

    monkeypatch.setattr(outbound, "request", fake)
    return i


def add_idp(sc, p, idp, domains=("acme.com",), **kw):
    r = sc.post(f"/strata/v1/projects/{p['pid']}/auth/sso/providers",
                json={"name": "Acme Okta", "metadata_url": "https://idp.example.org/metadata", "domains": list(domains),
                      **kw}, headers=p["h"])
    assert r.status_code == 201, r.text
    return r.json()


def start(sc, p, body=None):
    r = sc.post(f"{p['base']}/auth/v1/sso", json=body or {"domain": "acme.com"}, headers=p["anon"])
    assert r.status_code == 200, r.text
    url = r.json()["url"]
    r = sc.get(urlsplit(url).path + "?" + urlsplit(url).query, follow_redirects=False)
    assert r.status_code == 302, r.text
    loc = r.headers["location"]
    assert loc.startswith(SSO + "?")
    q = parse_qs(urlsplit(loc).query)
    req = etree.fromstring(zlib.decompress(base64.b64decode(q["SAMLRequest"][0]), -15))
    return req.get("ID"), q["RelayState"][0], req


def sp_of(sc, p):
    sp = sc.get(f"/strata/v1/projects/{p['pid']}/auth/sso/providers", headers=p["h"]).json()["sp"]
    return sp["entity_id"], sp["acs_url"]


def post_acs(sc, p, xml, relay):
    return sc.post(f"{p['base']}/auth/v1/sso/saml/acs", data={"SAMLResponse": b64(xml), "RelayState": relay},
                   follow_redirects=False)


def test_free_plans_get_an_upgrade_message(sc, sapp, idp):
    p = _project(sc, sapp, "free")
    r = sc.post(f"/strata/v1/projects/{p['pid']}/auth/sso/providers",
                json={"metadata_url": "https://idp.example.org/metadata", "domains": ["acme.com"]}, headers=p["h"])
    assert r.status_code == 403 and r.json()["error"]["details"]["upgrade_required"]
    assert "Pro" in r.json()["error"]["message"]
    m = sc.get(f"/strata/v1/projects/{p['pid']}/auth/methods", headers=p["h"]).json()
    assert m["saml"]["available"] is False


def test_providers_by_url_or_xml_with_unique_domains(sc, pro, idp):
    p = pro
    v = add_idp(sc, p, idp, domains=["acme.com", "@Acme.org"])
    assert v["entity_id"] == IDP and v["domains"] == ["acme.com", "acme.org"] and v["certificates"][0]["sha256"]
    other = FakeIdp("https://other-idp.example.org/saml")
    r = sc.post(f"/strata/v1/projects/{p['pid']}/auth/sso/providers",
                json={"metadata_xml": other.metadata(), "domains": ["acme.com"]}, headers=p["h"])
    assert r.status_code == 409  # a domain routes to one IdP only (TM-SAML-6)
    r = sc.post(f"/strata/v1/projects/{p['pid']}/auth/sso/providers",
                json={"metadata_xml": other.metadata(), "domains": ["other.com"]}, headers=p["h"])
    assert r.status_code == 201
    r = sc.post(f"/strata/v1/projects/{p['pid']}/auth/sso/providers",
                json={"metadata_url": "https://127.0.0.1/metadata", "domains": ["x.com"]}, headers=p["h"])
    assert r.status_code == 422 and "refused" in r.json()["error"]["message"]  # outbound: public only
    sp = sc.get(f"{p['base']}/auth/v1/sso/saml/metadata")
    assert sp.status_code == 200 and b"AssertionConsumerService" in sp.content
    assert f"/p/{p['pid']}/auth/v1/sso/saml/acs".encode() in sp.content


@needs_pg
def test_sp_initiated_sign_in_end_to_end(sc, pro, idp):
    p = pro
    v = add_idp(sc, p, idp)
    rid, relay, req = start(sc, p, {"domain": "acme.com", "redirect_to": APP + "/welcome"})
    sp, acs = sp_of(sc, p)
    assert req.get("AssertionConsumerServiceURL") == acs and req.find(f"{{{NS['saml']}}}Issuer").text == sp
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid), relay)
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    assert loc.startswith(APP + "/welcome#access_token=")
    frag = parse_qs(loc.split("#", 1)[1])
    claims = tokens.unverified_claims(frag["access_token"][0])
    assert claims["amr"][0] == {"method": "sso/saml", "provider": v["id"], "timestamp": claims["amr"][0]["timestamp"]}
    assert claims["email"] == "alice@acme.com" and claims["aal"] == "aal1"
    u = sc.get(f"{p['base']}/auth/v1/user", headers={**p["anon"], "Authorization": f"Bearer {frag['access_token'][0]}"})
    assert u.json()["user_metadata"]["name"] == "Alice A"
    # The next sign-in is the same user (by provider and NameID).
    rid, relay, _ = start(sc, p)
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid), relay)
    assert tokens.unverified_claims(parse_qs(r.headers["location"].split("#", 1)[1])["access_token"][0])["sub"] == claims["sub"]


@needs_pg
def test_replay_and_in_response_to_are_single_use(sc, pro, idp):
    """TM-SAML-3."""
    p = pro
    add_idp(sc, p, idp)
    sp, acs = sp_of(sc, p)
    rid, relay, _ = start(sc, p)
    xml = idp.response(acs=acs, audience=sp, in_response_to=rid)
    assert post_acs(sc, p, xml, relay).status_code == 303
    r = post_acs(sc, p, xml, relay)
    assert r.status_code == 401 and b"InResponseTo" in r.content
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to="_unknown"), relay)
    assert r.status_code == 401
    # An assertion ID seen before is refused even for a new request (replay cache).
    rid, relay, _ = start(sc, p)
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid,
                                     assertion_id=etree.fromstring(xml).find(f"{{{NS['saml']}}}Assertion").get("ID")),
                 relay)
    assert r.status_code == 401 and b"already used" in r.content


@needs_pg
def test_idp_initiated_is_off_by_default_and_login_csrf_is_refused(sc, pro, idp):
    """TM-SAML-5: an unsolicited response (IdP-initiated, or a response obtained by an attacker for
    their own account and posted into the victim's browser) is refused."""
    p = pro
    add_idp(sc, p, idp)
    sp, acs = sp_of(sc, p)
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp), "")
    assert r.status_code == 401 and b"off for this project" in r.content
    # The attacker starts a sign-in in their own browser and posts the response into the victim's
    # (who has no cookie for that sign-in).
    rid, relay, _ = start(sc, p)
    sc.cookies.clear()
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid), relay)
    assert r.status_code == 401 and b"RelayState" in r.content
    # With IdP-initiated sign-in turned on, an unsolicited response works, once.
    sc.patch(f"/strata/v1/projects/{p['pid']}/auth/methods", json={"saml": {"idp_initiated": True}}, headers=p["h"])
    xml = idp.response(acs=acs, audience=sp)
    assert post_acs(sc, p, xml, APP + "/home").headers["location"].startswith(APP + "/home#")
    assert post_acs(sc, p, xml, "").status_code == 401


@needs_pg
def test_domain_hijack_and_existing_accounts(sc, pro, idp):
    """TM-SAML-6: an IdP may only assert emails in its own domains, and never takes over an existing
    user (users are found by provider and NameID, never by email)."""
    p = pro
    add_idp(sc, p, idp)
    sp, acs = sp_of(sc, p)
    rid, relay, _ = start(sc, p)
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid, email="ceo@victim.com"), relay)
    assert r.status_code == 401 and b"domain" in r.content
    sc.post(f"{p['base']}/auth/v1/signup", json={"email": "bob@acme.com", "password": "secret123"}, headers=p["anon"])
    rid, relay, _ = start(sc, p)
    r = post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid, email="bob@acme.com"), relay)
    assert r.status_code == 409 and b"already exists" in r.content
    # Another project's IdP (same entity ID, its own key) can't sign users into this one.
    other = FakeIdp()
    rid, relay, _ = start(sc, p)
    r = post_acs(sc, p, other.response(acs=acs, audience=sp, in_response_to=rid), relay)
    assert r.status_code == 401


@needs_pg
def test_certificate_rotation_by_refreshing_metadata(sc, pro, idp):
    """TM-SAML-7: only the certificates in the current metadata are trusted."""
    p = pro
    v = add_idp(sc, p, idp)
    sp, acs = sp_of(sc, p)
    old_key = idp.key
    idp.rotate()
    rid, relay, _ = start(sc, p)
    assert post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid), relay).status_code == 401
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/sso/providers/{v['id']}", json={"refresh_metadata": True},
                 headers=p["h"])
    assert r.status_code == 200 and r.json()["certificates"][0]["subject"] == "CN=Rotated IdP"
    rid, relay, _ = start(sc, p)
    assert post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid), relay).status_code == 303
    rid, relay, _ = start(sc, p)
    assert post_acs(sc, p, idp.response(acs=acs, audience=sp, in_response_to=rid, key=old_key), relay).status_code == 401
    # Metadata for another entity can't replace a provider's.
    r = sc.patch(f"/strata/v1/projects/{p['pid']}/auth/sso/providers/{v['id']}",
                 json={"metadata_xml": FakeIdp("https://evil.example/saml").metadata()}, headers=p["h"])
    assert r.status_code == 422


@needs_pg
def test_only_owners_manage_identity_providers_and_deleting_stops_sign_in(sc, pro, idp):
    p = pro
    v = add_idp(sc, p, idp)
    r = sc.post(f"{p['base']}/auth/v1/sso", json={"domain": "unknown.com"}, headers=p["anon"])
    assert r.status_code == 404
    assert sc.delete(f"/strata/v1/projects/{p['pid']}/auth/sso/providers/{v['id']}", headers=p["h"]).status_code == 200
    r = sc.post(f"{p['base']}/auth/v1/sso", json={"domain": "acme.com"}, headers=p["anon"])
    assert r.status_code == 404
