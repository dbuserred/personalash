"""SAML 2.0 for Strata: identity-provider metadata, AuthnRequests (HTTP-Redirect binding), the SP's
own metadata, and validating a Response posted to the ACS (HTTP-POST binding).

XML is parsed with lxml hardened as a web-service parser: no DTDs, no entity resolution, no network,
no huge trees; a document that declares a DOCTYPE or an ENTITY is refused before parsing (XXE,
billion laughs). Text is read with XPath string(), which skips comments, so a comment inside a
NameID can't truncate it (the 2018 comment-injection attacks).

A Response is accepted only if:
  * the Response, or its one Assertion, carries an XML signature (signxml, enveloped, exactly one
    reference, SHA-256 or stronger) that verifies with a certificate pinned from the IdP's metadata;
  * everything trusted is read from what signxml returns as signed (`signed_xml`), never from the
    posted document (signature wrapping), and the document holds exactly one Assertion and no
    EncryptedAssertion;
  * Status is Success; Destination (when present, and always when the Response is signed) and the
    SubjectConfirmationData Recipient are this project's ACS URL; the Audience is this project's SP
    entity ID; the Issuers are the IdP's entity ID;
  * NotBefore / NotOnOrAfter (Conditions and SubjectConfirmationData) hold, within 2 minutes' skew;
  * InResponseTo names a request this project made (checked by the caller, single-use), unless
    IdP-initiated sign-in is on for the project;
  * the Assertion ID hasn't been seen (the caller's replay cache, kept until it expires).
"""
from __future__ import annotations

import base64
import datetime as dt
import re
import secrets
import zlib
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit
# nosemgrep: use-defused-xml -- only escape() and quoteattr() for writing XML; parsing is lxml with DTDs, entities and the network off (_parser)
from xml.sax.saxutils import escape, quoteattr

from ... import clock, errors

NS = {"md": "urn:oasis:names:tc:SAML:2.0:metadata", "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
      "samlp": "urn:oasis:names:tc:SAML:2.0:protocol", "ds": "http://www.w3.org/2000/09/xmldsig#"}
BINDING_REDIRECT = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect"
BINDING_POST = "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST"
SUCCESS = "urn:oasis:names:tc:SAML:2.0:status:Success"
BEARER = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
SKEW_S = 120
MAX_XML = 512 * 1024
MAX_CERTS = 5

EMAIL_ATTRS = ("email", "mail", "emailaddress", "email_address", "user.email",
               "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
               "urn:oid:0.9.2342.19200300.100.1.3")
NAME_ATTRS = ("name", "displayname", "display_name", "http://schemas.microsoft.com/identity/claims/displayname",
              "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "urn:oid:2.16.840.1.113730.3.1.241")
GIVEN_ATTRS = ("firstname", "first_name", "givenname", "given_name",
               "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/givenname", "urn:oid:2.5.4.42")
SURNAME_ATTRS = ("lastname", "last_name", "surname", "family_name",
                 "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/surname", "urn:oid:2.5.4.4")
EMAIL = re.compile(r"^[^@\s]+@([^@\s]+\.[^@\s]+)$")


class SamlRejected(errors.Unauthorized):
    """A response that fails any check: the reason is safe to show (it names the check, never data)."""


def reject(reason: str) -> SamlRejected:
    return SamlRejected(f"the identity provider's response was refused: {reason}",
                        next_step="Sign in again from your app. If it keeps failing, the project's owner checks the "
                                  "identity provider's settings on the Authentication page.")


# ---- parsing --------------------------------------------------------------------------------------------

def _parser():
    from lxml import etree

    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False, dtd_validation=False,
                           huge_tree=False, remove_pis=True, collect_ids=False)


def parse(data: bytes, what: str = "XML"):
    from lxml import etree

    if not isinstance(data, (bytes, bytearray)) or not data.strip():
        raise errors.InvalidRequest(f"the {what} is empty")
    if len(data) > MAX_XML:
        raise errors.InvalidRequest(f"the {what} is too large")
    head = bytes(data).lower()
    if b"<!doctype" in head or b"<!entity" in head:
        raise errors.InvalidRequest(f"the {what} declares a DTD or entities, which aren't accepted")
    try:
        root = etree.fromstring(bytes(data), parser=_parser())
    except etree.XMLSyntaxError:
        raise errors.InvalidRequest(f"the {what} isn't well-formed XML") from None
    if root.getroottree().docinfo.doctype:
        raise errors.InvalidRequest(f"the {what} declares a DTD, which isn't accepted")
    return root


def text(el) -> str:
    return el.xpath("string()").strip() if el is not None else ""


def _one(el, path: str):
    found = el.xpath(path, namespaces=NS)
    return found[0] if found else None


# ---- identity-provider metadata ------------------------------------------------------------------------

@dataclass
class IdpMetadata:
    entity_id: str
    sso_url: str
    binding: str  # redirect | post
    certs: list[str] = field(default_factory=list)


def _pem(b64: str) -> str:
    raw = re.sub(r"\s", "", b64 or "")
    try:
        der = base64.b64decode(raw, validate=True)
    except ValueError:
        raise errors.InvalidRequest("a signing certificate in the metadata isn't valid base64") from None
    from cryptography import x509

    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        raise errors.InvalidRequest("a signing certificate in the metadata isn't an X.509 certificate") from None
    from cryptography.hazmat.primitives.serialization import Encoding

    return cert.public_bytes(Encoding.PEM).decode()


def https_url(u: str, what: str) -> str:
    try:
        p = urlsplit(u)
        p.port
    except ValueError:
        raise errors.InvalidRequest(f"the {what} isn't a valid URL") from None
    if p.scheme != "https" or not p.hostname or p.username or p.password or len(u) > 1000:
        raise errors.InvalidRequest(f"the {what} must be an https URL")
    return u


def parse_metadata(data: bytes) -> IdpMetadata:
    root = parse(data, "metadata")
    ed = root if root.tag == f"{{{NS['md']}}}EntityDescriptor" else _one(root, ".//md:EntityDescriptor[md:IDPSSODescriptor]")
    if ed is None or _one(ed, "md:IDPSSODescriptor") is None:
        raise errors.InvalidRequest("this isn't identity-provider metadata (no IDPSSODescriptor)",
                                    next_step="Use the IdP's SAML metadata (often called the federation metadata).")
    entity_id = (ed.get("entityID") or "").strip()
    if not entity_id or len(entity_id) > 1000:
        raise errors.InvalidRequest("the metadata has no entityID")
    idp = _one(ed, "md:IDPSSODescriptor")
    sso, binding = None, None
    for b, name in ((BINDING_REDIRECT, "redirect"), (BINDING_POST, "post")):
        el = _one(idp, f"md:SingleSignOnService[@Binding='{b}']")
        if el is not None and el.get("Location"):
            sso, binding = el.get("Location").strip(), name
            break
    if not sso:
        raise errors.InvalidRequest("the metadata has no SingleSignOnService for the HTTP-Redirect or HTTP-POST binding")
    https_url(sso, "single sign-on URL")
    certs = []
    for kd in idp.xpath("md:KeyDescriptor[not(@use) or @use='signing']", namespaces=NS):
        for c in kd.xpath(".//ds:X509Certificate", namespaces=NS):
            pem = _pem(text(c))
            if pem not in certs:
                certs.append(pem)
    if not certs:
        raise errors.InvalidRequest("the metadata has no signing certificate",
                                    next_step="Every SAML IdP publishes one in a KeyDescriptor; check the metadata.")
    return IdpMetadata(entity_id, sso, binding, certs[:MAX_CERTS])


# ---- the SP's side --------------------------------------------------------------------------------------

def sp_metadata(entity_id: str, acs_url: str) -> str:
    return ('<?xml version="1.0" encoding="UTF-8"?>\n'
            f'<md:EntityDescriptor xmlns:md="{NS["md"]}" entityID={quoteattr(entity_id)}>'
            f'<md:SPSSODescriptor AuthnRequestsSigned="false" WantAssertionsSigned="true" '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            '<md:NameIDFormat>urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress</md:NameIDFormat>'
            '<md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location={quoteattr(acs_url)} index="0" '
            'isDefault="true"/></md:SPSSODescriptor></md:EntityDescriptor>')


def _instant(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def new_request_id() -> str:
    return "_" + secrets.token_hex(20)


def authn_request(request_id: str, sp_entity_id: str, acs_url: str, sso_url: str) -> str:
    return (f'<samlp:AuthnRequest xmlns:samlp="{NS["samlp"]}" xmlns:saml="{NS["saml"]}" ID="{request_id}" '
            f'Version="2.0" IssueInstant="{_instant(clock.now())}" Destination={quoteattr(sso_url)} '
            f'AssertionConsumerServiceURL={quoteattr(acs_url)} ProtocolBinding="{BINDING_POST}">'
            f'<saml:Issuer>{escape(sp_entity_id)}</saml:Issuer>'
            '<samlp:NameIDPolicy AllowCreate="true" Format="urn:oasis:names:tc:SAML:1.1:nameid-format:unspecified"/>'
            '</samlp:AuthnRequest>')


def redirect_url(sso_url: str, request_xml: str, relay_state: str) -> str:
    """The HTTP-Redirect binding: DEFLATE (raw), base64, then the query string."""
    c = zlib.compressobj(9, zlib.DEFLATED, -15)
    raw = c.compress(request_xml.encode()) + c.flush()
    sep = "&" if "?" in sso_url else "?"
    return sso_url + sep + urlencode({"SAMLRequest": base64.b64encode(raw).decode(), "RelayState": relay_state})


# ---- validating a Response -------------------------------------------------------------------------------

def _time(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    try:
        t = dt.datetime.fromisoformat(s.strip().replace("Z", "+00:00"))
    except ValueError:
        raise reject("a timestamp isn't valid") from None
    return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)


@dataclass
class Assertion:
    issuer: str
    assertion_id: str
    in_response_to: str | None
    name_id: str
    name_id_format: str | None
    not_on_or_after: dt.datetime
    attributes: dict[str, list[str]]
    session_index: str | None = None


def _verify_signature(root, certs: list[str]):
    """The element signed (the Response or its Assertion), as signxml returns it, or a rejection."""
    from signxml import SignatureConfiguration, XMLVerifier
    from signxml.exceptions import InvalidInput, InvalidSignature

    response_sig = _one(root, "ds:Signature")
    assertions = root.xpath("saml:Assertion", namespaces=NS)
    if response_sig is not None:
        location = "./"
    elif len(assertions) == 1 and _one(assertions[0], "ds:Signature") is not None:
        location = "./{%s}Assertion/" % NS["saml"]
    else:
        raise reject("it isn't signed (a signed Response or Assertion is required)")
    config = SignatureConfiguration(location=location, expect_references=1)
    for pem in certs:
        try:
            res = XMLVerifier().verify(root, x509_cert=pem, expect_config=config, parser=_parser())
        except (InvalidSignature, InvalidInput):
            continue
        except Exception:  # noqa: BLE001 - any other verifier failure is a rejection, never a pass
            continue
        signed = res.signed_xml
        want = "Response" if location == "./" else "Assertion"
        if signed is None or signed.tag != f"{{{NS['samlp' if want == 'Response' else 'saml']}}}{want}":
            raise reject("the signature doesn't cover the Response or the Assertion")
        return signed, want
    raise reject("the signature doesn't verify with the identity provider's certificate")


def validate(xml: bytes, *, idp_entity_id: str, certs: list[str], sp_entity_id: str, acs_url: str,
             now: dt.datetime | None = None) -> Assertion:
    root = parse(xml, "SAML response")
    if root.tag != f"{{{NS['samlp']}}}Response":
        raise reject("it isn't a SAML Response")
    if root.xpath("//saml:EncryptedAssertion", namespaces=NS):
        raise reject("encrypted assertions aren't supported; turn assertion encryption off at the IdP")
    if len(root.xpath("//saml:Assertion", namespaces=NS)) != 1:
        raise reject("it must hold exactly one Assertion")
    signed, what = _verify_signature(root, certs)
    # From here on only the signed element is read.
    if what == "Response":
        response = signed
        assertion = _one(signed, "saml:Assertion")
        if assertion is None or len(signed.xpath("//saml:Assertion", namespaces=NS)) != 1:
            raise reject("the signed Response must hold exactly one Assertion")
        if not response.get("Destination"):
            raise reject("a signed Response must name its Destination")
    else:
        response, assertion = root, signed  # the Response's own fields are not trusted beyond these checks
    now = now or clock.now()
    skew = dt.timedelta(seconds=SKEW_S)
    status = _one(response, "samlp:Status/samlp:StatusCode")
    if status is None or status.get("Value") != SUCCESS:
        raise reject("the identity provider didn't report success")
    dest = response.get("Destination")
    if dest is not None and dest != acs_url:
        raise reject("it was sent to another service provider (Destination)")
    issuer = text(_one(assertion, "saml:Issuer"))
    if issuer != idp_entity_id:
        raise reject("the Assertion's Issuer isn't this identity provider")
    r_issuer = _one(response, "saml:Issuer")
    if r_issuer is not None and text(r_issuer) != idp_entity_id:
        raise reject("the Response's Issuer isn't this identity provider")
    aid = assertion.get("ID") or ""
    if not aid or len(aid) > 200:
        raise reject("the Assertion has no ID")
    cond = _one(assertion, "saml:Conditions")
    if cond is None:
        raise reject("the Assertion has no Conditions")
    nb, noa = _time(cond.get("NotBefore")), _time(cond.get("NotOnOrAfter"))
    if nb and now + skew < nb:
        raise reject("the Assertion isn't valid yet (NotBefore)")
    if noa and now - skew >= noa:
        raise reject("the Assertion has expired (NotOnOrAfter)")
    audiences = [text(a) for a in cond.xpath("saml:AudienceRestriction/saml:Audience", namespaces=NS)]
    if sp_entity_id not in audiences:
        raise reject("it is meant for another service provider (Audience)")
    subject = _one(assertion, "saml:Subject")
    nid = _one(subject, "saml:NameID") if subject is not None else None
    name_id = text(nid)
    if not name_id or len(name_id) > 512:
        raise reject("the Assertion has no NameID")
    confirmed, sc_noa, irt = False, None, None
    for scd in (subject.xpath(f"saml:SubjectConfirmation[@Method='{BEARER}']/saml:SubjectConfirmationData",
                              namespaces=NS) if subject is not None else []):
        if scd.get("Recipient") != acs_url:
            continue
        t = _time(scd.get("NotOnOrAfter"))
        if t is None or now - skew >= t:
            continue
        if scd.get("NotBefore") and now + skew < _time(scd.get("NotBefore")):
            continue
        confirmed, sc_noa, irt = True, t, scd.get("InResponseTo")
        break
    if not confirmed:
        raise reject("no bearer SubjectConfirmation for this ACS URL is valid now (Recipient, NotOnOrAfter)")
    r_irt = response.get("InResponseTo")
    if irt and r_irt and irt != r_irt:
        raise reject("InResponseTo differs between the Response and the Assertion")
    if _one(assertion, "saml:AuthnStatement") is None:
        raise reject("the Assertion has no AuthnStatement")
    attrs: dict[str, list[str]] = {}
    for a in assertion.xpath("saml:AttributeStatement/saml:Attribute", namespaces=NS):
        n = (a.get("Name") or "").strip()
        if n:
            attrs.setdefault(n, []).extend(text(v)[:500] for v in a.xpath("saml:AttributeValue", namespaces=NS))
    expires = min(x for x in (noa, sc_noa) if x is not None)
    # InResponseTo is trusted only from what is signed: the Assertion's SubjectConfirmationData, or
    # the Response's when the Response is the signed element.
    trusted_irt = irt or (r_irt if what == "Response" else None)
    return Assertion(issuer=issuer, assertion_id=aid, in_response_to=trusted_irt, name_id=name_id,
                     name_id_format=nid.get("Format"), not_on_or_after=expires, attributes=attrs,
                     session_index=(_one(assertion, "saml:AuthnStatement").get("SessionIndex")))


def _attr(attrs: dict, names) -> str | None:
    lower = {k.lower(): v for k, v in attrs.items()}
    for n in names:
        for v in lower.get(n.lower(), []):
            if v:
                return v
    return None


def mapped(a: Assertion, mapping: dict | None) -> dict:
    """Email and name from the attributes: the project's mapping first (attribute names), then the
    names Okta, Entra ID and Google Workspace send; the NameID when it is an email."""
    mapping = mapping or {}
    email = _attr(a.attributes, [mapping["email"]] if mapping.get("email") else []) or _attr(a.attributes, EMAIL_ATTRS)
    if not email and EMAIL.match(a.name_id):
        email = a.name_id
    name = _attr(a.attributes, [mapping["name"]] if mapping.get("name") else []) or _attr(a.attributes, NAME_ATTRS)
    if not name:
        parts = [_attr(a.attributes, GIVEN_ATTRS), _attr(a.attributes, SURNAME_ATTRS)]
        name = " ".join(p for p in parts if p) or None
    email = (email or "").strip().lower()
    if not EMAIL.match(email) or len(email) > 320:
        raise reject("it has no email address (map the email attribute)")
    return {"email": email, "name": (name or "")[:200] or None}


def email_domain(email: str) -> str:
    m = EMAIL.match(email)
    return m.group(1).lower() if m else ""


def decode_post(saml_response: str) -> bytes:
    try:
        raw = base64.b64decode(re.sub(r"\s", "", saml_response or ""), validate=True)
    except ValueError:
        raise reject("SAMLResponse isn't base64") from None
    if not raw or len(raw) > MAX_XML:
        raise reject("SAMLResponse is empty or too large")
    return raw
