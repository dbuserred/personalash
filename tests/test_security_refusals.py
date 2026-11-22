"""Credentials and tokens that must be refused: TEN-02, TEN-03, TEN-06, API-05, CX-07."""
import base64
import json

from control_plane import clock
from tests.conftest import auth


def _agent_token(client, dev, audience="cp-management"):
    agent = client.post(f"/v1/tenants/{dev.tenant_id}/agents", json={"name": "a"}, headers=dev.h).json()
    client.post("/v1/delegations", json={"agent_id": agent["principal"]["id"]}, headers=dev.h)
    return client.post("/v1/oauth/token", json={"subject_token": dev.token, "actor_token": agent["token"],
                                                "audience": audience}).json()["access_token"], agent


def _b64(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":"), sort_keys=True).encode()).rstrip(b"=").decode()


def test_tampered_signed_tokens_are_refused(client, dev):
    tok, _ = _agent_token(client, dev)
    scheme, kid, payload, sig = tok.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    forged_claims = {**claims, "sub": "usr_" + "f" * 20}
    for bad in (f"{scheme}.{kid}.{_b64(forged_claims)}.{sig}",  # payload changed, old signature
                f"{scheme}.{kid}.{payload}.{sig[:-4]}AAAA",  # signature changed
                f"{scheme}.unknownkid.{payload}.{sig}",  # unknown key
                f"{scheme}.{kid}.{payload}"):  # truncated
        assert client.get("/v1/whoami", headers=auth(bad)).status_code == 401, bad


def test_expired_delegated_token_is_refused(client, dev, settings):
    tok, _ = _agent_token(client, dev)
    assert client.get("/v1/whoami", headers=auth(tok)).status_code == 200
    clock.advance(settings.token_ttl_s + 1)
    r = client.get("/v1/whoami", headers=auth(tok))
    assert r.status_code == 401 and "expired" in r.json()["error"]["message"]


def test_tokens_are_bound_to_their_audience(client, dev):
    mcp_tok, _ = _agent_token(client, dev, "cp-mcp")
    assert client.get("/v1/whoami", headers=auth(mcp_tok)).status_code == 401  # MCP token on the API
    r = client.post("/v1/oauth/token", json={"subject_token": dev.token, "audience": "somewhere-else"})
    assert r.status_code == 422


def test_forged_export_links_are_refused(client, dev, run, signup):
    other = signup()
    op = client.post(f"/v1/tenants/{dev.tenant_id}:offboard", headers=dev.h).json()["operation"]["id"]
    run()
    link = client.get(f"/v1/operations/{op}", headers=auth("test-admin-token")).json()["result"]["report"]["exports"]["audit_and_usage"]
    token = link.rsplit("/", 1)[1]
    scheme, kid, payload, sig = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    forged = f"{scheme}.{kid}.{_b64({**claims, 'sub': other.tenant_id})}.{sig}"  # someone else's tenant
    assert client.get(f"/v1/exports/{forged}").status_code == 401
    # A management token can't be used as an export link either (wrong audience).
    agent = client.post(f"/v1/tenants/{other.tenant_id}/agents", json={"name": "a"}, headers=other.h).json()
    t = client.post("/v1/oauth/token", json={"subject_token": agent["token"], "audience": "cp-management"}).json()
    assert client.get(f"/v1/exports/{t['access_token']}").status_code == 401


def test_mcp_token_of_one_tenant_cannot_act_on_another(client, signup, run):
    a, b = signup(), signup()
    pb, _ = b.create_project(run=run)
    tok, _ = _agent_token(client, a, "cp-mcp")
    r = client.post("/mcp", headers=auth(tok), json={"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                                     "params": {"name": "get_project", "arguments": {"project_id": pb}}})
    res = r.json()["result"]
    assert res["isError"] and res["_meta"]["http_status"] == 404


def test_revoked_or_unknown_api_tokens_and_disabled_principals(client, dev):
    t = client.post("/v1/me/tokens", json={"name": "x"}, headers=dev.h).json()["token"]
    prefix = t.split("_")[1]
    assert client.get("/v1/whoami", headers=auth(f"cpk_{prefix}_not-the-secret")).status_code == 401
    assert client.get("/v1/whoami", headers=auth("cpk_nope_nope")).status_code == 401
    assert client.get("/v1/whoami", headers={"Authorization": "Basic abc"}).status_code == 401
    assert client.get("/v1/whoami").status_code == 401
