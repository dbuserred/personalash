"""cpctl: the command-line client. It calls the same published management API as every other
surface (API-01), sends X-Client: cli, and takes --idempotency-key so a retry from the CLI returns
the operation another client started (API-02, CX-01).

    cpctl signup --email me@example.com --name Me
    cpctl projects create --name shop
    cpctl ops wait <operation-id>
    cpctl iam login --org <org-id>     # sign in with your AWS IAM identity (no Strata secret stored)
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import uuid
from pathlib import Path

import httpx

CONFIG = Path(os.environ.get("CPCTL_CONFIG", Path.home() / ".config" / "cpctl.json"))


def _load() -> dict:
    try:
        return json.loads(CONFIG.read_text())
    except (OSError, ValueError):
        return {}


def _save(cfg: dict) -> None:
    CONFIG.parent.mkdir(parents=True, exist_ok=True)
    CONFIG.write_text(json.dumps(cfg, indent=2))
    CONFIG.chmod(0o600)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="cpctl", description=__doc__.split("\n\n")[0])
    p.add_argument("--url", default=os.environ.get("CPCTL_URL"))
    p.add_argument("--token", default=os.environ.get("CPCTL_TOKEN"))
    p.add_argument("--idempotency-key", help="reuse to retry safely; defaults to a new key")
    p.add_argument("--dry-run", action="store_true",
                   help="show the estimate and admission outcome only; nothing is changed")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("signup")
    s.add_argument("--email", required=True)
    s.add_argument("--name", required=True)
    sub.add_parser("whoami")

    pr = sub.add_parser("projects").add_subparsers(dest="action", required=True)
    pr.add_parser("list")
    c = pr.add_parser("create")
    c.add_argument("--name", required=True)
    c.add_argument("--workspace")
    c.add_argument("--region")
    for a in ("get", "suspend", "resume", "delete", "health", "usage", "logs"):
        pr.add_parser(a).add_argument("project_id")

    sv = sub.add_parser("services").add_subparsers(dest="action", required=True)
    sv.add_parser("list").add_argument("project_id")
    en = sv.add_parser("enable")
    en.add_argument("project_id")
    en.add_argument("service")

    br = sub.add_parser("branches").add_subparsers(dest="action", required=True)
    bc = br.add_parser("create")
    bc.add_argument("project_id")
    bc.add_argument("--name", required=True)
    bc.add_argument("--from-branch")
    bc.add_argument("--ttl", type=int)

    rs = sub.add_parser("resources").add_subparsers(dest="action", required=True)
    rs.add_parser("list").add_argument("project_id")

    op = sub.add_parser("ops").add_subparsers(dest="action", required=True)
    op.add_parser("get").add_argument("operation_id")
    w = op.add_parser("wait")
    w.add_argument("operation_id")
    w.add_argument("--timeout", type=float, default=120,
                   help="seconds; exits 0 only if the operation succeeded, 1 if it failed or was cancelled, "
                        "3 if it was still running when the timeout passed")
    op.add_parser("cancel").add_argument("operation_id")

    sub.add_parser("limits")

    iam = sub.add_parser("iam").add_subparsers(dest="action", required=True)
    il = iam.add_parser("login", help="sign in with the AWS credentials in your environment (a role)")
    il.add_argument("--org", required=True, help="the Strata organization ID")
    il.add_argument("--region", help="sign for a regional STS endpoint (sts.<region>.amazonaws.com)")
    il.add_argument("--profile", help="the AWS profile to sign with")
    il.add_argument("--ttl", type=int, help="seconds, at most 3600 (and the binding's maximum)")
    il.add_argument("--print-token", action="store_true", help="print the token instead of saving it")
    return p


def signed_identity_request(credentials, nonce: str, region: str | None = None) -> dict:
    """An sts:GetCallerIdentity request signed (SigV4) with `credentials` (botocore's), with the
    Strata nonce among the signed headers: what POST /v1/iam/login takes. The AWS credentials never
    leave this process; only the signature does."""
    import base64

    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest

    host = f"sts.{region}.amazonaws.com" if region else "sts.amazonaws.com"
    body = "Action=GetCallerIdentity&Version=2011-06-15"
    req = AWSRequest(method="POST", url=f"https://{host}/", data=body,
                     headers={"Content-Type": "application/x-www-form-urlencoded; charset=utf-8",
                              "X-Strata-IAM-Nonce": nonce})
    SigV4Auth(credentials, "sts", region or "us-east-1").add_auth(req)
    return {"method": "POST", "url": f"https://{host}/", "headers": dict(req.headers.items()),
            "body": base64.b64encode(body.encode()).decode()}


def _iam_login(client, a, cfg: dict, headers: dict, url: str | None, out) -> int:
    import botocore.session

    session = botocore.session.Session(profile=a.profile) if a.profile else botocore.session.Session()
    creds = session.get_credentials()
    if creds is None:
        print("no AWS credentials found (environment, profile, SSO or instance role)", file=sys.stderr)
        return 1
    r = client.post("/v1/iam/nonce", json={"org_id": a.org}, headers=headers)
    if r.status_code >= 400:
        print(json.dumps(r.json(), indent=2), file=out)
        return 1
    signed = signed_identity_request(creds.get_frozen_credentials(), r.json()["nonce"], a.region)
    r = client.post("/v1/iam/login", json={"org_id": a.org, **signed, **({"ttl_s": a.ttl} if a.ttl else {})},
                    headers=headers)
    body = r.json()
    if r.status_code >= 400:
        print(json.dumps(body, indent=2), file=out)
        return 1
    if a.print_token:
        print(body["token"], file=out)
    else:
        _save({**cfg, "token": body["token"], "tenant_id": a.org, "url": url or cfg.get("url"),
               "token_expires_in_s": body["expires_in_s"]})
        print(json.dumps({"signed_in_as": body["principal"]["arn"], "org_id": a.org,
                          "expires_in_s": body["expires_in_s"], "identity": body["identity"]}, indent=2), file=out)
    return 0


def run(argv: list[str], client: httpx.Client | None = None, out=sys.stdout) -> int:
    args = build_parser().parse_args(argv)
    cfg = _load()
    token = args.token or cfg.get("token")
    if client is None:
        client = httpx.Client(base_url=args.url or cfg.get("url") or "http://localhost:8080", timeout=30)
    headers = {"X-Client": "cli"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    key = args.idempotency_key or uuid.uuid4().hex
    mutate = {**headers, "Idempotency-Key": key}
    q = {"dry_run": "true"} if args.dry_run else None

    def show(r: httpx.Response) -> int:
        try:
            body = r.json()
        except ValueError:
            body = {"raw": r.text}
        if isinstance(body, dict) and body.get("replayed"):
            print(f"# {body.get('message')}", file=out)  # CX-03: say that no new work started
        print(json.dumps(body, indent=2), file=out)
        return 0 if r.status_code < 400 else 1

    a = args
    if a.dry_run and (a.cmd in ("signup", "iam") or (a.cmd == "ops" and a.action == "cancel")):
        # Nothing to preview: refuse rather than do the real thing.
        what = " ".join([a.cmd] + ([a.action] if getattr(a, "action", None) else []))
        print(f"cpctl: --dry-run is not supported for '{what}'; nothing was done", file=sys.stderr)
        return 2
    if a.cmd == "signup":
        r = client.post("/v1/signup", json={"email": a.email, "name": a.name}, headers=mutate)
        if r.status_code < 400:
            body = r.json()
            _save({**cfg, "token": body["token"], "tenant_id": body["tenant"]["id"],
                   "workspace_id": body["workspace"]["id"], "url": args.url or cfg.get("url")})
        return show(r)
    if a.cmd == "iam":
        return _iam_login(client, a, cfg, {"X-Client": "cli"}, args.url, out)
    if a.cmd == "whoami":
        return show(client.get("/v1/whoami", headers=headers))
    if a.cmd == "limits":
        # The tenant of the token in use, which a --token or CPCTL_TOKEN may not share with the saved sign-in.
        who = client.get("/v1/whoami", headers=headers)
        tenant_id = who.json().get("tenant_id") if who.status_code < 400 else None
        if not tenant_id:
            show(who)
            return 1
        return show(client.get(f"/v1/tenants/{tenant_id}/limits", headers=headers))
    if a.cmd == "projects":
        if a.action == "list":
            items, params = [], {"limit": 500}
            while True:  # the API returns a page at a time
                r = client.get("/v1/projects", headers=headers, params=params)
                if r.status_code != 200:
                    return show(r)
                page = r.json()
                items += page["items"]
                if not page.get("next_cursor"):
                    break
                params["cursor"] = page["next_cursor"]
            print(json.dumps({"items": items}, indent=2), file=out)
            return 0
        if a.action == "create":
            body = {"workspace_id": a.workspace or cfg.get("workspace_id"), "name": a.name}
            if a.region:
                body["region"] = a.region
            return show(client.post("/v1/projects", json=body, headers=mutate, params=q))
        pid = a.project_id
        if a.action == "get":
            return show(client.get(f"/v1/projects/{pid}", headers=headers))
        if a.action in ("health", "usage", "logs"):
            return show(client.get(f"/v1/projects/{pid}/{a.action}", headers=headers))
        if a.action == "delete":
            return show(client.delete(f"/v1/projects/{pid}", headers=mutate, params=q))
        return show(client.post(f"/v1/projects/{pid}:{a.action}", headers=mutate, params=q))
    if a.cmd == "services":
        if a.action == "list":
            return show(client.get(f"/v1/projects/{a.project_id}/services", headers=headers))
        return show(client.post(f"/v1/projects/{a.project_id}/services", json={"service": a.service}, headers=mutate,
                                params=q))
    if a.cmd == "branches":
        r = client.get(f"/v1/projects/{a.project_id}/resources", params={"kind": "database"}, headers=headers)
        if r.status_code >= 400:
            return show(r)
        dbs = r.json().get("items") or []
        if not dbs:
            print(json.dumps({"error": "this project has no database to branch from"}, indent=2), file=out)
            return 1
        spec = {k: v for k, v in (("from_branch", a.from_branch), ("ttl_s", a.ttl)) if v}
        return show(client.post(f"/v1/projects/{a.project_id}/resources", headers=mutate, params=q, json={
            "service": "mercury", "kind": "branch", "name": a.name, "parent_id": dbs[0]["id"], "spec": spec}))
    if a.cmd == "resources":
        return show(client.get(f"/v1/projects/{a.project_id}/resources", headers=headers))
    if a.cmd == "ops":
        if a.action == "get":
            return show(client.get(f"/v1/operations/{a.operation_id}", headers=headers))
        if a.action == "cancel":
            return show(client.post(f"/v1/operations/{a.operation_id}:cancel", headers=headers))
        deadline = time.monotonic() + a.timeout
        while True:  # CX-06: reopen and follow an operation after a disconnect
            r = client.get(f"/v1/operations/{a.operation_id}", headers=headers)
            if r.status_code >= 400:
                return show(r)
            state = r.json()["state"]
            if state in ("succeeded", "failed", "cancelled"):
                show(r)
                return 0 if state == "succeeded" else 1
            if time.monotonic() >= deadline:
                show(r)
                print(f"cpctl: timed out after {a.timeout:g}s; the operation is still {state}", file=sys.stderr)
                return 3
            time.sleep(1)
    return 2


def main() -> None:
    raise SystemExit(run(sys.argv[1:]))


if __name__ == "__main__":
    main()
