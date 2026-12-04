"""Outbound email on AWS staging (deploy/aws/mail.py and `deploy.sh mail`, against fake kubectl, aws
and dig): each mode renders the right objects and settings; the relay is never public and never
open (ClusterIP only, a NetworkPolicy admitting only the control plane, mynetworks = the pod
network); Mailpit's inbox is reachable only through a port-forward to localhost; SES and DKIM
credentials travel only on stdin or file descriptors, never on a command line; `mail check` names
exactly what real delivery still lacks; `mail status` shows the queue without full addresses.
"""
import base64
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("deploy_mail", ROOT / "deploy/aws/mail.py")
mail = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mail)

SES_PASSWORD = "BPx9Q2sEcretSmtpPassw0rd/+zz9AbCdEfGhIjKlMnOpQ"
SES_USER = "AKIAEXAMPLEUSER12345"
DKIM_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEdkimSECRETdkimSECRET\n-----END RSA PRIVATE KEY-----\n"
DKIM_PUBLIC = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAexample"
NAT = {"primary": ["198.51.100.10"], "recovery": ["198.51.100.20"]}


def config(domain="strata.example.com", ses=True, direct=True):
    return {
        "environment": "staging",
        "regions": {"primary": {"region": "us-east-1", "cluster": "cp-staging-use1", "vpc_cidr": "10.10.0.0/16"},
                    "recovery": {"region": "us-east-2", "cluster": "cp-staging-use2", "vpc_cidr": "10.20.0.0/16"}},
        "mail": {
            "domain": domain, "from": f"Strata <no-reply@{domain}>" if domain else "",
            "mail_from_domain": f"mail.{domain}" if ses and domain else "", "hostname": f"smtp.{domain}",
            "ses": {"enabled": ses, "region": "us-east-1", "endpoint": "email-smtp.us-east-1.amazonaws.com",
                    "secret_name": "cp-staging/mail-ses-smtp" if ses else None,
                    "dkim_tokens": ["tok1", "tok2", "tok3"] if ses else []},
            "direct": {"enabled": direct, "secret_name": "cp-staging/mail-dkim" if direct else None,
                       "selector": "strata", "dkim_public": DKIM_PUBLIC if direct else ""},
            "nat_ips": NAT, "dmarc": "v=DMARC1; p=quarantine; adkim=r; aspf=r", "dns": [],
        },
    }


def objects(cfg, slot, mode):
    r = mail.render(cfg, slot, mode)
    return {(o["kind"], o["metadata"]["name"]): o for o in r["objects"]}, r


def env_of(container):
    return {e["name"]: e.get("value", e.get("valueFrom")) for e in container.get("env", [])}


# ---- what each mode renders -----------------------------------------------------------------------

def test_capture_runs_mailpit_behind_a_cluster_only_service_and_the_inbox_on_loopback():
    objs, r = objects(config(), "primary", "capture")
    assert set(objs) == {("Deployment", "cp-mailpit"), ("Service", "cp-mail"), ("NetworkPolicy", "cp-mail")}
    svc = objs[("Service", "cp-mail")]["spec"]
    assert svc["type"] == "ClusterIP" and svc["ports"] == [{"name": "smtp", "port": 587, "targetPort": 1025,
                                                             "protocol": "TCP"}]
    c = objs[("Deployment", "cp-mailpit")]["spec"]["template"]["spec"]["containers"][0]
    e = env_of(c)
    assert e["MP_UI_BIND_ADDR"] == "127.0.0.1:8025"  # only a port-forward reaches the inbox
    assert [p["containerPort"] for p in c["ports"]] == [1025]
    assert c["image"].startswith("axllent/mailpit:v") and "@sha256:" in c["image"]
    assert c["securityContext"]["readOnlyRootFilesystem"] and c["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert r["env"]["data"] == {"CP_MAIL_MODE": "capture", "CP_SMTP_HOST": "cp-mail.cp.svc", "CP_SMTP_PORT": "587",
                                "CP_SMTP_TLS": "off", "CP_SMTP_FROM": "Strata <no-reply@strata.example.com>",
                                "CP_STRATA_SHOW_LINKS": "1"}
    assert set(r["prune"]) == {"deployment/cp-postfix", "secret/cp-mail-relay", "secret/cp-mail-dkim"}


def test_capture_works_without_a_domain_but_real_delivery_needs_one():
    _, r = objects(config(domain="", ses=False, direct=False), "primary", "capture")
    assert r["env"]["data"]["CP_SMTP_FROM"] == "Strata <no-reply@staging.invalid>"
    for mode in ("relay", "direct"):
        with pytest.raises(SystemExit, match="needs a domain"):
            mail.render(config(domain="", ses=False, direct=False), "primary", mode)
    with pytest.raises(SystemExit, match="enable_ses"):
        mail.render(config(ses=False), "primary", "relay")
    with pytest.raises(SystemExit, match="enable_direct_mail"):
        mail.render(config(direct=False), "primary", "direct")
    with pytest.raises(SystemExit, match="unknown mode"):
        mail.render(config(), "primary", "smtp")


def test_relay_is_postfix_to_ses_with_tls_verified_and_never_an_open_relay():
    objs, r = objects(config(), "primary", "relay")
    dep = objs[("Deployment", "cp-postfix")]["spec"]["template"]["spec"]
    c = dep["containers"][0]
    e = env_of(c)
    assert e["RELAYHOST"] == "[email-smtp.us-east-1.amazonaws.com]:587"
    assert e["RELAYHOST_USERNAME"] == {"secretKeyRef": {"name": "cp-mail-relay", "key": "username"}}
    assert e["RELAYHOST_PASSWORD_FILE"] == "/etc/cp-mail-relay/password" and "RELAYHOST_PASSWORD" not in e
    assert e["POSTFIX_smtp_tls_security_level"] == "secure" and e["POSTFIX_smtp_tls_secure_cert_match"] == "nexthop"
    # Never an open relay: only the pod network (this region's VPC), everyone else refused at connect.
    assert e["POSTFIX_mynetworks"] == "127.0.0.0/8 10.10.0.0/16"
    assert e["POSTFIX_smtpd_client_restrictions"] == "permit_mynetworks, reject"
    assert e["POSTFIX_smtpd_relay_restrictions"] == "permit_mynetworks, reject"
    assert e["POSTFIX_smtpd_sasl_auth_enable"] == "no" and e["ALLOWED_SENDER_DOMAINS"] == "strata.example.com"
    assert e["POSTFIX_smtpd_client_event_limit_exceptions"] == "127.0.0.0/8"  # rate limits apply to pods too
    assert c["image"].startswith("boky/postfix:v") and "@sha256:" in c["image"]
    vol = {v["name"]: v for v in dep["volumes"]}
    assert vol["relay"]["secret"]["secretName"] == "cp-mail-relay"
    assert not c["securityContext"]["allowPrivilegeEscalation"] and "ALL" in c["securityContext"]["capabilities"]["drop"]
    assert "127.0.0.0/8 10.20.0.0/16" in json.dumps(objects(config(), "recovery", "relay")[1]["objects"])
    d = r["env"]["data"]
    assert d["CP_MAIL_MODE"] == "relay" and d["CP_STRATA_SHOW_LINKS"] == "0" and d["CP_SMTP_TLS"] == "off"
    assert "secret/cp-mail-relay" not in r["prune"] and "deployment/cp-mailpit" in r["prune"]
    assert SES_PASSWORD not in json.dumps(r)


def test_direct_signs_with_opendkim_and_may_reach_port_25_only():
    objs, r = objects(config(), "primary", "direct")
    dep = objs[("Deployment", "cp-postfix")]["spec"]["template"]["spec"]
    e = env_of(dep["containers"][0])
    assert "RELAYHOST" not in e and e["DKIM_BACKEND"] == "opendkim" and e["DKIM_SELECTOR"] == "strata"
    assert e["POSTFIX_myhostname"] == "smtp.strata.example.com"
    init = dep["initContainers"][0]
    assert "/etc/opendkim/keys/$DOMAIN.private" in init["command"][-1]
    assert {v["name"]: v for v in dep["volumes"]}["dkim"]["secret"]["secretName"] == "cp-mail-dkim"
    eg = objs[("NetworkPolicy", "cp-mail")]["spec"]["egress"]
    assert [p["port"] for rule in eg for p in rule["ports"]] == [53, 53, 25]
    relay_eg = objects(config(), "primary", "relay")[0][("NetworkPolicy", "cp-mail")]["spec"]["egress"]
    assert [p["port"] for rule in relay_eg for p in rule["ports"]] == [53, 53, 587]


@pytest.mark.parametrize("mode", ["capture", "relay", "direct"])
def test_no_mode_exposes_anything_outside_the_cluster(mode):
    objs, _ = objects(config(), "primary", mode)
    text = json.dumps(list(objs.values()))
    assert "LoadBalancer" not in text and "NodePort" not in text and "nodePort" not in text
    assert "hostNetwork" not in text and "hostPort" not in text
    assert {k for k, _ in objs} <= {"Deployment", "Service", "NetworkPolicy"}  # no Ingress, no Route
    assert "8025" not in json.dumps(objs[("Service", "cp-mail")])
    np = objs[("NetworkPolicy", "cp-mail")]["spec"]
    assert np["podSelector"] == {"matchLabels": {"app.kubernetes.io/part-of": "cp-mail"}}
    assert np["policyTypes"] == ["Ingress", "Egress"]
    assert np["ingress"] == [{"from": [{"podSelector": {"matchLabels": {"app.kubernetes.io/name": "control-plane",
                                                                          "app.kubernetes.io/instance": "cp"}}}],
                              "ports": [{"port": 1025 if mode == "capture" else 587, "protocol": "TCP"}]}]
    if mode == "capture":
        assert np["egress"] == []  # Mailpit never sends anything anywhere


def test_off_removes_everything_and_shows_links_again():
    r = mail.render(config(), "primary", "off")
    assert r["objects"] == [] and r["env"]["data"] == {"CP_MAIL_MODE": "off", "CP_SMTP_HOST": "",
                                                       "CP_STRATA_SHOW_LINKS": "1"}
    assert set(r["prune"]) == {"deployment/cp-mailpit", "deployment/cp-postfix", "service/cp-mail",
                               "networkpolicy/cp-mail", "secret/cp-mail-relay", "secret/cp-mail-dkim"}


def test_rehearsal_uses_kinds_pod_network_and_only_capture_or_off():
    r = mail.render(None, "rehearsal", "capture")
    assert r["env"]["data"]["CP_SMTP_FROM"] == "Strata <no-reply@rehearsal.invalid>"
    with pytest.raises(SystemExit):
        mail.render(None, "rehearsal", "relay")


def test_the_checksum_changes_with_the_mode_and_settings_only():
    a = mail.render(config(), "primary", "capture")["checksum"]
    assert a == mail.render(config(), "primary", "capture")["checksum"]
    assert a != mail.render(config(), "primary", "relay")["checksum"]
    assert a != mail.render(config(domain="other.example.com"), "primary", "capture")["checksum"]


# ---- DNS preflight ---------------------------------------------------------------------------------

def good_dns(name, rtype):
    table = {
        ("_dmarc.strata.example.com", "TXT"): ["v=DMARC1; p=quarantine; adkim=r; aspf=r"],
        ("mail.strata.example.com", "MX"): ["10 feedback-smtp.us-east-1.amazonses.com"],
        ("mail.strata.example.com", "TXT"): ["v=spf1 include:amazonses.com -all"],
        ("strata.example.com", "TXT"): ["v=spf1 ip4:198.51.100.10 ip4:198.51.100.20 -all"],
        ("strata._domainkey.strata.example.com", "TXT"): [f"v=DKIM1; k=rsa; p={DKIM_PUBLIC}"],
        ("smtp.strata.example.com", "A"): ["198.51.100.10", "198.51.100.20"],
        ("198.51.100.10", "PTR"): ["smtp.strata.example.com"],
    }
    for t in ("tok1", "tok2", "tok3"):
        table[(f"{t}._domainkey.strata.example.com", "CNAME")] = [f"{t}.dkim.amazonses.com"]
    return table.get((name, rtype), [])


def test_check_passes_when_every_record_is_there():
    for mode in ("relay", "direct"):
        res = mail.check(config(), "primary", mode, lookup=good_dns)
        assert res and all(ok for ok, _ in res), [w for ok, w in res if not ok]


def test_check_names_exactly_what_is_missing():
    def partial(name, rtype):
        if rtype == "PTR" or name.startswith("_dmarc") or name == "strata.example.com":
            return []
        return good_dns(name, rtype)

    missing = [w for ok, w in mail.check(config(), "primary", "direct", lookup=partial) if not ok]
    assert len(missing) == 3
    assert any(w.startswith("reverse DNS: PTR 198.51.100.10 -> smtp.strata.example.com") for w in missing)
    assert any(w.startswith("DMARC: TXT _dmarc.strata.example.com") for w in missing)
    assert any("ip4:198.51.100.10 ip4:198.51.100.20" in w for w in missing)  # SPF must list both regions

    def no_dkim(name, rtype):
        return [] if "_domainkey" in name else good_dns(name, rtype)

    missing = [w for ok, w in mail.check(config(), "primary", "relay", lookup=no_dkim) if not ok]
    assert [w.split(":")[0] for w in missing] == ["SES DKIM"] * 3
    # Two SPF records are as bad as none (receivers then fail SPF).
    def two_spf(name, rtype):
        return good_dns(name, rtype) + (["v=spf1 -all"] if (name, rtype) == ("strata.example.com", "TXT") else [])
    assert any(not ok and w.startswith("SPF") for ok, w in mail.check(config(), "primary", "direct", lookup=two_spf))


def test_dig_answers_are_parsed(tmp_path, monkeypatch):
    fake = tmp_path / "dig"
    fake.write_text('#!/bin/sh\necho \'"v=DKIM1; k=rsa; " "p=ABC"\'\necho "; comment"\n')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:{os.environ['PATH']}")
    assert mail.dig("x.example", "TXT") == ["v=DKIM1; k=rsa; p=ABC"]


# ---- status: queue and log summaries, without full addresses ---------------------------------------

QUEUE = """-Queue ID-  --Size-- ----Arrival Time---- -Sender/Recipient-------
4F1A2B3C4D*    1234 Mon Nov 27 10:00:00  no-reply@strata.example.com
                                         alice@example.org

5A6B7C8D9E     2345 Mon Nov 27 10:01:00  no-reply@strata.example.com
(connect to gmail-smtp-in.l.google.com[142.250.1.27]:25: Connection timed out)
                                         bob.smith@gmail.com

-- 3 Kbytes in 2 Requests.
"""


def test_queue_summary_counts_and_masks_recipients():
    s = mail.queue_summary(QUEUE)
    assert s.startswith("queue: 2 message(s) waiting") and "Connection timed out" in s
    assert "bob.smith" not in s and "alice" not in s
    assert mail.queue_summary("Mail queue is empty\n") == "queue: empty"


def test_log_errors_counts_and_masks():
    log = ("postfix/smtp[1]: A1: to=<carol@example.net>, relay=x, dsn=2.0.0, status=sent (250 Ok)\n"
           "postfix/smtp[2]: B2: to=<dave@example.net>, relay=none, dsn=4.4.1, status=deferred "
           "(connect to mx.example.net[203.0.113.5]:25: Connection refused)\n")
    s = mail.log_errors(log)
    assert s.startswith("last 24 hours: 1 delivered, 1 deferred or bounced")
    assert "deferred: …@example.net" in s and "dave" not in s and "carol" not in s


def test_ses_summary_says_sandbox():
    s = mail.ses_summary({"SendQuota": {"Max24HourSend": 200.0, "MaxSendRate": 1.0, "SentLast24Hours": 3.0},
                          "ProductionAccessEnabled": False, "SendingEnabled": True})
    assert "SANDBOX" in s and "3 of 200" in s and "1/second" in s


# ---- deploy.sh mail, against fake kubectl, aws and dig ---------------------------------------------

FAKE = r'''#!/usr/bin/env python3
import base64, json, os, sys
tool = os.path.basename(sys.argv[0])
a = sys.argv[1:]
state_path = os.environ["FAKE_STATE"]
state = json.load(open(state_path)) if os.path.exists(state_path) and os.path.getsize(state_path) else {}
entry = {"argv": [tool] + a}


def read(path):
    with open(path) as f:
        return f.read()


if tool == "kubectl":
    j = " ".join(a)
    files = [a[i + 1] for i, x in enumerate(a) if x == "-f" and i + 1 < len(a)]
    if "-f" in a and files == ["-"]:
        entry["stdin"] = sys.stdin.read()
    elif files:
        entry["files"] = {f: read(f) for f in files}
        for body in entry["files"].values():
            try:
                obj = json.loads(body)
            except ValueError:
                continue
            if obj.get("kind") == "ConfigMap" and obj["metadata"]["name"] == "cp-mail-env":
                state["mode"] = obj["data"]["CP_MAIL_MODE"]
    if a[:3] == ["create", "secret", "generic"]:
        data = {}
        for x in a:
            if x.startswith("--from-env-file="):
                for line in read(x.split("=", 1)[1]).splitlines():
                    k, v = line.split("=", 1)
                    data[k] = base64.b64encode(v.encode()).decode()
            elif x.startswith("--from-file="):
                k, p = x[len("--from-file="):].split("=", 1)
                data[k] = base64.b64encode(read(p).encode()).decode()
        print(json.dumps({"apiVersion": "v1", "kind": "Secret", "metadata": {"name": a[3]}, "data": data}))
    elif "get configmap" in j and "cp-mail-env" in j:
        print(state.get("mode", ""), end="")
    elif "get daemonset" in j:
        node = os.environ.get("FAKE_AWS_NODE", "")
        if "containers[*].image}" not in j:   # like kubectl: images only when the jsonpath asks for them
            node = " ".join(w for w in node.split(" ") if "/" not in w)
        print(node, end="")
    elif "get deploy" in j and ("cp-mailpit" in j or "cp-postfix" in j):
        print("1", end="")
    elif "get pod" in j and "component=postfix" in j:
        print("cp-postfix-abc", end="")
    elif a[:1] == ["exec"] and "postqueue" in a:
        print(os.environ.get("FAKE_QUEUE", "Mail queue is empty"))
    elif a[:1] == ["logs"]:
        print(os.environ.get("FAKE_LOGS", ""))
    elif a[:1] == ["run"]:
        print(os.environ.get("FAKE_PORT25", "blocked"))
    elif "get secret" in j and "cp-mail-relay" in j:
        sys.exit(0 if state.get("mode") == "relay" else 1)
elif tool == "aws":
    if a[:2] == ["ssm", "get-parameter"]:
        print(os.environ["FAKE_CONFIG"])
    elif a[:2] == ["secretsmanager", "get-secret-value"]:
        sid = a[a.index("--secret-id") + 1]
        print(json.loads(os.environ["FAKE_SM"])[sid])
    elif a[:2] == ["sesv2", "get-account"]:
        if "--query" in a:
            print(os.environ.get("FAKE_SES_PROD", "False"))
        else:
            print(json.dumps({"SendQuota": {"Max24HourSend": 200.0, "MaxSendRate": 1.0, "SentLast24Hours": 2.0},
                              "ProductionAccessEnabled": os.environ.get("FAKE_SES_PROD") == "True"}))
    elif a[:2] == ["sesv2", "get-email-identity"]:
        print(os.environ.get("FAKE_SES_IDENTITY", "False\tPENDING\tPENDING"))
elif tool == "dig":
    table = json.loads(os.environ.get("FAKE_DNS", "{}"))
    key = (a[-1] + " PTR") if "-x" in a else (a[-1] + " " + a[-2])
    for line in table.get(key, []):
        print(line)
with open(os.environ["FAKE_LOG"], "a") as f:
    f.write(json.dumps(entry) + "\n")
# Atomic: deploy.sh pipes one call into another, so a reader must never see a half-written file.
_tmp = f"{state_path}.{os.getpid()}"
with open(_tmp, "w") as _f:
    json.dump(state, _f)
os.replace(_tmp, state_path)
'''


def dns_table():
    t = {}
    for (name, rtype) in [("_dmarc.strata.example.com", "TXT"), ("mail.strata.example.com", "MX"),
                          ("mail.strata.example.com", "TXT"), ("strata.example.com", "TXT"),
                          ("strata._domainkey.strata.example.com", "TXT"), ("smtp.strata.example.com", "A"),
                          ("198.51.100.10", "PTR")] + [(f"tok{i}._domainkey.strata.example.com", "CNAME")
                                                      for i in (1, 2, 3)]:
        ans = good_dns(name, rtype)
        t[f"{name} {rtype}"] = [f'"{x}"' if rtype == "TXT" else x + "." for x in ans]
    return t


# kubectl get daemonset aws-node: container names, then images, then args (as EKS's VPC CNI renders them).
_ECR = "602401143452.dkr.ecr.us-east-1.amazonaws.com"
AWS_NODE_ON = (f"aws-node aws-eks-nodeagent {_ECR}/amazon-k8s-cni:v1.20.4 {_ECR}/amazon/aws-network-policy-agent:v1.2.7"
               " [\"--enable-ipv6=false\",\"--enable-network-policy=true\",\"--enable-cloudwatch-logs=false\"]")
AWS_NODE_OFF = AWS_NODE_ON.replace("enable-network-policy=true", "enable-network-policy=false")


@pytest.fixture
def sh(tmp_path):
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for tool in ("aws", "kubectl", "helm", "dig"):
        p = bin_ / tool
        p.write_text(FAKE)
        p.chmod(0o755)
    sm = {"cp-staging/mail-ses-smtp": json.dumps({"username": SES_USER, "password": SES_PASSWORD,
                                                  "host": "email-smtp.us-east-1.amazonaws.com", "port": 587}),
          "cp-staging/mail-dkim": json.dumps({"domain": "strata.example.com", "selector": "strata",
                                              "private_key": DKIM_KEY})}
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "FAKE_LOG": str(tmp_path / "log"),
           "FAKE_STATE": str(tmp_path / "state.json"), "FAKE_CONFIG": json.dumps(config()), "FAKE_SM": json.dumps(sm),
           "FAKE_DNS": json.dumps(dns_table()),
           "FAKE_AWS_NODE": AWS_NODE_ON}
    env.pop("GITHUB_ACTIONS", None)

    def run(*args, **extra):
        log = Path(env["FAKE_LOG"])
        if log.exists():
            log.unlink()
        r = subprocess.run(["bash", str(ROOT / "deploy/aws/deploy.sh"), "mail", *args], env={**env, **extra},
                           capture_output=True, text=True, timeout=120)
        calls = [json.loads(x) for x in log.read_text().splitlines()] if log.exists() else []
        return r, calls
    return run


def applied(calls):
    """Every object kubectl applied (files and stdin)."""
    out = []
    for c in calls:
        if c["argv"][:2] != ["kubectl", "apply"]:
            continue
        for body in list((c.get("files") or {}).values()) + ([c["stdin"]] if "stdin" in c else []):
            obj = json.loads(body)
            out += obj["items"] if obj.get("kind") == "List" else [obj]
    return out


def no_secret_on_a_command_line(calls, *secrets):
    for c in calls:
        line = " ".join(c["argv"])
        for s in secrets:
            assert s not in line, c["argv"]


def test_mail_capture_deploys_mailpit_in_both_regions_and_restarts_the_control_plane(sh):
    r, calls = sh("capture")
    assert r.returncode == 0, r.stderr
    objs = applied(calls)
    kinds = sorted((o["kind"], o["metadata"]["name"]) for o in objs)
    assert kinds.count(("Deployment", "cp-mailpit")) == 2 and kinds.count(("ConfigMap", "cp-mail-env")) == 2
    assert not any(o["kind"] == "Deployment" and o["metadata"]["name"] == "cp-postfix" for o in objs)
    restarts = [c["argv"] for c in calls if c["argv"][1:3] == ["rollout", "restart"]]
    assert len(restarts) == 2 and all("deploy/cp-control-plane-api" in x for x in restarts)
    assert any(c["argv"][:2] == ["kubectl", "delete"] and "deployment/cp-postfix" in c["argv"] for c in calls)
    assert not any("port-forward" in c["argv"] for c in calls)
    assert "mail ui" in r.stdout


def test_mail_relay_copies_the_ses_credentials_without_a_command_line_and_checks(sh):
    r, calls = sh("relay", "primary")
    assert r.returncode == 0, r.stderr
    no_secret_on_a_command_line(calls, SES_PASSWORD, SES_USER)
    secret = [o for o in applied(calls) if o["kind"] == "Secret"]
    assert len(secret) == 1 and secret[0]["metadata"]["name"] == "cp-mail-relay"
    assert base64.b64decode(secret[0]["data"]["password"]).decode() == SES_PASSWORD
    assert base64.b64decode(secret[0]["data"]["username"]).decode() == SES_USER
    created = [c["argv"] for c in calls if c["argv"][1:4] == ["create", "secret", "generic"]]
    assert created and all(x.startswith("--from-env-file=/dev/fd/") for x in created[0] if x.startswith("--from"))
    dep = next(o for o in applied(calls) if o["kind"] == "Deployment")
    assert dep["metadata"]["name"] == "cp-postfix"
    assert SES_PASSWORD not in r.stdout + r.stderr
    # The preflight it runs afterwards: SES isn't verified and is in the sandbox (the fakes say so).
    assert "SES identity strata.example.com: not verified yet" in r.stdout
    assert "SES production access" in r.stdout and "Request production access" in r.stdout


def test_mail_direct_copies_the_dkim_key_on_a_file_descriptor(sh):
    r, calls = sh("direct", "recovery", FAKE_PORT25="open")
    assert r.returncode == 0, r.stderr
    no_secret_on_a_command_line(calls, "dkimSECRET")
    secret = next(o for o in applied(calls) if o["kind"] == "Secret")
    assert secret["metadata"]["name"] == "cp-mail-dkim"
    assert base64.b64decode(secret["data"]["private.key"]).decode() == DKIM_KEY
    regions = [c["argv"][c["argv"].index("--region") + 1] for c in calls
               if c["argv"][:3] == ["aws", "secretsmanager", "get-secret-value"]]
    assert regions == ["us-east-2"]  # the replica in that region
    assert "outbound port 25 is open" in r.stdout


def test_mail_relay_without_ses_in_terraform_changes_nothing(sh):
    r, calls = sh("relay", FAKE_CONFIG=json.dumps(config(ses=False)))
    assert r.returncode != 0 and "enable_ses" in r.stderr
    assert not [c for c in calls if c["argv"][:2] in (["kubectl", "apply"], ["kubectl", "delete"])]


def test_mail_ui_is_a_port_forward_to_localhost_and_only_in_capture(sh):
    sh("capture", "primary")
    r, calls = sh("ui")
    pf = [c["argv"] for c in calls if "port-forward" in c["argv"]]
    assert r.returncode == 0, r.stderr
    assert pf == [["kubectl", "port-forward", "-n", "cp", "--address", "127.0.0.1", "deploy/cp-mailpit", "8025:8025"]]
    sh("relay", "primary")
    r, calls = sh("ui")
    assert r.returncode != 0 and "only in capture mode" in r.stderr
    assert not any("port-forward" in c["argv"] for c in calls)


def test_mail_check_direct_lists_what_is_missing(sh):
    dns = dns_table()
    for k in ("198.51.100.10 PTR", "strata.example.com TXT", "_dmarc.strata.example.com TXT"):
        dns.pop(k)
    r, calls = sh("check", "direct", FAKE_DNS=json.dumps(dns), FAKE_AWS_NODE="aws-node")
    assert r.returncode == 1
    missing = [x.strip() for x in r.stdout.splitlines() if x.strip().startswith("MISSING")]
    joined = "\n".join(missing)
    assert "outbound port 25 is blocked" in joined and "Request to remove email sending limitations" in joined
    assert "reverse DNS: PTR 198.51.100.10 -> smtp.strata.example.com" in joined
    assert "SPF: one TXT strata.example.com" in joined and "DMARC" in joined
    assert "NetworkPolicy enforcement" in joined
    assert len(missing) == 5
    # Reads only: nothing applied or deleted, but the throwaway port-25 pod.
    assert not [c for c in calls if c["argv"][:2] in (["kubectl", "apply"], ["kubectl", "create"])]


def test_mail_check_passes_when_everything_is_there(sh):
    r, _ = sh("check", "direct", FAKE_PORT25="open")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "ready for direct" in r.stdout and "MISSING" not in r.stdout
    sh("relay", "primary")
    r, _ = sh("check", FAKE_SES_IDENTITY="True\tSUCCESS\tSUCCESS", FAKE_SES_PROD="True")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "mail check: relay" in r.stdout and "ready for relay" in r.stdout


def test_mail_status_shows_mode_queue_errors_and_quota_without_addresses(sh):
    sh("relay", "primary")
    logs = ("postfix/smtp[2]: B2: to=<dave@example.net>, relay=none, dsn=4.4.1, status=deferred "
            "(connect to mx.example.net[203.0.113.5]:25: Connection refused)")
    r, _ = sh("status", FAKE_QUEUE=QUEUE, FAKE_LOGS=logs)
    assert r.returncode == 0, r.stderr
    out = r.stdout
    assert "mail in primary (us-east-1): relay" in out
    assert "queue: 2 message(s) waiting" in out and "1 deferred or bounced" in out
    assert "SANDBOX" in out and "2 of 200" in out
    assert "bob.smith" not in out and "dave@" not in out


def test_deploys_keep_the_mode_and_staging_starts_in_capture():
    src = (ROOT / "deploy/aws/deploy.sh").read_text()
    body = src[src.index("mail_component() {"):src.index("\n}\n", src.index("mail_component() {"))]
    assert "mode=capture" in body and '[ "$slot" = rehearsal ] && mode=off' in body
    deploy = src[src.index("\ndeploy() {"):]
    assert deploy.index('mail_component "$mode"') < deploy.index('control_plane "$mode" "$image"')
    assert '--set-string "mail.checksum=$MAIL_CHECKSUM"' in src
    # The images are pinned in one place and the CI's image scan reads them from there.
    ci = (ROOT / ".github/workflows/test.yml").read_text()
    assert "MAILPIT_IMAGE" in ci and "POSTFIX_IMAGE" in ci


def test_the_chart_reads_the_mail_settings_from_the_configmap():
    for name in ("deployment-api.yaml", "deployment-controller.yaml"):
        t = (ROOT / "deploy/helm/control-plane/templates" / name).read_text()
        assert "with .Values.mail.envConfigMap" in t and "configMapRef:" in t and "optional: true" in t
        assert t.index("secretRef:") < t.index("configMapRef:")  # the ConfigMap's settings win
        assert "checksum/mail" in t
    staging = (ROOT / "deploy/aws/values-staging.yaml").read_text()
    assert "envConfigMap: cp-mail-env" in staging
    assert 'CP_STRATA_SHOW_LINKS: "1"' not in staging  # env: would override the ConfigMap


def test_terraform_keeps_ses_credentials_out_of_outputs_and_the_deploy_config():
    tf = (ROOT / "deploy/aws/terraform/staging/mail.tf").read_text()
    assert "ses_smtp_password_v4" in tf and "ses:SendRawEmail" in tf
    outputs = [blk for blk in tf.split('output "')[1:]]
    assert outputs and not any("password" in o or "access_key" in o or "private_key" in o for o in outputs)
    cfg = tf[tf.index("mail_config = {"):tf.index("# ---- relay")]
    assert "password" not in cfg and "private_key" not in cfg and "aws_iam_access_key" not in cfg
    assert 'count    = var.enable_ses && local.mail_zone != "" ? 3 : 0' in tf  # DKIM CNAMEs with a zone
    assert "_dmarc." in tf and "include:amazonses.com" in tf and "aws_eip_domain_name" in tf


def test_network_policy_enforcement_is_read_from_the_agents_flag(sh):
    # The agent runs on every node either way; only its flag says whether policies are enforced.
    for node, enforced in ((AWS_NODE_ON, True), (AWS_NODE_OFF, False), ("aws-node", False)):
        r, _ = sh("check", "direct", FAKE_AWS_NODE=node)
        missing = "\n".join(x for x in r.stdout.splitlines() if x.strip().startswith("MISSING"))
        assert ("NetworkPolicy enforcement" in missing) is not enforced, (node, missing)
