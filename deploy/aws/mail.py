"""Strata's outbound email on staging (deploy.sh mail; deploy/aws/README.md, "Email").

    python3 mail.py render <deploy-config.json|-> <slot> <mode> <outdir>   -> prints the checksum
    python3 mail.py check <deploy-config.json> <slot> <mode>               -> what DNS is missing (exit 1)
    python3 mail.py queue-summary  < `postqueue -p`                         -> queue length, last errors
    python3 mail.py log-errors     < Postfix's log                          -> delivered, failed, last errors
    python3 mail.py ses-summary    < `aws sesv2 get-account`                -> sending quota

One mail component per cluster, in namespace cp, in one of four modes:

  off      nothing runs; Strata has no relay (CP_STRATA_SHOW_LINKS shows links on the page instead).
  capture  Mailpit (an SMTP catcher with a web inbox) takes every email; nothing leaves the cluster.
           Its inbox is reachable only through `deploy.sh mail ui` (kubectl port-forward to the
           operator's own localhost): it listens on the pod's loopback, and no Service exposes it.
  relay    Postfix relays to Amazon SES's SMTP endpoint (STARTTLS, certificate verified) with the
           SMTP credentials Terraform keeps in Secrets Manager (Kubernetes secret cp-mail-relay).
  direct   Postfix delivers to recipients' MX itself (port 25), signing with OpenDKIM (built into
           the image; the key from Secrets Manager, Kubernetes secret cp-mail-dkim).

Common to every mode: a ClusterIP Service `cp-mail` on port 587 (never a load balancer or node
port), and a NetworkPolicy that admits only the control plane's pods, on the SMTP port only. Postfix
is never an open relay: it accepts mail only from mynetworks (the cluster's pod network: the VPC on
EKS, whose CNI gives pods VPC addresses; it can't be narrowed to one namespace, which is what the
NetworkPolicy is for), rejects every other client at connect, takes no SMTP AUTH, and accepts only
senders at the mail domain (ALLOWED_SENDER_DOMAINS).

Strata talks to it in plain SMTP on the pod network (CP_SMTP_TLS=off): it never leaves the VPC, the
NetworkPolicy admits nobody else, and traffic between Nitro instances (m7i) is encrypted by the
hardware. STARTTLS inside the cluster would need a certificate Strata could verify (a private CA
and its rotation) for no gain against those; the hop that crosses the internet (to SES, or to
recipients) is TLS.

The control plane reads the mode's settings from the ConfigMap cp-mail-env (envFrom), which also
records the mode for the next deploy.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys

NS = "cp"
SERVICE = "cp-mail"
PORT = 587                 # the Service's port, whatever listens behind it
ENV_CONFIGMAP = "cp-mail-env"
RELAY_SECRET = "cp-mail-relay"
DKIM_SECRET = "cp-mail-dkim"
MODES = ("off", "capture", "relay", "direct")
REHEARSAL_POD_CIDR = "10.244.0.0/16"   # kind's pod network

# Pinned by tag and digest (both at least two weeks old when pinned). deploy.sh passes these.
MAILPIT_IMAGE = os.environ.get("MAILPIT_IMAGE") or \
    "axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e"
POSTFIX_IMAGE = os.environ.get("POSTFIX_IMAGE") or \
    "boky/postfix:v5.2.1-alpine@sha256:f88cc3667ca4f48e0f96edc63fb1689b8f47430724b383938908449d17aa060b"

PART_OF = {"app.kubernetes.io/part-of": "cp-mail"}
CONTROL_PLANE_PODS = {"app.kubernetes.io/name": "control-plane", "app.kubernetes.io/instance": "cp"}


def mail_settings(cfg: dict | None, slot: str) -> dict:
    """What a mode needs from the deploy config (Terraform's mail.tf); rehearsal (kind) has none."""
    m = (cfg or {}).get("mail") or {}
    region = ((cfg or {}).get("regions") or {}).get(slot) or {}
    return {
        "domain": m.get("domain") or "",
        "from": m.get("from") or "",
        "hostname": m.get("hostname") or "",
        "mail_from_domain": m.get("mail_from_domain") or "",
        "ses": m.get("ses") or {},
        "direct": m.get("direct") or {},
        "nat_ips": m.get("nat_ips") or {},
        "dmarc": m.get("dmarc") or "",
        "pod_cidr": region.get("vpc_cidr") or (REHEARSAL_POD_CIDR if cfg is None else ""),
        "environment": (cfg or {}).get("environment") or "rehearsal",
    }


def refuse(mode: str, s: dict) -> str | None:
    """Why this mode can't run with this deploy config, or None."""
    if mode not in MODES:
        return f"unknown mode {mode!r}: one of {', '.join(MODES)}"
    if mode in ("relay", "direct") and not s["domain"]:
        return (f"{mode} needs a domain to send from: set public_hostname (or mail_domain) in Terraform and "
                f"apply. Until then use capture.")
    if mode == "relay" and not (s["ses"].get("enabled") and s["ses"].get("secret_name")):
        return "relay needs Amazon SES: apply Terraform with enable_ses=true (deploy/aws/README.md, Email)"
    if mode == "direct" and not (s["direct"].get("enabled") and s["direct"].get("secret_name")):
        return "direct needs its DKIM key and DNS: apply Terraform with enable_direct_mail=true"
    if mode in ("relay", "direct") and not s["pod_cidr"]:
        return "the deploy config has no vpc_cidr for this region (apply Terraform)"
    return None


def env_data(mode: str, s: dict) -> dict[str, str]:
    """The control plane's settings for the mode (ConfigMap cp-mail-env, read with envFrom)."""
    host = f"{SERVICE}.{NS}.svc"
    if mode == "off":
        return {"CP_MAIL_MODE": "off", "CP_SMTP_HOST": "", "CP_STRATA_SHOW_LINKS": "1"}
    sender = s["from"] or f"Strata <no-reply@{s['environment']}.invalid>"
    return {
        "CP_MAIL_MODE": mode,
        "CP_SMTP_HOST": host,
        "CP_SMTP_PORT": str(PORT),
        "CP_SMTP_TLS": "off",          # the pod network only (see the module docstring)
        "CP_SMTP_FROM": sender,
        # Capture: nothing reaches anyone, so links are also shown on the page as before (tests,
        # loadtest/strata_100.py). Real delivery: never.
        "CP_STRATA_SHOW_LINKS": "1" if mode == "capture" else "0",
    }


def _meta(name: str, component: str | None = None) -> dict:
    labels = {**PART_OF, "app.kubernetes.io/name": "cp-mail"}
    if component:
        labels["app.kubernetes.io/component"] = component
    return {"name": name, "namespace": NS, "labels": labels}


# The admission policies' exception for Postfix (deploy/aws/policies/cluster-policies.yaml): the
# checks its pod skips, and why. The rest (no privilege escalation, every other capability dropped,
# its image by digest, resource requests) it meets.
POSTFIX_POLICY_EXCEPTION = {
    "policies.strata/exception": "run-as-non-root,read-only-root-fs,added-capabilities",
    "policies.strata/exception-reason": (
        "Postfix's master process starts as root to chroot its daemons, then drops to the "
        "postfix user; the image writes its configuration under /etc/postfix at start, and it needs the "
        "capabilities _pod_security() lists for that (no others, no privilege escalation)"),
}


def _pod_security(root: bool) -> tuple[dict, dict]:
    pod = {"seccompProfile": {"type": "RuntimeDefault"}}
    if not root:
        pod.update({"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534, "fsGroup": 65534})
    ctr = {"allowPrivilegeEscalation": False, "capabilities": {"drop": ["ALL"]}}
    if root:
        # Postfix's master starts as root, then drops to the postfix user in chroot; these are the
        # capabilities it uses for that (no others, no privilege escalation).
        ctr["capabilities"]["add"] = ["CHOWN", "DAC_OVERRIDE", "FOWNER", "FSETID", "KILL", "SETGID", "SETUID",
                                      "NET_BIND_SERVICE", "SYS_CHROOT"]
    else:
        ctr["readOnlyRootFilesystem"] = True
    return pod, ctr


def _deployment(name: str, component: str, pod_spec: dict, checksum: str, notes: dict | None = None) -> dict:
    sel = {**PART_OF, "app.kubernetes.io/component": component}
    return {
        "apiVersion": "apps/v1", "kind": "Deployment", "metadata": _meta(name, component),
        "spec": {
            "replicas": 1, "strategy": {"type": "Recreate"}, "revisionHistoryLimit": 3,
            "selector": {"matchLabels": sel},
            "template": {
                "metadata": {"labels": {**_meta(name, component)["labels"]},
                             "annotations": {"checksum/mail": checksum, **(notes or {})}},
                "spec": {"automountServiceAccountToken": False, "enableServiceLinks": False, **pod_spec},
            },
        },
    }


def mailpit(checksum: str) -> dict:
    pod, ctr = _pod_security(root=False)
    return _deployment("cp-mailpit", "mailpit", {
        "securityContext": pod,
        "containers": [{
            "name": "mailpit", "image": MAILPIT_IMAGE,
            "env": [
                {"name": "MP_SMTP_BIND_ADDR", "value": "0.0.0.0:1025"},
                # The web inbox listens on the pod's loopback only: nothing in the cluster reaches
                # it, and kubectl port-forward (which connects inside the pod) still does.
                {"name": "MP_UI_BIND_ADDR", "value": "127.0.0.1:8025"},
                {"name": "MP_MAX_MESSAGES", "value": "1000"},
                {"name": "MP_SMTP_DISABLE_RDNS", "value": "true"},
                {"name": "MP_DISABLE_VERSION_CHECK", "value": "true"},
                {"name": "TMPDIR", "value": "/tmp"},
            ],
            "ports": [{"name": "smtp", "containerPort": 1025}],
            "readinessProbe": {"tcpSocket": {"port": 1025}, "periodSeconds": 5},
            "resources": {"requests": {"cpu": "20m", "memory": "64Mi"}, "limits": {"memory": "256Mi"}},
            "securityContext": ctr,
            "volumeMounts": [{"name": "tmp", "mountPath": "/tmp"}],
        }],
        "volumes": [{"name": "tmp", "emptyDir": {"sizeLimit": "512Mi"}}],
    }, checksum)


def postfix_env(mode: str, s: dict) -> list[dict]:
    pv = {
        # Never an open relay: only the pod network, nobody else even gets to HELO; no SMTP AUTH.
        "POSTFIX_mynetworks": f"127.0.0.0/8 {s['pod_cidr']}",
        "POSTFIX_smtpd_client_restrictions": "permit_mynetworks, reject",
        "POSTFIX_smtpd_relay_restrictions": "permit_mynetworks, reject",
        "POSTFIX_smtpd_sasl_auth_enable": "no",
        "POSTFIX_smtpd_tls_security_level": "none",   # the pod network only (module docstring)
        # A backstop against a flood from one pod (anvil; mynetworks would otherwise be exempt).
        "POSTFIX_smtpd_client_event_limit_exceptions": "127.0.0.0/8",
        "POSTFIX_smtpd_client_message_rate_limit": "120",
        "POSTFIX_smtpd_client_recipient_rate_limit": "240",
        "POSTFIX_message_size_limit": "10485760",
        "POSTFIX_myhostname": s["hostname"] or f"smtp.{s['domain']}",
        "POSTFIX_inet_protocols": "ipv4",
        "POSTFIX_maximal_queue_lifetime": "1d",
        "POSTFIX_bounce_queue_lifetime": "1d",
        "POSTFIX_smtp_tls_loglevel": "1",
    }
    env = [{"name": "ALLOWED_SENDER_DOMAINS", "value": s["domain"]},
           {"name": "LOG_FORMAT", "value": "plain"},
           {"name": "DKIM_BACKEND", "value": "opendkim"}]
    if mode == "relay":
        ses = s["ses"]
        endpoint = ses.get("endpoint") or f"email-smtp.{ses.get('region', 'us-east-1')}.amazonaws.com"
        env += [{"name": "RELAYHOST", "value": f"[{endpoint}]:587"},
                {"name": "RELAYHOST_USERNAME",
                 "valueFrom": {"secretKeyRef": {"name": RELAY_SECRET, "key": "username"}}},
                {"name": "RELAYHOST_PASSWORD_FILE", "value": "/etc/cp-mail-relay/password"}]
        # SMTP credentials go only over TLS to a server whose certificate names the endpoint.
        pv["POSTFIX_smtp_tls_security_level"] = "secure"
        pv["POSTFIX_smtp_tls_CAfile"] = "/etc/ssl/certs/ca-certificates.crt"
        pv["POSTFIX_smtp_tls_secure_cert_match"] = "nexthop"
    else:
        # Recipients' MX: STARTTLS when offered (most do); many still don't verify certificates.
        pv["POSTFIX_smtp_tls_security_level"] = "may"
        env.append({"name": "DKIM_SELECTOR", "value": s["direct"].get("selector") or "strata"})
    env += [{"name": k, "value": v} for k, v in sorted(pv.items())]
    return env


def postfix(mode: str, s: dict, checksum: str) -> dict:
    pod, ctr = _pod_security(root=True)
    mounts = [{"name": "spool", "mountPath": "/var/spool/postfix"}]
    volumes = [{"name": "spool", "emptyDir": {"sizeLimit": "1Gi"}}]
    init = []
    if mode == "relay":
        mounts.append({"name": "relay", "mountPath": "/etc/cp-mail-relay", "readOnly": True})
        volumes.append({"name": "relay", "secret": {"secretName": RELAY_SECRET, "defaultMode": 0o400,
                                                    "items": [{"key": "password", "path": "password"}]}})
    else:
        # OpenDKIM reads /etc/opendkim/keys/<domain>.private and the image sets its ownership, so
        # the key is copied out of the (read-only) secret volume into a writable one first.
        mounts.append({"name": "dkim-keys", "mountPath": "/etc/opendkim/keys"})
        volumes += [{"name": "dkim-keys", "emptyDir": {"medium": "Memory", "sizeLimit": "1Mi"}},
                    {"name": "dkim", "secret": {"secretName": DKIM_SECRET, "defaultMode": 0o400}}]
        init.append({
            "name": "dkim-key", "image": POSTFIX_IMAGE,
            "command": ["sh", "-c", 'install -m 600 /dkim/private.key "/etc/opendkim/keys/$DOMAIN.private"'],
            "env": [{"name": "DOMAIN", "value": s["domain"]}],
            "securityContext": {"allowPrivilegeEscalation": False,
                                "capabilities": {"drop": ["ALL"], "add": ["CHOWN", "DAC_OVERRIDE", "FOWNER"]}},
            "resources": {"requests": {"cpu": "10m", "memory": "16Mi"}, "limits": {"memory": "64Mi"}},
            "volumeMounts": [{"name": "dkim", "mountPath": "/dkim", "readOnly": True},
                             {"name": "dkim-keys", "mountPath": "/etc/opendkim/keys"}],
        })
    spec = {
        "securityContext": pod,
        "containers": [{
            "name": "postfix", "image": POSTFIX_IMAGE,
            "env": postfix_env(mode, s),
            "ports": [{"name": "smtp", "containerPort": PORT}],
            "readinessProbe": {"tcpSocket": {"port": PORT}, "periodSeconds": 5},
            "livenessProbe": {"tcpSocket": {"port": PORT}, "initialDelaySeconds": 30, "periodSeconds": 20},
            "resources": {"requests": {"cpu": "50m", "memory": "64Mi"}, "limits": {"memory": "256Mi"}},
            "securityContext": ctr,
            "volumeMounts": mounts,
        }],
        "volumes": volumes,
        "terminationGracePeriodSeconds": 30,
    }
    if init:
        spec["initContainers"] = init
    return _deployment("cp-postfix", "postfix", spec, checksum, POSTFIX_POLICY_EXCEPTION)


def service(component: str, target: int) -> dict:
    return {"apiVersion": "v1", "kind": "Service", "metadata": _meta(SERVICE),
            "spec": {"type": "ClusterIP", "selector": {**PART_OF, "app.kubernetes.io/component": component},
                     "ports": [{"name": "smtp", "port": PORT, "targetPort": target, "protocol": "TCP"}]}}


def network_policy(mode: str, target: int) -> dict:
    egress: list[dict] = []
    if mode in ("relay", "direct"):
        egress = [
            {"to": [{"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "kube-system"}},
                     "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}}}],
             "ports": [{"port": 53, "protocol": "UDP"}, {"port": 53, "protocol": "TCP"}]},
            {"to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
             "ports": [{"port": 587 if mode == "relay" else 25, "protocol": "TCP"}]},
        ]
    return {"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy", "metadata": _meta(SERVICE),
            "spec": {"podSelector": {"matchLabels": dict(PART_OF)},
                     "policyTypes": ["Ingress", "Egress"],
                     # Only the control plane's pods (API, controller), and only on the SMTP port.
                     "ingress": [{"from": [{"podSelector": {"matchLabels": dict(CONTROL_PLANE_PODS)}}],
                                  "ports": [{"port": target, "protocol": "TCP"}]}],
                     "egress": egress}}


def render(cfg: dict | None, slot: str, mode: str) -> dict:
    """{"objects": [...], "env": ConfigMap, "prune": [kind/name...], "checksum": str}"""
    s = mail_settings(cfg, slot)
    why = refuse(mode, s)
    if why:
        raise SystemExit(why)
    data = env_data(mode, s)
    images = {"capture": MAILPIT_IMAGE, "relay": POSTFIX_IMAGE, "direct": POSTFIX_IMAGE}.get(mode, "")
    checksum = hashlib.sha256(json.dumps([mode, data, images, s["pod_cidr"], s["domain"]],
                                         sort_keys=True).encode()).hexdigest()[:16]
    env = {"apiVersion": "v1", "kind": "ConfigMap", "metadata": _meta(ENV_CONFIGMAP), "data": data}
    objects: list[dict] = []
    if mode == "capture":
        objects = [mailpit(checksum), service("mailpit", 1025), network_policy(mode, 1025)]
    elif mode in ("relay", "direct"):
        objects = [postfix(mode, s, checksum), service("postfix", PORT), network_policy(mode, PORT)]
    keep = {(o["kind"], o["metadata"]["name"]) for o in objects}
    every = [("Deployment", "cp-mailpit"), ("Deployment", "cp-postfix"), ("Service", SERVICE),
             ("NetworkPolicy", SERVICE), ("Secret", RELAY_SECRET), ("Secret", DKIM_SECRET)]
    if mode == "relay":
        keep.add(("Secret", RELAY_SECRET))
    if mode == "direct":
        keep.add(("Secret", DKIM_SECRET))
    prune = [f"{k.lower()}/{n}" for k, n in every if (k, n) not in keep]
    return {"objects": objects, "env": env, "prune": prune, "checksum": checksum}


# ---- check: what DNS (and AWS) a mode still needs ----------------------------------------------------

def dig(name: str, rtype: str) -> list[str]:
    """Answers from the operator's resolver (dig, from bind9-dnsutils / bind-utils)."""
    args = ["dig", "+short", "-x", name] if rtype == "PTR" else ["dig", "+short", rtype, name]
    try:
        # nosemgrep: dangerous-subprocess-use-audit -- argument list, no shell: dig with the record type and name the operator's check names
        out = subprocess.run(args, capture_output=True, text=True, timeout=15, check=False).stdout
    except FileNotFoundError:
        raise SystemExit("mail check needs dig (apt install bind9-dnsutils, or dnf install bind-utils)") from None
    except subprocess.TimeoutExpired:
        return []
    answers = []
    for line in out.splitlines():
        line = line.strip()
        if not line or line.startswith(";"):
            continue
        if rtype == "TXT":  # "part one" "part two" -> one string
            line = "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', line)) or line
        answers.append(line.rstrip(".").lower() if rtype in ("CNAME", "PTR", "A", "MX") else line)
    return answers


def check(cfg: dict, slot: str, mode: str, lookup=dig) -> list[tuple[bool, str]]:
    s = mail_settings(cfg, slot)
    out: list[tuple[bool, str]] = []
    why = refuse(mode, s)
    if why:
        return [(False, why)]
    d = s["domain"]
    if mode in ("relay", "direct"):
        dmarc = [t for t in lookup(f"_dmarc.{d}", "TXT") if t.lower().startswith("v=dmarc1")]
        out.append((bool(dmarc), f"DMARC: TXT _dmarc.{d} = \"{s['dmarc'] or 'v=DMARC1; p=quarantine'}\""))
    if mode == "relay":
        ses = s["ses"]
        for t in ses.get("dkim_tokens") or []:
            got = lookup(f"{t}._domainkey.{d}", "CNAME")
            out.append((f"{t}.dkim.amazonses.com" in got,
                        f"SES DKIM: CNAME {t}._domainkey.{d} -> {t}.dkim.amazonses.com"))
        if not ses.get("dkim_tokens"):
            out.append((False, "SES DKIM: the deploy config has no DKIM tokens yet (terraform apply)"))
        mf = s["mail_from_domain"]
        if mf:
            mx = lookup(mf, "MX")
            want = f"feedback-smtp.{ses.get('region')}.amazonses.com"
            out.append((any(want in x for x in mx), f"MAIL FROM: MX {mf} = 10 {want}"))
            spf = lookup(mf, "TXT")
            out.append((any("include:amazonses.com" in x for x in spf),
                        f"SPF: TXT {mf} = \"v=spf1 include:amazonses.com -all\""))
    if mode == "direct":
        host = s["hostname"] or f"smtp.{d}"
        ips = s["nat_ips"].get(slot) or []
        every_ip = [ip for v in s["nat_ips"].values() for ip in (v or [])]
        if not ips:
            out.append((False, f"the deploy config has no NAT addresses for {slot} (terraform apply)"))
        forward = lookup(host, "A")
        for ip in ips:
            ptr = lookup(ip, "PTR")
            out.append((host in ptr, f"reverse DNS: PTR {ip} -> {host} (AWS: the Elastic IP's reverse DNS)"))
            out.append((ip in forward, f"forward DNS: A {host} includes {ip}"))
        spf = [t for t in lookup(d, "TXT") if t.lower().startswith("v=spf1")]
        listed = bool(spf) and all(f"ip4:{ip}" in spf[0] for ip in every_ip)
        out.append((listed and len(spf) == 1,
                    f"SPF: one TXT {d} = \"v=spf1 {' '.join('ip4:' + i for i in every_ip)} -all\""))
        sel = s["direct"].get("selector") or "strata"
        key = s["direct"].get("dkim_public") or ""
        txt = "".join(lookup(f"{sel}._domainkey.{d}", "TXT")).replace(" ", "")
        out.append((bool(key) and f"p={key}" in txt,
                    f"DKIM: TXT {sel}._domainkey.{d} = \"v=DKIM1; k=rsa; p=<terraform output mail_dns_records>\""))
    return out


# ---- status ---------------------------------------------------------------------------------------

def mask(addr: str) -> str:
    """Recipient addresses are personal data: status shows only their domain."""
    return re.sub(r"[^\s<>()@]+@([A-Za-z0-9.-]+)", r"…@\1", addr)


def queue_summary(text: str) -> str:
    text = text.strip()
    if not text or "queue is empty" in text.lower():
        return "queue: empty"
    m = re.search(r"in (\d+) Requests?", text)
    n = int(m.group(1)) if m else len(re.findall(r"^[0-9A-F]{6,}[*!]?\s", text, re.M))
    held = len(re.findall(r"^[0-9A-F]{6,}!", text, re.M))
    errors = []
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("(") and line.endswith(")"):
            e = mask(line[1:-1])
            if e not in errors:
                errors.append(e)
    out = [f"queue: {n} message(s) waiting" + (f", {held} held" if held else "")]
    if errors:
        out.append("last delivery errors:")
        out += [f"  {e}" for e in errors[-5:]]
    return "\n".join(out)


def log_errors(text: str, keep: int = 5) -> str:
    """The last failed deliveries in Postfix's log (it logs to stdout, with recipient addresses)."""
    sent = failed = 0
    errors = []
    for line in text.splitlines():
        if "status=sent" in line:
            sent += 1
        m = re.search(r"to=<[^>]*>.*?status=(deferred|bounced|expired)\s*(.*)$", line)
        if m:
            failed += 1
            to = re.search(r"to=<([^>]*)>", line).group(1)
            errors.append(f"  {m.group(1)}: {mask(to)} {mask(m.group(2))[:200]}".rstrip())
    out = [f"last 24 hours: {sent} delivered, {failed} deferred or bounced"]
    if errors:
        out.append("last delivery errors:")
        out += errors[-keep:]
    return "\n".join(out)


def ses_summary(account: dict) -> str:
    q = account.get("SendQuota") or {}
    prod = account.get("ProductionAccessEnabled")
    lines = [f"SES: {'production access' if prod else 'SANDBOX (only verified recipients; see README, Email)'}, "
             f"sending {'enabled' if account.get('SendingEnabled', True) else 'PAUSED'}"
             + (f", {account['EnforcementStatus']}" if account.get("EnforcementStatus") else ""),
             f"SES quota: {q.get('SentLast24Hours', 0):g} of {q.get('Max24HourSend', 0):g} in the last 24 hours, "
             f"at most {q.get('MaxSendRate', 0):g}/second"]
    return "\n".join(lines)


def _load(path: str) -> dict:
    with open(path) as f:
        return json.load(f)


def main(argv: list[str]) -> int:
    if len(argv) >= 5 and argv[1] == "render":
        cfg = None if argv[2] == "-" else _load(argv[2])
        r = render(cfg, argv[3], argv[4])
        outdir = argv[5] if len(argv) > 5 else "."
        with open(os.path.join(outdir, "manifests.json"), "w") as f:
            json.dump({"apiVersion": "v1", "kind": "List", "items": r["objects"]}, f, indent=1)
        with open(os.path.join(outdir, "env.json"), "w") as f:
            json.dump(r["env"], f, indent=1)
        with open(os.path.join(outdir, "prune.txt"), "w") as f:
            f.write("\n".join(r["prune"]) + "\n")
        print(r["checksum"])
        return 0
    if len(argv) == 5 and argv[1] == "check":
        results = check(_load(argv[2]), argv[3], argv[4])
        for ok, what in results:
            print(f"  {'ok     ' if ok else 'MISSING'}  {what}")
        return 0 if all(ok for ok, _ in results) else 1
    if len(argv) == 2 and argv[1] == "queue-summary":
        print(queue_summary(sys.stdin.read()))
        return 0
    if len(argv) == 2 and argv[1] == "log-errors":
        print(log_errors(sys.stdin.read()))
        return 0
    if len(argv) == 2 and argv[1] == "ses-summary":
        print(ses_summary(json.load(sys.stdin)))
        return 0
    print(__doc__.split("\n\n")[1], file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
