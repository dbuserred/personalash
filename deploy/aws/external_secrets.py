"""cp-secrets from Secrets Manager, synced by the External Secrets Operator (deploy/aws/README.md,
"Secrets"; terraform/staging/external_secrets.tf).

deploy.sh renders, per region and role:
  * a SecretStore `aws-secrets-manager` in the control plane's namespace: Secrets Manager in this
    region, with the operator's own identity (IRSA; its role reads only this deployment's secret);
  * an ExternalSecret `cp-secrets` that owns the Secret of that name: each key the control plane
    reads, mapped from a property of the credentials secret. Which store URL is this region's own,
    whether it replicates to the other's (the writer, unless it took over in an emergency) and
    whether there is a Valkey decide the mapping, exactly as deploy.sh's env file did.

What deploy.sh makes in the cluster itself (the engine's superuser URL, the data-plane token, the
assistant's and integrations' keys, the pooler's password) is in cp-secrets-cluster, which the
chart reads too (secrets.extraSecrets). Nothing here is secret: names and property names only.

    python3 external_secrets.py manifests <deploy-config.json> <slot> <writer|standby> [--as-writer]
    python3 external_secrets.py status   < externalsecret.json   # "<Ready status> <refreshTime>"
    python3 external_secrets.py checksum < secret.json ...        # hash of the data, for a pod annotation
"""
from __future__ import annotations

import hashlib
import json
import sys

NAMESPACE = "cp"
STORE = "aws-secrets-manager"
TARGET = "cp-secrets"
LABELS = {"app.kubernetes.io/part-of": "cp-secrets", "app.kubernetes.io/managed-by": "deploy.sh"}

# Keys every control plane gets: the name in cp-secrets, and the credentials secret's property.
COMMON = {
    "CP_ADMIN_TOKEN": "CP_ADMIN_TOKEN",
    "CP_MASTER_KEY": "CP_MASTER_KEY",
    "CP_METRICS_TOKEN": "CP_METRICS_TOKEN",
    "CP_ORIGIN_SECRET": "CP_ORIGIN_SECRET",
    "CP_DIRECTORY_URL": "DIRECTORY_URL",
}


def mapping(c: dict, slot: str, role: str, as_writer: bool = False) -> dict[str, str]:
    """{cp-secrets key: property of the credentials secret} for this region and role."""
    if slot not in ("primary", "recovery") or role not in ("writer", "standby"):
        raise SystemExit(f"slot is primary or recovery, role writer or standby (not {slot}, {role})")
    own, other = ("PRIMARY", "RECOVERY") if slot == "primary" else ("RECOVERY", "PRIMARY")
    m = dict(COMMON)
    m["CP_DATABASE_URL"] = f"{own}_STORE_URL"
    # The writer also writes Tier 0 synchronously to the standby's store; after an emergency failover
    # (--as-writer) the old region's store may be gone, so not then (reseed-standby rebuilds it).
    if role == "writer" and not as_writer:
        m["CP_REPLICA_URL"] = f"{other}_STORE_URL"
    if (c.get("valkey") or {}).get("enabled"):
        m["CP_VALKEY_URL"] = f"{own}_VALKEY_URL"
        m["CP_VALKEY_TOKEN"] = f"{own}_VALKEY_TOKEN"
    return m


def manifests(c: dict, slot: str, role: str, as_writer: bool = False) -> dict:
    es = c.get("external_secrets") or {}
    region = c["regions"][slot]["region"]
    m = mapping(c, slot, role, as_writer)
    store = {
        "apiVersion": "external-secrets.io/v1", "kind": "SecretStore",
        "metadata": {"name": STORE, "namespace": NAMESPACE, "labels": LABELS},
        # No auth block: the operator's own service account, whose IRSA role may read only this
        # deployment's secret in this region (modules/region/external_secrets.tf).
        "spec": {"provider": {"aws": {"service": "SecretsManager", "region": region}}},
    }
    secret = {
        "apiVersion": "external-secrets.io/v1", "kind": "ExternalSecret",
        "metadata": {"name": TARGET, "namespace": NAMESPACE, "labels": LABELS,
                     "annotations": {"cp/role": role, "cp/slot": slot}},
        "spec": {
            "refreshInterval": es.get("refresh_interval") or "1h",
            "secretStoreRef": {"name": STORE, "kind": "SecretStore"},
            # The operator owns cp-secrets: it creates it, keeps it in step, and nothing else writes
            # it. Retain: if the AWS secret disappears, the cluster keeps the last values.
            "target": {"name": TARGET, "creationPolicy": "Owner", "deletionPolicy": "Retain"},
            "data": [{"secretKey": k, "remoteRef": {"key": c["secret_name"], "property": p}}
                     for k, p in sorted(m.items())],
        },
    }
    return {"apiVersion": "v1", "kind": "List", "items": [store, secret]}


def status(es: dict) -> str:
    """'<Ready condition status> <refreshTime>' of an ExternalSecret ('Unknown -' before its first sync)."""
    st = es.get("status") or {}
    ready = next((c.get("status") for c in st.get("conditions") or [] if c.get("type") == "Ready"), "Unknown")
    reason = next((c.get("reason") or "" for c in st.get("conditions") or [] if c.get("type") == "Ready"), "")
    return f"{ready} {st.get('refreshTime') or '-'} {reason}".strip()


def checksum(secrets: list[dict]) -> str:
    """A short hash of the Secrets' data: it changes when any value does, and reveals none."""
    h = hashlib.sha256()
    for s in secrets:
        for k, v in sorted((s.get("data") or {}).items()):
            h.update(f"{s.get('metadata', {}).get('name')}\0{k}\0{v}\0".encode())
    return h.hexdigest()[:16]


def main(argv: list[str]) -> None:
    cmd = argv[1] if len(argv) > 1 else ""
    if cmd == "manifests" and len(argv) >= 5:
        c = json.load(open(argv[2]))
        print(json.dumps(manifests(c, argv[3], argv[4], "--as-writer" in argv[5:]), indent=1))
    elif cmd == "status":
        print(status(json.load(sys.stdin)))
    elif cmd == "checksum":
        docs = [json.loads(line) for line in sys.stdin.read().split("\0") if line.strip()]
        print(checksum(docs))
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
