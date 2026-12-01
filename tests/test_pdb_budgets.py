"""Every deployed layering of the chart's values leaves its disruption budgets room for a drain.

A PodDisruptionBudget with minAvailable >= replicas allows no voluntary disruption at all: a node
drain (an AWS node upgrade, a node-group change) then blocks until someone relaxes it by hand. The
staging standby did this (api 2 of 2, controller 1 of 1) and stalled a node-group change.
"""
import pathlib

import pytest
import yaml

ROOT = pathlib.Path(__file__).resolve().parents[1]
CHART = ROOT / "deploy/helm/control-plane"
AWS = ROOT / "deploy/aws"

# The layerings deploy.sh and the CI jobs install (deploy.sh: values-staging, then the standby or
# rehearsal file on top).
LAYERINGS = {
    "chart default": [],
    "chart standby": [CHART / "values-standby.yaml"],
    "chart kind": [CHART / "values-kind.yaml"],
    "staging writer": [AWS / "values-staging.yaml"],
    "staging standby": [AWS / "values-staging.yaml", AWS / "values-staging-standby.yaml"],
    "rehearsal": [AWS / "values-staging.yaml", AWS / "values-rehearsal.yaml"],
}


def _merge(base, over):
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = _merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def _values(files):
    vals = yaml.safe_load((CHART / "values.yaml").read_text())
    for f in files:
        vals = _merge(vals, yaml.safe_load(f.read_text()))
    return vals


@pytest.mark.parametrize("name", sorted(LAYERINGS))
@pytest.mark.parametrize("component", ["api", "controller"])
def test_disruption_budget_allows_a_drain(name, component):
    files = LAYERINGS[name]
    for f in files:
        assert f.exists(), f
    c = _values(files)[component]
    if (c.get("autoscaling") or {}).get("enabled"):
        replicas = c["autoscaling"]["minReplicas"]
    else:
        replicas = c["replicas"]
    assert c["pdb"]["minAvailable"] < replicas, (
        f"{name}: {component} keeps {c['pdb']['minAvailable']} of {replicas} pods, so no node drain can proceed")
