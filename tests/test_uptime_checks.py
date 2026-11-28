"""Uptime checks from outside (deploy/aws/README.md, "Uptime checks"): a Route 53 health check of
the public /healthz through CloudFront with a CloudWatch alarm to email (terraform/staging/uptime.tf),
and a scheduled GitHub workflow (.github/workflows/uptime.yml). Terraform and the workflow are read
as text; /healthz itself is called."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from tests.test_threat_model_infra import _blocks

ROOT = Path(__file__).resolve().parents[1]
TF = ROOT / "deploy/aws/terraform/staging"


def test_route53_checks_healthz_over_https_through_cloudfront_with_a_string_match():
    text = (TF / "uptime.tf").read_text()
    hc = _blocks(text, "resource", "aws_route53_health_check")["public"]
    assert re.search(r'type\s*=\s*"HTTPS_STR_MATCH"', hc) and re.search(r'resource_path\s*=\s*"/healthz"', hc)
    assert re.search(r'port\s*=\s*443', hc) and re.search(r"enable_sni\s*=\s*true", hc)
    assert 'search_string     = "\\"status\\":\\"ok\\""' in hc
    assert "fqdn              = local.uptime_host" in hc
    # The CloudFront name (or your own once CloudFront serves it), never the load balancer.
    assert "aws_cloudfront_distribution.public[*].domain_name" in text and "lb_address" not in text
    assert "local.cf_on &&" in text


def test_the_alarm_emails_only_when_alert_email_is_set_and_checks_default_to_it():
    text = (TF / "uptime.tf").read_text()
    assert re.search(r'variable "alert_email" \{[^}]*default\s*=\s*""', text, re.S)
    assert re.search(r'variable "enable_uptime_checks" \{[^}]*default\s*=\s*null', text, re.S)
    assert 'var.enable_uptime_checks == null ? var.alert_email != "" : var.enable_uptime_checks' in text
    sub = _blocks(text, "resource", "aws_sns_topic_subscription")["alert_email"]
    assert "local.uptime_email ? 1 : 0" in sub and 'protocol  = "email"' in sub
    alarm = _blocks(text, "resource", "aws_cloudwatch_metric_alarm")["public_down"]
    for want in ('namespace           = "AWS/Route53"', 'metric_name         = "HealthCheckStatus"',
                 'treat_missing_data  = "breaching"', "alarm_actions       = aws_sns_topic.alerts[*].arn"):
        assert want in alarm, want
    # Route 53's metrics exist only in us-east-1: so do the alarm and its topic.
    for kind, name in (("aws_cloudwatch_metric_alarm", "public_down"), ("aws_sns_topic", "alerts"),
                       ("aws_route53_health_check", "public")):
        assert "provider = aws.us_east_1" in re.sub(r"\s+=", " =", _blocks(text, "resource", kind)[name])


def test_cloudfront_never_caches_healthz():
    cf = (TF / "cloudfront.tf").read_text()
    dist = _blocks(cf, "resource", "aws_cloudfront_distribution")["public"]
    default = dist[dist.index("default_cache_behavior"):dist.index("ordered_cache_behavior")]
    assert "data.aws_cloudfront_cache_policy.disabled.id" in default
    patterns = re.findall(r'path_pattern\s*=\s*"([^"]+)"', dist)
    assert patterns == ["/p/*", "/strata-static/*"]  # /healthz takes the default: CachingDisabled
    assert not any(re.fullmatch(p.replace("*", ".*"), "/healthz") for p in patterns)


def test_healthz_needs_no_sign_in_and_matches_the_search_string(client):
    r = client.get("/healthz")
    assert r.status_code == 200
    assert '"status":"ok"' in r.text  # what the Route 53 check and the workflow look for


def test_the_workflow_checks_every_15_minutes_only_with_staging_url_and_no_secrets():
    text = (ROOT / ".github/workflows/uptime.yml").read_text()
    wf = yaml.safe_load(text)
    on = wf[True] if True in wf else wf["on"]
    assert on["schedule"] == [{"cron": "*/15 * * * *"}] and "workflow_dispatch" in on
    assert wf["permissions"] == {"issues": "write"}
    job = wf["jobs"]["healthz"]
    assert job["if"] == "vars.STAGING_URL != ''"  # skipped cleanly when unset
    assert job["env"]["STAGING_URL"] == "${{ vars.STAGING_URL }}"
    assert "secrets." not in text
    script = job["steps"][0]["run"]
    assert "${{" not in script  # values reach the script through the environment only
    assert "gh issue create" in script and "gh issue edit" in script and "gh issue close" in script
    assert '"status":"ok"' in script and "https://*" in script
    assert all("uses" not in s for s in job["steps"])  # no actions at all, so nothing to pin
