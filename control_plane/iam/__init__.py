"""AWS IAM for Strata, at the platform level.

  policy.py      the IAM policy language: JSON with positions, strict validation (like IAM Access
                 Analyzer), AWS's evaluation logic (default deny, explicit deny wins, guardrails,
                 boundaries, session-style caps), condition operators and policy variables. Pure.
  catalog.py     the strata: action catalog (every permission check -> one IAM action), resource
                 ARNs, condition keys; docs/iam-actions.md is generated from it.
  managed.py     the built-in roles as managed policies (StrataOwnerAccess, ...).
  enforce.py     the enforcement point authz, the MCP server, the assistant, the terminal and the
                 OAuth server call; the policy simulator.
  federation.py  signing in with an AWS IAM identity: a signed sts:GetCallerIdentity request,
                 replayed to AWS STS only, bound to a single-use nonce.
  routes.py      /v1/iam/nonce, /v1/iam/login, /v1/iam/actions.

The console and its API are in strata/iam. See "AWS IAM" in docs/strata.md and TM-IAM-* in
docs/threat-model.md.
"""
