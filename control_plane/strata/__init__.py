"""Strata: a developer product (sign up, organizations, projects with Postgres, a REST API, auth and
storage) built as a customer of the multi-tenant control plane.

  * accounts.py: people (email + password, confirmed by an emailed link), their sessions, and
    the organizations they belong to. An organization is a control-plane tenant; creating one is
    the control plane's own sign-up (TEN-04), and the console then works through /v1 with a
    short-lived token for that tenant.
  * team.py: an organization's members, their roles (owner, administrator, developer,
    read-only) and invitations by email (the console's Team page).
  * mfa.py and qr.py: TOTP codes and recovery codes (standard library only), and the QR code
    (SVG) an authenticator app scans; accounts.py uses them for two-factor sign-in.
  * endusers.py: a project's end users' confirmation emails, redirect allow-list and TOTP
    factors (`aal` in tokens, `auth.aal()` in policies).
  * passkeys.py, account_passkeys.py and webauthn_core.py: passkeys (WebAuthn) for end users and
    console accounts; phone.py and sms.py: phone sign-in with SMS codes; saml/: SAML 2.0
    enterprise SSO; authmethods.py: a project's settings for them; auth_schema.py: their tables in
    each project's database.
  * dataplane.py: each project's backend, on the project's own Postgres (the Mercury engine):
    API keys, a REST API generated from its tables, end-user auth, file storage and SQL.
  * teradata/ and ec.py: Elastic Compute as the project's Teradata Database system (attach, check,
    query; the teradata_* MCP tools and the vendored syntax library from tdsql-mcp).
  * github/: sign in with GitHub, and a project's repository through the platform's GitHub App
    (migrations on push, a preview branch per pull request).
  * dbt/: Transformations: dbt projects (the repository's dbt/ folder, an upload, a starter) run in
    a sandbox against the project's database as `<owner>_dbt`, jobs and schedules, lineage, and
    dbt Cloud as an alternative (docs/dbt.md).
  * iam/: Organization, Access: AWS IAM-style policies, guardrails, IAM trust bindings and the
    policy simulator (the engine and enforcement are in control_plane/iam), and the AWS card's
    guardrails on what Strata does in a customer's account.
  * static/: the website and the dashboard, served at / and /dashboard.
"""
