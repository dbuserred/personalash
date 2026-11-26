"""Strata: a developer product (sign up, organizations, projects with Postgres, a REST API, auth and
storage) built as a customer of the multi-tenant control plane.

  * accounts.py: people (email + password, confirmed by an emailed link), their sessions, and
    the organizations they belong to. An organization is a control-plane tenant; creating one is
    the control plane's own sign-up (TEN-04), and the console then works through /v1 with a
    short-lived token for that tenant.
  * mfa.py and qr.py: TOTP codes and recovery codes (standard library only), and the QR code
    (SVG) an authenticator app scans; accounts.py uses them for two-factor sign-in.
  * endusers.py: a project's end users' confirmation emails, redirect allow-list and TOTP
    factors (`aal` in tokens, `auth.aal()` in policies).
  * dataplane.py: each project's backend, on the project's own Postgres (the Mercury engine):
    API keys, a REST API generated from its tables, end-user auth, file storage and SQL.
  * teradata/ and ec.py: Elastic Compute as the project's Teradata Vantage system (attach, check,
    query; the teradata_* MCP tools and the vendored syntax library from tdsql-mcp).
  * github/: sign in with GitHub, and a project's repository through the platform's GitHub App
    (migrations on push, a preview branch per pull request).
  * static/: the website and the dashboard, served at / and /dashboard.
"""
