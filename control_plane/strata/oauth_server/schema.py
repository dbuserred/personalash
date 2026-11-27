"""The OAuth server's tables in each project's database, and its SQL helpers for policies.

Per-user state lives with the users (in the project's `auth` schema, like refresh tokens), so a
project's backup, restore and branches carry it: authorization requests in flight (and the codes
they end in), remembered consents, the sessions (grants) tokens were issued under, and rotating
refresh tokens. None of them is readable by `anon` or `authenticated` (the schema grants them
nothing); the read-only tools' role sees only consents' and sessions' non-secret columns.

Helpers, hardened like auth.uid() and auth.aal() (SECURITY INVOKER, search_path pinned, every name
qualified), for row-level security policies:
  auth.client_id()          the OAuth client the request's token was issued to (NULL for the
                            user's own session and for API keys)
  auth.has_scope('x')       whether the token's `scope` claim holds x
  auth.jwt() ->> 'scope'    the raw space-separated scopes (auth.jwt() already exists)
"""
from __future__ import annotations

SCHEMA_SQL = r"""
SET ROLE "{owner}";
CREATE TABLE IF NOT EXISTS auth.oauth_authorizations (
  id_hash text PRIMARY KEY,
  client_id text NOT NULL,
  redirect_uri text NOT NULL,
  redirect_given boolean NOT NULL DEFAULT true,
  scopes text[] NOT NULL DEFAULT '{{}}',
  state text NOT NULL,
  code_challenge text NOT NULL,
  resource text,
  nonce text,
  binding_hash text,
  user_id uuid REFERENCES auth.users ON DELETE CASCADE,
  aal text,
  amr jsonb,
  auth_time timestamptz,
  status text NOT NULL DEFAULT 'pending',
  form_hash text,
  signin_verifier text,
  mfa_user_id uuid,
  code_hash text UNIQUE,
  code_expires_at timestamptz,
  code_used_at timestamptz,
  session_id uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS oauth_authorizations_expires ON auth.oauth_authorizations (expires_at);
CREATE TABLE IF NOT EXISTS auth.oauth_consents (
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  client_id text NOT NULL,
  scopes text[] NOT NULL DEFAULT '{{}}',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, client_id)
);
CREATE INDEX IF NOT EXISTS oauth_consents_client ON auth.oauth_consents (client_id);
CREATE TABLE IF NOT EXISTS auth.oauth_sessions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  client_id text NOT NULL,
  scopes text[] NOT NULL DEFAULT '{{}}',
  resource text,
  aal text,
  amr jsonb,
  auth_time timestamptz,
  nonce text,
  generation int,
  created_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  revoked_reason text
);
CREATE INDEX IF NOT EXISTS oauth_sessions_user_client ON auth.oauth_sessions (user_id, client_id);
CREATE INDEX IF NOT EXISTS oauth_sessions_client ON auth.oauth_sessions (client_id);
CREATE TABLE IF NOT EXISTS auth.oauth_refresh_tokens (
  token_hash text PRIMARY KEY,
  session_id uuid NOT NULL REFERENCES auth.oauth_sessions ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE INDEX IF NOT EXISTS oauth_refresh_tokens_session ON auth.oauth_refresh_tokens (session_id);

CREATE OR REPLACE FUNCTION auth.client_id() RETURNS text LANGUAGE sql STABLE SECURITY INVOKER
  SET search_path = pg_catalog, pg_temp AS
  $f$ SELECT NULLIF(auth.jwt() OPERATOR(pg_catalog.->>) 'client_id', '') $f$;
CREATE OR REPLACE FUNCTION auth.has_scope(wanted text) RETURNS boolean LANGUAGE sql STABLE SECURITY INVOKER
  SET search_path = pg_catalog, pg_temp AS
  $f$ SELECT wanted OPERATOR(pg_catalog.=) ANY (pg_catalog.string_to_array(
        COALESCE(auth.jwt() OPERATOR(pg_catalog.->>) 'scope', ''), ' ')) $f$;
GRANT EXECUTE ON FUNCTION auth.client_id(), auth.has_scope(text) TO "{anon}", "{authn}";

REVOKE ALL ON auth.oauth_authorizations, auth.oauth_consents, auth.oauth_sessions, auth.oauth_refresh_tokens
  FROM "{ro}";
GRANT SELECT (user_id, client_id, scopes, created_at, updated_at) ON auth.oauth_consents TO "{ro}";
GRANT SELECT (id, user_id, client_id, scopes, resource, created_at, revoked_at, revoked_reason)
  ON auth.oauth_sessions TO "{ro}";
RESET ROLE;
"""


def bootstrap(backend, database: str, owner: str) -> None:
    backend._run(SCHEMA_SQL.format(owner=owner, anon=f"{owner}_anon", authn=f"{owner}_authenticated",
                                   ro=f"{owner}_readonly"), dbname=database)
