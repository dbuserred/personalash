"""The tables passkeys, phone sign-in and SAML SSO keep in each project's own database (schema
`auth`, next to auth.users), set up by dataplane.bootstrap after its own SQL. Idempotent.

  * auth.users gains `phone` and `phone_confirmed_at`; `email` may be empty (a user who signed up
    with a phone number only).
  * auth.passkeys: end users' WebAuthn credentials (public keys and signature counters), and
    auth.webauthn_handles: each user's random WebAuthn user handle (never the user ID).
  * auth.webauthn_challenges: single-use, five-minute challenges.
  * auth.otp_codes, auth.sms_sends, auth.phone_attempts: SMS codes (HMAC-SHA-256 under a key derived
    from the master key, never in the clear), what was sent to whom from where (rate limits), and
    failed attempts per number (lockout).
  * auth.saml_requests, auth.saml_assertions, auth.saml_identities: AuthnRequest IDs in flight
    (InResponseTo, single-use), assertion IDs seen (replay cache), and which user a (provider,
    NameID) pair is.

None of these is readable by the read-only tools' role (TM-AI-3).
"""

SQL = r"""
SET ROLE "{owner}";
DO $do$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'auth.users'::pg_catalog.regclass
                 AND attname = 'phone' AND NOT attisdropped) THEN
    ALTER TABLE auth.users ADD COLUMN phone text UNIQUE, ADD COLUMN phone_confirmed_at timestamptz,
      ALTER COLUMN email DROP NOT NULL;
  END IF;
END $do$;
CREATE TABLE IF NOT EXISTS auth.webauthn_handles (
  user_id uuid PRIMARY KEY REFERENCES auth.users ON DELETE CASCADE,
  handle bytea UNIQUE NOT NULL
);
CREATE TABLE IF NOT EXISTS auth.passkeys (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  credential_id bytea UNIQUE NOT NULL,
  public_key bytea NOT NULL,
  sign_count bigint NOT NULL DEFAULT 0,
  aaguid text,
  transports jsonb NOT NULL DEFAULT '[]',
  backed_up boolean NOT NULL DEFAULT false,
  user_verified boolean NOT NULL DEFAULT false,
  friendly_name text,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS passkeys_user_id ON auth.passkeys (user_id);
CREATE TABLE IF NOT EXISTS auth.webauthn_challenges (
  challenge_hash text PRIMARY KEY,
  purpose text NOT NULL,
  user_id uuid REFERENCES auth.users ON DELETE CASCADE,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE TABLE IF NOT EXISTS auth.otp_codes (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  phone text NOT NULL,
  purpose text NOT NULL,
  user_id uuid REFERENCES auth.users ON DELETE CASCADE,
  code_hash text NOT NULL,
  attempts int NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE INDEX IF NOT EXISTS otp_codes_phone ON auth.otp_codes (phone, purpose, created_at);
CREATE TABLE IF NOT EXISTS auth.sms_sends (
  id bigserial PRIMARY KEY,
  phone text NOT NULL,
  ip text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS sms_sends_phone ON auth.sms_sends (phone, created_at);
CREATE INDEX IF NOT EXISTS sms_sends_ip ON auth.sms_sends (ip, created_at);
CREATE TABLE IF NOT EXISTS auth.phone_attempts (
  phone text PRIMARY KEY,
  failures int NOT NULL DEFAULT 0,
  first_failure_at timestamptz NOT NULL DEFAULT now(),
  locked_until timestamptz
);
CREATE TABLE IF NOT EXISTS auth.saml_requests (
  id text PRIMARY KEY,
  provider_id text NOT NULL,
  relay_hash text UNIQUE NOT NULL,
  redirect_to text,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  used_at timestamptz
);
CREATE TABLE IF NOT EXISTS auth.saml_assertions (
  provider_id text NOT NULL,
  assertion_id text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (provider_id, assertion_id)
);
CREATE TABLE IF NOT EXISTS auth.saml_identities (
  provider_id text NOT NULL,
  name_id text NOT NULL,
  user_id uuid NOT NULL REFERENCES auth.users ON DELETE CASCADE,
  email text,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_sign_in_at timestamptz,
  PRIMARY KEY (provider_id, name_id)
);
CREATE INDEX IF NOT EXISTS saml_identities_user_id ON auth.saml_identities (user_id);
REVOKE ALL ON auth.webauthn_handles, auth.passkeys, auth.webauthn_challenges, auth.otp_codes, auth.sms_sends,
  auth.phone_attempts, auth.saml_requests, auth.saml_assertions, auth.saml_identities FROM "{ro}";
REVOKE ALL ON auth.sms_sends_id_seq FROM "{ro}";
GRANT SELECT (phone, phone_confirmed_at) ON auth.users TO "{ro}";
RESET ROLE;
"""

# Claims only the platform sets (TM-DATAPLANE-11). auth.jwt(), auth.uid(), auth.role(), auth.aal() and
# every policy read `request.jwt.claims`, a setting anyone may change with set_config(): an end user's
# SQL (the OAuth server's MCP execute_sql, a function it reaches) could put another user's `sub`
# there, or set_config('role', ...) back to the owner the endpoint login belongs to. So set_config is
# not PUBLIC's in a project database: the owner has it (the SQL editor, service_role, the read-write
# endpoint logins and restores, which are its members), and so does every login that may connect
# here (read-only endpoints, Pipelines' and dbt's logins: pg_dump and drivers call it); anon,
# authenticated (and the custom roles it inherits), the read-only tools' role and the isolated logins
# other people's SQL runs through (`<owner>_readonly_login`, `<owner>_authenticated_login`:
# dataplane.ProjectDB.connect_isolated, TM-DATAPLANE-13) don't. The platform
# sets the claims and the role settings before SET LOCAL ROLE, as the owner. Run as the superuser
# (the function is the bootstrap superuser's) on every bootstrap, so existing projects get it;
# nothing is changed when it is already so. A SET statement isn't a function call: the paths that
# run an end user's own SQL take one statement that can't be SET or DO (oauth_server/mcp.py).
CLAIMS_SQL = r"""
DO $do$ DECLARE r name;
BEGIN
  IF pg_catalog.has_function_privilege('public', 'pg_catalog.set_config(text, text, boolean)', 'EXECUTE') THEN
    REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM PUBLIC;
  END IF;
  FOR r IN SELECT a.rolname FROM pg_catalog.pg_roles a
            WHERE (a.rolname = '{owner}' OR (a.rolcanlogin AND NOT a.rolsuper
                   AND pg_catalog.has_database_privilege(a.oid, pg_catalog.current_database(), 'CONNECT')))
              AND a.rolname NOT IN ('{anon}', '{authn}', '{ro}', '{ro_login}', '{authn_login}')
              AND NOT pg_catalog.has_function_privilege(a.oid, 'pg_catalog.set_config(text, text, boolean)', 'EXECUTE')
  LOOP
    EXECUTE pg_catalog.format('GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO %I', r);
  END LOOP;
  FOR r IN SELECT a.rolname FROM pg_catalog.pg_roles a
            WHERE a.rolname IN ('{anon}', '{authn}', '{ro}', '{ro_login}', '{authn_login}')
              AND pg_catalog.has_function_privilege(a.oid, 'pg_catalog.set_config(text, text, boolean)', 'EXECUTE')
  LOOP
    EXECUTE pg_catalog.format('REVOKE EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) FROM %I', r);
  END LOOP;
END $do$;
"""

# For a login made after the project was set up (a read-only endpoint, a Pipelines or dbt login),
# which reaches its database with the rights CLAIMS_SQL gives such logins. Harmless where PUBLIC
# still has it (a database Strata never set up).
GRANT_SET_CONFIG = 'GRANT EXECUTE ON FUNCTION pg_catalog.set_config(text, text, boolean) TO "{role}"'
