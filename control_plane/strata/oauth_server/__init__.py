"""A Strata project as an OAuth 2.1 authorization server, like Supabase's "OAuth 2.1 Server": third-party
apps and MCP clients ask the project's end users to sign in and consent, and get tokens that work
against the project's REST API and MCP server with row-level security, exactly like a user's own.

  common.py     the server's settings, its URLs (issuer, resources), scopes
  keys.py       per-project ES256 signing keys (private key in the vault), JWKS, rotation; signing
                and verifying the JWTs the server issues
  schema.py     the project database's tables (auth.oauth_*) and SQL helpers (auth.client_id(),
                auth.has_scope()), installed by dataplane.bootstrap
  verify.py     accepting the server's access tokens at /rest, /storage and /mcp (iss, aud, kid,
                the grant still live), next to the project's HS256 user sessions
  authorize.py  GET /auth/v1/oauth/authorize, the hosted sign-in and consent pages, and the API an
                app's own consent page uses (/auth/v1/oauth/authorizations/{id})
  endpoints.py  /auth/v1/oauth/token, /revoke (RFC 7009), /introspect (RFC 7662), /userinfo (OIDC),
                /register (RFC 7591), /grants (a user's own consents)
  metadata.py   RFC 8414 / OIDC discovery, JWKS, RFC 9728 protected-resource metadata
  console.py    /strata/v1/projects/{id}/oauth/*: the console's "OAuth apps", settings, grants, keys
  cors.py       CORS for /p/<project>/... (not /pg): exact origins, no credentials, preflight
  mcp.py        the project MCP server for end users' OAuth tokens (read-only, through RLS)

The flow, end to end (authorization code + PKCE S256, the only flow):

  client ── GET /p/<ref>/auth/v1/oauth/authorize?response_type=code&client_id&redirect_uri&state
            &code_challenge&code_challenge_method=S256&scope[&resource][&nonce] ──►  Strata
  Strata  checks the client and the exact redirect URI (an error here is a page, never a redirect),
          then the rest (errors go back to the redirect URI with state and iss); the browser signs in
          (Strata's hosted page: password, magic link, sign-in providers; or the app's own page) and
          sees the consent screen (or a remembered consent covers the scopes)
  Strata ── 303 redirect_uri?code&state&iss ──►  client     (the code: single use, 60 s)
  client ── POST /auth/v1/oauth/token grant_type=authorization_code&code&code_verifier ──► tokens
            (an ES256 access token: sub, role=authenticated, aud, scope, client_id, aal, amr; a
            rotating refresh token; an ID token with `openid`)

See TM-OAUTHSRV-* in docs/threat-model.md, and "Let other apps sign in with your project" in
docs/strata.md.
"""
