"""Sign-in providers for a Strata project's end users, like Supabase's: Google, Apple, Microsoft,
GitHub and fifteen more, custom OAuth 2.0 / OpenID Connect providers, email magic links and
one-time codes; and "Continue with Google" for Strata's own console.

  providers.py  the built-in providers (endpoints, scopes, PKCE, how to read a verified email and a
                stable subject), custom providers, and turning a provider's answer into a profile
  jose.py       ID-token validation (JWKS fetched through outbound and cached; RS256/ES256 only;
                iss, aud/azp, exp, iat, nonce), OIDC discovery, and Apple's ES256 client secret
  config.py     /strata/v1/projects/{id}/auth/providers: the console's "Sign-in providers"
                (client secrets are write-only, in the vault)
  flow.py       /p/{ref}/auth/v1/authorize and /callback, the app's PKCE code exchange
                (grant_type=pkce), find-or-create the user and their identity
  otp.py        /p/{ref}/auth/v1/otp and the magic-link / 6-digit-code side of /verify
  console.py    /strata/v1/google/*: Google sign-in for Strata accounts (MFA still applies)

The flow, end to end:

  app  ── GET /auth/v1/authorize?provider=google&redirect_to=…&code_challenge=…  ──►  Strata
  Strata ── 302 to the provider, with state (single use, 10 minutes, bound to the project, the
            provider and redirect_to), a PKCE challenge of its own and a nonce ──►  provider
  provider ── back to /auth/v1/callback with code and state ──►  Strata
  Strata  exchanges the code (with its PKCE verifier and the client secret), validates the ID token
          or reads userinfo, finds or creates the user, and redirects to redirect_to?code=…
  app  ── POST /auth/v1/token?grant_type=pkce {auth_code, code_verifier} ──►  a session

Linking rules (TM-OAUTH-4): a provider identity already linked signs in its user. Otherwise a
provider-verified email links to the user with that email if that user's email is confirmed; a
user still waiting for confirmation is claimed (confirmed, its password and pending links voided,
as for GitHub console sign-in, TM-GITHUB-8), so a squatter's pending sign-up can't keep the owner
out or keep a password on the account. An email the provider doesn't vouch for never links to an
existing user (`email_exists`) and, with "Confirm email" on, never creates one
(`provider_email_not_verified`). See TM-OAUTH-* in docs/threat-model.md.
"""
