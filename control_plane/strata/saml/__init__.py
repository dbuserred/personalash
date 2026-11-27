"""SAML 2.0 enterprise SSO for a project's end users (Supabase's "Enterprise SSO"): core.py parses
metadata, builds AuthnRequests and validates responses; routes.py is the API (SP metadata, the ACS,
SP-initiated sign-in, and the console's identity providers and domains)."""
