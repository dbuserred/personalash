"""Strata's Vercel integration, like Supabase's: an organization owner installs the platform's
Vercel integration on their Vercel teams, then links Strata projects to Vercel projects (several
Vercel projects to one Strata project if they like), and Strata keeps their environment variables
up to date: the project's URL and anon key (Strata's names, Supabase's, or both), and, only if the
owner opts in, the service_role key and the database URL (sensitive, production and preview only,
never NEXT_PUBLIC_).

  client.py   Vercel's REST API: the code exchange, teams, projects, environment variables, and
              uninstalling; https://api.vercel.com only, through control_plane/outbound.py
  routes.py   /strata/v1/vercel/* and the org and project endpoints, and the webhook
  sync.py     the durable operations that write and remove the variables (strata.vercel.sync,
              strata.vercel.unlink), the rotation hook and the controller's drift pass

The installation's access token is stored write-only in the secret store. The webhook is checked
(x-vercel-signature, HMAC-SHA1 with the client secret, constant time) before it is parsed. What
Vercel documents, and what is assumed: docs/vercel.md. Threats: TM-VERCEL-* in docs/threat-model.md.
"""
