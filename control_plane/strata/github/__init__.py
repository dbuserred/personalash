"""Strata's GitHub integration, like Supabase's: sign in with GitHub, and connect a project to a
repository through the platform's GitHub App, so that

  * a push to the production branch applies `<dir>/migrations/*.sql` to the project's main
    database, each file once, in filename order, each in its own transaction, as the project's
    owner role (the SQL editor's path, never a superuser), recorded in the project's
    `strata.schema_migrations` (version, SHA-256, commit, when);
  * each pull request gets a preview branch `pr-<number>` made from main, with the PR's migrations
    and `<dir>/seed.sql` applied, one PR comment kept up to date and a check run; closing the PR
    deletes the branch.

  client.py   the App's JWT (RS256), installation tokens (minted per call, least permissions,
              cached in memory until shortly before they expire), the OAuth web flow, the API calls
  routes.py   /strata/v1/github/*: sign-in, connecting a project, its settings, and the webhook
  sync.py     the work a webhook asks for, as a durable operation (strata.github.sync)

Webhooks are verified (X-Hub-Signature-256, constant time) before anything is parsed, deduplicated
by X-GitHub-Delivery and only trigger work: what is done is decided from GitHub's API at the time
(the pull request's current state and head, the branch's current head), never from the payload, so
a replayed or stale delivery can't roll anything back. See TM-GITHUB-* in docs/threat-model.md.
"""
