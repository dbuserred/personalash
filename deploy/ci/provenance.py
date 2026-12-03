"""The SLSA v1 provenance predicate of an image built in this GitHub Actions run (deploy/ci/sign_image.sh
attests it with cosign; the admission policy strata-verify-images requires it, see
deploy/aws/policies/cluster-policies.yaml).

    python3 provenance.py > predicate.json

The build type is GitHub's own (https://actions.github.io/buildtypes/workflow/v1, what GitHub's
artifact attestations write), from the run's environment: which workflow, at which ref and commit,
in which repository, in which run. The image's digest is the statement's subject, which cosign adds.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import sys

BUILD_TYPE = "https://actions.github.io/buildtypes/workflow/v1"
NEEDED = ("GITHUB_SERVER_URL", "GITHUB_REPOSITORY", "GITHUB_REF", "GITHUB_SHA", "GITHUB_WORKFLOW_REF",
          "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT", "GITHUB_EVENT_NAME")


def predicate(env: dict[str, str], started: str | None = None) -> dict:
    missing = [k for k in NEEDED if not env.get(k)]
    if missing:
        raise SystemExit(f"not a GitHub Actions run (missing {', '.join(missing)})")
    server, repo = env["GITHUB_SERVER_URL"], env["GITHUB_REPOSITORY"]
    workflow_ref = env["GITHUB_WORKFLOW_REF"]           # owner/name/.github/workflows/x.yml@refs/heads/main
    path = workflow_ref.split("@", 1)[0][len(repo) + 1:] if workflow_ref.startswith(repo + "/") else workflow_ref
    return {
        "buildDefinition": {
            "buildType": BUILD_TYPE,
            "externalParameters": {"workflow": {"ref": env["GITHUB_REF"], "repository": f"{server}/{repo}",
                                                "path": path}},
            "internalParameters": {"github": {
                "event_name": env["GITHUB_EVENT_NAME"],
                "repository_id": env.get("GITHUB_REPOSITORY_ID", ""),
                "repository_owner_id": env.get("GITHUB_REPOSITORY_OWNER_ID", ""),
                "runner_environment": env.get("RUNNER_ENVIRONMENT", ""),
            }},
            "resolvedDependencies": [{"uri": f"git+{server}/{repo}@{env['GITHUB_REF']}",
                                      "digest": {"gitCommit": env["GITHUB_SHA"]}}],
        },
        "runDetails": {
            "builder": {"id": f"{server}/{workflow_ref}"},
            "metadata": {
                "invocationId": f"{server}/{repo}/actions/runs/{env['GITHUB_RUN_ID']}/attempts/{env['GITHUB_RUN_ATTEMPT']}",
                "startedOn": started or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            },
        },
    }


if __name__ == "__main__":
    json.dump(predicate(dict(os.environ)), sys.stdout, indent=1, sort_keys=True)
    print()
