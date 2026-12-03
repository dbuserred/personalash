# Security scanning in CI

Every pull request runs five kinds of security scanner, each in its own job (or step) in parallel
with the tests. Each one fails the pull request on a new high or critical finding. A finding that is
accepted is suppressed where it is, with the reason written next to it. Where the tool supports it,
the suppression also has an expiry date. `tests/test_ci_security_scanners.py` checks all of this
offline: the jobs exist, every tool is pinned, the permissions are read-only, and every suppression
has a reason.

| What | Tool (pinned) | Where it runs | Fails on |
|---|---|---|---|
| Static analysis (SAST) of Python, the dashboard's JavaScript, HTML templates, secrets in code, these workflows | Semgrep 1.185.0 (image by digest), with the `category: security` rules from [semgrep-rules](https://github.com/semgrep/semgrep-rules) pinned by commit | `test.yml`, job `sast` | a finding with severity `ERROR` (Semgrep's "high") |
| Secrets in the repository | gitleaks 8.30.1 (image by digest) | `test.yml`, job `secrets` (the pull request's commits); `security.yml` (all of main's history, after every merge, weekly and by hand) | any finding |
| Known vulnerabilities in the image's OS and Python packages | Trivy 0.76.2 (image by digest) | `test.yml`, job `security`, on the image CI builds | a `HIGH` or `CRITICAL` that has a fix |
| Known vulnerabilities in dependencies | pip-audit 2.10.1 (Python, as before); OSV-Scanner 2.7.1 (image by digest) on the image's installed Python packages and `terraform-provider-cp/go.mod` | `test.yml`, job `security` | any known vulnerability |
| SBOM | Trivy, CycloneDX | `test.yml`, job `security`: the `sbom-control-plane` artifact | (nothing) |
| Infrastructure as code: Terraform and the Dockerfile | Trivy config (its built-in checks) | `test.yml`, job `iac` | `HIGH` or `CRITICAL` |
| Kubernetes: the manifests in `deploy/aws/k8s`, `deploy/ci` and `deploy/monitoring/k8s`, and the Helm chart rendered with each values file | kube-linter 0.8.3 (image by digest), the security checks in `.kube-linter.yaml` | `test.yml`, job `iac` | any finding |

The scanners run on every pull request, including the light ones (docs, alert rules, Terraform):
they take a few minutes and run next to the tests, so the run doesn't get longer. Semgrep, gitleaks,
Trivy config and kube-linter run with no network (`--network none`), using only the rules and checks
built into their pinned version. The jobs hold no secrets: each one may only read the repository
(`permissions: contents: read`). The checkouts don't keep the token (`persist-credentials: false`).

Why these tools and not others:

- **CodeQL** isn't used. This is a private repository, and uploading code scanning results needs
  GitHub Advanced Security. The results are kept as artifacts instead (`semgrep-results`, as JSON
  and SARIF).
- **Checkov** isn't used for the Terraform. Without a Prisma Cloud API key (a new secret), Checkov
  gives its findings no severity, so it can't fail on high and critical only. Trivy's Terraform
  checks have severities. Trivy runs with `--tf-exclude-downloaded-modules` and no network: it checks
  this repository's resources, not the public modules' code.
- **Semgrep's registry rule packs** (`p/python` and so on) change without notice. The same
  security rules come from a pinned commit of the rules repository instead, so a scan's result only
  changes when the code or the pin does. The pinned rules are those with `category: security` for
  Python, JavaScript, HTML, generic secrets and GitHub Actions; `deploy/ci/security_scan.py` picks
  them. Their licence (the Semgrep Rules License) allows this internal use. Each rule gets 30
  seconds per file, and a file is never skipped after timeouts (`--timeout 30
  --timeout-threshold 0`). With Semgrep's defaults (5 seconds, and a file skipped after three
  timeouts), the dashboard's large `app.js` went partly unscanned.

## Reading the results

- **Semgrep** (job `sast`, step "Semgrep"): the log lists every finding as
  `SEVERITY path:line rule-id`, then `N finding(s), M blocking`. Only `ERROR` blocks. `WARNING`s
  and `INFO`s are worth reading but don't block. The full results, with each rule's message and
  link, are in the `semgrep-results` artifact (open `semgrep.sarif` in any SARIF viewer, or read
  `semgrep.json`).
- **gitleaks** (job `secrets`): each finding gives the rule, the file, the line and the commit,
  with the secret itself redacted. The job also fails if gitleaks scanned no commits: without
  that check, a checkout git refuses to read would pass as "no leaks found".
- **Trivy, our image** (job `security`): a table per target (the Debian packages, the Python
  packages) with the CVE, the installed version and the fixed version. Rebuilding picks up Debian's
  fixes, because the Dockerfile applies security updates on every build. For a Python package, raise
  its version in `pyproject.toml`.
- **OSV-Scanner** (job `security`): a table of vulnerable packages with the fixed version and the
  file they came from (`requirements.txt` is the image's own package list).
- **Trivy config** (job `iac`): per file, each misconfiguration with its ID (`AWS-0132`,
  `DS-0002`), severity and line.
- **kube-linter** (job `iac`): `file: (object: ...) message (check: name, remediation: ...)`. The
  file names are the rendered copies: `deploy-aws-k8s-tour-job.yaml` is
  `deploy/aws/k8s/tour-job.yaml` with its `__PLACEHOLDERS__` filled in the way deploy.sh fills
  them, and `chart/values-kind.yaml` is the chart rendered with that values file.

To run a scanner locally, use the commands in the job. Run them with the same pinned image, from
the repository root.

## Fixing or suppressing a finding

Fix it if you can. Otherwise, suppress that one finding where it is, with the reason. Never turn a
rule or check off for the whole repository to get past one finding.

| Tool | Suppress one finding | Expires |
|---|---|---|
| Semgrep | a comment on the line before the finding (or at the end of its first line): `# nosemgrep: <rule-id> -- <why>` (`//` in JavaScript). Use the rule's short id, as the log prints it, not the dotted registry id. | no: re-review when you touch the code |
| gitleaks | an allowlist under that rule in `.gitleaks.toml`: the exact value (`^...$`) AND the file it is in, with a `description` of why it isn't a real credential. Never use a global `[[allowlists]]`: its paths skip whole files. **A real secret is never allowlisted: revoke it first, then remove it from the history.** | no: fake values stay fake |
| Trivy (image and config) | an entry in `.trivyignore.yaml`, with the ID, the `paths` it applies to (for a misconfiguration), a `statement` saying why, and `expired_at` | yes: Trivy stops ignoring it on `expired_at` |
| OSV-Scanner | an `[[IgnoredVulns]]` entry in `osv-scanner.toml`: `id`, `reason`, `ignoreUntil` | yes: on `ignoreUntil` |
| kube-linter | an annotation on the object: `ignore-check.kube-linter.io/<check>: "<why>"` | no: re-review when you touch the manifest |
| pip-audit | none: fix it (`pyproject.toml`) | |

### Baselines expire

Some findings are real but can't be fixed now, for example a vulnerability whose fix needs a major
upgrade. They go in `.trivyignore.yaml` or `osv-scanner.toml`, with an expiry date at most six
months out. The test refuses one more than a year out. On that date the scanner stops ignoring the
finding, and pull requests fail again until someone fixes it or reviews it and moves the date, with
an updated statement. Nothing else expires silently: Semgrep, gitleaks and kube-linter suppressions
sit next to the code they cover, so they are seen whenever that code changes.

Current baseline: one entry. Trivy's `AWS-0132` on `deploy/aws/terraform/bootstrap/main.tf`: the
Terraform state bucket uses the AWS-managed KMS key, not a customer-managed one. Changing that is a
coordinated bootstrap apply. It expires 2027-06-01.

### Unfixed vulnerabilities in the image

The image scan fails only on vulnerabilities that have a fix (`--ignore-unfixed`). Debian lists
many CVEs as "no fix yet" or "won't fix". Nothing in this repository can act on those, and
blocking on them would fail unrelated pull requests whenever Debian publishes one. Each build
applies Debian's security updates, so a fix is picked up as soon as Debian ships it. From then on,
the scan fails until the image is rebuilt with the fix, which every pull request's CI does.

## Updating the scanners

Renovate (`renovate.json`) keeps every pin current, after the repository's two-week waiting
period:

- the scanner images, by tag and digest;
- the actions, by commit;
- `pip-audit`;
- the semgrep-rules commit. Renovate may hold this one, because a branch head has no release
  date. If it does, move `SEMGREP_RULES_REF` by hand to a commit at least two weeks old.

A new version can bring new rules, so its pull request may fail on findings in code that hasn't
changed. Fix or suppress those findings in that pull request, as above.
