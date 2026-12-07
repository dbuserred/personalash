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

## Signing and admission

Scanning finds what is wrong with an image before it ships. Signing and the admission policies
make sure that what runs in staging is that image. They also make sure every other image is the
exact one that was reviewed, running with no more privilege than it needs.

| What | Tool (pinned) | Where it runs | Fails on |
|---|---|---|---|
| Signing our image, with its SLSA provenance and SBOM | cosign 3.1.4 (`sigstore/cosign-installer` by commit), `deploy/ci/sign_image.sh` | `staging.yml`, job `image` (keyless); `test.yml`, job `staging-rehearsal` (a key made for the run) | a signature or attestation that can't be made or checked |
| Admission policies | Kyverno 1.19.2 (chart 3.9.2 by SHA-256, images by digest), `deploy/aws/policies/` | every `deploy.sh` deploy; the CI rehearsal in Enforce | rehearsal: any violation (`deploy.sh policies report rehearsal --strict`) and the self-test |

### How staging signs

After the `image` job pushes `cp-staging/control-plane:<commit>`, it makes a CycloneDX SBOM of the
image with Trivy. Then it runs `deploy.sh sign --image <tag>@<digest>`, which runs
`deploy/ci/sign_image.sh` once for each region's ECR (ECR replicates the image to the recovery
region, so it is signed there as well).

- **Only what this run pushed.** The digest is the one `docker push` printed, and the tag in ECR
  must name it. `deploy.sh sign` refuses a region whose tag names another digest (pushed there
  first by someone else) and a bare tag. If the commit's tag already exists (a re-run), the job uses
  it only if this workflow signed it, with provenance naming the same commit; anything else stops
  the run: check who pushed it, delete the tag, run again.
- **Only the signing job could sign.** The workflow grants `contents: read`; each job that assumes
  the deploy role asks for `id-token: write` itself (`image`, `primary`, `recovery`, `report`), and
  only `image` runs cosign. Every job runs code from main and holds the deploy role anyway.
- **The base image by digest.** The Dockerfile's `FROM` lines name the multi-arch index digest
  (with the tag, for reading); Renovate moves it two weeks after a push.

- **Keyless.** cosign trades the job's GitHub OIDC token (`id-token: write`) for a Fulcio
  certificate that lasts ten minutes. The certificate names the workflow:
  `https://github.com/<owner>/<name>/.github/workflows/staging.yml@refs/heads/main`. No key is
  stored anywhere, and there is nothing to rotate or leak. Each signature is logged in Rekor, the
  public transparency log. A signing key in KMS was not used because it would need new Terraform
  and an IAM grant.
- **What is attached**, by digest, never by tag, as Sigstore bundles (OCI 1.1 referrers, so the
  immutable tags are no obstacle):
  - the signature;
  - a **SLSA v1 provenance** attestation (`deploy/ci/provenance.py`). It records GitHub's
    workflow build type, the repository, the workflow, the ref, the commit and the run;
  - the **SBOM** (CycloneDX). It is attached only up to 5 MB, because Kyverno reads at most
    10 MB per bundle. Either way it is kept as the `sbom-control-plane-<tag>` artifact.
- **Re-runs add nothing.** An image whose signature and provenance already verify is left alone.
  Kyverno reads at most 50 referrers per image.
- **What becomes public.** Rekor is public. Each entry shows the repository's name, the workflow's
  path, the commit SHA and the run's ID, though no code. This is accepted for staging (TM-INFRA-13).

To check an image by hand:

```sh
id="https://github.com/<owner>/<name>/.github/workflows/staging.yml@refs/heads/main"
img=<account>.dkr.ecr.us-east-1.amazonaws.com/cp-staging/control-plane@sha256:<digest>
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate-identity "$id" "$img"
cosign verify-attestation --type slsaprovenance1 --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "$id" "$img" | jq -r .payload | base64 -d | jq .predicate.buildDefinition
```

### Why the rehearsal uses a key of its own

The kind rehearsal (`test.yml`, `staging-rehearsal`) pushes the image it built to a local registry
(`kind-registry.localhost:5000`, plain HTTP). `deploy/ci/kind_publish.sh` signs it there with a cosign key
pair made for that run in `$RUNNER_TEMP`. The pair is never stored, and nothing is sent to Fulcio
or Rekor. The cluster's policy trusts only that run's public key. The rehearsal does not sign
keyless for three reasons:

- a pull request from a fork gets no OIDC token;
- every pull request's build would be published in the public Rekor log;
- the certificate would name `test.yml`, which staging's policy must never trust.

The same policy checks still run, in Enforce: a valid signature and SLSA provenance on our image,
and digests on everything else. An unsigned copy (`control-plane-unsigned`) is pushed too, and
`deploy.sh policies selftest rehearsal` checks that Enforce refuses it. Without a key, on a laptop
with `kind load`, the signature policy is left out and the other policies stay.

### The admission policies

`deploy/aws/policies/strata-policies.yaml` is the source, in Audit mode: Kyverno's `policies.kyverno.io`
kinds, an ImageValidatingPolicy and one ValidatingPolicy per check (named `<policy>-<check>` below,
e.g. `strata-pod-security-seccomp`), each a CEL expression. `deploy/aws/policies.py` renders it for a
mode and an environment. The policies apply to pods in `cp`, `cp-*`,
`cnpg-system` and `external-secrets` (the operator whose IAM role reads `cp-secrets`). In
`kube-system` they apply only to pods labelled `policies.strata/managed: "true"` (our own
installers), and only in the background scan: Kyverno's webhooks never see `kube-system`, but the
policies' `matchConditions` name it, as Kyverno applies them to the scan too. They check by rule,
not against a list of today's pods:

| Policy / check | Requires | Exception? |
|---|---|---|
| `strata-verify-images` / `verify-control-plane-image` | An image from our registries (staging's ECR `cp-*/…` under every ECR hostname: `dkr.ecr`, `dkr.ecr-fips`, `dkr-ecr.….on.aws`, `dkr-ecr-fips.….on.aws`; the rehearsal's `kind-registry.localhost:5000`) carries a signature and SLSA provenance from the staging workflow on main (rehearsal: the run's key). In Enforce, the pod is pinned to the verified digest. Pods only, so a Deployment's template keeps its tag. | no |
| `strata-image-references` / `allowed-registries` | Every image is ours (this environment's registry) or from a repository `deploy/` pins: `ghcr.io/cloudnative-pg/{postgresql,cloudnative-pg,pgbouncer}`, `ghcr.io/external-secrets/external-secrets`, `axllent/mailpit`, `boky/postfix`, `valkey/valkey`, `oliver006/redis_exporter`, `curlimages/curl`, `hashicorp/vault`, `prom/prometheus`, `prom/alertmanager`, `registry.k8s.io/kube-state-metrics/kube-state-metrics`, written as `deploy/` writes them (Docker Hub without `docker.io/`). A new one is added to the list, in review. | no |
| `strata-image-references` / `require-digest` | Every other image is `name:tag@sha256:…` | no |
| `strata-image-references` / `disallow-latest` | No `:latest`, and no image without a tag | no |
| `strata-resource-requests` / `require-requests` | CPU and memory requests on every container and init container | no |
| `strata-pod-security` / `run-as-non-root`, `no-privilege-escalation`, `drop-all-capabilities`, `added-capabilities` (only `NET_BIND_SERVICE` may be added), `read-only-root-fs` | What the names say | yes, with a reason |
| `strata-pod-security` / `privileged`, `host-namespaces` (network, PID, IPC, host ports), `host-path` | None of these | `kube-system` only, with a reason |
| `strata-pod-security` / `allowed-capabilities` | Even with an exception, a container adds back only `NET_BIND_SERVICE`, `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `FSETID`, `KILL`, `SETGID`, `SETUID`, `SYS_CHROOT` (Postfix's; all in the runtime's default set). `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `NET_ADMIN`, `NET_RAW`, `BPF`, `ALL` and the rest are refused. | no |
| `strata-pod-security` / `seccomp`, `proc-mount`, `apparmor`, `sysctls`, `volume-types`, `host-process` | Kubernetes' restricted profile: a seccomp profile (RuntimeDefault or Localhost) on the pod or every container, never Unconfined; `procMount` Default; AppArmor never Unconfined (field or annotation); only the safe sysctls; volumes only `configMap`, `secret`, `emptyDir`, `persistentVolumeClaim`, `projected`, `downwardAPI`, `ephemeral` (and `hostPath`, which `host-path` refuses); no Windows host process | no |
| `strata-pod-security` / `exception-has-reason` | An exception names only the exceptable checks, with a reason of at least 20 characters | n/a |
| `strata-poolers` / `pooler-pod-template` | A CloudNativePG Pooler in `cp` has deploy's pod template: one container `pgbouncer` on the PgBouncer image `pg_endpoint.py` pins (the policy is rendered with it), resources and securityContext only, `bootstrap-controller` without an image, no other pod field, the one label, no `policies.strata/*` annotation | no |
| `strata-poolers` / `controller-changes-pg-hba-only` | A service account in `cp` (the controller may patch the Poolers) changes nothing but `spec.pgbouncer.pg_hba`; the deploy role may change the rest | no |

Every pod-security check looks at ephemeral containers too: `kubectl debug` in our namespaces needs
an allowed image by digest and a restricted security context (a custom profile with
`readOnlyRootFilesystem: true`), like any other container.

An exception is two annotations on the pod, or on a Deployment's, Job's or CronJob's pod template:

```yaml
policies.strata/exception: "run-as-non-root,read-only-root-fs"
policies.strata/exception-reason: "why, in at least 20 characters"
```

Without a long enough reason the exception does nothing, and `exception-has-reason` reports it.
Kyverno's own `PolicyException` objects are turned off: anyone who could create one could exempt
any pod from anything. Today there is one exception, Postfix (`deploy/aws/mail.py`,
`POSTFIX_POLICY_EXCEPTION`): its master process starts as root to chroot, and it writes
`/etc/postfix` at start.

Modes, switching to Enforce, reading the reports and rolling back are in
[deploy/aws/README.md, "Admission policies"](../deploy/aws/README.md#admission-policies).
`tests/test_admission_policies.py` checks the following offline:

- the policies parse and render for every mode and environment;
- every image under `deploy/` is ours or pinned by digest, and the registry allowlist is exactly the
  repositories `deploy/` pins;
- every exception names real checks and gives a reason;
- both workflows sign with pinned tools;
- Kyverno's chart is pinned with its checksum, and its images are the chart's version by digest.

`tests/test_admission_regressions.py` holds the findings fixed since (TM-INFRA-13 and 14). With the
Kyverno CLI (`KYVERNO_BIN`) it runs the rendered policies in Enforce over the attacks and over every
workload `deploy/` runs (the manifests with their placeholders filled, the pods `mail.py` and
`pg_endpoint.py` write, and, with `HELM_BIN`, the chart for staging and the rehearsal); without the
CLI those tests skip. The CLI cannot load `webhookConfiguration`, so those runs leave it out and the
`matchConditions` are checked on their own.

## Updating the scanners

Renovate (`renovate.json`) keeps every pin current, after the repository's two-week waiting
period:

- the scanner images, by tag and digest;
- the actions, by commit;
- `pip-audit`;
- the semgrep-rules commit. Renovate may hold this one, because a branch head has no release
  date. If it does, move `SEMGREP_RULES_REF` by hand to a commit at least two weeks old;
- cosign (`cosign-release`) and the rehearsal's registry image;
- Kyverno: its chart and images, together in one PR. Put the new chart's SHA-256 in
  `KYVERNO_CHART_SHA256` in that PR.

A new version can bring new rules, so its pull request may fail on findings in code that hasn't
changed. Fix or suppress those findings in that pull request, as above.
