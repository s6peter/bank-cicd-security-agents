# Enterprise Multi-Language Voting App + BankSec CI/CD

This repository is organized as an enterprise-style monorepo. It contains:

- a sample multi-language voting application under `services/`
- the reusable BankSec CI/CD security remediation framework under `tools/banksec/`
- GitHub Actions workflows under `.github/workflows/`
- shared scanner and remediation policy under `config/` and `policies/`

The sample app asks: **What is your favorite season?**

## Layout

```text
.
├── .github/
│   ├── workflows/
│   │   ├── security-scan.yml
│   │   └── security-remediate.yml
│   └── dependabot.yml
├── config/
│   └── semgrep.yml
├── policies/
│   └── remediation-policy.json
├── services/
│   ├── api-python/       # Flask API that stores votes
│   ├── web-node/         # Node/Express web UI
│   └── worker-go/        # Go worker that reads vote totals
├── tools/
│   └── banksec/          # CI/CD security agent framework
└── docker-compose.yml
```

## Services

| Service | Language | Purpose |
|---|---|---|
| `services/api-python` | Python / Flask | REST API for options, votes, results |
| `services/web-node` | Node.js / Express | Browser UI and API proxy |
| `services/worker-go` | Go | Background worker that logs vote totals |
| `db` | Postgres | Stores vote records |

## Run Locally

```bash
docker compose up --build
```

Open:

```text
http://localhost:3100
```

Useful endpoints:

```bash
curl http://localhost:8000/health
curl http://localhost:8000/options
curl http://localhost:8000/results
curl -X POST http://localhost:8000/votes \
  -H 'content-type: application/json' \
  -d '{"season":"summer"}'
```

Stop and remove the database volume:

```bash
docker compose down -v
```

## Security Pipeline

The pull-request security workflow scans this multi-language repo with:

- Semgrep matrix jobs for `python`, `javascript-typescript`, `go`, and `node`
- Trivy filesystem/dependency scanning across the full repo
- GitHub dependency review (public repos / GHAS only — see below)
- SBOM and provenance evidence
- BankSec normalization, SARIF export, and policy gate

CodeQL and JFrog Xray are intentionally disabled.

### Controls degraded on a private repo without GHAS

Some GitHub-native controls require the Dependency Graph and GitHub Advanced
Security, which are not available on a private repository without a GHAS
licence. Rather than fail every pull request, the workflow skips them:

| Control | State | Compensating control |
| --- | --- | --- |
| `dependency-review` job | Skipped while the repo is private | Trivy filesystem scan covers dependency CVEs |
| Deny GPL-3.0 / AGPL-3.0 licences | **Not enforced** | None — no substitute licence gate is configured |
| SARIF upload to code scanning | Best-effort (`continue-on-error`) | SARIF is retained as a build artifact for 30 days |
| SBOM attestation | Push events on public repos only | SBOM still generated and uploaded as an artifact |

Each of these re-enables automatically if the repository is made public or a
GHAS licence is applied — no workflow change required. The licence-denial gap
is the only one with no substitute today; close it with a dedicated licence
scanner if that control is required.

## BankSec Tooling

Run the deterministic BankSec demo:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e './tools/banksec[dev,agentcore]'

banksec run \
  --scanner trivy \
  --scan tools/banksec/fixtures/trivy.json \
  --repo . \
  --output-dir artifacts/demo

pytest tools/banksec/tests
banksec verify-audit artifacts/demo/audit.jsonl
```

The remediation workflow is intentionally separate and manually approved. The pull-request workflow
does not receive AWS credentials.

### AI advisory triage for findings requiring human review

The controlled Bedrock workflow now collects limited dependency evidence for restricted
findings and asks the existing finding interpreter for a **read-only recommendation**.
It writes `artifacts/advisory-tickets.json` with the authoritative scan facts, risk
assessment, dependency evidence, recommendation and validation checklist. The
default limit is ten advisories per run, highest risk first; remaining finding IDs
are recorded. No issue or PR is opened from this advisory; high-risk findings
never enter the automatic patch applier. Model output is untrusted until reviewed.
The independent enterprise security scan and high-risk gate remain unchanged.

Use the existing manually approved Controlled Bedrock remediation workflow with
`apply_patch=false`; after review and deployment of the code to the default branch,
the advisory artifact can be inspected without changing dependencies. The local
CLI supports `--use-bedrock --maximum-patches 0 --maximum-advisories 10` for an
advisory-only run; calling Bedrock requires authorized AWS credentials.

### SonarQube source-finding adapter

The existing BankSec interpreter can now normalize a SonarQube issues-search JSON
document containing an `issues` list. Use the project-scoped analysis token from
the authorized environment; never store tokens or raw private reports in Git.

```bash
banksec run --scanner sonarqube --scan sonar-issues.json --repo . --output-dir artifacts/sonar
banksec advisory --input artifacts/sonar/advisory-inputs.json --repo . \
  --output-dir artifacts/sonar-advisory
```

The adapter selects security findings, retains the scanner issue key and
repository-relative line range, maps the security-impact severity (not CVSS),
and leaves reachability and dependency fix versions unknown. All SonarQube
findings are review-only, including low-severity findings; no automatic patch
is permitted. The advisory output is a draft, not a Jira submission. Use
`--use-bedrock` on the advisory command only when authorized; the model invocation
consumes AWS inference tokens.

On trusted main, CI submits analysis with the project-scoped token obtained from AWS
Secrets Manager. It waits for the scanner's own compute-engine task and requests
the quality gate by that task's analysis ID. If the security-rating condition
fails, CI captures a bounded current-main issue snapshot, checks that the branch
analysis timestamp advances within this scan window and does not change during
collection, then uploads only the advisory packet and provenance metadata.
SonarQube's issues API is current-state rather than historical; this check is
not an immutable historical issue export. The existing CI concurrency control
limits overlapping main runs. Scanner or connectivity errors still fail closed
but do not trigger the SonarQube advisory.

The existing separate advisory workflow accepts the artifact only from an actual
failed SonarQube security-gate step on a trusted main push with matching source
SHA. It invokes Bedrock using a separate main-only advisory environment and produces
a draft artifact and workflow summary. The original SonarQube quality gate
remains authoritative; no Jira submission or automatic patch is performed.

### Integrated handoff after an enterprise scan

Once the workflow definitions have been reviewed and merged to main, the regular
enterprise scan produces bounded `advisory-inputs.json` even without AWS
credentials. If its Trivy policy gate fails, GitHub automatically triggers
`AI advisory for blocked security findings`. Same-repository PR, main-push and
scheduled runs qualify. The new workflow checks the exact upstream job/gate and
downloads that run's evidence as data, checks out only trusted default-branch
code, and uses the separate main-only `security-advisory` environment.
Read-only analysis starts automatically without a manual approval. Its dedicated
OIDC IAM role (BANKSEC_ADVISORY_ROLE_ARN) permits only invocation of the approved
US Nova Pro inference profile, including the required Regional model resources.
The separate `security-remediation` environment still requires a human reviewer
for the manual workflow that can apply a proposed patch and open a PR. The advisory job has read-only GitHub access, no patch
command, no issue/PR write permission, and never changes the original gate.
Review `advisory-evidence-<source-run-id>/advisory-tickets.json` in the successor
workflow. This initial automatic handoff covers dependency findings from Trivy;
extend it to other scanners after equivalent evidence validation.

The handoff is intentionally compact: only normalized policy-selected vulnerability
records and matching dependency requirements are included. The full Trivy report,
normalized findings and assessments remain in the upstream evidence artifact.
Long descriptions and reference lists are bounded; the packet records the number
of findings omitted by its byte or record budget, and the consumer reports pending
finding IDs and omitted count rather than implying complete coverage. The most
urgent findings are selected first, with at most ten AI investigations per run.

### End-to-end enterprise CI layout

1. **Developer PR:** four Semgrep jobs and Trivy repository/SCA scan publish SARIF
   to GitHub Security. Tests and dependency review validate the proposed change.
2. **Candidate artifact:** an isolated matrix builds the three application
   images, generates CycloneDX SBOMs and scans the exact images with Trivy. Image
   ID, SBOM, raw scanner results, SARIF and advisory packet are retained together.
   These are local runner candidate images; no registry publication or deployment.
3. **Inventory:** the trusted main push submits the exact image SBOM's package
   URLs and available dependency relationships to GitHub's dependency graph, with
   a stable per-service snapshot correlator. Vulnerable inventory is still useful
   for monitoring; submitting it does not approve release.
4. **AI investigation:** failed source, Semgrep, SonarQube security-rating or image security gates trigger
   one automatic advisory workflow. It gathers only the matched evidence packets,
   processes the highest-risk ten findings across them, and emits review drafts.
   The main-only advisory environment controls model access, with no patch credentials.
5. **Developer feedback:** the advisory workflow summary and artifact show the
   findings and draft recommendations. A separate least-privilege publisher links
   that evidence on the matching open pull request, only if its head has not moved.
6. **Release readiness:** a single aggregate check requires the applicable tests,
   source and image gates, and main-branch inventory submission. It does not deploy.
   The application team fixes dependencies through reviewed PRs, with rescanning.
   A real release system would push/sign only the exact approved image digest and
   require this gate before promotion; no production registry or cluster is configured.
