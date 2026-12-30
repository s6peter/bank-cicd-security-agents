# BankSec: Enterprise DevSecOps CI/CD and AI-assisted vulnerability remediation

BankSec is a working, enterprise-style DevSecOps lab using a multi-language voting application. It demonstrates secure CI, software supply-chain visibility, private scanner access, short-lived cloud identity, AI-assisted security triage, and centralized vulnerability and remediation tracking. The security decision is deterministic: neither an AI recommendation nor a successful reporting job can override a failed security gate.

**Current verified milestone (December 30, 2026):** GitHub Actions scanned the merged commit, SonarQube rejected its security rating, Amazon Bedrock analyzed the matching findings, DefectDojo recorded six findings, and Jira received three prioritized remediation bugs. A subsequent run updated the same tickets without duplicating them. Release readiness remained blocked until the source fixes in PR 59; [run 114](https://github.com/s6peter/bank-cicd-security-agents/actions/runs/52846346817) subsequently passed after the lab-only coverage requirement was removed, with security rating A and zero open SonarQube issues. This is a lab, not a deployed bank application or a production authorization.

## Architecture at a glance

```mermaid
flowchart TD
    PR[Developer opens PR] --> CI[GitHub Actions: Enterprise security scan]
    CI --> SAST[Semgrep SAST and GitHub CodeQL]
    CI --> SCA[Trivy repository SCA and dependency review]
    CI --> Tests[Ruff, pytest, package build and SBOM]
    CI --> Images[Docker candidate images]
    Images --> SBOM[Anchore Syft: CycloneDX SBOM]
    Images --> ImageScan[Trivy image vulnerability scan]
    SAST --> GH[GitHub Security: SARIF]
    SCA --> GH
    ImageScan --> GH
    SAST --> Gate[Deterministic release-readiness gate]
    SCA --> Gate
    Tests --> Gate
    ImageScan --> Gate
    PR --> Merge[Reviewed PR and required checks pass]
    Merge --> Main[Trusted main push: repeat CI validation]
    Main --> CI
    Main --> Sonar[Private SonarQube SAST / quality gate]
    SBOM --> Inventory[Trusted-main dependency graph / Dependabot]
    Inventory --> Gate
    Sonar --> Gate
    Gate -->|Required gates pass| Ready[Release ready]
    Ready -->|Trusted main only| Registry[GHCR: exact scanned images]
    Registry -.-> QA[Separate CD: OpenShift QA, planned]
    Gate -->|Qualifying security failure| Block[Release blocked]
    Block --> Evidence[Bounded normalized finding evidence from exact run]
    Evidence --> Agent[Strands finding interpreter on GitHub runner]
    Agent --> Bedrock[Amazon Bedrock: Nova Pro]
    Bedrock --> Advisory[Read-only structured AI advisory and audit]
    Advisory --> Dojo[DefectDojo: centralized findings]
    Advisory --> Jira[Jira: critical / high remediation bugs]
    Dojo --> Review[DevSecOps / AppSec validates evidence and risk]
    Jira --> Review
    Review -->|Valid: assign to owner| Fix[Developer fixes via reviewed PR]
    Fix --> PR
    Review -->|False positive or exception| Triage[Document justification and authorized disposition]
```

The diagram is a logical flow. GitHub executes several checks in parallel on both PRs and main pushes; the diagram does not imply a sequential job dependency or that a PR's successful check releases an image.

## Repository layout and application

```text
.
├── .github/
│   ├── workflows/
│   │   ├── security-scan.yml       # PR/main/weekly security CI
│   │   ├── security-advisory.yml   # event-driven AI, reporting, PR feedback
│   │   ├── security-remediate.yml  # separately approved patch workflow
│   │   └── oidc-debug.yml          # manually invoked OIDC claims diagnostic
│   └── dependabot.yml
├── config/semgrep.yml              # source scanning rules
├── policies/remediation-policy.json
├── sonar-project.properties         # trusted-main SonarQube project settings
├── services/
│   ├── api-python/                 # Python / Flask API
│   ├── web-node/                   # Node.js / Express web UI
│   └── worker-go/                  # Go background worker
├── tools/banksec/                  # reusable security automation framework
└── docker-compose.yml               # local application and PostgreSQL
```

The sample application asks **What is your favorite season?** The Flask service exposes voting and results APIs, the Express web service proxies them, the Go worker reads vote totals, and PostgreSQL stores votes.

## 1. End-to-end pipeline flow

### Stage 1 — Pull-request validation (shift left)

A developer commits changes and opens a PR. The [Enterprise security scan](.github/workflows/security-scan.yml) is triggered on PRs, pushes to `main`, and a weekly schedule.

- **Ruff and pytest** lint and test the BankSec Python tooling, build its wheel, and generate repository SBOM/provenance evidence. These are BankSec tooling tests, not a claim that every application service has comprehensive unit or integration tests.
- **Semgrep** runs SAST for Python, JavaScript/TypeScript, Go, and Node using `config/semgrep.yml`. It detects source-code patterns and produces JSON plus normalized SARIF.
- **GitHub CodeQL** default setup independently analyzes Actions, Go, Python, and JavaScript/TypeScript; its analyses passed on PR 57. It is configured in GitHub, not a YAML job in this repository.
- **Trivy filesystem scanning** identifies vulnerable repository dependencies. BankSec normalizes scanner results, applies a deterministic risk policy, and fails the gate for high/critical risk.
- **GitHub Dependency Review** evaluates changed dependencies on public-repository PRs, fails on high-severity vulnerabilities, and denies GPL-3.0/AGPL-3.0 licenses. Repo visibility and GitHub feature access matter.
- Candidate container builds, SBOM generation, and image scans also run on PRs for early feedback, as described in Stage 3.

The aggregate release-readiness check fails when an applicable required check fails. Branch protection/rulesets must require the intended checks and approval to enforce a merge block. PR jobs do not have the credentials to access the private SonarQube or external reporting services; SonarQube Community Build is used on trusted main, not native PR analysis.

### Stage 2 — Trusted main validation

After required checks and review, a merge triggers a fresh run against the actual trusted commit. The workflow repeats the applicable repository scans, tooling tests, candidate builds and image scans. Dependency Review is PR-specific, so it is skipped after merge.

The trusted-main **SonarQube Community Build** job uses the root `sonar-project.properties` (project key `bank-cicd-security-agents`, source paths `services` and `tools/banksec/src`). The server and its dedicated PostgreSQL database run privately in Docker on a lab VM.

1. An ephemeral GitHub-hosted runner joins the private network through Tailscale workload identity federation, restricted to the SonarQube service port.
2. GitHub Actions exchanges its signed OIDC token with AWS STS for 15-minute, least-privilege credentials in the Queen G AWS account. The role reads only the required analysis-token secret from AWS Secrets Manager.
3. The scanner CLI runs in a digest-pinned container, using the runtime token, uploads the analysis, waits for its compute-engine task, and evaluates the exact analysis ID's quality gate.
4. BankSec's custom quality gate requires security rating **A**. A verified security-rating failure is collected into a bounded advisory packet. The job then fails deliberately, blocking release readiness. Connectivity/scanner/other quality-gate failures also fail closed, but do not automatically qualify as SonarQube security findings.

The SonarQube issues API returns current branch state, not an immutable historical issue export. The collector verifies the matching source SHA, time window, advancing analysis timestamp, and lack of a concurrent change during collection; it records provenance rather than claiming historical certainty.

### Stage 3 — Build and validate the exact candidate images

The Docker matrix builds `api-python`, `web-node`, and `worker-go` from the checked-out commit, tagging each candidate with the commit SHA and recording its local image ID. These are local runner candidates until the trusted-main publication job succeeds.

- **Anchore SBOM action (Syft)** generates a CycloneDX JSON SBOM per candidate image, including application dependencies and installed OS packages.
- **Trivy image scanning** evaluates each actual built image, including base-image packages and application dependencies. This complements early repository SCA; the repository check alone cannot guarantee the assembled image is secure.
- BankSec retains raw scan output, normalized findings, risk assessments, SARIF, SBOM, image ID, and advisory evidence together. The workflow verifies the same image ID before enforcing its gate. SARIF is published to GitHub Security on a best-effort basis before gate enforcement.
- On trusted main pushes, dependency inventories from those exact CycloneDX SBOMs are submitted through GitHub's Dependency Submission API into the **GitHub dependency graph**. Stable per-service correlators support continuous dependency monitoring and Dependabot alerts for supported packages. The inventory is valuable even when the gate fails; submitting it does not approve the release.
- GitHub's SBOM attestation binds the repository/build SBOM to the BankSec wheel on public push runs. This is not container-image signing or a registry-promotion control. See `.github/dependabot.yml` for weekly updates across pip, npm, Go modules, Docker, and GitHub Actions.

### Stage 4 — Deterministic security decision

The `Enterprise release readiness (no deployment)` job aggregates applicable SAST, SCA, tests, dependency review, image gates, and trusted-main SonarQube and dependency-submission results. Scanner or infrastructure errors cannot be treated as a pass. BankSec policy gates use the deterministic risk assessment; SonarQube independently enforces its own quality gate.

A green release-readiness gate authorizes publication of the validated candidates, not deployment. A red security gate blocks release readiness. The lab intentionally contains vulnerable examples so the failure and remediation path can be demonstrated. The original failed run stays failed even if the separate AI advisory succeeds.

### Stage 5 — Publish approved images (trusted main only)

After all required gates pass, the final CI job publishes the same scanned images to GitHub Container Registry. Image archives are retained for one day on successful trusted-main image jobs; PRs and scheduled scans cannot publish. The publisher downloads the same-run archives and evidence, verifies the source commit, run identity, SHA-256 checksum and Docker image IDs before any push, then uses the job's `GITHUB_TOKEN` with `packages: write`. No personal write token is needed. Each tag includes the source SHA and run/attempt; the registry manifest digest is verified against the scanned image ID and a pull by digest. The release manifest records all three immutable digest references; deployment must consume the successful manifest rather than infer approval from an individual registry tag. GHCR package access is managed separately from repository visibility. No deployment occurs here. Candidate archives in this public lab repository must never contain runtime credentials or confidential data.

### Stage 6 — Automatically investigate real blocked findings

[AI advisory for blocked security findings](.github/workflows/security-advisory.yml) is an event-driven successor (`workflow_run`) to the enterprise scan. It does not run continuously or execute a model on every successful scan.

- A qualifier inspects the exact upstream workflow jobs and selects only artifacts whose named security-policy gate actually failed (Semgrep, Trivy filesystem/image, or trusted-main SonarQube security-rating gate). Failed scanner setup, unrelated test errors, and fork-origin runs are not a reason to send code to the model.
- The advisory job checks out trusted default-branch code and downloads the matched evidence as data. For SonarQube the source SHA, project, failed gate, and issue count must match. Bounded normalized records, not unrestricted raw reports, are the input. At most ten advisories are processed per run, prioritized by deterministic risk; omissions/pending findings are recorded.
- The **Strands Agents** Python application runs on the ephemeral GitHub runner, not as a permanently running service. It calls **Amazon Nova Pro** (`us.amazon.nova-pro-v1:0`) via Amazon Bedrock in the lab's separate Bedrock AWS account. OIDC/STS supplies temporary model-invocation credentials. The main-only `security-advisory` environment is automatic; the role is limited to the approved model. Inference is invoked only when needed.
- The finding interpreter produces a structured draft: scanner/rule IDs, severity and deterministic risk score, affected component/file/line, business impact, exploit scenario, known evidence, uncertainties, proposed remediation, and validation checklist. It may identify potentially reachable paths or missing evidence, but **does not independently prove exploitability, reachability, active credentials, or business impact**. SonarQube risk/severity mapping is not CVSS; a BankSec risk score is not a CVSS score.
- `advisory-tickets.json`, `audit.jsonl`, `source-run.txt`, and the Actions summary preserve the recommendation, audit, and source linkage. The read-only model job cannot write tickets, alter code, or change the gate. Same-repository PR runs can receive a separate deduplicated advisory evidence-link comment, only when the open PR still points to the exact scanned head.

### Stage 7 — Centralize vulnerability visibility and remediation

After a successful advisory from a **trusted main push**, a separate deterministic publisher runs in `security-reporting`. It authenticates and retrieves its own application credentials; the model has no direct access to Jira, DefectDojo, or Secrets Manager write operations.

| Destination | Purpose | What BankSec sends |
| --- | --- | --- |
| **DefectDojo** | Security team's centralized AppSec findings dashboard | All normalized findings in the bounded advisory, including low and medium risk, with scanner identification, source, location, risk, review-only mitigation/impact and evidence links. |
| **Jira Cloud** | Developer remediation work tracking | Critical/high risk bugs only: title, priority, affected file/line, risk, proposed fix, validation, uncertainty/impact, source/advisory run links, and linked DefectDojo finding ID. |
| **GitHub Security / Actions** | Repository-level visibility and CI/audit evidence | SARIF, dependency inventory, raw/normalized scanner artifacts, scan gate results and AI draft/audit artifacts. |

DefectDojo uses a dedicated BankSec product, engagement, and scoped API importer. Tailscale permits the reporting runner to reach only the private DefectDojo service port. AWS STS credentials for the reporting role in Queen G permit reading only the DefectDojo and Jira secrets. The publisher imports or reimports into a stable test with stable finding IDs, and leaves `close_old_findings=false` because the advisory is a filtered shortlist, not proof that missing findings were fixed. Previously recorded low-risk findings remain visible for security review.

Jira uses a scoped API token retrieved from Secrets Manager. The publisher searches for an exact stable finding label in the configured project before creating or updating an issue. The deterministic risk band maps **Critical → Highest** and **High → High**, on creation and subsequent update. Medium/low risk do not create developer tickets by this policy. Reimport and repeated publication do not deliberately create duplicate findings or Jira issues. Jira status is not automatically changed; existing tickets are not closed automatically. The first DefectDojo import contains the initial AI advisory; a reimport preserves stable identity and records import history, while Jira receives updated advisory text.

**Human review:** AI recommendations and scanner findings are unverified drafts. The DevSecOps/AppSec reviewer opens the original scanner evidence and validates the issue, location, severity, real exposure/reachability, fix feasibility, and business context. If valid, the reviewer assigns it to the owning developer; if invalid, document the rationale and use the approved false-positive/exception process. The current Jira bugs begin in To Do, with an explicit human-review-required warning. A dedicated security-review status or approval queue is a recommended next enhancement, not an enforced control in today's Jira workflow.

Developers open remediation PRs, rerun CI, and security verifies the fix through the actual scanner/gate. An approved exception is a separate human risk decision with documented ownership, controls, expiration and approval; AI cannot approve it. An updated or closed Jira issue alone does not unblock a failed pipeline.

## 2. Identity, secrets, and private network access

The two AWS accounts serve different purposes: Queen G stores application integration secrets; the separate Bedrock lab account hosts model invocation. No long-lived AWS keys are needed for the automatic CI jobs.

| GitHub environment | Identity and access | Allowed operation |
| --- | --- | --- |
| `sonar-main` | GitHub OIDC → AWS STS in Queen G; Tailscale workload identity | Read only the SonarQube analysis token; reach only the private scanner service. |
| `security-advisory` | GitHub OIDC → AWS STS in Bedrock account | Invoke the approved Nova Pro model and generate read-only analysis. No external ticket or code writes. |
| `security-reporting` | GitHub OIDC → AWS STS in Queen G; separate tagged Tailscale identity | Read only the two reporting tokens; import to BankSec DefectDojo and publish Jira bugs. Private reachability is restricted separately from application authentication. |
| `security-remediation` | Separate approval-protected environment and Bedrock role | Manually approved, policy-controlled patch proposal branch/PR; no auto-merge. |

The GitHub OIDC provider is trusted by each applicable IAM role. Trust conditions bind the repository's identity and designated environment; the environment constrains allowed branches. AWS STS checks the audience and token claims before returning short-lived credentials. GitHub role/model/secret identifiers and service settings are variables where appropriate; `SONAR_HOST_URL` is a GitHub environment secret in this lab. Integration token values are centrally stored in AWS Secrets Manager, encrypted with KMS, read at runtime, and not committed or printed. Treat the tokens like passwords. In production, rotate integration credentials at their source and update the vault; token rotation is separate from encryption-key rotation. Automatic token rotation has not been configured in this lab.

Tailscale provides encrypted private connectivity, not permission to use the underlying application. SonarQube and DefectDojo still require separate application API tokens. Temporary tagged runners have distinct network grants for the scanner (9000) and the reporting service (8080), rather than an internet-facing tunnel or broad VM access. An enterprise might instead use self-hosted runners on a private network or equivalent private connectivity and workload identities.

## 3. End-to-end visibility and verified evidence

| View / artifact | How to investigate |
| --- | --- |
| GitHub Actions | Open a specific run and inspect job results, artifacts, and summaries. Compare the exact merged commit and source-run ID. |
| GitHub Security | Open Code scanning for SARIF and CodeQL alerts; Dependency graph / Dependabot for continuous inventory monitoring. |
| SonarQube | Open the private project's Issues and Quality Gate views; use scanner issue key and file/line to verify the actual source finding and gate. |
| DefectDojo | Open the BankSec product and the trusted-main engagement; view findings, severity, verification status, location, mitigation, source/advisory references and import history. |
| Jira | Open the BankSec security Kanban queue to review the three critical/high bugs, prioritize, validate, assign and track remediation. |
| AI advisory | Open the successor Actions run's Summary and its `advisory-evidence-<source-run-id>` artifact; advisory, audit and source-run files preserve the trace. |

**Evidence from the actual GitHub workflow (not merely a local model test):**

- [PR 53](https://github.com/s6peter/bank-cicd-security-agents/pull/53): moved the SonarQube token from GitHub into AWS Secrets Manager, retrieved at runtime with OIDC.
- [PR 54](https://github.com/s6peter/bank-cicd-security-agents/pull/54) and [PR 55](https://github.com/s6peter/bank-cicd-security-agents/pull/55): connected SonarQube evidence to the automatic Bedrock advisory and removed the approval pause for read-only analysis.
- [PR 56](https://github.com/s6peter/bank-cicd-security-agents/pull/56): integrated centralized reporting. [Enterprise scan 108](https://github.com/s6peter/bank-cicd-security-agents/actions/runs/52836891908) blocked release; [advisory run 19](https://github.com/s6peter/bank-cicd-security-agents/actions/runs/52837189685) successfully published after a scoped Jira token correction. DefectDojo recorded six findings: two critical, one high, one medium, two low; Jira created three bugs (`KAN-1`, `KAN-2`, `KAN-3`).
- [PR 57](https://github.com/s6peter/bank-cicd-security-agents/pull/57): added deterministic Jira priority mapping. [Enterprise scan 110](https://github.com/s6peter/bank-cicd-security-agents/actions/runs/52841109507) on the merged commit again blocked release at SonarQube, while [advisory run 21](https://github.com/s6peter/bank-cicd-security-agents/actions/runs/52841753313) succeeded. Direct read-only API verification found the same six DefectDojo IDs and exactly the same three Jira bugs (two Highest, one High), with no duplicate records or automatic status changes.

This gives a DevSecOps engineer traceability from the scanned commit, through the original security decision and normalized finding, to the AI's recommendation, centralized security dashboard, and developer work item. A traceable record does not itself prove the finding is exploitable or the fix is correct. Private dashboard URLs, account identifiers, and credentials are intentionally not published in this README. Direct per-finding SonarQube and DefectDojo hyperlinks in Jira are a useful next improvement; current tickets contain the scanner issue key/location, DefectDojo finding ID and GitHub run links.

## 4. Controls, boundaries and next steps

- **Separate CD, no deployment yet.** CI publishes approved images to GHCR; a future CD workflow will deploy the recorded immutable digests to isolated OpenShift QA, followed by DAST. Image signing, admission verification and GitOps promotion through reviewed Helm values and Argo CD remain future enhancements.
- **No autonomous high-risk patching.** A separate [manual remediation workflow](.github/workflows/security-remediate.yml) requires environment review. Policy allows only bounded eligible patches with independent review, tests, protected paths, and a proposed PR; never automatic merge. The main automatic advisory is read-only. SonarQube findings are all review-only. The actual source remediation and green re-scan are verified by PR 59 and run 114; automatically closing external tickets/findings is not implemented.
- **Coverage is not completeness.** Semgrep, CodeQL, SonarQube and Trivy have different rules and coverage. Trivy supports secret scanning, but the current normalizer handles vulnerabilities and misconfigurations, not Trivy `Secrets` records; do not claim end-to-end secret detection from that path. SonarQube identified the hard-coded-secret findings used for the lab. JFrog Artifactory/Xray, DAST, image signing and Kubernetes admission enforcement are not integrated in this repository.
- **GitHub feature conditions.** This is a public repository with CodeQL default setup. The YAML currently skips Dependency Review on private repos (including licensed private repos unless the condition is changed), and SBOM attestation is limited to public push runs. SARIF upload is best-effort; evidence artifacts remain available even where Code Scanning access is unavailable. On private repos, check feature entitlement and explicitly configure license policy rather than assuming it is enforced. GitHub Actions evidence has retention limits (typically 30 days, build/SBOM 90 days); enterprise retention and access policies should be defined accordingly.
- **Security triage process.** Add an explicit Jira review queue/status and direct scanner/finding hyperlinks. Human validation, SLA/ownership, exception handling and a confirmed remediation/closure loop are the next practical steps. Never infer closure solely from an absent finding in a filtered advisory. Review and rotate tokens; the lab token has bounded lifetime and the source systems' rotation must be coordinated.

## 5. Run locally (development and deterministic testing)

Follow [secure local startup and voting test](services/SECURE-LOCAL-START.md) to supply runtime database and Flask secrets, start the Compose application, and test the CSRF-protected voting endpoint.

Run the deterministic BankSec demo and tests (no Bedrock call):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e './tools/banksec[dev]'

banksec run \
  --scanner trivy \
  --scan tools/banksec/fixtures/trivy.json \
  --repo . --output-dir artifacts/demo

pytest tools/banksec/tests
banksec verify-audit artifacts/demo/audit.jsonl
```

For a permitted SonarQube issues-search JSON export, the adapter can normalize an `issues` list and create a deterministic advisory without cloud access:

```bash
banksec run --scanner sonarqube --scan sonar-issues.json --repo . --output-dir artifacts/sonar
banksec advisory --input artifacts/sonar/advisory-inputs.json \
  --repo . --output-dir artifacts/sonar-advisory
```

Use `--use-bedrock` only with authorized AWS credentials; model inference consumes AWS resources. Never commit private scanner reports or actual tokens. The production-style proof is the automatic GitHub Actions workflow, not manual local publication.

## Implementation references

- [Security scanner and release gate](.github/workflows/security-scan.yml)
- [Automatic AI advisory, PR feedback and reporting](.github/workflows/security-advisory.yml)
- [Manually approved remediation workflow](.github/workflows/security-remediate.yml)
- [SonarQube project configuration](sonar-project.properties) and [analysis evidence collector](tools/banksec/scripts/sonar_collect.py)
- [SBOM inventory submission](tools/banksec/scripts/sbom_snapshot.py)
- [BankSec source code](tools/banksec/src/banksec_agents/) and [tests](tools/banksec/tests/)
- [Structured advisory publisher](tools/banksec/src/banksec_agents/publish_advisory.py)
- [Remediation policy](policies/remediation-policy.json) and [Semgrep rules](config/semgrep.yml)
