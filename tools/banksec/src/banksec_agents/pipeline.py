"""Deterministic orchestration around optional Bedrock specialist agents."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .advisory_packet import limit_evidence, write_packet
from .agents import SecurityAgentTeam, StructuredAgentOutputError
from .audit import AuditLog
from .context import collect_context
from .dependency_evidence import collect_dependency_evidence
from .enrichment import enrich_findings
from .ingest import normalize
from .models import (
    CanonicalFinding,
    Disposition,
    RiskAssessment,
    Severity,
    read_json,
    write_json,
)
from .patching import ControlledPatchApplier, PatchRejected
from .policy import decide, load_policy
from .reporting import to_sarif
from .risk import score_finding


class RemediationPipeline:
    def __init__(
        self,
        repo: str | Path,
        output_dir: str | Path = "artifacts",
        policy_path: str | Path | None = None,
        use_bedrock: bool = False,
        eol_catalog_path: str | Path | None = None,
        product_map_path: str | Path | None = None,
        kev_catalog_path: str | Path | None = None,
    ) -> None:
        self.repo = Path(repo).resolve()
        self.output_dir = Path(output_dir).resolve()
        self.policy = load_policy(policy_path)
        self.policy_path = policy_path
        self.audit = AuditLog(self.output_dir / "audit.jsonl")
        self.team = SecurityAgentTeam() if use_bedrock else None
        self.eol_catalog = read_json(eol_catalog_path) if eol_catalog_path else None
        self.product_map = read_json(product_map_path) if product_map_path else None
        self.kev_catalog = read_json(kev_catalog_path) if kev_catalog_path else None

    def analyze(
        self,
        scanner: str,
        scan_path: str | Path,
        image_service: str | None = None,
    ) -> tuple[list[CanonicalFinding], list[RiskAssessment]]:
        document = read_json(scan_path)
        findings = normalize(scanner, document)
        if image_service:
            if scanner != "trivy" or image_service not in {
                "api-python", "web-node", "worker-go",
            }:
                raise ValueError("unrecognized image scan target")
            # SARIF locations point to the owning Dockerfile rather than a transient image tag.
            # Preserve original scanner data inside the full finding record.
            for item in findings:
                item.location.path = f"services/{image_service}/Dockerfile"
                item.location.start_line = item.location.end_line = 1
                values = item.to_dict()
                values["finding_id"] = ""
                item.finding_id = CanonicalFinding.create(**values).finding_id
        enrichment = enrich_findings(
            findings,
            eol_catalog=self.eol_catalog,
            product_map=self.product_map,
            kev_catalog=self.kev_catalog,
        )
        assessments = [decide(finding, score_finding(finding), self.policy) for finding in findings]
        self.audit.append("scan_normalized", {
            "scanner": scanner,
            "finding_count": len(findings),
            "source": str(scan_path),
            "enrichment": enrichment,
        })
        write_json(self.output_dir / "findings.json", [item.to_dict() for item in findings])
        write_json(self.output_dir / "assessments.json", [item.to_dict() for item in assessments])
        indexed = {item.finding_id: item for item in assessments}
        write_json(self.output_dir / "banksec.sarif", to_sarif(findings, indexed))
        return findings, assessments

    def remediate(
        self,
        finding: CanonicalFinding,
        assessment: RiskAssessment,
        apply: bool = False,
    ) -> dict[str, Any]:
        outcome: dict[str, Any] = {
            "finding_id": finding.finding_id,
            "disposition": assessment.disposition.value,
            "applied": False,
        }
        if assessment.disposition != Disposition.AUTO_PATCH:
            outcome["reason"] = "Policy does not permit automatic patch generation"
            self.audit.append("remediation_skipped", outcome)
            return outcome
        if self.team is None:
            outcome["reason"] = "Bedrock was not enabled; deterministic analysis is complete"
            self.audit.append("remediation_skipped", outcome)
            return outcome

        context = collect_context(self.repo, finding)
        try:
            opinion = self.team.interpret(finding, assessment, context)
            proposal = self.team.propose_patch(finding, assessment, opinion, context)
            if proposal.finding_id != finding.finding_id:
                raise PatchRejected("Patch agent returned the wrong finding ID")
            review = self.team.review(finding, assessment, proposal, context)
        except StructuredAgentOutputError as error:
            outcome.update({
                "status": "agent_output_unavailable",
                "reason": str(error),
                "human_review_required": True,
            })
            self.audit.append("agent_output_unavailable", outcome)
            return outcome
        if not review.approved:
            outcome.update({
                "reason": "Independent patch-review agent rejected proposal",
                "review": review.model_dump(),
            })
            self.audit.append("patch_rejected", outcome)
            return outcome

        applier = ControlledPatchApplier(self.repo, self.policy_path)
        changed = applier.apply(proposal, dry_run=not apply)
        write_json(self.output_dir / f"patch-{finding.finding_id}.json", proposal.to_dict())
        outcome.update({
            "applied": apply,
            "dry_run": not apply,
            "changed_files": changed,
            "tests": sorted(set(proposal.tests + review.required_tests)),
            "proposal": proposal.to_dict(),
            "triage": opinion.model_dump(),
            "review": review.model_dump(),
        })
        self.audit.append("patch_applied" if apply else "patch_validated", {
            key: value for key, value in outcome.items() if key != "proposal"
        })
        return outcome

    def advise(
        self, finding: CanonicalFinding, assessment: RiskAssessment,
        evidence: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Produce a review-only ticket draft without any patch or external writes."""
        if evidence is None:
            evidence = limit_evidence(collect_dependency_evidence(self.repo, finding))
        advisory = {
            "finding_id": finding.finding_id,
            "disposition": assessment.disposition.value,
            "risk_score": assessment.score,
            "risk_band": assessment.band.value,
            "human_review_required": True,
            "applied": False,
            "finding": {
                "scanner": finding.scanner,
                "scanner_issue_id": finding.scanner_issue_id,
                "component": finding.component,
                "cves": finding.cves,
                "rule_id": finding.rule_id,
                "cvss": finding.cvss,
                "scanner_severity": finding.severity.value,
                "installed_version": finding.installed_version,
                "scanner_fixed_version": finding.fixed_version,
                "package_type": finding.package_type,
                "location": finding.location.path,
                "start_line": finding.location.start_line,
                "end_line": finding.location.end_line,
            },
            "policy_reasons": assessment.policy_reasons,
            "dependency_evidence": evidence,
            "recommended_owner": "Owning application team; confirm ownership",
            "validation_required": [
                "Verify dependency chain and vendor advisory",
                "Verify patched version in the approved registry",
                "Regenerate dependency files with the package manager",
                "Run application tests and rescan before human review",
            ],
        }
        if finding.scanner == "sonarqube":
            advisory["validation_required"] = [
                "Review the flagged source location and rule in SonarQube",
                "Verify exploitability and reachability with application context",
                "Review the proposed code fix with the application owner",
                "Run application tests and SonarQube analysis again; require the original gate",
            ]
        if self.team is None:
            advisory["status"] = "bedrock_not_enabled"
        else:
            try:
                opinion = self.team.interpret(finding, assessment, evidence)
                advisory["ai_recommendation"] = opinion.model_dump()
                advisory["status"] = "draft_for_review"
            except StructuredAgentOutputError:
                advisory["status"] = "agent_output_unavailable"
                advisory["reason"] = "No valid AI recommendation; use scanner evidence"
        self.audit.append("advisory_recorded", {
            "finding_id": finding.finding_id,
            "status": advisory["status"],
            "disposition": assessment.disposition.value,
            "applied": False,
        })
        return advisory

    def run(
        self,
        scanner: str,
        scan_path: str | Path,
        apply: bool = False,
        maximum_patches: int = 1,
        maximum_advisories: int = 10,
        image_service: str | None = None,
    ) -> dict[str, Any]:
        if maximum_advisories < 0:
            raise ValueError("maximum_advisories must be non-negative")
        findings, assessments = self.analyze(scanner, scan_path, image_service)
        assessment_by_id = {item.finding_id: item for item in assessments}
        candidates = sorted(
            (
                finding
                for finding in findings
                if assessment_by_id[finding.finding_id].disposition == Disposition.AUTO_PATCH
            ),
            key=lambda item: assessment_by_id[item.finding_id].score,
            reverse=True,
        )[:maximum_patches]
        advisory_candidates = sorted(
            (
                finding for finding in findings
                if assessment_by_id[finding.finding_id].disposition in {
                    Disposition.HUMAN_REVIEW, Disposition.BLOCK,
                }
                or (
                    assessment_by_id[finding.finding_id].disposition == Disposition.DEFER
                    and assessment_by_id[finding.finding_id].band in {
                        Severity.HIGH, Severity.CRITICAL,
                    }
                )
            ),
            key=lambda item: (-assessment_by_id[item.finding_id].score, item.finding_id),
        )
        # Unprivileged scan produces only bounded data; never executable content.
        write_packet(self.output_dir / "advisory-inputs.json", self.repo, advisory_candidates)
        advisories = [
            self.advise(finding, assessment_by_id[finding.finding_id])
            for finding in advisory_candidates[:maximum_advisories]
        ] if self.team is not None else []
        advisory_deferred_ids = [
            finding.finding_id for finding in advisory_candidates[len(advisories):]
        ]
        write_json(self.output_dir / "advisory-tickets.json", {
            "advisories": advisories,
            "pending_finding_ids": advisory_deferred_ids,
            "note": "Drafts only. No ticket or PR has been submitted.",
        })
        remediations = [
            self.remediate(finding, assessment_by_id[finding.finding_id], apply)
            for finding in candidates
        ]
        summary = {
            "scanner": scanner,
            "total_findings": len(findings),
            "dispositions": {
                disposition.value: sum(1 for item in assessments if item.disposition == disposition)
                for disposition in Disposition
            },
            "remediations": remediations,
            "advisories": advisories,
            "pending_advisory_finding_ids": advisory_deferred_ids,
        }
        write_json(self.output_dir / "run-summary.json", summary)
        return summary


def load_findings_and_assessments(
    findings_path: str | Path,
    assessments_path: str | Path,
) -> tuple[list[CanonicalFinding], list[RiskAssessment]]:
    findings = [CanonicalFinding.from_dict(item) for item in read_json(findings_path)]
    assessments = [RiskAssessment.from_dict(item) for item in read_json(assessments_path)]
    return findings, assessments
