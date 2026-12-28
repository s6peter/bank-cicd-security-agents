"""Read the unprivileged scan's data without running its code."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import CanonicalFinding, Disposition, Severity, write_json
from .pipeline import RemediationPipeline
from .policy import decide
from .risk import score_finding

MAX_BYTES = 2_000_000
MAX_INPUTS = 100
MAX_EVIDENCE_CHARS = 12_000


def run_handoff(
    pipeline: RemediationPipeline, source: Path, maximum: int = 10,
) -> dict[str, Any]:
    """Reapply trusted policy to data only; never invoke patch generation."""
    if maximum < 0 or maximum > 10:
        raise ValueError("maximum must be between zero and ten")
    if source.stat().st_size > MAX_BYTES:
        raise ValueError("advisory input exceeds size limit")
    records = json.loads(source.read_text(encoding="utf-8"))
    if not isinstance(records, list) or len(records) > MAX_INPUTS:
        raise ValueError("invalid advisory input list")
    candidates = []
    seen = set()
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("finding"), dict):
            raise ValueError("invalid advisory record")
        finding = CanonicalFinding.from_dict(record["finding"])
        if finding.finding_id in seen:
            continue
        seen.add(finding.finding_id)
        assessment = decide(finding, score_finding(finding), pipeline.policy)
        if assessment.disposition not in {Disposition.HUMAN_REVIEW, Disposition.BLOCK} and (
            assessment.disposition != Disposition.DEFER
            or assessment.band not in {Severity.HIGH, Severity.CRITICAL}
        ):
            continue
        supplied = record.get("dependency_evidence", {})
        if not isinstance(supplied, dict):
            raise ValueError("invalid dependency evidence")
        evidence = {}
        budget = MAX_EVIDENCE_CHARS
        for key, value in supplied.items():
            path = Path(key)
            if (path.is_absolute() or ".." in path.parts
                    or path.name not in {"package.json", "package-lock.json", "go.mod"}
                    or not isinstance(value, str)):
                continue
            if budget <= 0:
                break
            evidence[key] = value[:budget]
            budget -= len(evidence[key])
        candidates.append((finding, assessment, evidence))
    candidates.sort(key=lambda item: (-item[1].score, item[0].finding_id))
    advisories = [
        pipeline.advise(finding, assessment, evidence)
        for finding, assessment, evidence in candidates[:maximum]
    ]
    result = {
        "advisories": advisories,
        "pending_finding_ids": [item[0].finding_id for item in candidates[maximum:]],
        "note": "Untrusted source evidence; drafts only, not patches or submitted tickets.",
    }
    write_json(pipeline.output_dir / "advisory-tickets.json", result)
    return result
