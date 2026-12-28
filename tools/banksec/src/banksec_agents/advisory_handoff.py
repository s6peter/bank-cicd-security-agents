"""Read the unprivileged scan's data without running its code."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .advisory_packet import MAX_BYTES, MAX_INPUTS, compact_finding, limit_evidence
from .models import CanonicalFinding, Disposition, Severity, write_json
from .pipeline import RemediationPipeline
from .policy import decide
from .risk import score_finding


def run_handoff(
    pipeline: RemediationPipeline, source: Path | list[Path], maximum: int = 10,
) -> dict[str, Any]:
    """Reapply trusted policy to data only; never invoke patch generation."""
    if maximum < 0 or maximum > 10:
        raise ValueError("maximum must be between zero and ten")
    sources = [source] if isinstance(source, Path) else source
    if not sources or len(sources) > 8:
        raise ValueError("one to eight scanner packets are required")
    records = []
    omitted_count = 0
    for path in sources:
        if path.stat().st_size > MAX_BYTES:
            raise ValueError("advisory input exceeds size limit")
        packet = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(packet, dict):
            raise ValueError("invalid advisory packet")
        items = packet.get("records")
        omitted = packet.get("omitted_count")
        total = packet.get("total_eligible")
        if (not isinstance(items, list) or len(items) > MAX_INPUTS
                or type(omitted) is not int or omitted < 0
                or type(total) is not int or total != omitted + len(items)):
            raise ValueError("invalid advisory input list")
        records.extend(items)
        omitted_count += omitted
    candidates = []
    seen = set()
    for record in records:
        if not isinstance(record, dict) or not isinstance(record.get("finding"), dict):
            raise ValueError("invalid advisory record")
        original = CanonicalFinding.from_dict(record["finding"])
        finding = CanonicalFinding.from_dict(compact_finding(original))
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
        evidence = limit_evidence(supplied)
        candidates.append((finding, assessment, evidence))
    candidates.sort(key=lambda item: (-item[1].score, item[0].finding_id))
    advisories = [
        pipeline.advise(finding, assessment, evidence)
        for finding, assessment, evidence in candidates[:maximum]
    ]
    result = {
        "advisories": advisories,
        "pending_finding_ids": [item[0].finding_id for item in candidates[maximum:]],
        "omitted_upstream_count": omitted_count,
        "full_evidence": "Use the exact upstream scanner artifacts for omitted findings",
        "note": "Untrusted source evidence; drafts only, not patches or submitted tickets.",
    }
    write_json(pipeline.output_dir / "advisory-tickets.json", result)
    return result
