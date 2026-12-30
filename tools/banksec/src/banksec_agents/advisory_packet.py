"""Compact, risk-prioritized evidence packets; the raw report remains archived."""

from __future__ import annotations

import json
from pathlib import Path

from .dependency_evidence import collect_dependency_evidence
from .models import CanonicalFinding

MAX_BYTES = 2_000_000
MAX_INPUTS = 100
MAX_EVIDENCE_CHARS = 8_000
MAX_DESCRIPTION_CHARS = 2_000


def compact_finding(finding: CanonicalFinding) -> dict:
    # A CanonicalFinding contains only a vulnerability record, never package inventory.
    data = finding.to_dict(include_raw=False)
    data["description"] = data["description"][:MAX_DESCRIPTION_CHARS]
    data["title"] = data["title"][:500]
    data["references"] = [value[:500] for value in data["references"][:5]]
    return data


def limit_evidence(evidence: dict) -> dict[str, str]:
    result = {}
    budget = MAX_EVIDENCE_CHARS
    for key, value in evidence.items():
        path = Path(key)
        if (path.is_absolute() or ".." in path.parts or len(key) > 500
                or path.name not in {"package.json", "package-lock.json", "go.mod"}
                or not isinstance(value, str)):
            continue
        # Don't truncate a structured JSON document mid-field; omit it and use full evidence.
        if len(value) > budget:
            continue
        result[key] = value
        budget -= len(value)
    return result


def write_packet(destination: Path, repo: Path, findings: list[CanonicalFinding]) -> dict:
    """Preserve stable finding IDs and a complete source-of-truth scan for deferred work."""
    packet: dict = {
        "records": [],
        "total_eligible": len(findings),
        "omitted_count": len(findings),
        "full_evidence": "findings.json and assessments.json in the upstream scanner artifact",
    }
    for finding in findings:
        if len(packet["records"]) >= MAX_INPUTS:
            break
        record = {
            "finding": compact_finding(finding),
            "dependency_evidence": limit_evidence(collect_dependency_evidence(repo, finding)),
        }
        # Limit each finding independently as well as the whole serialized packet.
        if len(json.dumps(record, ensure_ascii=True).encode("utf-8")) > 18_000:
            continue
        packet["records"].append(record)
        packet["omitted_count"] -= 1
        if len(json.dumps(packet, ensure_ascii=True).encode("utf-8")) > MAX_BYTES - 100:
            packet["records"].pop()
            packet["omitted_count"] += 1
            break
    destination.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(packet, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_BYTES:
        raise ValueError("advisory packet exceeds size limit")
    destination.write_bytes(payload)
    return packet
