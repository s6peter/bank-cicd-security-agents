"""Translate SonarQube issue-search records into read-only SAST findings."""

from __future__ import annotations

import hashlib
from pathlib import PurePosixPath
from typing import Any

from .models import CanonicalFinding, Location, Severity

# Standard severity and multi-quality security-impact severity are not CVSS.
_SEVERITY = {
    "BLOCKER": Severity.CRITICAL,
    "CRITICAL": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "MAJOR": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "MINOR": Severity.LOW,
    "LOW": Severity.LOW,
    "INFO": Severity.INFO,
}
_RANK = {item: index for index, item in enumerate(Severity)}


def parse_sonarqube(document: dict[str, Any]) -> list[CanonicalFinding]:
    """Keep distinct source issues; never infer package fixes, CVSS or reachability."""
    issues = document.get("issues")
    if not isinstance(issues, list):
        raise ValueError("SonarQube report must contain an issues list")
    findings = []
    seen = set()
    for item in issues:
        if not isinstance(item, dict):
            raise ValueError("Invalid SonarQube issue")
        if item.get("status") in {"RESOLVED", "CLOSED"} or item.get("issueStatus") in {
            "FIXED", "ACCEPTED", "FALSE_POSITIVE", "RESOLVED", "CLOSED",
        }:
            continue
        impacts = item.get("impacts") or []
        security = [
            impact.get("severity") for impact in impacts
            if isinstance(impact, dict) and impact.get("softwareQuality") == "SECURITY"
        ]
        if item.get("type") != "VULNERABILITY" and not security:
            continue
        values = security or [item.get("severity")]
        if any(value not in _SEVERITY for value in values):
            raise ValueError("Unrecognized SonarQube security severity")
        severity = max((_SEVERITY[value] for value in values), key=_RANK.__getitem__)
        project = item.get("project")
        key = item.get("key")
        rule = item.get("rule")
        component = item.get("component")
        message = item.get("message")
        if not all(isinstance(v, str) and v for v in (project, key, rule, component, message)):
            raise ValueError("SonarQube issue lacks key, project, rule, component or message")
        if not component.startswith(project + ":"):
            raise ValueError("SonarQube issue component does not belong to its project")
        path = component[len(project) + 1:]
        if (not path or PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts
                or "\\" in path or any(ord(char) < 32 for char in path)):
            raise ValueError("SonarQube component is not a safe repository-relative path")
        identity = hashlib.sha256(f"sonarqube|{project}|{key}".encode()).hexdigest()[:20]
        if identity in seen:
            continue
        seen.add(identity)
        region = item.get("textRange") or {}
        start = region.get("startLine", item.get("line", 1)) or 1
        end = region.get("endLine", start) or start
        if type(start) is not int or type(end) is not int or not 1 <= start <= end:
            raise ValueError("Invalid SonarQube source line range")
        findings.append(CanonicalFinding.create(
            finding_id=identity, scanner="sonarqube", scanner_issue_id=key,
            rule_id=rule, title=rule, description=message, severity=severity,
            location=Location(path=path, start_line=start, end_line=end),
        ))
    return findings
