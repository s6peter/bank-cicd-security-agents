import json
from unittest.mock import Mock

import pytest

from banksec_agents.advisory_handoff import run_handoff
from banksec_agents.agents import TriageOpinion
from banksec_agents.ingest import normalize
from banksec_agents.models import Severity
from banksec_agents.pipeline import RemediationPipeline


def issue(**overrides):
    return {
        "key": "sample-issue-1",
        "rule": "python:S4502",
        "severity": "CRITICAL",
        "component": "test-project:services/api/app.py",
        "project": "test-project",
        "line": 11,
        "textRange": {"startLine": 11, "endLine": 12},
        "status": "OPEN",
        "issueStatus": "OPEN",
        "message": "Review disabled CSRF protection.",
        "type": "VULNERABILITY",
        "impacts": [{"softwareQuality": "SECURITY", "severity": "HIGH"}],
        **overrides,
    }


def test_sonar_uses_security_impact_and_does_not_invent_cve_or_reachability():
    result = normalize("sonarqube", {"issues": [issue()]})[0]
    assert result.scanner == "sonarqube"
    assert result.scanner_issue_id == "sample-issue-1"
    assert result.rule_id == "python:S4502"
    assert result.severity == Severity.HIGH
    assert result.location.path == "services/api/app.py"
    assert result.location.start_line == 11
    assert result.location.end_line == 12
    assert result.cvss is None and not result.cves and result.reachable is None
    assert not result.fixed_version and not result.component


def test_legacy_severity_filter_and_distinct_issue_identity():
    doc = {"issues": [
        issue(impacts=[], severity="BLOCKER"),
        issue(key="sample-issue-2", severity="CRITICAL"),
        issue(issueStatus="FIXED", key="closed"),
        issue(type="CODE_SMELL", impacts=[], key="non-security"),
        issue(key="sample-issue-2"),
    ]}
    results = normalize("sonarqube", doc)
    assert [x.severity for x in results] == [Severity.CRITICAL, Severity.HIGH]
    assert len({x.finding_id for x in results}) == 2
    moved = normalize("sonarqube", {"issues": [issue(line=25, textRange=None)]})[0]
    assert moved.finding_id == results[0].finding_id


@pytest.mark.parametrize("bad", [
    {"error": "failed"},
    {"issues": [issue(component="other-project:app.py")]},
    {"issues": [issue(component="test-project:../secret")]},
    {"issues": [issue(impacts=[{"softwareQuality": "SECURITY", "severity": "MYSTERY"}])]},
])
def test_sonar_rejects_invalid_evidence(bad):
    with pytest.raises(ValueError):
        normalize("sonarqube", bad)


def test_sonar_handoff_only_interprets_and_never_patches(tmp_path):
    report = tmp_path / "issues.json"
    report.write_text(json.dumps({"issues": [issue(
        impacts=[{"softwareQuality": "SECURITY", "severity": "LOW"}],
        rawSecret="DO-NOT-PASS",
    )]}))
    upstream = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "scan")
    result = upstream.run("sonarqube", report, apply=True)
    assert result["remediations"] == []
    assert result["dispositions"]["human_review"] == 1
    packet = tmp_path / "scan/advisory-inputs.json"
    assert "DO-NOT-PASS" not in packet.read_text()
    downstream = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "advisory")
    downstream.team = Mock()
    downstream.team.interpret.return_value = TriageOpinion(
        category="source", exploit_scenario="unknown", business_impact="unknown",
        evidence=["rule and source location"], uncertainties=["reachability"],
        remediation_strategy="review and test security configuration",
    )
    result = run_handoff(downstream, packet)
    draft = result["advisories"][0]
    assert draft["finding"]["scanner_issue_id"] == "sample-issue-1"
    assert draft["finding"]["start_line"] == 11
    assert draft["status"] == "draft_for_review"
    assert not draft["applied"]
    assert "SonarQube" in draft["validation_required"][0]
    downstream.team.propose_patch.assert_not_called()
    downstream.team.review.assert_not_called()
