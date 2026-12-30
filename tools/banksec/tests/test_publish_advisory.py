import json
from unittest.mock import patch

import pytest

from banksec_agents.publish_advisory import (
    dojo_document,
    normalized,
    publish_dojo,
    publish_jira,
)


def evidence(band="critical"):
    return {"advisories": [{
        "finding_id": "a" * 20, "applied": False, "human_review_required": True,
        "risk_band": band, "risk_score": 90, "finding": {
            "scanner": "sonarqube", "rule_id": "secrets:S6698",
            "scanner_severity": band, "location": "services/main.py", "start_line": 17,
            "scanner_issue_id": "example-issue",
        },
        "ai_recommendation": {
            "category": "Secret exposure", "remediation_strategy": "Use a managed secret",
            "uncertainties": ["Reachability unverified"],
        },
        "validation_required": ["Rerun the scanner"],
    }]}


def test_reports_keep_scanner_identity_and_human_review():
    result = normalized(evidence(), "123", "456")
    item = dojo_document(result)["findings"][0]
    assert item["unique_id_from_tool"] == "a" * 20
    assert item["verified"] is False
    assert "AI advisory (unverified" in item["mitigation"]
    assert "actions/runs/123" in item["references"]
    assert "Use a managed secret" in item["mitigation"]
    rerun = dojo_document(normalized(evidence(), "789", "999"))["findings"][0]
    assert rerun["description"] == item["description"]
    assert rerun["title"] == item["title"]


def test_reject_applied_or_duplicate_reports():
    report = evidence()
    report["advisories"][0]["applied"] = True
    with pytest.raises(ValueError):
        normalized(report, "123", "456")
    report = evidence()
    report["advisories"].append(report["advisories"][0])
    with pytest.raises(ValueError):
        normalized(report, "123", "456")


def test_reimport_never_closes_absent_findings():
    findings = normalized(evidence(), "123", "456")
    with patch("banksec_agents.publish_advisory.request_json") as request:
        request.side_effect = [
            {"results": [{"id": 4, "title": "BankSec filtered AI advisory evidence"}]},
            {"test": 4}, {"results": [{"unique_id_from_tool": "a" * 20, "id": 5}]},
        ]
        assert publish_dojo(findings, "http://100.64.0.1:8080", "fake", 4) == {"a" * 20: 5}
        args = request.call_args_list[1].args
        assert args[0].endswith("/reimport-scan/")
        assert b'name="close_old_findings"\r\n\r\nfalse' in args[3]
        assert b'name="push_to_jira"\r\n\r\nfalse' in args[3]


@pytest.mark.parametrize("band, priority_id", [("critical", "1"), ("high", "2")])
def test_jira_create_then_update_same_key(monkeypatch, band, priority_id):
    for key, value in {
        "BANKSEC_JIRA_CLOUD_ID": "12345678-1234-1234-1234-123456789012",
        "BANKSEC_JIRA_PROJECT": "KAN", "BANKSEC_JIRA_ISSUE_TYPE": "10006",
        "BANKSEC_JIRA_EMAIL": "example@example.invalid",
    }.items():
        monkeypatch.setenv(key, value)
    result = normalized(evidence(band), "123", "456")
    with patch("banksec_agents.publish_advisory.request_json") as request:
        request.side_effect = [{"issues": []}, {"key": "KAN-1"}]
        assert publish_jira(result, {"a" * 20: 5}, "fake") == {"a" * 20: "KAN-1"}
        fields = json.loads(request.call_args_list[1].args[3])["fields"]
        assert fields["labels"] == ["banksec-" + "a" * 20]
        assert fields["project"] == {"key": "KAN"}
        assert fields["description"]["type"] == "doc"
        assert fields["priority"] == {"id": priority_id}
    with patch("banksec_agents.publish_advisory.request_json") as request:
        request.side_effect = [{"issues": [{"key": "KAN-1"}]}, {}]
        assert publish_jira(result, {"a" * 20: 5}, "fake") == {"a" * 20: "KAN-1"}
        assert request.call_args_list[1].args[2] == "PUT"
        fields = json.loads(request.call_args_list[1].args[3])["fields"]
        assert "status" not in fields
        assert fields["priority"] == {"id": priority_id}


def test_jira_skips_nonblocking_findings(monkeypatch):
    for key, value in {
        "BANKSEC_JIRA_CLOUD_ID": "12345678-1234-1234-1234-123456789012",
        "BANKSEC_JIRA_PROJECT": "KAN", "BANKSEC_JIRA_ISSUE_TYPE": "10006",
        "BANKSEC_JIRA_EMAIL": "example@example.invalid",
    }.items():
        monkeypatch.setenv(key, value)
    with patch("banksec_agents.publish_advisory.request_json") as request:
        assert publish_jira(normalized(evidence("medium"), "1", "2"), {}, "fake") == {}
        request.assert_not_called()

@pytest.mark.parametrize("destination", ["http://203.0.113.10:8080", "http://100.64.0.1:9000"])
def test_dojo_network_policy_rejects_unapproved_destinations(destination):
    findings = normalized(evidence(), "123", "456")
    with patch("banksec_agents.publish_advisory.request_json") as request:
        with pytest.raises(ValueError, match="unexpected lab DefectDojo destination"):
            publish_dojo(findings, destination, "fake", 4)
        request.assert_not_called()
