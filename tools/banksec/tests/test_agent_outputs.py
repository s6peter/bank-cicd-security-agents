import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from banksec_agents import cli
from banksec_agents.agents import (
    PatchReview,
    StructuredAgentOutputError,
    TriageOpinion,
    _invoke_structured,
)
from banksec_agents.models import Disposition, RiskAssessment, Severity
from banksec_agents.pipeline import RemediationPipeline


def _result(output=None, text=None, reason="end_turn"):
    return SimpleNamespace(
        structured_output=output,
        stop_reason=reason,
        message={"content": [{"text": text}]} if text is not None else {"content": []},
    )


def _opinion():
    return TriageOpinion(
        category="dependency", exploit_scenario="unknown", business_impact="unknown",
        evidence=[], uncertainties=["not enough evidence"], remediation_strategy="review",
    )


def test_structured_output_passes_without_retry():
    opinion = _opinion()
    agent = Mock(return_value=_result(opinion))
    assert _invoke_structured(agent, "request", TriageOpinion) == opinion
    agent.assert_called_once_with("request", structured_output_model=TriageOpinion)


def test_missing_output_retries_with_schema():
    opinion = _opinion()
    agent = Mock(side_effect=[_result(), _result(opinion)])
    assert _invoke_structured(agent, "request", TriageOpinion) == opinion
    assert agent.call_count == 2
    assert "schema" in agent.call_args.args[0]


def test_complete_json_text_is_validated():
    expected = PatchReview(approved=False, reasons=["uncertain"], required_tests=[])
    agent = Mock(return_value=_result(text=expected.model_dump_json()))
    assert _invoke_structured(agent, "request", PatchReview) == expected
    assert agent.call_count == 1


def test_non_json_or_wrong_type_fails_closed():
    agent = Mock(side_effect=[_result(text="unstructured"), _result(text=json.dumps({
        "approved": "true", "reasons": [], "required_tests": [],
    }))])
    with pytest.raises(StructuredAgentOutputError, match="two attempts"):
        _invoke_structured(agent, "request", PatchReview)
    assert agent.call_count == 2


def test_guardrail_never_retries_or_parses():
    output = PatchReview(approved=True, reasons=[], required_tests=[])
    agent = Mock(return_value=_result(output=output, reason="guardrail_intervened"))
    with pytest.raises(StructuredAgentOutputError, match="blocked"):
        _invoke_structured(agent, "request", PatchReview)
    agent.assert_called_once()


def test_missing_triage_records_human_review_and_does_not_propose_patch(tmp_path):
    from banksec_agents.models import CanonicalFinding

    pipeline = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "artifacts")
    pipeline.team = Mock()
    pipeline.team.interpret.side_effect = StructuredAgentOutputError("No valid triage")
    finding = CanonicalFinding.create(
        finding_id="test-finding", scanner="trivy", rule_id="CVE-test",
        title="test", description="test", severity="medium",
    )
    assessment = RiskAssessment(
        finding.finding_id, 40, Severity.MEDIUM, [], Disposition.AUTO_PATCH,
    )
    outcome = pipeline.remediate(finding, assessment, apply=True)
    assert outcome["status"] == "agent_output_unavailable"
    assert outcome["applied"] is False
    assert outcome["human_review_required"] is True
    pipeline.team.propose_patch.assert_not_called()
    pipeline.team.review.assert_not_called()
    assert pipeline.audit.verify()


def test_cli_returns_nonzero_when_agent_output_unavailable(monkeypatch, tmp_path):
    pipeline = Mock()
    pipeline.run.return_value = {"remediations": [{"status": "agent_output_unavailable"}]}
    monkeypatch.setattr(cli, "RemediationPipeline", Mock(return_value=pipeline))
    assert cli.main(["run", "--scanner", "trivy", "--scan", str(tmp_path / "scan.json")]) == 1


def test_sdk_structured_output_exception_is_handled():
    from strands.types.exceptions import StructuredOutputException

    agent = Mock(side_effect=StructuredOutputException("Invalid model output"))
    with pytest.raises(StructuredAgentOutputError, match="two attempts"):
        _invoke_structured(agent, "request", TriageOpinion)
    assert agent.call_count == 2
