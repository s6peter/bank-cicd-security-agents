import importlib.util
from pathlib import Path

import pytest

spec = importlib.util.spec_from_file_location(
    "sonar_collect", Path(__file__).resolve().parents[1] / "scripts/sonar_collect.py",
)
assert spec and spec.loader
collector = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collector)


def response(path, **params):
    if path == "/api/ce/task":
        return {"task": {
            "id": "task-1", "componentKey": collector.PROJECT, "status": "SUCCESS",
            "analysisId": "analysis-1", "executedAt": "2026-12-30T12:00:09+0000",
        }}
    if path == "/api/project_branches/list":
        return {"branches": [{"isMain": True, "name": "main",
                              "analysisDate": "2026-12-30T12:00:01+0000"}]}
    if path == "/api/qualitygates/project_status":
        return {"projectStatus": {"status": "ERROR", "conditions": [
            {"metricKey": "security_rating", "status": "ERROR",
             "actualValue": "5", "errorThreshold": "1"},
        ]}}
    if path == "/api/issues/search":
        return {"paging": {"total": 1}, "issues": [{
            "key": "issue-1", "project": collector.PROJECT, "type": "VULNERABILITY",
            "message": "Review hardcoded credential", "rule": "secrets:S6698",
            "component": collector.PROJECT + ":src/main.py", "severity": "BLOCKER",
            "sourceSnippets": "never publish raw source", "line": 1,
        }]}
    raise AssertionError(path)


BEFORE = {"started_at": "2026-12-30T12:00:00+00:00",
          "analysis_date": "2026-12-29T12:00:00+00:00"}


def test_exact_gate_and_bounded_current_snapshot():
    provenance, snapshot = collector.collect(BEFORE, "task-1", "a" * 40, response)
    assert provenance["analysis_id"] == "analysis-1"
    assert provenance["quality_gate"] == "ERROR"
    assert provenance["security_failed"] is True
    assert provenance["source_sha"] == "a" * 40
    assert len(snapshot["issues"]) == 1
    assert "sourceSnippets" not in snapshot["issues"][0]


def test_scanner_error_is_not_security_gate_failure():
    def fail(path, **params):
        data = response(path, **params)
        if path == "/api/ce/task":
            data["task"]["status"] = "FAILED"
        return data

    with pytest.raises(ValueError, match="did not complete successfully"):
        collector.collect(BEFORE, "task-1", "a" * 40, fail)


def test_stale_snapshot_is_rejected():
    with pytest.raises(ValueError, match="did not advance"):
        collector.collect(
            {**BEFORE, "analysis_date": "2026-12-30T12:00:01+0000"},
            "task-1", "a" * 40, response,
        )


def test_non_security_gate_does_not_collect_issues():
    def nonsecurity(path, **params):
        if path == "/api/issues/search":
            pytest.fail("non-security gate must not collect issues")
        if path == "/api/qualitygates/project_status":
            return {"projectStatus": {"status": "ERROR", "conditions": [
                {"metricKey": "new_coverage", "status": "ERROR"},
            ]}}
        return response(path, **params)

    provenance, snapshot = collector.collect(BEFORE, "task-1", "a" * 40, nonsecurity)
    assert provenance["quality_gate"] == "ERROR"
    assert not provenance["security_failed"]
    assert snapshot["issues"] == []


def test_changed_snapshot_is_rejected():
    counter = 0

    def raced(path, **params):
        nonlocal counter
        data = response(path, **params)
        if path == "/api/project_branches/list":
            counter += 1
            if counter == 2:
                data["branches"][0]["analysisDate"] = "2026-12-30T12:00:10+0000"
        return data

    with pytest.raises(ValueError, match="changed during collection"):
        collector.collect(BEFORE, "task-1", "a" * 40, raced)
