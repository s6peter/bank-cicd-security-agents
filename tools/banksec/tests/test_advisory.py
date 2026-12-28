import json
from unittest.mock import Mock

from banksec_agents.agents import StructuredAgentOutputError, TriageOpinion
from banksec_agents.cli import main
from banksec_agents.dependency_evidence import collect_dependency_evidence
from banksec_agents.models import CanonicalFinding, Location
from banksec_agents.pipeline import RemediationPipeline


def _fixture(tmp_path):
    web = tmp_path / "services" / "web-node"
    web.mkdir(parents=True)
    (web / "package.json").write_text(json.dumps({"dependencies": {"express": "5.1.0"}}))
    (web / "package-lock.json").write_text(json.dumps({"packages": {
        "": {"dependencies": {"express": "5.1.0"}},
        "node_modules/express": {
            "version": "5.1.0", "dependencies": {"body-parser": "^2.2.0"},
        },
        "node_modules/body-parser": {"version": "2.3.0", "resolved": "private-url"},
    }}))
    scan = tmp_path / "scan.json"
    scan.write_text(json.dumps({"Results": [{
        "Target": "services/web-node/package-lock.json", "Type": "npm",
        "Vulnerabilities": [{
            "VulnerabilityID": "CVE-TEST", "PkgName": "body-parser",
            "InstalledVersion": "2.3.0", "FixedVersion": "2.4.0",
            "Severity": "HIGH", "CVSS": {"nvd": {"V3Score": 7.5}},
        }],
    }]}))
    return scan, web


def _opinion():
    return TriageOpinion(
        category="dependency", exploit_scenario="unknown",
        business_impact="unknown", evidence=["express requires body-parser"],
        uncertainties=["registry not verified"], remediation_strategy="review compatible fix",
    )


def test_human_review_advisory_cannot_patch_even_when_apply_true(tmp_path):
    scan, web = _fixture(tmp_path)
    pipeline = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "out")
    pipeline.team = Mock()
    pipeline.team.interpret.return_value = _opinion()
    original = (web / "package-lock.json").read_bytes()
    summary = pipeline.run("trivy", scan, apply=True)
    assert summary["dispositions"]["human_review"] == 1
    assert summary["remediations"] == []
    report = summary["advisories"][0]
    assert report["status"] == "draft_for_review"
    assert report["applied"] is False
    assert report["risk_score"] == 70
    assert report["finding"]["scanner_fixed_version"] == "2.4.0"
    lock = json.loads(report["dependency_evidence"]["services/web-node/package-lock.json"])
    assert lock["declared_parent_requirements"][0]["parent"] == "node_modules/express"
    assert "private-url" not in json.dumps(report)
    assert (web / "package-lock.json").read_bytes() == original
    pipeline.team.propose_patch.assert_not_called()
    pipeline.team.review.assert_not_called()
    assert pipeline.audit.verify()
    assert (tmp_path / "out/advisory-tickets.json").is_file()
    assert main(["gate", "--assessments", str(tmp_path / "out/assessments.json")]) == 1


def test_advisory_invalid_output_keeps_ticket_evidence(tmp_path):
    scan, _ = _fixture(tmp_path)
    pipeline = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "out")
    pipeline.team = Mock()
    pipeline.team.interpret.side_effect = StructuredAgentOutputError("bad output")
    summary = pipeline.run("trivy", scan)
    assert summary["advisories"][0]["status"] == "agent_output_unavailable"
    assert summary["advisories"][0]["applied"] is False
    assert summary["advisories"][0]["finding"]["component"] == "body-parser"
    pipeline.team.propose_patch.assert_not_called()


def test_advisory_cap_and_no_bedrock(tmp_path):
    scan, _ = _fixture(tmp_path)
    pipeline = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "out")
    summary = pipeline.run("trivy", scan)
    assert len(summary["pending_advisory_finding_ids"]) == 1
    assert summary["advisories"] == []
    pipeline.team = Mock()
    summary = pipeline.run("trivy", scan, maximum_advisories=0)
    assert len(summary["pending_advisory_finding_ids"]) == 1
    pipeline.team.interpret.assert_not_called()


def test_go_advisory_evidence_and_escape(tmp_path):
    path = tmp_path / "go.mod"
    path.write_text(
        "module example\ngo 1.25.0\nrequire (\n golang.org/x/text v0.39.0 // indirect\n)\n"
    )
    finding = CanonicalFinding.create(
        scanner="trivy", rule_id="CVE-test", title="test", description="test",
        severity="high", component="golang.org/x/text",
        location=Location(path="go.mod"),
    )
    evidence = json.loads(collect_dependency_evidence(tmp_path, finding)["go.mod"])
    assert "golang.org/x/text v0.39.0 // indirect" in evidence["matching_declarations"]
    finding.location.path = "../go.mod"
    assert collect_dependency_evidence(tmp_path, finding) == {}


def test_integrated_handoff_keeps_upstream_gate_failed(tmp_path):
    from banksec_agents.advisory_handoff import run_handoff

    scan, web = _fixture(tmp_path)
    upstream = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "scan-output")
    upstream.run("trivy", scan)
    assert main(["gate", "--assessments", str(tmp_path / "scan-output/assessments.json")]) == 1
    original = (web / "package-lock.json").read_bytes()
    downstream = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "ai-output")
    downstream.team = Mock()
    downstream.team.interpret.return_value = _opinion()
    result = run_handoff(downstream, tmp_path / "scan-output/advisory-inputs.json")
    assert len(result["advisories"]) == 1
    assert result["advisories"][0]["risk_score"] == 70
    assert result["advisories"][0]["applied"] is False
    assert result["advisories"][0]["status"] == "draft_for_review"
    downstream.team.propose_patch.assert_not_called()
    downstream.team.review.assert_not_called()
    assert (web / "package-lock.json").read_bytes() == original


def test_large_scan_packet_only_contains_bounded_vulnerabilities(tmp_path):
    from banksec_agents.advisory_packet import MAX_BYTES, write_packet

    findings = [
        CanonicalFinding.create(
            scanner="trivy", rule_id=f"CVE-{index}", title="test",
            description="x" * 20_000, severity="high",
            component="body-parser", installed_version="2.3.0", fixed_version="2.4.0",
        )
        for index in range(150)
    ]
    path = tmp_path / "advisory-inputs.json"
    packet = write_packet(path, tmp_path, findings)
    assert path.stat().st_size <= MAX_BYTES
    assert packet["total_eligible"] == 150
    assert len(packet["records"]) == 100
    assert packet["omitted_count"] == 50
    assert packet["records"][0]["finding"]["component"] == "body-parser"
    assert len(packet["records"][0]["finding"]["description"]) < 20_000
    assert "raw" not in packet["records"][0]["finding"]
    assert findings[0].description == "x" * 20_000


def test_multiple_source_and_image_packets_share_global_budget(tmp_path):
    from banksec_agents.advisory_handoff import run_handoff

    scan, _ = _fixture(tmp_path)
    source = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "source")
    source.run("trivy", scan)
    image = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "image")
    image.run("trivy", scan, image_service="web-node")
    downstream = RemediationPipeline(repo=tmp_path, output_dir=tmp_path / "ai")
    downstream.team = Mock()
    downstream.team.interpret.return_value = _opinion()
    result = run_handoff(downstream, [
        tmp_path / "source/advisory-inputs.json", tmp_path / "image/advisory-inputs.json",
    ], maximum=1)
    assert len(result["advisories"]) == 1
    assert len(result["pending_finding_ids"]) == 1
    assert downstream.team.interpret.call_count == 1
    downstream.team.propose_patch.assert_not_called()
    evidence = json.loads((tmp_path / "image/findings.json").read_text())
    assert evidence[0]["location"]["path"] == "services/web-node/Dockerfile"


def test_dependency_snapshot_retains_purls_and_relationships(tmp_path):
    import importlib.util
    from pathlib import Path

    script = Path(__file__).resolve().parents[1] / "scripts/sbom_snapshot.py"
    spec = importlib.util.spec_from_file_location("snapshot_script", script)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    a, b = "pkg:npm/express@5.1.0", "pkg:npm/body-parser@2.3.0"
    doc = {"bomFormat": "CycloneDX", "components": [
        {"bom-ref": "a", "purl": a}, {"bom-ref": "b", "purl": b},
    ], "dependencies": [{"ref": "a", "dependsOn": ["b"]}]}
    snap = module.snapshot(doc, "web-node", "a" * 40, "refs/heads/main", "1", "o/r")
    packages = snap["manifests"]["built-image:web-node"]["resolved"]
    assert packages[a]["dependencies"] == [b]
    assert packages[b]["package_url"] == b
    assert snap["job"]["correlator"] == "banksec-image-web-node"
