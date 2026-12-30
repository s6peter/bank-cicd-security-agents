"""Publish trusted-main, filtered advisory evidence without changing release decisions."""
from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import os
import re
import uuid
from importlib.resources import files
from pathlib import Path
from typing import Any
from urllib.error import HTTPError
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

import boto3

REPO = "s6peter/bank-cicd-security-agents"
SEVERITIES = {"critical", "high", "medium", "low", "info"}
MAX_BYTES = 2_000_000
REPORTING_POLICY = json.loads(
    files("banksec_agents").joinpath("resources", "policies", "reporting-network.json")
    .read_text(encoding="utf-8")
)
DOJO_NETWORK = ipaddress.ip_network(REPORTING_POLICY["defectdojo_allowed_cidr"])


class NoRedirect(HTTPRedirectHandler):
    """Never forward credentials to a redirect target."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def request_json(
    url: str, authorization: str, method: str = "GET", data: bytes | None = None,
    content_type: str = "application/json",
) -> dict[str, Any]:
    req = Request(url, data=data, method=method, headers={
        "Authorization": authorization, "Content-Type": content_type,
        "Accept": "application/json",
    })
    try:
        with build_opener(NoRedirect()).open(req, timeout=45) as response:
            raw = response.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("reporting API response exceeds limit")
            return json.loads(raw) if raw else {}
    except HTTPError as exc:
        # Do not print response bodies, authentication headers, or scanner evidence.
        raise RuntimeError(f"Reporting API returned HTTP {exc.code} for {method}") from None


def text(value: Any, maximum: int = 2000) -> str:
    if isinstance(value, list):
        value = "\n".join(str(item) for item in value)
    return str(value or "")[:maximum]


def normalized(report: dict[str, Any], source_run: str, advisory_run: str) -> list[dict]:
    if not source_run.isdecimal() or not advisory_run.isdecimal():
        raise ValueError("invalid run identity")
    entries = report.get("advisories")
    if not isinstance(entries, list) or not 0 < len(entries) <= 10:
        raise ValueError("expected bounded nonempty advisory list")
    results = []
    seen = set()
    for entry in entries:
        if entry.get("applied") is not False or not entry.get("human_review_required"):
            raise ValueError("report must contain unapplied human-review drafts")
        fid = entry["finding_id"]
        finding = entry["finding"]
        severity = finding["scanner_severity"]
        band = entry["risk_band"]
        if not re.fullmatch(r"[a-f0-9]{20}", fid) or fid in seen:
            raise ValueError("invalid or duplicate finding identity")
        if severity not in SEVERITIES or band not in SEVERITIES:
            raise ValueError("invalid severity")
        seen.add(fid)
        scanner = text(finding["scanner"], 40)
        rule = text(finding["rule_id"], 100)
        location = text(finding.get("location"), 300)
        line = finding.get("start_line") or 0
        if type(line) is not int or not 0 <= line < 10_000_000:
            raise ValueError("invalid line")
        # Only the pre-sanitized scanner metadata and the bounded advisory fields
        # are used; raw reports, source snippets and credentials never leave CI.
        recommendation = entry.get("ai_recommendation") or {}
        if not isinstance(recommendation, dict):
            raise ValueError("invalid advisory")
        source = f"https://github.com/{REPO}/actions/runs/{source_run}"
        advisory = f"https://github.com/{REPO}/actions/runs/{advisory_run}"
        description = (
            f"Scanner: {scanner}; rule: {rule}; severity: {severity}.\n"
            f"Location: {location}:{line}\n"
            f"Scanner finding: {text(finding.get('scanner_issue_id'), 100)}\n"
            f"Component: {text(finding.get('component'), 200)} "
            f"{text(finding.get('installed_version'), 100)}\n"
            f"CVEs: {text(finding.get('cves'), 500)}\n"
            f"Deterministic BankSec risk: {band} ({entry['risk_score']}).\n\n"
            "AI advisory (unverified; human review required):\n"
            f"Category: {text(recommendation.get('category'))}\n"
            f"Business impact: {text(recommendation.get('business_impact'))}\n"
            f"Exploit scenario: {text(recommendation.get('exploit_scenario'))}\n"
            f"Uncertainties: {text(recommendation.get('uncertainties'))}\n\n"
            f"Validation: {text(entry.get('validation_required'))}\n"
            f"Source scan: {source}\nAI advisory: {advisory}\n"
            "Release remains blocked until the required security gates pass."
        )
        results.append({
            "id": fid, "band": band, "severity": severity.title(), "rule": rule,
            "title": f"{scanner}: {rule} at {location or finding.get('component', 'dependency')}"
                     [:250],
            "description": description, "mitigation": text(
                recommendation.get("remediation_strategy") or "Manual investigation required."
            ),
            "impact": text(recommendation.get("business_impact")),
            "path": location, "line": line, "scanner": scanner, "source": source,
            "advisory": advisory,
        })
    return results


def dojo_document(results: list[dict]) -> dict:
    return {"findings": [{
        "title": item["title"], "severity": item["severity"],
        # Generic Findings Import hashes title/line/path/description. Make
        # the description deterministic, not dependent on a model or run ID.
        "description": (
            f"BankSec finding {item['id']} from {item['scanner']}: {item['rule']}. "
            "See mitigation and references for the initial AI advisory."
        ),
        "mitigation": item["description"] + "\n\nRecommended fix: " + item["mitigation"],
        "impact": item["impact"], "file_path": item["path"][:255],
        "line": item["line"], "unique_id_from_tool": item["id"],
        "vuln_id_from_tool": item["rule"], "active": True, "verified": False,
        "static_finding": item["scanner"] in {"sonarqube", "semgrep"},
        "references": item["source"] + "\n" + item["advisory"],
    } for item in results]}


def multipart(fields: dict[str, str], document: dict) -> tuple[bytes, str]:
    boundary = uuid.uuid4().hex
    chunks = []
    for key, value in fields.items():
        chunks.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n'
            f'{value}\r\n'.encode()
        )
    chunks.append(
        f'--{boundary}\r\nContent-Disposition: form-data; name="file"; '
        'filename="banksec-advisory.json"\r\nContent-Type: application/json\r\n\r\n'
        .encode() + json.dumps(document).encode() + f"\r\n--{boundary}--\r\n".encode()
    )
    return b"".join(chunks), f"multipart/form-data; boundary={boundary}"


def publish_dojo(results: list[dict], url: str, token: str, engagement: int) -> dict[str, int]:
    parsed = urlsplit(url)
    if (parsed.scheme != "http" or parsed.port != 8080 or parsed.path
            or parsed.query or parsed.fragment or parsed.username or parsed.password
            or ipaddress.ip_address(parsed.hostname or "")
            not in DOJO_NETWORK
            or engagement <= 0):
        raise ValueError("unexpected lab DefectDojo destination")
    base = url + "/api/v2"
    auth = "Token " + token
    title = "BankSec filtered AI advisory evidence"
    target = request_json(
        base + "/tests/?" + urlencode({"engagement": engagement, "title": title}), auth
    )
    matches = [t for t in target["results"] if t["title"] == title]
    if len(matches) > 1:
        raise ValueError("ambiguous DefectDojo test; refusing duplicate import")
    fields = {
        "scan_type": "Generic Findings Import", "engagement": str(engagement),
        "test_title": title, "active": "true", "verified": "false",
        "push_to_jira": "false", "auto_create_context": "false",
        "build_id": results[0]["source"].rsplit("/", 1)[-1], "branch_tag": "main",
        # This is a filtered shortlist, never evidence of resolution.
        "close_old_findings": "false", "minimum_severity": "Info",
    }
    endpoint = "/import-scan/"
    if matches:
        fields["test"] = str(matches[0]["id"])
        endpoint = "/reimport-scan/"
    data, content_type = multipart(fields, dojo_document(results))
    output = request_json(base + endpoint, auth, "POST", data, content_type)
    test_id = matches[0]["id"] if matches else output["test"]
    if isinstance(test_id, dict):
        test_id = test_id["id"]
    # Resolve each exact finding in this test; never guess IDs from titles.
    found = request_json(base + "/findings/?" + urlencode({
        "test": test_id, "limit": 100,
    }), auth)
    ids = {x["unique_id_from_tool"]: x["id"] for x in found["results"]}
    if not all(item["id"] in ids for item in results):
        raise ValueError("not all advisory findings were found after import")
    return {item["id"]: ids[item["id"]] for item in results}


def adf(content: str) -> dict:
    return {"type": "doc", "version": 1, "content": [
        {"type": "paragraph", "content": [{"type": "text", "text": line}]}
        for line in content.splitlines() if line
    ]}


def publish_jira(results: list[dict], dojo_ids: dict[str, int], token: str) -> dict[str, str]:
    cloud = os.environ["BANKSEC_JIRA_CLOUD_ID"]
    project = os.environ["BANKSEC_JIRA_PROJECT"]
    issue_type = os.environ["BANKSEC_JIRA_ISSUE_TYPE"]
    email = os.environ["BANKSEC_JIRA_EMAIL"]
    if (not re.fullmatch(r"[a-f0-9-]{36}", cloud)
            or not re.fullmatch(r"[A-Z][A-Z0-9]+", project)):
        raise ValueError("unexpected Jira destination")
    auth = "Basic " + base64.b64encode(f"{email}:{token}".encode()).decode()
    base = f"https://api.atlassian.com/ex/jira/{cloud}/rest/api/3"
    tickets = {}
    for item in results:
        if item["band"] not in {"critical", "high"}:
            continue
        label = "banksec-" + item["id"]
        query = {"jql": f'project = {project} AND labels = "{label}"',
                 "fields": ["key"], "maxResults": 10}
        existing = request_json(
            base + "/search/jql", auth, "POST", json.dumps(query).encode()
        )["issues"]
        if len(existing) > 1:
            raise ValueError("duplicate Jira labels; manual intervention required")
        description = (
            item["description"] + "\n\nRecommended remediation (review before applying):\n"
            + item["mitigation"] + "\n\n"
            f"DefectDojo finding ID: {dojo_ids[item['id']]} (private lab dashboard)"
        )
        # BankSec Jira priority IDs were verified against the target site.
        # Use the deterministic risk band, not model-generated severity text.
        fields = {
            "summary": f"[BankSec {item['band'].upper()}] {item['title']}"[:250],
            "description": adf(description),
            "priority": {"id": {"critical": "1", "high": "2"}[item["band"]]},
        }
        if existing:
            key = existing[0]["key"]
            if not re.fullmatch(rf"{project}-\d+", key):
                raise ValueError("unexpected issue key")
            request_json(
                base + "/issue/" + key, auth, "PUT", json.dumps({"fields": fields}).encode()
            )
        else:
            fields.update({
                "project": {"key": project}, "issuetype": {"id": issue_type}, "labels": [label],
            })
            created = request_json(
                base + "/issue", auth, "POST", json.dumps({"fields": fields}).encode()
            )
            key = created["key"]
        if not re.fullmatch(rf"{project}-\d+", key):
            raise ValueError("unexpected Jira issue key")
        tickets[item["id"]] = key
    return tickets


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("report", type=Path)
    parser.add_argument("--source-run", required=True)
    parser.add_argument("--advisory-run", required=True)
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    if args.report.stat().st_size > MAX_BYTES:
        raise ValueError("advisory exceeds size limit")
    results = normalized(json.loads(args.report.read_text()), args.source_run, args.advisory_run)
    sm = boto3.client("secretsmanager", region_name="us-east-1")
    dojo_token = sm.get_secret_value(SecretId=os.environ["BANKSEC_DOJO_SECRET_ID"])["SecretString"]
    jira_token = sm.get_secret_value(SecretId=os.environ["BANKSEC_JIRA_SECRET_ID"])["SecretString"]
    dojo_ids = publish_dojo(
        results, os.environ["BANKSEC_DOJO_URL"], dojo_token,
        int(os.environ["BANKSEC_DOJO_ENGAGEMENT"]),
    )
    tickets = publish_jira(results, dojo_ids, jira_token)
    with args.summary.open("a", encoding="utf-8") as out:
        print("## Centralized security reporting (release gate unchanged)", file=out)
        print(
            f"DefectDojo: {len(dojo_ids)} advisory findings. Jira: {len(tickets)} tickets.",
            file=out,
        )
        print("| Finding | DefectDojo ID | Jira issue |\n|---|---|---|", file=out)
        for fid, did in dojo_ids.items():
            jira = tickets.get(fid, "Below ticket threshold")
            print(f"| {fid} | {did} | {jira} |", file=out)


if __name__ == "__main__":
    main()
