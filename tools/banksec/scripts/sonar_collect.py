"""Collect a bounded SonarQube security snapshot and check the exact CI task gate."""

from __future__ import annotations

import argparse
import json
import os
import re
import time
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

PROJECT = "bank-cicd-security-agents"
SECURITY_METRICS = {
    "security_rating", "new_security_rating", "software_quality_security_rating",
    "new_software_quality_security_rating",
}
SAFE_KEYS = {
    "key", "rule", "severity", "component", "project", "line", "textRange",
    "message", "type", "impacts", "status", "issueStatus",
}
MAX_ISSUES = 500


def get(path, **params):
    base = os.environ["SONAR_HOST_URL"].rstrip("/")
    request = urllib.request.Request(
        base + path + "?" + urllib.parse.urlencode(params),
        headers={"Authorization": "Bearer " + os.environ["SONAR_TOKEN"]},
    )
    # Do not follow redirects or forward credentials to another host.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    with urllib.request.build_opener(NoRedirect()).open(request, timeout=30) as response:
        raw = response.read(4_000_001)
    if len(raw) > 4_000_000:
        raise ValueError("Sonar API response exceeds limit")
    return json.loads(raw)


def main_date(fetch=get):
    branches = fetch("/api/project_branches/list", project=PROJECT)["branches"]
    main = [branch for branch in branches if branch["isMain"]]
    if len(main) != 1 or main[0]["name"] != "main":
        raise ValueError("Unexpected Sonar primary branch")
    return main[0].get("analysisDate")


def metadata(path):
    fields = {}
    for line in path.read_text().splitlines():
        key, _, value = line.partition("=")
        fields[key] = value
    task = fields.get("ceTaskId", "")
    if fields.get("projectKey") != PROJECT or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", task):
        raise ValueError("Missing or invalid scanner task metadata")
    return task


def wait_task(task_id, fetch=get, sleep=time.sleep):
    deadline = time.monotonic() + 300
    while time.monotonic() < deadline:
        task = fetch("/api/ce/task", id=task_id)["task"]
        if task.get("id") != task_id or task.get("componentKey") != PROJECT:
            raise ValueError("Task does not belong to this scan")
        if task["status"] == "SUCCESS" and task.get("analysisId"):
            return task
        if task["status"] not in {"PENDING", "IN_PROGRESS"}:
            raise ValueError("Sonar analysis did not complete successfully")
        sleep(3)
    raise TimeoutError("Sonar analysis did not finish within gate timeout")


def issue_snapshot(fetch=get):
    issues = []
    total = None
    for page in range(1, 6):
        data = fetch("/api/issues/search", componentKeys=PROJECT, resolved="false",
                     impactSoftwareQualities="SECURITY", ps=100, p=page)
        paging = data["paging"]
        if total is None:
            total = paging["total"]
        if paging["total"] != total or total > MAX_ISSUES:
            raise ValueError("Sonar issue inventory changed or exceeds collection limit")
        for item in data["issues"]:
            if item.get("project") != PROJECT:
                raise ValueError("Issue from another project")
            issues.append({key: value for key, value in item.items() if key in SAFE_KEYS})
        if len(issues) >= total:
            break
    if len(issues) != total or len({item["key"] for item in issues}) != total:
        raise ValueError("Incomplete or duplicate Sonar issue inventory")
    return {"issues": issues}


def timestamp(value):
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def collect(before, task_id, sha, fetch=get, sleep=time.sleep):
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("Invalid source commit")
    task = wait_task(task_id, fetch, sleep)
    analysis_id = task["analysisId"]
    status = fetch("/api/qualitygates/project_status", analysisId=analysis_id)["projectStatus"]
    if status.get("status") not in {"OK", "ERROR"}:
        raise ValueError("Quality-gate result is unavailable")
    security_failed = status["status"] == "ERROR" and any(
        item.get("status") == "ERROR" and item.get("metricKey") in SECURITY_METRICS
        for item in status.get("conditions", [])
    )
    snapshot = {"issues": []}
    branch_date = main_date(fetch)
    # Issues search is a current-state API, not a historical snapshot. Serialize CI scans
    # and refuse the handoff if the branch timestamp changed outside this scan's window.
    # The project-analysis token deliberately cannot list historical project analyses.
    if not branch_date or branch_date == before["analysis_date"]:
        raise ValueError("Main analysis did not advance")
    if not timestamp(before["started_at"]) <= timestamp(branch_date) <= timestamp(
        task["executedAt"]
    ):
        raise ValueError("Main analysis is outside this CI scan's time window")
    if security_failed:
        snapshot = issue_snapshot(fetch)
        if not snapshot["issues"]:
            raise ValueError("Security gate failed but no matching security issues were returned")
        if main_date(fetch) != branch_date:
            raise ValueError("Main analysis changed during collection")
        current = fetch("/api/qualitygates/project_status", projectKey=PROJECT)["projectStatus"]
        if current != status:
            raise ValueError("Current main gate differs from the exact task gate")
    return {
        "source_sha": sha, "project": PROJECT, "ce_task_id": task_id,
        "analysis_id": analysis_id, "branch_analysis_date": branch_date,
        "quality_gate": status["status"], "security_failed": security_failed,
        "conditions": status.get("conditions", []),
        "issue_count": len(snapshot["issues"]),
        "snapshot_scope": "current-main; task gate exact, timestamp/race checked",
    }, snapshot


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before", type=Path, required=True)
    parser.add_argument("--task-file", type=Path)
    parser.add_argument("--sha")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.task_file is None:
        args.before.write_text(json.dumps({
            "started_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "analysis_date": main_date(),
        }))
        return
    provenance, report = collect(
        json.loads(args.before.read_text()), metadata(args.task_file), args.sha,
    )
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "sonar-analysis.json").write_text(json.dumps(provenance, indent=2))
    (args.output / "sonar-issues.json").write_text(json.dumps(report))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as out:
        out.write(f"quality_gate={provenance['quality_gate']}\n")
        out.write(f"security_failed={str(provenance['security_failed']).lower()}\n")
    print(f"Exact task quality gate: {provenance['quality_gate']}; "
          f"security findings collected: {provenance['issue_count']}")


if __name__ == "__main__":
    main()
