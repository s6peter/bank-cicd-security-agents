"""Convert a built-image CycloneDX SBOM to GitHub's dependency snapshot format."""

from __future__ import annotations

import datetime
import json
import os
import sys
from pathlib import Path
from typing import Any


def snapshot(
    sbom: dict[str, Any], service: str, sha: str, ref: str, run_id: str, repo: str,
) -> dict[str, Any]:
    if sbom.get("bomFormat") != "CycloneDX":
        raise ValueError("expected a CycloneDX SBOM")
    if service not in {"api-python", "web-node", "worker-go"}:
        raise ValueError("unknown application service")
    resolved = {}
    refs = {}
    for component in sbom.get("components", []):
        purl = component.get("purl")
        if not isinstance(purl, str) or not purl.startswith("pkg:"):
            continue
        resolved[purl] = {"package_url": purl, "scope": "runtime"}
        if isinstance(component.get("bom-ref"), str):
            refs[component["bom-ref"]] = purl
    if not resolved:
        raise ValueError("image SBOM contained no package URLs")
    for edge in sbom.get("dependencies", []):
        current = refs.get(edge.get("ref"))
        if current:
            children = {refs[ref] for ref in edge.get("dependsOn", []) if ref in refs}
            resolved[current]["dependencies"] = sorted(children)
    return {
        "version": 0,
        "sha": sha,
        "ref": ref,
        "job": {
            "id": run_id, "correlator": f"banksec-image-{service}",
            "html_url": f"https://github.com/{repo}/actions/runs/{run_id}",
        },
        "detector": {
            "name": "banksec-built-image-sbom",
            "version": "1.0.0",
            "url": "https://github.com/anchore/syft",
        },
        "scanned": datetime.datetime.now(datetime.UTC).isoformat(),
        "manifests": {
            f"built-image:{service}": {
                "name": f"built-image:{service}",
                "file": {"source_location": f"services/{service}/Dockerfile"},
                "resolved": resolved,
            },
        },
    }


if __name__ == "__main__":
    doc = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps(snapshot(
        doc, sys.argv[2], os.environ["GITHUB_SHA"], os.environ["GITHUB_REF"],
        os.environ["GITHUB_RUN_ID"], os.environ["GITHUB_REPOSITORY"],
    )))
