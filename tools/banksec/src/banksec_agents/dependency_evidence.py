"""Bounded, read-only manifest evidence for advisory triage."""

from __future__ import annotations

import json
from pathlib import Path

from .models import CanonicalFinding

MAX_MANIFEST_BYTES = 500_000
MAX_MATCHES = 20


def _read(root: Path, relative: Path) -> str | None:
    if relative.is_absolute() or ".." in relative.parts:
        return None
    target = (root / relative).resolve()
    if root not in target.parents or not target.is_file():
        return None
    if target.stat().st_size > MAX_MANIFEST_BYTES:
        return None
    try:
        return target.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return None


def _json(root: Path, path: Path) -> dict:
    raw = _read(root, path)
    if raw is None:
        return {}
    try:
        value = json.loads(raw)
    except ValueError:
        return {}
    return value if isinstance(value, dict) else {}


def collect_dependency_evidence(
    repo: Path, finding: CanonicalFinding,
) -> dict[str, str]:
    """Send only relevant dependency metadata, not a whole lockfile or source tree."""
    root = repo.resolve()
    location = Path(finding.location.path)
    if location.is_absolute() or ".." in location.parts or not finding.component:
        return {}
    component = finding.component
    folder = location.parent
    output: dict[str, str] = {}
    if location.name in {"package-lock.json", "package.json"}:
        lock_path = folder / "package-lock.json"
        manifest_path = folder / "package.json"
        manifest = _json(root, manifest_path)
        direct = {
            field: manifest[field][component]
            for field in ("dependencies", "devDependencies", "optionalDependencies")
            if isinstance(manifest.get(field), dict) and component in manifest[field]
        }
        if manifest:
            direct_dependencies = manifest.get("dependencies", {})
            if not isinstance(direct_dependencies, dict):
                direct_dependencies = {}
            output[manifest_path.as_posix()] = json.dumps({
                "declared_direct": direct,
                "direct_dependency_names": sorted(
                    name for name in direct_dependencies
                )[:MAX_MATCHES],
            })
        packages = _json(root, lock_path).get("packages", {})
        matches = []
        parents = []
        if isinstance(packages, dict):
            for path, entry in packages.items():
                if not isinstance(entry, dict):
                    continue
                if (path == f"node_modules/{component}" or path.endswith(
                    f"/node_modules/{component}"
                )) and len(matches) < MAX_MATCHES:
                    matches.append({"path": path, "version": entry.get("version")})
                if not path:
                    continue
                for field in ("dependencies", "optionalDependencies", "peerDependencies"):
                    dependencies = entry.get(field, {})
                    if (isinstance(dependencies, dict) and component in dependencies
                            and len(parents) < MAX_MATCHES):
                        parents.append({
                            "parent": path, "parent_version": entry.get("version"),
                            "relationship": field, "requested": dependencies[component],
                        })
        if matches or parents:
            output[lock_path.as_posix()] = json.dumps({
                "resolved_entries": matches, "declared_parent_requirements": parents,
                "note": "Declared requirements; verify exact parent chain with npm explain.",
            })
    elif location.name in {"go.mod", "go.sum"}:
        manifest_path = folder / "go.mod"
        raw = _read(root, manifest_path)
        if raw:
            selected = [
                line.strip()[:300] for line in raw.splitlines()
                if line.strip().startswith(("go ", "toolchain "))
                or line.strip().removeprefix("require ").split()[:1] == [component]
            ][:MAX_MATCHES]
            if selected:
                output[manifest_path.as_posix()] = json.dumps({
                    "matching_declarations": selected,
                    "note": "Use go mod why -m and go mod graph to verify the parent chain.",
                })
    return output
