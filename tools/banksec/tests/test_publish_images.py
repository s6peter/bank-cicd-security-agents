import hashlib
import os
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "publish_images.sh"
SERVICES = ("api-python", "web-node", "worker-go")
SHA = "a" * 40
IMAGE_ID = "sha256:" + "b" * 64
DIGEST = "sha256:" + "c" * 64


@pytest.fixture
def publisher(tmp_path):
    root = tmp_path / "banksec-release"
    for service in SERVICES:
        candidate = root / service
        evidence = root / f"evidence-{service}"
        candidate.mkdir(parents=True)
        evidence.mkdir()
        (candidate / "source-sha.txt").write_text(SHA + "\n")
        (candidate / "run-id.txt").write_text("123\n")
        (candidate / "image-id.txt").write_text(IMAGE_ID + "\n")
        (evidence / "image-id.txt").write_text(IMAGE_ID + "\n")
        archive = b"fixture archive"
        (candidate / "image.tar.gz").write_bytes(archive)
        (candidate / "image.tar.gz.sha256").write_text(
            hashlib.sha256(archive).hexdigest() + "  image.tar.gz\n"
        )
    (tmp_path / "summary").touch()
    stub = tmp_path / "docker"
    stub.write_text(
        """#!/usr/bin/env bash
echo "$*" >> "$RUNNER_TEMP/docker.log"
case "$1" in
  image)
    if [[ "$4" == *Architecture* ]]; then
      printf 'linux/amd64\n'
    else printf '%s\n' "$TEST_IMAGE_ID"; fi;;
  push) printf 'tag: digest: %s size: 856\n' "$TEST_DIGEST";;
  buildx)
    if [[ "${TEST_INDEX:-}" == yes && "$5" == *"$TEST_DIGEST" ]]; then
      jq -nc --arg child "$TEST_CHILD" \
        '{manifests:[{digest:$child,platform:{os:"linux",architecture:"amd64"}},
                    {digest:"sha256:attestation",platform:{os:"unknown",architecture:"unknown"}}]}'
    else
      jq -nc --arg id "${TEST_CONFIG_ID:-$TEST_IMAGE_ID}" '{config:{digest:$id}}'
    fi;;
  login) cat >/dev/null;;
esac
"""
    )
    stub.chmod(0o755)
    gh = tmp_path / "gh"
    gh.write_text("#!/bin/sh\nexit 0\n")
    gh.chmod(0o755)
    env = {
        **os.environ,
        "PATH": f"{tmp_path}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(tmp_path),
        "GITHUB_EVENT_NAME": "push",
        "GITHUB_REF": "refs/heads/main",
        "GITHUB_SHA": SHA,
        "GITHUB_RUN_ID": "123",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITHUB_REPOSITORY": "example/banksec",
        "GITHUB_ACTOR": "example",
        "GH_TOKEN": "not-a-real-token",
        "GITHUB_STEP_SUMMARY": str(tmp_path / "summary"),
        "TEST_IMAGE_ID": IMAGE_ID,
        "TEST_DIGEST": DIGEST,
        "TEST_CHILD": "sha256:" + "d" * 64,
    }
    return root, env


def run(mode, env):
    return subprocess.run(["bash", str(SCRIPT), mode], env=env, capture_output=True)


def test_release_manifest_has_verified_three_images(publisher):
    root, env = publisher
    assert run("validate", env).returncode == 0
    result = run("publish", env)
    assert result.returncode == 0, result.stderr.decode()
    import json

    manifest = json.loads((root / "release-images.json").read_text())
    assert manifest["source_sha"] == SHA
    assert [item["service"] for item in manifest["images"]] == list(SERVICES)
    assert all(item["image"].endswith("@" + DIGEST) for item in manifest["images"])
    assert all(item["scanned_image_id"] == IMAGE_ID for item in manifest["images"])


@pytest.mark.parametrize("key,value", [
    ("GITHUB_EVENT_NAME", "pull_request"), ("GITHUB_REF", "refs/heads/feature"),
])
def test_publication_rejects_untrusted_event(publisher, key, value):
    root, env = publisher
    env[key] = value
    assert run("publish", env).returncode != 0
    assert not (root.parent / "docker.log").exists()


def test_mismatched_evidence_prevents_every_push(publisher):
    root, env = publisher
    (root / "evidence-worker-go" / "image-id.txt").write_text("sha256:" + "d" * 64)
    assert run("publish", env).returncode != 0
    assert "push " not in (root.parent / "docker.log").read_text()
    assert not (root / "release-images.json").exists()


def test_bad_archive_checksum_fails_validation(publisher):
    root, env = publisher
    (root / "api-python" / "image.tar.gz").write_bytes(b"tampered")
    assert run("validate", env).returncode != 0
    assert not (root.parent / "docker.log").exists()


def test_workflow_publish_guard_checks_aggregate_not_skipped_pr_only_job():
    workflow = SCRIPT.parents[3] / ".github" / "workflows" / "security-scan.yml"
    publish = workflow.read_text().split("\n  publish-approved-images:", 1)[1]
    assert "needs: [release-readiness]" in publish
    assert "always() && !cancelled()" in publish
    assert "needs.release-readiness.result == 'success'" in publish
    assert "github.event_name == 'push'" in publish
    assert "github.ref == 'refs/heads/main'" in publish

def test_index_resolves_platform_specific_digest(publisher):
    root, env = publisher
    env["TEST_INDEX"] = "yes"
    result = run("publish", env)
    assert result.returncode == 0, result.stderr.decode()
    import json

    manifest = json.loads((root / "release-images.json").read_text())
    assert all(item["image"].endswith("@" + env["TEST_CHILD"]) for item in manifest["images"])
    assert all(item["tag_digest"].endswith("@" + DIGEST) for item in manifest["images"])
    assert all(item["platform"] == "linux/amd64" for item in manifest["images"])


def test_wrong_registry_config_does_not_produce_manifest(publisher):
    root, env = publisher
    env["TEST_CONFIG_ID"] = "sha256:" + "e" * 64
    assert run("publish", env).returncode != 0
    assert not (root / "release-images.json").exists()
