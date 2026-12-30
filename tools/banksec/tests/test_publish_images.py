import hashlib
import io
import json
import os
import subprocess
import tarfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "publish_images.sh"
SERVICES = ("api-python", "web-node", "worker-go")
SHA = "a" * 40
def fixture_archive(path, index_mode):
    blobs = {}
    def blob(value):
        data = json.dumps(value).encode()
        digest = "sha256:" + hashlib.sha256(data).hexdigest()
        blobs["blobs/" + digest.replace(":", "/")] = data
        return digest

    config = blob({"os": "linux", "architecture": "amd64"})
    child = blob({"config": {"digest": config}})
    tag = blob({"manifests": [
        {"digest": child, "platform": {"os": "linux", "architecture": "amd64"}},
        {"digest": "sha256:" + "d" * 64,
         "platform": {"os": "unknown", "architecture": "unknown"}},
    ]}) if index_mode else child
    blobs["index.json"] = json.dumps({"manifests": [{"digest": tag}]}).encode()
    with tarfile.open(path, "w:gz") as archive:
        for name, data in blobs.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return tag, child, config


@pytest.fixture
def publisher(tmp_path):
    return make_publisher(tmp_path, False)


def make_publisher(tmp_path, index_mode):
    root = tmp_path / "banksec-release"
    for service in SERVICES:
        candidate = root / service
        evidence = root / f"evidence-{service}"
        candidate.mkdir(parents=True)
        evidence.mkdir()
        (candidate / "source-sha.txt").write_text(SHA + "\n")
        (candidate / "run-id.txt").write_text("123\n")
        tag, child, config = fixture_archive(candidate / "image.tar.gz", index_mode)
        image_id = tag if index_mode else config
        (candidate / "image-id.txt").write_text(image_id + "\n")
        (evidence / "image-id.txt").write_text(image_id + "\n")
        archive = (candidate / "image.tar.gz").read_bytes()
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
    elif [[ "$5" == *"@"* ]]; then
      printf '%s\n' "$TEST_CHILD"
    else printf '%s\n' "$TEST_IMAGE_ID"; fi;;
  push) printf 'tag: digest: %s size: 856\n' "$TEST_DIGEST";;
  buildx)
    if [[ "${TEST_INDEX:-}" == yes && "$5" == *"$TEST_DIGEST" ]]; then
      jq -nc --arg child "$TEST_CHILD" \
        '{manifests:[{digest:$child,platform:{os:"linux",architecture:"amd64"}},
                    {digest:"sha256:attestation",platform:{os:"unknown",architecture:"unknown"}}]}'
    else
      jq -nc --arg id "${TEST_CONFIG_ID:-$TEST_CONFIG}" '{config:{digest:$id}}'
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
        "TEST_IMAGE_ID": image_id,
        "TEST_DIGEST": tag,
        "TEST_CHILD": child,
        "TEST_CONFIG": config,
        "TEST_INDEX": "yes" if index_mode else "no",
    }
    return root, env


def run(mode, env):
    return subprocess.run(["bash", str(SCRIPT), mode], env=env, capture_output=True)


def test_release_manifest_has_verified_three_images(publisher):
    root, env = publisher
    assert run("validate", env).returncode == 0
    result = run("publish", env)
    assert result.returncode == 0, result.stderr.decode()
    manifest = json.loads((root / "release-images.json").read_text())
    assert manifest["source_sha"] == SHA
    assert [item["service"] for item in manifest["images"]] == list(SERVICES)
    assert all(item["image"].endswith("@" + env["TEST_DIGEST"]) for item in manifest["images"])
    assert all(item["scanned_image_id"] == env["TEST_IMAGE_ID"] for item in manifest["images"])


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

def test_index_resolves_platform_specific_digest(tmp_path):
    root, env = make_publisher(tmp_path, True)
    result = run("publish", env)
    assert result.returncode == 0, result.stderr.decode()
    manifest = json.loads((root / "release-images.json").read_text())
    assert all(item["image"].endswith("@" + env["TEST_CHILD"]) for item in manifest["images"])
    assert all(item["tag_digest"].endswith("@" + env["TEST_DIGEST"]) for item in manifest["images"])
    assert all(item["platform"] == "linux/amd64" for item in manifest["images"])


def test_wrong_registry_config_does_not_produce_manifest(publisher):
    root, env = publisher
    env["TEST_CONFIG_ID"] = "sha256:" + "e" * 64
    assert run("publish", env).returncode != 0
    assert not (root / "release-images.json").exists()

def test_wrong_pushed_descriptor_blocks_release(publisher):
    root, env = publisher
    env["TEST_DIGEST"] = "sha256:" + "f" * 64
    assert run("publish", env).returncode != 0
    assert not (root / "release-images.json").exists()
