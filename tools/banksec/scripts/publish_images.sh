#!/usr/bin/env bash
# Run only in the trusted-main publication job, after aggregate release readiness.
set -euo pipefail
[[ "${GITHUB_EVENT_NAME:?}" == push && "${GITHUB_REF:?}" == refs/heads/main ]]
[[ "${GITHUB_SHA:?}" =~ ^[0-9a-f]{40}$ ]]
[[ "${GITHUB_RUN_ID:?}" =~ ^[0-9]+$ && "${GITHUB_RUN_ATTEMPT:?}" =~ ^[0-9]+$ ]]
root="${RUNNER_TEMP:?}/banksec-release"
services=(api-python web-node worker-go)
candidate_ref() { printf 'banksec-ci/%s:%s' "$1" "$GITHUB_SHA"; }
validate_candidate() {
  local service="$1" dir="$root/$1" expected
  [[ "$(cat "$dir/source-sha.txt")" == "$GITHUB_SHA" ]]
  [[ "$(cat "$dir/run-id.txt")" == "$GITHUB_RUN_ID" ]]
  expected="$(cat "$dir/image-id.txt")"
  [[ "$expected" =~ ^sha256:[0-9a-f]{64}$ ]]
  [[ "$expected" == "$(cat "$root/evidence-$service/image-id.txt")" ]]
  [[ "$(docker image inspect --format '{{.Id}}' "$(candidate_ref "$service")")" == "$expected" ]]
  python3 "$(dirname "$0")/oci_candidate.py" "$dir/image.tar.gz" "$expected" > "$dir/oci.json"
}
case "${1:-}" in
  validate)
    mkdir -p "$root"
    for service in "${services[@]}"; do
      gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" \
        --name "approved-candidate-$service" --dir "$root/$service"
      gh run download "$GITHUB_RUN_ID" --repo "$GITHUB_REPOSITORY" \
        --name "image-evidence-$service" --dir "$root/evidence-$service"
      (cd "$root/$service" && sha256sum --check image.tar.gz.sha256)
      docker load --input "$root/$service/image.tar.gz"
      validate_candidate "$service"
    done
    ;;
  publish)
    # All three must be validated before any push, including on a resumed attempt.
    for service in "${services[@]}"; do validate_candidate "$service"; done
    export DOCKER_CONFIG="$root/docker-auth"
    mkdir -p "$DOCKER_CONFIG"
    chmod 700 "$DOCKER_CONFIG"
    trap 'docker logout ghcr.io >/dev/null 2>&1 || true' EXIT
    printf '%s' "${GH_TOKEN:?}" | docker login ghcr.io --username "${GITHUB_ACTOR:?}" --password-stdin
    unset GH_TOKEN
    : > "$root/published.jsonl"
    tag="sha-$GITHUB_SHA-run-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
    repository="${GITHUB_REPOSITORY,,}"
    for service in "${services[@]}"; do
      source="$(candidate_ref "$service")"
      package="ghcr.io/$repository-$service"
      destination="$package:$tag"
      expected="$(cat "$root/$service/image-id.txt")"
      docker tag "$source" "$destination"
      platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$source")"
      [[ "$platform" == linux/amd64 ]]
      # Docker's containerd-backed store may publish an OCI image index, including
      # attestation descriptors. Record its tag digest, then resolve the exact
      # single runnable platform manifest rather than treating an index as an image.
      docker push "$destination" | tee "$root/push-$service.log"
      digest="$(awk '$2=="digest:" && $4=="size:" {print $3}' "$root/push-$service.log")"
      [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
      recorded_tag="$(jq -er .tag_digest "$root/$service/oci.json")"
      recorded_manifest="$(jq -er .manifest_digest "$root/$service/oci.json")"
      recorded_config="$(jq -er .config_digest "$root/$service/oci.json")"
      [[ "$digest" == "$recorded_tag" ]] || { echo "Registry descriptor differs from saved descriptor" >&2; exit 1; }
      tagged_ref="$package@$digest"
      raw="$(docker buildx imagetools inspect --raw "$tagged_ref")"
      if jq -e 'has("manifests")' <<< "$raw" >/dev/null; then
        child="$(jq -er '[.manifests[] | select(.platform.os=="linux" and .platform.architecture=="amd64")] | if length==1 then .[0].digest else error("expected one linux/amd64 image manifest") end' <<< "$raw")"
        [[ "$child" =~ ^sha256:[0-9a-f]{64}$ ]]
        digest_ref="$package@$child"
        raw="$(docker buildx imagetools inspect --raw "$digest_ref")"
      else
        digest_ref="$tagged_ref"
      fi
      [[ "${digest_ref##*@}" == "$recorded_manifest" ]]
      jq -e --arg expected "$recorded_config" 'if .config.digest==$expected then true else error("registry image config differs from saved candidate") end' <<< "$raw" >/dev/null
      # Pull the exact deployment manifest. Containerd reports a descriptor
      # digest while the classic image store reports a config digest.
      docker pull --platform "$platform" "$digest_ref"
      pulled="$(docker image inspect --format '{{.Id}}' "$digest_ref")"
      [[ "$pulled" == "$recorded_manifest" || "$pulled" == "$recorded_config" ]]
      jq -nc --arg service "$service" --arg tag "$destination" --arg ref "$digest_ref" \
        --arg tag_ref "$tagged_ref" --arg platform "$platform" --arg id "$expected" \
        --arg config "$recorded_config" \
        '{service:$service,tag:$tag,image:$ref,tag_digest:$tag_ref,platform:$platform,scanned_image_id:$id,config_digest:$config}' >> "$root/published.jsonl"
    done
    jq -s --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" \
      '{source_sha:$sha,source_run_id:$run,publication_attempt:$attempt,images:.}' "$root/published.jsonl" > "$root/release-images.json"
    printf '### Approved images (pull by digest)\n\n' >> "$GITHUB_STEP_SUMMARY"
    jq -r '.images[] | "- " + .service + ": `" + .image + "`"' "$root/release-images.json" >> "$GITHUB_STEP_SUMMARY"
    ;;
  *) echo 'Expected validate or publish' >&2; exit 2 ;;
esac
