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
      docker push "$destination"
      # Verify the registry manifest resolves to the exact scanned config digest.
      digest_ref="$(docker image inspect --format '{{json .RepoDigests}}' "$destination" | jq -er --arg prefix "$package@" '[.[] | select(startswith($prefix))] | if length == 1 then .[0] else error("ambiguous published digest") end')"
      digest="${digest_ref##*@}"
      [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
      docker buildx imagetools inspect --raw "$digest_ref" | jq -e --arg expected "$expected" '.config.digest == $expected' >/dev/null
      docker pull "$digest_ref"
      [[ "$(docker image inspect --format '{{.Id}}' "$digest_ref")" == "$expected" ]]
      jq -nc --arg service "$service" --arg tag "$destination" --arg ref "$digest_ref" --arg id "$expected" \
        '{service:$service,tag:$tag,image:$ref,scanned_image_id:$id}' >> "$root/published.jsonl"
    done
    jq -s --arg sha "$GITHUB_SHA" --arg run "$GITHUB_RUN_ID" --arg attempt "$GITHUB_RUN_ATTEMPT" \
      '{source_sha:$sha,source_run_id:$run,publication_attempt:$attempt,images:.}' "$root/published.jsonl" > "$root/release-images.json"
    printf '### Approved images (pull by digest)\n\n' >> "$GITHUB_STEP_SUMMARY"
    jq -r '.images[] | "- " + .service + ": `" + .image + "`"' "$root/release-images.json" >> "$GITHUB_STEP_SUMMARY"
    ;;
  *) echo 'Expected validate or publish' >&2; exit 2 ;;
esac
