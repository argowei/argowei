#!/usr/bin/env bash
set -euo pipefail

registry=ghcr.io/argowei
images=(argowei-api argowei-dashboard)

image_digest() {
  docker buildx imagetools inspect "$1" --format '{{.Manifest.Digest}}'
}

verify_archive() {
  local archive=$1 arch=$2 index
  index=$(tar -xOf "$archive" index.json |
    jq -er '.manifests | select(length == 1) | .[0].digest | select(test("^sha256:[0-9a-f]{64}$"))')
  tar -xOf "$archive" "blobs/sha256/${index#sha256:}" |
    jq -e --arg arch "$arch" '
      [.manifests[] | select(.platform.os == "linux") | .platform.architecture] == [$arch]
      and any(.manifests[]; .annotations["vnd.docker.reference.type"] == "attestation-manifest")
    ' >/dev/null
}

release_state() {
  local response
  if response=$(gh api "repos/$GITHUB_REPOSITORY/releases/tags/$TAG" --jq '.draft' 2>&1); then
    if [[ "$response" != false ]]; then
      echo "An existing draft or unexpected release response requires inspection for $TAG." >&2
      return 1
    fi
    printf 'published=true\n' >> "$GITHUB_OUTPUT"
  elif grep -Fq '(HTTP 404)' <<<"$response"; then
    printf 'published=false\n' >> "$GITHUB_OUTPUT"
  else
    printf '%s\n' "$response" >&2
    return 1
  fi
}

stage_indexes() {
  local archives=$1 prefix="candidate-$GITHUB_RUN_ID-$GITHUB_RUN_ATTEMPT"
  local component image arch archive digest candidate
  local -a sources
  for component in "${images[@]}"; do
    image="$registry/$component"
    sources=()
    for arch in amd64 arm64; do
      archive="$archives/$component-$arch/image.tar"
      verify_archive "$archive" "$arch"
      skopeo copy --all --preserve-digests \
        --authfile "$HOME/.docker/config.json" --digestfile "$RUNNER_TEMP/staged-digest" \
        "oci-archive:$archive" "docker://$image:$prefix-$arch"
      digest=$(<"$RUNNER_TEMP/staged-digest")
      sources+=("$image@$digest")
    done
    candidate="$image:$prefix"
    docker buildx imagetools create --tag "$candidate" "${sources[@]}"
    digest=$(image_digest "$candidate")
    [[ "$digest" =~ ^sha256:[0-9a-f]{64}$ ]]
    docker buildx imagetools inspect --raw "$image@$digest" |
      jq -e '
        ([.manifests[] | select(.platform.os == "linux") | .platform.architecture] | sort) == ["amd64", "arm64"]
        and ([.manifests[] | select(.annotations["vnd.docker.reference.type"] == "attestation-manifest")] | length) == 2
      ' >/dev/null
    printf '%s_digest=%s\n' "${component#argowei-}" "$digest" >> "$GITHUB_OUTPUT"
  done
}

promote_indexes() {
  local -a digests=("$API_DIGEST" "$DASHBOARD_DIGEST") add=()
  local index ref existing error_log="$RUNNER_TEMP/registry-inspect.log"
  # Inspect both names before assigning either one. A retry may fill a missing
  # tag, but an existing version is accepted only with the same image digest.
  for index in "${!images[@]}"; do
    ref="$registry/${images[index]}:$TAG"
    if existing=$(image_digest "$ref" 2>"$error_log"); then
      if [[ "$existing" != "${digests[index]}" ]]; then
        echo "Refusing to replace $ref at $existing with ${digests[index]}" >&2
        return 1
      fi
    elif grep -Eiq 'manifest unknown|: not found$' "$error_log"; then
      add+=("$index")
    else
      cat "$error_log" >&2
      return 1
    fi
  done
  for index in "${add[@]}"; do
    ref="$registry/${images[index]}"
    docker buildx imagetools create --tag "$ref:$TAG" "$ref@${digests[index]}"
    [[ "$(image_digest "$ref:$TAG")" == "${digests[index]}" ]]
  done
}

image_compose() {
  local api_digest=$1 dashboard_digest=$2
  if ! [[ "$api_digest" =~ ^sha256:[0-9a-f]{64}$ && "$dashboard_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    echo 'Expected SHA-256 digests for both release images.' >&2
    return 1
  fi
  cat <<EOF
services:
  backend:
    build: !reset null
    image: "$registry/${images[0]}@$api_digest"
  frontend:
    build: !reset null
    image: "$registry/${images[1]}@$dashboard_digest"
EOF
}

case "${1:-}" in
  verify) verify_archive "$2" "$3" ;;
  release-state) release_state ;;
  stage) stage_indexes "$2" ;;
  promote) promote_indexes ;;
  image-compose) image_compose "${2:-}" "${3:-}" ;;
  *) echo 'Expected verify, release-state, stage, promote, or image-compose.' >&2; exit 2 ;;
esac
