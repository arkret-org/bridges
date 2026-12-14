#!/usr/bin/env bash
set -euo pipefail

smoke() {
  local ref=$1
  docker run --rm --pull=never "$ref" --version
}

warn() {
  echo "::warning::$1"
  echo "$1" >> "$GITHUB_STEP_SUMMARY"
}

check_legacy() {
  local ref="$1:latest" info
  if info=$(docker buildx imagetools inspect "$ref" 2>&1); then
    warn "Legacy $ref exists. Publish the first stable GitHub Release to take over latest or remove the obsolete tag."
  elif [[ $info != *"not found"* && $info != *"manifest unknown"* ]]; then
    warn "Could not inspect $ref anonymously or with the current registry permissions."
  fi
}

publish() {
  local image=$1 repo=$2 tag ref digest actual arch hash
  local -a sources=() args=()
  for arch in amd64 arm64; do
    hash=$(<"digests/$image/$arch")
    [[ $hash =~ ^sha256:[0-9a-f]{64}$ ]] || exit 1
    sources+=("$repo@$hash")
  done
  for tag in "${tags[@]}"; do args+=(--tag "$repo:$tag"); done
  docker buildx imagetools create "${args[@]}" "${sources[@]}"
  digest=""
  for tag in "${tags[@]}"; do
    ref="$repo:$tag"
    docker buildx imagetools inspect "$ref" --raw | jq -e '
      [.manifests[].platform | select(.os == "linux") | .architecture]
      | contains(["amd64", "arm64"])' >/dev/null
    actual=$(docker buildx imagetools inspect "$ref" --format '{{.Manifest.Digest}}')
    [[ $actual =~ ^sha256:[0-9a-f]{64}$ && ( -z $digest || $digest == "$actual" ) ]] || exit 1
    digest=$actual
  done
  cosign sign --yes "$repo@$digest"
  if [[ -n $RELEASE_TAG ]]; then
    (
      DOCKER_CONFIG=$(mktemp -d)
      export DOCKER_CONFIG
      trap 'rm -rf "$DOCKER_CONFIG"' EXIT
      ref="$repo:${tags[0]}"
      docker pull "$ref"
      smoke "$ref"
    )
  fi
  # Markdown code fences are literal.
  # shellcheck disable=SC2016
  {
    printf '### `%s`\n\nTags: `%s`\n\n' "$repo" "${tags[*]}"
    printf '```sh\ndocker pull %s:%s\ndocker pull %s@%s\n```\n\n' "$repo" "${tags[0]}" "$repo" "$digest"
  } >> images.md
}

tag_list=$(python3 .ci/image_policy.py tags)
read -ra tags <<< "$tag_list"
echo '## Container images (linux/amd64, linux/arm64)' > images.md
for image in $IMAGES; do
  ghcr="ghcr.io/${GITHUB_REPOSITORY_OWNER,,}/$image"
  hub="docker.io/$DOCKERHUB_USERNAME/$image"
  if [[ -f no-latest ]]; then
    check_legacy "$ghcr"
    if [[ -n $DOCKERHUB_USERNAME ]]; then
      check_legacy "$hub"
    else
      warn "Set DOCKERHUB_USERNAME to enable the anonymous Docker Hub legacy tag check."
    fi
  fi
  if [[ -n $RELEASE_TAG ]]; then publish "$image" "$hub"; fi
  publish "$image" "$ghcr"
done
cat images.md >> "$GITHUB_STEP_SUMMARY"
if [[ -n $RELEASE_TAG ]]; then python3 .ci/image_policy.py notes; fi
