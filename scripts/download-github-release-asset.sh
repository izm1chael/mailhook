#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 4 ]]; then
  echo "usage: $0 OWNER/REPO TAG ASSET OUTPUT" >&2
  exit 2
fi

repo=$1
tag=$2
asset=$3
output=$4
api="https://api.github.com/repos/${repo}/releases/tags/${tag}"
headers=(-H 'Accept: application/vnd.github+json' -H 'X-GitHub-Api-Version: 2022-11-28')
if [[ -n ${GITHUB_TOKEN:-} ]]; then
  headers+=(-H "Authorization: Bearer ${GITHUB_TOKEN}")
fi

metadata=$(curl --proto '=https' --tlsv1.2 --retry 5 --fail --silent --show-error \
  "${headers[@]}" "$api")
digest=$(jq -er --arg asset "$asset" '.assets[] | select(.name == $asset) | .digest' <<<"$metadata")

case "$digest" in
  sha256:*) ;;
  *) echo "GitHub did not provide a SHA-256 digest for ${repo} ${tag} ${asset}" >&2; exit 1 ;;
esac

url="https://github.com/${repo}/releases/download/${tag}/${asset}"
curl --proto '=https' --tlsv1.2 --retry 5 --fail --location --silent --show-error \
  "${headers[@]}" -o "$output" "$url"

echo "${digest#sha256:}  ${output}" | sha256sum -c -
