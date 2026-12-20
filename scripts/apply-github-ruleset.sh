#!/usr/bin/env bash
set -euo pipefail

repo="${1:-}"
if [[ -z "$repo" ]]; then
  repo="$(gh repo view --json nameWithOwner --jq .nameWithOwner)"
fi

ruleset_file="${2:-.github/rulesets/main.json}"
if [[ ! -f "$ruleset_file" ]]; then
  echo "Ruleset file not found: $ruleset_file" >&2
  exit 1
fi

existing_id="$(gh api "repos/${repo}/rulesets" --jq '.[] | select(.name == "Protect main") | .id' | head -n1)"
if [[ -n "$existing_id" ]]; then
  gh api --method PUT "repos/${repo}/rulesets/${existing_id}" --input "$ruleset_file" >/dev/null
  echo "Updated ruleset Protect main (${existing_id}) in ${repo}"
else
  gh api --method POST "repos/${repo}/rulesets" --input "$ruleset_file" >/dev/null
  echo "Created ruleset Protect main in ${repo}"
fi
