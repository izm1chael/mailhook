#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "error: required command not found: $1" >&2
    exit 1
  }
}

need go
need python3
need bash

printf '== Go formatting ==\n'
hardened_go_files=(
  app/auth/session.go
  app/auth/session_test.go
  app/config/config.go
  app/config/config_test.go
  app/db/encrypted.go
  app/db/encrypted_test.go
  app/db/migrations.go
  app/db/models.go
  app/imap/testserver/testserver.go
  app/main.go
  app/pipeline/email.go
  app/pipeline/email_test.go
  app/pipeline/pipeline_integration_test.go
  app/scanners/urlunshorten.go
  app/util/ip.go
  app/util/ip_test.go
)
unformatted="$(gofmt -l "${hardened_go_files[@]}")"
if [[ -n "$unformatted" ]]; then
  printf '%s\n' "$unformatted" >&2
  exit 1
fi

printf '== Shell syntax ==\n'
while IFS= read -r -d '' script; do
  bash -n "$script"
done < <(find scripts -name '*.sh' -type f -print0)

printf '== Workflow and ruleset syntax ==\n'
python3 - <<'PY'
import json
import pathlib
import re
import sys

try:
    import yaml
except ImportError as exc:
    raise SystemExit("PyYAML is required for workflow validation: python3 -m pip install pyyaml") from exc

for path in sorted(pathlib.Path('.github/workflows').glob('*.yml')):
    with path.open('r', encoding='utf-8') as handle:
        yaml.safe_load(handle)
with pathlib.Path('.github/dependabot.yml').open('r', encoding='utf-8') as handle:
    yaml.safe_load(handle)
with pathlib.Path('.github/rulesets/main.json').open('r', encoding='utf-8') as handle:
    json.load(handle)

bad = []
pattern = re.compile(r'^\s*uses:\s*[^@\s]+@([^\s#]+)', re.MULTILINE)
for path in sorted(pathlib.Path('.github/workflows').glob('*.yml')):
    text = path.read_text(encoding='utf-8')
    for ref in pattern.findall(text):
        if not re.fullmatch(r'[0-9a-f]{40}', ref):
            bad.append(f'{path}: unpinned action ref {ref}')
if bad:
    print('\n'.join(bad), file=sys.stderr)
    raise SystemExit(1)
PY

printf '== Go modules ==\n'
(
  cd app
  go mod verify
  go vet ./...
  CGO_ENABLED=1 go test ./... -timeout 120s -race
)

if [[ "${1:-}" == "--docker" ]]; then
  need docker
  printf '== Docker Compose ==\n'
  docker compose config >/dev/null
  docker compose build
fi

printf 'All requested validation checks passed.\n'
