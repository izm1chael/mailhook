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

python3 - <<'PY'
import re
import subprocess
version = subprocess.check_output(['go', 'version'], text=True).strip()
m = re.search(r'go(\d+)\.(\d+)(?:\.(\d+))?', version)
if not m:
    raise SystemExit(f'cannot parse Go version: {version}')
current = tuple(int(v or 0) for v in m.groups())
required = (1, 26, 3)
if current < required:
    raise SystemExit(f'Go 1.26.3 or newer is required; found {version}')
print(f'== Toolchain: {version} ==')
PY

printf '== Go formatting ==\n'
unformatted="$(find app -name '*.go' -type f -print0 | xargs -0 gofmt -l)"
if [[ -n "$unformatted" ]]; then
  printf '%s\n' "$unformatted" >&2
  exit 1
fi

printf '== Shell syntax ==\n'
while IFS= read -r -d '' script; do
  bash -n "$script"
done < <(find scripts -name '*.sh' -type f -print0)

printf '== Workflow, Dependabot, and ruleset syntax ==\n'
python3 - <<'PY'
import json
import pathlib
import re
import sys
try:
    import yaml
except ImportError as exc:
    raise SystemExit('PyYAML is required: python3 -m pip install pyyaml') from exc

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

printf '== Go modules and static checks ==\n'
(
  cd app
  GOTOOLCHAIN=local go mod verify
  GOTOOLCHAIN=local go vet ./...
)

printf '== Enterprise connector tests ==\n'
(
  cd app
  GOTOOLCHAIN=local go test ./connectors/... ./enterprise/... ./db/... -count=1 -timeout=120s
)

printf '== Full test suite ==\n'
(
  cd app
  GOTOOLCHAIN=local CGO_ENABLED=1 go test ./... -count=1 -timeout=180s
)

printf '== Race detector ==\n'
(
  cd app
  GOTOOLCHAIN=local CGO_ENABLED=1 go test ./... -race -count=1 -timeout=300s
)

printf '== Standard and AI compile checks ==\n'
(
  cd app
  GOTOOLCHAIN=local CGO_ENABLED=1 go build ./...
  GOTOOLCHAIN=local CGO_ENABLED=1 go build -tags ai ./...
)

if [[ "${1:-}" == "--docker" ]]; then
  need docker
  [[ -f .env ]] || { echo 'error: .env is required for Docker validation' >&2; exit 1; }
  printf '== Docker Compose configuration and builds ==\n'
  docker compose config >/dev/null
  docker compose build
  docker build -f app/Dockerfile.allinone -t mailhook-allinone:validation app
fi

printf 'All requested enterprise validation checks passed.\n'
