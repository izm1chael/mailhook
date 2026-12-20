#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

need() { command -v "$1" >/dev/null 2>&1 || { echo "error: required command not found: $1" >&2; exit 1; }; }
need go
need python3
need bash

python3 - <<'PY'
import re, subprocess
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

printf '== Formatting and shell syntax ==\n'
unformatted="$(find app -name '*.go' -type f -print0 | xargs -0 gofmt -l)"
[[ -z "$unformatted" ]] || { printf '%s\n' "$unformatted" >&2; exit 1; }
while IFS= read -r -d '' script; do bash -n "$script"; done < <(find scripts -name '*.sh' -type f -print0)

printf '== Workflow, dependency and ruleset syntax ==\n'
python3 - <<'PY'
import json, pathlib, re, sys
try:
    import yaml
except ImportError as exc:
    raise SystemExit('PyYAML is required: python3 -m pip install pyyaml') from exc
for path in sorted(pathlib.Path('.github/workflows').glob('*.yml')):
    yaml.safe_load(path.read_text(encoding='utf-8'))
yaml.safe_load(pathlib.Path('.github/dependabot.yml').read_text(encoding='utf-8'))
json.loads(pathlib.Path('.github/rulesets/main.json').read_text(encoding='utf-8'))
pattern = re.compile(r'^\s*uses:\s*[^@\s]+@([^\s#]+)', re.MULTILINE)
bad=[]
for path in sorted(pathlib.Path('.github/workflows').glob('*.yml')):
    for ref in pattern.findall(path.read_text(encoding='utf-8')):
        if not re.fullmatch(r'[0-9a-f]{40}', ref): bad.append(f'{path}: {ref}')
if bad:
    print('unpinned GitHub Actions:\n'+'\n'.join(bad), file=sys.stderr)
    raise SystemExit(1)
PY

printf '== Module verification, vet and focused enterprise tests ==\n'
(
  cd app
  GOTOOLCHAIN=local go mod verify
  GOTOOLCHAIN=local go vet ./...
  GOTOOLCHAIN=local CGO_ENABLED=1 go test \
    ./auth/... ./connectors/... ./enterprise/... ./policy/... ./scanners/... ./db/... ./web/... \
    -count=1 -timeout=240s
)

printf '== Full suite and race detector ==\n'
(
  cd app
  GOTOOLCHAIN=local CGO_ENABLED=1 go test ./... -count=1 -timeout=300s
  GOTOOLCHAIN=local CGO_ENABLED=1 go test ./... -race -count=1 -timeout=600s
)

printf '== Standard and AI compile checks ==\n'
(
  cd app
  GOTOOLCHAIN=local CGO_ENABLED=1 go build ./...
  GOTOOLCHAIN=local CGO_ENABLED=1 go build -tags ai ./...
)

if command -v govulncheck >/dev/null 2>&1; then
  printf '== govulncheck ==\n'
  (cd app && GOTOOLCHAIN=local govulncheck ./...)
else
  echo 'note: govulncheck not installed; CI must run the vulnerability gate'
fi
if command -v gosec >/dev/null 2>&1; then
  printf '== gosec ==\n'
  (cd app && GOTOOLCHAIN=local gosec -exclude=G104 -exclude-dir=cmd -exclude-dir=testserver ./...)
else
  echo 'note: gosec not installed; CI must run the SAST gate'
fi

if [[ "${1:-}" == "--docker" ]]; then
  need docker
  [[ -f .env ]] || { echo 'error: non-production .env is required for Docker validation' >&2; exit 1; }
  printf '== Docker Compose configuration and image builds ==\n'
  docker compose config >/dev/null
  docker compose build
  docker build -f app/Dockerfile.allinone -t mailhook-allinone:enterprise-suite-validation app
fi

printf 'All requested Enterprise Suite 02-04 validation checks passed.\n'
