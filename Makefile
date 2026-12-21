BINARY     := bin/mailhook
BINARY_AI  := bin/mailhook-ai
VERSION    ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo "dev")
APP_DIR    := app
GOARCH     ?= $(shell go env GOARCH)
NFPM_ARCH  ?= $(GOARCH)

# ONNX Runtime paths (override for non-standard installs)
ONNX_INCLUDE ?= /usr/local/include/onnxruntime
ONNX_LIB     ?= /usr/local/lib

.PHONY: build build-ai test test-ai test-race vet lint docker-build docker-build-ai \
        docker-build-standard up down logs tidy clean i18n-check \
        package-deb package-rpm package-deb-ai package-rpm-ai \
        models-dl models-bert models-dga bench bench-ai \
        simulate simulate-assert simulate-json setup-password \
        bench-live bench-live-up bench-live-down ha-chaos

build:
	@mkdir -p bin
	cd $(APP_DIR) && CGO_ENABLED=1 go build \
	  -tags "yara_static sqlite_fts5" \
	  -trimpath \
	  -ldflags="-s -w -X main.version=$(VERSION)" \
	  -o ../$(BINARY) \
	  .

build-ai:
	@mkdir -p bin
	cd $(APP_DIR) && CGO_ENABLED=1 \
	  CGO_CFLAGS="-I$(ONNX_INCLUDE)" \
	  CGO_LDFLAGS="-L$(ONNX_LIB) -lonnxruntime" \
	  go build \
	  -tags "yara_static ai sqlite_fts5" \
	  -trimpath \
	  -ldflags="-s -w -X main.version=$(VERSION)" \
	  -o ../$(BINARY_AI) \
	  .

test:
	cd $(APP_DIR) && CGO_ENABLED=1 go test -tags sqlite_fts5 ./... -timeout 60s

test-ai:
	cd $(APP_DIR) && CGO_ENABLED=1 \
	  CGO_CFLAGS="-I$(ONNX_INCLUDE)" \
	  CGO_LDFLAGS="-L$(ONNX_LIB) -lonnxruntime" \
	  go test -tags "yara_static ai sqlite_fts5" ./... -timeout 120s

test-race:
	cd $(APP_DIR) && CGO_ENABLED=1 go test -tags sqlite_fts5 -race ./... -timeout 120s

test-cover:
	cd $(APP_DIR) && CGO_ENABLED=1 go test -tags sqlite_fts5 ./... -coverprofile=../coverage.out
	go tool cover -html=coverage.out -o coverage.html

bench:
	cd $(APP_DIR) && CGO_ENABLED=1 go test \
	  -tags "yara_static sqlite_fts5" \
	  -bench=. -benchmem -run='^$$' \
	  ./... -timeout 120s

bench-ai:
	cd $(APP_DIR) && CGO_ENABLED=1 \
	  CGO_CFLAGS="-I$(ONNX_INCLUDE)" \
	  CGO_LDFLAGS="-L$(ONNX_LIB) -lonnxruntime" \
	  go test -tags "yara_static ai sqlite_fts5" \
	  -bench=. -benchmem -run='^$$' \
	  ./... -timeout 300s

vet:
	cd $(APP_DIR) && go vet ./...

i18n-check:
	cd $(APP_DIR) && go run ./cmd/i18ncheck

lint:
	cd $(APP_DIR) && golangci-lint run ./...

tidy:
	cd $(APP_DIR) && go mod tidy

docker-build-standard:
	docker compose build --build-arg VERSION=$(VERSION)

docker-build:
	docker compose build --build-arg VERSION=$(VERSION)

docker-build-ai:
	docker compose -f docker-compose.yml -f docker-compose.ai.yml build --build-arg VERSION=$(VERSION)

up:
	@test -f config.yaml || { \
	  echo "config.yaml not found - creating an empty one (no IMAP accounts);"; \
	  echo "use 'cp config.example.yaml config.yaml' to start from the example."; \
	  printf 'accounts: []\n' > config.yaml; \
	}
	docker compose up -d

down:
	docker compose down

logs:
	docker compose logs -f mailhook

# Download / refresh the Tranco Top-10k greylist used by the DGA scanner.
# Files are embedded in the binary by //go:embed — run before 'make build-ai'.
models-dl:
	mkdir -p $(APP_DIR)/scanners/models
	curl -fsSL "https://tranco-list.eu/top-1m.csv.zip" | \
	  zcat | head -10000 | cut -d',' -f2 > $(APP_DIR)/scanners/models/tranco-top10k.txt
	@echo "Tranco greylist updated: $$(wc -l < $(APP_DIR)/scanners/models/tranco-top10k.txt) domains"

# Export DGA CNN model to ONNX (requires Python + torch + huggingface_hub).
# Downloads Reynier/dga-cnn weights from HuggingFace and exports to ONNX.
# Files are embedded in the binary — run before 'make build-ai'.
models-dga:
	pip install --quiet torch huggingface_hub onnx onnxscript
	python3 scripts/export_dga_onnx.py --outdir $(APP_DIR)/scanners/models/dga-cnn

# Export DistilBERT phishing model to ONNX (requires Python + optimum[onnxruntime]).
# Files are embedded in the binary — run before 'make build-ai'.
models-bert:
	pip install --quiet "optimum[onnxruntime]" transformers onnx
	mkdir -p $(APP_DIR)/scanners/models/distilbert-phishing
	optimum-cli export onnx \
	  --model cybersectony/phishing-email-detection-distilbert_v2.4.1 \
	  --task text-classification \
	  --opset 14 \
	  $(APP_DIR)/scanners/models/distilbert-phishing/
	@echo "DistilBERT exported to $(APP_DIR)/scanners/models/distilbert-phishing/"
	@python3 -c "import onnx; m=onnx.load('$(APP_DIR)/scanners/models/distilbert-phishing/model.onnx'); \
	  print('inputs: ', [i.name for i in m.graph.input]); \
	  print('outputs:', [o.name for o in m.graph.output])"

# Generate a reproducible batch of simulated mail (dry run, nothing sent).
simulate:
	cd $(APP_DIR) && go run ./cmd/mailsim/ -dry-run -n 20

# Validate the generator with its tests.
simulate-assert:
	cd $(APP_DIR) && go test ./cmd/mailsim/ -count=1

simulate-json:
	cd $(APP_DIR) && go run ./cmd/mailsim/ -dry-run -json -n 20

clean:
	rm -rf bin/ dist/ coverage.out coverage.html

package-deb: build
	mkdir -p dist
	BINARY_PATH=$(BINARY) VERSION=$(VERSION) NFPM_ARCH=$(NFPM_ARCH) \
	  nfpm package --config packaging/nfpm.yaml --packager deb --target dist/

package-rpm: build
	mkdir -p dist
	BINARY_PATH=$(BINARY) VERSION=$(VERSION) NFPM_ARCH=$(NFPM_ARCH) \
	  nfpm package --config packaging/nfpm.yaml --packager rpm --target dist/

package-deb-ai: build-ai
	mkdir -p dist
	BINARY_PATH=$(BINARY_AI) VERSION=$(VERSION) NFPM_ARCH=$(NFPM_ARCH) \
	  nfpm package --config packaging/nfpm-ai.yaml --packager deb --target dist/

package-rpm-ai: build-ai
	mkdir -p dist
	BINARY_PATH=$(BINARY_AI) VERSION=$(VERSION) NFPM_ARCH=$(NFPM_ARCH) \
	  nfpm package --config packaging/nfpm-ai.yaml --packager rpm --target dist/

# ─── Live bench (requires docker-compose.bench.yml to be running) ────────────
# Start stack:   make bench-live-up
# Run bench:     make bench-live           (50 random scenarios)
# Run more:      make bench-live N=200 SEED=42
# Stop stack:    make bench-live-down

BENCH_N    ?= 50
BENCH_SEED ?= 0
BENCH_STD  ?= http://localhost:8080
BENCH_AI   ?= http://localhost:8081

bench-live:
	cd $(APP_DIR) && CGO_ENABLED=1 go run ./cmd/bench/ \
	  -std  $(BENCH_STD) \
	  -ai   $(BENCH_AI) \
	  -n    $(BENCH_N) \
	  -seed $(BENCH_SEED)

bench-live-up:
	docker compose -f docker-compose.bench.yml up -d --build

bench-live-down:
	docker compose -f docker-compose.bench.yml down

# Two-replica HA chaos test: shared PostgreSQL + one IMAP account, SIGKILL of
# the lease owner, takeover, exactly-once scans and graceful lease release.
# Requires Docker, PostgreSQL and GreenMail; see docs/HA.md.
ha-chaos:
	bash scripts/ha-chaos.sh

# Generate a bcrypt hash for MAILHOOK_ADMIN_PASSWORD_BCRYPT.
# Portable /bin/sh: the password is read without echo where the terminal
# supports it, and is piped via stdin (never exposed in argv or the process list).
setup-password:
	@printf 'Enter UI password: ' >&2; \
	if stty -echo 2>/dev/null; then trap 'stty echo 2>/dev/null || true' EXIT INT TERM; fi; \
	if ! read -r pw; then \
	  echo >&2; echo "error: could not read password" >&2; exit 1; \
	fi; \
	stty echo 2>/dev/null || true; \
	echo >&2; \
	if [ -z "$$pw" ]; then echo "error: password must not be empty" >&2; exit 1; fi; \
	if command -v htpasswd >/dev/null 2>&1; then \
	  printf '%s\n' "$$pw" | htpasswd -niBC 12 user | cut -d: -f2 | head -n1; \
	elif python3 -c 'import bcrypt' 2>/dev/null; then \
	  printf '%s' "$$pw" | python3 -c 'import bcrypt, sys; print(bcrypt.hashpw(sys.stdin.buffer.read(), bcrypt.gensalt(rounds=12)).decode())'; \
	elif command -v docker >/dev/null 2>&1; then \
	  printf '%s\n' "$$pw" | docker run --rm -i httpd:2.4.62-alpine htpasswd -niBC 12 user | cut -d: -f2 | head -n1; \
	else \
	  echo "error: need htpasswd (apache2-utils), python3-bcrypt, or docker" >&2; exit 1; \
	fi

# ─── AI model lock ──────────────────────────────────────────────────────────
# Pin the model files, upstream revisions, runtime contract and evaluation
# digests. Regenerate after changing models or preprocessing; CI runs
# models-verify. See docs/AI-TIER.md.
.PHONY: models-lock models-verify

models-lock:
	cd $(APP_DIR) && go run ./cmd/modelock -gen \
	  -models-dir scanners/models \
	  -corpus scanners/testdata/ai_eval_samples.csv \
	  -lock models.lock.json

models-verify:
	cd $(APP_DIR) && go run ./cmd/modelock -verify \
	  -models-dir scanners/models \
	  -corpus scanners/testdata/ai_eval_samples.csv \
	  -lock models.lock.json
