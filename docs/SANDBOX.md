# Sandbox detonation

MailHook can hand suspicious attachments to an external dynamic-analysis
sandbox and read the resulting verdict back. The integration lives in
`app/scanners/sandbox.go` and is provider-agnostic: MailHook never runs a
sample itself.

> **Detonation requires separate infrastructure.** A sandbox such as
> [CAPE](https://github.com/kevoreilly/CAPEv2) (GPL-3.0), Cuckoo, or a
> commercial service must be deployed and operated independently. MailHook is
> only an API client; its core ships no VM, hypervisor, agent, or malware
> handling code. CAPE is GPL-3.0 licensed and its license applies to that
> deployment, not to MailHook. The repository also contains an optional,
> non-production `app/cmd/msbsandbox` helper (microsandbox microVMs) for
> container-native detonation - see below.

## Default: no-op

With no `BaseURL`, the provider is disabled:

- `Enabled()` returns `false`;
- `Submit` and `Result` return `ErrSandboxDisabled`;
- MailHook keeps running with static analysis only.

Enabling the provider never blocks mail flow by itself; callers decide whether
to detonate synchronously or in the background.

## Go interface

```go
type SandboxArtifact struct {
    Filename    string
    ContentType string
    Data        []byte
    SHA256      string
    URLs        []string
}

type SandboxVerdict struct {
    ID         string
    Status     string   // pending | reported | failed
    Verdict    string   // malicious | suspicious | clean | unknown
    Score      float64  // 0–10
    ReportURL  string
    Signatures []string
    Detail     string
}

type SandboxProvider interface {
    Submit(ctx context.Context, artifact SandboxArtifact) (string, error)
    Result(ctx context.Context, id string) (*SandboxVerdict, error)
    Enabled() bool
}
```

`HTTPSandbox` also offers `Wait(ctx, id)`, which polls until the task is
reported, fails, or the context expires.

## CAPE-like HTTP API

`HTTPSandbox` speaks JSON over HTTP and defaults to the CAPE v2 paths:

| Operation | Method and path | Response used |
| --- | --- | --- |
| submit | `POST /apiv2/tasks/create/file/` (multipart field `file`) | `task_id`, `task_ids[0]` or `id` (number or string) |
| status | `GET /apiv2/tasks/status/{id}/` | `status`: `pending`, `running`, `reported`, `failed_analysis` |
| report | `GET /apiv2/tasks/report/{id}/` | `malscore`, `score`, `info.score`, `signatures[].name` |

The score is the maximum of those fields, clamped to 0–10, and mapped to:

| Score | Verdict |
| --- | --- |
| ≥ 8 | `malicious` |
| ≥ 4 | `suspicious` |
| < 4 | `clean` |

Paths, header names and the API key are configurable, so other providers with
a similar shape can be used without code changes.

## Deployment options

MailHook never detonates a sample itself. Pick a backend you operate or
subscribe to; the client only needs the three CAPE-shaped endpoints.

### Self-hosted CAPEv2

[CAPEv2](https://github.com/kevoreilly/CAPEv2) is the reference
implementation this client is modelled on: a Linux host runs a Windows guest
under KVM/libvirt, executes the sample and serves the `/apiv2/...` JSON API.

- Run it on a host with KVM and a Windows guest image, following CAPE's own
  installation docs.
- Never run it on MailHook's host (or its Docker daemon). CAPE executes
  untrusted malware and is the component most likely to be compromised; give
  it its own machine and network.
- CAPEv2 is GPL-3.0. That licence governs the CAPE deployment, not MailHook.
- Put a TLS reverse proxy with an API key in front of the API and keep the
  guest network unreachable from MailHook.

The client's default paths already match CAPE v2, so only the URL and key are
needed:

```env
MAILHOOK_SANDBOX_URL=https://cape.internal
MAILHOOK_SANDBOX_API_KEY=...
# Only when the CAPE hostname resolves to a private address:
MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS=cape.internal
```

### Commercial APIs

Hosted detonation services save you from running the VM yourself:
[Hatching Triage](https://tria.ge/) and
[Joe Sandbox](https://www.joesandbox.com/). Set `MAILHOOK_SANDBOX_URL`, the
key header and prefix, and - because their paths usually differ from CAPE's -
the submit/status/report paths in `SandboxConfig` (paths are Go configuration,
not environment variables). Check their docs for quotas and sample-retention
rules before sending real mail attachments.

### Free hash and reputation APIs

[Hybrid Analysis](https://www.hybrid-analysis.com/) and
[VirusTotal](https://www.virustotal.com/) can tell you whether a hash was seen
before, but they do not detonate the bytes you submit, and their public APIs
are rate-limited and often non-commercial. Use them as complementary
reputation sources (MailHook's own VirusTotal feed uses
`MAILHOOK_VT_API_KEY`), not as the sandbox backend.

### Emulation instead of a VM

[Speakeasy](https://github.com/mandiant/speakeasy) and
[Qiling](https://github.com/qilingframework/qiling) emulate Windows or Linux
binaries in user space. They are much lighter than a VM and useful for CI, but
they are libraries, not services: wrap one in a small adapter that serves the
three CAPE-shaped endpoints, or implement `SandboxProvider` directly in Go.

### Mock for wiring tests

`app/cmd/mocksandbox` is a deterministic CAPE-like double, and
`docker-compose.sandbox.yml` wires it into the stack. It never executes
anything: it derives a score and signatures from simple content cues (EICAR
string, suspicious PE imports, PDF JavaScript) and returns a synthetic report.
Use it to exercise submission, polling, verdict storage and quarantine - never
with real attachments.

```bash
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml logs -f mocksandbox mailhook
curl -F 'file=@sample.pdf' http://127.0.0.1:8090/apiv2/tasks/create/file/
curl http://127.0.0.1:8090/apiv2/tasks/status/1/
curl http://127.0.0.1:8090/apiv2/tasks/report/1/
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml down
```

The mock listens on `:8090` (published on loopback by the overlay), accepts the
multipart field `file` up to 25 MiB, answers `pending` for the first
`-pending-polls` polls (default `1`, and always while `-score-delay` has not
elapsed) and then `reported`. With `-api-key` set it requires exactly
`Authorization: Bearer <key>`; the overlay passes `MAILHOOK_SANDBOX_API_KEY` to
both sides. A report contains `target.file` (name, size, type, md5/sha1/sha256),
`signatures[]`, `malscore`/`score`/`info.score` and `report_url`.

### microsandbox (container-native detonation)

`app/cmd/msbsandbox` is a real detonation backend that speaks the same
CAPE-like API as the mock, so MailHook's client works unchanged. It is built on
[microsandbox](https://github.com/superradcompany/microsandbox): each submitted
artifact boots an ephemeral microVM (its own Linux kernel through
libkrun/KVM), executes there under a hard timeout, and the microVM is
destroyed afterwards. The artifact is never executed on the host.

This is a development/self-hosting helper, not a hardened multi-tenant
analyser: treat a host that detonates untrusted samples as compromised.

**KVM requirement.** The host (or container) needs `/dev/kvm` readable by the
service user, plus the `msb` + `libkrunfw` runtime:

```bash
curl -fsSL https://install.microsandbox.dev | sh   # installs ~/.microsandbox
msb doctor                                        # checks KVM, CPU virt, runtime
```

Without KVM (nested virtualisation disabled, most cloud CI) the service still
starts and serves the API, but each detonation ends `failed_analysis` with the
SDK error instead of a verdict. The integration test skips cleanly there.

Run it directly:

```bash
cd app
go run ./cmd/msbsandbox -addr 127.0.0.1:8091 -image alpine:3.20 -timeout 60s
curl -F 'file=@hello.sh' http://127.0.0.1:8091/apiv2/tasks/create/file/
curl http://127.0.0.1:8091/apiv2/tasks/status/1/
curl http://127.0.0.1:8091/apiv2/tasks/report/1/
```

Or through compose, with the opt-in profile (the mock stays the default):

```bash
docker compose -f docker-compose.yml -f docker-compose.sandbox.yml \
  --profile msbsandbox up -d --build
MAILHOOK_SANDBOX_URL=http://msbsandbox:8091 \
  docker compose -f docker-compose.yml -f docker-compose.sandbox.yml up -d mailhook
```

The compose service runs as `${MSB_UID:-1000}:${MSB_GID:-1000}` (the owner of
`~/.microsandbox`), adds the host `kvm` group (`KVM_GID`, default 993) and maps
`/dev/kvm`; override these when your ids differ.

| Flag | Default | Purpose |
| --- | --- | --- |
| `-addr` | `:8091` | Listen address |
| `-image` | `alpine:3.20` | OCI image booted per artifact; must provide `sh` and coreutils |
| `-analysis-command` | empty | Command for PE/Office/PDF/unknown artifacts; `{sample}` is replaced by the guest path |
| `-timeout` | `60s` | Hard execution timeout inside the guest |
| `-memory-mb` / `-cpus` | `512` / `1` | Guest resources |
| `-network` | `none` | `none` (deny all) or `allowlist` |
| `-allow-host` | empty | Allowed hosts for `allowlist` (repeatable, comma-separated) |
| `-api-key` | empty | Requires `Authorization: Bearer <key>` |
| `-max-file-bytes` | `26214400` | Upload cap |
| `-max-concurrent` | `2` | Detonations running at once (each is a microVM) |
| `-install-runtime` | `false` | Download `msb` + `libkrunfw` when missing before serving |

**Execution plan** is chosen from the sniffed content (magic bytes first):

| Sniffed type | Plan |
| --- | --- |
| shell script (`#!`, or `.sh`/`.bash`/... text) | `sh /work/sample` |
| ELF | `chmod 0755`, then `/work/sample` |
| PE, PDF, Office (OLE/OOXML), unknown binary | `-analysis-command` when set, otherwise a `static_only` verdict |
| text | never executed (`static_only`) |

The default alpine image runs busybox `sh` and musl ELF binaries; a glibc ELF
needs a glibc image, and PE/Office/PDF need an image that contains the analysis
tooling. For example, build or pick an image with ViperMonkey, `pdf.js`/
peepdf or `oletools`, then pass:

```bash
-analysis-command 'python3 /opt/oletools/olevba.py --deobf {sample}'
```

**Network policy.** The default is deny-all (`NetworkPolicy.None()`: no
egress, no ingress). `-network allowlist -allow-host example.com` keeps
deny-by-default and allows only the named destinations plus gateway DNS.
Network attempts are detected heuristically from the captured output
(resolution/connect errors) and contribute a `network_denied` signature.
The guest can never reach MailHook's host unless you allowlist it.

**What it can and cannot observe.** Captured: stdout, stderr, exit code,
duration, files created under `/work` (path, size, sha256 for small files) and
whether the artifact spawned a shell, attempted the network, timed out or
crashed. Not captured: process tree, syscalls, API calls, memory, registry or
file-system activity outside `/work`. There is no API hooking by default - it
is behavioural black-box execution, not a CAPE-grade monitor. A phase 2 could
add image tooling (ViperMonkey for macros, pdf.js for PDF JavaScript, `strace`
for syscall traces) purely through `-analysis-command` and the OCI image.

**Security boundary.** The guest has its own Linux kernel inside a libkrun
microVM, so a guest escape must cross a hypervisor boundary rather than a
shared kernel (the difference from running a sample in a plain container, which
is not acceptable). KVM and the host kernel remain the boundary: detonate only
on a dedicated host, never on MailHook's own, and keep `/dev/kvm` access out of
untrusted containers. The service runs as a non-root user, drops all
capabilities, uses no-new-privileges and boots ephemeral guests.

**Compared with CAPEv2.** microsandbox is much lighter: no Windows guest
image, no agent, no libvirt, and it starts in seconds from an OCI image. The
trade-off is less behavioural depth - CAPE instruments a Windows guest and
reports API calls, dropped files, process injections and memory dumps, while
msbsandbox sees only the command's output and the guest `/work` directory. Use
CAPEv2 when you need Windows malware behaviour; use msbsandbox when you want a
small Linux microVM to run scripts, ELF files or your own tooling.

**Licences.** The microsandbox SDK and runtime are Apache-2.0,
[libkrun](https://github.com/containers/libkrun) is Apache-2.0, and libkrunfw is
dual GPL-2.0-only/LGPL-2.1-only (it bundles a Linux guest kernel). Those
licences govern the sandbox runtime, not MailHook; MailHook's own code remains
under its repository licence.

## Configuration

`SandboxConfig` fields (all optional except `BaseURL`):

| Field | Default | Purpose |
| --- | --- | --- |
| `BaseURL` | empty (disabled) | API root, e.g. `https://cape.internal` |
| `APIKey` | empty | Sent in `APIKeyHeader` |
| `APIKeyHeader` | `Authorization` | Header name |
| `APIKeyPrefix` | `Bearer ` (only for `Authorization`) | Value prefix |
| `SubmitPath` | `/apiv2/tasks/create/file/` | Submit endpoint |
| `StatusPath` | `/apiv2/tasks/status/%s/` | Status endpoint (`%s` = escaped id) |
| `ReportPath` | `/apiv2/tasks/report/%s/` | Report endpoint |
| `PollInterval` | 2s | `Wait` poll interval |
| `Timeout` | 60s | Per-request HTTP timeout |
| `RateLimit` / `RateBurst` | 1 / 1 | Outbound request rate limit |
| `MaxFileBytes` | 32 MiB | Submitted artifact cap |
| `AllowPrivateHosts` | empty | Hostnames/IPs exempt from the SSRF guard |

Typical wiring for a sandbox on a private network:

```go
provider := scanners.NewHTTPSandbox(scanners.SandboxConfig{
    BaseURL:           "http://cape.internal:8000",
    APIKey:            os.Getenv("MAILHOOK_SANDBOX_API_KEY"),
    APIKeyHeader:      "Authorization",
    PollInterval:      5 * time.Second,
    Timeout:           30 * time.Second,
    RateLimit:         0.5,
    RateBurst:         2,
    AllowPrivateHosts: []string{"cape.internal"},
}, log)
```

Configuration surface (empty URL disables the integration):

```env
MAILHOOK_SANDBOX_URL=http://cape.internal:8000
MAILHOOK_SANDBOX_API_KEY=...
MAILHOOK_SANDBOX_API_KEY_HEADER=Authorization
# API_KEY_PREFIX defaults to "Bearer " (with the trailing space) for Authorization;
# set it explicitly (even empty) for headers such as X-API-Key.
MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS=cape.internal
MAILHOOK_SANDBOX_POLL_INTERVAL=10s
MAILHOOK_SANDBOX_TIMEOUT=5m
MAILHOOK_SANDBOX_RATE_LIMIT=1
MAILHOOK_SANDBOX_RATE_BURST=1
MAILHOOK_SANDBOX_MAX_FILE_BYTES=26214400
```

### Environment variables

Every sandbox key read by `config.go` (`.env.example` has a copy-paste block):

| Variable | Default | Purpose |
| --- | --- | --- |
| `MAILHOOK_SANDBOX_URL` | empty (disabled) | API root; empty turns the integration off |
| `MAILHOOK_SANDBOX_API_KEY` | empty | Key sent in the configured header |
| `MAILHOOK_SANDBOX_API_KEY_HEADER` | `Authorization` | Header carrying the key |
| `MAILHOOK_SANDBOX_API_KEY_PREFIX` | `Bearer ` | Prefix before the key; the default applies only to `Authorization`, set it empty for `X-API-Key` |
| `MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS` | empty | Comma-separated hostnames/IPs exempt from the SSRF guard |
| `MAILHOOK_SANDBOX_POLL_INTERVAL` | `10s` | Worker poll interval |
| `MAILHOOK_SANDBOX_TIMEOUT` | `5m` | HTTP request timeout and detonation deadline |
| `MAILHOOK_SANDBOX_RATE_LIMIT` | `1` | Outbound requests per second |
| `MAILHOOK_SANDBOX_RATE_BURST` | `1` | Rate-limit burst |
| `MAILHOOK_SANDBOX_MAX_FILE_BYTES` | `26214400` (25 MiB) | Largest submitted artifact |

The mock overlay also reads two compose-only knobs:
`MAILHOOK_SANDBOX_MOCK_PENDING_POLLS` (default `1`) and
`MAILHOOK_SANDBOX_MOCK_SCORE_DELAY` (default `0s`).

## Security properties

- **SSRF-safe dialer.** DNS is resolved once, the resolved IP is checked with
  `util.IsPublicIP`, and the TCP connection is pinned to that IP. Private,
  loopback, link-local and other special-use ranges are rejected unless the
  host or literal IP is in `AllowPrivateHosts`. Redirects are not followed.
- **Bounded uploads.** Empty and oversized artifacts are rejected before any
  request is made.
- **Bounded responses.** JSON bodies are read through a 4 MiB limit; error
  bodies are drained through a 4 KiB limit.
- **Rate limiting.** Every API call goes through `golang.org/x/time/rate`.
- **Filenames.** Submitted names are reduced to a safe basename (`sample.bin`
  when nothing usable remains) so a crafted attachment name cannot traverse
  paths on the sandbox side.
- **No secrets in URLs.** The API key travels in a header, never a query
  parameter.

## Durable queue and worker

Detonation is slow compared with static scanning, so the pipeline never calls
the sandbox inline. After a scan row is written, `pipeline` selects risky
attachments (dangerous extension, or active-content findings from
`oleinspect`, `pdfinspect` or `archiveinspect`) and enqueues up to five per
message in the `sandbox_jobs` table. Truncated attachments are skipped: a
partial sample would produce a misleading verdict.

- **Artifact storage.** Samples are written content-addressed to
  `DataDir/sandbox/<sha256>` with `0600` permissions; SQLite stores only the
  relative path, metadata and verdict. Re-reading the stored EML was rejected
  because clean EMLs are deleted by retention and attachments may be truncated
  at parse time. Keeping samples out of SQLite also avoids WAL, backup and
  `secure_delete` bloat.
- **Leases.** A worker claims jobs with a lease (`lease_until`). A crashed
  worker's job is reclaimed when the lease expires; a job never gets lost on
  restart. Jobs are deduplicated by `sha256` per organization and by
  `(scan_id, sha256)`.
- **Retries.** Provider errors back off exponentially and become
  `dead_letter` after five attempts. Shutdown releases a claimed job back to
  `pending` without consuming an attempt.
- **Verdicts.** The result is appended to `scans.sandbox_results`. A malicious
  verdict on a message that is still `INBOX` raises the scan verdict to
  `MALWARE` (or `SUSPICIOUS` for a medium score), writes a
  `SANDBOX_MALICIOUS` audit entry, broadcasts SSE and sends a notification.
- **Follow-through.** After escalation the worker asks a `MessageActioner`
  (implemented in `main.go` over the same account registry the pipeline uses)
  to move the message to quarantine. The `INBOX → QUARANTINED` transition is a
  compare-and-set, so concurrent jobs or an analyst action never conflict and
  already-released/deleted mail is skipped. On provider success the new
  location is persisted and `SANDBOX_QUARANTINE` is audited atomically; on
  failure the status is reverted (also CAS-guarded), the escalated verdict is
  kept, and the failure is audited. Only clearly pre-mutation errors
  (DNS/dial) are retried.

The provider interface remains independent of the pipeline so it can also be
used by CLI tools or tests.
