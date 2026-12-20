# Sandbox detonation

MailHook can hand suspicious attachments to an external dynamic-analysis
sandbox and read the resulting verdict back. The integration lives in
`app/scanners/sandbox.go` and is provider-agnostic: MailHook never runs a
sample itself.

> **Detonation requires separate infrastructure.** A sandbox such as
> [CAPE](https://github.com/kevoreilly/CAPEv2) (GPL-3.0), Cuckoo, or a
> commercial service must be deployed and operated independently. MailHook is
> only an API client; it ships no VM, hypervisor, agent, or malware handling
> code. CAPE is GPL-3.0 licensed and its license applies to that deployment,
> not to MailHook.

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
