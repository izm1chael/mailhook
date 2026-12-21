# Linking MailHook to an external CAPE or Cuckoo

MailHook is only an API client for dynamic analysis. It never executes a
sample, ships no VM or agent, and adds nothing to its own stack for this: you
point it at a CAPE or Cuckoo instance you already run (or subscribe to) and it
submits risky attachments, polls the task and stores the verdict.

This document covers the CAPE and Cuckoo presets. The general sandbox
architecture (durable queue, worker, quarantine follow-through) is described in
[SANDBOX.md](SANDBOX.md).

## Supported API shapes

`MAILHOOK_SANDBOX_PROVIDER` selects a preset. It only supplies defaults; every
path and the auth prefix remain overridable.

| Provider | Default submit | Default status | Default report | Default auth (when header is `Authorization`) |
| --- | --- | --- | --- | --- |
| `generic` (default) | `/apiv2/tasks/create/file/` | `/apiv2/tasks/status/%s/` | `/apiv2/tasks/report/%s/` | `Bearer <key>` |
| `cape` | `/apiv2/tasks/create/file/` | `/apiv2/tasks/status/%s/` | `/apiv2/tasks/report/%s/` | `Bearer <key>` |
| `cuckoo` | `/tasks/create/file/` | `/tasks/status/%s` | `/tasks/report/%s` | `Token <key>` |

`generic` keeps the historical CAPEv2-shaped defaults, so existing deployments
behave exactly as before. `%s` is replaced with the URL-escaped task id.

## CAPE

CAPEv2 serves the `/apiv2/...` JSON API. Its API token is sent as
`Authorization: Bearer <token>`.

```env
MAILHOOK_SANDBOX_URL=https://cape.internal
MAILHOOK_SANDBOX_PROVIDER=cape
MAILHOOK_SANDBOX_API_KEY=<cape api token>
# Only when cape.internal resolves to a private address:
MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS=cape.internal
MAILHOOK_SANDBOX_POLL_INTERVAL=10s
MAILHOOK_SANDBOX_TIMEOUT=5m
```

With the `cape` preset the paths are already correct, so the minimal setup is
`URL`, `PROVIDER=cape`, `API_KEY`, and `ALLOW_PRIVATE_HOSTS` for a LAN host.

## Cuckoo

Cuckoo 2 uses the short `/tasks/...` API. Its optional API key is sent as
`Authorization: Token <key>` (leave `MAILHOOK_SANDBOX_API_KEY` empty for an
unauthenticated instance).

```env
MAILHOOK_SANDBOX_URL=http://cuckoo.internal:8090
MAILHOOK_SANDBOX_PROVIDER=cuckoo
MAILHOOK_SANDBOX_API_KEY=<cuckoo api key, or empty>
MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS=cuckoo.internal
MAILHOOK_SANDBOX_POLL_INTERVAL=10s
MAILHOOK_SANDBOX_TIMEOUT=10m
```

> **Cuckoo3 may differ.** Cuckoo 3 is a rewrite and its API surface is not
> guaranteed to match Cuckoo 2. MailHook assumes `/tasks/create/file/`,
> `/tasks/status/<id>` and `/tasks/report/<id>`; if your release uses different
> paths, set the overrides below. Confirm against that release's own
> documentation before sending real samples.

## Overriding paths and auth

Explicit values always win over the preset:

```env
MAILHOOK_SANDBOX_SUBMIT_PATH=/tasks/create/file/
MAILHOOK_SANDBOX_STATUS_PATH=/tasks/status/%s
MAILHOOK_SANDBOX_REPORT_PATH=/tasks/report/%s
MAILHOOK_SANDBOX_API_KEY_HEADER=Authorization
MAILHOOK_SANDBOX_API_KEY_PREFIX=Token
```

- `MAILHOOK_SANDBOX_SUBMIT_PATH`, `..._STATUS_PATH`, `..._REPORT_PATH` override
  the preset paths. Include `%s` in the status and report paths.
- `MAILHOOK_SANDBOX_API_KEY_HEADER` defaults to `Authorization`. For APIs such
  as `X-API-Key`, set the header and set the prefix explicitly to empty
  (`MAILHOOK_SANDBOX_API_KEY_PREFIX=`).
- `MAILHOOK_SANDBOX_API_KEY_PREFIX` defaults to `Bearer ` for generic/CAPE and
  `Token ` for Cuckoo, and only when the header is `Authorization`.
- `MAILHOOK_SANDBOX_PROVIDER` must be `generic`, `cape` or `cuckoo` (case
  insensitive); anything else fails startup validation.

## What data is exchanged

1. **Submit** - `POST` multipart/form-data with one field, `file`, containing
   the attachment bytes and a sanitised filename. The response must carry a
   task id as `task_id`, `task_ids[0]` or `id` (number or string).
2. **Status** - `GET` the status path until it returns `reported`, `completed`,
   `finished` (success) or `failed_analysis`, `failed_processing`,
   `failed_reporting`, `failed`, `error` (failure). `pending`/`running` keep
   polling.
3. **Report** - `GET` the report path once. MailHook reads the JSON and stores a
   bounded verdict on the scan (`sandbox_results`), including the report URL.

MailHook sends only the attachment, the API key header and a JSON `Accept`
header. The sandbox receives no mailbox credentials, addresses or message
content beyond the attachment itself. Samples are kept on MailHook's disk
(`DataDir/sandbox/<sha256>`, 0600) and on the sandbox side according to that
sandbox's retention policy.

## Network and SSRF notes

MailHook's HTTP client refuses to connect to private, loopback, link-local and
other special-use addresses by default. A CAPE or Cuckoo on a LAN, in Docker or
behind `localhost` must therefore list its hostname (or literal IP) in
`MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS` (comma separated):

```env
MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS=cape.internal,10.0.0.5
```

DNS is resolved once, the resolved IP is validated, and the connection is
pinned to it. Redirects are not followed. Use a TLS reverse proxy in front of
the sandbox API and keep the sandbox's guest network unreachable from MailHook.

## How reports are normalised

One tolerant normaliser handles both families; missing or wrong-typed fields
are simply skipped, never fatal (only malformed JSON is an error).

| Normalised field | CAPE sources | Cuckoo sources |
| --- | --- | --- |
| `Score` (0-10) | max of `malscore`, `score`, `info.score` | max of `score`, `info.score` |
| `Signatures` | `signatures[].name`, else `.description` | `signatures[].name`, else `.description` |
| `ContactedHosts` | `network.{domains,hosts,http,dns}`, `behavior.summary.resolve` | `network.{domains,hosts,http,dns}`, `behavior.summary.resolve` |
| `DroppedFiles` | `behavior.summary.files`, `behavior.dropped`, top-level `dropped` | `behavior.summary.files` |
| `Processes` | `behavior.processes[].process.{process_name,command_line}` | same shape when present |
| `SHA256` | `target.file.sha256` | `target.file.sha256` |

The score maps to the verdict thresholds used everywhere in MailHook:

| Score | Verdict |
| --- | --- |
| >= 8 | `malicious` (escalates to `MALWARE`) |
| >= 4 | `suspicious` |
| < 4 | `clean` |

A `malicious` verdict on a message still in INBOX can quarantine it; a
`suspicious`/medium score is recorded as `SUSPICIOUS`.

Every list and string is bounded: at most 32 signatures, 64 hosts, 64 dropped
files and 32 processes, with per-item length caps (300, 253, 512 and 400 runes
respectively). Duplicates are removed. Truncation is rune-based so unicode
names stay valid UTF-8.

## Troubleshooting

- **HTTP 401** - the key or prefix is wrong. CAPE expects
  `Authorization: Bearer <token>`; Cuckoo expects `Authorization: Token <key>`
  (or no header if the instance is open). Check that a custom header does not
  still carry the default prefix.
- **HTTP 404** - usually a path mismatch. Cuckoo 2 uses `/tasks/...`, CAPE uses
  `/apiv2/tasks/.../`, and some releases add or drop trailing slashes. Check the
  sandbox's own API docs and set the path overrides.
- **HTTP 403 / connection refused** - the SSRF guard rejected a private host.
  Add it to `MAILHOOK_SANDBOX_ALLOW_PRIVATE_HOSTS`.
- **Status never completes** - verify the task actually finished in the
  sandbox UI; raise `MAILHOOK_SANDBOX_TIMEOUT` for long analyses (default 5m) and
  keep `MAILHOOK_SANDBOX_POLL_INTERVAL` reasonable (10s default). A task stuck
  in `running` is a sandbox-side problem, not a MailHook one.
- **`decode report` error** - the report endpoint returned non-JSON (often an
  HTML error page). Check the report path and the sandbox logs.
- **Verdict is clean despite obvious malware** - the report may not contain
  `malscore`/`score`/`info.score`, or the sandbox scored it low. Inspect the
  stored `sandbox_results` detail and the report URL.
