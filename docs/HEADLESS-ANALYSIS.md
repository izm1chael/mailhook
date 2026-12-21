# Headless page analysis

The `headlessrender` scanner renders a bounded subset of a message's URLs in a
confined Chromium and analyses the result of that render: the final URL, the
post-JavaScript DOM, the redirect chain, the resource domains the page tried to
contact and any private hosts the sandbox refused.

It is **off by default** (`MAILHOOK_HEADLESS_ENABLED=false`). It needs a
Chromium binary and is far heavier than the static `pageanalysis` fetch, so it
is opt-in. Findings from this scanner can raise a message to **quarantine**,
never to delete, and never to a malware verdict on their own.

## Why headless

A static HTML fetch misses what a browser does:

- JavaScript redirects and DOM rewrites that hide the real landing page.
- Password inputs that only become visible after script runs.
- Favicon and title impersonation injected at runtime.
- Subresource loads that beacon to private networks (SSRF probing).

## Pipeline

```
email URLs ─► up to 3 http(s) URLs, deduplicated
                │
                ▼
      Chromium tab (incognito browser context)
       │  --proxy-server=<per-page SSRF proxy>
       │  --host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1
       ▼
      SSRF proxy (loopback only) ─► resolve once ─► validate every IP
                                     └─► dial the validated IP
                │
                ▼
   navigate, wait load, settle ≤1s, URL stability
                │
                ▼
   annotate forms/iframes, snapshot DOM, screenshot
                │
                ▼
   analyzePageDOM (shared with pageanalysis) + headless-only checks
```

## SSRF guarantees

The browser never resolves or connects to anything itself: Chrome is launched
with `--host-resolver-rules="MAP * ~NOTFOUND"` (with the proxy's own loopback
address excluded) and a loopback proxy. The proxy:

- listens on `127.0.0.1:0` only and rejects non-loopback peers;
- resolves each target hostname **exactly once** and validates **every**
  resolved address with `util.IsPublicIP` before dialing;
- dials the validated IP, never re-resolves, so DNS rebinding has no window;
- rejects mixed public/private answers entirely;
- allows only ports 80/443 unless the exact host is allowlisted
  (`MAILHOOK_HEADLESS_ALLOW_PRIVATE_HOSTS`, for tests and self-hosted pages);
- strips hop-by-hop headers, bounds headers at 64 KiB, allows 32 concurrent
  tunnels, 16 MiB per tunnel and 64 MiB per page, with a 5 s idle deadline per
  direction and a 15 s absolute tunnel lifetime;
- logs at most 10 blocked hosts per page and records them in the scan evidence.

`CONNECT` is served through `http.Hijacker` with bidirectional copying;
absolute-URI `http(s)` requests are forwarded through a `Transport` whose
`DialContext` consumes the same single validated resolution.

## Browser confinement

One Chromium per process, started lazily and owned by the scanner:

- ephemeral profile under `MAILHOOK_HEADLESS_PROFILE_ROOT`
  (default `$HOME/.cache/mailhook/headless`). Do **not** use `/tmp` with the
  Chromium snap: the snap has a private `/tmp` it cannot read our profile from.
- `--headless=new --no-sandbox` (only when configured) plus `--disable-gpu`,
  `--disable-dev-shm-usage`, `--disable-quic`, `--dns-prefetch-disable`,
  `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`,
  `--deny-permission-prompts`, `--password-store=basic`,
  `--block-new-web-contents`, `--js-flags=--max-old-space-size=<MEMORY_MB>`,
  `--renderer-process-limit=2`, `--proxy-bypass-list=<-loopback>` and a list of
  background-networking/update/crash-reporter disable flags.
- tab pool (`MAILHOOK_HEADLESS_MAX_TABS`, default 4, 1-8);
- restarts with exponential backoff, at most 3 per 10 minutes, then reports
  unhealthy;
- idle close after 5 minutes;
- context-driven shutdown kills the browser and removes the profile.

Per page, CDP denies downloads, cancels file choosers, blocks
`ws:// wss:// file:// ftp://`, disables the cache, uses a fresh incognito
browser context and dismisses at most five JavaScript dialogs (a sixth stops
the page).

## Captured evidence

Per rendered URL (stored in `scans.headless_results`):

| Field | Bound |
| --- | --- |
| final URL, title, favicon URL | title 300 runes |
| redirect chain (status, scheme, host only) | 10 entries, no query/path |
| rendered DOM | 2 MiB, analysis only (not persisted) |
| screenshot PNG | 2 MiB, `data/headless/YYYY/MM/DD/<sha256>.png`, 0600 file / 0700 dir, path-contained |
| resource domains (registrable) | 32 |
| blocked hosts | 10 |
| visible password inputs, resolved form actions, iframe sources | forms/iframes 32 |
| dialogs dismissed, DOM mutations, navigation redirect count | counters |

## Signal tokens

| Token | Weight | Meaning |
| --- | --- | --- |
| `headless_js_redirect` | 15 | final URL changed without an HTTP redirect |
| `headless_js_redirect_cross_domain` | 30 | the script redirect crosses a registrable domain |
| `headless_dom_mutated` | 5 | DOM mutated after load |
| `headless_visible_password` | 30 | a password input is actually visible |
| `headless_favicon_brand_match` | 35 | favicon references a protected brand off-brand |
| `headless_title_brand_mismatch` | 25 | title names a brand the page is not hosted on |
| `headless_private_resource_blocked` | 25 | a subresource targeted a private host |
| `headless_many_resource_domains` | 15 | ≥12 registrable resource domains |
| `headless_login_form_http` | 25 | visible password form over plaintext HTTP |
| `headless_dialog_flood` | 10 | five or more dialogs dismissed |

Classification shares `classifyPageSignals` with `pageanalysis`: a single weak
signal stays clean, two strong signals or a high combined score is suspicious,
and only brand impersonation **plus** a credential form is malicious. In the
pipeline, `headlessrender` evidence is corroborating: it quarantines only with
an authentication failure, two or more headless tokens, or a simultaneous
`pageanalysis` hit.

## Degraded behaviour

Disabled, no URLs, cancelled context, missing browser, failed start, no tab, or
every page failing all produce a **skip** with a clear detail. Never an error:
the pipeline treats scanner errors as engine failures, and a browser is
optional enrichment. Partial success still analyses the rendered pages and
reports the rendered count. A screenshot failure never fails a scan.

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `MAILHOOK_HEADLESS_ENABLED` | `false` | scanner toggle |
| `MAILHOOK_HEADLESS_TIMEOUT` | `10s` | per page; pipeline stage is 12s |
| `MAILHOOK_HEADLESS_MAX_URLS` | `3` | 1-3 |
| `MAILHOOK_HEADLESS_BROWSER_PATH` | auto | chromium-browser, chromium, chrome |
| `MAILHOOK_HEADLESS_ALLOW_PRIVATE_HOSTS` | empty | exact hosts only |
| `MAILHOOK_HEADLESS_SCREENSHOT_DIR` | `<data>/headless` | |
| `MAILHOOK_HEADLESS_MAX_SCREENSHOT_BYTES` | `2097152` | |
| `MAILHOOK_HEADLESS_MAX_TABS` | `4` | 1-8 |
| `MAILHOOK_HEADLESS_MEMORY_MB` | `512` | Chromium heap |
| `MAILHOOK_HEADLESS_NO_SANDBOX` | `false` | needed in some containers |
| `MAILHOOK_HEADLESS_PROFILE_ROOT` | `$HOME/.cache/mailhook/headless` | never `/tmp` with the snap |
| `MAILHOOK_HEADLESS_BRAND_ICONS` | empty | favicon URL substrings |
| `MAILHOOK_HEADLESS_OCR` | `false` | reserved; OCR is not implemented |

All headless settings are process-lifetime: changing them reports a
restart-required key on config reload.

## Health

`/health` includes an advisory `headless` component (`healthy`, `degraded`,
`unavailable` or `unhealthy`). It never changes the HTTP status: a missing
browser does not stop mail delivery.

## Testing

Hermetic proxy and analyser tests always run:

```sh
go test ./scanners/ -race -count=1
```

Browser integration tests need a Chromium:

```sh
MAILHOOK_TEST_CHROMIUM=/usr/bin/chromium-browser \
MAILHOOK_HEADLESS_NO_SANDBOX=true \
go test ./scanners/ -race -count=1 -run TestHeadlessBrowser -v
```

They cover JS mutation and redirect, favicon brand matching, blocked private
subresources (the second server must see zero requests), timeout, dialog
flood, missing browser, concurrent tabs under `-race`, and cleanup (profile
removed, no child process left).

## Limitations

- OCR of rendered pixels is not implemented (`MAILHOOK_HEADLESS_OCR` is
  reserved and must stay false).
- Only the first five dialogs are tolerated; a sixth stops that page.
- The rendered DOM is not persisted, only its size and the derived signals.
- The browser context is disposed after each page; there is no cookie or
  storage reuse between pages or messages.
