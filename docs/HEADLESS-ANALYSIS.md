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
                │                         │
                │                         ▼ (when OCR is enabled)
                │              OCR sidecar: POST /ocr ─► Tesseract
                │                         │
                ▼                         ▼
   analyzePageDOM (shared with pageanalysis) + headless-only checks
   + analyzeOCRText (URLs, login lexicon, brand text)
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
| OCR text | 64 KiB, analysis only (not persisted) |
| OCR metadata | `ocr_bytes` size, `ocr_failed` flag |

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
| `headless_ocr_url` | 20 | OCR text contains an http(s) URL |
| `headless_ocr_credential_terms` | 15 | OCR text contains a login/credential term |
| `headless_ocr_brand_text` | 20 | OCR text names a protected brand off-brand (raw or confusable skeleton) |
| `headless_ocr_failed` | 1 | the OCR request failed; informational only |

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
reports the rendered count. A screenshot failure never fails a scan, and an
OCR failure only adds the informational `headless_ocr_failed` token.

## OCR

When `MAILHOOK_OCR_ENABLED=true`, every screenshot headless captured (at most
one per rendered URL, so at most `MAILHOOK_HEADLESS_MAX_URLS` per message) is
POSTed to an OCR sidecar and the extracted text goes through the same text
helpers as the DOM pass: http(s) URL extraction, the login lexicon and the
protected-brand checks (raw label and Unicode confusable skeleton). It catches
text painted as pixels (canvas, images, custom fonts) and on-screen credential
cues the DOM hides.

### Privacy

The screenshot leaves the MailHook process but not the deployment: it is sent
to `MAILHOOK_OCR_ENDPOINT` over the private backend network, with a 10 s
timeout and a 2 MiB cap. The extracted text is analysed in memory and is
**not** stored in `scans.headless_results` (only its byte count and a failure
flag are); the PNG stays under `<data>/headless` as before. OCR never contacts
an external service.

MailHook settings (all process-lifetime, like the headless settings):

| Variable | Default | Notes |
| --- | --- | --- |
| `MAILHOOK_OCR_ENABLED` | `false` | needs headless rendering and an endpoint |
| `MAILHOOK_OCR_ENDPOINT` | empty | sidecar base URL, e.g. `http://ocr:8080`; required when enabled |
| `MAILHOOK_OCR_TIMEOUT` | `10s` | per screenshot |
| `MAILHOOK_OCR_MAX_BYTES` | `2097152` | hard cap 2 MiB |
| `MAILHOOK_OCR_LANGUAGES` | `eng` | comma-separated Tesseract codes sent to the sidecar |

### Sidecar

`app/cmd/ocrsidecar` is a small Go HTTP server around Tesseract. It accepts
only PNG/JPEG/TIFF/WebP (checked by magic bytes, not the Content-Type header),
enforces the size cap, writes a 0600 temp file, runs
`tesseract <file> stdout -l <lang>` with a context timeout (argument list,
never a shell) and removes the file.

| Flag | Default | Meaning |
| --- | --- | --- |
| `-addr` | `:8080` | listen address |
| `-lang` | `eng` | default Tesseract language(s), `eng+deu` |
| `-max-bytes` | `2097152` | maximum image size |
| `-tesseract` | `tesseract` | binary path or PATH name |
| `-timeout` | `10s` | per-image OCR timeout |
| `-healthcheck` | `false` | probe `/healthz` and exit |

API:

- `POST /ocr` with the raw image body. Optional `?lang=eng+deu` overrides the
  server language. Success: `200 {"text": "...", "language": "eng"}`.
  Failures: `{"error": "..."}` with `400`, `413`, `415`, `429`, `502` or `504`.
- `GET /healthz`: `200 {"status": "ok"}`.

Run it locally with `go run ./cmd/ocrsidecar -addr :8080 -lang eng` (Tesseract
must be installed), or use the overlay:

```sh
docker compose -f docker-compose.yml -f docker-compose.ocr.yml up -d
```

`app/Dockerfile.ocr` is Debian slim plus `tesseract-ocr` and the language
packs; it runs as a non-root user with no capabilities and is read-only
friendly (only `/tmp` is writable).

### Accuracy

Tesseract is decent on clean, high-contrast text and weak on the typical
phishing screenshot: low contrast, gradients, small text and stylised logos
often produce garbage. OCR tokens are therefore corroborating, not decisive,
and a failed OCR is informational. PP-OCRv5 (ONNX) is the planned accuracy
upgrade; the MailHook side only speaks HTTP, so the sidecar can be replaced
without touching the gateway.

### QR codes

QR codes in screenshots are not OCR'd: `barcode` and `pdfqr` already decode QR
with gozxing, and running OCR over a QR image only produces noise.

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

All headless settings are process-lifetime: changing them reports a
restart-required key on config reload. The OCR settings are separate and
documented in the OCR section above.

## Health

`/health` includes an advisory `headless` component (`healthy`, `degraded`,
`unavailable` or `unhealthy`). It never changes the HTTP status: a missing
browser does not stop mail delivery.

## Testing

Hermetic proxy and analyser tests always run:

```sh
go test ./scanners/ -race -count=1
go test ./cmd/ocrsidecar/ -race -count=1
```

The OCR tests use a fake OCR client in the scanner tests and a fake
`tesseract` shell script in the sidecar tests, so they never need Tesseract.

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

- OCR accuracy is Tesseract's: weak on low-contrast screenshots, and text
  inside images/logos is often unreadable. OCR tokens are corroborating only.
- QR codes are decoded by `barcode`/`pdfqr`, never by OCR.
- Only the first five dialogs are tolerated; a sixth stops that page.
- The rendered DOM is not persisted, only its size and the derived signals.
- The browser context is disposed after each page; there is no cookie or
  storage reuse between pages or messages.
