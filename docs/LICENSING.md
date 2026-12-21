# Third-party data and service licensing

MailHook itself is released under the [MIT License](../LICENSE). It also depends on
third-party data feeds, reputation APIs, services, open-source components and model files,
each with its own terms. This document records what ships or is supported, where it is used,
what the provider allows for free, and what an operator must do before a commercial
deployment.

- **Scope:** external services contacted by MailHook or by the Rspamd/ClamAV stack that
  MailHook ships, plus third-party code, models and data embedded in the binaries.
- **Verified:** 20 December 2026, against the provider pages linked in each section.
- **Not legal advice.** Terms change and commercial-use questions are fact-specific; see
  the [disclaimer](#disclaimer).

## Contents

- [Summary](#summary)
- [Threat-intelligence and URL/hash feeds](#threat-intelligence-and-urlhash-feeds)
  - [abuse.ch: URLhaus, ThreatFox, MalwareBazaar](#abusech-urlhaus-threatfox-malwarebazaar)
  - [OpenPhish community feed](#openphish-community-feed)
  - [PhishTank](#phishtank)
  - [VirusTotal public API](#virustotal-public-api)
  - [AbuseIPDB](#abuseipdb)
  - [Spamhaus ZEN and DBL](#spamhaus-zen-and-dbl)
  - [SURBL and URIBL](#surbl-and-uribl)
  - [Rspamd public fuzzy storage](#rspamd-public-fuzzy-storage)
  - [Google Safe Browsing vs Web Risk](#google-safe-browsing-vs-web-risk)
  - [RDAP bootstrap (RDAP.org)](#rdap-bootstrap-rdaporg)
- [Mailbox, notification and collaboration services](#mailbox-notification-and-collaboration-services)
  - [IMAP mailbox provider](#imap-mailbox-provider)
  - [Microsoft 365 / Microsoft Graph](#microsoft-365--microsoft-graph)
  - [Google Workspace / Gmail](#google-workspace--gmail)
  - [ntfy](#ntfy)
  - [Slack, Teams and generic webhooks](#slack-teams-and-generic-webhooks)
- [Bundled open-source components](#bundled-open-source-components)
  - [ClamAV (GPL-2.0) and redistribution](#clamav-gpl-20-and-redistribution)
  - [Rspamd (Apache-2.0)](#rspamd-apache-20)
  - [YARA and go-yara (BSD-3-Clause / BSD-2-Clause)](#yara-and-go-yara-bsd-3-clause--bsd-2-clause)
  - [ONNX Runtime (MIT)](#onnx-runtime-mit)
  - [s6-overlay (ISC)](#s6-overlay-isc)
  - [YARA rule sets](#yara-rule-sets)
- [AI models and embedded data provenance](#ai-models-and-embedded-data-provenance)
  - [DistilBERT phishing model](#distilbert-phishing-model)
  - [DGA CNN model - UNRESOLVED](#dga-cnn-model---unresolved)
  - [Tranco top-10k list - UNRESOLVED for commercial redistribution](#tranco-top-10k-list---unresolved-for-commercial-redistribution)
- [Redistribution checklist](#redistribution-checklist)
- [Recommended defaults](#recommended-defaults)
- [Disclaimer](#disclaimer)

## Summary

| Integration | Where used | Free use | Commercial path |
| --- | --- | --- | --- |
| abuse.ch URLhaus, ThreatFox, MalwareBazaar | `app/feeds/urlhaus.go`, `threatfox.go`, `malwarebazaar.go` | Not-for-profit, Auth-Key required, volume limits | Spamhaus abuse.ch commercial API |
| OpenPhish community feed | `app/feeds/urlhaus.go` | Personal/academic research only, no commercial use | Written consent or Premium/Platinum feed |
| PhishTank | `app/feeds/urlhaus.go` | Free, including commercial use of the data | None needed; platform frozen, new keys unavailable |
| VirusTotal public API | `app/scanners/virustotal.go` | Non-commercial/academic, 500/day, 4/min | Premium API / Google Threat Intelligence |
| AbuseIPDB | `app/scanners/ipreputation.go` | Individual plan, non-commercial | Basic or higher paid plan; service-use licence to embed |
| Spamhaus ZEN/DBL | via bundled Rspamd defaults | Non-commercial, 100k queries/day | DQS or Datafeed subscription |
| SURBL / URIBL | via bundled Rspamd defaults | Low-volume only (thresholds below) | Paid data feed |
| Rspamd public fuzzy storage | via bundled Rspamd defaults | Non-commercial, 5,000 queries/day | Premium fuzzy feed, disable, or self-host |
| Google Safe Browsing / Web Risk | not currently integrated | Safe Browsing is non-commercial only | Web Risk, 100k Lookup calls/month free |
| RDAP.org | `app/scanners/nrdcheck.go` | Free, rate-limited | Free; self-host or use IANA bootstrap |
| IMAP mailbox provider | `app/imap/` | Customer's own mail account | Customer's own mail provider |
| Microsoft 365 / Graph | `app/connectors/microsoft365` | Customer's own Microsoft agreement | Customer's own Microsoft subscription |
| Google Workspace / Gmail | `app/connectors/googleworkspace` | Customer's own Google agreement | Customer's own Google Workspace subscription |
| ntfy | `app/notify/ntfy.go` | ntfy.sh free tier, rate-limited | Self-host (Apache-2.0/GPL-2.0) or paid ntfy.sh plan |
| Slack / Teams / webhook | `app/notify/ntfy.go` | Customer's own workspace | Customer's own workspace |
| ClamAV | Docker Compose, all-in-one image, DEB/RPM dependency | Yes (GPL-2.0) | Redistribution must comply with GPL-2.0 |
| Rspamd | Docker Compose, all-in-one image, DEB/RPM dependency | Yes (Apache-2.0) | Commercial use permitted |
| YARA / go-yara | linked into the MailHook binary | Yes (BSD-3 / BSD-2) | Retain notices |
| ONNX Runtime | AI image only | Yes (MIT) | Retain notice |
| s6-overlay | all-in-one image | Yes (ISC) | Retain notice |
| DistilBERT phishing model | embedded in AI builds | Declared Apache-2.0 | Retain notices |
| DGA CNN model | embedded in AI builds | Metadata says MIT, no LICENSE file | **Unresolved - do not redistribute** |
| Tranco top-10k | embedded in AI builds | Research use with attribution | **Unresolved - inputs include CC BY-NC 4.0** |

## Threat-intelligence and URL/hash feeds

These are the external data sources in `app/feeds` and `app/scanners`. Several are enabled
without a key, which matters for commercial deployments.

### abuse.ch: URLhaus, ThreatFox, MalwareBazaar

- **Where used:** `app/feeds/urlhaus.go` (`urlhausFeed`), `app/feeds/threatfox.go`,
  `app/feeds/malwarebazaar.go`; registered in `app/feeds/manager.go`. Key:
  `MAILHOOK_ABUSECH_AUTH_KEY` (never commit a real key).
- **Provider terms:** access requires an authenticated abuse.ch account and an `Auth-Key`;
  the Auth-Key requirement for exports has applied since **21 October 2026**
  ([abuse.ch Terms of Use](https://abuse.ch/terms-of-use), last updated 21 October 2026).
  Authenticated users may access the platforms for **not-for-profit purposes**, subject to
  query-volume limits, and file exports are limited to volumes "reasonably expected for
  non-commercial or non-profit purposes". Companies, networks or individuals with
  commercial or for-profit needs may require a paid subscription managed by Spamhaus.
  Commercial users can qualify for free use only by contributing data consistently for six
  months while subscribing and paying via Spamhaus, followed by a discretionary review.
  The commercial abuse.ch API is licensed for use in commercial products and services and
  is not subject to the community daily rate limit.
- **What an operator must do:** for non-commercial use, create a free Auth-Key at
  <https://auth.abuse.ch/> and respect the published fetch intervals (MalwareBazaar:
  recent export every 5 minutes at most, full dump hourly at most). For commercial use,
  subscribe to the abuse.ch commercial API through Spamhaus
  (<https://www.spamhaus.com/data-access/abusech-api/>) or stop using these feeds. Without
  a key MailHook skips the feeds (`errAbuseCHAuthKeyMissing`).
- **Sources:** <https://abuse.ch/terms-of-use>, <https://urlhaus.abuse.ch/api/>,
  <https://threatfox.abuse.ch/api/>, <https://bazaar.abuse.ch/export/>,
  <https://auth.abuse.ch/>, <https://www.spamhaus.com/data-access/abusech-api/>.

### OpenPhish community feed

- **Where used:** `app/feeds/urlhaus.go` (`openphishFeed`, `https://openphish.com/feed.txt`);
  always registered in `app/feeds/manager.go`, so it is fetched on every refresh with no
  configuration switch.
- **Provider terms:** the community feed is free, but the services are "provided solely
  for your personal use". Academic, independent or personal research is allowed only if it
  "does not support your organization's business operations". Commercial purposes -
  explicitly including **security operations, threat intelligence, detection, enrichment,
  product development, automation and customer protection** - require OpenPhish's prior
  written consent. Redistribution, derivative works and making the data available to third
  parties are prohibited. The community feed is a delayed (12-hour) subset of the paid
  feeds.
- **What an operator must do:** in a commercial deployment, either obtain written consent
  or a Premium/Platinum subscription from OpenPhish, or stop ingesting the feed. Because
  MailHook currently has no per-feed toggle, treat this as a configuration gap to close
  (see [Recommended defaults](#recommended-defaults)).
- **Sources:** <https://openphish.com/terms.html>,
  <https://openphish.com/phishing_feeds.html>.

### PhishTank

- **Where used:** `app/feeds/urlhaus.go` (`phishtankFeed`). Key:
  `MAILHOOK_PHISHTANK_KEY`, appended to the data URL when set; unkeyed downloads are
  heavily throttled.
- **Provider terms:** PhishTank is operated by Cisco Talos and is a **frozen platform**:
  new user registration is disabled ("New user registration temporarily disabled"), the
  published statistics stopped in May 2017, and no new API keys can normally be created.
  Existing data is still downloadable. The PhishTank FAQ states the API may be used for
  both commercial and non-commercial uses, and the archived terms say the *Data* is
  available for commercial use without charge (the *Service* is for personal use). Current
  use is subject to the Cisco End User License Agreement. Rate limits apply per hour; over
  the limit returns HTTP 509.
- **What an operator must do:** commercial use of the data is permitted, but there is no
  reliable way for a new operator to obtain a key while registration is suspended. Use the
  unkeyed feed only within the rate limits, reuse an existing key if you have one, and
  consider a licensed alternative feed for production.
- **Sources:** <https://phishtank.com/faq.php>, <https://phishtank.com/terms.php>,
  <https://phishtank.com/api_info.php>, <https://phishtank.com/developer_info.php>.

### VirusTotal public API

- **Where used:** `app/scanners/virustotal.go` (hash lookups only, `x-apikey` header).
  Key: `MAILHOOK_VT_API_KEY`; an empty key disables the scanner.
- **Provider terms:** the public API is free but "must not be used in commercial products
  or services" and "must not be used in business workflows that do not contribute new
  files". It is limited to **500 requests/day and 4 requests/minute**, and multiple
  accounts may not be used to bypass the limits. VirusTotal's own FAQ describes the public
  API as for "non-commercial, or academic use"; the private/premium API allows commercial
  or government use.
- **What an operator must do:** leave the key empty in a commercial deployment unless you
  have a VirusTotal Premium or Google Threat Intelligence contract. MailHook already
  rate-limits to 4 requests/minute and caches results, but caching does not change the
  licence terms.
- **Sources:** <https://docs.virustotal.com/reference/public-vs-premium-api>,
  <https://docs.virustotal.com/docs/difference-public-private>,
  <https://docs.virustotal.com/docs/terms-of-service>.

### AbuseIPDB

- **Where used:** `app/scanners/ipreputation.go` (`https://api.abuseipdb.com/api/v2/check`,
  `Key` header, 90-day lookback, 24-hour SQLite cache). Key: `MAILHOOK_ABUSEIPDB_KEY`.
- **Provider terms:** the free **Individual** plan is for evaluation, contributing reports,
  or **non-commercial personal projects**, and may not be used for commercial purposes.
  Commercial use requires a **Basic** (US$25/month) or higher paid plan. Embedding the data
  in a product or service provided to others may additionally require a separate service-use
  licence from AbuseIPDB. Free tier: 1,000 IP checks per day; Basic: 10,000; Premium: 50,000.
- **What an operator must do:** leave the key empty, subscribe to a paid plan, and obtain a
  service-use licence if MailHook is offered to third parties as a service.
- **Sources:** <https://www.abuseipdb.com/legal>, <https://www.abuseipdb.com/pricing>,
  <https://docs.abuseipdb.com/api/v2>.

### Spamhaus ZEN and DBL

- **Where used:** indirectly, through Rspamd. MailHook does not query Spamhaus itself.
  Rspamd 4.0.1's shipped default `rbl.conf` queries `zen.spamhaus.org` and
  `dbl.spamhaus.org`. MailHook's own `rspamd-config/local.d` only overrides worker count
  and Bayes, so the defaults apply unless the operator changes them.
- **Provider terms:** free DNS queries are for **non-commercial small organisations and
  individuals**, with query volume not consistently exceeding **100,000 queries/day** for
  the free Data Query Service (DQS) account. Public mirrors additionally require an
  identifiable recursive resolver on your own network (or a resolver supporting ECS) and
  reject large shared-hosting environments. Commercial use by companies, ISPs or spam
  filter services requires a DQS or Datafeed subscription.
- **What an operator must do:** for non-commercial use, sign up for a free DQS account and
  configure Rspamd to use it. For commercial use, subscribe to Spamhaus DQS/Datafeed and
  configure Rspamd accordingly, or disable the Spamhaus rules.
- **Sources:**
  <https://www.spamhaus.com/terms-of-use-fair-use-policy-for-free-data-query-service>,
  <https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy>,
  <https://www.spamhaus.com/product/data-query-service>,
  <https://www.spamhaus.org/blocklists/zen-blocklist/>,
  <https://www.spamhaus.org/blocklists/domain-blocklist/>.

### SURBL and URIBL

- **Where used:** indirectly, through Rspamd's default DNSBL configuration, which queries
  `multi.surbl.org`, `multi.uribl.com` and `dbl.spamhaus.org` among others.
- **Provider terms:**
  - **SURBL:** the free query service is for individuals, small non-profits, small
    businesses and organisations with **fewer than 1,000 users or fewer than 250,000
    messages/day**. Free use "does not include embedding our data in any way into products
    or services for which a fee is charged". Larger or commercial use needs a paid data
    feed.
  - **URIBL:** free DNS service is for low-volume, non-commercial use with a **100,000
    queries/day** limit; it may be refused for commercial services. Commercial use
    requires a Datafeed subscription (DNS or rsync).
  - Rspamd's own documentation warns that the default public URL lists normally forbid
    commercial or extensive use without a licence. Rspamd's default set also includes
    other public lists (for example Spam Eating Monkey, dnswl and rspamd.com), each with
    its own terms.
- **What an operator must do:** subscribe to the SURBL/URIBL data feeds (or a combined
  commercial DNSBL provider) for commercial deployment, or remove those rules from
  Rspamd.
- **Sources:** <https://www.surbl.org/usage-policy>, <https://surbl.org/df>,
  <https://uribl.com/about.shtml>, <https://uribl.com/datafeed.shtml>,
  <https://docs.rspamd.com/modules/surbl>.

### Rspamd public fuzzy storage

- **Where used:** indirectly. Rspamd's `fuzzy_check` module is enabled by default and
  queries the public `rspamd.com` fuzzy storage. MailHook does not configure it.
- **Provider terms:** free use requires **non-commercial** use and **fewer than 5,000
  queries/day**. Commercial sites and higher volumes must use the premium feed or disable
  the `rspamd.com` rule. Rate limiting surfaces as `FUZZY_RATELIMIT` / `FUZZY_BLOCKED`
  symbols. A self-hosted fuzzy storage is possible but only holds hashes you learn
  yourself; it does not replace the public corpus.
- **What an operator must do:** for commercial use, buy premium fuzzy access, disable the
  rule (`local.d/fuzzy_check.conf`: `rule "rspamd.com" { enabled = false; }`), or run your
  own storage.
- **Sources:** <https://docs.rspamd.com/other/usage_policy>,
  <https://docs.rspamd.com/modules/fuzzy_check>, <https://rspamd.com/commercial.html>.

### Google Safe Browsing vs Web Risk

- **Where used:** **not currently integrated.** This tree contains no Safe Browsing or Web
  Risk client, and the bundled Rspamd 4.0.1 has no Safe Browsing module. It is documented
  here because it is the most common URL-reputation choice and the MailHook URL pipeline
  is the natural integration point.
- **Provider terms:**
  - **Safe Browsing API:** free but **non-commercial use only** ("not for sale or
    revenue-generating purposes"); commercial users must use Web Risk. v4 is deprecated.
  - **Web Risk API:** commercial use is allowed. The Lookup API (`uris.search`) is free
    for up to **100,000 calls/month**, then US$0.50 per 1,000. Update API
    `threatLists.computeDiff` is free; `hashes.search` confirmations cost US$50 per 1,000.
- **What an operator must do:** never enable Safe Browsing in a commercial deployment; if
  URL reputation is added, use Web Risk with a Google Cloud billing account. No key is
  needed today because nothing is wired.
- **Sources:** <https://developers.google.com/safe-browsing/terms>,
  <https://developers.google.com/safe-browsing/reference/Appropriate.Usage>,
  <https://cloud.google.com/web-risk/pricing>.

### RDAP bootstrap (RDAP.org)

- **Where used:** `app/scanners/nrdcheck.go` for newly registered domain checks.
  `MAILHOOK_NRD_RDAP_BASE_URL` defaults to `https://rdap.org/domain/`; the NRD scanner is
  enabled by default (`MAILHOOK_NRD_ENABLED=true`).
- **Provider terms:** RDAP.org is a free bootstrap/redirect service for RDAP (RFC 9224).
  It does not state a commercial restriction, but it is rate-limited to **10 requests per
  10 seconds** per client and asks heavy users to use the IANA bootstrap registries
  instead. It is run by an individual at his own cost and accepts support.
- **What an operator must do:** keep query volume within the limit; for high volume,
  self-host an RDAP client using the IANA bootstrap files or point
  `MAILHOOK_NRD_RDAP_BASE_URL` at another RDAP endpoint.
- **Sources:** <https://rdap.org/>, <https://www.rfc-editor.org/rfc/rfc9224>.

## Mailbox, notification and collaboration services

### IMAP mailbox provider

- **Where used:** `app/imap/` (IDLE listener, recovery sweep, actions); accounts are
  configured in `config.yaml` or the dashboard.
- **Provider terms:** MailHook connects to the operator's own IMAP server with the
  operator's credentials. There is no third-party data licence involved; the mailbox
  provider's terms (and any app-password policy) govern access.
- **What an operator must do:** use an account you are authorised to monitor, and an
  app password rather than a primary password where the provider supports it.
- **Source:** your mail provider's own documentation.

### Microsoft 365 / Microsoft Graph

- **Where used:** `app/connectors/microsoft365/`, `app/enterprise/provision.go`,
  `app/enterprise/webhook.go` (Graph notification/lifecycle webhooks),
  [`docs/MICROSOFT365-SETUP.md`](MICROSOFT365-SETUP.md). Configuration:
  `MAILHOOK_M365_*`.
- **Provider terms:** use is governed by the customer's own Microsoft 365 subscription and
  the Microsoft API Terms of Use. MailHook charges nothing for this integration; the
  operator needs a Microsoft 365 tenant, an Entra application registration, administrator
  consent and explicit mailbox scope (Exchange Online Application RBAC is recommended).
- **What an operator must do:** use a tenant and licences you control, register the app,
  grant least-privilege consent, and keep mailbox scope explicit.
- **Sources:** <https://learn.microsoft.com/legal/microsoft-apis/terms-of-use>,
  <https://www.microsoft.com/licensing/terms>.

### Google Workspace / Gmail

- **Where used:** `app/connectors/googleworkspace/`, `app/enterprise/provision.go`,
  [`docs/GOOGLE-WORKSPACE-SETUP.md`](GOOGLE-WORKSPACE-SETUP.md). Configuration:
  `MAILHOOK_GOOGLE_*`.
- **Provider terms:** governed by the customer's Google Workspace agreement and the Google
  APIs Terms of Service. Requires a service account with domain-wide delegation for
  `gmail.modify`, administrator approval, and explicit mailbox scope. Pub/Sub push
  acceleration may incur Google Cloud charges.
- **What an operator must do:** use a Workspace tenant you control, grant the minimum
  scope, and budget for any Pub/Sub usage.
- **Sources:** <https://developers.google.com/terms>,
  <https://workspace.google.com/terms/>.

### ntfy

- **Where used:** `app/notify/ntfy.go`, notification channels in
  `app/web/handlers/enterprise_admin.go`. Configuration: `MAILHOOK_NTFY_URL`,
  `MAILHOOK_NTFY_TOPIC`, `MAILHOOK_NTFY_TOKEN`; disabled when the URL is empty.
- **Provider terms:**
  - The **ntfy software** is dual-licensed **Apache-2.0 / GPL-2.0** and may be self-hosted
    freely.
  - The **ntfy.sh hosted service** is operated by ntfy LLC under its own Terms of Service.
    The free tier is rate-limited (at the time of writing about 250 messages/day per IP),
    paid plans start around US$5-6/month, and no delivery guarantee is offered.
  - Public topics on ntfy.sh are readable by anyone who knows the topic name. Email
    metadata (From, Subject) must not be sent to a public topic.
- **What an operator must do:** self-host ntfy (recommended) or buy a hosted plan; use a
  private/authenticated topic with a token; keep `MAILHOOK_REDACT_WEBHOOK_PII=true`.
- **Sources:** <https://docs.ntfy.sh/terms/>,
  <https://github.com/binwiederhier/ntfy>, <https://ntfy.sh/>.

### Slack, Teams and generic webhooks

- **Where used:** notification channels in `app/notify/ntfy.go` and the enterprise
  notification settings (`webhook`, `slack`, `teams`, `ntfy`).
- **Provider terms:** these endpoints belong to the operator's own Slack workspace,
  Microsoft Teams tenant or webhook receiver, under that provider's terms. MailHook does
  not redistribute their data; it posts notifications to a URL the operator supplies.
- **What an operator must do:** use a workspace you administer and a private webhook
  endpoint; no additional licence is required from MailHook.
- **Sources:** <https://api.slack.com/terms>,
  <https://www.microsoft.com/licensing/terms>.

## Bundled open-source components

MailHook is MIT-licensed, but its containers and binaries redistribute other software.
The table records the licences and the practical obligations.

### ClamAV (GPL-2.0) and redistribution

- **Where used:** `docker-compose.yml` (`clamav/clamav:stable` service),
  `app/Dockerfile.allinone` (installs `clamav-daemon` and `clamav-freshclam`), and the DEB
  (`clamav-daemon`, `clamav-freshclam`) and RPM (`clamd`) package dependencies. MailHook
  talks to clamd over TCP using the INSTREAM protocol (`app/scanners/clamav.go`).
- **Licence:** **GPL-2.0** (<https://github.com/Cisco-Talos/clamav>).
- **Does the GPL reach MailHook?** Not for the MailHook Go binary: it is not linked with
  ClamAV, only talks to a separate clamd process over a socket, which is generally treated
  as communicating with a separate program under the GPL. MailHook's MIT licensing of its
  own code is therefore unaffected (counsel should confirm).
  **Yes for redistribution of an image that contains ClamAV** - notably the all-in-one
  image, and any operator who republishes the Compose stack's ClamAV image. Whoever
  distributes those binaries must comply with GPL-2.0: include the licence text, provide
  the corresponding source or a valid written source offer, and preserve notices. The
  ClamAV signature database is updated by freshclam under the ClamAV project's terms.
- **What an operator must do:** if you redistribute the all-in-one image (or a modified
  ClamAV image) commercially, have counsel review GPL-2.0 compliance. Running ClamAV as a
  separate service, or depending on distro packages, keeps the obligation with the
  distributor of ClamAV rather than with MailHook.
- **Sources:** <https://github.com/Cisco-Talos/clamav>, <https://docs.clamav.net/>.

### Rspamd (Apache-2.0)

- **Where used:** Docker Compose service `rspamd/rspamd:4.0.1`; all-in-one image package;
  DEB/RPM dependency; HTTP API in `app/scanners/rspamd.go`.
- **Licence:** **Apache-2.0**. Commercial use is permitted; retain the licence and any
  NOTICE file when redistributing.
- **What an operator must do:** nothing beyond the terms of the Rspamd data feeds it
  queries (covered above).
- **Sources:** <https://github.com/rspamd/rspamd>, <https://docs.rspamd.com/>.

### YARA and go-yara (BSD-3-Clause / BSD-2-Clause)

- **Where used:** `app/scanners/yara.go` links **libyara** through
  `github.com/hillu/go-yara/v4` (CGO). The standard Dockerfile builds YARA from source and
  links it statically; native packages also link it statically.
- **Licence:** YARA engine **BSD-3-Clause**; go-yara **BSD-2-Clause**. Both are permissive
  and allow commercial use and closed-source distribution.
- **What an operator must do:** retain the copyright notice, conditions and disclaimer in
  binary distributions. The repository currently ships only the root MIT `LICENSE`, so a
  third-party notices file should be added before distributing binaries.
- **Sources:** <https://github.com/VirusTotal/yara>,
  <https://github.com/hillu/go-yara>.

### ONNX Runtime (MIT)

- **Where used:** AI builds link `libonnxruntime` (`app/Dockerfile.ai`), and the runtime
  library is copied into the AI image.
- **Licence:** **MIT** (the `onnxruntime_go` Go binding is MIT; the `tokenizer` binding is Apache-2.0).
- **What an operator must do:** retain the MIT notice when redistributing the AI image.
- **Source:** <https://github.com/microsoft/onnxruntime>.

### go-arc and go-dkim (MIT)

- **Where used:** `app/scanners/authverify_arc.go` verifies ARC chains (RFC 8617) with
  `github.com/rest-mail/go-arc`, which depends on `github.com/rest-mail/go-dkim`.
- **Licence:** **MIT** for both (checked in each module's `LICENSE`).
- **What an operator must do:** retain the MIT notices when redistributing binaries.
- **Sources:** <https://github.com/rest-mail/go-arc>, <https://github.com/rest-mail/go-dkim>.

### s6-overlay (ISC)

- **Where used:** all-in-one image init system (`app/Dockerfile.allinone`).
- **Licence:** **ISC** per the project's `COPYING` file.
- **What an operator must do:** retain the copyright and permission notice when
  redistributing the image.
- **Source:** <https://github.com/just-containers/s6-overlay>.

### YARA rule sets

- **Where used:** `rules/` (loaded by the YARA scanner; `rules/custom` is MailHook's own
  MIT-licensed starter set).
- **Licence:** third-party rules keep their original licences, which vary by source:
  YARA Forge (mixed, per rule), signature-base (Detection Rule License 1.1), ReversingLabs
  (MIT), ESET (BSD-2-Clause). See [`rules/README.md`](../rules/README.md) for the current
  table.
- **What an operator must do:** keep the licence and attribution files next to the rules
  and only ship rules whose terms you can comply with.
- **Source:** [`rules/README.md`](../rules/README.md).

## AI models and embedded data provenance

The AI tier is opt-in (`-tags ai`, `make build-ai`) and embeds files from
`app/scanners/models` via `//go:embed` (`app/scanners/onnx_ai.go`). The ONNX model files are
not committed to git (the Tranco list is), but all of them are embedded and redistributed in
AI binaries.

### DistilBERT phishing model

- **Where used:** exported by `make models-bert` from
  `cybersectony/phishing-email-detection-distilbert_v2.4.1` and embedded as
  `distilbert-phishing/`.
- **Licence:** the Hugging Face model card declares **Apache-2.0** (the base model,
  `distilbert-base-uncased`, is also Apache-2.0). The repository contains no separate
  LICENSE file, so the declaration is the evidence.
- **What an operator must do:** retain the Apache-2.0 notice and the model card
  attribution when shipping an AI binary.
- **Source:**
  <https://huggingface.co/cybersectony/phishing-email-detection-distilbert_v2.4.1>.

### DGA CNN model - UNRESOLVED

- **Where used:** `make models-dga` runs `scripts/export_dga_onnx.py`, which downloads
  `Reynier/dga-cnn` weights from Hugging Face and exports them to
  `app/scanners/models/dga-cnn/model.onnx`, embedded in AI builds.
- **Licence status:** **UNRESOLVED.** The Hugging Face model-card metadata says
  `license: mit`, and the export script's comment repeats "MIT licence", but the model
  repository contains **no LICENSE file and no license text** - only `README.md`,
  `config.json`, `model.py`, `dga_loader.py` and `dga_cnn_model_1M.pth`. A metadata tag is
  not the same as an explicit grant from the rights holder.
- **Consequence:** the weights **cannot be redistributed legally until this is resolved**.
  Because the ONNX export is embedded in the `mailhook-ai` binary, an AI build that
  includes the DGA model is a redistribution of those weights.
- **What an operator must do:** do not ship the DGA model commercially. Either obtain a
  written licence or a LICENSE file from the model owner, replace it with a model that has
  clear terms, or build the AI binary without it (the sub-scanner is skipped when the
  model is absent).
- **Source:** <https://huggingface.co/Reynier/dga-cnn>.

### Tranco top-10k list - UNRESOLVED for commercial redistribution

- **Where used:** `app/scanners/models/tranco-top10k.txt` is committed and embedded; `make
  models-dl` regenerates it from `https://tranco-list.eu/top-1m.csv.zip`. The DGA scanner
  uses it as a greylist of popular domains.
- **Terms:** Tranco is a research project (imec-DistriNet, KU Leuven). It publishes **no
  licence of its own for the combined list**. Its home page lists the upstream terms:
  Cisco Umbrella (free of charge), Majestic (CC BY 3.0), Chrome UX Report (Tranco states
  CC BY-SA 4.0), Farsight (default list only), and Cloudflare Radar (**CC BY-NC 4.0**).
  Because at least one input is non-commercial, commercial redistribution of the combined
  list is unclear. Academic use should cite the NDSS 2019 paper and the list ID.
- **What an operator must do:** treat the list as **research use only** until Tranco or KU
  Leuven clarifies commercial terms. For a commercial AI build, either obtain written
  clarification, replace the greylist with a clearly licensed popularity list, or omit it
  (the DGA scanner then runs on all domains, which is noisier but functional).
- **Sources:** <https://tranco-list.eu/>,
  <https://tranco-list.eu/assets/tranco-ndss19.pdf>.

## Redistribution checklist

- [ ] Keep the root MIT `LICENSE` for MailHook's own code.
- [ ] Add a third-party notices file covering YARA (BSD-3), go-yara (BSD-2), ONNX Runtime
      (MIT), Rspamd (Apache-2.0) and s6-overlay (ISC) before shipping binaries or images.
- [ ] If shipping the all-in-one image, confirm GPL-2.0 compliance for ClamAV (licence
      text, source offer) and keep the distro packages' copyright files.
- [ ] Do not embed the DGA CNN weights until its licence is resolved.
- [ ] Resolve Tranco's terms before embedding the top-10k list in a commercial build.
- [ ] Audit third-party YARA rules and keep their licence files.
- [ ] Generate a full Go dependency notice with `go-licenses report ./...` (from `app/`)
      before release; this document only covers the directly relevant dependencies.
- [ ] Do not commit API keys, Auth-Keys, tokens or mailbox credentials.

## Recommended defaults

Because several integrations are free only for non-commercial use, a commercial
deployment should make them **opt-in behind explicit configuration**:

1. **abuse.ch feeds** - already key-gated: without `MAILHOOK_ABUSECH_AUTH_KEY` they are
   skipped. Keep it that way, and require a commercial abuse.ch/Spamhaus subscription for
   commercial operators.
2. **VirusTotal and AbuseIPDB** - already key-gated and disabled when the key is empty.
   Keep them empty unless the operator has a commercial contract.
3. **OpenPhish and PhishTank** - currently enabled with no toggle. OpenPhish's terms
   exclude commercial use, so it should be moved behind an explicit opt-in (or removed
   from commercial builds). PhishTank data may be used commercially, but new keys are
   unavailable and the feed is frozen.
4. **Rspamd public fuzzy storage** - enabled by Rspamd's defaults. Disable the
   `rspamd.com` rule for commercial deployments, or buy premium fuzzy access.
5. **Spamhaus ZEN/DBL and SURBL/URIBL** - enabled by Rspamd's defaults. Disable them or
   subscribe to commercial data feeds/DQS before commercial operation.
6. **Google Safe Browsing** - never enable it commercially; use Web Risk, whose Lookup API
   has a 100,000-calls/month free allowance.
7. **ntfy.sh** - keep the URL empty by default (it already is), prefer self-hosted ntfy,
   and never use a public topic for email metadata.
8. **AI tier** - already opt-in by build tag. Do not distribute the DGA model or the
   Tranco list commercially until their status is resolved.
9. **RDAP.org** - fine for small deployments; for high volume, self-host or point at
   another RDAP endpoint.

## Disclaimer

This document is a good-faith summary of publicly available terms as of 20 December 2026.
It is **not legal advice**, and it may be incomplete or out of date: providers change their
terms, and whether a given deployment is "commercial" depends on the facts. Consult
qualified counsel before shipping MailHook commercially, especially for the GPL-2.0,
DGA-model and Tranco questions.
