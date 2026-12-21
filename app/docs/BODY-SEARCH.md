# Body-content search

MailHook can search the text of an email body in addition to its metadata
(sender, recipient, subject, Message-ID, account). The feature is on by default,
best-effort, and never affects a message's verdict or delivery.

## Design

### Extraction (`util.ExtractBodyText`)

After the pipeline persists a scan, the inline body already parsed by
`pipeline.ParseMessage` is converted to bounded searchable text:

- `text/plain` wins when present; otherwise the HTML body is converted with
  `html2text` (`OmitLinks: true`). The HTML input is capped at 1 MiB before
  parsing.
- The output is normalized: CRLF/CR folded to LF, control characters removed
  except newline and tab, runs of blank lines collapsed to one blank line.
- The result is truncated at a rune boundary to `MAILHOOK_BODY_INDEX_MAX_BYTES`
  (default 128 KiB, hard maximum 1 MiB).

`util.HTMLFragmentText` is the shared HTML→text converter; the hidden-text
scanner uses it too.

### Storage (`scan_bodies`)

One row per scan, keyed by `scan_id` (the `scans.id` value):

| column | meaning |
|---|---|
| `scan_id` | primary key, `scans.id` |
| `organization_id` | scan owner, indexed with `indexed_at` |
| `content` | extracted text (the only PII-bearing column) |
| `content_bytes` | length of `content` |
| `truncated` | the size cap cut the body |
| `has_html` | the source message had an HTML part |
| `extractor` | `v1` (extracted), `empty` (no readable body), `missing` (EML gone during backfill) |
| `indexed_at` | extraction time |

### Search index

`SearchSupport` grew a body half: `BodyAvailable`, `ApplyBody`, `WithBodySnippet`
and `EnsureBody`.

- **SQLite**: external-content FTS5 table `scan_bodies_fts` over
  `scan_bodies.content` with `content_rowid='scan_id'`, kept in sync by
  `scan_bodies_fts_ai/ad/au` triggers. Ranked by `bm25`; snippets come from
  `snippet()`. A SQLite build without FTS5 degrades to `LIKE`.
- **Postgres**: `scan_bodies.content_tsv` tsvector column maintained by the
  `scan_bodies_search_tsv_biu` BEFORE trigger, with a GIN index. Queries use
  `plainto_tsquery('simple', ?)`, rank with `ts_rank_cd` and highlight with
  `ts_headline`.
- **Fallback**: when the index is unavailable, the query joins `scan_bodies`
  and matches `content` with the dialect's case-insensitive `LIKE`/`ILIKE`.

`EnsureBody` runs in migration v25 and again after every `Migrate`, because
SQLite `AutoMigrate` can rebuild a table and silently drop its triggers.

### Query scope

`applyScanFilters` searches metadata by default. `body=1` (only meaningful
together with `q`) switches to body search and is echoed as `search_scope` in
the `/api/scans` and `/api/mail` responses and as a checkbox on the dashboard,
quarantine and All-mail pages. `/api/export` accepts the same parameters.
Indexed results come back with a `search_snippet`; snippets are escaped and
only the `<mark>` tags are re-allowed (`util.SafeHighlight`), never rendered as
raw HTML.

Saved searches understand the `body` key (`body=1` or `body=true`
canonicalizes to `body=1`; `body=0` is dropped).

### Audit

A body search with a non-empty `q` writes an enterprise audit entry with action
`EML_BODY_SEARCH`, resource type `scan_search`, and details:

```json
{
  "terms_sha256": "<sha256 of the raw query>",
  "term_count": 2,
  "result_count": 17,
  "filters": {"body": "1", "verdict": "PHISH"},
  "truncated": true
}
```

The raw terms are never stored. `truncated` reports that more results exist
than the page/export returned.

## Storage estimate

Content is capped per message, so the worst case is bounded:

- content: at most `MAILHOOK_BODY_INDEX_MAX_BYTES` (default 128 KiB)
- FTS/tsvector index: roughly 30–60% of the content

Typical mail is far below the cap. Assuming ~10 KiB of text per message:

| messages | body text | index (≈50%) | total |
|---|---|---|---|
| 10,000 | ~100 MiB | ~50 MiB | ~150 MiB |
| 100,000 | ~1 GiB | ~0.5 GiB | ~1.5 GiB |
| worst case at 128 KiB each | 100,000 × 128 KiB ≈ 12.2 GiB | ≈ 6 GiB | ≈ 18 GiB |

The index follows EML retention, so it does not outgrow the EML store.

## PII and retention

Body text is message content: treat `scan_bodies` like the EML store.

- Access is organization-scoped like every scan query; the audit trail records
  only a digest of the search terms.
- Daily maintenance deletes body rows with the same cutoffs as EML retention:
  `MAILHOOK_RETENTION_DAYS` for non-quarantined mail and the longer
  `MAILHOOK_EML_QUARANTINE_RETENTION_DAYS` for quarantined evidence.
- When a quarantined EML is deleted by retention, its body row is deleted in
  the same transaction.
- A body row is only written when the EML was actually retained, so a deleted
  EML never leaves its text behind.
- Backups copy the table like any other data; SQLite databases are opened with
  `secure_delete=on`.

## Configuration

| variable | default | meaning |
|---|---|---|
| `MAILHOOK_BODY_INDEX_ENABLED` | `true` | index body text for new scans |
| `MAILHOOK_BODY_INDEX_MAX_BYTES` | `131072` | text cap per message, 16384–1048576 |

Disabling indexing keeps existing rows searchable; it only stops new writes.

## Enabling and backfilling

New scans are indexed automatically. To index EMLs stored before the feature
(or after it was disabled) run the admin backfill:

```sh
# start (admin session + CSRF token)
curl -X POST -H "X-CSRF-Token: $CSRF" https://mailhook.example/api/settings/body-index/backfill

# progress
curl https://mailhook.example/api/settings/body-index/status
```

Status fields: `running`, `processed`, `indexed`, `empty`, `missing`, `failed`,
`remaining`, `max_bytes`, `max_eml_bytes`, timestamps and `last_error`.

The worker processes up to 200 scans per batch with a 200 ms pause, streams each
EML from disk (`storage.Store.Open`), applies the same MIME part caps as the
pipeline, and writes a marker row for missing or empty bodies so they are never
retried. It is resumable: restarting skips every scan that already has a row.
On Postgres a session advisory lock (`mailhook:body-index`) guarantees one
backfill across instances; SQLite is a single process. The backfill stops at
shutdown or when it catches up.
