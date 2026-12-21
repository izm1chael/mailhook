# Audit integrity: hash chains and external anchors

MailHook keeps two independent, append-only audit logs. Both are hash-chained
with a keyed MAC so silent edits or deletions of older rows are detectable, and
both can be checkpointed to an external anchor so deletion of the *newest* rows
is detectable too.

| Chain | Table | Written by | Anchor file |
| --- | --- | --- | --- |
| `audit` | `audit_logs` | scan actions (quarantine, release, delete, learn, rescan, …) | `audit-anchor-<org>.json` |
| `enterprise` | `enterprise_audit_logs` | administrative, auth and connector operations | `enterprise-audit-anchor-<org>.json` |

Both tables are guarded by SQLite triggers that reject `UPDATE` and `DELETE`
(`audit_logs_append_only_*`, `enterprise_audit_logs_append_only_*` in
`app/db/migrations.go`). The triggers are reinstalled on every startup because a
SQLite table rebuild during `AutoMigrate` drops them.

## Chain construction

Each row stores `prev_hash` (the `entry_hash` of the previous row in the same
organization's chain) and `entry_hash`:

```
entry_hash = HMAC-SHA256(key, canonical(row) || "\n" || prev_hash)
```

* The chain is **per organization**: a row only links to the previous row with
  the same `organization_id`, so one tenant's log cannot be used to break
  another's chain.
* The first row of a chain has `prev_hash = ""`.
* `id` is part of the authenticated payload. Because of that, the sealing hook
  assigns `id = MAX(id)+1` before insert (writes are serialized by the database
  write mutex or run inside one transaction), and the append-only triggers stop
  any later renumbering.
* Sealing happens in a GORM `BeforeCreate` hook on `AuditLog` and
  `EnterpriseAuditLog`. Every writer is chained transparently, including code
  that calls `tx.Create` directly instead of `AppendAudit` /
  `AuditEnterprise`.

The MAC is a keyed hash, not a signature: verification requires the same key
that sealed the chain.

## Canonical encoding

The authenticated payload is a JSON array with a fixed field order and an
explicit version tag (`v1`). JSON is used as the canonical form so values that
contain separators or control characters cannot make two different rows encode
identically.

`AuditLog` payload:

```
["v1", id, organization_id, scan_id, created_at (UTC RFC3339Nano),
 action, actor, note]
```

`EnterpriseAuditLog` payload:

```
["v1", id, organization_id, user_id, created_at (UTC RFC3339Nano),
 actor, action, resource_type, resource_id, ip_address, user_agent, details]
```

`details` is treated as a JSON string. Empty/NULL details is normalized to `{}`
so a legacy NULL row hashes the same as an empty object. Timestamps are always
converted to UTC before formatting, so the database's local-time rendering
cannot change a hash.

Changing a field list or its order requires a new canonical version and a
migration that re-seals every existing row; otherwise every historical hash
becomes invalid.

## Key management

The HMAC key is resolved by `db.AuditHMACKey()`:

1. `MAILHOOK_AUDIT_KEY` when set (recommended).
2. Otherwise the active database encryption key (`MAILHOOK_DB_ENCRYPTION_KEY`).
3. In tests/key-less databases, a fixed development fallback.

Notes:

* Use a long random value, for example `openssl rand -hex 32`.
* Keep the key out of the database and out of backups of the database; a
  attacker who has both the database and the key can re-seal a rewritten chain.
* Rotating the key invalidates every historical hash unless the old key is kept
  for verification. A dedicated audit key therefore also decouples audit
  integrity from database-key rotation.
* Losing the key means the chains can no longer be verified (the data is still
  readable, but tamper-evidence is gone).

## Verification

### API

`GET /api/audit/verify` (admin, analyst or auditor) verifies both chains for
the caller's organization and compares each live head with its last anchor.

```json
{
  "organization_id": 1,
  "ok": true,
  "entries": 120,
  "head_hash": "9f…",
  "broken_at": 0,
  "reason": "",
  "anchor_status": "match",
  "anchor": {"organization_id": 1, "chain": "audit", "count": 120,
             "head_hash": "9f…", "timestamp": "2026-01-02T03:04:05Z"},
  "anchor_reason": "",
  "audit": {"organization_id": 1, "chain": "audit", "entries": 120,
            "head_hash": "9f…", "ok": true},
  "enterprise": {"organization_id": 1, "chain": "enterprise", "entries": 42,
                 "head_hash": "1a…", "ok": true},
  "enterprise_anchor_status": "extended",
  "enterprise_anchor": {"organization_id": 1, "chain": "enterprise",
                        "count": 40, "head_hash": "1a…",
                        "timestamp": "2026-01-01T00:00:00Z"},
  "enterprise_anchor_reason": ""
}
```

`ok` is true only when **both** chains are intact. The top-level `entries`,
`head_hash`, `broken_at` and `reason` describe the `audit` chain for backward
compatibility; use the nested `audit` and `enterprise` objects for per-chain
detail. Anchor statuses are independent per chain.

Anchor status values:

| Status | Meaning |
| --- | --- |
| `no_anchor` | no anchor has been written yet for this chain |
| `match` | live chain length and head equal the anchor |
| `extended` | the anchor is still a prefix; new entries were appended |
| `mismatch` | the live chain is broken, shorter than the anchor, or the anchored head is not a prefix |

### UI

The **Verify chain** button on `/audit` calls the API and shows both chains'
status plus the anchor comparison for each. It is a nonce-signed external
script, never inline JavaScript, so it works under the strict CSP.

### Scheduled anchors

`WriteAuditAnchors` is called by daily maintenance in `app/main.go`. It
verifies every non-empty chain for every organization first and refuses to
anchor a broken chain (an anchor over tampered data would launder the
tampering). It then writes one anchor per chain.

## Anchor semantics

An anchor is a small JSON checkpoint outside the database:

```json
{"organization_id": 1, "chain": "audit", "count": 120,
 "head_hash": "9f…", "timestamp": "2026-01-02T03:04:05Z"}
```

Anchors are written through `AnchorSink`:

* **File sink** (`FileAnchorSink`, default): one 0600 file per chain and
  organization under the data directory. It is also readable, so verification
  can compare against it.
* **HTTP sink** (`HTTPAnchorSink`): POSTs the same JSON to
  `MAILHOOK_AUDIT_ANCHOR_URL`, with `Authorization: Bearer
  MAILHOOK_AUDIT_ANCHOR_TOKEN` when the token is set. This is a write-only
  sink from MailHook's side: the remote service owns retention, and it needs
  its own read-back API before MailHook can compare against it.

Both environment variables are read directly by `app/db` (the audit key is a
database-integrity secret, not a user-facing setting). If they are added to
`app/config`, the keys are:

```yaml
audit_anchor_url: ""     # MAILHOOK_AUDIT_ANCHOR_URL
audit_anchor_token: ""   # MAILHOOK_AUDIT_ANCHOR_TOKEN
```

`CompareAnchor` reads every available source and uses the anchor with the
newest timestamp, so adding a remote read-back source later does not change
callers.

## What an anchor does and does not prove

**What it proves.** If an attacker rewrites or truncates the newest rows of a
chain, the live head no longer agrees with the last anchor. Because the anchor
lives outside SQLite (and, for the HTTP sink, outside the host), the attacker
must also alter the anchor storage to hide it. The comparison distinguishes
`extended` (normal growth) from `mismatch` (disagreement).

**What it does not prove.**

* A local anchor file on the same disk is only as safe as that disk: an
  attacker with write access to both the database and the data directory can
  rewrite both. It protects against database-only tampering and accidental
  corruption, not against full host compromise.
* The HTTP sink gives the remote service a copy, but MailHook cannot verify
  what the service retained without a read-back API. Delivery is best-effort:
  a failed POST makes `WriteAuditAnchors` return an error, but it cannot undo a
  file anchor already written.
* An anchor is not a timestamp authority. The `timestamp` is MailHook's local
  clock; proving *when* a head existed requires the remote service (or an RFC
  3161-style timestamp) to countersign and retain it.
* Anchors cover a prefix: truncating back to exactly the anchored head is
  indistinguishable from no change. Deleting rows below the anchor or
  rewriting anchored rows is detected.
* Neither chain can detect tampering performed by someone who holds the HMAC
  key and rewrites every row *and* every anchor. Keeping the key off the
  database host is what raises the bar.

## Migrations

* **v13** assigned existing `audit_logs` rows to their scan's organization and
  sealed the `audit` chain.
* **v16** sealed the `enterprise` chain (`migrateV16EnterpriseAuditChain`).

Both are idempotent: hashes are recomputed from stored fields, so a retry after
a crash yields the same chain. Both drop the append-only triggers while they
rewrite rows; `installAuditGuards` reinstalls them after all migrations run.

## Testing

`app/db/audit_test.go` and `app/db/enterprise_audit_test.go` cover append and
verify, per-organization isolation, content tampering, deletion of a middle
row, append-only triggers, backfill idempotency, anchor match/extended/mismatch
and the HTTP sink (success, auth header, non-200, timeout).
`app/web/handlers/audit_verify_test.go` covers the verification endpoint for
both chains.
